//! The hour of this device, its word, and what a receipt is made of.
//!
//! An hour that is over is closed and its root goes to a relay, another
//! relay after ten minutes, and then onto the device's own lane. An hour in
//! which nothing left sends a random root, so no relay sees which hours were
//! busy. Once the network has closed the hour of the word, the device asks
//! for the network's half once and keeps it: the receipts of its volumes
//! then stand on their own for ever.

use crate::bench::Bench;
use crate::kept::{Kept, Waiting};
use crate::ways::Lane;
use crate::{no, Did, HomeError};
use bud_circle::shelf::ShelfError;
use bud_core::content_id::ContentId;
use bud_core::lane::{Act, Message, Receipt};
use bud_core::sealed_volume::{decode_items, encode_items, verify_birth, BirthProof, Hash, Item};
use bud_lane::deck::DeckError;
use bud_lane::hours::Said;
use bud_lane::line::piece_digest;
use bud_lane::net::{give, place, way, NetError};
use bud_lane::shared::{Asking, Checked, Turn};
use serde::{Deserialize, Serialize};
use serde_json::json;

/// Whether `word` stands in a final block; `None` when that is not known.
fn stands(net: &mut Lane<'_, '_>, word: &Message, height: u64) -> Option<bool> {
    use bud_lane::net::Network as _;
    if let Message::Word { owner, digest, .. } = word {
        let seen = net.ask("bud_laneOwner", json!({ "owner": owner })).ok()?;
        let last = seen.get("word")?;
        if last.get("digest").and_then(|d| d.as_str()) == Some(&hex::encode(digest)) {
            let at = last.get("height")?.as_u64()?;
            let done = seen.get("final_height")?.as_u64()?;
            return (at <= done).then_some(true);
        }
    }
    // The lane has spoken again since, or this was its first word: the hour
    // it stands in has closed, or will.
    way(net, height, word).is_ok().then_some(true)
}

fn refused(e: impl core::fmt::Display) -> ShelfError {
    ShelfError(e.to_string())
}

impl Bench<'_, '_> {
    /// Closes the hours that are over, gets their words, and takes the
    /// network's half of every receipt that is ready.
    ///
    /// # Errors
    ///
    /// The network or the disk. What a relay would not do waits for the next
    /// run.
    pub fn hours(&self) -> Result<(), ShelfError> {
        self.close_hours();
        self.save()?;
        let waiting = self.kept.borrow().waiting.clone();
        let mut own_lane = false;
        for mut one in waiting {
            let hour = one.hour;
            let sealed = match one.asking.turn(self.ways.doors(), self.tick.now) {
                Turn::Relay(at) => self.ask_relay(at, &mut one),
                // One word at a time.
                Turn::OwnLane if own_lane => continue,
                Turn::OwnLane => {
                    own_lane = true;
                    self.say(&one)?
                }
            };
            let mut kept = self.kept.borrow_mut();
            if let Some((said, height)) = sealed {
                kept.hours.said(hour, said);
                kept.stood.insert(hour, height);
                kept.waiting.retain(|w| w.hour != hour);
            } else if let Some(w) = kept.waiting.iter_mut().find(|w| w.hour == hour) {
                *w = one;
            }
            drop(kept);
            self.save()?;
        }
        self.halves()?;
        self.receipts();
        self.save()
    }

    fn close_hours(&self) {
        let Some(last) = self.tick.hour.checked_sub(1) else {
            return;
        };
        let mut kept = self.kept.borrow_mut();
        let kept: &mut Kept = &mut kept;
        for hour in kept.hours.open_before(last) {
            kept.hours.close(hour);
        }
        kept.hours.close(last);
        let unsaid: Vec<(u32, Hash)> = kept.hours.unsaid().collect();
        for (hour, root) in unsaid {
            // An empty hour is worth a word only while it is the last one.
            let late = hour != last && kept.hours.pieces(hour).is_empty();
            let at = kept.waiting.iter().position(|w| w.hour == hour);
            match at {
                Some(at) if late => {
                    kept.waiting.swap_remove(at);
                }
                None if !late => kept.waiting.push(Waiting {
                    hour,
                    asking: Asking::new(last, root, self.ways.doors(), self.tick.now),
                }),
                _ => {}
            }
        }
        let first = self.tick.hour.saturating_sub(24 * 31);
        kept.stood.retain(|hour, _| *hour >= first);
        kept.halves.retain(|hour, _| *hour >= first);
        kept.waiting.retain(|w| w.hour >= first);
    }

    fn ask_relay(&self, at: usize, one: &mut Waiting) -> Option<(Said, u64)> {
        let (relays, now) = (self.ways.doors(), self.tick.now);
        let mut door = self.ways.door(at);
        let Asking { hour, root, .. } = one.asking;
        match place(&mut door, hour, &root) {
            Ok(Some(place)) => {
                let height = place.height;
                let seen = |word: &Message| stands(&mut self.lane(), word, height);
                match one.asking.check(&place, seen) {
                    Checked::Sealed => return Some((place.into(), height)),
                    Checked::NotYet => {}
                    Checked::False => one.asking.caught(relays, now),
                }
            }
            Ok(None) => {
                // A relay takes the roots of the hour that just ended.
                let last = self.tick.hour.saturating_sub(1);
                if hour != last {
                    one.asking = Asking::new(last, root, relays, now);
                }
                if give(&mut door, last, &root).is_err() {
                    one.asking.caught(relays, now);
                }
            }
            Err(_) => one.asking.caught(relays, now),
        }
        None
    }

    fn say(&self, one: &Waiting) -> Result<Option<(Said, u64)>, ShelfError> {
        let mut kept = self.kept.borrow_mut();
        let Kept {
            speaker,
            owners,
            deck,
            ..
        } = &mut *kept;
        let (hour, root) = (one.asking.hour, one.asking.root);
        let epoch = self.tick.epoch;
        match speaker.say(&mut self.lane(), (owners, deck), (hour, root), epoch) {
            Ok(stood) => Ok(stood.map(|s| {
                let said = Said {
                    in_lane: None,
                    word: s.word,
                    mark: s.mark,
                };
                (said, s.height)
            })),
            // Without a lane of its own the device waits for a relay.
            Err(NetError::Deck(DeckError::Empty)) => Ok(None),
            Err(e) => Err(refused(e)),
        }
    }

    /// The network's half for the hours that have a word and no half yet.
    fn halves(&self) -> Result<(), ShelfError> {
        let ready: Vec<(u32, u64)> = {
            let kept = self.kept.borrow();
            let no_half = |hour: &u32| !kept.halves.contains_key(hour);
            kept.stood
                .iter()
                .filter(|(hour, _)| no_half(hour) && !kept.hours.pieces(**hour).is_empty())
                .map(|(hour, height)| (*hour, *height))
                .collect()
        };
        for (hour, height) in ready {
            let word = self.kept.borrow().hours.word(hour).map(|s| s.word);
            let Some(word) = word else { continue };
            // The hour of the word has not closed: the next run asks again.
            let Ok((half, root)) = way(&mut self.lane(), height, &word) else {
                continue;
            };
            let mut kept = self.kept.borrow_mut();
            let chain = kept.chain_id;
            let shown = kept.hours.receipt(hour, 0, half.clone());
            if shown.is_some_and(|r| r.verify(chain, &root).is_ok()) {
                kept.halves.insert(hour, half);
            }
        }
        Ok(())
    }

    /// Writes the receipts of volumes down: they outlive the hours.
    fn receipts(&self) {
        let mut kept = self.kept.borrow_mut();
        let Kept {
            hours,
            halves,
            mine,
            ..
        } = &mut *kept;
        for one in mine.values_mut().filter(|m| m.receipt.is_none()) {
            let Some((hour, place)) = hours.find(&piece_digest(&one.record)) else {
                continue;
            };
            let half = halves.get(&hour).cloned();
            let receipt = half.and_then(|half| hours.receipt(hour, place, half));
            one.receipt = receipt.map(|r| r.encode());
        }
    }

    /// The receipt of a volume, led to the newest root of the network when a
    /// node shows the way there.
    ///
    /// # Errors
    ///
    /// The hour is not over, or another device brought the volume.
    pub fn receipt(&self, object: &Hash) -> Did<(Receipt, Vec<u8>)> {
        use bud_lane::net::Network as _;
        let mine = self.kept.borrow().mine.get(&hex::encode(object)).cloned();
        let Some(mine) = mine else {
            return no("the device that brought this file keeps its receipt");
        };
        let Some(bytes) = mine.receipt else {
            return no("the hour of this file is not sealed yet: ask again in an hour or two");
        };
        let mut receipt =
            Receipt::decode(&bytes).map_err(|e| HomeError::Asked(format!("{e:?}")))?;
        let hour = receipt.in_network.place;
        let newer = self
            .lane()
            .ask("bud_laneHour", json!({ "hour": hour }))
            .ok()
            .and_then(|answer| {
                let text = |name: &str| answer.get(name)?.as_str().map(str::to_owned);
                let way = hex::decode(text("in_network")?).ok()?;
                let mut root = [0; 32];
                hex::decode_to_slice(text("hours_root")?, &mut root).ok()?;
                let mut led = receipt.clone();
                led.in_network = bud_core::lane::Proof::read(&mut &way[..]).ok()?;
                led.verify(self.kept.borrow().chain_id, &root).ok()?;
                Some(led)
            });
        if let Some(led) = newer {
            receipt = led;
        }
        Ok((receipt, mine.record))
    }
}

/// A receipt as a file: the hour of a volume, and one file's place in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shown {
    /// The network's number.
    pub chain_id: u64,
    /// The receipt (`BRC1`), hex.
    receipt: String,
    /// What the network was told of the volume, hex: the receipt's piece.
    record: String,
    /// The proof that the file was born in it, hex.
    birth: String,
    /// The file's row without its bytes, hex.
    row: String,
}

/// What a receipt says once it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Says {
    /// The hour of the network the file existed by.
    pub hour: u32,
    /// The digest of the file.
    pub digest: Hash,
    /// Its length.
    pub len: u64,
    /// The volume, as it was recorded.
    pub volume: Hash,
}

impl Shown {
    /// The receipt of `item`, which lies in the volume of `record`.
    #[must_use]
    pub fn new(
        chain_id: u64,
        (receipt, record): (&Receipt, &[u8]),
        (item, birth): (&Item, &BirthProof),
    ) -> Self {
        let mut row = item.clone();
        row.body.clear();
        Self {
            chain_id,
            receipt: hex::encode(receipt.encode()),
            record: hex::encode(record),
            birth: hex::encode(birth.encode()),
            row: hex::encode(encode_items(&[row])),
        }
    }

    /// The bytes one printed scene holds: the receipt alone.
    ///
    /// # Errors
    ///
    /// The file is cut.
    pub fn scene(&self) -> Did<Vec<u8>> {
        hex::decode(&self.receipt).map_err(|_| HomeError::Asked("the receipt is cut".into()))
    }

    /// Checks every step from the file to `hours_root`. With `content`, the
    /// file in hand has to be the one the receipt is of.
    ///
    /// # Errors
    ///
    /// Which step does not hold.
    pub fn verify(&self, hours_root: &Hash, content: Option<&[u8]>) -> Did<Says> {
        let cut = |_| HomeError::Asked("the receipt is cut".into());
        let receipt = Receipt::decode(&self.scene()?)
            .map_err(|e| HomeError::Asked(format!("the receipt: {e:?}")))?;
        let record = hex::decode(&self.record).map_err(cut)?;
        let Ok(Act::Register(volume)) = Act::decode(&record) else {
            return no("the receipt names no volume");
        };
        let row = hex::decode(&self.row).map_err(cut)?;
        let mut rows = decode_items(&row).map_err(|e| HomeError::Asked(e.to_string()))?;
        let (Some(item), true) = (rows.pop(), rows.is_empty()) else {
            return no("the receipt names no file");
        };
        let birth = BirthProof::decode(&hex::decode(&self.birth).map_err(cut)?)
            .map_err(|e| HomeError::Asked(e.to_string()))?;
        if content.is_some_and(|c| ContentId::public(c).digest != item.digest) {
            return no("the receipt is of another file");
        }
        if verify_birth(&volume.meta_commitment, &item.state(), &birth).is_err() {
            return no("the volume does not hold the file");
        }
        if piece_digest(&record) != receipt.piece.digest {
            return no("the hour does not list the volume");
        }
        let hour = receipt.verify(self.chain_id, hours_root).map_err(|e| {
            HomeError::Asked(format!("the receipt does not lead to the network: {e:?}"))
        })?;
        Ok(Says {
            hour,
            digest: item.digest,
            len: item.content_len,
            volume: volume.commitment,
        })
    }
}
