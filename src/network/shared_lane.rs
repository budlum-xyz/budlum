//! What a relay keeps: the lane on which it says the hour of its devices,
//! and the meters that pay it.
//!
//! Once an hour the relay waits a minute for the roots of the hour that
//! ended, sorts them into a tree and says one word. The ticket for its lane
//! is bought with the validator's account like any other. Once an hour it
//! also claims what its meters owe; the keys are on disk before it carries a
//! byte on them.

use crate::bud::lane::{Message, Owner};
use crate::bud::ticket::{Purpose, Ticket};
use crate::chain::chain_actor::ChainHandle;
use bud_lane::carry::{CarryError, Ledger, MAILBOX_TIMES};
use bud_lane::deck::Deck;
use bud_lane::net::{collect, season, NetError, Network, Speaker};
use bud_lane::owners::Owners;
use bud_lane::shared::{Desk, Place, GATHER_SECS};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

fn read<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>, String> {
    let at = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map(Some).map_err(|e| at(&e)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(at(&e)),
    }
}

fn write<T: Serialize>(path: &Path, kept: &T) -> Result<(), String> {
    let bytes = Zeroizing::new(serde_json::to_vec(kept).map_err(|e| e.to_string())?);
    crate::crypto::key_file::write_atomic_owner_only(path, &bytes)
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// This node's own chain as the network a lane speaks to.
struct Here<'a> {
    chain: &'a ChainHandle,
    runtime: tokio::runtime::Handle,
}

impl Network for Here<'_> {
    fn ask(&mut self, method: &'static str, params: Value) -> Result<Value, NetError> {
        self.runtime
            .block_on(self.chain.lane_rpc(method, params))
            .map_err(NetError::Refused)
    }
}

#[derive(Serialize, Deserialize)]
struct Kept {
    owners: Owners,
    deck: Deck,
    speaker: Speaker,
    desk: Desk,
}

/// The shared lane of a relay.
pub struct SharedLane {
    path: PathBuf,
    kept: Kept,
    /// The running hour, and when this node first saw it.
    seen: Option<(u32, Instant)>,
    /// Purchases that are in no block yet, with the height they were sent.
    sent: BTreeMap<[u8; 32], u64>,
    /// Whether the file is behind: a relay looks at every block, and most
    /// blocks change nothing it keeps.
    changed: bool,
}

/// Blocks a purchase is given to stand in one.
const PURCHASE_BLOCKS: u64 = 200;

/// A purchase the relay wants to make: season, class, points.
pub type Purchase = (u16, u8, Vec<u8>);

impl SharedLane {
    /// Reads the lane kept at `path`, or starts one.
    ///
    /// # Errors
    ///
    /// The file is there and cannot be read.
    pub fn open(path: &Path, chain_id: u64) -> Result<Self, String> {
        let kept = read(path)?.unwrap_or_else(|| Kept {
            owners: Owners::new(chain_id, crate::wallet::generate_entropy(), 0),
            deck: Deck::default(),
            speaker: Speaker::default(),
            desk: Desk::new(crate::wallet::generate_entropy()),
        });
        Ok(Self {
            path: path.to_path_buf(),
            kept,
            seen: None,
            sent: BTreeMap::new(),
            changed: false,
        })
    }

    fn save(&mut self) -> Result<(), String> {
        write(&self.path, &self.kept)?;
        self.changed = false;
        Ok(())
    }

    /// Takes a device's root of the hour that just ended.
    ///
    /// # Errors
    ///
    /// The hour is another one or has been said, or this relay has no lane.
    pub fn give(&mut self, hour: u32, root: [u8; 32], now: u32) -> Result<(), String> {
        if self.kept.speaker.lane().is_none() && self.kept.deck.left(Ticket::Lane) == 0 {
            return Err("this relay has no lane yet".into());
        }
        self.changed = true;
        self.kept
            .desk
            .give(hour, root, now)
            .map_err(|e| e.to_string())
    }

    /// The place of a device that gave `root`.
    #[must_use]
    pub fn place(&self, hour: u32, root: &[u8; 32]) -> Option<Place> {
        self.kept.desk.place(hour, root)
    }

    /// The purchase went out under this id.
    pub fn bought(&mut self, id: [u8; 32], height: u64) {
        self.kept.deck.bought(id);
        self.sent.insert(id, height);
        if let Err(e) = self.save() {
            tracing::error!("the shared lane: {e}");
        }
    }

    /// The purchase did not go out.
    pub fn not_bought(&mut self) {
        self.changed = true;
        self.kept.deck.not_bought();
    }

    /// Does what is due at this block: takes tickets in, says the hour that
    /// waits, and returns the purchase the lane needs. It waits for the
    /// answers of `net`, so it runs beside the node's loop; `now` is when it
    /// looks.
    ///
    /// # Errors
    ///
    /// What the chain refused; it is tried again at the next block.
    pub fn step(
        &mut self,
        net: &mut impl Network,
        at: (u32, u64, u64),
        now: Instant,
    ) -> Result<Option<Purchase>, String> {
        let wants = self.look(net, at, now);
        // What was said is written down even when the network then failed.
        if self.changed {
            self.save()?;
        }
        wants
    }

    fn look(
        &mut self,
        net: &mut impl Network,
        (hour, height, epoch): (u32, u64, u64),
        now: Instant,
    ) -> Result<Option<Purchase>, String> {
        let text = |e: NetError| e.to_string();
        let first = self.seen.filter(|(h, _)| *h == hour);
        let since = first.map_or(now, |(_, at)| at);
        self.seen = Some((hour, since));

        let Kept {
            owners,
            deck,
            speaker,
            desk,
        } = &mut self.kept;
        let waits = deck.waiting().count();
        let got = collect(net, owners, deck, epoch);
        self.changed |= deck.waiting().count() != waits;
        let (_, unknown) = got.map_err(text)?;
        for id in unknown {
            let at = *self.sent.entry(id).or_insert(height);
            if height > at.saturating_add(PURCHASE_BLOCKS) {
                deck.refunded(&id);
                self.changed = true;
                self.sent.remove(&id);
            }
        }
        if now.saturating_duration_since(since) >= Duration::from_secs(GATHER_SECS) {
            let due: Vec<u32> = desk.unsaid().filter(|h| *h < hour).collect();
            let root = due.first().and_then(|due| Some((*due, desk.gather(*due)?)));
            if let Some((due, root)) = root {
                self.changed = true;
                let stood = speaker.say(net, (owners, deck), (due, root), epoch);
                if let Some(stood) = stood.map_err(text)? {
                    desk.said(due, (stood.word, stood.mark), stood.height);
                    // The next hours go under the name of the lane that
                    // speaks now; this one's tree is made already.
                    if let Some(lane) = speaker.lane() {
                        desk.move_to(owners.chain(lane).map_err(|e| e.to_string())?.name);
                    }
                }
            }
        }
        let mut wants = None;
        if speaker.wants_ticket(deck, hour) {
            if let Some((now, true)) = season(net).map_err(text)? {
                self.changed = true;
                let points = deck
                    .ask(owners, Ticket::Lane, now, 1)
                    .map_err(|e| e.to_string())?;
                wants = Some((now, Ticket::Lane.class(), points));
            }
        }
        Ok(wants)
    }
}

/// The meters a relay carries for.
pub struct CarryBook {
    path: PathBuf,
    ledger: Ledger,
    relay: [u8; 32],
    /// The height each meter was first seen bound at: it is good once that
    /// block is final.
    bound: BTreeMap<u64, u64>,
    /// Whether the file is behind.
    changed: bool,
    /// The hour of the last look.
    hour: Option<u32>,
}

impl CarryBook {
    /// Reads the meters kept at `path`, or starts with none.
    ///
    /// # Errors
    ///
    /// The file is there and cannot be read.
    pub fn open(path: &Path, relay: [u8; 32]) -> Result<Self, String> {
        Ok(Self {
            path: path.to_path_buf(),
            ledger: read(path)?.unwrap_or_else(|| Ledger::new(relay)),
            relay,
            bound: BTreeMap::new(),
            changed: false,
            hour: None,
        })
    }

    fn save(&mut self) -> Result<(), String> {
        write(&self.path, &self.ledger)?;
        self.changed = false;
        Ok(())
    }

    /// Takes in what the chain holds of a meter at `height`.
    ///
    /// # Errors
    ///
    /// The owner is no meter or pays another relay.
    pub fn open_meter(
        &mut self,
        number: u64,
        owner: &Owner,
        (height, final_height): (u64, u64),
    ) -> Result<bool, String> {
        if owner.ticket.purpose() != Purpose::Meter {
            return Err("the owner is no meter".into());
        }
        let bound = if owner.relay == Some(self.relay) {
            *self.bound.entry(number).or_insert(height) <= final_height
        } else {
            false
        };
        self.ledger
            .open(number, owner, bound)
            .map_err(|e| e.to_string())?;
        self.save()?;
        Ok(bound)
    }

    /// Takes the key of a step; the bytes paid so far.
    ///
    /// # Errors
    ///
    /// The key is not the meter's, or cannot be written down.
    pub fn pay(&mut self, number: u64, at: u16, key: &[u8; 32]) -> Result<u64, String> {
        let paid = match self.ledger.pay(number, at, key) {
            Ok(paid) => paid,
            // The same key again: a device that lost the answer.
            Err(CarryError::Key(_)) => {
                let (_, paid) = self.ledger.account(number).ok_or("no such meter")?;
                return Ok(paid);
            }
            Err(e) => return Err(e.to_string()),
        };
        self.save()?;
        Ok(paid)
    }

    /// Counts bytes before they are carried.
    ///
    /// # Errors
    ///
    /// The key of the next step is due.
    pub fn carry(&mut self, number: u64, bytes: u64) -> Result<(), String> {
        self.changed = true;
        self.ledger.carry(number, bytes).map_err(|e| e.to_string())
    }

    /// Counts an envelope that goes to the mailbox: five copies for thirty
    /// days cost what twenty-six carriages do.
    ///
    /// # Errors
    ///
    /// As [`Self::carry`].
    pub fn carry_mail(&mut self, number: u64, bytes: u64) -> Result<(), String> {
        self.carry(number, bytes.saturating_mul(MAILBOX_TIMES))
    }

    /// Bytes a meter has carried and paid.
    #[must_use]
    pub fn account(&self, number: u64) -> Option<(u64, u64)> {
        self.ledger.account(number)
    }

    /// The meters it carries for.
    #[must_use]
    pub fn meters(&self) -> Vec<u64> {
        self.ledger.meters().collect()
    }

    /// The claims due at `hour`, after what the chain has settled. A meter
    /// the chain forgot is forgotten.
    pub fn claims(&mut self, hour: u32, settled: &[(u64, u16)]) -> Vec<Message> {
        for (number, at) in settled {
            self.ledger.settled(*number, *at);
        }
        self.ledger.sweep(hour);
        let claims = self.ledger.claims(hour);
        // What the chain settled it says again after a restart.
        let new_hour = self.hour.replace(hour) != Some(hour);
        if self.changed || new_hour || !claims.is_empty() {
            if let Err(e) = self.save() {
                tracing::error!("the relay's meters: {e}");
            }
        }
        claims
    }
}

/// One look at the chain for the relay's work.
struct Look {
    hour: u32,
    height: u64,
    epoch: u64,
    settled: Vec<(u64, u16)>,
}

/// The relay's work at one block: the claims of its meters and the hour of
/// its lane. Returns the purchase the lane needs.
pub async fn relay_duty(
    chain: &ChainHandle,
    people: &std::sync::Arc<super::relayed_io::PeopleDesk>,
) -> Option<Purchase> {
    let meters = people.carry(|book| Ok(book.meters())).ok()?;
    let look = chain
        .chain_read(move |chain| {
            let lanes = &chain.state.lanes;
            chain
                .state
                .bud
                .params()
                .data_lanes_at(chain.state.epoch_index)
                .then(|| Look {
                    hour: lanes.hours.hour(),
                    height: chain.chain.len().saturating_sub(1) as u64,
                    epoch: chain.state.epoch_index,
                    settled: meters
                        .into_iter()
                        .filter_map(|n| Some((n, lanes.seat(n)?.owner.authority.at)))
                        .collect(),
                })
        })
        .await??;
    let claims = people
        .carry(|book| Ok(book.claims(look.hour, &look.settled)))
        .unwrap_or_default();
    if !claims.is_empty() {
        let list: Vec<String> = claims.iter().map(|m| hex::encode(m.encode())).collect();
        for batch in list.chunks(crate::bud::lane::pool::BATCH) {
            let params = serde_json::json!({ "messages": batch });
            if let Err(e) = chain.lane_rpc("bud_laneSubmit", params).await {
                tracing::warn!("the relay's claims: {e}");
            }
        }
    }
    let (chain, people) = (chain.clone(), people.clone());
    let runtime = tokio::runtime::Handle::current();
    let done = tokio::task::spawn_blocking(move || {
        let mut lane = runtime.block_on(people.lane());
        let at = (look.hour, look.height, look.epoch);
        let mut net = Here {
            chain: &chain,
            runtime: runtime.clone(),
        };
        lane.as_mut()
            .map_or(Ok(None), |l| l.step(&mut net, at, Instant::now()))
    });
    match done.await {
        Ok(Ok(wants)) => wants,
        Ok(Err(e)) => {
            tracing::debug!("the shared lane waits: {e}");
            None
        }
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_relay_keeps_its_lane_and_its_meters_across_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.lane");
        let mut lane = SharedLane::open(&path, 7).unwrap();
        assert!(lane.give(3, [1; 32], 4).is_err(), "no lane, no promise");
        lane.save().unwrap();
        let root = lane.kept.owners.clone();
        let again = SharedLane::open(&path, 7).unwrap();
        let (mut one, mut two) = (root, again.kept.owners);
        let n = one.draw(Ticket::Lane);
        assert_eq!(n, two.draw(Ticket::Lane));
        std::fs::write(&path, "{").unwrap();
        assert!(SharedLane::open(&path, 7).is_err());
        let book = dir.path().join("node.carry");
        let mut meters = CarryBook::open(&book, [6; 32]).unwrap();
        assert!(meters.carry(1, 5).is_err());
        meters.save().unwrap();
        assert!(CarryBook::open(&book, [6; 32]).unwrap().meters().is_empty());
        meters.claims(5, &[]);
        let stamp = || std::fs::metadata(&book).unwrap().modified().unwrap();
        let first = stamp();
        std::thread::sleep(Duration::from_millis(20));
        meters.claims(5, &[]);
        assert_eq!(
            stamp(),
            first,
            "a block that changes nothing writes nothing"
        );
    }
}
