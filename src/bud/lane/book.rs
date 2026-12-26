//! Every owner that stands, by number.

use super::hour::HourBook;
use super::{
    chain_name, owner_id, Act, Hash, LaneError, LaneSection, Message, Owner, Place, Refusal, LIFE,
};
use crate::bud::ticket::{Purpose, Ticket};
use crate::core::hash::hash_fields_bytes;
use crate::core::radix::{Radix, RadixRow};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

/// One owner and the name its ticket was written to: what the storage
/// registry knows it by, in place of an address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seat {
    /// Its name.
    pub id: Hash,
    /// The owner.
    pub owner: Owner,
}

impl Seat {
    /// The hour it is forgotten at. A volume's owner outlives the volume:
    /// the ticket opened it up to 90 days before the volume was recorded.
    #[must_use]
    pub fn ends(&self) -> u32 {
        let o = &self.owner;
        let lives = match o.ticket.purpose() {
            Purpose::Volume if o.record.is_some() => u32::from(o.periods).saturating_add(1),
            _ => 1,
        };
        o.opened.saturating_add(LIFE.saturating_mul(lives))
    }
}

impl RadixRow for Seat {
    fn row(&self) -> Vec<u8> {
        let o = &self.owner;
        let mut out = self.id.to_vec();
        out.extend_from_slice(&o.authority.name);
        out.extend_from_slice(&o.authority.at.to_le_bytes());
        out.extend_from_slice(&o.authority.key);
        let (digest, height) = o.authority.word.unwrap_or_default();
        out.push(u8::from(o.authority.word.is_some()));
        out.extend_from_slice(&digest);
        out.extend_from_slice(&height.to_le_bytes());
        out.push(o.ticket.class());
        out.extend_from_slice(&o.opened.to_le_bytes());
        out.extend_from_slice(&o.hour.to_le_bytes());
        out.push(o.words);
        out.extend_from_slice(&o.periods.to_le_bytes());
        out.push(u8::from(o.closed));
        let record = o
            .record
            .map(|r| super::Act::Register(r).encode())
            .unwrap_or_default();
        out.push(u8::from(o.record.is_some()));
        out.extend_from_slice(&record);
        for hash in [o.moved, o.relay] {
            out.push(u8::from(hash.is_some()));
            out.extend_from_slice(&hash.unwrap_or_default());
        }
        out
    }
}

/// An owner's number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Number(u64);

impl RadixRow for Number {
    fn row(&self) -> Vec<u8> {
        self.0.to_le_bytes().to_vec()
    }
}

/// The owners and the hours as of a block. Not under the state root: a
/// header names its root beside it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "Kept", into = "Kept")]
pub struct LaneBook {
    /// The number the next owner gets.
    next: u64,
    seats: Radix<u64, Seat>,
    /// The number of every name; not state, rebuilt.
    numbers: Radix<Hash, Number>,
    /// The hours.
    pub hours: HourBook,
    /// Words this node replayed without seeing them: the owners' newest keys
    /// are unknown until a block brings them.
    stale: bool,
    /// Owners by an hour they may end at; not state, rebuilt.
    due: Due,
}

/// A number may stand at an hour its owner outlives, or twice: the sweep
/// asks the owner.
#[derive(Debug, Clone, Default)]
struct Due(BTreeMap<u32, Arc<Vec<u64>>>);

impl Due {
    fn add(&mut self, hour: u32, number: u64) {
        Arc::make_mut(self.0.entry(hour).or_default()).push(number);
    }
}

impl PartialEq for Due {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for Due {}

#[derive(Serialize, Deserialize)]
struct Kept {
    next: u64,
    seats: Radix<u64, Seat>,
    hours: HourBook,
}

impl From<Kept> for LaneBook {
    fn from(k: Kept) -> Self {
        let (mut due, mut numbers) = (Due::default(), Radix::default());
        for (number, seat) in k.seats.iter() {
            due.add(seat.ends(), *number);
            numbers.insert(seat.id, Number(*number));
        }
        Self {
            next: k.next,
            seats: k.seats,
            numbers,
            hours: k.hours,
            stale: false,
            due,
        }
    }
}

impl From<LaneBook> for Kept {
    fn from(b: LaneBook) -> Self {
        Self {
            next: b.next,
            seats: b.seats,
            hours: b.hours,
        }
    }
}

impl LaneBook {
    /// How many owners stand.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.seats.len()
    }

    /// Whether none does.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.seats.is_empty()
    }

    /// Whether the newest keys are unknown.
    #[must_use]
    pub const fn is_stale(&self) -> bool {
        self.stale
    }

    /// Words were replayed unseen.
    pub const fn set_stale(&mut self) {
        self.stale = true;
    }

    /// The number the next owner gets.
    #[must_use]
    pub const fn next(&self) -> u64 {
        self.next
    }

    /// An owner.
    #[must_use]
    pub fn seat(&self, number: u64) -> Option<&Seat> {
        self.seats.get(&number)
    }

    /// The number of the owner named `id`.
    #[must_use]
    pub fn number(&self, id: &Hash) -> Option<u64> {
        self.numbers.get(id).map(|n| n.0)
    }

    /// Every owner and its number.
    pub fn seats(&self) -> impl Iterator<Item = (u64, &Seat)> {
        self.seats.iter().map(|(n, s)| (*n, s))
    }

    /// Seats a new owner and returns its number.
    pub fn open(&mut self, id: Hash, owner: Owner) -> u64 {
        let number = self.next;
        self.next = self.next.saturating_add(1);
        self.numbers.insert(id, Number(number));
        self.put(number, Seat { id, owner });
        number
    }

    /// Writes an owner back.
    pub fn put(&mut self, number: u64, seat: Seat) {
        let ends = seat.ends();
        if self.seats.get(&number).map(Seat::ends) != Some(ends) {
            self.due.add(ends, number);
        }
        self.seats.insert(number, seat);
    }

    /// Forgets the owners that have ended by `hour`.
    pub fn sweep(&mut self, hour: u32) {
        while let Some(entry) = self.due.0.first_entry() {
            if *entry.key() > hour {
                break;
            }
            for number in entry.remove().iter().copied() {
                match self.seats.get(&number).map(Seat::ends) {
                    Some(ends) if ends > hour => {
                        self.due.add(ends, number);
                    }
                    Some(_) => {
                        if let Some(seat) = self.seats.remove(&number) {
                            self.numbers.remove(&seat.id);
                        }
                    }
                    None => {}
                }
            }
        }
    }

    /// The block at `place` is entered: its parent joins its hour, and an
    /// hour that is over closes. Runs before the block's messages, which are
    /// of the new hour.
    pub fn enter(&mut self, place: &Place) {
        let hour = place.hour();
        if self
            .hours
            .enter(place.chain_id, (place.height, hour), &place.parent)
        {
            self.sweep(hour);
        }
    }

    /// Takes a block's messages as they stand: whoever made the block final
    /// checked them. The owners after it are those of the block's header.
    ///
    /// # Errors
    ///
    /// [`LaneError`] for a section no final block has.
    pub fn replay(
        &mut self,
        section: &LaneSection,
        lane_root: Hash,
        place: &Place,
    ) -> Result<(), LaneError> {
        self.enter(place);
        for message in &section.body {
            self.settle(message, place)?;
        }
        for word in section.words.iter().flatten() {
            self.word(word, place.height)?;
        }
        if section.is_pruned() {
            self.stale = true;
        }
        self.hours.seal(lane_root);
        Ok(())
    }

    /// What a message of the body leaves of its owner, unchecked.
    ///
    /// # Errors
    ///
    /// [`LaneError`] for an owner or a class that is not there.
    pub fn settle(&mut self, message: &Message, place: &Place) -> Result<(), LaneError> {
        let get = |number: &u64| self.seat(*number).cloned().ok_or(LaneError::Unknown);
        let (number, seat) = match message {
            Message::Word { .. } => return Err(LaneError::Section("a word in the body")),
            Message::Open {
                class,
                nonce,
                anchor,
                digest,
                ..
            } => {
                let sold = Ticket::decode(*class).map_err(|_| LaneError::Ticket)?;
                let name = chain_name(place.chain_id, sold.purpose(), nonce);
                let owner = Owner::open(sold, name, *anchor, *digest, place.height, place.hour());
                self.open(owner_id(&name, anchor), owner);
                return Ok(());
            }
            Message::Act {
                owner,
                at,
                key,
                act,
            } => {
                let mut seat = get(owner)?;
                let o = &mut seat.owner;
                (o.authority.at, o.authority.key, o.authority.word) = (*at, *key, None);
                match act {
                    Act::Register(r) => o.record = Some(*r),
                    Act::Move(next) => o.moved = Some(*next),
                    Act::Delete => (o.record, o.closed) = (None, true),
                    Act::Bind(relay) => o.relay = Some(*relay),
                }
                (*owner, seat)
            }
            Message::Claim { owner, at, key } => {
                let mut seat = get(owner)?;
                (seat.owner.authority.at, seat.owner.authority.key) = (*at, *key);
                (*owner, seat)
            }
            Message::Renew { owner, .. } => {
                let mut seat = get(owner)?;
                seat.owner.periods = seat.owner.periods.saturating_add(1);
                (*owner, seat)
            }
        };
        self.put(number, seat);
        Ok(())
    }

    /// The root a header names: the owners, the next number, the running
    /// hour.
    #[must_use]
    pub fn root(&self, chain_id: u64) -> Hash {
        hash_fields_bytes(&[
            b"BDLM_LANE_STATE_V1",
            &self.next.to_le_bytes(),
            &self.seats.root(),
            &self.hours.running(chain_id),
        ])
    }

    /// Takes a word. An owner it refuses is left as it was.
    ///
    /// # Errors
    ///
    /// [`LaneError`] says why.
    pub fn word(&mut self, word: &Message, height: u64) -> Result<(), LaneError> {
        let (number, seat) = self.after_word(word, height)?;
        // A word moves no end.
        self.seats.insert(number, seat);
        Ok(())
    }

    /// The owner as it stands after `word`.
    ///
    /// # Errors
    ///
    /// [`LaneError`] says why it cannot be said now.
    pub fn after_word(&self, word: &Message, height: u64) -> Result<(u64, Seat), LaneError> {
        let Message::Word {
            owner,
            at,
            key,
            digest,
        } = word
        else {
            return Err(Refusal::Shape.into());
        };
        if self.stale {
            return Err(LaneError::Stale);
        }
        let mut seat = self.seat(*owner).ok_or(LaneError::Unknown)?.clone();
        seat.owner
            .word(*at, key, *digest, height, self.hours.hour())?;
        Ok((*owner, seat))
    }

    /// The words an owner has said in the running hour: who said least goes
    /// first.
    #[must_use]
    pub fn said(&self, number: u64) -> u8 {
        self.seat(number).map_or(0, |s| {
            if s.owner.hour == self.hours.hour() {
                s.owner.words
            } else {
                0
            }
        })
    }

    /// The owners of the newest pruned block, whose header names `root`,
    /// take the place of those replayed without their words.
    ///
    /// # Errors
    ///
    /// [`LaneError::Section`] for other owners than the header's.
    pub fn catch_up(&mut self, owners: &Self, chain_id: u64, root: &Hash) -> Result<(), LaneError> {
        let caught = Self {
            hours: self.hours.clone(),
            ..owners.clone()
        };
        if caught.root(chain_id) != *root {
            return Err(LaneError::Section("other owners than the header names"));
        }
        *self = caught;
        Ok(())
    }
}
