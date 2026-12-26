//! A shared lane: one word of a relay seals the hour of up to 65 536
//! devices.
//!
//! The device hands over 32 blinded bytes and gets back a way and a mark. It
//! checks both, and that the word stands in a final block, so it trusts the
//! relay with nothing: a relay that leaves it out costs it ten minutes.

use crate::owners::holds;
use crate::Hash;
use bud_core::lane::{node, Message, Proof, Tree};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The devices one word takes.
pub const MAX_DEVICES: usize = 65_536;
/// Seconds a relay waits for roots once an hour is over.
pub const GATHER_SECS: u64 = 60;
/// Seconds a device gives a relay before it turns to another way.
const PATIENCE_SECS: u64 = 600;
/// The hours a relay keeps to answer late askers.
///
/// Convenience: the hours a shared lane keeps its lists; its tests read it.
pub(crate) const KEPT_HOURS: u32 = 24;

/// Where a device stands in a shared lane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Place {
    /// The name of the lane's chain.
    pub lane: Hash,
    /// The way from the device's root to what the word was said over.
    pub way: Proof,
    /// The word.
    pub word: Message,
    /// Its mark.
    pub mark: Hash,
    /// The block the relay says it stands in. A receipt shows whether it
    /// does.
    pub height: u64,
}

impl Place {
    /// Whether the word holds `root`.
    #[must_use]
    pub fn holds(&self, root: &Hash) -> bool {
        self.way
            .root(&self.lane, root)
            .is_ok_and(|all| holds(&self.word, &all, &self.mark))
    }
}

/// Why a relay takes no root.
///
/// Convenience: the refusal of `Desk`, which `src/network/shared_lane.rs`
/// runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DeskError {
    /// The lane is full or the hour has been said.
    #[error("this lane takes no more roots for the hour")]
    Closed,
    /// An hour that is not the last one.
    #[error("roots are taken for the hour that just ended")]
    Hour,
}

/// The roots of one hour, sorted by value so their order tells nothing.
#[derive(Clone, Serialize, Deserialize)]
struct Tray {
    /// The lane that spoke for it.
    lane: Hash,
    roots: BTreeSet<Hash>,
    /// Rows of the tree, the roots first; empty until the tray is closed.
    rows: Vec<Vec<Hash>>,
    said: Option<(Message, Hash, u64)>,
}

/// What a relay keeps of its shared lane.
#[derive(Clone, Serialize, Deserialize)]
pub struct Desk {
    lane: Hash,
    trays: BTreeMap<u32, Tray>,
}

impl Desk {
    /// The desk of the lane with this name.
    #[must_use]
    pub const fn new(lane: Hash) -> Self {
        Self {
            lane,
            trays: BTreeMap::new(),
        }
    }

    /// The name of its lane.
    #[must_use]
    pub const fn lane(&self) -> &Hash {
        &self.lane
    }

    /// The relay speaks on another lane from now on. What was said on the
    /// one before is still answered.
    pub const fn move_to(&mut self, lane: Hash) {
        self.lane = lane;
    }

    /// The hours that have roots and no word yet, the oldest first.
    pub fn unsaid(&self) -> impl Iterator<Item = u32> + '_ {
        self.trays
            .iter()
            .filter(|(_, tray)| tray.said.is_none())
            .map(|(hour, _)| *hour)
    }

    /// Takes a device's root of `hour`; `now` is the running hour. Giving it
    /// twice is giving it once.
    ///
    /// # Errors
    ///
    /// [`DeskError`].
    pub fn give(&mut self, hour: u32, root: Hash, now: u32) -> Result<(), DeskError> {
        if hour.checked_add(1) != Some(now) {
            return Err(DeskError::Hour);
        }
        let tray = self.trays.entry(hour).or_insert_with(|| Tray {
            lane: self.lane,
            roots: BTreeSet::new(),
            rows: Vec::new(),
            said: None,
        });
        if tray.roots.contains(&root) {
            return Ok(());
        }
        if !tray.rows.is_empty() || tray.roots.len() >= MAX_DEVICES {
            return Err(DeskError::Closed);
        }
        tray.roots.insert(root);
        Ok(())
    }

    /// Closes the roots of `hour` and returns what the lane's word is said
    /// over. The list is filled to a power of two with random roots, so a
    /// way does not tell how many devices use the relay. `None` when nobody
    /// gave one. Asking again gives the same.
    pub fn gather(&mut self, hour: u32) -> Option<Hash> {
        let from = hour.saturating_sub(KEPT_HOURS);
        self.trays.retain(|h, _| *h >= from);
        let tray = self.trays.get_mut(&hour)?;
        if tray.rows.is_empty() {
            let size = tray.roots.len().next_power_of_two();
            while tray.roots.len() < size {
                tray.roots.insert(rand::random());
            }
            let mut row: Vec<Hash> = tray.roots.iter().copied().collect();
            while row.len() > 1 {
                let up = row
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|[l, r]| node(l, r))
                    .collect();
                tray.rows.push(core::mem::replace(&mut row, up));
            }
            tray.rows.push(row);
        }
        let leaves: Vec<Hash> = tray.roots.iter().copied().collect();
        tray.lane = self.lane;
        Some(Tree::of(&leaves).root(&self.lane))
    }

    /// Keeps the word said over `hour`, its mark and the block it stands in.
    pub fn said(&mut self, hour: u32, (word, mark): (Message, Hash), height: u64) {
        if let Some(tray) = self.trays.get_mut(&hour) {
            tray.said = Some((word, mark, height));
        }
    }

    /// The place of a device that gave `root`; `None` before the word.
    #[must_use]
    pub fn place(&self, hour: u32, root: &Hash) -> Option<Place> {
        let tray = self.trays.get(&hour)?;
        let (word, mark, height) = tray.said?;
        let row = tray.rows.first()?;
        let at = row.binary_search(root).ok()?;
        let hashes = tray
            .rows
            .iter()
            .take(tray.rows.len().saturating_sub(1))
            .enumerate()
            .map(|(depth, row)| row.get((at >> depth) ^ 1).copied())
            .collect::<Option<Vec<_>>>()?;
        Some(Place {
            lane: tray.lane,
            way: Proof {
                place: at as u64,
                leaves: row.len() as u64,
                hashes,
            },
            word,
            mark,
            height,
        })
    }
}

/// How a device gets the word over one hour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Turn {
    /// Give the root to this relay of the device's list and ask it for the
    /// place.
    Relay(usize),
    /// Say it on the device's own lane.
    OwnLane,
}

/// A device's way to the word over one hour: a relay, another one after ten
/// minutes, and then its own lane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Asking {
    /// The hour.
    pub hour: u32,
    /// Its root.
    pub root: Hash,
    turn: Turn,
    since: u64,
}

impl Asking {
    /// Starts with the first relay, or on the own lane without one.
    #[must_use]
    pub const fn new(hour: u32, root: Hash, relays: usize, now: u64) -> Self {
        let turn = if relays == 0 {
            Turn::OwnLane
        } else {
            Turn::Relay(0)
        };
        Self {
            hour,
            root,
            turn,
            since: now,
        }
    }

    /// Whose turn it is at `now`. Two relays are tried, never a third: an
    /// hour's seal should not wait for a list.
    pub fn turn(&mut self, relays: usize, now: u64) -> Turn {
        if let Turn::Relay(at) = self.turn {
            if now.saturating_sub(self.since) >= PATIENCE_SECS {
                self.pass(at, relays, now);
            }
        }
        self.turn
    }

    /// The relay answered with something that does not hold.
    pub fn caught(&mut self, relays: usize, now: u64) {
        if let Turn::Relay(at) = self.turn {
            self.pass(at, relays, now);
        }
    }

    fn pass(&mut self, at: usize, relays: usize, now: u64) {
        self.turn = if at == 0 && relays > 1 {
            Turn::Relay(1)
        } else {
            Turn::OwnLane
        };
        self.since = now;
    }

    /// Takes a relay's answer. `stands` says whether a word of this owner
    /// and digest stands in a block the device knows to be final.
    #[must_use]
    pub fn check(&self, place: &Place, stands: impl Fn(&Message) -> Option<bool>) -> Checked {
        if !place.holds(&self.root) {
            return Checked::False;
        }
        match stands(&place.word) {
            Some(true) => Checked::Sealed,
            Some(false) => Checked::False,
            None => Checked::NotYet,
        }
    }
}

/// What a relay's answer is worth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checked {
    /// The hour is sealed.
    Sealed,
    /// The way holds; the word is not final yet.
    NotYet,
    /// It does not hold: the relay left the root out or lied.
    False,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::owners::{Owners, Seen};
    use bud_core::ticket::{Signed, Ticket};

    struct Relay {
        owners: Owners,
        n: u64,
        desk: Desk,
        word: Option<Message>,
    }

    impl Relay {
        fn new(seed: u8) -> Self {
            let mut owners = Owners::new(9, [seed; 32], 0);
            let n = owners.draw(Ticket::Lane);
            let signed = Signed {
                members: 31,
                signature: [0; 48],
            };
            owners.open(n, (0, &signed), b"").unwrap();
            let seen = Seen {
                number: 1,
                at: 0,
                word: None,
                height: 1,
                final_height: 1,
            };
            owners.see(n, &seen).unwrap();
            let desk = Desk::new(owners.chain(n).unwrap().name);
            Self {
                owners,
                n,
                desk,
                word: None,
            }
        }

        fn say(&mut self, hour: u32) {
            let all = self.desk.gather(hour).unwrap();
            let word = self.owners.word(self.n, &all).unwrap();
            let mark = self.owners.mark(self.n, 1, &all).unwrap();
            self.desk.said(hour, (word, mark), 9);
            self.word = Some(word);
        }

        fn stands(&self, word: &Message) -> Option<bool> {
            self.word.map(|w| w == *word)
        }
    }

    fn root(i: u32) -> Hash {
        bud_core::hash::hash_fields_bytes(&[&i.to_le_bytes()])
    }

    #[test]
    fn one_word_seals_a_thousand_devices() {
        let mut relay = Relay::new(1);
        for i in 0..1_000 {
            relay.desk.give(7, root(i), 8).unwrap();
            relay.desk.give(7, root(i), 8).unwrap();
        }
        assert_eq!(relay.desk.give(6, root(0), 8), Err(DeskError::Hour));
        assert!(relay.desk.place(7, &root(3)).is_none());
        relay.say(7);
        for i in 0..1_000 {
            let place = relay.desk.place(7, &root(i)).unwrap();
            assert_eq!(place.way.hashes.len(), 10);
            let asking = Asking::new(7, root(i), 1, 0);
            assert_eq!(asking.check(&place, |w| relay.stands(w)), Checked::Sealed);
            assert_eq!(asking.check(&place, |_| None), Checked::NotYet);
        }
        // A thousand and twenty-four stand there: the rest are nobody.
        assert_eq!(relay.desk.place(7, &root(0)).unwrap().way.leaves, 1_024);
        assert_eq!(relay.desk.give(7, root(5_000), 8), Err(DeskError::Closed));
    }

    #[test]
    fn a_device_catches_a_relay_that_left_its_root_out() {
        let mut relay = Relay::new(1);
        relay.desk.give(7, root(1), 8).unwrap();
        relay.desk.give(7, root(2), 8).unwrap();
        relay.say(7);
        assert!(relay.desk.place(7, &root(3)).is_none());
        // It shows another device's place, or a word it never said.
        let other = relay.desk.place(7, &root(1)).unwrap();
        let mut asking = Asking::new(7, root(3), 2, 100);
        assert_eq!(asking.check(&other, |_| Some(true)), Checked::False);
        asking.caught(2, 130);
        assert_eq!(asking.turn(2, 130), Turn::Relay(1));
        let mine = Asking::new(7, root(1), 2, 100);
        assert_eq!(mine.check(&other, |_| Some(false)), Checked::False);
    }

    #[test]
    fn a_device_falls_back_to_its_own_lane() {
        let mut asking = Asking::new(7, root(1), 2, 0);
        assert_eq!(asking.turn(2, PATIENCE_SECS - 1), Turn::Relay(0));
        assert_eq!(asking.turn(2, PATIENCE_SECS), Turn::Relay(1));
        assert_eq!(asking.turn(2, 2 * PATIENCE_SECS - 1), Turn::Relay(1));
        assert_eq!(asking.turn(2, 2 * PATIENCE_SECS), Turn::OwnLane);
        assert_eq!(Asking::new(7, root(1), 0, 0).turn(0, 0), Turn::OwnLane);
        let mut alone = Asking::new(7, root(1), 1, 0);
        assert_eq!(alone.turn(1, PATIENCE_SECS), Turn::OwnLane);
    }
}
