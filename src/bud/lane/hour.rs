//! The network's hour: every block of an hour under one root, every hour
//! under one more.
//!
//! The first block of an hour closes the one before it: the hash of each of
//! its blocks and the root of that block's messages go into one tree, and
//! the tree's root becomes the hour's leaf. The leaves are kept for good, 32
//! bytes an hour, so a receipt of any age is carried to the newest root.
//!
//! The hour follows from the height. No clock is read.

use super::{block_leaf, hour_name, hours_name, Hash, Proof, Tree};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Milliseconds of an hour.
const HOUR_MS: u128 = 3_600_000;

/// The hour the block at `height` stands in, on a chain with this slot.
#[must_use]
pub fn hour_of(height: u64, slot_ms: u64) -> u32 {
    let hour = u128::from(height) * u128::from(slot_ms) / HOUR_MS;
    u32::try_from(hour).unwrap_or(u32::MAX)
}

/// The first height of `hour`.
#[must_use]
pub fn first_height(hour: u32, slot_ms: u64) -> u64 {
    let at = (u128::from(hour) * HOUR_MS).div_ceil(u128::from(slot_ms.max(1)));
    u64::try_from(at).unwrap_or(u64::MAX)
}

/// The hours as of a block.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "Kept", into = "Kept")]
pub struct HourBook {
    /// The running hour.
    hour: u32,
    /// Its blocks so far, but for the last one.
    blocks: Tree,
    /// The last block and the root of its messages: its hash is known to
    /// the block after it.
    last: Option<(u64, Hash)>,
    /// The root of every closed hour; hour `n` is leaf `n`.
    closed: Arc<Vec<Hash>>,
    /// The tree of `closed`; rebuilt from it.
    hours: Tree,
}

#[derive(Serialize, Deserialize)]
struct Kept {
    hour: u32,
    blocks: Tree,
    last: Option<(u64, Hash)>,
    closed: Vec<Hash>,
}

impl From<Kept> for HourBook {
    fn from(k: Kept) -> Self {
        Self {
            hour: k.hour,
            blocks: k.blocks,
            last: k.last,
            hours: Tree::of(&k.closed),
            closed: Arc::new(k.closed),
        }
    }
}

impl From<HourBook> for Kept {
    fn from(b: HourBook) -> Self {
        Self {
            hour: b.hour,
            blocks: b.blocks,
            last: b.last,
            closed: b.closed.to_vec(),
        }
    }
}

impl HourBook {
    /// The running hour.
    #[must_use]
    pub const fn hour(&self) -> u32 {
        self.hour
    }

    /// The root of every closed hour, in order.
    #[must_use]
    pub fn closed(&self) -> &[Hash] {
        &self.closed
    }

    /// The root of all of them: what a header carries.
    #[must_use]
    pub fn root(&self, chain_id: u64) -> Hash {
        self.hours.root(&hours_name(chain_id))
    }

    /// The digest of what the root does not cover: the running hour.
    #[must_use]
    pub fn running(&self, chain_id: u64) -> Hash {
        let (height, root) = self.last.unwrap_or_default();
        crate::core::hash::hash_fields_bytes(&[
            b"BDLM_LANE_RUNNING_HOUR_V1",
            &self.hour.to_le_bytes(),
            &self.blocks.root(&hour_name(chain_id, self.hour)),
            &[u8::from(self.last.is_some())],
            &height.to_le_bytes(),
            &root,
        ])
    }

    /// The block at `height` in `hour`, after the block named `parent`.
    /// Returns whether an hour closed. [`Self::seal`] gives the root of the
    /// block's messages once they are known.
    pub fn enter(&mut self, chain_id: u64, (height, hour): (u64, u32), parent: &Hash) -> bool {
        if let Some((before, root)) = self.last.replace((height, [0; 32])) {
            self.blocks.push(block_leaf(before, parent, &root));
        }
        let closes = hour > self.hour;
        while self.hour < hour {
            // An hour without a block has the root of an empty list.
            let root = self.blocks.root(&hour_name(chain_id, self.hour));
            Arc::make_mut(&mut self.closed).push(root);
            self.hours.push(root);
            self.blocks = Tree::default();
            self.hour += 1;
        }
        closes
    }

    /// The root of the messages of the block entered last.
    pub const fn seal(&mut self, lane_root: Hash) {
        if let Some((_, root)) = &mut self.last {
            *root = lane_root;
        }
    }

    /// The way from hour `hour` to [`Self::root`]: a receipt that shows it
    /// is checked against this block or any later one that shows its own.
    #[must_use]
    pub fn proof(&self, hour: u32) -> Option<Proof> {
        Proof::of(&self.closed, u64::from(hour))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(n: u64) -> Hash {
        crate::core::hash::hash_fields_bytes(&[b"block", &n.to_le_bytes()])
    }

    fn walk(chain: u64, slot_ms: u64, blocks: u64) -> HourBook {
        let mut book = HourBook::default();
        for n in 1..=blocks {
            book.enter(chain, (n, hour_of(n, slot_ms)), &name(n - 1));
            book.seal(name(n ^ 7));
        }
        book
    }

    #[test]
    fn every_validator_closes_the_same_hour() {
        let (a, b) = (walk(3, 3_000, 2_500), walk(3, 3_000, 2_500));
        assert_eq!(a, b);
        assert_eq!((a.hour(), a.closed().len()), (2, 2));
        // The first block of an hour closes the one before it.
        assert_eq!(walk(3, 3_000, 1_199).closed().len(), 0);
        assert_eq!(walk(3, 3_000, 1_200).closed().len(), 1);
        assert_eq!(first_height(1, 3_000), 1_200);
        // A closed hour lists its own blocks: 1 to 1199 in hour 0.
        let leaves: Vec<Hash> = (1..1_200)
            .map(|n| block_leaf(n, &name(n), &name(n ^ 7)))
            .collect();
        assert_eq!(a.closed()[0], Tree::of(&leaves).root(&hour_name(3, 0)));
        // Another network has other hours.
        assert_ne!(a.root(3), walk(4, 3_000, 2_500).root(4));
        // A copy from a snapshot goes on as the original does.
        let copy: HourBook = bincode::deserialize(&bincode::serialize(&a).unwrap()).unwrap();
        assert_eq!((copy.root(3), copy.running(3)), (a.root(3), a.running(3)));
    }

    #[test]
    fn an_empty_hour_has_a_root() {
        // Lanes opened in the fourth hour, and the chain stood in the sixth.
        let mut book = HourBook::default();
        assert!(book.enter(9, (4_000, 3), &name(1)));
        assert!(!book.enter(9, (4_001, 3), &name(3)));
        assert!(book.enter(9, (6_100, 5), &name(5)));
        assert_eq!(book.closed().len(), 5);
        let empty = |hour| Tree::default().root(&hour_name(9, hour));
        for hour in [0, 1, 2, 4] {
            assert_eq!(book.closed()[hour as usize], empty(hour));
            let proof = book.proof(hour).unwrap();
            assert_eq!(
                proof.root(&hours_name(9), &empty(hour)).unwrap(),
                book.root(9)
            );
        }
        assert_ne!(book.closed()[3], empty(3));
        assert!(book.proof(5).is_none(), "the running hour has no leaf");
    }
}
