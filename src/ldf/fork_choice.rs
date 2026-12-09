//! Fork choice (8.8): in order, the highest LDF-final checkpoint, then more
//! locked blocks after it, then at equal height the lower signing-lane round
//! and then the lower lock rank, then the larger ladder counter, then the
//! smaller hash. A provisional block always loses to a locked block at the
//! same height.
//!
//! WIRING: part of the LDF library; the node does not run the two lanes yet
//! (`docs/pq/LDF_DESIGN.md` section 18), so these items are reached by the LDF
//! tests and the recovery source until that lands.

use std::cmp::Ordering;

/// What fork choice reads from a branch tip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BranchTip {
    /// Highest LDF-final checkpoint on the branch.
    pub final_checkpoint: u64,
    /// Locked blocks after it.
    pub locked_after_final: u64,
    /// Tip height.
    pub height: u64,
    /// Whether the tip is provisional.
    pub provisional: bool,
    /// Signing-lane round of the tip.
    pub round: u32,
    /// Lock rank of the tip's lock.
    pub lock_rank: u8,
    /// Ladder counter at the tip.
    pub ladder_index: u64,
    /// Tip hash.
    pub hash: [u8; 32],
}

/// Compare two branches: `Greater` means `a` is preferred.
#[must_use]
pub fn compare(a: &BranchTip, b: &BranchTip) -> Ordering {
    a.final_checkpoint
        .cmp(&b.final_checkpoint)
        .then(a.locked_after_final.cmp(&b.locked_after_final))
        .then_with(|| {
            if a.height == b.height && a.provisional != b.provisional {
                // The locked tip wins.
                return if a.provisional {
                    Ordering::Less
                } else {
                    Ordering::Greater
                };
            }
            Ordering::Equal
        })
        .then_with(|| {
            if a.height == b.height {
                b.round.cmp(&a.round).then(b.lock_rank.cmp(&a.lock_rank))
            } else {
                Ordering::Equal
            }
        })
        .then(a.ladder_index.cmp(&b.ladder_index))
        .then(b.hash.cmp(&a.hash))
}

/// The preferred branch of a non-empty set.
#[must_use]
pub fn choose(branches: &[BranchTip]) -> Option<&BranchTip> {
    branches.iter().max_by(|a, b| compare(a, b))
}
