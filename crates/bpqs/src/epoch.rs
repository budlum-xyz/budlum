//! Epoch semantics - the "self-timestamping" half of the design.
//!
//! Decisions pinned (user, 2026-09-19): the epoch index is derived from the
//! chain tempo, not a wall clock: `t = floor(h / W)` with `W` the
//! settlement finality window (chosen by the anchor integration; the
//! reference surface keeps it an input called [`EpochWindow`]). A signer can
//! never "run ahead" of the chain, and stale signatures pinned to old epochs
//! cannot be played forward, because the verifier re-derives the epoch from
//! chain height instead of trusting any timestamp inside the signature.

use crate::error::BpqsError;

/// Length of one epoch in blocks. Must be chosen once by the integration;
/// `floor(height / W)` flips exactly once per window, and the anchor flow
/// emits at most one anchor per window - so the few-time quota is naturally
/// respected, with the one-time quota (Q_MAX = 1) the params pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochWindow(pub u64);

/// This function is exposed for the crate's differential tests (`tests.rs`), through the root re-export.
///
/// Self-timestamping derivation: `t = floor(h / W)`.
///
/// Refusal class: a zero window is a configuration error and must be told
/// loudly instead of dividing silently.
pub fn epoch_of(height: u64, window: EpochWindow) -> Result<u32, BpqsError> {
    if window.0 == 0 {
        return Err(BpqsError::BadEpochWindow);
    }
    // The truncating cast wrapped heights at 2^32 back to small,
    // in-range epochs. A height the epoch arithmetic cannot hold is refused.
    u32::try_from(height / window.0)
        .map_err(|_| BpqsError::Malformed("epoch does not fit the tree's u32 headroom"))
}

/// The leaf map of one key, synchronized with the chain: leaf `i` of the
/// tree signs chain epoch `era_start + i`, where the chain epoch of a height
/// is `floor(height / window)`.
///
/// The map is public and fixed by the key, so the signer and every verifier
/// derive the same leaf from the same height, and the chain can keep, per
/// key, the highest leaf it accepted. A tree covers one era of `leaves`
/// consecutive chain epochs; the key of the next era starts where this one
/// ends ([`LeafMap::era_end`]), which is the era handover.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeafMap {
    /// Blocks per chain epoch.
    pub window: EpochWindow,
    /// The chain epoch leaf 0 signs.
    pub era_start: u64,
    /// The leaves of the tree (`2^T_LOG2`).
    pub leaves: u64,
}

impl LeafMap {
    /// The chain epoch of `height`.
    ///
    /// # Errors
    ///
    /// [`BpqsError::BadEpochWindow`] for a zero window.
    pub const fn chain_epoch(&self, height: u64) -> Result<u64, BpqsError> {
        if self.window.0 == 0 {
            return Err(BpqsError::BadEpochWindow);
        }
        Ok(height / self.window.0)
    }

    /// The leaf that signs at `height`.
    ///
    /// # Errors
    ///
    /// [`BpqsError::BadEpochWindow`] for a zero window, and
    /// [`BpqsError::Malformed`] for a height before the era or past its end.
    pub fn leaf_at(&self, height: u64) -> Result<u32, BpqsError> {
        let epoch = self.chain_epoch(height)?;
        let leaf = epoch
            .checked_sub(self.era_start)
            .ok_or(BpqsError::Malformed("height is before the key's era"))?;
        if leaf >= self.leaves {
            return Err(BpqsError::Malformed(
                "height is past the key's era; the next era's key signs it",
            ));
        }
        u32::try_from(leaf).map_err(|_| BpqsError::Malformed("leaf does not fit u32"))
    }

    /// The first chain epoch past this era: where the next era's key starts.
    #[must_use]
    pub const fn era_end(&self) -> u64 {
        self.era_start.saturating_add(self.leaves)
    }

    /// The leaves of the era not yet reached at chain epoch `epoch`.
    ///
    /// exposed for: the node's era handover check, which warns the operator
    /// while the next era's key is not yet registered.
    #[must_use]
    pub const fn leaves_left(&self, epoch: u64) -> u64 {
        self.era_end().saturating_sub(if epoch > self.era_start {
            epoch
        } else {
            self.era_start
        })
    }
}

#[cfg(test)]
mod epoch_tests {
    use super::*;

    #[test]
    fn epoch_flips_exactly_at_the_window_boundary() {
        let w = EpochWindow(64);
        assert_eq!(epoch_of(0, w), Ok(0));
        assert_eq!(epoch_of(63, w), Ok(0));
        assert_eq!(epoch_of(64, w), Ok(1));
        assert_eq!(epoch_of(127, w), Ok(1));
        assert_eq!(epoch_of(128, w), Ok(2));
    }

    #[test]
    fn zero_window_is_a_loud_config_refusal() {
        assert_eq!(epoch_of(12, EpochWindow(0)), Err(BpqsError::BadEpochWindow));
    }

    #[test]
    fn the_leaf_map_follows_the_chain_epoch() {
        let map = LeafMap {
            window: EpochWindow(10),
            era_start: 16,
            leaves: 16,
        };
        assert!(map.leaf_at(159).is_err(), "before the era");
        assert_eq!(map.leaf_at(160), Ok(0));
        assert_eq!(map.leaf_at(175), Ok(1));
        assert_eq!(map.leaf_at(319), Ok(15));
        assert!(map.leaf_at(320).is_err(), "the next era's key signs it");
        assert_eq!(map.era_end(), 32);
        assert_eq!(map.leaves_left(0), 16);
        assert_eq!(map.leaves_left(20), 12);
        assert_eq!(map.leaves_left(40), 0);
        let zero = LeafMap {
            window: EpochWindow(0),
            ..map
        };
        assert_eq!(zero.leaf_at(5), Err(BpqsError::BadEpochWindow));
    }
}
