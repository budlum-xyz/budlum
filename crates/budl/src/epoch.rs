//! Epoch semantics - the "self-timestamping" half of the design.
//!
//! Decisions pinned (user, 2026-09-19): the epoch index is derived from the
//! chain tempo, not a wall clock: `t = floor(h / W)` with `W` the
//! settlement finality window (chosen by the anchor integration; the
//! reference surface keeps it an input called [`EpochWindow`]). A signer can
//! never "run ahead" of the chain, and stale signatures pinned to old epochs
//! cannot be played forward, because the verifier re-derives the epoch from
//! chain height instead of trusting any timestamp inside the signature.

use crate::error::BudlError;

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
pub fn epoch_of(height: u64, window: EpochWindow) -> Result<u32, BudlError> {
    if window.0 == 0 {
        return Err(BudlError::BadEpochWindow);
    }
    // The truncating cast wrapped heights at 2^32 back to small,
    // in-range epochs. A height the epoch arithmetic cannot hold is refused.
    u32::try_from(height / window.0)
        .map_err(|_| BudlError::Malformed("epoch does not fit the tree's u32 headroom"))
}

/// The leaf map of one key, synchronized with the chain.
///
/// A key signs `roles` messages per chain epoch (one per role): leaf
/// `roles * (epoch - era_start) + role` signs role `role` at chain epoch
/// `epoch`, where the chain epoch of a height is `floor(height / window)`.
/// Lane keys use one slot per chain epoch (`window = 1`) and two roles
/// (role 0: the block message, role 1: the finality message), so the leaf
/// rule is `leaf = 2 * (slot - era_start) + role` and no signer keeps a
/// counter: the clock gives the leaf. Device keys use one role.
///
/// The map is public and fixed by the key, so the signer and every verifier
/// derive the same leaf from the same height and role. A tree covers one
/// era of `leaves / roles` consecutive chain epochs; the key of the next
/// era starts where this one ends ([`LeafMap::era_end`]), which is the era
/// handover. The absolute seed-chain position of a leaf is
/// `roles * era_start + leaf` ([`LeafMap::position_of`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeafMap {
    /// Blocks per chain epoch.
    pub window: EpochWindow,
    /// The chain epoch leaf 0 signs.
    pub era_start: u64,
    /// The leaves of the tree (`2^T_LOG2`).
    pub leaves: u64,
    /// Leaves spent per chain epoch: 1 for device keys, 2 for lane keys.
    pub roles: u64,
}

impl LeafMap {
    /// A one-role map (device keys and the reserved rows).
    #[must_use]
    pub const fn single(window: EpochWindow, era_start: u64, leaves: u64) -> Self {
        Self {
            window,
            era_start,
            leaves,
            roles: 1,
        }
    }

    /// A two-role slot map (lane keys): one chain epoch per slot.
    #[must_use]
    pub const fn slots(era_start: u64, leaves: u64) -> Self {
        Self {
            window: EpochWindow(1),
            era_start,
            leaves,
            roles: 2,
        }
    }

    /// The chain epoch of `height`.
    ///
    /// # Errors
    ///
    /// [`BudlError::BadEpochWindow`] for a zero window.
    pub const fn chain_epoch(&self, height: u64) -> Result<u64, BudlError> {
        if self.window.0 == 0 {
            return Err(BudlError::BadEpochWindow);
        }
        Ok(height / self.window.0)
    }

    /// The roles of the map, refusing a map with none.
    const fn roles_checked(&self) -> Result<u64, BudlError> {
        if self.roles == 0 || self.roles > 2 {
            return Err(BudlError::Malformed("a leaf map has one or two roles"));
        }
        Ok(self.roles)
    }

    /// The leaf that signs role 0 at `height`.
    ///
    /// # Errors
    ///
    /// As [`LeafMap::leaf_for`].
    pub fn leaf_at(&self, height: u64) -> Result<u32, BudlError> {
        self.leaf_for(height, 0)
    }

    /// The leaf that signs `role` at `height`:
    /// `roles * (chain_epoch(height) - era_start) + role`.
    ///
    /// # Errors
    ///
    /// [`BudlError::BadEpochWindow`] for a zero window, and
    /// [`BudlError::Malformed`] for a role the map does not have, a height
    /// before the era or past its end.
    pub fn leaf_for(&self, height: u64, role: u64) -> Result<u32, BudlError> {
        let roles = self.roles_checked()?;
        if role >= roles {
            return Err(BudlError::Malformed("the leaf map has no such role"));
        }
        let epoch = self.chain_epoch(height)?;
        let offset = epoch
            .checked_sub(self.era_start)
            .ok_or(BudlError::Malformed("height is before the key's era"))?;
        let leaf = offset
            .checked_mul(roles)
            .and_then(|l| l.checked_add(role))
            .ok_or(BudlError::Malformed(
                "height is past the key's era; the next era's key signs it",
            ))?;
        if leaf >= self.leaves {
            return Err(BudlError::Malformed(
                "height is past the key's era; the next era's key signs it",
            ));
        }
        u32::try_from(leaf).map_err(|_| BudlError::Malformed("leaf does not fit u32"))
    }

    /// The chain epoch and role a leaf signs:
    /// `(era_start + leaf / roles, leaf % roles)`. The verifier of a lane
    /// signature computes this from the leaf the signature carries and
    /// checks it against the subject and the carrying block.
    ///
    /// # Errors
    ///
    /// [`BudlError::Malformed`] for a leaf beyond the tree or a map with no
    /// roles.
    pub fn epoch_and_role_of(&self, leaf: u32) -> Result<(u64, u64), BudlError> {
        let roles = self.roles_checked()?;
        if u64::from(leaf) >= self.leaves {
            return Err(BudlError::Malformed("leaf beyond the tree"));
        }
        let epoch = self
            .era_start
            .checked_add(u64::from(leaf) / roles)
            .ok_or(BudlError::Malformed("chain epoch overflow"))?;
        Ok((epoch, u64::from(leaf) % roles))
    }

    /// The absolute seed-chain position of `leaf`:
    /// `roles * era_start + leaf`.
    #[must_use]
    pub const fn position_of(&self, leaf: u32) -> u64 {
        self.position_base().saturating_add(leaf as u64)
    }

    /// The absolute seed-chain position of leaf 0.
    #[must_use]
    pub const fn position_base(&self) -> u64 {
        self.era_start.saturating_mul(self.roles)
    }

    /// The chain epochs one era covers: `leaves / roles`.
    #[must_use]
    pub const fn era_epochs(&self) -> u64 {
        if self.roles == 0 {
            0
        } else {
            self.leaves / self.roles
        }
    }

    /// The first chain epoch past this era: where the next era's key starts.
    #[must_use]
    pub const fn era_end(&self) -> u64 {
        self.era_start.saturating_add(self.era_epochs())
    }

    /// The chain epochs of the era not yet reached at chain epoch `epoch`.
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
        assert_eq!(epoch_of(12, EpochWindow(0)), Err(BudlError::BadEpochWindow));
    }

    #[test]
    fn the_leaf_map_follows_the_chain_epoch() {
        let map = LeafMap::single(EpochWindow(10), 16, 16);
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
        assert_eq!(zero.leaf_at(5), Err(BudlError::BadEpochWindow));
    }

    #[test]
    fn leaf_is_twice_slot_offset_plus_role() {
        let map = LeafMap::slots(100, 16);
        assert_eq!(map.leaf_for(100, 0), Ok(0));
        assert_eq!(map.leaf_for(100, 1), Ok(1));
        assert_eq!(map.leaf_for(103, 0), Ok(6));
        assert_eq!(map.leaf_for(103, 1), Ok(7));
        assert!(map.leaf_for(103, 2).is_err(), "two roles only");
        assert!(map.leaf_for(99, 0).is_err(), "before the era");
        assert!(map.leaf_for(108, 0).is_err(), "eight slots per era");
        assert_eq!(map.epoch_and_role_of(7), Ok((103, 1)));
        assert_eq!(map.epoch_and_role_of(6), Ok((103, 0)));
        assert!(map.epoch_and_role_of(16).is_err());
        assert_eq!(map.position_base(), 200);
        assert_eq!(map.position_of(7), 207);
        assert_eq!(map.era_end(), 108);
    }
}
