//! Leaf map, version 1.
//!
//! The signer does not choose its leaf: the context does. A verifier computes
//! the expected leaf from the same context and refuses any signature that
//! carries another one.
//!
//! The first four leaves of every tree are management leaves: 0 proves
//! ownership of the key, 1 authorises the handover to the next era's key,
//! 2 and 3 are spare.
//!
//! A validator key whose era starts at height `e0` uses, for height `h`:
//!
//! | Duty | Leaf |
//! |---|---|
//! | proposal at `h`, attempt 0 | `4 + 4(h - e0)` |
//! | proposal at `h`, attempt 1 | `4 + 4(h - e0) + 1` |
//! | prevote for checkpoint `c` | `4 + 4(c - e0) + 2` |
//! | precommit for checkpoint `c` | `4 + 4(c - e0) + 3` |
//!
//! An account key belongs to one device. With the device counter `s` and the
//! era's first counter `s0`, attempt 0 uses `4 + 2(s - s0)` and attempt 1 the
//! next leaf.
//!
//! WIRING: the signing lane of the node (`src/ldf`) drives this crate; items
//! only a test vector or an independent verifier reaches are public for them.

use crate::error::Error;
use crate::params::{Profile, MANAGEMENT_LEAVES};

/// The leaf that proves ownership of a key.
pub const OWNERSHIP_LEAF: u32 = 0;
/// The leaf that authorises the handover to the next era's key.
pub const HANDOVER_LEAF: u32 = 1;

fn checked(profile: Profile, leaf: u64) -> Result<u32, Error> {
    if leaf >= profile.leaves() {
        return Err(Error::LeafOutOfRange(leaf));
    }
    u32::try_from(leaf).map_err(|_| Error::LeafOutOfRange(leaf))
}

fn validator_slot(profile: Profile, height: u64, era_start: u64, slot: u64) -> Result<u32, Error> {
    let offset = height
        .checked_sub(era_start)
        .ok_or(Error::LeafMap("height below the era start"))?;
    let leaf = u64::from(MANAGEMENT_LEAVES)
        .checked_add(
            offset
                .checked_mul(4)
                .ok_or(Error::LeafMap("height overflow"))?,
        )
        .and_then(|l| l.checked_add(slot))
        .ok_or(Error::LeafMap("height overflow"))?;
    checked(profile, leaf)
}

/// The leaf of a proposal at `height`, attempt 0 or 1. A third attempt has
/// no leaf: the validator abstains.
///
/// # Errors
///
/// [`Error::LeafMap`] for attempt 2 or more or a height below the era start;
/// [`Error::LeafOutOfRange`] past the end of the tree.
pub fn validator_proposal(
    profile: Profile,
    height: u64,
    era_start: u64,
    attempt: u8,
) -> Result<u32, Error> {
    if attempt > 1 {
        return Err(Error::LeafMap("no third proposal attempt"));
    }
    validator_slot(profile, height, era_start, u64::from(attempt))
}

/// The leaf of the prevote for checkpoint `checkpoint`.
///
/// # Errors
///
/// As [`validator_proposal`].
pub fn validator_prevote(profile: Profile, checkpoint: u64, era_start: u64) -> Result<u32, Error> {
    validator_slot(profile, checkpoint, era_start, 2)
}

/// The leaf of the precommit for checkpoint `checkpoint`.
///
/// # Errors
///
/// As [`validator_proposal`].
pub fn validator_precommit(
    profile: Profile,
    checkpoint: u64,
    era_start: u64,
) -> Result<u32, Error> {
    validator_slot(profile, checkpoint, era_start, 3)
}

/// Heights in one validator era: the largest multiple of `epoch_len` that
/// fits the tree after the management leaves.
pub fn validator_era_heights(profile: Profile, epoch_len: u64) -> u64 {
    if epoch_len == 0 {
        return 0;
    }
    let per_height = (profile.leaves() - u64::from(MANAGEMENT_LEAVES)) / 4;
    (per_height / epoch_len) * epoch_len
}

/// The leaf of an account device signature at counter `counter`.
///
/// # Errors
///
/// [`Error::LeafMap`] for attempt 2 or more or a counter below the era's
/// first counter; [`Error::LeafOutOfRange`] past the end of the tree.
pub fn account_device(
    profile: Profile,
    counter: u64,
    era_first_counter: u64,
    attempt: u8,
) -> Result<u32, Error> {
    if attempt > 1 {
        return Err(Error::LeafMap("no third signing attempt"));
    }
    let offset = counter
        .checked_sub(era_first_counter)
        .ok_or(Error::LeafMap("counter below the era start"))?;
    let leaf = u64::from(MANAGEMENT_LEAVES)
        .checked_add(
            offset
                .checked_mul(2)
                .ok_or(Error::LeafMap("counter overflow"))?,
        )
        .and_then(|l| l.checked_add(u64::from(attempt)))
        .ok_or(Error::LeafMap("counter overflow"))?;
    checked(profile, leaf)
}

/// Transactions one account device key can sign in one era.
pub fn account_era_capacity(profile: Profile) -> u64 {
    (profile.leaves() - u64::from(MANAGEMENT_LEAVES)) / 2
}

#[cfg(test)]
mod leaf_map_tests {
    use super::*;

    #[test]
    fn validator_eras_are_whole_epochs() {
        assert_eq!(validator_era_heights(Profile::H24, 50), 4_194_300);
        assert_eq!(validator_era_heights(Profile::H24, 100), 4_194_300);
        assert_eq!(validator_era_heights(Profile::H20, 50), 262_100);
        assert_eq!(validator_era_heights(Profile::H20, 100), 262_100);
        assert_eq!(4_194_300 / 50, 83_886);
        assert_eq!(262_100 / 100, 2_621);
    }

    #[test]
    fn account_capacity_matches_the_profiles() {
        assert_eq!(account_era_capacity(Profile::H12), 2_046);
        assert_eq!(account_era_capacity(Profile::H16), 32_766);
    }

    #[test]
    fn duties_never_share_a_leaf() {
        let p = Profile::H20;
        let e0 = 1_000;
        let mut seen = std::collections::BTreeSet::new();
        for h in e0..e0 + 40 {
            assert!(seen.insert(validator_proposal(p, h, e0, 0).expect("in era")));
            assert!(seen.insert(validator_proposal(p, h, e0, 1).expect("in era")));
            assert!(seen.insert(validator_prevote(p, h, e0).expect("in era")));
            assert!(seen.insert(validator_precommit(p, h, e0).expect("in era")));
        }
        assert!(!seen.contains(&OWNERSHIP_LEAF));
        assert!(!seen.contains(&HANDOVER_LEAF));
        assert_eq!(validator_proposal(p, e0, e0, 0), Ok(4));
        assert_eq!(validator_precommit(p, e0 + 1, e0), Ok(11));
    }

    #[test]
    fn out_of_range_inputs_refuse() {
        let p = Profile::H12;
        assert!(validator_proposal(p, 10, 11, 0).is_err());
        assert!(validator_proposal(p, 11, 11, 2).is_err());
        assert!(validator_precommit(p, 11 + 1_023, 11).is_err());
        assert_eq!(account_device(p, 0, 0, 0), Ok(4));
        assert_eq!(account_device(p, 0, 0, 1), Ok(5));
        assert_eq!(account_device(p, 2_045, 0, 1), Ok(4_095));
        assert!(account_device(p, 2_046, 0, 0).is_err());
        assert!(account_device(p, 5, 6, 0).is_err());
    }
}
