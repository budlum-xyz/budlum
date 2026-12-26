//! Shared-pool occupancy deposits: the single K/TTL table.
//!
//! Five registries share one failure shape: a fixed-capacity pool with a
//! cheap, non-expiring entry. Per-owner quotas bound one KEY, but addresses
//! are free, so `capacity / per_owner_quota` addresses fill a pool for
//! everyone (the privacy note pool needs only
//! `MAX_LIVE_COMMITMENTS / MAX_LIVE_COMMITMENTS_PER_OWNER = 1_024`). The answer
//! is economic, not structural: every live row LOCKS capital while it
//! occupies a slot, and the lock is a deposit, never a burn, so a legitimate
//! heavy user loses nothing while a squatter pays rent in locked supply.
//!
//! This module is the only place deposit sizes and TTLs may be defined.
//! Consumers take a [`PoolDepositPolicy`] from [`policy_of`] and carry no
//! deposit constants of their own; a repository lock test refuses an inline
//! deposit amount at any call site, so the table cannot fork silently.
//!
//! The class split is a compile-time lock: [`PoolDepositClass::ShieldedBalance`]
//! carries no TTL field at all, so a sweeper for a shielded pool cannot even
//! be written against this type. Shielded rows conserve their count across a
//! transfer (k spent rows always mint k output rows), so the deposit RIDES
//! the rollover instead of being refunded: a refund at spend would leave the
//! freshly minted output rows occupying the pool with nothing locked behind
//! them. TTL sweeping, where it exists at all, applies only to LIVE rows of
//! an owner-refundable pool - replay-protection rows (spent sets, nullifier
//! sets) are append-only forever, and the registries enforce that themselves.

use crate::tokenomics::BUD_UNIT;

/// One deposit atom: 0.01 BUD in base units. Every deposit in the table is
/// `K * POOL_DEPOSIT_ATOM`, so re-pricing the whole economy is one constant,
/// and no pool can drift to its own unit.
const POOL_DEPOSIT_ATOM: u64 = BUD_UNIT / 100;

/// The shared pools the deposit economy covers. One variant per bounded
/// registry; a new bounded registry earns a row here before it may charge
/// anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SharedPool {
    /// DID records in the identity registry.
    IdentityRecord,
    /// Credentials issued against an identity record.
    IssuedCredential,
    /// Data-market content listings.
    ContentOffer,
    /// Live note commitments in the L1 privacy pool.
    PrivacyNote,
    /// NFT folders: one table for every owner, a row per folder NFT.
    NftFolder,
    /// Applications to a `PoA` domain nobody decided yet.
    MembershipApplication,
}

/// How a locked deposit comes back - the type IS the policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolDepositClass {
    /// The row's owner gets the deposit back when the row closes
    /// (revoke/cancel/settle), and a row that outlives `ttl_blocks` may be
    /// swept, returning the deposit to its owner. Sweeping never burns.
    OwnerRefundable {
        /// Blocks a live row may occupy its slot before anyone may sweep it.
        ttl_blocks: u64,
    },
    /// The deposit rides the row through 1-for-1 transfer rollovers and is
    /// never refunded at spend. No TTL field exists on this variant, so a
    /// TTL sweep over a shielded pool is unrepresentable.
    ShieldedBalance,
}

/// How a registry commits its rows to the state root.
///
/// A TTL sweep walks the flat row map and deletes entries; the moment a
/// registry commits rows through a Merkle tree or accumulator, that same
/// deletion silently invalidates previously issued membership witnesses,
/// so the sweep must stop existing the day the root shape changes - not
/// after an incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryRootShape {
    /// Every row folds into the root directly from a walk of the flat map;
    /// removing a row changes the root and nothing else holds a witness
    /// against the old set.
    FlatRowSet,
    /// Rows are committed through a Merkle tree or accumulator whose paths
    /// or witnesses live outside the state. Sweeping a leaf out from under
    /// an issued witness is an equivocation, so no sweep is permitted.
    MerkleOrAccumulator,
}

/// Whether a row still occupies pool capacity.
///
/// A row that left the live set is part of a replay-protection history:
/// spent sets and nullifier sets are append-only forever, and sweeping
/// one would re-open a replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowLiveness {
    /// The row occupies a slot a sweep could free.
    Live,
    /// The row exists only to refuse a replay; it must never be removed.
    Spent,
}

/// The one question every production sweeper must ask before deleting a
/// row, and the only place the answer lives.
///
/// Exactly one combination says yes: an owner-refundable row, in a
/// registry whose root is a flat row set, while the row is live.
/// Everything else is a refusal by type - shielded rows carry no TTL to
/// expire, accumulator-rooted registries have outstanding witnesses, and
/// spent rows are replay protection.
#[must_use]
pub const fn ttl_sweep_permitted(
    class: PoolDepositClass,
    shape: RegistryRootShape,
    liveness: RowLiveness,
) -> bool {
    matches!(
        (class, shape, liveness),
        (
            PoolDepositClass::OwnerRefundable { .. },
            RegistryRootShape::FlatRowSet,
            RowLiveness::Live,
        )
    )
}

/// One row of the table: what entering the pool locks, and how it returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolDepositPolicy {
    /// Refund class of the deposit.
    pub class: PoolDepositClass,
    /// Base units locked per live row.
    pub deposit: u64,
}

/// The single K/TTL table: the numbers live here and nowhere else.
///
/// K values price pool saturation as locked capital: an identity slot locks
/// 10 BUD (filling all identity slots locks ~655k BUD), a privacy note locks
/// 0.1 BUD (saturating the 65,536-row pool locks ~6,553 BUD across at least
/// 64 addresses - the per-owner quota forces the spread).
#[must_use]
pub const fn policy_of(pool: SharedPool) -> PoolDepositPolicy {
    match pool {
        SharedPool::IdentityRecord => PoolDepositPolicy {
            class: PoolDepositClass::OwnerRefundable {
                ttl_blocks: crate::registry::params::MAX_DURATION,
            },
            deposit: 1_000 * POOL_DEPOSIT_ATOM,
        },
        SharedPool::IssuedCredential => PoolDepositPolicy {
            class: PoolDepositClass::OwnerRefundable {
                ttl_blocks: crate::registry::params::MAX_DURATION,
            },
            deposit: 50 * POOL_DEPOSIT_ATOM,
        },
        SharedPool::ContentOffer => PoolDepositPolicy {
            class: PoolDepositClass::OwnerRefundable {
                ttl_blocks: 100_000,
            },
            deposit: 100 * POOL_DEPOSIT_ATOM,
        },
        SharedPool::PrivacyNote => PoolDepositPolicy {
            class: PoolDepositClass::ShieldedBalance,
            deposit: 10 * POOL_DEPOSIT_ATOM,
        },
        SharedPool::NftFolder | SharedPool::MembershipApplication => PoolDepositPolicy {
            class: PoolDepositClass::OwnerRefundable {
                ttl_blocks: crate::registry::params::MAX_DURATION,
            },
            deposit: 100 * POOL_DEPOSIT_ATOM,
        },
    }
}

/// The least value a new row must carry in a shared table that holds `rows`
/// of `capacity`, for tables whose rows hold their opener's own money (a
/// bridge lock) and so need no deposit beside it.
///
/// Nothing while the table is less than half full, so nobody pays for room
/// nobody contends for. From there every further sixteenth asks four times
/// the one before, from one atom up: whoever wants to shut the table must
/// lock ever more, and whoever has something to move still gets in.
#[must_use]
pub const fn crowding_floor(rows: usize, capacity: usize) -> u64 {
    let step = if capacity == 0 {
        16
    } else {
        (rows as u128 * 16) / capacity as u128
    };
    if step < 8 {
        return 0;
    }
    let over = if step > 15 { 7 } else { step as u32 - 8 };
    POOL_DEPOSIT_ATOM << (2 * over)
}

/// [`crowding_floor`] for a large table that costs every block that writes to
/// it a pass over its rows: the first `free` rows cost nothing, and each one
/// after them at least one atom, long before the table is half full.
#[must_use]
pub const fn occupancy_floor(rows: usize, free: usize, capacity: usize) -> u64 {
    let crowding = crowding_floor(rows, capacity);
    if rows >= free && crowding < POOL_DEPOSIT_ATOM {
        POOL_DEPOSIT_ATOM
    } else {
        crowding
    }
}

/// The accounts the chain carries before opening another one costs extra.
const FREE_ACCOUNTS: usize = 1_000_000;

/// What a transaction pays for each account it opens, beside its base fee,
/// when the chain already holds `accounts`. An account never closes and every
/// block that opens one hashes the whole table again, so past
/// `FREE_ACCOUNTS` a new one costs a tenth of a deposit atom.
#[must_use]
pub const fn account_opening_fee(accounts: usize) -> u64 {
    if accounts < FREE_ACCOUNTS {
        0
    } else {
        POOL_DEPOSIT_ATOM / 10
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::privacy::note_registry::MAX_LIVE_COMMITMENTS;
    use crate::privacy::note_registry::MAX_LIVE_COMMITMENTS_PER_OWNER;

    #[test]
    fn the_privacy_note_row_is_shielded_and_carries_no_ttl() {
        let p = policy_of(SharedPool::PrivacyNote);
        assert_eq!(p.class, PoolDepositClass::ShieldedBalance);
        assert_eq!(p.deposit, 10 * POOL_DEPOSIT_ATOM);
    }

    #[test]
    fn owner_refundable_rows_declare_a_nonzero_ttl() {
        for pool in [
            SharedPool::IdentityRecord,
            SharedPool::IssuedCredential,
            SharedPool::ContentOffer,
            SharedPool::NftFolder,
            SharedPool::MembershipApplication,
        ] {
            match policy_of(pool).class {
                PoolDepositClass::OwnerRefundable { ttl_blocks } => {
                    assert!(ttl_blocks > 0, "{pool:?} declares a zero TTL");
                }
                PoolDepositClass::ShieldedBalance => {
                    panic!("{pool:?} must be owner-refundable")
                }
            }
        }
    }

    #[test]
    fn a_crowded_table_asks_ever_more_and_an_empty_one_nothing() {
        let cap = 32_768;
        assert_eq!(crowding_floor(0, cap), 0);
        assert_eq!(crowding_floor(cap / 2 - 1, cap), 0);
        assert_eq!(crowding_floor(cap / 2, cap), POOL_DEPOSIT_ATOM);
        assert_eq!(crowding_floor(cap / 16 * 9, cap), 4 * POOL_DEPOSIT_ATOM);
        let last = POOL_DEPOSIT_ATOM << 14;
        assert_eq!(crowding_floor(cap - 1, cap), last);
        assert_eq!(crowding_floor(usize::MAX, cap), last);
        assert_eq!(crowding_floor(0, 0), last);
        // Closing the smallest table that asks this takes over 400,000 BUD.
        let price: u64 = (0..cap).map(|rows| crowding_floor(rows, cap)).sum();
        assert!(price > 400_000 * BUD_UNIT, "{price}");
    }

    #[test]
    fn a_large_table_is_held_by_money_long_before_it_is_half_full() {
        let (free, cap) = (100_000, 10_000_000);
        assert_eq!(occupancy_floor(free - 1, free, cap), 0);
        assert_eq!(occupancy_floor(free, free, cap), POOL_DEPOSIT_ATOM);
        assert_eq!(
            occupancy_floor(cap - 1, free, cap),
            crowding_floor(cap - 1, cap)
        );
        assert_eq!(account_opening_fee(FREE_ACCOUNTS - 1), 0);
        // Ten million more accounts cost 10,000 BUD in fees.
        assert_eq!(
            account_opening_fee(FREE_ACCOUNTS) * 10_000_000,
            10_000 * BUD_UNIT
        );
    }

    /// The occupancy arithmetic the K values price: the per-owner quota
    /// forces at least 1,024 addresses to saturate the note pool, and the
    /// saturation capital is deterministic from the table.
    #[test]
    fn note_pool_saturation_needs_1024_addresses_and_locks_the_table_capital() {
        // The module contract prices K at 1_024 funded addresses per owner.
        // Exact equality pins the table: a silent quota widening becomes a red
        // test instead of an unpriced occupancy regression, and a runtime
        // `assert!` on constants is the form clippy::assertions_on_constants
        // rejects, so equality is the only canonical shape here.
        assert_eq!(MAX_LIVE_COMMITMENTS / MAX_LIVE_COMMITMENTS_PER_OWNER, 1_024);
        let per_row = policy_of(SharedPool::PrivacyNote).deposit;
        let saturation = (MAX_LIVE_COMMITMENTS as u64) * per_row;
        assert_eq!(saturation, 65_536 * 10 * POOL_DEPOSIT_ATOM);
    }

    /// The canary of decision record A'': exactly ONE combination may
    /// sweep, and every registry evolution that breaks a sweep assumption
    /// flips one of these three axes to a refusing value.
    #[test]
    fn exactly_one_combination_permits_a_ttl_sweep() {
        let refundable = PoolDepositClass::OwnerRefundable { ttl_blocks: 1 };
        let shielded = PoolDepositClass::ShieldedBalance;
        let mut permitted = 0u32;
        for class in [refundable, shielded] {
            for shape in [
                RegistryRootShape::FlatRowSet,
                RegistryRootShape::MerkleOrAccumulator,
            ] {
                for liveness in [RowLiveness::Live, RowLiveness::Spent] {
                    if ttl_sweep_permitted(class, shape, liveness) {
                        permitted += 1;
                        assert_eq!(class, refundable);
                        assert_eq!(shape, RegistryRootShape::FlatRowSet);
                        assert_eq!(liveness, RowLiveness::Live);
                    }
                }
            }
        }
        assert_eq!(permitted, 1, "the sweep permission must be a single cell");
    }

    #[test]
    fn a_merkle_rooted_registry_can_never_be_swept() {
        assert!(!ttl_sweep_permitted(
            PoolDepositClass::OwnerRefundable {
                ttl_blocks: 100_000
            },
            RegistryRootShape::MerkleOrAccumulator,
            RowLiveness::Live,
        ));
    }

    #[test]
    fn a_spent_row_is_replay_protection_and_never_sweepable() {
        assert!(!ttl_sweep_permitted(
            PoolDepositClass::OwnerRefundable {
                ttl_blocks: 100_000
            },
            RegistryRootShape::FlatRowSet,
            RowLiveness::Spent,
        ));
    }

    #[test]
    fn every_deposit_is_a_whole_multiple_of_the_atom() {
        for pool in [
            SharedPool::IdentityRecord,
            SharedPool::IssuedCredential,
            SharedPool::ContentOffer,
            SharedPool::PrivacyNote,
            SharedPool::NftFolder,
            SharedPool::MembershipApplication,
        ] {
            let p = policy_of(pool);
            assert!(p.deposit > 0, "{pool:?} locks nothing");
            assert_eq!(p.deposit % POOL_DEPOSIT_ATOM, 0, "{pool:?} off-atom");
        }
    }
}
