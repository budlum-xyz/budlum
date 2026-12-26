//! What the chain does with storage fees: the keyless Custody Endowment and
//! the per-epoch custody rewards. The formulas are
//! `crates/bud-core/src/fees.rs`, re-exported here.

pub use bud_core::fees::*;

use crate::core::address::Address as ChainAddress;
use crate::core::hash::hash_fields_bytes;
use crate::tokenomics::epoch_storage_reward_share;
use crate::tokenomics::reward_pool::reward_pool_account;
use std::collections::BTreeMap;

const _: () = assert!(bud_core::fees::BUD_UNIT == crate::tokenomics::BUD_UNIT);

/// Domain-separation tag for the keyless Custody Endowment account.
const CUSTODY_ENDOWMENT_TAG: &[u8] = b"BDLM_BUD_CUSTODY_ENDOWMENT_V1";

/// Deterministic keyless account holding the Custody Endowment.
///
#[must_use]
pub fn custody_endowment_account() -> ChainAddress {
    ChainAddress::from(hash_fields_bytes(&[CUSTODY_ENDOWMENT_TAG]))
}

/// Deterministic outcome of settling custody rewards for an epoch.
///
/// Convenience: what `distribute_object_endowment_epoch` returns; `src/bud/registry.rs` settles
/// each epoch with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochCustodySettlement {
    /// Base units earned by each eligible share holder (`validator -> amount`).
    pub holder_payouts: BTreeMap<[u8; 32], u64>,
    /// Unpaid endowment base units forfeited to the Network Security Pool.
    pub forfeited_to_security_pool: u64,
    /// Keyless Network Security Pool recipient for forfeited amounts.
    pub security_pool_account: ChainAddress,
    /// 50% custody budget read from the Network Security Pool epoch budget `P_e`.
    pub pool_storage_budget: u64,
}

/// Settle one epoch of an object's Custody Endowment across its shares.
///
/// Unlocks `remaining_balance / max(1, remaining_epochs)` out of `endowment`.
/// Each eligible share earns `floor(epoch_unlock * (symbol_bytes * presence_ppm) /
/// (total_symbol_bytes * 1_000_000))`. Unpaid shares (missed audit, unconfirmed,
/// lost, declined, or reduced presence) never slash stake; their unpaid portion
/// is routed to `reward_pool_account()` so `sum(holder_payouts) + forfeited == epoch_unlock`
/// and zero supply is created or destroyed.
pub fn distribute_object_endowment_epoch(
    endowment: &mut ObjectEndowment,
    remaining_epochs: u64,
    shares: &[ShareRewardInput],
    epoch_pool_budget: u64,
) -> EpochCustodySettlement {
    let denom_epochs = remaining_epochs.max(1);
    let epoch_unlock = endowment.remaining_balance / denom_epochs;
    endowment.remaining_balance = endowment.remaining_balance.saturating_sub(epoch_unlock);

    let mut holder_payouts: BTreeMap<[u8; 32], u64> = BTreeMap::new();
    let total_symbol_bytes = shares.iter().fold(0u128, |acc, s| {
        acc.saturating_add(u128::from(s.symbol_bytes))
    });
    let total_weight = total_symbol_bytes.saturating_mul(u128::from(PRESENCE_PPM_SCALE));

    let mut paid_total = 0u64;
    if epoch_unlock > 0 && total_weight > 0 {
        for share in shares {
            if !share.eligible || share.symbol_bytes == 0 {
                continue;
            }
            let presence = u128::from(share.presence_ppm.min(PRESENCE_PPM_SCALE));
            if presence == 0 {
                continue;
            }
            let share_weight = u128::from(share.symbol_bytes).saturating_mul(presence);
            let payout_u128 = u128::from(epoch_unlock).saturating_mul(share_weight) / total_weight;
            let payout = u64::try_from(payout_u128).unwrap_or(0);
            if payout > 0 {
                let entry = holder_payouts.entry(share.validator).or_insert(0);
                *entry = entry.saturating_add(payout);
                paid_total = paid_total.saturating_add(payout);
            }
        }
    }

    let forfeited = epoch_unlock.saturating_sub(paid_total);
    endowment.forfeited_to_security_pool = endowment
        .forfeited_to_security_pool
        .saturating_add(forfeited);

    EpochCustodySettlement {
        holder_payouts,
        forfeited_to_security_pool: forfeited,
        security_pool_account: reward_pool_account(),
        pool_storage_budget: epoch_storage_reward_share(epoch_pool_budget),
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endowment_epoch_distribution_pays_passing_shares_and_forfeits_missed_to_pool() {
        let split = split_storage_fee(1_000_000);
        let mut endowment = ObjectEndowment::new(
            FeeRecord {
                user_physical_bytes: 30_000,
                decentralization_physical_bytes: 0,
            },
            split,
        );
        // 10 epochs lifetime -> 95_000 unlocked on epoch 1.
        // Holder 1 holds 20_000 bytes and passed; Holder 2 holds 10_000 bytes and missed audit.
        let shares = [
            ShareRewardInput {
                validator: [1u8; 32],
                symbol_bytes: 20_000,
                eligible: true,
                presence_ppm: PRESENCE_PPM_SCALE,
            },
            ShareRewardInput {
                validator: [2u8; 32],
                symbol_bytes: 10_000,
                eligible: false,
                presence_ppm: PRESENCE_PPM_SCALE,
            },
        ];
        let settlement =
            distribute_object_endowment_epoch(&mut endowment, 10, &shares, 100 * BUD_UNIT);
        let paid_h1 = *settlement.holder_payouts.get(&[1u8; 32]).unwrap();
        assert!(!settlement.holder_payouts.contains_key(&[2u8; 32]));
        // 95_000 * 2 / 3 = 63_333; forfeited = 95_000 - 63_333 = 31_667.
        assert_eq!(paid_h1, 63_333);
        assert_eq!(settlement.forfeited_to_security_pool, 31_667);
        assert_eq!(paid_h1 + settlement.forfeited_to_security_pool, 95_000);
        assert_eq!(settlement.security_pool_account, reward_pool_account());
        assert_eq!(settlement.pool_storage_budget, 50 * BUD_UNIT);
    }

    #[test]
    fn endowment_drains_completely_over_full_lifetime() {
        let mut endowment = ObjectEndowment::new(
            FeeRecord {
                user_physical_bytes: 10_000,
                decentralization_physical_bytes: 0,
            },
            split_storage_fee(12_345),
        );
        let initial = endowment.remaining_balance;
        let shares = [ShareRewardInput {
            validator: [9u8; 32],
            symbol_bytes: 10_000,
            eligible: true,
            presence_ppm: PRESENCE_PPM_SCALE,
        }];
        let mut accounted = 0u64;
        for rem in (1..=7u64).rev() {
            let s = distribute_object_endowment_epoch(&mut endowment, rem, &shares, 0);
            let paid: u64 = s.holder_payouts.values().copied().sum();
            accounted += paid + s.forfeited_to_security_pool;
        }
        assert_eq!(endowment.remaining_balance, 0);
        assert_eq!(accounted, initial);
    }
}
