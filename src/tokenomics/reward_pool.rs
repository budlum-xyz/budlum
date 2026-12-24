//! The validation reward pool.
//!
//! Rewards are paid from a pre-allocated pool, not by minting new BUD. The
//! genesis moves the pool out of the ecosystem share into a keyless account
//! ([`reward_pool_account`]); the block transition of every epoch boundary
//! pays the closing epoch's budget from that account to the active
//! validators by stake ([`pay_epoch`]). Block emission stays disabled, so
//! supply is conserved: see the economy invariant
//! `epoch_transition_does_not_mint_validator_yield`. A chain pays only when
//! its profile enables a pool (`Network::reward_pool`).
//!
//! # The three shares
//!
//! One epoch budget is split into three shares: 40 percent consensus, 50
//! percent storage and 10 percent repair and relay ([`RewardPoolSplit`]). The
//! stake weighted payout of [`pay_epoch`] is the consensus share. The
//! storage share ([`storage_share`]) and the repair and relay share stay in
//! the pool account until the payers that read them exist, so the pool never
//! pays ahead of the work it pays for. Nothing is minted and nothing leaves
//! the pool without a payer.
//! Convenience: exposed for CLI, RPC, SDK, and multi-VM runtime callers.

use crate::core::address::Address;
use crate::tokenomics::{bud, BUD_TOTAL_SUPPLY};
use serde::{Deserialize, Serialize};

/// Default decision: 10% of the fixed 100M supply.
pub const DEFAULT_VALIDATION_REWARD_POOL: u64 = bud(10_000_000);
/// Default treasury side-pool (2%) tracked separately from validator rewards.
pub(crate) const DEFAULT_TREASURY_POOL: u64 = bud(2_000_000);
pub(crate) const DEFAULT_VALIDATION_POOL_EPOCHS: u64 = 100_000;

/// TESTNET-DEFAULT: the epoch budget is split 40 / 50 / 10.
/// The three parts are whole tenths; the storage part carries the remainder,
/// so the parts always add up to the budget with no rounding drift.
const POOL_TENTHS_CONSENSUS: u64 = 4;
const POOL_TENTHS_STORAGE: u64 = 5;
const POOL_TENTHS_REPAIR_RELAY: u64 = 1;
const POOL_TENTHS_TOTAL: u64 =
    POOL_TENTHS_CONSENSUS + POOL_TENTHS_STORAGE + POOL_TENTHS_REPAIR_RELAY;

/// The same schedule `Default` builds, available in a constant context so
/// the one-argument storage-share interface can be computed without state.
const DEFAULT_POOL_SCHEDULE: RewardPoolSchedule = RewardPoolSchedule {
    validation_reward_pool: DEFAULT_VALIDATION_REWARD_POOL,
    validation_pool_epochs: DEFAULT_VALIDATION_POOL_EPOCHS,
    treasury_pool: DEFAULT_TREASURY_POOL,
    reward_pool_start_epoch: 0,
};

/// One epoch's budget divided into its three destinations, in atoms.
///
/// `consensus` pays the seats named in finalized participation records,
/// `storage` pays custody shares that passed their audits, and
/// `repair_and_relay` pays approved repair symbols and active relay
/// reservations. Nothing here mints: the split only divides
/// the pool account's own pre-funded balance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewardPoolSplit {
    pub consensus: u64,
    pub storage: u64,
    pub repair_and_relay: u64,
}

impl RewardPoolSplit {
    /// The three shares added back together. Equal to the split budget.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.consensus
            .saturating_add(self.storage)
            .saturating_add(self.repair_and_relay)
    }
}

/// Divide `budget` into the 40 / 50 / 10 shares.
///
/// Integer only: no floating point, no wall clock and no unordered input.
/// `budget / 10` bounds every multiplication, so this cannot overflow. The
/// remainder of the division goes to storage, which is the largest share;
/// `total()` therefore equals `budget` for every `u64` input.
#[must_use]
pub const fn split_epoch_budget(budget: u64) -> RewardPoolSplit {
    let tenth = budget / POOL_TENTHS_TOTAL;
    let remainder = budget % POOL_TENTHS_TOTAL;
    RewardPoolSplit {
        consensus: tenth * POOL_TENTHS_CONSENSUS,
        storage: tenth * POOL_TENTHS_STORAGE + remainder,
        repair_and_relay: tenth * POOL_TENTHS_REPAIR_RELAY,
    }
}

/// The calendar storage share of `epoch`, in atoms.
///
/// This is the one-argument interface the storage-fee path reads
/// (`reward_pool::storage_share(epoch)`). It reports the calendar part of
/// `P_e` under the default schedule; extra funds carried over from the
/// previous epoch are added by the epoch-transition path, not invented here.
#[must_use]
pub const fn storage_share(epoch: u64) -> u64 {
    let budget = DEFAULT_POOL_SCHEDULE.per_epoch_budget(epoch, DEFAULT_VALIDATION_REWARD_POOL);
    split_epoch_budget(budget).storage
}

/// The calendar storage share under a caller-supplied schedule and balance.
///
/// A chain with a non-default schedule or a partly spent pool uses this form,
/// so the share is derived from the same budget the epoch transition pays.
#[must_use]
pub const fn storage_share_for(
    epoch: u64,
    schedule: &RewardPoolSchedule,
    remaining_pool: u64,
) -> u64 {
    split_epoch_budget(schedule.per_epoch_budget(epoch, remaining_pool)).storage
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewardPoolSchedule {
    pub validation_reward_pool: u64,
    pub validation_pool_epochs: u64,
    pub treasury_pool: u64,
    pub reward_pool_start_epoch: u64,
}

impl Default for RewardPoolSchedule {
    fn default() -> Self {
        Self {
            validation_reward_pool: DEFAULT_VALIDATION_REWARD_POOL,
            validation_pool_epochs: DEFAULT_VALIDATION_POOL_EPOCHS,
            treasury_pool: DEFAULT_TREASURY_POOL,
            reward_pool_start_epoch: 0,
        }
    }
}

/// This type is exposed for the callers of `RewardPoolSchedule::validate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RewardPoolError {
    EmptyEpochSchedule,
    PoolExceedsFixedSupply,
}

impl RewardPoolSchedule {
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate(&self) -> Result<(), RewardPoolError> {
        if self.validation_pool_epochs == 0 {
            return Err(RewardPoolError::EmptyEpochSchedule);
        }
        if self
            .validation_reward_pool
            .saturating_add(self.treasury_pool)
            > BUD_TOTAL_SUPPLY
        {
            return Err(RewardPoolError::PoolExceedsFixedSupply);
        }
        Ok(())
    }

    #[must_use]
    pub const fn per_epoch_budget(&self, epoch: u64, remaining_pool: u64) -> u64 {
        if epoch < self.reward_pool_start_epoch || self.validation_pool_epochs == 0 {
            return 0;
        }
        if epoch - self.reward_pool_start_epoch >= self.validation_pool_epochs {
            return 0;
        }
        let base = self.validation_reward_pool / self.validation_pool_epochs;
        if base < remaining_pool {
            base
        } else {
            remaining_pool
        }
    }

    /// The epoch budget of `per_epoch_budget`, split into its three shares.
    #[must_use]
    pub const fn split_epoch_budget(&self, epoch: u64, remaining_pool: u64) -> RewardPoolSplit {
        split_epoch_budget(self.per_epoch_budget(epoch, remaining_pool))
    }
}

/// Deterministically split the consensus share of one epoch budget across
/// active validator stakes. The first address in sorted order receives the
/// rounding remainder. The storage share and the repair and relay share are
/// not paid here (see [`RewardPoolSplit`]).
///
/// This function is exposed for `tests/tokenomics_message_hardening.rs`.
#[must_use]
pub fn reward_for_epoch(
    schedule: RewardPoolSchedule,
    epoch: u64,
    remaining_pool: u64,
    active_validator_stakes: &[(Address, u64)],
) -> Vec<(Address, u64)> {
    let budget = schedule.split_epoch_budget(epoch, remaining_pool).consensus;
    if budget == 0 || active_validator_stakes.is_empty() {
        return Vec::new();
    }

    let mut validators: Vec<(Address, u64)> = active_validator_stakes
        .iter()
        .copied()
        .filter(|(addr, stake)| *stake > 0 && *addr != Address::zero())
        .collect();
    validators.sort_by_key(|(addr, _)| *addr);
    // One address, one share. A repeated row used to be
    // paid twice; duplicates are merged into one stake before the split.
    validators.dedup_by(|a, b| {
        if a.0 == b.0 {
            b.1 = b.1.saturating_add(a.1);
            true
        } else {
            false
        }
    });

    let total_stake: u128 = validators.iter().map(|(_, stake)| u128::from(*stake)).sum();
    if total_stake == 0 {
        return Vec::new();
    }

    let mut out = Vec::with_capacity(validators.len());
    let mut paid = 0u64;
    for (addr, stake) in validators {
        let share = (u128::from(budget) * u128::from(stake) / total_stake) as u64;
        paid = paid.saturating_add(share);
        out.push((addr, share));
    }

    let remainder = budget.saturating_sub(paid);
    if remainder > 0 {
        if let Some((_, first_share)) = out.first_mut() {
            *first_share = first_share.saturating_add(remainder);
        }
    }
    out
}

/// The consensus share of one epoch's pool budget, in parts per million.
///
/// The pool is split 40 / 50 / 10 between the validators that produced the
/// epoch, the validators that held its content and the repair and relay work
/// that kept it reachable. Parts per million keep the split in integer
/// arithmetic: no float ever reaches a balance.
pub const CONSENSUS_SHARE_PPM: u64 = 400_000;
/// The storage share of one epoch's pool budget, in parts per million.
pub const STORAGE_SHARE_PPM: u64 = 500_000;
/// The repair and relay share of one epoch's pool budget, in parts per million.
pub const REPAIR_SHARE_PPM: u64 = 100_000;
/// The scale the three shares are expressed in.
pub const SHARE_SCALE_PPM: u64 = 1_000_000;

/// One epoch's pool budget, separated into the three destinations.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PoolSplit {
    consensus: u64,
    storage: u64,
    repair_relay: u64,
}

/// One destination's part of `budget`, in parts per million.
#[cfg(test)]
fn share_of(budget: u64, ppm: u64) -> u64 {
    (u128::from(budget) * u128::from(ppm) / u128::from(SHARE_SCALE_PPM)) as u64
}

/// Separate `budget` into the fixed shares.
///
/// The repair share takes the rounding remainder: a remainder that vanished
/// would burn tokens the schedule had already committed to the pool, and that
/// burn is not a decision any of the three destinations made.
#[cfg(test)]
fn split_budget(budget: u64) -> PoolSplit {
    let consensus = share_of(budget, CONSENSUS_SHARE_PPM);
    let storage = share_of(budget, STORAGE_SHARE_PPM);
    let repair_relay = budget.saturating_sub(consensus.saturating_add(storage));
    PoolSplit {
        consensus,
        storage,
        repair_relay,
    }
}

/// The keyless account the validation reward pool lives in. Its address is
/// a domain-separated hash, not a public key anyone holds, so only
/// [`pay_epoch`] moves its balance.
#[must_use]
pub fn reward_pool_account() -> Address {
    Address::from(crate::core::hash::hash_fields_bytes(&[
        b"BDLM_REWARD_POOL_ACCOUNT_V1",
    ]))
}

/// Pay `closed_epoch` from the pool account to the validators that are
/// active, not jailed and not slashed, by stake. Returns what was paid.
///
/// The amount is the consensus share of the schedule's per-epoch budget,
/// capped by the pool's balance, so the pool never pays what it does not
/// hold and nothing is minted. The storage share and the repair and relay
/// share stay in the pool account. A jailed validator is paid nothing for
/// the epoch.
pub fn pay_epoch(
    state: &mut crate::core::account::AccountState,
    schedule: &RewardPoolSchedule,
    closed_epoch: u64,
    chain_id: u64,
) -> u64 {
    if schedule.validate().is_err() {
        return 0;
    }
    let pool = reward_pool_account();
    let eligible: Vec<(Address, u64)> = state
        .validators
        .iter()
        .filter(|(address, v)| {
            v.active
                && !v.jailed
                && !v.slashed
                && state
                    .registry
                    .is_active(address, crate::registry::role::roles::VALIDATOR)
                // The consensus share pays the seats that served the closing
                // epoch. Liveness records that epoch before this payout runs,
                // so an open miss streak means the seat produced nothing for
                // the epoch being paid: it earns nothing until it serves
                // again, instead of drawing up to the suspension threshold
                // for zero work.
                && state.liveness.missed_count(address) == 0
        })
        .map(|(address, v)| (*address, v.stake))
        .collect();
    let pool_balance = state.get_balance(&pool);
    let mut payouts = reward_for_epoch(*schedule, closed_epoch, pool_balance, &eligible);
    // The work lane's share of the consensus payout, by the work
    // credit its members earned with locks this epoch.
    let mut paid = pay_work_lane_share(state, &mut payouts, chain_id);
    for (address, raw_amount) in payouts {
        let remaining_pool = pool_balance.saturating_sub(paid);
        let amount = raw_amount.min(remaining_pool);
        if amount == 0 {
            continue;
        }
        let delegated = state.registry.delegated_stake(&address);
        let total_stake = state.validators.get(&address).map_or(0, |v| v.stake);
        let effective_delegated = delegated.min(total_stake);
        // The rate in force for the epoch being paid: a reprice during that
        // epoch prices the next one, not the rewards that already accrued.
        let commission_ppm = state
            .registry
            .validator_commission_ppm_at(&address, closed_epoch)
            .min(1_000_000);
        let delegated_reward = if effective_delegated == 0 || total_stake == 0 {
            0
        } else {
            (u128::from(amount) * u128::from(effective_delegated) / u128::from(total_stake)) as u64
        };
        let commission =
            (u128::from(delegated_reward) * u128::from(commission_ppm) / 1_000_000u128) as u64;
        let validator_reward = amount
            .saturating_sub(delegated_reward)
            .saturating_add(commission);

        // The validator's self share and commission are paid first. A failed
        // overflow leaves the whole validator split unpaid rather than paying
        // delegators for a reward whose owner cannot receive its share.
        if state.try_add_balance(&address, validator_reward).is_err() {
            continue;
        }
        paid = paid.saturating_add(validator_reward);

        let delegator_budget = delegated_reward.saturating_sub(commission);
        if delegator_budget > 0 && delegated > 0 {
            // `delegations_for` returns one validator's contiguous slice of
            // the sorted delegation table, so this never walks another
            // validator's positions and the list is already in delegator
            // order - the order the split is defined in.
            let positions = state.registry.delegations_for(&address);
            let mut shares = Vec::with_capacity(positions.len());
            let mut distributed = 0u64;
            for (index, position) in positions.iter().enumerate() {
                let share = if index + 1 == positions.len() {
                    delegator_budget.saturating_sub(distributed)
                } else {
                    (u128::from(delegator_budget) * u128::from(position.amount)
                        / u128::from(delegated)) as u64
                };
                if share == 0 {
                    continue;
                }
                distributed = distributed.saturating_add(share);
                shares.push((position.delegator, share));
            }
            // The delegator shares are credited as claimable debts rather than
            // pushed into the balances: `ClaimRewards` is how they reach an
            // account, so a delegator cannot be paid twice and the payout is an
            // explicit, signed transaction. One merge for the whole validator,
            // not one table insert per position.
            // Rows wait for their claim as long as their owner likes, so the
            // table can be full: then the shares go to the balances.
            if let Ok(credited) = state.registry.credit_claimable_rewards(address, &shares) {
                paid = paid.saturating_add(credited);
            } else {
                for (delegator, share) in shares {
                    if state.try_add_balance(&delegator, share).is_ok() {
                        paid = paid.saturating_add(share);
                    }
                }
            }
        }
    }
    if paid > 0 {
        let account = state.get_or_create(&pool);
        account.balance = account.balance.saturating_sub(paid);
        state.mark_dirty(&pool);
    }
    paid
}

/// Carve the work lane's share out of the validator payouts and pay it to
/// the work-lane members by the work credit they earned; the credits start
/// again from zero. Without credited members nothing is carved. Returns what
/// was paid.
fn pay_work_lane_share(
    state: &mut crate::core::account::AccountState,
    payouts: &mut [(Address, u64)],
    chain_id: u64,
) -> u64 {
    let credited: Vec<([u8; 32], u128)> = state
        .settlement
        .work_lane
        .members
        .iter()
        .filter(|(_, m)| m.work_credit > 0)
        .map(|(id, m)| (*id, m.work_credit))
        .collect();
    for member in state.settlement.work_lane.members.values_mut() {
        member.work_credit = 0;
    }
    let total_credit: u128 = credited.iter().map(|(_, c)| *c).sum();
    if total_credit == 0 {
        return 0;
    }
    let bps =
        crate::consensus::ldf::params::LdfParams::for_chain(chain_id).work_share_of_consensus_bps;
    let mut work_total = 0u64;
    for (_, amount) in payouts.iter_mut() {
        let cut = u64::try_from(crate::consensus::ldf::lock::penalty(
            u128::from(*amount),
            bps,
        ))
        .unwrap_or(0);
        *amount = amount.saturating_sub(cut);
        work_total = work_total.saturating_add(cut);
    }
    let mut paid = 0u64;
    let last = credited.len().saturating_sub(1);
    for (i, (id, credit)) in credited.iter().enumerate() {
        let share = if i == last {
            work_total.saturating_sub(paid)
        } else {
            u64::try_from(u128::from(work_total) * credit / total_credit).unwrap_or(0)
        };
        if share == 0 {
            continue;
        }
        if state.try_add_balance(&Address::from(*id), share).is_ok() {
            paid = paid.saturating_add(share);
        }
    }
    paid
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The testnet chain: the profile these payouts were measured under.
    const TEST_CHAIN_ID: u64 = 45_261;

    fn addr(byte: u8) -> Address {
        Address::from([byte; 32])
    }

    #[test]
    fn reward_pool_default_schedule_valid() {
        let schedule = RewardPoolSchedule::default();
        assert!(schedule.validate().is_ok());
        assert_eq!(schedule.validation_reward_pool, bud(10_000_000));
        assert_eq!(schedule.treasury_pool, bud(2_000_000));
    }

    #[test]
    fn reward_pool_rejects_zero_epochs() {
        let schedule = RewardPoolSchedule {
            validation_pool_epochs: 0,
            ..Default::default()
        };
        assert_eq!(
            schedule.validate(),
            Err(RewardPoolError::EmptyEpochSchedule)
        );
    }

    #[test]
    fn reward_pool_rejects_pool_over_fixed_supply() {
        let schedule = RewardPoolSchedule {
            validation_reward_pool: BUD_TOTAL_SUPPLY,
            treasury_pool: 1,
            ..Default::default()
        };
        assert_eq!(
            schedule.validate(),
            Err(RewardPoolError::PoolExceedsFixedSupply)
        );
    }

    #[test]
    fn reward_pool_conserves_budget() {
        let schedule = RewardPoolSchedule {
            validation_reward_pool: 100,
            validation_pool_epochs: 10,
            treasury_pool: 0,
            reward_pool_start_epoch: 0,
        };
        // The epoch budget is 10; the consensus share of it is 4. The 70 / 30
        // split rounds to 2 and 1, and the remainder of 1 goes to the first
        // address.
        let payouts = reward_for_epoch(schedule, 0, 100, &[(addr(2), 30), (addr(1), 70)]);
        assert_eq!(payouts.iter().map(|(_, paid)| *paid).sum::<u64>(), 4);
        assert_eq!(payouts, vec![(addr(1), 3), (addr(2), 1)]);
    }

    #[test]
    fn reward_pool_rounding_remainder_deterministic() {
        let schedule = RewardPoolSchedule {
            validation_reward_pool: 100,
            validation_pool_epochs: 10,
            treasury_pool: 0,
            reward_pool_start_epoch: 0,
        };
        let payouts = reward_for_epoch(
            schedule,
            0,
            100,
            &[(addr(9), 1), (addr(1), 1), (addr(2), 1)],
        );
        assert_eq!(payouts.iter().map(|(_, paid)| *paid).sum::<u64>(), 4);
        assert_eq!(payouts[0], (addr(1), 2));
        assert_eq!(payouts[1], (addr(2), 1));
        assert_eq!(payouts[2], (addr(9), 1));
    }

    /// The pool splits 40 / 50 / 10 and the three parts always add back up:
    /// a remainder that vanished would burn supply the schedule had already
    /// committed to the pool.
    #[test]
    fn pool_split_is_40_50_10() {
        let budget = bud(10_000);
        let split = split_budget(budget);
        assert_eq!(split.consensus, bud(4_000));
        assert_eq!(split.storage, bud(5_000));
        assert_eq!(split.repair_relay, bud(1_000));
        assert_eq!(
            split.consensus + split.storage + split.repair_relay,
            budget,
            "the split must not lose a base unit"
        );

        // Seven atoms cannot be split by ten millionths without rounding:
        // 2 and 3 are the floors, and the repair share absorbs the last two.
        let odd = split_budget(7);
        assert_eq!(odd.consensus, 2);
        assert_eq!(odd.storage, 3);
        assert_eq!(odd.repair_relay, 2);
        assert_eq!(odd.consensus + odd.storage + odd.repair_relay, 7);

        // The shares follow the schedule's per-epoch budget, capped by what
        // the pool still holds.
        let schedule = RewardPoolSchedule {
            validation_reward_pool: bud(1_000),
            validation_pool_epochs: 10,
            treasury_pool: 0,
            reward_pool_start_epoch: 0,
        };
        assert_eq!(storage_share_for(0, &schedule, bud(1_000)), bud(50));
        assert_eq!(storage_share_for(0, &schedule, bud(60)), bud(30));
        let before_start = RewardPoolSchedule {
            reward_pool_start_epoch: 10,
            ..Default::default()
        };
        assert_eq!(storage_share_for(9, &before_start, bud(1_000)), 0);
    }

    #[test]
    fn reward_pool_halts_before_start_or_empty() {
        let schedule = RewardPoolSchedule {
            reward_pool_start_epoch: 10,
            ..Default::default()
        };
        assert!(reward_for_epoch(schedule, 9, 100, &[(addr(1), 1)]).is_empty());
        assert!(reward_for_epoch(schedule, 10, 0, &[(addr(1), 1)]).is_empty());
    }

    #[test]
    fn reward_pool_ignores_zero_stake() {
        let schedule = RewardPoolSchedule {
            validation_reward_pool: 100,
            validation_pool_epochs: 10,
            treasury_pool: 0,
            reward_pool_start_epoch: 0,
        };
        let payouts = reward_for_epoch(schedule, 0, 100, &[(addr(1), 0), (addr(2), 5)]);
        assert_eq!(payouts, vec![(addr(2), 4)]);
    }

    fn funded_state(validators: &[(u8, u64, bool)]) -> crate::core::account::AccountState {
        let mut state = crate::core::account::AccountState::new();
        state.add_balance(&reward_pool_account(), bud(1_000));
        for (byte, stake, jailed) in validators {
            state.add_validator(addr(*byte), *stake);
            let v = state.get_validator_mut(&addr(*byte)).expect("added");
            v.active = true;
            v.jailed = *jailed;
        }
        state
    }

    #[test]
    fn an_epoch_moves_its_budget_from_the_pool_to_the_validators_by_stake() {
        let schedule = RewardPoolSchedule {
            validation_reward_pool: bud(100),
            validation_pool_epochs: 10,
            treasury_pool: 0,
            reward_pool_start_epoch: 0,
        };
        // Above the registry's `min_stake`, because a validator that is too
        // small to register is not an active member and earns nothing - the
        // payout reads the registry, not the validator table.
        let mut state = funded_state(&[(1, 3_000, false), (2, 1_000, false), (3, 1_000, true)]);
        let before = state.get_balance(&reward_pool_account())
            + state.get_balance(&addr(1))
            + state.get_balance(&addr(2))
            + state.get_balance(&addr(3));
        let paid = pay_epoch(&mut state, &schedule, 0, TEST_CHAIN_ID);
        // The epoch budget is 10 BUD; the consensus share of it is 4 BUD.
        assert_eq!(paid, bud(4));
        // 3:1 by stake; the jailed validator is paid nothing.
        assert_eq!(state.get_balance(&addr(1)), bud(4) * 3 / 4);
        assert_eq!(state.get_balance(&addr(2)), bud(4) / 4);
        assert_eq!(state.get_balance(&addr(3)), 0);
        let after = state.get_balance(&reward_pool_account())
            + state.get_balance(&addr(1))
            + state.get_balance(&addr(2))
            + state.get_balance(&addr(3));
        assert_eq!(before, after, "the pool pays, nothing is minted");
    }

    #[test]
    fn delegation_rewards_are_split_after_validator_commission() {
        let validator = addr(1);
        let delegator = addr(2);
        let pool = reward_pool_account();
        let mut state = crate::core::account::AccountState::new();
        state.add_validator(validator, 1_000);
        // Set during epoch 0, so it prices epoch 1: the rate is prospective.
        // Set before the delegation exists, because the registry caps a first
        // rate at `max_commission_change_ppm_per_epoch` (1 %) once stake is
        // delegated; the 10 % rate below is what the split is measured
        // against, not what the cap would allow a validator with delegators
        // to take in one epoch.
        state.set_validator_commission(&validator, 100_000).unwrap();
        state.add_balance(&delegator, 100);
        state
            .delegate_to_validator(&delegator, &validator, 100)
            .unwrap();
        state.epoch_index = 1;
        state.add_balance(&pool, 1_100);
        let schedule = RewardPoolSchedule {
            validation_reward_pool: 1_100,
            validation_pool_epochs: 1,
            treasury_pool: 0,
            reward_pool_start_epoch: 1,
        };
        // The epoch budget is 1,100; the consensus share of it is 440, and the
        // other 660 stay in the pool.
        assert_eq!(pay_epoch(&mut state, &schedule, 1, TEST_CHAIN_ID), 440);
        // The delegated share is 40; 10% is commission, so the validator
        // receives its 400 self share plus 4. The delegator's 36 is a
        // claimable debt until the delegator signs a claim.
        assert_eq!(state.get_balance(&validator), 404);
        assert_eq!(state.get_balance(&delegator), 0);
        assert_eq!(state.registry.claimable_reward(delegator, validator), 36);
        assert_eq!(
            state
                .claim_delegator_rewards(&delegator, &validator)
                .unwrap(),
            36
        );
        assert_eq!(state.get_balance(&delegator), 36);
        assert_eq!(state.get_balance(&pool), 660);
    }

    /// Rewards nobody claims fill the table, and the delegators of a whole
    /// validator went unpaid for it. Without a place their shares go straight
    /// to their balances.
    #[test]
    fn a_full_claim_table_costs_no_delegator_its_reward() {
        let (validator, delegator) = (addr(1), addr(2));
        let mut state = crate::core::account::AccountState::new();
        state.add_validator(validator, 1_000);
        state.add_balance(&delegator, 100);
        state
            .delegate_to_validator(&delegator, &validator, 100)
            .unwrap();
        let unclaimed: Vec<(Address, u64)> = (0..crate::registry::permissionless::MAX_DELEGATIONS)
            .map(|n| {
                let mut who = [0xD7; 32];
                who[..8].copy_from_slice(&(n as u64).to_be_bytes());
                (Address::from(who), 1)
            })
            .collect();
        state
            .registry
            .credit_claimable_rewards(addr(9), &unclaimed)
            .unwrap();
        state.epoch_index = 1;
        state.add_balance(&reward_pool_account(), 1_100);
        let schedule = RewardPoolSchedule {
            validation_reward_pool: 1_100,
            validation_pool_epochs: 1,
            treasury_pool: 0,
            reward_pool_start_epoch: 1,
        };
        let committed = state.total_bud_committed();
        assert_eq!(pay_epoch(&mut state, &schedule, 1, TEST_CHAIN_ID), 440);
        assert_eq!(state.get_balance(&validator), 400);
        assert_eq!(state.get_balance(&delegator), 40);
        assert_eq!(state.registry.claimable_reward(delegator, validator), 0);
        assert_eq!(state.total_bud_committed(), committed);
    }

    /// A delegator's reward leaves the pool at the epoch close and reaches a
    /// balance only when claimed. In between it is still issued supply: the
    /// committed total and the issuance headroom stand still across the
    /// payout and across the claim.
    #[test]
    fn an_unclaimed_delegator_reward_still_counts_against_the_supply_cap() {
        let validator = addr(1);
        let delegator = addr(2);
        let pool = reward_pool_account();
        let mut state = crate::core::account::AccountState::new();
        state.add_validator(validator, 1_000);
        state.set_validator_commission(&validator, 100_000).unwrap();
        state.add_balance(&delegator, 100);
        state
            .delegate_to_validator(&delegator, &validator, 100)
            .unwrap();
        state.epoch_index = 1;
        state.add_balance(&pool, 1_100);
        let schedule = RewardPoolSchedule {
            validation_reward_pool: 1_100,
            validation_pool_epochs: 1,
            treasury_pool: 0,
            reward_pool_start_epoch: 1,
        };
        let committed = state.total_bud_committed();
        let headroom = state.supply_capacity_remaining();
        assert_eq!(pay_epoch(&mut state, &schedule, 1, TEST_CHAIN_ID), 440);
        assert_eq!(state.registry.claimable_reward(delegator, validator), 36);
        assert_eq!(state.total_bud_committed(), committed);
        assert_eq!(state.supply_capacity_remaining(), headroom);
        state
            .claim_delegator_rewards(&delegator, &validator)
            .unwrap();
        assert_eq!(state.total_bud_committed(), committed);
        assert_eq!(state.supply_capacity_remaining(), headroom);
    }

    /// A reprice is prospective: a commission set in the block that closes an
    /// epoch does not tax the delegated share of rewards that already accrued.
    #[test]
    fn a_commission_set_in_the_closing_epoch_does_not_price_that_epoch() {
        let validator = addr(1);
        let delegator = addr(2);
        let pool = reward_pool_account();
        let mut state = crate::core::account::AccountState::new();
        state.add_validator(validator, 1_000);
        // The epoch being closed is 0; the new rate starts at epoch 1. As
        // above, the rate is set while nothing is delegated: the per-epoch
        // change cap bounds a first rate only for a validator that already
        // holds delegations, and what this test measures is the epoch the
        // rate starts pricing.
        state.set_validator_commission(&validator, 100_000).unwrap();
        state.add_balance(&delegator, 100);
        state
            .delegate_to_validator(&delegator, &validator, 100)
            .unwrap();
        assert_eq!(state.registry.validator_commission_ppm_at(&validator, 0), 0);
        assert_eq!(
            state.registry.validator_commission_ppm_at(&validator, 1),
            100_000
        );
        state.add_balance(&pool, 1_100);
        let schedule = RewardPoolSchedule {
            validation_reward_pool: 1_100,
            validation_pool_epochs: 1,
            treasury_pool: 0,
            reward_pool_start_epoch: 0,
        };
        // The consensus share of the 1,100 budget is 440.
        assert_eq!(pay_epoch(&mut state, &schedule, 0, TEST_CHAIN_ID), 440);
        // No commission was in force for epoch 0, so the whole delegated
        // share of 40 is the delegator's claim and the validator keeps 400.
        assert_eq!(state.get_balance(&validator), 400);
        assert_eq!(state.registry.claimable_reward(delegator, validator), 40);
    }

    #[test]
    fn an_empty_pool_pays_nothing() {
        let schedule = RewardPoolSchedule::default();
        let mut state = funded_state(&[(1, 300, false)]);
        let pool = reward_pool_account();
        let balance = state.get_balance(&pool);
        let account = state.get_or_create(&pool);
        account.balance = 0;
        assert_eq!(pay_epoch(&mut state, &schedule, 0, TEST_CHAIN_ID), 0);
        assert_eq!(state.get_balance(&addr(1)), 0);
        assert!(balance > 0);
    }

    /// The 40 / 50 / 10 decision is exact on a round budget.
    #[test]
    fn pool_split_is_40_50_10_suite() {
        let budget = bud(100);
        let split = split_epoch_budget(budget);
        assert_eq!(split.consensus, bud(40));
        assert_eq!(split.storage, bud(50));
        assert_eq!(split.repair_and_relay, bud(10));
        assert_eq!(split.total(), budget);
    }

    /// The split never creates or loses an atom, whatever the remainder.
    #[test]
    fn pool_split_conserves_every_remainder() {
        for budget in 0u64..1_000 {
            let split = split_epoch_budget(budget);
            assert_eq!(split.total(), budget, "budget {budget}");
            assert!(split.consensus <= budget);
            assert!(split.repair_and_relay <= split.storage);
        }
        let largest = split_epoch_budget(u64::MAX);
        assert_eq!(largest.total(), u64::MAX);
    }

    /// The interface the storage reward interface reads returns exactly the storage share of the
    /// same budget, both for the default and for a caller-supplied schedule.
    #[test]
    fn storage_share_is_the_storage_part_of_the_epoch_budget() {
        let schedule = RewardPoolSchedule::default();
        assert_eq!(DEFAULT_POOL_SCHEDULE, schedule);
        let remaining = DEFAULT_VALIDATION_REWARD_POOL;
        for epoch in [0u64, 1, 99_999] {
            let budget = schedule.per_epoch_budget(epoch, remaining);
            let expected = split_epoch_budget(budget).storage;
            assert_eq!(storage_share(epoch), expected, "epoch {epoch}");
            assert_eq!(storage_share_for(epoch, &schedule, remaining), expected);
        }
        assert_eq!(storage_share(100_000), 0, "the schedule is closed");
        assert_eq!(storage_share_for(100_000, &schedule, remaining), 0);
        // A spent pool has no storage share, and a future start epoch has no
        // budget until the schedule opens.
        assert_eq!(storage_share_for(0, &schedule, 0), 0);
        let late = RewardPoolSchedule {
            reward_pool_start_epoch: 10,
            ..Default::default()
        };
        assert_eq!(storage_share_for(9, &late, remaining), 0);
    }

    #[test]
    fn pay_epoch_clamps_delegated_share_when_validator_stake_shrunk() {
        let validator = addr(1);
        let delegator = addr(2);
        let pool = reward_pool_account();
        let mut state = crate::core::account::AccountState::new();
        state.add_validator(validator, 1_000);
        state.set_validator_commission(&validator, 100_000).unwrap();
        state.add_balance(&delegator, 5_000);
        state
            .delegate_to_validator(&delegator, &validator, 5_000)
            .unwrap();
        state.add_balance(&pool, 1_000);
        // Simulate a partial stake reduction leaving validator.stake < delegated.
        state.validators.get_mut(&validator).unwrap().stake = 500;

        let schedule = RewardPoolSchedule {
            validation_reward_pool: 1_000,
            validation_pool_epochs: 2,
            treasury_pool: 0,
            reward_pool_start_epoch: 0,
        };
        // Epoch 1 pays a budget of 500 and a consensus share of 200. The
        // validator's own stake is 500 while its delegators still hold 5,000,
        // so an uncapped split would hand the delegators 2,000 and mint 1,800
        // atoms that the pool never held.
        let paid = pay_epoch(&mut state, &schedule, 1, TEST_CHAIN_ID);
        assert_eq!(paid, 200);
        assert_eq!(state.get_balance(&validator), 20);
        assert_eq!(state.registry.claimable_reward(delegator, validator), 180);
        assert_eq!(state.get_balance(&pool), 800);
    }

    #[test]
    fn a_seat_that_missed_the_closing_epoch_earns_no_consensus_share() {
        let producer = addr(3);
        let idler = addr(4);
        let pool = reward_pool_account();
        let mut state = crate::core::account::AccountState::new();
        state.add_validator(producer, 1_000);
        state.add_validator(idler, 1_000);
        state.add_balance(&pool, 1_000);
        // Liveness records the closing epoch before the payout runs: the
        // idler missed it, the producer served it.
        let expected = [producer, idler];
        let params = crate::registry::params::RegistryParams::default();
        state
            .liveness
            .record_epoch(1, &expected, |a| *a == producer, &params);

        let schedule = RewardPoolSchedule {
            validation_reward_pool: 1_000,
            validation_pool_epochs: 4,
            treasury_pool: 0,
            reward_pool_start_epoch: 0,
        };
        let producer_before = state.get_balance(&producer);
        let idler_before = state.get_balance(&idler);
        let paid = pay_epoch(&mut state, &schedule, 1, TEST_CHAIN_ID);
        assert!(paid > 0, "the serving seat is paid");
        assert!(
            state.get_balance(&producer) > producer_before,
            "the producer collects the consensus share"
        );
        assert_eq!(
            state.get_balance(&idler),
            idler_before,
            "a seat with an open miss streak earns nothing for the epoch it missed"
        );

        // Serving the next epoch clears the streak and restores the share.
        state.liveness.record_epoch(2, &expected, |_| true, &params);
        let idler_mid = state.get_balance(&idler);
        pay_epoch(&mut state, &schedule, 2, TEST_CHAIN_ID);
        assert!(
            state.get_balance(&idler) > idler_mid,
            "participation resumes the payout"
        );
    }
}
