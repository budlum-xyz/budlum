//! $BUD tokenomics: genesis supply, distribution, vesting and burn schedules.
//!
//! Scope: ONLY genesis supply, distribution, team vesting and the two
//! Burn mechanisms. `PoSV` consensus, $LUM, launchpad/presale are explicitly out
//! Of scope (separate future work).
//!
//! ## Key facts grounded in the existing codebase (research)
//! - Balances are `u64` (`core::account::Account::balance`). With **6 decimals**
//!   The total supply 100M × 10^6 = 10^14 fits comfortably (u64 max ≈ 1.8e19).
//!   18 decimals would need 10^26 and would NOT fit u64 - hence 6 decimals.
//! - There is **no `total_supply` field**; supply is the implicit sum of all
//!   Balances. Burns are real: fees are `saturating_sub`'d from a balance and
//!   Added nowhere (`slashing_report_fee`, `proof_submission_fee`).
//!   The timed reserve burn and the metabolic burn here reuse that same "reduce
//!   A balance, credit nothing" model - no new mint path is introduced.
//! - Validator income is fee-only: block and epoch emissions are disabled.
//!   The producer receives `tx.fee - metabolic_burn` exactly once per included
//!   Transaction. The legacy `block_reward` field is wire/snapshot compatibility
//!   Metadata and cannot mint supply.
//!
//! Convenience: exposed for CLI, RPC, SDK, and multi-VM runtime callers.

pub mod pool_deposit;
pub mod reward_pool;

use crate::core::address::Address;
use serde::{Deserialize, Serialize};

/// Decimal places for $BUD. Chosen as 6 so 100M whole tokens fit in `u64`.
pub const BUD_DECIMALS: u32 = 6;

/// Smallest-unit multiplier: 1 whole $BUD = 10^`BUD_DECIMALS` base units.
pub const BUD_UNIT: u64 = 1_000_000; // 10^6

/// Total genesis supply in base units: 100,000,000 $BUD.
pub const BUD_TOTAL_SUPPLY: u64 = 100_000_000 * BUD_UNIT; // 1e14

/// Convert whole $BUD to base units.
#[must_use]
pub const fn bud(whole: u64) -> u64 {
    whole * BUD_UNIT
}

/// Basis-point denominator for Network Security Pool splits.
pub const REWARD_SHARE_BPS_SCALE: u64 = 10_000;

/// Network Security Pool share allocated to Full consensus validators (40%).
pub const CONSENSUS_REWARD_SHARE_BPS: u64 = 4_000;

/// Network Security Pool share allocated to custody share holders across all classes (50%).
pub const STORAGE_REWARD_SHARE_BPS: u64 = 5_000;

/// Network Security Pool share allocated to Full repair and active relay work (10%).
pub const REPAIR_RELAY_REWARD_SHARE_BPS: u64 = 1_000;

const _: () = assert!(
    CONSENSUS_REWARD_SHARE_BPS + STORAGE_REWARD_SHARE_BPS + REPAIR_RELAY_REWARD_SHARE_BPS
        == REWARD_SHARE_BPS_SCALE
);

/// Read the 50% custody share out of an epoch's Network Security Pool budget `P_e`.
#[must_use]
pub const fn epoch_storage_reward_share(epoch_pool_budget: u64) -> u64 {
    ((epoch_pool_budget as u128) * (STORAGE_REWARD_SHARE_BPS as u128)
        / (REWARD_SHARE_BPS_SCALE as u128)) as u64
}

/// Convenience: read the 40% consensus share out of an epoch's Network Security Pool budget `P_e`.
#[must_use]
pub const fn epoch_consensus_reward_share(epoch_pool_budget: u64) -> u64 {
    ((epoch_pool_budget as u128) * (CONSENSUS_REWARD_SHARE_BPS as u128)
        / (REWARD_SHARE_BPS_SCALE as u128)) as u64
}

/// Convenience: read the 10% repair-and-relay share out of `P_e`, absorbing rounding dust so the
/// three shares sum to `epoch_pool_budget` with zero created or lost base units.
#[must_use]
pub const fn epoch_repair_relay_reward_share(epoch_pool_budget: u64) -> u64 {
    epoch_pool_budget
        .saturating_sub(epoch_consensus_reward_share(epoch_pool_budget))
        .saturating_sub(epoch_storage_reward_share(epoch_pool_budget))
}

/// Time-based team vesting schedule (Option B - standard cliff + linear).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VestingSchedule {
    /// Total amount subject to vesting (base units).
    pub total: u64,
    /// Epoch at which vesting accounting starts (genesis epoch).
    pub start_epoch: u64,
    /// Number of epochs before ANY tokens unlock (cliff).
    pub cliff_epochs: u64,
    /// Number of epochs over which the full amount unlocks linearly, measured
    /// From `start_epoch` (must be >= `cliff_epochs`).
    pub duration_epochs: u64,
}

impl VestingSchedule {
    /// Amount unlocked (cumulative) by `epoch`. Zero before the cliff; linear
    /// Afterwards; fully unlocked at/after `start_epoch + duration_epochs`.
    ///
    /// The cliff is checked first. A schedule with `duration_epochs: 0` and a
    /// nonzero cliff unlocks everything at the cliff, not at genesis: the
    /// zero-duration shortcut is for the no-schedule case, and it used to
    /// bypass the cliff.
    #[must_use]
    pub(crate) fn unlocked_at(&self, epoch: u64) -> u64 {
        if epoch < self.start_epoch.saturating_add(self.cliff_epochs) {
            return 0;
        }
        if self.duration_epochs == 0 {
            return self.total;
        }
        let elapsed = epoch.saturating_sub(self.start_epoch);
        if elapsed >= self.duration_epochs {
            return self.total;
        }
        // Linear from start (not from cliff): cumulative == total * elapsed/duration.
        ((u128::from(self.total) * u128::from(elapsed)) / u128::from(self.duration_epochs)) as u64
    }

    /// Amount still locked at `epoch`.
    #[must_use]
    pub fn locked_at(&self, epoch: u64) -> u64 {
        self.total.saturating_sub(self.unlocked_at(epoch))
    }
}

/// Governance/config-tunable tokenomics parameters (NOT hard-coded), mirroring
/// The `RegistryParams` pattern from earlier turns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenomicsParams {
    pub community: u64,
    pub liquidity: u64,
    pub ecosystem: u64,
    pub team: u64,
    pub burn_reserve: u64,

    /// Number of epochs that constitute one "year" for the timed reserve burn.
    pub epochs_per_year: u64,
    /// Annual fraction of the ORIGINAL burn reserve to burn each year, scaled by
    /// `FIXED_POINT_SCALE` (e.g. `FIXED_POINT_SCALE/10` == 10%/yr).
    pub annual_burn_ratio_fixed: u64,

    /// Team vesting.
    pub team_cliff_epochs: u64,
    pub team_vesting_epochs: u64,

    /// Metabolic (per-transaction) burn: fraction of each tx fee burned, scaled
    /// By `FIXED_POINT_SCALE`. Low/symbolic default; real value is a separate
    /// Economic-modelling turn.
    pub tx_fee_burn_ratio_fixed: u64,

    /// Legacy snapshot/genesis field. Runtime emission is disabled; validators
    /// Earn only flat transaction fees minus metabolic burn.
    pub block_reward: u64,

    /// Slot and epoch geometry behind [`Self::seconds_per_year`].
    pub slot_duration_secs: u64,
    pub epoch_length_slots: u64,
    /// Legacy genesis field, like `block_reward`: nothing pays a yield on
    /// stake. Validators earn fees and the epoch budget of the reward pool.
    pub validator_annual_yield_ratio_fixed: u64,
}

impl Default for TokenomicsParams {
    fn default() -> Self {
        use crate::core::chain_config::FIXED_POINT_SCALE;
        Self {
            community: bud(10_000_000),
            liquidity: bud(10_000_000),
            ecosystem: bud(20_000_000),
            team: bud(20_000_000),
            burn_reserve: bud(40_000_000),
            // Devnet: keep "a year" short enough to test; mainnet raises via
            // Governance. EPOCH_LEN-agnostic - this is epochs, not wall-clock.
            epochs_per_year: 1000,
            // 10% of the original 40M reserve per year → reserve exhausted after
            // ~10 years of *reserve* burns (doc suggested a 5yr/40M schedule;
            // Exact rate is a parameter, tunable).
            annual_burn_ratio_fixed: FIXED_POINT_SCALE / 10,
            // Team: 1-year cliff, 4-year linear (in epochs).
            team_cliff_epochs: 1000,
            team_vesting_epochs: 4000,
            // Metabolic burn: 1% of each tx fee, symbolic default.
            tx_fee_burn_ratio_fixed: FIXED_POINT_SCALE / 100,
            // Legacy wire value; Executor never mints it.
            block_reward: 50,

            // Legacy wire value; no code pays it.
            validator_annual_yield_ratio_fixed: (FIXED_POINT_SCALE * 5) / 100, // 5% APY
            slot_duration_secs: 10, // 10 seconds per slot
            epoch_length_slots: 32, // 32 slots per epoch
        }
    }
}

impl TokenomicsParams {
    /// Wall-clock seconds represented by one canonical tokenomics epoch.
    #[must_use]
    pub(crate) fn seconds_per_epoch(&self) -> u64 {
        self.slot_duration_secs
            .max(1)
            .saturating_mul(self.epoch_length_slots.max(1))
    }

    /// Wall-clock seconds represented by one annual reserve-burn period.
    #[must_use]
    pub fn seconds_per_year(&self) -> u64 {
        self.epochs_per_year
            .max(1)
            .saturating_mul(self.seconds_per_epoch())
    }

    /// Sum of all category allocations - must equal [`BUD_TOTAL_SUPPLY`].
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.community
            .saturating_add(self.liquidity)
            .saturating_add(self.ecosystem)
            .saturating_add(self.team)
            .saturating_add(self.burn_reserve)
    }

    /// True iff allocations sum to exactly the fixed total supply.
    #[must_use]
    pub const fn is_balanced(&self) -> bool {
        self.total() == BUD_TOTAL_SUPPLY
    }

    /// Team vesting schedule anchored at `genesis_epoch` (usually 0).
    #[must_use]
    pub const fn team_vesting(&self, genesis_epoch: u64) -> VestingSchedule {
        VestingSchedule {
            total: self.team,
            start_epoch: genesis_epoch,
            cliff_epochs: self.team_cliff_epochs,
            duration_epochs: self.team_vesting_epochs,
        }
    }

    #[must_use]
    pub fn annual_burn_amount(&self) -> u64 {
        use crate::core::chain_config::FIXED_POINT_SCALE;
        // No `as u64` truncation. With the ratio capped
        // the quotient cannot exceed the reserve; the fallback says exactly
        // that rather than silently wrapping.
        let ratio = self.annual_burn_ratio_fixed.min(FIXED_POINT_SCALE);
        let amount =
            (u128::from(self.burn_reserve) * u128::from(ratio)) / u128::from(FIXED_POINT_SCALE);
        u64::try_from(amount).unwrap_or(self.burn_reserve)
    }

    /// The metabolic burn taken from a single `fee`.
    #[must_use]
    pub fn metabolic_burn(&self, fee: u64) -> u64 {
        use crate::core::chain_config::FIXED_POINT_SCALE;
        // Same rule - a burn can never exceed the fee it comes
        // from, and the arithmetic says so instead of truncating.
        let ratio = self.tx_fee_burn_ratio_fixed.min(FIXED_POINT_SCALE);
        let amount = (u128::from(fee) * u128::from(ratio)) / u128::from(FIXED_POINT_SCALE);
        u64::try_from(amount).unwrap_or(fee)
    }
}

/// Genesis addresses for the tokenomics allocation accounts.
///
/// In a real deployment these come from the genesis config; here they are
/// derived deterministically from a low reserved-address range for the
/// on-chain reserve pool (the burn reserve must live in an account so it can
/// be burned from).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenomicsAddresses {
    pub community: Address,
    pub liquidity: Address,
    pub ecosystem: Address,
    pub team: Address,
    pub burn_reserve: Address,
}

impl TokenomicsAddresses {
    /// Deterministic reserved addresses (`0xB0_D0_00..` range) for devnet/testing.
    /// Production genesis must pass ceremony-controlled destinations. This
    /// Address bundle does not by itself encode or prove a multisig policy.
    #[must_use]
    pub fn reserved() -> Self {
        let mk = |tag: u8| {
            let mut a = [0u8; 32];
            a[0] = 0xB0;
            a[1] = 0xD0; // "BUD-ish" marker
            a[2] = tag;
            Address::from(a)
        };
        Self {
            community: mk(1),
            liquidity: mk(2),
            ecosystem: mk(3),
            team: mk(4),
            burn_reserve: mk(5),
        }
    }
}

/// Builds the $BUD genesis allocation set (address → base-unit amount) from the
/// Parameters and reserved addresses. The sum equals [`BUD_TOTAL_SUPPLY`].
///
/// Genesis lock model (decision):
/// - Liquidity + Community: immediately liquid at genesis.
/// - Ecosystem: allocated to its account (treated as locked/governed off this
///   Module's scope - held in a distinct account).
/// - Team: allocated to the team account but subject to [`VestingSchedule`]
///   (see [`TokenomicsParams::team_vesting`]); consumers enforce vesting when
///   Moving funds.
/// - `BurnReserve`: held in the reserve account, consumed by the timed burn.
///
/// # Errors
///
/// Refuses a configuration whose allocations do not sum to
/// [`BUD_TOTAL_SUPPLY`]: seeding it would mint a supply other than the one
/// every other tokenomics rule assumes.
pub fn genesis_allocations(
    params: &TokenomicsParams,
    addrs: &TokenomicsAddresses,
) -> Result<Vec<(Address, u64)>, String> {
    if !params.is_balanced() {
        return Err(format!(
            "tokenomics allocations sum to {} base units, not the fixed supply of {}",
            params.total(),
            BUD_TOTAL_SUPPLY
        ));
    }
    let slots = [
        addrs.community,
        addrs.liquidity,
        addrs.ecosystem,
        addrs.team,
        addrs.burn_reserve,
    ];
    let mut distinct = std::collections::BTreeSet::new();
    for addr in slots {
        if addr == Address::zero() {
            return Err("tokenomics genesis allocation address must be non-zero".to_string());
        }
        if !distinct.insert(addr) {
            return Err(
                "tokenomics genesis allocation addresses must be pairwise distinct".to_string(),
            );
        }
    }
    Ok(vec![
        (addrs.community, params.community),
        (addrs.liquidity, params.liquidity),
        (addrs.ecosystem, params.ecosystem),
        (addrs.team, params.team),
        (addrs.burn_reserve, params.burn_reserve),
    ])
}

/// Tracks the timed (time-triggered, NOT usage-triggered) reserve burn.
///
/// The reserve lives in an on-chain account (`burn_reserve` address). Each time
/// A new "year" boundary is crossed, `annual_burn_amount` is removed from that
/// Account and credited nowhere - a true burn that reduces total supply.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimedBurnState {
    /// Number of annual burns already executed.
    pub years_burned: u64,
    /// Cumulative amount burned from the reserve so far (base units).
    pub total_burned: u64,
}

impl TimedBurnState {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// How many annual burns SHOULD have happened by `current_epoch`, given the
    /// Genesis epoch and `epochs_per_year`. The epoch counter is the clock: it starts at
    /// zero at genesis, a block timestamp does not.
    #[must_use]
    pub const fn due_years(
        &self,
        genesis_epoch: u64,
        current_epoch: u64,
        epochs_per_year: u64,
    ) -> u64 {
        if epochs_per_year == 0 {
            return 0;
        }
        current_epoch.saturating_sub(genesis_epoch) / epochs_per_year
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn total_supply_fits_u64_and_matches() {
        assert_eq!(BUD_TOTAL_SUPPLY, 100_000_000 * 1_000_000);
        // Compile-time invariant: total supply well under u64::MAX so that
        // Balance arithmetic never overflows in any of the burn / mint
        // Paths (saturating_* still works if it does, but the constant
        // Is small enough to skip that worry entirely).
        const { assert!(BUD_TOTAL_SUPPLY < u64::MAX / 1000) };
    }

    #[test]
    fn default_distribution_is_balanced() {
        let p = TokenomicsParams::default();
        assert!(
            p.is_balanced(),
            "sum={} expected={}",
            p.total(),
            BUD_TOTAL_SUPPLY
        );
        assert_eq!(p.community, bud(10_000_000));
        assert_eq!(p.burn_reserve, bud(40_000_000));
    }

    #[test]
    fn vesting_cliff_then_linear() {
        let v = VestingSchedule {
            total: bud(20_000_000),
            start_epoch: 0,
            cliff_epochs: 1000,
            duration_epochs: 4000,
        };
        assert_eq!(v.unlocked_at(0), 0);
        assert_eq!(v.unlocked_at(999), 0); // before cliff
                                           // At cliff: linear-from-start => 1000/4000 = 25%.
        assert_eq!(v.unlocked_at(1000), bud(5_000_000));
        assert_eq!(v.unlocked_at(2000), bud(10_000_000));
        assert_eq!(v.unlocked_at(4000), bud(20_000_000));
        assert_eq!(v.unlocked_at(9999), bud(20_000_000)); // capped
        assert_eq!(v.locked_at(0), bud(20_000_000));
    }

    #[test]
    fn epoch_linear_vesting_unlocks_between_year_boundaries() {
        let v = VestingSchedule {
            total: bud(20_000_000),
            start_epoch: 0,
            cliff_epochs: 1000,
            duration_epochs: 4000,
        };

        assert_eq!(v.unlocked_at(1500), bud(7_500_000));
        assert_eq!(v.locked_at(1500), bud(12_500_000));
    }

    #[test]
    fn annual_burn_amount_is_ten_percent() {
        let p = TokenomicsParams::default();
        assert_eq!(p.annual_burn_amount(), bud(4_000_000)); // 10% of 40M
    }

    #[test]
    fn metabolic_burn_fraction() {
        let p = TokenomicsParams::default();
        assert_eq!(p.metabolic_burn(1000), 10); // 1%
    }

    #[test]
    fn due_years_progression() {
        let t = TimedBurnState::new();
        assert_eq!(t.due_years(0, 500, 1000), 0);
        assert_eq!(t.due_years(0, 1000, 1000), 1);
        assert_eq!(t.due_years(0, 3500, 1000), 3);
    }

    /// A zero-duration schedule still waits for its cliff.
    #[test]
    fn a_zero_duration_schedule_honours_the_cliff() {
        let v = VestingSchedule {
            total: bud(1_000),
            start_epoch: 10,
            cliff_epochs: 5,
            duration_epochs: 0,
        };
        assert_eq!(v.unlocked_at(0), 0);
        assert_eq!(v.unlocked_at(14), 0, "one epoch before the cliff");
        assert_eq!(v.unlocked_at(15), bud(1_000), "everything at the cliff");
    }

    /// An unbalanced configuration is refused before it seeds anything.
    #[test]
    fn genesis_allocations_refuse_an_unbalanced_configuration() {
        let mut params = TokenomicsParams::default();
        params.community += 1;
        let addrs = TokenomicsAddresses::reserved();
        let err = genesis_allocations(&params, &addrs).unwrap_err();
        assert!(err.contains("not the fixed supply"), "{err}");
        assert_eq!(
            genesis_allocations(&TokenomicsParams::default(), &addrs)
                .unwrap()
                .len(),
            5
        );
    }

    #[test]
    fn test_tokenomics_edge_cases_and_precision() {
        let params = TokenomicsParams::default();
        // Check 6-decimal scaling precision helpers
        assert_eq!(bud(1), 1_000_000);
        assert_eq!(params.total(), BUD_TOTAL_SUPPLY);

        // Vesting edge cases
        let v = VestingSchedule {
            total: bud(1_000_000),
            start_epoch: 10,
            cliff_epochs: 50,
            duration_epochs: 200,
        };
        // Before start
        assert_eq!(v.unlocked_at(5), 0);
        // During cliff (start + cliff = 60)
        assert_eq!(v.unlocked_at(59), 0);
        // At the cliff (start+cliff=60): the linear-from-start design (see the
        // unlocked_at doc) unlocks the accrued share, total*50/200.
        // (fix 2026-07-17: the earlier "0" expectation was a wrong model
        // assumption; mod.rs:82-96 is the lock on the documented behaviour.)
        assert_eq!(v.unlocked_at(60), bud(1_000_000) / 4);
        // Mid duration
        assert!(v.unlocked_at(160) > 0);
        // After full duration (10 + 200 = 210)
        assert_eq!(v.unlocked_at(300), bud(1_000_000));
        assert_eq!(v.locked_at(300), 0);
    }

    #[test]
    fn no_emission_invariant_fixed_supply_and_pool() {
        use crate::core::address::Address;
        use crate::tokenomics::reward_pool::{
            reward_for_epoch, RewardPoolSchedule, DEFAULT_VALIDATION_REWARD_POOL,
        };

        // ADR-001: a fixed 100M supply, NO emission. The genesis distribution
        // consumes exactly BUD_TOTAL_SUPPLY; rewards are paid from a
        // PRE-ALLOCATED pool and no new supply is created.
        let p = TokenomicsParams::default();
        assert!(
            p.is_balanced(),
            "genesis must allocate exactly the fixed supply"
        );
        assert_eq!(p.total(), BUD_TOTAL_SUPPLY);

        // Genesis validation reward pool must sit in the ADR-001 8-12% band.
        let pool_pct =
            u128::from(DEFAULT_VALIDATION_REWARD_POOL) * 100 / u128::from(BUD_TOTAL_SUPPLY);
        assert!(
            (8..=12).contains(&pool_pct),
            "validation reward pool {pool_pct}% outside ADR-001 8-12% band"
        );

        // Reward distribution draws from the pre-allocated pool and never mints
        // Beyond it (no-emission invariant at the payout level).
        let schedule = RewardPoolSchedule::default();
        let remaining = bud(10_000_000);
        let payouts = reward_for_epoch(
            schedule,
            0,
            remaining,
            &[
                (Address::from([1u8; 32]), 1_000_000),
                (Address::from([2u8; 32]), 3_000_000),
            ],
        );
        assert!(
            payouts.iter().map(|(_, paid)| *paid).sum::<u64>() <= remaining,
            "epoch payout must not mint beyond the pre-allocated pool"
        );
        assert!(
            schedule.validate().is_ok(),
            "default pools must stay within the fixed supply"
        );
    }
}
