//! Required named tests: economy invariant.
//!
//! Ported from scripts/check-*.sh as a member of the "required named tests"
//! family. The cargo test log must show every name in [`TESTS`] followed by
//! `ok`, or the gate fails naming the first missing test. Behaviour parity
//! with the shell gate is proven by the shared [`super::named_tests`]
//! self-test, which stages a fake log.

use std::path::Path;

pub(crate) const TESTS: &[&str] = &[
    "reward_pool_default_schedule_valid",
    "reward_pool_conserves_budget",
    "reward_pool_rounding_remainder_deterministic",
    "total_bud_committed_counts_stake_and_unbonding",
    "supply_capacity_remaining_uses_committed_denominator",
    "the_fee_floor_moves_at_most_an_eighth_per_block",
    "flat_fee_validation_uses_base_fee_floor",
    "flat_fee_rejects_priority_fee",
    "flat_fee_rejects_max_fee_divergence",
    "fee_field_tampering_invalidates_signature",
    "nonzero_block_reward_config_cannot_mint",
    "block_reward_is_disabled_even_below_supply_cap",
    "epoch_transition_does_not_mint_validator_yield",
    "governance_cannot_enable_block_emission",
    "flat_fee_block_credits_producer_once_after_metabolic_burn",
    "frac_attos_stays_below_1e12",
    "uel_bud_conservation",
];

pub fn run(_root: &Path, log: &Path) -> Result<String, String> {
    super::named_tests::check_log(log, TESTS, "Economy invariant")
}

pub fn self_test() -> Result<String, String> {
    super::named_tests::self_test(TESTS, "Economy invariant")
}
