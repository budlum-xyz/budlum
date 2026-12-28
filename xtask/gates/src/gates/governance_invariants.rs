//! Required named tests: governance invariant.
//!
//! Ported from scripts/check-*.sh as a member of the "required named tests"
//! family. The cargo test log must show every name in [`TESTS`] followed by
//! `ok`, or the gate fails naming the first missing test. Behaviour parity
//! with the shell gate is proven by the shared [`super::named_tests`]
//! self-test, which stages a fake log.

use std::path::Path;

pub(crate) const TESTS: &[&str] = &[
    "governance_rejects_non_whitelisted_parameter_proposal",
    "governance_rejects_invalid_parameter_value",
    "governance_sets_parameter_activation_timelock",
    "governance_records_vote_weight_snapshot",
    "governance_stake_transfer_cannot_double_count_vote_weight",
    "governance_parameter_update_waits_for_activation_epoch",
    "a_proposal_needs_two_thirds_of_each_lane_separately",
    "the_fifteen_finality_guardrails_are_hard_and_present",
    "a_registry_missing_a_finality_guardrail_is_refused",
    "guardrail_one_refuses_every_quorum_below_two_thirds",
    "guard_two_healthy_legs_passes",
    "guard_two_healthy_legs_rejects",
    "guardrail_three_never_lets_both_history_checks_go",
    "guard_only_lattice_leg_in_proofs_passes",
    "guard_only_lattice_leg_in_proofs_rejects",
    "guardrail_five_keeps_the_hash_family_in_the_minimum_policy",
    "guardrail_six_keeps_algebraic_hashes_off_long_lived_paths",
    "guard_heir_is_not_authority_passes",
    "guard_heir_is_not_authority_rejects",
    "guardrail_eight_keeps_the_finality_domain_enabled",
    "no_source_can_disable_the_finality_domain",
    "guardrail_nine_refuses_values_outside_the_coded_bounds",
    "guard_one_seal_per_lane_per_slot_passes",
    "guard_one_seal_per_lane_per_slot_rejects",
    "guard_no_empty_lane_counted_passes",
    "guard_no_empty_lane_counted_rejects",
    "guard_leak_needs_witness_passes",
    "guard_leak_needs_witness_rejects",
    "guard_stamped_block_needs_native_lock_passes",
    "guard_stamped_block_needs_native_lock_rejects",
    "guard_dead_leg_passes",
    "guard_dead_leg_rejects",
    "guard_living_lane_cannot_be_removed_passes",
    "guard_living_lane_cannot_be_removed_rejects",
];

pub fn run(_root: &Path, log: &Path) -> Result<String, String> {
    super::named_tests::check_log(log, TESTS, "Governance invariant")
}

pub fn self_test() -> Result<String, String> {
    super::named_tests::self_test(TESTS, "Governance invariant")
}
