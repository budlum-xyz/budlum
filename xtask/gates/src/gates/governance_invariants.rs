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
    "the_eleven_finality_guardrails_are_hard_and_present",
    "a_registry_missing_a_finality_guardrail_is_refused",
    "guardrail_one_refuses_every_quorum_below_two_thirds",
    "guardrail_two_refuses_single_lane_finality",
    "guardrail_three_never_lets_both_history_checks_go",
    "guardrail_four_keeps_lane_and_lattice_signatures_out_of_proofs",
    "guardrail_five_keeps_the_hash_family_in_the_minimum_policy",
    "guardrail_six_keeps_algebraic_hashes_off_long_lived_paths",
    "guardrail_seven_gives_no_fixed_key_finality_authority",
    "guardrail_eight_keeps_the_finality_domain_enabled",
    "no_source_can_disable_the_finality_domain",
    "guardrail_nine_refuses_values_outside_the_coded_bounds",
    "guardrail_ten_allows_one_signer_per_lane_only",
    "guardrail_eleven_passes_no_decision_with_an_empty_lane",
];

pub fn run(_root: &Path, log: &Path) -> Result<String, String> {
    super::named_tests::check_log(log, TESTS, "Governance invariant")
}

pub fn self_test() -> Result<String, String> {
    super::named_tests::self_test(TESTS, "Governance invariant")
}
