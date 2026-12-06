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
    "guardrail_quorum_never_below_two_thirds",
    "guardrail_no_single_lane_finality",
    "guardrail_native_archive_off_only_in_proven",
    "guardrail_work_lane_signatures_stay_out_of_proofs",
    "guardrail_minimum_policy_keeps_a_hash_family",
    "guardrail_no_algebraic_hash_on_long_lived_paths",
    "guardrail_no_fixed_key_authority_over_finality",
    "guardrail_ldf_domain_never_disabled",
    "guardrail_parameters_stay_inside_coded_bounds",
];

pub fn run(_root: &Path, log: &Path) -> Result<String, String> {
    super::named_tests::check_log(log, TESTS, "Governance invariant")
}

pub fn self_test() -> Result<String, String> {
    super::named_tests::self_test(TESTS, "Governance invariant")
}
