//! Required named tests: the post-quantum core.
//!
//! The cargo test log of the PQ core job must show every name followed by
//! `ok`. The list carries the vector replays (NIST ACVP, Wycheproof, the
//! explicit bug vectors), the differential test between the two ML-DSA
//! libraries, the scheme registry, the context table, the account policy and
//! `PoA` authority signatures and the wiping tests. A vector set that is not replayed by a named test here
//! is not a required vector set (`tests/vectors/pq/README.md`).

use std::path::Path;

pub(crate) const TESTS: &[&str] = &[
    "pq_vectors_acvp_mldsa_keygen",
    "pq_vectors_acvp_mldsa_siggen",
    "pq_vectors_acvp_mldsa_sigver",
    "pq_vectors_wycheproof_mldsa",
    "pq_vectors_acvp_slhdsa_keygen",
    "pq_vectors_acvp_slhdsa_sigver",
    "pq_vectors_acvp_slhdsa_siggen",
    "pq_vectors_bug_control_signature_verifies",
    "pq_vectors_bug_duplicate_hint_index",
    "pq_vectors_bug_decreasing_hint_indices",
    "pq_vectors_bug_noncanonical_hint_padding",
    "pq_vectors_bug_hint_counts_not_monotonic_or_over_omega",
    "pq_vectors_bug_infinity_norm_bound",
    "pq_vectors_bug_wrong_lengths",
    "pq_vectors_bug_context_longer_than_255_bytes",
    "pq_vectors_bug_an_empty_context_is_refused_by_the_facade",
    "pq_vectors_differential_random_inputs",
    "pq_vectors_disagreement_is_counted_and_invalid",
    "pq_vectors_verdict_digest",
    "scheme_table_is_sorted_and_unique",
    "scheme_table_matches_the_spec_sizes",
    "genesis_statuses_follow_the_scheme_table",
    "unknown_and_disabled_schemes_do_not_verify",
    "the_ladder_has_no_shortcuts",
    "only_a_protocol_decision_activates",
    "ctx_strings_are_unique_ascii_and_short",
    "ctx_is_registered_accepts_only_the_registry",
    "ml_dsa_87_round_trips_only_through_account_policy_capability",
    "the_two_ml_dsa_libraries_sign_identically_for_the_account_policy_context",
    "a_wrong_context_message_or_key_is_rejected",
    "empty_long_and_unregistered_contexts_are_refused",
    "burned_identifier_has_no_backend_or_implicit_scheme",
    "unknown_schemes_and_non_signature_families_are_refused",
    "a_disabled_scheme_is_refused_by_the_chain_registry",
    "a_split_verdict_is_invalid_and_counted",
    "slh_dsa_256s_round_trips_and_binds_the_context",
    "slh_dsa_refuses_a_wrong_seed_length",
    "mode_bytes_are_frozen",
    "all_live_legs_must_verify",
    "suite_binding_rejects_cross_scheme_replay",
    "dead_leg_is_skipped_and_must_be_empty",
    "no_live_leg_allows_only_root_and_recovery",
    "device_leaf_must_increase",
    "leaf_1023_only_for_handover",
    "device_successor_keeps_the_signer_parameter",
    "threshold_needs_distinct_devices",
    "encodings_round_trip_and_reject_other_lengths",
    "the_address_commits_to_every_opening_key",
    "a_root_change_needs_the_policy_root_and_applies_once",
    "a_root_witness_signs_the_whole_transaction",
    "mldsa87_policy_component_cannot_authorize_another_application_role",
    "an_authority_signature_verifies_and_round_trips",
    "each_half_is_required_and_the_context_is_bound",
    "zeroize_every_secret_holder_wipes_on_drop",
    "zeroize_wrapper_wipes_before_the_value_is_released",
    "pq_verifier_disagreement_is_exported",
];

/// Check a cargo test log.
///
/// # Errors
///
/// A required test missing from the log, or a missing log.
pub fn run(_root: &Path, log: &Path) -> Result<String, String> {
    super::named_tests::check_log(log, TESTS, "pq-core")
}

/// Canary: a complete log passes, a log without the first name fails.
///
/// # Errors
///
/// A canary that does not behave as stated.
pub fn self_test() -> Result<String, String> {
    super::named_tests::self_test(TESTS, "pq-core")
}
