//! Required named tests: wallet-core.
//!
//! Ported from scripts/check-wallet-core-gate.sh, a member of the "required
//! named tests" family. The cargo test log must show every name followed by
//! `ok`.

use std::path::Path;

pub(crate) const TESTS: &[&str] = &[
    "entropy_size_preserves_mnemonic_word_count",
    "mnemonic_checksum_validation_rejects_invalid",
    "binding_capabilities_do_not_claim_a_wiring_that_is_absent",
    "binding_uniffi_feature_exports_capabilities",
    "binding_wasm_feature_exports_capabilities",
    "a_policy_transfer_signs_and_verifies_with_the_node_policy_code",
    "a_signed_policy_transfer_names_the_v5_address_and_version_10",
    "signing_after_simulation_signs_fresh_state_and_refuses_stale_state",
    "an_agent_spend_over_its_cap_is_not_signed_and_not_counted",
    "a_24_word_wallet_restores_to_the_same_addresses",
    "twelve_words_are_refused",
    "the_address_list_holds_no_key_material",
    "walcore05_wallet_v3_rejects_oversized_password_degenerate_rng_unbounded_list_and_redacts_debug",
];

pub fn run(_root: &Path, log: &Path) -> Result<String, String> {
    super::named_tests::check_log(log, TESTS, "wallet-core")
}

pub fn self_test() -> Result<String, String> {
    super::named_tests::self_test(TESTS, "wallet-core")
}
