//! Required named tests: poa compliance.
//!
//! Ported from scripts/check-*.sh as a member of the "required named tests"
//! family. The cargo test log must show every name in [`TESTS`] followed by
//! `ok`, or the gate fails naming the first missing test. Behaviour parity
//! with the shell gate is proven by the shared [`super::named_tests`]
//! self-test, which stages a fake log.

use std::path::Path;

pub(crate) const TESTS: &[&str] = &[
    "poa_compliance_requires_admin_for_freeze",
    "poa_compliance_freeze_is_poa_only",
    "poa_compliance_audit_log_is_append_only",
    "poa_compliance_rejects_zero_evidence_hashes",
    "poa_compliance_root_binds_collection_boundaries_and_caps_audit_log",
    "poa_compliance_freezes_are_domain_scoped",
    "poa_compliance_enforces_per_domain_freeze_capacity_cap_and_allows_unfreeze",
    "poa_compliance_deserialization_refuses_split_brain_zero_and_over_cap_payloads",
];

pub fn run(_root: &Path, log: &Path) -> Result<String, String> {
    super::named_tests::check_log(log, TESTS, "PoA compliance")
}

pub fn self_test() -> Result<String, String> {
    super::named_tests::self_test(TESTS, "PoA compliance")
}
