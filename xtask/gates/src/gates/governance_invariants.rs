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
    // The bridge ceiling is the number of atoms the chain will let leave
    // because a foreign domain promised finality. The gate requires the one
    // test that proves the vote cannot write that promise itself: the backing
    // is priced from the chain's record, and a proposal that declares its own
    // is refused. Named here so a regression that deletes the test fails the
    // Governance Invariants job rather than passing quietly.
    "governance_bridge_ceiling_installs_only_the_recorded_backing",
];

pub fn run(_root: &Path, log: &Path) -> Result<String, String> {
    super::named_tests::check_log(log, TESTS, "Governance invariant")
}

pub fn self_test() -> Result<String, String> {
    super::named_tests::self_test(TESTS, "Governance invariant")
}
