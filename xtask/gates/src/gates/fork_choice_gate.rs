//! Required named tests: fork-choice.
//!
//! Ported from scripts/check-*.sh as a member of the "required named tests"
//! family. The cargo test log must show every name in [`TESTS`] followed by
//! `ok`, or the gate fails naming the first missing test. Behaviour parity
//! with the shell gate is proven by the shared [`super::named_tests`]
//! self-test, which stages a fake log.

use std::path::Path;

pub(crate) const TESTS: &[&str] = &[
    "an_unmined_longer_chain_never_outranks_a_mined_one",
    "a_longer_chain_still_wins_at_the_difficulty_that_used_to_saturate",
    "a_fork_that_drops_the_checkpoint_cannot_win_on_length",
    "with_no_checkpoint_established_length_decides",
    "conflicting_certificates_slash_the_double_signers_of_both_lanes",
    "test_chaos_mixed_consensus_rejects_unknown_duplicate_and_wrong_kind_commitments",
    "domain_lifecycle_requires_freeze_before_retire",
    "retired_domain_is_terminal",
    // Tie-break locks: equal-weight forks must resolve to one
    // deterministic winner on every consensus family, and a reorg must
    // never replace a tip with itself.
    "pow_equal_work_picks_one_side_in_both_directions",
    "poa_equal_length_picks_one_side_in_both_directions",
    "an_identical_tip_never_replaces_itself",
];

pub fn run(_root: &Path, log: &Path) -> Result<String, String> {
    super::named_tests::check_log(log, TESTS, "Fork-choice")
}

pub fn self_test() -> Result<String, String> {
    super::named_tests::self_test(TESTS, "Fork-choice")
}
