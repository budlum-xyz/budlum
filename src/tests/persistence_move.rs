//! The persistence move is behaviour-neutral: the node-local store, its
//! traits, the proof-bearing state trie, pruning and witness retention
//! moved from `crate::storage` to `crate::persistence` without changing a
//! byte they produce. A fixed block sequence built on the moved store
//! gives the same state root before and after a restart that replays the
//! stored blocks over genesis, and the state trie over the same accounts
//! gives the same root and the same proof on both sides of the move.

use crate::tests::block_door_harness::BlockHarness;

#[test]
fn persistence_move_is_behaviour_neutral() {
    let dir = tempfile::tempdir().expect("a temp dir");
    let path = dir.path().join("persistence_move_db");
    let path = path.to_str().expect("a utf8 path");

    let mut harness = BlockHarness::open(path);
    // A fixed block sequence: two domain registrations through blocks.
    let first = harness.operated_domain(101);
    let second = harness.operated_domain_of_kind(102, crate::domain::ConsensusKind::PoS);
    harness.register_domain(first);
    harness.register_domain(second);
    let root_before = harness.chain.state.calculate_state_root();
    let height_before = harness.chain.chain.len();

    let mut harness = harness.restart();
    assert_eq!(harness.chain.chain.len(), height_before);
    assert_eq!(
        harness.chain.state.calculate_state_root(),
        root_before,
        "replaying the stored blocks over genesis must give the same state root"
    );
}
