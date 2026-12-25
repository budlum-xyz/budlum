//! Global header V12 and the Module Root Tree.
//!
//! A light client holding a finalized V12 header proves a B.U.D. object
//! record against its `bud_root`, and proves any module root against its
//! `module_tree_root`; the state root is `H(accounts root || module_tree_root)`.

use crate::bud::content_id::ContentId;
use crate::bud::pipeline::ObjectRecord;
use crate::core::account::AccountState;

fn record(seed: u8) -> ObjectRecord {
    let bytes = vec![seed; 100];
    let content_id = ContentId::public(&bytes);
    ObjectRecord {
        content_id,
        object_len: bytes.len() as u64,
        commitment: [seed; 32],
        profile: crate::bud::limits::Profile {
            id: 0,
            qr_version: 40,
            symbol_size: 1_024,
            fps: 10,
            k_max: 64,
        },
        codec: crate::bud::bof1::CODEC_RAW,
        symbols_per_segment: 6,
        segments_root: [seed; 32],
        reference: Default::default(),
        class: Default::default(),
        placement_rule: 1,
        tail_symbols: 0,
    }
}

#[test]
fn a_light_client_proves_an_object_record_against_bud_root() {
    let mut state = AccountState::new();
    let k1 = state
        .bud
        .insert_confirmed_object_for_test([1; 32], record(1), 500);
    let k2 = state
        .bud
        .insert_confirmed_object_for_test([2; 32], record(2), 600);
    let bud_root = state.bud.state_root();

    for key in [k1, k2] {
        let inclusion = state.bud.prove_object(&key).expect("object is registered");
        assert!(inclusion.verify(&bud_root));

        // A forged owner, content identity or paid-through epoch fails.
        let mut forged = inclusion.clone();
        forged.owner = [0xEE; 32];
        assert!(!forged.verify(&bud_root));
        let mut forged = inclusion.clone();
        forged.record.content_id = ContentId::public(b"other");
        assert!(!forged.verify(&bud_root));
        let mut forged = inclusion.clone();
        forged.expires_at += 1;
        assert!(!forged.verify(&bud_root));
        // The same proof against another registry's root fails.
        assert!(!inclusion.verify(&AccountState::new().bud.state_root()));
    }
    assert!(state.bud.prove_object(&[0x77; 32]).is_none());
}

#[test]
fn the_header_bud_root_is_the_module_leaf_and_every_module_is_provable() {
    let mut state = AccountState::new();
    let key = state
        .bud
        .insert_confirmed_object_for_test([3; 32], record(3), 700);
    let module_tree_root = state.module_tree_root();

    let bud_leaf = state.prove_module("bud_v1").expect("bud is a module leaf");
    assert!(bud_leaf.verify(&module_tree_root));
    assert_eq!(bud_leaf.module_root, state.bud.state_root());
    // The object proven against the module leaf's root.
    assert!(state
        .bud
        .prove_object(&key)
        .unwrap()
        .verify(&bud_leaf.module_root));

    for tag in [
        "consensus_v1",
        "settlement_v1",
        "ldf_v1",
        "bns_v1",
        "hub_v1",
        "governance_v1",
        "registry_v1",
    ] {
        let inc = state
            .prove_module(tag)
            .unwrap_or_else(|| panic!("{tag} is a leaf"));
        assert!(inc.verify(&module_tree_root), "{tag}");
    }
    // Removed leaves are gone.
    for gone in ["storage_v1", "storage_registry_v1"] {
        assert!(state.prove_module(gone).is_none(), "{gone}");
    }
}

#[test]
fn the_state_root_body_binds_accounts_and_the_module_tree() {
    let mut state = AccountState::new();
    let body = state.state_root_body();
    let opening = state.get_state_root_accounts_opening();
    assert_eq!(opening.state_root_body, body);
    assert_eq!(opening.module_tree_root, state.module_tree_root());

    // Any module change moves the module tree root and so the body.
    state
        .bud
        .insert_confirmed_object_for_test([4; 32], record(4), 800);
    assert_ne!(state.module_tree_root(), opening.module_tree_root);
    assert_ne!(state.state_root_body(), body);
}
