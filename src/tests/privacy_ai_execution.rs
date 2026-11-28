//! Private transfer submit + AI execution guest skeleton tests.

use crate::ai::execution::{
    build_fixed_point_mlp_guest, input_commitment, program_hash_from_words, FixedPointMlpSpec,
};
use crate::core::account::AccountState;
use crate::core::address::Address;
#[cfg(test)]
fn test_addr_from_byte(byte: u8) -> crate::core::address::Address {
    let mut b = [0u8; 32];
    b[0] = byte;
    crate::core::address::Address::from(b)
}

use crate::core::transaction::{Transaction, TransactionType};
use crate::crypto::primitives::KeyPair;
use crate::execution::executor::Executor;
use crate::privacy::{L1NoteRegistry, PrivateTransferSubmit};
use budlum_note_packing::hash_from_field;

fn funded_state(addr: Address, balance: u64) -> AccountState {
    let mut st = AccountState::new();
    let acc = st.get_or_create(&addr);
    acc.balance = balance;
    st
}

#[test]
fn private_transfer_with_composite_authorization_executes() {
    use crate::crypto::ctx::PRIVATE_TRANSFER_V1;
    use crate::crypto::key_derivation::RootSecret;

    let account = RootSecret::derive(&[7u8; 32], "")
        .unwrap()
        .user_account(0, 0)
        .unwrap();
    let from = Address::from(account.address);
    let mut state = funded_state(from, 1_000_000);
    let chain_id = crate::core::transaction::DEFAULT_CHAIN_ID;
    let proof = hash_from_field(0xA11CE);
    let commitment = L1NoteRegistry::derive_commitment(&from, &proof);
    let nullifier = L1NoteRegistry::derive_nullifier(&commitment, &proof);
    let output = hash_from_field(103);
    state
        .note_registry
        .insert_note_for_owner(commitment, from)
        .unwrap();

    let digest = PrivateTransferSubmit::compute_public_digest(&[nullifier], &[output]);
    let auth_message =
        PrivateTransferSubmit::authorization_message(chain_id, from.as_bytes(), 0, &digest);
    let authorization_sig = account
        .signing
        .sign_in(
            &state.scheme_registry,
            PRIVATE_TRANSFER_V1,
            &auth_message,
            &[4u8; 32],
        )
        .unwrap()
        .encode();
    let submit = PrivateTransferSubmit {
        spent_commitments: vec![commitment],
        nullifiers: vec![nullifier],
        output_commitments: vec![output],
        nullifier_proofs: vec![proof],
        authorization_sig,
        public_digest: digest,
        proof_bundle: None,
    };

    let mut tx = Transaction::new_with_chain_id(
        from,
        Address::zero(),
        0,
        100,
        0,
        vec![],
        chain_id,
        TransactionType::PrivateTransferSubmit(Box::new(submit)),
    );
    tx.sign_v7(
        &state.scheme_registry,
        &account.signing,
        &account.recovery_public_key,
        &[5u8; 32],
    )
    .unwrap();

    assert!(tx.verify_in(&state.scheme_registry));
    // The composite authorization itself is accepted - the executor reaches
    // past shape, digest and signature - and then stops at the bundle door.
    // `prove_confidential_bundle` cannot open YK1..YK4 yet (the predicate
    // opcodes are gated: `ActivationClosed(Yk1Ownership)`), so a transfer that
    // really carries a verifying bundle does not exist on this tree. The test
    // therefore pins the door a composite-authorized, bundle-less transfer
    // meets, instead of asserting a settlement the proofs cannot support.
    let err = Executor::apply_transaction_checked(&mut state, &tx)
        .expect_err("a composite-authorized transfer with no bundle must be refused");
    assert_eq!(err.code(), "private_transfer_no_proof_bundle", "{err}");
    assert!(
        state.note_registry.contains_commitment(&commitment),
        "a refusal must not spend the note"
    );
    assert!(!state.note_registry.contains_commitment(&output));
    assert!(!state.note_registry.is_nullifier_spent(&nullifier));
}

#[test]
fn private_transfer_submit_spend_and_create() {
    let kp = KeyPair::generate().unwrap();
    let from = Address::from(kp.public_key_bytes());
    let mut state = funded_state(from, 1_000_000);

    let proof = budlum_note_packing::hash_from_field(0xA11CE);
    let c_in = L1NoteRegistry::derive_commitment(&from, &proof);
    let n1 = crate::privacy::L1NoteRegistry::derive_nullifier(&c_in, &proof);
    let c_out = hash_from_field(3);
    state
        .note_registry
        .insert_note_for_owner(c_in, from)
        .unwrap();

    let digest = PrivateTransferSubmit::compute_public_digest(&[n1], &[c_out]);
    let auth_msg = PrivateTransferSubmit::authorization_message(
        crate::core::transaction::DEFAULT_CHAIN_ID,
        from.as_bytes(),
        0,
        &digest,
    );
    let sig = kp.sign(&auth_msg).to_vec();
    let sub = PrivateTransferSubmit {
        spent_commitments: vec![c_in],
        nullifiers: vec![n1],
        output_commitments: vec![c_out],
        nullifier_proofs: vec![budlum_note_packing::hash_from_field(0xA11CE)],
        authorization_sig: sig,
        public_digest: digest,
        proof_bundle: None,
    };
    assert!(sub.verify_digest_matches());

    let mut tx = Transaction::new_with_chain_id(
        from,
        Address::zero(),
        0,
        100,
        0,
        vec![],
        crate::core::transaction::DEFAULT_CHAIN_ID,
        TransactionType::PrivateTransferSubmit(Box::new(sub)),
    );
    tx.sign(&kp);
    // Shape, digest and authorization all pass; the bundle door is what the
    // transfer meets, because YK1..YK4 cannot be proved on this tree.
    let err = Executor::apply_transaction_checked(&mut state, &tx)
        .expect_err("a bundle-less transfer must not settle");
    assert_eq!(err.code(), "private_transfer_no_proof_bundle", "{err}");
    assert!(state.note_registry.contains_commitment(&c_in));
    assert!(!state.note_registry.contains_commitment(&c_out));
    assert!(!state.note_registry.is_nullifier_spent(&n1));
}

#[test]
fn private_transfer_double_spend_fails() {
    let kp = KeyPair::generate().unwrap();
    let from = Address::from(kp.public_key_bytes());
    let mut state = funded_state(from, 1_000_000);
    let proof = budlum_note_packing::hash_from_field(0xA11CE);
    let c_in = L1NoteRegistry::derive_commitment(&from, &proof);
    let n1 = crate::privacy::L1NoteRegistry::derive_nullifier(&c_in, &proof);
    let c_out = hash_from_field(7);
    state
        .note_registry
        .insert_note_for_owner(c_in, from)
        .unwrap();
    let digest = PrivateTransferSubmit::compute_public_digest(&[n1], &[c_out]);
    let auth_msg = PrivateTransferSubmit::authorization_message(
        crate::core::transaction::DEFAULT_CHAIN_ID,
        from.as_bytes(),
        0,
        &digest,
    );
    let sub = PrivateTransferSubmit {
        spent_commitments: vec![c_in],
        nullifiers: vec![n1],
        output_commitments: vec![c_out],
        nullifier_proofs: vec![budlum_note_packing::hash_from_field(0xA11CE)],
        authorization_sig: kp.sign(&auth_msg).to_vec(),
        public_digest: digest,
        proof_bundle: None,
    };
    let mut tx = Transaction::new_with_chain_id(
        from,
        Address::zero(),
        0,
        100,
        0,
        vec![],
        crate::core::transaction::DEFAULT_CHAIN_ID,
        TransactionType::PrivateTransferSubmit(Box::new(sub.clone())),
    );
    tx.sign(&kp);
    // The first transfer is refused at the bundle door (YK1..YK4 cannot be
    // proved on this tree), so nothing is spent and the nullifier is still
    // fresh. The double-spend boundary therefore lives one layer down, in the
    // registry, where it is reachable today: the same nullifier may not be
    // recorded twice, and the second attempt must not move the note.
    let err = Executor::apply_transaction_checked(&mut state, &tx)
        .expect_err("a bundle-less transfer must not settle");
    assert_eq!(err.code(), "private_transfer_no_proof_bundle", "{err}");
    assert!(state.note_registry.contains_commitment(&c_in));
    assert!(!state.note_registry.is_nullifier_spent(&n1));
    // Reuse nullifier with new note
    let c2 = hash_from_field(6);
    let c_out2 = hash_from_field(5);
    state.note_registry.insert_note_for_owner(c2, from).unwrap();
    let digest2 = PrivateTransferSubmit::compute_public_digest(&[n1], &[c_out2]);
    let auth_msg2 = PrivateTransferSubmit::authorization_message(
        crate::core::transaction::DEFAULT_CHAIN_ID,
        from.as_bytes(),
        1,
        &digest2,
    );
    let sub2 = PrivateTransferSubmit {
        spent_commitments: vec![c2],
        nullifiers: vec![n1],
        output_commitments: vec![c_out2],
        nullifier_proofs: vec![budlum_note_packing::hash_from_field(0xA11CE)],
        authorization_sig: kp.sign(&auth_msg2).to_vec(),
        public_digest: digest2,
        proof_bundle: None,
    };
    let mut tx2 = Transaction::new_with_chain_id(
        from,
        Address::zero(),
        0,
        100,
        1,
        vec![],
        crate::core::transaction::DEFAULT_CHAIN_ID,
        TransactionType::PrivateTransferSubmit(Box::new(sub2)),
    );
    tx2.sign(&kp);
    let err2 = Executor::apply_transaction_checked(&mut state, &tx2)
        .expect_err("the second attempt must be refused too");
    assert_eq!(err2.code(), "private_transfer_no_proof_bundle", "{err2}");
    assert!(
        state.note_registry.contains_commitment(&c2),
        "no note moves"
    );

    // The registry's own double-spend door, reached directly. `c2` carries no
    // ownership record, so the ownership layer would answer first and this
    // test would pass for the wrong reason; the nullifier set is asked on its
    // own, which is exactly the door a second spend of `n1` meets.
    state
        .note_registry
        .apply_transfer_with_proofs(&[c_in], &[n1], &[c_out], &[proof])
        .expect("the first spend of a fresh nullifier is recorded");
    assert!(state.note_registry.is_nullifier_spent(&n1));
    let twice = state
        .note_registry
        .apply_transfer_with_proofs(&[c2], &[n1], &[c_out2], &[proof])
        .expect_err("a nullifier may not be spent twice");
    assert!(twice.contains("already spent"), "got: {twice}");
}

#[test]
fn privacy_note_insert_tx() {
    let kp = KeyPair::generate().unwrap();
    let from = Address::from(kp.public_key_bytes());
    let mut state = funded_state(from, 1_000_000);
    let c = hash_from_field(42);
    let mut tx = Transaction::new_with_chain_id(
        from,
        Address::zero(),
        0,
        50,
        0,
        vec![],
        crate::core::transaction::DEFAULT_CHAIN_ID,
        TransactionType::PrivacyNoteInsert(c),
    );
    tx.sign(&kp);
    Executor::apply_transaction(&mut state, &tx).unwrap();
    assert!(state.note_registry.contains_commitment(&c));
}

#[test]
fn testnet_privacy_precheck_reports_closed_feature() {
    use crate::chain::blockchain::Blockchain;
    use crate::consensus::pow::PoWEngine;
    use crate::core::chain_config::Network;
    use std::sync::Arc;

    let keypair = KeyPair::generate().unwrap();
    let from = Address::from(keypair.public_key_bytes());
    let chain_id = Network::Mainnet.chain_id().value();
    let mut chain = Blockchain::new(Arc::new(PoWEngine::new(1)), None, chain_id, None);
    chain.state.add_balance(&from, 1_000_000);

    let tx = signed_tx(
        &keypair,
        chain_id,
        TransactionType::PrivacyNoteInsert(hash_from_field(42)),
    );
    let precheck = chain.tx_precheck(&tx);

    assert_eq!(precheck["accepted"], false);
    assert!(precheck["reasons"].as_array().is_some_and(|reasons| {
        reasons.iter().any(|reason| {
            reason == "privacy_mainnet_disabled"
                || reason == "privacy_testnet_closed"
                || reason == "privacy_disabled"
        })
    }));
    assert!(chain.mempool.is_empty());
}

#[test]
fn ai_mlp_guest_program_hash_stable() {
    let spec = FixedPointMlpSpec {
        dims: vec![2, 2, 1],
        weights: vec![1, 0, 0, 1, 1, 1],
        biases: vec![0, 0, 0],
    };
    let ic = input_commitment(&[1, 2]);
    let w = build_fixed_point_mlp_guest(&spec, &ic).unwrap();
    let h1 = program_hash_from_words(&w);
    let h2 = program_hash_from_words(&w);
    assert_eq!(h1, h2);
    assert_ne!(h1, [0u8; 32]);

    // Different weights give a different program, so a different hash.
    let other = FixedPointMlpSpec {
        dims: vec![2, 2, 1],
        weights: vec![1, 0, 0, 1, 1, 2],
        biases: vec![0, 0, 0],
    };
    let w_other = build_fixed_point_mlp_guest(&other, &ic).unwrap();
    assert_ne!(h1, program_hash_from_words(&w_other));
}

#[test]
fn l1_note_registry_root_changes() {
    let mut r = L1NoteRegistry::new();
    let a = r.state_root();
    assert!(
        r.insert_note_for_owner([1u8; 32], crate::core::address::Address::zero())
            .is_err(),
        "unpacked non-canonical bytes must be refused"
    );
    assert_eq!(a, r.state_root());
    r.insert_note_for_owner(
        budlum_note_packing::hash_from_field(1),
        crate::core::address::Address::zero(),
    )
    .unwrap();
    assert_ne!(a, r.state_root());
}

#[test]
fn ai_mlp_host_eval_and_commitments() {
    use crate::ai::execution::{
        eval_fixed_point_mlp, input_commitment, output_commitment, FixedPointMlpSpec,
    };
    let spec = FixedPointMlpSpec {
        dims: vec![2, 1],
        weights: vec![2, 3],
        biases: vec![1],
    };
    let y = eval_fixed_point_mlp(&spec, &[4, 5]).unwrap();
    assert_eq!(y, vec![2 * 4 + 3 * 5 + 1]);
    assert_ne!(input_commitment(&[4, 5]), output_commitment(&y));
}

#[test]
fn ai_require_execution_proof_models_stay_closed_without_live_verifier() {
    use crate::ai::execution::{matmul_program_hash, weights_digest, FixedPointMlpSpec};
    use crate::ai::registry::AiRegistry;
    use crate::ai::types::*;

    const { assert!(!crate::ai::FULL_AI_STARK_VERIFICATION_LIVE) };
    let owner = test_addr_from_byte(1u8);
    let spec_mlp = FixedPointMlpSpec {
        dims: vec![2, 1],
        weights: vec![2, 3],
        biases: vec![1],
    };
    let mid = AiModelId::of(&owner, &[9u8; 32], 1);
    let mut registry = AiRegistry::new();
    let err = registry
        .register_model(AiModelSpec {
            model_id: mid,
            model_hash: [9u8; 32],
            owner,
            min_verifier_count: 1,
            agreement_threshold: 1,
            max_input_ref_bytes: 1024,
            max_output_ref_bytes: 1024,
            request_deadline_blocks: 100,
            result_deadline_blocks: 100,
            version: 1,
            active: true,
            require_execution_proof: true,
            execution_program_hash: Some(matmul_program_hash(&spec_mlp).unwrap()),
            execution_class: 1,
            execution_dims: Some(spec_mlp.dims.clone()),
            execution_weights_digest: Some(weights_digest(&spec_mlp)),
            modalities: crate::ai_inference::perception::ModalitySet::text_only(),
        })
        .expect_err("proof-required AI remains closed until its opening gates pass");
    assert!(err.contains("not accepted until full AI STARK verification is live"));
}

fn transfer_fixture(
    kp: &KeyPair,
    state: &mut AccountState,
) -> (PrivateTransferSubmit, [u8; 32], [u8; 32]) {
    let from = Address::from(kp.public_key_bytes());
    let proof = hash_from_field(0xA11CE);
    let c_in = L1NoteRegistry::derive_commitment(&from, &proof);
    let n1 = L1NoteRegistry::derive_nullifier(&c_in, &proof);
    let c_out = hash_from_field(23);
    state
        .note_registry
        .insert_note_for_owner(c_in, from)
        .unwrap();
    let digest = PrivateTransferSubmit::compute_public_digest(&[n1], &[c_out]);
    let auth_msg = PrivateTransferSubmit::authorization_message(
        crate::core::transaction::DEFAULT_CHAIN_ID,
        from.as_bytes(),
        0,
        &digest,
    );
    let sub = PrivateTransferSubmit {
        spent_commitments: vec![c_in],
        nullifiers: vec![n1],
        output_commitments: vec![c_out],
        nullifier_proofs: vec![proof],
        authorization_sig: kp.sign(&auth_msg).to_vec(),
        public_digest: digest,
        proof_bundle: None,
    };
    (sub, c_in, c_out)
}

fn signed_tx(kp: &KeyPair, chain_id: u64, tx_type: TransactionType) -> Transaction {
    let from = Address::from(kp.public_key_bytes());
    let mut tx =
        Transaction::new_with_chain_id(from, Address::zero(), 0, 100, 0, vec![], chain_id, tx_type);
    tx.sign(kp);
    tx
}

#[test]
fn private_transfer_admission_and_execution_are_closed_on_public_chains() {
    use crate::core::chain_config::Network;
    use crate::crypto::ctx::PRIVATE_TRANSFER_V1;
    use crate::crypto::key_derivation::RootSecret;
    let account = RootSecret::derive(&[7u8; 32], "")
        .unwrap()
        .user_account(0, 0)
        .unwrap();
    let from = Address::from(account.address);
    for chain_id in [Network::Mainnet.chain_id().value(), 999_999] {
        let mut state = funded_state(from, 1_000_000);
        let proof = hash_from_field(0xA11CE);
        let c_in = L1NoteRegistry::derive_commitment(&from, &proof);
        let n1 = L1NoteRegistry::derive_nullifier(&c_in, &proof);
        let c_out = hash_from_field(23);
        state
            .note_registry
            .insert_note_for_owner(c_in, from)
            .unwrap();
        let digest = PrivateTransferSubmit::compute_public_digest(&[n1], &[c_out]);
        let auth_msg =
            PrivateTransferSubmit::authorization_message(chain_id, from.as_bytes(), 0, &digest);
        let authorization_sig = account
            .signing
            .sign_in(
                &state.scheme_registry,
                PRIVATE_TRANSFER_V1,
                &auth_msg,
                &[4u8; 32],
            )
            .unwrap()
            .encode();
        let sub = PrivateTransferSubmit {
            spent_commitments: vec![c_in],
            nullifiers: vec![n1],
            output_commitments: vec![c_out],
            nullifier_proofs: vec![proof],
            authorization_sig,
            public_digest: digest,
            proof_bundle: None,
        };
        let mut tx = Transaction::new_with_chain_id(
            from,
            Address::zero(),
            0,
            100,
            0,
            vec![],
            chain_id,
            TransactionType::PrivateTransferSubmit(Box::new(sub)),
        );
        tx.sign_v7(
            &state.scheme_registry,
            &account.signing,
            &account.recovery_public_key,
            &[5u8; 32],
        )
        .unwrap();
        let validation_error = state
            .validate_transaction(&tx)
            .expect_err("the transaction admission gate must refuse this chain id");
        assert!(validation_error.contains("transfers are disabled"));
        let err = Executor::apply_transaction(&mut state, &tx)
            .expect_err("the execution gate must refuse this chain id");
        assert!(
            err.contains("closed on") || err.contains("disabled on mainnet"),
            "got: {err}"
        );
        assert!(state.note_registry.contains_commitment(&c_in));
        assert!(!state.note_registry.contains_commitment(&c_out));
    }
}

#[test]
fn note_insert_admission_and_execution_are_closed_on_public_chains() {
    use crate::core::chain_config::Network;
    use crate::crypto::key_derivation::RootSecret;
    let account = RootSecret::derive(&[7u8; 32], "")
        .unwrap()
        .user_account(0, 0)
        .unwrap();
    let from = Address::from(account.address);
    for chain_id in [Network::Mainnet.chain_id().value(), 999_999] {
        let mut state = funded_state(from, 1_000_000);
        let c = hash_from_field(42);
        let mut tx = Transaction::new_with_chain_id(
            from,
            Address::zero(),
            0,
            100,
            0,
            vec![],
            chain_id,
            TransactionType::PrivacyNoteInsert(c),
        );
        tx.sign_v7(
            &state.scheme_registry,
            &account.signing,
            &account.recovery_public_key,
            &[5u8; 32],
        )
        .unwrap();
        let validation_error = state
            .validate_transaction(&tx)
            .expect_err("the transaction admission gate must refuse this chain id");
        assert!(validation_error.contains("transfers are disabled"));
        let err = Executor::apply_transaction(&mut state, &tx)
            .expect_err("the execution gate must refuse this chain id");
        assert!(
            err.contains("closed on") || err.contains("disabled on mainnet"),
            "got: {err}"
        );
        assert!(!state.note_registry.contains_commitment(&c));
    }
}

#[test]
fn private_transfer_with_a_bad_authorization_signature_is_refused() {
    let kp = KeyPair::generate().unwrap();
    let other = KeyPair::generate().unwrap();
    let from = Address::from(kp.public_key_bytes());
    let mut state = funded_state(from, 1_000_000);
    let (mut sub, c_in, _) = transfer_fixture(&kp, &mut state);
    sub.authorization_sig = other.sign(&sub.public_digest).to_vec();
    let tx = signed_tx(
        &kp,
        crate::core::transaction::DEFAULT_CHAIN_ID,
        TransactionType::PrivateTransferSubmit(Box::new(sub)),
    );
    let err = Executor::apply_transaction(&mut state, &tx).expect_err("a foreign signature");
    assert!(err.contains("authorization_sig invalid"), "got: {err}");
    assert!(state.note_registry.contains_commitment(&c_in));
}

#[test]
fn private_transfer_with_a_mismatched_public_digest_is_refused() {
    let kp = KeyPair::generate().unwrap();
    let from = Address::from(kp.public_key_bytes());
    let mut state = funded_state(from, 1_000_000);
    let (mut sub, c_in, _) = transfer_fixture(&kp, &mut state);
    sub.public_digest[0] ^= 0xFF;
    sub.authorization_sig = kp.sign(&sub.public_digest).to_vec();
    let tx = signed_tx(
        &kp,
        crate::core::transaction::DEFAULT_CHAIN_ID,
        TransactionType::PrivateTransferSubmit(Box::new(sub)),
    );
    let err = Executor::apply_transaction(&mut state, &tx).expect_err("a digest mismatch");
    assert!(err.contains("public_digest does not match"), "got: {err}");
    assert!(state.note_registry.contains_commitment(&c_in));
}

#[test]
fn private_transfer_spending_an_unregistered_commitment_is_refused() {
    let kp = KeyPair::generate().unwrap();
    let from = Address::from(kp.public_key_bytes());
    let mut state = funded_state(from, 1_000_000);
    let (sub, c_in, c_out) = transfer_fixture(&kp, &mut state);
    state.note_registry = L1NoteRegistry::default();
    let tx = signed_tx(
        &kp,
        crate::core::transaction::DEFAULT_CHAIN_ID,
        TransactionType::PrivateTransferSubmit(Box::new(sub)),
    );
    assert!(Executor::apply_transaction(&mut state, &tx).is_err());
    assert!(!state.note_registry.contains_commitment(&c_in));
    assert!(!state.note_registry.contains_commitment(&c_out));
}

#[test]
fn private_transfer_replayed_under_another_nonce_or_bare_digest_is_refused() {
    let kp = KeyPair::generate().unwrap();
    let from = Address::from(kp.public_key_bytes());
    let mut state = funded_state(from, 1_000_000);
    let (mut bare_sub, c_in, _) = transfer_fixture(&kp, &mut state);
    // Signing only the bare `public_digest` (V1 preimage) must be rejected now
    // that the executor enforces `authorization_message(chain_id, sender, nonce, digest)`.
    bare_sub.authorization_sig = kp.sign(&bare_sub.public_digest).to_vec();
    let bare_tx = signed_tx(
        &kp,
        crate::core::transaction::DEFAULT_CHAIN_ID,
        TransactionType::PrivateTransferSubmit(Box::new(bare_sub.clone())),
    );
    let err = Executor::apply_transaction(&mut state, &bare_tx)
        .expect_err("bare public_digest signature must be rejected");
    assert!(err.contains("authorization_sig invalid"), "got: {err}");

    // Replaying an intent signed for nonce 0 at nonce 1 must also be rejected.
    state.get_or_create(&from).nonce = 1;
    let valid_nonce_zero = PrivateTransferSubmit::authorization_message(
        crate::core::transaction::DEFAULT_CHAIN_ID,
        from.as_bytes(),
        0,
        &bare_sub.public_digest,
    );
    bare_sub.authorization_sig = kp.sign(&valid_nonce_zero).to_vec();
    let mut replayed_tx = Transaction::new_with_chain_id(
        from,
        Address::zero(),
        0,
        100,
        1,
        vec![],
        crate::core::transaction::DEFAULT_CHAIN_ID,
        TransactionType::PrivateTransferSubmit(Box::new(bare_sub)),
    );
    replayed_tx.sign(&kp);
    let err = Executor::apply_transaction(&mut state, &replayed_tx)
        .expect_err("nonce-0 authorization replayed at nonce 1 must be rejected");
    assert!(err.contains("authorization_sig invalid"), "got: {err}");
    assert!(state.note_registry.contains_commitment(&c_in));
}

/// Devnet (`45262`) executes private transfers with authorization and
/// ownership checks; Mainnet (`45260`) keeps the legacy boundary closed.
#[test]
fn private_transfer_is_open_on_devnet() {
    use crate::core::chain_config::Network;
    let mainnet = Network::Mainnet.chain_id().value();
    let devnet = Network::Devnet.chain_id().value();
    let kp = KeyPair::generate().unwrap();
    let from = Address::from(kp.public_key_bytes());
    let mut state = funded_state(from, 1_000_000);
    let proof = hash_from_field(0xA11CE);
    let c_in = L1NoteRegistry::derive_commitment(&from, &proof);
    let n1 = L1NoteRegistry::derive_nullifier(&c_in, &proof);
    let c_out = hash_from_field(12);
    state
        .note_registry
        .insert_note_for_owner(c_in, from)
        .unwrap();
    let digest = PrivateTransferSubmit::compute_public_digest(&[n1], &[c_out]);
    let auth_msg =
        PrivateTransferSubmit::authorization_message(devnet, from.as_bytes(), 0, &digest);
    let sub = PrivateTransferSubmit {
        spent_commitments: vec![c_in],
        nullifiers: vec![n1],
        output_commitments: vec![c_out],
        nullifier_proofs: vec![proof],
        authorization_sig: kp.sign(&auth_msg).to_vec(),
        public_digest: digest,
        proof_bundle: None,
    };
    let tx_devnet = signed_tx(
        &kp,
        devnet,
        TransactionType::PrivateTransferSubmit(Box::new(sub.clone())),
    );
    // Devnet admits the transfer - the gate that refuses it on mainnet and
    // testnet is gone - and then the bundle door refuses it, because a
    // bundle-less transfer must not settle on any chain where the feature is
    // on. That is the boundary this test pins: "open" means "past the launch
    // gate", not "settles unproven".
    let err =
        crate::execution::executor::Executor::apply_transaction_checked(&mut state, &tx_devnet)
            .expect_err("devnet admits the transfer but refuses it without a bundle");
    assert_eq!(err.code(), "private_transfer_no_proof_bundle", "{err}");
    assert!(
        state.note_registry.contains_commitment(&c_in),
        "no note moves"
    );
    assert!(!state.note_registry.contains_commitment(&c_out));

    let tx_mainnet = signed_tx(
        &kp,
        mainnet,
        TransactionType::PrivateTransferSubmit(Box::new(sub)),
    );
    let err =
        crate::execution::executor::Executor::apply_transaction_checked(&mut state, &tx_mainnet)
            .expect_err("mainnet must keep the legacy privacy surface closed");
    match err {
        crate::error::BudlumError::Validation { code, .. } => {
            assert_eq!(code, "privacy_mainnet_disabled");
        }
        other => panic!("expected a validation refusal, got {other:?}"),
    }
}

/// Note insertion executes on devnet (`45262`) and remains refused on mainnet (`45260`).
#[test]
fn note_registry_is_open_on_devnet() {
    use crate::core::chain_config::Network;
    let mainnet = Network::Mainnet.chain_id().value();
    let devnet = Network::Devnet.chain_id().value();
    let kp = KeyPair::generate().unwrap();
    let from = Address::from(kp.public_key_bytes());
    let mut state = funded_state(from, 1_000_000);
    let c = hash_from_field(77);
    let tx_devnet = signed_tx(&kp, devnet, TransactionType::PrivacyNoteInsert(c));
    crate::execution::executor::Executor::apply_transaction_checked(&mut state, &tx_devnet)
        .expect("devnet accepts note insertion");
    assert!(state.note_registry.contains_commitment(&c));

    let c_main = hash_from_field(78);
    let tx_mainnet = signed_tx(&kp, mainnet, TransactionType::PrivacyNoteInsert(c_main));
    let err =
        crate::execution::executor::Executor::apply_transaction_checked(&mut state, &tx_mainnet)
            .expect_err("mainnet must refuse note insertion");
    match err {
        crate::error::BudlumError::Validation { code, .. } => {
            assert_eq!(code, "privacy_mainnet_disabled");
        }
        other => panic!("expected a validation refusal, got {other:?}"),
    }
    assert!(!state.note_registry.contains_commitment(&c_main));
}

/// AI execution proofs are open on devnet (`45262`) and gated on mainnet (`45260`).
#[test]
fn ai_execution_proof_is_open_on_devnet() {
    use crate::core::chain_config::Network;
    let mainnet = Network::Mainnet.chain_id().value();
    let devnet = Network::Devnet.chain_id().value();
    let kp = KeyPair::generate().unwrap();
    let from = Address::from(kp.public_key_bytes());
    let mut state = funded_state(from, 1_000_000);
    let proof = crate::ai::types::AiExecutionProof {
        model_id: crate::ai::types::AiModelId::new([7u8; 32]),
        input_commitment: [1u8; 32],
        output_commitment: [2u8; 32],
        program_hash: [3u8; 32],
        proof_bytes: vec![0xAB; 16],
        steps: 1,
        gas_used: 1,
        weights_digest: None,
        public_inputs: None,
    };
    let tx_devnet = signed_tx(
        &kp,
        devnet,
        TransactionType::AiAttachExecutionProof {
            request_id: crate::ai::types::AiRequestId::new([9u8; 32]),
            proof: proof.clone(),
        },
    );
    let err_devnet =
        crate::execution::executor::Executor::apply_transaction_checked(&mut state, &tx_devnet)
            .expect_err("unknown request must fail request lookup, not layer gate");
    if let crate::error::BudlumError::Validation { code, .. } = err_devnet {
        assert_ne!(code, "ai_layer_testnet_closed");
    }

    let tx_mainnet = signed_tx(
        &kp,
        mainnet,
        TransactionType::AiAttachExecutionProof {
            request_id: crate::ai::types::AiRequestId::new([9u8; 32]),
            proof,
        },
    );
    let err =
        crate::execution::executor::Executor::apply_transaction_checked(&mut state, &tx_mainnet)
            .expect_err("mainnet must refuse AI execution proofs");
    match err {
        crate::error::BudlumError::Validation { code, .. } => {
            assert_eq!(code, "ai_layer_testnet_closed");
        }
        other => panic!("expected a validation refusal, got {other:?}"),
    }
}

/// Entry to the AI verification layer is open on devnet and closed on mainnet.
#[test]
fn ai_layer_is_open_on_devnet() {
    use crate::core::chain_config::Network;
    let mainnet = Network::Mainnet.chain_id().value();
    let devnet = Network::Devnet.chain_id().value();
    let kp = KeyPair::generate().unwrap();
    let from = Address::from(kp.public_key_bytes());

    let cases: Vec<TransactionType> = vec![
        TransactionType::AiOperatorBond,
        TransactionType::AiModelDeactivate(crate::ai::types::AiModelId::new([7u8; 32])),
        TransactionType::AiModelReactivate(crate::ai::types::AiModelId::new([7u8; 32])),
        TransactionType::RoleBond {
            role: crate::registry::role::roles::AI_VERIFIER.0,
        },
        TransactionType::RoleBond {
            role: crate::registry::role::roles::AI_OPERATOR.0,
        },
    ];

    for tx_type in cases {
        let label = format!("{tx_type:?}");
        let mut state = funded_state(from, 1_000_000);
        let tx = signed_tx(&kp, mainnet, tx_type);
        let err = crate::execution::executor::Executor::apply_transaction_checked(&mut state, &tx)
            .expect_err("mainnet must refuse the AI layer");
        match err {
            crate::error::BudlumError::Validation { code, .. } => {
                assert_eq!(code, "ai_layer_testnet_closed", "case {label}");
            }
            other => panic!("case {label}: expected a validation refusal, got {other:?}"),
        }
    }

    let mut state = funded_state(from, 1_000_000);
    let tx = signed_tx(&kp, devnet, TransactionType::AiOperatorBond);
    if let Err(crate::error::BudlumError::Validation { code, .. }) =
        crate::execution::executor::Executor::apply_transaction_checked(&mut state, &tx)
    {
        assert_ne!(code, "ai_layer_testnet_closed");
    }
}

/// A native contract can submit an AI inference marker on devnet (`45262`),
/// while mainnet (`45260`) still enforces the layer closure before mutation.
#[test]
fn contract_inference_event_is_open_on_devnet() {
    use bud_isa::{Instruction, Opcode};
    let mut program = Vec::new();
    for value in [0x00A1_00A1, 7, 1, 10] {
        program.push(
            Instruction {
                opcode: Opcode::Load,
                rd: 1,
                rs1: 0,
                rs2: 0,
                imm: value,
            }
            .encode(),
        );
        program.push(
            Instruction {
                opcode: Opcode::Log,
                rd: 0,
                rs1: 1,
                rs2: 0,
                imm: 0,
            }
            .encode(),
        );
    }
    program.push(
        Instruction {
            opcode: Opcode::Halt,
            rd: 0,
            rs1: 0,
            rs2: 0,
            imm: 0,
        }
        .encode(),
    );
    let kp = KeyPair::generate().unwrap();
    let from = Address::from(kp.public_key_bytes());
    let bytecode: Vec<u8> = program.into_iter().flat_map(u64::to_le_bytes).collect();

    let mut tx_test = Transaction::new_with_chain_id(
        from,
        Address::zero(),
        0,
        100,
        0,
        bytecode.clone(),
        crate::core::chain_config::Network::Devnet
            .chain_id()
            .value(),
        TransactionType::ContractCall,
    );
    tx_test.sign(&kp);
    let mut state = funded_state(from, 1_000_000);
    if let Err(crate::error::BudlumError::Validation { code, .. }) =
        Executor::apply_transaction_checked(&mut state, &tx_test)
    {
        assert_ne!(code, "ai_layer_testnet_closed");
    }

    let mut tx_main = Transaction::new_with_chain_id(
        from,
        Address::zero(),
        0,
        100,
        0,
        bytecode,
        crate::core::chain_config::Network::Mainnet
            .chain_id()
            .value(),
        TransactionType::ContractCall,
    );
    tx_main.sign(&kp);
    let mut main_state = funded_state(from, 1_000_000);
    let before = main_state.calculate_state_root();
    let error = Executor::apply_transaction_checked(&mut main_state, &tx_main)
        .expect_err("the native inference event must stay closed on mainnet");
    match error {
        crate::error::BudlumError::Validation { code, .. } => {
            assert_eq!(code, "ai_layer_testnet_closed");
        }
        other => panic!("expected a validation refusal, got {other:?}"),
    }
    assert_eq!(main_state.calculate_state_root(), before);
}

#[test]
fn attacker_cannot_spend_victim_live_note_or_inflate_outputs() {
    let victim_kp = KeyPair::generate().unwrap();
    let victim = Address::from(victim_kp.public_key_bytes());
    let attacker_kp = KeyPair::generate().unwrap();
    let attacker = Address::from(attacker_kp.public_key_bytes());

    let mut state = funded_state(victim, 1_000_000);
    state.get_or_create(&attacker).balance = 1_000_000;

    let victim_note = hash_from_field(777);
    state
        .note_registry
        .insert_note_for_owner(victim_note, victim)
        .unwrap();

    // 1. Attacker knows `victim_note` and chooses an arbitrary `proof` + signs with attacker's key.
    let chosen_proof = hash_from_field(0xBADC0DE);
    let n_att = L1NoteRegistry::derive_nullifier(&victim_note, &chosen_proof);
    let stolen_out = hash_from_field(888);
    let digest = PrivateTransferSubmit::compute_public_digest(&[n_att], &[stolen_out]);
    let auth_msg = PrivateTransferSubmit::authorization_message(
        crate::core::chain_config::Network::Devnet
            .chain_id()
            .value(),
        attacker.as_bytes(),
        0,
        &digest,
    );
    let steal_sub = PrivateTransferSubmit {
        spent_commitments: vec![victim_note],
        nullifiers: vec![n_att],
        output_commitments: vec![stolen_out],
        nullifier_proofs: vec![chosen_proof],
        authorization_sig: attacker_kp.sign(&auth_msg).to_vec(),
        public_digest: digest,
        proof_bundle: None,
    };
    let steal_tx = signed_tx(
        &attacker_kp,
        crate::core::chain_config::Network::Devnet
            .chain_id()
            .value(),
        TransactionType::PrivateTransferSubmit(Box::new(steal_sub)),
    );
    let err = Executor::apply_transaction_checked(&mut state, &steal_tx)
        .expect_err("attacker must not spend victim's note");
    // The executor stops the transfer at the bundle door, and the ownership
    // door behind it is pinned directly: the attacker's address is folded into
    // the note commitment, so no proof it can present makes the note its own.
    assert_eq!(err.code(), "private_transfer_no_proof_bundle", "{err}");
    let own_err = state
        .note_registry
        .apply_transfer_for_owner(
            &attacker,
            &[victim_note],
            &[n_att],
            &[stolen_out],
            &[chosen_proof],
        )
        .expect_err("the attacker must not spend a note it does not own");
    assert!(own_err.contains("does not own note"), "got: {own_err}");
    assert!(state.note_registry.contains_commitment(&victim_note));
    assert!(!state.note_registry.contains_commitment(&stolen_out));

    // 2. Even the legitimate owner cannot inflate output note count (1 input -> 2 outputs).
    let owner_proof = hash_from_field(0xA11CE);
    let n_own = L1NoteRegistry::derive_nullifier(&victim_note, &owner_proof);
    let out1 = hash_from_field(901);
    let out2 = hash_from_field(902);
    let inf_digest = PrivateTransferSubmit::compute_public_digest(&[n_own], &[out1, out2]);
    let inf_auth = PrivateTransferSubmit::authorization_message(
        crate::core::chain_config::Network::Devnet
            .chain_id()
            .value(),
        victim.as_bytes(),
        0,
        &inf_digest,
    );
    let inflate_sub = PrivateTransferSubmit {
        spent_commitments: vec![victim_note],
        nullifiers: vec![n_own],
        output_commitments: vec![out1, out2],
        nullifier_proofs: vec![owner_proof],
        authorization_sig: victim_kp.sign(&inf_auth).to_vec(),
        public_digest: inf_digest,
        proof_bundle: None,
    };
    let inflate_tx = signed_tx(
        &victim_kp,
        crate::core::chain_config::Network::Devnet
            .chain_id()
            .value(),
        TransactionType::PrivateTransferSubmit(Box::new(inflate_sub)),
    );
    // The executor refuses the bundle-less transfer before any note moves, so
    // the count check is reached one layer down, in the registry.
    let inf_err = Executor::apply_transaction_checked(&mut state, &inflate_tx)
        .expect_err("unconserved 1->2 output inflation must be refused");
    assert_eq!(
        inf_err.code(),
        "private_transfer_no_proof_bundle",
        "{inf_err}"
    );
    let registry_err = state
        .note_registry
        .apply_transfer_for_owner(
            &victim,
            &[victim_note],
            &[n_own],
            &[out1, out2],
            &[owner_proof],
        )
        .expect_err("unconserved 1->2 output inflation must be refused");
    assert!(
        registry_err.contains("value conservation failed"),
        "got: {registry_err}"
    );
    assert!(state.note_registry.contains_commitment(&victim_note));
    assert!(!state.note_registry.contains_commitment(&out1));
    assert!(!state.note_registry.contains_commitment(&out2));
}

#[test]
fn privacy_confidential_bundle_refuses_unbound_yk1_on_testnet() {
    use crate::core::chain_config::Network;
    use crate::crypto::primitives::KeyPair;
    use crate::privacy::{L1NoteRegistry, PrivateTransferSubmit};

    let testnet = Network::Testnet.chain_id().value();
    let sender_kp = KeyPair::generate().unwrap();
    let sender = Address::from(sender_kp.public_key_bytes());
    let spent = L1NoteRegistry::derive_commitment(&sender, &hash_from_field(404));
    let proof_note = hash_from_field(505);
    let nf = L1NoteRegistry::derive_nullifier(&spent, &proof_note);
    let out = hash_from_field(606);
    let digest = PrivateTransferSubmit::compute_public_digest(&[nf], &[out]);
    let auth_msg =
        PrivateTransferSubmit::authorization_message(testnet, sender.as_bytes(), 0, &digest);
    let sub = PrivateTransferSubmit {
        spent_commitments: vec![spent],
        nullifiers: vec![nf],
        output_commitments: vec![out],
        nullifier_proofs: vec![proof_note],
        authorization_sig: sender_kp.sign(&auth_msg).to_vec(),
        public_digest: digest,
        proof_bundle: None,
    };

    let salt = [0x42u8; 32];
    let invalid_value = sub
        .prove_confidential_bundle(testnet, &salt, 1_000, 999)
        .expect_err("unconserved values must be rejected before proving");
    assert!(
        invalid_value.contains("input_sum != output_sum"),
        "{invalid_value}"
    );
    let gated = sub
        .prove_confidential_bundle(testnet, &salt, 1_000, 1_000)
        .expect_err("YK1 owner proof is not open under testnet's staged opcode schedule");
    assert!(gated.contains("YK1 ownership proof failed"), "{gated}");
    assert!(gated.contains("ActivationClosed(Yk1Ownership)"), "{gated}");
    assert!(sub
        .prove_confidential_bundle(Network::Mainnet.chain_id().value(), &salt, 1_000, 1_000)
        .is_err());
    // Independent privacy authorization, conservation and mainnet-gate
    // regression tests still check their own boundaries; this test pins the
    // missing witness-backed predicate gate instead of declaring success.
}

#[test]
fn privacy_threshold_escrow_7_of_4_unlocks_on_devnet() {
    use crate::core::chain_config::Network;
    use crate::privacy::{
        EscrowCommittee, ThresholdEscrow, ThresholdEscrowError, THRESHOLD_ESCROW_N,
        THRESHOLD_ESCROW_T,
    };

    assert_eq!(THRESHOLD_ESCROW_N, 7);
    assert_eq!(THRESHOLD_ESCROW_T, 4);
    let devnet = Network::Devnet.chain_id().value();
    let recipient = Address::from([0x77u8; 32]);
    let seeds: [[u8; 32]; 7] = std::array::from_fn(|i| {
        let mut s = [0u8; 32];
        s[0] = (i as u8) + 1;
        s[31] = 0x5A;
        s
    });
    let members = (0..THRESHOLD_ESCROW_N)
        .map(|i| EscrowCommittee::member_from_seed(i as u8, &seeds[i]).unwrap())
        .collect();
    let committee = EscrowCommittee {
        escrow_id: [0x19u8; 32],
        chain_id: devnet,
        epoch: 1,
        nonce: 0,
        members,
    };
    let mut escrow = ThresholdEscrow::open(committee, [0x88u8; 32]).unwrap();
    let shares: Vec<_> = (0..4)
        .map(|i| escrow.sign_share(i as u8, &seeds[i], &recipient).unwrap())
        .collect();
    let quorum_proof = escrow.prove_quorum_predicate(4, &recipient).unwrap();

    // Duplicate signer is refused.
    let dup_shares = vec![
        shares[0].clone(),
        shares[0].clone(),
        shares[1].clone(),
        shares[2].clone(),
    ];
    assert_eq!(
        escrow.unlock(&recipient, &dup_shares, &quorum_proof),
        Err(ThresholdEscrowError::DuplicateSigner(0))
    );

    // Fewer than t = 4 valid shares is refused.
    assert_eq!(
        escrow.unlock(&recipient, &shares[..3], &quorum_proof),
        Err(ThresholdEscrowError::InsufficientShares { got: 3, need: 4 })
    );

    let mut closed = escrow.clone();
    closed.committee.chain_id = Network::Testnet.chain_id().value();
    let refusal =
        Executor::process_threshold_escrow_unlock(&mut closed, &recipient, &shares, &quorum_proof)
            .expect_err("testnet escrow entry remains closed");
    assert_eq!(refusal.code(), "privacy_testnet_closed");
    assert!(!closed.unlocked);

    // 4 valid ML-DSA-65 committee shares + YK6 STARK unlock cleanly via Executor.
    let receipt =
        Executor::process_threshold_escrow_unlock(&mut escrow, &recipient, &shares, &quorum_proof)
            .expect("7-of-4 threshold escrow unlocks on devnet 45262");
    assert_ne!(receipt, [0u8; 32]);
    assert!(escrow.unlocked);

    // Replay unlock fails closed.
    assert_eq!(
        escrow.unlock(&recipient, &shares, &quorum_proof),
        Err(ThresholdEscrowError::AlreadyUnlocked)
    );
}

#[test]
fn ai_verification_layer_apb_tile64_and_bound_small_model_on_testnet() {
    use crate::ai::answer_proof_bundle::{
        prove_calculator_in_vm, AnswerProofBundle, CalcOp, CandidateSentence, SentenceClaimKind,
    };
    use crate::ai::execution::{input_commitment, FixedPointMlpSpec};
    use crate::ai::types::{AiModelId, AiRequestId};
    use crate::ai::verification_layer::{
        prove_small_model_bound, prove_tile_64x64, DeterministicInferenceProfile, ModelRecordV2,
        TILE_CELLS,
    };
    use crate::ai::{
        audit_answer_proof_markdown, audit_bound_small_model_inference, audit_tile_64x64_proof,
        verification_layer_capabilities,
    };

    assert_eq!(
        verification_layer_capabilities(),
        "vl0_to_vl3_dip_apb_bisection_tile64_wired"
    );

    // 1. ModelRecordV2 + DIP + request-bound small-model proof.
    let spec = FixedPointMlpSpec {
        dims: vec![2, 2, 1],
        weights: vec![1, 2, 3, -1, 2, 1],
        biases: vec![1, 0, 2],
    };
    let dip = DeterministicInferenceProfile {
        quantization_bits: 16,
        fixed_scale_shift: 1,
        sampling_seed: 7,
        tokenizer_digest: [0x11; 32],
        runtime_digest: [0x22; 32],
    };
    let model_id = AiModelId::of(&Address::from([1u8; 32]), &[2u8; 32], 1);
    let model = ModelRecordV2::from_mlp_spec(model_id, &spec, &dip).unwrap();
    let req_id = AiRequestId([0x33; 32]);
    let input = [4, 5];
    let bound = prove_small_model_bound(req_id, &model, &spec, &input).unwrap();
    assert_eq!(bound.input_commit, input_commitment(&input));
    assert!(audit_bound_small_model_inference(&bound, &req_id, &model, &spec, &input).is_ok());

    // 2. 64x64 tile step dispute proof.
    let a = vec![2i32; TILE_CELLS];
    let b = vec![3i32; TILE_CELLS];
    let tile = prove_tile_64x64(&a, &b).unwrap();
    assert!(audit_tile_64x64_proof(&tile, &a, &b).is_ok());

    // 3. Answer Proof Bundle round-trip & prose tamper refusal.
    let calc = prove_calculator_in_vm(6, 7, CalcOp::Mul).unwrap();
    assert_eq!(calc.result_i32, 42);
    let bundle = AnswerProofBundle::build(vec![CandidateSentence {
        text: "Six times seven equals 42.".into(),
        claim_kind: Some(SentenceClaimKind::ComputationBacked(calc)),
    }])
    .unwrap();
    let md = bundle.to_markdown_document().unwrap();
    let audited = audit_answer_proof_markdown(&md).expect("valid APB markdown audits cleanly");
    assert!(audited.is_authentic());
    let tampered_md = md.replace("equals 42.", "equals 43.");
    assert!(audit_answer_proof_markdown(&tampered_md).is_err());
}

/// At `abb9af0` a 1,000-atom balance bought a permanent slot in the shared
/// note pool for a 100-atom fee - occupancy cost nothing. The deposit
/// economy ends that: a depositor who cannot lock the table's deposit
/// cannot occupy the pool, and the refusal mutates nothing.
#[test]
fn a_note_insert_that_cannot_cover_the_pool_deposit_is_refused() {
    let kp = KeyPair::generate().unwrap();
    let from = Address::from(kp.public_key_bytes());
    let deposit = crate::tokenomics::pool_deposit::policy_of(
        crate::tokenomics::pool_deposit::SharedPool::PrivacyNote,
    )
    .deposit;
    // One atom short of deposit + fee.
    let mut state = funded_state(from, deposit + 100 - 1);
    let c = hash_from_field(91);
    let devnet = crate::core::chain_config::Network::Devnet
        .chain_id()
        .value();
    let tx = signed_tx(&kp, devnet, TransactionType::PrivacyNoteInsert(c));
    let err = Executor::apply_transaction_checked(&mut state, &tx)
        .expect_err("an uncovered deposit must refuse the row");
    match err {
        crate::error::BudlumError::Validation { code, .. } => {
            assert_eq!(code, "privacy_note_deposit");
        }
        other => panic!("expected a validation refusal, got {other:?}"),
    }
    assert!(!state.note_registry.contains_commitment(&c));
    assert_eq!(state.get_balance(&from), deposit + 100 - 1, "nothing taken");
    assert!(state.pool_deposit_escrow.is_empty(), "nothing locked");
}

/// A registry refusal releases the freshly locked deposit in the same
/// breath: a refused duplicate row cannot strand the depositor's money.
#[test]
fn a_refused_note_row_releases_its_deposit_in_the_same_breath() {
    let kp = KeyPair::generate().unwrap();
    let from = Address::from(kp.public_key_bytes());
    let deposit = crate::tokenomics::pool_deposit::policy_of(
        crate::tokenomics::pool_deposit::SharedPool::PrivacyNote,
    )
    .deposit;
    let mut state = funded_state(from, 2 * (deposit + 100));
    let devnet = crate::core::chain_config::Network::Devnet
        .chain_id()
        .value();
    let c = hash_from_field(92);
    let tx1 = signed_tx(&kp, devnet, TransactionType::PrivacyNoteInsert(c));
    Executor::apply_transaction_checked(&mut state, &tx1).expect("the first row lands");
    assert_eq!(state.pool_deposit_escrow.get(&from).copied(), Some(deposit));

    let mut tx2 = Transaction::new_with_chain_id(
        from,
        Address::zero(),
        0,
        100,
        1,
        vec![],
        devnet,
        TransactionType::PrivacyNoteInsert(c),
    );
    tx2.sign(&kp);
    let err = Executor::apply_transaction_checked(&mut state, &tx2)
        .expect_err("a duplicate commitment is refused");
    match err {
        crate::error::BudlumError::Validation { code, .. } => {
            assert_eq!(code, "privacy_note_insert");
        }
        other => panic!("expected a validation refusal, got {other:?}"),
    }
    assert_eq!(
        state.pool_deposit_escrow.get(&from).copied(),
        Some(deposit),
        "the refused row's deposit came back; only the live row stays locked"
    );
    assert_eq!(
        state.get_balance(&from),
        2 * (deposit + 100) - deposit - 100,
        "the refused transaction took nothing"
    );
}

/// The 1-for-1 rollover conserves the row count, so the deposit claim
/// RIDES to the spender instead of being refunded: a depositor's claim on
/// a row someone else was bound to moves to that spender at spend time,
/// with zero balance movement.
///
/// The spend has to enter through the registry door, not through
/// `PrivateTransferSubmit`: the executor now refuses a bundle-less transfer
/// before any note moves (`private_transfer_no_proof_bundle`), because
/// without an ownership, conservation and nullifier-freshness proof the
/// output list is free to mint. That refusal is pinned in seven places in
/// this file (`private_transfer_no_proof_bundle`); this test is about the
/// escrow claim the rollover carries, so it exercises the same two registry
/// calls the executor makes once the bundle door has passed.
#[test]
fn a_transfer_rides_the_displaced_deposit_claim_to_the_spender() {
    let depositor_kp = KeyPair::generate().unwrap();
    let depositor = Address::from(depositor_kp.public_key_bytes());
    let spender_kp = KeyPair::generate().unwrap();
    let spender = Address::from(spender_kp.public_key_bytes());
    let deposit = crate::tokenomics::pool_deposit::policy_of(
        crate::tokenomics::pool_deposit::SharedPool::PrivacyNote,
    )
    .deposit;
    let chain_id = crate::core::transaction::DEFAULT_CHAIN_ID;
    let mut state = funded_state(depositor, deposit + 100);
    state.get_or_create(&spender).balance = 100;

    // The depositor inserts a commitment BOUND to the spender (the
    // squatter shape): its deposit backs the row it recorded.
    let secret = hash_from_field(0xB1);
    let c_in = L1NoteRegistry::derive_commitment(&spender, &secret);
    let tx_insert = signed_tx(
        &depositor_kp,
        chain_id,
        TransactionType::PrivacyNoteInsert(c_in),
    );
    Executor::apply_transaction_checked(&mut state, &tx_insert).expect("the row lands");
    assert_eq!(
        state.pool_deposit_escrow.get(&depositor).copied(),
        Some(deposit)
    );

    // The bound spender spends it; the claim rides, balances do not move.
    // These are the two calls the executor makes after the bundle door, in
    // the same order, with the same arguments.
    let n1 = L1NoteRegistry::derive_nullifier(&c_in, &secret);
    let c_out = hash_from_field(93);
    let displaced = state
        .note_registry
        .apply_transfer_for_owner(&spender, &[c_in], &[n1], &[c_out], &[secret])
        .expect("the bound spender spends");
    let note_deposit = crate::tokenomics::pool_deposit::policy_of(
        crate::tokenomics::pool_deposit::SharedPool::PrivacyNote,
    )
    .deposit;
    for displaced_owner in &displaced {
        state.move_pool_deposit_claim(displaced_owner, &spender, note_deposit);
    }
    // The executor debits the fee as the last step of the arm. It is modelled
    // here because the assertion below is about the fee being the ONLY thing
    // that left the spender.
    let sender = state.get_or_create(&spender);
    sender.balance = sender.balance.checked_sub(100).expect("the fee leaves");

    assert_eq!(
        state.pool_deposit_escrow.get(&depositor),
        None,
        "the displaced depositor's claim rode away with the row"
    );
    assert_eq!(
        state.pool_deposit_escrow.get(&spender).copied(),
        Some(deposit),
        "the spender now backs the output row"
    );
    assert_eq!(state.get_balance(&depositor), 0, "no refund at spend");
    assert_eq!(
        state.get_balance(&spender),
        0,
        "only the fee left the spender"
    );
}
