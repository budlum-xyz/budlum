//! A private transfer pays the same fee floor as every other transaction.
//!
//! The note proofs hide what moves, not who pays: the sender is an account,
//! and admission reads its fee before anything else about the transfer.

use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};
use crate::crypto::primitives::KeyPair;
use crate::privacy::PrivateTransferSubmit;

#[test]
fn a_private_transfer_below_the_fee_floor_is_refused() {
    let outputs = vec![budlum_note_packing::hash_from_field(3)];
    let nullifiers = vec![budlum_note_packing::hash_from_field(2)];
    let submit = PrivateTransferSubmit {
        spent_commitments: vec![budlum_note_packing::hash_from_field(1)],
        public_digest: PrivateTransferSubmit::compute_public_digest(&nullifiers, &outputs),
        nullifiers,
        output_commitments: outputs,
        nullifier_proofs: vec![budlum_note_packing::hash_from_field(0xA11CE)],
        authorization_sig: vec![0u8; 64],
        proof_bundle: None,
    };
    assert!(submit.validate_shape().is_ok());

    let sender = KeyPair::generate().expect("key");
    let from = Address::from(sender.public_key_bytes());
    let mut state = AccountState::new();
    state.base_fee = 50;
    state.add_balance(&from, 1_000);
    let paying = |fee: u64| {
        let mut tx = Transaction::new_with_chain_id(
            from,
            Address::zero(),
            0,
            fee,
            0,
            Vec::new(),
            DEFAULT_CHAIN_ID,
            TransactionType::PrivateTransferSubmit(Box::new(submit.clone())),
        );
        tx.sign(&sender);
        tx
    };

    let floor = state.required_fee(&paying(0));
    assert_eq!(floor, 50);
    let refusal = state
        .validate_transaction(&paying(floor - 1))
        .expect_err("one below the floor");
    assert!(refusal.contains("Fee too low"), "{refusal}");
    state
        .validate_transaction(&paying(floor))
        .expect("the floor is enough");
}
