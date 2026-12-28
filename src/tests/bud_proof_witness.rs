//! A custody proof travels in the witness of the transaction that
//! answers with it, bound by the body's digest and dropped after finality.

use crate::bud::custody::{CustodyProof, SUB_BLOCK};
use crate::bud::tx::BudTx;
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::block::Block;
use crate::core::transaction::{
    custody_proofs_digest, Transaction, TransactionType, DEFAULT_CHAIN_ID,
};
use crate::crypto::primitives::KeyPair;
use crate::mempool::duty_lane::{self, DutyRefusal, FULL_BATCHES_PER_WINDOW};
use crate::mempool::pool::{Mempool, MempoolConfig, MempoolError};

fn proof(tag: u8) -> CustodyProof {
    CustodyProof {
        segment: u64::from(tag),
        esi: 3,
        position: 3,
        sub_block: 1,
        bytes: [tag; SUB_BLOCK],
        symbol_path: vec![Some([tag; 32]); 6],
        root_path: (0..12).map(|i| Some([i; 32])).collect(),
        segment_root: [tag; 32],
        segment_path: Vec::new(),
    }
}

fn answers(keys: &KeyPair, nonce: u64, proofs: Vec<CustodyProof>) -> Transaction {
    let body = BudTx::CustodyAnswers {
        answers: (0..proofs.len() as u64).map(|s| ([7; 32], s)).collect(),
        proofs_digest: custody_proofs_digest(&proofs),
    };
    let mut tx = Transaction::new_with_chain_id(
        Address::from(keys.public_key_bytes()),
        Address::zero(),
        0,
        1,
        nonce,
        Vec::new(),
        DEFAULT_CHAIN_ID,
        TransactionType::Bud(Box::new(body)),
    );
    tx.custody_proofs = proofs;
    tx.hash = tx.calculate_hash();
    tx.sign(keys);
    tx
}

#[test]
fn a_proof_batch_commits_to_the_proofs_in_its_witness() {
    let keys = KeyPair::from_seed(&[41; 32]).unwrap();
    let tx = answers(&keys, 0, vec![proof(1), proof(2)]);
    assert!(tx.custody_proofs_are_bound() && tx.verify());
    let witness = tx.witness().hash(&[1; 32]);
    let mut other = tx.clone();
    other.custody_proofs[1].bytes[0] ^= 1;
    // The id is the body's, so it does not change; the digest does.
    assert_eq!(other.calculate_hash(), tx.hash);
    assert!(!other.custody_proofs_are_bound() && !other.verify());
    assert_ne!(other.witness().hash(&[1; 32]), witness);
    other = tx.clone();
    other.custody_proofs.swap(0, 1);
    assert!(!other.custody_proofs_are_bound());
}

#[test]
fn a_proof_batch_without_its_witness_is_refused() {
    let keys = KeyPair::from_seed(&[42; 32]).unwrap();
    let mut tx = answers(&keys, 0, vec![proof(1)]);
    let mut state = AccountState::new();
    state.add_balance(&tx.from, 1);
    state.validate_transaction(&tx).expect("whole, it is valid");
    tx.custody_proofs.clear();
    assert!(!tx.custody_proofs_are_bound());
    state
        .validate_transaction(&tx)
        .expect_err("nothing answers the audits");
    let mut pool = Mempool::new(MempoolConfig::default());
    pool.sync_duty_validators([tx.from]);
    assert!(matches!(
        pool.add_transaction(tx),
        Err(MempoolError::InvalidTransaction(_))
    ));
}

#[test]
fn a_pruned_node_keeps_the_batch_and_drops_the_proofs() {
    let keys = KeyPair::from_seed(&[43; 32]).unwrap();
    let tx = answers(&keys, 0, vec![proof(1), proof(2)]);
    let block = Block::new(1, "00".repeat(32), vec![tx.clone()]);
    assert!(!block.witness_is_stripped());
    let kept = block.without_witnesses();
    assert!(kept.witness_is_stripped());
    let body = &kept.transactions[0];
    assert!(body.custody_proofs.is_empty());
    assert_eq!(body.tx_type, tx.tx_type);
    assert_eq!(body.calculate_hash(), tx.hash);
    assert_eq!(kept.tx_root, block.tx_root);
    let saved = block.witness_section_bytes() - kept.witness_section_bytes();
    assert!(saved > 2 * SUB_BLOCK);
}

#[test]
fn the_duty_lane_measures_a_proof_batch_in_binary_bytes() {
    let keys = KeyPair::from_seed(&[44; 32]).unwrap();
    let tx = answers(&keys, 0, (0..16).map(proof).collect());
    let binary = usize::try_from(bincode::serialized_size(&tx).unwrap()).unwrap();
    assert_eq!(duty_lane::block_bytes(&tx), binary + 1);
    let json = serde_json::to_vec(&tx).unwrap().len();
    assert!(json > 2 * binary, "{json} in JSON, {binary} in binary");
}

#[test]
fn a_full_validator_fits_four_batches_in_a_window() {
    let full = KeyPair::from_seed(&[45; 32]).unwrap();
    let phone = KeyPair::from_seed(&[46; 32]).unwrap();
    let mut pool = Mempool::new(MempoolConfig::default());
    let of = |k: &KeyPair| Address::from(k.public_key_bytes());
    pool.sync_duty_validators([of(&full), of(&phone)]);
    pool.sync_full_validators([of(&full)]);
    for nonce in 0..FULL_BATCHES_PER_WINDOW as u64 {
        pool.admit_at(answers(&full, nonce, vec![proof(1)]), 1)
            .unwrap();
    }
    let refused = |r| {
        matches!(
            r,
            Err(MempoolError::DutyLaneRefused(
                DutyRefusal::SecondBatchInWindow { .. }
            ))
        )
    };
    let fifth = answers(&full, FULL_BATCHES_PER_WINDOW as u64, vec![proof(1)]);
    assert!(refused(pool.admit_at(fifth.clone(), 1)));
    pool.admit_at(answers(&phone, 0, vec![proof(1)]), 1)
        .unwrap();
    assert!(refused(
        pool.admit_at(answers(&phone, 1, vec![proof(1)]), 1)
    ));
    // The next window takes the next one.
    pool.admit_at(fifth, 10 * 60 * 1000 + 1).unwrap();
}

/// The mobile core pins the same bytes in `mobile/core/src/duty.rs`.
#[test]
fn the_proof_digest_is_the_phones() {
    let proof = CustodyProof {
        segment: 1,
        esi: 2,
        position: 3,
        sub_block: 4,
        bytes: [5; SUB_BLOCK],
        symbol_path: vec![Some([6; 32]), None],
        root_path: vec![Some([7; 32])],
        segment_root: [8; 32],
        segment_path: vec![None],
    };
    assert_eq!(
        hex::encode(custody_proofs_digest(&[proof])),
        "6abc97fef4cabd1cd25366fd5c6aea1839f465955ef4f9b81bd63bbbbfc29d01"
    );
}
