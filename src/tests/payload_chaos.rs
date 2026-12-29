//! Every payload of the chain, made at random, against the two promises the
//! rest of the node builds on: the sender signed all of it, and a peer
//! receives what this node holds.
//!
//! The payloads come from [`super::chaos_values`], which reads their shape
//! from `serde`. A payload added tomorrow is covered tomorrow.

use std::collections::{BTreeMap, BTreeSet};

use super::chaos_values::Values;
use crate::core::address::Address;
use crate::core::transaction::{Transaction, TransactionType};
use crate::network::bounded_bincode::decode_bounded_bincode;
use crate::network::proto_conversions::check_wire_form;
use crate::network::protocol::MAX_TX_SIZE;

/// The accounts, ids and hashes the payloads name.
const POOL: [[u8; 32]; 4] = [[0x11; 32], [0x22; 32], [0x33; 32], [0x44; 32]];

/// How many payloads one test looks at.
const PAYLOADS: usize = 2_500;

/// The index of a payload's variant, as every encoding of it starts.
fn variant(payload: &TransactionType) -> u32 {
    let bytes = bincode::serialize(payload).unwrap();
    u32::from_le_bytes(bytes[..4].try_into().unwrap())
}

/// The name of a payload's variant.
fn name(payload: &TransactionType) -> String {
    format!("{payload:?}")
        .chars()
        .take_while(char::is_ascii_alphanumeric)
        .collect()
}

/// `PAYLOADS` payloads that show every variant of every enum among them.
fn payloads(seed: u64) -> Vec<TransactionType> {
    let mut values = Values::new(seed, &POOL);
    let made: Vec<TransactionType> = (0..PAYLOADS).map(|_| values.make()).collect();
    assert!(
        values.all_shown(),
        "{PAYLOADS} payloads leave out {:?}",
        values.not_shown()
    );
    made
}

fn transaction(payload: TransactionType) -> Transaction {
    Transaction::new_with_chain_id(
        Address::from(POOL[0]),
        Address::from(POOL[1]),
        100,
        10,
        1,
        vec![1],
        45_262,
        payload,
    )
}

/// A byte of the payload that nobody signed is a byte a relay may rewrite:
/// the signature, the transaction id and the block hash all stay the same
/// while the transaction does something else.
#[test]
fn a_payload_that_changed_anywhere_is_another_transaction() {
    let mut values = Values::new(1, &POOL);
    let mut changed = 0usize;
    for payload in payloads(1) {
        let mut tx = transaction(payload);
        let signed = tx.signing_hash();
        let bytes = bincode::serialize(&tx.tx_type).unwrap();
        let original = tx.tx_type.clone();
        for _ in 0..24 {
            let at = values.below(bytes.len());
            let mut other = bytes.clone();
            other[at] ^= 1 << values.below(8);
            let Ok(other) = decode_bounded_bincode::<TransactionType>(&other, MAX_TX_SIZE) else {
                continue;
            };
            if other == original {
                // Another spelling of the same value, an upper case address.
                continue;
            }
            tx.tx_type = other;
            assert_ne!(
                tx.signing_hash(),
                signed,
                "byte {at} of this payload is not signed: {original:?}\nit became {:?}",
                tx.tx_type
            );
            changed += 1;
        }
    }
    assert!(changed > PAYLOADS, "only {changed} payloads changed");
}

/// The same for the envelope around the payload. The signature and the keys
/// that verify it are the only parts a signing hash cannot cover. Custody
/// proofs are witness too: the signed body holds their digest, and
/// `custody_proofs_are_bound` refuses any others.
#[test]
fn an_envelope_that_changed_anywhere_is_another_transaction() {
    let unsigned_parts = |tx: &Transaction| {
        let mut tx = tx.clone();
        tx.hash.clear();
        tx.signature = None;
        tx.signer_public_key.clear();
        tx.auth_claim = None;
        tx.custody_proofs.clear();
        if let Some(authorization) = &mut tx.authorization {
            authorization.signatures.clear();
        }
        tx
    };
    let mut values = Values::new(2, &POOL);
    let mut changed = 0usize;
    for _ in 0..1_500 {
        let tx: Transaction = values.make();
        let signed = tx.signing_hash();
        let bytes = bincode::serialize(&tx).unwrap();
        for _ in 0..24 {
            let at = values.below(bytes.len());
            let mut other = bytes.clone();
            other[at] ^= 1 << values.below(8);
            let Ok(other) = decode_bounded_bincode::<Transaction>(&other, MAX_TX_SIZE) else {
                continue;
            };
            if unsigned_parts(&other) == unsigned_parts(&tx) {
                continue;
            }
            assert_ne!(
                other.signing_hash(),
                signed,
                "byte {at} is not signed: {tx:?}\nit became {other:?}"
            );
            changed += 1;
        }
    }
    assert!(changed > 1_500, "only {changed} transactions changed");
}

/// Every payload can cross the network. One that a peer would read as another
/// value, or not at all, is refused before it reaches the pool.
#[test]
fn every_payload_can_reach_a_peer_unchanged() {
    let mut crossed: BTreeMap<u32, bool> = BTreeMap::new();
    let mut names: BTreeMap<u32, String> = BTreeMap::new();
    let mut last: BTreeMap<u32, String> = BTreeMap::new();
    for payload in payloads(3) {
        let index = variant(&payload);
        names.entry(index).or_insert_with(|| name(&payload));
        let verdict = check_wire_form(&transaction(payload));
        if let Err(reason) = &verdict {
            last.insert(index, reason.clone());
        }
        *crossed.entry(index).or_default() |= verdict.is_ok();
    }
    let stuck: BTreeSet<String> = crossed
        .iter()
        .filter(|(_, crossed)| !**crossed)
        .map(|(index, _)| format!("{}: {:?}", names[index], last.get(index)))
        .collect();
    assert!(stuck.is_empty(), "no value of these crosses: {stuck:#?}");
}
