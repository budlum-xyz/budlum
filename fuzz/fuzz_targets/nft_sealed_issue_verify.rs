#![no_main]

//! Sealed NFT history target: a birth proof has one encoding, and a history
//! in which the chain holds no move ends with the one it was born to.

use budlum_core::bud::sealed_volume::{verify_history, BirthProof};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((head, rest)) = data.split_first_chunk::<64>() else {
        return;
    };
    let (commitment, item) = head.split_at(32);
    let (commitment, item) = (commitment.try_into().unwrap(), item.try_into().unwrap());
    let (proof, owners) = rest.split_at(rest.len().min(BirthProof::BYTES));
    let Ok(proof) = BirthProof::decode(proof) else {
        return;
    };
    let owners: Vec<([u8; 32], [u8; 16])> = owners
        .chunks_exact(48)
        .take(80)
        .map(|c| (c[..32].try_into().unwrap(), c[32..].try_into().unwrap()))
        .collect();
    assert_eq!(BirthProof::decode(&proof.encode()).as_ref(), Ok(&proof));
    if let Ok(owner) = verify_history(commitment, item, &proof, &owners, |_| None) {
        assert_eq!(owners.len(), 1);
        assert_eq!(owner, owners[0].0);
        // The birth is bound to its owner, their blind and the item.
        let (mut other, mut elsewhere) = (owners.clone(), *item);
        other[0].0[0] ^= 1;
        assert!(verify_history(commitment, item, &proof, &other, |_| None).is_err());
        other[0].0[0] ^= 1;
        other[0].1[0] ^= 1;
        assert!(verify_history(commitment, item, &proof, &other, |_| None).is_err());
        elsewhere[0] ^= 1;
        assert!(verify_history(commitment, &elsewhere, &proof, &owners, |_| None).is_err());
    }
});
