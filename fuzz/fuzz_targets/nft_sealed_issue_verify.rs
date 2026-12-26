#![no_main]

//! Sealed NFT history target: a birth proof has one encoding, and no history
//! a stranger makes up leads from a volume to them.

use budlum_core::bud::sealed_volume::{verify_history, BirthProof};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((head, rest)) = data.split_first_chunk::<64>() else {
        return;
    };
    let (commitment, item) = head.split_at(32);
    let (commitment, item) = (
        commitment.try_into().unwrap(),
        item.try_into().unwrap(),
    );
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
    assert!(verify_history(commitment, item, &proof, &owners, |_| None).is_err());
});
