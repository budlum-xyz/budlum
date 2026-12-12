//! Bindings the proof cannot choose: the anchor it names, the height a
//! parent step moves, and a non-zero header digest in the envelope.

use budlum_nipopow::envelope::{DecodeError, EvidenceEnvelope};
use budlum_nipopow::{
    hash_block, leading_zero_bits, ChainBuilder, Hash32, NipopowProof, PowHeader, SecurityParams,
    TrustedAnchor,
};

fn mine_custom(parent: Hash32, height: u64, level: u8, interlink: Vec<Hash32>) -> PowHeader {
    let mut nonce = 0u64;
    loop {
        let id = hash_block(&parent, height, nonce, level, &interlink);
        if leading_zero_bits(&id) >= u32::from(level) {
            return PowHeader {
                id,
                parent,
                height,
                nonce,
                level,
                interlink,
            };
        }
        nonce = nonce.wrapping_add(1);
    }
}

#[test]
fn a_proof_naming_a_foreign_anchor_is_refused() {
    let anchor = [0xAA; 32];
    let mut chain = ChainBuilder::new(anchor);
    for _ in 0..8 {
        chain.push(2);
    }
    let mut proof = chain.build_proof(2);
    let params = SecurityParams::new(2, 2, 4).expect("valid params");
    assert!(proof.verify(&chain.trusted_anchor(), &params));
    proof.anchor = [0xFF; 32];
    assert!(!proof.verify(&chain.trusted_anchor(), &params));
}

#[test]
fn a_parent_step_cannot_skip_heights() {
    let anchor = [0xBB; 32];
    let params = SecurityParams::new(2, 2, 4).expect("valid params");
    let h1 = mine_custom(anchor, 1, 2, vec![[0u8; 32], [0u8; 32]]);
    let fake_height = 1u64 << 40;
    let h2 = mine_custom(h1.id, fake_height, 2, vec![[0u8; 32], [0u8; 32]]);
    let head = mine_custom(h2.id, fake_height + 1, 2, vec![[0u8; 32], [0u8; 32]]);
    let forged = NipopowProof {
        prefix: vec![head],
        suffix: vec![h2, h1],
        anchor,
    };
    assert!(!forged.verify(&TrustedAnchor::genesis(anchor), &params));
}

#[test]
fn an_envelope_with_a_zero_header_digest_is_refused() {
    let env = EvidenceEnvelope {
        family: 6,
        chain_id: 45261,
        height: 42,
        header_digest: [0u8; 32],
        attestation: vec![0x01, 0x02],
    };
    assert_eq!(
        EvidenceEnvelope::decode(&env.encode()),
        Err(DecodeError::UnsetField)
    );
}
