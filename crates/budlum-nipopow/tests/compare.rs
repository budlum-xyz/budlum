//! Choosing between two proofs: the verifier keeps the chain with more work
//! after the point where the two chains part, never the one with more headers.

use budlum_nipopow::compare::{prefer, Preferred};
use budlum_nipopow::{ChainBuilder, SecurityParams};

const ANCHOR: [u8; 32] = [0xaa; 32];
const M: usize = 3;

fn params() -> SecurityParams {
    SecurityParams::new(M, 2, 6).unwrap_or_else(|| panic!("valid params"))
}

/// Forty headers, every fourth at level 6: a chain with real work in it.
fn heavy() -> ChainBuilder {
    let mut b = ChainBuilder::new(ANCHOR);
    for i in 0..40 {
        b.push(if i % 4 == 3 { 6 } else { 2 });
    }
    b
}

/// Sixty level-2 headers: more headers, far less work.
fn long_and_light() -> ChainBuilder {
    let mut b = ChainBuilder::new(ANCHOR);
    for _ in 0..60 {
        b.push(2);
    }
    b
}

#[test]
fn more_headers_do_not_beat_more_work() {
    let heavy_chain = heavy();
    let anchor = heavy_chain.trusted_anchor();
    let heavy = heavy_chain.build_proof(M);
    let light = long_and_light().build_proof(M);
    assert!(heavy.verify(&anchor, &params()) && light.verify(&anchor, &params()));
    assert_eq!(
        prefer(&light, &heavy, &anchor, &params()),
        Preferred::Challenger
    );
    assert_eq!(
        prefer(&heavy, &light, &anchor, &params()),
        Preferred::Incumbent
    );
}

#[test]
fn a_proof_that_does_not_verify_never_wins() {
    let heavy_chain = heavy();
    let anchor = heavy_chain.trusted_anchor();
    let heavy = heavy_chain.build_proof(M);
    let light = long_and_light().build_proof(M);
    let mut forged = heavy.clone();
    forged.prefix[0].nonce ^= 1;
    assert_eq!(
        prefer(&light, &forged, &anchor, &params()),
        Preferred::Incumbent
    );
    assert_eq!(
        prefer(&forged, &light, &anchor, &params()),
        Preferred::Challenger
    );
    assert_eq!(
        prefer(&forged, &forged, &anchor, &params()),
        Preferred::Neither
    );
}

#[test]
fn a_tie_keeps_the_incumbent() {
    let chain = heavy();
    let anchor = chain.trusted_anchor();
    let proof = chain.build_proof(M);
    assert_eq!(
        prefer(&proof, &proof, &anchor, &params()),
        Preferred::Incumbent
    );
}

#[test]
fn a_proof_on_a_foreign_anchor_does_not_compete() {
    let chain = heavy();
    let anchor = chain.trusted_anchor();
    let held = long_and_light().build_proof(M);
    let mut foreign = ChainBuilder::new([0xbb; 32]);
    for i in 0..40 {
        foreign.push(if i % 4 == 3 { 6 } else { 2 });
    }
    let foreign = foreign.build_proof(M);
    assert_eq!(
        prefer(&held, &foreign, &anchor, &params()),
        Preferred::Incumbent
    );
}
