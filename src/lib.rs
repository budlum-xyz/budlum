// The unsafe lock: src/ is a clean base with zero unsafe today, and the moment
// an `unsafe` block enters, the build FAILS. This is a regression gate.
#![forbid(unsafe_code)]
// `serde_json::json!` walks an object's keys by recursion, and the RPC answers are
// deliberately flat (a nested reply changes what an indexer has to parse). The
// largest of those maps is `qr_feed_json`, whose fifty-odd keys outgrow the
// default depth of 128; the depth is raised instead of splitting the reply, so
// no client has to learn a second shape.
#![recursion_limit = "256"]
/// Quantum-safe account abstraction. Signature verification is bound to ML-DSA-87
/// it therefore requires the `wallet-ml-dsa` feature for its signing
/// doors, but the registry itself is consensus state (folded into the
/// block state root and the snapshot digest) and consensus state cannot
/// depend on an optional feature: the module is always compiled.
pub mod account_abstraction;
pub mod aggregation;
pub mod ai;
pub mod ai_inference;
pub mod bat3;
pub mod bns;
/// The governance door that opens the bridge ceiling guard, and the proof that
/// the ceiling it installs is priced from the chain's record rather than from
/// the proposal. Its own module so the tests compile as part of the library
/// test binary the `governance-invariants` gate reads.
#[cfg(test)]
mod bridge_ceiling_tests;
pub mod budlumxyz;
pub mod chain;
pub mod cli;
pub mod consensus;
pub mod core;
pub mod cross_domain;
pub mod crypto;
pub mod data_market;
pub mod deed;
pub mod domain;
pub mod education_domain;
pub mod error;
pub mod execution;
pub mod explorer_evidence;
pub mod garden;
pub mod light_client;
pub mod mempool;
pub mod network;
pub mod object_layer;
pub mod persistence;
pub mod pollen;
pub mod privacy;
pub mod project_manifest;
pub mod prover;
pub mod registry;
pub mod relayer;
pub mod rpc;
/// The Budlum project file schema (`budlum.toml`).
pub mod sdk;
pub mod security;
pub mod settlement;
pub mod sharding;
pub mod socialfi;
pub mod storage;
pub mod tokenomics;
pub mod unification;
pub mod validators;
pub mod web_gateway;
// The V5 command-line wallet; its keys are ML-DSA-87.
#[cfg(feature = "wallet-ml-dsa")]
pub mod wallet;

// The workspace denies `unwrap`/`expect` because a panic in production code
// aborts the node. Inside tests the opposite holds: a failed unwrap is how a
// test reports a broken invariant, and rewriting 2769 of them into `?` would
// make the suite harder to read while proving nothing.
#[cfg(test)]
pub mod tests;

pub use crate::chain::blockchain::Blockchain;
pub use crate::core::account::AccountState;
pub use crate::core::block::Block;
pub use crate::core::transaction::Transaction;

#[cfg(test)]
mod bls_keypair_integrity_test {
    use bls12_381::{G1Affine, G2Affine};

    /// (security audit) confirm that the compressed
    /// Identity points are NOT accepted by `from_compressed` (so
    /// The BLS verifier is not vulnerable to a "zero public key"
    /// Trivial forgery). BLS12-381 uses a special encoding for the
    /// Identity element (the high bit of the compression flag is
    /// Set for identity), so all-zero bytes decode to `None` and
    /// The existing `is_none` check in `verify_bls_sig` is
    /// Sufficient to block this attack.
    #[test]
    fn bls_zero_bytes_do_not_decode_as_identity() {
        let zero_g2 = [0u8; 96];
        let pk = G2Affine::from_compressed(&zero_g2);
        let is_some: bool = pk.is_some().into();
        assert!(
            !is_some,
            "all-zero G2 must NOT decode (identity uses a different flag)"
        );

        let zero_g1 = [0u8; 48];
        let sig = G1Affine::from_compressed(&zero_g1);
        let is_some: bool = sig.is_some().into();
        assert!(
            !is_some,
            "all-zero G1 must NOT decode (identity uses a different flag)"
        );
    }

    /// The test above was green for the wrong reason. All-zero bytes
    /// are simply not an encoding; the identity point has its own encoding
    /// (compression and infinity flags, `0xc0` first byte) and that one
    /// *does* decode. The defence is the verifier's identity check, so that
    /// is what this test drives: an identity public key with an identity
    /// signature must be refused for any message.
    #[test]
    fn identity_points_are_refused_by_the_verifier() {
        let identity_pk = G2Affine::identity().to_compressed();
        let identity_sig = G1Affine::identity().to_compressed();
        assert_eq!(identity_pk[0], 0xc0);
        assert!(bool::from(
            G2Affine::from_compressed(&identity_pk).is_some()
        ));
        assert!(crate::chain::finality::verify_bls_sig(
            &identity_pk,
            b"any message at all",
            &identity_sig
        )
        .is_err());
    }
}
