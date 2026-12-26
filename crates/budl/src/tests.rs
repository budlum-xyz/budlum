//! Crate-level battery: cross-parameter self-consistency, wire-size contract,
//! refusal semantics that span modules, and the L3 row's code path. The
//! per-module unit tests live next to the modules; this file asserts the
//! behavior of the composition.
//!
//! KAT freeze: the battery below feeds frozen vectors into one digest; any
//! construction drift (chain padding, domain bytes, packaging, tree shape)
//! shows up as a digest change the reviewer diffs. The frozen constant is
//! carried plainly so "regenerate & paste" is a deliberate, reviewable edit.

use crate::epoch::{epoch_of, EpochWindow};
use crate::error::BudlError;
use crate::hash::Sha3_256Hash;
use crate::params::{BudlParams, ParamsL3, ParamsL5, ParamsTestFast};
use crate::seed_chain::SeedChain;
use crate::sign::{keygen_root, verify_at_height, BudlSigner, BudlVerifierLog};
use crate::wots;
use sha3::{Digest, Sha3_256};

type H = Sha3_256Hash;

/// A small-tree row sharing the L3 lane width: exercises the N=24 code path
/// at test cost (the canonical L3 row's T_LOG2=16 is ceremony-scale).
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct ParamsFastL3;

impl BudlParams for ParamsFastL3 {
    const N: usize = 24;
    const WIN: u32 = 16;
    const LEN1: usize = 48;
    const LEN2: usize = 3;
    const LEN: usize = 51;
    const T_LOG2: usize = 4;
    const NAME: &'static str = "budl-fast-l3-test-only";
}

#[test]
fn l3_code_path_roundtrips() {
    let mut signer = BudlSigner::<ParamsFastL3, H>::fresh_device([7u8; 32], EpochWindow(4))
        .unwrap_or_else(|e| panic!("l3 keygen: {e}"));
    let sig = signer
        .sign_at_height(9, b"anchor")
        .unwrap_or_else(|e| panic!("l3 sign: {e}"));
    verify_at_height::<H, ParamsFastL3>(signer.public(), 9, b"anchor", &sig)
        .unwrap_or_else(|e| panic!("l3 verify: {e}"));
}

#[test]
fn signature_wire_size_matches_the_cost_model() {
    // The sketch must count every serialized field -
    // epoch 4 + randomizer 16 + LEN*32 chains + T_LOG2*32 path. The old
    // formula omitted the randomizer (2660) and disagreed with
    // SECURITY-ARGUMENT.md's 2676.
    let bytes = 4 + 16 + ParamsL5::LEN * 32 + ParamsL5::T_LOG2 * 32;
    assert_eq!(bytes, 2676, "L5 wire sketch drifted");
    assert!(bytes < 3200, "research-doc claim: sig stays ≈2.7-3.2 KB");
    let bytes_l3 = 4 + 16 + ParamsL3::LEN * 32 + ParamsL3::T_LOG2 * 32;
    assert_eq!(bytes_l3, 2164);
}

#[test]
fn quota_violation_is_epoch_scoped_not_window_scoped() {
    let mut signer = BudlSigner::<ParamsTestFast, H>::fresh_device([1u8; 32], EpochWindow(2))
        .unwrap_or_else(|e| panic!("keygen: {e}"));
    // One mint inside epoch 1 (heights 2,3 share it), then refusal there,
    // then epoch 2 (height 4) signs again: the quota binds the epoch,
    // not the call history (one-time posture since 2026-09-22).
    signer
        .sign_at_height(2, b"x")
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(
        signer.sign_at_height(3, b"x"),
        Err(BudlError::QuotaExceeded { epoch: 1, .. })
    ));
    signer
        .sign_at_height(4, b"x")
        .unwrap_or_else(|e| panic!("epoch flip must reset the quota view: {e}"));
}

#[test]
fn keygen_root_wrapper_equals_full_signer_public() {
    let a = keygen_root::<H, ParamsTestFast>([5u8; 32], EpochWindow(2))
        .unwrap_or_else(|e| panic!("wrapper keygen: {e}"));
    let b = BudlSigner::<ParamsTestFast, H>::fresh_device([5u8; 32], EpochWindow(2))
        .unwrap_or_else(|e| panic!("signer keygen: {e}"));
    assert_eq!(a, b.public().clone());
}

#[test]
fn epoch_chain_derivation_is_message_independent() {
    // Two signatures from the same epoch key have the same Merkle leaf;
    // only the message-bound Winternitz segments differ. This pins the
    // structural claim the few-time relaxation rests on.
    let mut link = SeedChain::start::<H>(&[3u8; 32]);
    link.advance_to::<H>(5).unwrap_or_else(|e| panic!("{e}"));
    let seed = link.epoch_seed::<H>();
    let chains = wots::epoch_secret_chains::<H, ParamsTestFast>(&seed);
    let tweak = wots::Tweak {
        param: [3u8; 16],
        position: 5,
    };
    let vk = wots::vk_of_chains::<H, ParamsTestFast>(&tweak, &chains);
    for msg in [&b"one"[..], &b"two"[..]] {
        let bound = crate::sign::message_digest::<H>(&tweak, &[0u8; 16], msg);
        let sig = wots::sign_chains::<H, ParamsTestFast>(&tweak, &chains, &bound);
        let rebuilt = wots::verify_chains::<H, ParamsTestFast>(&tweak, &sig, &bound);
        assert_eq!(rebuilt, vk, "any message must rebuild the same leaf");
    }
}

/// Machine-lane test: the canonical L5 ceremony (65536 epoch keys, ~minutes
/// in a debug profile). Not part of `cargo test`; run explicitly with
/// `cargo test -p budlum-budl --release -- --ignored full_size_ceremony_l5`.
#[test]
#[ignore = "ceremony-scale keygen; run in release on a machine lane"]
fn full_size_ceremony_l5() {
    let mut signer = BudlSigner::<ParamsL5, H>::fresh_device([0xA5u8; 32], EpochWindow(4096))
        .unwrap_or_else(|e| panic!("l5 ceremony: {e}"));
    let sig = signer
        .sign_at_height(1_000_000, b"anchor")
        .unwrap_or_else(|e| panic!("l5 sign: {e}"));
    verify_at_height::<H, ParamsL5>(signer.public(), 1_000_000, b"anchor", &sig)
        .unwrap_or_else(|e| panic!("l5 verify: {e}"));
}

/// KAT freeze: sign fixed (seed, window, height, msg) tuples on both fast
/// rows, verify each, then digest the meaningful wire bytes. Frozen on
/// 2026-09-19 with the M1 battery's first green run.
#[test]
fn kat_freeze_digest_is_stable() {
    let mut kat_hasher = Sha3_256::new();
    for (seed_byte, window, height, msg) in [
        (0x01u8, 2u64, 5u64, b"alpha" as &[u8]),
        (0x02, 2, 7, b"beta"),
        (0x03, 4, 9, b"gamma"),
        (0x04, 4, 12, b"delta"),
    ] {
        let seed = [seed_byte; 32];
        let mut signer = BudlSigner::<ParamsTestFast, H>::fresh_device(seed, EpochWindow(window))
            .unwrap_or_else(|e| panic!("kat keygen: {e}"));
        let sig = signer
            .sign_at_height(height, msg)
            .unwrap_or_else(|e| panic!("kat sign: {e}"));
        verify_at_height::<H, ParamsTestFast>(signer.public(), height, msg, &sig)
            .unwrap_or_else(|e| panic!("kat verify: {e}"));
        kat_hasher.update(sig.epoch.to_le_bytes());
        kat_hasher.update(sig.randomizer);
        for lane in sig.chains[..ParamsTestFast::LEN].iter() {
            kat_hasher.update(lane);
        }
        for lane in sig.path[..ParamsTestFast::T_LOG2].iter() {
            kat_hasher.update(lane);
        }
        kat_hasher.update(signer.public().root);
        kat_hasher.update([window as u8, height as u8]);
    }
    let mut l3 = BudlSigner::<ParamsFastL3, H>::fresh_device([9u8; 32], EpochWindow(4))
        .unwrap_or_else(|e| panic!("kat l3 keygen: {e}"));
    let sig3 = l3
        .sign_at_height(10, b"omega")
        .unwrap_or_else(|e| panic!("kat l3 sign: {e}"));
    verify_at_height::<H, ParamsFastL3>(l3.public(), 10, b"omega", &sig3)
        .unwrap_or_else(|e| panic!("kat l3 verify: {e}"));
    kat_hasher.update(l3.public().root);
    kat_hasher.update(sig3.epoch.to_le_bytes());
    kat_hasher.update(sig3.randomizer);

    let out: [u8; 32] = kat_hasher.finalize().into();
    assert_eq!(
        out, EXPECTED_KAT_DIGEST,
        "KAT freeze drifted - investigate, never update blindly"
    );
}

#[test]
fn budl_l3_noncanonical_lane_never_panics_and_verify_refuses() {
    let mut signer = BudlSigner::<ParamsFastL3, H>::fresh_device([0x31; 32], EpochWindow(4))
        .unwrap_or_else(|e| panic!("l3 keygen: {e}"));
    let mut sig = signer
        .sign_at_height(8, b"one-time-signing-l3")
        .unwrap_or_else(|e| panic!("l3 sign: {e}"));
    // Corrupt non-meaningful tail padding (bytes 24..32 at N=24) across every
    // used chain segment so even a `digits[i] == 15` (`remaining == 0`) lane
    // exercises `wots::lane::<ParamsFastL3>`.
    for lane in sig.chains.iter_mut().take(ParamsFastL3::LEN) {
        lane[24] = 0xAA;
        lane[31] = 0x55;
    }
    // Direct WOTS walk must never trip a debug assertion on untrusted bytes.
    let tweak = wots::Tweak {
        param: signer.public().param,
        position: 2,
    };
    let _ = wots::verify_chains::<H, ParamsFastL3>(&tweak, &sig.chains, &[0xFF; 32]);
    // Public signature verification must refuse non-canonical lane padding in
    // both debug and release builds.
    let err = verify_at_height::<H, ParamsFastL3>(signer.public(), 8, b"one-time-signing-l3", &sig)
        .expect_err("non-zero L3 lane padding must be refused");
    assert_eq!(
        err,
        BudlError::Malformed("non-zero padding in a signature lane")
    );
}

#[test]
fn budl_stateful_verifier_refuses_second_signature_in_same_epoch() {
    let mut signer_a = BudlSigner::<ParamsTestFast, H>::fresh_device([0x44; 32], EpochWindow(8))
        .unwrap_or_else(|e| panic!("keygen a: {e}"));
    // Simulate a compromised or rolled-back cold device producing a second
    // valid one-time signature in epoch 0 from the same root seed.
    let mut signer_b = BudlSigner::<ParamsTestFast, H>::fresh_device([0x44; 32], EpochWindow(8))
        .unwrap_or_else(|e| panic!("keygen b: {e}"));
    let sig1 = signer_a
        .sign_at_height(1, b"anchor-msg-1")
        .unwrap_or_else(|e| panic!("sign 1: {e}"));
    let sig2 = signer_b
        .sign_at_height(2, b"anchor-msg-2")
        .unwrap_or_else(|e| panic!("sign 2: {e}"));

    let mut log = BudlVerifierLog::new_allow_test_params();
    log.accept_at_height::<H, ParamsTestFast>(signer_a.public(), 1, b"anchor-msg-1", &sig1)
        .expect("first signature in epoch 0 must verify and record");
    let err = log
        .accept_at_height::<H, ParamsTestFast>(signer_a.public(), 2, b"anchor-msg-2", &sig2)
        .expect_err("second signature in epoch 0 for the same key must fail closed");
    assert_eq!(
        err,
        BudlError::QuotaExceeded {
            epoch: 0,
            attempted: 2,
        }
    );
}

#[test]
fn budl_epoch_overflow_and_test_params_refused_in_production() {
    let window = EpochWindow(8);
    let overflow_height = (u64::from(u32::MAX) + 1) * window.0;
    assert_eq!(
        epoch_of(overflow_height, window),
        Err(BudlError::Malformed(
            "epoch does not fit the tree's u32 headroom"
        ))
    );
    const {
        assert!(ParamsL5::IS_PRODUCTION);
        assert!(ParamsL3::IS_PRODUCTION);
        assert!(!ParamsTestFast::IS_PRODUCTION);
        assert!(!ParamsFastL3::IS_PRODUCTION);
    }

    let mut test_signer = BudlSigner::<ParamsTestFast, H>::fresh_device([0x52; 32], window)
        .unwrap_or_else(|e| panic!("keygen: {e}"));
    let sig = test_signer
        .sign_at_height(0, b"test-row")
        .unwrap_or_else(|e| panic!("sign: {e}"));
    let mut prod_log = BudlVerifierLog::new_production();
    let err = prod_log
        .accept_at_height::<H, ParamsTestFast>(test_signer.public(), 0, b"test-row", &sig)
        .expect_err("production verifier log must refuse ParamsTestFast");
    assert_eq!(
        err,
        BudlError::Malformed("non-production BUDL parameter row refused by production verifier")
    );
}

#[test]
fn budl_wire_size_includes_randomizer_at_l5_and_l3() {
    let l5_bytes = 4 + 16 + ParamsL5::LEN * 32 + ParamsL5::T_LOG2 * 32;
    let l3_bytes = 4 + 16 + ParamsL3::LEN * 32 + ParamsL3::T_LOG2 * 32;
    assert_eq!(l5_bytes, 2676);
    assert_eq!(l3_bytes, 2164);
}

/// The frozen digest of the KAT battery. Frozen 2026-09-19, commit marking
/// the M1 battery green; an editor who changes it must say why in the commit
/// message (the test prints the live value, so forgery is visible in CI).
const EXPECTED_KAT_DIGEST: [u8; 32] = [
    234, 14, 221, 152, 107, 12, 97, 113, 212, 53, 194, 160, 216, 17, 27, 212, 183, 86, 123, 225,
    143, 208, 157, 165, 225, 17, 18, 17, 109, 202, 198, 37,
];
// Re-frozen 2026-09-22 for the bar-1 wire change (randomizer field +
// MESSAGE_BIND_V1): the migration is justified in the commit message of the
// implementation; the hasher now also absorbs sig.randomizer.
// Re-frozen 2026-10-19 for: every WOTS chain step now binds its
// absolute step index into the preimage (see `wots::chain_step`), so every
// chain digest, public root and signature moved; kat/budl-kat-v1.txt and
// KAT_ROWS were regenerated in the same change.
// Re-frozen 2026-12-06 for BUDL-2: every leaf seed is now drawn from the
// forward-secure seed chain (`seed_chain`) at its absolute position, and the
// randomizer is keyed by that position, so every public root and signature
// moved; kat/budl-kat-v1.txt and KAT_ROWS were regenerated in the same
// change.
// Re-frozen 2026-12-15: the scheme was renamed BUDL and every domain
// separation tag, scheme name and test payload now carries that name, so
// every public root and signature moved; kat/budl-kat-v1.txt and KAT_ROWS
// were regenerated in the same change.
// Re-frozen 2026-12-22: every chain step, compressed key, leaf, node and
// message digest binds the public signer parameter and the absolute position
// (tags v1, message binding v2), so every public root and signature moved.
// The digest, the two roots and the two signature digests were computed a
// second time outside this crate, from the construction's text with a plain
// SHA3-256 and SHAKE-256, and agree. kat/budl-kat-v1.txt and KAT_ROWS were
// regenerated in the same change.
