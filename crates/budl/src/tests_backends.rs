//! Backend differential battery: the *same* construction run under two
//! FIPS 202 members - the canonical SHAKE-256 and the SHA3-256 cross-check.
//! If a behavior binds the scheme (roundtrip, tamper refusal, epoch refusal,
//! quota refusal), it must bind under both backends; if a behavior binds the
//! hash function (digests), it must differ across them.
//!
//! Frozen known-answer section: the KAT digests below are pinned against
//! `kat/budl-kat-v1.txt`; regeneration is a deliberate, reviewable edit,
//! never a background recompute.

use crate::epoch::EpochWindow;
use crate::error::BudlError;
use crate::hash::{BudlHash, Sha3_256Hash};
use crate::params::{BudlParams, ParamsTestFast};
use crate::shake256::Shake256Hash;
use crate::sign::{keygen_root, verify_at_height, BudlSignature, BudlSigner};

extern crate std;
use sha3::{Digest, Sha3_256};

/// L3-lane fast row for the backend matrix (N=24 truncation path at test
/// cost; mirrors the `ParamsFastL3` in tests.rs but is a distinct type, so a
/// parameter-row collision between batteries cannot silently alias).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct ParamsBattL3;

impl BudlParams for ParamsBattL3 {
    const N: usize = 24;
    const WIN: u32 = 16;
    const LEN1: usize = 48;
    const LEN2: usize = 3;
    const LEN: usize = 51;
    const T_LOG2: usize = 4;
    const NAME: &'static str = "budl-batt-l3-test-only";
}

const SEED: [u8; 32] = [0xA5; 32];
const MSG: &[u8] = b"budl-backend-differential-payload";

fn roundtrip<H: BudlHash, P: BudlParams>() {
    let mut signer = BudlSigner::<P, H>::fresh_device(SEED, EpochWindow(3))
        .unwrap_or_else(|e| panic!("keygen {}: {e}", P::NAME));
    let sig = signer
        .sign_at_height(1, MSG)
        .unwrap_or_else(|e| panic!("sign {}: {e}", P::NAME));
    verify_at_height::<H, P>(signer.public(), 1, MSG, &sig)
        .unwrap_or_else(|e| panic!("verify {}: {e}", P::NAME));
}

fn tamper_refuses<H: BudlHash, P: BudlParams>() {
    let mut signer = BudlSigner::<P, H>::fresh_device(SEED, EpochWindow(3))
        .unwrap_or_else(|e| panic!("keygen: {e}"));
    let sig = signer
        .sign_at_height(2, MSG)
        .unwrap_or_else(|e| panic!("sign: {e}"));
    let mut chain_tamper = sig.clone();
    chain_tamper.chains[0][0] ^= 0x01; // one bit in a revealed chain element
    assert!(
        verify_at_height::<H, P>(signer.public(), 2, MSG, &chain_tamper).is_err(),
        "{}: single-bit chain tamper must refuse",
        P::NAME
    );
    // Flip the last *meaningful* byte of the path node: lanes carry a
    // P::N-byte prefix and a zero tail, so a tail flip would be invisible by
    // design (canonicity, not a defense gap).
    let mut path_tamper = sig.clone();
    path_tamper.path[0][P::N - 1] ^= 0x80;
    assert!(
        verify_at_height::<H, P>(signer.public(), 2, MSG, &path_tamper).is_err(),
        "{}: auth-path tamper must refuse",
        P::NAME
    );
    // Randomizer tamper (2026-09-22 wire field): the bound digest rebinds
    // over the carried randomizer, so a flipped bit elsewhere-lawful must
    // still refuse.
    let mut r_tamper = sig;
    r_tamper.randomizer[0] ^= 0x01;
    assert!(
        verify_at_height::<H, P>(signer.public(), 2, MSG, &r_tamper).is_err(),
        "{}: randomizer tamper must refuse",
        P::NAME
    );
}

/// Per-call randomizer semantics (2026-09-22, bar-1 record): the same tuple
/// signs byte-identically (determinism; KAT stability), while a different
/// message draws a different randomizer - the anti-adaptive property of the
/// PRF-derived r. The tuple's count slot is the signer's own, so
/// determinism is pinned across independent signers minting their first
/// signature of the epoch.
fn randomizer_bound_and_deterministic<H: BudlHash, P: BudlParams>() {
    let mut signer = BudlSigner::<P, H>::fresh_device(SEED, EpochWindow(3))
        .unwrap_or_else(|e| panic!("keygen: {e}"));
    let a = signer
        .sign_at_height(1, MSG)
        .unwrap_or_else(|e| panic!("a: {e}"));
    let mut twin = BudlSigner::<P, H>::fresh_device(SEED, EpochWindow(3))
        .unwrap_or_else(|e| panic!("keygen: {e}"));
    let a2 = twin
        .sign_at_height(1, MSG)
        .unwrap_or_else(|e| panic!("a2: {e}"));
    assert_eq!(
        a,
        a2,
        "{}: identical tuple must sign byte-identically",
        P::NAME
    );
    let mut other = BudlSigner::<P, H>::fresh_device(SEED, EpochWindow(3))
        .unwrap_or_else(|e| panic!("keygen: {e}"));
    let b = other
        .sign_at_height(1, b"budl-backend-differential-payload-2")
        .unwrap_or_else(|e| panic!("b: {e}"));
    assert_ne!(
        a.randomizer,
        b.randomizer,
        "{}: different messages must draw different randomizers",
        P::NAME
    );
    verify_at_height::<H, P>(
        signer.public(),
        1,
        b"budl-backend-differential-payload-2",
        &b,
    )
    .unwrap_or_else(|e| panic!("b verify: {e}"));
}

fn epoch_replay_refuses<H: BudlHash, P: BudlParams>() {
    let mut signer = BudlSigner::<P, H>::fresh_device(SEED, EpochWindow(3))
        .unwrap_or_else(|e| panic!("keygen: {e}"));
    // Epoch window is 3, so heights 0..2 are epoch 0 and height 3 is epoch
    // 1: verifying the epoch-0 signature at height 3 must refuse.
    let sig = signer
        .sign_at_height(0, MSG)
        .unwrap_or_else(|e| panic!("sign: {e}"));
    assert!(
        verify_at_height::<H, P>(signer.public(), 3, MSG, &sig).is_err(),
        "{}: signature must not replay outside its epoch",
        P::NAME
    );
}

fn quota_refuses<H: BudlHash, P: BudlParams>() {
    let mut signer = BudlSigner::<P, H>::fresh_device(SEED, EpochWindow(3))
        .unwrap_or_else(|e| panic!("keygen: {e}"));
    for count in 0..P::Q_MAX {
        signer
            .sign_at_height(0, MSG)
            .unwrap_or_else(|e| panic!("mint {count}: {e}"));
    }
    assert!(
        matches!(
            signer.sign_at_height(0, MSG),
            Err(BudlError::QuotaExceeded { .. })
        ),
        "{}: mint q_max + 1 in one epoch must refuse",
        P::NAME
    );
}

macro_rules! backend_battery {
    ($module:ident, $backend:ty) => {
        mod $module {
            use super::*;
            #[test]
            fn roundtrip_l5_fast() {
                super::roundtrip::<$backend, ParamsTestFast>();
            }
            #[test]
            fn roundtrip_l3_lane() {
                super::roundtrip::<$backend, ParamsBattL3>();
            }
            #[test]
            fn tamper_refuses_l5_fast() {
                super::tamper_refuses::<$backend, ParamsTestFast>();
            }
            #[test]
            fn tamper_refuses_l3_lane() {
                super::tamper_refuses::<$backend, ParamsBattL3>();
            }
            #[test]
            fn randomizer_bd_l5_fast() {
                super::randomizer_bound_and_deterministic::<$backend, ParamsTestFast>();
            }
            #[test]
            fn randomizer_bd_l3_lane() {
                super::randomizer_bound_and_deterministic::<$backend, ParamsBattL3>();
            }
            #[test]
            fn epoch_replay_refuses_l5_fast() {
                super::epoch_replay_refuses::<$backend, ParamsTestFast>();
            }
            #[test]
            fn epoch_replay_refuses_l3_lane() {
                super::epoch_replay_refuses::<$backend, ParamsBattL3>();
            }
            #[test]
            fn quota_refuses_l5_fast() {
                super::quota_refuses::<$backend, ParamsTestFast>();
            }
            #[test]
            fn quota_refuses_l3_lane() {
                super::quota_refuses::<$backend, ParamsBattL3>();
            }
        }
    };
}

backend_battery!(sha3_battery, Sha3_256Hash);
backend_battery!(shake_battery, Shake256Hash);

#[test]
fn the_canonical_backend_is_shake256() {
    // The canonical label names the FIPS 202 XOF member. The alias must
    // compute exactly SHAKE-256 and must not be the SHA3-256 cross-check.
    let framed: [&[u8]; 2] = [&[0u8; 16], b"x"];
    let canonical = crate::CanonicalHash::digest32(crate::domains::MESSAGE_BIND_V2, &framed);
    assert_eq!(
        canonical,
        Shake256Hash::digest32(crate::domains::MESSAGE_BIND_V2, &framed)
    );
    assert_ne!(
        canonical,
        Sha3_256Hash::digest32(crate::domains::MESSAGE_BIND_V2, &framed)
    );
}

#[test]
fn backends_are_two_distinct_functions() {
    // One framing, one payload, two different digests: proves the battery
    // above is not comparing one function to itself under two names.
    let a = Sha3_256Hash::digest32(crate::domains::MESSAGE_BIND_V2, &[&[0u8; 16], b"x"]);
    let b = Shake256Hash::digest32(crate::domains::MESSAGE_BIND_V2, &[&[0u8; 16], b"x"]);
    assert_ne!(a, b);
}

/// Canonical wire sketch (shared with `tests.rs`'s size contract): epoch,
/// then the `LEN` meaningful chains, then the `T_LOG2` path nodes.
fn wire_bytes<P: BudlParams>(sig: &BudlSignature<P>) -> alloc::vec::Vec<u8> {
    let mut wire = alloc::vec::Vec::with_capacity(4 + P::LEN * 32 + P::T_LOG2 * 32);
    wire.extend_from_slice(&sig.epoch.to_le_bytes());
    wire.extend_from_slice(&sig.randomizer);
    for chain in sig.chains.iter().take(P::LEN) {
        wire.extend_from_slice(chain);
    }
    for node in sig.path.iter().take(P::T_LOG2) {
        wire.extend_from_slice(node);
    }
    wire
}

/// Frozen known-answer rows (pinned to kat/budl-kat-v1.txt). Digest =
/// SHA3-256 over the wire bytes of the signature produced with the pinned
/// seed/message/height. `root` = the Merkle root of the epoch tree
/// (the public key anchor).
struct KatRow {
    backend: &'static str,
    root_hex: &'static str,
    sig_digest_hex: &'static str,
}

fn hx32(s: &str) -> [u8; 32] {
    let v: alloc::vec::Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("kat hex"))
        .collect();
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    out
}

fn to_hex(bytes: &[u8]) -> alloc::string::String {
    bytes.iter().map(|b| alloc::format!("{b:02x}")).collect()
}

const KAT_ROWS: [KatRow; 2] = [
    KatRow {
        backend: "sha3-256",
        root_hex: "7de6897e890ae42b6ed3ca226a6cbcdc8ae8c6be765f117af52862cd569259c7",
        sig_digest_hex: "8034d1065c92249a1cb8ee2edd801955be7722bc442d0db8263ae98d127bc783",
    },
    KatRow {
        backend: "shake256",
        root_hex: "d02612124ce0f7886dbac99dc1341c9406d1f66e9c88d3df9a4163b64f3255f9",
        sig_digest_hex: "500ec49ebb611669c467b7c8d6df1d82ae7cb5c07b37effd65418e186eebce00",
    },
];

fn kat_compute<H: BudlHash>() -> ([u8; 32], [u8; 32]) {
    let public = keygen_root::<H, ParamsTestFast>(SEED, EpochWindow(3))
        .unwrap_or_else(|e| panic!("kat keygen_root: {e}"));
    let mut signer = BudlSigner::<ParamsTestFast, H>::fresh_device(SEED, EpochWindow(3))
        .unwrap_or_else(|e| panic!("kat keygen: {e}"));
    let sig = signer
        .sign_at_height(3, MSG)
        .unwrap_or_else(|e| panic!("kat sign: {e}"));
    (public.root, Sha3_256::digest(wire_bytes(&sig)).into())
}

#[test]
fn kat_vectors_regenerated_for_v1_domains() {
    // The KAT rows are computed under the hardened domain tags: the
    // signer-and-position bound chain, key, leaf and node tags at v1 and the
    // message binding at v2.
    assert_eq!(crate::domains::WOTS_CHAIN_STEP, b"BUDL-WOTS-CHAIN-STEP-v1");
    assert_eq!(
        crate::domains::WOTS_VK_COMPRESS,
        b"BUDL-WOTS-VK-COMPRESS-v1"
    );
    assert_eq!(crate::domains::MERKLE_LEAF, b"BUDL-MERKLE-LEAF-v1");
    assert_eq!(crate::domains::MERKLE_NODE, b"BUDL-MERKLE-NODE-v1");
    assert_eq!(crate::domains::MESSAGE_BIND_V2, b"BUDL-MESSAGE-BIND-v2");
    assert_eq!(crate::domains::SIGNER_PARAM, b"BUDL2-SIGNER-PARAM-v1");
    let computed: [([u8; 32], [u8; 32]); 2] =
        [kat_compute::<Sha3_256Hash>(), kat_compute::<Shake256Hash>()];
    for (row, (root, sig_digest)) in KAT_ROWS.iter().zip(computed.iter()) {
        assert_eq!(
            hx32(row.root_hex),
            *root,
            "{} Merkle root drifted vs kat/budl-kat-v1.txt",
            row.backend
        );
        assert_eq!(
            hx32(row.sig_digest_hex),
            *sig_digest,
            "{} signature wire digest drifted vs kat/budl-kat-v1.txt",
            row.backend
        );
    }
}

/// Writes the kat/budl-kat-v1.txt body (freshly computed) to stdout; the
/// matching verifier is the plain `kat_file_matches_computation` test.
/// Run as:
/// `cargo test kat_file_writer -- --ignored --nocapture > kat/budl-kat-v1.txt`
#[test]
#[ignore = "KAT writer: runs on demand, not in the battery"]
fn kat_file_writer() {
    let rows: [([u8; 32], [u8; 32]); 2] =
        [kat_compute::<Sha3_256Hash>(), kat_compute::<Shake256Hash>()];
    std::println!("# Budlum-BUDL known-answer vectors v1 (milestone M2, 2026-09-22;");
    std::println!("#       regenerated 2026-12-06 for the BUDL-2 forward-secure seed chain,");
    std::println!("#       regenerated 2026-12-15 when every domain tag was renamed to BUDL,");
    std::println!("#       regenerated 2026-12-22 for the signer-and-position hardening)");
    std::println!("# construction: epoch-chained Winternitz (one-time per epoch, q_max=1,");
    std::println!("#       PRF-derived 16B randomizer keyed by the absolute position,");
    std::println!("#       MESSAGE_BIND_V2, every chain step, key, leaf and node bound to");
    std::println!("#       the signer parameter P and the absolute position,");
    std::println!("#       leaf seeds drawn from the forward-secure seed chain)");
    std::println!("# row: ParamsTestFast lane (N=32, LEN=67, T_LOG2=4) - identical hash");
    std::println!("#      discipline to the canonical L5/L3 rows, ceremony depth pruned.");
    std::println!("# pins: root_seed=0xA5*32, window=3, msg='budl-backend-differential-payload',");
    std::println!("#       signed at height 3 (epoch 1), quota counter 0.");
    std::println!(
        "# sig_digest is SHA3-256 over the wire sketch (epoch_le || randomizer || LEN chains || path)."
    );
    for (name, (root, sig_digest)) in KAT_ROWS.iter().zip(rows.iter()) {
        std::println!(
            "backend={} root={} sig_digest={}",
            name.backend,
            to_hex(root),
            to_hex(sig_digest)
        );
    }
}

#[test]
fn kat_file_matches_computation() {
    let body = include_str!("../kat/budl-kat-v1.txt");
    let rows: [([u8; 32], [u8; 32]); 2] =
        [kat_compute::<Sha3_256Hash>(), kat_compute::<Shake256Hash>()];
    let mut found = 0usize;
    for (name, (root, sig_digest)) in KAT_ROWS.iter().zip(rows.iter()) {
        let needle = alloc::format!(
            "backend={} root={} sig_digest={}",
            name.backend,
            to_hex(root),
            to_hex(sig_digest)
        );
        assert!(
            body.lines().any(|l| l == needle),
            "kat file is missing the current row for {}; regenerate it with \
             `cargo test kat_file_writer -- --ignored --nocapture`",
            name.backend
        );
        found += 1;
    }
    assert_eq!(found, 2, "every backend row must appear exactly once");
}
