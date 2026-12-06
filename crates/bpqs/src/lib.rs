//! # Budlum hash signatures of the two local lanes
//!
//! Budlum's consensus signs only with hash-based signatures, in two hash
//! families, one per local lane:
//!
//! - **Lane A (stake lane): BPQS over SHAKE-256.** Epoch-chained Winternitz
//!   few-time signatures under one Merkle root ([`sign`]). The canonical
//!   backend is SHAKE-256 ([`CanonicalHash`]); the SHA3-256 and Poseidon2
//!   backends are cross-check and research backends only.
//! - **Lane B (work lane): LMS over SHA-256** ([`lms`]), the RFC 8554 layout
//!   with `LMOTS_SHA256_N32_W4`.
//!
//! A block lock, an LDF certificate and a deep lock each carry signatures of
//! both lanes, so forging one needs a break of both SHAKE-256 and SHA-256
//! (the two independent assumptions principle). There is no lattice signature
//! in finality.
//!
//! There is deliberately no `std`: validator signing devices and a future
//! HSM target both want a no-stdlib signing path; `alloc` suffices.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

extern crate alloc;

/// Bindings from message digest, epoch digest, leaf and node domains: domain
/// separation constants shared by every construction step.
pub mod domains {
    /// PRF derivation of the per-epoch seed from the member root seed.
    pub const PRF_EPOCH_SEED: &[u8] = b"BPQS-PRF-EPOCH-SEED-v0";
    /// Expansion of the per-epoch seed into Winternitz secret chains.
    pub const WOTS_CHAIN_SEED: &[u8] = b"BPQS-WOTS-CHAIN-SEED-v0";
    /// Winternitz chain step hash.
    pub const WOTS_CHAIN_STEP: &[u8] = b"BPQS-WOTS-CHAIN-STEP-v0";
    /// Compression of a chain-head vector into one verification digest.
    pub const WOTS_VK_COMPRESS: &[u8] = b"BPQS-WOTS-VK-COMPRESS-v0";
    /// Merkle leaf label: leaf = H(DOM_LEAF, epoch_vk_digest).
    pub const MERKLE_LEAF: &[u8] = b"BPQS-MERKLE-LEAF-v0";
    /// Merkle node label: node = H(DOM_NODE, left, right).
    pub const MERKLE_NODE: &[u8] = b"BPQS-MERKLE-NODE-v0";
    /// Domain the anchor digest is bound to before WOTS signing.
    /// Message binding with the per-call randomizer (2026-09-22 decision,
    /// bar-1 record): `H(tag, r16 || msg)` where r16 is the 16-byte
    /// randomizer carried in the signature. v0 (unbound randomizer) is
    /// retired with the wire-format change; nothing accepts v0 digests.
    pub const MESSAGE_BIND_V1: &[u8] = b"BPQS-MESSAGE-BIND-v1";
    /// Per-call signature randomizer derivation:
    /// `H(tag, root_seed || epoch_le || count_le || msg)`, first 16 bytes
    /// carried in the signature. Deterministic per (signer, epoch, count,
    /// message): adaptive amplification is closed because the attacker
    /// cannot evaluate the PRF, while KAT/replay determinism is preserved.
    pub const RANDOMIZER: &[u8] = b"BPQS-RANDOMIZER-v0";
}

pub mod epoch;
pub mod error;
pub mod hash;
pub mod lms;
pub mod merkle;
pub mod params;
pub mod poseidon2;
pub mod shake256;
pub mod sign;
pub mod wots;

pub use epoch::{epoch_of, EpochWindow};
pub use hash::{BpqsHash, Sha3_256Hash};
pub use params::{BpqsParams, ParamsL3, ParamsL5, ParamsL5Device};
pub use poseidon2::Poseidon2GoldilocksHash;
pub use shake256::Shake256Hash;

/// The canonical hash backend for any long-lived use of this construction
/// SHAKE-256, a FIPS 202 member whose security rests on the
/// Keccak permutation alone. The Poseidon2 backend is research-only and is
/// never the hash of a long-lived signature or commitment.
pub type CanonicalHash = Shake256Hash;
pub use sign::{keygen_root, verify_at_height, BpqsSignature, BpqsVerifierLog};

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_backends;
