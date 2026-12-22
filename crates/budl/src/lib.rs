//! # Budlum hash signatures of the two local lanes
//!
//! Budlum's consensus signs only with hash-based signatures, in two hash
//! families, one per local lane:
//!
//! - **Lane A (stake lane): BUDL-2 over SHAKE-256.** Epoch-chained Winternitz
//!   one-time signatures under one Merkle root ([`sign`]). Leaf `i` of a tree
//!   signs chain epoch `era_start + i` (the leaf map, [`epoch::LeafMap`]), the
//!   epoch seeds are links of a forward-secure hash chain ([`seed_chain`]),
//!   and a spent tree hands over to the next era's tree. The canonical
//!   backend is SHAKE-256 ([`CanonicalHash`]); the SHA3-256 backend is a
//!   cross-check only.
//! - **Lane B (work lane): LMS over SHA-256** ([`lms`]), the RFC 8554 layout
//!   with `LMOTS_SHA256_N32_W8` (production) and `LMOTS_SHA256_N32_W4`
//!   (reserved row, still verified by the test battery).
//!
//! ## BUDL-2 hardening (signer and position binding)
//!
//! Every hash of the construction binds the public signer parameter `P`
//! (16 bytes, [`domains::SIGNER_PARAM`]) and the absolute seed-chain
//! position it serves. Without that binding every chain step, leaf and node
//! of every key on the network is one target set; with it each digest is
//! confined to its own signer and place, the separation LMS and XMSS make
//! against multi-target attacks. `P` is part of the public key (`P || root`)
//! and is the same for every era of one signer, so two keys whose eras
//! overlap still sign one Winternitz digest at one position.
//!
//! ## Winternitz widths
//!
//! `WIN` is 16 (nibble digits, the reserved W=16 rows) or 256 (byte digits,
//! the production W8 rows: `LEN1 = N`, `LEN2 = 2`, chains of 255 steps).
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
    /// The first link of the forward-secure seed chain, from the root seed.
    pub const SEED_CHAIN_START: &[u8] = b"BUDL2-SEED-CHAIN-START-v1";
    /// One step of the seed chain: `link_{p+1} = H(tag, link_p || p_le)`.
    pub const SEED_CHAIN_STEP: &[u8] = b"BUDL2-SEED-CHAIN-STEP-v1";
    /// The secret seed of one chain epoch: `H(tag, link_p || p_le)`.
    pub const EPOCH_SEED: &[u8] = b"BUDL2-EPOCH-SEED-v1";
    /// Expansion of the per-epoch seed into Winternitz secret chains.
    pub const WOTS_CHAIN_SEED: &[u8] = b"BUDL-WOTS-CHAIN-SEED-v0";
    /// The public signer parameter `P`:
    /// `P = H(tag, root_seed)[0..16]`. It is part of the public key
    /// (`P || root`), the same for every era of one signer, and enters every
    /// chain, leaf, node and message digest, so no two signers and no two
    /// positions share a hash target (multi-target hardening).
    pub const SIGNER_PARAM: &[u8] = b"BUDL2-SIGNER-PARAM-v1";
    /// Winternitz chain step hash:
    /// `H(tag, P, position, value, chain, step)`.
    pub const WOTS_CHAIN_STEP: &[u8] = b"BUDL-WOTS-CHAIN-STEP-v1";
    /// Compression of a chain-head vector into one verification digest:
    /// `H(tag, P, position, chain_ends)`.
    pub const WOTS_VK_COMPRESS: &[u8] = b"BUDL-WOTS-VK-COMPRESS-v1";
    /// Merkle leaf label: `leaf = H(tag, P, position, vk)`.
    pub const MERKLE_LEAF: &[u8] = b"BUDL-MERKLE-LEAF-v1";
    /// Merkle node label:
    /// `node = H(tag, P, era_start, level, index, left, right)`.
    pub const MERKLE_NODE: &[u8] = b"BUDL-MERKLE-NODE-v1";
    /// Message binding with the per-call randomizer:
    /// `H(tag, P, position, r16, msg)` where r16 is the 16-byte randomizer
    /// carried in the signature. v1 (no signer, no position) is retired with
    /// the hardening; nothing accepts v1 digests.
    pub const MESSAGE_BIND_V2: &[u8] = b"BUDL-MESSAGE-BIND-v2";
    /// Per-call signature randomizer derivation:
    /// `H(tag, epoch_seed || position_le || count_le || msg)`, first 16
    /// bytes carried in the signature. Deterministic per (seed position,
    /// count, message): adaptive amplification is closed because the
    /// attacker cannot evaluate the PRF, while KAT/replay determinism is
    /// preserved. It is keyed with the position's own seed, never the root
    /// seed, so a device that wiped its earlier links can still sign; and it
    /// names the absolute position rather than the leaf, so two keys whose
    /// eras overlap sign one message at one position with one Winternitz
    /// digest and never spend a one-time key over two.
    pub const RANDOMIZER: &[u8] = b"BUDL2-RANDOMIZER-v1";
}

pub mod epoch;
pub mod error;
pub mod hash;
pub mod lms;
pub mod merkle;
pub mod params;
pub mod seed_chain;
pub mod shake256;
pub mod sign;
pub mod wots;

pub use epoch::{epoch_of, EpochWindow, LeafMap};
pub use hash::{BudlHash, Sha3_256Hash};
pub use params::{
    BudlParams, ParamsL3, ParamsL3DeviceW8, ParamsL5, ParamsL5Device, ParamsL5DeviceW8, ParamsL5W8,
    ParamsTestFastL3W8, ParamsTestFastW8,
};
pub use seed_chain::SeedChain;
pub use shake256::Shake256Hash;

/// The canonical hash backend for any long-lived use of this construction:
/// SHAKE-256, a FIPS 202 member whose security rests on the Keccak
/// permutation alone. No algebraic hash backs a signature or a commitment.
pub type CanonicalHash = Shake256Hash;
pub use sign::{keygen_root, verify_at_height, BudlSignature, BudlVerifierLog};

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_backends;
