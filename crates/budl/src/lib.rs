//! # BUDL: a chain-synchronous hash-based signature
//!
//! BUDL is one tree of the XMSS layer inside FIPS 205 (SLH-DSA). No new
//! hash construction is invented: `F`, `H`, `T_l`, `PRF`, the 32-byte `ADRS`
//! and WOTS+ with `n = 32`, `w = 16`, `len = 67` are the standard's SHAKE-256
//! instantiation. Three things are particular to Budlum:
//!
//! 1. **The chain gives the leaf.** The signer does not pick its one-time
//!    key. The leaf map ([`leaf_map`]) turns the context (a height, a
//!    checkpoint, a device counter) into a leaf index, and a verifier refuses
//!    a signature whose leaf is not the expected one.
//! 2. **The first four leaves manage the key.** Leaf 0 proves ownership,
//!    leaf 1 authorises the handover to the next era's key.
//! 3. **Seeds are forward secure and eras chain.** Every leaf seed is the
//!    SHAKE-256 image of the previous one, used seeds are erased, and the era
//!    masters form a chain of their own ([`next_era_master`]).
//!
//! Profiles: tree heights 24 and 20 for validators (scheme ids `0x0411`,
//! `0x0412`), 16 and 12 for accounts (`0x0413`, `0x0414`). Signatures are
//! 2 952, 2 824, 2 696 and 2 568 bytes.
//!
//! The name reads as the three rules above: **B**lock-bound, **U**se-once,
//! **D**erived **L**eaf. The scheme was called BPQS-2 until 2026-12-06. The
//! rename moved its domain tags from `BDLM_BPQS2_*` to `BDLM_BUDL_*`, so no
//! signature, seed or known-answer vector of the old name carries over.
//! Not to be confused with BudL, the BudZero programming language (`.bud`).
//!
//! The security argument is in `SECURITY-ARGUMENT.md`. It is written as an
//! obligation: the reduction is adapted from the published line for the
//! XMSS layer of FIPS 205 and has not been reviewed.
//!
//! WIRING: called from `src/ldf/` (vote openings, proposal signatures,
//! ownership proofs and era handovers) and from `src/crypto/auth_policy.rs`
//! (account device keys) in the root package.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod adrs;
pub mod error;
pub mod leaf_map;
pub mod params;
mod seed;
mod shake;
mod signature;
mod signer;
mod wots;
mod xmss;

pub use error::Error;
pub use params::{Profile, LEN, N};
pub use seed::{next_era_master, SeedChain};
pub use signature::{verify, verify_bytes, verify_counting, PublicKey, Signature};
pub use signer::{
    handover_message, ownership_message, verify_handover, verify_ownership, EraKey, FileStore,
    MemoryStore, SignOnceStore, SignRecord, Signer, KEY_ERA_CONTEXT,
};

/// SHAKE-256 of the concatenated `parts`, 32 bytes of output: the signing
/// lane's hash family, shared with the commitments the root package builds
/// over BUDL signatures (vote and proposal commitments, the commitment
/// tree), so the lane has one SHAKE-256 implementation.
#[must_use]
pub fn shake256(parts: &[&[u8]]) -> [u8; 32] {
    let mut perms = 0;
    shake::shake256_32(parts, &mut perms)
}

#[cfg(test)]
mod tests;
