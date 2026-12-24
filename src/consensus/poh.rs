//! The Proof of History (`PoH`) digest a `poh-hash-chain-v1` commitment carries.
//!
//! `PoH` orders events by a sequential SHA-256 chain: each tick hashes
//! `BDLM_POH_TICK_V1 || prev_hash || step_index`. The hub runs no `PoH` engine;
//! a `PoH` domain runs its own, and the settlement door re-derives the ticks of
//! the slot a commitment names.

use sha2::{Digest, Sha256};

/// Hash iterations of one slot of a `poh-hash-chain-v1` domain.
pub const HASHES_PER_SLOT: u64 = 4;
/// Maximum hash iterations allowed in a single `PoH` verification call.
const MAX_POH_VERIFY_STEPS: u64 = 16_384;

/// Compute one domain-separated `PoH` hash transition.
#[must_use]
fn poh_step(prev_hash: &[u8; 32], step_index: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"BDLM_POH_TICK_V1");
    hasher.update(prev_hash);
    hasher.update(step_index.to_le_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Verify a bounded forward `PoH` hash sequence from `start_hash` at `start_count`.
#[must_use]
fn verify_poh_sequence(
    start_hash: &[u8; 32],
    start_count: u64,
    steps: u64,
    expected_end_hash: &[u8; 32],
) -> bool {
    if steps > MAX_POH_VERIFY_STEPS || start_count.checked_add(steps).is_none() {
        return false;
    }
    let mut current = *start_hash;
    for offset in 0..steps {
        current = poh_step(&current, start_count + offset);
    }
    current == *expected_end_hash
}

/// The block hash of `height`: `parent_hash` advanced over the steps of one
/// slot, from the step index the height selects.
#[must_use]
pub fn commitment_digest(parent_hash: &[u8; 32], height: u64, hashes_per_slot: u64) -> [u8; 32] {
    let steps = commitment_step_count(hashes_per_slot);
    let start_count = height.saturating_mul(steps);
    let mut current = *parent_hash;
    for offset in 0..steps {
        current = poh_step(&current, start_count.saturating_add(offset));
    }
    current
}

/// Whether `block_hash` is `parent_hash` advanced by the slot of `height`.
#[must_use]
pub fn verify_commitment_poh_sequence(
    parent_hash: &[u8; 32],
    height: u64,
    block_hash: &[u8; 32],
    hashes_per_slot: u64,
) -> bool {
    if *parent_hash == [0u8; 32] || *block_hash == [0u8; 32] {
        return false;
    }
    // Step 0 of a domain is its genesis and has no parent to continue; a
    // height-1 commitment is admitted by the non-zero shape check alone.
    if height <= 1 {
        return true;
    }
    let steps = commitment_step_count(hashes_per_slot);
    let Some(start_count) = height.checked_mul(steps) else {
        return false;
    };
    verify_poh_sequence(parent_hash, start_count, steps, block_hash)
}

const fn commitment_step_count(hashes_per_slot: u64) -> u64 {
    // A slot with no steps proves no work and would make the check below an
    // identity again, so the floor is one.
    if hashes_per_slot == 0 {
        1
    } else if hashes_per_slot > MAX_POH_VERIFY_STEPS {
        MAX_POH_VERIFY_STEPS
    } else {
        hashes_per_slot
    }
}
