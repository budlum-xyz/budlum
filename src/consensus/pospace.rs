//! The Proof of Space (`PoSpace`) response a `pospace-plot-v1` commitment carries.
//!
//! The hub runs no `PoSpace` engine; a `PoSpace` domain runs its own. Its
//! commitment names the plot in `state_root`, and the block hash is the plot's
//! answer to the challenge its parent and height derive.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Domain tag of the challenge.
const COMMITMENT_CHALLENGE_TAG: &[u8] = b"BDLM_POSPACE_COMMITMENT_CHALLENGE_V1";

/// Derive the canonical expected challenge response for `(plot_id, challenge)`.
#[must_use]
fn compute_plot_response(plot_id: &[u8; 32], challenge: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"BDLM_POSPACE_RESPONSE_V1");
    hasher.update(plot_id);
    hasher.update(challenge);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// The block hash of `height` over `plot_commitment`: the plot's response to
/// the challenge the parent and the height derive.
#[must_use]
pub fn commitment_plot_response(
    parent_hash: &[u8; 32],
    height: u64,
    plot_commitment: &[u8; 32],
) -> [u8; 32] {
    compute_plot_response(plot_commitment, &commitment_challenge(parent_hash, height))
}

/// Whether `block_hash` is the response of `plot_commitment` at `height`.
#[must_use]
pub fn verify_commitment_plot_response(
    parent_hash: &[u8; 32],
    height: u64,
    plot_commitment: &[u8; 32],
    block_hash: &[u8; 32],
) -> bool {
    let zero = [0u8; 32];
    if *parent_hash == zero || *plot_commitment == zero || *block_hash == zero {
        return false;
    }
    if height == 0 {
        return false;
    }
    let expected = commitment_plot_response(parent_hash, height, plot_commitment);
    bool::from(expected.ct_eq(block_hash))
}

fn commitment_challenge(parent_hash: &[u8; 32], height: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(COMMITMENT_CHALLENGE_TAG);
    hasher.update(parent_hash);
    hasher.update(height.to_le_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}
