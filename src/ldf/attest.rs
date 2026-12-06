//! Work-lane attestations (F5) and double-attestation evidence (S6).
//!
//! A committee member attests after verifying, locally, every opening in the
//! bitmap (BPQS-2 verification and commitment match), recomputing the
//! commitment root and knowing the checkpoint and its ancestors are valid
//! and locked. The attestation names the signing lane's commitment root, so
//! the work lane signs the signing lane's state (mutual lock, S2).
//!
//! WIRING: part of the LDF library; the node does not run the two lanes yet
//! (docs/pq/LDF_DESIGN.md section 18), so these items are reached by the LDF
//! tests and the recovery source until that lands.

use serde::{Deserialize, Serialize};

use super::hash::sha_tagged;
use super::LdfError;
use crate::crypto::ctx;
use crate::crypto::lms::tree::{
    signature_counter, verify as lms_verify, PublicKey as LmsPublicKey,
};

/// Domain tag of the attestation message.
pub const TAG_ATTEST: &[u8] = b"BDLM_LDF_ATTEST_V1";

/// What a work-lane committee member signs for checkpoint `c`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AttestationMessage {
    /// Chain id.
    pub chain_id: u64,
    /// Epoch.
    pub epoch: u64,
    /// Checkpoint height.
    pub checkpoint_height: u64,
    /// Checkpoint block hash.
    pub checkpoint_hash: [u8; 32],
    /// SHA-256 of the checkpoint header's full bytes.
    pub checkpoint_header_sha: [u8; 32],
    /// The signing lane's vote commitment root.
    pub vote_commit_root: [u8; 32],
    /// SHA-256 of the signing lane's bitmap.
    pub bitmap_digest: [u8; 32],
    /// The signing-lane weight in the bitmap.
    pub signing_weight: u64,
    /// Digest of the signing-lane set.
    pub signing_set_hash: [u8; 32],
    /// Digest of the work-lane committee.
    pub work_set_hash: [u8; 32],
    /// The tip of the last lock the member had verified when attesting.
    pub last_lock_tip: [u8; 32],
    /// At an epoch-end checkpoint, the next epoch's lane set roots.
    pub next_lane_set_roots: Option<([u8; 32], [u8; 32])>,
}

impl AttestationMessage {
    /// The digest the LMS signature covers.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let (has_next, next_a, next_b) = match self.next_lane_set_roots {
            Some((a, b)) => (1u8, a, b),
            None => (0u8, [0u8; 32], [0u8; 32]),
        };
        sha_tagged(
            TAG_ATTEST,
            &[
                ctx::LDF_ATTEST_V1,
                &self.chain_id.to_be_bytes(),
                &self.epoch.to_be_bytes(),
                &self.checkpoint_height.to_be_bytes(),
                &self.checkpoint_hash,
                &self.checkpoint_header_sha,
                &self.vote_commit_root,
                &self.bitmap_digest,
                &self.signing_weight.to_be_bytes(),
                &self.signing_set_hash,
                &self.work_set_hash,
                &self.last_lock_tip,
                &[has_next],
                &next_a,
                &next_b,
            ],
        )
    }
}

/// One signed attestation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkAttestation {
    /// The message.
    pub message: AttestationMessage,
    /// The member's committee seat.
    pub seat: u32,
    /// The LMS signature.
    pub signature: Vec<u8>,
}

impl WorkAttestation {
    /// Verify the LMS signature under the seat holder's key and return the
    /// LMS counter it used.
    ///
    /// # Errors
    ///
    /// The LMS errors.
    pub fn verify(&self, key: &LmsPublicKey) -> Result<u32, LdfError> {
        lms_verify(key, &self.message.digest(), &self.signature).map_err(LdfError::Lms)?;
        signature_counter(&self.signature).map_err(LdfError::Lms)
    }
}

/// S6: two attestations by one member for one checkpoint height naming
/// different checkpoint hashes. A second attestation to the same hash with a
/// different bitmap is allowed (the aggregator may have changed).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoubleAttestationEvidence {
    /// The first attestation.
    pub a: WorkAttestation,
    /// The second attestation.
    pub b: WorkAttestation,
}

impl DoubleAttestationEvidence {
    /// Check the evidence against the member's key.
    ///
    /// # Errors
    ///
    /// [`LdfError::NotEvidence`] when the pair is allowed, and the LMS
    /// errors of either signature.
    pub fn check(&self, key: &LmsPublicKey) -> Result<u32, LdfError> {
        let (a, b) = (&self.a, &self.b);
        if a.seat != b.seat
            || a.message.chain_id != b.message.chain_id
            || a.message.checkpoint_height != b.message.checkpoint_height
        {
            return Err(LdfError::NotEvidence(
                "the attestations are not for one slot",
            ));
        }
        if a.message.checkpoint_hash == b.message.checkpoint_hash {
            return Err(LdfError::NotEvidence(
                "a second attestation to the same checkpoint hash is allowed",
            ));
        }
        a.verify(key)?;
        b.verify(key)?;
        Ok(a.seat)
    }
}
