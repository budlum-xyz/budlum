//! The LDF certificate (F6 to F8, S1 to S10) and its verification by the
//! verifier classes D1 and D2.
//!
//! A certificate forms when the signing-lane weight in the bitmap and the
//! work-lane committee seats that attested each reach their own quorum,
//! `floor(2N/3) + 1`. Neither half is valid alone, in any mode (S9).
//!
//! WIRING: part of the LDF library; the node does not run the two lanes yet
//! (`docs/pq/LDF_DESIGN.md` section 18), so these items are reached by the LDF
//! tests and the recovery source until that lands.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

use super::attest::{AttestationMessage, WorkAttestation};
use super::commit_tree;
use super::hash::{sha, shake_tagged};
use super::params::quorum;
use super::vote::{vote_commitment, VoteMessage, VoteOpening, VotePhase, VoterKey};
use super::LdfError;
use crate::crypto::lms::tree::PublicKey as LmsPublicKey;

/// Domain tag of the certificate digest.
pub const TAG_CERT: &[u8] = b"BDLM_LDF_CERT_V1";

/// What the epoch-end certificate carries about the signing lane's openings
/// (section on epoch evidence).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EvidenceField {
    /// Not an epoch-end checkpoint.
    None,
    /// The commitment to the open blob of openings (carried in a sidecar).
    OpenBlob([u8; 32]),
    /// The digest of an epoch proof.
    Proof([u8; 32]),
}

/// A member of the signing lane, as the certificate verifier sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigningMember {
    /// Seat weight.
    pub weight: u64,
    /// The member's BUDL key.
    pub key: VoterKey,
}

/// A seat of the work-lane committee.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkSeat {
    /// The work-lane validator holding the seat.
    pub validator: u32,
    /// Its LMS key.
    pub key: LmsPublicKey,
}

/// The LDF certificate of one checkpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LdfCertificate {
    /// Chain id.
    pub chain_id: u64,
    /// Epoch.
    pub epoch: u64,
    /// Checkpoint height.
    pub checkpoint_height: u64,
    /// Checkpoint block hash.
    pub checkpoint_hash: [u8; 32],
    /// SHAKE-256 of the checkpoint header's full bytes.
    pub checkpoint_header_shake: [u8; 32],
    /// SHA-256 of the checkpoint header's full bytes.
    pub checkpoint_header_sha: [u8; 32],
    /// The ladder end of the lock covering the checkpoint.
    pub lock_tip: [u8; 32],
    /// Digest of the signing-lane set.
    pub signing_set_hash: [u8; 32],
    /// Digest of the work-lane committee.
    pub work_set_hash: [u8; 32],
    /// The next epoch's lane set roots at an epoch-end checkpoint (S8).
    pub next_lane_set_roots: Option<([u8; 32], [u8; 32])>,
    /// The signing lane's vote commitment root.
    pub vote_commit_root: [u8; 32],
    /// The signing-lane bitmap, one bit per set index (little-endian bits).
    pub ldf_bitmap: Vec<u8>,
    /// The consensus kinds each signer verified (capability bits), by index.
    pub verified_kinds: BTreeMap<u32, u64>,
    /// The BLS bitmap, when BLS is enabled (S3).
    pub bls_bitmap: Option<Vec<u8>>,
    /// The work-lane attestations.
    pub attestations: Vec<WorkAttestation>,
    /// The epoch evidence field.
    pub evidence: EvidenceField,
    /// Whether this checkpoint is a deep lock.
    pub deep_lock: bool,
}

/// Whether bit `i` of a bitmap is set.
#[must_use]
pub fn bit(bitmap: &[u8], i: u32) -> bool {
    bitmap
        .get((i / 8) as usize)
        .is_some_and(|b| b & (1 << (i % 8)) != 0)
}

/// The set indices of a bitmap.
#[must_use]
pub fn indices(bitmap: &[u8]) -> Vec<u32> {
    (0..(bitmap.len() as u32) * 8)
        .filter(|i| bit(bitmap, *i))
        .collect()
}

impl LdfCertificate {
    /// The precommit message signer `index` signed.
    #[must_use]
    pub fn vote_message(&self, index: u32) -> VoteMessage {
        VoteMessage {
            chain_id: self.chain_id,
            epoch: self.epoch,
            phase: VotePhase::Precommit,
            checkpoint_height: self.checkpoint_height,
            checkpoint_header_shake: self.checkpoint_header_shake,
            checkpoint_hash: self.checkpoint_hash,
            lock_tip: self.lock_tip,
            validator_set_hash: self.signing_set_hash,
            next_lane_set_roots: self.next_lane_set_roots,
            verified_kinds: self.verified_kinds.get(&index).copied().unwrap_or(0),
        }
    }

    /// The attestation message every committee member signs.
    #[must_use]
    pub fn attestation_message(
        &self,
        signing_weight: u64,
        last_lock_tip: [u8; 32],
    ) -> AttestationMessage {
        AttestationMessage {
            chain_id: self.chain_id,
            epoch: self.epoch,
            checkpoint_height: self.checkpoint_height,
            checkpoint_hash: self.checkpoint_hash,
            checkpoint_header_sha: self.checkpoint_header_sha,
            vote_commit_root: self.vote_commit_root,
            bitmap_digest: sha(&self.ldf_bitmap),
            signing_weight,
            signing_set_hash: self.signing_set_hash,
            work_set_hash: self.work_set_hash,
            last_lock_tip,
            next_lane_set_roots: self.next_lane_set_roots,
        }
    }

    /// The certificate's digest (what `ldf_root` commits to).
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let encoded = bincode::serialize(self).unwrap_or_default();
        shake_tagged(TAG_CERT, &[&super::hash::len32(&encoded), &encoded])
    }

    /// The structural checks every verifier class runs: the two quorums,
    /// the mutual lock (S2), the BLS subset rule (S3), the single-lane
    /// refusal (S9) and the work-lane attestation signatures. Returns the
    /// LMS counters the attestations used, by committee seat, for the
    /// caller's counter rule.
    ///
    /// # Errors
    ///
    /// [`LdfError`] naming the first failed check.
    pub fn verify_structure(
        &self,
        chain_id: u64,
        signing: &[SigningMember],
        committee: &[WorkSeat],
        bls_enabled: bool,
    ) -> Result<BTreeMap<u32, u32>, LdfError> {
        if self.chain_id != chain_id {
            return Err(LdfError::Cert("certificate is for another chain"));
        }
        // S9: no single-lane certificate.
        let signers = indices(&self.ldf_bitmap);
        if signers.is_empty() || self.attestations.is_empty() {
            return Err(LdfError::Cert("a single-lane certificate is never valid"));
        }
        // S2: both mutual-lock fields present.
        if self.lock_tip == [0u8; 32] {
            return Err(LdfError::Cert("the votes do not carry the work lane's tip"));
        }
        if self.vote_commit_root == [0u8; 32] {
            return Err(LdfError::Cert(
                "the attestations do not carry the commitment root",
            ));
        }
        // S1, signing lane: weight of the bitmap against the whole set.
        let total_a: u64 = signing.iter().map(|m| m.weight).sum();
        let mut weight_a: u64 = 0;
        for i in &signers {
            let member = signing
                .get(*i as usize)
                .ok_or(LdfError::Cert("bitmap names an index outside the set"))?;
            weight_a = weight_a.saturating_add(member.weight);
        }
        if weight_a < quorum(total_a) {
            return Err(LdfError::Cert("signing lane below its quorum"));
        }
        // S3: with BLS enabled, the LDF bitmap is a subset of the BLS bitmap.
        if bls_enabled {
            let bls = self.bls_bitmap.as_ref().ok_or(LdfError::Cert(
                "BLS is enabled and the BLS bitmap is missing",
            ))?;
            if signers.iter().any(|i| !bit(bls, *i)) {
                return Err(LdfError::Cert(
                    "LDF bitmap is not a subset of the BLS bitmap",
                ));
            }
        }
        // S1, work lane: distinct seats with valid attestations, each naming
        // this certificate's signing-lane state.
        let mut counters = BTreeMap::new();
        let mut seen = BTreeSet::new();
        for att in &self.attestations {
            let expected = self.attestation_message(weight_a, att.message.last_lock_tip);
            if att.message != expected {
                return Err(LdfError::Cert(
                    "an attestation names another signing-lane state",
                ));
            }
            if !seen.insert(att.seat) {
                return Err(LdfError::Cert("one seat attests twice in a certificate"));
            }
            let seat = committee.get(att.seat as usize).ok_or(LdfError::Cert(
                "attestation from a seat outside the committee",
            ))?;
            let q = att.verify(&seat.key)?;
            counters.insert(att.seat, q);
        }
        if (seen.len() as u64) < quorum(committee.len() as u64) {
            return Err(LdfError::Cert("work lane below its quorum"));
        }
        Ok(counters)
    }

    /// D1: verify every opening in the bitmap locally and recompute the
    /// commitment root from them.
    ///
    /// # Errors
    ///
    /// [`LdfError`] for a missing or invalid opening or a root mismatch.
    pub fn verify_openings(
        &self,
        signing: &[SigningMember],
        openings: &BTreeMap<u32, VoteOpening>,
    ) -> Result<(), LdfError> {
        let mut commits = Vec::new();
        for i in indices(&self.ldf_bitmap) {
            let member = signing
                .get(i as usize)
                .ok_or(LdfError::Cert("bitmap names an index outside the set"))?;
            let opening = openings
                .get(&i)
                .ok_or(LdfError::Cert("an opening in the bitmap is missing"))?;
            let message = self.vote_message(i);
            let leaf = member
                .key
                .vote_leaf(VotePhase::Precommit, self.checkpoint_height)?;
            let commit = vote_commitment(
                &member.key.pk.pk_root,
                member.key.era,
                leaf,
                &message.digest(),
                &opening.signature,
            );
            opening.verify(&member.key, &message, &commit)?;
            commits.push((i, commit));
        }
        let set_size = u32::try_from(signing.len()).map_err(|_| LdfError::Cert("set size"))?;
        if commit_tree::root(set_size, &commits) != self.vote_commit_root {
            return Err(LdfError::Cert(
                "openings do not rebuild the commitment root",
            ));
        }
        Ok(())
    }

    /// D2: verify a random sample of openings with their tree paths.
    ///
    /// # Errors
    ///
    /// [`LdfError`] for a sampled index outside the bitmap, an invalid
    /// opening or a path that does not reach the root.
    pub fn verify_sample(
        &self,
        signing: &[SigningMember],
        sample: &[SampledOpening],
    ) -> Result<(), LdfError> {
        let set_size = u32::try_from(signing.len()).map_err(|_| LdfError::Cert("set size"))?;
        for s in sample {
            if !bit(&self.ldf_bitmap, s.index) {
                return Err(LdfError::Cert("sampled index outside the bitmap"));
            }
            let member = signing
                .get(s.index as usize)
                .ok_or(LdfError::Cert("sampled index outside the set"))?;
            let message = self.vote_message(s.index);
            s.opening.verify(&member.key, &message, &s.commit)?;
            if !commit_tree::verify_path(
                set_size,
                &self.vote_commit_root,
                s.index,
                &s.commit,
                &s.path,
            ) {
                return Err(LdfError::Cert("sampled commitment is not in the tree"));
            }
        }
        Ok(())
    }
}

/// One opening a D2 node downloaded with its commitment path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SampledOpening {
    /// The signer's index.
    pub index: u32,
    /// Its vote commitment.
    pub commit: [u8; 32],
    /// The opening.
    pub opening: VoteOpening,
    /// The path of the commitment in the tree.
    pub path: Vec<[u8; 32]>,
}

/// Pick `count` sample indices from a bitmap with a seed (deterministic per
/// node seed, unpredictable to the aggregator).
#[must_use]
pub fn sample_indices(bitmap: &[u8], seed: &[u8; 32], count: usize) -> Vec<u32> {
    let members = indices(bitmap);
    if members.len() <= count {
        return members;
    }
    let mut picked = BTreeSet::new();
    let mut counter: u64 = 0;
    while picked.len() < count {
        let h = sha(&[seed.as_slice(), &counter.to_be_bytes()].concat());
        let r = u64::from_be_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]);
        let at = usize::try_from(r % members.len() as u64).unwrap_or(0);
        if let Some(member) = members.get(at) {
            picked.insert(*member);
        }
        counter += 1;
    }
    picked.into_iter().collect()
}

/// Inactivity leak (8.6): the weight of an absent seat after
/// `checkpoints_without_quorum` checkpoints without a quorum.
///
/// WIRING: the checkpoint path applies it once the node runs the two lanes (`docs/pq/LDF_DESIGN.md` section 18).
#[must_use]
pub fn leaked_weight(
    weight: u64,
    checkpoints_without_quorum: u64,
    leak_start: u64,
    leak_bps: u64,
) -> u64 {
    let leaking = checkpoints_without_quorum.saturating_sub(leak_start);
    let mut w = u128::from(weight);
    for _ in 0..leaking.min(10_000) {
        w = w * u128::from(10_000u64.saturating_sub(leak_bps)) / 10_000;
        if w == 0 {
            break;
        }
    }
    w as u64
}
