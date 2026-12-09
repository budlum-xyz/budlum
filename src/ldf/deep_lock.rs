//! The deep lock (every `DeepLockIntervalSecs`, an epoch-end checkpoint),
//! the bridge rule and the light-client rule.
//!
//! A deep lock is an ordinary LDF certificate whose native signatures are
//! kept for good: the certificate, the signing-lane openings in the bitmap,
//! the work-lane attestations, both lanes' set snapshots, the bridge
//! signatures and key handovers in the interval, and the previous deep
//! lock's digest. No fixed key is ever given authority over finality or
//! history.
//!
//! WIRING: part of the LDF library; the node does not run the two lanes yet
//! (`docs/pq/LDF_DESIGN.md` section 18), so these items are reached by the LDF
//! tests and the recovery source until that lands.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use super::cert::{LdfCertificate, SigningMember, WorkSeat};
use super::hash::{len32, shake_tagged};
use super::keys::ConsensusKey;
use super::vote::{VoteOpening, VotePhase};
use super::LdfError;

/// Domain tag of a deep-lock record digest (the certificate tag family).
pub const TAG_DEEP_LOCK: &[u8] = b"BDLM_LDF_CERT_V1";

/// Whether checkpoint `height` is a deep lock.
#[must_use]
pub const fn is_deep_lock_height(height: u64, interval_blocks: u64) -> bool {
    interval_blocks != 0 && height != 0 && height.is_multiple_of(interval_blocks)
}

/// A signing-lane member in a snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningSnapshotMember {
    /// The validator id.
    pub id: [u8; 32],
    /// Seat weight.
    pub weight: u64,
    /// Its consensus key.
    pub key: ConsensusKey,
}

impl SigningSnapshotMember {
    /// The member as the certificate verifier needs it.
    ///
    /// # Errors
    ///
    /// [`LdfError::Budl`] for an unknown profile.
    pub fn member(&self) -> Result<SigningMember, LdfError> {
        Ok(SigningMember {
            weight: self.weight,
            key: self.key.voter_key()?,
        })
    }
}

/// A work-lane seat in a snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkSnapshotSeat {
    /// The seat holder's id.
    pub id: [u8; 32],
    /// LMS public key bytes.
    pub lms_pk: Vec<u8>,
}

/// A former member's bridge signature: the same precommit, signed with its
/// own precommit leaf. It counts only toward the bridge condition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeSignature {
    /// The former member's id.
    pub id: [u8; 32],
    /// Its opening.
    pub opening: VoteOpening,
}

/// A key handover in the interval: the old key's leaf-1 authorisation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoverProof {
    /// The validator id.
    pub id: [u8; 32],
    /// The old key.
    pub old: ConsensusKey,
    /// The new key.
    pub new: ConsensusKey,
    /// The epoch the handover took effect.
    pub effective_epoch: u64,
    /// The old key's signature bytes.
    pub authorisation: Vec<u8>,
}

/// A deep-lock record, archived as an open B.U.D. object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepLockRecord {
    /// The certificate.
    pub certificate: LdfCertificate,
    /// The signing-lane openings in the bitmap, by set index.
    pub openings: BTreeMap<u32, VoteOpening>,
    /// The signing-lane snapshot.
    pub signing: Vec<SigningSnapshotMember>,
    /// The work-lane committee snapshot.
    pub work: Vec<WorkSnapshotSeat>,
    /// Bridge signatures of former members.
    pub bridge: Vec<BridgeSignature>,
    /// Key handovers in the interval.
    pub handovers: Vec<HandoverProof>,
    /// The previous deep lock's digest (zero for the first).
    pub previous: [u8; 32],
}

impl DeepLockRecord {
    /// The record's digest: what `deep_lock_digest` in the global header
    /// binds.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let encoded = bincode::serialize(self).unwrap_or_default();
        shake_tagged(TAG_DEEP_LOCK, &[b"deep-lock", &len32(&encoded), &encoded])
    }

    fn members(&self) -> Result<Vec<SigningMember>, LdfError> {
        self.signing
            .iter()
            .map(SigningSnapshotMember::member)
            .collect()
    }

    fn seats(&self) -> Result<Vec<WorkSeat>, LdfError> {
        self.work
            .iter()
            .enumerate()
            .map(|(i, s)| {
                Ok(WorkSeat {
                    validator: u32::try_from(i).map_err(|_| LdfError::DeepLock("seat index"))?,
                    key: crate::crypto::lms::tree::PublicKey::from_bytes(&s.lms_pk)
                        .map_err(LdfError::Lms)?,
                })
            })
            .collect()
    }

    /// Condition (a): the record carries its own sets' quorum in both lanes,
    /// every opening verified natively.
    ///
    /// # Errors
    ///
    /// The certificate errors.
    pub fn verify_self(&self, chain_id: u64) -> Result<(), LdfError> {
        if !self.certificate.deep_lock {
            return Err(LdfError::DeepLock(
                "the certificate is not marked as a deep lock",
            ));
        }
        let members = self.members()?;
        let seats = self.seats()?;
        self.certificate
            .verify_structure(chain_id, &members, &seats, false)?;
        self.certificate.verify_openings(&members, &self.openings)?;
        Ok(())
    }
}

/// The outcome of the bridge check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BridgeOutcome {
    /// Both lanes bridged: the new deep lock is accepted from the old one.
    Bridged,
    /// No bridge: the interval's epoch-end blobs must be promoted to the
    /// permanent record.
    PromoteEpochBlobs,
}

/// The bridge rule: a verifier that trusts `previous` accepts `next` when
/// (a) `next` carries its own quorum in both lanes, and (b) among its
/// signers are members holding more than one third of `previous`'s seat
/// weight, in each lane, verified with the keys `previous` recorded (or
/// through a handover the old key authorised).
///
/// # Errors
///
/// [`LdfError::DeepLock`] when (a) fails or `next` does not chain to
/// `previous`.
pub fn bridge(
    previous: &DeepLockRecord,
    next: &DeepLockRecord,
    chain_id: u64,
) -> Result<BridgeOutcome, LdfError> {
    if next.previous != previous.digest() {
        return Err(LdfError::DeepLock(
            "the record does not chain to the previous deep lock",
        ));
    }
    next.verify_self(chain_id)?;

    // Signing lane.
    let prev_total: u64 = previous.signing.iter().map(|m| m.weight).sum();
    let signers: BTreeMap<[u8; 32], (usize, &SigningSnapshotMember)> =
        super::cert::indices(&next.certificate.ldf_bitmap)
            .into_iter()
            .filter_map(|i| {
                next.signing
                    .get(i as usize)
                    .map(|m| (m.id, (i as usize, m)))
            })
            .collect();
    let mut bridged_a: u64 = 0;
    for old in &previous.signing {
        let counted = if let Some((_, now)) = signers.get(&old.id) {
            if now.key.same_key(&old.key) {
                true
            } else {
                next.handovers.iter().any(|h| {
                    h.id == old.id
                        && h.old.same_key(&old.key)
                        && h.new.same_key(&now.key)
                        && verify_handover(h)
                })
            }
        } else {
            next.bridge.iter().any(|b| {
                b.id == old.id
                    && old.member().is_ok_and(|m| {
                        let msg = next.certificate.vote_message(u32::MAX);
                        let leaf = m
                            .key
                            .vote_leaf(VotePhase::Precommit, next.certificate.checkpoint_height);
                        leaf.is_ok_and(|leaf| {
                            budlum_budl::verify_bytes(
                                m.key.profile,
                                &m.key.pk,
                                m.key.era,
                                leaf,
                                crate::crypto::ctx::LDF_VOTE_V1,
                                &msg.digest(),
                                &b.opening.signature,
                            )
                            .is_ok()
                        })
                    })
            })
        };
        if counted {
            bridged_a = bridged_a.saturating_add(old.weight);
        }
    }

    // Work lane: previous seats whose holder attests in `next` with the
    // same key.
    let prev_seats = previous.work.len() as u64;
    let attesting: BTreeMap<&[u8; 32], &Vec<u8>> = next
        .certificate
        .attestations
        .iter()
        .filter_map(|a| next.work.get(a.seat as usize).map(|s| (&s.id, &s.lms_pk)))
        .collect();
    let bridged_b = previous
        .work
        .iter()
        .filter(|s| attesting.get(&s.id).is_some_and(|pk| **pk == s.lms_pk))
        .count() as u64;

    if bridged_a.saturating_mul(3) > prev_total && bridged_b.saturating_mul(3) > prev_seats {
        Ok(BridgeOutcome::Bridged)
    } else {
        Ok(BridgeOutcome::PromoteEpochBlobs)
    }
}

fn verify_handover(h: &HandoverProof) -> bool {
    let (Ok(old), Ok(new)) = (h.old.voter_key(), h.new.voter_key()) else {
        return false;
    };
    let Ok(sig) = budlum_budl::Signature::from_bytes(old.profile, &h.authorisation) else {
        return false;
    };
    budlum_budl::verify_handover(
        old.profile,
        old.era,
        &old.pk,
        new.profile,
        new.era,
        &new.pk,
        h.effective_epoch,
        &sig,
    )
    .is_ok()
}

/// The light-client rule (D4): the hourly deep lock is mandatory and is
/// followed through the bridge rule; there is no BLS-only path. The client
/// keeps the last trusted deep lock and moves only when a bridge succeeds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LightClient {
    /// The last trusted deep lock.
    pub trusted: DeepLockRecord,
    /// Chain id.
    pub chain_id: u64,
}

impl LightClient {
    /// Start from a trusted deep lock (weak subjectivity point).
    #[must_use]
    pub fn new(trusted: DeepLockRecord, chain_id: u64) -> Self {
        Self { trusted, chain_id }
    }

    /// Advance to `next` if the bridge holds.
    ///
    /// # Errors
    ///
    /// [`LdfError::DeepLock`] when the record fails or the bridge does not
    /// hold (the client then needs the interval's epoch-end blobs).
    pub fn advance(&mut self, next: DeepLockRecord) -> Result<(), LdfError> {
        match bridge(&self.trusted, &next, self.chain_id)? {
            BridgeOutcome::Bridged => {
                self.trusted = next;
                Ok(())
            }
            BridgeOutcome::PromoteEpochBlobs => Err(LdfError::DeepLock(
                "no bridge: the interval's epoch-end blobs are required",
            )),
        }
    }
}
