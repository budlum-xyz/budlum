//! Locked dual finality on the block path: the certificate over a checkpoint
//! and the finality fields a header carries.
//!
//! | Function | Rule |
//! |---|---|
//! | [`check_ldf_certificate`] | one chain id, both quorums, both lock fields |
//! | [`check_header_succession`] | `prev_ldf_root` chains, `final_height` never regresses, the policy is known |
//!
//! The lanes, the policy table and the co-finality record these rules rest on
//! are in [`crate::settlement::locked_dual_finality`].
//!
//! WIRING: unwired - no block carries a work lane, a block lock or the header
//! finality fields yet, so these checks have no production caller; the lane
//! engines call them as each of them lands.

use crate::core::hash::{hash_fields_bytes, presence_tagged};
use crate::settlement::locked_dual_finality::{finality_policy, seat_quorum, LdfError, LocalLane};
use serde::{Deserialize, Serialize};

const LDF_CERTIFICATE_TAG: &[u8] = b"BDLM_LDF_CERT_V1";
const LDF_HEADER_TAG: &[u8] = b"BDLM_LDF_HEADER_V1";

/// One lane's verified tally over a checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneTally {
    /// The lane that signed.
    pub lane: LocalLane,
    /// The chain id every counted vote or attestation was signed under.
    pub chain_id: u64,
    /// Seats in the lane's table for this epoch.
    pub seats_total: u32,
    /// Seat indices whose signature verified, strictly increasing.
    pub signed_seats: Vec<u32>,
}

impl LaneTally {
    fn wire_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(13 + 4 * self.signed_seats.len());
        out.push(self.lane.wire_byte());
        out.extend_from_slice(&self.chain_id.to_be_bytes());
        out.extend_from_slice(&self.seats_total.to_be_bytes());
        for seat in &self.signed_seats {
            out.extend_from_slice(&seat.to_be_bytes());
        }
        out
    }
}

/// A locked dual finality certificate over one checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LdfCertificate {
    /// The chain the checkpoint belongs to.
    pub chain_id: u64,
    /// The checkpoint height.
    pub checkpoint_height: u64,
    /// The checkpoint block hash both lanes signed.
    pub checkpoint_hash: [u8; 32],
    /// Lane A's tally.
    pub signature_lane: Option<LaneTally>,
    /// Lane B's tally.
    pub work_lane: Option<LaneTally>,
    /// Lane A's lock: the lock tip of the checkpoint block its vote binds.
    pub lock_tip: Option<[u8; 32]>,
    /// Lane B's lock: lane A's commitment root its attestation binds.
    pub signature_commitment_root: Option<[u8; 32]>,
}

impl LdfCertificate {
    /// The root a header commits as `ldf_root`. Every field enters, and an
    /// absent field is distinct from a zero one.
    #[must_use]
    pub fn ldf_root(&self) -> [u8; 32] {
        let tally = |slot: Option<&LaneTally>| {
            slot.map_or_else(|| vec![0u8], |t| [vec![1u8], t.wire_bytes()].concat())
        };
        let signature = tally(self.signature_lane.as_ref());
        let work = tally(self.work_lane.as_ref());
        hash_fields_bytes(&[
            LDF_CERTIFICATE_TAG,
            &self.chain_id.to_be_bytes(),
            &self.checkpoint_height.to_be_bytes(),
            &self.checkpoint_hash,
            &signature,
            &work,
            &presence_tagged(self.lock_tip),
            &presence_tagged(self.signature_commitment_root),
        ])
    }
}

fn check_tally(lane: LocalLane, tally: &LaneTally, chain_id: u64) -> Result<(), LdfError> {
    if tally.lane != lane {
        return Err(LdfError::LaneSlotMismatch {
            expected: lane,
            found: tally.lane,
        });
    }
    if tally.chain_id != chain_id {
        return Err(LdfError::ChainIdMismatch {
            expected: chain_id,
            found: tally.chain_id,
        });
    }
    let mut previous: Option<u32> = None;
    for &seat in &tally.signed_seats {
        if seat >= tally.seats_total || previous.is_some_and(|p| seat <= p) {
            return Err(LdfError::MalformedTally { lane });
        }
        previous = Some(seat);
    }
    let signed =
        u32::try_from(tally.signed_seats.len()).map_err(|_| LdfError::MalformedTally { lane })?;
    let needed = seat_quorum(tally.seats_total);
    if signed < needed {
        return Err(LdfError::BelowQuorum {
            lane,
            signed,
            needed,
        });
    }
    Ok(())
}

/// Refuse unless `cert` is a locked dual finality certificate for `chain_id`:
/// both lanes present, each tally signed under `chain_id` and at quorum, and
/// both mutual-lock fields present.
///
/// # Errors
///
/// The first rule broken: chain id, then lane A, then lane B, then the locks.
pub fn check_ldf_certificate(cert: &LdfCertificate, chain_id: u64) -> Result<(), LdfError> {
    if cert.chain_id != chain_id {
        return Err(LdfError::ChainIdMismatch {
            expected: chain_id,
            found: cert.chain_id,
        });
    }
    for (lane, slot) in [
        (LocalLane::Signature, cert.signature_lane.as_ref()),
        (LocalLane::Work, cert.work_lane.as_ref()),
    ] {
        let tally = slot.ok_or(LdfError::LaneMissing { lane })?;
        check_tally(lane, tally, chain_id)?;
    }
    if cert.lock_tip.is_none() {
        return Err(LdfError::MutualLockMissing {
            lane: LocalLane::Signature,
        });
    }
    if cert.signature_commitment_root.is_none() {
        return Err(LdfError::MutualLockMissing {
            lane: LocalLane::Work,
        });
    }
    Ok(())
}

/// The finality fields a block header carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LdfHeaderFields {
    /// The header's own height.
    pub height: u64,
    /// Root of the latest locked dual finality certificate.
    pub ldf_root: [u8; 32],
    /// The previous header's `ldf_root`.
    pub prev_ldf_root: [u8; 32],
    /// The highest checkpoint height final under that certificate.
    pub final_height: u64,
    /// The finality policy the header is final under.
    pub finality_policy_id: Option<u32>,
}

impl LdfHeaderFields {
    /// The digest these fields contribute to a header hash. An absent policy
    /// id and policy id `0` give different digests.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let policy: [u8; 5] = match self.finality_policy_id {
            Some(id) => {
                let [b0, b1, b2, b3] = id.to_be_bytes();
                [1, b0, b1, b2, b3]
            }
            None => [0; 5],
        };
        hash_fields_bytes(&[
            LDF_HEADER_TAG,
            &self.height.to_be_bytes(),
            &self.ldf_root,
            &self.prev_ldf_root,
            &self.final_height.to_be_bytes(),
            &policy,
        ])
    }
}

/// Refuse unless `next` succeeds `previous`.
///
/// `next` must sit at the next height, carry the previous `ldf_root` as its
/// `prev_ldf_root`, keep `final_height` from regressing or reaching its own
/// height, and name a policy id the genesis table holds.
///
/// # Errors
///
/// The first rule broken, in the order listed above.
pub fn check_header_succession(
    previous: &LdfHeaderFields,
    next: &LdfHeaderFields,
) -> Result<(), LdfError> {
    if previous.height.checked_add(1) != Some(next.height) {
        return Err(LdfError::HeightNotSuccessor {
            previous: previous.height,
            found: next.height,
        });
    }
    if next.prev_ldf_root != previous.ldf_root {
        return Err(LdfError::PrevLdfRootMismatch);
    }
    if next.final_height < previous.final_height {
        return Err(LdfError::FinalHeightRegressed {
            previous: previous.final_height,
            found: next.final_height,
        });
    }
    if next.final_height >= next.height {
        return Err(LdfError::FinalHeightAhead {
            height: next.height,
            final_height: next.final_height,
        });
    }
    let id = next.finality_policy_id.ok_or(LdfError::PolicyMissing)?;
    if finality_policy(id).is_none() {
        return Err(LdfError::PolicyUnknown { id });
    }
    Ok(())
}
