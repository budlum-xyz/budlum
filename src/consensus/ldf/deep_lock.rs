//! The deep lock (T2): the hourly checkpoint whose signatures are kept
//! forever.
//!
//! Every [`super::params::LdfParams::deep_lock_interval`] blocks (3,600 s:
//! 1,200 testnet blocks, 600 mainnet blocks) the LDF certificate of that
//! checkpoint becomes a deep lock. Its lane A and lane B signatures are not
//! pruned with the witness window: the node keeps them as its local proof of
//! history.
//!
//! # Bridge rule
//!
//! A deep lock also carries a bridge: signatures over
//! `(previous deep lock digest, this subject digest)` from members of the
//! previous deep lock's lane B committee holding more than one third of its
//! seats. A long-range attacker who later obtains old keys cannot write an
//! alternative hour of history: the bridge ties each hour's committee to the
//! one before it, and the old members' LMS leaves are spent and their
//! secrets erased. A member signs the bridge at a slot after the checkpoint,
//! with the key it holds by then: its leaf at the checkpoint's slot went to the
//! attestation ([`DeepLock::verify_bridge_signature`]).
//!
//! There is no fixed-key anchor, seal or cold committee: no key outside the
//! two lanes is given finality or history authority.
//!
//! # Only LDF-final checkpoints
//!
//! A deep lock is taken only on a checkpoint whose LDF certificate verified
//! ([`DeepLock::verify`] verifies it again).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::certificate::{CertificateError, LaneAttestation, LdfCertificate};
use super::lanes::{LaneMember, LaneSet};
use super::params::LdfParams;
use super::sig::{Lane, LaneSigError};
use crate::core::hash::hash_fields_bytes;

/// A deep lock record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepLock {
    /// The LDF certificate of the deep lock checkpoint, with its signatures.
    pub certificate: LdfCertificate,
    /// The digest of the previous deep lock (`None` for the first one).
    pub previous: Option<[u8; 32]>,
    /// The bridge: signatures of the previous deep lock's committee.
    pub bridge: Vec<LaneAttestation>,
}

/// Why a deep lock was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeepLockError {
    /// The height is not a deep lock height.
    NotDeepLockHeight(u64),
    /// The certificate did not verify.
    Certificate(CertificateError),
    /// The deep lock does not name the previous one.
    PreviousMismatch,
    /// The deep lock is not above the previous one.
    NotAbovePrevious { previous: u64, got: u64 },
    /// The first deep lock carries a bridge or names a previous one, or a
    /// later one is missing its bridge.
    BridgeShape,
    /// The bridge signers hold no more than a third of the previous committee.
    Bridge(CertificateError),
}

/// The previous deep lock and the committee that signed it.
#[derive(Debug, Clone, Copy)]
pub struct PreviousDeepLock<'a> {
    /// The previous record.
    pub lock: &'a DeepLock,
    /// Its lane B committee.
    pub committee: &'a LaneSet,
}

impl DeepLock {
    /// The checkpoint height.
    #[must_use]
    pub const fn height(&self) -> u64 {
        self.certificate.subject.height
    }

    /// The deep lock digest, the value the header's `deep_lock_digest`
    /// carries.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        hash_fields_bytes(&[
            b"BDLM_DEEP_LOCK_V1",
            &self.certificate.digest(),
            &self.previous.unwrap_or([0u8; 32]),
        ])
    }

    /// The message the bridge signers sign.
    #[must_use]
    pub fn bridge_message(previous: &[u8; 32], subject_digest: &[u8; 32]) -> Vec<u8> {
        let mut m = b"BDLM_DEEP_LOCK_BRIDGE_V1".to_vec();
        m.extend_from_slice(previous);
        m.extend_from_slice(subject_digest);
        m
    }

    /// Verify the deep lock.
    ///
    /// # Errors
    ///
    /// [`DeepLockError`] for a wrong height, a certificate that does not
    /// verify, a broken chain to the previous deep lock, or a bridge without
    /// more than one third of the previous committee.
    pub fn verify(
        &self,
        interval: u64,
        lane_a: &LaneSet,
        committee: &LaneSet,
        policy_id: u32,
        previous: Option<PreviousDeepLock<'_>>,
    ) -> Result<super::certificate::VerifiedCertificate, DeepLockError> {
        self.verify_live(
            interval,
            lane_a,
            committee,
            policy_id,
            previous,
            &BTreeSet::new(),
        )
    }

    /// [`Self::verify`] with the lane schemes in `dead` disabled: the
    /// certificate is verified on the live lanes
    /// ([`super::certificate::LdfCertificate::verify_live`]).
    ///
    /// # Errors
    ///
    /// As [`Self::verify`].
    pub fn verify_live(
        &self,
        interval: u64,
        lane_a: &LaneSet,
        committee: &LaneSet,
        policy_id: u32,
        previous: Option<PreviousDeepLock<'_>>,
        dead: &BTreeSet<u16>,
    ) -> Result<super::certificate::VerifiedCertificate, DeepLockError> {
        let h = self.height();
        if interval == 0 || h == 0 || !h.is_multiple_of(interval) {
            return Err(DeepLockError::NotDeepLockHeight(h));
        }
        let verified = self
            .certificate
            .verify_live(lane_a, committee, policy_id, dead)
            .map_err(DeepLockError::Certificate)?;
        match previous {
            None => {
                if self.previous.is_some() || !self.bridge.is_empty() {
                    return Err(DeepLockError::BridgeShape);
                }
            }
            Some(prev) => {
                let prev_digest = prev.lock.digest();
                if self.previous != Some(prev_digest) {
                    return Err(DeepLockError::PreviousMismatch);
                }
                if h <= prev.lock.height() {
                    return Err(DeepLockError::NotAbovePrevious {
                        previous: prev.lock.height(),
                        got: h,
                    });
                }
                if self.bridge.is_empty() {
                    return Err(DeepLockError::BridgeShape);
                }
                let message =
                    Self::bridge_message(&prev_digest, &self.certificate.subject.digest());
                self.verify_bridge(prev.committee, &message, dead)
                    .map_err(DeepLockError::Bridge)?;
            }
        }
        Ok(verified)
    }

    /// Verify one bridge signature of `member` for the deep lock at `height`.
    ///
    /// A slot has one finality leaf, and the member spent the one of `height`
    /// on its attestation of that checkpoint. So it signs the bridge at a later
    /// slot that is no checkpoint's: a second message on the checkpoint's leaf
    /// would give the one-time key away and cost the member its bond, and no
    /// honest signer makes it.
    ///
    /// # Errors
    ///
    /// [`LaneSigError`] for a signature that does not verify under the key the
    /// member signs with at its slot, or whose slot is not after `height` or
    /// belongs to a checkpoint.
    pub fn verify_bridge_signature(
        chain_id: u64,
        height: u64,
        member: &LaneMember,
        message: &[u8],
        signature: &[u8],
        dead: &BTreeSet<u16>,
    ) -> Result<(), LaneSigError> {
        let signed_at = member.verify_from(height.saturating_add(1), message, signature, dead)?;
        if Self::is_bridge_slot(chain_id, height, signed_at) {
            Ok(())
        } else {
            Err(LaneSigError::WrongLeaf)
        }
    }

    /// Whether a member may sign the bridge of the deep lock at `height` with
    /// the finality leaf of `slot_height`.
    #[must_use]
    pub fn is_bridge_slot(chain_id: u64, height: u64, slot_height: u64) -> bool {
        slot_height > height && !LdfParams::for_chain(chain_id).is_checkpoint(slot_height)
    }

    /// Require bridge signatures of more than one third of `committee`.
    fn verify_bridge(
        &self,
        committee: &LaneSet,
        message: &[u8],
        dead: &BTreeSet<u16>,
    ) -> Result<(), CertificateError> {
        let lane = Lane::B;
        let mut signers = BTreeSet::new();
        for att in &self.bridge {
            let member = att.member;
            if !signers.insert(member) {
                return Err(CertificateError::DuplicateSigner { lane, member });
            }
            let signer = committee
                .get(&member)
                .ok_or(CertificateError::UnknownSigner { lane, member })?;
            Self::verify_bridge_signature(
                self.certificate.subject.chain_id,
                self.height(),
                signer,
                message,
                &att.signature,
                dead,
            )
            .map_err(|_| CertificateError::BadSignature { lane, member })?;
        }
        let signed = committee.weight_of(signers.iter());
        if !committee.exceeds_one_third(signed) {
            return Err(CertificateError::NoQuorum {
                lane,
                signed,
                total: committee.total_weight(),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::global_block::FINALITY_POLICY_ID as P;
    use crate::consensus::ldf::certificate::tests::{certify, lanes, lanes_in_era, subject};

    /// The slot after `height`, which is no checkpoint of the fixture's chain.
    fn bridge_slot(l: &crate::consensus::ldf::certificate::tests::Lanes, height: u64) -> u64 {
        let chain_id = subject(l, height, 1).chain_id;
        assert!(DeepLock::is_bridge_slot(chain_id, height, height + 1));
        height + 1
    }

    #[test]
    fn the_first_deep_lock_and_a_bridged_second_one_verify() {
        let mut l = lanes(3);
        let first = DeepLock {
            certificate: {
                let s = subject(&l, 5, 1);
                certify(&mut l, s, 2, 2)
            },
            previous: None,
            bridge: Vec::new(),
        };
        first.verify(5, &l.a, &l.b, P, None).unwrap();

        let s2 = subject(&l, 10, 2);
        let prev_digest = first.digest();
        let msg = DeepLock::bridge_message(&prev_digest, &s2.digest());
        // Members attest the checkpoint first and sign the bridge after it.
        let certificate = certify(&mut l, s2, 2, 2);
        let slot = bridge_slot(&l, 10);
        let bridge = vec![
            LaneAttestation {
                member: l.sb[2].0,
                signature: l.sb[2].1.sign(slot, &msg).unwrap(),
            },
            LaneAttestation {
                member: l.sb[1].0,
                signature: l.sb[1].1.sign(slot, &msg).unwrap(),
            },
        ];
        let second = DeepLock {
            certificate,
            previous: Some(prev_digest),
            bridge,
        };
        let prev = PreviousDeepLock {
            lock: &first,
            committee: &l.b,
        };
        second.verify(5, &l.a, &l.b, P, Some(prev)).unwrap();
        assert_ne!(first.digest(), second.digest());
    }

    #[test]
    fn the_bridge_needs_more_than_a_third_of_the_previous_committee() {
        let mut l = lanes(3);
        let first = DeepLock {
            certificate: {
                let s = subject(&l, 5, 1);
                certify(&mut l, s, 2, 2)
            },
            previous: None,
            bridge: Vec::new(),
        };
        let s2 = subject(&l, 10, 2);
        let msg = DeepLock::bridge_message(&first.digest(), &s2.digest());
        let certificate = certify(&mut l, s2, 2, 2);
        let slot = bridge_slot(&l, 10);
        let bridge = vec![LaneAttestation {
            member: l.sb[2].0,
            signature: l.sb[2].1.sign(slot, &msg).unwrap(),
        }];
        let second = DeepLock {
            certificate,
            previous: Some(first.digest()),
            bridge,
        };
        let prev = PreviousDeepLock {
            lock: &first,
            committee: &l.b,
        };
        assert!(matches!(
            second.verify(5, &l.a, &l.b, P, Some(prev)),
            Err(DeepLockError::Bridge(CertificateError::NoQuorum { .. }))
        ));
        let mut twice = second.clone();
        twice.bridge.push(twice.bridge[0].clone());
        assert!(matches!(
            twice.verify(5, &l.a, &l.b, P, Some(prev)),
            Err(DeepLockError::Bridge(
                CertificateError::DuplicateSigner { .. }
            ))
        ));
        let mut unbridged = second.clone();
        unbridged.bridge.clear();
        assert_eq!(
            unbridged.verify(5, &l.a, &l.b, P, Some(prev)),
            Err(DeepLockError::BridgeShape)
        );
        let mut wrong_prev = second;
        wrong_prev.previous = Some([0; 32]);
        assert_eq!(
            wrong_prev.verify(5, &l.a, &l.b, P, Some(prev)),
            Err(DeepLockError::PreviousMismatch)
        );
    }

    /// The bridge once had to stand on the finality leaf of the deep lock's own
    /// height, the leaf the member's attestation of that checkpoint had
    /// spent: no member could sign one, and the chain of deep locks ended
    /// with the first.
    #[test]
    fn a_bridge_stands_on_a_slot_of_its_own() {
        let chain_id = subject(&lanes(1), 10, 1).chain_id;
        let checkpoint = LdfParams::for_chain(chain_id).checkpoint_blocks;
        let mut l = lanes_in_era(1, 5, checkpoint);
        let member = l.b.members.values().next().unwrap().clone();
        let signer = &mut l.sb[0].1;
        signer.sign(checkpoint, b"attestation").unwrap();
        assert!(signer.sign(checkpoint, b"bridge").is_err());
        let after = signer.sign(checkpoint + 1, b"bridge").unwrap();
        let late = signer.sign(2 * checkpoint, b"bridge").unwrap();
        let verify = |height: u64, signature: &[u8], dead: &BTreeSet<u16>| {
            DeepLock::verify_bridge_signature(chain_id, height, &member, b"bridge", signature, dead)
        };
        let alive = BTreeSet::new();
        assert_eq!(verify(checkpoint, &after, &alive), Ok(()));
        assert_eq!(
            verify(checkpoint + 1, &after, &alive),
            Err(LaneSigError::WrongLeaf)
        );
        assert_eq!(
            verify(checkpoint, &late, &alive),
            Err(LaneSigError::WrongLeaf),
            "the leaf of the next checkpoint"
        );
        let dead = [member.key.scheme_id().0].into();
        assert!(verify(checkpoint, &after, &dead).is_err());
    }

    #[test]
    fn a_deep_lock_off_the_interval_is_refused() {
        let mut l = lanes(3);
        let d = DeepLock {
            certificate: {
                let s = subject(&l, 6, 1);
                certify(&mut l, s, 2, 2)
            },
            previous: None,
            bridge: Vec::new(),
        };
        assert_eq!(
            d.verify(5, &l.a, &l.b, P, None),
            Err(DeepLockError::NotDeepLockHeight(6))
        );
    }
}
