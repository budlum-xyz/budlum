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
//! secrets erased.
//!
//! There is no fixed-key anchor, seal or cold committee: no key outside the
//! two lanes is given finality or history authority.
//!
//! # Only LDF-final checkpoints
//!
//! A deep lock is taken only on a checkpoint whose LDF certificate verified
//! ([`DeepLock::verify`] verifies it again).

use serde::{Deserialize, Serialize};

use super::certificate::{verify_lane, CertificateError, LaneAttestation, LdfCertificate};
use super::lanes::LaneSet;
use super::sig::Lane;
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
            &std::collections::BTreeSet::new(),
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
        dead: &std::collections::BTreeSet<u16>,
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
                verify_lane(
                    Lane::B,
                    prev.committee,
                    h,
                    &message,
                    &self.bridge,
                    LaneSet::exceeds_one_third,
                )
                .map_err(DeepLockError::Bridge)?;
            }
        }
        Ok(verified)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::global_block::FINALITY_POLICY_ID as P;
    use crate::consensus::ldf::certificate::tests::{certify, lanes, subject};

    #[test]
    fn the_first_deep_lock_and_a_bridged_second_one_verify() {
        let mut l = lanes(3);
        let first = DeepLock {
            certificate: {
                let s = subject(&l, 20, 1);
                certify(&mut l, s, 2, 2)
            },
            previous: None,
            bridge: Vec::new(),
        };
        first.verify(20, &l.a, &l.b, P, None).unwrap();

        let s2 = subject(&l, 40, 2);
        let prev_digest = first.digest();
        let msg = DeepLock::bridge_message(&prev_digest, &s2.digest());
        let bridge = vec![
            LaneAttestation {
                member: l.sb[2].0,
                signature: l.sb[2].1.sign(40, &msg).unwrap(),
            },
            LaneAttestation {
                member: l.sb[1].0,
                signature: l.sb[1].1.sign(40, &msg).unwrap(),
            },
        ];
        let second = DeepLock {
            certificate: certify(&mut l, s2, 2, 2),
            previous: Some(prev_digest),
            bridge,
        };
        let prev = PreviousDeepLock {
            lock: &first,
            committee: &l.b,
        };
        second.verify(20, &l.a, &l.b, P, Some(prev)).unwrap();
        assert_ne!(first.digest(), second.digest());
    }

    #[test]
    fn the_bridge_needs_more_than_a_third_of_the_previous_committee() {
        let mut l = lanes(3);
        let first = DeepLock {
            certificate: {
                let s = subject(&l, 20, 1);
                certify(&mut l, s, 2, 2)
            },
            previous: None,
            bridge: Vec::new(),
        };
        let s2 = subject(&l, 40, 2);
        let msg = DeepLock::bridge_message(&first.digest(), &s2.digest());
        let bridge = vec![LaneAttestation {
            member: l.sb[2].0,
            signature: l.sb[2].1.sign(40, &msg).unwrap(),
        }];
        let second = DeepLock {
            certificate: certify(&mut l, s2, 2, 2),
            previous: Some(first.digest()),
            bridge,
        };
        let prev = PreviousDeepLock {
            lock: &first,
            committee: &l.b,
        };
        assert!(matches!(
            second.verify(20, &l.a, &l.b, P, Some(prev)),
            Err(DeepLockError::Bridge(CertificateError::NoQuorum { .. }))
        ));
        let mut unbridged = second.clone();
        unbridged.bridge.clear();
        assert_eq!(
            unbridged.verify(20, &l.a, &l.b, P, Some(prev)),
            Err(DeepLockError::BridgeShape)
        );
        let mut wrong_prev = second;
        wrong_prev.previous = Some([0; 32]);
        assert_eq!(
            wrong_prev.verify(20, &l.a, &l.b, P, Some(prev)),
            Err(DeepLockError::PreviousMismatch)
        );
    }

    #[test]
    fn a_deep_lock_off_the_interval_is_refused() {
        let mut l = lanes(3);
        let d = DeepLock {
            certificate: {
                let s = subject(&l, 25, 1);
                certify(&mut l, s, 2, 2)
            },
            previous: None,
            bridge: Vec::new(),
        };
        assert_eq!(
            d.verify(20, &l.a, &l.b, P, None),
            Err(DeepLockError::NotDeepLockHeight(25))
        );
    }
}
