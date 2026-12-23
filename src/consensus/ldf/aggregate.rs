//! Gathering an LDF certificate from lane attestations.
//!
//! Every node that applied a checkpoint block derives the same checkpoint
//! subject from it. Lane A members attest inside their precommit (BLS for the
//! classical half, BUDL for the lane signature); lane B committee members
//! attest with an LMS signature in an [`LdfAttestation`] of their own. A node
//! collects both into an [`LdfRound`] and builds the certificate the moment
//! two thirds of lane A weight and two thirds of the committee have signed.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::certificate::{CheckpointSubject, LaneAttestation, LdfCertificate};
use super::lanes::LaneSet;
use super::sig::Lane;

/// Attestations one round keeps per lane; a set larger than this cannot be
/// a lane of this network.
const MAX_ROUND_ATTESTATIONS: usize = 4_096;

/// One lane attestation of a checkpoint subject.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LdfAttestation {
    /// The lane the signer attests for.
    pub lane: Lane,
    /// The checkpoint height.
    pub checkpoint_height: u64,
    /// The subject digest the signer saw.
    pub subject_digest: [u8; 32],
    /// The signer's lane member id.
    pub member: [u8; 32],
    /// The lane signature over the subject's lane message.
    pub signature: Vec<u8>,
}

/// This type is exposed for callers of `add`, which name it in their signatures.
///
/// Why an attestation was not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AggregateError {
    /// It attests another height or another subject.
    WrongSubject,
    /// The signer is not a member of its lane.
    NotAMember,
    /// The signature does not verify.
    BadSignature,
    /// The round is full.
    Full,
}

/// The attestations gathered for one checkpoint subject.
#[derive(Debug, Clone)]
pub struct LdfRound {
    subject: CheckpointSubject,
    digest: [u8; 32],
    lane_a: BTreeMap<[u8; 32], Vec<u8>>,
    lane_b: BTreeMap<[u8; 32], Vec<u8>>,
}

impl LdfRound {
    /// An empty round for `subject`.
    #[must_use]
    pub fn new(subject: CheckpointSubject) -> Self {
        let digest = subject.digest();
        Self {
            subject,
            digest,
            lane_a: BTreeMap::new(),
            lane_b: BTreeMap::new(),
        }
    }

    /// The subject of the round.
    #[must_use]
    pub const fn subject(&self) -> &CheckpointSubject {
        &self.subject
    }

    /// The subject digest.
    #[must_use]
    pub const fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// Verify and keep `att`. Returns whether it was new.
    ///
    /// # Errors
    ///
    /// [`AggregateError`] when it attests another subject, comes from a
    /// non-member, does not verify, or the round is full.
    pub fn add(
        &mut self,
        att: &LdfAttestation,
        lane_a: &LaneSet,
        committee: &LaneSet,
    ) -> Result<bool, AggregateError> {
        if att.checkpoint_height != self.subject.height || att.subject_digest != self.digest {
            return Err(AggregateError::WrongSubject);
        }
        let (set, kept) = match att.lane {
            Lane::A => (lane_a, &mut self.lane_a),
            Lane::B => (committee, &mut self.lane_b),
        };
        if kept.contains_key(&att.member) {
            return Ok(false);
        }
        if kept.len() >= MAX_ROUND_ATTESTATIONS {
            return Err(AggregateError::Full);
        }
        let member = set.get(&att.member).ok_or(AggregateError::NotAMember)?;
        member
            .key
            .verify(
                self.subject.height,
                &self.subject.message(att.lane),
                &att.signature,
            )
            .map_err(|_| AggregateError::BadSignature)?;
        kept.insert(att.member, att.signature.clone());
        Ok(true)
    }

    /// The certificate once both lanes reached two thirds, `None` before.
    #[must_use]
    pub fn certificate(&self, lane_a: &LaneSet, committee: &LaneSet) -> Option<LdfCertificate> {
        self.certificate_leaked(
            lane_a,
            committee,
            super::leak::LeakView::none(),
            &super::params::LdfParams::testnet(),
        )
    }

    /// [`Self::certificate`] with the leak in force after `missed`
    /// checkpoints without a certificate: the members that did not sign melt
    /// out of the two-thirds bar ([`super::leak::apply_leak`]).
    #[must_use]
    pub fn certificate_leaked(
        &self,
        lane_a: &LaneSet,
        committee: &LaneSet,
        leak: super::leak::LeakView,
        params: &super::params::LdfParams,
    ) -> Option<LdfCertificate> {
        let reached = |set: &LaneSet, signed: &BTreeMap<[u8; 32], Vec<u8>>, missed: u64| {
            let signers: std::collections::BTreeSet<[u8; 32]> = signed.keys().copied().collect();
            let melted = super::leak::apply_leak(set, &signers, missed, params);
            melted.reaches_two_thirds(melted.weight_of(signers.iter()))
        };
        // Finality needs both lanes: a certificate is assembled only when
        // each lane reached its quorum on its own.
        let lane_a_quorum = !lane_a.is_empty()
            && reached(lane_a, &self.lane_a, leak.missed_for(super::sig::Lane::A));
        let lane_b_quorum = !committee.is_empty()
            && reached(
                committee,
                &self.lane_b,
                leak.missed_for(super::sig::Lane::B),
            );
        let leg = |quorum: bool| {
            if quorum {
                crate::core::constitution::guard::Leg::Healthy
            } else {
                crate::core::constitution::guard::Leg::Silent
            }
        };
        if crate::core::constitution::guard::check_two_healthy_legs(
            leg(lane_a_quorum),
            leg(lane_b_quorum),
            false,
        )
        .is_err()
        {
            return None;
        }
        let attest = |m: &BTreeMap<[u8; 32], Vec<u8>>| {
            m.iter()
                .map(|(member, signature)| LaneAttestation {
                    member: *member,
                    signature: signature.clone(),
                })
                .collect()
        };
        Some(LdfCertificate {
            subject: self.subject.clone(),
            lane_a: attest(&self.lane_a),
            lane_b: attest(&self.lane_b),
        })
    }

    /// The half certificate of `lane` once its gathered signatures carry two
    /// thirds of the live weight of `set` alone: what one-lane mode anchors in
    /// the heir's ledger.
    #[must_use]
    pub fn half(
        &self,
        lane: Lane,
        set: &LaneSet,
        dead_schemes: &std::collections::BTreeSet<u16>,
    ) -> Option<super::succession::HalfCertificate> {
        let signed = match lane {
            Lane::A => &self.lane_a,
            Lane::B => &self.lane_b,
        };
        let live = set.live_view(self.subject.height, dead_schemes);
        let signatures: Vec<LaneAttestation> = signed
            .iter()
            .filter(|(member, _)| live.get(*member).is_some())
            .map(|(member, signature)| LaneAttestation {
                member: *member,
                signature: signature.clone(),
            })
            .collect();
        let weight = live.weight_of(signatures.iter().map(|a| &a.member));
        (!live.is_empty() && live.reaches_two_thirds(weight)).then(|| {
            super::succession::HalfCertificate {
                subject: self.subject.clone(),
                lane,
                signatures,
            }
        })
    }

    /// Signers gathered per lane.
    #[must_use]
    pub fn counts(&self) -> (usize, usize) {
        (self.lane_a.len(), self.lane_b.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::ldf::certificate::tests::{lanes, subject};

    const P: u32 = crate::consensus::global_block::FINALITY_POLICY_ID;

    #[test]
    fn a_round_certifies_once_both_lanes_reach_two_thirds() {
        let mut l = lanes(3);
        let s = subject(&l, 10, 1);
        let mut round = LdfRound::new(s.clone());
        let ma = s.message(Lane::A);
        let mb = s.message(Lane::B);
        for (i, (id, signer)) in l.sa.iter_mut().enumerate().take(2) {
            let att = LdfAttestation {
                lane: Lane::A,
                checkpoint_height: 10,
                subject_digest: round.digest(),
                member: *id,
                signature: signer.sign(10, &ma).unwrap(),
            };
            assert_eq!(round.add(&att, &l.a, &l.b), Ok(true));
            assert_eq!(round.add(&att, &l.a, &l.b), Ok(false));
            assert!(round.certificate(&l.a, &l.b).is_none(), "{i}");
        }
        let (id, signer) = &mut l.sb[0];
        let att = LdfAttestation {
            lane: Lane::B,
            checkpoint_height: 10,
            subject_digest: round.digest(),
            member: *id,
            signature: signer.sign(10, &mb).unwrap(),
        };
        round.add(&att, &l.a, &l.b).unwrap();
        assert!(round.certificate(&l.a, &l.b).is_none());
        let (id, signer) = &mut l.sb[1];
        let att = LdfAttestation {
            lane: Lane::B,
            checkpoint_height: 10,
            subject_digest: round.digest(),
            member: *id,
            signature: signer.sign(10, &mb).unwrap(),
        };
        round.add(&att, &l.a, &l.b).unwrap();
        let cert = round
            .certificate(&l.a, &l.b)
            .expect("both lanes at two thirds");
        cert.verify(&l.a, &l.b, P).unwrap();
    }

    #[test]
    fn foreign_and_forged_attestations_are_refused() {
        let mut l = lanes(3);
        let s = subject(&l, 10, 1);
        let mut round = LdfRound::new(s.clone());
        let (id, signer) = &mut l.sa[0];
        let sig = signer.sign(10, &s.message(Lane::A)).unwrap();
        let mut att = LdfAttestation {
            lane: Lane::A,
            checkpoint_height: 10,
            subject_digest: [0; 32],
            member: *id,
            signature: sig,
        };
        assert_eq!(
            round.add(&att, &l.a, &l.b),
            Err(AggregateError::WrongSubject)
        );
        att.subject_digest = round.digest();
        att.lane = Lane::B;
        assert_eq!(round.add(&att, &l.a, &l.b), Err(AggregateError::NotAMember));
        att.lane = Lane::A;
        att.signature[5] ^= 1;
        assert_eq!(
            round.add(&att, &l.a, &l.b),
            Err(AggregateError::BadSignature)
        );
    }
}
