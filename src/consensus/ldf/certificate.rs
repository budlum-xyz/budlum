//! The LDF certificate (T1): one checkpoint certified by both local lanes.
//!
//! A checkpoint is final when two thirds of lane A's weight **and** two
//! thirds of the work-lane committee's seats have signed the same
//! [`CheckpointSubject`]. Lane A signs with BUDL (SHAKE-256), lane B with LMS
//! (SHA-256), so reverting a final checkpoint needs at least one third of
//! each lane to sign twice (slashable on both lanes) and a break of two hash
//! families, not one.
//!
//! # Mutual lock
//!
//! The subject carries the hash of the checkpoint block (proposed by lane A)
//! and the hash of that block's lock (signed by a lane B lock leader). Lane A
//! signing the subject locks it onto lane B's lock; lane B signing it locks
//! it onto lane A's proposal. Neither lane can certify a block the other lane
//! did not take. The subject also carries both lanes' set roots and the
//! previous certificate's digest, so the certificates form one chain.
//!
//! # Certificate digest rule
//!
//! The digest the chain commits (the LDF window, `ldf_root`) is
//! `H(BDLM_LDF_CERT_V1, subject digest, lane A signer root, lane B signer
//! root)`: it binds who signed, never the signature bytes. The signatures
//! travel in the sidecar (`sidecar_hash`) and are pruned after the witness
//! window, except for deep locks, whose signatures are kept forever.
//!
//! # Irreversibility
//!
//! [`super::LdfState::record_certificate`] refuses a second certificate for
//! a recorded height and any height below `final_height`, and
//! [`super::LdfState::reverts_final`] tells fork choice that a chain
//! conflicting with a final checkpoint is never taken.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::lanes::LaneSet;
use super::sig::Lane;
use crate::consensus::global_block::LaneSetRoots;
use crate::core::hash::hash_fields_bytes;
use crate::core::module_tree::KeyedMerkle;

/// What both lanes sign for one checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointSubject {
    /// The chain id.
    pub chain_id: u64,
    /// The checkpoint height.
    pub height: u64,
    /// The checkpoint block hash (lane A's proposal).
    pub block_hash: [u8; 32],
    /// The checkpoint block's lock hash (lane B's lock).
    pub lock_hash: [u8; 32],
    /// The state root after the checkpoint block.
    pub state_root: [u8; 32],
    /// The digest of the last LDF certificate the chain held at the end of
    /// the checkpoint block (zero before the first).
    pub prev_certificate: [u8; 32],
    /// The set roots of lane A and of the work-lane committee.
    pub lane_set_roots: LaneSetRoots,
    /// The finality policy.
    pub policy_id: u32,
}

impl CheckpointSubject {
    /// The subject digest.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        hash_fields_bytes(&[
            b"BDLM_LDF_SUBJECT_V2",
            &self.chain_id.to_le_bytes(),
            &self.height.to_le_bytes(),
            &self.block_hash,
            &self.lock_hash,
            &self.state_root,
            &self.prev_certificate,
            &self.lane_set_roots.lane_a,
            &self.lane_set_roots.lane_b,
            &self.policy_id.to_le_bytes(),
        ])
    }

    /// The bytes a member of `lane` signs.
    #[must_use]
    pub fn message(&self, lane: Lane) -> Vec<u8> {
        let mut m = b"BDLM_LDF_ATTEST_V1".to_vec();
        m.push(lane.tag());
        m.extend_from_slice(&self.digest());
        m
    }
}

/// One member's signature in a certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneAttestation {
    /// The signer's account id.
    pub member: [u8; 32],
    /// The lane signature over [`CheckpointSubject::message`].
    pub signature: Vec<u8>,
}

/// The LDF certificate of one checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LdfCertificate {
    /// What was signed.
    pub subject: CheckpointSubject,
    /// Lane A signatures.
    pub lane_a: Vec<LaneAttestation>,
    /// Lane B (committee) signatures.
    pub lane_b: Vec<LaneAttestation>,
}

/// Why a certificate was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateError {
    /// The subject names other lane sets than the verifier holds.
    LaneSetMismatch,
    /// A signer is not in its lane.
    UnknownSigner { lane: Lane, member: [u8; 32] },
    /// A signer appears twice.
    DuplicateSigner { lane: Lane, member: [u8; 32] },
    /// A signature did not verify.
    BadSignature { lane: Lane, member: [u8; 32] },
    /// The lane's signers hold less than two thirds of its weight.
    NoQuorum {
        lane: Lane,
        signed: u128,
        total: u128,
    },
    /// The subject's policy is not the verifier's.
    PolicyMismatch,
    /// The lane counts fewer live members (registered, with a live key and
    /// unmelted weight above zero) than the network's floor
    /// ([`super::params::LdfParams::min_live_lane_members`]). Such a lane is
    /// never counted (INV-K2).
    TooFewLive {
        lane: Lane,
        live: usize,
        need: usize,
    },
}

/// Refuse a lane whose counted set holds fewer than `need` members of
/// weight above zero.
fn check_floor(lane: Lane, counted: &LaneSet, need: usize) -> Result<(), CertificateError> {
    let live = counted.members.values().filter(|m| m.weight > 0).count();
    crate::core::constitution::guard::check_lane_counted(live, need)
        .map_err(|_| CertificateError::TooFewLive { lane, live, need })
}

/// A certificate that verified, with the LMS leaves its lane B signers used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCertificate {
    /// The certificate digest ([`LdfCertificate::digest`]).
    pub digest: [u8; 32],
    /// `(member, leaf)` for every lane B signer that signed with LMS, the leaf
    /// counted along the lane ([`super::sig::LaneKey::lane_leaf`]).
    pub lms_leaves: Vec<([u8; 32], u64)>,
    /// `(member, chain epoch)` for every lane A signer: the leaf map entry
    /// its BUDL-2 signature spends.
    pub budl_epochs: Vec<([u8; 32], u64)>,
}

/// The chain epoch each lane A attestation spends, read from the signer's
/// key in `set`.
fn lane_a_epochs(
    set: &LaneSet,
    height: u64,
    attestations: &[LaneAttestation],
) -> Vec<([u8; 32], u64)> {
    attestations
        .iter()
        .filter_map(|a| {
            set.get(&a.member)
                .and_then(|m| m.key.chain_epoch(height))
                .map(|epoch| (a.member, epoch))
        })
        .collect()
}

fn signer_root(signers: &[LaneAttestation]) -> [u8; 32] {
    let mut tree = KeyedMerkle::new(b"BDLM_LDF_SIGNERS_V1");
    for a in signers {
        tree.insert(a.member.to_vec(), [1u8; 32]);
    }
    tree.root()
}

/// Verify `attestations` of `lane` over `message` against `set` and require
/// two thirds of its weight. Returns the LMS leaves used.
pub(crate) fn verify_lane(
    lane: Lane,
    set: &LaneSet,
    height: u64,
    message: &[u8],
    attestations: &[LaneAttestation],
    quorum: fn(&LaneSet, u128) -> bool,
) -> Result<Vec<([u8; 32], u64)>, CertificateError> {
    verify_lane_with(lane, set, height, message, attestations, &|set, signers| {
        quorum(set, set.weight_of(signers.iter()))
    })
}

/// [`verify_lane`] with a quorum rule that sees the signer set itself (the
/// leak melts the weight of the members outside it).
fn verify_lane_with(
    lane: Lane,
    set: &LaneSet,
    height: u64,
    message: &[u8],
    attestations: &[LaneAttestation],
    quorum: &dyn Fn(&LaneSet, &BTreeSet<[u8; 32]>) -> bool,
) -> Result<Vec<([u8; 32], u64)>, CertificateError> {
    let mut seen = BTreeSet::new();
    for a in attestations {
        if !seen.insert(a.member) {
            return Err(CertificateError::DuplicateSigner {
                lane,
                member: a.member,
            });
        }
        let member = set.get(&a.member).ok_or(CertificateError::UnknownSigner {
            lane,
            member: a.member,
        })?;
        member
            .key
            .verify(height, message, &a.signature)
            .map_err(|_| CertificateError::BadSignature {
                lane,
                member: a.member,
            })?;
    }
    let signed = set.weight_of(seen.iter());
    if !quorum(set, &seen) {
        return Err(CertificateError::NoQuorum {
            lane,
            signed,
            total: set.total_weight(),
        });
    }
    Ok(lms_leaves(lane, set, height, attestations))
}

/// The one-time leaves the verified `attestations` spent. The LMS leaves of
/// the work lane feed its once-only leaf record; a BUDL leaf, and a lane A
/// member's LMS standby leaf, is pinned by its slot and needs none.
pub(super) fn lms_leaves(
    lane: Lane,
    set: &LaneSet,
    height: u64,
    attestations: &[LaneAttestation],
) -> Vec<([u8; 32], u64)> {
    if lane != Lane::B {
        return Vec::new();
    }
    attestations
        .iter()
        .filter_map(|a| {
            let key = &set.get(&a.member)?.key;
            matches!(key, super::sig::LaneKey::Lms { .. })
                .then(|| key.lane_leaf(height, super::sig::LaneRole::Finality))?
                .map(|leaf| (a.member, leaf))
        })
        .collect()
}

impl LdfCertificate {
    /// The certificate digest: subject and signer sets, not signature bytes.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        hash_fields_bytes(&[
            b"BDLM_LDF_CERT_V1",
            &self.subject.digest(),
            &signer_root(&self.lane_a),
            &signer_root(&self.lane_b),
        ])
    }

    /// This certificate with the signers of `other` it lacks, both lanes in
    /// member order, for two verified certificates of one subject. Signers
    /// are taken while the two lanes together stay within `limit`.
    #[must_use]
    pub fn merged(&self, other: &Self, limit: usize) -> Self {
        let mut room = limit.saturating_sub(self.lane_a.len() + self.lane_b.len());
        let mut union = |ours: &[LaneAttestation], theirs: &[LaneAttestation]| {
            let mut all: std::collections::BTreeMap<[u8; 32], LaneAttestation> =
                ours.iter().map(|a| (a.member, a.clone())).collect();
            for a in theirs {
                if room > 0 && !all.contains_key(&a.member) {
                    all.insert(a.member, a.clone());
                    room -= 1;
                }
            }
            all.into_values().collect::<Vec<_>>()
        };
        Self {
            subject: self.subject.clone(),
            lane_a: union(&self.lane_a, &other.lane_a),
            lane_b: union(&self.lane_b, &other.lane_b),
        }
    }

    /// Verify the certificate against lane A and the work-lane committee,
    /// with no lane scheme disabled ([`Self::verify_live`]).
    ///
    /// # Errors
    ///
    /// As [`Self::verify_live`].
    pub fn verify(
        &self,
        lane_a: &LaneSet,
        committee: &LaneSet,
        policy_id: u32,
    ) -> Result<VerifiedCertificate, CertificateError> {
        self.verify_live(lane_a, committee, policy_id, &BTreeSet::new())
    }

    /// Verify the certificate against lane A and the work-lane committee
    /// when the lane schemes in `dead` are disabled. Each lane is taken as it
    /// signs at the subject's height ([`LaneSet::live_view`]): a member signs
    /// with its primary key, with its next-era key once the primary's era is
    /// over, or with its standby once the primary's scheme is dead, and a
    /// member left without any of them is not live. Two thirds is measured against the live weight.
    ///
    /// # Errors
    ///
    /// [`CertificateError`] for a subject that names other sets or another
    /// policy, an unknown, repeated or not live signer, a bad signature, or a
    /// lane below two thirds.
    pub fn verify_live(
        &self,
        lane_a: &LaneSet,
        committee: &LaneSet,
        policy_id: u32,
        dead: &BTreeSet<u16>,
    ) -> Result<VerifiedCertificate, CertificateError> {
        self.check_sets(lane_a, committee, policy_id)?;
        let h = self.subject.height;
        let live_a = lane_a.live_view(h, dead);
        let live_b = committee.live_view(h, dead);
        let floor = super::params::LdfParams::min_live_lane_members(self.subject.chain_id);
        check_floor(Lane::A, &live_a, floor)?;
        check_floor(Lane::B, &live_b, floor)?;
        verify_lane(
            Lane::A,
            &live_a,
            h,
            &self.subject.message(Lane::A),
            &self.lane_a,
            LaneSet::reaches_two_thirds,
        )?;
        let lms_leaves = verify_lane(
            Lane::B,
            &live_b,
            h,
            &self.subject.message(Lane::B),
            &self.lane_b,
            LaneSet::reaches_two_thirds,
        )?;
        Ok(VerifiedCertificate {
            digest: self.digest(),
            lms_leaves,
            budl_epochs: lane_a_epochs(&live_a, h, &self.lane_a),
        })
    }

    fn check_sets(
        &self,
        lane_a: &LaneSet,
        committee: &LaneSet,
        policy_id: u32,
    ) -> Result<(), CertificateError> {
        if self.subject.policy_id != policy_id {
            return Err(CertificateError::PolicyMismatch);
        }
        if self.subject.lane_set_roots.lane_a != lane_a.root()
            || self.subject.lane_set_roots.lane_b != committee.root()
        {
            return Err(CertificateError::LaneSetMismatch);
        }
        Ok(())
    }

    /// Verify the certificate with the leak in force. After `leak.missed`
    /// checkpoints without a certificate, beyond the leak start, the weight
    /// of the leaking lane's live members that did not sign this
    /// certificate melts ([`super::leak::apply_leak`], [`super::leak::LeakView`])
    /// and two thirds is measured against what remains of the lane. The subject still names the unmelted sets: the
    /// leak lowers the bar, it does not change who the lanes are. At or
    /// below the leak start this is [`Self::verify_live`].
    ///
    /// # Errors
    ///
    /// As [`Self::verify_live`].
    pub fn verify_leaked(
        &self,
        lane_a: &LaneSet,
        committee: &LaneSet,
        policy_id: u32,
        leak: super::leak::LeakView,
        params: &super::params::LdfParams,
        dead: &BTreeSet<u16>,
    ) -> Result<VerifiedCertificate, CertificateError> {
        if leak.missed <= params.leak_start_checkpoints {
            return self.verify_live(lane_a, committee, policy_id, dead);
        }
        self.check_sets(lane_a, committee, policy_id)?;
        let leaked_a = |set: &LaneSet, signers: &BTreeSet<[u8; 32]>| {
            let melted = super::leak::apply_leak(set, signers, leak.missed_for(Lane::A), params);
            melted.reaches_two_thirds(melted.weight_of(signers.iter()))
        };
        let leaked_b = |set: &LaneSet, signers: &BTreeSet<[u8; 32]>| {
            let melted = super::leak::apply_leak(set, signers, leak.missed_for(Lane::B), params);
            melted.reaches_two_thirds(melted.weight_of(signers.iter()))
        };
        let h = self.subject.height;
        let live_a = lane_a.live_view(h, dead);
        let live_b = committee.live_view(h, dead);
        verify_lane_with(
            Lane::A,
            &live_a,
            h,
            &self.subject.message(Lane::A),
            &self.lane_a,
            &leaked_a,
        )?;
        let lms_leaves = verify_lane_with(
            Lane::B,
            &live_b,
            h,
            &self.subject.message(Lane::B),
            &self.lane_b,
            &leaked_b,
        )?;
        // The floor counts the melted set: a member melted to zero is not
        // live, so a leak that has run its course leaves a lone signer with
        // a lane of one, which is never counted.
        let floor = super::params::LdfParams::min_live_lane_members(self.subject.chain_id);
        for (lane, live, attestations) in [
            (Lane::A, &live_a, &self.lane_a),
            (Lane::B, &live_b, &self.lane_b),
        ] {
            let present: BTreeSet<[u8; 32]> = attestations.iter().map(|a| a.member).collect();
            check_floor(
                lane,
                &super::leak::apply_leak(live, &present, leak.missed_for(lane), params),
                floor,
            )?;
        }
        Ok(VerifiedCertificate {
            digest: self.digest(),
            lms_leaves,
            budl_epochs: lane_a_epochs(&live_a, h, &self.lane_a),
        })
    }

    /// The signers of both lanes who signed both `self` and `other` for one
    /// height with different subjects: double signers, slashable on their
    /// lane.
    #[must_use]
    pub fn double_signers(&self, other: &Self) -> Vec<(Lane, [u8; 32])> {
        if self.subject.height != other.subject.height || self.subject == other.subject {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (lane, mine, theirs) in [
            (Lane::A, &self.lane_a, &other.lane_a),
            (Lane::B, &self.lane_b, &other.lane_b),
        ] {
            let theirs: BTreeSet<[u8; 32]> = theirs.iter().map(|a| a.member).collect();
            for a in mine {
                if theirs.contains(&a.member) {
                    out.push((lane, a.member));
                }
            }
        }
        out
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::consensus::ldf::lanes::LaneMember;
    use crate::consensus::ldf::sig::LaneSigner;
    use budlum_budl::lms::LmsHeight;

    pub(crate) struct Lanes {
        pub a: LaneSet,
        pub b: LaneSet,
        pub sa: Vec<([u8; 32], LaneSigner)>,
        pub sb: Vec<([u8; 32], LaneSigner)>,
    }

    pub(crate) fn lanes(n: u8) -> Lanes {
        lanes_with_window(n, 5)
    }

    /// Lanes whose lane A keys sign one slot every `window` blocks. A test
    /// key has 8 slots, so a test that signs at height `8 * window` or later
    /// needs a wider window.
    pub(crate) fn lanes_with_window(n: u8, window: u64) -> Lanes {
        lanes_in_era(n, window, 0)
    }

    /// [`lanes_with_window`] with lane B keys of the era that starts at height
    /// `era_start`. A test key has 16 slots.
    pub(crate) fn lanes_in_era(n: u8, window: u64, era_start: u64) -> Lanes {
        let mut a = LaneSet::new(Lane::A);
        let mut b = LaneSet::new(Lane::B);
        let mut sa = Vec::new();
        let mut sb = Vec::new();
        for i in 1..=n {
            let s = LaneSigner::budl_test([i; 32], window).unwrap();
            a.insert(LaneMember {
                id: [i; 32],
                weight: 10,
                key: s.key(),
                export_key: Vec::new(),
                next: None,
                standby: None,
            })
            .unwrap();
            sa.push(([i; 32], s));
            let id = [0x80 | i; 32];
            let s = LaneSigner::lms_in_era(LmsHeight::H5, [0x40 | i; 32], [i; 16], era_start, None);
            b.insert(LaneMember {
                id,
                weight: 2,
                key: s.key(),
                export_key: Vec::new(),
                next: None,
                standby: None,
            })
            .unwrap();
            sb.push((id, s));
        }
        Lanes { a, b, sa, sb }
    }

    pub(crate) fn subject(l: &Lanes, height: u64, block: u8) -> CheckpointSubject {
        CheckpointSubject {
            chain_id: 1,
            height,
            block_hash: [block; 32],
            lock_hash: [block ^ 0xFF; 32],
            state_root: [3; 32],
            prev_certificate: [0; 32],
            lane_set_roots: LaneSetRoots {
                lane_a: l.a.root(),
                lane_b: l.b.root(),
            },
            policy_id: crate::consensus::global_block::FINALITY_POLICY_ID,
        }
    }

    pub(crate) fn certify(
        l: &mut Lanes,
        subject: CheckpointSubject,
        a_count: usize,
        b_count: usize,
    ) -> LdfCertificate {
        let h = subject.height;
        let ma = subject.message(Lane::A);
        let mb = subject.message(Lane::B);
        let lane_a =
            l.sa.iter_mut()
                .take(a_count)
                .map(|(id, s)| LaneAttestation {
                    member: *id,
                    signature: s.sign(h, &ma).unwrap(),
                })
                .collect();
        let lane_b =
            l.sb.iter_mut()
                .take(b_count)
                .map(|(id, s)| LaneAttestation {
                    member: *id,
                    signature: s.sign(h, &mb).unwrap(),
                })
                .collect();
        LdfCertificate {
            subject,
            lane_a,
            lane_b,
        }
    }

    const P: u32 = crate::consensus::global_block::FINALITY_POLICY_ID;

    #[test]
    fn two_thirds_of_both_lanes_certify() {
        let mut l = lanes(3);
        let s = subject(&l, 10, 1);
        let c = certify(&mut l, s, 2, 2);
        let v = c.verify(&l.a, &l.b, P).unwrap();
        assert_eq!(v.digest, c.digest());
        assert_eq!(v.lms_leaves.len(), 2);
    }

    #[test]
    fn one_lane_alone_never_certifies() {
        let mut l = lanes(3);
        let s = subject(&l, 10, 1);
        let only_a = certify(&mut l, s, 3, 1);
        assert!(matches!(
            only_a.verify(&l.a, &l.b, P),
            Err(CertificateError::NoQuorum { lane: Lane::B, .. })
        ));
        let s = subject(&l, 15, 1);
        let only_b = certify(&mut l, s, 1, 3);
        assert!(matches!(
            only_b.verify(&l.a, &l.b, P),
            Err(CertificateError::NoQuorum { lane: Lane::A, .. })
        ));
    }

    #[test]
    fn a_signature_moved_to_another_subject_or_lane_is_refused() {
        let mut l = lanes(3);
        let s = subject(&l, 10, 1);
        let c = certify(&mut l, s, 2, 2);
        let mut moved = c.clone();
        moved.subject.block_hash = [9; 32];
        assert!(matches!(
            moved.verify(&l.a, &l.b, P),
            Err(CertificateError::BadSignature { .. })
        ));
        let mut dup = c.clone();
        dup.lane_b.push(dup.lane_b[0].clone());
        assert!(matches!(
            dup.verify(&l.a, &l.b, P),
            Err(CertificateError::DuplicateSigner { .. })
        ));
        let mut other_sets = c.clone();
        other_sets.subject.lane_set_roots.lane_b = [0; 32];
        assert_eq!(
            other_sets.verify(&l.a, &l.b, P),
            Err(CertificateError::LaneSetMismatch)
        );
        assert_eq!(
            c.verify(&l.a, &l.b, P + 1),
            Err(CertificateError::PolicyMismatch)
        );
    }

    #[test]
    fn the_digest_binds_signers_not_signature_bytes() {
        let mut l = lanes(3);
        let s = subject(&l, 10, 1);
        let c = certify(&mut l, s, 2, 2);
        let mut resigned = c.clone();
        resigned.lane_a[0].signature[30] ^= 1;
        assert_eq!(resigned.digest(), c.digest());
        let mut fewer = c.clone();
        fewer.lane_a.pop();
        assert_ne!(fewer.digest(), c.digest());
    }

    #[test]
    fn after_the_leak_the_signers_that_stayed_certify_alone() {
        let p = crate::consensus::ldf::params::LdfParams::testnet();
        let mut l = lanes(3);
        let s = subject(&l, 10, 1);
        let c = certify(&mut l, s, 1, 1);
        assert!(matches!(
            c.verify(&l.a, &l.b, P),
            Err(CertificateError::NoQuorum { .. })
        ));
        assert!(c
            .verify_leaked(
                &l.a,
                &l.b,
                P,
                crate::consensus::ldf::leak::LeakView::both(p.leak_start_checkpoints),
                &p,
                &BTreeSet::new()
            )
            .is_err());
        let melted = p.leak_start_checkpoints + p.leak_span_checkpoints;
        let v = c
            .verify_leaked(
                &l.a,
                &l.b,
                P,
                crate::consensus::ldf::leak::LeakView::both(melted),
                &p,
                &BTreeSet::new(),
            )
            .unwrap();
        assert_eq!(v.digest, c.digest());
        // A forged signature still fails under the leak.
        let mut forged = c;
        forged.lane_b[0].signature[12] ^= 1;
        assert!(forged
            .verify_leaked(
                &l.a,
                &l.b,
                P,
                crate::consensus::ldf::leak::LeakView::both(melted),
                &p,
                &BTreeSet::new()
            )
            .is_err());
    }

    /// From the checkpoint BUDL-2 is disabled at, lane A signs with its
    /// members' LMS standby keys, with no transaction in between; the
    /// primaries' signatures no longer count, and a standby signature does
    /// not count while the primary lives.
    #[test]
    fn standby_takes_over_when_primary_disabled() {
        use crate::consensus::ldf::sig::BudlRow;
        let mut l = lanes(3);
        let mut standbys = Vec::new();
        for i in 1..=3u8 {
            let s = LaneSigner::lms(LmsHeight::H5, [0x20 | i; 32], [0x20 | i; 16]);
            l.a.members.get_mut(&[i; 32]).unwrap().standby = Some(s.key());
            standbys.push(([i; 32], s));
        }
        let s = subject(&l, 10, 1);
        let alive = BTreeSet::new();
        let dead: BTreeSet<u16> = [BudlRow::TestFast.scheme_id().0].into();

        let primary = certify(&mut l, s.clone(), 3, 3);
        assert!(primary.verify_live(&l.a, &l.b, P, &alive).is_ok());
        assert!(matches!(
            primary.verify_live(&l.a, &l.b, P, &dead),
            Err(CertificateError::BadSignature { lane: Lane::A, .. })
        ));

        let ma = s.message(Lane::A);
        let mut standby = primary;
        standby.lane_a = standbys
            .iter_mut()
            .map(|(id, signer)| LaneAttestation {
                member: *id,
                signature: signer.sign(10, &ma).unwrap(),
            })
            .collect();
        let v = standby.verify_live(&l.a, &l.b, P, &dead).unwrap();
        assert_eq!(v.digest, standby.digest());
        // Only the work lane's LMS leaves go to its leaf record.
        assert!(v.lms_leaves.iter().all(|(member, _)| member[0] & 0x80 != 0));
        assert!(matches!(
            standby.verify(&l.a, &l.b, P),
            Err(CertificateError::BadSignature { lane: Lane::A, .. })
        ));
        // With both families dead lane A has no live member and certifies
        // nothing.
        let lms = standbys[0].1.key().scheme_id().0;
        let both: BTreeSet<u16> = [BudlRow::TestFast.scheme_id().0, lms].into();
        assert!(standby.verify_live(&l.a, &l.b, P, &both).is_err());
    }

    #[test]
    fn double_signers_of_one_height_are_found() {
        let mut l = lanes(3);
        let s1 = subject(&l, 10, 1);
        let c1 = certify(&mut l, s1, 2, 2);
        let s2 = subject(&l, 10, 2);
        let c2 = LdfCertificate {
            subject: s2,
            lane_a: c1.lane_a.clone(),
            lane_b: c1.lane_b.clone(),
        };
        assert_eq!(c1.double_signers(&c2).len(), 4);
        assert!(c1.double_signers(&c1).is_empty());
    }

    fn testnet_subject(l: &Lanes, height: u64) -> CheckpointSubject {
        CheckpointSubject {
            chain_id: crate::core::chain_config::Network::Testnet
                .chain_id()
                .value(),
            ..subject(l, height, 1)
        }
    }

    #[test]
    fn certificate_needs_eight_live_members_per_lane() {
        let policy = crate::consensus::global_block::FINALITY_POLICY_ID;
        // Seven members per lane, every one of them signing: the lanes are
        // never counted on a public network.
        let mut seven = lanes(7);
        let s = testnet_subject(&seven, 5);
        let cert = certify(&mut seven, s, 7, 7);
        assert_eq!(
            cert.verify(&seven.a, &seven.b, policy),
            Err(CertificateError::TooFewLive {
                lane: Lane::A,
                live: 7,
                need: 8
            })
        );
        // The same certificate on a development chain, whose floor is one.
        let mut dev = lanes(7);
        let s = subject(&dev, 5, 1);
        assert!(certify(&mut dev, s, 7, 7)
            .verify(&dev.a, &dev.b, policy)
            .is_ok());
        // Eight members per lane with two thirds signed are counted.
        let mut eight = lanes(8);
        let s = testnet_subject(&eight, 5);
        let cert = certify(&mut eight, s, 6, 6);
        assert!(cert.verify(&eight.a, &eight.b, policy).is_ok());
        // A member whose era is over is not live: past the sixteen leaves of
        // the test keys every member drops out and the lane falls below the
        // floor before any signature is read.
        let late = certify(&mut lanes(8), testnet_subject(&eight, 5), 0, 0);
        let late = LdfCertificate {
            subject: CheckpointSubject {
                height: 8 * 5 + 5,
                ..late.subject
            },
            ..late
        };
        assert!(matches!(
            late.verify(&eight.a, &eight.b, policy),
            Err(CertificateError::TooFewLive {
                lane: Lane::A,
                live: 0,
                ..
            })
        ));
    }

    #[test]
    fn leaked_certificate_with_single_signer_is_rejected() {
        let policy = crate::consensus::global_block::FINALITY_POLICY_ID;
        let params = super::super::params::LdfParams::testnet();
        // Long past the melt: every member that did not sign weighs nothing.
        let missed = params.leak_start_checkpoints + 2 * params.leak_span_checkpoints;
        let mut l = lanes(8);
        let s = testnet_subject(&l, 5);
        let cert = certify(&mut l, s, 1, 1);
        assert_eq!(
            cert.verify_leaked(
                &l.a,
                &l.b,
                policy,
                crate::consensus::ldf::leak::LeakView::both(missed),
                &params,
                &BTreeSet::new()
            ),
            Err(CertificateError::TooFewLive {
                lane: Lane::A,
                live: 1,
                need: 8
            })
        );
        // The lone signer does reach two thirds of the melted lane: the
        // floor is what refuses it.
        let mut dev = lanes(8);
        let s = subject(&dev, 5, 1);
        assert!(certify(&mut dev, s, 1, 1)
            .verify_leaked(
                &dev.a,
                &dev.b,
                policy,
                crate::consensus::ldf::leak::LeakView::both(missed),
                &params,
                &BTreeSet::new()
            )
            .is_ok());
        // Eight signers of a melted lane are counted.
        let mut l = lanes(8);
        let s = testnet_subject(&l, 5);
        let cert = certify(&mut l, s, 8, 8);
        assert!(cert
            .verify_leaked(
                &l.a,
                &l.b,
                policy,
                crate::consensus::ldf::leak::LeakView::both(missed),
                &params,
                &BTreeSet::new()
            )
            .is_ok());
    }

    /// The T1 sizes of `docs/pq/MEASUREMENTS.md`: two thirds of lane A signing
    /// with `BUDL2_L5_W8` and 22 of the 32 committee seats with
    /// `LMS_SHA256_W8`; the certificate's signature bytes. And the T0 row:
    /// the identity signature, the seal and the lock.
    #[test]
    fn t1_size_matches_budget_table() {
        use crate::crypto::scheme::SchemeId;
        let len = |id: SchemeId| {
            id.info()
                .and_then(|info| info.signature_len)
                .expect("a signature length")
        };
        let (budl, lms) = (len(SchemeId::BUDL2_L5_W8), len(SchemeId::LMS_SHA256_W8));
        assert_eq!((budl, lms), (1_748, 1_772));
        assert_eq!(len(SchemeId::ED25519) + budl + lms, 3_584);
        // The fewest equal-weight signers that reach two thirds of `n`.
        let quorum = |n: u128| {
            (1..=n)
                .find(|k| crate::consensus::quorum_math::reaches_two_thirds(*k, n))
                .expect("a quorum")
        };
        let lane_b = quorum(32);
        assert_eq!(lane_b, 22);
        for (members, bytes) in [(8u128, 49_472usize), (50, 98_416), (100, 156_100)] {
            let signers = usize::try_from(quorum(members)).unwrap();
            assert_eq!(
                signers * budl + usize::try_from(lane_b).unwrap() * lms,
                bytes,
                "{members} lane A members"
            );
        }
    }
}
