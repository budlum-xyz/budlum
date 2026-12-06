//! LDF: dual finality over the two local lanes.
//!
//! Budlum never presents a state finalized by one consensus as final. A
//! checkpoint is final when both local lanes have certified it: lane A, the
//! stake lane (PoS validators), and lane B, the work lane
//! (`WORK_VALIDATOR`, [`crate::registry::RoleId`] 10). The certificate that
//! carries both lanes' signatures is the LDF certificate; the highest
//! checkpoint it covers is `final_height`.
//!
//! Every tier rests on the two independent assumptions principle: each
//! attestation needs two separate lanes and two separate hash families
//! (SHAKE-256 and SHA-256).
//!
//! | Tier | Cadence | Subject | First leg | Second leg |
//! |---|---|---|---|---|
//! | T0 | every block | the proposal | lane A proposer | lane B lock leader (LMS) — [`lock`] |
//! | T1 | every checkpoint | the checkpoint | 2/3 of lane A | 2/3 of the lane B committee — [`certificate`] |
//! | T2 | hourly | the deep lock | the same certificate, kept forever | plus the bridge rule — [`deep_lock`] |
//! | grade | per checkpoint | echo | — | another domain's own finality — [`echo`] |
//!
//! This module holds the LDF state the chain commits:
//!
//! * the lane A set, the work-lane committee of the epoch and its seats;
//! * the LDF certificates of the window, keyed by checkpoint height, and the
//!   last certificate digest (the next subject's `prev_certificate`);
//! * `final_height`, which never decreases;
//! * the lock records of the window and the ladder head;
//! * the latest deep lock and the committee that signed it (for the bridge
//!   rule);
//! * the echo attestations of the window;
//! * the sidecar commitment of the latest checkpoint;
//! * the count of checkpoints without a quorum (the leak, [`leak`]).
//!
//! Its root is the `ldf_v1` leaf of the Module Root Tree, and the global
//! header V12 carries `ldf_root`, `final_height`, `lane_set_roots`,
//! `deep_lock_digest`, `echo_root` and `sidecar_hash` from it
//! ([`LdfState::header_view`]). The work-lane membership, LMS counters and
//! work credit are the separate `work_lane_v1` leaf ([`lanes::WorkLaneState`]).

pub mod aggregate;
pub mod certificate;
pub mod deep_lock;
pub mod echo;
pub mod lanes;
pub mod leak;
pub mod lock;
pub mod params;
pub mod sig;
pub mod wire;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use self::certificate::{CertificateError, LdfCertificate};
use self::deep_lock::{DeepLock, DeepLockError, PreviousDeepLock};
use self::echo::EchoAttestation;
use self::lanes::{CommitteeSeat, LaneError, LaneSet, WorkLaneState};
use self::lock::BlockLock;
use self::sig::Lane;
use crate::core::hash::hash_fields_bytes;
use crate::core::module_tree::{empty_root, KeyedMerkle};
use crate::settlement::global_block::{
    LaneSetRoots, LdfHeaderView, ECHO_WINDOW_DOMAIN, LDF_WINDOW_DOMAIN, SIDECAR_DOMAIN,
};

/// How many LDF certificates, lock records and echo attestations the state
/// keeps. Older ones stay committed through the `prev_ldf_root` chain of
/// the headers.
pub const LDF_WINDOW: usize = 64;

fn empty_lane_a() -> LaneSet {
    LaneSet::new(Lane::A)
}

fn empty_lane_b() -> LaneSet {
    LaneSet::new(Lane::B)
}

/// The LDF state the chain commits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LdfState {
    /// LDF certificate digests of the window, by checkpoint height.
    pub certificates: BTreeMap<u64, [u8; 32]>,
    /// The digest of the last recorded certificate.
    pub last_certificate: [u8; 32],
    /// The highest checkpoint both lanes have certified.
    pub final_height: u64,
    /// The latest deep lock.
    pub deep_lock: Option<DeepLock>,
    /// The committee that signed the latest deep lock.
    pub deep_lock_committee: Option<LaneSet>,
    /// Echo attestation digests of the window, by `(checkpoint, echo domain)`.
    pub echoes: BTreeMap<(u64, u32), [u8; 32]>,
    /// Lane A members (stake lane) and their weights.
    #[serde(default = "empty_lane_a")]
    pub lane_a: LaneSet,
    /// The work-lane committee of the epoch, weighted by seats.
    #[serde(default = "empty_lane_b")]
    pub committee: LaneSet,
    /// The committee seats of the epoch.
    pub committee_seats: Vec<CommitteeSeat>,
    /// Lock hashes of the window, by height.
    pub locks: BTreeMap<u64, [u8; 32]>,
    /// The ladder head: `(index, value)` of the last locked block.
    pub ladder: (u64, [u8; 32]),
    /// The sidecar commitment of the latest checkpoint.
    pub sidecar: Option<[u8; 32]>,
    /// Checkpoints in a row without an LDF certificate.
    pub checkpoints_without_quorum: u64,
}

impl Default for LdfState {
    fn default() -> Self {
        Self {
            certificates: BTreeMap::new(),
            last_certificate: [0u8; 32],
            final_height: 0,
            deep_lock: None,
            deep_lock_committee: None,
            echoes: BTreeMap::new(),
            lane_a: empty_lane_a(),
            committee: empty_lane_b(),
            committee_seats: Vec::new(),
            locks: BTreeMap::new(),
            ladder: (0, [0u8; 32]),
            sidecar: None,
            checkpoints_without_quorum: 0,
        }
    }
}

/// Why the LDF state refused a write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LdfError {
    /// A certificate would lower `final_height`.
    FinalHeightRegressed { current: u64, got: u64 },
    /// A different certificate is already recorded for this checkpoint.
    Conflicting { height: u64 },
    /// The certificate does not chain to the last one.
    ChainBroken,
    /// The certificate did not verify.
    Certificate(CertificateError),
    /// The deep lock did not verify.
    DeepLock(DeepLockError),
    /// The deep lock's checkpoint is not LDF-final.
    DeepLockNotFinal(u64),
    /// A lane write was refused (LMS leaf reuse, unknown member).
    Lane(LaneError),
}

impl LdfState {
    /// Record the LDF certificate digest of `height` and raise
    /// `final_height`.
    ///
    /// # Errors
    ///
    /// [`LdfError::Conflicting`] when another certificate is recorded for the
    /// height (two certificates for one checkpoint are equivocation evidence,
    /// not a replacement), and [`LdfError::FinalHeightRegressed`] when the
    /// height is below `final_height`.
    pub fn record_certificate(&mut self, height: u64, digest: [u8; 32]) -> Result<(), LdfError> {
        if let Some(existing) = self.certificates.get(&height) {
            if *existing != digest {
                return Err(LdfError::Conflicting { height });
            }
            return Ok(());
        }
        if height < self.final_height {
            return Err(LdfError::FinalHeightRegressed {
                current: self.final_height,
                got: height,
            });
        }
        self.certificates.insert(height, digest);
        self.final_height = height;
        self.last_certificate = digest;
        self.checkpoints_without_quorum = 0;
        while self.certificates.len() > LDF_WINDOW {
            self.certificates.pop_first();
        }
        Ok(())
    }

    /// Verify `cert` against the lanes this state holds, accept its LMS
    /// leaves in `work_lane`, and record it.
    ///
    /// # Errors
    ///
    /// [`LdfError`] for a certificate that does not verify, does not chain
    /// to the last one, reuses an LMS leaf, conflicts or regresses.
    pub fn apply_certificate(
        &mut self,
        cert: &LdfCertificate,
        work_lane: &mut WorkLaneState,
        policy_id: u32,
    ) -> Result<[u8; 32], LdfError> {
        if cert.subject.prev_certificate != self.last_certificate
            && self.certificates.get(&cert.subject.height) != Some(&cert.digest())
        {
            return Err(LdfError::ChainBroken);
        }
        let verified = cert
            .verify(&self.lane_a, &self.committee, policy_id)
            .map_err(LdfError::Certificate)?;
        if self.certificates.get(&cert.subject.height) == Some(&verified.digest) {
            return Ok(verified.digest);
        }
        let mut lanes = work_lane.clone();
        for (member, leaf) in &verified.lms_leaves {
            lanes.accept_leaf(member, *leaf).map_err(LdfError::Lane)?;
        }
        self.record_certificate(cert.subject.height, verified.digest)?;
        *work_lane = lanes;
        Ok(verified.digest)
    }

    /// Note a checkpoint that passed without a certificate (feeds the leak).
    pub fn note_missed_checkpoint(&mut self) {
        self.checkpoints_without_quorum = self.checkpoints_without_quorum.saturating_add(1);
    }

    /// Verify and take the deep lock `lock`.
    ///
    /// # Errors
    ///
    /// [`LdfError::DeepLockNotFinal`] when its checkpoint has no recorded
    /// certificate, and [`LdfError::DeepLock`] when it does not verify
    /// (including the bridge rule against the previous deep lock).
    pub fn apply_deep_lock(
        &mut self,
        lock: &DeepLock,
        interval: u64,
        policy_id: u32,
    ) -> Result<[u8; 32], LdfError> {
        let h = lock.height();
        if self.certificates.get(&h) != Some(&lock.certificate.digest()) {
            return Err(LdfError::DeepLockNotFinal(h));
        }
        let previous = match (&self.deep_lock, &self.deep_lock_committee) {
            (Some(lock), Some(committee)) => Some(PreviousDeepLock { lock, committee }),
            _ => None,
        };
        lock.verify(interval, &self.lane_a, &self.committee, policy_id, previous)
            .map_err(LdfError::DeepLock)?;
        let digest = lock.digest();
        self.deep_lock = Some(lock.clone());
        self.deep_lock_committee = Some(self.committee.clone());
        Ok(digest)
    }

    /// Record a verified block lock and move the ladder head.
    pub fn record_lock(&mut self, lock: &BlockLock) {
        self.locks.insert(lock.height, lock.hash());
        self.ladder = (lock.ladder_index, lock.ladder_value);
        while self.locks.len() > LDF_WINDOW {
            self.locks.pop_first();
        }
    }

    /// The lock hash of the latest locked block (zero before the first).
    #[must_use]
    pub fn last_lock_hash(&self) -> [u8; 32] {
        self.locks
            .values()
            .next_back()
            .copied()
            .unwrap_or([0u8; 32])
    }

    /// Whether a fork that leaves this chain after `fork_point` would revert
    /// a final checkpoint. Such a fork is never chosen.
    #[must_use]
    pub const fn reverts_final(&self, fork_point: u64) -> bool {
        fork_point < self.final_height
    }

    /// Replace the lanes at an epoch boundary (the seat table version). The
    /// caller applies it only once the checkpoint carrying the next set
    /// commitments is LDF-final.
    pub fn rotate_lanes(&mut self, lane_a: LaneSet, committee: LaneSet, seats: Vec<CommitteeSeat>) {
        self.lane_a = lane_a;
        self.committee = committee;
        self.committee_seats = seats;
    }

    /// Record an echo attestation for `checkpoint` from `domain`.
    pub fn record_echo(&mut self, checkpoint: u64, domain: u32, digest: [u8; 32]) {
        self.echoes.insert((checkpoint, domain), digest);
        while self.echoes.len() > LDF_WINDOW {
            self.echoes.pop_first();
        }
    }

    /// Record an echo attestation that passed [`echo::check_echo`].
    pub fn record_echo_attestation(&mut self, att: &EchoAttestation) {
        self.record_echo(att.checkpoint, att.domain_id, att.digest());
    }

    /// The LDF window root: every certificate of the window by height.
    #[must_use]
    pub fn ldf_root(&self) -> [u8; 32] {
        let mut tree = KeyedMerkle::new(LDF_WINDOW_DOMAIN);
        for (height, digest) in &self.certificates {
            tree.insert(height.to_be_bytes().to_vec(), *digest);
        }
        tree.root()
    }

    /// The echo window root.
    #[must_use]
    pub fn echo_root(&self) -> [u8; 32] {
        let mut tree = KeyedMerkle::new(ECHO_WINDOW_DOMAIN);
        for ((checkpoint, domain), digest) in &self.echoes {
            let mut key = checkpoint.to_be_bytes().to_vec();
            key.extend_from_slice(&domain.to_be_bytes());
            tree.insert(key, *digest);
        }
        tree.root()
    }

    /// The set roots of lane A and of the work-lane committee.
    #[must_use]
    pub fn lane_set_roots(&self) -> LaneSetRoots {
        LaneSetRoots {
            lane_a: self.lane_a.root(),
            lane_b: self.committee.root(),
        }
    }

    /// The lock window root.
    #[must_use]
    pub fn lock_root(&self) -> [u8; 32] {
        let mut tree = KeyedMerkle::new(b"BDLM_LOCK_WINDOW_V1");
        for (height, hash) in &self.locks {
            tree.insert(height.to_be_bytes().to_vec(), *hash);
        }
        tree.root()
    }

    /// What the header carries from this state.
    #[must_use]
    pub fn header_view(&self) -> LdfHeaderView {
        LdfHeaderView {
            ldf_root: self.ldf_root(),
            final_height: self.final_height,
            lane_set_roots: self.lane_set_roots(),
            deep_lock_digest: self.deep_lock.as_ref().map_or([0u8; 32], DeepLock::digest),
            echo_root: self.echo_root(),
            sidecar_hash: self.sidecar.unwrap_or_else(|| empty_root(SIDECAR_DOMAIN)),
        }
    }

    /// The `ldf_v1` leaf of the Module Root Tree.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        let view = self.header_view();
        hash_fields_bytes(&[
            b"BDLM_LDF_STATE_V1",
            &view.ldf_root,
            &self.last_certificate,
            &view.final_height.to_le_bytes(),
            &view.lane_set_roots.lane_a,
            &view.lane_set_roots.lane_b,
            &view.deep_lock_digest,
            &view.echo_root,
            &view.sidecar_hash,
            &self.lock_root(),
            &self.ladder.0.to_le_bytes(),
            &self.ladder.1,
            &self.checkpoints_without_quorum.to_le_bytes(),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::ldf::certificate::tests::{certify, lanes, subject};
    use crate::consensus::ldf::lanes::WorkMember;
    use crate::settlement::global_block::FINALITY_POLICY_ID as P;

    #[test]
    fn final_height_only_rises_and_a_second_certificate_is_a_conflict() {
        let mut s = LdfState::default();
        s.record_certificate(10, [1; 32]).unwrap();
        s.record_certificate(20, [2; 32]).unwrap();
        assert_eq!(s.final_height, 20);
        assert_eq!(
            s.record_certificate(15, [3; 32]),
            Err(LdfError::FinalHeightRegressed {
                current: 20,
                got: 15
            })
        );
        assert_eq!(
            s.record_certificate(20, [9; 32]),
            Err(LdfError::Conflicting { height: 20 })
        );
        // The same certificate again is idempotent.
        s.record_certificate(20, [2; 32]).unwrap();
        assert_eq!(s.final_height, 20);
        assert!(s.reverts_final(19));
        assert!(!s.reverts_final(20));
    }

    #[test]
    fn every_component_moves_the_root() {
        let base = LdfState::default();
        let r = base.root();
        let mut a = base.clone();
        a.record_certificate(10, [1; 32]).unwrap();
        assert_ne!(a.root(), r);
        let mut b = base.clone();
        b.record_echo(10, 3, [2; 32]);
        assert_ne!(b.root(), r);
        let mut c = base.clone();
        c.note_missed_checkpoint();
        assert_ne!(c.root(), r);
        let mut e = base;
        e.sidecar = Some([5; 32]);
        assert_ne!(e.root(), r);
    }

    #[test]
    fn the_window_is_bounded() {
        let mut s = LdfState::default();
        for h in 0..(LDF_WINDOW as u64 + 10) {
            s.record_certificate(h * 10, [u8::try_from(h % 251).unwrap(); 32])
                .unwrap();
        }
        assert_eq!(s.certificates.len(), LDF_WINDOW);
    }

    fn state_with(l: &certificate::tests::Lanes) -> (LdfState, WorkLaneState) {
        let mut s = LdfState::default();
        s.rotate_lanes(l.a.clone(), l.b.clone(), Vec::new());
        let mut w = WorkLaneState::default();
        for m in l.b.members.values() {
            w.members.insert(
                m.id,
                WorkMember {
                    bond: 10_000,
                    key: m.key.clone(),
                    hcle_commitment: [0; 32],
                    last_leaf: None,
                    work_credit: 0,
                    joined_epoch: 0,
                },
            );
        }
        (s, w)
    }

    #[test]
    fn a_certificate_chain_and_a_deep_lock_apply() {
        let mut l = lanes(3);
        let (mut s, mut w) = state_with(&l);
        let c1 = {
            let s = subject(&l, 20, 1);
            certify(&mut l, s, 2, 2)
        };
        let d1 = s.apply_certificate(&c1, &mut w, P).unwrap();
        assert_eq!(s.final_height, 20);
        assert!(w.members.values().filter(|m| m.last_leaf.is_some()).count() == 2);
        // A certificate that does not chain to the last one is refused.
        let broken = {
            let s = subject(&l, 25, 2);
            certify(&mut l, s, 2, 2)
        };
        assert_eq!(
            s.apply_certificate(&broken, &mut w, P),
            Err(LdfError::ChainBroken)
        );
        let mut s2 = subject(&l, 30, 3);
        s2.prev_certificate = d1;
        let c2 = certify(&mut l, s2, 2, 2);
        s.apply_certificate(&c2, &mut w, P).unwrap();
        assert_eq!(s.final_height, 30);

        let first = DeepLock {
            certificate: c1.clone(),
            previous: None,
            bridge: Vec::new(),
        };
        // The deep lock's checkpoint must be one whose certificate the state
        // recorded.
        assert_eq!(s.apply_deep_lock(&first, 20, P).map(|_| ()), Ok(()));
        assert_eq!(s.header_view().deep_lock_digest, first.digest());
        let unrecorded = DeepLock {
            certificate: broken,
            previous: Some(first.digest()),
            bridge: Vec::new(),
        };
        assert!(matches!(
            s.apply_deep_lock(&unrecorded, 25, P),
            Err(LdfError::DeepLockNotFinal(25))
        ));
    }
}
