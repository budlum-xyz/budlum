//! LDF: dual finality over the two local lanes.
//!
//! Budlum never presents a state finalized by one consensus as final. A
//! checkpoint is final when both local lanes have certified it: lane A, the
//! stake lane (`PoS` validators), and lane B, the work lane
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
//! | T0 | every block | the proposal | lane A proposer | lane B lock leader (LMS) - [`lock`] |
//! | T1 | every checkpoint | the checkpoint | 2/3 of lane A | 2/3 of the lane B committee - [`certificate`] |
//! | T2 | hourly | the deep lock | the same certificate, kept forever | plus the bridge rule - [`deep_lock`] |
//! | grade | per checkpoint | echo | - | another domain's own finality - [`echo`] |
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
pub mod fallback;
pub mod heir;
pub mod heir_client;
pub mod lane_era;
pub mod lane_tx;
pub mod lanes;
pub mod leaf_mark;
pub mod leaf_rows;
pub mod leak;
pub mod lock;
pub mod params;
pub mod seal;
pub mod sig;
pub mod succession;
pub mod wire;
pub mod work_key;

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use self::certificate::{CertificateError, LdfCertificate};
use self::deep_lock::{DeepLock, DeepLockError, PreviousDeepLock};
use self::echo::EchoAttestation;
use self::lanes::{CommitteeSeat, LaneError, LaneSet, WorkLaneState};
use self::lock::BlockLock;
pub use self::seal::{check_block_seal, sealed_by_its_producer, seals_prove_double_sign};
use self::sig::Lane;
use crate::consensus::epoch_seed::EpochSeeds;
use crate::consensus::global_block::{
    LaneSetRoots, LdfHeaderView, ECHO_WINDOW_DOMAIN, LDF_WINDOW_DOMAIN, SIDECAR_DOMAIN,
};
use crate::core::hash::hash_fields_bytes;
use crate::core::module_tree::{empty_root, KeyedMerkle};

/// How many LDF certificates, lock records and echo attestations the state
/// keeps. Older ones stay committed through the `prev_ldf_root` chain of
/// the headers.
const LDF_WINDOW: usize = 64;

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
    /// Echo attestations of the window, by `(checkpoint, echo domain)`.
    #[serde(with = "crate::core::map_keys")]
    pub echoes: BTreeMap<(u64, u32), EchoAttestation>,
    /// The checkpoint block hash of every certificate of the window, by
    /// height: what an echo of that checkpoint must name.
    #[serde(default)]
    pub checkpoint_hashes: BTreeMap<u64, [u8; 32]>,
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
    /// The ladder head: `(index, value)` of the last locked block. The index
    /// counts locked blocks. It is no height: each provisional block leaves
    /// it one further behind ([`Self::last_locked_height`]).
    pub ladder: (u64, [u8; 32]),
    /// The sidecar commitment of the latest checkpoint.
    pub sidecar: Option<[u8; 32]>,
    /// Checkpoints in a row without an LDF certificate.
    pub checkpoints_without_quorum: u64,
    /// The lane sets the last checkpoint of an epoch committed, waiting for
    /// that checkpoint to be LDF-final before they take over.
    #[serde(default)]
    pub pending_sets: Option<PendingSets>,
    /// The deep lock checkpoint certified last and not yet taken, with the
    /// lane sets that certified it: its deep lock is verified against these
    /// even after the lanes rotate.
    #[serde(default)]
    pub pending_deep_lock: Option<PendingDeepLock>,
    /// The lane A leaf map the chain keeps: the highest chain epoch it
    /// accepted a BUDL-2 signature at from each member. A certificate that
    /// spends an epoch at or below it is refused, and a restarted validator
    /// resumes its signer above it.
    #[serde(default)]
    #[serde(with = "crate::core::map_keys")]
    pub lane_a_leaves: BTreeMap<[u8; 32], u64>,
    /// The era handovers: the next-era lane A key each member registered.
    /// The lane A set takes it at the first epoch boundary its era covers.
    #[serde(default)]
    #[serde(with = "crate::core::map_keys")]
    pub lane_a_next: BTreeMap<[u8; 32], sig::LaneKey>,
    /// The standby key of each lane A member: an LMS key the lane takes
    /// once BUDL-2 is disabled ([`lanes::LaneMember::live_key`]).
    #[serde(default)]
    #[serde(with = "crate::core::map_keys")]
    pub lane_a_standby: BTreeMap<[u8; 32], sig::LaneKey>,
    /// The standby keys registered with an era handover, taken with it.
    #[serde(default)]
    #[serde(with = "crate::core::map_keys")]
    pub lane_a_next_standby: BTreeMap<[u8; 32], sig::LaneKey>,
    /// The keys members of either lane signed with before, or announced and
    /// replaced, while their signatures can still be slashed
    /// ([`Self::keep_past_key`]).
    #[serde(default)]
    #[serde(with = "crate::core::map_keys")]
    pub past_keys: BTreeMap<[u8; 32], Vec<lanes::PastKey>>,
    /// The BLS vote keys validators replaced, for as long.
    #[serde(default)]
    #[serde(with = "crate::core::map_keys")]
    pub past_bls_keys: BTreeMap<[u8; 32], Vec<lanes::PastBlsKey>>,
    /// The lane key schemes disabled as of the last checkpoint: from that
    /// checkpoint on the lanes sign with their members' standby keys.
    #[serde(default)]
    pub dead_lane_schemes: BTreeSet<u16>,
    /// The HCLE reveal digests later epoch seeds read
    /// ([`crate::consensus::epoch_seed`]).
    #[serde(default)]
    pub reveal_digests: EpochSeeds,
    /// The HCLE seed of the current epoch: the randomness of the lock order
    /// and of the committee draw.
    #[serde(default)]
    pub epoch_seed: [u8; 32],
    /// The signer set each counted echo was checked with, by
    /// `(checkpoint, echo domain)`: what a later echo of the same checkpoint
    /// must stay apart from, whatever its family. Pruned with `echoes`.
    #[serde(default)]
    #[serde(with = "crate::core::map_keys")]
    pub echo_signers: BTreeMap<(u64, u32), Vec<EchoSigner>>,
    /// One-lane mode: the heir's ledger cursor, the open section, the lane
    /// states and every succession and return certificate.
    #[serde(default)]
    pub succession: succession::SuccessionState,
    /// The checkpoints a block can still carry a certificate for, by height,
    /// with what their subjects name from this state
    /// ([`Self::track_open_checkpoints`]).
    #[serde(default)]
    pub open_checkpoints: BTreeMap<u64, OpenCheckpoint>,
    /// The lane sets of before the last hand-over, while a checkpoint they
    /// sign is still open.
    #[serde(default)]
    pub retired_sets: Option<RetiredSets>,
}

/// This type is exposed for readers of the `open_checkpoints` field that carry it.
///
/// What the subject of a checkpoint names from the state at the end of the
/// checkpoint's block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenCheckpoint {
    /// The last certificate the chain held.
    pub prev_certificate: [u8; 32],
    /// The roots of the lane sets in force.
    pub lane_set_roots: LaneSetRoots,
}

/// This type is exposed for readers of the `retired_sets` field that carry it.
///
/// The lane sets a hand-over replaced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetiredSets {
    /// Lane A.
    pub lane_a: LaneSet,
    /// The work-lane committee.
    pub committee: LaneSet,
}

impl RetiredSets {
    fn roots(&self) -> LaneSetRoots {
        LaneSetRoots {
            lane_a: self.lane_a.root(),
            lane_b: self.committee.root(),
        }
    }
}

/// How many past keys of one member the chain holds for evidence before it
/// refuses a further change of its keys.
const MAX_PAST_KEYS: usize = 8;

/// One signer of a counted echo: its member id and the weight it carried.
type EchoSigner = ([u8; 32], u128);

/// This type is exposed for readers of the `pending_deep_lock` field(s) that carry it.
///
/// A certified deep lock checkpoint waiting for its deep lock record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingDeepLock {
    /// The checkpoint height.
    pub height: u64,
    /// The digest of its LDF certificate.
    pub certificate: [u8; 32],
    /// The digest of the certified subject: what the bridge signs.
    pub subject: [u8; 32],
    /// Lane A as it certified the checkpoint.
    pub lane_a: LaneSet,
    /// The work-lane committee as it certified the checkpoint.
    pub committee: LaneSet,
}

impl PendingDeepLock {
    /// The digest the state root folds in.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        hash_fields_bytes(&[
            b"BDLM_PENDING_DEEP_LOCK_V1",
            &self.height.to_le_bytes(),
            &self.certificate,
            &self.subject,
            &self.lane_a.root(),
            &self.committee.root(),
        ])
    }
}

/// The lane sets that take over at an epoch boundary once the checkpoint
/// that committed them is LDF-final.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSets {
    /// The checkpoint whose header committed them.
    pub checkpoint: u64,
    /// The next lane A set.
    pub lane_a: LaneSet,
    /// The next work-lane committee.
    pub committee: LaneSet,
    /// The next committee seats.
    pub seats: Vec<CommitteeSeat>,
}

impl PendingSets {
    /// `(next_validator_set_hash, next_lane_set_root)` of these sets.
    #[must_use]
    pub fn commitments(&self) -> ([u8; 32], [u8; 32]) {
        set_commitments(&self.lane_a, &self.committee, &self.seats)
    }
}

/// The set commitments of `lane_a`, `committee` and `seats`: the lane A
/// root, and one root over both lane roots and the seat table.
#[must_use]
fn set_commitments(
    lane_a: &LaneSet,
    committee: &LaneSet,
    seats: &[CommitteeSeat],
) -> ([u8; 32], [u8; 32]) {
    let lane_a_root = lane_a.root();
    let lane_set_root = hash_fields_bytes(&[
        b"BDLM_NEXT_LANE_SET_V1",
        &lane_a_root,
        &committee.root(),
        &seats_root(seats),
    ]);
    (lane_a_root, lane_set_root)
}

/// The root of a committee seat table.
#[must_use]
pub fn seats_root(seats: &[CommitteeSeat]) -> [u8; 32] {
    let mut tree = KeyedMerkle::new(b"BDLM_COMMITTEE_SEATS_V1");
    for seat in seats {
        tree.insert(seat.seat.to_be_bytes().to_vec(), seat.member);
    }
    tree.root()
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
            echo_signers: BTreeMap::new(),
            checkpoint_hashes: BTreeMap::new(),
            lane_a: empty_lane_a(),
            committee: empty_lane_b(),
            committee_seats: Vec::new(),
            locks: BTreeMap::new(),
            ladder: (0, [0u8; 32]),
            sidecar: None,
            checkpoints_without_quorum: 0,
            pending_sets: None,
            pending_deep_lock: None,
            lane_a_leaves: BTreeMap::new(),
            lane_a_next: BTreeMap::new(),
            lane_a_standby: BTreeMap::new(),
            lane_a_next_standby: BTreeMap::new(),
            past_keys: BTreeMap::new(),
            past_bls_keys: BTreeMap::new(),
            dead_lane_schemes: BTreeSet::new(),
            reveal_digests: EpochSeeds::default(),
            epoch_seed: [0u8; 32],
            succession: succession::SuccessionState::default(),
            open_checkpoints: BTreeMap::new(),
            retired_sets: None,
        }
    }
}

/// This type is exposed for the tests in `src/tests/ldf_scenarios.rs`.
///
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

/// The certificate part of a block, as the certificate rule reads it.
#[derive(Debug, Clone, Copy)]
pub struct BlockCertificateView<'a> {
    /// The chain id.
    pub chain_id: u64,
    /// The block height.
    pub height: u64,
    /// The header's `ldf_certificate_digest`.
    pub digest: Option<[u8; 32]>,
    /// The certificate in the body.
    pub certificate: Option<&'a LdfCertificate>,
}

/// This type is exposed for callers of `LdfState::apply_block_certificate`, which returns it.
///
/// Why the certificate a block carries was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockCertificateError {
    /// The header digest and the body certificate do not match (or only one
    /// of them is present).
    DigestMismatch,
    /// The certificate is for another chain.
    WrongChain,
    /// The certificate's height is not a checkpoint height.
    NotACheckpoint(u64),
    /// The block is not within the certificate window of the checkpoint:
    /// after the checkpoint and at most
    /// [`params::LdfParams::certificate_window`] blocks later.
    OutsideWindow { checkpoint: u64, height: u64 },
    /// The certificate names a block the chain does not hold at its height.
    UnknownCheckpoint(u64),
    /// The LDF state refused the certificate.
    Ldf(LdfError),
}

impl std::fmt::Display for BlockCertificateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DigestMismatch => {
                write!(
                    f,
                    "the header's LDF certificate digest does not match the body"
                )
            }
            Self::WrongChain => write!(f, "the LDF certificate is for another chain"),
            Self::NotACheckpoint(h) => write!(f, "LDF certificate height {h} is not a checkpoint"),
            Self::OutsideWindow { checkpoint, height } => write!(
                f,
                "block {height} is outside the certificate window of checkpoint {checkpoint}"
            ),
            Self::UnknownCheckpoint(h) => write!(
                f,
                "the LDF certificate names another block than the chain holds at {h}"
            ),
            Self::Ldf(e) => write!(f, "LDF certificate refused: {e:?}"),
        }
    }
}

/// This type is exposed for callers of `header_lock_fields`, which name it in their signatures.
///
/// The lock fields a producer writes into the next header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderLockFields {
    /// The hash of the latest lock (the carried one, if any).
    pub parent_lock_hash: [u8; 32],
    /// The ladder `(index, value)` after the block.
    pub ladder: (u64, [u8; 32]),
    /// The lane flags.
    pub lane_flags: lock::LaneFlags,
    /// The next validator set hash (last checkpoint of an epoch).
    pub next_validator_set_hash: Option<[u8; 32]>,
    /// The next lane set root (last checkpoint of an epoch).
    pub next_lane_set_root: Option<[u8; 32]>,
}

impl LdfState {
    /// This function is exposed for the tests in `src/settlement/hub_echo.rs`, `src/tests/block_clock.rs` and 2 more.
    ///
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

    /// Verify `cert` against the lanes that sign its checkpoint, accept its
    /// LMS leaves in `work_lane`, and record it.
    ///
    /// # Errors
    ///
    /// [`LdfError`] for a certificate that does not verify, names another
    /// certificate before it than the chain held at its checkpoint, reuses an
    /// LMS leaf, conflicts or regresses.
    pub(crate) fn apply_certificate(
        &mut self,
        cert: &LdfCertificate,
        work_lane: &mut WorkLaneState,
        policy_id: u32,
    ) -> Result<[u8; 32], LdfError> {
        if cert.subject.prev_certificate != self.prev_certificate_at(cert.subject.height)
            && self.certificates.get(&cert.subject.height) != Some(&cert.digest())
        {
            return Err(LdfError::ChainBroken);
        }
        let verified = self
            .verify_certificate(cert, policy_id)
            .map_err(LdfError::Certificate)?;
        if self.certificates.get(&cert.subject.height) == Some(&verified.digest) {
            return Ok(verified.digest);
        }
        if let Some((_, _, refused)) = self
            .refused_signers(&verified, work_lane)
            .into_iter()
            .next()
        {
            return Err(LdfError::Lane(refused));
        }
        let mut lanes = work_lane.clone();
        for (member, leaf) in &verified.lms_leaves {
            lanes.accept_leaf(member, *leaf).map_err(LdfError::Lane)?;
        }
        self.record_certificate(cert.subject.height, verified.digest)?;
        self.succession.on_full_certificate(
            cert.subject.height,
            verified.digest,
            params::LdfParams::for_chain(cert.subject.chain_id).checkpoint_blocks,
        );
        self.lane_a_leaves
            .extend(verified.budl_epochs.iter().copied());
        // One-lane mode takes no deep lock: the canonical anchors, kept with
        // their ledger positions, stand in its place until the return.
        if params::LdfParams::for_chain(cert.subject.chain_id).is_deep_lock(cert.subject.height)
            && !self.succession.one_lane_mode()
        {
            let (lane_a, committee) = self.sets_at(cert.subject.height);
            self.pending_deep_lock = Some(PendingDeepLock {
                height: cert.subject.height,
                certificate: verified.digest,
                subject: cert.subject.digest(),
                lane_a: lane_a.clone(),
                committee: committee.clone(),
            });
        }
        self.checkpoint_hashes
            .insert(cert.subject.height, cert.subject.block_hash);
        while self.checkpoint_hashes.len() > LDF_WINDOW {
            self.checkpoint_hashes.pop_first();
        }
        *work_lane = lanes;
        Ok(verified.digest)
    }

    /// The signers of a verified certificate whose one-time key the chain does
    /// not take: a lane B member whose membership ended or whose leaf is
    /// spent, a lane A member whose chain epoch is spent.
    fn refused_signers(
        &self,
        verified: &certificate::VerifiedCertificate,
        work_lane: &WorkLaneState,
    ) -> Vec<(Lane, [u8; 32], LaneError)> {
        let leaves = verified.lms_leaves.iter().filter_map(|(member, leaf)| {
            work_lane
                .check_leaf(member, *leaf)
                .err()
                .map(|refused| (Lane::B, *member, refused))
        });
        let epochs = verified.budl_epochs.iter().filter_map(|(member, epoch)| {
            let last = *self.lane_a_leaves.get(member)?;
            (*epoch <= last).then_some((
                Lane::A,
                *member,
                LaneError::EpochSpent {
                    member: *member,
                    last,
                    got: *epoch,
                },
            ))
        });
        leaves.chain(epochs).collect()
    }

    /// The part of `cert` that a block on this state can carry: all of it, or
    /// what is left without the signatures this state refuses. `None` when
    /// that reaches no quorum.
    ///
    /// A certificate is collected on the state of its checkpoint and carried
    /// by a later block. A member that is slashed or withdraws in between, or
    /// that spends a higher leaf far above the one it attested with, makes
    /// `Self::apply_certificate` refuse the whole certificate and with it
    /// the block. A producer that kept such a certificate built one invalid
    /// block after another for as long as its window was open.
    #[must_use]
    pub fn carriable_certificate(
        &self,
        cert: &LdfCertificate,
        work_lane: &WorkLaneState,
        policy_id: u32,
    ) -> Option<LdfCertificate> {
        // A signer that is not live at the checkpoint (its key's scheme was
        // disabled or its era ran out since it signed) is dropped first.
        let (live_a, live_b) = self.live_sets(cert.subject.height);
        let mut live = cert.clone();
        live.lane_a.retain(|att| live_a.get(&att.member).is_some());
        live.lane_b.retain(|att| live_b.get(&att.member).is_some());
        let cert = &live;
        let verified = self.verify_certificate(cert, policy_id).ok()?;
        let refused = self.refused_signers(&verified, work_lane);
        if refused.is_empty() {
            return Some(cert.clone());
        }
        let keeps = |lane: Lane, member: &[u8; 32]| {
            !refused
                .iter()
                .any(|(from, signer, _)| *from == lane && signer == member)
        };
        let mut kept = cert.clone();
        kept.lane_a.retain(|att| keeps(Lane::A, &att.member));
        kept.lane_b.retain(|att| keeps(Lane::B, &att.member));
        self.verify_certificate(&kept, policy_id).ok()?;
        Some(kept)
    }

    /// Verify `cert` against the lanes that sign its checkpoint
    /// ([`Self::sets_at`]) with the leak this state is in: after [`params::LdfParams::leak_start_checkpoints`] checkpoints
    /// without a certificate, the weight of the members that did not sign
    /// it melts and two thirds is measured against the rest.
    ///
    /// # Errors
    ///
    /// The [`CertificateError`] of the lane that does not verify.
    pub fn verify_certificate(
        &self,
        cert: &LdfCertificate,
        policy_id: u32,
    ) -> Result<certificate::VerifiedCertificate, CertificateError> {
        let (lane_a, committee) = self.sets_at(cert.subject.height);
        cert.verify_leaked(
            lane_a,
            committee,
            policy_id,
            self.leak_view(cert.subject.chain_id),
            &params::LdfParams::for_chain(cert.subject.chain_id),
            &self.dead_lane_schemes,
        )
    }

    /// The leak in force on `chain_id`: the plain count on both lanes where
    /// the chain runs an unwitnessed leak (a development chain alone may);
    /// otherwise the witnessed count of the heir's canonical anchors, on the
    /// lane that is not the section's anchor lane, and nothing without an
    /// anchor (guardrail 12, INV-K3). A dead lane is melted through.
    #[must_use]
    pub fn leak_view(&self, chain_id: u64) -> leak::LeakView {
        let params = params::LdfParams::for_chain(chain_id);
        if crate::core::constitution::guard::check_leak_witnessed(
            params::is_dev_chain(chain_id),
            !params.leak_requires_witness,
        )
        .is_ok()
        {
            return leak::LeakView::both(self.checkpoints_without_quorum);
        }
        self.succession.leak_view(&params)
    }

    /// Note a checkpoint that passed without a certificate (feeds the leak).
    pub(crate) fn note_missed_checkpoint(&mut self) {
        self.checkpoints_without_quorum = self.checkpoints_without_quorum.saturating_add(1);
    }

    /// Apply the certificate rule of one block.
    ///
    /// A block carries at most one LDF certificate, in its body, and the
    /// header commits its digest. The certificate must be for a checkpoint
    /// block this chain holds, above the last certified one, and name the
    /// certificate the chain held at that block
    /// ([`Self::prev_certificate_at`]). The block must come after that
    /// checkpoint and at most
    /// [`params::LdfParams::certificate_window`] blocks later: on a public
    /// network a checkpoint's certificate digest is in a header within two
    /// checkpoints or never. At every checkpoint block the window of the
    /// checkpoint that many blocks back closes; if that checkpoint is still
    /// not final, it counts as missed (the leak counts from there).
    ///
    /// `checkpoint_hash(h)` is the hash of the block at height `h` of the
    /// chain the block extends. Returns the digest of the recorded
    /// certificate, if the block carries one.
    ///
    /// # Errors
    ///
    /// [`BlockCertificateError`].
    pub fn apply_block_certificate(
        &mut self,
        work_lane: &mut WorkLaneState,
        view: &BlockCertificateView<'_>,
        checkpoint_hash: impl Fn(u64) -> Option<[u8; 32]>,
    ) -> Result<Option<[u8; 32]>, BlockCertificateError> {
        let p = params::LdfParams::for_chain(view.chain_id);
        let window = p.certificate_window();
        self.settle_successions(view.height, &checkpoint_hash);
        let recorded = match (view.certificate, view.digest) {
            (None, None) => None,
            (Some(cert), Some(digest)) => {
                if cert.digest() != digest {
                    return Err(BlockCertificateError::DigestMismatch);
                }
                let checkpoint = cert.subject.height;
                if cert.subject.chain_id != view.chain_id {
                    return Err(BlockCertificateError::WrongChain);
                }
                if checkpoint == 0 || !p.is_checkpoint(checkpoint) {
                    return Err(BlockCertificateError::NotACheckpoint(checkpoint));
                }
                if checkpoint >= view.height || view.height > checkpoint.saturating_add(window) {
                    return Err(BlockCertificateError::OutsideWindow {
                        checkpoint,
                        height: view.height,
                    });
                }
                if checkpoint_hash(checkpoint) != Some(cert.subject.block_hash) {
                    return Err(BlockCertificateError::UnknownCheckpoint(checkpoint));
                }
                Some(
                    self.apply_certificate(cert, work_lane, p.finality_policy_id)
                        .map_err(BlockCertificateError::Ldf)?,
                )
            }
            _ => return Err(BlockCertificateError::DigestMismatch),
        };
        if view.height > 0 && p.is_checkpoint(view.height) {
            if let Some(closing) = view.height.checked_sub(window) {
                let can_certify = !self.lane_a.is_empty() && !self.committee.is_empty();
                if closing > 0 && closing > self.final_height && can_certify {
                    self.note_missed_checkpoint();
                    self.open_section_if_witnessed(view.chain_id);
                }
            }
        }
        Ok(recorded)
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
        use crate::consensus::universal_finality::{GateContext, GatedAction};
        let h = lock.height();
        let digest = lock.certificate.digest();
        // The checkpoint is certified (its digest is recorded) and was the
        // last deep lock checkpoint certified: its sets are kept for this.
        let pending = self
            .pending_deep_lock
            .as_ref()
            .filter(|p| p.height == h && p.certificate == digest);
        let certified = self.certificates.get(&h) == Some(&digest) || pending.is_some();
        if GatedAction::DeepLock
            .admits(&GateContext::ldf_only(certified && h <= self.final_height))
            .is_err()
        {
            return Err(LdfError::DeepLockNotFinal(h));
        }
        let (lane_a, committee) = match pending {
            Some(p) => (p.lane_a.clone(), p.committee.clone()),
            None => (self.lane_a.clone(), self.committee.clone()),
        };
        let previous = match (&self.deep_lock, &self.deep_lock_committee) {
            (Some(lock), Some(committee)) => Some(PreviousDeepLock { lock, committee }),
            _ => None,
        };
        lock.verify_live(
            interval,
            &lane_a,
            &committee,
            policy_id,
            previous,
            &self.dead_lane_schemes,
        )
        .map_err(LdfError::DeepLock)?;
        let digest = lock.digest();
        self.deep_lock = Some(lock.clone());
        self.deep_lock_committee = Some(committee);
        if self
            .pending_deep_lock
            .as_ref()
            .is_some_and(|p| p.height <= h)
        {
            self.pending_deep_lock = None;
        }
        Ok(digest)
    }

    /// The bridge message of the pending deep lock, and the committee whose
    /// members sign it (the previous deep lock's), each at a slot
    /// [`DeepLock::verify_bridge_signature`] takes. `None` when no deep lock
    /// waits, or when it is the first one (it carries no bridge).
    #[must_use]
    pub fn deep_lock_bridge(&self) -> Option<(u64, Vec<u8>, &LaneSet)> {
        let pending = self.pending_deep_lock.as_ref()?;
        let previous = self.deep_lock.as_ref()?;
        let committee = self.deep_lock_committee.as_ref()?;
        Some((
            pending.height,
            DeepLock::bridge_message(&previous.digest(), &pending.subject),
            committee,
        ))
    }

    /// Record a verified block lock and move the ladder head.
    fn record_lock(&mut self, lock: &BlockLock) {
        self.locks.insert(lock.height, lock.record_hash());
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

    /// The lane sets that sign the checkpoint at `height`: those in force at
    /// the end of its block. A checkpoint opened before a hand-over and
    /// certified after it stays with the sets the hand-over replaced; every
    /// other height belongs to the current ones.
    #[must_use]
    pub fn sets_at(&self, height: u64) -> (&LaneSet, &LaneSet) {
        if let (Some(retired), Some(open)) =
            (&self.retired_sets, self.open_checkpoints.get(&height))
        {
            if retired.roots() == open.lane_set_roots {
                return (&retired.lane_a, &retired.committee);
            }
        }
        (&self.lane_a, &self.committee)
    }

    /// The `prev_certificate` the subject of the checkpoint at `height` names:
    /// the last certificate the chain held at the end of that block.
    ///
    /// Not the last one it holds now. The lanes sign a checkpoint four blocks
    /// after it, and a testnet checkpoint comes every five blocks: a
    /// certificate that a block carried one block later than the next
    /// checkpoint would leave that next one, signed over the certificate
    /// before, without a place on the chain for good.
    ///
    /// While the heir's anchors carry the chain on, their tip is the only
    /// predecessor.
    #[must_use]
    pub fn prev_certificate_at(&self, height: u64) -> [u8; 32] {
        let now = self.chain_prev();
        if now != self.last_certificate {
            return now;
        }
        self.open_checkpoints
            .get(&height)
            .map_or(now, |open| open.prev_certificate)
    }

    /// Close the checkpoints no later block can carry a certificate for, and
    /// open the one at `height` when the block there is a checkpoint. Runs at
    /// the end of every block, after everything that changes the certificate
    /// chain or the lanes: the subject of a checkpoint names them as they are
    /// then.
    pub fn track_open_checkpoints(&mut self, height: u64, chain_id: u64) {
        let params = params::LdfParams::for_chain(chain_id);
        let window = params.certificate_window();
        let certified = self.final_height;
        self.open_checkpoints
            .retain(|at, _| *at > certified && at.saturating_add(window) > height);
        if height > 0
            && params.is_checkpoint(height)
            && !self.lane_a.is_empty()
            && !self.committee.is_empty()
        {
            let open = OpenCheckpoint {
                prev_certificate: self.chain_prev(),
                lane_set_roots: self.lane_set_roots(),
            };
            self.open_checkpoints.insert(height, open);
        }
        if let Some(retired) = &self.retired_sets {
            let roots = retired.roots();
            if self
                .open_checkpoints
                .values()
                .all(|open| open.lane_set_roots != roots)
            {
                self.retired_sets = None;
            }
        }
    }

    /// Replace the lanes at an epoch boundary (the seat table version). The
    /// caller applies it only once the checkpoint carrying the next set
    /// commitments is LDF-final.
    pub fn rotate_lanes(&mut self, lane_a: LaneSet, committee: LaneSet, seats: Vec<CommitteeSeat>) {
        self.lane_a = lane_a;
        self.committee = committee;
        self.committee_seats = seats;
    }

    /// Record an echo attestation that passed [`echo::check_echo`], with the
    /// signer set it was checked with. One domain counts once per
    /// checkpoint: a later echo of the same checkpoint by the same domain
    /// replaces the earlier one.
    pub fn record_echo_attestation(
        &mut self,
        att: &EchoAttestation,
        signers: &BTreeMap<[u8; 32], u128>,
    ) {
        let key = (att.checkpoint, att.domain_id);
        self.echoes.insert(key, att.clone());
        self.echo_signers
            .insert(key, signers.iter().map(|(id, w)| (*id, *w)).collect());
        while self.echoes.len() > LDF_WINDOW {
            self.echoes.pop_first();
        }
        let echoes = &self.echoes;
        self.echo_signers.retain(|key, _| echoes.contains_key(key));
    }

    /// The echo domains already counted for `checkpoint`, of every family,
    /// with the signer sets they were checked with: what
    /// [`echo::EchoContext::counted`] holds for the next echo of that
    /// checkpoint.
    #[must_use]
    pub fn counted_echo_domains(&self, checkpoint: u64) -> Vec<echo::EchoDomain> {
        self.echoes
            .range((checkpoint, 0)..=(checkpoint, u32::MAX))
            .map(|(key, att)| echo::EchoDomain {
                domain_id: att.domain_id,
                family: att.family,
                adapter: String::new(),
                signers: self
                    .echo_signers
                    .get(key)
                    .map(|set| set.iter().copied().collect())
                    .unwrap_or_default(),
                shares_hub_engine: false,
            })
            .collect()
    }

    /// Drop every echo of `domain` from the window: the domain was frozen,
    /// and its echoes leave every grade.
    pub fn drop_domain_echoes(&mut self, domain: u32) {
        self.echoes.retain(|(_, d), _| *d != domain);
        self.echo_signers.retain(|(_, d), _| *d != domain);
    }

    /// The co-finality record of `checkpoint`: the LDF leg and one leg per
    /// echo of the window from a domain that is not `frozen`. `None` while
    /// the checkpoint has no recorded certificate.
    ///
    /// The signer sets of the echoes counted here were checked against each
    /// other when the later one was recorded ([`echo::check_echo`]). An echo
    /// that names no signer (a work domain) cannot be shown apart from
    /// another of its family, so of those one counts per family.
    #[must_use]
    pub fn co_finality(
        &self,
        checkpoint: u64,
        frozen: impl Fn(u32) -> bool,
    ) -> Option<crate::consensus::universal_finality::CoFinality> {
        use crate::consensus::universal_finality::{CoFinality, CoFinalityLeg, FinalityGuarantee};
        self.certificates.get(&checkpoint)?;
        let mut record = CoFinality::ldf(FinalityGuarantee::settlement_hub());
        let mut unsigned = std::collections::BTreeSet::new();
        for (key, att) in self.echoes.range((checkpoint, 0)..=(checkpoint, u32::MAX)) {
            let (_, domain) = key;
            let signed = self
                .echo_signers
                .get(key)
                .is_some_and(|set| !set.is_empty());
            if frozen(*domain) || (!signed && !unsigned.insert(att.family)) {
                continue;
            }
            record.add_echo(CoFinalityLeg {
                domain: *domain,
                family: att.family,
                guarantee: att.guarantee,
            });
        }
        Some(record)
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
        for ((checkpoint, domain), att) in &self.echoes {
            let mut key = checkpoint.to_be_bytes().to_vec();
            key.extend_from_slice(&domain.to_be_bytes());
            tree.insert(key, att.digest());
        }
        tree.root()
    }

    /// The root of the window's checkpoint hashes.
    #[must_use]
    fn checkpoint_hashes_root(&self) -> [u8; 32] {
        let mut tree = KeyedMerkle::new(b"BDLM_LDF_CHECKPOINT_HASHES_V1");
        for (height, hash) in &self.checkpoint_hashes {
            tree.insert(height.to_be_bytes().to_vec(), *hash);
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

    /// The sets the last checkpoint of the epoch at `checkpoint` commits:
    /// lane A from `derived_lane_a` and the committee drawn for the next
    /// epoch from the work-lane members that joined before the draw's seed
    /// could be known ([`WorkLaneState::seatable_set_at`]) and whose keys last
    /// through that epoch. A lane whose new set would be empty keeps its
    /// current set, and one whose new set would fall below the live members a
    /// certificate needs keeps as many of its present members as fill it
    /// ([`lanes::hold_floor`]; those in `slashed` last). `None` when both lanes
    /// stay empty.
    #[must_use]
    pub fn prospective_sets(
        &self,
        derived_lane_a: LaneSet,
        slashed: &BTreeSet<[u8; 32]>,
        work_lane: &WorkLaneState,
        chain_id: u64,
        checkpoint: u64,
    ) -> Option<PendingSets> {
        let params = params::LdfParams::for_chain(chain_id);
        let floor = params::LdfParams::min_live_lane_members(chain_id);
        let epoch_blocks = params.epoch_blocks().max(1);
        let next_epoch = checkpoint / epoch_blocks + 1;
        // The next epoch's last checkpoint: a key that ends before it leaves
        // its lane short inside the epoch, when no set can change.
        let live_at = (
            checkpoint.saturating_add(epoch_blocks),
            &self.dead_lane_schemes,
        );
        let lane_a = if derived_lane_a.is_empty() {
            self.lane_a.clone()
        } else {
            let none = LaneSet::new(sig::Lane::B);
            lanes::hold_floor(derived_lane_a, &self.lane_a, &none, slashed, live_at, floor)
        };
        let mut lane_b = work_lane.seatable_set_at(
            next_epoch,
            checkpoint.saturating_add(params.checkpoint_blocks),
        );
        if lane_b
            .members
            .values()
            .any(|m| m.live_key(live_at.0, live_at.1).is_some())
        {
            lane_b
                .members
                .retain(|_, m| m.live_key(live_at.0, live_at.1).is_some());
        }
        if !lane_b.is_empty() {
            // A member that moved over while lane A cannot spare it stays there.
            lane_b = lanes::without_shared_members(lane_b, &lane_a);
            let ended = self
                .committee
                .members
                .keys()
                .filter(|id| work_lane.key_of(id).is_none())
                .copied()
                .collect();
            lane_b = lanes::hold_floor(lane_b, &self.committee, &lane_a, &ended, live_at, floor);
        }
        let seats = if lane_b.is_empty() {
            Vec::new()
        } else {
            lanes::select_committee(&lane_b, &self.epoch_seed, next_epoch, &params)
        };
        let (committee, seats) = if seats.is_empty() {
            (self.committee.clone(), self.committee_seats.clone())
        } else {
            (lanes::committee_set(&lane_b, &seats), seats)
        };
        let lane_a = lanes::without_shared_members(lane_a, &committee);
        if lane_a.is_empty() && committee.is_empty() {
            return None;
        }
        Some(PendingSets {
            checkpoint,
            lane_a,
            committee,
            seats,
        })
    }

    /// The highest leaf of `key` the chain's leaf map holds for `member`:
    /// what a restarted signer of that key resumes above. `None` when the
    /// map holds no epoch of the key's era.
    #[must_use]
    pub fn spent_leaf(&self, member: &[u8; 32], key: &sig::LaneKey) -> Option<u32> {
        let map = key.leaf_map()?;
        let last = *self.lane_a_leaves.get(member)?;
        // A slot has one leaf for each role and the map counts slots: every
        // leaf of the last slot is behind the signer.
        let behind = last
            .checked_sub(map.era_start)?
            .saturating_add(1)
            .saturating_mul(map.roles)
            .min(map.leaves);
        u32::try_from(behind.checked_sub(1)?).ok()
    }

    /// Keep `key`, which `member` signs with on `lane` no longer, until `until_epoch`:
    /// evidence under it is taken for as long. A member's next key takes over
    /// at the end of an era, and what it signed on both sides of a fork before
    /// that is no smaller an offence after it. Nothing is dropped to make room:
    /// a door a member opens itself asks [`Self::past_keys_full`] first, and
    /// the eras that end by themselves are few within one evidence window.
    pub fn keep_past_key(
        &mut self,
        member: [u8; 32],
        lane: sig::Lane,
        key: sig::LaneKey,
        until_epoch: u64,
    ) {
        let kept = self.past_keys.entry(member).or_default();
        if let Some(known) = kept
            .iter_mut()
            .find(|past| past.lane == lane && past.key == key)
        {
            known.until_epoch = known.until_epoch.max(until_epoch);
            return;
        }
        kept.push(lanes::PastKey {
            lane,
            key,
            until_epoch,
        });
    }

    /// Forget the keys `member` signed with on `lane`: the bond that answered
    /// for them is gone. What it signed on the other lane stays evidence.
    pub(crate) fn forget_past_keys(&mut self, member: &[u8; 32], lane: sig::Lane) {
        if let Some(kept) = self.past_keys.get_mut(member) {
            kept.retain(|past| past.lane != lane);
            if kept.is_empty() {
                self.past_keys.remove(member);
            }
        }
    }

    /// Whether `member` changed its keys so often that no further one can be
    /// kept beside the others until their evidence window is over.
    #[must_use]
    pub fn past_keys_full(&self, member: &[u8; 32]) -> bool {
        self.past_keys
            .get(member)
            .is_some_and(|kept| kept.len() >= MAX_PAST_KEYS)
    }

    /// Keep the BLS `key` that `member` votes with no longer until
    /// `until_epoch`: [`Self::keep_past_key`] for the votes.
    pub(crate) fn keep_past_bls_key(&mut self, member: [u8; 32], key: Vec<u8>, until_epoch: u64) {
        let kept = self.past_bls_keys.entry(member).or_default();
        if let Some(known) = kept.iter_mut().find(|past| past.key == key) {
            known.until_epoch = known.until_epoch.max(until_epoch);
            return;
        }
        kept.push(lanes::PastBlsKey { key, until_epoch });
    }

    /// [`Self::past_keys_full`] for the BLS keys.
    pub(crate) fn past_bls_keys_full(&self, member: &[u8; 32]) -> bool {
        self.past_bls_keys
            .get(member)
            .is_some_and(|kept| kept.len() >= MAX_PAST_KEYS)
    }

    fn past_bls_keys_root(&self) -> [u8; 32] {
        let mut tree = KeyedMerkle::new(b"BDLM_PAST_BLS_KEYS_V1");
        for (member, kept) in &self.past_bls_keys {
            let rows: Vec<[u8; 32]> = kept
                .iter()
                .map(|past| hash_fields_bytes(&[&past.key, &past.until_epoch.to_le_bytes()]))
                .collect();
            let fields: Vec<&[u8]> = rows.iter().map(<[u8; 32]>::as_slice).collect();
            tree.insert(member.to_vec(), hash_fields_bytes(&fields));
        }
        tree.root()
    }

    /// Drop the past keys no evidence needs from `epoch` on.
    pub fn prune_past_keys(&mut self, epoch: u64) {
        self.past_keys.retain(|_, kept| {
            kept.retain(|past| past.until_epoch > epoch);
            !kept.is_empty()
        });
        self.past_bls_keys.retain(|_, kept| {
            kept.retain(|past| past.until_epoch > epoch);
            !kept.is_empty()
        });
    }

    fn past_keys_root(&self) -> [u8; 32] {
        let mut tree = KeyedMerkle::new(b"BDLM_LANE_PAST_KEYS_V1");
        for (member, kept) in &self.past_keys {
            let rows: Vec<[u8; 32]> = kept
                .iter()
                .map(|past| {
                    hash_fields_bytes(&[
                        &[past.lane.tag()],
                        &past.key.digest(),
                        &past.until_epoch.to_le_bytes(),
                    ])
                })
                .collect();
            let fields: Vec<&[u8]> = rows.iter().map(<[u8; 32]>::as_slice).collect();
            tree.insert(member.to_vec(), hash_fields_bytes(&fields));
        }
        tree.root()
    }

    /// The root of the lane A leaf map.
    fn lane_a_leaf_map_root(&self) -> [u8; 32] {
        let mut tree = KeyedMerkle::new(b"BDLM_LANE_A_LEAF_MAP_V1");
        for (member, epoch) in &self.lane_a_leaves {
            tree.insert(member.to_vec(), hash_fields_bytes(&[&epoch.to_le_bytes()]));
        }
        tree.root()
    }

    /// The root of the registered era handovers.
    fn key_map_root(domain: &'static [u8], keys: &BTreeMap<[u8; 32], sig::LaneKey>) -> [u8; 32] {
        let mut tree = KeyedMerkle::new(domain);
        for (member, key) in keys {
            tree.insert(member.to_vec(), key.digest());
        }
        tree.root()
    }

    /// Record which lane key schemes `registry` no longer verifies: the
    /// schemes of the current and pending lanes' primary and standby keys. A
    /// deprecated scheme takes no new key, and the registered ones go on
    /// signing.
    /// Runs at each checkpoint inside the block transition, so the lanes
    /// move to their standby keys from the checkpoint a scheme is disabled
    /// at.
    pub fn note_lane_schemes(&mut self, registry: &crate::crypto::scheme::SchemeStatusRegistry) {
        let mut ids = self.lane_a.scheme_ids();
        ids.extend(self.committee.scheme_ids());
        if let Some(pending) = &self.pending_sets {
            ids.extend(pending.lane_a.scheme_ids());
            ids.extend(pending.committee.scheme_ids());
        }
        self.dead_lane_schemes = ids
            .into_iter()
            .filter(|id| !registry.scheme_verifies(crate::crypto::scheme::SchemeId(*id)))
            .collect();
    }

    /// Whether both lanes sign with one hash family at `height`: a live key
    /// of each lane is of the same family (BUDL-2 SHAKE-256 or LMS SHA-256),
    /// as after one family's scheme is disabled and the lanes moved to their
    /// standbys. Finality carries on; the RPC reports it as
    /// `lane_family_shared`.
    #[must_use]
    pub fn lane_family_shared(&self, height: u64) -> bool {
        let (a, b) = self.live_sets(height);
        let families = |set: &LaneSet| {
            set.members
                .values()
                .map(|m| m.key.lane())
                .collect::<BTreeSet<_>>()
        };
        !families(&a).is_disjoint(&families(&b))
    }

    /// The lanes of `height` ([`Self::sets_at`]) as they sign there
    /// ([`lanes::LaneSet::live_view`]).
    #[must_use]
    pub fn live_sets(&self, height: u64) -> (LaneSet, LaneSet) {
        let (lane_a, committee) = self.sets_at(height);
        (
            lane_a.live_view(height, &self.dead_lane_schemes),
            committee.live_view(height, &self.dead_lane_schemes),
        )
    }

    /// The leaf of the lane count that `member` of the committee spends on a
    /// signature of `role` at `height`: the one of the key it signs with
    /// there. `None` for a non-member and for a member without a live key. A
    /// checkpoint is attested by the committee of its block, a block locked by
    /// the one in force.
    #[must_use]
    pub fn lane_b_leaf(&self, member: &[u8; 32], height: u64, role: sig::LaneRole) -> Option<u64> {
        let committee = match role {
            sig::LaneRole::Finality => self.sets_at(height).1,
            sig::LaneRole::Block => &self.committee,
        };
        committee
            .get(member)?
            .live_key(height, &self.dead_lane_schemes)?
            .lane_leaf(height, role)
    }

    fn lane_a_handover_root(&self) -> [u8; 32] {
        let mut tree = KeyedMerkle::new(b"BDLM_LANE_A_HANDOVER_V1");
        for (member, key) in &self.lane_a_next {
            tree.insert(member.to_vec(), key.digest());
        }
        tree.root()
    }

    /// Hand over to the pending sets at the first block of a later epoch,
    /// once the checkpoint that committed them is LDF-final. Where that
    /// checkpoint can never be, because one of the current lanes held fewer
    /// live members there than a certificate needs, the hand-over does not wait
    /// for finality: neither at the bootstrap from genesis (an empty lane) nor
    /// after the keys of too many members ran out. The next sets are the only
    /// way back then, and a client that follows the lanes by their certificates
    /// needs a new trust. Returns whether the lanes changed.
    pub fn maybe_rotate(&mut self, height: u64, chain_id: u64) -> bool {
        let Some(pending) = &self.pending_sets else {
            return false;
        };
        let epoch_blocks = params::LdfParams::for_chain(chain_id).epoch_blocks().max(1);
        if height / epoch_blocks <= pending.checkpoint / epoch_blocks {
            return false;
        }
        let floor = params::LdfParams::min_live_lane_members(chain_id);
        let (live_a, live_b) = self.live_sets(pending.checkpoint);
        let can_certify = live_a.len() >= floor && live_b.len() >= floor;
        let gate = crate::consensus::universal_finality::GatedAction::LaneSetChange.admits(
            &crate::consensus::universal_finality::GateContext::ldf_only(
                self.final_height >= pending.checkpoint,
            ),
        );
        if can_certify && gate.is_err() {
            return false;
        }
        let Some(p) = self.pending_sets.take() else {
            return false;
        };
        // Checkpoints after the one that committed these sets are signed by
        // the sets that leave, and may still wait for their certificates.
        let retired = RetiredSets {
            lane_a: self.lane_a.clone(),
            committee: self.committee.clone(),
        };
        self.rotate_lanes(p.lane_a, p.committee, p.seats);
        self.retired_sets = (retired.roots() != self.lane_set_roots()).then_some(retired);
        true
    }

    /// Whether lane B can lock blocks: the epoch's committee holds a seat,
    /// so the lock order names a leader.
    #[must_use]
    pub fn locks_active(&self) -> bool {
        !self.committee_seats.is_empty() && !self.committee.is_empty()
    }

    /// This function is exposed for the tests in `src/tests/grind_resistant_selection.rs`.
    ///
    /// The randomness that orders lock leaders: the HCLE seed of the
    /// current epoch. No block content enters it, so a proposer cannot move
    /// the order by choosing what its block holds.
    #[must_use]
    pub const fn lock_randomness(&self) -> &[u8; 32] {
        &self.epoch_seed
    }

    /// Absorb an HCLE reveal the chain accepted in `epoch`.
    pub fn absorb_reveal(&mut self, epoch: u64, reveal: &[u8; 32]) {
        self.reveal_digests.absorb(epoch, reveal);
    }

    /// Open `epoch`: derive its HCLE seed from the reveals of two epochs
    /// back, make it the lock randomness, drop the digests no later seed
    /// reads and return the seed.
    pub fn open_seed_epoch(&mut self, chain_id: u64, epoch: u64) -> [u8; 32] {
        let seed = self.reveal_digests.seed(chain_id, epoch);
        self.reveal_digests.prune(epoch);
        self.epoch_seed = seed;
        seed
    }

    /// The height of the latest locked block, if any.
    #[must_use]
    pub fn last_locked_height(&self) -> Option<u64> {
        self.locks.keys().next_back().copied()
    }

    /// Apply the block lock rule (T0) to one block and, when it carries a
    /// lock over its parent, record the lock, spend the leader's LMS leaf
    /// and HCLE link and credit the leader's work.
    ///
    /// The rule, for every block above genesis:
    ///
    /// * the checkpoint and epoch-last flags match the height; no unknown
    ///   flag is set; the one-lane flag says whether a lane is dead; a hub
    ///   block carries no hub echo;
    /// * the last checkpoint block of an epoch carries the next set
    ///   commitments whenever the chain has lanes, and no other block does;
    /// * a block that carries a lock: the committee holds a seat, the lock
    ///   covers the parent's proposal commitment, it verifies against the
    ///   lock order, the parent lock and the ladder, and the header names its
    ///   hash and ladder step; the locked flag is set, and the catch-up flag
    ///   is set exactly when the lock closes a run of provisional blocks;
    /// * a block without a lock keeps the parent lock hash and ladder and,
    ///   past the first block, is provisional; while the committee holds a
    ///   seat, only from `provisional_min_round` on.
    ///
    /// # Errors
    ///
    /// [`lock::BlockLockRuleError`] naming the broken clause. Nothing is
    /// written when the rule refuses the block.
    pub fn apply_block_lock(
        &mut self,
        work_lane: &mut WorkLaneState,
        block: &lock::BlockLockView<'_>,
        parent: Option<&lock::ParentView>,
        next_sets: Option<&PendingSets>,
    ) -> Result<Option<lock::LockStatus>, lock::BlockLockRuleError> {
        use lock::{BlockLockRuleError as E, LaneFlags as F};
        if block.height == 0 {
            return Ok(None);
        }
        let params = params::LdfParams::for_chain(block.chain_id);
        let flags = block.lane_flags;
        let expected = F::positional(block.height, block.chain_id).0;
        if flags.positional_bits() != expected {
            return Err(E::PositionalFlags {
                expected,
                got: flags.positional_bits(),
            });
        }
        if flags.0 & !F::KNOWN != 0 {
            return Err(E::UnknownFlags(flags.0 & !F::KNOWN));
        }
        if flags.has(F::ONE_LANE) != self.succession.one_lane_mode() {
            return Err(E::StatusFlags("one-lane flag"));
        }
        if block.hub_echo.is_some() {
            return Err(E::HubEchoOnHub);
        }
        let next_sets = next_sets.filter(|_| flags.has(F::EPOCH_LAST));
        let expected_next = next_sets.map_or((None, None), |sets| {
            let (validators, lanes) = sets.commitments();
            (Some(validators), Some(lanes))
        });
        if (block.next_validator_set_hash, block.next_lane_set_root) != expected_next {
            return Err(E::NextSets);
        }
        let status = self.apply_lock_part(work_lane, block, parent, &params)?;
        if let Some(sets) = next_sets {
            self.pending_sets = Some(sets.clone());
        }
        Ok(status)
    }

    fn apply_lock_part(
        &mut self,
        work_lane: &mut WorkLaneState,
        block: &lock::BlockLockView<'_>,
        parent: Option<&lock::ParentView>,
        params: &params::LdfParams,
    ) -> Result<Option<lock::LockStatus>, lock::BlockLockRuleError> {
        use lock::{BlockLockRuleError as E, LaneFlags as F};
        let flags = block.lane_flags;

        let Some(lock) = block.parent_lock else {
            if block.parent_lock_hash != self.last_lock_hash() {
                return Err(E::HeaderMismatch("parent_lock_hash"));
            }
            if block.ladder != self.ladder {
                return Err(E::HeaderMismatch("ladder"));
            }
            if flags.has(F::LOCKED) || flags.has(F::CATCH_UP) {
                return Err(E::StatusFlags("locked or catch-up without a lock"));
            }
            // Past the first block, a block no lane B member locked is
            // provisional, and says so: fail closed. While the committee
            // holds a seat it also waits out the rounds the lock leaders
            // get; without a seat no lock can come, so there is nothing to
            // wait for, but the block is no less unlocked.
            if block.height > 1 {
                if self.locks_active() {
                    parent.ok_or(E::MissingParent)?;
                    lock::block_status(block.round, None, params).map_err(E::Lock)?;
                }
                if !flags.has(F::PROVISIONAL) {
                    return Err(E::StatusFlags("a block without a lock is provisional"));
                }
                return Ok(Some(lock::LockStatus::Provisional));
            }
            if flags.has(F::PROVISIONAL) {
                return Err(E::StatusFlags("the first block is never provisional"));
            }
            return Ok(None);
        };

        if !self.locks_active() {
            return Err(E::LocksInactive);
        }
        if lock.chain_id != block.chain_id || lock.height.saturating_add(1) != block.height {
            return Err(E::WrongSubject);
        }
        let parent = parent.ok_or(E::MissingParent)?;
        if parent.height != lock.height || parent.proposal_commit != lock.proposal_commit {
            return Err(E::WrongSubject);
        }
        // A pruned lock reaches here only from a block whose witnesses were
        // pruned: the block door refuses one anywhere else. It is checked on
        // every rule but the signature that was pruned.
        let (leaf, lock_hash) = if lock.is_pruned() {
            self.check_lock_with(work_lane, lock, lock::verify_pruned_lock)?
        } else {
            (self.check_lock(work_lane, lock)?, lock.hash())
        };
        if block.parent_lock_hash != lock_hash {
            return Err(E::HeaderMismatch("parent_lock_hash"));
        }
        if block.ladder != (lock.ladder_index, lock.ladder_value) {
            return Err(E::HeaderMismatch("ladder"));
        }
        if !flags.has(F::LOCKED) || flags.has(F::PROVISIONAL) {
            return Err(E::StatusFlags("locked block flags"));
        }
        let closes_run = self
            .last_locked_height()
            .is_some_and(|last| lock.height > last.saturating_add(1));
        if flags.has(F::CATCH_UP) != closes_run {
            return Err(E::StatusFlags("catch-up flag"));
        }
        work_lane.accept_leaf(&lock.leader, leaf).map_err(E::Lane)?;
        work_lane
            .advance_hcle(&lock.leader, lock.hcle_reveal)
            .map_err(E::Lane)?;
        work_lane.credit(&lock.leader, 1);
        self.record_lock(lock);
        Ok(Some(lock::LockStatus::Locked))
    }

    /// Verify `lock` against this state: the lock order of the epoch's
    /// committee, the latest lock and ladder, the leader's HCLE head, the key
    /// it signs with at the lock's height and its leaf record. Returns the
    /// leaf the lock used, counted along the lane ([`sig::LaneKey::lane_leaf`]).
    /// The caller checks what the lock covers.
    ///
    /// A lock that passes is one the next block can carry, so a producer that
    /// takes it from its pool does not build a block the lock rule refuses.
    ///
    /// # Errors
    ///
    /// [`lock::BlockLockRuleError::LocksInactive`] without a seat,
    /// [`lock::BlockLockRuleError::UnknownLeader`] for a leader outside the
    /// work lane, [`lock::BlockLockRuleError::Lock`] for a lock that does not
    /// verify, and [`lock::BlockLockRuleError::Lane`] for a leaf the leader
    /// has spent.
    pub fn check_lock(
        &self,
        work_lane: &WorkLaneState,
        lock: &BlockLock,
    ) -> Result<u64, lock::BlockLockRuleError> {
        let leaf = self.check_lock_with(work_lane, lock, lock::verify_lock)?;
        work_lane
            .check_leaf(&lock.leader, leaf)
            .map_err(lock::BlockLockRuleError::Lane)?;
        Ok(leaf)
    }

    /// [`Self::check_lock`] with the lock verified by `verify`.
    fn check_lock_with<T>(
        &self,
        work_lane: &WorkLaneState,
        lock: &BlockLock,
        verify: impl FnOnce(&BlockLock, &lock::LockContext<'_>, &[u8; 32]) -> Result<T, lock::LockError>,
    ) -> Result<T, lock::BlockLockRuleError> {
        use lock::BlockLockRuleError as E;
        if !self.locks_active() {
            return Err(E::LocksInactive);
        }
        let params = params::LdfParams::for_chain(lock.chain_id);
        let hcle_commitment = work_lane
            .members
            .get(&lock.leader)
            .map(|m| m.hcle_commitment)
            .ok_or(E::UnknownLeader)?;
        let parent_lock_hash = self.last_lock_hash();
        let signing = self
            .committee
            .live_view(lock.height, &self.dead_lane_schemes);
        let ctx = lock::LockContext {
            committee: &self.committee_seats,
            committee_set: &signing,
            randomness: &self.epoch_seed,
            parent_lock_hash: &parent_lock_hash,
            parent_ladder: (self.ladder.0, &self.ladder.1),
            params: &params,
        };
        verify(lock, &ctx, &hcle_commitment).map_err(E::Lock)
    }

    /// The unsigned lock `leader` (of `rank`) would sign over the block at
    /// `height` with `proposal_commit`, opening its HCLE head with
    /// `hcle_reveal`.
    #[must_use]
    pub fn unsigned_lock(
        &self,
        chain_id: u64,
        height: u64,
        proposal_commit: [u8; 32],
        rank: u8,
        leader: [u8; 32],
        hcle_reveal: [u8; 32],
    ) -> BlockLock {
        let parent_lock_hash = self.last_lock_hash();
        let (ladder_index, ladder_value) = lock::next_ladder(
            self.ladder.0,
            &self.ladder.1,
            &parent_lock_hash,
            &proposal_commit,
        );
        BlockLock {
            chain_id,
            height,
            round: lock::LOCK_ROUND,
            proposal_commit,
            parent_lock_hash,
            ladder_index,
            ladder_value,
            rank,
            leader,
            hcle_reveal,
            signature: Vec::new(),
            pruned: None,
        }
    }

    /// The rank of `member` in the lock order of `height`, if it is one of
    /// the ranked leaders.
    #[must_use]
    pub fn lock_rank(&self, chain_id: u64, height: u64, member: &[u8; 32]) -> Option<u8> {
        let params = params::LdfParams::for_chain(chain_id);
        let order = lock::lock_order(
            &self.committee_seats,
            &self.epoch_seed,
            height,
            lock::LOCK_ROUND,
            &params,
        );
        order
            .iter()
            .position(|m| m == member)
            .and_then(|r| u8::try_from(r).ok())
    }

    /// The header lock fields the next block carries on top of this state,
    /// given the lock over its parent (if the producer holds one).
    #[must_use]
    pub fn header_lock_fields(
        &self,
        chain_id: u64,
        height: u64,
        parent_lock: Option<&BlockLock>,
        next_sets: Option<&PendingSets>,
    ) -> HeaderLockFields {
        use lock::LaneFlags as F;
        let mut flags = match parent_lock {
            Some(_) => F::positional(height, chain_id).0,
            None => F::unlocked(height, chain_id).0,
        };
        if self.succession.one_lane_mode() {
            flags |= F::ONE_LANE;
        }
        let (next_validator_set_hash, next_lane_set_root) = match next_sets {
            Some(sets) if height > 0 && flags & F::EPOCH_LAST != 0 => {
                let (v, l) = sets.commitments();
                (Some(v), Some(l))
            }
            _ => (None, None),
        };
        let (parent_lock_hash, ladder) = match parent_lock {
            Some(lock) => {
                flags |= F::LOCKED;
                if self
                    .last_locked_height()
                    .is_some_and(|last| lock.height > last.saturating_add(1))
                {
                    flags |= F::CATCH_UP;
                }
                (lock.record_hash(), (lock.ladder_index, lock.ladder_value))
            }
            None => (self.last_lock_hash(), self.ladder),
        };
        HeaderLockFields {
            parent_lock_hash,
            ladder,
            lane_flags: lock::LaneFlags(flags),
            next_validator_set_hash,
            next_lane_set_root,
        }
    }

    /// The lock window root.
    #[must_use]
    fn lock_root(&self) -> [u8; 32] {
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

    /// The `ldf_v1` leaf of the Module Root Tree. The lane A leaf map and
    /// the era handovers are folded in once either holds an entry, and the
    /// epoch seed with its reveal digests once an epoch has opened, so the
    /// root of a chain that has certified nothing is unchanged by them.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        let base = self.base_root();
        let core = if self.lane_a_leaves.is_empty() && self.lane_a_next.is_empty() {
            base
        } else {
            hash_fields_bytes(&[
                b"BDLM_LDF_STATE_V1",
                &base,
                &self.lane_a_leaf_map_root(),
                &self.lane_a_handover_root(),
            ])
        };
        let core = if self.lane_a_standby.is_empty()
            && self.lane_a_next_standby.is_empty()
            && self.dead_lane_schemes.is_empty()
        {
            core
        } else {
            let dead: Vec<u8> = self
                .dead_lane_schemes
                .iter()
                .flat_map(|id| id.to_le_bytes())
                .collect();
            hash_fields_bytes(&[
                b"BDLM_LDF_STANDBY_V1",
                &core,
                &Self::key_map_root(b"BDLM_LANE_A_STANDBY_V1", &self.lane_a_standby),
                &Self::key_map_root(b"BDLM_LANE_A_NEXT_STANDBY_V1", &self.lane_a_next_standby),
                &dead,
            ])
        };
        let core = if self.past_keys.is_empty() {
            core
        } else {
            hash_fields_bytes(&[b"BDLM_LDF_PAST_KEYS_V1", &core, &self.past_keys_root()])
        };
        let core = if self.past_bls_keys.is_empty() {
            core
        } else {
            let past = self.past_bls_keys_root();
            hash_fields_bytes(&[b"BDLM_LDF_PAST_BLS_KEYS_V1", &core, &past])
        };
        let core = if self.succession == succession::SuccessionState::default() {
            core
        } else {
            hash_fields_bytes(&[b"BDLM_LDF_SUCCESSION_V1", &core, &self.succession.digest()])
        };
        let core = if self.open_checkpoints.is_empty() && self.retired_sets.is_none() {
            core
        } else {
            let retired = self.retired_sets.as_ref().map_or([[0; 32]; 2], |sets| {
                [sets.lane_a.root(), sets.committee.root()]
            });
            hash_fields_bytes(&[
                b"BDLM_LDF_OPEN_V1",
                &core,
                &self.open_checkpoints_root(),
                &retired[0],
                &retired[1],
            ])
        };
        let core = if self.echo_signers.values().all(Vec::is_empty) {
            core
        } else {
            hash_fields_bytes(&[
                b"BDLM_LDF_ECHO_SIGNERS_V1",
                &core,
                &self.echo_signers_root(),
            ])
        };
        if self.epoch_seed == [0u8; 32] && self.reveal_digests.is_empty() {
            return core;
        }
        hash_fields_bytes(&[
            b"BDLM_LDF_SEEDS_V1",
            &core,
            &self.epoch_seed,
            &self.reveal_digests.root(),
        ])
    }

    /// Who signed the echoes of the window. The next echo of a checkpoint
    /// counts only when its signers are strangers to these, so two nodes that
    /// disagree on them must not share a state root.
    fn echo_signers_root(&self) -> [u8; 32] {
        let mut tree = KeyedMerkle::new(b"BDLM_ECHO_SIGNERS_V1");
        for ((checkpoint, domain), signers) in &self.echo_signers {
            let mut key = checkpoint.to_be_bytes().to_vec();
            key.extend_from_slice(&domain.to_be_bytes());
            let rows: Vec<[u8; 32]> = signers
                .iter()
                .map(|(id, weight)| hash_fields_bytes(&[id, &weight.to_le_bytes()]))
                .collect();
            let fields: Vec<&[u8]> = rows.iter().map(<[u8; 32]>::as_slice).collect();
            tree.insert(key, hash_fields_bytes(&fields));
        }
        tree.root()
    }

    /// Check a state read from a file for what the root does not say by
    /// itself: which lane each set is of, and that the committee kept with the
    /// latest deep lock is the one that signed it.
    ///
    /// # Errors
    ///
    /// Names the row that is not the one the chain committed.
    pub(crate) fn check_read_back(&self) -> Result<(), String> {
        let pending = self.pending_sets.as_ref();
        let locked = self.pending_deep_lock.as_ref();
        let retired = self.retired_sets.as_ref();
        let of_lane_a = [
            Some(&self.lane_a),
            pending.map(|sets| &sets.lane_a),
            locked.map(|sets| &sets.lane_a),
            retired.map(|sets| &sets.lane_a),
        ];
        let of_lane_b = [
            Some(&self.committee),
            self.deep_lock_committee.as_ref(),
            pending.map(|sets| &sets.committee),
            locked.map(|sets| &sets.committee),
            retired.map(|sets| &sets.committee),
        ];
        if of_lane_a.into_iter().flatten().any(|s| s.lane != Lane::A)
            || of_lane_b.into_iter().flatten().any(|s| s.lane != Lane::B)
        {
            return Err("a lane set names the other lane".into());
        }
        let signed = self
            .deep_lock
            .as_ref()
            .map(|lock| lock.certificate.subject.lane_set_roots.lane_b);
        if signed != self.deep_lock_committee.as_ref().map(LaneSet::root) {
            return Err("the deep lock's committee is not the one that signed it".into());
        }
        if !self.echo_signers.keys().eq(self.echoes.keys()) {
            return Err("the echo signers are not those of the echoes".into());
        }
        Ok(())
    }

    fn open_checkpoints_root(&self) -> [u8; 32] {
        let mut tree = KeyedMerkle::new(b"BDLM_OPEN_CHECKPOINT_V1");
        for (height, open) in &self.open_checkpoints {
            let named = hash_fields_bytes(&[
                &open.prev_certificate,
                &open.lane_set_roots.lane_a,
                &open.lane_set_roots.lane_b,
            ]);
            tree.insert(height.to_be_bytes().to_vec(), named);
        }
        tree.root()
    }

    fn base_root(&self) -> [u8; 32] {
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
            &seats_root(&self.committee_seats),
            &self.pending_sets.as_ref().map_or([0u8; 32], |p| {
                let (a, b) = p.commitments();
                hash_fields_bytes(&[&p.checkpoint.to_le_bytes(), &a, &b])
            }),
            &self.checkpoint_hashes_root(),
            &self
                .pending_deep_lock
                .as_ref()
                .map_or([0u8; 32], PendingDeepLock::digest),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::global_block::FINALITY_POLICY_ID as P;
    use crate::consensus::ldf::certificate::tests::{
        certify, lanes, lanes_in_era, lanes_with_window, subject,
    };
    use crate::consensus::ldf::lanes::WorkMember;
    use crate::consensus::universal_finality::FinalityFamily;

    /// The leaf map counts slots and a slot has two leaves: a signer resumed
    /// at the bare slot number stood in the middle of the leaves the chain had
    /// already taken from its key.
    #[test]
    fn a_resumed_lane_a_signer_stands_behind_every_leaf_of_the_last_slot() {
        use crate::consensus::ldf::sig::{BudlRow, LaneRole, LaneSigner};
        let member = [6; 32];
        let signer = |spent| {
            LaneSigner::lane_a_from_chain(BudlRow::TestFast, [6; 32], 1, 10, spent).unwrap()
        };
        let key = signer(None).key();
        let mut state = LdfState::default();
        assert_eq!(state.spent_leaf(&member, &key), None);
        state.lane_a_leaves.insert(member, 9);
        assert_eq!(state.spent_leaf(&member, &key), None, "of the era before");
        state.lane_a_leaves.insert(member, 12);
        assert_eq!(state.spent_leaf(&member, &key), Some(5));
        let mut resumed = signer(state.spent_leaf(&member, &key));
        assert!(resumed.sign_role(12, LaneRole::Finality, b"again").is_err());
        assert!(resumed.sign_role(13, LaneRole::Block, b"next").is_ok());
        state.lane_a_leaves.insert(member, 400);
        assert_eq!(state.spent_leaf(&member, &key), Some(15));
    }

    mod block_lock_rule {
        use super::super::lock::{
            BlockLockRuleError as E, BlockLockView, LaneFlags as F, LockError, LockStatus,
            ParentView,
        };
        use super::super::*;
        use crate::consensus::ldf::lanes::{committee_set, select_committee, WorkHcleChain};
        use crate::consensus::ldf::sig::{Lane, LaneRole, LaneSigner};
        use budlum_budl::lms::LmsHeight;

        /// Devnet: a checkpoint every 2 blocks, an epoch of 10.
        const DEV: u64 = 45_262;

        struct Lanes {
            ldf: LdfState,
            work: WorkLaneState,
            keys: BTreeMap<[u8; 32], (LaneSigner, WorkHcleChain)>,
        }

        fn lanes_with_seats() -> Lanes {
            let mut work = WorkLaneState::default();
            let mut keys = BTreeMap::new();
            for i in 1..=4u8 {
                let id = [i; 32];
                let signer = LaneSigner::lms(LmsHeight::H5, [i; 32], [i; 16]);
                let chain = WorkHcleChain::new(id, [i.wrapping_add(100); 32], 8);
                work.register(
                    id,
                    lanes::MIN_WORK_BOND,
                    signer.key(),
                    chain.commitment(),
                    0,
                    &LaneSet::new(Lane::A),
                )
                .unwrap();
                keys.insert(id, (signer, chain));
            }
            let params = params::LdfParams::for_chain(DEV);
            let lane_b = work.lane_set();
            let seats = select_committee(&lane_b, &[1; 32], 0, &params);
            let ldf = LdfState {
                committee: committee_set(&lane_b, &seats),
                committee_seats: seats,
                ..LdfState::default()
            };
            Lanes { ldf, work, keys }
        }

        fn sign_lock(l: &mut Lanes, height: u64, commit: [u8; 32]) -> BlockLock {
            let leader = l
                .keys
                .keys()
                .copied()
                .find(|m| l.ldf.lock_rank(DEV, height, m) == Some(0))
                .expect("a rank-0 leader");
            let head = l.work.members[&leader].hcle_commitment;
            let (signer, chain) = l.keys.get_mut(&leader).unwrap();
            let reveal = chain.reveal_for(&head).unwrap();
            let mut lock = l.ldf.unsigned_lock(DEV, height, commit, 0, leader, reveal);
            lock.signature = signer
                .sign_role(height, LaneRole::Block, &lock.message())
                .unwrap();
            lock
        }

        /// The sets the block at `height` commits, if it is the last
        /// checkpoint of its epoch.
        fn next(l: &Lanes, height: u64) -> Option<PendingSets> {
            if !F::positional(height, DEV).has(F::EPOCH_LAST) {
                return None;
            }
            l.ldf.prospective_sets(
                LaneSet::new(Lane::A),
                &BTreeSet::new(),
                &l.work,
                DEV,
                height,
            )
        }

        fn apply(
            l: &mut Lanes,
            v: &BlockLockView<'_>,
            parent: Option<&ParentView>,
        ) -> Result<Option<LockStatus>, E> {
            let sets = next(l, v.height);
            l.ldf
                .apply_block_lock(&mut l.work, v, parent, sets.as_ref())
        }

        fn view<'a>(
            l: &Lanes,
            height: u64,
            round: u32,
            lock: Option<&'a BlockLock>,
        ) -> BlockLockView<'a> {
            let sets = next(l, height);
            let f = l.ldf.header_lock_fields(DEV, height, lock, sets.as_ref());
            BlockLockView {
                chain_id: DEV,
                height,
                round,
                parent_lock_hash: f.parent_lock_hash,
                ladder: f.ladder,
                lane_flags: f.lane_flags,
                hub_echo: None,
                next_validator_set_hash: f.next_validator_set_hash,
                next_lane_set_root: f.next_lane_set_root,
                parent_lock: lock,
            }
        }

        fn parent(height: u64, commit: [u8; 32]) -> ParentView {
            ParentView {
                height,
                proposal_commit: commit,
            }
        }

        #[test]
        fn a_block_carrying_its_parents_lock_is_locked_and_moves_the_ladder() {
            let mut l = lanes_with_seats();
            let lock = sign_lock(&mut l, 2, [0x22; 32]);
            let v = view(&l, 3, 0, Some(&lock));
            assert!(v.lane_flags.has(F::LOCKED));
            let leader = lock.leader;
            let status = apply(&mut l, &v, Some(&parent(2, [0x22; 32]))).unwrap();
            assert_eq!(status, Some(LockStatus::Locked));
            assert_eq!(l.ldf.last_lock_hash(), lock.hash());
            assert_eq!(l.ldf.ladder, (lock.ladder_index, lock.ladder_value));
            assert_eq!(l.work.members[&leader].hcle_commitment, lock.hcle_reveal);
            assert!(l.work.members[&leader].last_leaf.is_some());
            assert_eq!(l.work.members[&leader].work_credit, 1);
        }

        #[test]
        fn a_lock_over_another_proposal_or_a_foreign_header_is_refused() {
            let mut l = lanes_with_seats();
            let lock = sign_lock(&mut l, 2, [0x22; 32]);
            let v = view(&l, 3, 0, Some(&lock));
            assert_eq!(
                apply(&mut l, &v, Some(&parent(2, [0x99; 32]))),
                Err(E::WrongSubject)
            );
            assert_eq!(apply(&mut l, &v, None), Err(E::MissingParent));
            let mut wrong_hash = v;
            wrong_hash.parent_lock_hash = [0; 32];
            assert_eq!(
                apply(&mut l, &wrong_hash, Some(&parent(2, [0x22; 32]))),
                Err(E::HeaderMismatch("parent_lock_hash"))
            );
            let mut forged = lock.clone();
            forged.signature[0] ^= 1;
            let v = view(&l, 3, 0, Some(&forged));
            assert_eq!(
                apply(&mut l, &v, Some(&parent(2, [0x22; 32]))),
                Err(E::Lock(LockError::BadSignature))
            );
            // Nothing was written by the refusals.
            assert_eq!(l.ldf.last_lock_hash(), [0; 32]);
        }

        /// The gossip door and the producer ask `check_lock` before a lock goes
        /// into a block. A lock that passes there and is refused by the block
        /// rule costs its producer the whole block, over and over.
        #[test]
        fn a_lock_with_a_spent_leaf_or_another_round_is_refused_before_a_block() {
            let mut l = lanes_with_seats();
            let lock = sign_lock(&mut l, 2, [0x22; 32]);
            let leaf = l.ldf.check_lock(&l.work, &lock).unwrap();
            let mut spent = l.work.clone();
            spent.accept_leaf(&lock.leader, leaf).unwrap();
            assert!(matches!(
                l.ldf.check_lock(&spent, &lock),
                Err(E::Lane(LaneError::LeafReused { .. }))
            ));

            // A leader does not pick the round, and with it the order it is
            // ranked in.
            for round in [1, 7, u32::MAX] {
                let mut other = lock.clone();
                other.round = round;
                assert_eq!(
                    l.ldf.check_lock(&l.work, &other),
                    Err(E::Lock(LockError::WrongRound { round }))
                );
                let v = view(&l, 3, 0, Some(&other));
                assert_eq!(
                    apply(&mut l, &v, Some(&parent(2, [0x22; 32]))),
                    Err(E::Lock(LockError::WrongRound { round }))
                );
            }
        }

        #[test]
        fn a_pruned_lock_replays_to_the_state_its_signed_lock_gave() {
            let mut signed = lanes_with_seats();
            let mut replay = lanes_with_seats();
            let lock = sign_lock(&mut signed, 2, [0x22; 32]);
            let pruned = lock.without_signature();
            assert!(pruned.is_pruned() && pruned.signature.is_empty());
            assert_eq!(pruned.record_hash(), lock.hash());
            assert!(pruned.record_bytes() < 256);

            let v = view(&signed, 3, 0, Some(&lock));
            apply(&mut signed, &v, Some(&parent(2, [0x22; 32]))).unwrap();
            let vp = view(&replay, 3, 0, Some(&pruned));
            assert_eq!(vp.parent_lock_hash, v.parent_lock_hash);
            assert_eq!(vp.ladder, v.ladder);
            assert_eq!(vp.lane_flags, v.lane_flags);
            assert_eq!(
                apply(&mut replay, &vp, Some(&parent(2, [0x22; 32]))),
                Ok(Some(LockStatus::Locked))
            );
            assert_eq!(replay.ldf.last_lock_hash(), signed.ldf.last_lock_hash());
            assert_eq!(replay.ldf.ladder, signed.ldf.ladder);
            assert_eq!(replay.work, signed.work);
        }

        #[test]
        fn a_pruned_lock_is_held_to_every_rule_but_its_signature() {
            let mut l = lanes_with_seats();
            let lock = sign_lock(&mut l, 2, [0x22; 32]);
            let pruned = lock.without_signature();
            // A lock gossiped or carried by a fresh block is checked with its
            // signature: the pruned form, or a signed lock with a kept stub,
            // does not verify.
            assert_eq!(
                l.ldf.check_lock(&l.work, &pruned),
                Err(E::Lock(LockError::BadSignature))
            );
            let mut both = lock;
            both.pruned = pruned.pruned;
            assert_eq!(
                l.ldf.check_lock(&l.work, &both),
                Err(E::Lock(LockError::BadSignature))
            );
            // A kept hash other than the header's is refused.
            let header = view(&l, 3, 0, Some(&pruned));
            let mut forged = pruned.clone();
            forged.pruned = Some(super::super::lock::PrunedSignature { hash: [9; 32] });
            let mut v = header;
            v.parent_lock = Some(&forged);
            assert_eq!(
                apply(&mut l, &v, Some(&parent(2, [0x22; 32]))),
                Err(E::HeaderMismatch("parent_lock_hash"))
            );
            // A leader the lock order does not rank is refused.
            let mut stranger = pruned.clone();
            stranger.leader = [0xee; 32];
            let mut v = header;
            v.parent_lock = Some(&stranger);
            assert!(apply(&mut l, &v, Some(&parent(2, [0x22; 32]))).is_err());
            assert_eq!(l.ldf.last_lock_hash(), [0; 32]);
        }

        #[test]
        fn a_block_without_a_lock_is_provisional_only_from_the_minimum_round() {
            let mut l = lanes_with_seats();
            let early = view(&l, 3, 0, None);
            assert!(early.lane_flags.has(F::PROVISIONAL));
            assert_eq!(
                apply(&mut l, &early, Some(&parent(2, [0x22; 32]))),
                Err(E::Lock(LockError::MissingLock { round: 0 }))
            );
            let late = view(&l, 3, 2, None);
            assert_eq!(
                apply(&mut l, &late, Some(&parent(2, [0x22; 32]))),
                Ok(Some(LockStatus::Provisional))
            );
            let mut unflagged = late;
            unflagged.lane_flags = F(0);
            assert!(matches!(
                apply(&mut l, &unflagged, Some(&parent(2, [0x22; 32]))),
                Err(E::StatusFlags(_))
            ));
        }

        #[test]
        fn a_lock_after_a_provisional_run_carries_the_catch_up_flag() {
            let mut l = lanes_with_seats();
            let first = sign_lock(&mut l, 2, [0x22; 32]);
            let v = view(&l, 3, 0, Some(&first));
            apply(&mut l, &v, Some(&parent(2, [0x22; 32]))).unwrap();
            // Block 4 is provisional; block 5 carries the lock over block 4.
            let v4 = view(&l, 4, 2, None);
            apply(&mut l, &v4, Some(&parent(3, [0x33; 32]))).unwrap();
            let lock4 = sign_lock(&mut l, 4, [0x44; 32]);
            let v5 = view(&l, 5, 0, Some(&lock4));
            assert!(v5.lane_flags.has(F::CATCH_UP));
            let mut without = v5;
            without.lane_flags = F(F::LOCKED);
            assert_eq!(
                apply(&mut l, &without, Some(&parent(4, [0x44; 32]))),
                Err(E::StatusFlags("catch-up flag"))
            );
            assert_eq!(
                apply(&mut l, &v5, Some(&parent(4, [0x44; 32]))),
                Ok(Some(LockStatus::Locked))
            );
        }

        #[test]
        fn flags_echo_and_next_sets_follow_the_height() {
            let mut l = lanes_with_seats();
            let mut v = view(&l, 4, 2, None);
            assert!(v.lane_flags.has(F::CHECKPOINT));
            v.lane_flags = F(F::PROVISIONAL);
            assert!(matches!(
                apply(&mut l, &v, Some(&parent(3, [1; 32]))),
                Err(E::PositionalFlags { .. })
            ));
            let mut v = view(&l, 4, 2, None);
            v.lane_flags = F(v.lane_flags.0 | 0x80);
            assert_eq!(
                apply(&mut l, &v, Some(&parent(3, [1; 32]))),
                Err(E::UnknownFlags(0x80))
            );
            let mut v = view(&l, 4, 2, None);
            v.hub_echo = Some([1; 32]);
            assert_eq!(
                apply(&mut l, &v, Some(&parent(3, [1; 32]))),
                Err(E::HubEchoOnHub)
            );
            // Height 8 is the last checkpoint of the devnet epoch.
            let v8 = view(&l, 8, 2, None);
            assert!(v8.lane_flags.has(F::EPOCH_LAST));
            // The next committee is drawn from the epoch seed, so the header
            // commits the prospective sets, not the current ones.
            assert_eq!((v8.next_validator_set_hash, v8.next_lane_set_root), {
                let (a, b) = next(&l, 8).unwrap().commitments();
                (Some(a), Some(b))
            });
            let mut missing = v8;
            missing.next_lane_set_root = None;
            assert_eq!(
                apply(&mut l, &missing, Some(&parent(7, [1; 32]))),
                Err(E::NextSets)
            );
            let mut off_epoch = view(&l, 6, 3, None);
            off_epoch.next_lane_set_root = Some([1; 32]);
            assert_eq!(
                apply(&mut l, &off_epoch, Some(&parent(5, [1; 32]))),
                Err(E::NextSets)
            );
            assert_eq!(
                apply(&mut l, &v8, Some(&parent(7, [1; 32]))),
                Ok(Some(LockStatus::Provisional))
            );
        }

        #[test]
        fn committed_sets_take_over_at_the_next_epoch_and_only_once_final() {
            // Bootstrap: no lanes yet, the work lane has members. The last
            // checkpoint of the epoch commits the drawn committee and the
            // next epoch installs it without waiting for finality.
            let mut l = lanes_with_seats();
            l.ldf = LdfState::default();
            let v8 = view(&l, 8, 0, None);
            assert!(v8.next_lane_set_root.is_some());
            apply(&mut l, &v8, None).unwrap();
            assert!(l.ldf.pending_sets.is_some());
            assert!(!l.ldf.maybe_rotate(9, DEV));
            assert!(l.ldf.maybe_rotate(10, DEV));
            assert!(l.ldf.locks_active());

            // Lanes that can certify hand over only once the committing
            // checkpoint is LDF-final.
            let f = crate::consensus::ldf::certificate::tests::lanes(2);
            let mut ldf = LdfState::default();
            ldf.rotate_lanes(f.a.clone(), f.b.clone(), Vec::new());
            ldf.pending_sets = Some(PendingSets {
                checkpoint: 8,
                lane_a: f.a,
                committee: l.ldf.committee.clone(),
                seats: l.ldf.committee_seats.clone(),
            });
            let before = ldf.root();
            assert!(!ldf.maybe_rotate(10, DEV));
            ldf.final_height = 8;
            assert!(ldf.maybe_rotate(10, DEV));
            assert!(ldf.pending_sets.is_none());
            assert_eq!(ldf.committee_seats, l.ldf.committee_seats);
            assert_ne!(ldf.root(), before);
        }

        #[test]
        fn without_committee_seats_no_lock_and_every_block_is_provisional() {
            let mut l = lanes_with_seats();
            let lock = sign_lock(&mut l, 2, [0x22; 32]);
            l.ldf.committee_seats.clear();
            assert!(!l.ldf.locks_active());
            let mut v = view(&l, 3, 0, Some(&lock));
            v.lane_flags = F(F::LOCKED);
            assert_eq!(
                apply(&mut l, &v, Some(&parent(2, [0x22; 32]))),
                Err(E::LocksInactive)
            );
            // No lane B member can lock, so the block is provisional - and
            // a producer that leaves the flag off is refused: an unlocked
            // block never passes as a locked one.
            let plain = view(&l, 3, 0, None);
            assert_eq!(plain.lane_flags, F(F::PROVISIONAL));
            assert_eq!(
                apply(&mut l, &plain, None),
                Ok(Some(LockStatus::Provisional))
            );
            let mut unflagged = plain;
            unflagged.lane_flags = F(0);
            assert!(matches!(
                apply(&mut l, &unflagged, None),
                Err(E::StatusFlags(_))
            ));
        }
    }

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

    fn echo_at(checkpoint: u64, domain: u32, family: FinalityFamily) -> EchoAttestation {
        EchoAttestation {
            checkpoint,
            checkpoint_hash: [6; 32],
            certificate_digest: [7; 32],
            domain_id: domain,
            family,
            domain_height: 100,
            commitment_digest: [5; 32],
            domain_finality_digest: [8; 32],
            confirmations: 0,
            guarantee: crate::consensus::universal_finality::FinalityGuarantee::settlement_hub(),
        }
    }

    /// Two authority domains with sets of their own are two consensuses.
    #[test]
    fn two_signed_echoes_of_one_family_are_two_consensuses() {
        use crate::consensus::universal_finality::FinalityGrade;
        let mut s = LdfState::default();
        s.record_certificate(10, [1; 32]).unwrap();
        let mut grade = FinalityGrade::Dual;
        for domain in [4, 5] {
            assert_eq!(s.co_finality(10, |_| false).unwrap().grade, grade);
            let signers = BTreeMap::from([([u8::try_from(domain).unwrap(); 32], 1)]);
            s.record_echo_attestation(&echo_at(10, domain, FinalityFamily::Authority), &signers);
            grade = FinalityGrade::DualFamily;
        }
        let both = s.co_finality(10, |_| false).unwrap();
        assert_eq!((both.legs.len(), both.grade), (3, FinalityGrade::Triple));
        // Two miners cannot show that they are not one.
        for domain in [1, 2] {
            s.record_echo_attestation(&echo_at(20, domain, FinalityFamily::Work), &BTreeMap::new());
        }
        s.record_certificate(20, [2; 32]).unwrap();
        let work = s.co_finality(20, |_| false).unwrap();
        assert_eq!(
            (work.legs.len(), work.grade),
            (2, FinalityGrade::DualFamily)
        );
    }

    #[test]
    fn echoes_raise_the_grade_once_per_family_and_a_frozen_domain_drops_out() {
        use crate::consensus::universal_finality::FinalityGrade;
        let mut s = LdfState::default();
        assert!(s.co_finality(10, |_| false).is_none());
        s.record_certificate(10, [1; 32]).unwrap();
        assert_eq!(
            s.co_finality(10, |_| false).unwrap().grade,
            FinalityGrade::Dual
        );
        // A stake-quorum echo (BFT) adds a leg but no family.
        s.record_echo_attestation(
            &echo_at(10, 3, FinalityFamily::StakeQuorum),
            &BTreeMap::new(),
        );
        let record = s.co_finality(10, |_| false).unwrap();
        assert_eq!(record.legs.len(), 2);
        assert_eq!(record.grade, FinalityGrade::Dual);
        // With an authority echo (PoA): three consensuses, two families.
        s.record_echo_attestation(&echo_at(10, 4, FinalityFamily::Authority), &BTreeMap::new());
        assert_eq!(
            s.co_finality(10, |_| false).unwrap().grade,
            FinalityGrade::Triple
        );
        // A second one that shows no signer set is not counted separately.
        s.record_echo_attestation(&echo_at(10, 5, FinalityFamily::Authority), &BTreeMap::new());
        assert_eq!(s.co_finality(10, |_| false).unwrap().legs.len(), 3);
        // A work echo makes three families.
        s.record_echo_attestation(&echo_at(10, 1, FinalityFamily::Work), &BTreeMap::new());
        assert_eq!(
            s.co_finality(10, |_| false).unwrap().grade,
            FinalityGrade::TripleFamily
        );
        // Echoes of another checkpoint do not count here.
        s.record_echo_attestation(&echo_at(15, 6, FinalityFamily::Authority), &BTreeMap::new());
        assert_eq!(s.co_finality(10, |_| false).unwrap().legs.len(), 4);
        // A frozen domain leaves the record, and the other echo of its family
        // stands in its place.
        let without_4 = s.co_finality(10, |domain| domain == 4).unwrap();
        assert_eq!(without_4.legs.len(), 4);
        assert!(without_4.legs.iter().any(|leg| leg.domain == 5));
        assert_eq!(without_4.break_conditions.len(), 4);
        s.drop_domain_echoes(1);
        s.drop_domain_echoes(4);
        s.drop_domain_echoes(5);
        assert_eq!(
            s.co_finality(10, |_| false).unwrap().grade,
            FinalityGrade::Dual
        );
        // The LDF leg's guarantee never changes with the grade.
        assert_eq!(
            s.co_finality(10, |_| false).unwrap().hub_guarantee(),
            crate::consensus::universal_finality::FinalityGuarantee::settlement_hub()
        );
    }

    #[test]
    fn every_component_moves_the_root() {
        let base = LdfState::default();
        let r = base.root();
        let mut a = base.clone();
        a.record_certificate(10, [1; 32]).unwrap();
        assert_ne!(a.root(), r);
        let mut b = base.clone();
        b.record_echo_attestation(&echo_at(10, 3, FinalityFamily::Authority), &BTreeMap::new());
        assert_ne!(b.root(), r);
        let mut h = base.clone();
        h.checkpoint_hashes.insert(10, [4; 32]);
        assert_ne!(h.root(), r);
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
                    recent_leaves: Vec::new(),
                    work_credit: 0,
                    joined_epoch: 0,
                    standby: None,
                },
            );
        }
        (s, w)
    }

    #[test]
    fn a_block_carries_the_next_certificate_within_two_checkpoints() {
        let iv = params::LdfParams::for_chain(1).checkpoint_blocks;
        // Two checkpoints lie in one era of the test keys.
        let mut l = lanes_in_era(3, 5, iv);
        let (mut s, mut w) = state_with(&l);
        let cert = {
            let sub = subject(&l, iv, 1);
            certify(&mut l, sub, 2, 2)
        };
        let d = cert.digest();
        let at_iv = |h: u64| (h == iv).then_some([1u8; 32]);
        fn view(
            height: u64,
            certificate: Option<&LdfCertificate>,
            digest: Option<[u8; 32]>,
        ) -> BlockCertificateView<'_> {
            BlockCertificateView {
                chain_id: 1,
                height,
                digest,
                certificate,
            }
        }
        // The header digest and the body travel together and match.
        assert_eq!(
            s.apply_block_certificate(&mut w, &view(iv + 1, None, Some(d)), at_iv),
            Err(BlockCertificateError::DigestMismatch)
        );
        assert_eq!(
            s.apply_block_certificate(&mut w, &view(iv + 1, Some(&cert), Some([0; 32])), at_iv),
            Err(BlockCertificateError::DigestMismatch)
        );
        // Not on the checkpoint block itself, not past two checkpoints.
        assert!(matches!(
            s.apply_block_certificate(&mut w, &view(iv, Some(&cert), Some(d)), at_iv),
            Err(BlockCertificateError::OutsideWindow { .. })
        ));
        assert!(matches!(
            s.apply_block_certificate(&mut w, &view(3 * iv + 1, Some(&cert), Some(d)), at_iv),
            Err(BlockCertificateError::OutsideWindow { .. })
        ));
        // A certificate of another block at that height is refused.
        assert_eq!(
            s.apply_block_certificate(&mut w, &view(iv + 1, Some(&cert), Some(d)), |_| Some(
                [9; 32]
            )),
            Err(BlockCertificateError::UnknownCheckpoint(iv))
        );
        assert_eq!(s.final_height, 0);
        // The last block of the window takes it.
        assert_eq!(
            s.apply_block_certificate(&mut w, &view(3 * iv, Some(&cert), Some(d)), at_iv),
            Ok(Some(d))
        );
        assert_eq!(s.final_height, iv);
        assert_eq!(s.checkpoints_without_quorum, 0);
        // Checkpoint 2·iv gets no certificate: its window closes at 4·iv,
        // where it counts as missed, and a later certificate is refused.
        s.apply_block_certificate(&mut w, &view(4 * iv, None, None), at_iv)
            .unwrap();
        assert_eq!(s.checkpoints_without_quorum, 1);
        let late = {
            let mut sub = subject(&l, 2 * iv, 2);
            sub.prev_certificate = d;
            certify(&mut l, sub, 2, 2)
        };
        assert!(matches!(
            s.apply_block_certificate(
                &mut w,
                &view(4 * iv + 1, Some(&late), Some(late.digest())),
                |h| (h == 2 * iv).then_some([2; 32])
            ),
            Err(BlockCertificateError::OutsideWindow { .. })
        ));
        assert_eq!(s.final_height, iv);
    }

    /// The lanes sign a checkpoint when the next one is a block away. A
    /// certificate that a block carried just after that next checkpoint cost
    /// it its own: it was signed over the certificate before, and by the sets
    /// that had handed over in the meantime.
    #[test]
    fn a_late_certificate_and_a_hand_over_leave_the_next_checkpoint_open() {
        let params = params::LdfParams::for_chain(1);
        let (iv, epoch) = (params.checkpoint_blocks, params.epoch_blocks());
        // The checkpoint that commits the next sets, and the one after it.
        let (first, second) = (epoch - iv, epoch);
        let mut old = lanes_in_era(3, epoch / 3, first);
        // Nobody of the sets that take over has signed before.
        let mut new = lanes_in_era(6, epoch / 3, second);
        new.a.members.retain(|id, _| old.a.get(id).is_none());
        new.b.members.retain(|id, _| old.b.get(id).is_none());
        new.sa.retain(|(id, _)| old.a.get(id).is_none());
        new.sb.retain(|(id, _)| old.b.get(id).is_none());
        let (mut s, mut w) = state_with(&old);
        w.members.extend(state_with(&new).1.members);
        s.pending_sets = Some(PendingSets {
            checkpoint: first,
            lane_a: new.a.clone(),
            committee: new.b.clone(),
            seats: Vec::new(),
        });
        s.track_open_checkpoints(first, 1);
        s.track_open_checkpoints(second, 1);
        // Both are signed before any block carries a certificate.
        let sub = subject(&old, first, 1);
        let one = certify(&mut old, sub, 2, 2);
        let sub = subject(&old, second, 2);
        let two = certify(&mut old, sub.clone(), 2, 2);
        let block = |s: &mut LdfState, w: &mut WorkLaneState, height, cert: &LdfCertificate| {
            let view = BlockCertificateView {
                chain_id: 1,
                height,
                digest: Some(cert.digest()),
                certificate: Some(cert),
            };
            let recorded = s.apply_block_certificate(w, &view, |_| Some(cert.subject.block_hash));
            let rotated = s.maybe_rotate(height, 1);
            s.track_open_checkpoints(height, 1);
            recorded.map(|_| rotated)
        };
        assert_eq!(block(&mut s, &mut w, second + 1, &one), Ok(true));
        assert_eq!(s.sets_at(second), (&old.a, &old.b));
        assert_eq!(s.sets_at(second + iv), (&new.a, &new.b));
        assert_eq!(s.prev_certificate_at(second), [0; 32]);
        // The state root commits to both.
        let mut forgets = s.clone();
        forgets.retired_sets = None;
        assert_ne!(forgets.root(), s.root());
        forgets = s.clone();
        forgets.open_checkpoints.clear();
        assert_ne!(forgets.root(), s.root());
        // The next checkpoint names the certificate on the chain at its block,
        // not a later one, and only the sets of its block sign it.
        assert_eq!(block(&mut s, &mut w, second + iv, &two), Ok(false));
        assert_eq!(s.final_height, second);
        // It was the last one of the old sets, and the chain goes on.
        assert_eq!(s.retired_sets, None);
        assert_eq!(s.open_checkpoints.len(), 1);
        assert_eq!(s.prev_certificate_at(second + iv), two.digest());
        let mut sub = subject(&new, second + iv, 3);
        sub.prev_certificate = one.digest();
        let skips = certify(&mut new, sub.clone(), 2, 2);
        assert_eq!(
            s.clone().apply_certificate(&skips, &mut w.clone(), P),
            Err(LdfError::ChainBroken)
        );
    }

    /// A member that attested a checkpoint can be slashed, withdraw or spend
    /// a much higher leaf before a block carries the certificate. The state
    /// refuses the whole certificate then, so the producer carries the rest of
    /// it while that is a quorum, and none once it is not.
    #[test]
    fn a_certificate_is_carried_without_the_signers_the_state_refuses() {
        let mut l = lanes(4);
        let (state, work) = state_with(&l);
        let cert = {
            let sub = subject(&l, 10, 1);
            certify(&mut l, sub, 4, 4)
        };
        let ids: Vec<_> = l.b.members.keys().copied().collect();
        let accepts = |cert: &LdfCertificate, work: &WorkLaneState| {
            state
                .clone()
                .apply_certificate(cert, &mut work.clone(), P)
                .is_ok()
        };
        assert_eq!(
            state.carriable_certificate(&cert, &work, P),
            Some(cert.clone())
        );
        assert!(accepts(&cert, &work));

        let mut gone = work.clone();
        assert!(gone.end_membership(&ids[0]).is_some());
        assert!(!accepts(&cert, &gone));
        let kept = state.carriable_certificate(&cert, &gone, P).unwrap();
        assert_eq!(kept.lane_a, cert.lane_a);
        assert_eq!(kept.lane_b.len(), 3);
        assert!(kept.lane_b.iter().all(|att| att.member != ids[0]));
        assert!(accepts(&kept, &gone));

        let mut ahead = work.clone();
        ahead.members.get_mut(&ids[1]).unwrap().last_leaf = Some(500);
        assert!(!accepts(&cert, &ahead));
        let kept = state.carriable_certificate(&cert, &ahead, P).unwrap();
        assert!(kept.lane_b.iter().all(|att| att.member != ids[1]));
        assert!(accepts(&kept, &ahead));

        // Two of four are no two thirds.
        assert!(gone.end_membership(&ids[1]).is_some());
        assert_eq!(state.carriable_certificate(&cert, &gone, P), None);
        // An exit keeps the leaf record, so its signature still counts.
        let mut leaving = work;
        assert!(leaving.exit(&ids[0], 9));
        assert_eq!(
            state.carriable_certificate(&cert, &leaving, P),
            Some(cert.clone())
        );
        assert!(accepts(&cert, &leaving));
    }

    #[test]
    fn a_certificate_chain_and_a_deep_lock_apply() {
        let mut l = lanes_with_window(3, 1);
        let (mut s, mut w) = state_with(&l);
        let c1 = {
            let s = subject(&l, 4, 1);
            certify(&mut l, s, 2, 2)
        };
        let d1 = s.apply_certificate(&c1, &mut w, P).unwrap();
        assert_eq!(s.final_height, 4);
        // A checkpoint between two deep lock heights asks for no deep lock.
        assert!(s.pending_deep_lock.is_none());
        assert!(w.members.values().filter(|m| m.last_leaf.is_some()).count() == 2);
        // A certificate that does not chain to the last one is refused.
        let broken = {
            let s = subject(&l, 5, 2);
            certify(&mut l, s, 2, 2)
        };
        assert_eq!(
            s.apply_certificate(&broken, &mut w, P),
            Err(LdfError::ChainBroken)
        );
        let mut s2 = subject(&l, 6, 3);
        s2.prev_certificate = d1;
        let c2 = certify(&mut l, s2, 2, 2);
        s.apply_certificate(&c2, &mut w, P).unwrap();
        assert_eq!(s.final_height, 6);

        let first = DeepLock {
            certificate: c1.clone(),
            previous: None,
            bridge: Vec::new(),
        };
        // The deep lock's checkpoint must be one whose certificate the state
        // recorded.
        assert_eq!(s.apply_deep_lock(&first, 4, P).map(|_| ()), Ok(()));
        assert_eq!(s.header_view().deep_lock_digest, first.digest());
        let unrecorded = DeepLock {
            certificate: broken,
            previous: Some(first.digest()),
            bridge: Vec::new(),
        };
        assert!(matches!(
            s.apply_deep_lock(&unrecorded, 5, P),
            Err(LdfError::DeepLockNotFinal(5))
        ));
    }

    #[test]
    fn the_root_names_who_signed_an_echo_and_the_row_a_member_is_filed_under() {
        let mut l = lanes(3);
        let (s, _) = state_with(&l);
        let root = s.root();
        let mut echoed = s.clone();
        echoed.echo_signers.insert((10, 7), Vec::new());
        assert_eq!(echoed.root(), root, "an unsigned echo names nobody");
        echoed.echo_signers.insert((10, 7), vec![([1; 32], 5)]);
        let signed = echoed.root();
        assert_ne!(signed, root);
        for (key, signers) in [
            ((10, 7), vec![([2; 32], 5)]),
            ((10, 7), vec![([1; 32], 6)]),
            ((10, 7), vec![([1; 32], 5), ([2; 32], 5)]),
            ((10, 8), vec![([1; 32], 5)]),
        ] {
            let mut other = s.clone();
            other.echo_signers.insert(key, signers);
            assert_ne!(other.root(), signed);
        }

        let before = l.a.root();
        let (id, member) = l.a.members.pop_first().unwrap();
        l.a.members.insert([0xEE; 32], member);
        assert_ne!(l.a.root(), before, "{id:?} is looked up by another key");
    }

    #[test]
    fn a_deep_lock_verifies_against_the_sets_that_certified_it_and_bridges_to_the_next() {
        use crate::consensus::ldf::sig::LaneSigner;
        let interval = params::LdfParams::for_chain(1).deep_lock_interval;
        // Lane A keys must reach height `2 * interval` within their era.
        let window = interval / 3;
        let mut l = lanes_in_era(3, window, interval - 2);
        // The committee's era ends between the two deep locks: its members
        // sign the bridge with the keys of the next one.
        let mut heirs: Vec<([u8; 32], LaneSigner)> = Vec::new();
        for (i, member) in (1u8..).zip(l.b.members.values_mut()) {
            let signer = LaneSigner::lms_in_era(
                budlum_budl::lms::LmsHeight::H5,
                [0x60 | i; 32],
                [0x60 | i; 16],
                2 * interval - 2,
                None,
            );
            member.next = Some(signer.key());
            heirs.push((member.id, signer));
        }
        let (mut s, mut w) = state_with(&l);
        let c1 = {
            let subject = subject(&l, interval, 1);
            certify(&mut l, subject, 2, 2)
        };
        let d1 = s.apply_certificate(&c1, &mut w, P).unwrap();
        let pending = s.pending_deep_lock.clone().unwrap();
        assert_eq!(pending.height, interval);
        assert_eq!(pending.subject, c1.subject.digest());
        // The first deep lock has no bridge to sign.
        assert!(s.deep_lock_bridge().is_none());

        // The lanes rotate before the record arrives.
        let mut next = lanes_in_era(4, window, 2 * interval - 2);
        s.rotate_lanes(next.a.clone(), next.b.clone(), Vec::new());
        for m in next.b.members.values() {
            w.members.entry(m.id).or_insert_with(|| WorkMember {
                bond: 10_000,
                key: m.key.clone(),
                hcle_commitment: [0; 32],
                last_leaf: None,
                recent_leaves: Vec::new(),
                work_credit: 0,
                joined_epoch: 0,
                standby: None,
            });
        }
        let first = DeepLock {
            certificate: c1,
            previous: None,
            bridge: Vec::new(),
        };
        s.apply_deep_lock(&first, interval, P).unwrap();
        assert!(s.pending_deep_lock.is_none());
        assert_eq!(s.deep_lock_committee.as_ref(), Some(&l.b));
        // A file that keeps the lock and names another committee, or none, as
        // its signer has the same root and would pass the next bridge.
        assert_eq!(s.check_read_back(), Ok(()));
        for committee in [None, Some(next.b.clone())] {
            let edited = LdfState {
                deep_lock_committee: committee,
                ..s.clone()
            };
            assert_eq!(edited.root(), s.root());
            assert!(edited.check_read_back().is_err());
        }

        // The next deep lock checkpoint, certified by the new lanes.
        let mut s2 = subject(&next, interval * 2, 2);
        s2.prev_certificate = d1;
        let c2 = certify(&mut next, s2, 3, 3);
        s.apply_certificate(&c2, &mut w, P).unwrap();
        let (height, message, committee) = s.deep_lock_bridge().unwrap();
        assert_eq!(height, interval * 2);
        assert_eq!(committee, &l.b);
        let unbridged = DeepLock {
            certificate: c2.clone(),
            previous: Some(first.digest()),
            bridge: Vec::new(),
        };
        assert!(s.apply_deep_lock(&unbridged, interval, P).is_err());
        // Two of the three old committee members sign the hand-over, at the
        // slot after the checkpoint: the checkpoint's own leaf belongs to
        // the attestation.
        let mut bridge_at = |slot: u64| {
            let bridge = heirs
                .iter_mut()
                .take(2)
                .map(|(id, signer)| certificate::LaneAttestation {
                    member: *id,
                    signature: signer.sign(slot, &message).unwrap(),
                })
                .collect();
            DeepLock {
                certificate: c2.clone(),
                previous: Some(first.digest()),
                bridge,
            }
        };
        let on_the_checkpoint = bridge_at(height);
        assert!(matches!(
            s.apply_deep_lock(&on_the_checkpoint, interval, P),
            Err(LdfError::DeepLock(deep_lock::DeepLockError::Bridge(
                CertificateError::BadSignature { .. }
            )))
        ));
        let second = bridge_at(height + 1);
        s.apply_deep_lock(&second, interval, P).unwrap();
        assert_eq!(s.header_view().deep_lock_digest, second.digest());
        assert_eq!(s.deep_lock_committee.as_ref(), Some(&next.b));
    }
}
