//! The post-quantum canonical source of state recovery, bound to the three
//! levels of locked dual finality.
//!
//! WIRING: wired - `Blockchain` keeps one [`PqCanonicalSource`]; the node
//! runtime's health tick (`src/chain/state_recovery/tick.rs`) reads canonical
//! commitments and seal ids only from it. The chain does not produce LDF
//! artefacts yet (the two lanes are not the live finality path), so no stage
//! has an entry on a running node: `canonical` answers `None` and the tick
//! alarms instead of reverting. That is the closed answer for a level that is
//! not running. Each `accept_*` door verifies its input with the LDF library
//! and is pinned by this file's tests.
//!
//! # What counts as canonical
//!
//! A recovery stage is trusted through a seal, and a seal is trusted only
//! when a hash-based signature family stands behind it:
//!
//! - **Polyp**: the deep lock ([`crate::ldf::deep_lock`]). The first record
//!   must start the chain of deep locks (a zero `previous`) and carry its own
//!   quorum in both lanes; every later record is taken only through the
//!   bridge rule. A record without a bridge is refused: the interval's
//!   epoch-end blobs are needed, and the source does not guess. The
//!   commitment is the record digest.
//! - **Ephyra**: the LDF certificate of a checkpoint, verified against the
//!   lane sets with every opening. The commitment is the checkpoint hash.
//! - **Medusa**: the block lock, verified against its context (rank, sealed
//!   digest, ladder, LMS signature). The commitment is the locked block hash.
//!
//! A source that is signed only classically, or not signed, is never counted.
//! Every `accept_*` call verifies its input again; the source trusts no
//! caller's word for a seal.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::chain::state_recovery::stage::Stage;
use crate::crypto::scheme::{SchemeFamily, SchemeId};
use crate::ldf::cert::{LdfCertificate, SampledOpening, SigningMember, WorkSeat};
use crate::ldf::deep_lock::{DeepLockRecord, LightClient};
use crate::ldf::lock::{
    check_parent_lock_fields, verify_lock, BlockLock, LockContext, ParentLockFields,
};
use crate::ldf::vote::VoteOpening;
use crate::ldf::LdfError;

/// Checkpoint certificates the source keeps.
pub const MAX_CERTIFICATE_ENTRIES: usize = 1_024;

/// Block locks the source keeps: a recovery never looks further back than
/// the latest certificate, and the bound keeps memory fixed.
pub const MAX_LOCK_ENTRIES: usize = 4_096;

/// Which LDF level stands behind a stage commitment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SealKind {
    /// The hourly deep lock (Polyp).
    DeepLock,
    /// The LDF certificate of a checkpoint (Ephyra).
    LdfCertificate,
    /// The block lock (Medusa).
    BlockLock,
}

impl SealKind {
    /// The stage a seal of this kind can anchor.
    #[must_use]
    pub const fn stage(self) -> Stage {
        match self {
            Self::DeepLock => Stage::Polyp,
            Self::LdfCertificate => Stage::Ephyra,
            Self::BlockLock => Stage::Medusa,
        }
    }

    /// The signature schemes that stand behind a seal of this kind: both lanes
    /// for a certificate and a deep lock, the work lane's LMS for a lock.
    #[must_use]
    pub const fn schemes(self) -> &'static [SchemeId] {
        match self {
            Self::DeepLock | Self::LdfCertificate => {
                &[SchemeId::BPQS2_L5_H24, SchemeId::LMS_SHA256_M32_H20_W8]
            }
            Self::BlockLock => &[SchemeId::LMS_SHA256_M32_H20_W8],
        }
    }
}

/// The identity of the seal behind a stage commitment: its kind, the height it
/// seals and the signature schemes that signed it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealId {
    /// The kind of seal.
    pub kind: SealKind,
    /// The height the seal commits.
    pub height: u64,
    /// The wire identifiers of the schemes behind it, sorted and distinct
    /// (`SchemeId` carries no serde impl; the code is its wire form).
    pub schemes: Vec<u16>,
}

impl SealId {
    /// A seal id with the scheme set sorted and deduplicated.
    #[must_use]
    pub fn new(kind: SealKind, height: u64, schemes: &[SchemeId]) -> Self {
        let mut schemes: Vec<u16> = schemes.iter().map(|scheme| scheme.0).collect();
        schemes.sort_unstable();
        schemes.dedup();
        Self {
            kind,
            height,
            schemes,
        }
    }

    /// Whether a hash-based signature family is part of the seal. A classical
    /// component may sit next to it (the BLS aggregate), never alone, and no
    /// lattice signature is part of finality.
    #[must_use]
    pub fn is_post_quantum(&self) -> bool {
        self.schemes.iter().any(|code| {
            matches!(
                SchemeId(*code).info().map(|info| info.family),
                Some(SchemeFamily::Hash)
            )
        })
    }

    /// Whether a hash family of the seal still verifies under the scheme
    /// statuses of the chain. A quantum alarm that takes a family to
    /// `Disabled` kills every seal that only that family stood behind, and
    /// state recovery then descends to the next safe seal.
    #[must_use]
    pub fn is_live(&self, registry: &crate::crypto::scheme::SchemeStatusRegistry) -> bool {
        self.schemes.iter().any(|code| {
            let scheme = SchemeId(*code);
            matches!(
                scheme.info().map(|info| info.family),
                Some(SchemeFamily::Hash)
            ) && registry.scheme_verifies(scheme)
        })
    }

    /// Whether the seal is one a reversion or growth into `stage` at `height`
    /// may rest on: the kind belongs to the stage, the height is the stage
    /// height and a hash family stands behind it.
    #[must_use]
    pub fn anchors(&self, stage: Stage, height: u64) -> bool {
        self.kind.stage() == stage && self.height == height && self.is_post_quantum()
    }
}

/// Why the source refused a seal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceError {
    /// The LDF library refused the artefact.
    Ldf(LdfError),
    /// The first deep lock the source sees must start the chain.
    NotChained,
    /// The seal is not newer than the one held.
    NotNewer { height: u64, held: u64 },
    /// The seal belongs to another chain.
    WrongChain { expected: u64, got: u64 },
    /// The lock a child header names is not the Medusa commitment held at
    /// its height.
    NotHeld { height: u64 },
}

impl std::fmt::Display for SourceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ldf(error) => write!(f, "refused by locked dual finality: {error}"),
            Self::NotChained => write!(
                f,
                "the first deep lock must start the chain of deep locks; sync from the start"
            ),
            Self::NotNewer { height, held } => {
                write!(f, "seal at height {height} is not newer than {held}")
            }
            Self::WrongChain { expected, got } => {
                write!(f, "seal is for chain {got}, this is chain {expected}")
            }
            Self::NotHeld { height } => write!(
                f,
                "the parent lock at height {height} is not the block lock this source holds"
            ),
        }
    }
}

impl std::error::Error for SourceError {}

impl From<LdfError> for SourceError {
    fn from(error: LdfError) -> Self {
        Self::Ldf(error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    commitment: [u8; 32],
    seal: SealId,
}

/// The seals state recovery may trust, keyed by stage and height.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqCanonicalSource {
    chain_id: u64,
    deep_lock: Option<(LightClient, Entry)>,
    certificates: BTreeMap<u64, Entry>,
    locks: BTreeMap<u64, Entry>,
}

impl PqCanonicalSource {
    /// An empty source for `chain_id`: nothing is canonical yet.
    #[must_use]
    pub fn new(chain_id: u64) -> Self {
        Self {
            chain_id,
            deep_lock: None,
            certificates: BTreeMap::new(),
            locks: BTreeMap::new(),
        }
    }

    /// Take a deep lock. The first one must start the chain (a zero
    /// `previous`) and carry its own quorum in both lanes; a later one is
    /// taken only when it bridges from the record held. Its digest becomes the
    /// Polyp commitment.
    ///
    /// # Errors
    ///
    /// [`SourceError::NotChained`], [`SourceError::WrongChain`],
    /// [`SourceError::NotNewer`] or the LDF refusal (no bridge included).
    ///
    /// WIRING: the doors are fed once the chain produces LDF artefacts; see the module note.
    pub fn accept_deep_lock(&mut self, record: DeepLockRecord) -> Result<(), SourceError> {
        if record.certificate.chain_id != self.chain_id {
            return Err(SourceError::WrongChain {
                expected: self.chain_id,
                got: record.certificate.chain_id,
            });
        }
        let height = record.certificate.checkpoint_height;
        let entry = Entry {
            commitment: record.digest(),
            seal: SealId::new(SealKind::DeepLock, height, SealKind::DeepLock.schemes()),
        };
        match self.deep_lock.as_mut() {
            None => {
                if record.previous != [0u8; 32] {
                    return Err(SourceError::NotChained);
                }
                record.verify_self(self.chain_id)?;
                self.deep_lock = Some((LightClient::new(record, self.chain_id), entry));
            }
            Some((client, held)) => {
                if height <= held.seal.height {
                    return Err(SourceError::NotNewer {
                        height,
                        held: held.seal.height,
                    });
                }
                client.advance(record)?;
                *held = entry;
            }
        }
        Ok(())
    }

    /// Take the LDF certificate of a checkpoint after verifying it against the
    /// lane sets and its openings. The checkpoint hash becomes the Ephyra
    /// commitment of its height.
    ///
    /// # Errors
    ///
    /// [`SourceError::WrongChain`] or the LDF refusal (a single-lane
    /// certificate included).
    ///
    /// WIRING: the doors are fed once the chain produces LDF artefacts; see the module note.
    pub fn accept_ldf_certificate(
        &mut self,
        certificate: &LdfCertificate,
        signing: &[SigningMember],
        committee: &[WorkSeat],
        openings: &BTreeMap<u32, VoteOpening>,
        bls_enabled: bool,
    ) -> Result<(), SourceError> {
        if certificate.chain_id != self.chain_id {
            return Err(SourceError::WrongChain {
                expected: self.chain_id,
                got: certificate.chain_id,
            });
        }
        certificate.verify_structure(self.chain_id, signing, committee, bls_enabled)?;
        certificate.verify_openings(signing, openings)?;
        self.insert_certificate(certificate);
        Ok(())
    }

    /// Take the LDF certificate of a checkpoint the way a D2 node does: the
    /// structure against the lane sets, then a random sample of openings
    /// with their commitment paths instead of every opening. The sample is
    /// drawn by the caller from its own seed
    /// ([`crate::ldf::cert::sample_indices`]), so the aggregator cannot know
    /// which openings are checked.
    ///
    /// # Errors
    ///
    /// [`SourceError::WrongChain`] or the LDF refusal (a single-lane
    /// certificate, a sampled index outside the bitmap, an invalid opening or
    /// a path that misses the root).
    ///
    /// WIRING: the doors are fed once the chain produces LDF artefacts; see the module note.
    pub fn accept_sampled_ldf_certificate(
        &mut self,
        certificate: &LdfCertificate,
        signing: &[SigningMember],
        committee: &[WorkSeat],
        sample: &[SampledOpening],
        bls_enabled: bool,
    ) -> Result<(), SourceError> {
        if certificate.chain_id != self.chain_id {
            return Err(SourceError::WrongChain {
                expected: self.chain_id,
                got: certificate.chain_id,
            });
        }
        if sample.is_empty() {
            return Err(SourceError::Ldf(LdfError::Cert(
                "an empty sample checks nothing",
            )));
        }
        certificate.verify_structure(self.chain_id, signing, committee, bls_enabled)?;
        certificate.verify_sample(signing, sample)?;
        self.insert_certificate(certificate);
        Ok(())
    }

    fn insert_certificate(&mut self, certificate: &LdfCertificate) {
        let mut schemes = SealKind::LdfCertificate.schemes().to_vec();
        if certificate.bls_bitmap.is_some() {
            schemes.push(SchemeId::BLS12381_MINSIG);
        }
        let height = certificate.checkpoint_height;
        self.certificates.insert(
            height,
            Entry {
                commitment: certificate.checkpoint_hash,
                seal: SealId::new(SealKind::LdfCertificate, height, &schemes),
            },
        );
        while self.certificates.len() > MAX_CERTIFICATE_ENTRIES {
            self.certificates.pop_first();
        }
    }

    /// Take a block lock after verifying it against its context. The locked
    /// block hash becomes the Medusa commitment of its height.
    ///
    /// # Errors
    ///
    /// [`SourceError::WrongChain`] or the LDF refusal.
    ///
    /// WIRING: the doors are fed once the chain produces LDF artefacts; see the module note.
    pub fn accept_block_lock(
        &mut self,
        lock: &BlockLock,
        context: &LockContext<'_>,
    ) -> Result<(), SourceError> {
        if lock.chain_id != self.chain_id {
            return Err(SourceError::WrongChain {
                expected: self.chain_id,
                got: lock.chain_id,
            });
        }
        verify_lock(lock, context)?;
        self.locks.insert(
            lock.height,
            Entry {
                commitment: lock.block_hash,
                seal: SealId::new(
                    SealKind::BlockLock,
                    lock.height,
                    SealKind::BlockLock.schemes(),
                ),
            },
        );
        while self.locks.len() > MAX_LOCK_ENTRIES {
            self.locks.pop_first();
        }
        Ok(())
    }

    /// Whether a child header's parent-lock fields follow the lock this
    /// source holds (R5 and R6). With `parent_lock`, the lock must be the
    /// Medusa commitment held at its height and the header must bind it;
    /// without one, the child is provisional and must say so.
    ///
    /// # Errors
    ///
    /// [`SourceError::WrongChain`], [`SourceError::NotHeld`] or the LDF
    /// refusal naming the broken rule.
    ///
    /// WIRING: the doors are fed once the chain produces LDF artefacts; see the module note.
    pub fn child_header_follows(
        &self,
        fields: &ParentLockFields,
        parent_lock: Option<&BlockLock>,
        round: u32,
        provisional_min_round: u32,
    ) -> Result<(), SourceError> {
        if let Some(lock) = parent_lock {
            if lock.chain_id != self.chain_id {
                return Err(SourceError::WrongChain {
                    expected: self.chain_id,
                    got: lock.chain_id,
                });
            }
            if self.canonical(Stage::Medusa, lock.height) != Some(lock.block_hash) {
                return Err(SourceError::NotHeld {
                    height: lock.height,
                });
            }
        }
        check_parent_lock_fields(fields, parent_lock, round, provisional_min_round)?;
        Ok(())
    }

    /// Forget the certificates and locks above `height` (a reorg dropped
    /// them). A deep lock is never forgotten: nothing reorganises below it.
    ///
    /// WIRING: the reorg path calls it once locks enter the source; see the module note.
    pub fn forget_above(&mut self, height: u64) {
        let above = height.saturating_add(1);
        self.certificates.split_off(&above);
        self.locks.split_off(&above);
    }

    fn entry(&self, stage: Stage, height: u64) -> Option<&Entry> {
        match stage {
            Stage::Polyp => self
                .deep_lock
                .as_ref()
                .map(|(_, entry)| entry)
                .filter(|entry| entry.seal.height == height),
            Stage::Ephyra => self.certificates.get(&height),
            Stage::Medusa => self.locks.get(&height),
        }
    }

    /// The canonical commitment of `stage` at `height`, `None` when no
    /// hash-based seal stands behind it.
    #[must_use]
    pub fn canonical(&self, stage: Stage, height: u64) -> Option<[u8; 32]> {
        self.entry(stage, height).map(|entry| entry.commitment)
    }

    /// The seal behind the commitment of `stage` at `height`.
    #[must_use]
    pub fn seal(&self, stage: Stage, height: u64) -> Option<SealId> {
        self.entry(stage, height).map(|entry| entry.seal.clone())
    }

    /// The greatest height `stage` has a seal for.
    #[must_use]
    pub fn latest_height(&self, stage: Stage) -> Option<u64> {
        match stage {
            Stage::Polyp => self.deep_lock.as_ref().map(|(_, entry)| entry.seal.height),
            Stage::Ephyra => self.certificates.keys().next_back().copied(),
            Stage::Medusa => self.locks.keys().next_back().copied(),
        }
    }

    /// The greatest height at or below `limit` that `stage` has a seal for.
    #[must_use]
    pub fn latest_at_or_below(&self, stage: Stage, limit: u64) -> Option<u64> {
        match stage {
            Stage::Polyp => self.latest_height(stage).filter(|height| *height <= limit),
            Stage::Ephyra => self
                .certificates
                .range(..=limit)
                .next_back()
                .map(|(h, _)| *h),
            Stage::Medusa => self.locks.range(..=limit).next_back().map(|(h, _)| *h),
        }
    }
}

/// A post-quantum seal id for the stage at `height`, for tests that need a
/// snapshot the ledger accepts.
#[cfg(test)]
pub(crate) fn test_seal(stage: Stage, height: u64) -> SealId {
    let kind = match stage {
        Stage::Polyp => SealKind::DeepLock,
        Stage::Ephyra => SealKind::LdfCertificate,
        Stage::Medusa => SealKind::BlockLock,
    };
    SealId::new(kind, height, kind.schemes())
}

/// `snapshot` with the post-quantum seal of its stage and height.
#[cfg(test)]
pub(crate) fn sealed(
    mut snapshot: crate::chain::state_recovery::stage::StageSnapshot,
) -> crate::chain::state_recovery::stage::StageSnapshot {
    snapshot.seal = Some(test_seal(snapshot.stage, snapshot.height));
    snapshot
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::poh::ladder_seed;
    use crate::ldf::lock::LaneFlags;
    use crate::ldf::tests::{
        certify, d2_sample, four_and_four, lock_for, members, record, seats, signing_validator,
        small_ladder, work_member, SigningValidator, WorkMember, CHAIN,
    };

    #[test]
    fn the_seal_id_needs_a_hash_family() {
        let bls_only = SealId::new(SealKind::LdfCertificate, 10, &[SchemeId::BLS12381_MINSIG]);
        assert!(!bls_only.is_post_quantum());
        let lattice = SealId::new(SealKind::LdfCertificate, 10, &[SchemeId::ML_DSA_87]);
        assert!(
            !lattice.is_post_quantum(),
            "no lattice signature is part of finality"
        );
        let lanes = SealId::new(
            SealKind::LdfCertificate,
            10,
            SealKind::LdfCertificate.schemes(),
        );
        assert!(lanes.is_post_quantum());
        assert!(lanes.anchors(Stage::Ephyra, 10));
        assert!(!lanes.anchors(Stage::Polyp, 10));
        assert!(!lanes.anchors(Stage::Ephyra, 11));
    }

    #[test]
    fn a_seal_dies_with_its_only_family() {
        use crate::crypto::scheme::{SchemeStatus, SchemeStatusRegistry, TransitionSource};
        let mut registry = SchemeStatusRegistry::genesis();
        let lock = SealId::new(SealKind::BlockLock, 5, SealKind::BlockLock.schemes());
        let cert = SealId::new(
            SealKind::LdfCertificate,
            5,
            SealKind::LdfCertificate.schemes(),
        );
        assert!(lock.is_live(&registry) && cert.is_live(&registry));
        for to in [SchemeStatus::Deprecated, SchemeStatus::Disabled] {
            registry
                .transition_scheme(
                    SchemeId::LMS_SHA256_M32_H20_W8,
                    to,
                    TransitionSource::CanaryAlarm,
                )
                .expect("one rung forward");
        }
        assert!(!lock.is_live(&registry), "the lock rests on LMS alone");
        assert!(
            cert.is_live(&registry),
            "the certificate keeps the signing lane's family"
        );
    }

    #[test]
    fn an_empty_source_answers_closed_for_every_level() {
        let source = PqCanonicalSource::new(CHAIN);
        for stage in [Stage::Polyp, Stage::Ephyra, Stage::Medusa] {
            assert_eq!(source.canonical(stage, 10), None);
            assert_eq!(source.seal(stage, 10), None);
            assert_eq!(source.latest_height(stage), None);
        }
    }

    #[test]
    fn deep_locks_enter_only_from_the_start_and_through_the_bridge() {
        let (mut set, mut committee) = four_and_four();
        let first = record(&mut set, &mut committee, 10, [0; 32]);
        let second = record(&mut set, &mut committee, 20, first.digest());

        let mut late = PqCanonicalSource::new(CHAIN);
        assert_eq!(
            late.accept_deep_lock(second.clone()),
            Err(SourceError::NotChained),
            "a record that does not start the chain needs the chain before it"
        );

        let mut source = PqCanonicalSource::new(CHAIN);
        source
            .accept_deep_lock(first.clone())
            .expect("first deep lock");
        assert_eq!(source.canonical(Stage::Polyp, 10), Some(first.digest()));
        source.accept_deep_lock(second.clone()).expect("bridged");
        assert_eq!(source.canonical(Stage::Polyp, 20), Some(second.digest()));
        assert_eq!(source.canonical(Stage::Polyp, 10), None);
        assert!(matches!(
            source.accept_deep_lock(first),
            Err(SourceError::NotNewer { .. })
        ));

        let mut new_set: Vec<SigningValidator> =
            (20..24).map(|n| signing_validator(n, 0, 0)).collect();
        let mut new_committee: Vec<WorkMember> = (20..24).map(work_member).collect();
        let unbridged = record(&mut new_set, &mut new_committee, 30, second.digest());
        assert!(
            matches!(
                source.accept_deep_lock(unbridged),
                Err(SourceError::Ldf(LdfError::DeepLock(_)))
            ),
            "without a bridge the epoch-end blobs are needed"
        );
        assert_eq!(source.latest_height(Stage::Polyp), Some(20));
    }

    #[test]
    fn a_verified_certificate_is_the_ephyra_source_and_a_single_lane_one_is_not() {
        let (mut set, mut committee) = four_and_four();
        let signing = members(&set);
        let seats = seats(&committee);
        let (cert, openings) = certify(&mut set, &mut committee, &[0, 1, 2], &[0, 1, 2], 8, false);
        let mut source = PqCanonicalSource::new(CHAIN);
        source
            .accept_ldf_certificate(&cert, &signing, &seats, &openings, false)
            .expect("both lanes at quorum");
        assert_eq!(
            source.canonical(Stage::Ephyra, 8),
            Some(cert.checkpoint_hash)
        );

        let mut single = cert.clone();
        single.checkpoint_height = 9;
        single.attestations.clear();
        assert!(source
            .accept_ldf_certificate(&single, &signing, &seats, &openings, false)
            .is_err());
        assert_eq!(source.canonical(Stage::Ephyra, 9), None);

        let mut foreign = cert;
        foreign.chain_id = CHAIN + 1;
        assert!(matches!(
            source.accept_ldf_certificate(&foreign, &signing, &seats, &openings, false),
            Err(SourceError::WrongChain { .. })
        ));
        source.forget_above(7);
        assert_eq!(source.canonical(Stage::Ephyra, 8), None);
    }

    #[test]
    fn a_verified_block_lock_is_the_medusa_source() {
        let mut leader = work_member(2);
        let parent = ladder_seed(CHAIN, &[0; 32]);
        let header = b"header bytes of block 5".to_vec();
        let lock = lock_for(&mut leader, 2, 0, &header, parent);
        let ranked = [2u32, 0, 1];
        let context = LockContext {
            chain_id: CHAIN,
            ladder: small_ladder(),
            parent_tip: parent,
            header_bytes: &header,
            proposal_commit: [3; 32],
            block_hash: [5; 32],
            signer_key: &leader.pk,
            ranked_candidates: &ranked,
            max_ranks: 3,
        };
        let mut source = PqCanonicalSource::new(CHAIN);
        let mut forged = lock.clone();
        forged.rank = 1;
        assert!(source.accept_block_lock(&forged, &context).is_err());
        assert_eq!(source.canonical(Stage::Medusa, 5), None);
        source
            .accept_block_lock(&lock, &context)
            .expect("valid lock");
        assert_eq!(source.canonical(Stage::Medusa, 5), Some([5; 32]));
        assert_eq!(source.latest_at_or_below(Stage::Medusa, 4), None);
        assert_eq!(source.latest_at_or_below(Stage::Medusa, 9), Some(5));
    }

    #[test]
    fn a_sampled_certificate_is_the_ephyra_source_and_an_empty_sample_is_not() {
        let (mut set, mut committee) = four_and_four();
        let signing = members(&set);
        let seats = seats(&committee);
        let (cert, openings) = certify(&mut set, &mut committee, &[0, 1, 2], &[0, 1, 2], 8, false);
        let sample = d2_sample(&set, &cert, &openings, &[9; 32], 2);
        let mut source = PqCanonicalSource::new(CHAIN);
        assert!(source
            .accept_sampled_ldf_certificate(&cert, &signing, &seats, &[], false)
            .is_err());
        let mut broken = sample.clone();
        if let Some(first) = broken.first_mut() {
            first.commit[0] ^= 1;
        }
        assert!(source
            .accept_sampled_ldf_certificate(&cert, &signing, &seats, &broken, false)
            .is_err());
        assert_eq!(source.canonical(Stage::Ephyra, 8), None);
        source
            .accept_sampled_ldf_certificate(&cert, &signing, &seats, &sample, false)
            .expect("both lanes at quorum and a sound sample");
        assert_eq!(
            source.canonical(Stage::Ephyra, 8),
            Some(cert.checkpoint_hash)
        );
    }

    #[test]
    fn a_child_header_follows_only_the_held_lock() {
        let mut leader = work_member(2);
        let parent = ladder_seed(CHAIN, &[0; 32]);
        let header = b"header bytes of block 5".to_vec();
        let lock = lock_for(&mut leader, 2, 0, &header, parent);
        let ranked = [2u32, 0, 1];
        let context = LockContext {
            chain_id: CHAIN,
            ladder: small_ladder(),
            parent_tip: parent,
            header_bytes: &header,
            proposal_commit: [3; 32],
            block_hash: [5; 32],
            signer_key: &leader.pk,
            ranked_candidates: &ranked,
            max_ranks: 3,
        };
        let child = ParentLockFields {
            parent_lock_hash: lock.digest(),
            ladder_index: lock.tip().index,
            ladder_value: lock.tip().value,
            lane_flags: LaneFlags(0),
        };
        let mut source = PqCanonicalSource::new(CHAIN);
        assert_eq!(
            source.child_header_follows(&child, Some(&lock), 0, 2),
            Err(SourceError::NotHeld { height: 5 })
        );
        source
            .accept_block_lock(&lock, &context)
            .expect("valid lock");
        assert_eq!(
            source.child_header_follows(&child, Some(&lock), 0, 2),
            Ok(())
        );

        let mut unbound = child;
        unbound.parent_lock_hash = [0; 32];
        assert!(source
            .child_header_follows(&unbound, Some(&lock), 0, 2)
            .is_err());

        let provisional = ParentLockFields {
            parent_lock_hash: [0; 32],
            ladder_index: 0,
            ladder_value: [0; 32],
            lane_flags: LaneFlags(LaneFlags::PROVISIONAL),
        };
        assert!(source
            .child_header_follows(&provisional, None, 1, 2)
            .is_err());
        assert_eq!(
            source.child_header_follows(&provisional, None, 2, 2),
            Ok(())
        );
    }
}
