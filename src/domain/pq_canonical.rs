//! The post-quantum canonical source of state recovery.
//!
//! WIRING: wired - `Blockchain` keeps one [`PqCanonicalSource`] and feeds it
//! with the LDF certificates and deep locks the chain recorded
//! (`Blockchain::feed_ldf_to_pq_source`) and with the finality checkpoints
//! those certificates cover; the node runtime's health tick
//! (`src/chain/state_recovery/tick.rs`) reads canonical commitments and seal
//! ids only from it. Rules are pinned by this file's tests.
//!
//! # What counts as canonical
//!
//! A recovery stage is trusted through a seal, and a seal is trusted only
//! when a post-quantum signature family stands behind it. Every seal here is
//! signed by both local lanes with hash signatures of two families (BUDL
//! over SHAKE-256 for lane A, LMS over SHA-256 for lane B):
//!
//! - **Polyp**: the latest deep lock (hourly). The commitment is the deep
//!   lock digest, which chains to every earlier deep lock through the bridge
//!   rule.
//! - **Ephyra**: an LDF certificate. The commitment is the certificate
//!   digest.
//! - **Medusa**: the finality checkpoint an LDF certificate covers. The
//!   commitment is the checkpoint block hash.
//!
//! A source that is signed only classically, or not signed, is never counted:
//! there is no entry, so `canonical` answers `None` and the health layer
//! alarms instead of reverting to it. There is no fixed-key anchor, seal or
//! cold committee behind any stage.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::chain::state_recovery::stage::Stage;
use crate::crypto::scheme::{SchemeFamily, SchemeId};

/// LDF certificates the source keeps.
pub const MAX_CERTIFICATE_ENTRIES: usize = 512;

/// Finality checkpoints the source keeps.
pub const MAX_FINALITY_ENTRIES: usize = 1_024;

/// The schemes behind every LDF seal: both lanes' hash signatures.
pub const LDF_SCHEMES: [SchemeId; 2] = [SchemeId::BUDL2_L5_W8, SchemeId::LMS_SHA256_W8];

/// Which kind of seal stands behind a stage commitment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SealKind {
    /// The hourly deep lock (Polyp).
    DeepLock,
    /// An LDF certificate (Ephyra).
    LdfCertificate,
    /// The finality checkpoint an LDF certificate covers (Medusa).
    FinalityCheckpoint,
}

impl SealKind {
    /// The stage a seal of this kind can anchor.
    #[must_use]
    pub const fn stage(self) -> Stage {
        match self {
            Self::DeepLock => Stage::Polyp,
            Self::LdfCertificate => Stage::Ephyra,
            Self::FinalityCheckpoint => Stage::Medusa,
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

    /// Whether a post-quantum signature family (lattice or hash based) is part
    /// of the seal. A classical component may sit next to it (the BLS half of
    /// finality), never alone.
    #[must_use]
    pub fn is_post_quantum(&self) -> bool {
        self.schemes.iter().any(|code| {
            matches!(
                SchemeId(*code).info().map(|info| info.family),
                Some(SchemeFamily::Lattice | SchemeFamily::Hash)
            )
        })
    }

    /// Whether a post-quantum family of the seal still verifies under the
    /// scheme statuses of the chain. A quantum alarm that takes a
    /// family to `Disabled` kills every seal that only that family stood
    /// behind, and state recovery then descends to the next safe seal.
    #[must_use]
    pub fn is_live(&self, registry: &crate::crypto::scheme::SchemeStatusRegistry) -> bool {
        self.schemes.iter().any(|code| {
            let scheme = SchemeId(*code);
            matches!(
                scheme.info().map(|info| info.family),
                Some(SchemeFamily::Lattice | SchemeFamily::Hash)
            ) && registry.scheme_verifies(scheme)
        })
    }

    /// Whether the seal is one a reversion or growth into `stage` at `height`
    /// may rest on: the kind belongs to the stage, the height is the stage
    /// height and a post-quantum family stands behind it.
    #[must_use]
    pub fn anchors(&self, stage: Stage, height: u64) -> bool {
        self.kind.stage() == stage && self.height == height && self.is_post_quantum()
    }
}

/// Why the source refused a seal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceError {
    /// No post-quantum family stands behind the seal.
    NotPostQuantum,
    /// The seal is not newer than the one held.
    NotNewer { height: u64, held: u64 },
    /// The seal belongs to another chain.
    WrongChain { expected: u64, got: u64 },
}

impl std::fmt::Display for SourceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotPostQuantum => {
                write!(f, "no post-quantum signature family stands behind the seal")
            }
            Self::NotNewer { height, held } => {
                write!(f, "seal at height {height} is not newer than {held}")
            }
            Self::WrongChain { expected, got } => {
                write!(f, "seal is for chain {got}, this is chain {expected}")
            }
        }
    }
}

impl std::error::Error for SourceError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    commitment: [u8; 32],
    seal: SealId,
}

/// The seals state recovery may trust, keyed by stage and height.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqCanonicalSource {
    chain_id: u64,
    deep_lock: Option<(u64, Entry)>,
    certificates: BTreeMap<u64, Entry>,
    finality: BTreeMap<u64, Entry>,
}

impl PqCanonicalSource {
    /// An empty source for `chain_id`: nothing is canonical yet.
    #[must_use]
    pub fn new(chain_id: u64) -> Self {
        Self {
            chain_id,
            deep_lock: None,
            certificates: BTreeMap::new(),
            finality: BTreeMap::new(),
        }
    }

    /// Take a deep lock the chain verified
    /// ([`crate::consensus::ldf::LdfState::apply_deep_lock`]). It must be
    /// newer than the one held; its digest becomes the Polyp commitment.
    ///
    /// # Errors
    ///
    /// [`SourceError::NotNewer`].
    pub fn accept_deep_lock(&mut self, height: u64, digest: [u8; 32]) -> Result<(), SourceError> {
        if let Some((held, _)) = &self.deep_lock {
            if height <= *held {
                return Err(SourceError::NotNewer {
                    height,
                    held: *held,
                });
            }
        }
        self.deep_lock = Some((
            height,
            Entry {
                commitment: digest,
                seal: SealId::new(SealKind::DeepLock, height, &LDF_SCHEMES),
            },
        ));
        Ok(())
    }

    /// Take an LDF certificate the chain verified and recorded. Its digest
    /// becomes the Ephyra commitment of its height.
    ///
    /// # Errors
    ///
    /// [`SourceError::WrongChain`] for a certificate of another chain.
    pub fn accept_ldf_certificate(
        &mut self,
        chain_id: u64,
        height: u64,
        digest: [u8; 32],
    ) -> Result<(), SourceError> {
        if chain_id != self.chain_id {
            return Err(SourceError::WrongChain {
                expected: self.chain_id,
                got: chain_id,
            });
        }
        self.certificates.insert(
            height,
            Entry {
                commitment: digest,
                seal: SealId::new(SealKind::LdfCertificate, height, &LDF_SCHEMES),
            },
        );
        while self.certificates.len() > MAX_CERTIFICATE_ENTRIES {
            self.certificates.pop_first();
        }
        Ok(())
    }

    /// Take a finality checkpoint. `schemes` are the signature schemes the
    /// chain verified for it: both lanes' hash signatures of its LDF
    /// certificate. A set with no post-quantum family is refused: the
    /// checkpoint is then not canonical for state recovery.
    ///
    /// # Errors
    ///
    /// [`SourceError::NotPostQuantum`].
    pub fn accept_finality(
        &mut self,
        height: u64,
        checkpoint_hash: [u8; 32],
        schemes: &[SchemeId],
    ) -> Result<(), SourceError> {
        let seal = SealId::new(SealKind::FinalityCheckpoint, height, schemes);
        if !seal.is_post_quantum() {
            return Err(SourceError::NotPostQuantum);
        }
        self.finality.insert(
            height,
            Entry {
                commitment: checkpoint_hash,
                seal,
            },
        );
        while self.finality.len() > MAX_FINALITY_ENTRIES {
            self.finality.pop_first();
        }
        Ok(())
    }

    /// Forget the finality checkpoints above `height` (a reorg dropped them).
    #[cfg(test)]
    pub(crate) fn forget_finality_above(&mut self, height: u64) {
        self.finality.split_off(&height.saturating_add(1));
    }

    fn entry(&self, stage: Stage, height: u64) -> Option<&Entry> {
        match stage {
            Stage::Polyp => self
                .deep_lock
                .as_ref()
                .filter(|(held, _)| *held == height)
                .map(|(_, entry)| entry),
            Stage::Ephyra => self.certificates.get(&height),
            Stage::Medusa => self.finality.get(&height),
        }
    }

    /// The canonical commitment of `stage` at `height`, `None` when no
    /// post-quantum seal stands behind it.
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
            Stage::Polyp => self.deep_lock.as_ref().map(|(height, _)| *height),
            Stage::Ephyra => self.certificates.keys().next_back().copied(),
            Stage::Medusa => self.finality.keys().next_back().copied(),
        }
    }

    /// The greatest height at or below `limit` that `stage` has a seal for.
    #[must_use]
    pub fn latest_at_or_below(&self, stage: Stage, limit: u64) -> Option<u64> {
        match stage {
            Stage::Polyp => self
                .deep_lock
                .as_ref()
                .map(|(height, _)| *height)
                .filter(|height| *height <= limit),
            Stage::Ephyra => self
                .certificates
                .range(..=limit)
                .next_back()
                .map(|(h, _)| *h),
            Stage::Medusa => self.finality.range(..=limit).next_back().map(|(h, _)| *h),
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
        Stage::Medusa => SealKind::FinalityCheckpoint,
    };
    SealId::new(kind, height, &LDF_SCHEMES)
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

    const CHAIN: u64 = 45262;

    #[test]
    fn the_seal_id_needs_a_post_quantum_family() {
        let bls = SealId::new(
            SealKind::FinalityCheckpoint,
            10,
            &[SchemeId::BLS12381_MINSIG],
        );
        assert!(!bls.is_post_quantum());
        assert!(!bls.anchors(Stage::Medusa, 10));
        let ldf = SealId::new(
            SealKind::FinalityCheckpoint,
            10,
            &[
                SchemeId::LMS_SHA256,
                SchemeId::BUDL2_L5,
                SchemeId::LMS_SHA256,
            ],
        );
        assert!(ldf.is_post_quantum());
        assert_eq!(ldf.schemes.len(), 2, "the set is sorted and distinct");
        assert!(ldf.anchors(Stage::Medusa, 10));
        assert!(!ldf.anchors(Stage::Ephyra, 10));
        assert!(!ldf.anchors(Stage::Medusa, 11));
        assert!(!SealId::new(SealKind::DeepLock, 1_200, &[]).is_post_quantum());
    }

    #[test]
    fn deep_locks_only_move_forward_and_certificates_are_per_chain() {
        let mut source = PqCanonicalSource::new(CHAIN);
        source.accept_deep_lock(1_200, [1; 32]).unwrap();
        assert_eq!(source.canonical(Stage::Polyp, 1_200), Some([1; 32]));
        assert_eq!(
            source.accept_deep_lock(1_200, [2; 32]),
            Err(SourceError::NotNewer {
                height: 1_200,
                held: 1_200
            })
        );
        source.accept_deep_lock(2_400, [2; 32]).unwrap();
        assert_eq!(source.latest_height(Stage::Polyp), Some(2_400));
        assert_eq!(source.canonical(Stage::Polyp, 1_200), None);

        source.accept_ldf_certificate(CHAIN, 5, [5; 32]).unwrap();
        assert!(source
            .accept_ldf_certificate(CHAIN + 1, 10, [6; 32])
            .is_err());
        assert_eq!(source.canonical(Stage::Ephyra, 5), Some([5; 32]));
        assert_eq!(source.latest_at_or_below(Stage::Ephyra, 9), Some(5));
    }

    #[test]
    fn a_classical_only_checkpoint_is_never_canonical_and_a_reorg_forgets() {
        let mut source = PqCanonicalSource::new(CHAIN);
        assert_eq!(
            source.accept_finality(5, [1; 32], &[SchemeId::BLS12381_MINSIG]),
            Err(SourceError::NotPostQuantum)
        );
        source.accept_finality(5, [1; 32], &LDF_SCHEMES).unwrap();
        source.accept_finality(10, [2; 32], &LDF_SCHEMES).unwrap();
        source.forget_finality_above(5);
        assert_eq!(source.canonical(Stage::Medusa, 10), None);
        assert_eq!(source.canonical(Stage::Medusa, 5), Some([1; 32]));
    }
}
