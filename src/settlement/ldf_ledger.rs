//! The LDF ledger of the settlement registries: what the global header V12
//! reads for `ldf_root`, `final_height`, `lane_set_roots`, `deep_lock_digest`
//! and `sidecar_hash`.
//!
//! The ledger holds the digests of the LDF certificates of a window of
//! checkpoints and of their epoch evidence records, the highest checkpoint
//! finalized by both lanes, the two lanes' current set roots and the digest
//! of the latest deep lock. It records digests only: the certificate is
//! verified by the caller (`crate::ldf::cert`) before it is recorded, and its
//! openings and attestations travel in the sidecar and the deep-lock archive.
//!
//! An empty ledger is not folded into the settlement root, so a chain whose
//! lanes have produced no certificate keeps its pinned roots, and the header
//! fields the ledger feeds stay absent.
//!
//! WIRING: the global header reads the ledger in `src/chain/blockchain.rs`;
//! the certificate door that writes it lands with the node running both lanes
//! (`docs/pq/LDF_DESIGN.md` section 18).

use crate::core::hash::hash_fields_bytes;
use crate::domain::types::Hash32;
use crate::ldf::cert::{EvidenceField, LdfCertificate};
use crate::settlement::commitment_tree::merkle_root;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// How many checkpoints the ledger keeps. Older records stay bound through
/// `prev_ldf_root` in the header chain and in the deep-lock archive.
const LDF_LEDGER_WINDOW: usize = 64;

/// One recorded checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct LdfLedgerEntry {
    /// The certificate's digest ([`LdfCertificate::digest`]).
    certificate_digest: Hash32,
    /// The epoch evidence record of an epoch-end checkpoint: the open blob's
    /// commitment or the epoch proof's digest.
    evidence: EvidenceField,
    /// The deep lock's digest when the checkpoint is a deep lock.
    deep_lock_digest: Option<Hash32>,
}

impl LdfLedgerEntry {
    fn leaf(&self, height: u64) -> Hash32 {
        let (kind, evidence) = match self.evidence {
            EvidenceField::None => (0u8, [0u8; 32]),
            EvidenceField::OpenBlob(d) => (1, d),
            EvidenceField::Proof(d) => (2, d),
        };
        let deep = self
            .deep_lock_digest
            .map_or_else(|| vec![0u8], |d| std::iter::once(1u8).chain(d).collect());
        hash_fields_bytes(&[
            b"BDLM_LDF_LEDGER_LEAF_V1",
            &height.to_le_bytes(),
            &self.certificate_digest,
            &[kind],
            &evidence,
            &deep,
        ])
    }
}

/// Why the ledger refused a record.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LdfLedgerError {
    /// The certificate names another chain.
    #[error("the certificate names chain {0}")]
    WrongChain(u64),
    /// `final_height` would move back or stand still.
    #[error("checkpoint {height} is not above the final height {final_height}")]
    NotAbove { height: u64, final_height: u64 },
    /// A deep-lock certificate came without its record digest, or the other
    /// way round.
    #[error("the deep-lock flag and the deep-lock digest disagree")]
    DeepLockMismatch,
}

/// The ledger.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LdfLedger {
    entries: BTreeMap<u64, LdfLedgerEntry>,
    final_height: u64,
    lane_set_roots: Option<(Hash32, Hash32)>,
    deep_lock_digest: Option<Hash32>,
}

impl LdfLedger {
    /// Whether nothing was ever recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.final_height == 0
    }

    /// Record the certificate of a checkpoint the caller verified. The
    /// checkpoint must lie above the final height: `final_height` only moves
    /// forward. An epoch-end certificate moves the lane set roots to the next
    /// epoch's (S8); otherwise they are the certificate's own sets.
    ///
    /// # Errors
    ///
    /// [`LdfLedgerError`] naming the refused rule; nothing changes.
    ///
    /// WIRING: the certificate door of the block executor lands with the node
    /// running both lanes (`docs/pq/LDF_DESIGN.md` section 18).
    pub fn record(
        &mut self,
        chain_id: u64,
        certificate: &LdfCertificate,
        deep_lock_digest: Option<Hash32>,
    ) -> Result<(), LdfLedgerError> {
        if certificate.chain_id != chain_id {
            return Err(LdfLedgerError::WrongChain(certificate.chain_id));
        }
        if certificate.checkpoint_height <= self.final_height {
            return Err(LdfLedgerError::NotAbove {
                height: certificate.checkpoint_height,
                final_height: self.final_height,
            });
        }
        if certificate.deep_lock != deep_lock_digest.is_some() {
            return Err(LdfLedgerError::DeepLockMismatch);
        }
        self.entries.insert(
            certificate.checkpoint_height,
            LdfLedgerEntry {
                certificate_digest: certificate.digest(),
                evidence: certificate.evidence,
                deep_lock_digest,
            },
        );
        while self.entries.len() > LDF_LEDGER_WINDOW {
            self.entries.pop_first();
        }
        self.final_height = certificate.checkpoint_height;
        self.lane_set_roots = Some(
            certificate
                .next_lane_set_roots
                .unwrap_or((certificate.signing_set_hash, certificate.work_set_hash)),
        );
        if deep_lock_digest.is_some() {
            self.deep_lock_digest = deep_lock_digest;
        }
        Ok(())
    }

    /// The Merkle root of the window's certificates and evidence records,
    /// or `None` while the ledger is empty.
    #[must_use]
    pub fn root(&self) -> Option<Hash32> {
        if self.entries.is_empty() {
            return None;
        }
        let leaves: Vec<Hash32> = self
            .entries
            .iter()
            .map(|(height, entry)| entry.leaf(*height))
            .collect();
        Some(merkle_root(&leaves))
    }

    /// The highest checkpoint finalized by LDF on both lanes.
    #[must_use]
    pub const fn final_height(&self) -> u64 {
        self.final_height
    }

    /// The current set roots of the signing and the work lane.
    #[must_use]
    pub const fn lane_set_roots(&self) -> Option<(Hash32, Hash32)> {
        self.lane_set_roots
    }

    /// The digest of the latest deep lock.
    #[must_use]
    pub const fn deep_lock_digest(&self) -> Option<Hash32> {
        self.deep_lock_digest
    }

    /// The deep-lock digest recorded for the checkpoint at `height`, while
    /// it is in the window.
    #[must_use]
    pub fn deep_lock_at(&self, height: u64) -> Option<Hash32> {
        self.entries.get(&height)?.deep_lock_digest
    }

    /// The sidecar commitment of the checkpoint at `height`: the open blob of
    /// an epoch-end checkpoint in `Open` or `Shadow` mode.
    #[must_use]
    pub fn sidecar_hash(&self, height: u64) -> Option<Hash32> {
        match self.entries.get(&height)?.evidence {
            EvidenceField::OpenBlob(d) => Some(d),
            EvidenceField::None | EvidenceField::Proof(_) => None,
        }
    }

    /// The fold the settlement root takes.
    #[must_use]
    pub fn commitment(&self) -> Hash32 {
        let roots = self.lane_set_roots.map_or_else(
            || vec![0u8],
            |(a, b)| std::iter::once(1u8).chain(a).chain(b).collect(),
        );
        let deep = self
            .deep_lock_digest
            .map_or_else(|| vec![0u8], |d| std::iter::once(1u8).chain(d).collect());
        hash_fields_bytes(&[
            b"BDLM_LDF_LEDGER_V1",
            &self.root().unwrap_or([0u8; 32]),
            &self.final_height.to_le_bytes(),
            &roots,
            &deep,
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cert(height: u64) -> LdfCertificate {
        LdfCertificate {
            chain_id: 7,
            epoch: height / 10,
            checkpoint_height: height,
            checkpoint_hash: [height as u8; 32],
            checkpoint_header_shake: [1; 32],
            checkpoint_header_sha: [2; 32],
            lock_tip: [3; 32],
            signing_set_hash: [4; 32],
            work_set_hash: [5; 32],
            next_lane_set_roots: None,
            vote_commit_root: [6; 32],
            ldf_bitmap: vec![0xff],
            verified_kinds: BTreeMap::new(),
            bls_bitmap: None,
            attestations: Vec::new(),
            evidence: EvidenceField::None,
            deep_lock: false,
        }
    }

    #[test]
    fn the_final_height_only_moves_forward() {
        let mut ledger = LdfLedger::default();
        assert!(ledger.is_empty());
        assert_eq!(ledger.root(), None);
        ledger.record(7, &cert(10), None).expect("first");
        assert_eq!(ledger.final_height(), 10);
        assert_eq!(
            ledger.record(7, &cert(10), None),
            Err(LdfLedgerError::NotAbove {
                height: 10,
                final_height: 10
            })
        );
        assert!(matches!(
            ledger.record(7, &cert(8), None),
            Err(LdfLedgerError::NotAbove { .. })
        ));
        assert_eq!(
            ledger.record(8, &cert(20), None),
            Err(LdfLedgerError::WrongChain(7))
        );
        assert_eq!(ledger.final_height(), 10);
        assert_eq!(ledger.lane_set_roots(), Some(([4; 32], [5; 32])));
    }

    #[test]
    fn an_epoch_end_certificate_moves_the_lane_sets_and_the_sidecar() {
        let mut ledger = LdfLedger::default();
        let mut end = cert(50);
        end.next_lane_set_roots = Some(([8; 32], [9; 32]));
        end.evidence = EvidenceField::OpenBlob([0xab; 32]);
        ledger.record(7, &end, None).expect("epoch end");
        assert_eq!(ledger.lane_set_roots(), Some(([8; 32], [9; 32])));
        assert_eq!(ledger.sidecar_hash(50), Some([0xab; 32]));
        assert_eq!(ledger.sidecar_hash(40), None);
    }

    #[test]
    fn a_deep_lock_needs_its_digest_and_the_root_binds_it() {
        let mut ledger = LdfLedger::default();
        let mut deep = cert(100);
        deep.deep_lock = true;
        assert_eq!(
            ledger.record(7, &deep, None),
            Err(LdfLedgerError::DeepLockMismatch)
        );
        assert_eq!(
            ledger.record(7, &cert(100), Some([1; 32])),
            Err(LdfLedgerError::DeepLockMismatch)
        );
        let mut other = ledger.clone();
        ledger.record(7, &deep, Some([1; 32])).expect("deep lock");
        other.record(7, &deep, Some([2; 32])).expect("deep lock");
        assert_eq!(ledger.deep_lock_digest(), Some([1; 32]));
        assert_eq!(ledger.deep_lock_at(100), Some([1; 32]));
        assert_eq!(ledger.deep_lock_at(90), None);
        assert_ne!(ledger.root(), other.root());
        assert_ne!(ledger.commitment(), other.commitment());
    }

    #[test]
    fn the_window_keeps_the_latest_checkpoints() {
        let mut ledger = LdfLedger::default();
        for i in 1..=(LDF_LEDGER_WINDOW as u64 + 5) {
            ledger.record(7, &cert(i * 10), None).expect("record");
        }
        assert_eq!(ledger.entries.len(), LDF_LEDGER_WINDOW);
        assert_eq!(ledger.entries.keys().next().copied(), Some(60));
        let encoded = serde_json::to_string(&ledger).expect("json");
        let back: LdfLedger = serde_json::from_str(&encoded).expect("json back");
        assert_eq!(back, ledger);
    }
}
