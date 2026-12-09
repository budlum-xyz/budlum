//! The witness channel: vote openings kept for `WitnessRetentionBlocks`,
//! and the epoch-end open blob of openings kept for `EpochBlobTtlEpochs`.
//!
//! Openings travel outside the block. A full node verifies them locally and
//! keeps them for the retention window, which must stay longer than the
//! proof deadline so that an epoch whose proof is missed can fall back to
//! an open blob.
//!
//! WIRING: part of the LDF library; the node does not run the two lanes yet
//! (`docs/pq/LDF_DESIGN.md` section 18), so these items are reached by the LDF
//! tests and the recovery source until that lands.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use super::hash::{len32, shake_tagged};
use super::vote::{VoteOpening, VotePhase};

/// Domain tag of the epoch blob commitment (the commitment-tree family).
pub const TAG_EPOCH_BLOB: &[u8] = b"BDLM_LDF_COMMIT_ROOT_V1";

/// Openings by height, then by `(voter, phase)`. Ordered: consensus data.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpeningStore {
    by_height: BTreeMap<u64, HeightOpenings>,
}

/// The openings of one height, by `(voter, phase)`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct HeightOpenings {
    #[serde(with = "crate::core::map_keys")]
    slots: BTreeMap<(u32, VotePhase), VoteOpening>,
}

impl OpeningStore {
    /// Keep a verified opening. A second opening for the same slot is not
    /// stored: it is evidence, handled by the caller.
    pub fn insert(&mut self, opening: VoteOpening) -> bool {
        let slot = &mut self
            .by_height
            .entry(opening.checkpoint_height)
            .or_default()
            .slots;
        let key = (opening.voter, opening.phase);
        if slot.contains_key(&key) {
            return false;
        }
        slot.insert(key, opening);
        true
    }

    /// An opening.
    #[must_use]
    pub fn get(&self, height: u64, voter: u32, phase: VotePhase) -> Option<&VoteOpening> {
        self.by_height.get(&height)?.slots.get(&(voter, phase))
    }

    /// The precommit openings at `height`, by voter.
    #[must_use]
    pub fn precommits(&self, height: u64) -> BTreeMap<u32, VoteOpening> {
        self.by_height
            .get(&height)
            .map(|m| {
                m.slots
                    .iter()
                    .filter(|((_, p), _)| *p == VotePhase::Precommit)
                    .map(|((v, _), o)| (*v, o.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Drop openings older than the retention window ending at `tip`.
    pub fn prune(&mut self, tip: u64, retention_blocks: u64) {
        let keep_from = tip.saturating_sub(retention_blocks);
        self.by_height = self.by_height.split_off(&keep_from);
    }

    /// Heights held.
    #[must_use]
    pub fn heights(&self) -> usize {
        self.by_height.len()
    }
}

/// The epoch-end open blob: every precommit opening of the epoch's
/// checkpoints. The certificate carries only its commitment; the blob
/// travels as a sidecar.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochBlob {
    /// The epoch.
    pub epoch: u64,
    /// Openings by `(checkpoint height, voter)`.
    #[serde(with = "crate::core::map_keys")]
    pub openings: BTreeMap<(u64, u32), VoteOpening>,
}

impl EpochBlob {
    /// Collect an epoch's precommit openings from the store.
    #[must_use]
    pub fn collect(store: &OpeningStore, epoch: u64, checkpoints: &[u64]) -> Self {
        let mut openings = BTreeMap::new();
        for h in checkpoints {
            for (v, o) in store.precommits(*h) {
                openings.insert((*h, v), o);
            }
        }
        Self { epoch, openings }
    }

    /// The commitment the epoch-end certificate's evidence field carries.
    #[must_use]
    pub fn commitment(&self) -> [u8; 32] {
        let encoded = bincode::serialize(self).unwrap_or_default();
        shake_tagged(TAG_EPOCH_BLOB, &[b"epoch-blob", &len32(&encoded), &encoded])
    }
}

/// Epoch blobs kept for their TTL; promoted blobs are kept for good.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobStore {
    blobs: BTreeMap<u64, (EpochBlob, bool)>,
}

impl BlobStore {
    /// Keep a blob whose commitment matches `commitment`.
    pub fn insert(&mut self, blob: EpochBlob, commitment: &[u8; 32]) -> bool {
        if blob.commitment() != *commitment {
            return false;
        }
        self.blobs.insert(blob.epoch, (blob, false));
        true
    }

    /// Promote the blobs of `epochs` to the permanent record (a deep lock
    /// whose bridge did not hold).
    pub fn promote(&mut self, epochs: impl IntoIterator<Item = u64>) {
        for e in epochs {
            if let Some(entry) = self.blobs.get_mut(&e) {
                entry.1 = true;
            }
        }
    }

    /// Drop unpromoted blobs past their TTL.
    pub fn prune(&mut self, epoch: u64, ttl_epochs: u64) {
        self.blobs
            .retain(|e, (_, promoted)| *promoted || e.saturating_add(ttl_epochs) > epoch);
    }

    /// A blob.
    #[must_use]
    pub fn get(&self, epoch: u64) -> Option<&EpochBlob> {
        self.blobs.get(&epoch).map(|(b, _)| b)
    }
}
