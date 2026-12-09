//! The deep-lock archive: the permanent record of the deep locks.
//!
//! Each deep lock is kept as an open B.U.D. object (BOF-1, raw codec,
//! public content id) whose content is the deep lock's sidecar
//! (`crate::ldf::sidecar`). The global header binds the latest deep lock
//! through `deep_lock_digest`; the archive keeps every one, so that a node
//! can check the chain's history from the deep-lock chain alone.
//!
//! A record enters only after the caller matched its digest against the LDF
//! ledger, and it must chain with what the archive holds: its `previous`
//! names the digest of the archived record directly below it, and the
//! archived record directly above names it. A node that joined late starts
//! at the first deep lock it sees and fills older ones in as they arrive.
//!
//! WIRING: written by the sidecar intake of `src/chain/blockchain.rs`
//! (the `ldf/witness` topic) and restored from the node store at start.

use crate::ldf::deep_lock::DeepLockRecord;
use crate::ldf::sidecar::{Sidecar, SidecarBody, MAX_SIDECAR_BYTES};
use crate::storage::bud3::bof1::Object;
use crate::storage::bud3::content_id::ContentId;
use crate::storage::bud3::meter::Meter;
use std::collections::BTreeMap;

/// BOF-1 header bytes above the content, with room to spare.
const OBJECT_OVERHEAD_BYTES: usize = 512;

/// One archived deep lock.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ArchivedDeepLock {
    digest: [u8; 32],
    previous: [u8; 32],
    id: ContentId,
    object: Vec<u8>,
}

/// Why the archive refused a record.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ArchiveError {
    /// The object is not an open raw BOF-1 object.
    #[error("not an open B.U.D. object: {0}")]
    Object(String),
    /// The content is not a deep-lock sidecar.
    #[error("not a deep-lock sidecar: {0}")]
    Sidecar(String),
    /// The sidecar names another chain.
    #[error("the deep lock names chain {0}")]
    WrongChain(u64),
    /// Another record is already archived at this height.
    #[error("another deep lock is archived at height {0}")]
    Conflict(u64),
    /// The record does not chain with its archived neighbours.
    #[error("the deep lock at height {0} does not chain with the archive")]
    Chain(u64),
}

/// The archive.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeepLockArchive {
    records: BTreeMap<u64, ArchivedDeepLock>,
}

impl DeepLockArchive {
    /// Archive a deep lock whose digest the caller matched against the LDF
    /// ledger. Returns `false` when the same record is already archived.
    ///
    /// # Errors
    ///
    /// [`ArchiveError`] naming the refused rule; nothing changes.
    pub fn write(&mut self, chain_id: u64, record: DeepLockRecord) -> Result<bool, ArchiveError> {
        let content = Sidecar::deep_lock(chain_id, record)
            .encode()
            .map_err(|e| ArchiveError::Sidecar(e.to_string()))?;
        self.restore(chain_id, &Object::raw_public(&content).encode())
    }

    /// Take an archived object back, as the node store kept it, through the
    /// same checks as [`Self::write`]. Returns `false` when it is already
    /// held.
    ///
    /// # Errors
    ///
    /// [`ArchiveError`] naming the refused rule; nothing changes.
    pub fn restore(&mut self, chain_id: u64, object: &[u8]) -> Result<bool, ArchiveError> {
        let max = MAX_SIDECAR_BYTES.saturating_add(OBJECT_OVERHEAD_BYTES);
        let mut meter = Meter::for_object(max as u64);
        let decoded = Object::decode(object, &mut meter)
            .map_err(|e| ArchiveError::Object(format!("{e:?}")))?;
        let content = decoded
            .raw_public_content()
            .map_err(|e| ArchiveError::Object(format!("{e:?}")))?;
        let sidecar = Sidecar::decode(content).map_err(|e| ArchiveError::Sidecar(e.to_string()))?;
        if sidecar.chain_id != chain_id {
            return Err(ArchiveError::WrongChain(sidecar.chain_id));
        }
        let SidecarBody::DeepLock(record) = &sidecar.body else {
            return Err(ArchiveError::Sidecar("another sidecar kind".into()));
        };
        let height = sidecar.height;
        let entry = ArchivedDeepLock {
            digest: record.digest(),
            previous: record.previous,
            id: ContentId::public(content),
            object: object.to_vec(),
        };
        if let Some(held) = self.records.get(&height) {
            return if held.digest == entry.digest {
                Ok(false)
            } else {
                Err(ArchiveError::Conflict(height))
            };
        }
        let below = self.records.range(..height).next_back();
        let above = self.records.range(height.saturating_add(1)..).next();
        let chains_below = below.is_none_or(|(_, b)| b.digest == entry.previous);
        let chains_above = above.is_none_or(|(_, a)| a.previous == entry.digest);
        if !chains_below || !chains_above {
            return Err(ArchiveError::Chain(height));
        }
        self.records.insert(height, entry);
        Ok(true)
    }

    /// The archived object of the deep lock at `height`.
    #[must_use]
    pub fn object(&self, height: u64) -> Option<&[u8]> {
        self.records.get(&height).map(|r| r.object.as_slice())
    }

    /// The content id of the archived object at `height`.
    #[must_use]
    pub fn content_id(&self, height: u64) -> Option<ContentId> {
        self.records.get(&height).map(|r| r.id)
    }

    /// The deep lock at `height`, read back from its object.
    #[must_use]
    pub fn read(&self, height: u64) -> Option<DeepLockRecord> {
        let object = self.object(height)?;
        let max = MAX_SIDECAR_BYTES.saturating_add(OBJECT_OVERHEAD_BYTES);
        let decoded = Object::decode(object, &mut Meter::for_object(max as u64)).ok()?;
        match Sidecar::decode(decoded.raw_public_content().ok()?)
            .ok()?
            .body
        {
            SidecarBody::DeepLock(record) => Some(*record),
            SidecarBody::VoteOpening(_) | SidecarBody::EpochBlob(_) => None,
        }
    }

    /// The heights archived, lowest first.
    pub fn heights(&self) -> impl Iterator<Item = u64> + '_ {
        self.records.keys().copied()
    }

    /// The highest archived height and its digest.
    #[must_use]
    pub fn latest(&self) -> Option<(u64, [u8; 32])> {
        self.records
            .last_key_value()
            .map(|(height, record)| (*height, record.digest))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ldf::cert::{EvidenceField, LdfCertificate};

    fn record(height: u64, previous: [u8; 32]) -> DeepLockRecord {
        DeepLockRecord {
            certificate: LdfCertificate {
                chain_id: 5,
                epoch: height / 10,
                checkpoint_height: height,
                checkpoint_hash: [height.to_le_bytes()[0]; 32],
                checkpoint_header_shake: [1; 32],
                checkpoint_header_sha: [2; 32],
                lock_tip: [3; 32],
                signing_set_hash: [4; 32],
                work_set_hash: [5; 32],
                next_lane_set_roots: Some(([6; 32], [7; 32])),
                vote_commit_root: [8; 32],
                ldf_bitmap: vec![0xff],
                verified_kinds: BTreeMap::new(),
                bls_bitmap: None,
                attestations: Vec::new(),
                evidence: EvidenceField::None,
                deep_lock: true,
            },
            openings: BTreeMap::new(),
            signing: Vec::new(),
            work: Vec::new(),
            bridge: Vec::new(),
            handovers: Vec::new(),
            previous,
        }
    }

    #[test]
    fn a_deep_lock_is_kept_as_an_open_object_and_read_back() {
        let mut archive = DeepLockArchive::default();
        let first = record(100, [0; 32]);
        assert_eq!(archive.write(5, first.clone()), Ok(true));
        assert_eq!(archive.write(5, first.clone()), Ok(false));
        assert_eq!(archive.read(100), Some(first.clone()));
        assert_eq!(archive.latest(), Some((100, first.digest())));

        let object = archive.object(100).expect("object").to_vec();
        let mut meter = Meter::for_object(object.len() as u64 + 1024);
        let decoded = Object::decode(&object, &mut meter).expect("bof-1");
        let content = decoded.raw_public_content().expect("open object");
        assert_eq!(archive.content_id(100), Some(ContentId::public(content)));

        let mut restored = DeepLockArchive::default();
        assert_eq!(restored.restore(5, &object), Ok(true));
        assert_eq!(restored, archive);
        assert_eq!(
            DeepLockArchive::default().restore(6, &object),
            Err(ArchiveError::WrongChain(5))
        );
    }

    #[test]
    fn the_archive_keeps_one_chain() {
        let mut archive = DeepLockArchive::default();
        let first = record(100, [0; 32]);
        let second = record(200, first.digest());
        let third = record(300, second.digest());
        archive.write(5, third.clone()).expect("late start");
        assert_eq!(
            archive.write(5, record(200, [9; 32])),
            Err(ArchiveError::Chain(200))
        );
        archive.write(5, second).expect("fills below");
        archive.write(5, first).expect("fills below");
        assert_eq!(
            archive.write(5, record(300, [1; 32])),
            Err(ArchiveError::Conflict(300))
        );
        assert_eq!(
            archive.write(5, record(400, [9; 32])),
            Err(ArchiveError::Chain(400))
        );
        archive
            .write(5, record(400, third.digest()))
            .expect("extends");
        assert_eq!(
            archive.heights().collect::<Vec<_>>(),
            vec![100, 200, 300, 400]
        );
    }

    #[test]
    fn an_object_of_another_kind_is_refused() {
        let opening = crate::ldf::vote::VoteOpening {
            epoch: 1,
            checkpoint_height: 10,
            voter: 0,
            phase: crate::ldf::vote::VotePhase::Prevote,
            signature: vec![1; 8],
        };
        let content = Sidecar::opening(5, opening).encode().expect("encode");
        let object = Object::raw_public(&content).encode();
        assert!(matches!(
            DeepLockArchive::default().restore(5, &object),
            Err(ArchiveError::Sidecar(_))
        ));
        assert!(matches!(
            DeepLockArchive::default().restore(5, &content),
            Err(ArchiveError::Object(_))
        ));
    }
}
