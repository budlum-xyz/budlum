//! Hash-only notary timestamps chained to deep locks.
//!
//! Any 32-byte digest (a document, a software release, an external state
//! root) is committed into a SHA3-256 Merkle batch. The batch root is
//! anchored on chain by a `SettlementTx::NotaryAnchor` into the
//! [`NotaryRegistry`], whose root is the `notary_v1` leaf of the Module Root
//! Tree. The next deep lock certifies a state root that holds it.
//! The row stands for [`NOTARY_KEEP_BLOCKS`]; a proof taken in that time holds
//! for good.
//!
//! The offline proof ([`NotaryTimestampProof`]) is a chain of hashes from the
//! entry to the state root a deep lock's LDF certificate signs:
//!
//! ```text
//! entry -> notary batch root (Merkle root and batch size)
//!       -> notary_v1 module root -> module_tree_root
//!       -> state root (accounts root, module_tree_root, header summary)
//!       -> deep lock certificate subject, signed by 2/3 of both lanes
//! ```
//!
//! Verification needs SHA3-256, SHA-256, SHAKE-256 and the lane set roots
//! the verifier already trusts (from genesis or an earlier deep lock). It
//! makes no network call and verifies no lattice signature: a verified
//! timestamp stays valid even if lattice cryptography breaks. No fixed key
//! outside the two lanes stands behind it.
//!
//! WIRING: anchored by `SettlementTx::NotaryAnchor`
//! (`src/settlement/domains.rs`), proven by
//! `AccountState::prove_notary_root`, used by `src/bin/bud.rs`
//! (`bud notary batch`, `bud notary verify`) and verified by
//! `tests/k7d_quantum_safe_notary_tests.rs`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use subtle::ConstantTimeEq;

use crate::consensus::global_block::LaneSetRoots;
use crate::consensus::ldf::deep_lock::DeepLock;
use crate::consensus::ldf::lanes::LaneSet;
use crate::consensus::merkle_tree::{
    combine_sha3, merkle_proof, merkle_root, odd_promotion_sentinel, promote_sha3,
};
use crate::core::hash::hash_fields_bytes;
use crate::core::module_tree::{verify_keyed, KeyedMerkle, KeyedMerkleProof, ModuleInclusion};

/// Maximum byte length of an optional human-readable notary label.
const MAX_NOTARY_LABEL_BYTES: usize = 256;

/// Maximum Merkle depth for a single notary batch (`2^32` entries).
const MAX_NOTARY_MERKLE_DEPTH: usize = 32;

/// Domain tag of the notary registry's keyed tree.
pub(crate) const NOTARY_REGISTRY_DOMAIN: &[u8] = b"BDLM_NOTARY_REGISTRY_V1";

/// The Module Root Tree tag of the notary registry.
pub const NOTARY_MODULE_TAG: &str = "notary_v1";

/// The most notary batch roots one chain keeps at a time. Each holds up to
/// `2^32` entries, and a block that anchors one hashes them all.
pub(crate) const MAX_NOTARY_ROOTS: usize = 1 << 16;

/// How long an anchored root stays in the registry: 30 days of one-second
/// blocks. The deep locks of that time each certify a state that holds it,
/// and a proof against any of them needs no row afterwards.
pub(crate) const NOTARY_KEEP_BLOCKS: u64 = 30 * 24 * 3_600;

/// A single notarized digest entry committed at `height`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotaryEntry {
    /// Non-zero 32-byte digest being timestamped.
    pub document_digest: [u8; 32],
    /// Block height at which the digest was committed (must be `>= 1`).
    pub height: u64,
    /// Optional ASCII/UTF-8 label without control characters (`<= 256` bytes).
    pub label: String,
}

impl NotaryEntry {
    /// Validates non-zero digest, positive height, and label bounds.
    ///
    /// # Errors
    ///
    /// Returns [`NotaryError`] when any field violates its invariant.
    pub fn validate(&self) -> Result<(), NotaryError> {
        if bool::from(self.document_digest.ct_eq(&[0u8; 32])) {
            return Err(NotaryError::ZeroDigest {
                field: "document_digest",
            });
        }
        if self.height == 0 {
            return Err(NotaryError::ZeroHeight);
        }
        if self.label.len() > MAX_NOTARY_LABEL_BYTES
            || self.label.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(NotaryError::InvalidLabel);
        }
        Ok(())
    }

    /// Canonical domain-separated SHA3-256 leaf digest:
    /// `SHA3-256(BDLM_NOTARY_LEAF_V1 || document_digest || height_le || label_len_le || label)`.
    #[must_use]
    pub fn leaf_digest(&self) -> [u8; 32] {
        let mut hasher = Sha3_256::new();
        hasher.update(b"BDLM_NOTARY_LEAF_V1");
        hasher.update(self.document_digest);
        hasher.update(self.height.to_le_bytes());
        hasher.update((self.label.len() as u64).to_le_bytes());
        hasher.update(self.label.as_bytes());
        hasher.finalize().into()
    }
}

/// Merkle inclusion proof binding one [`NotaryEntry`] to a notary batch root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotaryInclusionProof {
    /// The notarized entry whose membership is proven.
    pub entry: NotaryEntry,
    /// Zero-based position in the notary batch.
    pub leaf_index: u64,
    /// Total number of leaves in the notary batch (`>= 1`).
    pub leaf_count: u64,
    /// Sibling digests from leaf layer up to root, using
    /// [`odd_promotion_sentinel`] for promoted odd tails.
    pub siblings: Vec<[u8; 32]>,
}

/// Errors raised when building or verifying notary proofs.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotaryError {
    #[error("{field} must be a non-zero digest")]
    ZeroDigest { field: &'static str },
    #[error("notary entry height must be at least 1")]
    ZeroHeight,
    #[error("notary label exceeds {MAX_NOTARY_LABEL_BYTES} bytes or contains control bytes")]
    InvalidLabel,
    #[error("notary batch must contain at least one entry")]
    EmptyBatch,
    #[error("notary index {index} out of range for count {count}")]
    IndexOutOfRange { index: usize, count: usize },
    #[error("notary digest mismatch against expected document digest")]
    DigestMismatch,
    #[error("invalid Merkle inclusion proof: {0}")]
    InvalidMerkleProof(&'static str),
    #[error("notary entry height {entry_height} exceeds anchor height {anchor_height}")]
    EntryAfterAnchor {
        entry_height: u64,
        anchor_height: u64,
    },
    #[error("anchor height {anchor_height} lies after the deep lock at {deep_lock_height}")]
    AnchorAfterDeepLock {
        anchor_height: u64,
        deep_lock_height: u64,
    },
    #[error("the notary root is not in the notary registry root")]
    NotInRegistry,
    #[error("the notary registry root is not the notary_v1 leaf of the module tree")]
    NotInModuleTree,
    #[error("the opened state root is not the root the deep lock certifies")]
    StateRootMismatch,
    #[error("the proof's lane sets are not the trusted lane set roots")]
    UntrustedLaneSets,
    #[error("the deep lock is not on a deep lock height: {0}")]
    NotDeepLockHeight(u64),
    #[error("the deep lock certificate did not verify: {0}")]
    Certificate(String),
    #[error("the notary root {0} is already anchored")]
    AlreadyAnchored(String),
    #[error("the notary registry is full")]
    RegistryFull,
}

/// One anchored batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotaryAnchorRecord {
    /// The height of the block that anchored the batch.
    pub height: u64,
    /// How many entries the anchoring transaction said the batch holds. Any
    /// account may anchor a root it has seen, so this is its word only: the
    /// batch root itself commits the size a proof is judged by.
    pub entry_count: u64,
}

impl NotaryAnchorRecord {
    /// The value the registry tree holds for the batch root.
    #[must_use]
    pub(crate) fn leaf_value(&self) -> [u8; 32] {
        hash_fields_bytes(&[
            b"BDLM_NOTARY_ANCHOR_V1",
            &self.height.to_le_bytes(),
            &self.entry_count.to_le_bytes(),
        ])
    }
}

/// The notary batch roots anchored on chain.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotaryRegistry {
    /// Anchored batch roots.
    #[serde(with = "crate::core::map_keys")]
    pub roots: BTreeMap<[u8; 32], NotaryAnchorRecord>,
}

impl NotaryRegistry {
    /// Anchor `root` at `height`.
    ///
    /// # Errors
    ///
    /// [`NotaryError::ZeroDigest`], [`NotaryError::EmptyBatch`],
    /// [`NotaryError::AlreadyAnchored`] or [`NotaryError::RegistryFull`].
    pub fn anchor(
        &mut self,
        root: [u8; 32],
        entry_count: u64,
        height: u64,
    ) -> Result<(), NotaryError> {
        if root == [0u8; 32] {
            return Err(NotaryError::ZeroDigest {
                field: "notary root",
            });
        }
        if entry_count == 0 {
            return Err(NotaryError::EmptyBatch);
        }
        if self.roots.contains_key(&root) {
            return Err(NotaryError::AlreadyAnchored(hex::encode(root)));
        }
        if self.roots.len() >= MAX_NOTARY_ROOTS {
            return Err(NotaryError::RegistryFull);
        }
        self.roots.insert(
            root,
            NotaryAnchorRecord {
                height,
                entry_count,
            },
        );
        Ok(())
    }

    /// What the next anchor locks beside its fee until its row retires.
    pub(crate) fn anchor_deposit(&self) -> u64 {
        crate::tokenomics::pool_deposit::crowding_floor(self.roots.len(), MAX_NOTARY_ROOTS)
    }

    /// The roots that have stood [`NOTARY_KEEP_BLOCKS`] at height `now`.
    pub(crate) fn due(&self, now: u64) -> Vec<[u8; 32]> {
        self.roots
            .iter()
            .filter(|(_, record)| now.saturating_sub(record.height) >= NOTARY_KEEP_BLOCKS)
            .map(|(root, _)| *root)
            .collect()
    }

    /// Take a root out of the registry.
    pub(crate) fn retire(&mut self, root: &[u8; 32]) {
        self.roots.remove(root);
    }

    fn tree(&self) -> KeyedMerkle {
        let mut tree = KeyedMerkle::new(NOTARY_REGISTRY_DOMAIN);
        for (root, record) in &self.roots {
            tree.insert(root.to_vec(), record.leaf_value());
        }
        tree
    }

    /// The `notary_v1` leaf of the Module Root Tree.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        self.tree().root()
    }

    /// The registry inclusion of `root`.
    #[must_use]
    pub fn prove(&self, root: &[u8; 32]) -> Option<(NotaryAnchorRecord, KeyedMerkleProof)> {
        let record = *self.roots.get(root)?;
        Some((record, self.tree().prove(root)?))
    }
}

/// A batch built off chain: its root and one proof per entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotaryBatch {
    /// The batch root a `NotaryAnchor` transaction anchors.
    pub root: [u8; 32],
    /// One inclusion proof per entry, in entry order.
    pub proofs: Vec<NotaryInclusionProof>,
}

/// Build the batch of `entries`.
///
/// # Errors
///
/// [`NotaryError`] for an empty batch or an invalid entry.
pub fn build_notary_batch(entries: &[NotaryEntry]) -> Result<NotaryBatch, NotaryError> {
    if entries.is_empty() {
        return Err(NotaryError::EmptyBatch);
    }
    let mut proofs = Vec::with_capacity(entries.len());
    let mut root = [0u8; 32];
    for i in 0..entries.len() {
        let (r, proof) = build_notary_inclusion_proof(entries, i)?;
        root = r;
        proofs.push(proof);
    }
    Ok(NotaryBatch { root, proofs })
}

/// The opening of a state root: what it is hashed from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateOpening {
    /// The accounts root.
    pub accounts_root: [u8; 32],
    /// The Module Root Tree root.
    pub module_tree_root: [u8; 32],
    /// The hash of the latest checkpoint header (zero before the first).
    pub global_header_summary: [u8; 32],
}

impl StateOpening {
    /// The state root this opening hashes to.
    #[must_use]
    pub fn state_root(&self) -> [u8; 32] {
        let body = crate::core::account::AccountState::body_from_roots(
            &self.accounts_root,
            &self.module_tree_root,
        );
        crate::core::account::AccountState::root_from_opening(&body, &self.global_header_summary)
    }
}

/// A self-contained offline proof binding a digest to a deep lock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotaryTimestampProof {
    /// The entry and its path to the batch root.
    pub entry: NotaryInclusionProof,
    /// The batch root.
    pub notary_root: [u8; 32],
    /// The anchor record of the batch.
    pub anchor: NotaryAnchorRecord,
    /// The batch root's path in the notary registry.
    pub registry_proof: KeyedMerkleProof,
    /// The notary registry root's path in the Module Root Tree.
    pub module: ModuleInclusion,
    /// The opening of the certified state root.
    pub state: StateOpening,
    /// The deep lock whose certificate signs the state root.
    pub deep_lock: DeepLock,
    /// Lane A at the deep lock.
    pub lane_a: LaneSet,
    /// The work-lane committee at the deep lock.
    pub committee: LaneSet,
}

/// What an offline verification establishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedNotaryTimestamp {
    /// The notarized digest.
    pub document_digest: [u8; 32],
    /// The entry's own height.
    pub entry_height: u64,
    /// The height of the block that anchored the batch.
    pub anchored_height: u64,
    /// The deep lock height that certifies it.
    pub deep_lock_height: u64,
    /// The deep lock digest.
    pub deep_lock_digest: [u8; 32],
}

/// Verify `proof` offline.
///
/// `trusted` are the lane set roots the verifier already holds (genesis or
/// an earlier deep lock), `policy_id` the finality policy and `interval` the
/// deep lock interval of the network.
///
/// # Errors
///
/// [`NotaryError`] naming the first link that does not hold.
pub fn verify_notary_proof_offline(
    proof: &NotaryTimestampProof,
    expected_digest: Option<[u8; 32]>,
    trusted: &LaneSetRoots,
    policy_id: u32,
    interval: u64,
) -> Result<VerifiedNotaryTimestamp, NotaryError> {
    let entry = &proof.entry.entry;
    entry.validate()?;
    if let Some(expected) = expected_digest {
        if !bool::from(entry.document_digest.ct_eq(&expected)) {
            return Err(NotaryError::DigestMismatch);
        }
    }
    verify_sha3_merkle_inclusion(
        entry.leaf_digest(),
        proof.entry.leaf_index,
        proof.entry.leaf_count,
        &proof.entry.siblings,
        &proof.notary_root,
        MAX_NOTARY_MERKLE_DEPTH,
    )?;
    if entry.height > proof.anchor.height {
        return Err(NotaryError::EntryAfterAnchor {
            entry_height: entry.height,
            anchor_height: proof.anchor.height,
        });
    }
    if !verify_keyed(
        NOTARY_REGISTRY_DOMAIN,
        &proof.module.module_root,
        &proof.notary_root,
        &proof.anchor.leaf_value(),
        &proof.registry_proof,
    ) {
        return Err(NotaryError::NotInRegistry);
    }
    if proof.module.tag != NOTARY_MODULE_TAG || !proof.module.verify(&proof.state.module_tree_root)
    {
        return Err(NotaryError::NotInModuleTree);
    }
    let subject = &proof.deep_lock.certificate.subject;
    if proof.state.state_root() != subject.state_root {
        return Err(NotaryError::StateRootMismatch);
    }
    if proof.anchor.height > subject.height {
        return Err(NotaryError::AnchorAfterDeepLock {
            anchor_height: proof.anchor.height,
            deep_lock_height: subject.height,
        });
    }
    if proof.lane_a.root() != trusted.lane_a || proof.committee.root() != trusted.lane_b {
        return Err(NotaryError::UntrustedLaneSets);
    }
    if interval == 0 || subject.height == 0 || !subject.height.is_multiple_of(interval) {
        return Err(NotaryError::NotDeepLockHeight(subject.height));
    }
    proof
        .deep_lock
        .certificate
        .verify(&proof.lane_a, &proof.committee, policy_id)
        .map_err(|e| NotaryError::Certificate(format!("{e:?}")))?;
    Ok(VerifiedNotaryTimestamp {
        document_digest: entry.document_digest,
        entry_height: entry.height,
        anchored_height: proof.anchor.height,
        deep_lock_height: subject.height,
        deep_lock_digest: proof.deep_lock.digest(),
    })
}

/// The root a batch is anchored under: its Merkle root bound to its size.
///
/// The size used to stand only next to the root, in a field the anchoring
/// transaction filled in. Whoever saw the transaction first could anchor the
/// same root with another size; a root is anchored once, so the batch could
/// never be proven again.
fn batch_root(merkle_root: &[u8; 32], leaf_count: u64) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(b"BDLM_NOTARY_BATCH_V1");
    hasher.update(leaf_count.to_le_bytes());
    hasher.update(merkle_root);
    hasher.finalize().into()
}

/// Bijective SHA3-256 Merkle inclusion verifier for notary batches.
fn verify_sha3_merkle_inclusion(
    leaf_digest: [u8; 32],
    leaf_index: u64,
    leaf_count: u64,
    siblings: &[[u8; 32]],
    expected_root: &[u8; 32],
    max_depth: usize,
) -> Result<(), NotaryError> {
    if leaf_count == 0 {
        return Err(NotaryError::InvalidMerkleProof("leaf count is zero"));
    }
    if max_depth < 64 && leaf_count > (1u64 << max_depth) {
        return Err(NotaryError::InvalidMerkleProof(
            "leaf count exceeds maximum Merkle tree capacity",
        ));
    }
    if leaf_index >= leaf_count {
        return Err(NotaryError::InvalidMerkleProof(
            "leaf index out of range for declared leaf count",
        ));
    }
    if siblings.len() > max_depth {
        return Err(NotaryError::InvalidMerkleProof(
            "inclusion path exceeds maximum Merkle depth",
        ));
    }

    let sentinel = odd_promotion_sentinel();
    let mut current = leaf_digest;
    let mut idx = leaf_index;
    let mut layer_len = leaf_count;

    for sibling in siblings {
        if layer_len <= 1 {
            return Err(NotaryError::InvalidMerkleProof(
                "inclusion path carries extra siblings past the Merkle root",
            ));
        }
        let is_odd = (idx & 1) == 1;
        let must_promote = !is_odd && idx.saturating_add(1) == layer_len;
        let is_sentinel = bool::from(sibling.ct_eq(&sentinel));
        if is_sentinel != must_promote {
            return Err(NotaryError::InvalidMerkleProof(
                "promotion sentinel disagrees with exact layer-tail geometry",
            ));
        }
        if must_promote {
            current = promote_sha3(&current);
        } else {
            if bool::from(sibling.ct_eq(&[0u8; 32])) {
                return Err(NotaryError::ZeroDigest {
                    field: "inclusion sibling",
                });
            }
            current = if is_odd {
                combine_sha3(sibling, &current)
            } else {
                combine_sha3(&current, sibling)
            };
        }
        idx >>= 1;
        layer_len = layer_len.div_ceil(2);
    }

    if layer_len != 1 {
        return Err(NotaryError::InvalidMerkleProof(
            "inclusion path stopped before reaching the Merkle root",
        ));
    }
    if !bool::from(batch_root(&current, leaf_count).ct_eq(expected_root)) {
        return Err(NotaryError::InvalidMerkleProof(
            "reconstructed Merkle root does not match commitment",
        ));
    }
    Ok(())
}

/// Compute the SHA3-256 Merkle root and inclusion proof for `entries[entry_index]`.
fn build_notary_inclusion_proof(
    entries: &[NotaryEntry],
    entry_index: usize,
) -> Result<([u8; 32], NotaryInclusionProof), NotaryError> {
    if entries.is_empty() {
        return Err(NotaryError::EmptyBatch);
    }
    if entry_index >= entries.len() {
        return Err(NotaryError::IndexOutOfRange {
            index: entry_index,
            count: entries.len(),
        });
    }
    let mut leaves = Vec::with_capacity(entries.len());
    for entry in entries {
        entry.validate()?;
        leaves.push(entry.leaf_digest());
    }
    let siblings = merkle_proof(&leaves, entry_index, combine_sha3, promote_sha3).ok_or(
        NotaryError::IndexOutOfRange {
            index: entry_index,
            count: entries.len(),
        },
    )?;
    if siblings.len() > MAX_NOTARY_MERKLE_DEPTH {
        return Err(NotaryError::InvalidMerkleProof(
            "notary batch exceeds maximum Merkle depth",
        ));
    }
    let leaf_index = u64::try_from(entry_index)
        .map_err(|_| NotaryError::InvalidMerkleProof("notary leaf index overflows u64"))?;
    let leaf_count = u64::try_from(entries.len())
        .map_err(|_| NotaryError::InvalidMerkleProof("notary leaf count overflows u64"))?;
    let entry = entries
        .get(entry_index)
        .cloned()
        .ok_or(NotaryError::IndexOutOfRange {
            index: entry_index,
            count: entries.len(),
        })?;
    let root = batch_root(
        &merkle_root(&leaves, combine_sha3, promote_sha3),
        leaf_count,
    );
    Ok((
        root,
        NotaryInclusionProof {
            entry,
            leaf_index,
            leaf_count,
            siblings,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(n: u8) -> Vec<NotaryEntry> {
        (1..=n)
            .map(|i| NotaryEntry {
                document_digest: [i; 32],
                height: u64::from(i),
                label: format!("doc-{i}"),
            })
            .collect()
    }

    #[test]
    fn every_entry_of_a_batch_proves_against_its_root() {
        for n in 1..=9u8 {
            let batch = build_notary_batch(&entries(n)).unwrap();
            for p in &batch.proofs {
                verify_sha3_merkle_inclusion(
                    p.entry.leaf_digest(),
                    p.leaf_index,
                    p.leaf_count,
                    &p.siblings,
                    &batch.root,
                    MAX_NOTARY_MERKLE_DEPTH,
                )
                .unwrap();
                // The root commits the size: no other count proves under it.
                for count in 1..=16u64 {
                    if count != p.leaf_count {
                        assert!(verify_sha3_merkle_inclusion(
                            p.entry.leaf_digest(),
                            p.leaf_index,
                            count,
                            &p.siblings,
                            &batch.root,
                            MAX_NOTARY_MERKLE_DEPTH,
                        )
                        .is_err());
                    }
                }
            }
        }
        assert_eq!(build_notary_batch(&[]), Err(NotaryError::EmptyBatch));
    }

    #[test]
    fn the_registry_anchors_once_and_proves() {
        let mut r = NotaryRegistry::default();
        let before = r.root();
        r.anchor([1; 32], 3, 10).unwrap();
        assert_ne!(r.root(), before);
        assert!(matches!(
            r.anchor([1; 32], 3, 11),
            Err(NotaryError::AlreadyAnchored(_))
        ));
        assert!(matches!(
            r.anchor([0; 32], 3, 11),
            Err(NotaryError::ZeroDigest { .. })
        ));
        let (rec, proof) = r.prove(&[1; 32]).unwrap();
        assert!(verify_keyed(
            NOTARY_REGISTRY_DOMAIN,
            &r.root(),
            &[1; 32],
            &rec.leaf_value(),
            &proof
        ));
    }
}
