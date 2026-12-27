use crate::consensus::merkle_tree::MerkleTree;
use crate::domain::types::{DomainCommitment, DomainId, Hash32};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet};

/// Maximum number of queued out-of-order commitments held above a domain's
/// committed tip so a stalled domain cannot accumulate unbounded state.
pub const MAX_PENDING_COMMITMENTS_PER_DOMAIN: usize = 256;

/// Default anti-withholding inclusion SLA window in Budlum blocks before an
/// unadvanced pending commitment is flagged as overdue.
pub const DEFAULT_MAX_INCLUSION_LAG_BLOCKS: u64 = 32;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DomainCommitmentRegistry {
    #[serde(with = "crate::core::map_keys")]
    commitments: BTreeMap<(DomainId, u64, u64), DomainCommitment>,
    seen_blocks: BTreeSet<(DomainId, u64, Hash32)>,
    #[serde(default, with = "crate::core::map_keys")]
    accepted_at_height: BTreeMap<(DomainId, u64, u64), u64>,
}

impl DomainCommitmentRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self {
            commitments: BTreeMap::new(),
            seen_blocks: BTreeSet::new(),
            accepted_at_height: BTreeMap::new(),
        }
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn insert(&mut self, commitment: DomainCommitment) -> Result<(), String> {
        self.insert_at_height(commitment, 0)
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn insert_at_height(
        &mut self,
        commitment: DomainCommitment,
        budlum_height: u64,
    ) -> Result<(), String> {
        let key = (
            commitment.domain_id,
            commitment.domain_height,
            commitment.sequence,
        );
        let block_key = (
            commitment.domain_id,
            commitment.domain_height,
            commitment.domain_block_hash,
        );

        if self.commitments.contains_key(&key) {
            return Err(format!(
                "Duplicate commitment for domain={}, height={}, sequence={}",
                commitment.domain_id, commitment.domain_height, commitment.sequence
            ));
        }

        if self.seen_blocks.contains(&block_key) {
            return Err(format!(
                "Domain block already committed: domain={}, height={}",
                commitment.domain_id, commitment.domain_height
            ));
        }

        self.seen_blocks.insert(block_key);
        self.commitments.insert(key, commitment);
        self.accepted_at_height.insert(key, budlum_height);
        Ok(())
    }

    #[must_use]
    pub fn accepted_height(
        &self,
        domain_id: DomainId,
        domain_height: u64,
        sequence: u64,
    ) -> Option<u64> {
        self.accepted_at_height
            .get(&(domain_id, domain_height, sequence))
            .copied()
    }

    #[must_use]
    pub fn earliest_accepted_height(&self, domain_id: DomainId, domain_height: u64) -> Option<u64> {
        self.accepted_at_height
            .range((domain_id, domain_height, 0)..=(domain_id, domain_height, u64::MAX))
            .map(|(_, &h)| h)
            .min()
    }

    /// The first `take` commitments, in domain, height and sequence order.
    ///
    /// Commitments are kept for good, so nothing reads all of them at once:
    /// a caller that wants one domain's asks for that domain.
    #[must_use]
    pub fn get_first(&self, take: usize) -> Vec<DomainCommitment> {
        self.commitments.values().take(take).cloned().collect()
    }

    /// The commitments of one domain below `height`, the highest first.
    pub(crate) fn below(
        &self,
        domain_id: DomainId,
        height: u64,
    ) -> impl Iterator<Item = &DomainCommitment> {
        self.commitments
            .range((domain_id, 0, 0)..(domain_id, height, 0))
            .rev()
            .map(|(_, commitment)| commitment)
    }

    /// Every commitment of one domain, the highest first.
    pub(crate) fn newest_of(&self, domain_id: DomainId) -> impl Iterator<Item = &DomainCommitment> {
        self.commitments
            .range((domain_id, 0, 0)..=(domain_id, u64::MAX, u64::MAX))
            .rev()
            .map(|(_, commitment)| commitment)
    }

    /// The commitment of block `hash` at `height` of `domain_id`, if it was
    /// accepted at or before `checkpoint_height`.
    ///
    /// A finality certificate for height `H` must not stand on a commitment
    /// that only arrived after `H`: the checkpoint would be described as final
    /// before the evidence that made it final existed, and its digest would
    /// change afterwards. A row whose acceptance height is unknown (persisted
    /// before the field existed) counts: a missing record is not proof of
    /// lateness.
    pub(crate) fn evidence_by(
        &self,
        (domain_id, height, hash): (DomainId, u64, [u8; 32]),
        checkpoint_height: u64,
    ) -> Option<&DomainCommitment> {
        self.at_height(domain_id, height).find(|c| {
            c.domain_block_hash == hash
                && self
                    .accepted_height(domain_id, height, c.sequence)
                    .is_none_or(|accepted| accepted <= checkpoint_height)
        })
    }

    #[must_use]
    pub fn get(
        &self,
        domain_id: DomainId,
        domain_height: u64,
        sequence: u64,
    ) -> Option<&DomainCommitment> {
        self.commitments.get(&(domain_id, domain_height, sequence))
    }

    #[must_use]
    pub fn find_by_height(&self, domain_id: DomainId, height: u64) -> Option<DomainCommitment> {
        self.at_height(domain_id, height).next().cloned()
    }

    /// The commitments of one domain at one height, in sequence order. The key order of the
    /// map makes this a range read, not a scan of every commitment.
    pub(crate) fn at_height(
        &self,
        domain_id: DomainId,
        height: u64,
    ) -> impl Iterator<Item = &DomainCommitment> {
        self.commitments
            .range((domain_id, height, 0)..=(domain_id, height, u64::MAX))
            .map(|(_, commitment)| commitment)
    }

    /// Drop one stored commitment, with its block marker, so a height can be
    /// committed again. Used for a commitment whose linkage the finality proof
    /// never bound: it is not evidence of anything the domain did, so it must
    /// not be able to block the honest commitment at the same height. Returns
    /// the row that was removed, or `None` when the key was not stored.
    pub fn remove(
        &mut self,
        domain_id: DomainId,
        domain_height: u64,
        sequence: u64,
    ) -> Option<DomainCommitment> {
        let commitment = self
            .commitments
            .remove(&(domain_id, domain_height, sequence))?;
        self.accepted_at_height
            .remove(&(domain_id, domain_height, sequence));
        self.seen_blocks
            .remove(&(domain_id, domain_height, commitment.domain_block_hash));
        Some(commitment)
    }

    /// Count queued commitments for `domain_id` strictly above `committed_height`.
    ///
    /// WIRING: Checked by `settlement::domains::accept_commitment` before
    /// queueing out-of-order commitments above a domain's committed tip.
    #[must_use]
    pub fn pending_count_above(&self, domain_id: DomainId, committed_height: u64) -> usize {
        let start = committed_height.saturating_add(1);
        self.commitments
            .range((domain_id, start, 0)..=(domain_id, u64::MAX, u64::MAX))
            .count()
    }

    /// Return queued commitments above `committed_height` whose Budlum
    /// acceptance age equals or exceeds `max_inclusion_lag` blocks.
    ///
    /// WIRING: Surfaced by `settlement::domains::overdue_pending_commitments_for_domain`
    /// to enforce forced-inclusion anti-withholding SLA accounting.
    #[must_use]
    pub fn overdue_pending_commitments(
        &self,
        domain_id: DomainId,
        committed_height: u64,
        current_budlum_height: u64,
        max_inclusion_lag: u64,
    ) -> Vec<DomainCommitment> {
        let start = committed_height.saturating_add(1);
        self.commitments
            .range((domain_id, start, 0)..=(domain_id, u64::MAX, u64::MAX))
            .filter_map(|(key, commitment)| {
                let accepted_h = self.accepted_at_height.get(key).copied()?;
                let age = current_budlum_height.saturating_sub(accepted_h);
                if age >= max_inclusion_lag {
                    Some(commitment.clone())
                } else {
                    None
                }
            })
            .collect()
    }

    /// Remove all stored commitments, acceptance heights, and seen block tags for
    /// `domain_id` strictly above `target_height` on a deterministic tip reset.
    ///
    /// WIRING: Called by `settlement::domains::apply_domain_tip_resets` alongside
    /// proof-claim rollback so reorged heights never stay poisoned.
    pub fn rollback_domain_above(&mut self, domain_id: DomainId, target_height: u64) -> usize {
        if target_height == u64::MAX {
            return 0;
        }
        let min_drop_height = target_height.saturating_add(1);
        let keys_to_drop: Vec<(DomainId, u64, u64)> = self
            .commitments
            .range((domain_id, min_drop_height, 0)..=(domain_id, u64::MAX, u64::MAX))
            .map(|(key, _)| *key)
            .collect();
        let mut dropped = 0usize;
        for (dom, height, seq) in keys_to_drop {
            if self.remove(dom, height, seq).is_some() {
                dropped = dropped.saturating_add(1);
            }
        }
        dropped
    }

    /// The hub messages that the commitments of `domain_id` strictly above
    /// `target_height` took in.
    pub(crate) fn delivered_above(
        &self,
        domain_id: DomainId,
        target_height: u64,
    ) -> Vec<crate::cross_domain::message::MessageId> {
        self.commitments
            .range((domain_id, target_height, u64::MAX)..=(domain_id, u64::MAX, u64::MAX))
            .filter(|((_, height, _), _)| *height > target_height)
            .flat_map(|(_, commitment)| commitment.delivered.iter().copied())
            .collect()
    }

    /// Drop every row of `domain_id`: its commitments, their block markers and
    /// acceptance heights. For a domain that left the registry; its id is
    /// never given out again.
    pub fn forget_domain(&mut self, domain_id: DomainId) {
        self.commitments.retain(|key, _| key.0 != domain_id);
        self.accepted_at_height.retain(|key, _| key.0 != domain_id);
        self.seen_blocks.retain(|key| key.0 != domain_id);
    }

    /// Compute the canonical content-addressed SHA3-256 locator digest for a
    /// `DomainCommitment`, domain-separated from any Merkle leaf encoding.
    ///
    /// WIRING: Content-addressed DA digest verified by `settlement::domains::apply_domain_tip_resets`.
    #[must_use]
    pub fn canonical_commitment_hash(commitment: &DomainCommitment) -> Hash32 {
        let leaf = commitment.leaf_hash();
        let mut hasher = Sha3_256::new();
        hasher.update(b"BDLM_DA_CANONICAL_COMMITMENT_V1");
        hasher.update(leaf);
        hasher.finalize().into()
    }

    /// Retrieve a commitment for `(domain_id, domain_height)` by verifying its
    /// content-addressed canonical digest against `expected_hash` (hash-addressed DA).
    #[must_use]
    pub fn get_verified_by_canonical_hash(
        &self,
        domain_id: DomainId,
        domain_height: u64,
        expected_hash: &Hash32,
    ) -> Option<&DomainCommitment> {
        self.at_height(domain_id, domain_height)
            .find(|commitment| Self::canonical_commitment_hash(commitment) == *expected_hash)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.commitments.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.commitments.is_empty()
    }

    /// What the state root commits: [`Self::root`], which headers carry and
    /// light clients open, and the hub height every commitment was accepted
    /// at. The height decides which commitments a finality certificate stands
    /// on and which waiting ones are overdue.
    #[must_use]
    pub(crate) fn state_root(&self) -> Hash32 {
        let root = self.root();
        if self.accepted_at_height.is_empty() {
            return root;
        }
        let mut heights = Vec::with_capacity(self.accepted_at_height.len().saturating_mul(28));
        for ((domain, height, sequence), accepted) in &self.accepted_at_height {
            heights.extend_from_slice(&domain.to_le_bytes());
            heights.extend_from_slice(&height.to_le_bytes());
            heights.extend_from_slice(&sequence.to_le_bytes());
            heights.extend_from_slice(&accepted.to_le_bytes());
        }
        crate::core::hash::hash_fields_bytes(&[
            b"BDLM_DOMAIN_COMMITMENTS_ACCEPTED_V1",
            &root,
            &heights,
        ])
    }

    /// Whether every commitment is filed under its own place and the block
    /// markers are those of the commitments. A marker with no commitment
    /// behind it would close its block for good.
    pub(crate) fn rows_agree(&self) -> bool {
        self.commitments
            .iter()
            .all(|(key, row)| (row.domain_id, row.domain_height, row.sequence) == *key)
            && self.commitments.len() == self.seen_blocks.len()
            && self.commitments.values().all(|row| {
                self.seen_blocks.contains(&(
                    row.domain_id,
                    row.domain_height,
                    row.domain_block_hash,
                ))
            })
    }

    pub fn root(&self) -> Hash32 {
        crate::settlement::commitment_tree::merkle_root(&self.leaves())
    }

    /// An inclusion proof that the commitment of `domain_id` at
    /// `domain_height` with `sequence` is a leaf of [`Self::root`], the root
    /// every global header commits as `domain_commitment_root`. `tree` is
    /// [`Self::tree`] of this registry: whoever opens several rows builds it
    /// once.
    #[must_use]
    pub(crate) fn prove(
        &self,
        tree: &MerkleTree,
        domain_id: DomainId,
        domain_height: u64,
        sequence: u64,
    ) -> Option<CommitmentInclusionProof> {
        let key = (domain_id, domain_height, sequence);
        let index = self.commitments.keys().position(|k| *k == key)?;
        Some(CommitmentInclusionProof {
            leaf: tree.leaf(index)?,
            index: u64::try_from(index).ok()?,
            siblings: tree.proof(index)?,
        })
    }

    /// The whole tree under [`Self::root`].
    pub(crate) fn tree(&self) -> MerkleTree {
        MerkleTree::of(
            &self.leaves(),
            crate::settlement::commitment_tree::merkle_node_hash,
            crate::settlement::commitment_tree::merkle_odd_promote_hash,
        )
    }

    /// The leaves of [`Self::root`]: every commitment's leaf hash in key
    /// order.
    fn leaves(&self) -> Vec<Hash32> {
        self.commitments
            .values()
            .map(DomainCommitment::leaf_hash)
            .collect()
    }
}

/// A leaf of the domain commitment registry and the path to its root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitmentInclusionProof {
    /// The commitment's leaf hash ([`DomainCommitment::leaf_hash`]).
    pub leaf: Hash32,
    /// The leaf's position.
    pub index: u64,
    /// Sibling digests in layer order, a promoted step marked by the
    /// odd-promotion sentinel.
    pub siblings: Vec<Hash32>,
}

impl CommitmentInclusionProof {
    /// Whether `commitment` is the proven leaf and the path rebuilds `root`.
    #[must_use]
    pub fn verify(&self, commitment: &DomainCommitment, root: &Hash32) -> bool {
        if commitment.leaf_hash() != self.leaf {
            return false;
        }
        let Ok(index) = usize::try_from(self.index) else {
            return false;
        };
        crate::consensus::merkle_tree::merkle_root_from_proof(
            &self.leaf,
            index,
            &self.siblings,
            crate::settlement::commitment_tree::merkle_node_hash,
            crate::settlement::commitment_tree::merkle_odd_promote_hash,
        )
        .is_some_and(|rebuilt| rebuilt == *root)
    }
}

#[cfg(test)]
impl DomainCommitmentRegistry {
    #[must_use]
    pub(crate) fn get_by_block_hash(
        &self,
        domain_id: DomainId,
        domain_height: u64,
        block_hash: Hash32,
    ) -> Option<&DomainCommitment> {
        self.at_height(domain_id, domain_height)
            .find(|commitment| commitment.domain_block_hash == block_hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::types::ConsensusKind;

    fn commitment(sequence: u64, block_hash: Hash32) -> DomainCommitment {
        DomainCommitment {
            domain_id: 1,
            domain_height: 10,
            domain_block_hash: block_hash,
            parent_domain_block_hash: [9u8; 32],
            state_root: [3u8; 32],
            tx_root: [4u8; 32],
            event_root: [5u8; 32],
            finality_proof_hash: [6u8; 32],
            consensus_kind: ConsensusKind::PoW,
            validator_set_hash: [7u8; 32],
            timestamp_ms: 123,
            sequence,
            producer: None,
            state_updates: std::collections::BTreeMap::new(),
            hub_echo: None,
            echo_opening: None,
            delivered: Vec::new(),
        }
    }

    /// Commitments are kept for good. A header and an object call walked all
    /// of them for each domain they looked at; the ranges read one domain and
    /// have to find what the walk found.
    #[test]
    fn the_ranges_of_a_domain_find_what_a_walk_over_all_finds() {
        let mut registry = DomainCommitmentRegistry::new();
        let mut seed = 0x9E37_79B9_7F4A_7C15_u64;
        for n in 0..400u64 {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(n);
            let mut c = commitment((seed >> 40) % 3, Sha3_256::digest(n.to_le_bytes()).into());
            c.domain_id = u32::try_from((seed >> 50) % 5).unwrap();
            c.domain_height = (seed >> 20) % 40;
            // A place already taken is refused, and the walk sees that too.
            let _ = registry.insert_at_height(c, n);
        }
        let mut extreme = commitment(u64::MAX, [0xEE; 32]);
        extreme.domain_height = u64::MAX;
        registry.insert(extreme).unwrap();
        let all: Vec<&DomainCommitment> = registry.commitments.values().collect();
        assert!(all.len() > 200, "{}", all.len());
        for id in 0..6 {
            let of_domain: Vec<_> = all.iter().filter(|c| c.domain_id == id).collect();
            assert_eq!(registry.newest_of(id).count(), of_domain.len());
            assert_eq!(
                registry
                    .newest_of(id)
                    .next()
                    .map(DomainCommitment::leaf_hash),
                of_domain
                    .iter()
                    .max_by_key(|c| (c.domain_height, c.sequence))
                    .map(|c| c.leaf_hash())
            );
            for height in (0..42).chain([u64::MAX]) {
                let lower: Vec<u64> = of_domain
                    .iter()
                    .map(|c| c.domain_height)
                    .filter(|h| *h < height)
                    .collect();
                assert_eq!(registry.below(id, height).count(), lower.len());
                assert_eq!(
                    registry.below(id, height).next().map(|c| c.domain_height),
                    lower.iter().max().copied()
                );
            }
        }
    }

    #[test]
    fn every_commitment_proves_into_the_registry_root() {
        let mut registry = DomainCommitmentRegistry::new();
        for seq in 0..5u64 {
            let mut c = commitment(seq, [u8::try_from(seq).unwrap_or(0) + 1; 32]);
            c.domain_height = 10 + seq;
            registry.insert_at_height(c, seq).expect("insert");
        }
        let root = registry.root();
        let tree = registry.tree();
        assert_eq!(tree.root(), Some(root));
        for seq in 0..5u64 {
            let c = registry.get(1, 10 + seq, seq).expect("stored").clone();
            let proof = registry.prove(&tree, 1, 10 + seq, seq).expect("proof");
            assert!(proof.verify(&c, &root));
            // Another commitment does not verify under this path.
            let mut other = c.clone();
            other.state_root = [0xEE; 32];
            assert!(!proof.verify(&other, &root));
            // Nor does the path against another root.
            assert!(!proof.verify(&c, &[0u8; 32]));
        }
        assert!(registry.prove(&tree, 1, 99, 0).is_none());
    }

    #[test]
    fn a_commitment_accepted_after_the_checkpoint_cannot_finalise_it() {
        let mut registry = DomainCommitmentRegistry::new();
        registry
            .insert_at_height(commitment(0, [1u8; 32]), 9)
            .expect("late commitment stored");
        let row = commitment(0, [1u8; 32]);
        let block = (row.domain_id, row.domain_height, row.domain_block_hash);
        assert!(registry.evidence_by(block, 8).is_none());
        assert_eq!(registry.evidence_by(block, 9), Some(&row));
        assert!(registry
            .evidence_by((block.0, block.1, [2; 32]), 9)
            .is_none());
        // The registry still holds the row; only the view is filtered.
        assert_eq!(registry.get_first(10).len(), 1);
        assert!(registry.get_first(0).is_empty());
    }

    #[test]
    fn duplicate_commitment_key_is_rejected() {
        let mut registry = DomainCommitmentRegistry::new();
        registry.insert(commitment(0, [1u8; 32])).unwrap();
        assert!(registry.insert(commitment(0, [2u8; 32])).is_err());
    }

    #[test]
    fn same_domain_block_cannot_be_committed_twice() {
        let mut registry = DomainCommitmentRegistry::new();
        registry.insert(commitment(0, [1u8; 32])).unwrap();
        assert!(registry.insert(commitment(1, [1u8; 32])).is_err());
    }

    #[test]
    fn serialized_bytes_do_not_depend_on_insert_order() {
        let mut first = DomainCommitmentRegistry::new();
        let mut second = DomainCommitmentRegistry::new();
        for seq in 0..16u64 {
            let hash = [u8::try_from(seq).unwrap_or(0) + 1; 32];
            first.insert(commitment(seq, hash)).unwrap();
        }
        for seq in (0..16u64).rev() {
            let hash = [u8::try_from(seq).unwrap_or(0) + 1; 32];
            second.insert(commitment(seq, hash)).unwrap();
        }
        assert_eq!(
            bincode::serialize(&first).unwrap(),
            bincode::serialize(&second).unwrap()
        );
    }

    #[test]
    fn height_lookups_stay_inside_their_domain_and_height() {
        let mut registry = DomainCommitmentRegistry::new();
        let mut other_domain = commitment(0, [1u8; 32]);
        other_domain.domain_id = 2;
        registry.insert(other_domain).unwrap();
        let mut other_height = commitment(1, [2u8; 32]);
        other_height.domain_height = 11;
        registry.insert(other_height).unwrap();
        registry.insert(commitment(2, [3u8; 32])).unwrap();
        registry.insert(commitment(3, [4u8; 32])).unwrap();

        let found = registry.find_by_height(1, 10).unwrap();
        assert_eq!(found.sequence, 2);
        assert!(registry.find_by_height(3, 10).is_none());
        let by_hash = registry.get_by_block_hash(1, 10, [4u8; 32]).unwrap();
        assert_eq!(by_hash.sequence, 3);
        assert!(registry.get_by_block_hash(1, 10, [1u8; 32]).is_none());
        assert!(registry.get_by_block_hash(1, 10, [2u8; 32]).is_none());
    }

    #[test]
    fn rollback_sla_and_canonical_hash_lookup_behave_deterministically() {
        let mut registry = DomainCommitmentRegistry::new();
        for offset in 0..4u64 {
            let mut c = commitment(offset, [u8::try_from(offset).unwrap_or(0) + 10; 32]);
            c.domain_height = 10 + offset;
            registry.insert_at_height(c, 100 + offset).unwrap();
        }
        assert_eq!(registry.pending_count_above(1, 10), 3);

        let overdue_at_133 = registry.overdue_pending_commitments(1, 10, 133, 32);
        assert_eq!(overdue_at_133.len(), 1);
        assert_eq!(overdue_at_133[0].domain_height, 11);

        let overdue = registry.overdue_pending_commitments(1, 10, 134, 32);
        assert_eq!(overdue.len(), 2);
        assert_eq!(overdue[0].domain_height, 11);
        assert_eq!(overdue[1].domain_height, 12);

        let target = registry.get(1, 11, 1).unwrap().clone();
        let canonical = DomainCommitmentRegistry::canonical_commitment_hash(&target);
        assert_eq!(
            registry
                .get_verified_by_canonical_hash(1, 11, &canonical)
                .map(|c| c.domain_block_hash),
            Some(target.domain_block_hash)
        );
        assert!(registry
            .get_verified_by_canonical_hash(1, 11, &[0xAA; 32])
            .is_none());

        assert_eq!(registry.rollback_domain_above(1, 11), 2);
        assert_eq!(registry.pending_count_above(1, 10), 1);
        assert!(registry.get(1, 12, 2).is_none());
        assert!(registry.get(1, 13, 3).is_none());
        assert!(registry.get(1, 11, 1).is_some());
    }
}
