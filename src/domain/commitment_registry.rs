use crate::core::chunk_map::ChunkMap;
use crate::core::hash::hash_fields_bytes;
use crate::core::tail_tree::{Run, TailTree};
use crate::domain::types::{DomainCommitment, DomainId, Hash32};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::collections::BTreeSet;

/// Maximum number of queued out-of-order commitments held above a domain's
/// committed tip so a stalled domain cannot accumulate unbounded state.
pub const MAX_PENDING_COMMITMENTS_PER_DOMAIN: usize = 256;

/// Default anti-withholding inclusion SLA window in Budlum blocks before an
/// unadvanced pending commitment is flagged as overdue.
pub const DEFAULT_MAX_INCLUSION_LAG_BLOCKS: u64 = 32;

/// A commitment's place: its domain, its height there and its sequence.
type Place = (DomainId, u64, u64);

/// The commitments of every external domain, kept for good.
///
/// They only grow, so nothing a block does may cost what the registry holds:
/// copies of it share their rows, a domain is read as a range, and the root is
/// kept as a tree that a new commitment changes near its end.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(from = "StoredRows")]
pub struct DomainCommitmentRegistry {
    #[serde(with = "crate::core::map_keys::chunked")]
    commitments: ChunkMap<Place, DomainCommitment>,
    #[serde(serialize_with = "write_markers")]
    seen_blocks: ChunkMap<(DomainId, u64, Hash32), ()>,
    #[serde(with = "crate::core::map_keys::chunked")]
    accepted_at_height: ChunkMap<Place, u64>,
    /// Derived from the rows, never stored.
    #[serde(skip)]
    log: AcceptanceLog,
}

/// The stored form of the registry.
#[derive(Deserialize)]
struct StoredRows {
    #[serde(with = "crate::core::map_keys::chunked")]
    commitments: ChunkMap<Place, DomainCommitment>,
    seen_blocks: BTreeSet<(DomainId, u64, Hash32)>,
    #[serde(default, with = "crate::core::map_keys::chunked")]
    accepted_at_height: ChunkMap<Place, u64>,
}

impl From<StoredRows> for DomainCommitmentRegistry {
    fn from(rows: StoredRows) -> Self {
        Self {
            log: AcceptanceLog::of(&rows.commitments, &rows.accepted_at_height),
            commitments: rows.commitments,
            seen_blocks: rows.seen_blocks.into_iter().map(|key| (key, ())).collect(),
            accepted_at_height: rows.accepted_at_height,
        }
    }
}

/// The block markers as the set they are.
fn write_markers<S: serde::Serializer>(
    markers: &ChunkMap<(DomainId, u64, Hash32), ()>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeSeq as _;
    let mut out = serializer.serialize_seq(Some(markers.len()))?;
    for marker in markers.keys() {
        out.serialize_element(marker)?;
    }
    out.end()
}

/// The commitments in the order the hub accepted them, and the two trees over
/// that order: the commitments themselves, whose root headers carry, and the
/// hub height each was accepted at.
///
/// A new commitment is accepted at the newest height, so it lands among the
/// last leaves whatever its domain is. Rows with no recorded height come first.
/// Within one height the place decides, so the order follows from the rows.
#[derive(Debug, Clone)]
struct AcceptanceLog {
    order: Run<(u64, Place)>,
    commitments: TailTree,
    heights: TailTree,
}

impl Default for AcceptanceLog {
    fn default() -> Self {
        let tree = || {
            TailTree::new(
                crate::settlement::commitment_tree::merkle_node_hash,
                crate::settlement::commitment_tree::merkle_odd_promote_hash,
            )
        };
        Self {
            order: Run::default(),
            commitments: tree(),
            heights: tree(),
        }
    }
}

impl AcceptanceLog {
    fn of(rows: &ChunkMap<Place, DomainCommitment>, accepted: &ChunkMap<Place, u64>) -> Self {
        let mut entries = rows.par_map(|place, commitment| {
            let height = accepted.get(place).copied();
            let leaf = commitment.leaf_hash();
            (
                (height.unwrap_or(0), *place),
                leaf,
                acceptance_leaf(*place, height),
            )
        });
        entries.sort_unstable_by_key(|(at, _, _)| *at);
        let mut log = Self::default();
        log.replace_tail(0, &entries);
        log
    }

    fn replace_tail(&mut self, from: usize, entries: &[((u64, Place), Hash32, Hash32)]) {
        self.order.truncate(from);
        for (at, _, _) in entries {
            self.order.push(*at);
        }
        let leaves: Vec<Hash32> = entries.iter().map(|(_, leaf, _)| *leaf).collect();
        self.commitments.replace_tail(from, &leaves);
        let leaves: Vec<Hash32> = entries.iter().map(|(_, _, leaf)| *leaf).collect();
        self.heights.replace_tail(from, &leaves);
    }

    fn tail(&self, from: usize) -> Vec<((u64, Place), Hash32, Hash32)> {
        let leaves = self.commitments.leaves_from(from);
        let heights = self.heights.leaves_from(from);
        let order = self.order.tail(from).into_iter();
        order
            .zip(leaves.into_iter().zip(heights))
            .map(|(at, (leaf, height))| (at, leaf, height))
            .collect()
    }

    fn position(&self, at: (u64, Place)) -> usize {
        self.order.partition_point(|entry| *entry < at)
    }

    fn insert(&mut self, place: Place, leaf: Hash32, height: u64) {
        let at = (height, place);
        let from = self.position(at);
        let mut tail = vec![(at, leaf, acceptance_leaf(place, Some(height)))];
        tail.extend(self.tail(from));
        self.replace_tail(from, &tail);
    }

    /// Take out every entry at `from` or later that `gone` names.
    fn remove(&mut self, from: usize, gone: impl Fn(&Place) -> bool) {
        let mut tail = self.tail(from);
        tail.retain(|((_, place), _, _)| !gone(place));
        self.replace_tail(from, &tail);
    }
}

/// The leaf that binds a commitment's place to the hub height it was accepted
/// at, or to none: unknown is not height zero.
fn acceptance_leaf((domain, height, sequence): Place, accepted: Option<u64>) -> Hash32 {
    hash_fields_bytes(&[
        b"BDLM_DOMAIN_COMMITMENT_ACCEPTED_V1",
        &domain.to_le_bytes(),
        &height.to_le_bytes(),
        &sequence.to_le_bytes(),
        &[u8::from(accepted.is_some())],
        &accepted.unwrap_or(0).to_le_bytes(),
    ])
}

impl DomainCommitmentRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The rows of one domain from `height` on, in height and sequence order.
    fn rows_from(
        &self,
        domain_id: DomainId,
        height: u64,
    ) -> impl Iterator<Item = (&Place, &DomainCommitment)> {
        self.commitments
            .iter_from(&(domain_id, height, 0))
            .take_while(move |(place, _)| place.0 == domain_id)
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

        if self.seen_blocks.contains_key(&block_key) {
            return Err(format!(
                "Domain block already committed: domain={}, height={}",
                commitment.domain_id, commitment.domain_height
            ));
        }

        self.log.insert(key, commitment.leaf_hash(), budlum_height);
        self.seen_blocks.insert(block_key, ());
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
        let place = (domain_id, domain_height);
        self.accepted_at_height
            .iter_from(&(domain_id, domain_height, 0))
            .take_while(|(key, _)| (key.0, key.1) == place)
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
            .iter_back_from(&(domain_id, height, 0))
            .take_while(move |(place, _)| place.0 == domain_id)
            .filter(move |(place, _)| place.1 < height)
            .map(|(_, commitment)| commitment)
    }

    /// Every commitment of one domain, the highest first.
    pub(crate) fn newest_of(&self, domain_id: DomainId) -> impl Iterator<Item = &DomainCommitment> {
        self.commitments
            .iter_back_from(&(domain_id, u64::MAX, u64::MAX))
            .take_while(move |(place, _)| place.0 == domain_id)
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
        self.rows_from(domain_id, height)
            .take_while(move |(place, _)| place.1 == height)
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
        let removed = self
            .commitments
            .get(&(domain_id, domain_height, sequence))?;
        let removed = removed.clone();
        self.remove_places(&BTreeSet::from([(domain_id, domain_height, sequence)]));
        Some(removed)
    }

    /// Drop the rows at `places`, with their block markers and acceptance
    /// heights. The trees are cut once for all of them.
    fn remove_places(&mut self, places: &BTreeSet<Place>) {
        let first = places
            .iter()
            .map(|place| {
                let height = self.accepted_at_height.get(place).copied();
                self.log.position((height.unwrap_or(0), *place))
            })
            .min();
        let Some(first) = first else {
            return;
        };
        self.log.remove(first, |place| places.contains(place));
        for place in places {
            self.accepted_at_height.remove(place);
            if let Some(row) = self.commitments.remove(place) {
                let marker = (place.0, place.1, row.domain_block_hash);
                self.seen_blocks.remove(&marker);
            }
        }
    }

    /// Count queued commitments for `domain_id` strictly above `committed_height`.
    ///
    /// WIRING: Checked by `settlement::domains::accept_commitment` before
    /// queueing out-of-order commitments above a domain's committed tip.
    #[must_use]
    pub fn pending_count_above(&self, domain_id: DomainId, committed_height: u64) -> usize {
        let start = committed_height.saturating_add(1);
        self.rows_from(domain_id, start).count()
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
        self.rows_from(domain_id, start)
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
        let places: BTreeSet<Place> = self
            .rows_from(domain_id, min_drop_height)
            .map(|(place, _)| *place)
            .collect();
        self.remove_places(&places);
        places.len()
    }

    /// The hub messages that the commitments of `domain_id` strictly above
    /// `target_height` took in.
    pub(crate) fn delivered_above(
        &self,
        domain_id: DomainId,
        target_height: u64,
    ) -> Vec<crate::cross_domain::message::MessageId> {
        self.rows_from(domain_id, target_height)
            .filter(move |((_, height, _), _)| *height > target_height)
            .flat_map(|(_, commitment)| commitment.delivered.iter().copied())
            .collect()
    }

    /// Drop every row of `domain_id`: its commitments, their block markers and
    /// acceptance heights. For a domain that left the registry; its id is
    /// never given out again.
    pub fn forget_domain(&mut self, domain_id: DomainId) {
        let places: BTreeSet<Place> = self
            .rows_from(domain_id, 0)
            .map(|(place, _)| *place)
            .collect();
        self.remove_places(&places);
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
        let Some(heights) = self.log.heights.root() else {
            return root;
        };
        hash_fields_bytes(&[b"BDLM_DOMAIN_COMMITMENTS_ACCEPTED_V2", &root, &heights])
    }

    /// Whether every commitment is filed under its own place, and the block
    /// markers and acceptance heights are those of the commitments. A marker
    /// with no commitment behind it would close its block for good, and a
    /// height with none is a row the root does not commit to.
    pub(crate) fn rows_agree(&self) -> bool {
        self.commitments
            .iter()
            .all(|(key, row)| (row.domain_id, row.domain_height, row.sequence) == *key)
            && self.commitments.len() == self.seen_blocks.len()
            && self.commitments.values().all(|row| {
                self.seen_blocks.contains_key(&(
                    row.domain_id,
                    row.domain_height,
                    row.domain_block_hash,
                ))
            })
            && self
                .accepted_at_height
                .keys()
                .all(|place| self.commitments.contains_key(place))
    }

    /// The Merkle root over the commitments in the order the hub accepted
    /// them, which every global header commits as `domain_commitment_root`.
    pub fn root(&self) -> Hash32 {
        self.log
            .commitments
            .root()
            .unwrap_or_else(|| crate::settlement::commitment_tree::merkle_root(&[]))
    }

    /// An inclusion proof that the commitment of `domain_id` at
    /// `domain_height` with `sequence` is a leaf of [`Self::root`].
    #[must_use]
    pub fn prove(
        &self,
        domain_id: DomainId,
        domain_height: u64,
        sequence: u64,
    ) -> Option<CommitmentInclusionProof> {
        let place = (domain_id, domain_height, sequence);
        self.commitments.get(&place)?;
        let accepted = self.accepted_at_height.get(&place).copied();
        let index = self.log.position((accepted.unwrap_or(0), place));
        Some(CommitmentInclusionProof {
            leaf: self.log.commitments.leaf(index)?,
            index: u64::try_from(index).ok()?,
            siblings: self.log.commitments.proof(index)?,
        })
    }
}

/// A leaf of the domain commitment registry and the path to its root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitmentInclusionProof {
    /// The commitment's leaf hash ([`DomainCommitment::leaf_hash`]).
    pub leaf: Hash32,
    /// The leaf's position: how many commitments the hub accepted before it.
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
    use std::collections::BTreeMap;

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
        for seq in 0..5u64 {
            let c = registry.get(1, 10 + seq, seq).expect("stored").clone();
            let proof = registry.prove(1, 10 + seq, seq).expect("proof");
            assert!(proof.verify(&c, &root));
            // Another commitment does not verify under this path.
            let mut other = c.clone();
            other.state_root = [0xEE; 32];
            assert!(!proof.verify(&other, &root));
            // Nor does the path against another root.
            assert!(!proof.verify(&c, &[0u8; 32]));
        }
        assert!(registry.prove(1, 99, 0).is_none());
    }

    /// What the registry is, written out plainly: rows in a map, the root
    /// folded from every leaf in the order the hub accepted them.
    fn agrees_with(registry: &DomainCommitmentRegistry, rows: &BTreeMap<Place, (u64, Hash32)>) {
        let mut order: Vec<(u64, Place)> = rows.iter().map(|(p, (h, _))| (*h, *p)).collect();
        order.sort_unstable();
        let leaves: Vec<Hash32> = order
            .iter()
            .map(|(_, p)| registry.get(p.0, p.1, p.2).expect("held").leaf_hash())
            .collect();
        assert_eq!(registry.len(), rows.len());
        assert_eq!(
            registry.root(),
            crate::settlement::commitment_tree::merkle_root(&leaves)
        );
        for (at, (accepted, place)) in order.iter().enumerate().step_by(7) {
            let proof = registry.prove(place.0, place.1, place.2).expect("proof");
            assert_eq!(proof.index, at as u64);
            let row = registry.get(place.0, place.1, place.2).expect("held");
            assert!(proof.verify(row, &registry.root()));
            assert_eq!(
                registry.accepted_height(place.0, place.1, place.2),
                Some(*accepted)
            );
        }
        assert!(registry.rows_agree());
        // Read back from its bytes it is the same registry with the same roots.
        let bytes = bincode::serialize(registry).expect("bytes");
        let back: DomainCommitmentRegistry = bincode::deserialize(&bytes).expect("registry");
        assert_eq!(back.root(), registry.root());
        assert_eq!(back.state_root(), registry.state_root());
        assert_eq!(bincode::serialize(&back).expect("bytes"), bytes);
    }

    /// The trees are changed near their end and never folded anew, so every
    /// way a row comes or goes is held against a registry written out plainly.
    #[test]
    fn a_random_history_keeps_the_root_of_the_rows() {
        let salt = std::env::var("HISTORY_SALT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0u64);
        let mut seed = 0x51_7C_C1_B7_27_22_0A_95_u64 ^ salt;
        let mut next = move |below: u64| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(99);
            (seed >> 33) % below
        };
        let mut registry = DomainCommitmentRegistry::new();
        let mut rows: BTreeMap<Place, (u64, Hash32)> = BTreeMap::new();
        let (mut hub, mut gone) = (1u64, 0usize);
        for step in 0..1_200u64 {
            hub += next(3) / 2;
            let domain = u32::try_from(next(6)).unwrap();
            let before = (registry.clone(), registry.root(), registry.state_root());
            match next(40) {
                0 => {
                    let above = next(60);
                    let dropped = registry.rollback_domain_above(domain, above);
                    let kept = rows.len();
                    rows.retain(|p, _| p.0 != domain || p.1 <= above);
                    assert_eq!(dropped, kept - rows.len());
                    gone += dropped;
                }
                1 if next(4) == 0 => {
                    registry.forget_domain(domain);
                    rows.retain(|p, _| p.0 != domain);
                }
                2..5 if !rows.is_empty() => {
                    let at = usize::try_from(next(rows.len() as u64)).unwrap();
                    let place = *rows.keys().nth(at).unwrap();
                    assert!(registry.remove(place.0, place.1, place.2).is_some());
                    rows.remove(&place);
                    assert!(registry.remove(place.0, place.1, place.2).is_none());
                }
                _ => {
                    let mut c = commitment(next(2), Sha3_256::digest(step.to_le_bytes()).into());
                    (c.domain_id, c.domain_height) = (domain, next(80));
                    let place = (c.domain_id, c.domain_height, c.sequence);
                    let marker = c.domain_block_hash;
                    let free = !rows.contains_key(&place);
                    assert_eq!(registry.insert_at_height(c, hub).is_ok(), free);
                    rows.entry(place).or_insert((hub, marker));
                }
            }
            // The copy taken before the step did not move.
            assert_eq!(
                (before.0.root(), before.0.state_root()),
                (before.1, before.2)
            );
            if step % 11 == 0 {
                agrees_with(&registry, &rows);
            }
        }
        agrees_with(&registry, &rows);
        assert!(gone > 10 && rows.len() > 60, "{gone} {}", rows.len());
    }

    /// A height with no commitment behind it is in no root: a snapshot that
    /// carries one is refused.
    #[test]
    fn a_height_without_its_commitment_does_not_agree() {
        let mut registry = DomainCommitmentRegistry::new();
        registry
            .insert_at_height(commitment(0, [1; 32]), 5)
            .unwrap();
        assert!(registry.rows_agree());
        let root = registry.state_root();
        registry.accepted_at_height.insert((1, 10, 1), 5);
        assert!(!registry.rows_agree());
        // The height a commitment was accepted at moves the state root alone.
        let mut later = DomainCommitmentRegistry::new();
        later.insert_at_height(commitment(0, [1; 32]), 6).unwrap();
        assert_eq!(later.root(), registry.root());
        assert_ne!(later.state_root(), root);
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
