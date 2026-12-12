use crate::core::address::Address;
use crate::core::hash::hash_fields_bytes;
use crate::cross_domain::message::CrossDomainMessage;
use crate::domain::types::{DomainId, Hash32};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DomainEventKind {
    BridgeLocked,
    BridgeMinted,
    BridgeBurned,
    Custom(Vec<u8>),
}

impl DomainEventKind {
    fn as_bytes(&self) -> Vec<u8> {
        match self {
            Self::BridgeLocked => b"bridge-locked".to_vec(),
            Self::BridgeMinted => b"bridge-minted".to_vec(),
            Self::BridgeBurned => b"bridge-burned".to_vec(),
            Self::Custom(bytes) => {
                let mut out = b"custom:".to_vec();
                out.extend_from_slice(bytes);
                out
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DomainEvent {
    pub domain_id: DomainId,
    pub domain_height: u64,
    pub event_index: u32,
    pub kind: DomainEventKind,
    pub emitter: Address,
    pub message: Option<CrossDomainMessage>,
    pub payload_hash: Hash32,
}

impl DomainEvent {
    #[must_use]
    pub fn leaf_hash(&self) -> Hash32 {
        let kind = self.kind.as_bytes();
        let message_id = self
            .message
            .as_ref()
            .map_or([0u8; 32], |message| message.message_id);

        hash_fields_bytes(&[
            b"BDLM_DOMAIN_EVENT_V1",
            &self.domain_id.to_le_bytes(),
            &self.domain_height.to_le_bytes(),
            &self.event_index.to_le_bytes(),
            &kind,
            self.emitter.as_bytes(),
            &message_id,
            &self.payload_hash,
        ])
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MerkleProof {
    pub leaf: Hash32,
    pub index: usize,
    pub siblings: Vec<Hash32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DomainEventTree {
    events: Vec<DomainEvent>,
}

impl DomainEventTree {
    #[must_use]
    pub fn new() -> Self {
        Self { events: Vec::new() }
    }

    pub fn push(&mut self, event: DomainEvent) {
        self.events.push(event);
    }

    #[must_use]
    pub fn events(&self) -> &[DomainEvent] {
        &self.events
    }

    pub fn root(&self) -> Hash32 {
        let leaves: Vec<Hash32> = self.events.iter().map(DomainEvent::leaf_hash).collect();
        crate::settlement::commitment_tree::merkle_root(&leaves)
    }

    /// The proof is the shared tree primitive's walk
    /// (`consensus::merkle_tree`) under the settlement binding: an unpaired
    /// tail is promoted under the odd-promotion tag rather than paired with
    /// itself - the self-pairing made the proof for the last leaf of an odd
    /// tree identical to the proof the same tree would give with that leaf
    /// duplicated, so two different trees shared one verifying proof. The
    /// sibling recorded for a promoted digest is the sentinel.
    pub fn proof(&self, index: usize) -> Option<MerkleProof> {
        let leaves: Vec<Hash32> = self.events.iter().map(DomainEvent::leaf_hash).collect();
        let siblings = crate::consensus::merkle_tree::merkle_proof(
            &leaves,
            index,
            crate::settlement::commitment_tree::merkle_node_hash,
            crate::settlement::commitment_tree::merkle_odd_promote_hash,
        )?;
        Some(MerkleProof {
            leaf: *leaves.get(index)?,
            index,
            siblings,
        })
    }
}

const MAX_EVENT_MERKLE_DEPTH: usize = 64;

impl MerkleProof {
    pub fn verify(&self, expected_root: Hash32) -> bool {
        if self.siblings.len() > MAX_EVENT_MERKLE_DEPTH {
            return false;
        }
        // The verifying half of the same shared walk: the sentinel marks a
        // promoted step, everything else is a pair ordered by position.
        crate::consensus::merkle_tree::merkle_root_from_proof(
            &self.leaf,
            self.index,
            &self.siblings,
            crate::settlement::commitment_tree::merkle_node_hash,
            crate::settlement::commitment_tree::merkle_odd_promote_hash,
        )
        .is_some_and(|computed| computed == expected_root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cross_domain::message::{CrossDomainMessage, CrossDomainMessageParams, MessageKind};

    fn hash(label: &[u8]) -> Hash32 {
        crate::core::hash::hash_fields_bytes(&[label])
    }

    fn event(index: u32) -> DomainEvent {
        let payload_hash = hash(&[index as u8]);
        let message = CrossDomainMessage::new(CrossDomainMessageParams {
            source_domain: 1,
            target_domain: 2,
            source_height: 9,
            event_index: index,
            nonce: u64::from(index),
            sender: Address::from([1u8; 32]),
            recipient: Address::from([2u8; 32]),
            payload_hash,
            kind: MessageKind::BridgeLock,
            expiry_height: 50,
        });

        DomainEvent {
            domain_id: 1,
            domain_height: 9,
            event_index: index,
            kind: DomainEventKind::BridgeLocked,
            emitter: Address::from([1u8; 32]),
            message: Some(message),
            payload_hash,
        }
    }

    #[test]
    fn event_merkle_proof_verifies_and_rejects_tampering() {
        let mut tree = DomainEventTree::new();
        for index in 0..5 {
            tree.push(event(index));
        }

        let root = tree.root();
        let proof = tree.proof(3).expect("proof should exist");
        assert!(proof.verify(root));

        let mut tampered = proof.clone();
        tampered.siblings[0] = hash(b"bad sibling");
        assert!(!tampered.verify(root));

        assert!(!proof.verify(hash(b"bad root")));
    }

    /// The promoted tail leaf proves inclusion through the sentinel: five
    /// events make the leaf layer odd, so the fifth leaf's first step is a
    /// promotion, not a pair, and its proof must verify against the same
    /// root the even-indexed leaves verify against.
    #[test]
    fn the_promoted_tail_leaf_proves_inclusion_through_the_sentinel() {
        let mut tree = DomainEventTree::new();
        for index in 0..5 {
            tree.push(event(index));
        }
        let root = tree.root();
        let proof = tree.proof(4).expect("proof should exist");
        assert_eq!(
            proof.siblings.first(),
            Some(&crate::consensus::merkle_tree::odd_promotion_sentinel()),
            "the first step of the promoted leaf is the sentinel, not a sibling"
        );
        assert!(proof.verify(root));
    }

    /// A proof whose sentinel sits in a paired position must not verify
    /// against the honest root: the marker is not a digest any honest tree
    /// hands out as a sibling.
    #[test]
    fn a_sentinel_forged_into_a_paired_position_does_not_verify() {
        let mut tree = DomainEventTree::new();
        for index in 0..4 {
            tree.push(event(index));
        }
        let root = tree.root();
        let mut proof = tree.proof(0).expect("proof should exist");
        assert!(proof.verify(root));
        proof.siblings[0] = crate::consensus::merkle_tree::odd_promotion_sentinel();
        assert!(
            !proof.verify(root),
            "a promotion marker where the tree paired must break the root"
        );
    }

    /// One event: the tree is a single leaf, the root is the leaf, and the
    /// proof carries no steps.
    #[test]
    fn a_single_event_tree_root_is_the_leaf() {
        let mut tree = DomainEventTree::new();
        tree.push(event(0));
        let root = tree.root();
        let proof = tree.proof(0).expect("proof should exist");
        assert!(proof.siblings.is_empty());
        assert!(proof.verify(root));
    }

    #[test]
    fn merkle_proof_verify_refuses_path_above_max_depth() {
        let leaf = hash(b"overdeep-event-leaf");
        let siblings = vec![[0x5Au8; 32]; 65];
        // The shared helper refuses an over-deep path outright, so fold the
        // 65 levels by hand to get the root a forger would aim at.
        assert_eq!(
            crate::consensus::merkle_tree::merkle_root_from_proof(
                &leaf,
                0,
                &siblings,
                crate::settlement::commitment_tree::merkle_node_hash,
                crate::settlement::commitment_tree::merkle_odd_promote_hash,
            ),
            None
        );
        let forged_root = siblings.iter().fold(leaf, |cur, sibling| {
            crate::settlement::commitment_tree::merkle_node_hash(&cur, sibling)
        });
        let overdeep = MerkleProof {
            leaf,
            index: 0,
            siblings,
        };
        assert!(
            !overdeep.verify(forged_root),
            "MerkleProof::verify must refuse paths deeper than 64 levels"
        );
    }
}
