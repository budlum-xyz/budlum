//! The external intake root: a sorted-key Merkle tree over the intake state,
//! so one accepted attestation can be proven against a header.
//!
//! The header's `external_intake_root` used to be the digest of the whole
//! intake serialized in one piece. Nothing inside it could be opened: to learn
//! whether one external proof had been accepted, a light client had to fetch
//! the entire intake state and rehash it. The root is now a Merkle tree with
//! one leaf per key, and a key is one of three kinds:
//!
//! | kind | key | value |
//! |---|---|---|
//! | `0` rest | none | the registry height, the quorum rounds, every pin map, the guard |
//! | `1` domain | domain key | the registration without its attestations, and the intake entry |
//! | `2` acceptance | domain key, external height, evidence version | the accepted attestation |
//!
//! Leaves are ordered by their key bytes, which is the order of the maps they
//! come from, so two nodes that hold the same intake build the same tree. The
//! split covers every field of the intake and of each registration: the
//! functions that build the leaves destructure both structs without a rest
//! pattern, so a field added later fails to compile until it is given a leaf.
//!
//! A leaf hashes its key with its value, so a proof for one key cannot be
//! replayed as a proof for another. The root folds the leaf count with the
//! tree root, so a proof also pins how many leaves the tree had.
//!
//! [`ExternalAcceptanceProof`] opens one acceptance leaf. A light client that
//! has verified a global header checks the proof against the header's
//! `external_intake_root` and learns, from the header alone, that the intake
//! accepted that attestation at that block.

use serde::{Deserialize, Serialize};

use crate::core::hash::hash_fields_bytes;
use crate::domain::types::Hash32;
use crate::settlement::commitment_tree::{merkle_node_hash, merkle_odd_promote_hash};

use super::intake::{IntakeEntry, IntakeState};
use super::registry::DomainRegistration;
use super::spec::{DomainKey, FinalityAttestation};

/// Domain tag of a leaf: key bytes, then value bytes.
const LEAF_TAG: &[u8] = b"BDLM_EXTERNAL_INTAKE_LEAF_V1";
/// Domain tag of the root: leaf count, then the tree root.
const ROOT_TAG: &[u8] = b"BDLM_EXTERNAL_INTAKE_V2";

/// The key of one leaf of the intake tree.
///
/// The derived order is the key byte order: the kind byte first, then the
/// domain key, then the height and version, all fixed width and big endian.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum IntakeLeafKey {
    /// Everything in the intake that is not per domain.
    Rest,
    /// One domain's registration (without its attestations) and intake entry.
    Domain(DomainKey),
    /// One accepted attestation.
    Acceptance {
        domain: DomainKey,
        height: u64,
        evidence_version: u32,
    },
}

impl IntakeLeafKey {
    /// The key bytes the leaf hash absorbs.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Rest => vec![0],
            Self::Domain(domain) => {
                let mut bytes = Vec::with_capacity(33);
                bytes.push(1);
                bytes.extend_from_slice(&domain.0);
                bytes
            }
            Self::Acceptance {
                domain,
                height,
                evidence_version,
            } => {
                let mut bytes = Vec::with_capacity(45);
                bytes.push(2);
                bytes.extend_from_slice(&domain.0);
                bytes.extend_from_slice(&height.to_be_bytes());
                bytes.extend_from_slice(&evidence_version.to_be_bytes());
                bytes
            }
        }
    }
}

/// The hash of one leaf.
fn intake_leaf_hash(key: &IntakeLeafKey, value: &[u8]) -> Hash32 {
    hash_fields_bytes(&[LEAF_TAG, &key.to_bytes(), value])
}

/// The intake root from the ordered leaf hashes.
fn fold_root(leaf_count: u64, tree_root: &Hash32) -> Hash32 {
    hash_fields_bytes(&[ROOT_TAG, &leaf_count.to_le_bytes(), tree_root])
}

fn encode<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, String> {
    bincode::serialize(value).map_err(|e| e.to_string())
}

/// The value bytes of one domain leaf: the registration without its
/// attestations, which have leaves of their own, and the intake entry.
fn domain_leaf_value(
    registration: Option<&DomainRegistration>,
    entry: Option<&IntakeEntry>,
) -> Result<Vec<u8>, String> {
    let body = registration.map(|registration| {
        let DomainRegistration {
            record,
            economics,
            versions,
            admission_digest,
            attestations: _,
            attestation_provers,
            provers,
        } = registration;
        (
            record,
            economics,
            versions,
            admission_digest,
            attestation_provers,
            provers,
        )
    });
    encode(&(body, entry))
}

impl IntakeState {
    /// Every leaf of the intake tree, as `(key, value bytes)`, in key order.
    ///
    /// # Errors
    ///
    /// The serializer's message when a part of the state cannot be encoded.
    pub fn root_leaves(&self) -> Result<Vec<(IntakeLeafKey, Vec<u8>)>, String> {
        let Self {
            registry,
            entries,
            quorum,
            pinned_ethereum_committees,
            pinned_bitcoin_anchors,
            pinned_tendermint_anchors,
            pinned_da_committees,
            pinned_hotstuff_committees,
            pinned_dag_committees,
            pinned_casper_ffg_committees,
            pinned_mysticeti_committees,
            pinned_bitvm_anchors,
            pinned_babylon_eots_anchors,
            pinned_nipopow_genesis,
            pinned_ghostdag_anchors,
            pinned_honeybadger_committees,
            guard,
            pinned_bitcoin_timestamps,
        } = self;
        let (registry_height, domains) = registry.root_parts();

        let rest = encode(&(
            registry_height,
            quorum,
            pinned_ethereum_committees,
            pinned_bitcoin_anchors,
            pinned_tendermint_anchors,
            pinned_da_committees,
            pinned_hotstuff_committees,
            pinned_dag_committees,
            pinned_casper_ffg_committees,
            pinned_mysticeti_committees,
            pinned_bitvm_anchors,
            (
                pinned_babylon_eots_anchors,
                pinned_nipopow_genesis,
                pinned_ghostdag_anchors,
                pinned_honeybadger_committees,
                guard,
                pinned_bitcoin_timestamps,
            ),
        ))?;

        let mut leaves = vec![(IntakeLeafKey::Rest, rest)];
        let keys: std::collections::BTreeSet<DomainKey> =
            domains.keys().chain(entries.keys()).copied().collect();
        for domain in &keys {
            let registration = domains.get(domain);
            leaves.push((
                IntakeLeafKey::Domain(*domain),
                domain_leaf_value(registration, entries.get(domain))?,
            ));
        }
        for domain in &keys {
            let Some(registration) = domains.get(domain) else {
                continue;
            };
            for ((height, evidence_version), attestation) in &registration.attestations {
                leaves.push((
                    IntakeLeafKey::Acceptance {
                        domain: *domain,
                        height: *height,
                        evidence_version: *evidence_version,
                    },
                    encode(attestation)?,
                ));
            }
        }
        // The kinds were pushed in order and each map iterates in key order,
        // so the list is already sorted; sorting again costs nothing and keeps
        // the order a property of the keys rather than of this loop.
        leaves.sort_by_key(|leaf| leaf.0);
        Ok(leaves)
    }

    /// The intake root a header carries: the sorted-key Merkle root of
    /// [`Self::root_leaves`], folded with the leaf count. Two nodes that
    /// applied the same events hold the same maps, so they build the same
    /// leaves and the same root.
    ///
    /// # Errors
    ///
    /// The serializer's message when a part of the state cannot be encoded;
    /// callers surface it rather than substituting a default root, because a
    /// root that silently becomes constant is worse than an error.
    pub fn state_digest(&self) -> Result<Hash32, String> {
        let hashes = self.root_leaf_hashes()?;
        let tree = crate::consensus::merkle_tree::merkle_root(
            &hashes,
            merkle_node_hash,
            merkle_odd_promote_hash,
        );
        Ok(fold_root(hashes.len() as u64, &tree))
    }

    fn root_leaf_hashes(&self) -> Result<Vec<Hash32>, String> {
        Ok(self
            .root_leaves()?
            .iter()
            .map(|(key, value)| intake_leaf_hash(key, value))
            .collect())
    }

    /// The proof that the attestation accepted for `domain` at external
    /// `height` under `evidence_version` is inside the root [`Self::state_digest`] returns.
    /// `Ok(None)` when no such attestation was accepted.
    ///
    /// # Errors
    ///
    /// The serializer's message when a part of the state cannot be encoded.
    pub fn prove_acceptance(
        &self,
        domain: &DomainKey,
        height: u64,
        evidence_version: u32,
    ) -> Result<Option<ExternalAcceptanceProof>, String> {
        let Some(attestation) = self
            .registry
            .domain(domain)
            .and_then(|registration| registration.attestations.get(&(height, evidence_version)))
        else {
            return Ok(None);
        };
        if attestation.domain != *domain {
            return Err(
                "an accepted attestation names another domain than the registration holding it"
                    .to_string(),
            );
        }
        let key = IntakeLeafKey::Acceptance {
            domain: *domain,
            height,
            evidence_version,
        };
        let leaves = self.root_leaves()?;
        let Some(index) = leaves.iter().position(|(k, _)| *k == key) else {
            return Err("an accepted attestation has no leaf in the intake tree".to_string());
        };
        let hashes: Vec<Hash32> = leaves
            .iter()
            .map(|(key, value)| intake_leaf_hash(key, value))
            .collect();
        let siblings = crate::consensus::merkle_tree::merkle_proof(
            &hashes,
            index,
            merkle_node_hash,
            merkle_odd_promote_hash,
        )
        .ok_or_else(|| "the intake tree has no path for its own leaf".to_string())?;
        Ok(Some(ExternalAcceptanceProof {
            attestation: attestation.clone(),
            evidence_version,
            index: index as u64,
            leaf_count: hashes.len() as u64,
            siblings,
        }))
    }
}

/// An opened acceptance leaf of the intake tree: the attestation, where its
/// leaf sits, and the sibling path to the root.
///
/// The leaf key is rebuilt from the attestation itself (its domain and
/// height) and the evidence version, so the proof cannot name one key and
/// carry another key's attestation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalAcceptanceProof {
    pub attestation: FinalityAttestation,
    pub evidence_version: u32,
    pub index: u64,
    pub leaf_count: u64,
    pub siblings: Vec<Hash32>,
}

impl ExternalAcceptanceProof {
    /// The key of the leaf this proof opens.
    #[must_use]
    pub fn key(&self) -> IntakeLeafKey {
        IntakeLeafKey::Acceptance {
            domain: self.attestation.domain,
            height: self.attestation.height,
            evidence_version: self.evidence_version,
        }
    }

    /// Checks the proof against an intake root.
    ///
    /// # Errors
    ///
    /// A message naming the failed step: the version does not match the
    /// attestation, the attestation cannot be encoded, the index is outside
    /// the tree, the path does not fit the index, or the rebuilt root differs.
    pub fn verify(&self, root: &Hash32) -> Result<(), String> {
        if self.attestation.evidence_version != self.evidence_version {
            return Err(format!(
                "the proof names evidence version {} but the attestation carries {}",
                self.evidence_version, self.attestation.evidence_version
            ));
        }
        if self.index >= self.leaf_count {
            return Err(format!(
                "leaf index {} is outside a tree of {} leaves",
                self.index, self.leaf_count
            ));
        }
        let index = usize::try_from(self.index)
            .map_err(|_| format!("leaf index {} does not fit this platform", self.index))?;
        let leaf = intake_leaf_hash(&self.key(), &encode(&self.attestation)?);
        let tree = crate::consensus::merkle_tree::merkle_root_from_proof(
            &leaf,
            index,
            &self.siblings,
            merkle_node_hash,
            merkle_odd_promote_hash,
        )
        .ok_or_else(|| "the sibling path does not fit the leaf index".to_string())?;
        if fold_root(self.leaf_count, &tree) != *root {
            return Err("the proof does not rebuild the intake root".to_string());
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "intake_root_tests.rs"]
mod tests;
