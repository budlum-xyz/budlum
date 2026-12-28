//! The ordered keyed Merkle tree, and the Module Root Tree built from it.
//!
//! Every module of the account state produces exactly one 32-byte root. The
//! Module Root Tree places those roots as leaves `(tag, root)`, ordered by
//! tag, in a binary Merkle tree. An odd node moves up unchanged; it is never
//! paired with itself (the rule `crates/bud-core/src/segment.rs` uses for the object
//! commitment). The tree root is `module_tree_root`: the global header V12
//! carries it, and the state root is `H(accounts root || module_tree_root)`
//! (see [`crate::core::account::AccountState::state_root_body`]). One module
//! root is therefore proven against a header with a logarithmic path rather
//! than with a header field per module, and a new module adds a leaf rather
//! than a header field.
//!
//! The same tree, under a different domain tag, is the ordered keyed Merkle
//! root the header carries for the external intake.
//!
//! Hashing is SHA-256 over length-prefixed fields
//! ([`crate::core::hash::hash_fields_bytes`]):
//!
//! * leaf: `(domain, 0x00, key, value)`;
//! * node: `(domain, 0x01, left, right)`;
//! * empty tree: `(domain, 0x02)`.

use crate::core::hash::hash_fields_bytes;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A level this wide is hashed on every core.
const PARALLEL_LEVEL: usize = 4_096;

/// Domain tag of the Module Root Tree.
pub const MODULE_TREE_DOMAIN: &[u8] = b"BDLM_MODULE_TREE_V1";

/// Domain tag of the external-intake keyed tree in the global header.
pub const EXTERNAL_INTAKE_TREE_DOMAIN: &[u8] = b"BDLM_EXTERNAL_INTAKE_TREE_V1";

/// A keyed Merkle tree: leaves ordered by key, one value per key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyedMerkle {
    domain: &'static [u8],
    leaves: BTreeMap<Vec<u8>, [u8; 32]>,
}

/// An inclusion path for one key of a [`KeyedMerkle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyedMerkleProof {
    /// The leaf's position in key order.
    pub index: u64,
    /// How many leaves the tree holds.
    pub leaf_count: u64,
    /// The siblings from the leaf up; a level where the node moved up
    /// unpaired contributes none.
    pub siblings: Vec<[u8; 32]>,
}

fn leaf_hash(domain: &[u8], key: &[u8], value: &[u8; 32]) -> [u8; 32] {
    hash_fields_bytes(&[domain, &[0x00], key, value])
}

fn node_hash(domain: &[u8], left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    hash_fields_bytes(&[domain, &[0x01], left, right])
}

/// The root of a tree that holds no leaf.
#[must_use]
pub fn empty_root(domain: &[u8]) -> [u8; 32] {
    hash_fields_bytes(&[domain, &[0x02]])
}

fn next_level(domain: &[u8], level: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let node = |pair: &[[u8; 32]]| match pair {
        [left, right] => node_hash(domain, left, right),
        [single] => *single,
        _ => unreachable!("chunks(2) yields one or two items"),
    };
    // Miri does not follow rayon's threads.
    if level.len() < PARALLEL_LEVEL || cfg!(miri) {
        level.chunks(2).map(node).collect()
    } else {
        level.par_chunks(2).map(node).collect()
    }
}

/// The leaf of `value` under `key`, for a caller that keeps its leaves and
/// folds them with [`root_of_leaves`].
pub(crate) fn keyed_leaf(domain: &[u8], key: &[u8], value: &[u8; 32]) -> [u8; 32] {
    leaf_hash(domain, key, value)
}

/// The root over leaves in key order: what [`KeyedMerkle::root`] gives for
/// the same rows.
pub(crate) fn root_of_leaves(domain: &[u8], mut level: Vec<[u8; 32]>) -> [u8; 32] {
    while level.len() > 1 {
        level = next_level(domain, &level);
    }
    level.first().copied().unwrap_or_else(|| empty_root(domain))
}

impl KeyedMerkle {
    /// An empty tree under `domain`.
    #[must_use]
    pub const fn new(domain: &'static [u8]) -> Self {
        Self {
            domain,
            leaves: BTreeMap::new(),
        }
    }

    /// Set the value of `key`, replacing an earlier one.
    pub fn insert(&mut self, key: impl Into<Vec<u8>>, value: [u8; 32]) {
        self.leaves.insert(key.into(), value);
    }

    /// The value held for `key`.
    #[must_use]
    pub fn get(&self, key: &[u8]) -> Option<[u8; 32]> {
        self.leaves.get(key).copied()
    }

    /// How many leaves the tree holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    /// Whether the tree holds no leaf.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// The keys in tree order.
    pub fn keys(&self) -> impl Iterator<Item = &[u8]> {
        self.leaves.keys().map(Vec::as_slice)
    }

    fn leaf_level(&self) -> Vec<[u8; 32]> {
        self.leaves
            .iter()
            .map(|(k, v)| leaf_hash(self.domain, k, v))
            .collect()
    }

    /// The tree root.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        root_of_leaves(self.domain, self.leaf_level())
    }

    /// The inclusion path of `key`, if the tree holds it.
    #[must_use]
    pub fn prove(&self, key: &[u8]) -> Option<KeyedMerkleProof> {
        let index = self.leaves.keys().position(|k| k.as_slice() == key)?;
        let mut level = self.leaf_level();
        let leaf_count = u64::try_from(level.len()).ok()?;
        let mut idx = index;
        let mut siblings = Vec::new();
        while level.len() > 1 {
            let sibling = idx ^ 1;
            if let Some(s) = level.get(sibling) {
                siblings.push(*s);
            }
            level = next_level(self.domain, &level);
            idx /= 2;
        }
        Some(KeyedMerkleProof {
            index: u64::try_from(index).ok()?,
            leaf_count,
            siblings,
        })
    }
}

/// Check that `root` holds `(key, value)` under `domain` through `proof`.
#[must_use]
pub fn verify_keyed(
    domain: &[u8],
    root: &[u8; 32],
    key: &[u8],
    value: &[u8; 32],
    proof: &KeyedMerkleProof,
) -> bool {
    if proof.leaf_count == 0 || proof.index >= proof.leaf_count {
        return false;
    }
    let mut acc = leaf_hash(domain, key, value);
    let mut idx = proof.index;
    let mut count = proof.leaf_count;
    let mut siblings = proof.siblings.iter();
    while count > 1 {
        if idx % 2 == 1 {
            let Some(s) = siblings.next() else {
                return false;
            };
            acc = node_hash(domain, s, &acc);
        } else if idx + 1 < count {
            let Some(s) = siblings.next() else {
                return false;
            };
            acc = node_hash(domain, &acc, s);
        }
        idx /= 2;
        count = count.div_ceil(2);
    }
    siblings.next().is_none() && acc == *root
}

/// The Module Root Tree of one state: every module's root under its tag.
pub type ModuleTree = KeyedMerkle;

/// A module root proven against a `module_tree_root`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleInclusion {
    /// The module's leaf tag, such as `bud_v1`.
    pub tag: String,
    /// The module's own root.
    pub module_root: [u8; 32],
    /// The path from the leaf to the tree root.
    pub proof: KeyedMerkleProof,
}

impl ModuleInclusion {
    /// Check the inclusion against a `module_tree_root`, for example the one
    /// a finalized global header V12 carries.
    #[must_use]
    pub fn verify(&self, module_tree_root: &[u8; 32]) -> bool {
        verify_keyed(
            MODULE_TREE_DOMAIN,
            module_tree_root,
            self.tag.as_bytes(),
            &self.module_root,
            &self.proof,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(n: u8) -> KeyedMerkle {
        let mut t = KeyedMerkle::new(MODULE_TREE_DOMAIN);
        for i in 0..n {
            t.insert(format!("m{i:02}_v1"), [i; 32]);
        }
        t
    }

    #[test]
    fn every_leaf_of_every_size_is_proven_and_nothing_else_is() {
        for n in 1..=17u8 {
            let t = tree(n);
            let root = t.root();
            for i in 0..n {
                let key = format!("m{i:02}_v1");
                let proof = t.prove(key.as_bytes()).unwrap();
                assert!(verify_keyed(
                    MODULE_TREE_DOMAIN,
                    &root,
                    key.as_bytes(),
                    &[i; 32],
                    &proof
                ));
                // A different value under the same key fails.
                assert!(!verify_keyed(
                    MODULE_TREE_DOMAIN,
                    &root,
                    key.as_bytes(),
                    &[0xEE; 32],
                    &proof
                ));
                // The same path under another domain fails.
                assert!(!verify_keyed(
                    EXTERNAL_INTAKE_TREE_DOMAIN,
                    &root,
                    key.as_bytes(),
                    &[i; 32],
                    &proof
                ));
                // A path with an extra sibling fails.
                let mut long = proof.clone();
                long.siblings.push([0; 32]);
                assert!(!verify_keyed(
                    MODULE_TREE_DOMAIN,
                    &root,
                    key.as_bytes(),
                    &[i; 32],
                    &long
                ));
            }
        }
    }

    #[test]
    fn an_odd_node_moves_up_and_is_never_paired_with_itself() {
        let three = tree(3);
        let mut four = tree(3);
        four.insert("m02_v2", [2; 32]);
        assert_ne!(three.root(), four.root());
        let level: Vec<[u8; 32]> = three.leaf_level();
        let expected = node_hash(
            MODULE_TREE_DOMAIN,
            &node_hash(MODULE_TREE_DOMAIN, &level[0], &level[1]),
            &level[2],
        );
        assert_eq!(three.root(), expected);
    }

    #[test]
    fn order_is_by_key_not_by_insertion() {
        let mut a = KeyedMerkle::new(MODULE_TREE_DOMAIN);
        a.insert("bud_v1", [1; 32]);
        a.insert("ai_v1", [2; 32]);
        let mut b = KeyedMerkle::new(MODULE_TREE_DOMAIN);
        b.insert("ai_v1", [2; 32]);
        b.insert("bud_v1", [1; 32]);
        assert_eq!(a.root(), b.root());
        assert_ne!(a.root(), empty_root(MODULE_TREE_DOMAIN));
        assert_eq!(
            KeyedMerkle::new(MODULE_TREE_DOMAIN).root(),
            empty_root(MODULE_TREE_DOMAIN)
        );
    }

    #[test]
    fn module_inclusion_verifies_against_the_tree_root() {
        let t = tree(9);
        let inc = ModuleInclusion {
            tag: String::from("m04_v1"),
            module_root: [4; 32],
            proof: t.prove(b"m04_v1").unwrap(),
        };
        assert!(inc.verify(&t.root()));
        assert!(!inc.verify(&tree(8).root()));
    }
}
