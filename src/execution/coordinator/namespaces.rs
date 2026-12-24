//! The rows of the execution environments and the trees over them.
//!
//! A contract writes a row for a fraction of an atom, and every block that
//! touches one state has to name the root of all of them. The rows are
//! therefore shared between the copies of the state ([`ChunkMap`]), and each
//! group keeps its Merkle tree: a root hashes the paths of the rows written
//! since the last one, not the whole table again.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Deref;
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::core::chunk_map::ChunkMap;
use crate::core::hash::hash_fields_bytes;
use crate::execution::coordinator::state::RootGroup;

type Digest = [u8; 32];
const EMPTY: Digest = [0u8; 32];
/// The levels of a tree: one for each bit of a path.
const LEVELS: usize = 256;
/// Below this many changes one thread is quicker than two.
const PARALLEL_FROM: usize = 32;

/// The value of a row, shared between copies: a chunk of rows is copied
/// without the contract codes in it.
///
/// exposed for: readers of [`Rows`], which hands it out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowValue(Arc<Vec<u8>>);

impl Deref for RowValue {
    type Target = Vec<u8>;

    fn deref(&self) -> &Vec<u8> {
        &self.0
    }
}

impl Serialize for RowValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.as_ref().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for RowValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Vec::deserialize(deserializer).map(|value| Self(Arc::new(value)))
    }
}

/// The rows of one namespace by their hex key.
pub type Rows = ChunkMap<String, RowValue>;

/// `namespace -> (hex_key -> value)`, and the trees over it.
#[derive(Default)]
pub struct Namespaces {
    rows: BTreeMap<String, Rows>,
    trees: Mutex<Trees>,
}

/// The trees as they stood at the last root.
#[derive(Clone, Default)]
struct Trees {
    /// The tree of every group that holds a row; `None` until a root is asked
    /// for, and then all of them are built.
    built: Option<BTreeMap<RootGroup, Arc<Node>>>,
    /// The rows written since.
    written: BTreeSet<(String, String)>,
}

impl Namespaces {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows.values().all(ChunkMap::is_empty)
    }

    #[must_use]
    pub fn get(&self, ns: &str) -> Option<&Rows> {
        self.rows.get(ns)
    }

    /// Set a row, or take it out.
    pub(crate) fn set(&mut self, ns: &str, hex_key: String, value: Option<&[u8]>) {
        let trees = self.trees.get_mut().unwrap_or_else(PoisonError::into_inner);
        if trees.built.is_some() {
            trees.written.insert((ns.to_string(), hex_key.clone()));
        }
        if let Some(value) = value {
            self.rows
                .entry(ns.to_string())
                .or_default()
                .insert(hex_key, RowValue(Arc::new(value.to_vec())));
        } else if let Some(rows) = self.rows.get_mut(ns) {
            rows.remove(&hex_key);
            if rows.is_empty() {
                self.rows.remove(ns);
            }
        }
    }

    /// The root of the sparse tree over the rows of `group`.
    pub(crate) fn root(&self, group: RootGroup) -> Digest {
        self.with_tree(group, |tree| tree.map_or(EMPTY, |tree| tree.hash))
    }

    /// The siblings that are not empty on the way to `(ns, key)`, by depth.
    pub(crate) fn siblings(&self, group: RootGroup, ns: &str, key: &[u8]) -> Vec<(u8, Digest)> {
        let path = path_of(ns, key);
        self.with_tree(group, |tree| siblings(tree, &path))
    }

    fn with_tree<R>(&self, group: RootGroup, read: impl FnOnce(Option<&Node>) -> R) -> R {
        let mut trees = self.trees.lock().unwrap_or_else(PoisonError::into_inner);
        let Trees { built, written } = &mut *trees;
        let mut changes: BTreeMap<RootGroup, BTreeMap<Digest, Option<Digest>>> = BTreeMap::new();
        let mut change = |ns: &str, hex_key: &str, value: Option<&RowValue>| {
            // A key that is no hex reaches this only from a doctored
            // snapshot and has no place in any tree.
            if let (Some(group), Ok(key)) = (RootGroup::for_namespace(ns), hex::decode(hex_key)) {
                let leaf = value.map(|value| leaf_of(ns, &key, value));
                changes
                    .entry(group)
                    .or_default()
                    .insert(path_of(ns, &key), leaf);
            }
        };
        if built.is_none() {
            for (ns, rows) in &self.rows {
                for (hex_key, value) in rows.iter() {
                    change(ns, hex_key, Some(value));
                }
            }
        }
        for (ns, hex_key) in std::mem::take(written) {
            let value = self.rows.get(&ns).and_then(|rows| rows.get(&hex_key));
            change(&ns, &hex_key, value);
        }
        let built = built.get_or_insert_with(BTreeMap::new);
        for (group, changes) in changes {
            let changes: Vec<_> = changes.into_iter().collect();
            match apply(built.remove(&group), &changes, 0) {
                Some(tree) => built.insert(group, tree),
                None => None,
            };
        }
        read(built.get(&group).map(Arc::as_ref))
    }
}

impl Clone for Namespaces {
    fn clone(&self) -> Self {
        let trees = self.trees.lock().unwrap_or_else(PoisonError::into_inner);
        Self {
            rows: self.rows.clone(),
            trees: Mutex::new(trees.clone()),
        }
    }
}

impl PartialEq for Namespaces {
    fn eq(&self, other: &Self) -> bool {
        self.rows == other.rows
    }
}

impl Eq for Namespaces {}

impl std::fmt::Debug for Namespaces {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.rows.fmt(f)
    }
}

impl Serialize for Namespaces {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.rows.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Namespaces {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        BTreeMap::deserialize(deserializer).map(|rows| Self {
            rows,
            trees: Mutex::default(),
        })
    }
}

fn path_of(ns: &str, key: &[u8]) -> Digest {
    hash_fields_bytes(&[b"BDLM_UEL_NS_KEY_V1", ns.as_bytes(), key])
}

fn leaf_of(ns: &str, key: &[u8], value: &[u8]) -> Digest {
    hash_fields_bytes(&[b"BDLM_UEL_NS_LEAF_V1", ns.as_bytes(), key, value])
}

/// Whether `path` turns right at `depth`.
fn bit(path: &Digest, depth: usize) -> bool {
    path.get(depth / 8)
        .is_some_and(|byte| (byte >> (7 - depth % 8)) & 1 == 1)
}

fn hash_node(left: &Digest, right: &Digest) -> Digest {
    hash_fields_bytes(&[b"BDLM_UEL_NS_NODE_V1", left, right])
}

/// The hash at `depth` of a subtree whose only row is `leaf` at `path`.
fn lone(path: &Digest, leaf: &Digest, depth: usize) -> Digest {
    (depth..LEVELS).rev().fold(*leaf, |below, level| {
        if bit(path, level) {
            hash_node(&EMPTY, &below)
        } else {
            hash_node(&below, &EMPTY)
        }
    })
}

/// A subtree that holds a row.
struct Node {
    hash: Digest,
    kind: Kind,
}

enum Kind {
    /// The only row below here: its path and its leaf.
    Lone(Digest, Digest),
    /// Two rows or more, left and right.
    Fork(Option<Arc<Node>>, Option<Arc<Node>>),
}

/// The subtree at `depth` after `changes`, which are in path order: a new
/// leaf, or `None` for a row that is gone.
fn apply(
    node: Option<Arc<Node>>,
    changes: &[(Digest, Option<Digest>)],
    depth: usize,
) -> Option<Arc<Node>> {
    if changes.is_empty() {
        return node;
    }
    let (left, right) = match node.as_deref().map(|node| &node.kind) {
        Some(Kind::Fork(left, right)) => (left.clone(), right.clone()),
        held => {
            // At most one row stands here: carry it down with the new ones.
            let mut leaves: BTreeMap<Digest, Digest> = BTreeMap::new();
            if let Some(Kind::Lone(path, leaf)) = held {
                leaves.insert(*path, *leaf);
            }
            for (path, leaf) in changes {
                match leaf {
                    Some(leaf) => leaves.insert(*path, *leaf),
                    None => leaves.remove(path),
                };
            }
            let leaves: Vec<_> = leaves.into_iter().collect();
            return build(&leaves, depth);
        }
    };
    drop(node);
    let (to_left, to_right) =
        changes.split_at(changes.partition_point(|(path, _)| !bit(path, depth)));
    fork(
        both(
            changes.len(),
            || apply(left, to_left, depth + 1),
            || apply(right, to_right, depth + 1),
        ),
        depth,
    )
}

/// The subtree at `depth` over `leaves`, which are in path order.
fn build(leaves: &[(Digest, Digest)], depth: usize) -> Option<Arc<Node>> {
    match leaves {
        [] => None,
        [(path, leaf)] => Some(Arc::new(Node {
            hash: lone(path, leaf, depth),
            kind: Kind::Lone(*path, *leaf),
        })),
        _ => {
            let (left, right) =
                leaves.split_at(leaves.partition_point(|(path, _)| !bit(path, depth)));
            fork(
                both(
                    leaves.len(),
                    || build(left, depth + 1),
                    || build(right, depth + 1),
                ),
                depth,
            )
        }
    }
}

fn both<R: Send>(
    work: usize,
    left: impl FnOnce() -> R + Send,
    right: impl FnOnce() -> R + Send,
) -> (R, R) {
    // Miri does not follow the thread pool.
    if work < PARALLEL_FROM || cfg!(miri) {
        (left(), right())
    } else {
        rayon::join(left, right)
    }
}

/// The subtree at `depth` over two halves. One that is left with a single row
/// takes the shape it would have been built in.
fn fork((left, right): (Option<Arc<Node>>, Option<Arc<Node>>), depth: usize) -> Option<Arc<Node>> {
    let only = match (&left, &right) {
        (None, None) => return None,
        (Some(only), None) | (None, Some(only)) => Some(only),
        (Some(_), Some(_)) => None,
    };
    let hash_of = |half: &Option<Arc<Node>>| half.as_ref().map_or(EMPTY, |half| half.hash);
    let hash = hash_node(&hash_of(&left), &hash_of(&right));
    let kind = match only.map(|only| &only.kind) {
        Some(Kind::Lone(path, leaf)) => Kind::Lone(*path, *leaf),
        _ => Kind::Fork(left, right),
    };
    debug_assert!(depth < LEVELS);
    Some(Arc::new(Node { hash, kind }))
}

fn siblings(tree: Option<&Node>, target: &Digest) -> Vec<(u8, Digest)> {
    let mut found = Vec::new();
    let mut at = tree;
    for depth in 0..=u8::MAX {
        let level = usize::from(depth);
        match at.map(|node| &node.kind) {
            None => break,
            Some(Kind::Lone(path, leaf)) => {
                // The one row here is a sibling where its path leaves ours.
                if let Some(level) = (level..LEVELS).find(|l| bit(path, *l) != bit(target, *l)) {
                    if let Ok(depth) = u8::try_from(level) {
                        found.push((depth, lone(path, leaf, level + 1)));
                    }
                }
                break;
            }
            Some(Kind::Fork(left, right)) => {
                let (next, beside) = if bit(target, level) {
                    (right, left)
                } else {
                    (left, right)
                };
                if let Some(beside) = beside {
                    found.push((depth, beside.hash));
                }
                at = next.as_deref();
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution::coordinator::state::{
        uel_proof_matches_root, ExecutionState, NS_EVM_ACCOUNT, NS_EVM_STORAGE, NS_SVM_ACCOUNT,
    };

    /// The definition of the tree, hashed level by level from its rows.
    fn sparse_merkle_subtree(entries: &[([u8; 32], [u8; 32])], depth: usize) -> [u8; 32] {
        if entries.is_empty() {
            return [0u8; 32];
        }
        if depth >= 256 {
            return entries.first().map_or([0u8; 32], |(_, h)| *h);
        }
        let split = entries.partition_point(|(k, _)| !bit(k, depth));
        let (left_slice, right_slice) = entries.split_at(split);
        let left = sparse_merkle_subtree(left_slice, depth + 1);
        let right = sparse_merkle_subtree(right_slice, depth + 1);
        if left == [0u8; 32] && right == [0u8; 32] {
            [0u8; 32]
        } else {
            hash_node(&left, &right)
        }
    }

    fn collect_sparse_siblings(
        entries: &[([u8; 32], [u8; 32])],
        target_path: &[u8; 32],
        depth: usize,
        out: &mut Vec<(u8, [u8; 32])>,
    ) {
        if entries.is_empty() || depth >= 256 {
            return;
        }
        let split = entries.partition_point(|(k, _)| !bit(k, depth));
        let (left_slice, right_slice) = entries.split_at(split);
        if bit(target_path, depth) {
            let sib = sparse_merkle_subtree(left_slice, depth + 1);
            if sib != [0u8; 32] {
                out.push((depth as u8, sib));
            }
            collect_sparse_siblings(right_slice, target_path, depth + 1, out);
        } else {
            let sib = sparse_merkle_subtree(right_slice, depth + 1);
            if sib != [0u8; 32] {
                out.push((depth as u8, sib));
            }
            collect_sparse_siblings(left_slice, target_path, depth + 1, out);
        }
    }

    fn check(tree: Option<&Arc<Node>>, rows: &BTreeMap<Digest, Digest>, targets: &[Digest]) {
        let entries: Vec<_> = rows.iter().map(|(path, leaf)| (*path, *leaf)).collect();
        assert_eq!(
            tree.map_or(EMPTY, |tree| tree.hash),
            sparse_merkle_subtree(&entries, 0)
        );
        for target in targets {
            let mut expected = Vec::new();
            collect_sparse_siblings(&entries, target, 0, &mut expected);
            assert_eq!(siblings(tree.map(Arc::as_ref), target), expected);
        }
    }

    /// Rows come, change and go in batches, some of them on paths that part
    /// only at their last bits: the kept tree has the root and the siblings of
    /// the definition after every batch.
    #[test]
    fn the_kept_tree_is_the_one_its_definition_gives() {
        let mut tree = None;
        let mut rows = BTreeMap::new();
        let mut n = 5u64;
        for batch in 0..40u64 {
            let mut changes = BTreeMap::new();
            for _ in 0..(batch % 7) * 8 + 1 {
                n = n.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                let mut path = hash_fields_bytes(&[&((n >> 33) % 60).to_le_bytes()]);
                if n >> 63 == 1 {
                    path = [0x5A; 32];
                    path[31] = (n >> 40) as u8 & 7;
                }
                let gone = batch > 20 && !(n >> 50).is_multiple_of(3);
                changes.insert(
                    path,
                    (!gone).then(|| hash_fields_bytes(&[&n.to_le_bytes()])),
                );
            }
            for (path, leaf) in &changes {
                match leaf {
                    Some(leaf) => rows.insert(*path, *leaf),
                    None => rows.remove(path),
                };
            }
            let changes: Vec<_> = changes.into_iter().collect();
            tree = apply(tree, &changes, 0);
            let targets: Vec<_> = changes.iter().map(|(path, _)| *path).collect();
            check(tree.as_ref(), &rows, &targets[..targets.len().min(3)]);
        }
        let gone: Vec<_> = rows.keys().map(|path| (*path, None)).collect();
        assert!(apply(tree, &gone, 0).is_none());
    }

    /// A state that was written to, copied and written to again names the
    /// root, and opens the proofs, of one read from its bytes.
    #[test]
    fn a_state_with_a_history_has_the_root_of_a_decoded_one() {
        let mut state = ExecutionState::new();
        for step in 0..120u64 {
            let ns = [NS_EVM_STORAGE, NS_EVM_ACCOUNT, NS_SVM_ACCOUNT][(step % 3) as usize];
            let key = (step * 7 % 50).to_be_bytes();
            let value = step.to_be_bytes();
            let mut copy = state.clone();
            copy.write(ns, &key, Some(b"dropped")).unwrap();
            let _ = copy.execution_root();
            let value = (step % 4 != 3).then_some(value.as_slice());
            state.write(ns, &key, value).unwrap();
            if step % 5 != 0 {
                continue;
            }
            let bytes = bincode::serialize(&state).unwrap();
            let decoded: ExecutionState = bincode::deserialize(&bytes).unwrap();
            assert_eq!(state, decoded);
            let root = decoded.execution_root();
            assert_eq!(state.execution_root(), root);
            let proof = state.build_execution_proof(ns, &key).unwrap();
            assert_eq!(proof, decoded.build_execution_proof(ns, &key).unwrap());
            assert!(uel_proof_matches_root(&proof, &root));
        }
    }

    /// One write into a large table hashes its own path, not the table.
    #[test]
    fn a_write_keeps_the_rest_of_the_tree() {
        let mut state = Namespaces::default();
        for n in 0..2_000u32 {
            state.set(NS_EVM_STORAGE, hex::encode(n.to_be_bytes()), Some(&[1]));
        }
        let _ = state.root(RootGroup::Evm);
        let before = state.clone();
        state.set(NS_EVM_STORAGE, hex::encode(7u32.to_be_bytes()), Some(&[2]));
        assert_ne!(state.root(RootGroup::Evm), before.root(RootGroup::Evm));
        let halves = |state: &Namespaces| {
            let trees = state.trees.lock().unwrap();
            match &trees.built.as_ref().unwrap()[&RootGroup::Evm].kind {
                Kind::Fork(Some(left), Some(right)) => (left.clone(), right.clone()),
                _ => panic!("a table of two thousand rows forks at its root"),
            }
        };
        let (now, then) = (halves(&state), halves(&before));
        assert_ne!(
            Arc::ptr_eq(&now.0, &then.0),
            Arc::ptr_eq(&now.1, &then.1),
            "exactly one half is new"
        );
    }
}
