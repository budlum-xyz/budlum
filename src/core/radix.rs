//! A map with a root: a radix-16 trie whose shape follows from what it holds.
//!
//! A clone shares every node, a change copies only the nodes on its way, and
//! a root hashes only what changed since the last one. So a table of
//! millions of rows that a block touches a few thousand of costs that block
//! the few thousand.
//!
//! A row stands at the first place its key is alone at, whatever order the
//! rows came in: two nodes with the same rows have the same root.

use crate::core::hash::hash_fields_bytes;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, OnceLock};

type Hash = [u8; 32];

const TAG: &[u8] = b"BDLM_RADIX_NODE_V1";

/// A key read four bits at a time.
///
/// Convenience: the bound of `Radix`, which `src/bud/lane/book.rs` keeps its
/// lanes in.
pub trait RadixKey: Copy + Eq {
    /// The four bits at `depth`.
    fn nibble(&self, depth: usize) -> usize;
    /// Its bytes in a leaf.
    fn bytes(&self) -> Vec<u8>;
}

impl RadixKey for Hash {
    fn nibble(&self, depth: usize) -> usize {
        let byte = self.get(depth / 2).copied().unwrap_or_default();
        usize::from(if depth.is_multiple_of(2) {
            byte >> 4
        } else {
            byte & 15
        })
    }
    fn bytes(&self) -> Vec<u8> {
        self.to_vec()
    }
}

/// Numbers given in order differ in their lowest bits, so those come first.
impl RadixKey for u64 {
    fn nibble(&self, depth: usize) -> usize {
        let shift = u32::try_from(depth * 4).unwrap_or(u32::MAX);
        self.checked_shr(shift).map_or(0, |n| (n & 15) as usize)
    }
    fn bytes(&self) -> Vec<u8> {
        self.to_le_bytes().to_vec()
    }
}

/// A row: its bytes in a leaf.
pub trait RadixRow: Clone {
    /// Every byte the root stands for.
    fn row(&self) -> Vec<u8>;
}

impl RadixRow for () {
    fn row(&self) -> Vec<u8> {
        Vec::new()
    }
}

impl RadixRow for Hash {
    fn row(&self) -> Vec<u8> {
        self.to_vec()
    }
}

#[derive(Debug, Clone)]
struct Leaf<K, V> {
    key: K,
    value: V,
    hash: OnceLock<Hash>,
}

#[derive(Debug, Clone)]
struct Branch<K, V> {
    kids: [Option<Arc<Node<K, V>>>; 16],
    hash: OnceLock<Hash>,
}

#[derive(Debug, Clone)]
enum Node<K, V> {
    Leaf(Leaf<K, V>),
    Branch(Branch<K, V>),
}

impl<K: RadixKey, V: RadixRow> Node<K, V> {
    const fn leaf(key: K, value: V) -> Self {
        Self::Leaf(Leaf {
            key,
            value,
            hash: OnceLock::new(),
        })
    }

    fn hash(&self) -> Hash {
        match self {
            Self::Leaf(l) => *l
                .hash
                .get_or_init(|| hash_fields_bytes(&[TAG, &[0], &l.key.bytes(), &l.value.row()])),
            Self::Branch(b) => *b.hash.get_or_init(|| {
                let mut taken = 0u16;
                let mut below = Vec::with_capacity(16 * 32);
                for (place, kid) in b.kids.iter().enumerate() {
                    if let Some(kid) = kid {
                        taken |= 1 << place;
                        below.extend_from_slice(&kid.hash());
                    }
                }
                hash_fields_bytes(&[TAG, &[1], &taken.to_le_bytes(), &below])
            }),
        }
    }
}

impl<K: RadixKey, V: RadixRow> Branch<K, V> {
    fn slot(&mut self, key: &K, depth: usize) -> Option<&mut Option<Arc<Node<K, V>>>> {
        self.hash = OnceLock::new();
        self.kids.get_mut(key.nibble(depth))
    }

    /// The leaf that stands alone below, which then takes the branch's place.
    fn lone_leaf(&self) -> Option<Arc<Node<K, V>>> {
        let mut kids = self.kids.iter().flatten();
        let only = kids.next()?;
        (kids.next().is_none() && matches!(**only, Node::Leaf(_))).then(|| Arc::clone(only))
    }
}

fn put<K: RadixKey, V: RadixRow>(
    at: &mut Option<Arc<Node<K, V>>>,
    depth: usize,
    key: K,
    value: V,
) -> Option<V> {
    let Some(node) = at else {
        *at = Some(Arc::new(Node::leaf(key, value)));
        return None;
    };
    // Another key stands here: it moves one down, below a branch.
    let other = match &**node {
        Node::Leaf(l) if l.key != key => Some(l.key),
        _ => None,
    };
    if let Some(other) = other {
        let mut branch = Branch {
            kids: Default::default(),
            hash: OnceLock::new(),
        };
        if let Some(slot) = branch.slot(&other, depth) {
            *slot = Some(Arc::clone(node));
        }
        *node = Arc::new(Node::Branch(branch));
    }
    match Arc::make_mut(node) {
        Node::Leaf(l) => {
            l.hash = OnceLock::new();
            Some(std::mem::replace(&mut l.value, value))
        }
        Node::Branch(b) => put(b.slot(&key, depth)?, depth + 1, key, value),
    }
}

fn take<K: RadixKey, V: RadixRow>(
    at: &mut Option<Arc<Node<K, V>>>,
    depth: usize,
    key: &K,
) -> Option<V> {
    let node = at.as_mut()?;
    if let Node::Leaf(l) = &**node {
        let gone = (l.key == *key).then(|| l.value.clone())?;
        *at = None;
        return Some(gone);
    }
    let Node::Branch(b) = Arc::make_mut(node) else {
        return None;
    };
    let gone = take(b.slot(key, depth)?, depth + 1, key)?;
    if let Some(leaf) = b.lone_leaf() {
        *at = Some(leaf);
    }
    Some(gone)
}

/// The map.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    from = "Vec<(K, V)>",
    into = "Vec<(K, V)>",
    bound(
        serialize = "K: RadixKey + Serialize, V: RadixRow + Serialize",
        deserialize = "K: RadixKey + Deserialize<'de>, V: RadixRow + Deserialize<'de>"
    )
)]
pub struct Radix<K, V> {
    top: Option<Arc<Node<K, V>>>,
    len: usize,
}

impl<K, V> Default for Radix<K, V> {
    fn default() -> Self {
        Self { top: None, len: 0 }
    }
}

impl<K: RadixKey, V: RadixRow> Radix<K, V> {
    /// How many rows it holds.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether it holds none.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The row of `key`.
    #[must_use]
    pub fn get(&self, key: &K) -> Option<&V> {
        let mut node = self.top.as_deref()?;
        let mut depth = 0;
        loop {
            match node {
                Node::Leaf(l) => return (l.key == *key).then_some(&l.value),
                Node::Branch(b) => node = b.kids.get(key.nibble(depth))?.as_deref()?,
            }
            depth += 1;
        }
    }

    /// Whether `key` has a row.
    #[must_use]
    pub fn contains(&self, key: &K) -> bool {
        self.get(key).is_some()
    }

    /// Give `key` the row `value`; the row it had.
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        let had = put(&mut self.top, 0, key, value);
        self.len += usize::from(had.is_none());
        had
    }

    /// Take the row of `key` out.
    pub fn remove(&mut self, key: &K) -> Option<V> {
        // A key without a row copies nothing.
        self.get(key)?;
        let had = take(&mut self.top, 0, key);
        self.len -= usize::from(had.is_some());
        had
    }

    /// Every row, in the order of the trie.
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        let mut open: Vec<&Node<K, V>> = self.top.as_deref().into_iter().collect();
        std::iter::from_fn(move || loop {
            match open.pop()? {
                Node::Leaf(l) => return Some((&l.key, &l.value)),
                Node::Branch(b) => open.extend(b.kids.iter().rev().flatten().map(|k| &**k)),
            }
        })
    }

    /// The root over every row; zero for none.
    #[must_use]
    pub fn root(&self) -> Hash {
        self.top.as_ref().map_or([0; 32], |top| top.hash())
    }
}

impl<K: RadixKey, V: RadixRow> PartialEq for Radix<K, V> {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len && self.root() == other.root()
    }
}

impl<K: RadixKey, V: RadixRow> Eq for Radix<K, V> {}

impl<K: RadixKey, V: RadixRow> From<Vec<(K, V)>> for Radix<K, V> {
    fn from(rows: Vec<(K, V)>) -> Self {
        let mut map = Self::default();
        for (key, value) in rows {
            map.insert(key, value);
        }
        map
    }
}

impl<K: RadixKey, V: RadixRow> From<Radix<K, V>> for Vec<(K, V)> {
    fn from(map: Radix<K, V>) -> Self {
        map.iter().map(|(k, v)| (*k, v.clone())).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn the_root_follows_from_the_rows_alone() {
        let key = |i: u32| hash_fields_bytes(&[&(i % 300).to_le_bytes()]);
        let mut map: Radix<Hash, Hash> = Radix::default();
        let mut plain: BTreeMap<Hash, Hash> = BTreeMap::new();
        for i in 0..3_000u32 {
            let value = hash_fields_bytes(&[b"v", &i.to_le_bytes()]);
            if i % 3 == 2 {
                assert_eq!(map.remove(&key(i * 7)), plain.remove(&key(i * 7)));
            } else {
                assert_eq!(map.insert(key(i), value), plain.insert(key(i), value));
            }
            assert_eq!(map.len(), plain.len());
        }
        let again: Radix<Hash, Hash> = plain
            .iter()
            .rev()
            .map(|(k, v)| (*k, *v))
            .collect::<Vec<_>>()
            .into();
        assert_eq!(map.root(), again.root());
        assert!(plain.iter().all(|(k, v)| map.get(k) == Some(v)));
        assert_eq!(map.iter().count(), plain.len());
        let before = map.clone();
        map.insert([9; 32], [1; 32]);
        assert_ne!(before.root(), map.root());
        map.remove(&[9; 32]);
        assert_eq!(before, map);
        for k in plain.keys() {
            map.remove(k);
        }
        assert!(map.is_empty() && map.root() == [0; 32]);
    }

    #[test]
    fn numbers_in_order_stay_shallow() {
        let mut map: Radix<u64, ()> = Radix::default();
        for n in 0..70_000u64 {
            map.insert(n, ());
        }
        assert!((0..70_000).all(|n| map.contains(&n)) && !map.contains(&70_000));
        let depth = |n: u64| {
            let (mut node, mut depth) = (map.top.as_deref(), 0);
            while let Some(Node::Branch(b)) = node {
                node = b.kids[n.nibble(depth)].as_deref();
                depth += 1;
            }
            depth
        };
        assert!((0..70_000).all(|n| depth(n) <= 5));
    }
}
