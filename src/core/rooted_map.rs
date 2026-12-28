//! A sorted map that knows its own commitment.
//!
//! A table anybody may add rows to must cost a block the rows it writes, not
//! the rows it holds. The rows stand in a [`ChunkMap`], so copies share them,
//! and every write also writes its row into a sparse tree, so the root is
//! there when it is asked for. The tree depends on the rows alone: the same
//! rows give the same root whatever order they were written in.

use std::borrow::Borrow;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::bns::smt;
use crate::core::chunk_map::ChunkMap;
use crate::core::hash::hash_fields_bytes;

/// Rows by key, in key order, and the tree over them. A row is replaced as a
/// whole: nothing lends one out to be changed behind the tree.
#[derive(Clone)]
pub struct RootedMap<K, V> {
    rows: ChunkMap<K, V>,
    tree: smt::Tree,
}

impl<K, V> Default for RootedMap<K, V> {
    fn default() -> Self {
        Self {
            rows: ChunkMap::default(),
            tree: smt::Tree::default(),
        }
    }
}

/// The digest of `value` under `kind`. The types these maps hold always
/// serialize; one that did not would take the digest of its error, the same on
/// every node.
fn digest<T: Serialize + ?Sized>(kind: &[u8], value: &T) -> [u8; 32] {
    match bincode::serialize(value) {
        Ok(bytes) => hash_fields_bytes(&[kind, &bytes]),
        Err(error) => hash_fields_bytes(&[kind, b"unserializable", error.to_string().as_bytes()]),
    }
}

impl<K: Ord + Clone + Default + Serialize, V: Clone + Serialize> RootedMap<K, V> {
    fn place(key: &K) -> [u8; 32] {
        digest(b"rooted-map-key", key)
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.rows.len()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    #[must_use]
    pub fn get<Q: Ord + ?Sized>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
    {
        self.rows.get(key)
    }

    #[must_use]
    pub fn contains_key<Q: Ord + ?Sized>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
    {
        self.rows.contains_key(key)
    }

    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        let row = digest(b"rooted-map-row", &value);
        self.tree.insert(Self::place(&key), row);
        self.rows.insert(key, value)
    }

    pub fn remove(&mut self, key: &K) -> Option<V> {
        let removed = self.rows.remove(key)?;
        self.tree.remove(&Self::place(key));
        Some(removed)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.rows.iter()
    }

    pub fn keys(&self) -> impl Iterator<Item = &K> {
        self.rows.keys()
    }

    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.rows.values()
    }

    /// The rows from `key` on, in key order.
    pub(crate) fn iter_from<'a>(
        &'a self,
        key: &K,
    ) -> impl Iterator<Item = (&'a K, &'a V)> + use<'a, K, V> {
        self.rows.iter_from(key)
    }

    /// The commitment to the rows under `tag`. An empty map answers with the
    /// digest of an empty `BTreeMap`'s bytes, which these tables had before
    /// they had a tree and which the genesis states carry.
    pub(crate) fn root(&self, tag: &[u8]) -> [u8; 32] {
        let count = (self.len() as u64).to_le_bytes();
        if self.is_empty() {
            return hash_fields_bytes(&[tag, &count]);
        }
        hash_fields_bytes(&[tag, b"rooted-map-v1", &count, &self.tree.root()])
    }
}

impl<K: Ord + Clone + Default + Serialize, V: Clone + Serialize> FromIterator<(K, V)>
    for RootedMap<K, V>
{
    fn from_iter<I: IntoIterator<Item = (K, V)>>(rows: I) -> Self {
        let mut map = Self::default();
        for (key, value) in rows {
            map.insert(key, value);
        }
        map
    }
}

impl<K: Ord + Clone + Default, V: Clone + PartialEq> PartialEq for RootedMap<K, V> {
    fn eq(&self, other: &Self) -> bool {
        self.rows == other.rows
    }
}

impl<K: Ord + Clone + Default, V: Clone + Eq> Eq for RootedMap<K, V> {}

impl<K, V> std::fmt::Debug for RootedMap<K, V>
where
    K: Ord + Clone + Default + std::fmt::Debug,
    V: Clone + std::fmt::Debug,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.rows.fmt(f)
    }
}

impl<K: Ord + Clone + Default + Serialize, V: Clone + Serialize> Serialize for RootedMap<K, V> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.rows.serialize(serializer)
    }
}

impl<'de, K, V> Deserialize<'de> for RootedMap<K, V>
where
    K: Ord + Clone + Default + Serialize + Deserialize<'de>,
    V: Clone + Serialize + Deserialize<'de>,
{
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let rows = std::collections::BTreeMap::<K, V>::deserialize(deserializer)?;
        Ok(rows.into_iter().collect())
    }
}

#[cfg(test)]
impl<K, V, Q> std::ops::Index<&Q> for RootedMap<K, V>
where
    K: Ord + Clone + Default + Borrow<Q>,
    V: Clone,
    Q: Ord + ?Sized,
{
    type Output = V;

    fn index(&self, key: &Q) -> &V {
        &self.rows[key]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    const TAG: &[u8] = b"table";

    /// Every step is held against a plain map, and the root against the one of
    /// the same rows put in fresh.
    #[test]
    fn a_random_history_keeps_the_rows_and_the_root_of_a_plain_map() {
        let mut seed = 0x0F0F_1234_5678_AAAA_u64;
        let mut next = move |below: u64| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(13);
            (seed >> 33) % below
        };
        let mut plain: BTreeMap<String, u64> = BTreeMap::new();
        let mut map: RootedMap<String, u64> = RootedMap::default();
        let mut copies = Vec::new();
        for step in 0..3_000_u64 {
            let key = format!("row:{}", next(400));
            let before = map.root(TAG);
            let changed = if next(3) == 0 {
                let removed = plain.remove(&key);
                assert_eq!(map.remove(&key), removed);
                removed.is_some()
            } else {
                let value = next(3);
                let old = plain.insert(key.clone(), value);
                assert_eq!(map.insert(key.clone(), value), old);
                old != Some(value)
            };
            assert_eq!(map.root(TAG) != before, changed);
            assert_eq!((map.len(), map.get(&key)), (plain.len(), plain.get(&key)));
            if step % 50 == 0 {
                assert!(map.iter().eq(plain.iter()));
                assert!(map.iter_from(&key).eq(plain.range(key.clone()..)));
                let fresh: RootedMap<String, u64> = plain.clone().into_iter().rev().collect();
                assert_eq!(fresh.root(TAG), map.root(TAG));
                let bytes = bincode::serialize(&map).unwrap();
                assert_eq!(bytes, bincode::serialize(&plain).unwrap());
                let back: RootedMap<String, u64> = bincode::deserialize(&bytes).unwrap();
                assert_eq!((&back, back.root(TAG)), (&map, map.root(TAG)));
                copies.push((map.clone(), map.root(TAG), plain.clone()));
            }
        }
        for (copy, root, rows) in copies {
            assert_eq!(copy.root(TAG), root);
            assert!(copy.iter().eq(rows.iter()));
        }
    }

    /// The root names the table, the keys and the values, and an empty table
    /// has the root its bytes always had.
    #[test]
    fn different_rows_have_different_roots() {
        let table = |rows: &[(&str, u64)]| -> RootedMap<String, u64> {
            rows.iter().map(|(k, v)| ((*k).to_string(), *v)).collect()
        };
        let roots: BTreeSet<[u8; 32]> = [
            table(&[]).root(TAG),
            table(&[("a", 1)]).root(TAG),
            table(&[("a", 2)]).root(TAG),
            table(&[("b", 1)]).root(TAG),
            table(&[("a", 1), ("b", 1)]).root(TAG),
            table(&[("a", 1)]).root(b"another table"),
        ]
        .into();
        assert_eq!(roots.len(), 6);
        let bytes = bincode::serialize(&BTreeMap::<String, u64>::new()).unwrap();
        assert_eq!(table(&[]).root(TAG), hash_fields_bytes(&[TAG, &bytes]));
    }
}
