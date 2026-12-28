//! A sorted map whose copies share what neither of them wrote.
//!
//! A block is built and checked on several copies of the state, so a table
//! that anybody may add rows to must not be copied row by row. This one is cut
//! into chunks behind shared pointers: a copy of the map counts pointers, and
//! a write copies the one chunk its row is in. Order, contents and bytes are
//! those of a `BTreeMap`.

use std::borrow::Borrow;
use std::collections::BTreeMap;
use std::ops::Bound;
use std::sync::Arc;

use rayon::iter::{IntoParallelRefIterator, ParallelIterator};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The most rows one chunk holds; a fuller one is cut in two halves. Keys are
/// often free to choose, so the cut follows the rows there are and not a
/// prefix somebody could crowd.
const CHUNK: usize = 256;

/// Rows by key, in key order. The default of `K` has to be its least value.
#[derive(Clone)]
pub struct ChunkMap<K, V> {
    /// Chunks by a lower bound of their keys. None is empty.
    chunks: BTreeMap<K, Arc<BTreeMap<K, V>>>,
    len: usize,
}

impl<K, V> Default for ChunkMap<K, V> {
    fn default() -> Self {
        Self {
            chunks: BTreeMap::new(),
            len: 0,
        }
    }
}

impl<K: Ord + Clone + Default, V: Clone> ChunkMap<K, V> {
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub fn get<Q: Ord + ?Sized>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
    {
        let up_to = (Bound::Unbounded, Bound::Included(key));
        let (_, chunk) = self.chunks.range::<Q, _>(up_to).next_back()?;
        chunk.get(key)
    }

    #[must_use]
    pub fn contains_key<Q: Ord + ?Sized>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
    {
        self.get(key).is_some()
    }

    /// The row behind `key`, to write to. An absent one copies nothing.
    pub fn get_mut<Q: Ord + ?Sized>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
    {
        let up_to = (Bound::Unbounded, Bound::Included(key));
        let (_, chunk) = self.chunks.range_mut::<Q, _>(up_to).next_back()?;
        if !chunk.contains_key(key) {
            return None;
        }
        Arc::make_mut(chunk).get_mut(key)
    }

    /// The row behind `key`, opened with `new` if there is none.
    pub fn get_or_insert_with(&mut self, key: &K, new: impl FnOnce() -> V) -> &mut V {
        if !self.contains_key(key) {
            self.make_room(key);
            self.len += 1;
        }
        Arc::make_mut(self.chunk_for(key))
            .entry(key.clone())
            .or_insert_with(new)
    }

    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        if !self.contains_key(&key) {
            self.make_room(&key);
        }
        let before = Arc::make_mut(self.chunk_for(&key)).insert(key, value);
        self.len += usize::from(before.is_none());
        before
    }

    pub fn remove<Q: Ord + ?Sized>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
    {
        let up_to = (Bound::Unbounded, Bound::Included(key));
        let (start, chunk) = self.chunks.range_mut::<Q, _>(up_to).next_back()?;
        if !chunk.contains_key(key) {
            return None;
        }
        let removed = Arc::make_mut(chunk).remove(key);
        if chunk.is_empty() {
            let start = start.clone();
            self.chunks.remove::<K>(&start);
        }
        self.len -= 1;
        removed
    }

    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.chunks.values().flat_map(|chunk| chunk.iter())
    }

    pub fn keys(&self) -> impl Iterator<Item = &K> {
        self.iter().map(|(key, _)| key)
    }

    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.iter().map(|(_, value)| value)
    }

    /// The rows from `key` on, in key order.
    pub(crate) fn iter_from<'a>(
        &'a self,
        key: &K,
    ) -> impl Iterator<Item = (&'a K, &'a V)> + use<'a, K, V> {
        let (_, chunk) = self.chunks.range(..=key).next_back().unzip();
        let rest = (Bound::Excluded(key), Bound::Unbounded);
        let from = key.clone();
        chunk
            .into_iter()
            .flat_map(move |chunk| chunk.range(&from..))
            .chain(
                self.chunks
                    .range::<K, _>(rest)
                    .flat_map(|(_, chunk)| chunk.iter()),
            )
    }

    /// The rows up to `key` and with it, the last one first.
    pub(crate) fn iter_back_from<'a>(
        &'a self,
        key: &K,
    ) -> impl Iterator<Item = (&'a K, &'a V)> + use<'a, K, V> {
        let up_to = key.clone();
        self.chunks
            .range(..=key)
            .rev()
            .flat_map(move |(_, chunk)| chunk.range(..=&up_to).rev())
    }

    /// The chunk a row of this key belongs in. The first one is opened at the
    /// least key, so every key has one below it.
    fn chunk_for(&mut self, key: &K) -> &mut Arc<BTreeMap<K, V>> {
        let start = self
            .chunks
            .range(..=key)
            .next_back()
            .map_or_else(K::default, |(start, _)| start.clone());
        self.chunks
            .entry(start)
            .or_insert_with(|| Arc::new(BTreeMap::new()))
    }

    /// Cut the chunk a new row goes into when it is full.
    fn make_room(&mut self, key: &K) {
        let chunk = self.chunk_for(key);
        if chunk.len() < CHUNK {
            return;
        }
        let Some(middle) = chunk.keys().nth(CHUNK / 2).cloned() else {
            return;
        };
        let upper = Arc::make_mut(chunk).split_off(&middle);
        self.chunks.insert(middle, Arc::new(upper));
    }

    #[cfg(test)]
    pub(crate) fn chunk_sizes(&self) -> Vec<usize> {
        self.chunks.values().map(|chunk| chunk.len()).collect()
    }

    /// How many chunks of `other` are not the ones of this map.
    #[cfg(test)]
    pub(crate) fn chunks_apart(&self, other: &Self) -> usize {
        let own = |start: &K, chunk: &Arc<BTreeMap<K, V>>| {
            let same = self.chunks.get(start);
            same.is_some_and(|same| Arc::ptr_eq(same, chunk))
        };
        let apart = |(start, chunk): &(&K, &Arc<BTreeMap<K, V>>)| !own(start, chunk);
        other.chunks.iter().filter(apart).count()
    }
}

impl<K: Ord + Clone + Default + Sync + Send, V: Clone + Sync + Send> ChunkMap<K, V> {
    /// `of` over every row, in key order, on every core.
    pub(crate) fn par_map<R: Send>(&self, of: impl Fn(&K, &V) -> R + Sync) -> Vec<R> {
        // Miri does not follow the thread pool.
        if cfg!(miri) {
            return self.iter().map(|(k, v)| of(k, v)).collect();
        }
        let chunks: Vec<&Arc<BTreeMap<K, V>>> = self.chunks.values().collect();
        chunks
            .par_iter()
            .flat_map_iter(|chunk| chunk.iter().map(|(k, v)| of(k, v)))
            .collect()
    }
}

#[cfg(test)]
impl<K: Ord + Clone + Default + Borrow<Q>, V: Clone, Q: Ord + ?Sized> std::ops::Index<&Q>
    for ChunkMap<K, V>
{
    type Output = V;

    fn index(&self, key: &Q) -> &V {
        self.get(key).expect("the key has a row")
    }
}

impl<K: Ord + Clone + Default, V: Clone> FromIterator<(K, V)> for ChunkMap<K, V> {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(rows: I) -> Self {
        let mut map = Self::default();
        for (key, value) in rows {
            map.insert(key, value);
        }
        map
    }
}

impl<K: Ord + Clone + Default, V: Clone + PartialEq> PartialEq for ChunkMap<K, V> {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len && self.iter().eq(other.iter())
    }
}

impl<K: Ord + Clone + Default, V: Clone + Eq> Eq for ChunkMap<K, V> {}

impl<K, V> std::fmt::Debug for ChunkMap<K, V>
where
    K: Ord + Clone + Default + std::fmt::Debug,
    V: Clone + std::fmt::Debug,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

impl<K: Ord + Clone + Default + Serialize, V: Clone + Serialize> Serialize for ChunkMap<K, V> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        let mut map = serializer.serialize_map(Some(self.len))?;
        for (key, value) in self.iter() {
            map.serialize_entry(key, value)?;
        }
        map.end()
    }
}

impl<'de, K, V> Deserialize<'de> for ChunkMap<K, V>
where
    K: Ord + Clone + Default + Deserialize<'de>,
    V: Clone + Deserialize<'de>,
{
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        BTreeMap::<K, V>::deserialize(deserializer).map(|rows| rows.into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rows_from_a_key_on_are_those_of_the_plain_map() {
        let plain: BTreeMap<u64, u64> = (0..3_000).map(|n| (n * 2, n)).collect();
        let map: ChunkMap<u64, u64> = plain.clone().into_iter().collect();
        assert!(map.chunks.len() > 2);
        for from in [0, 1, 255, 256, 257, 511, 512, 3_001, 5_998, 5_999, 9_000] {
            assert!(map.iter_from(&from).eq(plain.range(from..)), "from {from}");
            let back = plain.range(..=from).rev();
            assert!(map.iter_back_from(&from).eq(back), "back from {from}");
        }
        assert!(ChunkMap::<u64, u64>::default().iter_from(&3).eq([]));
    }
}
