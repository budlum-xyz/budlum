//! Rows by a counted id, in pages of consecutive ids, with one root.
//!
//! A table whose rows stay until their holder drops them grows with the chain.
//! Hashed as one stream it costs every block that touches it all it holds.
//! Here every page keeps its own digest until one of its rows is written, and
//! copies of the table share the pages neither of them wrote. The pages follow
//! the ids alone, so the same rows give the same root whatever order they came
//! in.

use std::collections::BTreeMap;

use rayon::iter::{IntoParallelRefIterator, ParallelIterator};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::core::shared::Shared;

/// The ids one page covers. The root depends on it.
const PAGE: u64 = 256;

type Page<V> = BTreeMap<u64, V>;

/// Rows by id, in id order. Contents and bytes are those of a `BTreeMap`.
#[derive(Clone)]
pub struct PagedMap<V> {
    /// Pages by `id / PAGE`. None is empty.
    pages: BTreeMap<u64, Shared<Page<V>>>,
    len: usize,
}

impl<V> Default for PagedMap<V> {
    fn default() -> Self {
        Self {
            pages: BTreeMap::new(),
            len: 0,
        }
    }
}

impl<V: Clone> PagedMap<V> {
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub fn get(&self, id: &u64) -> Option<&V> {
        self.pages.get(&(id / PAGE))?.get(id)
    }

    #[must_use]
    pub fn contains_key(&self, id: &u64) -> bool {
        self.get(id).is_some()
    }

    /// The row behind `id`, to write to. An absent one copies nothing.
    pub fn get_mut(&mut self, id: &u64) -> Option<&mut V> {
        let page = self.pages.get_mut(&(id / PAGE))?;
        if !page.contains_key(id) {
            return None;
        }
        page.get_mut(id)
    }

    pub fn insert(&mut self, id: u64, row: V) -> Option<V> {
        let before = self.pages.entry(id / PAGE).or_default().insert(id, row);
        self.len += usize::from(before.is_none());
        before
    }

    pub fn remove(&mut self, id: &u64) -> Option<V> {
        let at = id / PAGE;
        let page = self.pages.get_mut(&at)?;
        if !page.contains_key(id) {
            return None;
        }
        let removed = page.remove(id);
        if page.is_empty() {
            self.pages.remove(&at);
        }
        self.len -= 1;
        removed
    }

    pub fn iter(&self) -> impl DoubleEndedIterator<Item = (&u64, &V)> {
        self.pages.values().flat_map(|page| page.iter())
    }

    pub fn keys(&self) -> impl DoubleEndedIterator<Item = &u64> {
        self.iter().map(|(id, _)| id)
    }

    pub fn values(&self) -> impl DoubleEndedIterator<Item = &V> {
        self.iter().map(|(_, row)| row)
    }
}

impl<V: Clone + Send + Sync> PagedMap<V> {
    /// Add the rows to `hasher`: how many there are, then the number and the
    /// digest of every page. A page's digest covers `tag`, its row count and
    /// what `row_of` writes for each row. One table has one `tag` and one
    /// `row_of`: the digests are kept.
    pub(crate) fn hash_into(
        &self,
        hasher: &mut Sha256,
        tag: &'static [u8],
        row_of: impl Fn(&mut Sha256, u64, &V) + Sync,
    ) {
        let digest = |page: &Page<V>| -> [u8; 32] {
            let mut hasher = Sha256::new();
            hasher.update(tag);
            hasher.update((page.len() as u64).to_le_bytes());
            for (id, row) in page {
                row_of(&mut hasher, *id, row);
            }
            hasher.finalize().into()
        };
        let pages: Vec<(&u64, &Shared<Page<V>>)> = self.pages.iter().collect();
        // Miri does not follow the thread pool.
        let roots: Vec<[u8; 32]> = if cfg!(miri) {
            pages.iter().map(|(_, page)| page.root_of(digest)).collect()
        } else {
            let known = |(_, page): &(&u64, &Shared<Page<V>>)| page.root_of(digest);
            pages.par_iter().map(known).collect()
        };
        hasher.update((self.len as u64).to_le_bytes());
        for ((at, _), root) in pages.iter().zip(roots) {
            hasher.update(at.to_le_bytes());
            hasher.update(root);
        }
    }
}

impl<V: Clone> FromIterator<(u64, V)> for PagedMap<V> {
    fn from_iter<I: IntoIterator<Item = (u64, V)>>(rows: I) -> Self {
        let mut map = Self::default();
        for (id, row) in rows {
            map.insert(id, row);
        }
        map
    }
}

impl<V: Clone + std::fmt::Debug> std::fmt::Debug for PagedMap<V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

impl<V: Clone + Serialize> Serialize for PagedMap<V> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        let mut map = serializer.serialize_map(Some(self.len))?;
        for (id, row) in self.iter() {
            map.serialize_entry(id, row)?;
        }
        map.end()
    }
}

impl<'de, V: Clone + Deserialize<'de>> Deserialize<'de> for PagedMap<V> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Page::<V>::deserialize(deserializer).map(|rows| rows.into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(map: &PagedMap<u64>) -> [u8; 32] {
        let mut hasher = Sha256::new();
        map.hash_into(&mut hasher, b"page", |hasher, id, row| {
            hasher.update(id.to_le_bytes());
            hasher.update(row.to_le_bytes());
        });
        hasher.finalize().into()
    }

    /// Every step is held against a plain map, and the root against the one of
    /// the same rows put in fresh.
    #[test]
    fn a_random_history_keeps_the_rows_and_the_root_of_a_plain_map() {
        let mut seed = 0x1234_5678_9ABC_DEF0_u64;
        let mut next = move |below: u64| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(11);
            (seed >> 33) % below
        };
        let mut plain: BTreeMap<u64, u64> = BTreeMap::new();
        let mut map = PagedMap::<u64>::default();
        let mut copies: Vec<(PagedMap<u64>, [u8; 32])> = Vec::new();
        for step in 0..4_000_u64 {
            // Ids around page borders, and the last id there is.
            let id = match next(20) {
                0 => u64::MAX - next(3),
                _ => next(5) * PAGE + next(8),
            };
            match next(4) {
                0 => assert_eq!(map.remove(&id), plain.remove(&id)),
                1 => {
                    let (held, kept) = (map.get_mut(&id), plain.get_mut(&id));
                    assert_eq!(held, kept);
                    if let (Some(held), Some(kept)) = (held, kept) {
                        (*held, *kept) = (step, step);
                    }
                }
                _ => assert_eq!(map.insert(id, step), plain.insert(id, step)),
            }
            assert_eq!(map.len(), plain.len());
            assert_eq!(map.get(&id), plain.get(&id));
            if step % 40 == 0 {
                assert!(map.iter().eq(plain.iter()));
                assert!(map.values().rev().eq(plain.values().rev()));
                let fresh: PagedMap<u64> = plain.clone().into_iter().rev().collect();
                assert_eq!(root(&map), root(&fresh));
                let bytes = bincode::serialize(&map).unwrap();
                assert_eq!(bytes, bincode::serialize(&plain).unwrap());
                let back: PagedMap<u64> = bincode::deserialize(&bytes).unwrap();
                assert_eq!(root(&back), root(&map));
                copies.push((map.clone(), root(&map)));
            }
        }
        // A copy keeps its rows and its root, whatever the others wrote.
        for (copy, then) in copies {
            let fresh: PagedMap<u64> = copy.iter().map(|(id, row)| (*id, *row)).collect();
            assert_eq!((root(&copy), root(&fresh)), (then, then));
        }
    }

    /// The root names every row: no two of these tables share one.
    #[test]
    fn different_rows_have_different_roots() {
        let tables: [&[(u64, u64)]; 7] = [
            &[],
            &[(0, 0)],
            &[(0, 1)],
            &[(1, 0)],
            &[(PAGE, 0)],
            &[(0, 0), (PAGE, 0)],
            &[(0, 0), (1, 0)],
        ];
        let roots: std::collections::BTreeSet<[u8; 32]> = tables
            .iter()
            .map(|rows| root(&rows.iter().copied().collect()))
            .collect();
        assert_eq!(roots.len(), tables.len());
    }
}
