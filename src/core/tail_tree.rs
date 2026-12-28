//! A Merkle tree over a list that grows at its end.
//!
//! The shape is that of [`crate::consensus::merkle_tree`]: nodes pair from the
//! left and an unpaired tail is promoted, so roots and proofs are the ones that
//! module gives for the same leaves. This one keeps its layers. A change at the
//! end of the list hashes the leaves behind it and the path above them, where a
//! root folded from the leaves alone hashes the whole list again, and a copy
//! shares every chunk nobody wrote.

use crate::consensus::merkle_tree::{merkle_sibling_index, odd_promotion_sentinel};
use rayon::prelude::*;
use std::sync::Arc;

type Digest = [u8; 32];

/// How many items one shared chunk of a [`Run`] holds.
const CHUNK: usize = 1_024;

/// A stretch of nodes this long is hashed on every core.
const PARALLEL: usize = 4_096;

/// A list whose copies share the chunks neither of them wrote. It changes at
/// its end alone.
#[derive(Debug, Clone)]
pub(crate) struct Run<T> {
    chunks: Vec<Arc<Vec<T>>>,
    len: usize,
}

impl<T> Default for Run<T> {
    fn default() -> Self {
        Self {
            chunks: Vec::new(),
            len: 0,
        }
    }
}

impl<T: Clone> Run<T> {
    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn get(&self, index: usize) -> Option<&T> {
        self.chunks.get(index / CHUNK)?.get(index % CHUNK)
    }

    pub(crate) fn push(&mut self, item: T) {
        if self.len.is_multiple_of(CHUNK) {
            self.chunks.push(Arc::default());
        }
        if let Some(last) = self.chunks.last_mut() {
            Arc::make_mut(last).push(item);
            self.len += 1;
        }
    }

    pub(crate) fn truncate(&mut self, len: usize) {
        if len >= self.len {
            return;
        }
        self.chunks.truncate(len.div_ceil(CHUNK));
        if !len.is_multiple_of(CHUNK) {
            if let Some(last) = self.chunks.last_mut() {
                Arc::make_mut(last).truncate(len % CHUNK);
            }
        }
        self.len = len;
    }

    /// The items from `from` on.
    pub(crate) fn tail(&self, from: usize) -> Vec<T> {
        (from..self.len)
            .filter_map(|index| self.get(index).cloned())
            .collect()
    }

    /// How many items `before` holds for, when it holds for a first part of
    /// the list and for nothing after it.
    pub(crate) fn partition_point(&self, before: impl Fn(&T) -> bool) -> usize {
        let (mut low, mut high) = (0, self.len);
        while low < high {
            let middle = low.midpoint(high);
            if self.get(middle).is_some_and(&before) {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        low
    }
}

/// The layers of the tree, the leaves first and the root last.
#[derive(Debug, Clone)]
pub(crate) struct TailTree {
    layers: Vec<Run<Digest>>,
    combine: fn(&Digest, &Digest) -> Digest,
    promote: fn(&Digest) -> Digest,
}

impl TailTree {
    pub(crate) const fn new(
        combine: fn(&Digest, &Digest) -> Digest,
        promote: fn(&Digest) -> Digest,
    ) -> Self {
        Self {
            layers: Vec::new(),
            combine,
            promote,
        }
    }

    /// Put `leaves` in the place of everything from `from` on.
    pub(crate) fn replace_tail(&mut self, from: usize, leaves: &[Digest]) {
        if self.layers.is_empty() {
            self.layers.push(Run::default());
        }
        if let Some(first) = self.layers.first_mut() {
            first.truncate(from);
            for leaf in leaves {
                first.push(*leaf);
            }
        }
        let mut from = from;
        let mut depth = 0;
        loop {
            if self.layers.len() == depth + 1 {
                self.layers.push(Run::default());
            }
            let (lower, upper) = self.layers.split_at_mut(depth + 1);
            let (Some(below), Some(above)) = (lower.last(), upper.first_mut()) else {
                return;
            };
            if below.len() <= 1 {
                self.layers.truncate(depth + 1);
                return;
            }
            // The first parent that has a changed child.
            from = (from / 2).min(above.len());
            above.truncate(from);
            for node in parents(below, from, self.combine, self.promote) {
                above.push(node);
            }
            depth += 1;
        }
    }

    pub(crate) fn leaves_from(&self, from: usize) -> Vec<Digest> {
        self.layers.first().map_or_else(Vec::new, |l| l.tail(from))
    }

    pub(crate) fn leaf(&self, index: usize) -> Option<Digest> {
        self.layers.first()?.get(index).copied()
    }

    /// The root, or `None` for a tree without leaves.
    pub(crate) fn root(&self) -> Option<Digest> {
        self.layers.last()?.get(0).copied()
    }

    /// The siblings of a leaf, as
    /// [`merkle_proof`](crate::consensus::merkle_tree::merkle_proof) lists
    /// them.
    pub(crate) fn proof(&self, leaf: usize) -> Option<Vec<Digest>> {
        self.leaf(leaf)?;
        let (_, inner) = self.layers.split_last()?;
        let mut index = leaf;
        let mut path = Vec::with_capacity(inner.len());
        for layer in inner {
            let unpaired = index.is_multiple_of(2) && index + 1 >= layer.len();
            path.push(if unpaired {
                odd_promotion_sentinel()
            } else {
                *layer.get(merkle_sibling_index(index, layer.len()))?
            });
            index /= 2;
        }
        Some(path)
    }
}

/// The parents of `below` from the one at `from` on.
fn parents(
    below: &Run<Digest>,
    from: usize,
    combine: fn(&Digest, &Digest) -> Digest,
    promote: fn(&Digest) -> Digest,
) -> Vec<Digest> {
    let parent = |index: usize| {
        let left = below.get(2 * index)?;
        Some(
            below
                .get(2 * index + 1)
                .map_or_else(|| promote(left), |right| combine(left, right)),
        )
    };
    let wanted = from..below.len().div_ceil(2);
    // Miri does not follow the thread pool.
    if wanted.len() >= PARALLEL && !cfg!(miri) {
        wanted.into_par_iter().filter_map(parent).collect()
    } else {
        wanted.filter_map(parent).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::merkle_tree::{combine_sha3, merkle_proof, merkle_root, promote_sha3};

    fn leaf(n: u64) -> Digest {
        crate::core::hash::hash_fields_bytes(&[&n.to_le_bytes()])
    }

    fn agrees(tree: &TailTree, plain: &[Digest]) {
        assert_eq!(tree.leaves_from(0), plain);
        assert_eq!(
            tree.root(),
            (!plain.is_empty()).then(|| merkle_root(plain, combine_sha3, promote_sha3))
        );
    }

    /// Every way a list can change at its end, against the tree folded from
    /// the leaves alone, with an older copy that must stay what it was.
    #[test]
    fn the_kept_layers_are_those_of_the_leaves() {
        let mut tree = TailTree::new(combine_sha3, promote_sha3);
        let mut plain: Vec<Digest> = Vec::new();
        agrees(&tree, &plain);
        let mut seed = 7u64;
        let mut next = |below: usize| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(11);
            usize::try_from(seed >> 33).unwrap() % below
        };
        for step in 0..400u64 {
            let before = (tree.clone(), plain.clone());
            let back = next(if step % 20 == 0 { plain.len() + 1 } else { 5 }).min(plain.len());
            let from = plain.len() - back;
            let new: Vec<Digest> = (0..next(9)).map(|_| leaf(next(1 << 20) as u64)).collect();
            plain.truncate(from);
            plain.extend(&new);
            tree.replace_tail(from, &new);
            agrees(&tree, &plain);
            agrees(&before.0, &before.1);
            if !plain.is_empty() {
                let at = next(plain.len());
                assert_eq!(
                    tree.proof(at),
                    merkle_proof(&plain, at, combine_sha3, promote_sha3)
                );
            }
            assert!(tree.proof(plain.len()).is_none());
        }
    }

    #[test]
    fn a_list_wider_than_a_chunk_is_the_same_tree() {
        let plain: Vec<Digest> = (0..9_999).map(leaf).collect();
        let mut tree = TailTree::new(combine_sha3, promote_sha3);
        tree.replace_tail(0, &plain);
        agrees(&tree, &plain);
        for cut in [9_998, 8_193, 8_192, 1_025, 1_024, 1_023, 1, 0] {
            let mut shorter = tree.clone();
            shorter.replace_tail(cut, &[]);
            agrees(&shorter, &plain[..cut]);
        }
        agrees(&tree, &plain);
    }

    #[test]
    fn a_run_finds_the_place_of_an_item() {
        let mut run = Run::default();
        for n in 0..3_000u32 {
            run.push(n * 2);
        }
        for (wanted, at) in [
            (0, 0),
            (1, 1),
            (2_048, 1_024),
            (5_998, 2_999),
            (9_999, 3_000),
        ] {
            assert_eq!(run.partition_point(|item| *item < wanted), at);
        }
        assert_eq!(run.tail(2_998), [5_996, 5_998]);
        assert_eq!(run.get(3_000), None);
    }
}
