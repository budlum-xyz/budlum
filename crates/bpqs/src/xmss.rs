//! The single Merkle tree of BPQS-2: FIPS 205 section 6 (`xmss_node`,
//! `xmss_sign`, `xmss_pkFromSig`) for one tree of height `T`.
//!
//! The nodes are public. The tree keeps every level so an authentication
//! path is a lookup; for `T = 24` that is about 1.07 GB, for `T = 20` 67 MB,
//! for `T = 12` 262 kB, and [`Tree::to_bytes`] is the form written to disk.

use crate::adrs::{Adrs, TREE};
use crate::error::Error;
use crate::params::N;
use crate::wots::{leaf_adrs, Ctx};

/// Every node of one tree, level 0 (the compressed one-time keys) first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Tree {
    levels: Vec<Vec<[u8; N]>>,
}

fn node_adrs(base: &Adrs, height: u32, index: u32) -> Adrs {
    let mut adrs = *base;
    adrs.set_type_and_clear(TREE);
    adrs.set_tree_height(height);
    adrs.set_tree_index(index);
    adrs
}

impl Tree {
    /// Build the tree. `leaf_seed` is called once per leaf, in order.
    pub(crate) fn build(
        ctx: &mut Ctx<'_>,
        base: &Adrs,
        height: u32,
        mut leaf_seed: impl FnMut(u32) -> [u8; N],
    ) -> Self {
        let count = 1u32 << height;
        let mut leaves = Vec::with_capacity(count as usize);
        for leaf in 0..count {
            let seed = leaf_seed(leaf);
            leaves.push(ctx.pk_gen(&seed, &leaf_adrs(base, leaf)));
        }
        let mut levels = vec![leaves];
        for z in 1..=height {
            let below = &levels[(z - 1) as usize];
            let mut level = Vec::with_capacity(below.len() / 2);
            for (i, pair) in below.chunks(2).enumerate() {
                let adrs = node_adrs(base, z, i as u32);
                level.push(ctx.h(&adrs, &pair[0], &pair[1]));
            }
            levels.push(level);
        }
        Self { levels }
    }

    pub(crate) fn height(&self) -> u32 {
        (self.levels.len() - 1) as u32
    }

    pub(crate) fn root(&self) -> [u8; N] {
        self.levels[self.levels.len() - 1][0]
    }

    /// The authentication path of `leaf`, bottom first.
    pub(crate) fn auth_path(&self, leaf: u32) -> Result<Vec<[u8; N]>, Error> {
        if u64::from(leaf) >= self.levels[0].len() as u64 {
            return Err(Error::LeafOutOfRange(u64::from(leaf)));
        }
        Ok((0..self.height())
            .map(|j| self.levels[j as usize][((leaf >> j) ^ 1) as usize])
            .collect())
    }

    /// Every node, level by level, as written to disk.
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.height().to_be_bytes());
        for level in &self.levels {
            for node in level {
                out.extend_from_slice(node);
            }
        }
        out
    }

    /// Read a tree written by [`Tree::to_bytes`].
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < 4 {
            return Err(Error::WrongLength {
                expected: 4,
                got: bytes.len(),
            });
        }
        let mut h = [0u8; 4];
        h.copy_from_slice(&bytes[..4]);
        let height = u32::from_be_bytes(h);
        if height > 24 {
            return Err(Error::LeafOutOfRange(1u64 << height.min(63)));
        }
        let nodes = (1usize << (height + 1)) - 1;
        let expected = 4 + nodes * N;
        if bytes.len() != expected {
            return Err(Error::WrongLength {
                expected,
                got: bytes.len(),
            });
        }
        let mut levels = Vec::with_capacity(height as usize + 1);
        let mut offset = 4;
        for z in 0..=height {
            let width = 1usize << (height - z);
            let mut level = Vec::with_capacity(width);
            for _ in 0..width {
                let mut node = [0u8; N];
                node.copy_from_slice(&bytes[offset..offset + N]);
                level.push(node);
                offset += N;
            }
            levels.push(level);
        }
        Ok(Self { levels })
    }
}

/// `xmss_pkFromSig` from an already recomputed leaf: climb the path.
pub(crate) fn root_from_leaf(
    ctx: &mut Ctx<'_>,
    base: &Adrs,
    leaf: u32,
    leaf_node: [u8; N],
    auth: &[[u8; N]],
) -> [u8; N] {
    let mut node = leaf_node;
    let mut index = leaf;
    for (k, sibling) in auth.iter().enumerate() {
        let parent = index >> 1;
        let adrs = node_adrs(base, k as u32 + 1, parent);
        node = if index & 1 == 0 {
            ctx.h(&adrs, &node, sibling)
        } else {
            ctx.h(&adrs, sibling, &node)
        };
        index = parent;
    }
    node
}

#[cfg(test)]
mod xmss_tests {
    use super::*;

    #[test]
    fn every_path_climbs_to_the_root_and_the_tree_round_trips() {
        let pk_seed = [3u8; N];
        let mut ctx = Ctx::new(&pk_seed);
        let base = Adrs::new(0, Adrs::tree_address(0, 0xFF03));
        let tree = Tree::build(&mut ctx, &base, 3, |leaf| [leaf as u8; N]);
        for leaf in 0..8u32 {
            let path = tree.auth_path(leaf).expect("in range");
            let leaf_node = tree.levels[0][leaf as usize];
            assert_eq!(
                root_from_leaf(&mut ctx, &base, leaf, leaf_node, &path),
                tree.root()
            );
        }
        assert!(tree.auth_path(8).is_err());
        let back = Tree::from_bytes(&tree.to_bytes()).expect("round trip");
        assert_eq!(back, tree);
        assert!(Tree::from_bytes(&tree.to_bytes()[..40]).is_err());
    }
}
