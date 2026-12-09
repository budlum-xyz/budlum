//! The vote commitment tree.
//!
//! Leaf: SHAKE-256 of the leaf tag, the validator's index in the set and its
//! vote commitment. Indices not in the bitmap take a fixed empty leaf. The
//! tree is binary over the next power of two, padded with empty leaves, and
//! the root is wrapped with the root tag and the set size.
//!
//! WIRING: part of the LDF library; the node does not run the two lanes yet
//! (`docs/pq/LDF_DESIGN.md` section 18), so these items are reached by the LDF
//! tests and the recovery source until that lands.

use super::hash::shake_tagged;

/// Domain tag of a commitment leaf.
pub const TAG_LEAF: &[u8] = b"BDLM_LDF_COMMIT_LEAF_V1";
/// Domain tag of the tree root.
pub const TAG_ROOT: &[u8] = b"BDLM_LDF_COMMIT_ROOT_V1";

/// The leaf of validator `index` with commitment `commit`.
#[must_use]
pub fn leaf(index: u32, commit: &[u8; 32]) -> [u8; 32] {
    shake_tagged(TAG_LEAF, &[&[1u8], &index.to_be_bytes(), commit])
}

/// The fixed empty leaf.
#[must_use]
pub fn empty_leaf() -> [u8; 32] {
    shake_tagged(TAG_LEAF, &[&[0u8]])
}

fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    shake_tagged(TAG_LEAF, &[&[2u8], left, right])
}

fn leaves(set_size: u32, commits: &[(u32, [u8; 32])]) -> Vec<[u8; 32]> {
    let width = (set_size.max(1) as usize).next_power_of_two();
    let mut out = vec![empty_leaf(); width];
    for (index, commit) in commits {
        if let Some(slot) = out.get_mut(*index as usize) {
            *slot = leaf(*index, commit);
        }
    }
    out
}

fn wrap(set_size: u32, top: &[u8; 32]) -> [u8; 32] {
    shake_tagged(TAG_ROOT, &[&set_size.to_be_bytes(), top])
}

/// The commitment root of a set of `set_size` validators, with the
/// commitments of those in the bitmap. Indices outside the set are ignored
/// by the caller's bitmap check, not here.
#[must_use]
pub fn root(set_size: u32, commits: &[(u32, [u8; 32])]) -> [u8; 32] {
    let mut level = leaves(set_size, commits);
    while level.len() > 1 {
        level = level.chunks_exact(2).map(|p| node(&p[0], &p[1])).collect();
    }
    wrap(set_size, &level[0])
}

/// The inclusion path of `index`, bottom first.
#[must_use]
pub fn path(set_size: u32, commits: &[(u32, [u8; 32])], index: u32) -> Vec<[u8; 32]> {
    let mut level = leaves(set_size, commits);
    let mut at = index as usize;
    let mut out = Vec::new();
    while level.len() > 1 {
        let Some(sibling) = level.get(at ^ 1) else {
            break;
        };
        out.push(*sibling);
        level = level.chunks_exact(2).map(|p| node(&p[0], &p[1])).collect();
        at /= 2;
    }
    out
}

/// Whether `commit` at `index` is in the tree of `root` along `path`.
#[must_use]
pub fn verify_path(
    set_size: u32,
    root_: &[u8; 32],
    index: u32,
    commit: &[u8; 32],
    path_: &[[u8; 32]],
) -> bool {
    let width = (set_size.max(1) as usize).next_power_of_two();
    if index as usize >= width || path_.len() != width.trailing_zeros() as usize {
        return false;
    }
    let mut acc = leaf(index, commit);
    let mut at = index as usize;
    for sibling in path_ {
        acc = if at & 1 == 0 {
            node(&acc, sibling)
        } else {
            node(sibling, &acc)
        };
        at /= 2;
    }
    wrap(set_size, &acc) == *root_
}
