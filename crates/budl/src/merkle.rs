//! Epoch Merkle tree. The public anchor of a signer is the root of a tree
//! whose leaves are the per-position verification digests
//! ([`crate::wots::vk_of_chains`]). `2^T_LOG2` positions of headroom at this
//! height; every signature carries the sibling path from its leaf to the
//! root (LSB-first), and the verifier rebuilds the walk bottom-up.
//!
//! Hardening (BUDL-2): a leaf binds the signer parameter `P` and the leaf's
//! absolute seed-chain position; a node binds `P`, the era start (the
//! position of leaf 0), its level and its index in the level. No node or
//! leaf value of one key is a valid target under another key or another
//! place of the same key.
//!
//! Lane discipline matches `wots`: values are 32-byte wide, meaningful
//! prefix `P::N`, and comparisons happen on that prefix only.
//!
//! Capacity note: signatures reserve room for [`MAX_T_LOG2`] path entries,
//! matching the tallest parameter row (`T_LOG2 = 20`); shorter rows use
//! their prefix.

use alloc::vec::Vec;

use crate::domains;
use crate::error::BudlError;
use crate::hash::BudlHash;
use crate::params::{BudlParams, MAX_T_LOG2};

/// The materialized epoch tree: `levels[0]` is the leaf row,
/// `levels[T_LOG2][0]` is the root.
pub type Levels = alloc::vec::Vec<alloc::vec::Vec<[u8; 32]>>;

/// An auth path: up to [`MAX_T_LOG2`] siblings, LSB-first.
pub type AuthPath = [[u8; 32]; MAX_T_LOG2];

/// The public place of one tree: the signer parameter and the position of
/// its leaf 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TreePlace {
    /// The 16-byte public signer parameter.
    pub param: [u8; 16],
    /// The absolute seed-chain position of leaf 0.
    pub era_start: u64,
}

/// One Merkle leaf: the committed form of a position's Winternitz digest,
/// `H(MERKLE_LEAF, P, position, vk)`.
pub fn leaf<H: BudlHash, P: BudlParams>(
    param: &[u8; 16],
    position: u64,
    vk_digest: &[u8; 32],
) -> [u8; 32] {
    let wide = H::digest32(
        domains::MERKLE_LEAF,
        &[param, &position.to_le_bytes(), &vk_digest[..P::N]],
    );
    let mut out = [0u8; 32];
    out[..P::N].copy_from_slice(&wide[..P::N]);
    out
}

/// One parent node at `level` (1 is the row above the leaves) and `index`
/// within that level: `H(MERKLE_NODE, P, era_start, level, index, left, right)`.
pub fn node<H: BudlHash, P: BudlParams>(
    place: &TreePlace,
    level: u32,
    index: u64,
    left: &[u8; 32],
    right: &[u8; 32],
) -> [u8; 32] {
    let wide = H::digest32(
        domains::MERKLE_NODE,
        &[
            &place.param,
            &place.era_start.to_le_bytes(),
            &level.to_le_bytes(),
            &index.to_le_bytes(),
            &left[..P::N],
            &right[..P::N],
        ],
    );
    let mut out = [0u8; 32];
    out[..P::N].copy_from_slice(&wide[..P::N]);
    out
}

/// Build the whole tree and return `(root, levels)` where `levels[0]` is the
/// leaf row and `levels[T_LOG2][0]` is the root. `vk_digests[i]` is the
/// digest of position `place.era_start + i`.
pub fn build_tree<H: BudlHash, P: BudlParams>(
    place: &TreePlace,
    vk_digests: &[[u8; 32]],
) -> Result<([u8; 32], Levels), BudlError> {
    let leaf_count = 1usize << P::T_LOG2;
    if vk_digests.len() != leaf_count {
        return Err(BudlError::Malformed(
            "tree leaves do not match the parameter row's epoch headroom",
        ));
    }
    let mut leaves = Vec::with_capacity(leaf_count);
    for (i, digest) in vk_digests.iter().enumerate() {
        let position = place.era_start.saturating_add(i as u64);
        leaves.push(leaf::<H, P>(&place.param, position, digest));
    }
    fold_leaves::<H, P>(place, leaves)
}

/// Fold a leaf row (already committed with [`leaf`]) into the tree: the
/// rebuild a device runs from its stored row once the seeds below its chain
/// link are gone.
pub fn fold_leaves<H: BudlHash, P: BudlParams>(
    place: &TreePlace,
    leaves: Vec<[u8; 32]>,
) -> Result<([u8; 32], Levels), BudlError> {
    if leaves.len() != 1usize << P::T_LOG2 {
        return Err(BudlError::Malformed(
            "tree leaves do not match the parameter row's epoch headroom",
        ));
    }
    let mut levels: Levels = Vec::new();
    levels.push(leaves);
    let mut level = 0u32;
    while levels.last().map(|l| l.len()) != Some(1) {
        level += 1;
        let lower = &levels[levels.len() - 1];
        let mut upper = Vec::with_capacity(lower.len() / 2);
        for (index, pair) in lower.chunks_exact(2).enumerate() {
            upper.push(node::<H, P>(place, level, index as u64, &pair[0], &pair[1]));
        }
        levels.push(upper);
    }
    let root = levels[levels.len() - 1][0];
    Ok((root, levels))
}

/// The auth path for leaf `index`, LSB-first (sibling at the leaf row first,
/// sibling at the row below the root last). Entries past this row's
/// `T_LOG2` stay zeroed.
pub fn auth_path<P: BudlParams>(
    levels: &[Vec<[u8; 32]>],
    index: usize,
) -> Result<AuthPath, BudlError> {
    if P::T_LOG2 > MAX_T_LOG2 {
        return Err(BudlError::Malformed("tree height exceeds the path budget"));
    }
    if levels.len() != P::T_LOG2 + 1 || levels[0].len() != (1usize << P::T_LOG2) {
        return Err(BudlError::Malformed(
            "tree shape does not match the parameter row",
        ));
    }
    if index >= (1usize << P::T_LOG2) {
        return Err(BudlError::Malformed("leaf index out of epoch headroom"));
    }
    let mut path = [[0u8; 32]; MAX_T_LOG2];
    let mut cursor = index;
    for h in 0..P::T_LOG2 {
        let sibling = cursor ^ 1;
        if sibling >= levels[h].len() {
            return Err(BudlError::Malformed("tree level shorter than expected"));
        }
        path[h] = levels[h][sibling];
        cursor /= 2;
    }
    Ok(path)
}

/// Rebuild the walk from a leaf to the root and refuse on any mismatch.
/// `vk_digest` is the rebuilt Winternitz digest of leaf `index`, whose
/// position is `place.era_start + index`.
pub fn verify_path<H: BudlHash, P: BudlParams>(
    place: &TreePlace,
    vk_digest: &[u8; 32],
    index: usize,
    path: &AuthPath,
    expected_root: &[u8; 32],
) -> Result<(), BudlError> {
    if P::T_LOG2 > MAX_T_LOG2 {
        return Err(BudlError::Malformed("tree height exceeds the path budget"));
    }
    let position = place.era_start.saturating_add(index as u64);
    let mut cur = leaf::<H, P>(&place.param, position, vk_digest);
    let mut cursor = index;
    for (h, sib) in path.iter().take(P::T_LOG2).enumerate() {
        let level = h as u32 + 1;
        let parent = (cursor / 2) as u64;
        cur = if cursor.is_multiple_of(2) {
            node::<H, P>(place, level, parent, &cur, sib)
        } else {
            node::<H, P>(place, level, parent, sib, &cur)
        };
        cursor /= 2;
    }
    if cur[..P::N] == expected_root[..P::N] {
        Ok(())
    } else {
        Err(BudlError::BadAuthPath)
    }
}

#[cfg(test)]
mod merkle_tests {
    use super::*;
    use crate::hash::Sha3_256Hash;
    use crate::params::ParamsTestFast;

    type P = ParamsTestFast;

    const PLACE: TreePlace = TreePlace {
        param: [3u8; 16],
        era_start: 32,
    };

    fn fake_vks() -> Vec<[u8; 32]> {
        let mut v = Vec::with_capacity(1usize << P::T_LOG2);
        for i in 0..(1usize << P::T_LOG2) {
            let wide = Sha3_256Hash::digest32(b"vk", &[&(i as u32).to_le_bytes()]);
            let mut lane = [0u8; 32];
            lane[..P::N].copy_from_slice(&wide[..P::N]);
            v.push(lane);
        }
        v
    }

    #[test]
    fn every_leaf_verifies_against_the_root() {
        let vks = fake_vks();
        let (root, levels) =
            build_tree::<Sha3_256Hash, P>(&PLACE, &vks).unwrap_or_else(|e| panic!("tree: {e}"));
        for (i, vk) in vks.iter().enumerate() {
            let path = auth_path::<P>(&levels, i).unwrap_or_else(|e| panic!("path: {e}"));
            verify_path::<Sha3_256Hash, P>(&PLACE, vk, i, &path, &root)
                .unwrap_or_else(|e| panic!("leaf {i} must verify: {e}"));
        }
    }

    #[test]
    fn leaf_and_node_bind_signer_and_place() {
        let vks = fake_vks();
        let (root, levels) =
            build_tree::<Sha3_256Hash, P>(&PLACE, &vks).unwrap_or_else(|e| panic!("tree: {e}"));
        let other_signer = TreePlace {
            param: [4u8; 16],
            ..PLACE
        };
        let other_era = TreePlace {
            era_start: 48,
            ..PLACE
        };
        let (root_signer, _) = build_tree::<Sha3_256Hash, P>(&other_signer, &vks)
            .unwrap_or_else(|e| panic!("tree: {e}"));
        let (root_era, _) =
            build_tree::<Sha3_256Hash, P>(&other_era, &vks).unwrap_or_else(|e| panic!("tree: {e}"));
        assert_ne!(root, root_signer, "the root binds the signer parameter");
        assert_ne!(root, root_era, "the root binds the era start");
        assert_ne!(
            leaf::<Sha3_256Hash, P>(&PLACE.param, 1, &vks[0]),
            leaf::<Sha3_256Hash, P>(&PLACE.param, 2, &vks[0]),
            "a leaf binds its position"
        );
        assert_ne!(
            node::<Sha3_256Hash, P>(&PLACE, 1, 0, &vks[0], &vks[1]),
            node::<Sha3_256Hash, P>(&PLACE, 2, 0, &vks[0], &vks[1]),
            "a node binds its level"
        );
        assert_ne!(
            node::<Sha3_256Hash, P>(&PLACE, 1, 0, &vks[0], &vks[1]),
            node::<Sha3_256Hash, P>(&PLACE, 1, 1, &vks[0], &vks[1]),
            "a node binds its index"
        );
        // A path of one leaf does not verify at another index.
        let path = auth_path::<P>(&levels, 2).unwrap_or_else(|e| panic!("path: {e}"));
        assert!(verify_path::<Sha3_256Hash, P>(&PLACE, &vks[2], 3, &path, &root).is_err());
        assert!(verify_path::<Sha3_256Hash, P>(&other_signer, &vks[2], 2, &path, &root).is_err());
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    struct TooTall;

    impl BudlParams for TooTall {
        const N: usize = 16;
        const WIN: u32 = 16;
        const LEN1: usize = 32;
        const LEN2: usize = 3;
        const LEN: usize = 35;
        const T_LOG2: usize = 21;
        const NAME: &'static str = "too-tall";
    }

    #[test]
    fn a_row_taller_than_the_path_budget_refuses_at_verify() {
        let path = [[0u8; 32]; MAX_T_LOG2];
        assert_eq!(
            verify_path::<Sha3_256Hash, TooTall>(&PLACE, &[0u8; 32], 0, &path, &[0u8; 32]),
            Err(BudlError::Malformed("tree height exceeds the path budget"))
        );
    }

    #[test]
    fn a_tampered_sibling_refuses() {
        let vks = fake_vks();
        let (root, levels) =
            build_tree::<Sha3_256Hash, P>(&PLACE, &vks).unwrap_or_else(|e| panic!("tree: {e}"));
        let mut path = auth_path::<P>(&levels, 3).unwrap_or_else(|e| panic!("path: {e}"));
        path[0][0] ^= 0x80;
        assert_eq!(
            verify_path::<Sha3_256Hash, P>(&PLACE, &vks[3], 3, &path, &root),
            Err(BudlError::BadAuthPath)
        );
    }

    #[test]
    fn epoch_index_out_of_headroom_refuses() {
        let vks = fake_vks();
        let (_, levels) =
            build_tree::<Sha3_256Hash, P>(&PLACE, &vks).unwrap_or_else(|e| panic!("tree: {e}"));
        assert!(auth_path::<P>(&levels, 1 << P::T_LOG2).is_err());
    }

    #[test]
    fn leaf_count_mismatch_refuses() {
        let vks = fake_vks();
        assert_eq!(
            build_tree::<Sha3_256Hash, P>(&PLACE, &vks[..vks.len() - 1]),
            Err(BudlError::Malformed(
                "tree leaves do not match the parameter row's epoch headroom"
            ))
        );
    }
}
