//! A commitment to the state per shard.
//!
//! * The address space is partitioned deterministically into `num_shards`
//!   shards (`shard_of`), so the state machine is horizontally partitioned
//!   by construction.
//! * Every shard has its own Merkle root (`shard_state_root`), computed
//!   with the exact leaf format `AccountState::calculate_state_root` uses, so
//!   a shard root is comparable with the whole-state root.
//! * A single commitment over all shard roots ([`shards_commitment`]) is
//!   folded into the block header (`Block::shards_root`) and therefore into
//!   the block hash the BLS finality certificate seals. Block production
//!   sets `shards_root` and block validation (`Blockchain`) recomputes and
//!   enforces it whenever sharding is active at the block height.
//!
//! What this is not: every node still executes every transaction over the whole
//! state. A transfer whose two accounts lie in different shards is an ordinary
//! transfer, one state transition that moves both roots.
//!
//! Activation is a configuration decision (`ShardingConfig`), pinned before
//! a chain starts; the per-shard roots and the commitment are pure functions
//! of state, so every node computes identical values.

use sha2::{Digest, Sha256};

use crate::core::account::AccountState;
use crate::core::address::Address;

/// Maximum shard count, kept small so per-shard roots stay cheap to compute.
pub(crate) const MAX_SHARDS: u16 = 64;

/// A shard identifier: an index in `[0, num_shards)`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub(crate) struct ShardId(pub u16);

/// State-machine sharding parameters, pinned before a chain starts.
///
/// Sharding is a consensus parameter: every node must agree on whether it is
/// enabled, how many shards partition the state, and from which height the
/// commitment becomes mandatory. The default is disabled, so existing chains
/// see no change; a chain that activates it commits `shards_root` in every
/// block from `activation_height` onward, and every validator enforces it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ShardingConfig {
    /// Whether state-machine sharding is enabled at all.
    pub enabled: bool,
    /// Number of shards partitioning the address space.
    pub num_shards: u16,
    /// First block height at which the shards commitment is mandatory.
    pub activation_height: u64,
}

impl Default for ShardingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            num_shards: 1,
            activation_height: 0,
        }
    }
}

impl ShardingConfig {
    /// Whether the shards commitment is mandatory at `height`.
    ///
    /// Requires the feature to be enabled, at least two shards (one shard is
    /// the unsharded state), and the height to have reached activation.
    #[must_use]
    pub const fn is_active_at(&self, height: u64) -> bool {
        self.enabled
            && self.num_shards >= 2
            && self.num_shards <= MAX_SHARDS
            && height >= self.activation_height
    }
}

/// Deterministic partition of the address space into `num_shards` shards.
///
/// The first byte of the address modulo the shard count. This is stable
/// across nodes and blocks and does not depend on insertion order, so every
/// node partitions identically. `num_shards` is clamped to `[1, MAX_SHARDS]`
/// so a misconfigured value cannot produce an empty partition.
#[must_use]
pub(crate) fn shard_of(address: &Address, num_shards: u16) -> ShardId {
    let num_shards = num_shards.clamp(1, MAX_SHARDS);
    ShardId(u16::from(address.0[0]) % num_shards)
}

/// The digest of one account in the same format `calculate_state_root` uses.
fn account_leaf(address: &Address, balance: u64, nonce: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(address.0);
    hasher.update(balance.to_le_bytes());
    hasher.update(nonce.to_le_bytes());
    hasher.finalize().into()
}

/// Internal node digest in the same format `calculate_state_root` uses.
fn internal_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x01]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Folds a non-empty leaf layer to a root. An odd node is promoted to the
/// next layer unchanged instead of being hashed with itself, so a layer
/// `[a, b, c]` and `[a, b, c, c]` cannot share a root (the CVE-2012-2459
/// shape).
fn fold_leaves(mut leaves: Vec<[u8; 32]>) -> [u8; 32] {
    while leaves.len() > 1 {
        let mut next = Vec::with_capacity(leaves.len().div_ceil(2));
        for pair in leaves.chunks(2) {
            match pair {
                [left, right] => next.push(internal_node(left, right)),
                [odd] => next.push(*odd),
                _ => {}
            }
        }
        leaves = next;
    }
    leaves.first().copied().unwrap_or([0u8; 32])
}

/// The Merkle root over the accounts of one shard, in `calculate_state_root`
/// leaf format. Accounts are iterated in address order (the state map is a
/// `BTreeMap`), so the root is deterministic.
///
/// An empty shard roots to the SHA256 of the empty leaf layer, mirroring the
/// whole-state tree's handling of empty state.
#[must_use]
pub(crate) fn shard_state_root(state: &AccountState, shard: ShardId, num_shards: u16) -> [u8; 32] {
    let leaves: Vec<[u8; 32]> = state
        .accounts
        .iter()
        .filter(|(address, _)| shard_of(address, num_shards) == shard)
        .map(|(address, account)| account_leaf(address, account.balance, account.nonce))
        .collect();
    if leaves.is_empty() {
        return internal_node(&[0u8; 32], &[0u8; 32]);
    }
    fold_leaves(leaves)
}

/// The commitment over all per-shard roots, in shard order.
///
/// This is the value a block header carries in `Block::shards_root` when
/// sharding is active, and that `Blockchain` recomputes and enforces during
/// block production and validation.
#[must_use]
pub fn shards_commitment(state: &AccountState, num_shards: u16) -> [u8; 32] {
    let num_shards = num_shards.clamp(1, MAX_SHARDS);
    let leaves: Vec<[u8; 32]> = (0..num_shards)
        .map(|shard| shard_state_root(state, ShardId(shard), num_shards))
        .collect();
    fold_leaves(leaves)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(first: u8) -> Address {
        let mut bytes = [first; 32];
        bytes[31] = 1;
        Address::from(bytes)
    }

    #[test]
    fn odd_node_is_promoted_not_paired_with_itself() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        let c = [3u8; 32];
        let three = fold_leaves(vec![a, b, c]);
        assert_eq!(three, internal_node(&internal_node(&a, &b), &c));
        assert_ne!(three, fold_leaves(vec![a, b, c, c]));
        assert_eq!(fold_leaves(vec![a]), a);
    }

    #[test]
    fn partition_is_deterministic_and_stable() {
        let num_shards = 8;
        for first in 0..=255u8 {
            let address = addr(first);
            assert_eq!(
                shard_of(&address, num_shards),
                shard_of(&address, num_shards),
                "same address, same shard"
            );
            assert!(shard_of(&address, num_shards).0 < num_shards);
        }
    }

    #[test]
    fn shard_count_is_clamped() {
        assert_eq!(shard_of(&addr(200), 0).0, 0);
        assert!(shard_of(&addr(250), u16::MAX).0 < MAX_SHARDS);
    }

    #[test]
    fn per_shard_roots_are_disjoint_and_deterministic() {
        let mut state = AccountState::new();
        state.get_or_create(&addr(0)).balance = 100;
        state.get_or_create(&addr(1)).balance = 200;
        state.get_or_create(&addr(2)).balance = 300;

        let num_shards = 4;
        let root0 = shard_state_root(&state, ShardId(0), num_shards);
        let root0_again = shard_state_root(&state, ShardId(0), num_shards);
        assert_eq!(root0, root0_again, "per-shard root must be deterministic");

        // Shard 0 holds addresses 0, 4, ... ; shard 1 holds 1, 5, ...
        let root1 = shard_state_root(&state, ShardId(1), num_shards);
        assert_ne!(root0, root1, "different shards must root differently");

        // Moving an account changes its shard's root and the commitment.
        let before = shards_commitment(&state, num_shards);
        let account = state.get_or_create(&addr(1));
        account.balance = 250;
        let after = shards_commitment(&state, num_shards);
        assert_ne!(before, after);
    }

    #[test]
    fn shards_commitment_changes_when_any_shard_changes() {
        let mut state = AccountState::new();
        for first in 0..8u8 {
            state.get_or_create(&addr(first)).balance = u64::from(first) * 10;
        }
        let num_shards = 4;
        let before = shards_commitment(&state, num_shards);
        state.get_or_create(&addr(3)).balance += 1;
        let after = shards_commitment(&state, num_shards);
        assert_ne!(before, after);
    }

    #[test]
    fn a_shard_count_over_the_cap_is_never_active() {
        let over_cap = ShardingConfig {
            enabled: true,
            num_shards: MAX_SHARDS + 1,
            activation_height: 0,
        };
        assert!(!over_cap.is_active_at(10));
    }
}
