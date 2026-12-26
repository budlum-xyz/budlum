//! Node classification and pruning policy.
//!
//! This is a pure policy layer: the configuration builds a [`PruningPolicy`]
//! and validates it before the node starts. It deletes nothing itself.
//!
//! What a running node gives up is decided in `src/chain`:
//! `Blockchain::prune_old_bodies` reduces old blocks to their headers and
//! removes old state snapshots, with the `PruningManager` of
//! `src/chain/snapshot.rs` holding the retention and the archive switch.
//! Convenience: exposed for CLI, RPC, SDK, and multi-VM runtime callers.

use serde::{Deserialize, Serialize};
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeMode {
    Full,
    Archive,
}

impl NodeMode {
    #[must_use]
    pub fn from_role(role: &str) -> Option<Self> {
        match role {
            "archive" => Some(Self::Archive),
            "validator" | "sentry" | "seed" | "rpc" | "relayer" | "full" => Some(Self::Full),
            _ => None,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Archive => "archive",
        }
    }
}

impl FromStr for NodeMode {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::from_role(value).ok_or_else(|| format!("unknown node mode/role: {value}"))
    }
}

/// Block bodies a node started with pruning keeps behind its tip. The policy
/// used to report 100 000 while the node was started with 1 000.
pub const PRUNED_NODE_RETENTION_BLOCKS: u64 = 1_000;

/// Minimum finalized checkpoint retention window for pruned full nodes.
pub(crate) const MIN_PRUNING_RETENTION_BLOCKS: u64 = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruningPolicy {
    pub mode: NodeMode,
    pub pruning_enabled: bool,
    pub finalized_snapshot_retention: bool,
    pub retention_blocks: u64,
    pub backups_enabled: bool,
    pub backup_dir_configured: bool,
}

impl PruningPolicy {
    /// # Errors
    ///
    /// Propagates `String` from the step that failed; its variants name the refused conditions.
    pub fn validate(&self) -> Result<(), String> {
        if self.mode == NodeMode::Archive && self.pruning_enabled {
            return Err("archive nodes must not enable pruning".into());
        }
        if self.mode == NodeMode::Archive && (!self.backups_enabled || !self.backup_dir_configured)
        {
            return Err("archive nodes require backups_enabled=true and backup_dir".into());
        }
        if self.pruning_enabled && !self.finalized_snapshot_retention {
            return Err("pruned full nodes must retain finalized checkpoint snapshots".into());
        }
        if self.pruning_enabled && self.retention_blocks == 0 {
            return Err("pruning retention_blocks must be non-zero".into());
        }
        if self.pruning_enabled && self.retention_blocks < MIN_PRUNING_RETENTION_BLOCKS {
            return Err(format!(
                "pruning retention_blocks must be at least {MIN_PRUNING_RETENTION_BLOCKS}"
            ));
        }
        Ok(())
    }

    /// Whether a node may give up historical blocks under this policy.
    ///
    /// Fails closed: a policy that `validate` refuses (pruning without
    /// finalized snapshot retention, or with `retention_blocks == 0`) never
    /// prunes, however its flags read. `PruningPolicy` deserializes with
    /// every field public, so the flags alone are not the answer.
    #[must_use]
    pub fn should_prune_historical_state(&self) -> bool {
        self.validate().is_ok() && self.mode == NodeMode::Full && self.pruning_enabled
    }
}

#[cfg(test)]
impl PruningPolicy {
    #[must_use]
    pub(crate) const fn full_node_default() -> Self {
        Self {
            mode: NodeMode::Full,
            pruning_enabled: true,
            finalized_snapshot_retention: true,
            retention_blocks: PRUNED_NODE_RETENTION_BLOCKS,
            backups_enabled: true,
            backup_dir_configured: true,
        }
    }

    #[must_use]
    pub(crate) const fn archive_node_default() -> Self {
        Self {
            mode: NodeMode::Archive,
            pruning_enabled: false,
            finalized_snapshot_retention: true,
            retention_blocks: u64::MAX,
            backups_enabled: true,
            backup_dir_configured: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The policy has to answer the question the deletion path asks.
    ///
    /// An archive node is the copy the others are rebuilt from.
    #[test]
    fn an_archive_node_never_permits_pruning() {
        let policy = PruningPolicy::archive_node_default();
        assert!(
            !policy.should_prune_historical_state(),
            "an archive node is the copy of last resort; one misconfigured \
             into deleting is worse than one that never existed"
        );
    }

    /// The inverse witness: the check must refuse archive nodes and nothing
    /// else. A `should_prune_historical_state` that always returned false
    /// would satisfy the test above and silently stop every deletion.
    #[test]
    fn a_full_node_with_pruning_on_still_prunes() {
        let policy = PruningPolicy::full_node_default();
        assert!(policy.should_prune_historical_state());
    }

    /// A full node that turned pruning off is also refused. The mode alone is
    /// not the answer; the flag is part of it.
    #[test]
    fn a_full_node_with_pruning_off_does_not_prune() {
        let mut policy = PruningPolicy::full_node_default();
        policy.pruning_enabled = false;
        assert!(!policy.should_prune_historical_state());
    }

    /// A policy that `validate` refuses must not prune, whatever its flags
    /// say: pruning without a finalized snapshot, or with no retention
    /// window at all, is the configuration that deletes the last copy.
    #[test]
    fn an_invalid_policy_never_prunes() {
        let mut no_snapshot = PruningPolicy::full_node_default();
        no_snapshot.finalized_snapshot_retention = false;
        assert!(no_snapshot.validate().is_err());
        assert!(!no_snapshot.should_prune_historical_state());

        let mut no_window = PruningPolicy::full_node_default();
        no_window.retention_blocks = 0;
        assert!(no_window.validate().is_err());
        assert!(!no_window.should_prune_historical_state());
    }

    #[test]
    fn node_mode_maps_roles() {
        assert_eq!(NodeMode::from_role("archive"), Some(NodeMode::Archive));
        assert_eq!(NodeMode::from_role("validator"), Some(NodeMode::Full));
        assert_eq!(NodeMode::from_role("rpc"), Some(NodeMode::Full));
        assert_eq!(NodeMode::from_role("unknown"), None);
    }

    #[test]
    fn node_archive_rejects_pruning() {
        let mut policy = PruningPolicy::archive_node_default();
        policy.pruning_enabled = true;
        assert!(policy.validate().unwrap_err().contains("archive nodes"));
    }

    #[test]
    fn node_archive_requires_backups() {
        let mut policy = PruningPolicy::archive_node_default();
        policy.backups_enabled = false;
        assert!(policy.validate().unwrap_err().contains("backup"));

        let mut policy = PruningPolicy::archive_node_default();
        policy.backup_dir_configured = false;
        assert!(policy.validate().unwrap_err().contains("backup"));
    }

    #[test]
    fn node_full_pruning_requires_finalized_snapshot_retention() {
        let mut policy = PruningPolicy::full_node_default();
        policy.finalized_snapshot_retention = false;
        assert!(policy.validate().unwrap_err().contains("finalized"));
    }

    #[test]
    fn node_full_pruning_requires_nonzero_retention() {
        let mut policy = PruningPolicy::full_node_default();
        policy.retention_blocks = 0;
        assert!(policy.validate().unwrap_err().contains("non-zero"));
    }

    #[test]
    fn node_prune_decision_distinguishes_full_and_archive() {
        assert!(PruningPolicy::full_node_default().should_prune_historical_state());
        assert!(!PruningPolicy::archive_node_default().should_prune_historical_state());
    }

    #[test]
    fn pruning_rejects_in_reorg_single_block_retention() {
        let mut policy = PruningPolicy::full_node_default();
        policy.retention_blocks = 1;
        assert!(policy.validate().is_err());
        assert!(!policy.should_prune_historical_state());
        policy.retention_blocks = MIN_PRUNING_RETENTION_BLOCKS;
        assert!(policy.validate().is_ok());
        assert!(policy.should_prune_historical_state());
    }
}
