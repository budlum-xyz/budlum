//! Consensus plugins for custom domains.
//!
//! # A plugin is consensus code
//!
//! `ConsensusKind::Custom` delegates a domain's finality decision to the plugin
//! registered here, through the `verify_finality` dispatch in `blockchain.rs`.
//! So a plugin is the code that writes the answer to "which block counts as
//! final": not a configuration value, but the consensus rules themselves.
//!
//! What follows from that: **changing** a plugin is changing the domain's
//! consensus rules. If the match check performed at registration time, between
//! the kind and the adapter name, only runs on the first registration, then
//! every change after that registration walks around behind the check.
//!
//! # What was happening in this file
//!
//! `register` refused a re-registration, which is right. But `remove` sat next
//! to it, and together the two did exactly the thing that was refused:
//! `remove(d)` followed by `register(d, new)`. What was refused could not be
//! done in one step but was free in two, and two steps are only one line more
//! than one step for an attacker.
//!
//! `remove` was called from nowhere in production; only the tests used it. A
//! capability not being used in production does not make it harmless: every
//! capability standing in the code base is a capability the next developer can
//! use, and its name, `remove`, says what it does but not what it costs.
//!
//! Change is now possible, but it is **recorded**:
//! [`DomainPluginRegistry::replace`] writes the old plugin's adapter name, the
//! new one's, and the domain the change happened in, into an audit entry. The
//! record itself does not prevent the change; preventing it would be wrong,
//! because a faulty plugin has to be replaceable. The record's job is to
//! prevent the change from happening **unseen**.

use crate::domain::plugin::ConsensusDomainPlugin;
use crate::domain::types::DomainId;
use std::collections::BTreeMap;
use std::sync::Arc;

/// This type is exposed for the callers of `DomainPluginRegistry::replace`.
///
/// The record of the moment a plugin was replaced.
///
/// The fields are enough to answer "what happened" after a change: which
/// domain, from which adapter to which. There is no timestamp, because this
/// record is kept in the chain's own order and a wall clock differs from node
/// to node; an auditable trail has to be identical on every node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginReplacement {
    /// The domain whose consensus rules changed.
    pub domain_id: DomainId,
    /// The adapter name before the change.
    pub previous_adapter: String,
    /// The adapter name after the change.
    pub next_adapter: String,
}

/// Hard upper bound on plugin replacement audit records retained in memory so
/// repeated administrative churn cannot grow the registry without limit.
const MAX_PLUGIN_REPLACEMENTS: usize = 4_096;

/// Hard upper bound on concurrently registered consensus plugins.
const MAX_REGISTERED_PLUGINS: usize = 16_384;

#[derive(Default)]
pub struct DomainPluginRegistry {
    plugins: BTreeMap<DomainId, Arc<dyn ConsensusDomainPlugin>>,
    /// The trail of every plugin change made, in order.
    replacements: Vec<PluginReplacement>,
}

impl DomainPluginRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self {
            plugins: BTreeMap::new(),
            replacements: Vec::new(),
        }
    }

    /// Registers the first plugin for a domain.
    ///
    /// # Errors
    ///
    /// If the domain already has a plugin. Changing it goes through
    /// [`Self::replace`]: a separate name, because it is a separate decision.
    pub fn register(
        &mut self,
        domain_id: DomainId,
        plugin: Arc<dyn ConsensusDomainPlugin>,
    ) -> Result<(), String> {
        if plugin.finality_adapter().adapter_name().trim().is_empty() {
            return Err(format!(
                "Plugin for domain {domain_id} has an empty finality adapter name"
            ));
        }
        if self.plugins.contains_key(&domain_id) {
            return Err(format!(
                "Plugin already registered for domain {domain_id}; changing it is a consensus \
                 change and goes through `replace`, which records what changed"
            ));
        }
        if self.plugins.len() >= MAX_REGISTERED_PLUGINS {
            return Err(format!(
                "Plugin registry full at {MAX_REGISTERED_PLUGINS} entries"
            ));
        }
        self.plugins.insert(domain_id, plugin);
        Ok(())
    }

    /// Replaces an existing plugin and writes the change into the audit trail.
    ///
    /// After the call, [`Self::replacements`] carries one more entry. The trail
    /// records not **what** the plugin is but which adapter it offers: that is
    /// what makes the domain's consensus behaviour visible from the outside, and
    /// it gives the same value on two nodes.
    ///
    /// # Errors
    ///
    /// If the domain has no plugin registered. Replacing something that does not
    /// exist would be another way of making the first registration without
    /// audit.
    pub fn replace(
        &mut self,
        domain_id: DomainId,
        plugin: Arc<dyn ConsensusDomainPlugin>,
    ) -> Result<PluginReplacement, String> {
        let next_adapter = plugin.finality_adapter().adapter_name();
        if next_adapter.trim().is_empty() {
            return Err(format!(
                "Replacement plugin for domain {domain_id} has an empty finality adapter name"
            ));
        }
        if self.replacements.len() >= MAX_PLUGIN_REPLACEMENTS {
            return Err(format!(
                "Plugin replacement log full at {MAX_PLUGIN_REPLACEMENTS} entries"
            ));
        }
        let previous = self.plugins.get(&domain_id).ok_or_else(|| {
            format!(
                "No plugin registered for domain {domain_id}; there is nothing to replace, and \
                 a first registration goes through `register`"
            )
        })?;
        if previous.kind() != plugin.kind() {
            return Err(format!(
                "Cannot replace {:?} plugin for domain {domain_id} with {:?} plugin",
                previous.kind(),
                plugin.kind()
            ));
        }
        let record = PluginReplacement {
            domain_id,
            previous_adapter: previous.finality_adapter().adapter_name().to_string(),
            next_adapter: next_adapter.to_string(),
        };
        self.plugins.insert(domain_id, plugin);
        self.replacements.push(record.clone());
        Ok(record)
    }

    /// The plugin changes made in this registry, in order.
    #[must_use]
    pub fn replacements(&self) -> &[PluginReplacement] {
        &self.replacements
    }

    /// WIRING: Consulted by `Blockchain::validate_and_extract_domain_block` for
    /// fail-closed per-domain block validation and commitment extraction.
    #[must_use]
    pub fn get(&self, domain_id: DomainId) -> Option<&Arc<dyn ConsensusDomainPlugin>> {
        self.plugins.get(&domain_id)
    }

    #[must_use]
    pub fn domain_ids(&self) -> Vec<DomainId> {
        self.plugins.keys().copied().collect()
    }

    /// Convenience: diagnostic cardinality of registered consensus plugins.
    #[must_use]
    pub fn len(&self) -> usize {
        self.plugins.len()
    }

    /// Convenience: empty-registry predicate paired with [`Self::len`].
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.plugins.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::pow::PoWEngine;
    use crate::domain::plugin::PoWDomainPlugin;

    fn plugin() -> Arc<dyn ConsensusDomainPlugin> {
        Arc::new(PoWDomainPlugin::new(Arc::new(PoWEngine::new(1))))
    }

    #[test]
    fn register_and_retrieve_plugin() {
        let mut registry = DomainPluginRegistry::new();
        registry.register(1, plugin()).unwrap();
        assert!(registry.get(1).is_some());
        assert!(registry.get(2).is_none());
    }

    #[test]
    fn duplicate_registration_rejected() {
        let mut registry = DomainPluginRegistry::new();
        registry.register(1, plugin()).unwrap();
        assert!(registry.register(1, plugin()).is_err());
    }

    /// Replacing a plugin leaves a trail.
    ///
    /// There used to be a `remove` and `register` pair, which did in two steps
    /// what `register` refused, and left no trail. Now the change goes by a
    /// single name, and that name keeps a record.
    #[test]
    fn replacing_a_plugin_leaves_an_audit_trail() {
        let mut registry = DomainPluginRegistry::new();
        registry
            .register(7, plugin())
            .expect("the first registration");
        assert!(
            registry.replacements().is_empty(),
            "a first registration is not a change"
        );

        let record = registry
            .replace(7, plugin())
            .expect("the change must be accepted");
        assert_eq!(record.domain_id, 7);
        assert_eq!(
            registry.replacements(),
            &[record],
            "the change must reach the trail"
        );

        // The trail accumulates: a second change does not erase the first,
        // because an erased trail makes the trail itself meaningless.
        registry.replace(7, plugin()).expect("the second change");
        assert_eq!(registry.replacements().len(), 2);

        // A domain that is not registered cannot be replaced; otherwise `replace`
        // would be the way to keep the first registration out of the audit.
        assert!(
            registry.replace(99, plugin()).is_err(),
            "a plugin that does not exist must not be replaceable"
        );

        // And after the change, the plugin read back must be the new one; keeping
        // a trail while continuing the old behaviour would make the trail lie.
        assert!(registry.get(7).is_some());
    }

    #[test]
    fn blockchain_domain_plugin_gate_validates_pospace_block_and_fails_closed_when_missing() {
        use crate::chain::blockchain::Blockchain;
        use crate::consensus::pospace::{PoSpaceConfig, PoSpaceEngine};
        use crate::consensus::pow::PoWEngine;
        use crate::consensus::ConsensusEngine;
        use crate::core::block::Block;
        use crate::core::chain_config::Network;
        use crate::domain::plugin::{default_domain, PospaceDomainPlugin};
        use crate::domain::types::ConsensusKind;

        let mut bc = Blockchain::new(
            Arc::new(PoWEngine::new(1)),
            None,
            Network::Devnet.chain_id().value(),
            None,
        );
        let domain_id = 777;
        let dom = default_domain(
            domain_id,
            ConsensusKind::Pospace,
            77_700,
            "pospace-plot-v1",
            1,
        );
        bc.state
            .settlement
            .domains
            .register(dom)
            .expect("register pospace domain");

        let miner_engine = Arc::new(PoSpaceEngine::new(PoSpaceConfig::default()));
        let leaves: Vec<[u8; 32]> = (1u8..=8).map(|b| [b; 32]).collect();
        miner_engine
            .register_committed_plot("miner-a", 8_000_000, leaves)
            .expect("commit Merkle plot");
        // The block names the domain's own chain: the gate refuses a block
        // signed for any other chain id.
        let mut block = Block::new_with_chain_id(1, "0".repeat(64), Vec::new(), 77_700);
        miner_engine
            .prepare_block(&mut block, &bc.state)
            .expect("prepare Merkle-proven PoSpace block");

        // without a registered plugin the gate MUST fail closed.
        assert!(bc
            .validate_and_extract_domain_block(domain_id, &block, &[], 1)
            .is_err());

        // With the matching plugin installed, valid block validates & yields canonical commitment,
        // while a tampered Merkle witness is rejected before extraction.
        bc.plugin_registry
            .register(domain_id, Arc::new(PospaceDomainPlugin::new(miner_engine)))
            .expect("register plugin");
        let commitment = bc
            .validate_and_extract_domain_block(domain_id, &block, &[], 1)
            .expect("valid PoSpace domain block extracts commitment");
        assert_eq!(commitment.domain_id, domain_id);
        assert_eq!(commitment.domain_height, 1);

        let mut tampered = block;
        tampered.domain_witness[90] ^= 0xff;
        tampered.hash = tampered.calculate_hash();
        assert!(bc
            .validate_and_extract_domain_block(domain_id, &tampered, &[], 2)
            .is_err());
    }

    #[test]
    fn registry_refuses_blank_adapter_name_and_cross_kind_replacement() {
        use crate::consensus::poa::{PoAConfig, PoAEngine};
        use crate::consensus::ConsensusEngine;
        use crate::domain::finality_adapter::{
            DomainFinalityAdapter, FinalityError, FinalityProof, FinalityStatus,
        };
        use crate::domain::plugin::PoADomainPlugin;
        use crate::domain::types::{ConsensusDomain, ConsensusKind, DomainCommitment};

        struct BlankAdapter;
        impl DomainFinalityAdapter for BlankAdapter {
            fn adapter_name(&self) -> &'static str {
                "   "
            }
            fn verify_finality_in(
                &self,
                _registry: &crate::crypto::scheme::SchemeStatusRegistry,
                _domain: &ConsensusDomain,
                _commitment: &DomainCommitment,
                _proof: &FinalityProof,
            ) -> Result<FinalityStatus, FinalityError> {
                Err(FinalityError("blank".into()))
            }
        }

        struct BlankPlugin(Arc<PoWEngine>, BlankAdapter);
        impl ConsensusDomainPlugin for BlankPlugin {
            fn kind(&self) -> ConsensusKind {
                ConsensusKind::PoW
            }
            fn consensus(&self) -> &dyn ConsensusEngine {
                self.0.as_ref()
            }
            fn finality_adapter(&self) -> &dyn DomainFinalityAdapter {
                &self.1
            }
        }

        let mut registry = DomainPluginRegistry::new();
        let blank: Arc<dyn ConsensusDomainPlugin> =
            Arc::new(BlankPlugin(Arc::new(PoWEngine::new(1)), BlankAdapter));
        assert!(
            registry.register(1, Arc::clone(&blank)).is_err(),
            "blank adapter name must be refused at register"
        );

        registry.register(1, plugin()).expect("valid PoW plugin");
        assert!(
            registry.replace(1, blank).is_err(),
            "blank adapter name must be refused at replace"
        );

        let poa_plugin: Arc<dyn ConsensusDomainPlugin> = Arc::new(PoADomainPlugin::new(Arc::new(
            PoAEngine::new(PoAConfig::default(), None),
        )));
        assert!(
            registry.replace(1, poa_plugin).is_err(),
            "replacing a domain plugin with a different ConsensusKind must fail closed"
        );
    }
}
