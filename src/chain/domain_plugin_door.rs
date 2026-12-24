//! WIRING: closed - the domain-block intake door: relayers submit commitments,
//! never domain blocks, so nothing opens it yet.
//!
//! The plugin registry was built so a node that accepts domain blocks for a
//! local domain validates them through that domain's own registered consensus
//! engine and extracts the commitment through the plugin, whose finality
//! adapter is the one the settlement layer names in the domain record.
//!
//! Nothing in this tree accepts a domain block yet: the relayer submits
//! *commitments* (`settlement::domains::accept_verified_commitment`), not
//! blocks, so the two doors below have no production caller and the block path
//! that will call them lands with the domain-block intake slice. They live in
//! their own module rather than on `Blockchain` so the wiring state is a fact a
//! reviewer reads here, not an assumption made because the methods happen to
//! sit next to the ones that are called.

use crate::chain::blockchain::Blockchain;
use crate::core::block::Block;
use crate::domain::types::{DomainCommitment, DomainId};

/// Resolve the node-local plugin registered for `domain_id`.
///
/// This is the door every plugin-backed operation goes through, and it is
/// fail-closed end to end: the domain must exist (node-local Garden domains
/// first, then canonical in-block domains, the same precedence the RPC views
/// use), a plugin must be registered for it, and the plugin's kind must be the
/// domain's kind. A node that never registered a plugin gets a refusal that
/// names the domain, not a silently permissive default and never a built-in
/// substitution.
///
/// # Errors
///
/// The refusal naming what is missing or mismatched.
pub fn domain_plugin_for(
    chain: &Blockchain,
    domain_id: DomainId,
) -> Result<std::sync::Arc<dyn crate::domain::ConsensusDomainPlugin>, String> {
    let domain = chain
        .state
        .settlement
        .domains
        .get(domain_id)
        .ok_or_else(|| format!("Unknown consensus domain {domain_id}"))?;
    if !domain.is_active() {
        return Err(format!(
            "Domain {domain_id} is not active ({:?}); refusing to run the plugin door for it",
            domain.status
        ));
    }
    let plugin = chain.plugin_registry.get(domain_id).ok_or_else(|| {
        format!(
            "Domain {domain_id} has no plugin registered in the plugin registry; \
             refusing to run the plugin door for it"
        )
    })?;
    if plugin.kind() != domain.kind {
        return Err(format!(
            "Domain {domain_id} is registered as {:?} but its plugin is a {:?} plugin; \
             refusing to cross-wire them",
            domain.kind,
            plugin.kind()
        ));
    }
    let plugin_adapter = plugin.finality_adapter().adapter_name();
    if plugin_adapter != domain.finality_adapter {
        return Err(format!(
            "Domain {domain_id} names finality adapter '{}', but its registered plugin \
             verifies with '{plugin_adapter}'; refusing to cross-wire them",
            domain.finality_adapter
        ));
    }
    Ok(std::sync::Arc::clone(plugin))
}

/// Validate a domain block through the registered plugin and extract its
/// commitment.
///
/// `domain_chain` is the history of THE DOMAIN'S chain, supplied by the caller
/// that holds it; the context state is this node's settled state. Fail-closed
/// ordering: the domain and plugin must resolve first, the plugin's finality
/// adapter must be the one the domain record commits to, and only then does the
/// block itself get validated. A mismatch at any step is a refusal, never a
/// fallback onto a built-in adapter.
///
/// # Errors
///
/// The refusal from [`domain_plugin_for`], the adapter mismatch, or the
/// plugin's validation/extraction refusal.
///
/// Convenience: kept for the domain-block intake slice; the module header
/// records why no production path calls it yet.
pub fn validate_domain_block_with_plugin(
    chain: &Blockchain,
    domain_id: DomainId,
    block: &Block,
    domain_chain: &[Block],
    sequence: u64,
) -> Result<DomainCommitment, String> {
    let domain = chain
        .state
        .settlement
        .domains
        .get(domain_id)
        .ok_or_else(|| format!("Unknown consensus domain {domain_id}"))?;
    let plugin = domain_plugin_for(chain, domain_id)?;
    let plugin_adapter = plugin.finality_adapter().adapter_name();
    if plugin_adapter != domain.finality_adapter {
        return Err(format!(
            "Domain {domain_id} names finality adapter '{}', but its registered plugin \
             verifies with '{plugin_adapter}'; refusing to emit a commitment under \
             mismatched finality",
            domain.finality_adapter
        ));
    }
    let ctx = crate::domain::DomainContext {
        domain,
        chain: domain_chain,
        state: &chain.state,
        sequence,
    };
    plugin
        .validate_domain_block(block, ctx.clone())
        .map_err(|e| format!("domain {domain_id} block refused by the registered plugin: {e}"))?;
    // An echo of a checkpoint the hub holds no certificate for makes the
    // domain block invalid under the domain's own rules.
    let echo = block
        .hub_echo
        .as_ref()
        .map(|digest| {
            crate::settlement::hub_echo::check_domain_block_echo(
                digest,
                &chain.state,
                chain.chain_id,
                &[],
            )
        })
        .transpose()
        .map_err(|e| format!("domain {domain_id} block refused: {e}"))?;
    // A block of the hub's type carries no delivery list: it takes in
    // nothing, and is invalid once a hub message for it is due.
    crate::settlement::delivery::check_domain_block_delivery(
        &chain.state,
        chain.chain_id,
        domain_id,
        &[],
        echo.map(|echo| echo.checkpoint_height),
    )
    .map_err(|e| format!("domain {domain_id} block refused: {e}"))?;
    let mut commitment = plugin.extract_commitment(block, ctx).map_err(|e| {
        format!("domain {domain_id} commitment refused by the registered plugin: {e}")
    })?;
    if let Some(echo) = echo {
        commitment.hub_echo = Some(echo);
        commitment.echo_opening = Some(crate::domain::types::EchoOpening::BlockHeader(Box::new(
            crate::core::block::BlockHeader::from_block(block),
        )));
    }
    Ok(commitment)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::pow::PoWEngine;
    use crate::core::chain_config::Network;
    use crate::domain::plugin::{default_domain, PoWDomainPlugin};
    use crate::domain::types::{
        ConsensusKind, DomainStatus, BITCOIN_SPV_ADAPTER, POW_HEADER_CHAIN_ADAPTER,
    };
    use std::sync::Arc;

    #[test]
    fn domain_plugin_for_refuses_frozen_retired_and_adapter_mismatched_domains() {
        let mut chain = Blockchain::new(
            Arc::new(PoWEngine::new(1)),
            None,
            Network::Devnet.chain_id().value(),
            None,
        );

        let frozen = default_domain(41, ConsensusKind::PoW, 9_041, POW_HEADER_CHAIN_ADAPTER, 1);
        chain
            .state
            .settlement
            .domains
            .register(frozen)
            .expect("register domain 41");
        chain
            .state
            .settlement
            .domains
            .set_status(41, DomainStatus::Frozen)
            .expect("freeze domain 41");
        chain
            .plugin_registry
            .register(
                41,
                Arc::new(PoWDomainPlugin::new(Arc::new(PoWEngine::new(1)))),
            )
            .expect("register plugin for 41");
        assert!(
            domain_plugin_for(&chain, 41).is_err(),
            "frozen domain must be refused at domain_plugin_for"
        );

        let retired = default_domain(42, ConsensusKind::PoW, 9_042, POW_HEADER_CHAIN_ADAPTER, 1);
        chain
            .state
            .settlement
            .domains
            .register(retired)
            .expect("register domain 42");
        chain
            .state
            .settlement
            .domains
            .set_status(42, DomainStatus::Retired)
            .expect("retire domain 42");
        chain
            .plugin_registry
            .register(
                42,
                Arc::new(PoWDomainPlugin::new(Arc::new(PoWEngine::new(1)))),
            )
            .expect("register plugin for 42");
        assert!(
            domain_plugin_for(&chain, 42).is_err(),
            "retired domain must be refused at domain_plugin_for"
        );

        // Same ConsensusKind::PoW, mismatched finality adapter (`bitcoin-spv-v1` vs `pow-header-chain`).
        let spv_domain = default_domain(43, ConsensusKind::PoW, 9_043, BITCOIN_SPV_ADAPTER, 1);
        chain
            .state
            .settlement
            .domains
            .register(spv_domain)
            .expect("register spv domain");
        chain
            .plugin_registry
            .register(
                43,
                Arc::new(PoWDomainPlugin::new(Arc::new(PoWEngine::new(1)))),
            )
            .expect("register pow-header-chain plugin for 43");
        assert!(
            domain_plugin_for(&chain, 43).is_err(),
            "adapter mismatch must be refused at domain_plugin_for"
        );
    }
}
