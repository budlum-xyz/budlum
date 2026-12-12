use crate::consensus::{ConsensusEngine, ConsensusError};
use crate::core::account::AccountState;
use crate::core::block::Block;
use crate::core::hash::hash_fields_bytes;
use crate::domain::finality_adapter::{
    block_finality_proof_hash, empty_event_root, BftFinalityAdapter, BitcoinSpvFinalityAdapter,
    DagFinalityAdapter, DomainFinalityAdapter, PoAFinalityAdapter, PoSFinalityAdapter,
    PoWHeaderChainFinalityAdapter, PohFinalityAdapter, PospaceFinalityAdapter, ZkFinalityAdapter,
};
use crate::domain::types::{
    ConsensusDomain, ConsensusKind, DomainCommitment, DomainId, DomainStatus, Hash32,
    PoWDomainParameters, RootScheme,
};
use std::sync::Arc;

#[derive(Clone)]
pub struct DomainContext<'a> {
    pub domain: &'a ConsensusDomain,
    pub chain: &'a [Block],
    pub state: &'a AccountState,
    pub sequence: u64,
}

#[derive(Debug, Clone)]
pub struct DomainError(pub String);

impl std::fmt::Display for DomainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Domain error: {}", self.0)
    }
}

impl std::error::Error for DomainError {}

impl From<ConsensusError> for DomainError {
    fn from(value: ConsensusError) -> Self {
        Self(value.0)
    }
}

pub trait ConsensusDomainPlugin: Send + Sync {
    fn kind(&self) -> ConsensusKind;
    fn consensus(&self) -> &dyn ConsensusEngine;
    fn finality_adapter(&self) -> &dyn DomainFinalityAdapter;

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    fn validate_domain_block(
        &self,
        block: &Block,
        ctx: DomainContext<'_>,
    ) -> Result<(), DomainError> {
        if block.chain_id != 0 && block.chain_id != ctx.domain.domain_chain_id {
            return Err(DomainError(format!(
                "Domain block chain_id {} does not match domain chain_id {}",
                block.chain_id, ctx.domain.domain_chain_id
            )));
        }
        self.consensus()
            .full_validate(block, ctx.chain, ctx.state)
            .map_err(DomainError::from)
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    fn extract_commitment(
        &self,
        block: &Block,
        ctx: DomainContext<'_>,
    ) -> Result<DomainCommitment, DomainError> {
        if !ctx.domain.is_active() {
            return Err(DomainError(format!(
                "Domain {} is not active",
                ctx.domain.id
            )));
        }

        DomainCommitment::from_block(
            ctx.domain,
            block,
            empty_event_root(),
            block_finality_proof_hash(block),
            ctx.sequence,
        )
        .map_err(DomainError)
    }
}

pub struct PoWDomainPlugin {
    consensus: Arc<dyn ConsensusEngine>,
    finality: Box<dyn DomainFinalityAdapter>,
}

impl PoWDomainPlugin {
    /// `PoW` plugin backed by the bounded Budlum header-chain light client.
    pub fn new(consensus: Arc<dyn ConsensusEngine>) -> Self {
        Self {
            consensus,
            finality: Box::new(PoWHeaderChainFinalityAdapter),
        }
    }

    /// `PoW` plugin backed by the Bitcoin SPV finality adapter: `SHA256d` headers,
    /// compact bits, chainwork. This is the plugin a node registers for a `PoW`
    /// domain whose `finality_adapter` is `bitcoin-spv-v1`.
    pub fn new_bitcoin_spv(consensus: Arc<dyn ConsensusEngine>) -> Self {
        Self {
            consensus,
            finality: Box::new(BitcoinSpvFinalityAdapter),
        }
    }
}

impl ConsensusDomainPlugin for PoWDomainPlugin {
    fn kind(&self) -> ConsensusKind {
        ConsensusKind::PoW
    }

    fn consensus(&self) -> &dyn ConsensusEngine {
        self.consensus.as_ref()
    }

    fn finality_adapter(&self) -> &dyn DomainFinalityAdapter {
        self.finality.as_ref()
    }
}

pub struct PoSDomainPlugin {
    consensus: Arc<dyn ConsensusEngine>,
    finality: PoSFinalityAdapter,
}

impl PoSDomainPlugin {
    pub fn new(consensus: Arc<dyn ConsensusEngine>) -> Self {
        Self {
            consensus,
            finality: PoSFinalityAdapter,
        }
    }
}

impl ConsensusDomainPlugin for PoSDomainPlugin {
    fn kind(&self) -> ConsensusKind {
        ConsensusKind::PoS
    }

    fn consensus(&self) -> &dyn ConsensusEngine {
        self.consensus.as_ref()
    }

    fn finality_adapter(&self) -> &dyn DomainFinalityAdapter {
        &self.finality
    }
}

pub struct PoADomainPlugin {
    consensus: Arc<dyn ConsensusEngine>,
    finality: PoAFinalityAdapter,
}

impl PoADomainPlugin {
    pub fn new(consensus: Arc<dyn ConsensusEngine>) -> Self {
        Self {
            consensus,
            finality: PoAFinalityAdapter::default(),
        }
    }
}

impl ConsensusDomainPlugin for PoADomainPlugin {
    fn kind(&self) -> ConsensusKind {
        ConsensusKind::PoA
    }

    fn consensus(&self) -> &dyn ConsensusEngine {
        self.consensus.as_ref()
    }

    fn finality_adapter(&self) -> &dyn DomainFinalityAdapter {
        &self.finality
    }
}

pub struct BftDomainPlugin {
    consensus: Arc<dyn ConsensusEngine>,
    finality: BftFinalityAdapter,
}

impl BftDomainPlugin {
    pub fn new(consensus: Arc<dyn ConsensusEngine>) -> Self {
        Self {
            consensus,
            finality: BftFinalityAdapter::default(),
        }
    }
}

impl ConsensusDomainPlugin for BftDomainPlugin {
    fn kind(&self) -> ConsensusKind {
        ConsensusKind::Bft
    }

    fn consensus(&self) -> &dyn ConsensusEngine {
        self.consensus.as_ref()
    }

    fn finality_adapter(&self) -> &dyn DomainFinalityAdapter {
        &self.finality
    }
}

pub struct ZkDomainPlugin {
    consensus: Arc<dyn ConsensusEngine>,
    finality: ZkFinalityAdapter,
}

impl ZkDomainPlugin {
    pub fn new(consensus: Arc<dyn ConsensusEngine>) -> Self {
        Self {
            consensus,
            finality: ZkFinalityAdapter,
        }
    }
}

impl ConsensusDomainPlugin for ZkDomainPlugin {
    fn kind(&self) -> ConsensusKind {
        ConsensusKind::Zk
    }

    fn consensus(&self) -> &dyn ConsensusEngine {
        self.consensus.as_ref()
    }

    fn finality_adapter(&self) -> &dyn DomainFinalityAdapter {
        &self.finality
    }
}

pub struct DagDomainPlugin {
    consensus: Arc<dyn ConsensusEngine>,
    finality: DagFinalityAdapter,
}

impl DagDomainPlugin {
    pub fn new(consensus: Arc<dyn ConsensusEngine>) -> Self {
        Self {
            consensus,
            finality: DagFinalityAdapter,
        }
    }
}

impl ConsensusDomainPlugin for DagDomainPlugin {
    fn kind(&self) -> ConsensusKind {
        ConsensusKind::Dag
    }

    fn consensus(&self) -> &dyn ConsensusEngine {
        self.consensus.as_ref()
    }

    fn finality_adapter(&self) -> &dyn DomainFinalityAdapter {
        &self.finality
    }

    fn validate_domain_block(
        &self,
        block: &Block,
        ctx: DomainContext<'_>,
    ) -> Result<(), DomainError> {
        if block.chain_id != ctx.domain.domain_chain_id {
            return Err(DomainError(format!(
                "DAG block chain_id {} does not match domain chain_id {}",
                block.chain_id, ctx.domain.domain_chain_id
            )));
        }
        let calculated_tx_root = block.calculate_tx_root();
        if block.tx_root != calculated_tx_root {
            return Err(DomainError("DAG block tx_root mismatch".into()));
        }
        if block.index > 0 {
            let parents = crate::consensus::dag::parse_parent_hashes(&block.previous_hash);
            let max_parent = parents
                .iter()
                .filter_map(|p| ctx.chain.iter().find(|b| &b.hash == p))
                .max_by_key(|b| b.timestamp);
            self.consensus()
                .validate_timestamp(block, max_parent)
                .map_err(DomainError::from)?;
            self.consensus()
                .validate_block_size(block)
                .map_err(DomainError::from)?;
        }
        self.consensus()
            .validate_block(block, ctx.chain, ctx.state)
            .map_err(DomainError::from)
    }

    fn extract_commitment(
        &self,
        block: &Block,
        ctx: DomainContext<'_>,
    ) -> Result<DomainCommitment, DomainError> {
        if !ctx.domain.is_active() {
            return Err(DomainError(format!(
                "Domain {} is not active",
                ctx.domain.id
            )));
        }
        let parents = crate::consensus::dag::parse_parent_hashes(&block.previous_hash);
        if block.index > 0 && parents.is_empty() {
            return Err(DomainError(
                "Non-genesis DAG block must reference at least one parent".into(),
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        for parent in &parents {
            if parent == &block.hash {
                return Err(DomainError(
                    "DAG block cannot reference itself as a parent".into(),
                ));
            }
            if !seen.insert(parent.as_str()) {
                return Err(DomainError(format!(
                    "DAG block references duplicate parent {parent}"
                )));
            }
        }
        // `from_block` derives the parent from the block's own parent pointer;
        // for a DAG block that is its first parent, and the remaining parents
        // stay in the DAG's own edge set rather than in the commitment.
        let mut commitment = DomainCommitment::from_block(
            ctx.domain,
            block,
            empty_event_root(),
            block_finality_proof_hash(block),
            ctx.sequence,
        )
        .map_err(DomainError)?;
        if let Some(first_parent) = parents.first() {
            commitment.parent_domain_block_hash = crate::domain::types::normalize_hash32(
                b"parent_domain_block_hash",
                ctx.domain.id,
                &ctx.domain.block_hash_scheme,
                first_parent.as_bytes(),
            )
            .map_err(DomainError)?;
        }
        Ok(commitment)
    }
}

pub struct PohDomainPlugin {
    consensus: Arc<dyn ConsensusEngine>,
    finality: PohFinalityAdapter,
}

impl PohDomainPlugin {
    pub fn new(consensus: Arc<dyn ConsensusEngine>) -> Self {
        Self {
            consensus,
            finality: PohFinalityAdapter,
        }
    }
}

impl ConsensusDomainPlugin for PohDomainPlugin {
    fn kind(&self) -> ConsensusKind {
        ConsensusKind::Poh
    }

    fn consensus(&self) -> &dyn ConsensusEngine {
        self.consensus.as_ref()
    }

    fn finality_adapter(&self) -> &dyn DomainFinalityAdapter {
        &self.finality
    }
}

pub struct PospaceDomainPlugin {
    consensus: Arc<dyn ConsensusEngine>,
    finality: PospaceFinalityAdapter,
}

impl PospaceDomainPlugin {
    pub fn new(consensus: Arc<dyn ConsensusEngine>) -> Self {
        Self {
            consensus,
            finality: PospaceFinalityAdapter,
        }
    }
}

impl ConsensusDomainPlugin for PospaceDomainPlugin {
    fn kind(&self) -> ConsensusKind {
        ConsensusKind::Pospace
    }

    fn consensus(&self) -> &dyn ConsensusEngine {
        self.consensus.as_ref()
    }

    fn finality_adapter(&self) -> &dyn DomainFinalityAdapter {
        &self.finality
    }
}

pub fn default_domain(
    id: DomainId,
    kind: ConsensusKind,
    domain_chain_id: u64,
    finality_adapter: impl Into<String>,
    min_confirmations: u64,
) -> ConsensusDomain {
    let kind_bytes = kind.as_bytes();
    let config_hash: Hash32 = hash_fields_bytes(&[
        b"BDLM_DOMAIN_CONFIG_V1",
        &id.to_le_bytes(),
        &domain_chain_id.to_le_bytes(),
        &kind_bytes,
    ]);

    let mut operator = [0u8; 32];
    operator[0..4].copy_from_slice(&id.to_le_bytes());
    if operator == [0u8; 32] {
        operator[0] = 1;
    }

    // PoW domains with the bounded header-chain adapters require
    // pow_parameters. Only emit defaults when the adapter is a recognized PoW
    // adapter - short names like "pow" are test-only and must not carry
    // Pow_parameters (registry rejects "pow_parameters for incompatible
    // adapter"). The Bitcoin SPV adapter needs its own defaults: its
    // difficulty bounds count the leading zero bits of `SHA256d` under the
    // compact target (mainnet-style windows start at 32, regtest-style at 1),
    // and its chainwork floor is Bitcoin work, not a leading-zero proxy.
    let adapter_str: String = finality_adapter.into();
    let pow_parameters = if adapter_str == crate::domain::types::POW_HEADER_CHAIN_ADAPTER {
        Some(PoWDomainParameters {
            min_difficulty_bits: 8,
            max_difficulty_bits: 120,
            min_cumulative_work: 6 * (1u128 << 8),
            max_headers: 4096,
        })
    } else if adapter_str == crate::domain::types::BITCOIN_SPV_ADAPTER {
        Some(PoWDomainParameters {
            min_difficulty_bits: 1,
            max_difficulty_bits: 120,
            min_cumulative_work: 4,
            max_headers: 4096,
        })
    } else {
        None
    };
    // A PoW domain needs at least one confirmation.
    let min_confirmations = if pow_parameters.is_some() && min_confirmations == 0 {
        1
    } else {
        min_confirmations
    };

    ConsensusDomain {
        id,
        kind,
        status: DomainStatus::Active,
        domain_chain_id,
        operator: Some(crate::core::address::Address::from(operator)),
        operator_bond: crate::domain::registry::MIN_DOMAIN_OPERATOR_BOND,
        config_hash,
        validator_set_hash: [0u8; 32],
        finality_adapter: adapter_str,
        min_confirmations,
        pow_parameters,
        // A domain created by a plugin is also born closed to zk proofs.
        // Programs are added later, explicitly.
        zk_program_allowlist: Vec::new(),
        plugin_code_hash: None,
        genesis_state_root: [0u8; 32],
        bridge_enabled: true,
        block_hash_scheme: RootScheme::BudlumBlockV2,
        state_root_scheme: RootScheme::BudlumBlockV2,
        tx_root_scheme: RootScheme::BudlumBlockV2,
        last_committed_height: 0,
        last_committed_hash: [0u8; 32],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::dag::{DAGConfig, DagEngine};
    use crate::consensus::pow::PoWEngine;
    use crate::core::account::AccountState;

    #[test]
    fn default_plugin_validation_refuses_foreign_nonzero_block_chain_id() {
        let engine = Arc::new(PoWEngine::new(1));
        let engine_dyn: Arc<dyn ConsensusEngine> = engine.clone();
        let plugin = PoWDomainPlugin::new(engine_dyn);
        let domain = default_domain(11, ConsensusKind::PoW, 91_011, "pow-header-chain", 1);
        let state = AccountState::default();
        let mut genesis = Block::new(0, "0".repeat(64), Vec::new());
        genesis.chain_id = 99_999;
        engine
            .prepare_block(&mut genesis, &state)
            .expect("mine pow genesis");
        let ctx = DomainContext {
            domain: &domain,
            chain: &[],
            state: &state,
            sequence: 0,
        };
        assert!(
            plugin.validate_domain_block(&genesis, ctx).is_err(),
            "block stamped with foreign chain_id must be refused"
        );
    }

    #[test]
    fn dag_extract_commitment_refuses_empty_duplicate_and_self_parents() {
        let plugin = DagDomainPlugin::new(Arc::new(DagEngine::new(DAGConfig::default())));
        let domain = default_domain(12, ConsensusKind::Dag, 91_012, "dag-tip-vote-v1", 1);
        let state = AccountState::default();

        let p1 = "11".repeat(32);
        let p2 = "22".repeat(32);
        let mut multi_parent = Block::new(1, format!("{p1},{p2}"), Vec::new());
        multi_parent.chain_id = domain.domain_chain_id;
        multi_parent.state_root = "33".repeat(32);
        multi_parent.tx_root = multi_parent.calculate_tx_root();
        multi_parent.hash = multi_parent.calculate_hash();
        let ctx = DomainContext {
            domain: &domain,
            chain: &[],
            state: &state,
            sequence: 1,
        };
        let extracted = plugin
            .extract_commitment(&multi_parent, ctx.clone())
            .expect("valid multi-parent DAG block extracts first parent");
        assert_eq!(extracted.parent_domain_block_hash, [0x11; 32]);

        let mut dup_parent = multi_parent.clone();
        dup_parent.previous_hash = format!("{p1},{p1}");
        assert!(
            plugin.extract_commitment(&dup_parent, ctx.clone()).is_err(),
            "duplicate parent in DAG block must fail closed in extract_commitment"
        );

        let mut parentless_non_genesis = multi_parent;
        parentless_non_genesis.previous_hash = " , , ".to_string();
        assert!(
            plugin
                .extract_commitment(&parentless_non_genesis, ctx)
                .is_err(),
            "non-genesis DAG block with empty parent list must fail closed"
        );
    }
}
