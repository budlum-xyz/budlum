pub mod commitment_registry;
pub mod finality_adapter;
pub mod finality_proof_model;
pub mod follow;
pub mod fork_choice;
pub mod outbox;
pub mod plugin;
pub mod plugin_registry;
pub mod pq_canonical;
pub mod producer;
pub mod quorum_keys;
pub mod registry;
pub mod sovereign;
pub mod types;

pub use commitment_registry::DomainCommitmentRegistry;
pub use finality_adapter::{
    hash_finality_proof, hash_pow_header, poa_authority_set_hash, AiInferenceFinalityAdapter,
    BftFinalityAdapter, BitcoinHeader, BitcoinSpvFinalityAdapter, DagFinalityAdapter,
    DomainFinalityAdapter, FinalityError, FinalityProof, FinalityStatus, PoAFinalityAdapter,
    PoSFinalityAdapter, PoWHeader, PoWHeaderChainFinalityAdapter, PohFinalityAdapter,
    PospaceFinalityAdapter, ZkFinalityAdapter,
};
pub use fork_choice::{
    ConsensusDomainForkChoice, DomainFinalityStatus, DomainForkChoice, DomainLifecycleStatus,
    ForkCandidate, ForkChoiceError, ForkChoiceReason, ResolvedHead,
};
pub use plugin::{
    default_domain, BftDomainPlugin, ConsensusDomainPlugin, DagDomainPlugin, DomainContext,
    DomainError, PoADomainPlugin, PoSDomainPlugin, PoWDomainPlugin, PohDomainPlugin,
    PospaceDomainPlugin, ZkDomainPlugin,
};
pub use plugin_registry::DomainPluginRegistry;
pub use pq_canonical::{PqCanonicalSource, SealId, SealKind, SourceError};
pub use producer::{
    build_bft_commitment, build_bitcoin_spv_commitment, build_dag_commitment, build_poh_commitment,
    build_pospace_commitment, build_pow_commitment, mine_pospace_block_hash, BftMember,
    BitcoinBlockContent, BitcoinSpvChainSpec, PowBlockContent, PowChainSpec, QuorumBlockSpec,
};
pub use registry::ConsensusDomainRegistry;
pub use sovereign::{
    AuditExportBundle, ComplianceEvidence, DomainLifecycleState, SovereignDomainClass,
    SovereignDomainRegistry, SovereignDomainTemplate,
};
pub use types::expected_initial_root;
pub use types::{
    normalize_hash32, validator_set_commitment, ConsensusDomain, ConsensusKind, DomainCommitment,
    DomainId, DomainStatus, Hash32, PoWDomainParameters, RootScheme, VerifiedDomainCommitment,
    AI_INFERENCE_ADAPTER, BITCOIN_SPV_ADAPTER, POW_HEADER_CHAIN_ADAPTER,
};
