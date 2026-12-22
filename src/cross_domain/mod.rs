pub mod bridge;
pub mod bridge_relayer;
pub mod bridge_tx;
pub mod chain_adapter;
pub mod economic_guard;
pub mod event_bus;
pub mod event_tree;
pub mod evm;
pub mod external;
pub mod hub_events;
pub mod message;
pub mod message_registry;
pub mod nonce;
pub mod relayer;

pub use bridge::{AssetId, BridgeError, BridgeState, BridgeStatus, BridgeTransfer};
pub use bridge_relayer::{BridgeRelayerPipeline, PipelineError};
pub use chain_adapter::{AdapterError, AdapterRegistry, ChainAdapter};
pub use economic_guard::{
    BridgeEconomicGuard, ContradictionEvidence, ContradictionOutcome, DomainCeilingPolicy,
    DomainEconomicRecord, DomainGuardStatus, EconomicGuardError, GuardedExternalAdapter,
};
pub use event_bus::{
    event_bus_payload_hash, evm_event_topic0, CallbackInvocation, EventBusError,
    EventDeliveryProof, EventSubscription, EventSubscriptionRequest, EventTopicFilter,
    UniversalEventBus,
};
pub use event_tree::{DomainEvent, DomainEventKind, DomainEventTree, MerkleProof};
pub use external::{
    admit, decode_external_evidence, encode_external_evidence, profile_of, AdapterDescriptor,
    AdapterId, AdmissionReport, DomainEconomics, DomainKey, DomainProfile, DomainRegistration,
    DomainState, EthereumSyncAdapter, ExternalDomainFinalityBridge, ExternalDomainRegistry,
    ExternalFinalityAdapter, FaultProbe, FinalityAttestation, ProverBond, RawConsensusEvidence,
    RegistryError, SecurityBacking, VerificationPolicy, VersionPolicy,
};
// `AdapterError` is taken by `chain_adapter` in this module's namespace, so the
// external-domain error is re-exported under a name that says which one it is.
// Shadowing the other one would make `cross_domain::AdapterError` mean one
// thing in one place and another in the next.
pub use external::spec::AdapterError as ExternalAdapterError;
pub use message::{CrossDomainMessage, MessageId, MessageKind};
pub use message_registry::CrossDomainMessageRegistry;
pub use nonce::ReplayNonceStore;
pub use relayer::{RelayLedger, RelayerConfig, RelayerError, UniversalRelayer};
