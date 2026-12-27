//! Convenience: exposed for CLI, RPC, SDK, and multi-VM runtime callers.

use crate::chain::blockchain::Blockchain;
use crate::chain::finality::{FinalityCert, Precommit, Prevote};
use crate::consensus::ldf::aggregate::LdfAttestation;
use crate::consensus::ldf::certificate::LdfCertificate;
use crate::core::address::Address;
use crate::core::block::{Block, BlockHeader};
use crate::core::transaction::Transaction;
use tokio::sync::{mpsc, oneshot};

/// Direction filter for agent payment queries.
#[derive(Debug)]
pub enum AiPaymentDirection {
    From,
    To,
}

/// What a name serves: the reference its record holds, and the bytes the
/// B.U.D. view rebuilt from it, or the reason it could not.
pub type BnsContentView = (crate::bud::content_ref::ContentRef, Result<Vec<u8>, String>);

/// Verified B.U.D. symbol range plus segment root metadata returned to RPC callers.
#[derive(Debug, Clone)]
pub struct BudSymbolPage {
    pub symbol_size: u16,
    pub roots: crate::bud::registry::ObjectRoots,
    pub items: Vec<crate::bud::symbol_protocol::VerifiedSymbolItem>,
}

/// A name proof and the block it was read at.
#[derive(Debug, Clone)]
pub struct BnsAnchoredProof {
    pub proof: crate::bns::types::BnsStateProof,
    /// The height of the block the registry state belongs to: the tip, or the
    /// checkpoint that was asked for.
    pub height: u64,
    /// The state root in that block's header.
    pub state_root: String,
}

/// Committed account Merkle proof, state-root opening, and block height.
pub type AccountProofReply = (
    crate::core::account::ConsensusAccountProof,
    crate::core::account::StateRootAccountsOpening,
    u64,
);

/// A registered domain as `bud_getDomainInfo` answers it.
#[derive(Debug, Clone)]
pub struct DomainView {
    pub domain: crate::domain::ConsensusDomain,
    /// How often the domain changed its signer set.
    pub signer_set_changes: u64,
    /// The authorities whose signature counts; `None` without admission
    /// control ([`crate::core::account::AccountState::poa_admission`]).
    pub admitted: Option<std::collections::BTreeSet<crate::core::address::Address>>,
    /// What stands behind the root of a zk domain
    /// ([`crate::prover::ProofClaimRegistry::standing_state`]).
    pub zk_state: Option<crate::prover::ZkState>,
    /// The class derived from the facts the chain observed for the domain.
    pub quantum_class: &'static str,
    /// Those facts, as one line.
    pub observed_schemes: String,
}

/// This type is exposed for the callers of `ChainHandle::new`.
/// What the volume worker is told in one round.
#[derive(Debug)]
pub struct VolumeRound {
    /// The next job and the next transaction.
    pub work: crate::bud::volume_desk::VolumeWork,
    /// The chain.
    pub chain_id: u64,
    /// The gateway account's nonce at the head.
    pub nonce: u64,
    /// The head's height.
    pub height: u64,
    /// The fee a transaction pays now.
    pub base_fee: u64,
}

/// What the gateway sends now: pushes, and stored segments to code first.
pub type Deliveries = (
    Vec<crate::bud::delivery::Push>,
    Vec<crate::bud::gateway_spool::SegmentJob>,
);

/// A look into the B.U.D. registry that answers its asker itself.
pub struct BudReader(Box<dyn FnOnce(&crate::bud::registry::BudRegistry) + Send>);

impl std::fmt::Debug for BudReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BudReader")
    }
}

/// A look at the chain that answers its asker itself.
pub struct ChainReader(Box<dyn FnOnce(&Blockchain) + Send>);

impl std::fmt::Debug for ChainReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChainReader")
    }
}

#[derive(Debug)]
pub enum ChainCommand {
    /// Read the chain on the actor's turn, as [`Self::BudRead`] does the
    /// registry.
    ChainRead(ChainReader),
    /// Read the B.U.D. registry on the actor's turn. Node-local workers ask
    /// with it; the closure sends its own answer.
    BudRead(BudReader),
    /// Lane messages from a peer; answers whether one of them was false.
    SubmitLanes(
        Vec<crate::bud::lane::Message>,
        crate::bud::lane::pool::Source,
        oneshot::Sender<bool>,
    ),
    /// Check the tickets that wait and hand out what may be relayed.
    CheckLanes(oneshot::Sender<crate::bud::lane::pool::Checked>),
    /// One of [`crate::bud::lane::rpc::LANE_METHODS`].
    LaneRpc(
        &'static str,
        serde_json::Value,
        oneshot::Sender<Result<serde_json::Value, String>>,
    ),
    /// Take a coded object of this node into the delivery queue.
    BudKeepObject {
        object: Box<crate::bud::gateway_spool::StoredObject>,
        account: [u8; 32],
        reply: oneshot::Sender<Result<(), String>>,
    },
    GetHeight(oneshot::Sender<u64>),
    GetFinalizedHeight(oneshot::Sender<u64>),
    GetBlock(u64, oneshot::Sender<Option<Block>>),
    /// The blocks a peer may be served from a height on, at most this many
    /// (`Blockchain::servable_blocks`).
    GetBlocksRange(u64, usize, oneshot::Sender<Vec<Block>>),
    /// The headers of such a run, as many as one sync answer holds. A peer asks
    /// for up to 2 000 with a hundred bytes: no block is copied for it.
    GetHeadersRange(u64, usize, oneshot::Sender<Vec<BlockHeader>>),
    GetBlockByHash(String, oneshot::Sender<Option<Block>>),
    GetBalance(Address, oneshot::Sender<u64>),
    GetNonce(Address, oneshot::Sender<u64>),
    /// Account inclusion/absence proof against the consensus accounts root,
    /// with the height the proof was drawn at.
    ///
    /// Distinct from [`Self::GetBalance`]: that answers what the node says a
    /// balance is, this answers what the node can *prove* about it.
    GetAccountProof(Address, oneshot::Sender<Option<AccountProofReply>>),
    AddTransaction(Transaction, oneshot::Sender<Result<(), String>>),
    /// Run the aggregation side of the node with this ML-DSA-87 seed; the
    /// answer is the tick interval in milliseconds when the chain has the
    /// layer on.
    EnableAggregator(
        Box<crate::aggregation::agg_key::AggregatorKey>,
        oneshot::Sender<Option<u64>>,
    ),
    /// An object from `agg/object` with the transaction it authorizes.
    AggObject(
        Vec<u8>,
        Transaction,
        oneshot::Sender<Result<bool, crate::aggregation::node::ObjectRefusal>>,
    ),
    /// A frame from `agg/frame`.
    AggFrame(Vec<u8>, oneshot::Sender<Result<bool, String>>),
    /// One tick of the aggregator; the answer is the frames to publish.
    AggTick(oneshot::Sender<Vec<Vec<u8>>>),
    AddTransactionBundle(
        Vec<Transaction>,
        oneshot::Sender<Result<(), crate::mempool::pool::BundleRefusal>>,
    ),
    ProduceBlock(Address, oneshot::Sender<Option<Block>>),
    ProduceFallbackBlock(oneshot::Sender<Option<Block>>),
    ValidateAndAddBlock(Box<Block>, oneshot::Sender<Result<(), String>>),
    GetTransactionByHash(String, oneshot::Sender<Option<Transaction>>),
    GetTxReceipt(String, oneshot::Sender<Option<serde_json::Value>>),
    GetFinalityStatus(u64, oneshot::Sender<serde_json::Value>),
    TxPrecheck(Transaction, oneshot::Sender<serde_json::Value>),
    GetChainId(oneshot::Sender<u64>),
    GetBaseFee(oneshot::Sender<u64>),
    /// The fee floor one transaction must clear.
    GetRequiredFee(Box<Transaction>, oneshot::Sender<u64>),
    GetValidatorSetHash(oneshot::Sender<String>),
    GetMempoolSize(oneshot::Sender<usize>),
    /// Whether the mempool still holds the transaction with this hash.
    MempoolContains(String, oneshot::Sender<bool>),
    HandleFinalityCert(FinalityCert, oneshot::Sender<Result<(), String>>),
    HandlePrevote(Prevote, oneshot::Sender<Result<(), String>>),
    HandlePrecommit(
        Precommit,
        oneshot::Sender<Result<Option<FinalityCert>, String>>,
    ),
    VoteIsFromRegisteredValidator {
        voter_id: Address,
        auth_msg: Vec<u8>,
        auth_sig: Vec<u8>,
        signing_msg: Vec<u8>,
        sig_bls: Vec<u8>,
        response: oneshot::Sender<bool>,
    },
    ImportLdfCertificate(Box<LdfCertificate>, oneshot::Sender<Result<(), String>>),
    /// One lane attestation from the wire; answers the certificate it
    /// completed, if any.
    HandleLdfAttestation(
        Box<LdfAttestation>,
        oneshot::Sender<Result<Option<LdfCertificate>, String>>,
    ),
    /// This node's lane B attestation of the checkpoint at the height.
    ProduceLaneBAttestation(u64, oneshot::Sender<Option<LdfAttestation>>),
    ProduceDeepLockBridge(oneshot::Sender<Option<LdfAttestation>>),
    /// Gather a domain commitment for built-in carriage; `true` when new.
    GatherCarriage(
        Box<crate::domain::VerifiedDomainCommitment>,
        oneshot::Sender<Result<bool, String>>,
    ),
    /// Take a lane B lock from gossip; `true` when it is new.
    HandleBlockLock(
        Box<crate::consensus::ldf::lock::BlockLock>,
        oneshot::Sender<Result<bool, String>>,
    ),
    /// This node's lane B lock over the tip, if it is a ranked leader.
    ProduceBlockLock(oneshot::Sender<Option<crate::consensus::ldf::lock::BlockLock>>),
    SubmitSlashingEvidence(
        Box<crate::consensus::pos::SlashingEvidence>,
        oneshot::Sender<Result<bool, String>>,
    ),
    GetRegistryMember(
        crate::core::address::Address,
        crate::registry::RoleId,
        oneshot::Sender<Option<crate::registry::Registration>>,
    ),
    GetRegistryActiveMembers(
        crate::registry::RoleId,
        oneshot::Sender<(usize, Vec<crate::registry::Registration>)>,
    ),
    GetDelegations(
        crate::core::address::Address,
        oneshot::Sender<Vec<crate::registry::permissionless::DelegationPosition>>,
    ),
    GetDelegationExits(
        crate::core::address::Address,
        oneshot::Sender<Vec<crate::registry::permissionless::DelegationUnbonding>>,
    ),
    /// One validator's profile.
    GetValidatorProfile(
        crate::core::address::Address,
        oneshot::Sender<Option<serde_json::Value>>,
    ),
    /// The number of validators and the profiles of the first so many.
    GetValidatorProfiles(usize, oneshot::Sender<(usize, Vec<serde_json::Value>)>),
    /// One work-lane member's profile.
    GetWorkMemberProfile(
        crate::core::address::Address,
        oneshot::Sender<Option<serde_json::Value>>,
    ),
    /// The slashing records the registry keeps, the oldest first.
    GetSlashingHistory(oneshot::Sender<Vec<crate::registry::permissionless::SlashingRecord>>),
    DrainSlashingEvidence(oneshot::Sender<Vec<crate::consensus::pos::SlashingEvidence>>),
    CleanupMempool(oneshot::Sender<usize>),
    TryReorg(Vec<Block>, oneshot::Sender<Result<bool, String>>),
    /// Join this actor's own chain with a peer-supplied suffix and evaluate a
    /// reorg (CWE-400). The prefix never leaves the actor: the caller sends
    /// only the fork blocks, whatever height the peer claims to fork at.
    TryReorgSuffix(Vec<Block>, oneshot::Sender<Result<bool, String>>),
    GetChainInfo(oneshot::Sender<String>),
    GetLocator(oneshot::Sender<Vec<String>>),
    FindCommonHeight(Vec<String>, oneshot::Sender<Option<u64>>),
    GetLdfCertificate(u64, oneshot::Sender<Option<LdfCertificate>>),
    GetFinalityCert(
        u64,
        oneshot::Sender<Option<crate::chain::finality::FinalityCert>>,
    ),
    GetPqStageObservation(
        crate::chain::state_recovery::stage::Stage,
        u64,
        oneshot::Sender<crate::chain::blockchain::PqStageObservation>,
    ),
    GetPqSealedHeights(u64, oneshot::Sender<(Option<u64>, Option<u64>)>),
    GetQuantumView(oneshot::Sender<serde_json::Value>),
    GetValidatorDirectory(
        crate::validators::DirectoryQuery,
        oneshot::Sender<Result<serde_json::Value, String>>,
    ),
    GetBud(
        crate::bud::registry::BudQuery,
        oneshot::Sender<serde_json::Value>,
    ),
    /// The registered record of one B.U.D. object, by commitment.
    GetBudObjectRecord(
        crate::bud::registry::ObjectKey,
        oneshot::Sender<Option<crate::bud::pipeline::ObjectRecord>>,
    ),
    GetBudNfts(
        Vec<crate::bud::registry::NftId>,
        oneshot::Sender<Vec<serde_json::Value>>,
    ),
    /// One `bud_storage*` request, answered by the actor's
    /// [`crate::bud::rpc::BudRpcService`].
    BudRpc {
        method: String,
        params: serde_json::Value,
        reply: oneshot::Sender<Result<serde_json::Value, String>>,
    },
    /// The gateway delivery queue's pushes due now.
    /// Stored segments only when the flag says a coder is free for them.
    BudTakeDeliveries(bool, oneshot::Sender<Deliveries>),
    /// A stored object the gateway cannot code any more.
    BudFailDelivery {
        upload: crate::bud::delivery::UploadKey,
        reason: String,
    },
    /// One round of the gateway's spool worker.
    BudSpoolWork {
        done: Option<Box<crate::bud::gateway_spool::SpoolDone>>,
        free: bool,
        reply: oneshot::Sender<Option<crate::bud::gateway_spool::SpoolJob>>,
    },
    /// The gateway settings of this node.
    BudSetGateway(crate::bud::gateway_spool::GatewaySettings),
    /// The outcome of one gateway push.
    BudReportDelivery {
        push: Box<crate::bud::delivery::Push>,
        outcome: Result<usize, String>,
    },
    BudStoreVerifiedSymbols {
        holder: [u8; 32],
        object: [u8; 32],
        segment: u64,
        items: Vec<crate::bud::symbol_protocol::VerifiedSymbolItem>,
        persist: bool,
        reply: oneshot::Sender<Result<usize, String>>,
    },
    BudGetSymbols {
        holder: [u8; 32],
        object: [u8; 32],
        segment: u64,
        first_esi: u32,
        count: u32,
        reply: oneshot::Sender<Result<BudSymbolPage, String>>,
    },
    /// The custody duties of one account at the head.
    BudVolumeWork {
        gateway: Address,
        done: Option<Box<crate::bud::volume_desk::VolumeDone>>,
        free: bool,
        reply: oneshot::Sender<VolumeRound>,
    },
    BudDutyView {
        node: Address,
        reply: oneshot::Sender<crate::chain::blockchain::DutyView>,
    },
    ValidatorPeerId([u8; 32], oneshot::Sender<Option<[u8; 32]>>),
    RelayOffers(oneshot::Sender<Vec<([u8; 32], Vec<String>)>>),
    GetValidatorAddress(oneshot::Sender<Option<Address>>),
    GetVoteKeyAddress(oneshot::Sender<Option<Address>>),
    GetAggregatorState(oneshot::Sender<crate::chain::finality::AggregatorState>),
    GetStateRoot(u64, oneshot::Sender<Option<String>>),
    #[cfg(test)]
    AddBalance(Address, u64, oneshot::Sender<Result<(), String>>),
    #[cfg(test)]
    FundDevelopmentAccount(Address, oneshot::Sender<Result<(), String>>),
    GetStateSnapshotData(
        u64,
        oneshot::Sender<Result<Option<crate::chain::snapshot::StateSnapshotV2>, String>>,
    ),
    GetSettlementInfo(oneshot::Sender<serde_json::Value>),
    /// One fact of the Fact Ledger.
    GetFact(
        crate::settlement::registries::FactId,
        oneshot::Sender<serde_json::Value>,
    ),
    /// The mirrors of one B.U.D. object and its deletion notices.
    GetContentMirrors([u8; 32], oneshot::Sender<serde_json::Value>),
    /// One atomic bundle.
    GetBundle([u8; 32], oneshot::Sender<serde_json::Value>),
    /// The accounts a hub address answers for, itself and every bound one,
    /// and the number its next binding statement carries.
    GetBoundAccounts(
        crate::core::address::Address,
        oneshot::Sender<serde_json::Value>,
    ),
    /// One open swap.
    GetSwap(
        crate::settlement::swap::SwapId,
        oneshot::Sender<serde_json::Value>,
    ),
    /// The messages in flight to an external domain.
    GetOutboundMessages(
        crate::domain::types::DomainId,
        oneshot::Sender<serde_json::Value>,
    ),
    /// The LDF checkpoint proof for a client without a node.
    GetLdfCheckpointProof(
        Option<u64>,
        oneshot::Sender<Result<budlum_types::ldf::LdfCheckpointProof, String>>,
    ),
    /// The next certified checkpoint that hands a client the next lane sets.
    GetLdfRotationProof(
        u64,
        oneshot::Sender<Result<Option<budlum_types::ldf::LdfCheckpointProof>, String>>,
    ),
    /// One module root proven against a checkpoint's state root.
    GetModuleProof {
        tag: String,
        height: Option<u64>,
        response: oneshot::Sender<Result<budlum_types::module_proof::ModuleProof, String>>,
    },
    /// The LDF trust a client without a node starts from.
    GetLdfTrust(oneshot::Sender<budlum_types::ldf::LdfTrust>),
    /// Whether both lanes sign with one hash family at the tip.
    GetLaneFamilyShared(oneshot::Sender<bool>),
    /// The lane status: grade, lane states, one-lane mode, heir cursor.
    GetLaneStatus(oneshot::Sender<crate::settlement::hub_gate::LaneStatusView>),
    /// The anchor of the live lane, ready for the heir's ledger.
    GetHeirAnchor(oneshot::Sender<Option<crate::consensus::ldf::succession::HeirAnchor>>),
    /// The account policy of one address, if it has opened one.
    GetAuthPolicy(
        Address,
        oneshot::Sender<Option<crate::account_abstraction::auth_policy::AccountPolicy>>,
    ),
    /// The export proof of one checkpoint for a target chain profile.
    GetLdfExportProof(
        u64,
        crate::light_client::export_profile::ExportProfile,
        oneshot::Sender<Result<crate::light_client::export_profile::LdfExportProof, String>>,
    ),
    /// The hub messages waiting for an in-tree domain.
    GetPendingDeliveries(
        crate::domain::types::DomainId,
        oneshot::Sender<serde_json::Value>,
    ),
    /// The bridge events the hub recorded for one block of a domain.
    GetDomainEvents(
        crate::domain::types::DomainId,
        u64,
        oneshot::Sender<crate::cross_domain::hub_events::EventList>,
    ),
    GetGlobalHeader(
        u64,
        oneshot::Sender<Option<crate::consensus::global_block::GlobalBlockHeader>>,
    ),
    /// Derive the three-bucket Universal Finality Certificate at `checkpoint_height`
    /// (`None` selects the current chain tip; future heights return `None`).
    GetFinalityCertificate(
        Option<u64>,
        oneshot::Sender<Option<crate::consensus::universal_finality::GlobalFinalityCertificate>>,
    ),
    /// Snapshot the state-rooted `ConsensusSentry` health and circuit breaker state.
    GetConsensusSentry(oneshot::Sender<crate::cross_domain::external::sentry::ConsensusSentry>),
    GetUniversalDomains(oneshot::Sender<crate::unification::UniversalDomainCatalog>),
    /// The first [`LIST_ROWS`] commitments.
    GetDomainCommitments(oneshot::Sender<Vec<crate::domain::DomainCommitment>>),
    GetConsensusDomains(oneshot::Sender<Vec<crate::domain::ConsensusDomain>>),
    /// One domain's record and how often it changed its signer set.
    GetConsensusDomain(crate::domain::DomainId, oneshot::Sender<Option<DomainView>>),
    GetAppBindingApplication(
        [u8; 32],
        oneshot::Sender<Option<crate::settlement::app_binding::AppBindingApp>>,
    ),
    GetRestakedValidators(
        oneshot::Sender<(
            Vec<crate::settlement::shared_security::RestakedValidator>,
            std::collections::BTreeMap<crate::core::address::Address, u64>,
        )>,
    ),
    GetAppBindingPaymentProof(
        [u8; 32],
        oneshot::Sender<Option<crate::settlement::app_binding::AppBindingPaymentProof>>,
    ),
    GetCrossDomainMessage(
        [u8; 32],
        oneshot::Sender<Option<crate::cross_domain::CrossDomainMessage>>,
    ),
    GetBridgeTransfer(
        [u8; 32],
        oneshot::Sender<Option<crate::cross_domain::BridgeTransfer>>,
    ),
    GetRelayerStatus(Option<[u8; 32]>, oneshot::Sender<serde_json::Value>),
    GetRelayerIntent([u8; 32], oneshot::Sender<serde_json::Value>),
    GetSovereignTemplate(
        crate::domain::types::DomainId,
        oneshot::Sender<Option<crate::domain::sovereign::SovereignTemplateView>>,
    ),
    ValidateSovereignAuditExport(
        Box<crate::domain::sovereign::AuditExportBundle>,
        oneshot::Sender<Result<(), String>>,
    ),
    GetSovereignAuditRoots(
        crate::domain::types::DomainId,
        (u64, u64),
        oneshot::Sender<Result<crate::domain::sovereign::AuditRoots, String>>,
    ),
    // The raw, unverified-commitment path is test-only to
    // the last hop. Production RPC answers `bud_submitDomainCommitment` with a
    // refusal, and there is no longer any command route from the actor into
    // `Blockchain::accept_domain_commitment` in a release build - a path that
    // merely "returns Err in prod today" still compiles the unsafe body in
    // every future build. Test suites keep their harness entry below.
    #[cfg(test)]
    SubmitDomainCommitment(
        crate::domain::DomainCommitment,
        oneshot::Sender<Result<(), String>>,
    ),
    GetExternalDomainProfile(
        crate::cross_domain::external::DomainKey,
        oneshot::Sender<
            Option<(
                crate::cross_domain::external::DomainProfile,
                crate::cross_domain::external::IntakeEntry,
                crate::cross_domain::external::AdapterDescriptor,
            )>,
        >,
    ),
    GetExternalDomainProfiles(
        oneshot::Sender<Vec<(crate::cross_domain::external::DomainProfile, String)>>,
    ),
    GetExternalIntakeDigest(oneshot::Sender<Result<[u8; 32], String>>),
    GetDomainCommitment(
        u32,
        u64,
        oneshot::Sender<Option<crate::chain::blockchain::DomainCommitmentView>>,
    ),
    GetBridgeGuard(
        u32,
        oneshot::Sender<
            Option<(
                crate::cross_domain::economic_guard::DomainEconomicRecord,
                u128,
                Option<u64>,
            )>,
        >,
    ),
    GetExternalQuorumRound(
        crate::cross_domain::external::DomainKey,
        u64,
        oneshot::Sender<Option<crate::cross_domain::external::QuorumRound>>,
    ),
    GetExternalQuorumRounds(
        crate::cross_domain::external::DomainKey,
        oneshot::Sender<(
            Option<crate::cross_domain::external::QuorumPolicy>,
            Vec<crate::cross_domain::external::QuorumRound>,
        )>,
    ),
    GetExternalDomainRegistration(
        crate::cross_domain::external::DomainKey,
        oneshot::Sender<Option<(crate::cross_domain::external::DomainRegistration, u64)>>,
    ),
    GetAiModel(
        crate::ai::types::AiModelId,
        oneshot::Sender<Option<crate::ai::types::AiModelSpec>>,
    ),
    GetAiOutcome(
        crate::ai::types::AiRequestId,
        oneshot::Sender<Option<crate::ai::types::AiInferenceOutcome>>,
    ),
    /// Requests with no outcome whose deadline has not passed (test
    /// verifier harness).
    GetAiOpenRequests(oneshot::Sender<Vec<crate::ai::types::AiInferenceRequest>>),
    GetAiFeeReclaimStatus(
        crate::ai::types::AiRequestId,
        oneshot::Sender<Result<(crate::core::address::Address, u64), String>>,
    ),
    GetAiEquivocationStatus(
        crate::ai::types::AiRequestId,
        crate::core::address::Address,
        oneshot::Sender<bool>,
    ),
    GetAiCancelStatus(crate::ai::types::AiRequestId, oneshot::Sender<bool>),
    /// Get comprehensive dispute status for a (request, verifier) pair.
    GetAiDisputeStatus(
        crate::ai::types::AiRequestId,
        crate::core::address::Address,
        oneshot::Sender<crate::ai::types::AiDisputeStatusInfo>,
    ),
    /// Get verifier stake info.
    GetAiVerifierStake(
        crate::core::address::Address,
        oneshot::Sender<crate::ai::types::AiVerifierStakeInfo>,
    ),
    /// Get callback events for a callback address.
    GetAiCallbackQueue(
        crate::core::address::Address,
        oneshot::Sender<Vec<crate::ai::types::AiCallbackEvent>>,
    ),
    /// Get execution proof for a (request, verifier) pair.
    GetAiExecutionProof {
        request_id: crate::ai::types::AiRequestId,
        verifier: crate::core::address::Address,
        response: oneshot::Sender<Option<crate::ai::types::AiExecutionProof>>,
    },
    /// Get `QoS` metrics for a verifier.
    GetAiVerifierQos {
        verifier: crate::core::address::Address,
        response: oneshot::Sender<Option<crate::ai::types::AiVerifierQos>>,
    },
    /// Get all verifiers ordered by reliability score (descending).
    /// The number of verifiers with a record, and the first [`LIST_ROWS`].
    GetAiVerifiersByReliability(oneshot::Sender<(usize, Vec<crate::ai::types::AiVerifierQos>)>),
    /// Get agent payment by ID.
    GetAiAgentPayment {
        payment_id: [u8; 32],
        response: oneshot::Sender<Option<crate::ai::types::AiAgentPayment>>,
    },
    /// Get payments from/to an agent.
    GetAiAgentPayments {
        agent: crate::core::address::Address,
        direction: AiPaymentDirection,
        /// How many of them to copy; all of them are counted.
        take: usize,
        response: oneshot::Sender<(usize, Vec<crate::ai::types::AiAgentPayment>)>,
    },
    /// Get verifier whitelist.
    GetAiVerifierWhitelist(oneshot::Sender<Vec<crate::core::address::Address>>),
    GetAiAgentReputation {
        agent: crate::core::address::Address,
        response: oneshot::Sender<Option<crate::ai::types::AiAgentReputation>>,
    },
    // Fixed-point permyriad score, not an `f64` - the
    // actor boundary does not carry floats (Z8).
    /// The number of agents with a record, and the first [`LIST_ROWS`] by it.
    GetAiAgentRanking(oneshot::Sender<(usize, Vec<(crate::core::address::Address, u64)>)>),
    GetPruneStatus(oneshot::Sender<serde_json::Value>),
    RequestPrune(Option<u64>, oneshot::Sender<Result<u64, String>>),
    #[cfg(test)]
    BuildGlobalHeader(
        oneshot::Sender<Result<crate::consensus::global_block::GlobalBlockHeader, String>>,
    ),
    GetDomainHeight(
        crate::domain::DomainId,
        oneshot::Sender<Result<u64, String>>,
    ),
    #[cfg(test)]
    SealGlobalHeader(
        oneshot::Sender<Result<crate::consensus::global_block::GlobalBlockHeader, String>>,
    ),
    /// a committed checkpoint header with the material a light client
    /// checks it against: the checkpoint block and the state root opening.
    GetGlobalHeaderProof(
        u64,
        oneshot::Sender<Option<crate::chain::blockchain::GlobalHeaderProof>>,
    ),
    FlushStorage(oneshot::Sender<Result<usize, String>>),
    SignPrevote {
        epoch: u64,
        checkpoint_height: u64,
        checkpoint_hash: String,
        voter_id: Address,
        /// The precommit this node last cast (`Blockchain::check_vote_lock`).
        precommitted: Option<(u64, String)>,
        response: oneshot::Sender<Result<Prevote, String>>,
    },
    SignPrecommit {
        epoch: u64,
        checkpoint_height: u64,
        checkpoint_hash: String,
        voter_id: Address,
        response: oneshot::Sender<Result<Precommit, String>>,
    },
    BnsResolve {
        name: String,
        response: oneshot::Sender<Option<Address>>,
    },
    BnsResolveFull {
        name: String,
        response: oneshot::Sender<Option<crate::bns::types::BnsResolved>>,
    },
    BnsResolveContent {
        name: String,
        response: oneshot::Sender<Option<BnsContentView>>,
    },
    BnsResolveSubdomain {
        parent: String,
        label: String,
        response: oneshot::Sender<Option<Address>>,
    },
    BnsResolveSubdomainContent {
        parent: String,
        label: String,
        response: oneshot::Sender<Option<crate::bud::content_ref::ContentRef>>,
    },
    BnsReverseResolve {
        address: Address,
        response: oneshot::Sender<Option<String>>,
    },
    BnsGetRecords {
        name: String,
        response: oneshot::Sender<Option<std::collections::BTreeMap<String, String>>>,
    },
    BnsListSubdomains {
        parent_name: String,
        response: oneshot::Sender<
            Option<std::collections::BTreeMap<String, crate::bns::types::SubdomainRecord>>,
        >,
    },
    BnsListNamesByOwner {
        owner: Address,
        response: oneshot::Sender<Vec<crate::bns::types::BnsResolved>>,
    },
    BnsProveName {
        name: String,
        response: oneshot::Sender<crate::bns::types::BnsStateProof>,
    },
    /// A name proof at a checkpoint this node still holds, or at the tip.
    BnsProveNameAt {
        name: String,
        height: Option<u64>,
        response: oneshot::Sender<Result<BnsAnchoredProof, String>>,
    },
    /// The scheme statuses of the chain's current state.
    SchemeRegistry {
        response: oneshot::Sender<crate::crypto::scheme::SchemeStatusRegistry>,
    },
    IdentityResolve {
        subject: Address,
        response: oneshot::Sender<Option<(crate::registry::IdentityRecord, u64)>>,
    },
    IdentityCredential {
        credential_id: [u8; 32],
        response:
            oneshot::Sender<Option<(crate::registry::CredentialCommitment, Result<(), String>)>>,
    },
    IdentityVerifyPresentation {
        receipt: crate::registry::PresentationReceipt,
        requester: Address,
        document: String,
        response: oneshot::Sender<Result<(), String>>,
    },
    ObjectLayerCharter {
        domain_id: u32,
        response: oneshot::Sender<Option<crate::object_layer::DomainCharter>>,
    },
    GovernanceProposals {
        before_id: Option<u64>,
        limit: usize,
        response: oneshot::Sender<Vec<crate::core::governance::Proposal>>,
    },
    GovernanceProposal {
        id: u64,
        response: oneshot::Sender<Option<crate::core::governance::Proposal>>,
    },
    PoaOnboardingRecord {
        domain_id: u32,
        response: oneshot::Sender<crate::registry::poa_onboarding::PoaDomainRecord>,
    },
    ObjectLayerAssetClass {
        class_id: crate::object_layer::AssetClassId,
        response: oneshot::Sender<Option<(crate::object_layer::registry::AssetClass, u128)>>,
    },
    ObjectLayerAsset {
        asset_id: crate::object_layer::AssetId,
        response: oneshot::Sender<Option<crate::object_layer::registry::UniqueAsset>>,
    },
    BnsCalculateCost {
        name: String,
        duration: u64,
        response: oneshot::Sender<u64>,
    },
    BnsGetOffer {
        offer_id: u64,
        response: oneshot::Sender<(Option<crate::bns::NameOffer>, u64)>,
    },
    BnsListOffers {
        kind: Option<crate::bns::OfferKind>,
        page: Page,
        response: oneshot::Sender<Vec<crate::bns::NameOffer>>,
    },
    NftGet {
        id: u64,
        response: oneshot::Sender<Option<crate::socialfi::types::Nft>>,
    },
    NftGetByOwner {
        owner: Address,
        page: Page,
        response: oneshot::Sender<Vec<crate::socialfi::types::Nft>>,
    },
    NftGetFeed {
        limit: usize,
        response: oneshot::Sender<Vec<crate::socialfi::types::Nft>>,
    },
    /// `take` open offers after the first `skip`.
    MarketGetOffers {
        skip: usize,
        take: usize,
        response: oneshot::Sender<Vec<crate::data_market::DataOffer>>,
    },
    PollenGetDataAssets {
        rows: crate::data_market::MarketRows,
        response: oneshot::Sender<Vec<crate::data_market::DataAsset>>,
    },
    /// Which Pollen asset sells the bytes behind a manifest, if any.
    ///
    /// The RPC layer needs this before it hands out a shard list: shard ids
    /// are what a reader fetches bytes with, so publishing them for content
    /// someone is selling is publishing the content itself to anyone who
    /// skips the payment path.
    PollenAssetForContent {
        manifest_id: crate::bud::ContentId,
        response: oneshot::Sender<Option<crate::data_market::AssetId>>,
    },
    PollenGetAccessGrants {
        rows: crate::data_market::MarketRows,
        response: oneshot::Sender<Vec<crate::data_market::AccessGrant>>,
    },
    PollenGetSaleAuthorizations {
        rows: crate::data_market::MarketRows,
        response: oneshot::Sender<Vec<crate::data_market::SaleAuthorization>>,
    },
    PollenGetPurchaseReceipts {
        rows: crate::data_market::MarketRows,
        response: oneshot::Sender<Vec<crate::data_market::PollenPurchaseReceipt>>,
    },
    PollenGetEncryptionPolicies {
        response: oneshot::Sender<Vec<crate::data_market::EncryptionPolicy>>,
    },
    HubGetApps {
        page: Page,
        response: oneshot::Sender<Vec<crate::budlumxyz::types::AppRecord>>,
    },
    /// The `AppBinding` applications, listed beside the native apps.
    HubGetAppBindingApps {
        page: Page,
        response: oneshot::Sender<Vec<crate::settlement::app_binding::AppBindingApp>>,
    },
}

#[derive(Clone)]
pub struct ChainHandle {
    tx: mpsc::Sender<ChainCommand>,
}

impl ChainHandle {
    #[must_use]
    pub const fn new(tx: mpsc::Sender<ChainCommand>) -> Self {
        Self { tx }
    }

    /// The actor's command sender, for tests that stand between a node and
    /// its actor.
    #[cfg(test)]
    pub(crate) fn command_sender(&self) -> mpsc::Sender<ChainCommand> {
        self.tx.clone()
    }

    pub async fn get_height(&self) -> u64 {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetHeight(tx)).await;
        rx.await.unwrap_or(0)
    }

    /// Height of the last block covered by a finality certificate.
    ///
    /// Unlike [`Self::get_height`] this never moves backwards on a reorg, so
    /// it is the only safe cursor for anything with an external side effect.
    pub async fn get_finalized_height(&self) -> u64 {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetFinalizedHeight(tx)).await;
        rx.await.unwrap_or(0)
    }

    pub async fn get_block(&self, height: u64) -> Option<Block> {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetBlock(height, tx)).await;
        rx.await.unwrap_or(None)
    }

    /// Up to `count` headers from height `from`, as many as one sync answer
    /// holds.
    pub async fn get_headers_range(&self, from: u64, count: usize) -> Vec<BlockHeader> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetHeadersRange(from, count, tx))
            .await;
        rx.await.unwrap_or_default()
    }

    /// `count` blocks from height `from`, or as many as there are.
    pub async fn get_blocks_range(&self, from: u64, count: usize) -> Vec<Block> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetBlocksRange(from, count, tx))
            .await;
        rx.await.unwrap_or_default()
    }

    pub async fn get_block_by_hash(&self, hash: String) -> Option<Block> {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetBlockByHash(hash, tx)).await;
        rx.await.unwrap_or(None)
    }

    pub async fn get_balance(&self, addr: &Address) -> u64 {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetBalance(*addr, tx)).await;
        rx.await.unwrap_or(0)
    }

    pub async fn get_nonce(&self, addr: &Address) -> u64 {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetNonce(*addr, tx)).await;
        rx.await.unwrap_or(0)
    }

    /// Ask the chain for a proof about one account.
    ///
    /// `None` means the node could not answer, which is not the same as the
    /// account being absent: absence is itself a proof and comes back as
    /// `Some` with `present: false`.
    pub async fn get_account_proof(&self, addr: &Address) -> Option<AccountProofReply> {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetAccountProof(*addr, tx)).await;
        rx.await.unwrap_or(None)
    }

    /// Run the aggregation side of the node, attesting with `key`. Returns
    /// the tick interval in milliseconds when the chain has the layer on,
    /// `None` otherwise.
    pub async fn enable_aggregator(
        &self,
        key: crate::aggregation::agg_key::AggregatorKey,
    ) -> Option<u64> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::EnableAggregator(Box::new(key), tx))
            .await;
        rx.await.unwrap_or(None)
    }

    /// Hand an object from `agg/object` to the aggregation side, with the
    /// transaction it authorizes. Returns whether the pair is new.
    ///
    /// # Errors
    ///
    /// The refusal, which also says whether the sender is to blame.
    pub async fn submit_agg_object(
        &self,
        envelope: Vec<u8>,
        transaction: Transaction,
    ) -> Result<bool, crate::aggregation::node::ObjectRefusal> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::AggObject(envelope, transaction, tx))
            .await;
        rx.await
            .unwrap_or(Err(crate::aggregation::node::ObjectRefusal::NoAggregator))
    }

    /// Hand a frame from `agg/frame` to the aggregation side. Returns
    /// whether the frame is new.
    ///
    /// # Errors
    ///
    /// Why the frame was dropped.
    pub async fn submit_agg_frame(&self, frame: Vec<u8>) -> Result<bool, String> {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::AggFrame(frame, tx)).await;
        rx.await
            .unwrap_or_else(|_| Err("chain actor is not running".into()))
    }

    /// One tick of the aggregator: the encoded frames to publish on
    /// `agg/frame`.
    pub async fn aggregation_tick(&self) -> Vec<Vec<u8>> {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::AggTick(tx)).await;
        rx.await.unwrap_or_default()
    }

    pub async fn add_transaction(&self, tx: Transaction) -> Result<(), String> {
        let (res_tx, res_rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::AddTransaction(tx, res_tx)).await;
        res_rx
            .await
            .unwrap_or_else(|_| Err("Actor dropped".to_string()))
    }

    /// Admit a bundle's members all or none, in one actor turn.
    ///
    /// One turn, not one turn per member: a bundle that is admitted across
    /// several turns can be interleaved with a block production that takes
    /// half of it, and the all-or-none promise would then be made by the RPC
    /// layer rather than by the pool.
    /// Admit a bundle all or none. The refusal names the member the pool
    /// objected to, so the caller can fix the body it sent instead of
    /// retrying the same one forever.
    pub async fn add_transaction_bundle(
        &self,
        txs: Vec<Transaction>,
    ) -> Result<(), crate::mempool::pool::BundleRefusal> {
        use crate::mempool::pool::{BundleRefusal, MempoolError};
        let (res_tx, res_rx) = oneshot::channel();
        if self
            .tx
            .send(ChainCommand::AddTransactionBundle(txs, res_tx))
            .await
            .is_err()
        {
            return Err(BundleRefusal {
                index: 0,
                cause: MempoolError::InvalidTransaction("the chain actor is gone".to_string()),
            });
        }
        res_rx.await.unwrap_or_else(|_| {
            Err(BundleRefusal {
                index: 0,
                cause: MempoolError::InvalidTransaction("actor dropped the admission".to_string()),
            })
        })
    }

    pub async fn produce_block(&self, producer: Address) -> Option<Block> {
        let (tx, rx) = oneshot::channel();
        if let Err(e) = self.tx.send(ChainCommand::ProduceBlock(producer, tx)).await {
            tracing::error!(error = %e, "Failed to send ProduceBlock command to chain actor");
            return None;
        }
        rx.await.unwrap_or(None)
    }

    /// The fallback block of this node's lane B key, when its turn has come.
    pub async fn produce_fallback_block(&self) -> Option<Block> {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::ProduceFallbackBlock(tx)).await;
        rx.await.unwrap_or(None)
    }

    pub async fn validate_and_add_block(&self, block: Block) -> Result<(), String> {
        let (res_tx, res_rx) = oneshot::channel();
        if let Err(e) = self
            .tx
            .send(ChainCommand::ValidateAndAddBlock(Box::new(block), res_tx))
            .await
        {
            return Err(format!("Actor dropped: {e}"));
        }
        res_rx
            .await
            .unwrap_or_else(|_| Err("Actor dropped".to_string()))
    }

    pub async fn get_transaction_by_hash(&self, hash: String) -> Option<Transaction> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetTransactionByHash(hash, tx))
            .await;
        rx.await.unwrap_or(None)
    }

    pub async fn get_tx_receipt(&self, hash: String) -> Option<serde_json::Value> {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetTxReceipt(hash, tx)).await;
        rx.await.unwrap_or(None)
    }

    /// Where block `height` stands: `finality`, `provisional`, `grade`,
    /// and the covering checkpoint's `certificateDigest` once final.
    pub async fn get_finality_status(&self, height: u64) -> serde_json::Value {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetFinalityStatus(height, tx))
            .await;
        rx.await.unwrap_or(serde_json::Value::Null)
    }

    pub async fn tx_precheck(&self, tx_obj: Transaction) -> serde_json::Value {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::TxPrecheck(tx_obj, tx)).await;
        rx.await.unwrap_or_else(|_| {
            serde_json::json!({
                "accepted": false,
                "reasons": ["actor_dropped"]
            })
        })
    }

    pub async fn get_chain_id(&self) -> u64 {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetChainId(tx)).await;
        rx.await.unwrap_or(0)
    }

    /// The address of the key this node votes with, whether or not it is in
    /// the active set now: what the key has signed binds it either way.
    pub async fn get_vote_key_address(&self) -> Option<Address> {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetVoteKeyAddress(tx)).await;
        rx.await.unwrap_or(None)
    }

    pub async fn get_validator_address(&self) -> Option<Address> {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetValidatorAddress(tx)).await;
        rx.await.unwrap_or(None)
    }

    pub async fn get_aggregator_state(&self) -> crate::chain::finality::AggregatorState {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetAggregatorState(tx)).await;
        rx.await
            .unwrap_or_else(|_| crate::chain::finality::AggregatorState::inactive())
    }

    pub async fn get_base_fee(&self) -> u64 {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetBaseFee(tx)).await;
        rx.await.unwrap_or(1)
    }

    /// The fee floor `candidate` must clear under the current state. `None`
    /// when the chain actor did not answer.
    pub async fn get_required_fee(&self, candidate: Transaction) -> Option<u64> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetRequiredFee(Box::new(candidate), tx))
            .await;
        rx.await.ok()
    }

    pub async fn get_validator_set_hash(&self) -> String {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetValidatorSetHash(tx)).await;
        rx.await.unwrap_or_default()
    }

    pub async fn get_mempool_size(&self) -> usize {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetMempoolSize(tx)).await;
        rx.await.unwrap_or(0)
    }

    /// Whether the mempool still holds `hash`.
    ///
    /// `add_transaction` confirms admission, not execution: the pool can
    /// expire or evict the transaction afterwards. A submitter that must see
    /// its transaction through to a block asks this to tell "still queued"
    /// from "lost". An unreachable actor reads as `false`, the direction in
    /// which the caller resubmits rather than waits forever.
    pub async fn mempool_contains(&self, hash: String) -> bool {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::MempoolContains(hash, tx)).await;
        rx.await.unwrap_or(false)
    }

    pub async fn handle_finality_cert(&self, cert: FinalityCert) -> Result<(), String> {
        let (res_tx, res_rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::HandleFinalityCert(cert, res_tx))
            .await;
        res_rx
            .await
            .unwrap_or_else(|_| Err("Actor dropped".to_string()))
    }

    pub async fn handle_prevote(&self, vote: Prevote) -> Result<(), String> {
        let (res_tx, res_rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::HandlePrevote(vote, res_tx))
            .await;
        res_rx
            .await
            .unwrap_or_else(|_| Err("Actor dropped".to_string()))
    }

    pub async fn handle_precommit(&self, vote: Precommit) -> Result<Option<FinalityCert>, String> {
        let (res_tx, res_rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::HandlePrecommit(vote, res_tx))
            .await;
        res_rx
            .await
            .unwrap_or_else(|_| Err("Actor dropped".to_string()))
    }

    pub(crate) async fn vote_is_from_registered_validator(
        &self,
        voter_id: Address,
        auth_msg: Vec<u8>,
        auth_sig: Vec<u8>,
        signing_msg: Vec<u8>,
        sig_bls: Vec<u8>,
    ) -> bool {
        let (response, res_rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::VoteIsFromRegisteredValidator {
                voter_id,
                auth_msg,
                auth_sig,
                signing_msg,
                sig_bls,
                response,
            })
            .await;
        res_rx.await.unwrap_or(false)
    }

    pub async fn sign_prevote(
        &self,
        epoch: u64,
        checkpoint_height: u64,
        checkpoint_hash: String,
        voter_id: Address,
        precommitted: Option<(u64, String)>,
    ) -> Result<Prevote, String> {
        let (res_tx, res_rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::SignPrevote {
                epoch,
                checkpoint_height,
                checkpoint_hash,
                voter_id,
                precommitted,
                response: res_tx,
            })
            .await;
        res_rx
            .await
            .unwrap_or_else(|_| Err("Actor dropped".to_string()))
    }

    pub async fn sign_precommit(
        &self,
        epoch: u64,
        checkpoint_height: u64,
        checkpoint_hash: String,
        voter_id: Address,
    ) -> Result<Precommit, String> {
        let (res_tx, res_rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::SignPrecommit {
                epoch,
                checkpoint_height,
                checkpoint_hash,
                voter_id,
                response: res_tx,
            })
            .await;
        res_rx
            .await
            .unwrap_or_else(|_| Err("Actor dropped".to_string()))
    }

    pub async fn cleanup_mempool(&self) -> usize {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::CleanupMempool(tx)).await;
        rx.await.unwrap_or(0)
    }

    pub async fn import_ldf_certificate(&self, cert: LdfCertificate) -> Result<(), String> {
        let (res_tx, res_rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::ImportLdfCertificate(Box::new(cert), res_tx))
            .await;
        res_rx
            .await
            .unwrap_or_else(|_| Err("Actor dropped".to_string()))
    }

    /// Feed one lane attestation from the wire; the certificate it completed,
    /// if any.
    pub async fn handle_ldf_attestation(
        &self,
        att: LdfAttestation,
    ) -> Result<Option<LdfCertificate>, String> {
        let (res_tx, res_rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::HandleLdfAttestation(Box::new(att), res_tx))
            .await;
        res_rx
            .await
            .unwrap_or_else(|_| Err("Actor dropped".to_string()))
    }

    /// This node's lane B attestation of the checkpoint at `height`, when it
    /// sits on the work-lane committee.
    pub async fn produce_lane_b_attestation(&self, height: u64) -> Option<LdfAttestation> {
        let (res_tx, res_rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::ProduceLaneBAttestation(height, res_tx))
            .await;
        res_rx.await.unwrap_or(None)
    }

    /// This node's bridge signature for the pending deep lock, when its work
    /// lane key sat on the previous deep lock's committee.
    pub async fn produce_deep_lock_bridge(&self) -> Option<LdfAttestation> {
        let (res_tx, res_rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::ProduceDeepLockBridge(res_tx))
            .await;
        res_rx.await.unwrap_or(None)
    }

    /// Gather a domain commitment from the wire for this node's next block.
    pub async fn gather_carriage(
        &self,
        payload: crate::domain::VerifiedDomainCommitment,
    ) -> Result<bool, String> {
        let (res_tx, res_rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GatherCarriage(Box::new(payload), res_tx))
            .await;
        res_rx
            .await
            .unwrap_or_else(|_| Err("the chain actor stopped".into()))
    }

    /// Take a lane B lock from gossip into the pool.
    pub async fn handle_block_lock(
        &self,
        lock: crate::consensus::ldf::lock::BlockLock,
    ) -> Result<bool, String> {
        let (res_tx, res_rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::HandleBlockLock(Box::new(lock), res_tx))
            .await;
        res_rx
            .await
            .unwrap_or_else(|_| Err("Actor dropped".to_string()))
    }

    /// This node's lane B lock over the tip, when it is a ranked leader.
    pub async fn produce_block_lock(&self) -> Option<crate::consensus::ldf::lock::BlockLock> {
        let (res_tx, res_rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::ProduceBlockLock(res_tx)).await;
        res_rx.await.unwrap_or(None)
    }

    pub async fn submit_slashing_evidence(
        &self,
        evidence: crate::consensus::pos::SlashingEvidence,
    ) -> Result<bool, String> {
        let (res_tx, res_rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::SubmitSlashingEvidence(
                Box::new(evidence),
                res_tx,
            ))
            .await;
        res_rx
            .await
            .unwrap_or_else(|_| Err("Actor dropped".to_string()))
    }

    pub async fn drain_slashing_evidence(&self) -> Vec<crate::consensus::pos::SlashingEvidence> {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::DrainSlashingEvidence(tx)).await;
        rx.await.unwrap_or_default()
    }

    pub async fn get_registry_member(
        &self,
        account: crate::core::address::Address,
        role: crate::registry::RoleId,
    ) -> Option<crate::registry::Registration> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetRegistryMember(account, role, tx))
            .await;
        rx.await.unwrap_or(None)
    }

    /// The number of active members of `role`, and the first [`LIST_ROWS`].
    pub async fn get_registry_active_members(
        &self,
        role: crate::registry::RoleId,
    ) -> (usize, Vec<crate::registry::Registration>) {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetRegistryActiveMembers(role, tx))
            .await;
        rx.await.unwrap_or_default()
    }

    pub async fn get_delegations(
        &self,
        validator: crate::core::address::Address,
    ) -> Vec<crate::registry::permissionless::DelegationPosition> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetDelegations(validator, tx))
            .await;
        rx.await.unwrap_or_default()
    }

    pub async fn get_validator_profile(
        &self,
        validator: crate::core::address::Address,
    ) -> Option<serde_json::Value> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetValidatorProfile(validator, tx))
            .await;
        rx.await.ok().flatten()
    }

    /// The number of validators, and the profiles of the first `take`.
    pub async fn get_validator_profiles(&self, take: usize) -> (usize, Vec<serde_json::Value>) {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetValidatorProfiles(take, tx))
            .await;
        rx.await.unwrap_or_default()
    }

    pub async fn get_work_member_profile(
        &self,
        member: crate::core::address::Address,
    ) -> Option<serde_json::Value> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetWorkMemberProfile(member, tx))
            .await;
        rx.await.ok().flatten()
    }

    pub async fn get_delegation_exits(
        &self,
        validator: crate::core::address::Address,
    ) -> Vec<crate::registry::permissionless::DelegationUnbonding> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetDelegationExits(validator, tx))
            .await;
        rx.await.unwrap_or_default()
    }

    /// The slashing records the registry keeps, the oldest first. It keeps a
    /// few thousand, so the list is sent whole.
    pub async fn get_slashing_history(
        &self,
    ) -> Vec<crate::registry::permissionless::SlashingRecord> {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetSlashingHistory(tx)).await;
        rx.await.unwrap_or_default()
    }

    pub async fn try_reorg(&self, fork: Vec<Block>) -> Result<bool, String> {
        let (res_tx, res_rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::TryReorg(fork, res_tx)).await;
        res_rx
            .await
            .unwrap_or_else(|_| Err("Actor dropped".to_string()))
    }

    /// Reorg onto a suffix the peer sent, without copying the local chain.
    ///
    /// The join happens inside the actor, so the peer's fork height no longer
    /// sizes a chain read on the caller's side: the only blocks that cross the
    /// boundary are the ones the peer actually sent, already capped by the
    /// sync batch limit.
    pub async fn try_reorg_suffix(&self, suffix: Vec<Block>) -> Result<bool, String> {
        let (res_tx, res_rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::TryReorgSuffix(suffix, res_tx))
            .await;
        res_rx
            .await
            .unwrap_or_else(|_| Err("Actor dropped".to_string()))
    }

    pub async fn get_chain_info(&self) -> String {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetChainInfo(tx)).await;
        rx.await.unwrap_or_default()
    }

    pub async fn get_locator(&self) -> Vec<String> {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetLocator(tx)).await;
        rx.await.unwrap_or_default()
    }

    pub async fn find_common_height(&self, locator: Vec<String>) -> Option<u64> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::FindCommonHeight(locator, tx))
            .await;
        rx.await.unwrap_or(None)
    }

    pub async fn get_ldf_certificate(&self, height: u64) -> Option<LdfCertificate> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetLdfCertificate(height, tx))
            .await;
        rx.await.unwrap_or(None)
    }

    pub async fn get_finality_cert(
        &self,
        height: u64,
    ) -> Option<crate::chain::finality::FinalityCert> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetFinalityCert(height, tx))
            .await;
        rx.await.unwrap_or(None)
    }

    /// The commitment this node holds and the post-quantum canonical
    /// commitment with its seal, for one recovery stage and height.
    pub async fn pq_stage_observation(
        &self,
        stage: crate::chain::state_recovery::stage::Stage,
        height: u64,
    ) -> crate::chain::blockchain::PqStageObservation {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetPqStageObservation(stage, height, tx))
            .await;
        rx.await
            .unwrap_or(crate::chain::blockchain::PqStageObservation {
                local: None,
                canonical: None,
                seal: None,
            })
    }

    /// A read of the validator directory: one validator, the relays or the
    /// gateways.
    pub async fn validator_directory(
        &self,
        query: crate::validators::DirectoryQuery,
    ) -> Result<serde_json::Value, String> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(ChainCommand::GetValidatorDirectory(query, tx))
            .await
            .map_err(|_| "validator directory actor is unavailable".to_string())?;
        rx.await
            .map_err(|_| "validator directory reply was lost".to_string())?
    }

    /// A read of the B.U.D. registry: one object or one validator's shares.
    pub async fn bud(
        &self,
        query: crate::bud::registry::BudQuery,
    ) -> Result<serde_json::Value, &'static str> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(ChainCommand::GetBud(query, tx))
            .await
            .map_err(|_| "B.U.D. chain actor is unavailable")?;
        rx.await.map_err(|_| "B.U.D. chain actor reply was lost")
    }

    /// The registered record of one B.U.D. object, by commitment. `None`
    /// when no object is registered under the key.
    pub async fn bud_object_record(
        &self,
        key: crate::bud::registry::ObjectKey,
    ) -> Option<crate::bud::pipeline::ObjectRecord> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(ChainCommand::GetBudObjectRecord(key, tx))
            .await
            .ok()?;
        rx.await.ok().flatten()
    }

    /// Hands lane messages to the pool. Whether one of them was false, so
    /// that its sender loses the connection.
    pub async fn submit_lanes(
        &self,
        messages: Vec<crate::bud::lane::Message>,
        from: crate::bud::lane::pool::Source,
    ) -> bool {
        let (reply, rx) = oneshot::channel();
        let sent = self
            .tx
            .send(ChainCommand::SubmitLanes(messages, from, reply))
            .await;
        sent.is_ok() && rx.await.unwrap_or(false)
    }

    /// One round of the lane pool. `None` when the actor is gone.
    pub async fn check_lanes(&self) -> Option<crate::bud::lane::pool::Checked> {
        let (reply, rx) = oneshot::channel();
        self.tx.send(ChainCommand::CheckLanes(reply)).await.ok()?;
        rx.await.ok()
    }

    /// Answers one of [`crate::bud::lane::rpc::LANE_METHODS`].
    ///
    /// # Errors
    ///
    /// What is wrong with the request, or an actor that is gone.
    pub async fn lane_rpc(
        &self,
        method: &'static str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let gone = |_| "the chain actor is gone".to_string();
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ChainCommand::LaneRpc(method, params, reply))
            .await
            .map_err(|e| e.to_string())?;
        rx.await.map_err(gone)?
    }

    /// What `read` finds in the chain. It runs on the actor's turn, so it
    /// looks and does no work.
    pub async fn chain_read<T: Send + 'static>(
        &self,
        read: impl FnOnce(&Blockchain) -> T + Send + 'static,
    ) -> Option<T> {
        let (reply, rx) = oneshot::channel();
        let reader = ChainReader(Box::new(move |chain| {
            let _ = reply.send(read(chain));
        }));
        self.tx.send(ChainCommand::ChainRead(reader)).await.ok()?;
        rx.await.ok()
    }

    /// What `read` finds in the B.U.D. registry. It runs on the actor's
    /// turn, so it only looks things up. `None` when the actor is gone.
    pub async fn bud_read<T: Send + 'static>(
        &self,
        read: impl FnOnce(&crate::bud::registry::BudRegistry) -> T + Send + 'static,
    ) -> Option<T> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ChainCommand::BudRead(BudReader(Box::new(
                move |registry| {
                    let _ = reply.send(read(registry));
                },
            ))))
            .await
            .ok()?;
        rx.await.ok()
    }

    /// Deliver `object`, whose bytes wait in this node's spool, once its
    /// registration is on chain.
    ///
    /// # Errors
    ///
    /// The queue's refusal, or an actor that is gone.
    pub async fn bud_keep_object(
        &self,
        object: crate::bud::gateway_spool::StoredObject,
        account: [u8; 32],
    ) -> Result<(), String> {
        let gone = || String::from("B.U.D. chain actor is unavailable");
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ChainCommand::BudKeepObject {
                object: Box::new(object),
                account,
                reply,
            })
            .await
            .map_err(|_| gone())?;
        rx.await.map_err(|_| gone())?
    }

    /// Answer one `bud_storage*` request through the node's B.U.D. RPC
    /// service. The outer error means the actor is gone; the inner one is
    /// the service's refusal.
    pub async fn bud_rpc(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<Result<serde_json::Value, String>, &'static str> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ChainCommand::BudRpc {
                method: method.to_string(),
                params,
                reply,
            })
            .await
            .map_err(|_| "B.U.D. chain actor is unavailable")?;
        rx.await.map_err(|_| "B.U.D. chain actor reply was lost")
    }

    /// Resolve a batch of B.U.D. NFT bindings (`NftId`) in a single actor turn.
    pub async fn bud_nfts(
        &self,
        nfts: Vec<crate::bud::registry::NftId>,
    ) -> Result<Vec<serde_json::Value>, &'static str> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(ChainCommand::GetBudNfts(nfts, tx))
            .await
            .map_err(|_| "B.U.D. chain actor is unavailable")?;
        rx.await.map_err(|_| "B.U.D. chain actor reply was lost")
    }

    /// The pushes the gateway delivery queue has due now: shares of objects
    /// whose registration is on chain and whose placement is drawn.
    pub async fn bud_take_deliveries(&self, coder_free: bool) -> Deliveries {
        let (tx, rx) = oneshot::channel();
        if self
            .tx
            .send(ChainCommand::BudTakeDeliveries(coder_free, tx))
            .await
            .is_err()
        {
            return Deliveries::default();
        }
        rx.await.unwrap_or_default()
    }

    /// A stored object that does not code any more: it is not sent again.
    pub async fn bud_fail_delivery(&self, upload: crate::bud::delivery::UploadKey, reason: String) {
        let _ = self
            .tx
            .send(ChainCommand::BudFailDelivery { upload, reason })
            .await;
    }

    /// One round of the gateway's spool worker: hand back a finished job,
    /// take the next one while `free`.
    pub async fn bud_spool_work(
        &self,
        done: Option<Box<crate::bud::gateway_spool::SpoolDone>>,
        free: bool,
    ) -> Option<crate::bud::gateway_spool::SpoolJob> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ChainCommand::BudSpoolWork { done, free, reply })
            .await
            .ok()?;
        rx.await.ok().flatten()
    }

    /// Set this node's gateway settings.
    pub async fn bud_set_gateway(&self, settings: crate::bud::gateway_spool::GatewaySettings) {
        let _ = self.tx.send(ChainCommand::BudSetGateway(settings)).await;
    }

    /// One round of the gateway's volume worker: hand back a finished job,
    /// take the next one and the next transaction to sign. `None` when the
    /// actor is gone.
    pub async fn bud_volume_work(
        &self,
        gateway: Address,
        done: Option<Box<crate::bud::volume_desk::VolumeDone>>,
        free: bool,
    ) -> Option<VolumeRound> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ChainCommand::BudVolumeWork {
                gateway,
                done,
                free,
                reply,
            })
            .await
            .ok()?;
        rx.await.ok()
    }

    /// Report the outcome of one gateway push to the delivery queue.
    pub async fn bud_report_delivery(
        &self,
        push: crate::bud::delivery::Push,
        outcome: Result<usize, String>,
    ) {
        let _ = self
            .tx
            .send(ChainCommand::BudReportDelivery {
                push: Box::new(push),
                outcome,
            })
            .await;
    }

    /// Verify node-local B.U.D. custody symbols against live consensus roots
    /// and keep them in the bounded cache; `persist` also writes them to
    /// disk, for the shares this node holds itself.
    pub async fn bud_store_verified_symbols(
        &self,
        holder: [u8; 32],
        object: [u8; 32],
        segment: u64,
        items: Vec<crate::bud::symbol_protocol::VerifiedSymbolItem>,
        persist: bool,
    ) -> Result<Result<usize, String>, &'static str> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ChainCommand::BudStoreVerifiedSymbols {
                holder,
                object,
                segment,
                items,
                persist,
                reply,
            })
            .await
            .map_err(|_| "B.U.D. chain actor is unavailable")?;
        rx.await.map_err(|_| "B.U.D. chain actor reply was lost")
    }

    /// Read verified B.U.D. symbol items and segment roots for `(holder, object, segment)`.
    pub async fn bud_get_symbols(
        &self,
        holder: [u8; 32],
        object: [u8; 32],
        segment: u64,
        first_esi: u32,
        count: u32,
    ) -> Result<Result<BudSymbolPage, String>, &'static str> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ChainCommand::BudGetSymbols {
                holder,
                object,
                segment,
                first_esi,
                count,
                reply,
            })
            .await
            .map_err(|_| "B.U.D. chain actor is unavailable")?;
        rx.await.map_err(|_| "B.U.D. chain actor reply was lost")
    }

    /// The custody duties of `node` at the head.
    ///
    /// # Errors
    ///
    /// The chain actor is gone.
    pub async fn bud_duty_view(
        &self,
        node: Address,
    ) -> Result<crate::chain::blockchain::DutyView, &'static str> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ChainCommand::BudDutyView { node, reply })
            .await
            .map_err(|_| "B.U.D. chain actor is unavailable")?;
        rx.await.map_err(|_| "B.U.D. chain actor reply was lost")
    }

    /// Resolve a registered validator's 32-byte Ed25519 transport peer key.
    ///
    /// # Errors
    ///
    /// Returns an error if the chain actor channel is closed or the reply is dropped.
    pub async fn validator_peer_id(
        &self,
        owner: [u8; 32],
    ) -> Result<Option<[u8; 32]>, &'static str> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ChainCommand::ValidatorPeerId(owner, reply))
            .await
            .map_err(|_| "B.U.D. chain actor is unavailable")?;
        rx.await.map_err(|_| "B.U.D. chain actor reply was lost")
    }

    /// The relays the validators offer: each one's transport key and
    /// addresses.
    pub async fn relay_offers(&self) -> Vec<([u8; 32], Vec<String>)> {
        let (reply, rx) = oneshot::channel();
        if self
            .tx
            .send(ChainCommand::RelayOffers(reply))
            .await
            .is_err()
        {
            return Vec::new();
        }
        rx.await.unwrap_or_default()
    }

    /// The quantum alarm and the observed crypto facts of the native domains.
    pub async fn quantum_view(&self) -> serde_json::Value {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetQuantumView(tx)).await;
        rx.await.unwrap_or(serde_json::Value::Null)
    }

    /// The latest deep lock height and the latest LDF certificate at or below
    /// `live`.
    pub async fn pq_sealed_heights(&self, live: u64) -> (Option<u64>, Option<u64>) {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetPqSealedHeights(live, tx))
            .await;
        rx.await.unwrap_or((None, None))
    }

    pub async fn get_state_root(&self, height: u64) -> Option<String> {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetStateRoot(height, tx)).await;
        rx.await.unwrap_or(None)
    }

    /// Credit an account outside consensus, on a development chain only.
    ///
    /// # Errors
    ///
    /// Refuses on every chain id except devnet (testnet included). The old
    /// signature returned `()` and logged, so a caller could not tell a
    /// credit from a no-op; a faucet that silently does nothing is as
    /// misleading as one that silently works.
    #[cfg(test)]
    pub(crate) async fn credit_development_account(
        &self,
        address: &Address,
        amount: u64,
    ) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        if let Err(e) = self
            .tx
            .send(ChainCommand::AddBalance(*address, amount, tx))
            .await
        {
            return Err(format!("chain actor is gone: {e}"));
        }
        rx.await
            .map_err(|e| format!("credit response channel closed: {e}"))?
    }

    /// Top an account up to `GENESIS_BALANCE`, on a development chain only.
    ///
    /// Was `init_genesis_account`, which named a moment in the chain's life
    /// that the body never checked.
    ///
    /// # Errors
    ///
    /// Refuses on every chain id except devnet (testnet included).
    #[cfg(test)]
    pub(crate) async fn fund_development_account(&self, address: &Address) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        if let Err(e) = self
            .tx
            .send(ChainCommand::FundDevelopmentAccount(*address, tx))
            .await
        {
            return Err(format!("chain actor is gone: {e}"));
        }
        rx.await
            .map_err(|e| format!("faucet response channel closed: {e}"))?
    }

    /// The snapshot at `height`, or the reason this node cannot rebuild it.
    ///
    /// `Ok(None)` means there is no such height here; an `Err` means the height
    /// exists and the state behind it did not rebuild. Collapsing the two into
    /// one `None` made an unrebuildable state answer exactly like a missing
    /// block.
    pub async fn get_state_snapshot_data(
        &self,
        height: u64,
    ) -> Result<Option<crate::chain::snapshot::StateSnapshotV2>, String> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetStateSnapshotData(height, tx))
            .await;
        rx.await
            .map_err(|e| format!("chain actor dropped the snapshot request: {e}"))?
    }

    /// One fact of the Fact Ledger, as JSON (`null` fact when unknown).
    pub async fn get_fact(&self, id: crate::settlement::registries::FactId) -> serde_json::Value {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetFact(id, tx)).await;
        rx.await
            .unwrap_or_else(|_| serde_json::json!({ "error": "actor_dropped" }))
    }

    /// The mirrors of one B.U.D. object and its deletion notices
    /// (`bud_getContentMirrors`).
    pub async fn get_content_mirrors(&self, object: [u8; 32]) -> serde_json::Value {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetContentMirrors(object, tx))
            .await;
        rx.await
            .unwrap_or_else(|_| serde_json::json!({ "error": "actor_dropped" }))
    }

    /// The accounts a hub address answers for, itself and every account
    /// bound to it in CAIP-10 and ERC-7930 forms, and the number its next
    /// binding statement carries.
    pub async fn bound_accounts(&self, hub: crate::core::address::Address) -> serde_json::Value {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetBoundAccounts(hub, tx)).await;
        rx.await
            .unwrap_or_else(|_| serde_json::json!({ "error": "actor_dropped" }))
    }

    /// One atomic bundle (`bud_getBundle`).
    pub async fn get_bundle(&self, id: [u8; 32]) -> serde_json::Value {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetBundle(id, tx)).await;
        rx.await
            .unwrap_or_else(|_| serde_json::json!({ "error": "actor_dropped" }))
    }

    /// One open swap (`bud_getSwap`).
    pub async fn get_swap(&self, id: crate::settlement::swap::SwapId) -> serde_json::Value {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetSwap(id, tx)).await;
        rx.await
            .unwrap_or_else(|_| serde_json::json!({ "error": "actor_dropped" }))
    }

    /// The messages in flight to `target` (`bud_getOutboundMessages`).
    pub async fn get_outbound_messages(
        &self,
        target: crate::domain::types::DomainId,
    ) -> serde_json::Value {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetOutboundMessages(target, tx))
            .await;
        rx.await
            .unwrap_or_else(|_| serde_json::json!({ "error": "actor_dropped" }))
    }

    /// The proof of the LDF checkpoint at `height` (the last certified one
    /// when `None`) for a client without a node.
    ///
    /// # Errors
    ///
    /// Every refusal of `Blockchain::ldf_checkpoint_proof`.
    pub async fn get_ldf_checkpoint_proof(
        &self,
        height: Option<u64>,
    ) -> Result<budlum_types::ldf::LdfCheckpointProof, String> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetLdfCheckpointProof(height, tx))
            .await;
        rx.await
            .unwrap_or_else(|_| Err("Actor dropped".to_string()))
    }

    /// The first certified checkpoint above `after` that hands a client the
    /// next lane sets.
    ///
    /// # Errors
    ///
    /// Every refusal of `Blockchain::ldf_rotation_proof`.
    pub async fn get_ldf_rotation_proof(
        &self,
        after: u64,
    ) -> Result<Option<budlum_types::ldf::LdfCheckpointProof>, String> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetLdfRotationProof(after, tx))
            .await;
        rx.await
            .unwrap_or_else(|_| Err("Actor dropped".to_string()))
    }

    /// The root of module `tag` at the checkpoint `height`, or at the newest
    /// certified one.
    ///
    /// # Errors
    ///
    /// Every refusal of `Blockchain::module_proof`.
    pub async fn get_module_proof(
        &self,
        tag: String,
        height: Option<u64>,
    ) -> Result<budlum_types::module_proof::ModuleProof, String> {
        let (response, rx) = oneshot::channel();
        let command = ChainCommand::GetModuleProof {
            tag,
            height,
            response,
        };
        let _ = self.tx.send(command).await;
        rx.await
            .unwrap_or_else(|_| Err("Actor dropped".to_string()))
    }

    /// The export proof of the checkpoint at `height` for `profile`.
    ///
    /// # Errors
    ///
    /// Every refusal of `Blockchain::ldf_export_proof`.
    pub async fn get_ldf_export_proof(
        &self,
        height: u64,
        profile: crate::light_client::export_profile::ExportProfile,
    ) -> Result<crate::light_client::export_profile::LdfExportProof, String> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetLdfExportProof(height, profile, tx))
            .await;
        rx.await
            .unwrap_or_else(|_| Err("Actor dropped".to_string()))
    }

    /// Whether both lanes sign with one hash family at the tip
    /// ([`crate::consensus::ldf::LdfState::lane_family_shared`]).
    pub async fn get_lane_family_shared(&self) -> Option<bool> {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetLaneFamilyShared(tx)).await;
        rx.await.ok()
    }

    /// The lane status: grade, lane states, one-lane mode, heir cursor.
    pub async fn get_lane_status(&self) -> Option<crate::settlement::hub_gate::LaneStatusView> {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetLaneStatus(tx)).await;
        rx.await.ok()
    }

    /// The anchor of the live lane, ready for the heir's ledger.
    pub async fn get_heir_anchor(&self) -> Option<crate::consensus::ldf::succession::HeirAnchor> {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetHeirAnchor(tx)).await;
        rx.await.ok().flatten()
    }

    /// The LDF trust a client without a node starts from.
    pub async fn get_ldf_trust(&self) -> Option<budlum_types::ldf::LdfTrust> {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetLdfTrust(tx)).await;
        rx.await.ok()
    }

    /// The account policy of `address`. The outer `None` means the actor did
    /// not answer; the inner one that the account has no policy yet.
    pub async fn get_auth_policy(
        &self,
        address: Address,
    ) -> Option<Option<crate::account_abstraction::auth_policy::AccountPolicy>> {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetAuthPolicy(address, tx)).await;
        rx.await.ok()
    }

    /// The hub messages waiting for `domain`, with their due heights, and
    /// the delivery list its next block takes in.
    pub async fn get_pending_deliveries(
        &self,
        domain: crate::domain::types::DomainId,
    ) -> serde_json::Value {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetPendingDeliveries(domain, tx))
            .await;
        rx.await
            .unwrap_or_else(|_| serde_json::json!({ "error": "actor_dropped" }))
    }

    /// The bridge events the hub recorded for block `height` of `domain`;
    /// `None` when the actor is gone.
    pub async fn get_domain_events(
        &self,
        domain: crate::domain::types::DomainId,
        height: u64,
    ) -> Option<crate::cross_domain::hub_events::EventList> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetDomainEvents(domain, height, tx))
            .await;
        rx.await.ok()
    }

    pub async fn get_settlement_info(&self) -> serde_json::Value {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetSettlementInfo(tx)).await;
        rx.await.unwrap_or_else(|_| {
            serde_json::json!({
                "error": "actor_dropped"
            })
        })
    }

    pub async fn get_global_header(
        &self,
        height: u64,
    ) -> Option<crate::consensus::global_block::GlobalBlockHeader> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetGlobalHeader(height, tx))
            .await;
        rx.await.unwrap_or(None)
    }

    /// A committed checkpoint header with its proof material.
    pub async fn get_global_header_proof(
        &self,
        global_height: u64,
    ) -> Option<crate::chain::blockchain::GlobalHeaderProof> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetGlobalHeaderProof(global_height, tx))
            .await;
        rx.await.unwrap_or(None)
    }

    /// Derive the canonical three-bucket [`crate::consensus::universal_finality::GlobalFinalityCertificate`]
    /// for `checkpoint_height` (`None` uses the current chain tip height).
    /// Returns `None` when no consensus domain is registered or when `checkpoint_height`
    /// exceeds the node's current tip.
    pub async fn get_finality_certificate(
        &self,
        checkpoint_height: Option<u64>,
    ) -> Option<crate::consensus::universal_finality::GlobalFinalityCertificate> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetFinalityCertificate(checkpoint_height, tx))
            .await;
        rx.await.unwrap_or(None)
    }

    /// Read a snapshot of the embedded deterministic [`crate::cross_domain::external::sentry::ConsensusSentry`].
    pub async fn get_consensus_sentry(
        &self,
    ) -> crate::cross_domain::external::sentry::ConsensusSentry {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetConsensusSentry(tx)).await;
        rx.await.unwrap_or_default()
    }

    pub async fn get_universal_domains(&self) -> crate::unification::UniversalDomainCatalog {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetUniversalDomains(tx)).await;
        rx.await.unwrap_or_default()
    }

    /// The first [`LIST_ROWS`] commitments, in domain, height and sequence
    /// order.
    pub async fn get_domain_commitments(&self) -> Vec<crate::domain::DomainCommitment> {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetDomainCommitments(tx)).await;
        rx.await.unwrap_or_default()
    }

    /// Build the current global settlement header.
    ///
    /// # Errors
    ///
    /// Returns an error if the chain actor stopped or header construction fails.
    #[cfg(test)]
    pub(crate) async fn build_global_header(
        &self,
        _dummy: Option<()>,
    ) -> Result<crate::consensus::global_block::GlobalBlockHeader, String> {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::BuildGlobalHeader(tx)).await;
        rx.await
            .unwrap_or_else(|_| Err("Actor dropped".to_string()))
    }

    pub async fn get_consensus_domains(&self) -> Vec<crate::domain::ConsensusDomain> {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetConsensusDomains(tx)).await;
        rx.await.unwrap_or_default()
    }

    pub async fn get_consensus_domain(
        &self,
        domain_id: crate::domain::DomainId,
    ) -> Option<DomainView> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetConsensusDomain(domain_id, tx))
            .await;
        rx.await.unwrap_or_default()
    }

    pub async fn get_app_binding_payment_proof(
        &self,
        payment_id: [u8; 32],
    ) -> Option<crate::settlement::app_binding::AppBindingPaymentProof> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetAppBindingPaymentProof(payment_id, tx))
            .await;
        rx.await.unwrap_or(None)
    }

    pub async fn get_app_binding_application(
        &self,
        app_binding_id: [u8; 32],
    ) -> Option<crate::settlement::app_binding::AppBindingApp> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetAppBindingApplication(app_binding_id, tx))
            .await;
        rx.await.unwrap_or(None)
    }

    /// The shared security rows and the capped restaked weight of each validator.
    pub async fn get_restaked_validators(
        &self,
    ) -> (
        Vec<crate::settlement::shared_security::RestakedValidator>,
        std::collections::BTreeMap<crate::core::address::Address, u64>,
    ) {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetRestakedValidators(tx)).await;
        rx.await.unwrap_or_default()
    }

    pub async fn get_cross_domain_message(
        &self,
        message_id: [u8; 32],
    ) -> Option<crate::cross_domain::CrossDomainMessage> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetCrossDomainMessage(message_id, tx))
            .await;
        rx.await.unwrap_or(None)
    }

    pub async fn get_bridge_transfer(
        &self,
        message_id: [u8; 32],
    ) -> Option<crate::cross_domain::BridgeTransfer> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetBridgeTransfer(message_id, tx))
            .await;
        rx.await.unwrap_or(None)
    }

    pub async fn get_relayer_status(&self, message_id: Option<[u8; 32]>) -> serde_json::Value {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetRelayerStatus(message_id, tx))
            .await;
        rx.await
            .unwrap_or_else(|_| serde_json::json!({"error": "chain actor unavailable"}))
    }

    pub async fn get_relayer_intent(&self, intent_id: [u8; 32]) -> serde_json::Value {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetRelayerIntent(intent_id, tx))
            .await;
        rx.await
            .unwrap_or_else(|_| serde_json::json!({"error": "chain actor unavailable"}))
    }

    pub async fn get_sovereign_template(
        &self,
        domain_id: crate::domain::types::DomainId,
    ) -> Option<crate::domain::sovereign::SovereignTemplateView> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetSovereignTemplate(domain_id, tx))
            .await;
        rx.await.unwrap_or(None)
    }

    /// The roots of an audit export over the blocks `from..=to` of a domain.
    ///
    /// # Errors
    ///
    /// The chain's refusal of the stretch, or a chain that is gone.
    pub async fn sovereign_audit_roots(
        &self,
        domain_id: crate::domain::types::DomainId,
        from: u64,
        to: u64,
    ) -> Result<crate::domain::sovereign::AuditRoots, String> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetSovereignAuditRoots(
                domain_id,
                (from, to),
                tx,
            ))
            .await;
        rx.await
            .unwrap_or_else(|_| Err("Actor dropped".to_string()))
    }

    /// Verify an audit export against the registered template and the chain.
    pub async fn validate_sovereign_audit_export(
        &self,
        bundle: crate::domain::sovereign::AuditExportBundle,
    ) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::ValidateSovereignAuditExport(
                Box::new(bundle),
                tx,
            ))
            .await;
        rx.await
            .unwrap_or_else(|_| Err("Actor dropped".to_string()))
    }

    #[cfg(test)]
    pub async fn submit_domain_commitment(
        &self,
        commitment: crate::domain::DomainCommitment,
    ) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::SubmitDomainCommitment(commitment, tx))
            .await;
        rx.await
            .unwrap_or_else(|_| Err("Actor dropped".to_string()))
    }

    /// Reads one external domain's public profile with its intake entry and
    /// registered descriptor.
    pub async fn get_external_domain_profile(
        &self,
        key: crate::cross_domain::external::DomainKey,
    ) -> Option<(
        crate::cross_domain::external::DomainProfile,
        crate::cross_domain::external::IntakeEntry,
        crate::cross_domain::external::AdapterDescriptor,
    )> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetExternalDomainProfile(key, tx))
            .await;
        rx.await.unwrap_or(None)
    }

    /// Reads the bridge economic guard's record for one domain.
    pub async fn get_bridge_guard(
        &self,
        domain: u32,
    ) -> Option<(
        crate::cross_domain::economic_guard::DomainEconomicRecord,
        u128,
        Option<u64>,
    )> {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::GetBridgeGuard(domain, tx)).await;
        rx.await.unwrap_or(None)
    }

    /// Reads one accepted domain commitment with its inclusion proof.
    pub async fn get_domain_commitment(
        &self,
        domain_id: u32,
        domain_height: u64,
    ) -> Option<crate::chain::blockchain::DomainCommitmentView> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetDomainCommitment(
                domain_id,
                domain_height,
                tx,
            ))
            .await;
        rx.await.unwrap_or(None)
    }

    /// Reads every external domain's profile with its summary line.
    pub async fn get_external_domain_profiles(
        &self,
    ) -> Vec<(crate::cross_domain::external::DomainProfile, String)> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetExternalDomainProfiles(tx))
            .await;
        rx.await.unwrap_or_default()
    }

    /// The deterministic digest of the whole external-intake state, for
    /// cross-node comparison.
    pub async fn get_external_intake_digest(&self) -> Result<[u8; 32], String> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetExternalIntakeDigest(tx))
            .await;
        rx.await
            .unwrap_or_else(|_| Err("Actor dropped".to_string()))
    }

    /// The quorum round for one external height of one domain, if retained.
    pub async fn external_quorum_round(
        &self,
        key: crate::cross_domain::external::DomainKey,
        height: u64,
    ) -> Option<crate::cross_domain::external::QuorumRound> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetExternalQuorumRound(key, height, tx))
            .await;
        rx.await.unwrap_or(None)
    }

    /// Every retained quorum round of one domain, with its policy.
    pub async fn external_quorum_rounds(
        &self,
        key: crate::cross_domain::external::DomainKey,
    ) -> (
        Option<crate::cross_domain::external::QuorumPolicy>,
        Vec<crate::cross_domain::external::QuorumRound>,
    ) {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetExternalQuorumRounds(key, tx))
            .await;
        rx.await.unwrap_or((None, Vec::new()))
    }

    /// The full registration record of one external domain, with the
    /// registry clock beside it.
    pub async fn external_domain_registration(
        &self,
        key: crate::cross_domain::external::DomainKey,
    ) -> Option<(crate::cross_domain::external::DomainRegistration, u64)> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetExternalDomainRegistration(key, tx))
            .await;
        rx.await.unwrap_or(None)
    }

    pub async fn get_ai_model(
        &self,
        id: crate::ai::types::AiModelId,
    ) -> Option<crate::ai::types::AiModelSpec> {
        let (tx, rx) = oneshot::channel();
        if self
            .tx
            .send(ChainCommand::GetAiModel(id, tx))
            .await
            .is_err()
        {
            return None;
        }
        rx.await.unwrap_or(None)
    }

    pub async fn get_ai_outcome(
        &self,
        id: crate::ai::types::AiRequestId,
    ) -> Option<crate::ai::types::AiInferenceOutcome> {
        let (tx, rx) = oneshot::channel();
        if self
            .tx
            .send(ChainCommand::GetAiOutcome(id, tx))
            .await
            .is_err()
        {
            return None;
        }
        rx.await.unwrap_or(None)
    }

    pub async fn get_ai_open_requests(&self) -> Vec<crate::ai::types::AiInferenceRequest> {
        let (tx, rx) = oneshot::channel();
        if self
            .tx
            .send(ChainCommand::GetAiOpenRequests(tx))
            .await
            .is_err()
        {
            return Vec::new();
        }
        rx.await.unwrap_or_default()
    }

    pub async fn get_ai_fee_reclaim_status(
        &self,
        id: crate::ai::types::AiRequestId,
    ) -> Result<(crate::core::address::Address, u64), String> {
        let (tx, rx) = oneshot::channel();
        if self
            .tx
            .send(ChainCommand::GetAiFeeReclaimStatus(id, tx))
            .await
            .is_err()
        {
            return Err("ChainActor disconnected".into());
        }
        rx.await
            .map_err(|_| "ChainActor response dropped".to_string())?
    }

    pub async fn get_ai_equivocation_status(
        &self,
        request_id: crate::ai::types::AiRequestId,
        verifier: crate::core::address::Address,
    ) -> bool {
        let (tx, rx) = oneshot::channel();
        if self
            .tx
            .send(ChainCommand::GetAiEquivocationStatus(
                request_id, verifier, tx,
            ))
            .await
            .is_err()
        {
            return false;
        }
        rx.await.unwrap_or(false)
    }

    pub async fn get_ai_cancel_status(&self, request_id: crate::ai::types::AiRequestId) -> bool {
        let (tx, rx) = oneshot::channel();
        if self
            .tx
            .send(ChainCommand::GetAiCancelStatus(request_id, tx))
            .await
            .is_err()
        {
            return false;
        }
        rx.await.unwrap_or(false)
    }

    /// Get comprehensive dispute status.
    pub async fn get_ai_dispute_status(
        &self,
        request_id: crate::ai::types::AiRequestId,
        verifier: crate::core::address::Address,
    ) -> crate::ai::types::AiDisputeStatusInfo {
        let (tx, rx) = oneshot::channel();
        if self
            .tx
            .send(ChainCommand::GetAiDisputeStatus(request_id, verifier, tx))
            .await
            .is_err()
        {
            return crate::ai::types::AiDisputeStatusInfo {
                has_equivocated: false,
                is_disputable: false,
                detected_block: None,
                dispute_window_remaining: None,
                is_staked: false,
                stake_amount: 0,
            };
        }
        rx.await.unwrap_or(crate::ai::types::AiDisputeStatusInfo {
            has_equivocated: false,
            is_disputable: false,
            detected_block: None,
            dispute_window_remaining: None,
            is_staked: false,
            stake_amount: 0,
        })
    }

    /// Get verifier stake info.
    pub async fn get_ai_verifier_stake(
        &self,
        verifier: crate::core::address::Address,
    ) -> crate::ai::types::AiVerifierStakeInfo {
        let (tx, rx) = oneshot::channel();
        if self
            .tx
            .send(ChainCommand::GetAiVerifierStake(verifier, tx))
            .await
            .is_err()
        {
            return crate::ai::types::AiVerifierStakeInfo {
                verifier,
                is_staked: false,
                stake_amount: 0,
                total_equivocations: 0,
            };
        }
        rx.await.unwrap_or(crate::ai::types::AiVerifierStakeInfo {
            verifier,
            is_staked: false,
            stake_amount: 0,
            total_equivocations: 0,
        })
    }

    /// Get callback events for a callback address.
    pub async fn get_ai_callback_queue(
        &self,
        callback_address: crate::core::address::Address,
    ) -> Vec<crate::ai::types::AiCallbackEvent> {
        let (tx, rx) = oneshot::channel();
        if self
            .tx
            .send(ChainCommand::GetAiCallbackQueue(callback_address, tx))
            .await
            .is_err()
        {
            return Vec::new();
        }
        rx.await.unwrap_or_default()
    }

    /// Get execution proof for a (request, verifier) pair.
    /// Returns None if no proof exists - results without proofs are
    /// "trust-based"; results with proofs are "trustless" (ZKVM-verified).
    pub async fn get_ai_execution_proof(
        &self,
        request_id: crate::ai::types::AiRequestId,
        verifier: crate::core::address::Address,
    ) -> Option<crate::ai::types::AiExecutionProof> {
        let (tx, rx) = oneshot::channel();
        if self
            .tx
            .send(ChainCommand::GetAiExecutionProof {
                request_id,
                verifier,
                response: tx,
            })
            .await
            .is_err()
        {
            return None;
        }
        rx.await.ok().flatten()
    }

    /// Get `QoS` metrics for a verifier.
    pub async fn get_ai_verifier_qos(
        &self,
        verifier: crate::core::address::Address,
    ) -> Option<crate::ai::types::AiVerifierQos> {
        let (tx, rx) = oneshot::channel();
        if self
            .tx
            .send(ChainCommand::GetAiVerifierQos {
                verifier,
                response: tx,
            })
            .await
            .is_err()
        {
            return None;
        }
        rx.await.ok().flatten()
    }

    /// The number of verifiers, and the first [`LIST_ROWS`] by reliability.
    pub async fn get_ai_verifiers_by_reliability(
        &self,
    ) -> (usize, Vec<crate::ai::types::AiVerifierQos>) {
        let (tx, rx) = oneshot::channel();
        if self
            .tx
            .send(ChainCommand::GetAiVerifiersByReliability(tx))
            .await
            .is_err()
        {
            return (0, Vec::new());
        }
        rx.await.unwrap_or_default()
    }

    /// Get agent payment by ID.
    pub async fn get_ai_agent_payment(
        &self,
        payment_id: [u8; 32],
    ) -> Option<crate::ai::types::AiAgentPayment> {
        let (tx, rx) = oneshot::channel();
        if self
            .tx
            .send(ChainCommand::GetAiAgentPayment {
                payment_id,
                response: tx,
            })
            .await
            .is_err()
        {
            return None;
        }
        rx.await.ok().flatten()
    }

    /// The number of an agent's payments, and the first `take` of them.
    pub async fn get_ai_agent_payments(
        &self,
        agent: crate::core::address::Address,
        direction: AiPaymentDirection,
        take: usize,
    ) -> (usize, Vec<crate::ai::types::AiAgentPayment>) {
        let (tx, rx) = oneshot::channel();
        if self
            .tx
            .send(ChainCommand::GetAiAgentPayments {
                agent,
                direction,
                take,
                response: tx,
            })
            .await
            .is_err()
        {
            return (0, Vec::new());
        }
        rx.await.unwrap_or_default()
    }

    /// Get verifier whitelist.
    pub async fn get_ai_verifier_whitelist(&self) -> Vec<crate::core::address::Address> {
        let (tx, rx) = oneshot::channel();
        if self
            .tx
            .send(ChainCommand::GetAiVerifierWhitelist(tx))
            .await
            .is_err()
        {
            return Vec::new();
        }
        rx.await.unwrap_or_default()
    }

    pub async fn get_ai_agent_reputation(
        &self,
        agent: crate::core::address::Address,
    ) -> Option<crate::ai::types::AiAgentReputation> {
        let (tx, rx) = oneshot::channel();
        if self
            .tx
            .send(ChainCommand::GetAiAgentReputation {
                agent,
                response: tx,
            })
            .await
            .is_err()
        {
            return None;
        }
        rx.await.ok()?
    }

    /// The number of agents, and the first [`LIST_ROWS`] by trust score.
    pub async fn get_ai_agent_ranking(&self) -> (usize, Vec<(crate::core::address::Address, u64)>) {
        let (tx, rx) = oneshot::channel();
        if self
            .tx
            .send(ChainCommand::GetAiAgentRanking(tx))
            .await
            .is_err()
        {
            return (0, Vec::new());
        }
        rx.await.unwrap_or_default()
    }

    pub async fn get_prune_status(&self) -> Result<serde_json::Value, String> {
        let (tx, rx) = oneshot::channel();
        if let Err(e) = self.tx.send(ChainCommand::GetPruneStatus(tx)).await {
            return Err(format!("Actor dropped: {e}"));
        }
        rx.await.map_err(|_| "Actor dropped".to_string())
    }

    pub async fn request_prune(&self, min_blocks_to_keep: Option<u64>) -> Result<u64, String> {
        let (tx, rx) = oneshot::channel();
        if let Err(e) = self
            .tx
            .send(ChainCommand::RequestPrune(min_blocks_to_keep, tx))
            .await
        {
            return Err(format!("Actor dropped: {e}"));
        }
        rx.await
            .unwrap_or_else(|_| Err("Actor dropped".to_string()))
    }

    #[cfg(test)]
    pub async fn seal_global_header(
        &self,
    ) -> Result<crate::consensus::global_block::GlobalBlockHeader, String> {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::SealGlobalHeader(tx)).await;
        rx.await
            .unwrap_or_else(|_| Err("Actor dropped".to_string()))
    }

    pub async fn flush_storage(&self) -> Result<usize, String> {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(ChainCommand::FlushStorage(tx)).await;
        rx.await
            .unwrap_or_else(|_| Err("Actor dropped".to_string()))
    }

    pub async fn bns_resolve(&self, name: String) -> Option<Address> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::BnsResolve { name, response: tx })
            .await;
        rx.await.unwrap_or(None)
    }

    pub async fn bns_resolve_full(&self, name: String) -> Option<crate::bns::types::BnsResolved> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::BnsResolveFull { name, response: tx })
            .await;
        rx.await.unwrap_or(None)
    }

    /// The content of a live `.bud` name, read through the B.U.D. view.
    pub async fn bns_resolve_content(&self, name: String) -> Option<BnsContentView> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::BnsResolveContent { name, response: tx })
            .await;
        rx.await.unwrap_or(None)
    }

    pub async fn bns_resolve_subdomain(&self, parent: String, label: String) -> Option<Address> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::BnsResolveSubdomain {
                parent,
                label,
                response: tx,
            })
            .await;
        rx.await.unwrap_or(None)
    }

    /// The content a subdomain of a live `.bud` name serves.
    pub async fn bns_resolve_subdomain_content(
        &self,
        parent: String,
        label: String,
    ) -> Option<crate::bud::content_ref::ContentRef> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::BnsResolveSubdomainContent {
                parent,
                label,
                response: tx,
            })
            .await;
        rx.await.unwrap_or(None)
    }

    pub async fn bns_reverse_resolve(&self, address: Address) -> Option<String> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::BnsReverseResolve {
                address,
                response: tx,
            })
            .await;
        rx.await.unwrap_or(None)
    }

    pub async fn bns_get_records(
        &self,
        name: String,
    ) -> Option<std::collections::BTreeMap<String, String>> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::BnsGetRecords { name, response: tx })
            .await;
        rx.await.unwrap_or(None)
    }

    pub async fn bns_list_subdomains(
        &self,
        parent_name: String,
    ) -> Option<std::collections::BTreeMap<String, crate::bns::types::SubdomainRecord>> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::BnsListSubdomains {
                parent_name,
                response: tx,
            })
            .await;
        rx.await.unwrap_or(None)
    }

    pub async fn bns_list_names_by_owner(
        &self,
        owner: Address,
    ) -> Vec<crate::bns::types::BnsResolved> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::BnsListNamesByOwner {
                owner,
                response: tx,
            })
            .await;
        rx.await.unwrap_or_default()
    }

    /// The proof of `name` together with the block it was read at: the
    /// height and the state root of the tip. A light client checks the
    /// header at that height before it trusts the root the proof folds to.
    /// The proof of `name` at the checkpoint `height`, or at the tip.
    ///
    /// # Errors
    ///
    /// The checkpoint's state is not held, or the chain did not answer.
    pub async fn bns_prove_name_at(
        &self,
        name: String,
        height: Option<u64>,
    ) -> Result<BnsAnchoredProof, String> {
        let (response, rx) = oneshot::channel();
        let command = ChainCommand::BnsProveNameAt {
            name,
            height,
            response,
        };
        let _ = self.tx.send(command).await;
        rx.await
            .unwrap_or_else(|_| Err("Actor dropped".to_string()))
    }

    pub async fn bns_prove_name(&self, name: String) -> Option<crate::bns::types::BnsStateProof> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::BnsProveName { name, response: tx })
            .await;
        rx.await.ok()
    }

    /// The scheme statuses of the chain's current state: what a front door
    /// (RPC, gossip) checks a signature against before the chain's own
    /// admission checks it again. `None` when the chain did not answer.
    pub async fn scheme_registry(&self) -> Option<crate::crypto::scheme::SchemeStatusRegistry> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::SchemeRegistry { response: tx })
            .await;
        rx.await.ok()
    }

    pub async fn identity_resolve(
        &self,
        subject: Address,
    ) -> Option<(crate::registry::IdentityRecord, u64)> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::IdentityResolve {
                subject,
                response: tx,
            })
            .await;
        rx.await.unwrap_or(None)
    }

    pub async fn identity_credential(
        &self,
        credential_id: [u8; 32],
    ) -> Option<(crate::registry::CredentialCommitment, Result<(), String>)> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::IdentityCredential {
                credential_id,
                response: tx,
            })
            .await;
        rx.await.unwrap_or(None)
    }

    pub async fn identity_verify_presentation(
        &self,
        receipt: crate::registry::PresentationReceipt,
        requester: Address,
        document: String,
    ) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        if self
            .tx
            .send(ChainCommand::IdentityVerifyPresentation {
                receipt,
                requester,
                document,
                response: tx,
            })
            .await
            .is_err()
        {
            return Err("chain actor closed".to_string());
        }
        rx.await.map_err(|_| "chain actor closed".to_string())?
    }

    pub async fn object_layer_charter(
        &self,
        domain_id: u32,
    ) -> Option<crate::object_layer::DomainCharter> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::ObjectLayerCharter {
                domain_id,
                response: tx,
            })
            .await;
        rx.await.unwrap_or(None)
    }

    /// Governance proposals, newest first: at most `limit`, each with an id
    /// below `before_id` when one is named.
    pub async fn governance_proposals(
        &self,
        before_id: Option<u64>,
        limit: usize,
    ) -> Result<Vec<crate::core::governance::Proposal>, String> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(ChainCommand::GovernanceProposals {
                before_id,
                limit,
                response: tx,
            })
            .await
            .map_err(|_| "chain actor closed".to_string())?;
        rx.await.map_err(|_| "chain actor closed".to_string())
    }

    pub async fn governance_proposal(
        &self,
        id: u64,
    ) -> Result<Option<crate::core::governance::Proposal>, String> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(ChainCommand::GovernanceProposal { id, response: tx })
            .await
            .map_err(|_| "chain actor closed".to_string())?;
        rx.await.map_err(|_| "chain actor closed".to_string())
    }

    pub async fn poa_onboarding_record(
        &self,
        domain_id: u32,
    ) -> Result<crate::registry::poa_onboarding::PoaDomainRecord, String> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(ChainCommand::PoaOnboardingRecord {
                domain_id,
                response: tx,
            })
            .await
            .map_err(|_| "chain actor closed".to_string())?;
        rx.await.map_err(|_| "chain actor closed".to_string())
    }

    pub async fn object_layer_asset_class(
        &self,
        class_id: crate::object_layer::AssetClassId,
    ) -> Option<(crate::object_layer::registry::AssetClass, u128)> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::ObjectLayerAssetClass {
                class_id,
                response: tx,
            })
            .await;
        rx.await.unwrap_or(None)
    }

    pub async fn object_layer_asset(
        &self,
        asset_id: crate::object_layer::AssetId,
    ) -> Option<crate::object_layer::registry::UniqueAsset> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::ObjectLayerAsset {
                asset_id,
                response: tx,
            })
            .await;
        rx.await.unwrap_or(None)
    }

    pub async fn bns_calculate_cost(&self, name: String, duration: u64) -> u64 {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::BnsCalculateCost {
                name,
                duration,
                response: tx,
            })
            .await;
        rx.await.unwrap_or(0)
    }

    pub async fn bns_get_offer(&self, offer_id: u64) -> (Option<crate::bns::NameOffer>, u64) {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::BnsGetOffer {
                offer_id,
                response: tx,
            })
            .await;
        rx.await.unwrap_or((None, 0))
    }

    pub async fn bns_list_offers(
        &self,
        kind: Option<crate::bns::OfferKind>,
        page: Page,
    ) -> Vec<crate::bns::NameOffer> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::BnsListOffers {
                kind,
                page,
                response: tx,
            })
            .await;
        rx.await.unwrap_or_default()
    }

    pub async fn nft_get(&self, id: u64) -> Option<crate::socialfi::types::Nft> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::NftGet { id, response: tx })
            .await;
        rx.await.unwrap_or(None)
    }

    /// One page of what `owner` holds, the newest first.
    pub async fn nft_get_by_owner(
        &self,
        owner: Address,
        page: Page,
    ) -> Vec<crate::socialfi::types::Nft> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::NftGetByOwner {
                owner,
                page,
                response: tx,
            })
            .await;
        rx.await.unwrap_or_default()
    }

    pub async fn nft_get_feed(&self, limit: usize) -> Vec<crate::socialfi::types::Nft> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::NftGetFeed {
                limit,
                response: tx,
            })
            .await;
        rx.await.unwrap_or_default()
    }

    pub async fn market_get_offers(
        &self,
        skip: usize,
        take: usize,
    ) -> Vec<crate::data_market::DataOffer> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::MarketGetOffers {
                skip,
                take,
                response: tx,
            })
            .await;
        rx.await.unwrap_or_default()
    }

    /// Which Pollen asset sells this content, if any. `None` means the
    /// content is not listed and reading it needs no grant.
    pub async fn pollen_asset_for_content(
        &self,
        manifest_id: crate::bud::ContentId,
    ) -> Option<crate::data_market::AssetId> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::PollenAssetForContent {
                manifest_id,
                response: tx,
            })
            .await;
        // A failed round trip reads as "listed" rather than "free": the
        // actor being unreachable is not evidence that content is public,
        // and defaulting the other way would open the paywall whenever the
        // chain task is busy.
        rx.await
            .unwrap_or_else(|_| Some(crate::data_market::AssetId::zero()))
    }

    pub async fn pollen_get_data_assets(
        &self,
        rows: crate::data_market::MarketRows,
    ) -> Vec<crate::data_market::DataAsset> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::PollenGetDataAssets { rows, response: tx })
            .await;
        rx.await.unwrap_or_default()
    }

    pub async fn pollen_get_access_grants(
        &self,
        rows: crate::data_market::MarketRows,
    ) -> Vec<crate::data_market::AccessGrant> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::PollenGetAccessGrants { rows, response: tx })
            .await;
        rx.await.unwrap_or_default()
    }

    pub async fn pollen_get_sale_authorizations(
        &self,
        rows: crate::data_market::MarketRows,
    ) -> Vec<crate::data_market::SaleAuthorization> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::PollenGetSaleAuthorizations { rows, response: tx })
            .await;
        rx.await.unwrap_or_default()
    }

    pub async fn pollen_get_encryption_policies(
        &self,
    ) -> Vec<crate::data_market::EncryptionPolicy> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::PollenGetEncryptionPolicies { response: tx })
            .await;
        rx.await.unwrap_or_default()
    }

    pub async fn pollen_get_purchase_receipts(
        &self,
        rows: crate::data_market::MarketRows,
    ) -> Vec<crate::data_market::PollenPurchaseReceipt> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::PollenGetPurchaseReceipts { rows, response: tx })
            .await;
        rx.await.unwrap_or_default()
    }

    pub async fn budlumxyz_get_app_binding_apps(
        &self,
        page: Page,
    ) -> Vec<crate::settlement::app_binding::AppBindingApp> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::HubGetAppBindingApps { page, response: tx })
            .await;
        rx.await.unwrap_or_default()
    }

    pub async fn budlumxyz_get_apps(&self, page: Page) -> Vec<crate::budlumxyz::types::AppRecord> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::HubGetApps { page, response: tx })
            .await;
        rx.await.unwrap_or_default()
    }
}
/// The most rows of a list one read copies out of the state, and one answer
/// carries.
pub const LIST_ROWS: usize = 1000;

/// Which rows of a list to copy: how many to skip, how many to take.
pub type Page = (usize, usize);

/// One page of `rows` in the order of `key`.
///
/// A list is read on the task that applies blocks, so it copies the rows it
/// answers with and no others: whole tables were cloned for a page of five.
fn page_by<'a, T: Clone + 'a, K: Ord>(
    rows: impl Iterator<Item = &'a T>,
    (skip, take): Page,
    key: impl Fn(&T) -> K,
) -> Vec<T> {
    let mut rows: Vec<&T> = rows.collect();
    rows.sort_by_key(|row| key(row));
    rows.into_iter().skip(skip).take(take).cloned().collect()
}

/// What a reader is told about the state after one block, computed once for
/// that block.
///
/// The settlement summary and the relayer reads name the roots of whole
/// registries. Anyone may ask for them, and each answer hashed every row again
/// on the task that applies blocks. These registries change with a block alone,
/// so the first reader after a block pays and the rest are told.
struct AtTip<T> {
    /// The tip the value was computed on.
    held: Option<(String, T)>,
}

impl<T> Default for AtTip<T> {
    fn default() -> Self {
        Self { held: None }
    }
}

impl<T: Clone> AtTip<T> {
    fn get(&mut self, blockchain: &Blockchain, make: impl FnOnce(&Blockchain) -> T) -> T {
        let tip = blockchain.chain.last().map_or("", |block| &block.hash);
        match &self.held {
            Some((at, value)) if at == tip => value.clone(),
            _ => {
                let value = make(blockchain);
                self.held = Some((tip.to_string(), value.clone()));
                value
            }
        }
    }
}

/// The settlement summary at the tip of `blockchain`.
fn settlement_info(blockchain: &Blockchain) -> serde_json::Value {
    let header = blockchain.build_global_header(None);
    let latest = blockchain
        .state
        .settlement
        .global_headers
        .latest()
        .cloned()
        .or_else(|| blockchain.global_headers.last().cloned());
    let global_height = latest
        .as_ref()
        .map_or(0, |h| h.global_height.saturating_add(1));
    serde_json::json!({
        "globalHeight": global_height,
        "latestGlobalHash": latest
            .as_ref()
            .map(crate::consensus::global_block::GlobalBlockHeader::calculate_hash)
            .map(|hash| format!("0x{hash}")),
        "pendingGlobalHash": format!("0x{}", header.calculate_hash()),
        "domainRegistryRoot": format!("0x{}", hex::encode(header.domain_registry_root)),
        "domainCommitmentRoot": format!("0x{}", hex::encode(header.domain_commitment_root)),
        "bridgeStateRoot": format!("0x{}", hex::encode(header.bridge_state_root)),
        "replayNonceRoot": format!("0x{}", hex::encode(header.replay_nonce_root)),
        "domainCommitmentCount": blockchain.state.settlement.commitments.len(),
        "proofMarketRoot": format!(
            "0x{}",
            hex::encode(blockchain.state.proof_market.root())
        ),
        "proofMarketActiveTasks": blockchain.state.proof_market.active_tasks.len(),
        "proofMarketPendingReceipts": blockchain.state.proof_market.pending_receipts.len(),
        "proofMarketEscrowedCreators": blockchain.state.proof_market.escrowed.len(),
        "appBindingRoot": format!(
            "0x{}",
            hex::encode(blockchain.state.settlement.app_binding.root())
        ),
        "appBindingApplications": blockchain.state.settlement.app_binding.apps.len(),
        "appBindingPayments": blockchain.state.settlement.app_binding.payments.len(),
        "appBindingIntents": blockchain.state.settlement.app_binding.intents.len(),
        "appBindingClaims": blockchain.state.settlement.app_binding.used_messages.len(),
    })
}

/// The relayer roots and the solver report the relayer reads carry.
#[derive(Clone)]
struct RelayerSummary {
    ledger_root: [u8; 32],
    policy_root: [u8; 32],
    concentration: crate::relayer::policy::SolverConcentrationReport,
}

impl RelayerSummary {
    fn of(blockchain: &Blockchain) -> Self {
        let settlement = &blockchain.state.settlement;
        Self {
            ledger_root: settlement.relayer.ledger_root(),
            policy_root: settlement.relayer_policy.root(),
            concentration: settlement.relayer_policy.get_solver_concentration_report(
                crate::relayer::policy::DEFAULT_SOLVER_CONCENTRATION_WARN_BPS,
            ),
        }
    }
}

pub struct ChainActor {
    blockchain: Blockchain,
    rx: mpsc::Receiver<ChainCommand>,
    /// The node's B.U.D. RPC service: the one answer to every
    /// `bud_storage*` method the server declares.
    bud_rpc: crate::bud::rpc::BudRpcService,
    module_tree_root: AtTip<[u8; 32]>,
    settlement_info: AtTip<serde_json::Value>,
    relayer_summary: AtTip<RelayerSummary>,
    intake_digest: AtTip<Result<[u8; 32], String>>,
    /// Where a test holds custody symbol writes; nothing outside tests.
    symbol_write_gate: SymbolWriteGate,
}

/// Set by a test to see a custody symbol write reach the disk step (the
/// sender) and to hold it there (the lock).
#[cfg(test)]
type SymbolWriteGate = Option<(
    std::sync::mpsc::Sender<()>,
    std::sync::Arc<std::sync::Mutex<()>>,
)>;
/// Outside tests there is no gate.
#[cfg(not(test))]
#[derive(Clone, Default)]
struct SymbolWriteGate;

/// Run a custody symbol write, through the test's gate when one is set.
#[cfg(test)]
fn through_symbol_write_gate<T>(gate: &SymbolWriteGate, write: impl FnOnce() -> T) -> T {
    let _held = gate.as_ref().map(|(reached, release)| {
        let _ = reached.send(());
        release
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    });
    write()
}
#[cfg(not(test))]
fn through_symbol_write_gate<T>(_gate: &SymbolWriteGate, write: impl FnOnce() -> T) -> T {
    write()
}

impl ChainActor {
    /// After a successful reorg the old tip's finality
    /// round is dead (0186 invalidated it), but nobody restarted voting - the
    /// node just sat there and the post-fork chain finalized nothing until the
    /// NEXT checkpoint block happened to arrive through `AddBlock`. Resume the
    /// prevote task on the new tip when it is itself a checkpoint height,
    /// mirroring `ValidateAndAddBlock`. Shared by both reorg entry points.
    fn resume_finality_after_reorg(&mut self, outcome: &Result<bool, String>) {
        if !matches!(outcome, Ok(true)) {
            return;
        }
        // The round is the lowest unfinalized checkpoint, not the tip: every
        // node has to vote for the same height or no aggregator ever sees a
        // quorum.
        self.blockchain.start_pending_finality_round();
    }

    pub fn new(blockchain: Blockchain) -> (Self, ChainHandle) {
        let (tx, rx) = mpsc::channel(1000);
        (
            Self {
                blockchain,
                module_tree_root: AtTip::default(),
                rx,
                bud_rpc: crate::bud::rpc::BudRpcService::default(),
                settlement_info: AtTip::default(),
                relayer_summary: AtTip::default(),
                intake_digest: AtTip::default(),
                symbol_write_gate: Default::default(),
            },
            ChainHandle { tx },
        )
    }

    /// Make every custody symbol write say on `reached` that it is about
    /// to touch the disk, then wait for `release`, so a test can hold one
    /// in flight.
    #[cfg(test)]
    pub(crate) fn hold_symbol_writes_on(
        &mut self,
        reached: std::sync::mpsc::Sender<()>,
        release: std::sync::Arc<std::sync::Mutex<()>>,
    ) {
        self.symbol_write_gate = Some((reached, release));
    }

    /// Proof for one account, drawn from the consensus accounts tree the
    /// state root is folded from, with the height it was drawn at.
    ///
    /// The proof verifies against the accounts root a block header commits
    /// to, so a light client can anchor the claim to a finalized block. The
    /// accounts tree is maintained incrementally by the state itself; the
    /// roots of the modules beside it are read once per block.
    fn account_proof(&mut self, addr: &Address) -> AccountProofReply {
        let modules = self
            .module_tree_root
            .get(&self.blockchain, |chain| chain.state.module_tree_root());
        let proof = self.blockchain.state.get_account_proof(addr);
        let opening = self
            .blockchain
            .state
            .get_state_root_accounts_opening_over(modules);
        let height = self.blockchain.state.current_block_height;
        (proof, opening, height)
    }

    /// Height the AI read queries judge deadlines at. It is the height the
    /// executor uses for the same checks, not an epoch guess that is only
    /// right on a chain with 100 blocks per epoch.
    const fn ai_query_height(&self) -> u64 {
        self.blockchain.state.current_block_height
    }

    pub async fn run(mut self) {
        while let Some(cmd) = self.rx.recv().await {
            match cmd {
                ChainCommand::GetHeight(tx) => {
                    let height = self.blockchain.chain.len().saturating_sub(1) as u64;
                    let _ = tx.send(height);
                }
                ChainCommand::GetFinalizedHeight(tx) => {
                    let _ = tx.send(self.blockchain.finalized_height);
                }
                ChainCommand::GetBlock(height, tx) => {
                    let block = self.blockchain.chain.get(height as usize).cloned();
                    let _ = tx.send(block);
                }
                ChainCommand::GetBlocksRange(from, count, tx) => {
                    let run = self.blockchain.servable_blocks(from, count);
                    let fits = crate::network::protocol::blocks_in_one_frame(run);
                    let _ = tx.send(run.get(..fits).unwrap_or(run).to_vec());
                }
                ChainCommand::GetHeadersRange(from, count, tx) => {
                    let run = self.blockchain.servable_blocks(from, count);
                    let _ = tx.send(crate::network::protocol::headers_in_one_frame(run));
                }
                ChainCommand::GetBlockByHash(hash, tx) => {
                    let _ = tx.send(self.blockchain.get_block_by_hash(&hash).cloned());
                }
                ChainCommand::GetBalance(addr, tx) => {
                    let balance = self.blockchain.state.get_balance(&addr);
                    let _ = tx.send(balance);
                }
                ChainCommand::GetNonce(addr, tx) => {
                    let nonce = self.blockchain.state.get_nonce(&addr);
                    let _ = tx.send(nonce);
                }
                ChainCommand::GetAccountProof(addr, tx) => {
                    let bundle = self.account_proof(&addr);
                    let _ = tx.send(Some(bundle));
                }
                ChainCommand::AddTransaction(tx_obj, res_tx) => {
                    let _ = res_tx.send(self.blockchain.add_transaction(tx_obj));
                }
                ChainCommand::EnableAggregator(key, res_tx) => {
                    let _ = res_tx.send(self.blockchain.enable_aggregator(*key));
                }
                ChainCommand::AggObject(envelope, transaction, res_tx) => {
                    let _ = res_tx.send(self.blockchain.receive_object(&envelope, transaction));
                }
                ChainCommand::AggFrame(frame, res_tx) => {
                    let _ = res_tx.send(self.blockchain.receive_frame(&frame));
                }
                ChainCommand::AggTick(res_tx) => {
                    let _ = res_tx.send(self.blockchain.aggregation_tick());
                }
                ChainCommand::AddTransactionBundle(txs, res_tx) => {
                    let _ = res_tx.send(self.blockchain.add_transaction_bundle(txs));
                }
                ChainCommand::ProduceBlock(producer, tx) => {
                    let now = crate::consensus::now_millis();
                    let result = self.blockchain.produce_block_at(producer, now);
                    if result.is_some() {
                        self.blockchain.start_pending_finality_round();
                    }
                    let _ = tx.send(result);
                }
                ChainCommand::ProduceFallbackBlock(tx) => {
                    let result = self.blockchain.produce_fallback_block();
                    if result.is_some() {
                        self.blockchain.start_pending_finality_round();
                    }
                    let _ = tx.send(result);
                }
                ChainCommand::ValidateAndAddBlock(block, res_tx) => {
                    let res = self.blockchain.validate_and_add_block(*block);
                    if res.is_ok() {
                        self.blockchain.start_pending_finality_round();
                    }
                    let _ = res_tx.send(res);
                }
                ChainCommand::GetTransactionByHash(hash, tx) => {
                    let tx_obj = self.blockchain.get_transaction_by_hash(&hash);
                    let _ = tx.send(tx_obj);
                }
                ChainCommand::GetTxReceipt(hash, tx) => {
                    let receipt = self.blockchain.get_transaction_receipt(&hash);
                    let _ = tx.send(receipt);
                }
                ChainCommand::GetFinalityStatus(height, tx) => {
                    let _ = tx.send(self.blockchain.finality_status(height));
                }
                ChainCommand::TxPrecheck(tx_obj, tx) => {
                    let _ = tx.send(self.blockchain.tx_precheck(&tx_obj));
                }
                ChainCommand::GetChainId(tx) => {
                    let _ = tx.send(self.blockchain.chain_id);
                }
                ChainCommand::GetBaseFee(tx) => {
                    let _ = tx.send(self.blockchain.state.base_fee);
                }
                ChainCommand::GetRequiredFee(candidate, tx) => {
                    let _ = tx.send(self.blockchain.state.required_fee(&candidate));
                }
                ChainCommand::GetValidatorSetHash(tx) => {
                    let _ = tx.send(self.blockchain.get_validator_set_hash());
                }
                ChainCommand::GetMempoolSize(tx) => {
                    let _ = tx.send(self.blockchain.mempool.len());
                }
                ChainCommand::MempoolContains(hash, tx) => {
                    let _ = tx.send(self.blockchain.mempool.get(&hash).is_some());
                }
                ChainCommand::GetValidatorAddress(tx) => {
                    // `validator_address`, not `signer`: a key-file validator
                    // has no signer backend, and reading the backend alone
                    // made every such node answer "not a validator" - so it
                    // never voted and the chain never finalized.
                    //
                    // A key file says who this node is, not who may vote. The
                    // devnet's fifth node holds a key from the start and only
                    // joins the set in a later step; while it was not a member
                    // it still voted every checkpoint, and each peer answered
                    // "Voter not in validator set" and charged it bad
                    // behaviour for it. Membership is the state's answer, so
                    // that is what gets reported.
                    let active = self.blockchain.state.get_active_validators();
                    let addr = self
                        .blockchain
                        .consensus()
                        .validator_address()
                        .filter(|address| {
                            active.iter().any(|validator| validator.address == *address)
                        });
                    let _ = tx.send(addr);
                }
                ChainCommand::GetVoteKeyAddress(tx) => {
                    let _ = tx.send(self.blockchain.consensus().validator_address());
                }
                ChainCommand::GetAggregatorState(tx) => {
                    let state = self.blockchain.get_aggregator_state();
                    let _ = tx.send(state);
                }
                ChainCommand::HandleFinalityCert(cert, res_tx) => {
                    let res = self.blockchain.handle_finality_cert(cert);
                    if res.is_ok() {
                        self.blockchain.start_pending_finality_round();
                    }
                    let _ = res_tx.send(res);
                }
                ChainCommand::HandlePrevote(vote, res_tx) => {
                    let result = self.blockchain.handle_prevote(vote);
                    let _ = res_tx.send(result);
                }
                ChainCommand::HandlePrecommit(vote, res_tx) => {
                    let result = self.blockchain.handle_precommit(vote);
                    let _ = res_tx.send(result);
                }
                ChainCommand::VoteIsFromRegisteredValidator {
                    voter_id,
                    auth_msg,
                    auth_sig,
                    signing_msg,
                    sig_bls,
                    response,
                } => {
                    let ok = self.blockchain.vote_is_from_registered_validator(
                        &voter_id,
                        &auth_msg,
                        &auth_sig,
                        &signing_msg,
                        &sig_bls,
                    );
                    let _ = response.send(ok);
                }
                ChainCommand::SignPrevote {
                    epoch,
                    checkpoint_height,
                    checkpoint_hash,
                    voter_id,
                    precommitted,
                    response,
                } => {
                    let result = self
                        .blockchain
                        .check_vote_lock(precommitted.as_ref())
                        .and_then(|()| {
                            self.blockchain.sign_prevote(
                                epoch,
                                checkpoint_height,
                                &checkpoint_hash,
                                &voter_id,
                            )
                        });
                    let _ = response.send(result);
                }
                ChainCommand::SignPrecommit {
                    epoch,
                    checkpoint_height,
                    checkpoint_hash,
                    voter_id,
                    response,
                } => {
                    let result = self.blockchain.sign_precommit(
                        epoch,
                        checkpoint_height,
                        &checkpoint_hash,
                        &voter_id,
                    );
                    let _ = response.send(result);
                }
                ChainCommand::ImportLdfCertificate(cert, res_tx) => {
                    let res = self.blockchain.import_ldf_certificate(*cert);
                    if res.is_ok() {
                        self.blockchain.start_pending_finality_round();
                    }
                    let _ = res_tx.send(res);
                }
                ChainCommand::HandleLdfAttestation(att, res_tx) => {
                    let res = self.blockchain.handle_ldf_attestation(*att);
                    if matches!(res, Ok(Some(_))) {
                        self.blockchain.start_pending_finality_round();
                    }
                    let _ = res_tx.send(res);
                }
                ChainCommand::ProduceLaneBAttestation(height, res_tx) => {
                    let _ = res_tx.send(self.blockchain.produce_lane_b_attestation(height));
                }
                ChainCommand::ProduceDeepLockBridge(res_tx) => {
                    let _ = res_tx.send(self.blockchain.produce_deep_lock_bridge());
                }
                ChainCommand::GatherCarriage(payload, res_tx) => {
                    let _ = res_tx.send(self.blockchain.gather_carriage(*payload));
                }
                ChainCommand::HandleBlockLock(lock, res_tx) => {
                    let _ = res_tx.send(self.blockchain.handle_block_lock(*lock));
                }
                ChainCommand::ProduceBlockLock(res_tx) => {
                    let _ = res_tx.send(self.blockchain.produce_block_lock());
                }
                ChainCommand::SubmitSlashingEvidence(evidence, res_tx) => {
                    let _ = res_tx.send(self.blockchain.submit_slashing_evidence(*evidence));
                }
                ChainCommand::GetRegistryMember(account, role, res_tx) => {
                    let _ =
                        res_tx.send(self.blockchain.state.registry.get(&account, role).cloned());
                }
                ChainCommand::GetRegistryActiveMembers(role, res_tx) => {
                    let members = self.blockchain.state.registry.active_members(role);
                    let first = members.iter().take(LIST_ROWS).copied().cloned().collect();
                    let _ = res_tx.send((members.len(), first));
                }
                ChainCommand::GetDelegations(validator, res_tx) => {
                    let _ = res_tx.send(self.blockchain.state.registry.delegations_for(&validator));
                }
                ChainCommand::GetValidatorProfile(address, res_tx) => {
                    let state = &self.blockchain.state;
                    let _ = res_tx.send(crate::registry::validator_profile::validator_profile(
                        state, &address,
                    ));
                }
                ChainCommand::GetValidatorProfiles(take, res_tx) => {
                    let state = &self.blockchain.state;
                    let _ = res_tx.send((
                        state.validators.len(),
                        crate::registry::validator_profile::validator_profiles(state, take),
                    ));
                }
                ChainCommand::GetWorkMemberProfile(member, res_tx) => {
                    let _ = res_tx.send(crate::registry::validator_profile::work_member_profile(
                        &self.blockchain.state,
                        &member,
                    ));
                }
                ChainCommand::GetDelegationExits(validator, res_tx) => {
                    let _ = res_tx.send(
                        self.blockchain
                            .state
                            .registry
                            .delegation_unbonding_for(&validator),
                    );
                }
                ChainCommand::GetSlashingHistory(res_tx) => {
                    let history = self.blockchain.state.registry.slashing_history();
                    let _ = res_tx.send(history.to_vec());
                }
                ChainCommand::DrainSlashingEvidence(tx) => {
                    let _ = tx.send(self.blockchain.drain_local_slashing_evidence());
                }
                ChainCommand::CleanupMempool(tx) => {
                    let removed = self.blockchain.mempool.cleanup_expired();
                    let _ = tx.send(removed);
                }
                ChainCommand::TryReorg(fork, res_tx) => {
                    let outcome = self.blockchain.try_reorg(fork);
                    // After a successful reorg the old tip's
                    // finality round is dead (0186 invalidated it), but nobody
                    // restarted voting - the node just sat there and the post-
                    // fork chain finalized nothing until the NEXT checkpoint
                    // block happened to arrive through AddBlock. Resume the
                    // prevote task on the new tip when it is itself a
                    // checkpoint height, mirroring ValidateAndAddBlock.
                    if matches!(outcome, Ok(true)) {
                        self.blockchain.start_pending_finality_round();
                    }
                    let _ = res_tx.send(outcome);
                }
                ChainCommand::TryReorgSuffix(suffix, res_tx) => {
                    let outcome = self.blockchain.try_reorg_suffix(suffix);
                    self.resume_finality_after_reorg(&outcome);
                    let _ = res_tx.send(outcome);
                }
                ChainCommand::GetChainInfo(tx) => {
                    let info = format!(
                        "Height: {}, BaseFee: {}, Mempool: {}",
                        self.blockchain.chain.len(),
                        self.blockchain.state.base_fee,
                        self.blockchain.mempool.len()
                    );
                    let _ = tx.send(info);
                }
                ChainCommand::GetLocator(tx) => {
                    let _ = tx.send(self.blockchain.get_locator());
                }
                ChainCommand::FindCommonHeight(locator, tx) => {
                    let _ = tx.send(self.blockchain.find_common_height(&locator));
                }
                ChainCommand::GetLdfCertificate(height, tx) => {
                    let _ = tx.send(self.blockchain.get_ldf_certificate(height));
                }
                ChainCommand::GetFinalityCert(height, tx) => {
                    let _ = tx.send(self.blockchain.stored_finality_cert(height));
                }
                ChainCommand::GetPqStageObservation(stage, height, tx) => {
                    let res = self.blockchain.pq_stage_observation(stage, height);
                    let _ = tx.send(res);
                }
                ChainCommand::GetQuantumView(tx) => {
                    let _ = tx.send(self.blockchain.quantum_view());
                }
                ChainCommand::ChainRead(ChainReader(read)) => read(&self.blockchain),
                ChainCommand::BudRead(BudReader(read)) => read(&self.blockchain.state.bud),
                ChainCommand::SubmitLanes(messages, from, reply) => {
                    let became = self.blockchain.submit_lane_messages(&messages, from);
                    let _ = reply.send(
                        became
                            .iter()
                            .any(crate::bud::lane::pool::Admission::is_false),
                    );
                }
                ChainCommand::CheckLanes(reply) => {
                    let _ = reply.send(self.blockchain.check_lane_pool());
                }
                ChainCommand::LaneRpc(method, params, reply) => {
                    let _ = reply.send(crate::bud::lane::rpc::answer(
                        &mut self.blockchain,
                        method,
                        &params,
                    ));
                }
                ChainCommand::BudKeepObject {
                    object,
                    account,
                    reply,
                } => {
                    let now_sec = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    let _ = reply.send(self.bud_rpc.keep_object(*object, account, now_sec));
                }
                ChainCommand::GetBudObjectRecord(key, tx) => {
                    // A shared borrow: the lookup cannot write the registry.
                    let registry = &self.blockchain.state.bud;
                    let record = registry.object(&key).map(|entry| entry.record.clone());
                    let _ = tx.send(record);
                }
                ChainCommand::GetBud(query, tx) => {
                    let query = match query {
                        crate::bud::registry::BudQuery::Grant(tag) => {
                            crate::bud::registry::BudQuery::GrantAt(
                                tag,
                                self.blockchain.state.epoch_index,
                            )
                        }
                        other => other,
                    };
                    let _ = tx.send(self.blockchain.state.bud.query_json(&query));
                }
                ChainCommand::BudRpc {
                    method,
                    params,
                    reply,
                } => {
                    let now_sec = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    let view = crate::bud::rpc::BudRpcView {
                        registry: &self.blockchain.state.bud,
                        nfts: Some(&self.blockchain.state.nft_registry),
                        epoch: self.blockchain.state.epoch_index,
                        accounts: Some((&self.blockchain.state, self.blockchain.chain_id)),
                    };
                    // The handle is the RPC server's door: only the methods
                    // the public RPC serves pass. The upload sessions and the
                    // custody streams stay with the node-local gateway.
                    let res = if crate::bud::BUD_RPC_METHODS.contains(&method.as_str()) {
                        let source = self.blockchain.bud_symbol_source();
                        self.bud_rpc
                            .handle_in(&method, &params, view, &source, now_sec)
                    } else if crate::bud::BUD_LOCAL_METHODS.contains(&method.as_str()) {
                        Err(format!("`{method}` is node-local and not served here"))
                    } else {
                        Err(format!("unknown B.U.D. RPC method `{method}`"))
                    };
                    let _ = reply.send(res);
                }
                ChainCommand::GetBudNfts(nfts, tx) => {
                    let values = nfts
                        .into_iter()
                        .map(|nft| {
                            self.blockchain
                                .state
                                .bud
                                .query_json(&crate::bud::registry::BudQuery::Nft(nft))
                        })
                        .collect();
                    let _ = tx.send(values);
                }
                ChainCommand::BudTakeDeliveries(coder_free, reply) => {
                    let now_sec = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    let due = self.bud_rpc.take_deliveries(
                        &self.blockchain.state.bud,
                        coder_free,
                        now_sec,
                    );
                    let _ = reply.send(due);
                }
                ChainCommand::BudFailDelivery { upload, reason } => {
                    let now_sec = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    self.bud_rpc.fail_delivery(&upload, reason, now_sec);
                }
                ChainCommand::BudSpoolWork { done, free, reply } => {
                    let now_sec = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    let state = &self.blockchain.state;
                    let job = self.bud_rpc.spool_work(
                        &state.bud,
                        state.epoch_index,
                        (done.map(|d| *d), free),
                        now_sec,
                    );
                    let _ = reply.send(job);
                }
                ChainCommand::BudSetGateway(settings) => self.bud_rpc.set_gateway(settings),
                ChainCommand::BudVolumeWork {
                    gateway,
                    done,
                    free,
                    reply,
                } => {
                    let now_sec = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    let source = self.blockchain.bud_symbol_source();
                    let work = self.bud_rpc.volume_work(
                        &self.blockchain.state,
                        *gateway.as_bytes(),
                        (done.map(|d| *d), free),
                        &source,
                        now_sec,
                    );
                    let _ = reply.send(VolumeRound {
                        work,
                        chain_id: self.blockchain.chain_id,
                        nonce: self.blockchain.state.get_nonce(&gateway),
                        height: self.blockchain.chain.len().saturating_sub(1) as u64,
                        base_fee: self.blockchain.state.base_fee,
                    });
                }
                ChainCommand::BudReportDelivery { push, outcome } => {
                    let now_sec = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    self.bud_rpc.report_delivery(&push, outcome, now_sec);
                }
                ChainCommand::BudStoreVerifiedSymbols {
                    holder,
                    object,
                    segment,
                    items,
                    persist,
                    reply,
                } => {
                    // The flush of a share this node keeps is an fsync per
                    // batch. Run here, it held the actor for every push of a
                    // large object, and every other command waited behind
                    // it: on the B.U.D. nightly the holders of a 4 GiB
                    // object answered no sync request for minutes and the
                    // pushing node banned them. The actor verifies;
                    // a blocking task writes and flushes, and the
                    // caller's answer still waits for the flush, so no
                    // receipt is signed for a share that is not on disk. A
                    // share kept on disk is not cached as well.
                    let store = self.blockchain.storage.clone().filter(|_| persist);
                    if let Some(store) = store {
                        match self
                            .blockchain
                            .admit_bud_symbols_for_store(&holder, &object, segment, &items)
                        {
                            Err(e) => {
                                let _ = reply.send(Err(e));
                            }
                            Ok((live_key, accepted)) => {
                                let gate = self.symbol_write_gate.clone();
                                tokio::task::spawn_blocking(move || {
                                    let res = through_symbol_write_gate(&gate, || {
                                        store.put_bud_verified_symbols(
                                            &holder, &live_key, segment, &accepted,
                                        )
                                    })
                                    .map(|()| accepted.len())
                                    .map_err(|e| {
                                        format!("failed to persist verified symbols: {e}")
                                    });
                                    let _ = reply.send(res);
                                });
                            }
                        }
                    } else {
                        let res = self
                            .blockchain
                            .admit_bud_symbols(&holder, &object, segment, &items, false);
                        let _ = reply.send(res);
                    }
                }
                ChainCommand::BudGetSymbols {
                    holder,
                    object,
                    segment,
                    first_esi,
                    count,
                    reply,
                } => {
                    let res = self
                        .blockchain
                        .fetch_verified_bud_symbol_page(&holder, &object, segment, first_esi, count)
                        .map(|(symbol_size, roots, items)| BudSymbolPage {
                            symbol_size,
                            roots,
                            items,
                        });
                    let _ = reply.send(res);
                }
                ChainCommand::BudDutyView { node, reply } => {
                    let _ = reply.send(self.blockchain.bud_duty_view(&node));
                }
                ChainCommand::ValidatorPeerId(owner, reply) => {
                    let record = self
                        .blockchain
                        .state
                        .validator_directory
                        .get(&Address(owner));
                    let _ = reply.send(record.map(|r| r.peer_id));
                }
                ChainCommand::RelayOffers(reply) => {
                    let offers = self
                        .blockchain
                        .state
                        .validator_directory
                        .relays()
                        .filter_map(|r| {
                            Some((r.peer_id, r.relay_offer.as_ref()?.multiaddrs.clone()))
                        })
                        .collect();
                    let _ = reply.send(offers);
                }
                ChainCommand::GetValidatorDirectory(query, tx) => {
                    let state = &self.blockchain.state;
                    let result = if matches!(
                        query,
                        crate::validators::DirectoryQuery::One(owner)
                            if state.validators.contains_key(&owner)
                                && state.validator_directory.get(&owner).is_none()
                    ) {
                        Err(
                            "validator directory has not been populated for existing validators"
                                .into(),
                        )
                    } else {
                        Ok(state.validator_directory.query_json(query))
                    };
                    let _ = tx.send(result);
                }
                ChainCommand::GetPqSealedHeights(live, tx) => {
                    let res = self.blockchain.pq_sealed_heights(live);
                    let _ = tx.send(res);
                }
                ChainCommand::GetStateRoot(height, tx) => {
                    let res = self.blockchain.get_state_root(height);
                    let _ = tx.send(res);
                }
                #[cfg(test)]
                ChainCommand::AddBalance(addr, amount, tx) => {
                    let res = self.blockchain.credit_development_account(&addr, amount);
                    let _ = tx.send(res);
                }
                #[cfg(test)]
                ChainCommand::FundDevelopmentAccount(addr, tx) => {
                    let res = self.blockchain.fund_development_account(&addr);
                    let _ = tx.send(res);
                }
                ChainCommand::GetStateSnapshotData(height, tx) => {
                    let res = self.blockchain.get_state_snapshot(height);
                    let _ = tx.send(res);
                }
                ChainCommand::GetFact(id, tx) => {
                    let _ = tx.send(crate::settlement::binding_proof::fact_json(
                        &self.blockchain.state,
                        &id,
                    ));
                }
                ChainCommand::GetBoundAccounts(hub, tx) => {
                    // A shared borrow: the lookup cannot write the registry.
                    let identity = &self.blockchain.state.identity;
                    let _ = tx.send(crate::registry::account_binding::bindings_json(
                        identity.account_bindings(),
                        self.blockchain.chain_id,
                        &hub,
                    ));
                }
                ChainCommand::GetBundle(id, tx) => {
                    let _ = tx.send(crate::settlement::bundle::bundle_json(
                        &self.blockchain.state,
                        &id,
                    ));
                }
                ChainCommand::GetContentMirrors(object, tx) => {
                    let _ = tx.send(crate::settlement::content_facts::mirrors_json(
                        &self.blockchain.state,
                        &object,
                    ));
                }
                ChainCommand::GetSwap(id, tx) => {
                    let _ = tx.send(crate::settlement::swap::swap_json(
                        &self.blockchain.state,
                        &id,
                    ));
                }
                ChainCommand::GetOutboundMessages(target, tx) => {
                    let _ = tx.send(crate::settlement::outbox::outbound_json(
                        &self.blockchain.state,
                        target,
                    ));
                }
                ChainCommand::GetLdfCheckpointProof(height, tx) => {
                    let _ = tx.send(self.blockchain.ldf_checkpoint_proof(height));
                }
                ChainCommand::GetLdfRotationProof(after, tx) => {
                    let _ = tx.send(self.blockchain.ldf_rotation_proof(after));
                }
                ChainCommand::GetModuleProof {
                    tag,
                    height,
                    response,
                } => {
                    let _ = response.send(self.blockchain.module_proof(&tag, height));
                }
                ChainCommand::GetLdfTrust(tx) => {
                    let _ = tx.send(self.blockchain.ldf_trust());
                }
                ChainCommand::GetLaneStatus(tx) => {
                    let height = self.blockchain.chain.len() as u64;
                    let _ = tx.send(crate::settlement::hub_gate::lane_status(
                        &self.blockchain.state,
                        self.blockchain.chain_id,
                        height,
                    ));
                }
                ChainCommand::GetHeirAnchor(tx) => {
                    let _ = tx.send(self.blockchain.heir_anchor());
                }
                ChainCommand::GetLaneFamilyShared(tx) => {
                    let height = self.blockchain.chain.len() as u64;
                    let _ = tx.send(
                        self.blockchain
                            .state
                            .settlement
                            .ldf
                            .lane_family_shared(height),
                    );
                }
                ChainCommand::GetAuthPolicy(address, tx) => {
                    // A shared borrow: the lookup cannot write the registry.
                    let policies = &self.blockchain.state.auth_policies;
                    let _ = tx.send(policies.policy(&address).cloned());
                }
                ChainCommand::GetLdfExportProof(height, profile, tx) => {
                    let _ = tx.send(self.blockchain.ldf_export_proof(height, profile));
                }
                ChainCommand::GetPendingDeliveries(domain, tx) => {
                    let _ = tx.send(crate::settlement::delivery::pending_deliveries_json(
                        &self.blockchain.state,
                        self.blockchain.chain_id,
                        domain,
                    ));
                }
                ChainCommand::GetDomainEvents(domain, height, tx) => {
                    let _ = tx.send(crate::cross_domain::hub_events::EventList::read(
                        &self.blockchain.state,
                        domain,
                        height,
                    ));
                }
                ChainCommand::GetSettlementInfo(tx) => {
                    let info = self.settlement_info.get(&self.blockchain, settlement_info);
                    let _ = tx.send(info);
                }
                ChainCommand::GetGlobalHeader(height, tx) => {
                    let header = self.blockchain.global_header(height);
                    let _ = tx.send(header);
                }
                ChainCommand::GetConsensusSentry(tx) => {
                    let sentry = self.blockchain.state.bridge_state.consensus_sentry.clone();
                    let _ = tx.send(sentry);
                }
                ChainCommand::GetUniversalDomains(tx) => {
                    let catalog = crate::unification::UniversalDomainCatalog::from_chain_state(
                        &self.blockchain.state,
                    );
                    let _ = tx.send(catalog);
                }
                ChainCommand::GetFinalityCertificate(checkpoint_height, tx) => {
                    let tip = self.blockchain.chain.last().map_or(0, |b| b.index);
                    let cert = match checkpoint_height {
                        Some(h) if h > tip => None,
                        Some(h) => self
                            .blockchain
                            .state
                            .settlement
                            .universal_finality_certificate(h),
                        None => self
                            .blockchain
                            .state
                            .settlement
                            .universal_finality_certificate(tip),
                    };
                    let _ = tx.send(cert);
                }
                ChainCommand::GetDomainCommitments(tx) => {
                    // Public RPC (`bud_getDomainCommitments`) reads canonical
                    // in-block settlement commitments only; node-local Gardens
                    // stay private to the node operator.
                    let _ = tx.send(
                        self.blockchain
                            .state
                            .settlement
                            .commitments
                            .get_first(LIST_ROWS),
                    );
                }
                ChainCommand::GetConsensusDomains(tx) => {
                    // Public RPC (`bud_getConsensusDomains`) reads canonical
                    // in-block domains only.
                    let _ = tx.send(self.blockchain.state.settlement.domains.domains());
                }
                ChainCommand::GetConsensusDomain(domain_id, tx) => {
                    let state = &self.blockchain.state;
                    let domains = &state.settlement.domains;
                    let _ = tx.send(domains.get(domain_id).map(|domain| DomainView {
                        domain: domain.clone(),
                        signer_set_changes: domains.signer_set_changes(domain_id),
                        admitted: state.poa_admission(domain_id),
                        zk_state: state.settlement.proof_claims.standing_state(domain),
                        quantum_class: domains.quantum_class(domain).as_str(),
                        observed_schemes: domains.observed(domain_id).summary(),
                    }));
                }
                ChainCommand::GetAppBindingPaymentProof(payment_id, tx) => {
                    let _ = tx.send(self.blockchain.app_binding_payment_proof(&payment_id));
                }
                ChainCommand::GetRestakedValidators(tx) => {
                    let state = &self.blockchain.state;
                    let rows = state
                        .settlement
                        .shared_security
                        .validators
                        .values()
                        .cloned()
                        .collect();
                    let weights = state
                        .validators
                        .values()
                        .filter(|v| v.restaked_weight > 0)
                        .map(|v| (v.address, v.restaked_weight))
                        .collect();
                    let _ = tx.send((rows, weights));
                }
                ChainCommand::GetAppBindingApplication(app_binding_id, tx) => {
                    let _ = tx.send(
                        self.blockchain
                            .state
                            .settlement
                            .app_binding
                            .get(&app_binding_id)
                            .cloned(),
                    );
                }
                ChainCommand::GetCrossDomainMessage(message_id, tx) => {
                    let _ = tx.send(
                        self.blockchain
                            .state
                            .message_registry
                            .get(&message_id)
                            .cloned(),
                    );
                }
                ChainCommand::GetBridgeTransfer(message_id, tx) => {
                    let _ = tx.send(
                        self.blockchain
                            .state
                            .bridge_state
                            .get_transfer(&message_id)
                            .cloned(),
                    );
                }
                ChainCommand::GetRelayerStatus(message_id, tx) => {
                    let summary = self
                        .relayer_summary
                        .get(&self.blockchain, RelayerSummary::of);
                    let relayer = &self.blockchain.state.settlement.relayer;
                    let pending = message_id.and_then(|id| relayer.pending_relay(&id));
                    let record = message_id.and_then(|id| relayer.ledger.get_record(&id));
                    let _ = tx.send(serde_json::json!({
                        "messageId": message_id.map(|id| format!("0x{}", hex::encode(id))),
                        "pendingCount": relayer.pending_count(),
                        "relayedCount": relayer.relayed_count(),
                        "ledgerRoot": format!("0x{}", hex::encode(summary.ledger_root)),
                        "pending": pending,
                        "record": record,
                        "solverConcentration": summary.concentration,
                    }));
                }
                ChainCommand::GetRelayerIntent(intent_id, tx) => {
                    let summary = self
                        .relayer_summary
                        .get(&self.blockchain, RelayerSummary::of);
                    let policy = &self.blockchain.state.settlement.relayer_policy;
                    let intent = policy.intents.get(&intent_id);
                    let bids = policy.bids.get(&intent_id);
                    let escrowed = policy.escrowed.get(&intent_id).copied();
                    let settlement = policy.settlements.get(&intent_id);
                    let _ = tx.send(serde_json::json!({
                        "intentId": format!("0x{}", hex::encode(intent_id)),
                        "found": intent.is_some() || bids.is_some() || settlement.is_some(),
                        "intent": intent,
                        "bids": bids,
                        "escrowed": escrowed,
                        "settlement": settlement,
                        "settled": policy.settled_intents.contains(&intent_id),
                        "policyRoot": format!("0x{}", hex::encode(summary.policy_root)),
                    }));
                }
                ChainCommand::GetSovereignTemplate(domain_id, tx) => {
                    let _ = tx.send(crate::settlement::domains::sovereign_template_view(
                        &self.blockchain.state,
                        domain_id,
                    ));
                }
                ChainCommand::GetSovereignAuditRoots(domain_id, (from, to), res_tx) => {
                    let _ = res_tx.send(self.blockchain.sovereign_audit_roots(domain_id, from, to));
                }
                ChainCommand::ValidateSovereignAuditExport(bundle, res_tx) => {
                    let _ = res_tx.send(
                        self.blockchain
                            .validate_sovereign_audit_export(bundle.as_ref()),
                    );
                }
                #[cfg(test)]
                ChainCommand::SubmitDomainCommitment(commitment, res_tx) => {
                    let _ = res_tx.send(self.blockchain.submit_domain_commitment(commitment));
                }
                ChainCommand::GetExternalDomainProfile(key, res_tx) => {
                    let _ = res_tx.send(self.blockchain.external_domain_profile(&key));
                }
                ChainCommand::GetExternalDomainProfiles(res_tx) => {
                    let _ = res_tx.send(self.blockchain.external_domain_profiles());
                }
                ChainCommand::GetDomainCommitment(domain, height, res_tx) => {
                    let view = self.blockchain.domain_commitment_view(domain, height);
                    let _ = res_tx.send(view);
                }
                ChainCommand::GetBridgeGuard(domain, res_tx) => {
                    let _ = res_tx.send(self.blockchain.bridge_guard_view(domain));
                }
                ChainCommand::GetExternalIntakeDigest(res_tx) => {
                    let digest = self.intake_digest.get(&self.blockchain, |blockchain| {
                        blockchain.state.settlement.external_intake_digest()
                    });
                    let _ = res_tx.send(digest);
                }
                ChainCommand::GetExternalQuorumRound(key, height, res_tx) => {
                    let _ = res_tx.send(self.blockchain.external_quorum_round(&key, height));
                }
                ChainCommand::GetExternalQuorumRounds(key, res_tx) => {
                    let _ = res_tx.send(self.blockchain.external_quorum_rounds(&key));
                }
                ChainCommand::GetExternalDomainRegistration(key, res_tx) => {
                    let _ = res_tx.send(self.blockchain.external_domain_registration(&key));
                }
                ChainCommand::GetAiModel(id, res_tx) => {
                    let res = self.blockchain.state.ai_registry.models.get(&id).cloned();
                    let _ = res_tx.send(res);
                }
                ChainCommand::GetAiOutcome(id, res_tx) => {
                    let res = self.blockchain.state.ai_registry.outcomes.get(&id).cloned();
                    let _ = res_tx.send(res);
                }
                ChainCommand::GetAiOpenRequests(res_tx) => {
                    let height = self.ai_query_height();
                    let registry = &self.blockchain.state.ai_registry;
                    let res = registry
                        .requests
                        .values()
                        .filter(|r| !registry.outcomes.contains_key(&r.request_id))
                        .filter(|r| r.deadline_block >= height)
                        .take(256)
                        .cloned()
                        .collect();
                    let _ = res_tx.send(res);
                }
                ChainCommand::GetAiFeeReclaimStatus(id, res_tx) => {
                    let current_block = self.ai_query_height();
                    let res = self
                        .blockchain
                        .state
                        .ai_registry
                        .check_reclaimable(&id, current_block);
                    let _ = res_tx.send(res);
                }
                ChainCommand::GetAiEquivocationStatus(request_id, verifier, res_tx) => {
                    let has_equivocated = self
                        .blockchain
                        .state
                        .ai_registry
                        .has_equivocated(&request_id, &verifier);
                    let _ = res_tx.send(has_equivocated);
                }
                ChainCommand::GetAiCancelStatus(request_id, res_tx) => {
                    let is_cancelled = self.blockchain.state.ai_registry.is_cancelled(&request_id);
                    let _ = res_tx.send(is_cancelled);
                }
                ChainCommand::GetAiDisputeStatus(request_id, verifier, res_tx) => {
                    let current_block = self.ai_query_height();
                    let status = self.blockchain.state.ai_registry.get_dispute_status(
                        &request_id,
                        &verifier,
                        current_block,
                    );
                    let _ = res_tx.send(status);
                }
                ChainCommand::GetAiVerifierStake(verifier, res_tx) => {
                    let info = self
                        .blockchain
                        .state
                        .ai_registry
                        .get_verifier_stake_info(&verifier);
                    let _ = res_tx.send(info);
                }
                ChainCommand::GetAiCallbackQueue(callback_address, res_tx) => {
                    let events = self
                        .blockchain
                        .state
                        .ai_registry
                        .get_callback_queue(&callback_address);
                    let _ = res_tx.send(events);
                }
                ChainCommand::GetAiExecutionProof {
                    request_id,
                    verifier,
                    response: res_tx,
                } => {
                    let proof = self
                        .blockchain
                        .state
                        .ai_registry
                        .get_execution_proof(&request_id, &verifier)
                        .cloned();
                    let _ = res_tx.send(proof);
                }
                ChainCommand::GetAiVerifierQos {
                    verifier,
                    response: res_tx,
                } => {
                    let qos = self
                        .blockchain
                        .state
                        .ai_registry
                        .get_verifier_qos(&verifier)
                        .cloned();
                    let _ = res_tx.send(qos);
                }
                ChainCommand::GetAiVerifiersByReliability(res_tx) => {
                    let ranking = self.blockchain.state.ai_registry.verifiers_by_reliability();
                    let first = ranking.iter().take(LIST_ROWS).copied().cloned().collect();
                    let _ = res_tx.send((ranking.len(), first));
                }
                ChainCommand::GetAiAgentPayment {
                    payment_id,
                    response: res_tx,
                } => {
                    let payment = self
                        .blockchain
                        .state
                        .ai_registry
                        .get_agent_payment(&payment_id)
                        .cloned();
                    let _ = res_tx.send(payment);
                }
                ChainCommand::GetAiAgentPayments {
                    agent,
                    direction,
                    take,
                    response: res_tx,
                } => {
                    let payments = match direction {
                        AiPaymentDirection::From => self
                            .blockchain
                            .state
                            .ai_registry
                            .payments_from_agent(&agent),
                        AiPaymentDirection::To => {
                            self.blockchain.state.ai_registry.payments_to_agent(&agent)
                        }
                    };
                    let page = payments.iter().take(take).copied().cloned().collect();
                    let _ = res_tx.send((payments.len(), page));
                }
                ChainCommand::GetAiVerifierWhitelist(res_tx) => {
                    let whitelist: Vec<_> = self
                        .blockchain
                        .state
                        .ai_registry
                        .get_whitelisted_verifiers()
                        .iter()
                        .cloned()
                        .collect();
                    let _ = res_tx.send(whitelist);
                }
                ChainCommand::GetAiAgentReputation { agent, response } => {
                    let rep = self
                        .blockchain
                        .state
                        .ai_registry
                        .get_agent_reputation(&agent)
                        .cloned();
                    let _ = response.send(rep);
                }
                ChainCommand::GetAiAgentRanking(res_tx) => {
                    let mut ranking = self
                        .blockchain
                        .state
                        .ai_registry
                        .agents_by_trust_score_permyriad();
                    let count = ranking.len();
                    ranking.truncate(LIST_ROWS);
                    let _ = res_tx.send((count, ranking));
                }
                ChainCommand::GetPruneStatus(res_tx) => {
                    let height = self.blockchain.chain.len() as u64;
                    let finalized = self.blockchain.finalized_height;
                    let mobile_mode = self
                        .blockchain
                        .pruning_manager
                        .as_ref()
                        .is_some_and(|pm| pm.min_blocks_to_keep < 1000);
                    let res = serde_json::json!({
                        "current_height": height,
                        "finalized_height": finalized,
                        "mobile_mode": mobile_mode,
                        "bodies_pruned_through": self.blockchain.bodies_pruned_through(),
                        "snapshot_dir": self.blockchain.pruning_manager.as_ref().map(|pm| pm.snapshot_dir.clone()),
                    });
                    let _ = res_tx.send(res);
                }
                ChainCommand::RequestPrune(min_blocks, res_tx) => {
                    let _ = res_tx.send(self.blockchain.prune_old_bodies(min_blocks));
                }
                #[cfg(test)]
                ChainCommand::BuildGlobalHeader(res_tx) => {
                    let header = self.blockchain.build_global_header(None);
                    let _ = res_tx.send(Ok(header));
                }
                ChainCommand::GetDomainHeight(domain_id, res_tx) => {
                    let res = self
                        .blockchain
                        .state
                        .settlement
                        .domains
                        .get(domain_id)
                        .map(|d| d.last_committed_height)
                        .ok_or_else(|| format!("Domain {domain_id} not found"));
                    let _ = res_tx.send(res);
                }
                #[cfg(test)]
                ChainCommand::SealGlobalHeader(res_tx) => {
                    let _ = res_tx.send(self.blockchain.seal_global_header(None));
                }
                ChainCommand::GetGlobalHeaderProof(global_height, res_tx) => {
                    let _ = res_tx.send(self.blockchain.global_header_proof(global_height));
                }
                ChainCommand::FlushStorage(res_tx) => {
                    let res = self.blockchain.storage.as_ref().map_or(Ok(0), |storage| {
                        storage.flush_batch().map_err(|e| e.to_string())
                    });
                    let _ = res_tx.send(res);
                }
                ChainCommand::BnsResolve { name, response } => {
                    let _ = response.send(
                        self.blockchain
                            .state
                            .bns_registry
                            .resolve(&name, self.blockchain.state.epoch_index),
                    );
                }
                ChainCommand::BnsResolveFull { name, response } => {
                    let _ = response.send(
                        self.blockchain
                            .state
                            .bns_registry
                            .resolve_full(&name, self.blockchain.state.epoch_index),
                    );
                }
                ChainCommand::BnsResolveContent { name, response } => {
                    let state = &self.blockchain.state;
                    let epoch = state.epoch_index;
                    let source = self.blockchain.bud_symbol_source();
                    let view =
                        crate::bns::BudBnsResolver::binding(&state.bns_registry, &name, epoch).map(
                            |binding| {
                                let content = binding.content_ref;
                                let bytes = crate::bns::BudBnsResolver::resolve_via_bud_view(
                                    &state.bns_registry,
                                    &state.bud,
                                    &source,
                                    &name,
                                    epoch,
                                    &crate::bns::bud::BnsViewAccess::default(),
                                )
                                .map_err(|e| e.to_string());
                                (content, bytes)
                            },
                        );
                    let _ = response.send(view);
                }
                ChainCommand::BnsResolveSubdomain {
                    parent,
                    label,
                    response,
                } => {
                    let _ = response.send(self.blockchain.state.bns_registry.resolve_subdomain(
                        &parent,
                        &label,
                        self.blockchain.state.epoch_index,
                    ));
                }
                ChainCommand::BnsResolveSubdomainContent {
                    parent,
                    label,
                    response,
                } => {
                    let _ = response.send(
                        self.blockchain
                            .state
                            .bns_registry
                            .resolve_subdomain_content(
                                &parent,
                                &label,
                                self.blockchain.state.epoch_index,
                            ),
                    );
                }
                ChainCommand::BnsReverseResolve { address, response } => {
                    let _ = response.send(
                        self.blockchain
                            .state
                            .bns_registry
                            .reverse_resolve(&address, self.blockchain.state.epoch_index),
                    );
                }
                ChainCommand::BnsGetRecords { name, response } => {
                    let _ = response.send(
                        self.blockchain
                            .state
                            .bns_registry
                            .get_records(&name, self.blockchain.state.epoch_index),
                    );
                }
                ChainCommand::BnsListSubdomains {
                    parent_name,
                    response,
                } => {
                    let _ = response.send(
                        self.blockchain
                            .state
                            .bns_registry
                            .list_subdomains(&parent_name, self.blockchain.state.epoch_index),
                    );
                }
                ChainCommand::BnsListNamesByOwner { owner, response } => {
                    let _ = response.send(
                        self.blockchain
                            .state
                            .bns_registry
                            .list_names_by_owner(&owner, self.blockchain.state.epoch_index),
                    );
                }
                ChainCommand::BnsProveNameAt {
                    name,
                    height,
                    response,
                } => {
                    let _ = response.send(self.blockchain.prove_name_at(&name, height));
                }
                ChainCommand::BnsProveName { name, response } => {
                    let _ = response.send(
                        self.blockchain
                            .state
                            .bns_registry
                            .prove_name(&name, self.blockchain.state.epoch_index),
                    );
                }
                ChainCommand::SchemeRegistry { response } => {
                    // A shared borrow: the registry is copied out, never written.
                    let registry = &self.blockchain.state.scheme_registry;
                    let _ = response.send(registry.clone());
                }
                ChainCommand::IdentityResolve { subject, response } => {
                    // The epoch travels with the record so liveness is
                    // answered at the height the read happened on, not at
                    // whatever `now` the RPC layer later believes in.
                    let record = self
                        .blockchain
                        .state
                        .identity
                        .record(&subject)
                        .cloned()
                        .map(|record| (record, self.blockchain.state.epoch_index));
                    let _ = response.send(record);
                }
                ChainCommand::IdentityCredential {
                    credential_id,
                    response,
                } => {
                    let answer = self
                        .blockchain
                        .state
                        .identity
                        .credential(&credential_id)
                        .cloned()
                        .map(|credential| {
                            let verdict = self
                                .blockchain
                                .state
                                .identity
                                .is_credential_valid(
                                    &credential_id,
                                    self.blockchain.state.epoch_index,
                                )
                                .map_err(|e| e.to_string());
                            (credential, verdict)
                        });
                    let _ = response.send(answer);
                }
                ChainCommand::IdentityVerifyPresentation {
                    receipt,
                    requester,
                    document,
                    response,
                } => {
                    let checked = crate::registry::check_receipt_at(
                        crate::registry::StatementCheck {
                            schemes: &self.blockchain.state.scheme_registry,
                            policies: &self.blockchain.state.auth_policies,
                            chain_id: self.blockchain.chain_id,
                        },
                        &self.blockchain.state.identity,
                        &receipt,
                        &requester,
                        document,
                        self.blockchain.state.epoch_index,
                    );
                    match checked {
                        Err(e) => {
                            let _ = response.send(Err(e.to_string()));
                        }
                        // Up to about a million hashes, and none of them
                        // reads the chain: a caller that repeats a good
                        // receipt must not hold the block path with them.
                        Ok(unread) => {
                            let unread: crate::registry::identity_fill::UnreadDocument = unread;
                            tokio::task::spawn_blocking(move || {
                                let _ = response.send(unread.read().map_err(|e| e.to_string()));
                            });
                        }
                    }
                }
                ChainCommand::ObjectLayerCharter {
                    domain_id,
                    response,
                } => {
                    let _ = response.send(
                        self.blockchain
                            .state
                            .settlement
                            .object_layer
                            .charters
                            .get(&domain_id)
                            .cloned(),
                    );
                }
                ChainCommand::GovernanceProposals {
                    before_id,
                    limit,
                    response,
                } => {
                    let _ = response.send(
                        self.blockchain
                            .state
                            .governance
                            .proposals
                            .iter()
                            .rev()
                            .filter(|p| before_id.is_none_or(|before| p.id < before))
                            .take(limit)
                            .cloned()
                            .collect(),
                    );
                }
                ChainCommand::GovernanceProposal { id, response } => {
                    let _ = response.send(
                        self.blockchain
                            .state
                            .governance
                            .proposals
                            .iter()
                            .find(|p| p.id == id)
                            .cloned(),
                    );
                }
                ChainCommand::PoaOnboardingRecord {
                    domain_id,
                    response,
                } => {
                    let state = &self.blockchain.state;
                    let _ = response.send(state.poa_onboarding.get_domain_record(
                        domain_id,
                        state.current_block_height,
                        &state.poa_compliance,
                    ));
                }
                ChainCommand::ObjectLayerAssetClass { class_id, response } => {
                    let uol = &self.blockchain.state.settlement.object_layer;
                    let out = uol
                        .classes
                        .get(&class_id)
                        .cloned()
                        .map(|cl| (cl, uol.recorded_custody(&class_id)));
                    let _ = response.send(out);
                }
                ChainCommand::ObjectLayerAsset { asset_id, response } => {
                    let _ = response.send(
                        self.blockchain
                            .state
                            .settlement
                            .object_layer
                            .unique
                            .get(&asset_id)
                            .cloned(),
                    );
                }
                ChainCommand::BnsCalculateCost {
                    name,
                    duration,
                    response,
                } => {
                    let _ = response.send(
                        self.blockchain
                            .state
                            .bns_registry
                            .calculate_cost(&name, duration),
                    );
                }
                ChainCommand::BnsGetOffer { offer_id, response } => {
                    let offer = self
                        .blockchain
                        .state
                        .marketplace
                        .get_name_offer(offer_id)
                        .cloned();
                    let _ = response.send((offer, self.blockchain.state.epoch_index));
                }
                ChainCommand::BnsListOffers {
                    kind,
                    page: (skip, take),
                    response,
                } => {
                    let epoch = self.blockchain.state.epoch_index;
                    let bns = &self.blockchain.state.bns_registry;
                    let offers = self
                        .blockchain
                        .state
                        .marketplace
                        .list_active_name_offers(epoch, kind)
                        .into_iter()
                        .filter(|o| match o.kind {
                            crate::bns::OfferKind::Primary => {
                                bns.is_available_for_primary(&o.name, epoch)
                            }
                            crate::bns::OfferKind::Resale => {
                                bns.is_live_owned_by(&o.name, &o.seller, epoch)
                            }
                        })
                        .skip(skip)
                        .take(take)
                        .cloned()
                        .collect();
                    let _ = response.send(offers);
                }
                ChainCommand::NftGet { id, response } => {
                    let _ = response.send(self.blockchain.state.nft_registry.get_nft(id).cloned());
                }
                ChainCommand::NftGetByOwner {
                    owner,
                    page,
                    response,
                } => {
                    let registry = &self.blockchain.state.nft_registry;
                    let (skip, take) = page;
                    let nfts = registry.owned_by(owner).skip(skip).take(take);
                    let _ = response.send(nfts.cloned().collect());
                }
                ChainCommand::NftGetFeed { limit, response } => {
                    let nfts: Vec<_> = self
                        .blockchain
                        .state
                        .nft_registry
                        .nfts
                        .values()
                        .rev()
                        .take(limit)
                        .cloned()
                        .collect();
                    let _ = response.send(nfts);
                }
                ChainCommand::MarketGetOffers {
                    skip,
                    take,
                    response,
                } => {
                    let _ = response.send(
                        self.blockchain
                            .state
                            .marketplace
                            .open_offer_page(skip, take),
                    );
                }
                ChainCommand::PollenAssetForContent {
                    manifest_id,
                    response,
                } => {
                    let asset = self
                        .blockchain
                        .state
                        .marketplace
                        .protected_content
                        .asset_for(&manifest_id);
                    let _ = response.send(asset);
                }
                ChainCommand::PollenGetDataAssets { rows, response } => {
                    let _ = response.send(self.blockchain.state.marketplace.data_asset_rows(&rows));
                }
                ChainCommand::PollenGetAccessGrants { rows, response } => {
                    let _ =
                        response.send(self.blockchain.state.marketplace.access_grant_rows(&rows));
                }
                ChainCommand::PollenGetSaleAuthorizations { rows, response } => {
                    let _ = response.send(
                        self.blockchain
                            .state
                            .marketplace
                            .sale_authorization_rows(&rows),
                    );
                }
                ChainCommand::PollenGetEncryptionPolicies { response } => {
                    let policies: Vec<_> = self
                        .blockchain
                        .state
                        .marketplace
                        .encryption_policies
                        .values()
                        .cloned()
                        .collect();
                    let _ = response.send(policies);
                }
                ChainCommand::PollenGetPurchaseReceipts { rows, response } => {
                    let _ = response.send(crate::data_market::pick_rows(
                        &self.blockchain.state.marketplace.purchase_receipts,
                        &rows,
                        |r, who| r.seller == *who || r.buyer == *who || r.grantee == *who,
                    ));
                }
                ChainCommand::HubGetAppBindingApps { page, response } => {
                    let apps = self.blockchain.state.settlement.app_binding.apps.values();
                    let _ = response.send(page_by(apps, page, |app| {
                        (
                            std::cmp::Reverse(app.registered_at_block),
                            app.app_binding_id,
                        )
                    }));
                }
                ChainCommand::HubGetApps { page, response } => {
                    let apps = self.blockchain.state.budlumxyz.apps.values();
                    let _ = response.send(page_by(apps, page, |app| {
                        (std::cmp::Reverse(app.registered_at_epoch), app.id)
                    }));
                }
            }
        }
    }
}

#[cfg(test)]
impl ChainHandle {
    /// Query the latest committed height of `domain_id`.
    ///
    /// # Errors
    ///
    /// Returns an error if the chain actor stopped or the domain is unknown.
    pub(crate) async fn get_domain_height(
        &self,
        domain_id: crate::domain::DomainId,
    ) -> Result<u64, String> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .tx
            .send(ChainCommand::GetDomainHeight(domain_id, tx))
            .await;
        rx.await
            .unwrap_or_else(|_| Err("Actor dropped".to_string()))
    }
}

#[cfg(test)]
mod proof_cache_tests {
    use super::*;
    use crate::consensus::pow::PoWEngine;
    use std::sync::Arc;

    #[test]
    fn account_proof_follows_balance_change_at_equal_chain_length() {
        let bc = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        let (mut actor, _handle) = ChainActor::new(bc);
        let who = Address([7u8; 32]);
        actor.blockchain.state.add_balance(&who, 100);
        let (before, before_opening, _) = actor.account_proof(&who);
        assert_eq!(before.balance, 100);
        assert!(before.verify_against_state_root(&before_opening, &before_opening.state_root));
        // No block is added: the chain length stays the same.
        actor.blockchain.state.add_balance(&who, 50);
        let (after, after_opening, _) = actor.account_proof(&who);
        assert_eq!(after.balance, 150);
        assert!(after.verify_against_state_root(&after_opening, &after_opening.state_root));
        assert_ne!(before.root, after.root);
        assert_ne!(before_opening.state_root, after_opening.state_root);
    }

    #[test]
    fn answers_over_the_whole_state_are_read_once_per_block() {
        let bc = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        let (mut actor, _handle) = ChainActor::new(bc);
        let who = Address([7u8; 32]);
        let (_, first, _) = actor.account_proof(&who);
        let known = |actor: &mut ChainActor, make: fn(&Blockchain) -> [u8; 32]| {
            actor.module_tree_root.get(&actor.blockchain, make)
        };
        assert_eq!(
            known(&mut actor, |_| unreachable!("known")),
            first.module_tree_root
        );
        // The next block changes the state, and the answers with it.
        actor.blockchain.produce_block(who).expect("a block");
        let (proof, next, _) = actor.account_proof(&who);
        assert_eq!(
            next.module_tree_root,
            actor.blockchain.state.module_tree_root()
        );
        assert!(proof.verify_against_state_root(&next, &next.state_root));
        let tip = &actor.blockchain.chain[1];
        assert_eq!(hex::encode(next.state_root), tip.state_root);
    }

    #[test]
    fn ai_query_height_is_the_state_height_not_an_epoch_guess() {
        let bc = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        let (mut actor, _handle) = ChainActor::new(bc);
        actor.blockchain.state.epoch_index = 0;
        actor.blockchain.state.current_block_height = 37;
        assert_eq!(actor.ai_query_height(), 37);
    }

    /// A holder keeps its own share on disk and not in the symbol cache as
    /// well. The cache holds up to 65,536 items; with every holder of a
    /// 4 GiB object filling it with its share on top of the store's page
    /// cache, the nine nodes of the B.U.D. nightly outgrew the runner's
    /// memory, swapped, and answered custody pushes too late. Symbols a node
    /// only relays for another holder are still cached, and a kept share is
    /// still served, from disk.
    #[test]
    fn a_holder_keeps_its_own_share_on_disk_not_in_the_symbol_cache() {
        use crate::bud::symbol_protocol::{build_symbol_range_response, SymbolRangeRequest};
        use crate::persistence::db::Storage;

        let dir = tempfile::tempdir().expect("tempdir");
        let storage = Storage::new(dir.path().to_str().expect("utf-8")).expect("open sled");
        let p = crate::bud::limits::Profile {
            id: 0,
            qr_version: 40,
            symbol_size: 128,
            fps: 10,
            k_max: 16,
        };
        let up = crate::bud::pipeline::prepare_public_upload(
            &b"a share its holder keeps on disk".repeat(8),
            &p,
            &crate::bud::limits::BudLimits::default(),
            crate::bud::pipeline::test_space(&p),
        )
        .expect("prepare upload");
        let object = up.record.commitment;
        let mut registry = crate::bud::registry::BudRegistry::with_full_custodians(4);
        registry
            .register_placed([0x01u8; 32], up.record.clone(), 0, 20)
            .expect("register");
        let shares = registry
            .object_view(&object)
            .expect("object")
            .live_shares(0);
        let leaves: Vec<(u32, [u8; 32])> = up.segments[0]
            .iter()
            .map(|s| (s.esi, crate::bud::custody::symbol_leaf(&s.data)))
            .collect();
        let items_of = |share: crate::bud::placement::Share| {
            let (first, count) = (share.first_esi, share.symbols.min(4));
            let items = build_symbol_range_response(
                &SymbolRangeRequest {
                    object,
                    segment: 0,
                    first_esi: first,
                    count,
                },
                &leaves,
                &up.segments[0][first as usize..(first + count) as usize],
            )
            .expect("build range")
            .items;
            (share.validator, first, count, items)
        };
        let (own, own_first, own_count, own_items) = items_of(shares[0].share);
        let (other, other_first, other_count, other_items) = items_of(shares[1].share);
        assert_ne!(own, other);
        let mut bc = Blockchain::new(
            Arc::new(PoWEngine::new(0)),
            Some(storage.clone()),
            45262,
            None,
        );
        bc.state.bud = registry.into();
        let cached = |bc: &Blockchain, holder: &[u8; 32], first: u32, count: u32| {
            bc.bud_symbols
                .cached_esis(holder, &object, 0, first, first + count - 1)
                .count()
        };

        let kept = bc
            .admit_bud_symbols(&own, &object, 0, &own_items, true)
            .expect("kept");
        assert_eq!(kept, own_count as usize);
        assert_eq!(cached(&bc, &own, own_first, own_count), 0);
        assert_eq!(
            storage
                .get_bud_verified_symbols(&own, &object, 0, own_first, own_count)
                .expect("read")
                .len(),
            own_count as usize
        );
        let (_, _, served) = bc
            .fetch_verified_bud_symbol_page(&own, &object, 0, own_first, own_count)
            .expect("served");
        assert_eq!(served, own_items);

        // The actor's path for a kept share checks it without caching it,
        // and still refuses a batch that does not verify.
        let (live, checked) = bc
            .admit_bud_symbols_for_store(&own, &object, 0, &own_items)
            .expect("checked");
        assert_eq!((live, checked.len()), (object, own_count as usize));
        assert_eq!(cached(&bc, &own, own_first, own_count), 0);
        assert!(bc
            .admit_bud_symbols_for_store(&other, &object, 0, &own_items)
            .is_err());

        let relayed = bc
            .admit_bud_symbols(&other, &object, 0, &other_items, false)
            .expect("relayed");
        assert_eq!(relayed, other_count as usize);
        assert_eq!(
            cached(&bc, &other, other_first, other_count),
            other_count as usize
        );
        assert!(storage
            .get_bud_verified_symbols(&other, &object, 0, other_first, other_count)
            .expect("read")
            .is_empty());
    }

    /// A custody symbol write of a share this node keeps flushes the disk.
    /// It ran on the actor, so every command waited behind every flush: on
    /// the B.U.D. nightly the holders of a 4 GiB object answered no sync
    /// request for minutes and the node pushing to them banned them. The
    /// actor now answers while a write is still on its way to disk, and the
    /// write's own answer still waits for the flush.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_actor_answers_while_a_custody_symbol_write_is_on_its_way_to_disk() {
        use crate::bud::symbol_protocol::{build_symbol_range_response, SymbolRangeRequest};
        use crate::persistence::db::Storage;
        use std::time::Duration;

        let dir = tempfile::tempdir().expect("tempdir");
        let storage = Storage::new(dir.path().to_str().expect("utf-8")).expect("open sled");
        let p = crate::bud::limits::Profile {
            id: 0,
            qr_version: 40,
            symbol_size: 128,
            fps: 10,
            k_max: 16,
        };
        let up = crate::bud::pipeline::prepare_public_upload(
            &b"a share whose write is held".repeat(8),
            &p,
            &crate::bud::limits::BudLimits::default(),
            crate::bud::pipeline::test_space(&p),
        )
        .expect("prepare upload");
        let object = up.record.commitment;
        let mut registry = crate::bud::registry::BudRegistry::with_full_custodians(4);
        registry
            .register_placed([0x01u8; 32], up.record.clone(), 0, 20)
            .expect("register");
        let share = registry
            .object_view(&object)
            .expect("object")
            .live_shares(0)[0]
            .share;
        let (holder, first, count) = (share.validator, share.first_esi, share.symbols.min(4));
        let leaves: Vec<(u32, [u8; 32])> = up.segments[0]
            .iter()
            .map(|s| (s.esi, crate::bud::custody::symbol_leaf(&s.data)))
            .collect();
        let items = build_symbol_range_response(
            &SymbolRangeRequest {
                object,
                segment: 0,
                first_esi: first,
                count,
            },
            &leaves,
            &up.segments[0][first as usize..(first + count) as usize],
        )
        .expect("build range")
        .items;
        let mut bc = Blockchain::new(
            Arc::new(PoWEngine::new(0)),
            Some(storage.clone()),
            45262,
            None,
        );
        bc.state.bud = registry.into();

        // The gate is held on a thread of its own until `release` is sent
        // or dropped, so no lock guard lives across an await here.
        let gate = Arc::new(std::sync::Mutex::new(()));
        let (release, released) = std::sync::mpsc::channel::<()>();
        let (locked_tx, locked) = std::sync::mpsc::channel::<()>();
        let held_gate = gate.clone();
        let holding = std::thread::spawn(move || {
            let _held = held_gate.lock().expect("gate");
            let _ = locked_tx.send(());
            let _ = released.recv();
        });
        locked.recv().expect("the gate is held");
        let (reached_tx, reached) = std::sync::mpsc::channel();
        let (mut actor, handle) = ChainActor::new(bc);
        actor.hold_symbol_writes_on(reached_tx, gate.clone());
        tokio::spawn(actor.run());

        let writer = handle.clone();
        let write = tokio::spawn(async move {
            writer
                .bud_store_verified_symbols(holder, object, 0, items, true)
                .await
        });
        // The write has reached the disk step and is held there; the actor
        // answers meanwhile.
        tokio::task::spawn_blocking(move || reached.recv_timeout(Duration::from_secs(5)))
            .await
            .expect("join")
            .expect("the write reaches the disk step");
        let height = tokio::time::timeout(Duration::from_secs(5), handle.get_height())
            .await
            .expect("the actor answers while a symbol write is held");
        assert_eq!(height, 0);
        assert!(!write.is_finished(), "the write answered before its flush");
        assert!(storage.list_bud_symbol_objects().expect("list").is_empty());

        release.send(()).expect("release the gate");
        holding.join().expect("the gate thread");
        let stored = tokio::time::timeout(Duration::from_secs(5), write)
            .await
            .expect("the write answers once released")
            .expect("join")
            .expect("actor")
            .expect("stored");
        assert_eq!(stored, count as usize);
        assert_eq!(
            storage.list_bud_symbol_objects().expect("list"),
            vec![object]
        );
    }

    /// A page of three out of ten thousand copied all ten thousand rows on the
    /// task that applies blocks, and anyone may ask for it.
    #[test]
    fn a_page_copies_its_own_rows_and_keeps_the_order() {
        thread_local!(static COPIES: std::cell::Cell<u32> = const { std::cell::Cell::new(0) });
        #[derive(Debug, PartialEq)]
        struct Row(u32);
        impl Clone for Row {
            fn clone(&self) -> Self {
                COPIES.with(|copies| copies.set(copies.get() + 1));
                Self(self.0)
            }
        }
        let rows: Vec<Row> = (0..10_000).map(|n| Row(n * 7_919 % 10_000)).collect();
        let newest = |row: &Row| std::cmp::Reverse(row.0);
        let page = page_by(rows.iter(), (2, 3), newest);
        assert_eq!(page, [Row(9_997), Row(9_996), Row(9_995)]);
        assert_eq!(COPIES.with(std::cell::Cell::get), 3);
        assert_eq!(page_by(rows.iter(), (9_999, 5), newest), [Row(0)]);
        assert!(page_by(rows.iter(), (usize::MAX, usize::MAX), newest).is_empty());
    }

    /// The settlement summary and the relayer reads hash whole registries: the
    /// first reader of a block pays, the next one is told, and the block after
    /// it is computed anew.
    #[test]
    fn a_root_for_readers_is_computed_once_a_block() {
        let mut chain = crate::Blockchain::new(
            Arc::new(crate::consensus::pow::PoWEngine::new(0)),
            None,
            45_262,
            None,
        );
        let mut held = AtTip::default();
        assert_eq!(held.get(&chain, |_| 1), 1);
        assert_eq!(held.get(&chain, |_| unreachable!("known")), 1);
        let first = settlement_info(&chain);
        assert!(chain.produce_block(Address::from([7; 32])).is_some());
        assert_eq!(held.get(&chain, |_| 2), 2);
        assert_eq!(held.get(&chain, |_| unreachable!("known")), 2);
        assert_ne!(settlement_info(&chain), first);
    }
}
