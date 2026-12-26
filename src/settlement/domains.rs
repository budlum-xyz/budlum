//! Domain settlement writes as signed, in-block transactions.
//!
//! Budlum settles the finality of the consensus domains it hosts: each
//! domain registers once, then its commitments arrive with finality proofs,
//! each one advancing the domain's committed height and anchoring its state
//! root. Domain finality does not authorize native account nonce writes:
//! those require account-owner authorization, absent from this commitment
//! format. ZK domains advance by proof claims instead. Every one of those writes used to happen outside
//! a block: operator RPCs (`bud_registerConsensusDomain`,
//! `bud_submitVerifiedDomainCommitment`, `bud_registerSovereignTemplate`,
//! `bud_submitZkProof`), a gossip side channel that applied commitments as
//! they arrived, and a startup pass that rewrote bootstrap domain statuses.
//! The node that ran them held a registry no peer could reproduce (testnet
//!).
//!
//! This module moves them into the block. The registries live in
//! `AccountState::settlement`; the functions below are the only writers, and
//! [`execute_settlement_tx`] is the door the executor applies them through.
//!
//! Who may sign what:
//!
//! - registering a domain: the account the domain names as its operator,
//!   whose balance escrows the operator bond;
//! - a commitment, and a message proven under one: any account, with no
//!   bond. Finality is decided by the proof, not by the carrier: a carrier
//!   brings a self-verifying proof and promises nothing, so it risks nothing
//!   beyond its fee. A refused proof is never in a block, and a stale one
//!   pays its whole fee; a commitment that advances its domain, or a
//!   message it delivers, earns its carrier the inclusion share
//!   ([`AccountState::note_useful_carriage`]). The block proposer carries
//!   the commitments it gathered itself, the same way. Only a party that
//!   promises something (a relayer bidding on an intent) holds a bond;
//! - a sovereign template, and the domain's ZK program allowlist: the
//!   domain's operator;
//! - a ZK proof: the submitter the proof's message names;
//! - proof-market funding, task, payment and expiry operations: the signed
//!   account, with funding debited and escrowed atomically and rewards/refunds
//!   credited to recipients rooted in market state.
//!
//! A commitment that contradicts an accepted one at the same height, or
//! whose parent is not the committed tip, is not an error: both carry valid
//! finality proofs, so the contradiction is evidence, and the transaction
//! that delivers it freezes the domain in block.
//!
//! The door bodies are pub, exposed for the `Blockchain` test harness, which
//! drives the same code the door runs without building a signed block for
//! every settlement scenario.

use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::cross_domain::external::BlsVerifier;
use crate::domain::finality_proof_model::{
    BINDS_EVENT_ROOT, BINDS_PARENT_HASH, BINDS_STATE_ROOT, BINDS_TX_ROOT,
};
use crate::domain::sovereign::SovereignTemplateView;
use crate::domain::{
    hash_finality_proof, BftFinalityAdapter, BitcoinSpvFinalityAdapter, ConsensusDomain,
    ConsensusKind, DagFinalityAdapter, DomainCommitment, DomainFinalityAdapter, DomainId,
    DomainStatus, FinalityProof, FinalityStatus, Hash32, PoAFinalityAdapter, PoSFinalityAdapter,
    PoWHeaderChainFinalityAdapter, PohFinalityAdapter, PospaceFinalityAdapter, ZkFinalityAdapter,
    AI_INFERENCE_ADAPTER, POW_HEADER_CHAIN_ADAPTER,
};
use crate::domain::{SovereignDomainTemplate, VerifiedDomainCommitment};
use crate::prover::{
    AcceptedProofClaim, ClaimDecision, ProofAcceptance, ProofClaimKey, ProofError,
    ZkProofSubmission,
};
use crate::relayer::policy::{RelayerActionKind, RelayerIntentTx};
use crate::settlement::proof_market::{
    ProofMarketTx, ProofTaskKind, ProofTaskStatus, MAX_PROOF_MARKET_PENDING_RECEIPTS,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// One domain settlement write. The actor of every variant is `tx.from`,
/// already signed; a payload that names an account (the operator, the
/// proof submitter) must name the sender.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SettlementTx {
    /// Register a consensus domain. The domain must name the sender as its
    /// operator; the operator bond is escrowed from the sender. Boxed: a
    /// domain record is large.
    RegisterDomain(Box<ConsensusDomain>),
    /// Submit a domain commitment with its finality proof. Boxed for the
    /// proof.
    SubmitCommitment(Box<VerifiedDomainCommitment>),
    /// Register the sovereign template of a domain the sender operates.
    RegisterSovereignTemplate(Box<SovereignDomainTemplate>),
    /// Allow or revoke one program on the ZK allowlist of a domain the
    /// sender operates.
    SetZkProgram {
        domain_id: DomainId,
        program: [u8; 32],
        allow: bool,
    },
    /// Submit a ZK proof that advances a ZK domain. Boxed for the proof.
    SubmitZkProof(Box<ZkProofSubmission>),
    /// Fund, create, or assign a proof-market task. Boxed to keep the
    /// settlement transaction enum small on the wire.
    ProofMarket(Box<ProofMarketTx>),
    /// Open, bid on, fulfill, or expire a state-rooted relayer intent.
    RelayerIntent(Box<RelayerIntentTx>),
    /// Register an `AppBinding` application, move value into its mirror, prove a
    /// claim, or use the `AppBinding` relayer-intent adapter.
    AppBinding(Box<crate::settlement::app_binding::AppBindingTx>),
    /// Name a shared security registrar or record a proven restaking allocation.
    SharedSecurity(Box<crate::settlement::shared_security::SharedSecurityTx>),
    /// Carry a cross-domain message one domain emitted into the settlement
    /// message registry, proven against the event root of an accepted
    /// commitment of that domain: the message passes through the
    /// settlement chain, and its target domain reads it from the global
    /// header's message root.
    DeliverMessage(Box<DeliverMessage>),

    /// Universal Object Layer state write (closed by `ACTIVATION` until M7).
    ObjectLayer(Box<crate::object_layer::ObjectLayerTx>),
    /// Anchor a notary batch root (`crate::consensus::notary`). Anyone may
    /// anchor; the fee pays for the registry row. The next deep lock
    /// certifies a state that holds it.
    NotaryAnchor {
        /// The batch root.
        root: [u8; 32],
        /// How many entries the batch holds.
        entry_count: u64,
    },
    /// Record a deep lock. Its checkpoint must already hold a recorded
    /// certificate and the bridge rule must hold against the previous lock.
    DeepLock(Box<crate::consensus::ldf::deep_lock::DeepLock>),
    /// Open, claim or refund a swap with a chain that cannot verify the
    /// hub: a hash lock or the other chain's payment fact closes it.
    Swap(Box<crate::settlement::swap::SwapTx>),
    /// Send a message to an external domain, or settle one by its delivery
    /// fact or its absence proof.
    Outbox(Box<crate::settlement::outbox::OutboxTx>),
    /// Record a B.U.D. content fact, or name or drop a mirror of an object
    /// on another chain.
    ContentFacts(Box<crate::settlement::content_facts::ContentFactTx>),
    /// Open, prepare or decide an atomic bundle across domains.
    Bundle(Box<crate::settlement::bundle::BundleTx>),
    /// Hand a quorum domain over to its next signer set. Any account may
    /// carry it: more than two thirds of the current set signed the change.
    ChangeSignerSet(Box<crate::settlement::set_rotation::DomainSetChange>),
    /// Post one part of a proof that is larger than a transaction, ahead of
    /// the `SubmitZkProof` that names it.
    PostProofPart(crate::settlement::proof_parts::ProofPart),
    /// Take a domain out of the registry and return the operator bond. Sent
    /// by its operator, once the domain committed nothing for
    /// `DOMAIN_INACTIVITY_RETIREMENT_BLOCKS` blocks. The id is never given
    /// out again.
    RetireDomain {
        /// The domain that leaves.
        domain_id: DomainId,
    },
}

/// Equality by wire encoding: the payloads carry proof types that define no
/// equality of their own, and two settlement writes are the same write when
/// they encode to the same bytes.
impl PartialEq for SettlementTx {
    fn eq(&self, other: &Self) -> bool {
        match (bincode::serialize(self), bincode::serialize(other)) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for SettlementTx {}

/// The public networks refuse a quorum proof that carries only classical
/// signatures: a `PoS` or BFT proof needs the ML-DSA QC of the same signers
/// (`FinalityProof::PoSPq`, `FinalityProof::BftPq`), and a `PoA` proof needs
/// composite authority signatures (`FinalityProof::PoAPq`).
///
/// `docs/pq/THREAT_MODEL.md` never accepts a classical component alone and
/// requires Ed25519 and ML-DSA-87 together for a `PoA` authority. The rule
/// used to stop at mainnet, so the public testnet took classical-only
/// quorums that the model it publishes refuses; the domain producer already
/// builds the post-quantum forms. Devnet keeps the classical forms for local
/// work.
fn refuse_classical_only_quorum_on_public_networks(
    chain_id: u64,
    proof: &FinalityProof,
) -> Result<(), SettlementTxError> {
    use crate::core::chain_config::Network;
    let public = matches!(
        Network::from_chain_id(chain_id),
        Some(Network::Mainnet | Network::Testnet)
    );
    if public && proof.is_classical_only_quorum() {
        return Err(SettlementTxError::Refused(
            "a classical-only PoS, BFT or PoA finality proof is refused on mainnet and testnet; send PoSPq, BftPq or PoAPq"
                .into(),
        ));
    }
    Ok(())
}

/// The public networks refuse finality one party can make alone, and
/// finality that rests on classical signatures alone.
///
/// The registration of a domain carries the hash of its signer set, not the
/// set, so a domain of one key registers like any other and its key would
/// finalize as "two thirds of the authorities". A permissioned domain shrinks
/// to the same thing when the memberships of all but one authority lapse: it
/// then waits for its admin instead of resting on the last one. Devnet keeps
/// small sets for local work.
pub(crate) fn refuse_weak_quorum_on_public_networks(
    state: &AccountState,
    chain_id: u64,
    domain_id: crate::domain::types::DomainId,
    proof: &FinalityProof,
) -> Result<(), SettlementTxError> {
    refuse_classical_only_quorum_on_public_networks(chain_id, proof)?;
    if !crate::settlement::set_rotation::takes_production_keys_only(chain_id) {
        return Ok(());
    }
    match proof.lone_signer(state.poa_admission(domain_id).as_ref()) {
        Some(why) => Err(SettlementTxError::Refused(format!(
            "domain {domain_id} has no quorum: {why}"
        ))),
        None => Ok(()),
    }
}

/// A message proven by an event of an accepted domain commitment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeliverMessage {
    pub domain_id: crate::domain::types::DomainId,
    pub domain_height: u64,
    pub sequence: u64,
    pub block_hash: crate::domain::types::Hash32,
    pub event: crate::cross_domain::event_tree::DomainEvent,
    pub proof: crate::cross_domain::event_tree::MerkleProof,
}

/// The `DeliverMessage` door. Any account may carry: the event must be
/// included under the named commitment, carry a message, come from that
/// domain, and the message's sender must be the event's emitter. The
/// message's source class must be the class the chain derives for the
/// domain.
fn deliver_message(
    state: &mut AccountState,
    _ctx: &SettlementTxContext,
    delivery: &DeliverMessage,
) -> Result<(), SettlementTxError> {
    let message = delivery
        .event
        .message
        .clone()
        .ok_or_else(|| SettlementTxError::Refused("the event carries no message".into()))?;
    message
        .check_carried()
        .map_err(SettlementTxError::Refused)?;
    if delivery.event.domain_id != delivery.domain_id || message.source_domain != delivery.domain_id
    {
        return Err(SettlementTxError::Refused(
            "the message does not come from the domain whose commitment proves it".into(),
        ));
    }
    if message.sender != delivery.event.emitter {
        return Err(SettlementTxError::Refused(
            "the message sender is not the event's emitter".into(),
        ));
    }
    let domains = &state.settlement.domains;
    let derived = domains
        .get(message.source_domain)
        .map(|domain| domains.quantum_class(domain));
    if message.source_quantum_class != derived {
        return Err(SettlementTxError::Refused(format!(
            "the message carries source class {:?}; the chain derives {derived:?}",
            message.source_quantum_class
        )));
    }
    // A finalized commitment may arrive out of order and sit staged in the
    // commitment registry until its parent chain links up; delivering its
    // message may not consume it before `last_committed_height` reaches
    // `delivery.domain_height`.
    let (domain_status, bridge_enabled, committed_tip) = state
        .settlement
        .domains
        .get(delivery.domain_id)
        .map(|domain| {
            (
                domain.status,
                domain.bridge_enabled,
                domain.last_committed_height,
            )
        })
        .ok_or_else(|| {
            SettlementTxError::Refused(format!("unknown domain {}", delivery.domain_id))
        })?;
    if domain_status != crate::domain::types::DomainStatus::Active {
        return Err(SettlementTxError::Refused(format!(
            "domain {} is not active (status={domain_status:?})",
            delivery.domain_id
        )));
    }
    if !bridge_enabled {
        return Err(SettlementTxError::Refused(format!(
            "domain {} is not bridge-enabled",
            delivery.domain_id
        )));
    }
    let anchored_height = state.settlement.commitments.accepted_height(
        delivery.domain_id,
        delivery.domain_height,
        delivery.sequence,
    );
    crate::core::account::enforce_classical_message_intake(
        &message,
        state.settlement.quantum.alarm(),
        anchored_height,
        state.current_block_height,
    )
    .map_err(SettlementTxError::Refused)?;
    if delivery.domain_height > committed_tip {
        return Err(SettlementTxError::Refused(format!(
            "domain {} commitment at height {} is not on the applied domain chain (tip {committed_tip})",
            delivery.domain_id, delivery.domain_height
        )));
    }
    crate::cross_domain::bridge_tx::verify_domain_event_proof(
        state,
        delivery.domain_id,
        delivery.domain_height,
        delivery.sequence,
        delivery.block_hash,
        delivery.event.clone(),
        &delivery.proof,
    )
    .map_err(|e| SettlementTxError::Refused(format!("event proof: {e:?}")))?;
    let height = state.current_block_height;
    let target = message.target_domain;
    let id = message.message_id;
    let expires = message.expiry_height;
    crate::cross_domain::bridge_tx::register_bridge_message(state, message, height)
        .map_err(SettlementTxError::Refused)?;
    // An in-tree target takes the message in by its own block rule.
    if state
        .settlement
        .domains
        .get(target)
        .is_some_and(crate::settlement::delivery::takes_deliveries)
    {
        state
            .settlement
            .delivery
            .enqueue(target, id, height, expires);
    }
    state.note_useful_carriage();
    Ok(())
}

/// What the executor hands the door.
pub struct SettlementTxContext {
    pub sender: Address,
    pub chain_id: u64,
    /// The fee the sender must still hold after the door has run.
    pub fee: u64,
    /// The pairing implementation external-adapter domains verify with.
    pub bls: fn() -> Box<dyn BlsVerifier>,
}

/// Why a settlement transaction was refused. A refused transaction changes
/// nothing.
/// exposed for `execute_settlement_tx`: the executor's Settlement arm reports it by its message, not by name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SettlementTxError {
    #[error("the domain must name the transaction sender as its operator")]
    OperatorIsNotSender,
    #[error("only the operator of domain {0} may change its template or allowlist")]
    NotTheOperator(DomainId),
    #[error("the proof submitter must be the transaction sender")]
    SubmitterIsNotSender,
    #[error("the sender holds {balance}, and the bond plus the fee need {needed}")]
    BondUnfunded { needed: u64, balance: u64 },
    #[error("{0}")]
    Refused(String),
}

/// What accepting a verified commitment did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitmentOutcome {
    /// The domain advanced to the commitment (and any stored successors).
    Advanced,
    /// The same commitment was already accepted; nothing moved.
    Idempotent,
    /// The commitment is ahead of the committed tip and was stored; it
    /// applies when the gap closes.
    Stored,
    /// The commitment contradicted the domain's committed history and the
    /// domain was frozen. The reason names the conflict.
    Frozen(String),
}

/// The shape rules every domain registration passes, genesis bootstrap
/// included: a reserved id, a chain id, the finality adapter that matches the
/// consensus kind, and a plugin code hash for a custom domain.
///
/// # Errors
///
/// The rule that failed.
pub fn validate_domain_registration(domain: &ConsensusDomain) -> Result<(), String> {
    if domain.id == 0 {
        return Err("Consensus domain id 0 is reserved".into());
    }
    // Bitcoin uses numeric chain id 0; no other canonical or custom slot may
    // register with zero. Keep this consistent with the chain bootstrap gate.
    if domain.domain_chain_id == 0
        && domain.id != crate::core::transaction::ExternalChain::Bitcoin.domain_id()
    {
        return Err(format!("Domain {} has invalid chain id 0", domain.id));
    }

    let adapter_valid = match &domain.kind {
        ConsensusKind::PoW => {
            domain.finality_adapter == POW_HEADER_CHAIN_ADAPTER
                || domain.finality_adapter == crate::domain::types::BITCOIN_SPV_ADAPTER
        }
        ConsensusKind::PoS => domain.finality_adapter == "pos-qc-finality",
        ConsensusKind::PoA => domain.finality_adapter == "poa-authority-quorum",
        ConsensusKind::Bft => domain.finality_adapter == "bft-quorum-commit",
        ConsensusKind::Zk => domain.finality_adapter == "zk-proof-verification",
        ConsensusKind::Dag => domain.finality_adapter == "dag-tip-vote-v1",
        ConsensusKind::Poh => domain.finality_adapter == "poh-hash-chain-v1",
        ConsensusKind::Pospace => domain.finality_adapter == "pospace-plot-v1",
        ConsensusKind::AiInference => domain.finality_adapter == AI_INFERENCE_ADAPTER,
        ConsensusKind::Custom(name) => {
            if name.trim().is_empty() {
                return Err(format!(
                    "Domain {} has empty custom consensus name",
                    domain.id
                ));
            }
            // A node-local plugin cannot decide a consensus block. The only
            // in-block verifier for Custom domains is the rebuildable external
            // adapter; accepting another name creates a domain that can never
            // submit a final commitment (and may mislead its operator).
            domain.finality_adapter
                == crate::cross_domain::external::EXTERNAL_DOMAIN_FINALITY_ADAPTER
        }
    };

    if !adapter_valid {
        return Err(format!(
            "Domain {} has incompatible finality adapter {} for {:?}",
            domain.id, domain.finality_adapter, domain.kind
        ));
    }

    // A Custom domain runs a rule the hub does not know. The code hash is the
    // only thing that binds that rule to a committed value, so a Custom domain
    // that declares no hash has no rule anybody can name.
    if matches!(domain.kind, ConsensusKind::Custom(_)) && domain.plugin_code_hash.is_none() {
        return Err(format!(
            "Custom domain {} must declare a plugin_code_hash",
            domain.id
        ));
    }

    Ok(())
}

/// Ingest-only reservation check for bit-31 Garden domain identifiers.
///
/// Enforced on transaction admission, precheck, aggregation pool intake and
/// block assembly rather than unconditionally inside committed-block replay, so
/// upgrading a chain whose committed history already contains a bit-31
/// `RegisterDomain` never rejects history or splits upgraded from un-upgraded
/// nodes.
pub fn check_ingest_garden_domain_reservation(
    tx: &crate::core::transaction::Transaction,
) -> Result<(), String> {
    if let crate::core::transaction::TransactionType::Settlement(SettlementTx::RegisterDomain(
        domain,
    )) = &tx.tx_type
    {
        if crate::chain::blockchain::is_garden_domain_id(domain.id) {
            return Err(format!(
                "Domain {} lies in the reserved Garden domain id range",
                domain.id
            ));
        }
    }
    Ok(())
}

/// Put a freshly registered domain in front of the Sentry at once.
///
/// The Sentry is otherwise filled at block end
/// (`AccountState::refresh_consensus_sentry`), but a domain registered by a
/// transaction can reach a value door in that same block, where the circuit
/// check would read "no record" as clear. The record comes from the same
/// reading of the domain the block-end pass takes. A full Sentry is left to
/// that pass to report: a capacity limit never turns into a registration
/// failure.
fn seed_sentry_for_registered_domain(state: &mut AccountState, domain: &ConsensusDomain) {
    use crate::cross_domain::external::sentry::SentryDomainPolicy;
    let sample = state.sentry_sample_of_domain(domain);
    let sentry = &mut state.bridge_state.consensus_sentry;
    if sentry.domain(&sample.domain_id).is_some() {
        return;
    }
    if let Err(error) = sentry.register_domain(
        sample.domain_id,
        SentryDomainPolicy::standard(&sample.consensus_family, sample.quantum_posture),
    ) {
        tracing::error!("domain {} is not watched yet: {error:?}", domain.id);
    }
}

/// Carry a governance decision about `domain_id` into the Sentry: its watch
/// starts again from the tip the registry holds after the decision, and a
/// circuit frozen by a safety fault opens once the cooldown since that fault
/// has passed.
///
/// Without this a decision fixed the registry and not the circuit. A domain
/// whose tip was reset looked like a deep reorg to the Sentry in the same
/// block, and no later vote could open it again. The external record behind a
/// domain bound to one is watched under a key of its own and follows as well.
fn carry_decision_into_sentry(state: &mut AccountState, domain_id: DomainId) {
    let Some(domain) = state.settlement.domains.get(domain_id).cloned() else {
        return;
    };
    let sample = state.sentry_sample_of_domain(&domain);
    let mut keys = vec![sample.domain_id];
    if domain.finality_adapter == crate::cross_domain::external::EXTERNAL_DOMAIN_FINALITY_ADAPTER {
        keys.push(format!("ext:{}", hex::encode(domain.config_hash)));
    }
    for key in keys {
        // A domain the Sentry has not seen yet has no history to correct.
        if state.bridge_state.consensus_sentry.domain(&key).is_none() {
            continue;
        }
        if let Err(error) = state
            .bridge_state
            .consensus_sentry
            .apply_governance_decision(&key, state.current_block_unix_secs, sample.tip)
        {
            tracing::error!("the sentry does not follow the decision on {key}: {error:?}");
        }
    }
}

/// Register a consensus domain in the settlement registry.
///
/// # Errors
///
/// A shape rule, a `PoA` admission set on a non-`PoA` kind, or a registry
/// refusal (duplicate id, bond, lifecycle, ceiling).
pub fn register_domain(state: &mut AccountState, domain: ConsensusDomain) -> Result<(), String> {
    validate_domain_registration(&domain)?;
    // Under the quantum alarm at Isolate a classical-class domain would be
    // frozen by the sweep the moment it entered; it does not enter.
    if state.settlement.quantum.alarm().level()
        >= crate::security::quantum_canary::AlarmLevel::Isolate
        && crate::crypto::facts::domain_quantum_class(&domain.kind)
            == crate::crypto::facts::QuantumClass::Classical
    {
        return Err(format!(
            "the quantum alarm at Isolate refuses the registration of classical-class domain {}",
            domain.id
        ));
    }
    // The other half of the admission gate in `AccountState::execute_proposal`:
    // a domain that already carries PoA admins must be a PoA domain.
    if state.poa_is_permissioned(domain.id) && domain.kind != ConsensusKind::PoA {
        return Err(format!(
            "Domain {} already holds PoA admission admins but is registered as {:?}: the \
             admission authority and the recorded consensus kind must agree",
            domain.id, domain.kind
        ));
    }
    if domain.finality_adapter == crate::cross_domain::external::EXTERNAL_DOMAIN_FINALITY_ADAPTER {
        if domain.config_hash == [0u8; 32] {
            return Err(format!(
                "External finality domain {} must bind its registered DomainKey in config_hash",
                domain.id
            ));
        }
        if state.settlement.domains.domains().iter().any(|existing| {
            existing.id != domain.id
                && existing.status != DomainStatus::Retired
                && existing.finality_adapter
                    == crate::cross_domain::external::EXTERNAL_DOMAIN_FINALITY_ADAPTER
                && existing.config_hash == domain.config_hash
        }) {
            return Err(format!(
                "External finality DomainKey {} is already claimed by another consensus domain",
                hex::encode(domain.config_hash)
            ));
        }
    }
    const _: () = assert!(
        crate::domain::registry::MAX_ACTIVE_DOMAINS_PER_OPERATOR > 0
            && crate::domain::registry::MAX_ACTIVE_DOMAINS_PER_OPERATOR
                < crate::domain::registry::MAX_REGISTERED_DOMAINS
    );
    state.settlement.domains.register(domain)
}

/// Of `idle` domains, the ones something on this chain still waits for,
/// although the domain never advanced: a commitment staged ahead of its tip, a
/// bridge asset or transfer that names it, an application somebody relies on
/// (`AppBindingRegistry::pinned_domains`), or a charter of the object layer.
///
/// An application nobody claimed does not count. Anybody may write such a row
/// for anybody's domain, and it must not hold an operator's bond hostage.
///
/// The tables are read once for the whole set. A registration carries this
/// work, so its cost must not grow with the number of idle domains.
fn awaited_domains(state: &AccountState, idle: &[DomainId]) -> BTreeSet<DomainId> {
    let mut awaited = state.bridge_state.named_domains();
    awaited.extend(state.settlement.app_binding.pinned_domains());
    awaited.extend(state.settlement.object_layer.charters.keys().copied());
    awaited.extend(
        idle.iter()
            .copied()
            .filter(|id| state.settlement.commitments.pending_count_above(*id, 0) > 0),
    );
    awaited
}

/// Return the registry slots of idle domains to the pool, each with the bond
/// its operator escrowed at registration.
///
/// Runs in front of a permissionless registration, the one event that needs a
/// free slot. Only a domain nobody ever used goes
/// ([`crate::domain::ConsensusDomainRegistry::reclaimable_domains`]); one that
/// something still waits for (`awaited_domains`) keeps its record.
fn reclaim_idle_domains(state: &mut AccountState) {
    let idle = state.settlement.domains.reclaimable_domains(
        state.current_block_height,
        crate::domain::registry::DOMAIN_INACTIVITY_RETIREMENT_BLOCKS,
    );
    if idle.is_empty() {
        return;
    }
    let awaited = awaited_domains(state, &idle);
    for domain_id in idle {
        if awaited.contains(&domain_id) {
            continue;
        }
        if let Err(error) = remove_domain(state, domain_id) {
            tracing::warn!("idle domain {domain_id} keeps its slot: {error}");
        }
    }
}

/// Take a leased domain out of the registry: its bond goes back to its
/// operator and every row keyed by its id goes with the record.
///
/// The bond moves first and the record right behind it: when the refund is
/// refused the record stays, so the escrow never holds a bond no domain
/// answers for.
///
/// A bridge transfer that names the domain keeps its row. Its expiry counts
/// hub blocks, so the sweep returns its units with or without the domain.
/// The operator's bond behind a value ceiling (`BridgeTx::PostProverBond`)
/// leaves through its own window.
///
/// # Errors
///
/// A domain without a lease or an operator, a full list of retired ids, or a
/// bond that cannot move. Nothing changes then.
fn remove_domain(state: &mut AccountState, domain_id: DomainId) -> Result<(), String> {
    state.settlement.domains.check_reclaim(domain_id)?;
    let (operator, bond) = state
        .settlement
        .domains
        .get(domain_id)
        .and_then(|domain| Some((domain.operator?, domain.operator_bond)))
        .ok_or_else(|| format!("Domain {domain_id} names no operator to refund"))?;
    state.release_external_bond(&operator, bond)?;
    state.settlement.domains.reclaim_domain(domain_id)?;
    state.settlement.commitments.forget_domain(domain_id);
    state.settlement.proof_claims.forget_domain(domain_id);
    state.settlement.domain_data.forget_domain(domain_id);
    state.settlement.delivery.forget_domain(domain_id);
    state.settlement.sovereign.templates.remove(&domain_id);
    let height = state.current_block_height;
    let settlement = &mut state.settlement;
    let domains = &settlement.domains;
    settlement
        .relayer_policy
        .record_domain_departure(domain_id, height, |id| domains.get(id).is_some());
    state.external_roots.remove(&domain_id);
    state.poa_onboarding.forget_domain(domain_id);
    state.release_application_deposits(domain_id);
    state.poa_admitted.remove(&domain_id);
    state.bridge_state.consensus_sentry.forget_domain(
        &crate::cross_domain::external::sentry::ConsensusSentry::domain_key_for_id(domain_id),
    );
    tracing::info!("domain {domain_id} left the registry, bond of {bond} back to {operator}");
    Ok(())
}

/// `SettlementTx::RetireDomain`: the operator ends a domain.
///
/// Until this door a domain that committed even once held its operator's bond
/// for good: only an unused domain returned it, and only when somebody else
/// needed the slot.
///
/// # Errors
///
/// A sender who is not the operator, a domain that is not due
/// (`ConsensusDomainRegistry::check_retirement`), one an application or an
/// object-layer charter still stands on, or a bond that cannot move.
fn retire_domain(
    state: &mut AccountState,
    sender: Address,
    domain_id: DomainId,
) -> Result<(), SettlementTxError> {
    let domain = state
        .settlement
        .domains
        .get(domain_id)
        .ok_or_else(|| SettlementTxError::Refused(format!("Unknown domain {domain_id}")))?;
    if domain.operator != Some(sender) {
        return Err(SettlementTxError::OperatorIsNotSender);
    }
    state
        .settlement
        .domains
        .check_retirement(
            domain_id,
            state.current_block_height,
            crate::domain::registry::DOMAIN_INACTIVITY_RETIREMENT_BLOCKS,
        )
        .map_err(SettlementTxError::Refused)?;
    if state
        .settlement
        .app_binding
        .pinned_domains()
        .contains(&domain_id)
        || state
            .settlement
            .object_layer
            .charters
            .contains_key(&domain_id)
    {
        return Err(SettlementTxError::Refused(format!(
            "domain {domain_id} still carries an application or an object-layer charter"
        )));
    }
    remove_domain(state, domain_id).map_err(SettlementTxError::Refused)
}

fn validate_commitment_metadata<'a>(
    state: &'a AccountState,
    commitment: &DomainCommitment,
) -> Result<&'a ConsensusDomain, String> {
    let domain = state
        .settlement
        .domains
        .get(commitment.domain_id)
        .ok_or_else(|| format!("Unknown consensus domain {}", commitment.domain_id))?;
    if domain.status == DomainStatus::Frozen {
        return Err(format!("Domain {} is frozen", commitment.domain_id));
    }
    if !domain.is_active() {
        return Err(format!("Domain {} is not active", commitment.domain_id));
    }
    if domain.kind != commitment.consensus_kind {
        return Err(format!(
            "Commitment consensus kind mismatch for domain {}",
            commitment.domain_id
        ));
    }
    Ok(domain)
}

fn ensure_adapter_name(domain: &ConsensusDomain, expected: &'static str) -> Result<(), String> {
    if domain.finality_adapter != expected {
        return Err(format!(
            "Domain {} finality adapter mismatch: expected {}, got {}",
            domain.id, expected, domain.finality_adapter
        ));
    }
    Ok(())
}

/// Apply the same registry policy to classical addresses and composite-key
/// records. A `PoAPq` authority record is not itself an Address.
fn require_active_attester_authorities(
    state: &AccountState,
    proof: &FinalityProof,
    purpose: &str,
) -> Result<(), String> {
    let check = |authority: &Address| {
        let jailed = state
            .registry
            .slashing_history_for(authority)
            .iter()
            .any(|record| {
                record.report.condition()
                    != crate::registry::permissionless::SlashingCondition::LivenessFault
            });
        if state.registry.is_active_attester(authority) && !jailed {
            Ok(())
        } else {
            Err(format!(
                "{purpose} authority {authority} is not an active attester (D4 unified registry)"
            ))
        }
    };
    match proof {
        FinalityProof::PoA { authorities, .. } => {
            if authorities.is_empty() {
                return Err(format!("{purpose} proof carries no authorities"));
            }
            authorities.iter().try_for_each(check)
        }
        FinalityProof::PoAPq { authorities, .. } => {
            if authorities.is_empty() {
                return Err(format!("{purpose} proof carries no authorities"));
            }
            authorities
                .iter()
                .try_for_each(|entry| check(&entry.authority))
        }
        _ => Err(format!(
            "{purpose} commitment finality requires PoA or PoAPq authority signatures that bind commitment roots"
        )),
    }
}

fn validate_external_spec_chain(
    domain: &ConsensusDomain,
    spec: &crate::cross_domain::external::AdapterSpec,
) -> Result<(), String> {
    // ZK proofs pin their source chain in the adapter spec. The consensus
    // domain must name that same chain, or proof from one chain can be replayed
    // as a second domain's finalized root. Ethereum-sync uses a named network
    // instead of a numeric chain id, so no invented numeric comparison here.
    if let crate::cross_domain::external::AdapterSpec::ZkVm { chain_id, .. } = spec {
        if *chain_id != Some(domain.domain_chain_id) {
            return Err(format!(
                "Domain {} chain id {} differs from its external ZK proof network chain id {:?}",
                domain.id, domain.domain_chain_id, chain_id
            ));
        }
    }
    Ok(())
}

/// Verify that `proof` finalizes `commitment` under the domain's own
/// finality adapter. Reads the account state only, so every node that holds
/// the same state reaches the same verdict.
///
/// A `Custom` domain verifies only through the external-domain framework
/// (`EXTERNAL_DOMAIN_FINALITY_ADAPTER`): a node-local plugin is configuration
/// a peer may not share, so it cannot decide a block.
///
/// # Errors
///
/// The adapter's refusal, a pending depth, or a metadata mismatch.
pub fn verify_commitment_finality(
    state: &AccountState,
    commitment: &DomainCommitment,
    proof: &FinalityProof,
    bls: fn() -> Box<dyn BlsVerifier>,
) -> Result<(), String> {
    verify_commitment_finality_observed(
        state,
        commitment,
        proof,
        bls,
        &mut crate::crypto::facts::NullObserver,
    )
}

/// [`verify_commitment_finality`], reporting the schemes the domain's adapter
/// checked to `observer` when the commitment is final.
///
/// # Errors
///
/// The adapter's refusal, a pending depth, or a metadata mismatch.
fn verify_commitment_finality_observed(
    state: &AccountState,
    commitment: &DomainCommitment,
    proof: &FinalityProof,
    bls: fn() -> Box<dyn BlsVerifier>,
    observer: &mut dyn crate::crypto::facts::CryptoObserver,
) -> Result<(), String> {
    match commitment_finality_status(state, commitment, proof, bls, observer)? {
        FinalityStatus::Finalized => Ok(()),
        FinalityStatus::Pending {
            required_depth,
            observed_depth,
        } => Err(format!(
            "Domain commitment is not finalized: required={required_depth}, observed={observed_depth}"
        )),
        FinalityStatus::Rejected(reason) => {
            Err(format!("Domain commitment finality rejected: {reason}"))
        }
    }
}

/// What the domain's adapter says of `commitment`. `Finalized` also means the
/// proof binds every field settlement anchors for the domain.
fn commitment_finality_status(
    state: &AccountState,
    commitment: &DomainCommitment,
    proof: &FinalityProof,
    bls: fn() -> Box<dyn BlsVerifier>,
    observer: &mut dyn crate::crypto::facts::CryptoObserver,
) -> Result<FinalityStatus, String> {
    let domain = validate_commitment_metadata(state, commitment)?;
    // Domain authorities may attest their own domain, not authorize writes to
    // another native account. Permissionless registration makes that distinction
    // essential: even a correctly signed PoA/PoAPq commitment can be entirely
    // controlled by its registrant. No current proof variant carries per-account
    // owner authorization, so refuse these writes before verification or staging.
    // Governance admission must not grant authority over the permissionless core.
    if !commitment.state_updates.is_empty() {
        return Err(format!(
            "Domain {} height {}: canonical account nonce writes require account-owner authorization; domain finality is not account-owner authorization",
            commitment.domain_id, commitment.domain_height
        ));
    }
    let expected_proof_hash = hash_finality_proof(proof).map_err(|e| e.to_string())?;
    if commitment.finality_proof_hash != expected_proof_hash {
        return Err(format!(
            "Finality proof hash mismatch for domain {} height {}",
            commitment.domain_id, commitment.domain_height
        ));
    }

    let status = match domain.kind {
        ConsensusKind::PoW => {
            if domain.finality_adapter == crate::domain::types::BITCOIN_SPV_ADAPTER {
                // Bitcoin SPV domains are judged by Bitcoin's own consensus
                // data (SHA256d, compact bits, chainwork); every other PoW
                // domain keeps the bounded leading-zero header chain. Each
                // adapter refuses a proof built for the other, and
                // `ensure_adapter_name` refuses a domain registered under a
                // third name.
                let adapter = BitcoinSpvFinalityAdapter;
                ensure_adapter_name(domain, adapter.adapter_name())?;
                adapter.verify_finality_in(&state.scheme_registry, domain, commitment, proof)
            } else {
                let adapter = PoWHeaderChainFinalityAdapter;
                ensure_adapter_name(domain, adapter.adapter_name())?;
                adapter.verify_finality_in(&state.scheme_registry, domain, commitment, proof)
            }
        }
        ConsensusKind::PoS => {
            let adapter = PoSFinalityAdapter;
            ensure_adapter_name(domain, adapter.adapter_name())?;
            adapter.verify_finality_observed_in(
                &state.scheme_registry,
                domain,
                commitment,
                proof,
                observer,
            )
        }
        ConsensusKind::PoA => {
            let adapter = PoAFinalityAdapter::default();
            ensure_adapter_name(domain, adapter.adapter_name())?;
            let admitted = state.poa_admission(domain.id);
            adapter.verify_finality_admitted_observed_in(
                &state.scheme_registry,
                domain,
                commitment,
                proof,
                admitted.as_ref(),
                observer,
            )
        }
        ConsensusKind::Bft => {
            let adapter = BftFinalityAdapter::default();
            ensure_adapter_name(domain, adapter.adapter_name())?;
            adapter.verify_finality_observed_in(
                &state.scheme_registry,
                domain,
                commitment,
                proof,
                observer,
            )
        }
        ConsensusKind::Dag => {
            let adapter = DagFinalityAdapter;
            ensure_adapter_name(domain, adapter.adapter_name())?;
            adapter.verify_finality_observed_in(
                &state.scheme_registry,
                domain,
                commitment,
                proof,
                observer,
            )
        }
        ConsensusKind::Poh => {
            let adapter = PohFinalityAdapter;
            ensure_adapter_name(domain, adapter.adapter_name())?;
            adapter.verify_finality_observed_in(
                &state.scheme_registry,
                domain,
                commitment,
                proof,
                observer,
            )
        }
        ConsensusKind::Pospace => {
            let adapter = PospaceFinalityAdapter;
            ensure_adapter_name(domain, adapter.adapter_name())?;
            adapter.verify_finality_observed_in(
                &state.scheme_registry,
                domain,
                commitment,
                proof,
                observer,
            )
        }
        ConsensusKind::Zk => {
            if domain.finality_adapter == state.settlement.claimed_domain_finality.adapter_name() {
                let adapter = &state.settlement.claimed_domain_finality;
                let verdict =
                    adapter.verify_finality_in(&state.scheme_registry, domain, commitment, proof);
                if let Ok(status) = &verdict {
                    adapter.observe_finalized(status, proof, observer);
                }
                verdict
            } else {
                // The claim-bound verifier: a ZK domain finalizes only against
                // the root an accepted proof claim recorded.
                let adapter = ZkFinalityAdapter;
                ensure_adapter_name(domain, adapter.adapter_name())?;
                let claim_key = ProofClaimKey {
                    domain_id: commitment.domain_id,
                    target_height: commitment.domain_height,
                };
                let accepted_root = state
                    .settlement
                    .proof_claims
                    .get(&claim_key)
                    .map(|c| c.final_state_root);
                let verdict =
                    adapter.verify_finality_with_claim(domain, commitment, proof, accepted_root);
                if let Ok(status) = &verdict {
                    adapter.observe_finalized(status, proof, observer);
                }
                verdict
            }
        }
        ConsensusKind::Custom(_) => {
            if domain.finality_adapter
                != crate::cross_domain::external::EXTERNAL_DOMAIN_FINALITY_ADAPTER
            {
                return Err(format!(
                    "Custom domain {} has no in-block finality verifier: a node-local plugin \
                     cannot decide a block",
                    commitment.domain_id
                ));
            }
            // A local domain whose finality is supplied by the permissionless
            // external framework. The proof envelope names the external
            // adapter and network; the intake owns the rebuildable spec and
            // the policy the domain was admitted under.
            let evidence = crate::cross_domain::external::decode_external_evidence(proof)
                .map_err(|e| e.to_string())?;
            let key = crate::cross_domain::external::DomainKey::from_parts(
                &evidence.adapter,
                &evidence.network,
            );
            if domain.config_hash == [0u8; 32] || key.as_bytes() != &domain.config_hash {
                return Err(format!(
                    "Domain {} is bound to external DomainKey {}, but evidence names {}",
                    commitment.domain_id,
                    hex::encode(domain.config_hash),
                    hex::encode(key.0)
                ));
            }
            let Some(entry) = state.settlement.external_intake.entries.get(&key) else {
                return Err(format!(
                    "Domain {} names an external adapter that is not registered",
                    commitment.domain_id
                ));
            };
            validate_external_spec_chain(domain, &entry.spec)?;
            let Some(reg) = state.settlement.external_intake.registry.domain(&key) else {
                return Err(format!(
                    "Domain {} external registration {} is missing from the framework registry",
                    commitment.domain_id,
                    hex::encode(key.0)
                ));
            };
            if !reg.record.state.serves() {
                return Err(format!(
                    "Domain {} external registry entry is not in a serving state",
                    commitment.domain_id
                ));
            }
            let is_eth_sync = matches!(
                entry.spec,
                crate::cross_domain::external::AdapterSpec::EthereumSync { .. }
            );
            let has_quorum_policy = state
                .settlement
                .external_intake
                .quorum
                .policy_of(&key)
                .is_some();
            let eval_adapter = entry.spec.build(is_eth_sync.then(bls), None);
            let policy = crate::cross_domain::external::clocked_policy(
                &entry.policy,
                Some(reg),
                eval_adapter.as_ref(),
                &evidence,
                state.current_block_unix_secs,
            );
            let evaluated = state
                .settlement
                .external_intake
                .registry
                .evaluate_for_commitment(eval_adapter.as_ref(), &evidence, &policy)
                .map_err(|e| format!("External domain policy refused commitment: {e}"))?;
            if has_quorum_policy {
                let Some(committed_att) = reg
                    .attestations
                    .get(&(commitment.domain_height, evidence.evidence_version))
                    .filter(|att| {
                        reg.is_quorum_decided(att.height, att.evidence_version, &att.state_root)
                    })
                else {
                    return Err(format!(
                        "Domain {} height {} requires a decided external quorum attestation before advancing commitment",
                        commitment.domain_id, commitment.domain_height
                    ));
                };
                if committed_att.state_root != commitment.state_root
                    || committed_att.state_root != evaluated.state_root
                {
                    return Err(format!(
                        "Domain {} height {} commitment state root does not match decided external quorum attestation",
                        commitment.domain_id, commitment.domain_height
                    ));
                }
            }
            let bridge = crate::cross_domain::external::ExternalDomainFinalityBridge::new(
                entry.spec.build(is_eth_sync.then(bls), None),
                policy,
            );
            if bridge.adapter_id() != evidence.adapter {
                return Err(format!(
                    "Domain {} rebuilt adapter {} but the evidence names {}",
                    commitment.domain_id,
                    hex::encode(bridge.adapter_id().0),
                    hex::encode(evidence.adapter.0)
                ));
            }
            ensure_adapter_name(domain, bridge.adapter_name())?;
            bridge.verify_finality_observed_in(
                &state.scheme_registry,
                domain,
                commitment,
                proof,
                observer,
            )
        }
        ConsensusKind::AiInference => {
            let adapter = crate::domain::AiInferenceFinalityAdapter;
            ensure_adapter_name(domain, adapter.adapter_name())?;
            let status = adapter.verify_finality_observed_in(
                &state.scheme_registry,
                domain,
                commitment,
                proof,
                observer,
            );
            require_active_attester_authorities(state, proof, "AI inference")?;
            status
        }
    }
    .map_err(|e| e.to_string())?;

    // Account writes were refused before the proof was checked. A
    // finality verdict cannot upgrade a domain authority into an account
    // owner, even when the domain is governance-admitted.
    // The same seam, applied to the roots' consumers rather than to
    // the commitment itself: a root no proof binds is never anchored
    // (`accept_verified_commitment`) and never trusted as an event
    // root (`SettlementProofVerifier`, `submit_relay_proof`). See
    // [`CommitmentAttestation`] for why a PoS or BFT certificate
    // cannot make one trustworthy.
    //
    // The attestation table is written per domain kind and the proof
    // shape per proof family; both encode the same fact from one side
    // each. They are checked against each other here so a future
    // adapter cannot anchor a root its own proof does not bind: the
    // shape is what the signatures actually cover, and it is not
    // trusted - it is the table this module's tests pin.
    if status == FinalityStatus::Finalized
        && !CommitmentAttestation::for_domain(domain).is_bound_by(proof.shape().binds)
    {
        return Err(format!(
            "Domain {} proof does not bind a field settlement anchors for it",
            commitment.domain_id
        ));
    }
    Ok(status)
}

/// What a prover's answer to a proof-market task is worth.
enum ProverAnswer {
    /// The commitment is final.
    Proven,
    /// The proof is false whatever the chain holds: the prover answers for it.
    False(String),
}

/// Judge a prover's proof, and tell a false one from one the chain cannot take
/// now.
///
/// Between assignment and answer the domain may freeze, change its signer set
/// or lose a member, and none of that is the prover's doing: the operator of
/// the domain, who may be the task's creator, could otherwise burn the bond of
/// an honest prover. Such an answer is refused; the task stays assigned and the
/// prover may answer again until the deadline.
///
/// # Errors
///
/// The reason the chain cannot judge the proof now.
fn judge_prover_answer(
    state: &AccountState,
    ctx: &SettlementTxContext,
    answer: &crate::domain::VerifiedDomainCommitment,
) -> Result<ProverAnswer, SettlementTxError> {
    let commitment = &answer.commitment;
    let proof = &answer.proof;
    let domain =
        validate_commitment_metadata(state, commitment).map_err(SettlementTxError::Refused)?;
    if commitment.validator_set_hash != domain.validator_set_hash {
        return Err(SettlementTxError::Refused(format!(
            "domain {} stands under another validator set than the proof",
            domain.id
        )));
    }
    refuse_weak_quorum_on_public_networks(state, ctx.chain_id, commitment.domain_id, proof)?;
    let status = commitment_finality_status(
        state,
        commitment,
        proof,
        ctx.bls,
        &mut crate::crypto::facts::NullObserver,
    );
    // The verdict on these also reads the clock, the registrations or the
    // memberships of the day, so a refusal does not say the proof is false.
    let reads_the_day = matches!(
        domain.kind,
        ConsensusKind::Custom(_) | ConsensusKind::AiInference
    ) || state.poa_is_permissioned(domain.id);
    match status {
        Ok(FinalityStatus::Finalized) => Ok(ProverAnswer::Proven),
        Ok(FinalityStatus::Pending {
            required_depth,
            observed_depth,
        }) => Err(SettlementTxError::Refused(format!(
            "the proof is not deep enough yet: required={required_depth}, observed={observed_depth}"
        ))),
        Ok(FinalityStatus::Rejected(reason)) | Err(reason) if reads_the_day => {
            Err(SettlementTxError::Refused(reason))
        }
        Ok(FinalityStatus::Rejected(reason)) | Err(reason) => Ok(ProverAnswer::False(reason)),
    }
}

/// The nonce writes a commitment carries, checked against the state they
/// would move: bounded in number, each strictly above the current nonce and
/// clear of `u64::MAX`.
fn validate_commitment_state_updates(
    state: &AccountState,
    commitment: &DomainCommitment,
) -> Result<(), String> {
    if commitment.state_updates.len() > crate::domain::types::MAX_STATE_UPDATES {
        return Err(format!(
            "Too many state updates in domain commitment: {} > {}",
            commitment.state_updates.len(),
            crate::domain::types::MAX_STATE_UPDATES
        ));
    }
    for (addr, new_nonce) in &commitment.state_updates {
        let current = state.get_nonce(addr);
        if *new_nonce <= current {
            return Err(format!(
                "Commitment nonce invariant violation for domain {} height {}",
                commitment.domain_id, commitment.domain_height
            ));
        }
        if *new_nonce >= u64::MAX - 1000 {
            return Err(format!(
                "Commitment nonce suspiciously near u64::MAX for domain {} addr {}",
                commitment.domain_id, addr
            ));
        }
    }
    Ok(())
}

/// What a domain kind's finality proof binds beyond the checkpoint hash.
///
/// Every adapter checks the checkpoint `(chain_id, epoch, height, hash)`
/// against the commitment. What differs is the rest of the commitment:
///
/// - a `PoA` (and the storage/AI attestation adapters that reuse it) signs
///   `poa_commit_signing_message`, which covers the parent, all three roots,
///   the sequence, the timestamp, the producer and the nonce writes;
/// - a `PoW` header carries the parent and all three roots, and the adapter
///   compares each one with the commitment;
/// - a ZK claim binds the state root, through the accepted proof claim;
/// - a `PoS` or BFT certificate is an aggregate of precommits over the
///   checkpoint hash alone. Nothing else in the commitment is signed, so
///   every other field is chosen by whoever submits it.
///
/// `Custom` is treated as the weakest case (a plugin or an external-domain
/// framework decides its own proof, so this layer cannot claim a binding it
/// has not checked): fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CommitmentAttestation {
    /// The proof binds `state_root`.
    pub state_root: bool,
    /// The proof binds `tx_root`.
    pub tx_root: bool,
    /// The proof binds `event_root`.
    pub event_root: bool,
    /// The proof binds `parent_domain_block_hash`.
    pub parent: bool,
    /// The proof binds a hub echo: the block hash it certifies is the hash
    /// of an in-tree header that carries the echo digest, so the hub opens
    /// the echo by recomputing that hash ([`crate::domain::types::EchoOpening`]).
    #[serde(default)]
    pub hub_echo: bool,
}

impl CommitmentAttestation {
    /// The proof binds every commitment a verdict needs before it may enter
    /// a global certificate: the state, transaction and event roots and the
    /// parent. A hub echo is an extra binding on top of these: it neither
    /// stands in for one nor keeps a fully bound proof from counting.
    #[must_use]
    pub const fn binds_every_commitment(self) -> bool {
        self.state_root && self.tx_root && self.event_root && self.parent
    }

    /// Every field this attestation claims is among `binds`, the fields a
    /// proof's signatures or claim actually cover (`FinalityProof::shape`).
    /// Settlement refuses a finalized proof for which this is false, so a
    /// domain never anchors a root its proof does not bind.
    #[must_use]
    pub(crate) const fn is_bound_by(self, binds: u32) -> bool {
        !(self.state_root && binds & BINDS_STATE_ROOT == 0
            || self.tx_root && binds & BINDS_TX_ROOT == 0
            || self.event_root && binds & BINDS_EVENT_ROOT == 0
            || self.parent && binds & BINDS_PARENT_HASH == 0)
    }

    /// What the proof family registered for `kind` binds.
    #[must_use]
    pub const fn for_kind(kind: &ConsensusKind) -> Self {
        match kind {
            // In-tree PoA and work domains certify the hash of a header that
            // carries the hub echo digest, so the echo opens from it.
            ConsensusKind::PoA | ConsensusKind::PoW => Self {
                state_root: true,
                tx_root: true,
                event_root: true,
                parent: true,
                hub_echo: true,
            },
            ConsensusKind::AiInference => Self {
                state_root: true,
                tx_root: true,
                event_root: true,
                parent: true,
                hub_echo: false,
            },
            // A ZK claim binds the state root alone: the accepted claim's
            // `final_state_root`, which the circuit ties to the state writes.
            // No tx root and no event root are covered by the proof, and an
            // earlier version of this table said they were - which is how a
            // relayer could have carried a ZK domain's event tree into the
            // bridge and the relayer verifier, both of which read this table
            // as the licence to trust the root.
            ConsensusKind::Zk => Self {
                state_root: true,
                tx_root: false,
                event_root: false,
                parent: false,
                hub_echo: false,
            },
            // PoH and PoSpace finalize on the same certificate as `PoS` and BFT
            // - precommits over the checkpoint `(height, hash)` - so this table
            // says exactly what it says for those kinds: the certificate binds
            // the block hash and nothing else, and every other field of the
            // commitment is chosen by whoever submits it.
            //
            // What protects the *parent* for these two families is not this
            // table but the adapter: before the certificate is read,
            // `PohFinalityAdapter` recomputes the digest that
            // `parent_domain_block_hash` must advance to over a slot, and
            // `PospaceFinalityAdapter` recomputes the plot response to the
            // challenge the parent and height derive, refusing a commitment
            // whose block hash is any other value. That check is structural and
            // runs for every proof variant, so a re-pointed parent is already
            // refused there.
            //
            // Claiming `parent: true` here would be a lie in the other
            // direction: this table is checked against `FinalityProof::shape`
            // before a commitment anchors, and a BFT certificate's shape binds
            // no parent, so the claim would make every honest PoH block
            // unfinalizable. The table describes the proof; the adapter is
            // where the equation lives.
            //
            // `state_root` stays false for PoSpace even though the plot
            // response equation is computed over that field. What the equation
            // proves is that the field is a *plot commitment* the block answers
            // a challenge for; it does not prove it is the domain's state root.
            // This table is what licenses `external_roots` anchoring
            // (`accept_verified_commitment`) and event-root trust
            // (`ProofVerifier`), so a field whose meaning has been repurposed
            // is exactly the case it must fail closed on.
            ConsensusKind::Poh => Self {
                state_root: false,
                tx_root: false,
                event_root: false,
                parent: false,
                hub_echo: false,
            },
            ConsensusKind::Pospace => Self {
                state_root: false,
                tx_root: false,
                event_root: false,
                parent: false,
                hub_echo: false,
            },
            // A stake certificate binds the block hash alone; for an
            // in-tree domain that hash is its header's, so the echo opens
            // from the header.
            ConsensusKind::PoS | ConsensusKind::Bft => Self {
                state_root: false,
                tx_root: false,
                event_root: false,
                parent: false,
                hub_echo: true,
            },
            ConsensusKind::Dag | ConsensusKind::Custom(_) => Self {
                state_root: false,
                tx_root: false,
                event_root: false,
                parent: false,
                hub_echo: false,
            },
        }
    }

    /// What the finality adapter configured for `domain` actually attests.
    ///
    /// A `bitcoin-spv-v1` header commits only to its `prev_hash` (`parent`) and
    /// `merkle_root` (`tx_root`); it has no state root or event root, so settlement
    /// advances the domain's tip and tx-root window without demanding a non-zero
    /// `state_root` or treating an `event_root` as proven.
    #[must_use]
    pub fn for_domain(domain: &ConsensusDomain) -> Self {
        if domain.kind == ConsensusKind::PoW
            && domain.finality_adapter == crate::domain::types::BITCOIN_SPV_ADAPTER
        {
            Self {
                state_root: false,
                tx_root: true,
                event_root: false,
                parent: true,
                hub_echo: false,
            }
        } else {
            Self::for_kind(&domain.kind)
        }
    }

    /// What a specific verified `proof` binds for `domain`.
    ///
    /// Structural DAG-family proofs ([`FinalityProof::Dag`], [`FinalityProof::DagPq`],
    /// [`FinalityProof::Poh`], [`FinalityProof::PohPq`], [`FinalityProof::Pospace`],
    /// [`FinalityProof::PospacePq`]) fold `crate::domain::finality_adapter::poa_commit_signing_message`
    /// into every authority signature, binding `state_root`, `tx_root`, `event_root`,
    /// and `parent_domain_block_hash`; BFT/PoS certificates accepted by those same
    /// domains bind `domain_block_hash` alone and remain `false`.
    ///
    /// Convenience: exposed for proof-level settlement inspection and universal
    /// finality profile derivation without loosening [`Self::for_domain`].
    #[must_use]
    pub fn for_proof(domain: &ConsensusDomain, proof: &FinalityProof) -> Self {
        // `Raw` is the envelope of an external proof. No in-tree adapter takes
        // it, and the one that does (`external-domain-finality-v1`, for a
        // `Custom` domain) hands it to the external intake, which vouches for
        // the evidence and for no field of the commitment around it.
        if matches!(proof, FinalityProof::Raw(_)) {
            return Self {
                state_root: false,
                tx_root: false,
                event_root: false,
                parent: false,
                hub_echo: false,
            };
        }
        match (&domain.kind, proof) {
            (ConsensusKind::Dag, FinalityProof::Dag { .. } | FinalityProof::DagPq { .. })
            | (ConsensusKind::Poh, FinalityProof::Poh { .. } | FinalityProof::PohPq { .. })
            | (
                ConsensusKind::Pospace,
                FinalityProof::Pospace { .. } | FinalityProof::PospacePq { .. },
            ) => Self {
                state_root: true,
                tx_root: true,
                event_root: true,
                parent: true,
                hub_echo: false,
            },
            _ => Self::for_domain(domain),
        }
    }
}

/// Whether the domain of `commitment` passed its height, or a commitment waits
/// there for the ones before it.
fn height_is_taken(state: &AccountState, commitment: &DomainCommitment) -> bool {
    let (domain_id, height) = (commitment.domain_id, commitment.domain_height);
    let settlement = &state.settlement;
    let passed = settlement
        .domains
        .get(domain_id)
        .is_some_and(|domain| height <= domain.last_committed_height);
    passed
        || settlement
            .commitments
            .at_height(domain_id, height)
            .next()
            .is_some()
}

/// Whether a rival of a committed block is evidence against `domain` and
/// freezes it.
///
/// Signers answer for two blocks at one height. Work names nobody: whoever
/// spends the domain's difficulty floor writes a rival, so on a work domain a
/// freeze is a switch anyone can buy. Where value rests on the domain (its
/// bridge is on) the switch still closes the value path, and the floor there
/// prices it. A work domain with the bridge off carries no value and its floor
/// is one its own producer meets in seconds: the first finalized block stands
/// and its rival is refused.
#[must_use]
pub(crate) fn rival_freezes(domain: &ConsensusDomain) -> bool {
    domain.kind != ConsensusKind::PoW || domain.bridge_enabled
}

/// Freeze a domain for contradicting its committed history. A pending
/// governance unfreeze of the same domain is withdrawn: the contradiction is
/// newer than the vote.
pub(crate) fn freeze_domain(
    state: &mut AccountState,
    domain_id: DomainId,
    reason: String,
) -> CommitmentOutcome {
    if let Some(domain) = state.settlement.domains.get_mut(domain_id) {
        domain.status = DomainStatus::Frozen;
    }
    // The freeze is immediate: the domain stops being an echo domain now,
    // and its facts are quarantined by every read that names them.
    state.settlement.ldf.drop_domain_echoes(domain_id);
    state
        .settlement
        .relayer_policy
        .record_domain_freeze(domain_id, state.current_block_height);
    state
        .governance
        .applied_domain_unfreezes
        .retain(|u| u.domain_id != domain_id);
    CommitmentOutcome::Frozen(reason)
}

/// Accept a commitment whose finality is already verified: idempotence,
/// equivocation, ordering, then the contiguous advance.
///
/// # Errors
///
/// A stale or conflicting commitment that is not evidence of equivocation,
/// a registry refusal, or nonce writes that break the account invariants.
pub(crate) fn accept_commitment(
    state: &mut AccountState,
    mut commitment: DomainCommitment,
) -> Result<CommitmentOutcome, String> {
    let domain = validate_commitment_metadata(state, &commitment)?.clone();

    if domain.validator_set_hash != [0u8; 32]
        && commitment.validator_set_hash != domain.validator_set_hash
    {
        return Err(format!(
            "Commitment validator set hash mismatch for domain {}",
            commitment.domain_id
        ));
    }

    let existing = state
        .settlement
        .commitments
        .find_by_height(commitment.domain_id, commitment.domain_height);
    let attested = CommitmentAttestation::for_domain(&domain);
    let kind_attested = CommitmentAttestation::for_kind(&domain.kind);
    // When an adapter narrows its ConsensusKind's attestation surface (such as
    // `bitcoin-spv-v1` under `ConsensusKind::PoW`, whose 80-byte header binds
    // `parent` and `tx_root` but never a `state_root` or `event_root`), scrub
    // the unattested roots before any comparison or persistence so downstream
    // proof verifiers consulting `for_kind` cannot accept a relayer-supplied
    // fabricated event tree or state root.
    if kind_attested.state_root && !attested.state_root {
        commitment.state_root = [0u8; 32];
    }
    if kind_attested.event_root && !attested.event_root {
        commitment.event_root = [0u8; 32];
    }
    let agrees_on_attested = |prev: &DomainCommitment, cand: &DomainCommitment| -> bool {
        use subtle::ConstantTimeEq;
        bool::from(prev.domain_block_hash.ct_eq(&cand.domain_block_hash))
            && (!attested.state_root || bool::from(prev.state_root.ct_eq(&cand.state_root)))
            && (!attested.tx_root || bool::from(prev.tx_root.ct_eq(&cand.tx_root)))
            && (!attested.event_root || bool::from(prev.event_root.ct_eq(&cand.event_root)))
    };

    let freezes = rival_freezes(&domain);
    let refused_rival = || {
        Err(format!(
            "Domain {} height {}: another block is committed at this height and stands",
            commitment.domain_id, commitment.domain_height
        ))
    };

    if commitment.domain_height <= domain.last_committed_height {
        if let Some(ref existing) = existing {
            if agrees_on_attested(existing, &commitment) {
                return Ok(CommitmentOutcome::Idempotent);
            }
            if !freezes {
                return refused_rival();
            }
            return Ok(freeze_domain(
                state,
                commitment.domain_id,
                format!(
                    "domain {} equivocation at height {}",
                    commitment.domain_id, commitment.domain_height
                ),
            ));
        }
        if commitment.domain_height == domain.last_committed_height
            && commitment.domain_block_hash == domain.last_committed_hash
        {
            return Ok(CommitmentOutcome::Idempotent);
        }
        return Err(format!(
            "Stale or conflicting commitment for domain {} height {}",
            commitment.domain_id, commitment.domain_height
        ));
    }

    if let Some(ref existing) = existing {
        // The same finalized block is not an equivocation merely because a
        // relayer changed an auxiliary sequence number or an unattested root.
        // Divergence on `domain_block_hash` or any finality-attested root
        // (`state_root`, `tx_root`, `event_root`) is cryptographic equivocation.
        if agrees_on_attested(existing, &commitment) {
            return Ok(CommitmentOutcome::Idempotent);
        }
        if !freezes {
            return refused_rival();
        }
        return Ok(freeze_domain(
            state,
            commitment.domain_id,
            format!(
                "domain {} equivocation at height {}",
                commitment.domain_id, commitment.domain_height
            ),
        ));
    }

    let next = domain.last_committed_height.saturating_add(1);
    if commitment.domain_height > next {
        let pending = state
            .settlement
            .commitments
            .pending_count_above(commitment.domain_id, domain.last_committed_height);
        if pending >= crate::domain::commitment_registry::MAX_PENDING_COMMITMENTS_PER_DOMAIN {
            return Err(format!(
                "Pending commitment quota exceeded for domain {} (queued={}, max={})",
                commitment.domain_id,
                pending,
                crate::domain::commitment_registry::MAX_PENDING_COMMITMENTS_PER_DOMAIN
            ));
        }
    }
    if commitment.domain_height == next {
        validate_commitment_state_updates(state, &commitment)?;
        // A parent link only means something when the proof binds it. For a
        // PoS or BFT domain the certificate signs the checkpoint hash and not
        // the parent, so a relayer can submit a genuine certificate for the
        // next height with any parent it likes; storing that commitment would
        // make the honest one a same-height conflict and freeze the domain.
        // Refused before the store is touched. So is a block on another branch
        // of a work domain that carries no value ([`rival_freezes`]).
        let broken_parent = domain.last_committed_hash != [0u8; 32]
            && commitment.parent_domain_block_hash != domain.last_committed_hash;
        if broken_parent && !attested.parent {
            return Err(format!(
                "Domain {} height {}: parent link is not attested by a {} finality proof",
                commitment.domain_id, commitment.domain_height, domain.finality_adapter
            ));
        }
        if broken_parent && !freezes {
            return Err(format!(
                "Domain {} height {}: the block does not continue the committed tip",
                commitment.domain_id, commitment.domain_height
            ));
        }
    }
    let domain_id = commitment.domain_id;
    let budlum_height = state.current_block_height;
    state
        .settlement
        .commitments
        .insert_at_height(commitment, budlum_height)?;
    let outcome = apply_pending_commitments(state, domain_id)?;
    let overdue = overdue_pending_commitments_for_domain(
        state,
        domain_id,
        crate::domain::commitment_registry::DEFAULT_MAX_INCLUSION_LAG_BLOCKS,
    );
    if !overdue.is_empty() {
        tracing::warn!(
            domain_id,
            overdue_count = overdue.len(),
            "pending domain commitments exceeded default forced-inclusion SLA"
        );
    }
    Ok(outcome)
}

/// Advance a domain through every stored commitment that continues its
/// committed tip. Each step checks the parent link, then validates and
/// applies the commitment's nonce writes, then moves the tip and takes the
/// hub messages the block delivered off the domain's queue. A block that
/// waited for an earlier one delivers when its turn comes, not when it landed:
/// its messages would otherwise stay due, and the domain would have to
/// deliver them a second time or stop. A broken
/// parent link freezes the domain when its proof binds the parent and
/// [`rival_freezes`] holds, and drops the commitment otherwise.
fn apply_pending_commitments(
    state: &mut AccountState,
    domain_id: DomainId,
) -> Result<CommitmentOutcome, String> {
    let mut advanced = false;
    loop {
        let (last_height, last_hash, break_freezes) = {
            let domain = state
                .settlement
                .domains
                .get(domain_id)
                .ok_or_else(|| format!("Domain {domain_id} not found"))?;
            (
                domain.last_committed_height,
                domain.last_committed_hash,
                CommitmentAttestation::for_domain(domain).parent && rival_freezes(domain),
            )
        };
        let next_height = last_height.saturating_add(1);
        let Some(com) = state
            .settlement
            .commitments
            .find_by_height(domain_id, next_height)
        else {
            break;
        };
        if last_hash != [0u8; 32] && com.parent_domain_block_hash != last_hash {
            state
                .settlement
                .commitments
                .remove(domain_id, next_height, com.sequence);
            if break_freezes {
                return Ok(freeze_domain(
                    state,
                    domain_id,
                    format!("domain {domain_id} parent hash mismatch at height {next_height}"),
                ));
            }
            // The proof never bound this parent, or anyone could mine the
            // block, so the mismatch says nothing about the domain: the
            // commitment was submitted out of order with a parent the
            // submitter chose. Dropping it (rather than freezing) leaves the
            // domain free to advance on the honest commitment at this height.
            break;
        }
        validate_commitment_state_updates(state, &com)?;
        if !com.state_updates.is_empty() {
            tracing::info!(
                domain_id = com.domain_id,
                domain_height = com.domain_height,
                updates = com.state_updates.len(),
                "applying domain commitment nonce updates"
            );
        }
        for (addr, new_nonce) in &com.state_updates {
            let account = state.get_or_create(addr);
            account.nonce = *new_nonce;
            state.mark_dirty(addr);
        }
        if let Some(domain) = state.settlement.domains.get_mut(domain_id) {
            domain.last_committed_height = next_height;
            domain.last_committed_hash = com.domain_block_hash;
        }
        state.settlement.delivery.take(domain_id, &com.delivered);
        state
            .settlement
            .domains
            .note_activity(domain_id, state.current_block_height);
        advanced = true;
    }
    Ok(if advanced {
        CommitmentOutcome::Advanced
    } else {
        CommitmentOutcome::Stored
    })
}

/// The canonical external chains this chain can hold a finalized-root anchor
/// for: the ones its genesis seeds a consensus domain for.
///
/// The list is a protocol decision, and it is written here rather than read
/// from the registry because the registry is permissionless. `external_roots`
/// is the only trust anchor the bridge, the relayer and
/// `verify_anchored_result` read for an external chain, so "which chain is
/// this domain" may not be a claim a registrant makes: the wire contract
/// reserves ids 1 to 7 for the named chains, and only the ones a genesis
/// actually seeds have an owner. An id nobody seeded - Polygon 5, Arbitrum 6
/// and Optimism 7 on every current network - can be registered by any funded
/// account, and before this list it could then write that chain's anchor: the
/// registrant declared the chain id it wanted, mined a header chain at its own
/// one-bit difficulty floor, and the root the bridge gates read as Polygon's
/// finalized state was its own. Adding a chain here goes with a genesis domain
/// for it, which is a protocol upgrade; `a_bridge_enabled_genesis_domain_is_an_anchor_recognized_chain`
/// keeps the two from drifting apart.
const ANCHOR_RECOGNIZED_CHAINS: [crate::core::transaction::ExternalChain; 4] = [
    crate::core::transaction::ExternalChain::Ethereum,
    crate::core::transaction::ExternalChain::Solana,
    crate::core::transaction::ExternalChain::Bitcoin,
    crate::core::transaction::ExternalChain::Avalanche,
];

/// The named external chain `id` may hold an anchor for, if any.
#[must_use]
pub fn anchor_recognized_chain(id: u32) -> Option<crate::core::transaction::ExternalChain> {
    let chain = crate::core::transaction::ExternalChain::from_domain_id(id)?;
    ANCHOR_RECOGNIZED_CHAINS.contains(&chain).then_some(chain)
}

/// Whether `domain` is the external chain its canonical id names: the id is
/// one the layer anchors for, and the record declares that chain's own chain
/// id. The canonical ids also seat the hub's echo domains, which declare the
/// hub's chain id and are no external chain.
#[must_use]
pub(crate) fn is_the_chain_it_names(domain: &ConsensusDomain) -> bool {
    anchor_recognized_chain(domain.id)
        .is_some_and(|chain| domain.domain_chain_id == chain.canonical_chain_id())
}

/// Accept a verified commitment and anchor its state root as the domain's
/// external root, the value the relayer gate reads.
///
/// Only a proof that binds the root can anchor one. A `PoS` or BFT certificate
/// signs the checkpoint hash and nothing else, so a commitment under it carries
/// no root this layer could honestly anchor - the anchor stays unwritten and
/// the commitment advances the domain's height and hash alone. A relayer that
/// carried a genuine certificate could otherwise claim any state root, and the
/// map written here is the value the relayer gate reads when it accepts an
/// "intent executed" result.
///
/// # Errors
///
/// A zero state root, or any refusal of [`accept_commitment`].
pub(crate) fn accept_verified_commitment(
    state: &mut AccountState,
    commitment: DomainCommitment,
) -> Result<CommitmentOutcome, String> {
    let domain_id = commitment.domain_id;
    let domain_height = commitment.domain_height;
    let state_root = commitment.state_root;
    let (height_before, attests_state_root) = state
        .settlement
        .domains
        .get(domain_id)
        .map(|domain| {
            (
                domain.last_committed_height,
                CommitmentAttestation::for_domain(domain).state_root,
            )
        })
        .ok_or_else(|| format!("Unknown consensus domain {domain_id}"))?;
    if !attests_state_root {
        let outcome = accept_commitment(state, commitment)?;
        return Ok(outcome);
    }
    // A zero state root anchors nothing; refused before anything
    // moves (fail-closed).
    if state_root == [0u8; 32] {
        return Err(format!(
            "Domain {domain_id} height {domain_height}: zero state root, no external-root anchor written (fail-closed)"
        ));
    }
    // Whose anchor this would be. The anchor map is keyed by the same small
    // integers `ExternalChain::domain_id()` hands out (Ethereum 1 ... Optimism
    // 7), and domain registration is permissionless: a registrant that picks one
    // of those ids would be writing the finalized root of an external chain it
    // does not own, which is exactly the value the bridge and relayer gates read
    // as that chain's anchor. A domain may anchor under a claimed id only when
    // it is the domain of the chain that id names.
    // Two conditions, and both are needed. The chain has to be one this chain
    // recognizes at all (the list above: an id nobody seeded cannot be claimed
    // into existence), and the domain that declares it has to declare the
    // chain's canonical id. The second alone was not a gate: registration is
    // permissionless, so a registrant supplied both sides of the comparison.
    // Permissionless PoW domains outside the canonical set also may not write
    // `external_roots`: a registrant chooses its own difficulty floor and could
    // otherwise self-mine arbitrary roots to satisfy AppBinding claims.
    let may_anchor = state
        .settlement
        .domains
        .get(domain_id)
        .is_some_and(|domain| {
            if crate::core::transaction::ExternalChain::from_domain_id(domain_id).is_some() {
                is_the_chain_it_names(domain)
            } else {
                domain.kind != ConsensusKind::PoW
            }
        });
    let outcome = accept_commitment(state, commitment)?;
    // An idempotent resubmission of an old commitment must not move the
    // anchor back to its older state root, and a frozen domain
    // anchors nothing.
    if domain_height <= height_before || outcome != CommitmentOutcome::Advanced {
        return Ok(outcome);
    }
    if !may_anchor {
        return Ok(outcome);
    }
    // The anchor is the root of the tip. A commitment that closes a gap moves
    // the tip past itself, to the last of the stored ones behind it.
    let tip = state
        .settlement
        .domains
        .get(domain_id)
        .map_or(0, |domain| domain.last_committed_height);
    let anchored = state
        .settlement
        .commitments
        .find_by_height(domain_id, tip)
        .is_some_and(|com| state.anchor_external_root(domain_id, com.state_root));
    if !anchored {
        return Err(format!(
            "Domain {domain_id} height {tip}: anchor write failed after acceptance (invariant broken)"
        ));
    }
    Ok(outcome)
}

/// Register a sovereign template, bound to the consensus domain it names.
///
/// # Errors
///
/// The registry's refusal: unknown domain, kind or operator mismatch, or an
/// invalid template. A template that says the authorities are known by KYC is
/// also refused while the domain has no admin: nobody admits anybody there and
/// every registered key counts.
pub fn register_sovereign_template(
    state: &mut AccountState,
    template: SovereignDomainTemplate,
) -> Result<(), String> {
    if template.requires_kyc && !state.poa_is_permissioned(template.domain_id) {
        return Err(format!(
            "domain {} admits nobody by KYC: seat its first admin (PoaAddAdmin) before a \
             template says so",
            template.domain_id
        ));
    }
    let registries = &mut state.settlement;
    registries
        .sovereign
        .register_template_for_domain(template, &registries.domains)
}

/// The template of `domain_id` beside what the chain knows of the domain.
#[must_use]
pub fn sovereign_template_view(
    state: &AccountState,
    domain_id: DomainId,
) -> Option<SovereignTemplateView> {
    let template = state.settlement.sovereign.templates.get(&domain_id)?;
    let domain = state.settlement.domains.get(domain_id)?;
    Some(SovereignTemplateView {
        domain_status: domain.status.into(),
        admission_enforced: state.poa_is_permissioned(domain_id),
        authority_set_current: template.compliance.authority_set_hash == domain.validator_set_hash,
        template: template.clone(),
    })
}

/// `submission` with the proof its posted parts make.
fn with_posted_proof(
    state: &AccountState,
    submission: &ZkProofSubmission,
) -> Result<ZkProofSubmission, String> {
    if !submission.proof.proof_bytes.is_empty() {
        return Err("a submission carries its proof or names the parts of it, not both".into());
    }
    let mut whole = submission.clone();
    let parts = std::mem::take(&mut whole.proof_parts);
    whole.proof.proof_bytes = state.settlement.proof_parts.assemble(&parts)?;
    Ok(whole)
}

/// Verify and record a ZK proof claim that advances a ZK domain.
///
/// Every shape rule is decided before anything moves. A proof whose STARK
/// does not verify is an accepted outcome that burns the proof fee: the
/// submitter asked the chain to verify it and it was false. A claim that
/// conflicts with an accepted one is refused and costs nothing beyond the
/// transaction fee.
///
/// # Errors
///
/// A shape refusal, an unfunded proof fee, or a conflicting claim.
pub fn submit_zk_proof(
    state: &mut AccountState,
    submission: &ZkProofSubmission,
    chain_id: u64,
    chain_height: u64,
    reserve: u64,
) -> Result<ProofAcceptance, String> {
    use bud_proof::ProverAdapter;

    let whole;
    let submission = if submission.proof_parts.is_empty() {
        submission
    } else {
        whole = with_posted_proof(state, submission)?;
        &whole
    };
    if !matches!(
        submission.message.kind,
        crate::cross_domain::MessageKind::Custom(_)
    ) {
        return Err("not a ZK proof: message kind is not custom".into());
    }
    if submission.message.payload_hash != submission.expected_payload_hash() {
        return Err("payload hash does not bind to the supplied proof".into());
    }
    // The proof must belong to THIS chain: a STARK keeps its public inputs
    // consistent only within itself.
    if submission.public_inputs.chain_id != chain_id {
        return Err(format!(
            "proof public inputs bind to chain {} but this chain is {chain_id}",
            submission.public_inputs.chain_id
        ));
    }
    if submission.program.len() > crate::prover::MAX_ZK_PROGRAM_WORDS {
        return Err(format!(
            "zk program length {} exceeds limit {}",
            submission.program.len(),
            crate::prover::MAX_ZK_PROGRAM_WORDS
        ));
    }
    if crate::prover::is_empty_or_halt_only_program(&submission.program) {
        return Err("empty or bare Halt program cannot attest a ZK domain state root".into());
    }
    // The program allowlist: does this program have the right to advance
    // this domain? Empty is fail-closed.
    let claimed_domain = submission.domain();
    let domain = state
        .settlement
        .domains
        .get(claimed_domain)
        .ok_or_else(|| format!("unknown domain {claimed_domain}"))?;
    if domain.kind != ConsensusKind::Zk {
        return Err(format!(
            "domain {claimed_domain} has consensus kind {:?}, not Zk",
            domain.kind
        ));
    }
    if domain.status == DomainStatus::Frozen {
        return Err(format!("domain {claimed_domain} is frozen"));
    }
    if !domain.is_active() {
        return Err(format!("domain {claimed_domain} is not active"));
    }
    let program_hash = crate::prover::zk_program_hash(&submission.program);
    if !domain.zk_program_allowlist.contains(&program_hash) {
        return Err(format!(
            "program {} is not on the zk allowlist of domain {claimed_domain} ({} entries)",
            hex::encode(program_hash),
            domain.zk_program_allowlist.len()
        ));
    }
    // Freshness against the chain height; `0` means the program read no
    // height (see `prover/mod.rs`).
    let claimed_height = submission.public_inputs.block_height;
    if claimed_height != 0
        && claimed_height.abs_diff(chain_height) > crate::prover::MAX_ZK_PROOF_HEIGHT_LAG
    {
        return Err(format!(
            "proof claims block height {claimed_height} but the chain is at {chain_height} (max lag {})",
            crate::prover::MAX_ZK_PROOF_HEIGHT_LAG
        ));
    }
    let claim_height = submission.target_height();
    if claim_height == 0 {
        return Err("zk claim target height 0 is reserved for domain genesis".into());
    }
    if claim_height < domain.last_committed_height {
        return Err(format!(
            "stale zk claim: domain {claimed_domain} already committed at height {} but the claim targets {claim_height}",
            domain.last_committed_height
        ));
    }
    let pi = &submission.public_inputs;
    // A fault proof is not a state transition. A run that stopped with a
    // non-zero exit code committed only the writes it reached, so its digest
    // is a root the allowlisted program never produces on success. Refused
    // before the fee: the protocol rejects the shape, not the submitter's
    // honesty. The block execution proof is the only consumer that handles a
    // failed run, because a reverted transaction still pays its fee.
    if pi.exit_code != 0 {
        return Err(format!(
            "zk proof for domain {claimed_domain} reports exit code {}; a faulted execution cannot advance a domain state root",
            pi.exit_code
        ));
    }
    if claim_height == domain.last_committed_height
        && pi.final_state_root != domain.last_committed_hash
    {
        return Err(format!(
            "zk claim targets height {claim_height} of domain {claimed_domain}, which already commits a different root"
        ));
    }
    if pi.gas_used > pi.gas_limit {
        return Err(format!(
            "proof claims {} gas used against a declared limit of {}",
            pi.gas_used, pi.gas_limit
        ));
    }
    if pi.final_state_root != pi.state_writes_digest {
        return Err(
            "zk proof final_state_root is not the proven state_writes_digest; the committed root must be the value the circuit binds"
                .to_string(),
        );
    }
    // What the submission says of the states is checked before anything is
    // concluded from it.
    let opened_root = crate::prover::zk_state_root(&submission.parent_state)?;
    let published = !submission.state.is_empty();
    if published && crate::prover::zk_state_root(&submission.state)? != pi.final_state_root {
        return Err("the published state is not the one behind the proven root".into());
    }
    let parent_state_root = if claim_height > domain.last_committed_height {
        if domain.last_committed_height == 0 && domain.last_committed_hash == [0u8; 32] {
            domain.genesis_state_root
        } else {
            domain.last_committed_hash
        }
    } else if claim_height <= 1 {
        domain.genesis_state_root
    } else if let Some(prev_claim) = state.settlement.proof_claims.get(&ProofClaimKey {
        domain_id: claimed_domain,
        target_height: claim_height - 1,
    }) {
        prev_claim.final_state_root
    } else {
        domain.genesis_state_root
    };
    // A transition says through its events what it continues, and the event
    // digest is bound by the proof. There are two forms.
    //
    // A linked one logs the root itself. Such a program knows the root and not
    // what is behind it: it cannot compute a writes digest, so whatever it
    // takes for the old state is the prover's word.
    //
    // An opened one logs the old state, write by write. The submission names
    // the same writes, and their digest has to be the root the domain stands
    // on. This is the form for a program whose rule needs the old state.
    let linked = pi.event_digest == crate::prover::linked_event_digest(&parent_state_root);
    let opened = opened_root == parent_state_root
        && pi.event_digest == crate::prover::opened_event_digest(&submission.parent_state);
    if opened && !published {
        return Err("a proof that opens the old state publishes the new one".into());
    }
    let is_chained_transition = pi.final_state_root != [0u8; 32] && (linked || opened);

    if !is_chained_transition {
        // Unchained legacy genesis proofs only carry the 16-byte Horner fold in
        // `initial_state_root`, so they may only advance height 0 when the
        // domain's `genesis_state_root` matches; subsequent heights require a
        // 32-byte collision-resistant chained transition commitment.
        if claim_height > domain.last_committed_height {
            let expected = crate::domain::expected_initial_root(domain, &submission.program)
                .ok_or_else(|| {
                    format!(
                        "zk proof for domain {claimed_domain}: no derivable initial root - a \
                         fold-consistent prover value is not evidence of the starting state"
                    )
                })?;
            if pi.initial_state_root != expected {
                return Err(format!(
                    "zk proof starts from state {} but domain {claimed_domain} starts from {}",
                    hex::encode(pi.initial_state_root),
                    hex::encode(expected)
                ));
            }
        }
    }
    // Bounded advance. An accepted claim parks the tip and nothing lowers it,
    // so a submitter free to name any height could park it out of reach of
    // every honest claim - settlement frozen for the price of one proof fee.
    if claim_height
        > domain
            .last_committed_height
            .saturating_add(crate::prover::MAX_ZK_CLAIM_ADVANCE)
    {
        return Err(format!(
            "zk claim targets height {claim_height} but domain {claimed_domain} is at {} (a claim may advance at most {} heights)",
            domain.last_committed_height,
            crate::prover::MAX_ZK_CLAIM_ADVANCE
        ));
    }
    let key = ProofClaimKey {
        domain_id: claimed_domain,
        target_height: claim_height,
    };
    let final_state_root = pi.final_state_root;
    // A conflicting claim is refused before the fee: the protocol, not the
    // submitter, rejects it.
    let decision = match state
        .settlement
        .proof_claims
        .classify(key, final_state_root)
    {
        Ok(decision) => decision,
        Err(ProofError::ConflictingClaim { .. }) => {
            return Err(format!(
                "conflicting proof claim for domain {} height {}",
                key.domain_id, key.target_height
            ));
        }
        Err(other) => return Err(other.to_string()),
    };

    let fee = state.registry.params().proof_submission_fee;
    let needed = fee
        .checked_add(reserve)
        .ok_or_else(|| "proof fee plus transaction fee reserve overflows u64".to_string())?;
    let submitter = submission.submitter();
    // Enforce spendable_balance (not raw balance) so cliff-locked vesting
    // allocations and the burn-reserve account cannot spend locked tokens
    // as proof fees.
    let balance = state.spendable_balance(&submitter);
    if balance < needed {
        return Err(format!(
            "insufficient balance for proof fee: have {balance}, need {needed}"
        ));
    }
    // The proof fee leaves the submitter whatever the verdict, and no pool
    // receives it: it is burned, and recorded as burned.
    let account = state.get_or_create(&submitter);
    account.balance = account
        .balance
        .checked_sub(fee)
        .ok_or_else(|| "proof fee sender balance underflow".to_string())?;
    state.mark_dirty(&submitter);
    state.burned_total = state.burned_total.saturating_add(fee);

    let max_witness_rows =
        u64::try_from(bud_proof::plonky3_prover::MAX_PROVER_WITNESS_ROWS).unwrap_or(u64::MAX);
    let trace_rows_within_limit = usize::try_from(pi.trace_len)
        .ok()
        .and_then(bud_proof::plonky3_prover::bud_air_rows)
        .and_then(|rows| u64::try_from(rows).ok())
        .is_some_and(|rows| rows <= max_witness_rows);
    if !trace_rows_within_limit {
        return Ok(ProofAcceptance::Rejected);
    }

    if bud_proof::DefaultAdapter::verify(&submission.proof, pi, &submission.program).is_err() {
        return Ok(ProofAcceptance::Rejected);
    }
    match decision {
        ClaimDecision::Duplicate => Ok(ProofAcceptance::Idempotent),
        ClaimDecision::New => {
            state
                .settlement
                .proof_claims
                .record(AcceptedProofClaim {
                    key,
                    final_state_root,
                    prover: submitter,
                    rewarded: false,
                    accepted_at: state.current_block_height,
                    state: submission.state.clone(),
                })
                .map_err(|e| format!("proof claim refused: {e}"))?;
            // Bind the domain's progress to this proof's final root: the next
            // proof cannot claim behind it, and bridge verification reads it.
            if let Some(domain) = state.settlement.domains.get_mut(claimed_domain) {
                domain.last_committed_height = key.target_height;
                domain.last_committed_hash = final_state_root;
            }
            state
                .settlement
                .domains
                .note_activity(claimed_domain, state.current_block_height);
            Ok(ProofAcceptance::Accepted {
                rewarded: false,
                reward: 0,
            })
        }
    }
}

/// Whether a governance domain unfreeze can apply to `state` as it stands.
///
/// The executor asks before it queues the request and
/// [`apply_domain_unfreezes`] asks again when it applies it, so a vote whose
/// domain is unknown, already active or under another validator set is recorded
/// as refused instead of as executed with nothing behind it.
///
/// # Errors
///
/// The reason the domain keeps its status.
pub fn check_domain_unfreeze(
    state: &AccountState,
    req: &crate::core::account::PendingDomainUnfreeze,
) -> Result<(), String> {
    let domain_id = req.domain_id;
    let domain = state
        .settlement
        .domains
        .get(domain_id)
        .ok_or_else(|| format!("domain {domain_id} is not registered"))?;
    // A safety fault the Sentry saw freezes the circuit and leaves the
    // registry record alone. The vote is the way back for both.
    let circuit_frozen = domain.status == DomainStatus::Active
        && state
            .bridge_state
            .consensus_sentry
            .domain(
                &crate::cross_domain::external::sentry::ConsensusSentry::domain_key_for_id(
                    domain_id,
                ),
            )
            .is_some_and(|watched| watched.holds.iter().any(|hold| hold.needs_governance()));
    if domain.status != DomainStatus::Frozen && !circuit_frozen {
        return Err(format!(
            "domain {domain_id} is not frozen (current status {:?})",
            domain.status
        ));
    }
    if req.expected_validator_set_hash != [0u8; 32]
        && domain.validator_set_hash != req.expected_validator_set_hash
    {
        return Err(format!(
            "domain {domain_id} validator set hash is {} but the vote expected {}; it needs a new proposal",
            hex::encode(domain.validator_set_hash),
            hex::encode(req.expected_validator_set_hash)
        ));
    }
    Ok(())
}

/// Apply the governance-queued domain unfreezes a block drains, inside the
/// `(state, block) -> state` transition. Each request unfreezes a frozen
/// domain whose validator set still matches the one the vote saw; a request
/// that no longer matches is skipped and needs a new proposal. The governance
/// ledger records the decisions that applied, the newest one per domain, and
/// never a refused one. Returns the domains it unfroze, so the node can release
/// its observational ledgers.
pub fn apply_domain_unfreezes(
    state: &mut AccountState,
    pending: &[crate::core::account::PendingDomainUnfreeze],
) -> Vec<DomainId> {
    /// The newest applied decisions the governance ledger keeps.
    const MAX_APPLIED_DOMAIN_UNFREEZES: usize = 256;
    let mut unfrozen = Vec::new();
    for req in pending {
        let domain_id = req.domain_id;
        if let Err(reason) = check_domain_unfreeze(state, req) {
            tracing::warn!("UnfreezeGovernance: {reason}");
            continue;
        }
        // A record the vote finds `Active` is here for its frozen circuit.
        let registry_frozen = state
            .settlement
            .domains
            .get(domain_id)
            .is_some_and(|domain| domain.status == DomainStatus::Frozen);
        let moved = if registry_frozen {
            state
                .settlement
                .domains
                .transition_status_checked(domain_id, DomainStatus::Active)
        } else {
            Ok(())
        };
        match moved {
            Ok(()) => {
                carry_decision_into_sentry(state, domain_id);
                crate::settlement::app_binding::credit_suspension(state, domain_id);
                // A frozen domain could commit nothing: its inactivity window
                // starts again with the thaw.
                state
                    .settlement
                    .domains
                    .note_activity(domain_id, state.current_block_height);
                state
                    .settlement
                    .relayer_policy
                    .record_domain_unfreeze(domain_id, state.current_block_height);
                let applied = &mut state.governance.applied_domain_unfreezes;
                applied.retain(|earlier| earlier.domain_id != domain_id);
                applied.push(req.clone());
                let excess = applied.len().saturating_sub(MAX_APPLIED_DOMAIN_UNFREEZES);
                applied.drain(..excess);
                tracing::info!(
                    "Governance unfreeze: domain {} unfrozen via justification {}",
                    domain_id,
                    hex::encode(req.justification_hash)
                );
                unfrozen.push(domain_id);
            }
            Err(e) => {
                tracing::warn!("UnfreezeGovernance: domain {domain_id} transition failed: {e}");
            }
        }
    }
    unfrozen
}

/// Return any pending commitments for `domain_id` whose Budlum inclusion age
/// meets or exceeds `max_inclusion_lag` blocks (forced-inclusion SLA monitor).
#[must_use]
pub(crate) fn overdue_pending_commitments_for_domain(
    state: &AccountState,
    domain_id: DomainId,
    max_inclusion_lag: u64,
) -> Vec<DomainCommitment> {
    let Some(domain) = state.settlement.domains.get(domain_id) else {
        return Vec::new();
    };
    state.settlement.commitments.overdue_pending_commitments(
        domain_id,
        domain.last_committed_height,
        state.current_block_height,
        max_inclusion_lag,
    )
}

/// Whether a governance tip reset can apply to `state` as it stands.
///
/// The executor asks before it queues the request, when an earlier reset of
/// the same domain may still wait in this block: the tip is then the one that
/// reset leaves. [`apply_domain_tip_resets`] asks again after the queue is
/// drained, when the domain record holds the tip.
///
/// # Errors
///
/// The reason the tip stays where it is.
pub fn check_domain_tip_reset(
    state: &AccountState,
    req: &crate::core::account::PendingDomainTipReset,
) -> Result<(), String> {
    let domain_id = req.domain_id;
    let domain = state
        .settlement
        .domains
        .get(domain_id)
        .ok_or_else(|| format!("domain {domain_id} is not registered"))?;
    let tip = state
        .pending_domain_tip_resets
        .iter()
        .rev()
        .find(|queued| queued.domain_id == domain_id)
        .map_or(domain.last_committed_height, |queued| queued.target_height);
    if req.target_height > tip {
        return Err(format!(
            "domain {domain_id} target height {} exceeds the committed height {tip}",
            req.target_height
        ));
    }
    if req.target_height == 0 {
        if req.target_hash != domain.genesis_state_root {
            return Err(format!(
                "domain {domain_id} target height 0 must restore the genesis state root"
            ));
        }
        return Ok(());
    }
    // The commitment at the target height stays, with its state root anchored
    // again. A tip hash that names another block would leave a record whose
    // tip and stored commitment disagree, and the next honest commitment
    // would then freeze the domain over its parent link.
    if let Some(stored) = state
        .settlement
        .commitments
        .find_by_height(domain_id, req.target_height)
    {
        if stored.domain_block_hash != req.target_hash {
            return Err(format!(
                "domain {domain_id} committed block {} at height {}, not {}",
                hex::encode(stored.domain_block_hash),
                req.target_height,
                hex::encode(req.target_hash)
            ));
        }
    }
    // The same for a zk domain, whose tip is a proven root.
    let key = ProofClaimKey {
        domain_id,
        target_height: req.target_height,
    };
    if let Some(claim) = state.settlement.proof_claims.get(&key) {
        if claim.final_state_root != req.target_hash {
            return Err(format!(
                "domain {domain_id} proved root {} at height {}, not {}",
                hex::encode(claim.final_state_root),
                req.target_height,
                hex::encode(req.target_hash)
            ));
        }
    }
    Ok(())
}

/// Queue again for `domain_id` the living hub messages its blocks above
/// `height` took in. Those blocks are about to go; a message left out of the
/// queue would never have to be taken in by the blocks that replace them.
fn requeue_deliveries_above(state: &mut AccountState, domain_id: DomainId, height: u64) {
    let now = state.current_block_height;
    let settlement = &mut state.settlement;
    for id in settlement.commitments.delivered_above(domain_id, height) {
        if let Some(message) = state.message_registry.get(&id) {
            settlement
                .delivery
                .enqueue(domain_id, id, now, message.expiry_height);
        }
    }
}

/// Apply governance-queued consensus domain tip rollbacks inside the
/// deterministic `(state, block) -> state` transition, rolling back the
/// domain's `last_committed_height`/`last_committed_hash`, any accepted proof
/// claims strictly above `target_height`, any stored commitments strictly above
/// `target_height`, and synchronizing `external_roots` with the target tip.
/// What rested on the dropped blocks goes with them
/// (`SettlementRegistries::take_back_above`), and the hub messages they had
/// taken in wait for the domain again.
pub fn apply_domain_tip_resets(
    state: &mut AccountState,
    pending: &[crate::core::account::PendingDomainTipReset],
) -> Vec<DomainId> {
    let mut reset = Vec::new();
    for req in pending {
        let domain_id = req.domain_id;
        if let Err(reason) = check_domain_tip_reset(state, req) {
            tracing::warn!("ResetConsensusDomainTip: {reason}");
            continue;
        }
        let attests_state_root = {
            let Some(domain) = state.settlement.domains.get_mut(domain_id) else {
                continue;
            };
            domain.last_committed_height = req.target_height;
            // Height 0 has no block. What the vote names there is the state
            // the domain starts from, and the first block does not have that
            // root for a parent.
            domain.last_committed_hash = if req.target_height == 0 {
                [0u8; 32]
            } else {
                req.target_hash
            };
            CommitmentAttestation::for_domain(domain).state_root
        };
        requeue_deliveries_above(state, domain_id, req.target_height);
        state
            .settlement
            .take_back_above(domain_id, req.target_height);
        let pruned_claims = state
            .settlement
            .proof_claims
            .rollback_domain_above(domain_id, req.target_height);
        let pruned_commitments = state
            .settlement
            .commitments
            .rollback_domain_above(domain_id, req.target_height);
        // Keep `external_roots` synchronized with the rolled-back domain tip so
        // orphaned pre-reorg roots cannot remain trusted by the bridge or relayer,
        // verifying the restored commitment through its content-addressed digest.
        if req.target_height == 0 || !attests_state_root {
            state.external_roots.remove(&domain_id);
        } else if let Some(target_com) = state
            .settlement
            .commitments
            .find_by_height(domain_id, req.target_height)
        {
            let expected_da_hash =
                crate::domain::commitment_registry::DomainCommitmentRegistry::canonical_commitment_hash(
                    &target_com,
                );
            let verified = state.settlement.commitments.get_verified_by_canonical_hash(
                domain_id,
                req.target_height,
                &expected_da_hash,
            );
            if verified.is_some_and(|com| com.state_root != [0u8; 32]) {
                let _ = state.anchor_external_root(domain_id, target_com.state_root);
            } else {
                state.external_roots.remove(&domain_id);
            }
        } else {
            state.external_roots.remove(&domain_id);
        }
        carry_decision_into_sentry(state, domain_id);
        state
            .settlement
            .domains
            .note_activity(domain_id, state.current_block_height);
        tracing::info!(
            "Governance tip reset: domain={} target_height={} pruned_claims={} pruned_commitments={} justification={}",
            domain_id,
            req.target_height,
            pruned_claims,
            pruned_commitments,
            hex::encode(req.justification_hash)
        );
        reset.push(domain_id);
    }
    reset
}

/// Apply one settlement write to `state`.
///
/// # Errors
///
/// The [`SettlementTxError`] that names the failed check.
pub fn execute_settlement_tx(
    state: &mut AccountState,
    ctx: &SettlementTxContext,
    tx: &SettlementTx,
) -> Result<(), SettlementTxError> {
    match tx {
        SettlementTx::RegisterDomain(domain) => {
            if domain.operator != Some(ctx.sender) {
                return Err(SettlementTxError::OperatorIsNotSender);
            }
            // Canonical external-chain domain ids (`ExternalChain::from_domain_id`,
            // ids 1..=7) are reserved exclusively for genesis bootstrap domains
            // (`register_domain`). Refusing every permissionless `RegisterDomain`
            // claiming one of these ids prevents an attacker from squatting an
            // unseeded canonical slot regardless of the declared `domain_chain_id`.
            if let Some(chain) = crate::core::transaction::ExternalChain::from_domain_id(domain.id)
            {
                return Err(SettlementTxError::Refused(format!(
                    "domain {} is reserved for canonical external chain {:?}; \
                     canonical external-chain ids are seeded by genesis only",
                    domain.id, chain
                )));
            }
            let balance = state.spendable_balance(&ctx.sender);
            let needed = domain.operator_bond.checked_add(ctx.fee).ok_or_else(|| {
                SettlementTxError::Refused("domain bond plus fee overflows".into())
            })?;
            if balance < needed {
                return Err(SettlementTxError::BondUnfunded { needed, balance });
            }
            let held = state
                .external_bond_escrow
                .get(&ctx.sender)
                .copied()
                .unwrap_or(0);
            held.checked_add(domain.operator_bond).ok_or_else(|| {
                SettlementTxError::Refused("external bond escrow overflows".into())
            })?;
            // A new domain starts at its genesis: a registration cannot
            // claim committed history it never proved.
            if domain.last_committed_height != 0 || domain.last_committed_hash != [0u8; 32] {
                return Err(SettlementTxError::Refused(
                    "a new domain registers with no committed history".into(),
                ));
            }
            reclaim_idle_domains(state);
            register_domain(state, (**domain).clone()).map_err(SettlementTxError::Refused)?;
            // The operator bond is real money now: escrowed from the operator
            // beside the other settlement bonds.
            state
                .lock_external_bond(&ctx.sender, domain.operator_bond)
                .map_err(SettlementTxError::Refused)?;
            // Only a domain that came through this door can lose its slot by
            // staying idle: the bootstrap domains of the genesis hold no lease.
            state
                .settlement
                .domains
                .open_lease(domain.id, state.current_block_height);
            seed_sentry_for_registered_domain(state, domain);
            Ok(())
        }
        SettlementTx::SubmitCommitment(payload) => {
            refuse_weak_quorum_on_public_networks(
                state,
                ctx.chain_id,
                payload.commitment.domain_id,
                &payload.proof,
            )?;
            // Mandatory inclusion: a block of an in-tree domain that leaves
            // out a due hub message is invalid. The rule is for a block that
            // may still extend the domain. One at a height that is taken
            // extends nothing: it is the block that stands there or evidence
            // against it, and a rival that names the messages the first one
            // took in must not pass for a block that names none the hub knows.
            if !height_is_taken(state, &payload.commitment) {
                crate::settlement::delivery::check_domain_block_delivery(
                    state,
                    ctx.chain_id,
                    payload.commitment.domain_id,
                    &payload.commitment.delivered,
                    payload
                        .commitment
                        .hub_echo
                        .map(|echo| echo.checkpoint_height),
                )
                .map_err(|e| SettlementTxError::Refused(e.to_string()))?;
            }
            crate::settlement::delivery::check_delivery_binding(
                state,
                &payload.commitment,
                &payload.proof,
            )
            .map_err(|e| SettlementTxError::Refused(e.to_string()))?;
            let mut observed = crate::crypto::facts::CryptoFacts::new();
            verify_commitment_finality_observed(
                state,
                &payload.commitment,
                &payload.proof,
                ctx.bls,
                &mut observed,
            )
            .map_err(SettlementTxError::Refused)?;
            let outcome = accept_verified_commitment(state, payload.commitment.clone())
                .map_err(SettlementTxError::Refused)?;
            // The facts are recorded only for a commitment that advanced the
            // domain: a frozen domain or an old resubmission verified nothing
            // new.
            if outcome == CommitmentOutcome::Advanced {
                state.note_useful_carriage();
                state
                    .settlement
                    .domains
                    .record_observed(payload.commitment.domain_id, &observed);
                // The echo the domain block carries raises the grade of the
                // checkpoint it names; it never decides the commitment.
                match crate::settlement::hub_echo::record_commitment_echo(
                    state,
                    ctx.chain_id,
                    &payload.commitment,
                    &payload.proof,
                ) {
                    crate::settlement::hub_echo::EchoOutcome::NotCounted(why) => {
                        tracing::debug!(
                            domain = payload.commitment.domain_id,
                            "echo not counted: {why}"
                        );
                    }
                    crate::settlement::hub_echo::EchoOutcome::Frozen => {
                        tracing::warn!(
                            domain = payload.commitment.domain_id,
                            "contradicting echo: domain frozen"
                        );
                    }
                    crate::settlement::hub_echo::EchoOutcome::NoEcho
                    | crate::settlement::hub_echo::EchoOutcome::Recorded(_) => {}
                }
                if matches!(payload.proof, FinalityProof::AggregatedProg { .. }) {
                    if let Some(domain) = state
                        .settlement
                        .domains
                        .get(payload.commitment.domain_id)
                        .cloned()
                    {
                        let _ = state
                            .settlement
                            .claimed_domain_finality
                            .verify_and_certify_commitment(
                                &state.scheme_registry,
                                &domain,
                                &payload.commitment,
                                &payload.proof,
                            );
                    }
                }
            }
            Ok(())
        }
        SettlementTx::RegisterSovereignTemplate(template) => {
            if template.operator != ctx.sender {
                return Err(SettlementTxError::OperatorIsNotSender);
            }
            register_sovereign_template(state, (**template).clone())
                .map_err(SettlementTxError::Refused)
        }
        SettlementTx::SetZkProgram {
            domain_id,
            program,
            allow,
        } => {
            let operator = state
                .settlement
                .domains
                .get(*domain_id)
                .ok_or_else(|| SettlementTxError::Refused(format!("Unknown domain {domain_id}")))?
                .operator;
            if operator != Some(ctx.sender) {
                return Err(SettlementTxError::NotTheOperator(*domain_id));
            }
            let domains = &mut state.settlement.domains;
            if *allow {
                domains.allow_zk_program(*domain_id, *program)
            } else {
                domains.revoke_zk_program(*domain_id, program)
            }
            .map_err(SettlementTxError::Refused)
        }
        SettlementTx::SubmitZkProof(submission) => {
            if submission.submitter() != ctx.sender {
                return Err(SettlementTxError::SubmitterIsNotSender);
            }
            let height = state.current_block_height;
            submit_zk_proof(state, submission, ctx.chain_id, height, ctx.fee)
                .map(|_| ())
                .map_err(SettlementTxError::Refused)
        }
        SettlementTx::ProofMarket(market_tx) => execute_proof_market_tx(state, ctx, market_tx),
        SettlementTx::RelayerIntent(intent_tx) => execute_relayer_intent_tx(state, ctx, intent_tx),
        SettlementTx::AppBinding(app_binding_tx) => {
            crate::settlement::app_binding::execute_app_binding_tx(state, ctx, app_binding_tx)
        }
        SettlementTx::SharedSecurity(shared_tx) => {
            crate::settlement::shared_security::execute_shared_security_tx(state, ctx, shared_tx)
        }
        SettlementTx::DeliverMessage(delivery) => deliver_message(state, ctx, delivery),
        SettlementTx::ObjectLayer(uol_tx) => execute_object_layer_tx(state, ctx, uol_tx),
        SettlementTx::NotaryAnchor { root, entry_count } => {
            let height = state.current_block_height;
            let deposit = state.settlement.notary.anchor_deposit();
            state
                .settlement
                .notary
                .anchor(*root, *entry_count, height)
                .map_err(|e| SettlementTxError::Refused(e.to_string()))?;
            state
                .lock_crowded_row(
                    &AccountState::notary_row(root),
                    &ctx.sender,
                    ctx.fee,
                    deposit,
                )
                .map_err(SettlementTxError::Refused)
        }
        SettlementTx::DeepLock(lock) => {
            let params = crate::consensus::ldf::params::LdfParams::for_chain(ctx.chain_id);
            state
                .settlement
                .ldf
                .apply_deep_lock(lock, params.deep_lock_interval, params.finality_policy_id)
                .map(|_| ())
                .map_err(|e| SettlementTxError::Refused(format!("{e:?}")))
        }
        SettlementTx::Swap(swap_tx) => {
            crate::settlement::swap::execute_swap_tx(state, ctx, swap_tx)
        }
        SettlementTx::Outbox(outbox_tx) => {
            crate::settlement::outbox::execute_outbox_tx(state, ctx, outbox_tx)
        }
        SettlementTx::ContentFacts(content_tx) => {
            crate::settlement::content_facts::execute_content_fact_tx(state, ctx, content_tx)
        }
        SettlementTx::Bundle(bundle_tx) => {
            crate::settlement::bundle::execute_bundle_tx(state, ctx, bundle_tx)
        }
        SettlementTx::ChangeSignerSet(change) => {
            crate::settlement::set_rotation::execute_set_change(state, ctx, change)
        }
        SettlementTx::PostProofPart(part) => {
            let height = state.current_block_height;
            let parts = &mut state.settlement.proof_parts;
            parts.post(part, height).map_err(SettlementTxError::Refused)
        }
        SettlementTx::RetireDomain { domain_id } => retire_domain(state, ctx.sender, *domain_id),
    }
}

fn domain_has_bound_authority(domain: &ConsensusDomain) -> bool {
    match domain.kind {
        ConsensusKind::PoW => domain.pow_parameters.is_some(),
        ConsensusKind::Zk => !domain.zk_program_allowlist.is_empty(),
        ConsensusKind::PoA
        | ConsensusKind::PoS
        | ConsensusKind::Bft
        | ConsensusKind::Dag
        | ConsensusKind::Poh
        | ConsensusKind::Pospace
        | ConsensusKind::AiInference
        | ConsensusKind::Custom(_) => domain.validator_set_hash != [0u8; 32],
    }
}

fn execute_object_layer_tx(
    state: &mut AccountState,
    ctx: &SettlementTxContext,
    tx: &crate::object_layer::ObjectLayerTx,
) -> Result<(), SettlementTxError> {
    let activation = if ctx.chain_id
        == crate::core::chain_config::Network::Devnet
            .chain_id()
            .value()
    {
        crate::object_layer::ACTIVATION
    } else {
        crate::object_layer::ObjectLayerActivation { height: None }
    };
    // Before anything is looked up or copied: a closed door costs nothing.
    if !activation.is_open_at(state.current_block_height) {
        return Err(SettlementTxError::Refused("object_layer_closed".into()));
    }
    let charter_caip2 = |charter: &crate::object_layer::DomainCharter| -> Option<String> {
        let trimmed = charter.chain_reference.trim();
        if trimmed.is_empty() {
            return None;
        }
        if trimmed.contains(':') {
            Some(trimmed.to_string())
        } else {
            use crate::object_layer::family::HomeVmFamily;
            let ns = match charter.vm_family {
                HomeVmFamily::Evm => "eip155",
                HomeVmFamily::CosmWasm => "cosmos",
                HomeVmFamily::Svm => "solana",
                HomeVmFamily::Move => "move",
            };
            Some(format!("{ns}:{trimmed}"))
        }
    };
    if let crate::object_layer::ObjectLayerTx::Charter {
        domain, charter, ..
    } = tx
    {
        if let Some(caip2) = charter_caip2(charter) {
            if let Some(existing) = state.settlement.domains.domain_id_by_caip2(&caip2) {
                if existing != *domain {
                    return Err(SettlementTxError::Refused(format!(
                        "CAIP-2 reference '{caip2}' is already bound to domain {existing}"
                    )));
                }
            }
            state
                .settlement
                .domains
                .validate_caip2_binding(*domain, &caip2)
                .map_err(SettlementTxError::Refused)?;
        }
    }
    fn push_unique_domain(out: &mut Vec<DomainId>, id: DomainId) {
        if !out.contains(&id) {
            out.push(id);
        }
    }
    fn collect_single_object_layer_domain(
        tx: &crate::object_layer::ObjectLayerTx,
        out: &mut Vec<DomainId>,
    ) {
        match tx {
            crate::object_layer::ObjectLayerTx::Arrive(proof)
            | crate::object_layer::ObjectLayerTx::HomeCall(proof)
            | crate::object_layer::ObjectLayerTx::ConfirmDeparture(proof)
            | crate::object_layer::ObjectLayerTx::GuestReturn { proof, .. } => {
                push_unique_domain(out, proof.domain);
            }
            crate::object_layer::ObjectLayerTx::GuestPlace { guest_domain, .. } => {
                push_unique_domain(out, *guest_domain);
            }
            crate::object_layer::ObjectLayerTx::Adopt { home } => {
                if let Ok(proof) =
                    postcard::from_bytes::<crate::object_layer::registry::HomeEventProof>(home)
                {
                    push_unique_domain(out, proof.domain);
                }
            }
            _ => {}
        }
    }
    let mut gated_domains = Vec::new();
    if let crate::object_layer::ObjectLayerTx::HomeStipendCall { domain, action, .. } = tx {
        push_unique_domain(&mut gated_domains, *domain);
        collect_single_object_layer_domain(action, &mut gated_domains);
    } else {
        collect_single_object_layer_domain(tx, &mut gated_domains);
    }
    for gated_domain in gated_domains {
        crate::settlement::finality_gate::enforce_domain_not_refuted(
            &state.settlement,
            state.current_block_height,
            crate::settlement::finality_gate::ValueGate::ObjectLayerArrive,
            gated_domain,
        )
        .map_err(|e| SettlementTxError::Refused(e.to_string()))?;
        crate::settlement::finality_gate::enforce_sentry_circuit_clear(
            &state.bridge_state.consensus_sentry,
            crate::settlement::finality_gate::ValueGate::ObjectLayerArrive,
            gated_domain,
        )
        .map_err(|e| SettlementTxError::Refused(e.to_string()))?;
    }
    if let crate::object_layer::ObjectLayerTx::Arrive(proof) = tx {
        // The hub checkpoint that recorded the home commitment must be
        // LDF-final before the object arrives on it.
        let recorded = state
            .settlement
            .commitments
            .earliest_accepted_height(proof.domain, proof.home_height)
            .unwrap_or(0);
        crate::settlement::hub_gate::admit(
            state,
            crate::consensus::universal_finality::GatedAction::ObjectLayerTransit,
            recorded,
        )
        .map_err(|e| {
            SettlementTxError::Refused(format!(
                "object arrival waits for hub finality of the commitment recorded at {recorded}: {e}"
            ))
        })?;
    }
    struct IntakeFinality<'a> {
        domains: &'a crate::domain::ConsensusDomainRegistry,
        commitments: &'a crate::domain::DomainCommitmentRegistry,
    }
    impl crate::object_layer::registry::HomeFinality for IntakeFinality<'_> {
        fn event_is_proven(&self, proof: &crate::object_layer::registry::HomeEventProof) -> bool {
            if proof.inclusion.is_empty() || proof.event_id.is_empty() {
                return false;
            }
            // Refuse events from missing, inactive/frozen, or authority-unbound
            // domains so an unanchored domain cannot forge arrivals or calls.
            let Some(domain) = self.domains.get(proof.domain) else {
                return false;
            };
            if !domain.is_active() || !domain_has_bound_authority(domain) {
                return false;
            }
            let Ok((sequence, merkle_proof)) =
                crate::network::bounded_bincode::decode_bounded_bincode::<(
                    u64,
                    crate::cross_domain::event_tree::MerkleProof,
                )>(&proof.inclusion, 4 * 1024)
            else {
                return false;
            };
            let Some(commitment) = self
                .commitments
                .get(proof.domain, proof.home_height, sequence)
            else {
                return false;
            };
            if commitment.consensus_kind != domain.kind
                || (domain.validator_set_hash != [0u8; 32]
                    && commitment.validator_set_hash != domain.validator_set_hash)
                || commitment.domain_block_hash != proof.home_block_hash
                || commitment.event_root == [0u8; 32]
                || !CommitmentAttestation::for_domain(domain).event_root
            {
                return false;
            }
            let Ok(event_bytes) = bincode::serialize(&proof.event) else {
                return false;
            };
            let leaf = crate::core::hash::hash_fields_bytes(&[
                b"BDLM_UOL_HOME_EVENT_LEAF_V1",
                &proof.domain.to_le_bytes(),
                &proof.home_height.to_le_bytes(),
                &proof.home_block_hash,
                &proof.event_id,
                &event_bytes,
            ]);
            merkle_proof.leaf == leaf && merkle_proof.verify(commitment.event_root)
        }
    }
    let height = state.current_block_height;
    if let crate::object_layer::ObjectLayerTx::Charter { domain, .. } = tx {
        let dom = state.settlement.domains.get(*domain).ok_or_else(|| {
            SettlementTxError::Refused("object_layer_charter_domain_missing".into())
        })?;
        if !dom.is_active() {
            return Err(SettlementTxError::Refused(
                "object_layer_charter_domain_inactive".into(),
            ));
        }
        if dom.operator != Some(ctx.sender) {
            return Err(SettlementTxError::Refused(
                "object_layer_charter_requires_domain_operator".into(),
            ));
        }
        if !domain_has_bound_authority(dom) {
            return Err(SettlementTxError::Refused(
                "object_layer_charter_domain_authority_unbound".into(),
            ));
        }
    }
    if let crate::object_layer::ObjectLayerTx::RegisterClass(reg) = tx {
        let dom = state
            .settlement
            .domains
            .get(reg.home_domain)
            .ok_or_else(|| {
                SettlementTxError::Refused("object_layer_class_domain_missing".into())
            })?;
        if !dom.is_active() {
            return Err(SettlementTxError::Refused(
                "object_layer_class_domain_inactive".into(),
            ));
        }
        // Registering a class chooses its `registrant` (the sole account
        // authorized to call `RefreshClass` and freeze it on an authority
        // mismatch) and pins the class's initial slice/rule forever, so only
        // the home domain's operator may register classes for its domain.
        if dom.operator != Some(ctx.sender) {
            return Err(SettlementTxError::Refused(
                "object_layer_class_requires_domain_operator".into(),
            ));
        }
        if !domain_has_bound_authority(dom) {
            return Err(SettlementTxError::Refused(
                "object_layer_class_domain_authority_unbound".into(),
            ));
        }
    }
    let domain_registry = state.settlement.domains.clone();
    let commitment_registry = state.settlement.commitments.clone();
    let finality = IntakeFinality {
        domains: &domain_registry,
        commitments: &commitment_registry,
    };
    let domain_active = |id: DomainId| {
        domain_registry
            .get(id)
            .is_some_and(|d| d.status == DomainStatus::Active && domain_has_bound_authority(d))
    };
    let home_state_root = |id: DomainId| -> Option<Hash32> {
        let domain = domain_registry.get(id)?;
        if !domain.is_active() || !domain_has_bound_authority(domain) {
            return None;
        }
        // Only trust state roots attested by an accepted commitment whose
        // consensus proof actually binds `state_root` and the domain's bound
        // authority set, never falling back to `genesis_state_root` or
        // `last_committed_hash` (a block hash, not a state root).
        commitment_registry
            .commitments_for_global_block()
            .into_iter()
            .filter(|c| {
                c.domain_id == id
                    && c.state_root != [0u8; 32]
                    && c.consensus_kind == domain.kind
                    && CommitmentAttestation::for_domain(domain).state_root
                    && (domain.validator_set_hash == [0u8; 32]
                        || c.validator_set_hash == domain.validator_set_hash)
            })
            .max_by_key(|c| (c.domain_height, c.sequence))
            .map(|c| c.state_root)
    };
    let mut prechecked_stipend_ok = false;
    if let crate::object_layer::ObjectLayerTx::HomeStipendCall {
        domain,
        auth,
        action,
    } = tx
    {
        if u128::from(ctx.fee) > auth.requested_stipend_attos {
            return Err(SettlementTxError::Refused(
                "home_stipend_fee_exceeds_stipend".into(),
            ));
        }
        let charter = state
            .settlement
            .object_layer
            .active_charter(*domain)
            .map_err(|r| SettlementTxError::Refused(format!("object_layer_refused: {r:?}")))?;
        if crate::object_layer::family::profile_for(charter.vm_family).home_key_scheme()
            != auth.scheme
        {
            return Err(SettlementTxError::Refused(
                "home_stipend_scheme_family_mismatch".into(),
            ));
        }
        let action_digest = crate::object_layer::tx::home_stipend_action_digest(action)
            .map_err(|r| SettlementTxError::Refused(format!("object_layer_refused: {r:?}")))?;
        let (actor_addr, _) = crate::execution::coordinator::foreign::verify_home_key_stipend_auth(
            auth,
            ctx.chain_id,
            *domain,
            &action_digest,
            state.execution_state.foreign_lane.quantum_alert_level,
        )
        .map_err(|e| SettlementTxError::Refused(format!("home_stipend_auth_refused: {e}")))?;
        if state
            .execution_state
            .foreign_lane
            .quantum_class_of(&actor_addr)
            != crate::execution::coordinator::alias::AccountQuantumClass::Classical
        {
            return Err(SettlementTxError::Refused(
                "home_stipend_pq_account_refused".into(),
            ));
        }
        if state.get_attos_balance(&actor_addr)
            > crate::execution::coordinator::foreign::MAX_HOME_KEY_STIPEND_PQ_CEILING_ATTOS
        {
            return Err(SettlementTxError::Refused(
                "home_stipend_pq_ceiling_exceeded".into(),
            ));
        }
        prechecked_stipend_ok = true;
    }
    struct PrecheckedStipendVerifier(bool);
    impl crate::object_layer::tx::HomeStipendVerifier for PrecheckedStipendVerifier {
        fn verify_stipend(
            &self,
            _domain: DomainId,
            _auth: &crate::object_layer::tx::HomeKeyStipendAuth,
            _action_digest: &Hash32,
        ) -> Result<(), crate::object_layer::Refusal> {
            if self.0 {
                Ok(())
            } else {
                Err(crate::object_layer::Refusal::NotAuthorized)
            }
        }
    }
    let stipend_verifier = PrecheckedStipendVerifier(prechecked_stipend_ok);
    let uol_ctx = crate::object_layer::tx::TxContext {
        height,
        signer: ctx.sender,
        activation,
        finality: &finality,
        domain_active: &domain_active,
        home_state_root: Some(&home_state_root),
        require_home_state_proofs: true,
        home_stipend_verifier: prechecked_stipend_ok.then_some(&stipend_verifier),
    };
    tx.apply(&mut state.settlement.object_layer, &uol_ctx)
        .map_err(|err| match err {
            crate::object_layer::tx::TxRefusal::Closed => {
                SettlementTxError::Refused("object_layer_closed".into())
            }
            crate::object_layer::tx::TxRefusal::StepNotOpen => {
                SettlementTxError::Refused("object_layer_step_not_open".into())
            }
            crate::object_layer::tx::TxRefusal::Refused(r) => {
                SettlementTxError::Refused(format!("object_layer_refused: {r:?}"))
            }
        })?;
    if let crate::object_layer::ObjectLayerTx::Charter {
        domain, charter, ..
    } = tx
    {
        if let Some(caip2) = charter_caip2(charter) {
            state
                .settlement
                .domains
                .bind_caip2(*domain, &caip2)
                .map_err(SettlementTxError::Refused)?;
        }
    }
    Ok(())
}

/// Enforce K4-C O-C.10 route finality and economic outflow ceiling on relayer
/// intents whenever the universal finality certificate covers `source_domain`
/// or `target_domain`.
///
/// - Any covered leg whose certificate verdict is `Pending` or `Refuted` is
///   refused fail-closed ("Pending domain legs are never taken").
/// - Every covered leg's route guarantee is composed via
///   `compose_cross_domain_route` and must pass `admits_cross_domain_value()`.
/// - Cumulative outflow `prior_outflow_atoms + amount_atoms` on each covered
///   domain must stay within `EconomicSecurityBound::safe_value_outflow_ceiling_atoms`
///   derived directly from that domain's certificate row.
fn enforce_relayer_route_finality_and_ceiling(
    state: &AccountState,
    source_domain: u32,
    target_domain: u32,
    amount_atoms: u128,
) -> Result<(), SettlementTxError> {
    let Some(cert) = state
        .settlement
        .universal_finality_certificate(state.current_block_height)
    else {
        return Ok(());
    };
    let hub = crate::consensus::universal_finality::FinalityGuarantee::settlement_hub();
    let mut legs = [source_domain, target_domain];
    let leg_count = if source_domain == target_domain { 1 } else { 2 };
    for domain_id in legs.iter_mut().take(leg_count) {
        let dom = *domain_id;
        let Some(proof) = cert.prove_domain(dom) else {
            continue;
        };
        match proof.entry.verdict {
            crate::consensus::universal_finality::FinalityVerdict::Established => {}
            crate::consensus::universal_finality::FinalityVerdict::Pending { reason } => {
                return Err(SettlementTxError::Refused(format!(
                    "relayer intent cannot take leg on pending domain {dom} ({reason:?})"
                )));
            }
            crate::consensus::universal_finality::FinalityVerdict::Refuted { code } => {
                return Err(SettlementTxError::Refused(format!(
                    "relayer intent cannot take leg on refuted domain {dom} (code {code})"
                )));
            }
        }
        let route = crate::consensus::universal_finality::compose_cross_domain_route(
            &proof.entry.guarantee,
            &hub,
            &hub,
        );
        if !proof.entry.guarantee.admits_cross_domain_value()
            || !route.source_admits_value_transfer
            || route.bottleneck_fault_tolerance_bps == 0
        {
            return Err(SettlementTxError::Refused(format!(
                "relayer intent route guarantee on domain {dom} does not admit cross-domain value ({})",
                proof.entry.guarantee.label()
            )));
        }
        let econ = crate::consensus::universal_finality::EconomicSecurityBound::derive(
            &proof.entry.guarantee,
            proof.entry.bond_atoms,
            proof.entry.bond_atoms,
        );
        let prior = state
            .settlement
            .relayer_policy
            .domain_outflow_atoms
            .get(&dom)
            .copied()
            .unwrap_or(0);
        if prior.saturating_add(amount_atoms) > econ.safe_value_outflow_ceiling_atoms {
            return Err(SettlementTxError::Refused(format!(
                "relayer intent exceeds economic outflow ceiling on domain {dom}: {} + {} > {}",
                prior, amount_atoms, econ.safe_value_outflow_ceiling_atoms
            )));
        }
    }
    Ok(())
}

/// The doors the hub itself holds before `RelayerIntentTx::Settle`: the
/// target is not refuted, the Sentry circuits of both legs are clear, and the
/// route admits `paid` more atoms under its outflow ceiling (K4-C O-C.10).
/// `Expire` asks with zero whether a bidder could have delivered: a ceiling
/// spent now opens again with the epoch, and would let a late bidder choose
/// its moment.
fn relayer_settlement_doors(
    state: &AccountState,
    source_domain: u32,
    target_domain: u32,
    paid: u128,
) -> Result<(), SettlementTxError> {
    use crate::settlement::finality_gate::{
        enforce_domain_not_refuted, enforce_sentry_circuit_clear, ValueGate,
    };
    let gate = ValueGate::RelayerIntentSettle;
    enforce_domain_not_refuted(
        &state.settlement,
        state.current_block_height,
        gate,
        target_domain,
    )
    .map_err(|e| SettlementTxError::Refused(e.to_string()))?;
    // Both legs, as the route below and the clock of the intent read them.
    for leg in [source_domain, target_domain] {
        enforce_sentry_circuit_clear(&state.bridge_state.consensus_sentry, gate, leg)
            .map_err(|e| SettlementTxError::Refused(e.to_string()))?;
    }
    enforce_relayer_route_finality_and_ceiling(state, source_domain, target_domain, paid)
}

pub(crate) fn execute_relayer_intent_tx(
    state: &mut AccountState,
    ctx: &SettlementTxContext,
    tx: &RelayerIntentTx,
) -> Result<(), SettlementTxError> {
    match tx {
        RelayerIntentTx::Open { intent, policy } => {
            if intent.owner != ctx.sender || policy.owner != ctx.sender {
                return Err(SettlementTxError::Refused(
                    "relayer intent owner and policy owner must be the transaction sender".into(),
                ));
            }
            let needed = intent.max_fee.checked_add(ctx.fee).ok_or_else(|| {
                SettlementTxError::Refused("relayer intent funding overflow".into())
            })?;
            let balance = state.spendable_balance(&ctx.sender);
            if balance < needed {
                return Err(SettlementTxError::BondUnfunded { needed, balance });
            }
            // K4-J O-J.5: if a quantum canary alarm is active, refuse intents
            // touching classical-backed domains while keeping PQ legs open.
            let alarm = state.settlement.quantum.alarm();
            for leg_domain in [intent.source_domain, intent.target_domain] {
                if let Some(posture) = state
                    .settlement
                    .domains
                    .observed(leg_domain)
                    .quantum_class()
                {
                    crate::relayer::check_quantum_leg_posture(alarm, posture)
                        .map_err(SettlementTxError::Refused)?;
                }
            }
            // K4-C O-C.10: refuse taking legs from Pending/Refuted domains,
            // routes failing admits_cross_domain_value, or domains whose
            // certificate economic outflow ceiling would be exceeded.
            enforce_relayer_route_finality_and_ceiling(
                state,
                intent.source_domain,
                intent.target_domain,
                u128::from(intent.max_fee),
            )?;
            // K4-J O-J.3: enforce chain_id binding whenever ctx carries a
            // non-zero chain_id so testnet intents cannot replay on mainnet.
            let id = if ctx.chain_id != 0 {
                state
                    .settlement
                    .relayer_policy
                    .submit_intent_for_chain(
                        (**intent).clone(),
                        policy,
                        ctx.chain_id,
                        state.current_block_height,
                    )
                    .map_err(SettlementTxError::Refused)?
            } else {
                state
                    .settlement
                    .relayer_policy
                    .submit_intent((**intent).clone(), policy, state.current_block_height)
                    .map_err(SettlementTxError::Refused)?
            };
            state
                .settlement
                .relayer_policy
                .lock_escrow(id, intent.max_fee)
                .map_err(SettlementTxError::Refused)?;
            let owner = state.get_or_create(&ctx.sender);
            owner.balance = owner.balance.checked_sub(intent.max_fee).ok_or_else(|| {
                SettlementTxError::Refused("relayer intent escrow underflow".into())
            })?;
            Ok(())
        }
        RelayerIntentTx::Bid(bid) => {
            if bid.relayer != ctx.sender {
                return Err(SettlementTxError::Refused(
                    "relayer bid relayer must be the transaction sender".into(),
                ));
            }
            let role = crate::registry::role::roles::RELAYER;
            let registration = state.registry.get(&ctx.sender, role).ok_or_else(|| {
                SettlementTxError::Refused("relayer bid requires a RELAYER registration".into())
            })?;
            if !registration.is_active() {
                return Err(SettlementTxError::Refused(
                    "relayer bid requires an active RELAYER bond".into(),
                ));
            }
            if bid.bond > registration.stake {
                return Err(SettlementTxError::Refused(
                    "relayer bid bond exceeds the slashable RELAYER stake".into(),
                ));
            }
            state
                .settlement
                .relayer_policy
                .submit_bid((**bid).clone(), state.current_block_height)
                .map_err(SettlementTxError::Refused)
        }
        RelayerIntentTx::Settle {
            intent_id,
            paid_fee,
            result,
        } => {
            let registry = &state.settlement.relayer_policy;
            let intent = registry
                .intents
                .get(intent_id)
                .ok_or_else(|| SettlementTxError::Refused("relayer intent not found".into()))?;
            let action_chain = match &intent.action {
                RelayerActionKind::ExternalTransaction { chain, .. } => *chain,
                _ => {
                    return Err(SettlementTxError::Refused(
                        "only externally anchored relayer intents have a settlement verifier"
                            .into(),
                    ));
                }
            };
            if result.chain != action_chain || intent.target_domain != result.chain.domain_id() {
                return Err(SettlementTxError::Refused(
                    "relayer result chain does not match the intent target".into(),
                ));
            }
            let bid = registry
                .bids
                .get(intent_id)
                .and_then(|bids| bids.iter().find(|bid| bid.relayer == ctx.sender))
                .ok_or_else(|| SettlementTxError::Refused("relayer sender has no bid".into()))?;
            if *paid_fee == 0 || *paid_fee > bid.quoted_fee {
                return Err(SettlementTxError::Refused(
                    "relayer settlement fee exceeds the sender's bid".into(),
                ));
            }
            let intent_source_domain = intent.source_domain;
            let intent_target_domain = intent.target_domain;
            relayer_settlement_doors(
                state,
                intent_source_domain,
                intent_target_domain,
                u128::from(*paid_fee),
            )?;
            // K4-C O-C.7: one external delivery transfer cannot close two intents.
            let transfer_key = state
                .settlement
                .relayer_policy
                .ensure_delivery_transfer_unused(result.chain, &result.tx_hash)
                .map_err(SettlementTxError::Refused)?;
            crate::relayer::policy::verify_intent_result(
                &state.external_roots,
                intent,
                result,
                ctx.sender,
            )
            .map_err(SettlementTxError::Refused)?;
            let escrow = registry.escrowed_amount(intent_id);
            let owner = intent.owner;
            let refund = escrow.checked_sub(*paid_fee).ok_or_else(|| {
                SettlementTxError::Refused("relayer intent escrow is insufficient".into())
            })?;
            let credit_ok = if owner == ctx.sender {
                state
                    .get_balance(&ctx.sender)
                    .checked_add(*paid_fee)
                    .and_then(|balance| balance.checked_add(refund))
                    .is_some()
            } else {
                state
                    .get_balance(&ctx.sender)
                    .checked_add(*paid_fee)
                    .is_some()
                    && state.get_balance(&owner).checked_add(refund).is_some()
            };
            if !credit_ok {
                return Err(SettlementTxError::Refused(
                    "relayer intent settlement credit would overflow".into(),
                ));
            }
            state
                .settlement
                .relayer_policy
                .settle_intent(
                    *intent_id,
                    ctx.sender,
                    *paid_fee,
                    state.current_block_height,
                )
                .map_err(SettlementTxError::Refused)?;
            state
                .settlement
                .relayer_policy
                .record_delivery_transfer_and_outflow(
                    transfer_key,
                    intent_source_domain,
                    intent_target_domain,
                    u128::from(*paid_fee),
                    state.current_block_height,
                );
            state
                .settlement
                .relayer_policy
                .take_escrow(intent_id)
                .ok_or_else(|| {
                    SettlementTxError::Refused("relayer intent escrow disappeared".into())
                })?;
            state
                .try_add_balance(&ctx.sender, *paid_fee)
                .map_err(SettlementTxError::Refused)?;
            state
                .try_add_balance(&owner, refund)
                .map_err(SettlementTxError::Refused)
        }
        RelayerIntentTx::Award { intent_id, solver } => state
            .settlement
            .relayer_policy
            .award_intent(*intent_id, ctx.sender, *solver, state.current_block_height)
            .map(|_| ())
            .map_err(SettlementTxError::Refused),
        RelayerIntentTx::Expire { intent_id } => {
            let policy = &state.settlement.relayer_policy;
            let intent = policy
                .intents
                .get(intent_id)
                .ok_or_else(|| SettlementTxError::Refused("relayer intent not found".into()))?;
            let owner = intent.owner;
            let deadline = intent.deadline_block;
            // An intent without an externally anchored action has no
            // settlement verifier at all (`settle_intent` refuses it), so no
            // bid on it could ever have been honoured. The same holds for one
            // whose target is not its action's chain, and while the hub's own
            // doors keep `Settle` shut the bidder cannot deliver either.
            let settleable = match &intent.action {
                RelayerActionKind::ExternalTransaction { chain, .. } => {
                    intent.target_domain == chain.domain_id()
                        && relayer_settlement_doors(
                            state,
                            intent.source_domain,
                            intent.target_domain,
                            0,
                        )
                        .is_ok()
                }
                _ => false,
            };
            let escrow = policy.escrowed_amount(intent_id);
            if state.get_balance(&owner).checked_add(escrow).is_none() {
                return Err(SettlementTxError::Refused(
                    "relayer intent refund would overflow".into(),
                ));
            }
            let (owner, escrow, bids) = state
                .settlement
                .relayer_policy
                .expire_intent(*intent_id, state.current_block_height)
                .map_err(SettlementTxError::Refused)?;
            // An unhonoured bid held the job open: the bidder answers at the
            // liveness rate, the same rule as an expired AppBinding intent.
            let slash_ratio = state.registry.params().liveness_slash_ratio_fixed;
            for bid in &bids {
                // A bid that had already lapsed when the intent reached its
                // own deadline was never a live commitment, and an intent
                // nobody could settle was never a job. Slashing either burns
                // bonded stake for a fault the bidder did not have, at the
                // price of one transaction - which made expiring intents a
                // griefing tool against the relayer set.
                if !settleable || bid.expires_at_block <= deadline {
                    continue;
                }
                let should_slash = state
                    .registry
                    .get(&bid.relayer, crate::registry::role::roles::RELAYER)
                    .is_some_and(|registration| registration.is_slashable());
                if should_slash {
                    // The refund and the liveness penalty are not one
                    // decision. `is_slashable()` accepts `SlashedUnbonding`
                    // with a positive bond, but `slash_role_only` answers that
                    // same status with `AlreadySlashed`; propagating that error
                    // aborted the whole `Expire`, so the owner's escrow stayed
                    // locked while `Settle` refused the expired intent and
                    // `prune_expired` skipped the escrowed row. One already
                    // punished bidder turned a recoverable job into a
                    // permanently frozen escrow, and the bidder escaped the
                    // second penalty on top.
                    //
                    // A refusal here means the penalty is already on the
                    // account (or the role row is gone), which is exactly the
                    // case in which there is nothing left to take. Anything
                    // else is a real halt and still stops the block.
                    match state.slash_role_destroying(
                        bid.relayer,
                        crate::registry::role::roles::RELAYER,
                        crate::registry::permissionless::SlashingCondition::LivenessFault,
                        slash_ratio,
                    ) {
                        Ok(_) => {}
                        Err(crate::registry::RegistryError::AlreadySlashed { .. })
                        | Err(crate::registry::RegistryError::NotRegistered { .. }) => {}
                        Err(e) => return Err(SettlementTxError::Refused(e.to_string())),
                    }
                }
            }
            state
                .try_add_balance(&owner, escrow)
                .map_err(SettlementTxError::Refused)
        }
    }
}

/// An assigned prover whose proof failed verification answers for it with
/// its PROVER bond: otherwise a prover could take a task and cancel it for
/// free by submitting garbage. The task's reward has already gone back to
/// its creator.
fn slash_failed_prover(
    state: &mut AccountState,
    prover: &Address,
) -> Result<(), SettlementTxError> {
    let role = crate::registry::role::roles::PROVER;
    let slashable = state
        .registry
        .get(prover, role)
        .is_some_and(crate::registry::permissionless::Registration::is_slashable);
    if slashable {
        let ratio = state.registry.params().malicious_slash_ratio_fixed;
        // Same split as `Expire`: a prover already in `SlashedUnbonding` has
        // paid, and `slash_role_only` refuses the second attempt. The reward
        // has already gone back to the task's creator by the time this runs, so
        // aborting here would fail a settlement that has nothing left to undo.
        match state.slash_role_destroying(
            *prover,
            role,
            crate::registry::permissionless::SlashingCondition::MaliciousBehaviour,
            ratio,
        ) {
            Ok(_) => {}
            Err(crate::registry::RegistryError::AlreadySlashed { .. })
            | Err(crate::registry::RegistryError::NotRegistered { .. }) => {}
            Err(e) => return Err(SettlementTxError::Refused(e.to_string())),
        }
    }
    Ok(())
}

fn execute_proof_market_tx(
    state: &mut AccountState,
    ctx: &SettlementTxContext,
    tx: &ProofMarketTx,
) -> Result<(), SettlementTxError> {
    match tx {
        ProofMarketTx::FundEscrow { amount } => {
            if *amount == 0 {
                return Err(SettlementTxError::Refused(
                    "proof-market escrow funding must be positive".into(),
                ));
            }
            let needed = amount.checked_add(ctx.fee).ok_or_else(|| {
                SettlementTxError::Refused("proof-market funding overflow".into())
            })?;
            let balance = state.spendable_balance(&ctx.sender);
            if balance < needed {
                return Err(SettlementTxError::BondUnfunded { needed, balance });
            }
            state
                .proof_market
                .fund_escrow(ctx.sender, *amount)
                .map_err(SettlementTxError::Refused)?;
            let sender = state.get_or_create(&ctx.sender);
            sender.balance = sender.balance.checked_sub(*amount).ok_or_else(|| {
                SettlementTxError::Refused("proof-market escrow underflow".into())
            })?;
            Ok(())
        }
        ProofMarketTx::CreateTask {
            kind,
            deadline_epoch,
            reward,
            slash_condition_hash,
            min_prover_stake,
        } => {
            // No door settles a signature aggregate. A task of this kind could only
            // expire, and it would hold the bond of the prover that took it
            // until then.
            if matches!(kind, ProofTaskKind::PulAggregate { .. }) {
                return Err(SettlementTxError::Refused(
                    "no proof settles a signature aggregate task yet, so none can be opened".into(),
                ));
            }
            let task = crate::settlement::proof_market::ProofTask::new(
                kind.clone(),
                ctx.sender,
                state.epoch_index,
                *deadline_epoch,
                *reward,
                *slash_condition_hash,
                *min_prover_stake,
            );
            state
                .proof_market
                .add_task(task, state.epoch_index)
                .map_err(SettlementTxError::Refused)
        }
        ProofMarketTx::AssignTask { task_id } => {
            let role = crate::registry::role::roles::PROVER;
            if !state.registry.is_active(&ctx.sender, role) {
                return Err(SettlementTxError::Refused(
                    "proof-market prover must hold an active PROVER bond".into(),
                ));
            }
            let prover_stake = state
                .registry
                .get(&ctx.sender, role)
                .map(|registration| registration.stake)
                .ok_or_else(|| {
                    SettlementTxError::Refused("active PROVER registration disappeared".into())
                })?;
            let epoch = state.epoch_index;
            let height = state.current_block_height;
            state
                .proof_market
                .assign_task(*task_id, ctx.sender, prover_stake, epoch, height)
                .map_err(SettlementTxError::Refused)
        }
        ProofMarketTx::SubmitZkProof {
            task_id,
            submission,
        } => {
            let task = state
                .proof_market
                .active_tasks
                .iter()
                .find(|task| task.task_id == *task_id)
                .cloned()
                .ok_or_else(|| SettlementTxError::Refused("proof-market task not found".into()))?;
            let (assigned_prover, assigned_at) = match task.status {
                ProofTaskStatus::Assigned {
                    prover,
                    assigned_at_height,
                    ..
                } => (prover, assigned_at_height),
                _ => {
                    return Err(SettlementTxError::Refused(
                        "proof-market ZK receipt requires an assigned task".into(),
                    ));
                }
            };
            if assigned_prover != ctx.sender || submission.submitter() != ctx.sender {
                return Err(SettlementTxError::Refused(
                    "proof-market ZK proof sender is not the assigned prover".into(),
                ));
            }
            let (circuit_id, public_inputs_hash) = match &task.kind {
                ProofTaskKind::ZkProof {
                    circuit_id,
                    public_inputs_hash,
                } => (*circuit_id, *public_inputs_hash),
                _ => {
                    return Err(SettlementTxError::Refused(
                        "proof-market ZK proof does not match the task kind".into(),
                    ));
                }
            };
            if crate::prover::zk_program_hash(&submission.program) != circuit_id {
                return Err(SettlementTxError::Refused(
                    "proof-market ZK program does not match the task circuit".into(),
                ));
            }
            if submission.public_inputs.hash() != public_inputs_hash {
                return Err(SettlementTxError::Refused(
                    "proof-market ZK public inputs do not match the task".into(),
                ));
            }
            let verified_epoch = state.epoch_index;
            if verified_epoch > task.deadline_epoch {
                return Err(SettlementTxError::Refused(
                    "proof-market ZK task has expired".into(),
                ));
            }
            if state.proof_market.pending_receipts.len() >= MAX_PROOF_MARKET_PENDING_RECEIPTS {
                return Err(SettlementTxError::Refused(
                    "proof-market pending receipt limit exceeded".into(),
                ));
            }
            if state.proof_market.total_tasks_completed == u64::MAX {
                return Err(SettlementTxError::Refused(
                    "proof-market completed-task counter overflow".into(),
                ));
            }
            let verification_hash = submission.expected_payload_hash();
            if verification_hash == [0u8; 32] {
                return Err(SettlementTxError::Refused(
                    "proof-market ZK verification hash cannot be zero".into(),
                ));
            }
            // Pre-check potential refund overflow before `submit_zk_proof`
            // burns the submitter's proof fee, keeping refusal atomic.
            if state
                .get_balance(&task.creator)
                .checked_add(task.reward)
                .is_none()
            {
                return Err(SettlementTxError::Refused(
                    "proof-market task refund would overflow creator balance".into(),
                ));
            }
            let chain_height = state.current_block_height;
            let acceptance = crate::settlement::domains::submit_zk_proof(
                state,
                submission,
                ctx.chain_id,
                chain_height,
                ctx.fee,
            )
            .map_err(SettlementTxError::Refused)?;
            // The proof stands in the open before a block takes it, and anybody
            // can carry a copy ahead of the prover, the creator of the task
            // too. A claim that landed after the assignment is the progress
            // this task paid for, and its prover has shown the proof. It still
            // earns the reward.
            let since_assignment = acceptance == ProofAcceptance::Idempotent
                && state
                    .settlement
                    .proof_claims
                    .get(&ProofClaimKey {
                        domain_id: submission.domain(),
                        target_height: submission.target_height(),
                    })
                    .is_some_and(|claim| claim.accepted_at > assigned_at);
            match acceptance {
                outcome @ (ProofAcceptance::Rejected | ProofAcceptance::Idempotent)
                    if !since_assignment =>
                {
                    // Rejected: refund the creator's reserved reward and slash the prover.
                    // Idempotent: the claim stood on-chain before the assignment, so no new
                    // domain progress occurred; refund the creator without minting a reward receipt
                    // or slashing a prover whose proof verified cleanly.
                    let is_rejected = matches!(outcome, ProofAcceptance::Rejected);
                    let (label, reason) = if is_rejected {
                        ("failed-task", "ZK proof verification failed")
                    } else {
                        (
                            "duplicate-claim",
                            "ZK claim already accepted: the task bought no new progress",
                        )
                    };
                    let creator = task.creator;
                    let reward = task.reward;
                    let balance = state.get_balance(&creator);
                    if balance.checked_add(reward).is_none() {
                        return Err(SettlementTxError::Refused(format!(
                            "proof-market {label} refund would overflow balance"
                        )));
                    }
                    let (rooted_creator, refunded) = state
                        .proof_market
                        .fail_task(*task_id, reason.into())
                        .map_err(SettlementTxError::Refused)?;
                    debug_assert_eq!(rooted_creator, creator);
                    debug_assert_eq!(refunded, reward);
                    state.try_add_balance(&creator, reward).map_err(|e| {
                        SettlementTxError::Refused(format!("proof-market {label} refund: {e}"))
                    })?;
                    if is_rejected {
                        slash_failed_prover(state, &ctx.sender)
                    } else {
                        Ok(())
                    }
                }
                _ => {
                    let receipt = crate::settlement::proof_market::ProofReceipt::new(
                        *task_id,
                        ctx.sender,
                        verified_epoch,
                        verification_hash,
                        task.reward,
                    );
                    state
                        .proof_market
                        .complete_task(*task_id, receipt, |_| Ok(()))
                        .map_err(SettlementTxError::Refused)
                }
            }
        }
        ProofMarketTx::SubmitReceipt { task_id, proof } => {
            let task = state
                .proof_market
                .active_tasks
                .iter()
                .find(|task| task.task_id == *task_id)
                .cloned()
                .ok_or_else(|| SettlementTxError::Refused("proof-market task not found".into()))?;
            let assigned_prover = match task.status {
                ProofTaskStatus::Assigned { prover, .. } => prover,
                _ => {
                    return Err(SettlementTxError::Refused(
                        "proof-market receipt requires an assigned task".into(),
                    ));
                }
            };
            if assigned_prover != ctx.sender {
                return Err(SettlementTxError::Refused(
                    "proof-market receipt sender is not the assigned prover".into(),
                ));
            }

            // Bind the evidence shape to the task before invoking any adapter.
            // A valid commitment for a different job is still the wrong proof.
            match &task.kind {
                ProofTaskKind::DomainCommitment {
                    domain_id,
                    domain_height,
                    sequence,
                } => {
                    if proof.commitment.domain_id != *domain_id
                        || proof.commitment.domain_height != *domain_height
                        || proof.commitment.sequence != *sequence
                        || matches!(&proof.commitment.consensus_kind, ConsensusKind::Zk)
                    {
                        return Err(SettlementTxError::Refused(
                            "proof-market domain commitment does not match the task".into(),
                        ));
                    }
                }
                ProofTaskKind::SyncCommitteeSig { domain_id, epoch } => {
                    if proof.commitment.domain_id != *domain_id
                        || proof.commitment.domain_height != *epoch
                        || !matches!(&proof.commitment.consensus_kind, ConsensusKind::PoS)
                        || !matches!(&proof.proof, FinalityProof::PoS { .. })
                    {
                        return Err(SettlementTxError::Refused(
                            "proof-market sync-committee proof does not match the task".into(),
                        ));
                    }
                }
                ProofTaskKind::ZkProof { .. } => {
                    return Err(SettlementTxError::Refused(
                        "proof-market ZK tasks require SubmitZkProof".into(),
                    ));
                }
                ProofTaskKind::PulAggregate { .. } => {
                    return Err(SettlementTxError::Refused(
                        "proof-market PUL aggregate tasks settle against the PUL window, not a \
                         finality proof"
                            .into(),
                    ));
                }
            }

            // The adapter is state-rooted and cryptographic. A false proof is
            // a failed task, not a successful receipt with a self-reported
            // hash: return the reserved reward to its creator and leave the
            // assigned prover's bond available to the slashing path.
            if let ProverAnswer::False(reason) = judge_prover_answer(state, ctx, proof)? {
                // The market bounds the text it takes, and the adapter's can
                // quote the proof: a long one must not turn the failure into
                // a refusal that leaves the bond alone.
                tracing::info!(prover = %ctx.sender, "domain proof verification failed: {reason}");
                let creator = task.creator;
                let reward = task.reward;
                let balance = state.get_balance(&creator);
                if balance.checked_add(reward).is_none() {
                    return Err(SettlementTxError::Refused(
                        "proof-market failed-task refund would overflow balance".into(),
                    ));
                }
                let (rooted_creator, refunded) = state
                    .proof_market
                    .fail_task(*task_id, "domain proof verification failed".into())
                    .map_err(SettlementTxError::Refused)?;
                debug_assert_eq!(rooted_creator, creator);
                debug_assert_eq!(refunded, reward);
                state.try_add_balance(&creator, reward).map_err(|e| {
                    SettlementTxError::Refused(format!("proof-market failed-task refund: {e}"))
                })?;
                return slash_failed_prover(state, &ctx.sender);
            }

            if state.proof_market.total_tasks_completed == u64::MAX {
                return Err(SettlementTxError::Refused(
                    "proof-market completed-task counter overflow".into(),
                ));
            }
            let proof_hash = hash_finality_proof(&proof.proof)
                .map_err(|e| SettlementTxError::Refused(e.to_string()))?;
            let verification_hash = crate::core::hash::hash_fields_bytes(&[
                b"BDLM_PROOF_MARKET_RECEIPT_V1",
                task_id,
                &proof.commitment.leaf_hash(),
                &proof_hash,
            ]);
            let receipt = crate::settlement::proof_market::ProofReceipt::new(
                *task_id,
                ctx.sender,
                state.epoch_index,
                verification_hash,
                task.reward,
            );
            state
                .proof_market
                .complete_task(*task_id, receipt, |_| Ok(()))
                .map_err(SettlementTxError::Refused)
        }
        ProofMarketTx::PayReceipt { task_id } => {
            let (prover, reward) = state
                .proof_market
                .pending_receipts
                .iter()
                .find(|receipt| receipt.task_id == *task_id)
                .map(|receipt| (receipt.prover, receipt.reward_claimed))
                .ok_or_else(|| {
                    SettlementTxError::Refused("proof-market receipt not found".into())
                })?;
            let balance = state.get_balance(&prover);
            if balance.checked_add(reward).is_none() {
                return Err(SettlementTxError::Refused(
                    "proof-market prover reward would overflow balance".into(),
                ));
            }
            let (rooted_prover, paid) = state
                .proof_market
                .pay_receipt_for_task(*task_id)
                .map_err(SettlementTxError::Refused)?;
            debug_assert_eq!(rooted_prover, prover);
            debug_assert_eq!(paid, reward);
            let account = state.get_or_create(&prover);
            account.balance = account
                .balance
                .checked_add(paid)
                .ok_or_else(|| SettlementTxError::Refused("proof-market reward overflow".into()))?;
            Ok(())
        }
        ProofMarketTx::RefundExpired { task_id } => {
            let (creator, reward) = state
                .proof_market
                .active_tasks
                .iter()
                .find(|task| task.task_id == *task_id)
                .map(|task| (task.creator, task.reward))
                .ok_or_else(|| SettlementTxError::Refused("proof-market task not found".into()))?;
            let balance = state.get_balance(&creator);
            if balance.checked_add(reward).is_none() {
                return Err(SettlementTxError::Refused(
                    "proof-market creator refund would overflow balance".into(),
                ));
            }
            let epoch = state.epoch_index;
            let (rooted_creator, refunded) = state
                .proof_market
                .refund_expired(*task_id, epoch)
                .map_err(SettlementTxError::Refused)?;
            debug_assert_eq!(rooted_creator, creator);
            debug_assert_eq!(refunded, reward);
            let account = state.get_or_create(&creator);
            account.balance = account
                .balance
                .checked_add(refunded)
                .ok_or_else(|| SettlementTxError::Refused("proof-market refund overflow".into()))?;
            Ok(())
        }
        ProofMarketTx::WithdrawEscrow { amount } => {
            if *amount == 0 {
                return Err(SettlementTxError::Refused(
                    "proof-market escrow withdrawal must be positive".into(),
                ));
            }
            if state
                .get_balance(&ctx.sender)
                .checked_add(*amount)
                .is_none()
            {
                return Err(SettlementTxError::Refused(
                    "proof-market escrow withdrawal would overflow balance".into(),
                ));
            }
            let withdrawn = state
                .proof_market
                .withdraw_escrow(ctx.sender, *amount)
                .map_err(SettlementTxError::Refused)?;
            let account = state.get_or_create(&ctx.sender);
            account.balance = account.balance.checked_add(withdrawn).ok_or_else(|| {
                SettlementTxError::Refused("proof-market escrow withdrawal overflow".into())
            })?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::block::Block;
    use crate::cross_domain::external::IntakeState;
    use crate::domain::default_domain;
    use crate::domain::registry::MIN_DOMAIN_OPERATOR_BOND;

    #[test]
    fn a_classical_only_quorum_is_refused_on_both_public_networks() {
        use crate::core::chain_config::Network;
        let classical = FinalityProof::PoA {
            authorities: vec![Address::from([7u8; 32])],
            signatures: Vec::new(),
        };
        assert!(classical.is_classical_only_quorum());
        for network in [Network::Testnet, Network::Mainnet] {
            let refusal = refuse_classical_only_quorum_on_public_networks(
                network.chain_id().value(),
                &classical,
            )
            .expect_err("a classical-only quorum is refused on a public network");
            assert!(
                matches!(&refusal, SettlementTxError::Refused(why) if why.contains("PoAPq")),
                "{refusal:?}"
            );
        }
        assert!(refuse_classical_only_quorum_on_public_networks(
            Network::Devnet.chain_id().value(),
            &classical
        )
        .is_ok());
        // A proof that is not a classical quorum passes the gate everywhere.
        let work = FinalityProof::PoWHeaderChain {
            headers: Vec::new(),
        };
        for network in [Network::Testnet, Network::Mainnet, Network::Devnet] {
            assert!(refuse_classical_only_quorum_on_public_networks(
                network.chain_id().value(),
                &work
            )
            .is_ok());
        }
    }

    const FEE: u64 = 7;

    fn ctx(sender: Address) -> SettlementTxContext {
        SettlementTxContext {
            sender,
            chain_id: 45262,
            fee: FEE,
            bls: IntakeState::production_bls,
        }
    }

    fn pow(id: DomainId) -> ConsensusDomain {
        default_domain(id, ConsensusKind::PoW, 45262, POW_HEADER_CHAIN_ADAPTER, 1)
    }

    fn operator(domain: &ConsensusDomain) -> Address {
        domain.operator.expect("default domains name an operator")
    }

    #[test]
    fn external_zk_proof_chain_must_match_registered_domain_chain() {
        use crate::cross_domain::external::AdapterSpec;
        let mut domain = default_domain(
            42,
            ConsensusKind::Custom("external-proof".into()),
            987,
            crate::cross_domain::external::EXTERNAL_DOMAIN_FINALITY_ADAPTER,
            1,
        );
        domain.plugin_code_hash = Some([9; 32]);
        let spec = AdapterSpec::ZkVm {
            network: "foreign-network".into(),
            program_hash: Some([3; 32]),
            chain_id: Some(988),
        };
        assert!(validate_external_spec_chain(&domain, &spec).is_err());
        let spec = AdapterSpec::ZkVm {
            network: "foreign-network".into(),
            program_hash: Some([3; 32]),
            chain_id: None,
        };
        assert!(validate_external_spec_chain(&domain, &spec).is_err());
        let spec = AdapterSpec::ZkVm {
            network: "foreign-network".into(),
            program_hash: Some([3; 32]),
            chain_id: Some(987),
        };
        assert!(validate_external_spec_chain(&domain, &spec).is_ok());
    }

    #[test]
    fn a_registered_domain_is_in_front_of_the_sentry_in_the_same_block() {
        use crate::cross_domain::external::sentry::{ConsensusSentry, DomainQuantumPosture};
        let mut state = AccountState::new();
        let domain = pow(43);
        let operator = operator(&domain);
        state.add_balance(&operator, MIN_DOMAIN_OPERATOR_BOND + FEE);
        let key = ConsensusSentry::domain_key_for_id(43);
        assert!(state.bridge_state.consensus_sentry.domain(&key).is_none());
        execute_settlement_tx(
            &mut state,
            &ctx(operator),
            &SettlementTx::RegisterDomain(Box::new(domain)),
        )
        .expect("register domain 43");
        // No block end has run: the record is there already, so the value
        // doors read a real circuit instead of none.
        let watched = state
            .bridge_state
            .consensus_sentry
            .domain(&key)
            .expect("the registration seeds the sentry");
        assert_eq!(
            watched.policy.quantum_posture,
            DomainQuantumPosture::PurePostQuantum
        );
        assert!(watched.circuit.accepts_settlement());
    }

    #[test]
    fn domain_registration_escrow_overflow_does_not_register_or_debit() {
        let mut state = AccountState::new();
        let domain = pow(41);
        let operator = operator(&domain);
        let funded = MIN_DOMAIN_OPERATOR_BOND + FEE;
        state.add_balance(&operator, funded);
        state.external_bond_escrow.insert(operator, u64::MAX);
        let tx = SettlementTx::RegisterDomain(Box::new(domain));
        let err = execute_settlement_tx(&mut state, &ctx(operator), &tx).unwrap_err();
        assert!(err.to_string().contains("external bond escrow overflows"));
        assert!(state.settlement.domains.get(41).is_none());
        assert_eq!(state.get_balance(&operator), funded);
        assert_eq!(state.external_bond_escrow.get(&operator), Some(&u64::MAX));
    }

    #[test]
    fn custom_domain_registration_requires_in_block_finality_adapter() {
        let mut domain = default_domain(
            42,
            ConsensusKind::Custom("external-proof".into()),
            987,
            "node-local-plugin",
            1,
        );
        domain.plugin_code_hash = Some([9; 32]);
        assert!(validate_domain_registration(&domain)
            .unwrap_err()
            .contains("incompatible finality adapter"));
        domain.finality_adapter =
            crate::cross_domain::external::EXTERNAL_DOMAIN_FINALITY_ADAPTER.into();
        assert!(validate_domain_registration(&domain).is_ok());
    }

    fn block(height: u64, parent: &str, tag: u8) -> Block {
        let mut block = Block::new(height, parent.to_string(), vec![]);
        block.state_root = hex::encode([tag; 32]);
        block.tx_root = block.calculate_tx_root();
        block.hash = block.calculate_hash();
        block
    }

    fn commitment(domain: &ConsensusDomain, block: &Block, sequence: u64) -> DomainCommitment {
        DomainCommitment::from_block(domain, block, [0u8; 32], [0u8; 32], sequence)
            .expect("a well-formed block commits")
    }

    /// The external-root anchor is shared with the canonical external-chain
    /// ids, and domain registration is permissionless. A domain registered at id
    /// 1 is not Ethereum unless it says it is: its commitment still advances,
    /// but it does not write the root the bridge and relayer gates read as
    /// Ethereum's finalized anchor.
    #[test]
    fn only_the_domain_of_a_chain_may_write_that_chains_anchor() {
        let mut state = AccountState::new();
        // Id 1 with somebody else's chain id: permissionless registration is
        // refused because id 1 is reserved for canonical Ethereum, and even if
        // genesis seeded such a row, its commitment still does not write
        // Ethereum's external-root anchor.
        let mut impostor = pow(1);
        impostor.domain_chain_id = 45262;
        state.add_balance(&operator(&impostor), MIN_DOMAIN_OPERATOR_BOND + FEE);
        assert!(
            execute_settlement_tx(
                &mut state,
                &ctx(operator(&impostor)),
                &SettlementTx::RegisterDomain(Box::new(impostor.clone())),
            )
            .is_err(),
            "permissionless registration must not squat reserved canonical domain id 1"
        );
        register_domain(&mut state, impostor.clone()).unwrap();
        let block_one = block(1, &"00".repeat(32), 0x71);
        accept_verified_commitment(&mut state, commitment(&impostor, &block_one, 0))
            .expect("the commitment still advances");
        assert!(
            !state.external_roots.contains_key(&1),
            "a domain that is not Ethereum's must not write Ethereum's anchor"
        );

        // A permissionless registrant cannot claim canonical chain 1 on an
        // unseeded network; only genesis bootstrap (`register_domain`) may
        // install an anchor-recognized external chain.
        let mut ethereum = pow(1);
        ethereum.domain_chain_id = 1;
        ethereum.validator_set_hash = [0u8; 32];
        let mut state = AccountState::new();
        state.add_balance(&operator(&ethereum), MIN_DOMAIN_OPERATOR_BOND + FEE);
        assert!(
            execute_settlement_tx(
                &mut state,
                &ctx(operator(&ethereum)),
                &SettlementTx::RegisterDomain(Box::new(ethereum.clone())),
            )
            .is_err(),
            "permissionless registration must not claim an anchor-recognized external chain"
        );
        register_domain(&mut state, ethereum.clone()).expect("genesis bootstrap domain registers");
        accept_verified_commitment(&mut state, commitment(&ethereum, &block_one, 0))
            .expect("accepted");
        let mut expected = [0u8; 32];
        expected.copy_from_slice(&hex::decode(&block_one.state_root).expect("hex root"));
        assert_eq!(
            state.external_roots.get(&1).copied(),
            Some(expected),
            "the domain of chain 1 anchors under id 1"
        );
    }

    #[test]
    fn bitcoin_anchor_requires_chain_id_zero_and_genesis_admission() {
        use crate::core::transaction::ExternalChain;
        let slot = ExternalChain::Bitcoin.domain_id();
        let mut state = AccountState::new();
        let mut impostor = pow(slot);
        impostor.domain_chain_id = 45262;
        register_domain(&mut state, impostor.clone()).unwrap();
        let first = block(1, &"00".repeat(32), 0x83);
        accept_verified_commitment(&mut state, commitment(&impostor, &first, 0)).unwrap();
        assert!(
            !state.external_roots.contains_key(&slot),
            "a different network cannot anchor under Bitcoin's slot"
        );

        let bitcoin = default_domain(slot, ConsensusKind::PoW, 0, POW_HEADER_CHAIN_ADAPTER, 1);
        let mut state = AccountState::new();
        state.add_balance(&operator(&bitcoin), MIN_DOMAIN_OPERATOR_BOND + FEE);
        assert!(
            execute_settlement_tx(
                &mut state,
                &ctx(operator(&bitcoin)),
                &SettlementTx::RegisterDomain(Box::new(bitcoin.clone())),
            )
            .is_err(),
            "permissionless registration cannot capture Bitcoin's canonical anchor"
        );
        register_domain(&mut state, bitcoin.clone()).unwrap();
        accept_verified_commitment(&mut state, commitment(&bitcoin, &first, 0)).unwrap();
        assert!(state.external_roots.contains_key(&slot));
    }

    /// Registration is permissionless, so an id the wire contract reserves for
    /// a named external chain but no genesis seeds is open to anyone: Polygon
    /// 5, Arbitrum 6, Optimism 7. Taking one of those ids used to be enough to
    /// become that chain - declare its canonical chain id, mine a header chain
    /// at the registrant's one-bit difficulty floor - and `external_roots[5]`
    /// is the value the bridge, the relayer and `verify_anchored_result` read
    /// as Polygon's finalized state. The domain still advances; it anchors
    /// nothing.
    #[test]
    fn a_chain_no_genesis_seeded_cannot_be_claimed_into_an_anchor() {
        use crate::core::transaction::ExternalChain;
        assert!(
            anchor_recognized_chain(ExternalChain::Polygon.domain_id()).is_none(),
            "Polygon is not a chain any genesis seeds a domain for"
        );
        assert!(anchor_recognized_chain(ExternalChain::Ethereum.domain_id()).is_some());

        let mut state = AccountState::new();
        let mut impostor = pow(ExternalChain::Polygon.domain_id());
        // Everything a registrant controls, chosen to satisfy the old check.
        impostor.domain_chain_id = ExternalChain::Polygon.canonical_chain_id();
        impostor.bridge_enabled = true;
        if let Some(params) = impostor.pow_parameters.as_mut() {
            params.min_difficulty_bits = 1;
        }
        state.add_balance(&operator(&impostor), MIN_DOMAIN_OPERATOR_BOND + FEE);
        assert!(
            execute_settlement_tx(
                &mut state,
                &ctx(operator(&impostor)),
                &SettlementTx::RegisterDomain(Box::new(impostor.clone())),
            )
            .is_err(),
            "permissionless registration must refuse reserved unseeded canonical ids (Polygon = 5)"
        );
        register_domain(&mut state, impostor.clone()).unwrap();

        let block_one = block(1, &"00".repeat(32), 0x5a);
        assert_eq!(
            accept_verified_commitment(&mut state, commitment(&impostor, &block_one, 0))
                .expect("the commitment still advances the domain"),
            CommitmentOutcome::Advanced
        );
        assert!(
            !state
                .external_roots
                .contains_key(&ExternalChain::Polygon.domain_id()),
            "a claimed id must not become Polygon's bridge anchor"
        );
    }

    #[test]
    fn permissionless_registration_refuses_every_reserved_canonical_domain_id() {
        use crate::core::transaction::ExternalChain;
        let reserved = [
            ExternalChain::Ethereum,
            ExternalChain::Solana,
            ExternalChain::Bitcoin,
            ExternalChain::Avalanche,
            ExternalChain::Polygon,
            ExternalChain::Arbitrum,
            ExternalChain::Optimism,
        ];
        for chain in reserved {
            for declared_chain_id in [chain.canonical_chain_id(), 45_262] {
                let mut state = AccountState::new();
                let mut domain = pow(chain.domain_id());
                domain.domain_chain_id = declared_chain_id;
                state.add_balance(&operator(&domain), MIN_DOMAIN_OPERATOR_BOND + FEE);
                let err = execute_settlement_tx(
                    &mut state,
                    &ctx(operator(&domain)),
                    &SettlementTx::RegisterDomain(Box::new(domain)),
                )
                .expect_err("reserved canonical external chain domain id must be refused");
                assert!(
                    matches!(err, SettlementTxError::Refused(_)),
                    "expected Refused for {chain:?} (chain_id={declared_chain_id}), got {err:?}"
                );
            }
        }
    }

    /// A `PoS` certificate is an aggregate of precommits over the checkpoint
    /// hash; it signs no root. The commitment may therefore advance the
    /// domain's height and hash, but no external-root anchor may be written
    /// from a root the certificate never bound: that map is the value the
    /// relayer gate reads when it accepts an intent-executed result.
    #[test]
    fn a_pos_commitment_anchors_no_root_its_certificate_does_not_sign() {
        let mut state = AccountState::new();
        let mut domain = default_domain(107, ConsensusKind::PoS, 45262, "pos-qc-finality", 1);
        domain.bridge_enabled = false;
        state.add_balance(&operator(&domain), MIN_DOMAIN_OPERATOR_BOND + FEE);
        execute_settlement_tx(
            &mut state,
            &ctx(operator(&domain)),
            &SettlementTx::RegisterDomain(Box::new(domain.clone())),
        )
        .unwrap();

        let block_one = block(1, &"00".repeat(32), 0x41);
        // The commitment carries a state root; the certificate binds only the
        // hash, so that root is the submitter's claim, not evidence.
        let com = commitment(&domain, &block_one, 0);
        assert_ne!(com.state_root, [0u8; 32]);
        assert_eq!(
            accept_verified_commitment(&mut state, com).unwrap(),
            CommitmentOutcome::Advanced,
            "the height and hash the certificate binds still advance"
        );
        assert!(
            !state.external_roots.contains_key(&107),
            "a root no finality proof attests must not become the domain's anchor"
        );
    }

    /// The parent link a `PoS` certificate does not sign cannot be used to freeze
    /// the domain: a relayer that submits a genuine certificate for the next
    /// height with a parent of its choosing is refused, and the honest
    /// commitment for that height still advances.
    #[test]
    fn an_unattested_parent_cannot_freeze_a_pos_domain() {
        let mut state = AccountState::new();
        let mut domain = default_domain(8, ConsensusKind::PoS, 45262, "pos-qc-finality", 1);
        domain.bridge_enabled = false;
        state.add_balance(&operator(&domain), MIN_DOMAIN_OPERATOR_BOND + FEE);
        execute_settlement_tx(
            &mut state,
            &ctx(operator(&domain)),
            &SettlementTx::RegisterDomain(Box::new(domain.clone())),
        )
        .unwrap();

        let block_one = block(1, &"00".repeat(32), 0x42);
        let mut first = commitment(&domain, &block_one, 0);
        first.state_root = [0u8; 32];
        first.tx_root = [0u8; 32];
        first.event_root = [0u8; 32];
        accept_verified_commitment(&mut state, first).unwrap();

        // A parent the submitter picked, under a certificate that never bound it.
        let stranger_parent = "cd".repeat(32);
        let bogus = block(2, &stranger_parent, 0x43);
        let mut bogus_commitment = commitment(&domain, &bogus, 0);
        bogus_commitment.state_root = [0u8; 32];
        bogus_commitment.tx_root = [0u8; 32];
        bogus_commitment.event_root = [0u8; 32];
        assert!(
            accept_verified_commitment(&mut state, bogus_commitment).is_err(),
            "an unattested parent link is refused at the door"
        );
        assert_eq!(
            state.settlement.domains.get(8).unwrap().status,
            DomainStatus::Active,
            "a submitter-chosen parent is not evidence of equivocation"
        );

        // The honest commitment for the same height still lands.
        let honest = block(2, &block_one.hash, 0x44);
        let mut honest_commitment = commitment(&domain, &honest, 0);
        honest_commitment.state_root = [0u8; 32];
        honest_commitment.tx_root = [0u8; 32];
        honest_commitment.event_root = [0u8; 32];
        assert_eq!(
            accept_verified_commitment(&mut state, honest_commitment).unwrap(),
            CommitmentOutcome::Advanced
        );
        assert_eq!(
            state
                .settlement
                .domains
                .get(8)
                .unwrap()
                .last_committed_height,
            2
        );
    }

    /// The other half of the rule: a parent the proof *does* bind (the `PoW`
    /// header chain carries it) stays equivocation evidence, and a mismatch
    /// freezes the domain exactly as before.
    #[test]
    fn an_attested_parent_mismatch_still_freezes_the_domain() {
        let mut state = AccountState::new();
        let domain = pow(9);
        state.add_balance(&operator(&domain), MIN_DOMAIN_OPERATOR_BOND + FEE);
        execute_settlement_tx(
            &mut state,
            &ctx(operator(&domain)),
            &SettlementTx::RegisterDomain(Box::new(domain.clone())),
        )
        .unwrap();

        let block_one = block(1, &"00".repeat(32), 0x45);
        accept_verified_commitment(&mut state, commitment(&domain, &block_one, 0)).unwrap();

        let stranger_parent = "ce".repeat(32);
        let bogus = block(2, &stranger_parent, 0x46);
        let outcome =
            accept_verified_commitment(&mut state, commitment(&domain, &bogus, 0)).unwrap();
        assert!(
            matches!(outcome, CommitmentOutcome::Frozen(_)),
            "a header-bound parent mismatch is still equivocation"
        );
        assert_eq!(
            state.settlement.domains.get(9).unwrap().status,
            DomainStatus::Frozen
        );
    }

    /// item 5: a message one domain emits passes through the
    /// settlement chain (proven against that domain's accepted commitment)
    /// into the registry its target domain reads.
    #[test]
    fn a_message_from_one_domain_is_delivered_for_another() {
        use crate::cross_domain::event_tree::{DomainEvent, DomainEventKind, DomainEventTree};
        use crate::cross_domain::message::{
            CrossDomainMessage, CrossDomainMessageParams, MessageKind,
        };
        let mut state = AccountState::new();
        let source = pow(101);
        let target = pow(102);
        for domain in [&source, &target] {
            state.add_balance(&operator(domain), MIN_DOMAIN_OPERATOR_BOND + FEE);
            execute_settlement_tx(
                &mut state,
                &ctx(operator(domain)),
                &SettlementTx::RegisterDomain(Box::new(domain.clone())),
            )
            .unwrap();
        }
        let emitter = Address::from([0x51; 32]);
        let message = CrossDomainMessage::new(CrossDomainMessageParams {
            source_domain: 101,
            target_domain: 102,
            source_height: 1,
            event_index: 0,
            nonce: 0,
            sender: emitter,
            recipient: Address::from([0x52; 32]),
            payload_hash: [0x53; 32],
            kind: MessageKind::Custom(b"app/transfer/v1".to_vec()),
            expiry_height: 500,
        })
        .with_source_quantum_class(Some(crate::crypto::facts::QuantumClass::Hash));
        let event = DomainEvent {
            domain_id: 101,
            domain_height: 1,
            event_index: 0,
            kind: DomainEventKind::Custom(b"app".to_vec()),
            emitter,
            message: Some(message.clone()),
            payload_hash: [0x53; 32],
        };
        let mut tree = DomainEventTree::new();
        tree.push(event.clone());
        let block = block(1, &"00".repeat(32), 0x61);
        let committed = DomainCommitment::from_block(&source, &block, tree.root(), [0u8; 32], 0)
            .expect("commits");
        accept_verified_commitment(&mut state, committed.clone()).expect("accepted");

        // Delivery is relayer-free: the carrier holds no registry role and no
        // bond, and the proof alone decides.
        let relayer = Address::from([0x54; 32]);
        assert!(state
            .registry
            .get(&relayer, crate::registry::role::roles::RELAYER)
            .is_none());
        let delivery = |event: DomainEvent| {
            SettlementTx::DeliverMessage(Box::new(DeliverMessage {
                domain_id: 101,
                domain_height: 1,
                sequence: 0,
                block_hash: committed.domain_block_hash,
                event,
                proof: tree.proof(0).expect("proof"),
            }))
        };
        // Only the bridge writes the bridge's kinds: the message root commits
        // them, and they say that units moved.
        let mut posing = event.clone();
        if let Some(message) = posing.message.as_mut() {
            message.kind = MessageKind::BridgeLock;
        }
        let refused = execute_settlement_tx(&mut state, &ctx(relayer), &delivery(posing))
            .expect_err("a domain writes no bridge message");
        assert!(
            refused.to_string().contains("the bridge's own"),
            "{refused}"
        );
        let mut forged = event.clone();
        forged.emitter = Address::from([0x99; 32]);
        assert!(execute_settlement_tx(&mut state, &ctx(relayer), &delivery(forged)).is_err());
        let root_before = state.message_registry.root();
        execute_settlement_tx(&mut state, &ctx(relayer), &delivery(event.clone())).unwrap();
        assert!(state.message_registry.get(&message.message_id).is_some());
        assert_ne!(state.message_registry.root(), root_before);
        let waiting = crate::settlement::delivery::pending_deliveries_json(
            &state,
            ctx(relayer).chain_id,
            102,
        );
        let id = format!("0x{}", hex::encode(message.message_id));
        assert_eq!(waiting["nextBlockDelivers"], serde_json::json!([id]));
        assert_eq!(waiting["mandatory"], true);
        assert!(
            execute_settlement_tx(&mut state, &ctx(relayer), &delivery(event)).is_err(),
            "a message is delivered once"
        );
    }

    /// A domain whose proof binds no block header cannot show that it took a
    /// message in. One message used to close it for good: due, it had to be
    /// named, and a named one was refused as not bound.
    #[test]
    fn a_domain_that_cannot_show_a_list_is_not_asked_for_one() {
        use crate::settlement::delivery::takes_deliveries;
        for (kind, takes) in [
            (ConsensusKind::PoW, true),
            (ConsensusKind::PoS, true),
            (ConsensusKind::Bft, true),
            (ConsensusKind::PoA, true),
            (ConsensusKind::Zk, false),
            (ConsensusKind::Dag, false),
            (ConsensusKind::Poh, false),
            (ConsensusKind::Pospace, false),
            (ConsensusKind::AiInference, false),
            (ConsensusKind::Custom("tendermint".into()), false),
        ] {
            let mut domain = pow(105);
            domain.kind = kind.clone();
            assert_eq!(takes_deliveries(&domain), takes, "{kind:?}");
        }
        let mut spv = pow(105);
        spv.finality_adapter = crate::domain::types::BITCOIN_SPV_ADAPTER.into();
        assert!(!takes_deliveries(&spv));
    }

    /// Mandatory inclusion is checked where the domain block enters the hub:
    /// a commitment whose block leaves out a message that was due when the
    /// block before it landed is refused before its proof is even read, and
    /// naming it lets the commitment through to the proof check.
    #[test]
    fn a_domain_block_that_omits_a_due_message_is_refused() {
        let mut state = AccountState::new();
        let domain = pow(103);
        state.add_balance(&operator(&domain), MIN_DOMAIN_OPERATOR_BOND + FEE);
        execute_settlement_tx(
            &mut state,
            &ctx(operator(&domain)),
            &SettlementTx::RegisterDomain(Box::new(domain.clone())),
        )
        .unwrap();
        let due_id = [0x7D; 32];
        state.settlement.delivery.enqueue(103, due_id, 1, 2_000_000);
        state.current_block_height = 1_000_000;
        let first = block(1, &"00".repeat(32), 0x71);
        accept_verified_commitment(&mut state, commitment(&domain, &first, 0))
            .expect("the first block advances the domain");

        let mut committed = commitment(&domain, &block(2, &first.hash, 0x72), 0);
        let submit = |committed: &DomainCommitment| {
            SettlementTx::SubmitCommitment(Box::new(VerifiedDomainCommitment {
                commitment: committed.clone(),
                proof: FinalityProof::Raw(vec![0u8; 4]),
            }))
        };
        let carrier = Address::from([0xCB; 32]);
        let err = execute_settlement_tx(&mut state, &ctx(carrier), &submit(&committed))
            .expect_err("a block that omits a due message is refused");
        assert!(err.to_string().contains("overdue"), "got: {err}");

        // Naming the message moves the refusal past the inclusion check:
        // the raw proof is what refuses it now.
        committed.delivered = vec![due_id];
        let err = execute_settlement_tx(&mut state, &ctx(carrier), &submit(&committed))
            .expect_err("a raw proof still refuses");
        assert!(
            !err.to_string().to_lowercase().contains("overdue"),
            "got: {err}"
        );
    }

    #[test]
    fn a_registration_must_name_the_sender_as_operator() {
        let mut state = AccountState::new();
        let domain = pow(101);
        let stranger = Address::from([0xEE; 32]);
        state.add_balance(&stranger, MIN_DOMAIN_OPERATOR_BOND + FEE);
        let err = execute_settlement_tx(
            &mut state,
            &ctx(stranger),
            &SettlementTx::RegisterDomain(Box::new(domain)),
        )
        .unwrap_err();
        assert_eq!(err, SettlementTxError::OperatorIsNotSender);
        assert!(state.settlement.domains.get(101).is_none());
    }

    #[test]
    fn a_registration_escrows_the_operator_bond_or_changes_nothing() {
        let domain = pow(101);
        let op = operator(&domain);

        let mut short = AccountState::new();
        short.add_balance(&op, MIN_DOMAIN_OPERATOR_BOND + FEE - 1);
        let root_before = short.settlement.root();
        let err = execute_settlement_tx(
            &mut short,
            &ctx(op),
            &SettlementTx::RegisterDomain(Box::new(domain.clone())),
        )
        .unwrap_err();
        assert!(matches!(err, SettlementTxError::BondUnfunded { .. }));
        assert_eq!(short.settlement.root(), root_before);
        assert_eq!(short.get_balance(&op), MIN_DOMAIN_OPERATOR_BOND + FEE - 1);

        let mut funded = AccountState::new();
        funded.add_balance(&op, MIN_DOMAIN_OPERATOR_BOND + FEE);
        execute_settlement_tx(
            &mut funded,
            &ctx(op),
            &SettlementTx::RegisterDomain(Box::new(domain)),
        )
        .unwrap();
        assert!(funded.settlement.domains.get(101).is_some());
        // The fee stays for the executor to take; the bond is escrowed.
        assert_eq!(funded.get_balance(&op), FEE);
        assert_eq!(
            funded.external_bond_escrow.get(&op).copied(),
            Some(MIN_DOMAIN_OPERATOR_BOND)
        );
    }

    /// Register `domain` through the permissionless door, funded for exactly
    /// its bond and fee.
    fn register_funded(state: &mut AccountState, domain: &ConsensusDomain) {
        let op = operator(domain);
        state.add_balance(&op, MIN_DOMAIN_OPERATOR_BOND + FEE);
        execute_settlement_tx(
            state,
            &ctx(op),
            &SettlementTx::RegisterDomain(Box::new(domain.clone())),
        )
        .expect("a funded registration is accepted");
    }

    /// Money that has not vested is not the operator's to risk: it neither
    /// pays the bond at the registration nor leaves afterwards, since the bond
    /// is out of the account by then.
    #[test]
    fn an_operator_bond_is_not_paid_from_unvested_funds() {
        let mut state = AccountState::new();
        let domain = pow(303);
        let op = operator(&domain);
        let total = MIN_DOMAIN_OPERATOR_BOND + FEE;
        state.add_balance(&op, total);
        let schedule = |total| crate::tokenomics::VestingSchedule {
            total,
            start_epoch: 0,
            cliff_epochs: 500,
            duration_epochs: 1_000,
        };
        let register = SettlementTx::RegisterDomain(Box::new(domain));
        state.team_vesting = Some((op, schedule(1)));
        let root = state.calculate_state_root();
        let refused = execute_settlement_tx(&mut state, &ctx(op), &register)
            .expect_err("one atom short of vested funds");
        assert!(
            matches!(refused, SettlementTxError::BondUnfunded { needed, balance }
                if needed == total && balance == total - 1),
            "{refused}"
        );
        assert_eq!(state.calculate_state_root(), root);

        state.add_balance(&op, 1);
        execute_settlement_tx(&mut state, &ctx(op), &register).expect("vested funds pay");
        assert_eq!(state.get_balance(&op), 1 + FEE);
        assert_eq!(state.spendable_balance(&op), FEE);
    }

    /// Reclaiming an idle slot used to delete the record and drop the list of
    /// what it deleted: the operator's bond stayed in the escrow for good, the
    /// sentry kept watching a domain that was gone, and the next registrant
    /// could take the id with everything keyed by it.
    #[test]
    fn an_idle_unused_domain_gives_back_its_slot_and_its_bond() {
        use crate::cross_domain::external::sentry::ConsensusSentry;
        let mut state = AccountState::new();
        let idle = pow(301);
        let idle_operator = operator(&idle);
        register_funded(&mut state, &idle);
        let committed = state.total_bud_committed();
        let left = state.get_balance(&idle_operator);

        // One block short of the window nothing moves.
        state.current_block_height =
            crate::domain::registry::DOMAIN_INACTIVITY_RETIREMENT_BLOCKS - 1;
        register_funded(&mut state, &pow(302));
        assert!(state.settlement.domains.get(301).is_some());

        state.current_block_height += 1;
        register_funded(&mut state, &pow(303));
        assert!(state.settlement.domains.get(301).is_none());
        assert_eq!(
            state.get_balance(&idle_operator),
            left + MIN_DOMAIN_OPERATOR_BOND,
            "the bond goes back to the operator"
        );
        assert!(!state.external_bond_escrow.contains_key(&idle_operator));
        assert!(state
            .bridge_state
            .consensus_sentry
            .domain(&ConsensusSentry::domain_key_for_id(301))
            .is_none());
        // Two more funded registrations are the only new money.
        assert_eq!(
            state.total_bud_committed(),
            committed + 2 * u128::from(MIN_DOMAIN_OPERATOR_BOND + FEE)
        );

        // The id is spent: nobody inherits what was keyed by it.
        let squatter = Address::from([0x5A; 32]);
        let mut second = pow(301);
        second.operator = Some(squatter);
        state.add_balance(&squatter, MIN_DOMAIN_OPERATOR_BOND + FEE);
        let err = execute_settlement_tx(
            &mut state,
            &ctx(squatter),
            &SettlementTx::RegisterDomain(Box::new(second)),
        )
        .unwrap_err();
        assert!(
            matches!(&err, SettlementTxError::Refused(why) if why.contains("never given out again")),
            "{err:?}"
        );
        assert_eq!(state.get_balance(&squatter), MIN_DOMAIN_OPERATOR_BOND + FEE);
    }

    /// Every domain the shipped networks bootstrap survives any silence. One
    /// registration a hundred thousand blocks after genesis used to delete all
    /// of them: their ids are reserved, so no transaction could bring them
    /// back, and a node restarted after that found them missing from its
    /// replayed state and refused to start.
    #[test]
    fn a_registration_never_deletes_a_bootstrap_domain() {
        for genesis in [
            crate::chain::genesis::mainnet_genesis(),
            crate::chain::genesis::testnet_genesis(),
            crate::chain::genesis::devnet_genesis(),
        ] {
            let bootstrap: Vec<DomainId> = genesis
                .bootstrap_consensus_domains()
                .expect("a shipped genesis bootstraps its domains")
                .iter()
                .map(|domain| domain.id)
                .collect();
            let mut state = genesis.build_state();
            state.current_block_height =
                10 * crate::domain::registry::DOMAIN_INACTIVITY_RETIREMENT_BLOCKS;
            // Progress refreshes a lease; it must not hand one out either.
            for id in &bootstrap {
                state.settlement.domains.note_activity(*id, 1);
            }
            register_funded(&mut state, &pow(9_001));
            for id in &bootstrap {
                assert!(
                    state.settlement.domains.get(*id).is_some(),
                    "bootstrap domain {id} of chain {} is gone",
                    genesis.chain_id
                );
            }
        }
    }

    /// A silent domain keeps its record while anything on the chain waits for
    /// it. An application row nobody claimed is not such a thing: anybody can
    /// write one for anybody's domain, and it must not hold the bond.
    #[test]
    fn a_silent_domain_something_waits_for_keeps_its_record() {
        use crate::cross_domain::bridge::AssetId;
        let mut state = AccountState::new();
        for id in [311, 312, 313, 314] {
            register_funded(&mut state, &pow(id));
        }
        let asset = AssetId::for_domain(311, b"asset");
        state
            .bridge_state
            .register_asset(asset, 311)
            .expect("register the asset");
        for (domain_key, claimed) in [(312u32, true), (313, false)] {
            let app = b"origin-app".to_vec();
            state
                .settlement
                .app_binding
                .register(domain_key, app.clone(), [7; 32], 1)
                .expect("write the application row");
            if claimed {
                let id = crate::settlement::app_binding::app_binding_id(domain_key, &app);
                state
                    .settlement
                    .app_binding
                    .apps
                    .get_mut(&id)
                    .expect("the row stands")
                    .owner = Address::from([0x77; 32]);
            }
        }
        state.current_block_height = crate::domain::registry::DOMAIN_INACTIVITY_RETIREMENT_BLOCKS;
        register_funded(&mut state, &pow(315));
        let kept: Vec<DomainId> = [311, 312, 313, 314, 315]
            .into_iter()
            .filter(|id| state.settlement.domains.get(*id).is_some())
            .collect();
        assert_eq!(kept, vec![311, 312, 315]);
    }

    /// A domain that ran and ends gives its bond back, and nothing keyed by
    /// its id stays behind. Only a domain that never committed anything could
    /// leave before, and only when somebody else needed its slot: the bond of
    /// a used one was locked for good.
    #[test]
    fn a_used_domain_retires_and_its_bond_comes_home() {
        use crate::domain::registry::DOMAIN_INACTIVITY_RETIREMENT_BLOCKS;
        use crate::settlement::delivery::pending_deliveries_json;
        let mut state = AccountState::new();
        let ended = pow(331);
        let boss = operator(&ended);
        register_funded(&mut state, &ended);
        register_funded(&mut state, &pow(332));

        state.current_block_height = 7;
        for id in [331, 332] {
            let first = block(1, &"00".repeat(32), 0x71);
            accept_verified_commitment(&mut state, commitment(&pow(id), &first, 0))
                .expect("the first block advances the domain");
            state.settlement.delivery.enqueue(id, [0x7D; 32], 7, 100);
            state
                .settlement
                .domain_data
                .bind(id, [0x7E; 32], 1)
                .expect("bind the block data");
            state.external_roots.insert(id, [0x7F; 32]);
            state.poa_onboarding.add_admin(id, boss);
            state.poa_admitted.insert(id, BTreeSet::from([boss]));
            state.add_balance(&boss, crate::tokenomics::BUD_UNIT);
            state
                .poa_onboarding
                .submit_application(id, boss, [0x7C; 32], 7)
                .expect("an application");
            state
                .settle_application_deposit(id, &boss, 0)
                .expect("its deposit");
        }
        let applied = state.total_pool_deposit_supply();
        let left = state.get_balance(&boss);
        let committed = state.total_bud_committed();
        let retire = SettlementTx::RetireDomain { domain_id: 331 };

        // Not a stranger, and not before the window after the last commitment.
        let refused = execute_settlement_tx(&mut state, &ctx(Address::from([0x5B; 32])), &retire);
        assert_eq!(refused, Err(SettlementTxError::OperatorIsNotSender));
        let due = 7 + DOMAIN_INACTIVITY_RETIREMENT_BLOCKS;
        state.current_block_height = due - 1;
        let before = state.settlement.root();
        let refused = execute_settlement_tx(&mut state, &ctx(boss), &retire)
            .expect_err("the last commitment is still open to a contradiction");
        assert!(
            refused.to_string().contains(&format!("block {due}")),
            "{refused}"
        );
        assert_eq!(state.settlement.root(), before);

        state.current_block_height = due;
        execute_settlement_tx(&mut state, &ctx(boss), &retire).expect("the domain retires");
        // The bond, and the deposit of the application to 331 alone.
        assert_eq!(state.total_pool_deposit_supply(), applied / 2);
        assert_eq!(
            u128::from(state.get_balance(&boss)),
            u128::from(left + MIN_DOMAIN_OPERATOR_BOND) + applied / 2
        );
        assert_eq!(state.total_bud_committed(), committed);

        let waiting =
            |id| pending_deliveries_json(&state, ctx(boss).chain_id, id)["waiting"].clone();
        // 332 stands with every row, 331 is gone with all of its own.
        for (id, stands) in [(331, false), (332, true)] {
            let settlement = &state.settlement;
            let rows = [
                settlement.domains.get(id).is_some(),
                settlement.commitments.find_by_height(id, 1).is_some(),
                settlement.commitments.accepted_height(id, 1, 0).is_some(),
                waiting(id) != serde_json::json!([]),
                settlement.domain_data.get(id).is_some(),
                state.external_roots.contains_key(&id),
                state.poa_is_permissioned(id),
                state.poa_admitted.contains_key(&id),
            ];
            assert_eq!(rows, [stands; 8], "domain {id}");
        }

        // The id is spent, and a commitment for it is a commitment of nobody.
        state.add_balance(&boss, FEE);
        let again = SettlementTx::RegisterDomain(Box::new(pow(331)));
        let refused = execute_settlement_tx(&mut state, &ctx(boss), &again)
            .expect_err("a spent id names no second domain");
        assert!(
            refused.to_string().contains("never given out again"),
            "{refused}"
        );
        let next = block(1, &"00".repeat(32), 0x71);
        accept_verified_commitment(&mut state, commitment(&pow(331), &next, 0))
            .expect_err("a retired domain commits nothing");
    }

    /// Retirement is no way out of a contradiction, no way to remove a domain
    /// the genesis seeded, and does not pull a domain from under an
    /// application somebody claimed.
    #[test]
    fn a_frozen_a_seeded_and_a_used_by_others_domain_do_not_retire() {
        let mut state = AccountState::new();
        for id in [341, 342] {
            register_funded(&mut state, &pow(id));
        }
        register_domain(&mut state, pow(343)).expect("a seeded domain holds no lease");
        freeze_domain(&mut state, 341, "contradiction".into());
        let app = b"origin-app".to_vec();
        let binding = &mut state.settlement.app_binding;
        binding
            .register(342, app.clone(), [7; 32], 1)
            .expect("register the application");
        let row = crate::settlement::app_binding::app_binding_id(342, &app);
        binding.apps.get_mut(&row).expect("the row stands").owner = Address::from([0x77; 32]);
        state.current_block_height =
            10 * crate::domain::registry::DOMAIN_INACTIVITY_RETIREMENT_BLOCKS;

        for (id, why) in [
            (341, "is not active"),
            (342, "still carries an application"),
            (343, "seeded by genesis"),
        ] {
            let boss = operator(&pow(id));
            let before = (state.settlement.root(), state.get_balance(&boss));
            let refused = execute_settlement_tx(
                &mut state,
                &ctx(boss),
                &SettlementTx::RetireDomain { domain_id: id },
            )
            .expect_err("the domain stays");
            assert!(refused.to_string().contains(why), "domain {id}: {refused}");
            assert_eq!((state.settlement.root(), state.get_balance(&boss)), before);
        }
    }

    /// A bond that cannot move keeps the record, so the escrow never holds a
    /// bond no domain answers for.
    #[test]
    fn a_slot_is_kept_while_its_bond_cannot_be_refunded() {
        let mut state = AccountState::new();
        let idle = pow(321);
        let idle_operator = operator(&idle);
        register_funded(&mut state, &idle);
        state.get_or_create(&idle_operator).balance = u64::MAX;
        state.current_block_height = crate::domain::registry::DOMAIN_INACTIVITY_RETIREMENT_BLOCKS;
        reclaim_idle_domains(&mut state);
        assert!(state.settlement.domains.get(321).is_some());
        assert_eq!(
            state.external_bond_escrow.get(&idle_operator).copied(),
            Some(MIN_DOMAIN_OPERATOR_BOND)
        );

        state.get_or_create(&idle_operator).balance = 0;
        reclaim_idle_domains(&mut state);
        assert!(state.settlement.domains.get(321).is_none());
        assert_eq!(state.get_balance(&idle_operator), MIN_DOMAIN_OPERATOR_BOND);
        assert!(!state.external_bond_escrow.contains_key(&idle_operator));
    }

    #[test]
    fn proof_market_funding_creation_and_assignment_use_the_settlement_door() {
        let creator = Address::from([0x31; 32]);
        let prover = Address::from([0x32; 32]);
        let mut state = AccountState::new();
        state.epoch_index = 10;
        state.add_balance(&creator, 5_000 + FEE);

        let fund = SettlementTx::ProofMarket(Box::new(ProofMarketTx::FundEscrow { amount: 5_000 }));
        execute_settlement_tx(&mut state, &ctx(creator), &fund).unwrap();
        assert_eq!(state.get_balance(&creator), FEE);
        assert_eq!(state.proof_market.escrow_balance(&creator), 5_000);

        let create = SettlementTx::ProofMarket(Box::new(ProofMarketTx::CreateTask {
            kind: crate::settlement::proof_market::ProofTaskKind::DomainCommitment {
                domain_id: 1,
                domain_height: 100,
                sequence: 0,
            },
            deadline_epoch: 20,
            reward: 3_000,
            slash_condition_hash: [0xC0; 32],
            min_prover_stake: 100,
        }));
        execute_settlement_tx(&mut state, &ctx(creator), &create).unwrap();
        assert_eq!(state.proof_market.escrow_balance(&creator), 2_000);
        let task_id = state.proof_market.active_tasks[0].task_id;

        let assign = SettlementTx::ProofMarket(Box::new(ProofMarketTx::AssignTask { task_id }));
        let err = execute_settlement_tx(&mut state, &ctx(prover), &assign).unwrap_err();
        assert!(matches!(err, SettlementTxError::Refused(reason) if reason.contains("PROVER")));
        assert_eq!(
            state.proof_market.active_tasks[0].status,
            crate::settlement::proof_market::ProofTaskStatus::Pending
        );

        let prover_bond = state.registry.params().min_stake;
        let epoch = state.epoch_index;
        state
            .registry
            .register(
                prover,
                crate::registry::role::roles::PROVER,
                prover_bond,
                epoch,
            )
            .unwrap();
        execute_settlement_tx(&mut state, &ctx(prover), &assign).unwrap();
        assert!(matches!(
            state.proof_market.active_tasks[0].status,
            crate::settlement::proof_market::ProofTaskStatus::Assigned { prover: who, .. }
                if who == prover
        ));

        let receipt = crate::settlement::proof_market::ProofReceipt::new(
            task_id, prover, 12, [0xD1; 32], 3_000,
        );
        state
            .proof_market
            .complete_task(task_id, receipt, |_| Ok(()))
            .unwrap();
        let pay = SettlementTx::ProofMarket(Box::new(ProofMarketTx::PayReceipt { task_id }));
        execute_settlement_tx(&mut state, &ctx(creator), &pay).unwrap();
        assert_eq!(state.get_balance(&prover), 3_000);
        assert_eq!(state.proof_market.total_rewards_paid, 3_000);

        let second_create = SettlementTx::ProofMarket(Box::new(ProofMarketTx::CreateTask {
            kind: crate::settlement::proof_market::ProofTaskKind::SyncCommitteeSig {
                domain_id: 0xD2,
                epoch: 1,
            },
            deadline_epoch: 20,
            reward: 1_000,
            slash_condition_hash: [0xC1; 32],
            min_prover_stake: 0,
        }));
        execute_settlement_tx(&mut state, &ctx(creator), &second_create).unwrap();
        let refund_task_id = state.proof_market.active_tasks[0].task_id;
        state.epoch_index = 21;
        let refund = SettlementTx::ProofMarket(Box::new(ProofMarketTx::RefundExpired {
            task_id: refund_task_id,
        }));
        execute_settlement_tx(&mut state, &ctx(prover), &refund).unwrap();
        assert_eq!(state.get_balance(&creator), FEE + 1_000);
        assert_eq!(state.proof_market.escrow_balance(&creator), 1_000);
        assert!(state.proof_market.active_tasks.is_empty());

        let before = state.get_balance(&creator);
        let overdraw =
            SettlementTx::ProofMarket(Box::new(ProofMarketTx::WithdrawEscrow { amount: 1_001 }));
        assert!(execute_settlement_tx(&mut state, &ctx(creator), &overdraw).is_err());
        assert_eq!(state.get_balance(&creator), before);
        assert_eq!(state.proof_market.escrow_balance(&creator), 1_000);

        let withdraw =
            SettlementTx::ProofMarket(Box::new(ProofMarketTx::WithdrawEscrow { amount: 1_000 }));
        execute_settlement_tx(&mut state, &ctx(creator), &withdraw).unwrap();
        assert_eq!(state.get_balance(&creator), before + 1_000);
        assert_eq!(state.proof_market.escrow_balance(&creator), 0);
    }

    #[test]
    fn proof_market_withdrawal_overflow_is_atomic() {
        let creator = Address::from([0x36; 32]);
        let mut state = AccountState::new();
        state.get_or_create(&creator).balance = u64::MAX;
        state.proof_market.fund_escrow(creator, 1).unwrap();
        let root = state.proof_market.root();

        let withdraw =
            SettlementTx::ProofMarket(Box::new(ProofMarketTx::WithdrawEscrow { amount: 1 }));
        let error = execute_settlement_tx(&mut state, &ctx(creator), &withdraw).unwrap_err();
        assert!(matches!(error, SettlementTxError::Refused(reason) if reason.contains("overflow")));
        assert_eq!(state.get_balance(&creator), u64::MAX);
        assert_eq!(state.proof_market.escrow_balance(&creator), 1);
        assert_eq!(state.proof_market.root(), root);
    }

    #[test]
    fn non_zk_receipt_verification_retires_invalid_work_and_refunds_creator() {
        let creator = Address::from([0x34; 32]);
        let prover = Address::from([0x35; 32]);
        let mut state = AccountState::new();
        state.epoch_index = 1;
        state.add_balance(&creator, 107);
        let domain = pow(1);
        register_domain(&mut state, domain.clone()).unwrap();
        let prover_stake = state.registry.params().min_stake;
        state
            .registry
            .register(
                prover,
                crate::registry::role::roles::PROVER,
                prover_stake,
                state.epoch_index,
            )
            .unwrap();

        execute_settlement_tx(
            &mut state,
            &ctx(creator),
            &SettlementTx::ProofMarket(Box::new(ProofMarketTx::FundEscrow { amount: 100 })),
        )
        .unwrap();
        // No door settles a signature aggregate, so none may take a prover's bond.
        let unsettled = execute_settlement_tx(
            &mut state,
            &ctx(creator),
            &SettlementTx::ProofMarket(Box::new(ProofMarketTx::CreateTask {
                kind: ProofTaskKind::PulAggregate {
                    window_start: 1,
                    window_end: 2,
                    archive_witness_bytes: 1_000,
                    pul_full_bytes: 10,
                },
                deadline_epoch: 10,
                reward: 50,
                slash_condition_hash: [0xC4; 32],
                min_prover_stake: 1,
            })),
        )
        .expect_err("a task nobody can finish is not opened");
        assert!(
            unsettled.to_string().contains("signature aggregate"),
            "{unsettled}"
        );
        assert!(state.proof_market.active_tasks.is_empty());
        execute_settlement_tx(
            &mut state,
            &ctx(creator),
            &SettlementTx::ProofMarket(Box::new(ProofMarketTx::CreateTask {
                kind: ProofTaskKind::DomainCommitment {
                    domain_id: 1,
                    domain_height: 1,
                    sequence: 0,
                },
                deadline_epoch: 10,
                reward: 50,
                slash_condition_hash: [0xC4; 32],
                min_prover_stake: 1,
            })),
        )
        .unwrap();
        let task_id = state.proof_market.active_tasks[0].task_id;
        execute_settlement_tx(
            &mut state,
            &ctx(prover),
            &SettlementTx::ProofMarket(Box::new(ProofMarketTx::AssignTask { task_id })),
        )
        .unwrap();

        let commitment = commitment(&domain, &block(1, &"00".repeat(32), 1), 0);
        let invalid = crate::domain::VerifiedDomainCommitment {
            commitment,
            proof: FinalityProof::Raw(vec![1]),
        };

        // What the domain did since the assignment is not the prover's fault:
        // the answer is refused, and neither the task nor the bond moves.
        let answer = SettlementTx::ProofMarket(Box::new(ProofMarketTx::SubmitReceipt {
            task_id,
            proof: Box::new(invalid.clone()),
        }));
        let mut rotated = state.clone();
        let record = rotated.settlement.domains.get_mut(1).unwrap();
        record.validator_set_hash = [0x77; 32];
        let mut frozen = state.clone();
        let domains = &mut frozen.settlement.domains;
        domains.set_status(1, DomainStatus::Frozen).unwrap();
        for mut moved in [rotated, frozen] {
            execute_settlement_tx(&mut moved, &ctx(prover), &answer)
                .expect_err("the chain cannot judge the proof now");
            assert_eq!(moved.proof_market.active_tasks.len(), 1);
            let bond = moved
                .registry
                .get(&prover, crate::registry::role::roles::PROVER)
                .unwrap()
                .stake;
            assert_eq!(bond, prover_stake);
        }
        execute_settlement_tx(
            &mut state,
            &ctx(prover),
            &SettlementTx::ProofMarket(Box::new(ProofMarketTx::SubmitReceipt {
                task_id,
                proof: Box::new(invalid),
            })),
        )
        .unwrap();

        assert!(state.proof_market.active_tasks.is_empty());
        assert!(state.proof_market.pending_receipts.is_empty());
        assert_eq!(state.get_balance(&creator), FEE + 50);
        let bond_after = state
            .registry
            .get(&prover, crate::registry::role::roles::PROVER)
            .unwrap()
            .stake;
        assert!(
            bond_after < prover_stake,
            "an invalid proof costs the prover bond"
        );
    }

    #[test]
    fn relayer_intent_expiry_refunds_owner_and_slashes_unhonoured_bid() {
        let owner = Address::from([0x41; 32]);
        let relayer = Address::from([0x42; 32]);
        let mut state = AccountState::new();
        state.current_block_height = 10;
        state.add_balance(&owner, 50 + FEE);
        let relayer_stake = state.registry.params().min_stake;
        state
            .registry
            .register(
                relayer,
                crate::registry::role::roles::RELAYER,
                relayer_stake,
                0,
            )
            .unwrap();
        let policy = crate::relayer::PolicyEnvelope {
            owner,
            session_key: None,
            spending_cap: 50,
            allowed_domains: vec![1, 2],
            requires_multisig: false,
            requires_hsm: false,
            expires_at_block: 100,
        };
        let intent = crate::relayer::UserIntent::new(
            owner,
            2,
            1,
            // An externally anchored action: only that kind has a settlement
            // verifier, so only a bid on it can be honoured - and therefore
            // only a bid on it can be punished for not being honoured.
            crate::relayer::RelayerActionKind::ExternalTransaction {
                chain: crate::core::transaction::ExternalChain::Ethereum,
                target_address: "0x00000000000000000000000000000000000000B2".into(),
                payload_hash: [0x51; 32],
            },
            50,
            20,
            1,
            policy.policy_hash(),
            // The emitter the owner expects on the target chain. This test is
            // about the settlement door, not about the emitter rule, so it
            // names the address the later bid/settle steps use.
            relayer,
        );
        execute_settlement_tx(
            &mut state,
            &ctx(owner),
            &SettlementTx::RelayerIntent(Box::new(crate::relayer::RelayerIntentTx::Open {
                intent: Box::new(intent.clone()),
                policy: Box::new(policy),
            })),
        )
        .unwrap();
        execute_settlement_tx(
            &mut state,
            &ctx(relayer),
            &SettlementTx::RelayerIntent(Box::new(crate::relayer::RelayerIntentTx::Bid(Box::new(
                crate::relayer::SolverBid {
                    intent_id: intent.intent_id,
                    relayer,
                    quoted_fee: 40,
                    proof_commitment: [0x43; 32],
                    bond: 10,
                    // Still live at the deadline (20): the bidder promised
                    // this window and walked away from it.
                    expires_at_block: 21,
                },
            )))),
        )
        .unwrap();
        assert!(execute_settlement_tx(
            &mut state,
            &ctx(relayer),
            &SettlementTx::RelayerIntent(Box::new(crate::relayer::RelayerIntentTx::Award {
                intent_id: intent.intent_id,
                solver: relayer,
            }))
        )
        .is_err());
        execute_settlement_tx(
            &mut state,
            &ctx(owner),
            &SettlementTx::RelayerIntent(Box::new(crate::relayer::RelayerIntentTx::Award {
                intent_id: intent.intent_id,
                solver: relayer,
            })),
        )
        .unwrap();
        state.current_block_height = 20;

        // While the hub keeps `Settle` shut, or when no result could ever
        // match the intent, the solver had nothing it could deliver.
        let expire =
            SettlementTx::RelayerIntent(Box::new(crate::relayer::RelayerIntentTx::Expire {
                intent_id: intent.intent_id,
            }));
        let mut halted = state.clone();
        crate::settlement::finality_gate::halt_sentry_circuit(&mut halted, 1);
        let mut mismatched = state.clone();
        let named = &mut mismatched.settlement.relayer_policy.intents;
        named.get_mut(&intent.intent_id).unwrap().target_domain = 2;
        for mut blameless in [halted, mismatched] {
            execute_settlement_tx(&mut blameless, &ctx(relayer), &expire).unwrap();
            assert_eq!(blameless.get_balance(&owner), 50 + FEE);
            let role = crate::registry::role::roles::RELAYER;
            let left = blameless.registry.get(&relayer, role).unwrap().stake;
            assert_eq!(
                left, relayer_stake,
                "a job nobody could settle costs no bond"
            );
        }

        execute_settlement_tx(
            &mut state,
            &ctx(relayer),
            &SettlementTx::RelayerIntent(Box::new(crate::relayer::RelayerIntentTx::Expire {
                intent_id: intent.intent_id,
            })),
        )
        .unwrap();

        assert_eq!(state.get_balance(&owner), 50 + FEE);
        assert!(
            state
                .registry
                .get(&relayer, crate::registry::role::roles::RELAYER)
                .unwrap()
                .stake
                < relayer_stake,
            "the unhonoured bid costs RELAYER bond at the liveness rate"
        );
        assert!(matches!(
            state
                .settlement
                .relayer_policy
                .settlements
                .get(&intent.intent_id)
                .unwrap()
                .status,
            crate::relayer::IntentSettlementStatus::Expired
        ));
    }

    /// An earlier liveness fault does not release a bidder from a *different*
    /// accepted job: a liveness slash keeps the role Active, so expiry charges
    /// the unhonoured award again while still refunding the owner's escrow.
    /// The distinct `SlashedUnbonding` case below checks the `AlreadySlashed`
    /// refusal and verifies that its refund succeeds without a second charge.
    #[test]
    fn relayer_intent_expiry_refunds_owner_and_charges_a_second_liveness_fault() {
        let owner = Address::from([0x61; 32]);
        let relayer = Address::from([0x62; 32]);
        let mut state = AccountState::new();
        state.current_block_height = 10;
        state.add_balance(&owner, 50 + FEE);
        let relayer_stake = state.registry.params().min_stake;
        state
            .registry
            .register(
                relayer,
                crate::registry::role::roles::RELAYER,
                relayer_stake,
                0,
            )
            .unwrap();
        let policy = crate::relayer::PolicyEnvelope {
            owner,
            session_key: None,
            spending_cap: 50,
            allowed_domains: vec![1, 2],
            requires_multisig: false,
            requires_hsm: false,
            expires_at_block: 100,
        };
        let intent = crate::relayer::UserIntent::new(
            owner,
            2,
            1,
            crate::relayer::RelayerActionKind::ExternalTransaction {
                chain: crate::core::transaction::ExternalChain::Ethereum,
                target_address: "0x00000000000000000000000000000000000000B2".into(),
                payload_hash: [0x51; 32],
            },
            50,
            20,
            1,
            policy.policy_hash(),
            relayer,
        );
        execute_settlement_tx(
            &mut state,
            &ctx(owner),
            &SettlementTx::RelayerIntent(Box::new(crate::relayer::RelayerIntentTx::Open {
                intent: Box::new(intent.clone()),
                policy: Box::new(policy),
            })),
        )
        .unwrap();
        execute_settlement_tx(
            &mut state,
            &ctx(relayer),
            &SettlementTx::RelayerIntent(Box::new(crate::relayer::RelayerIntentTx::Bid(Box::new(
                crate::relayer::SolverBid {
                    intent_id: intent.intent_id,
                    relayer,
                    quoted_fee: 40,
                    proof_commitment: [0x43; 32],
                    bond: 10,
                    expires_at_block: 21,
                },
            )))),
        )
        .unwrap();
        execute_settlement_tx(
            &mut state,
            &ctx(owner),
            &SettlementTx::RelayerIntent(Box::new(crate::relayer::RelayerIntentTx::Award {
                intent_id: intent.intent_id,
                solver: relayer,
            })),
        )
        .unwrap();

        // The bidder paid for a previous liveness fault elsewhere. Its role
        // remains Active, so this separate unhonoured award remains slashable.
        let half = state.registry.params().liveness_slash_ratio_fixed / 2;
        state
            .registry
            .slash_role_only(
                relayer,
                crate::registry::role::roles::RELAYER,
                crate::registry::permissionless::SlashingCondition::LivenessFault,
                half,
            )
            .unwrap();
        let registration = state
            .registry
            .get(&relayer, crate::registry::role::roles::RELAYER)
            .unwrap()
            .clone();
        assert!(
            registration.is_slashable(),
            "the fixture needs a slashable bidder"
        );
        let stake_after_first_slash = registration.stake;

        state.current_block_height = 20;
        execute_settlement_tx(
            &mut state,
            &ctx(relayer),
            &SettlementTx::RelayerIntent(Box::new(crate::relayer::RelayerIntentTx::Expire {
                intent_id: intent.intent_id,
            })),
        )
        .expect("an already slashed bidder must not freeze the owner's escrow");

        assert_eq!(
            state.get_balance(&owner),
            50 + FEE,
            "the owner is made whole"
        );
        let stake_after_expiry = state
            .registry
            .get(&relayer, crate::registry::role::roles::RELAYER)
            .unwrap()
            .stake;
        assert!(
            stake_after_expiry < stake_after_first_slash,
            "the unhonoured award is a separate liveness fault"
        );
        assert_eq!(
            stake_after_first_slash - stake_after_expiry,
            crate::core::chain_config::slash_penalty(
                stake_after_first_slash,
                state.registry.params().liveness_slash_ratio_fixed,
            ),
            "charge only the configured liveness penalty for this job"
        );
        assert!(!state
            .settlement
            .relayer_policy
            .intents
            .contains_key(&intent.intent_id));
        assert!(matches!(
            state
                .settlement
                .relayer_policy
                .settlements
                .get(&intent.intent_id)
                .unwrap()
                .status,
            crate::relayer::IntentSettlementStatus::Expired
        ));
    }

    #[test]
    fn relayer_intent_expiry_refunds_owner_when_awarded_bidder_is_slashed_unbonding() {
        let owner = Address::from([0x61; 32]);
        let relayer = Address::from([0x62; 32]);
        let role = crate::registry::role::roles::RELAYER;
        let mut state = AccountState::new();
        state.current_block_height = 10;
        state.add_balance(&owner, 50 + FEE);
        let initial_stake = state.registry.params().min_stake;
        state
            .registry
            .register(relayer, role, initial_stake, 0)
            .unwrap();
        let policy = crate::relayer::PolicyEnvelope {
            owner,
            session_key: None,
            spending_cap: 50,
            allowed_domains: vec![1, 2],
            requires_multisig: false,
            requires_hsm: false,
            expires_at_block: 100,
        };
        let intent = crate::relayer::UserIntent::new(
            owner,
            2,
            1,
            crate::relayer::RelayerActionKind::ExternalTransaction {
                chain: crate::core::transaction::ExternalChain::Ethereum,
                target_address: "0x0000000000000000000000000000000000000062".into(),
                payload_hash: [0x61; 32],
            },
            50,
            20,
            1,
            policy.policy_hash(),
            relayer,
        );
        execute_settlement_tx(
            &mut state,
            &ctx(owner),
            &SettlementTx::RelayerIntent(Box::new(crate::relayer::RelayerIntentTx::Open {
                intent: Box::new(intent.clone()),
                policy: Box::new(policy),
            })),
        )
        .unwrap();
        execute_settlement_tx(
            &mut state,
            &ctx(relayer),
            &SettlementTx::RelayerIntent(Box::new(crate::relayer::RelayerIntentTx::Bid(Box::new(
                crate::relayer::SolverBid {
                    intent_id: intent.intent_id,
                    relayer,
                    quoted_fee: 40,
                    proof_commitment: [0x63; 32],
                    bond: 10,
                    expires_at_block: 21,
                },
            )))),
        )
        .unwrap();
        execute_settlement_tx(
            &mut state,
            &ctx(owner),
            &SettlementTx::RelayerIntent(Box::new(crate::relayer::RelayerIntentTx::Award {
                intent_id: intent.intent_id,
                solver: relayer,
            })),
        )
        .unwrap();

        state
            .registry
            .slash_role_only(
                relayer,
                role,
                crate::registry::permissionless::SlashingCondition::DoubleSign,
                crate::core::chain_config::FIXED_POINT_SCALE / 2,
            )
            .unwrap();
        state
            .registry
            .begin_unbonding(relayer, role, state.epoch_index)
            .unwrap();
        let slashed_stake = state.registry.get(&relayer, role).unwrap().stake;
        assert!(slashed_stake > 0 && slashed_stake < initial_stake);
        assert!(matches!(
            state.registry.get(&relayer, role).unwrap().status,
            crate::registry::permissionless::MemberStatus::SlashedUnbonding { .. }
        ));

        state.current_block_height = 20;
        execute_settlement_tx(
            &mut state,
            &ctx(owner),
            &SettlementTx::RelayerIntent(Box::new(crate::relayer::RelayerIntentTx::Expire {
                intent_id: intent.intent_id,
            })),
        )
        .expect("an already-slashed bidder must not block the owner's refund");

        assert_eq!(state.get_balance(&owner), 50 + FEE);
        assert_eq!(
            state.registry.get(&relayer, role).unwrap().stake,
            slashed_stake
        );
        assert!(matches!(
            state
                .settlement
                .relayer_policy
                .settlements
                .get(&intent.intent_id)
                .unwrap()
                .status,
            crate::relayer::IntentSettlementStatus::Expired
        ));
    }

    #[test]
    fn relayer_intent_expiry_drops_a_bid_that_lapsed_before_the_deadline() {
        // The sibling of the slash rule: a bid is a promise for its own
        // window. A solver whose bid expires before the intent's deadline
        // never promised the block the deadline is tested at, so the expiry
        // drops it from the auction instead of taking its bond. The bid must
        // still be *accepted* when it is submitted - refusing it at the door
        // would make a long-deadline intent unservable whenever the deadline
        // outlives the bid lifetime a solver is willing to sign.
        let owner = Address::from([0x51; 32]);
        let relayer = Address::from([0x52; 32]);
        let mut state = AccountState::new();
        state.current_block_height = 10;
        state.add_balance(&owner, 50 + FEE);
        let relayer_stake = state.registry.params().min_stake;
        state
            .registry
            .register(
                relayer,
                crate::registry::role::roles::RELAYER,
                relayer_stake,
                0,
            )
            .unwrap();
        let policy = crate::relayer::PolicyEnvelope {
            owner,
            session_key: None,
            spending_cap: 50,
            allowed_domains: vec![1, 2],
            requires_multisig: false,
            requires_hsm: false,
            expires_at_block: 100,
        };
        let intent = crate::relayer::UserIntent::new(
            owner,
            2,
            1,
            crate::relayer::RelayerActionKind::ExternalTransaction {
                chain: crate::core::transaction::ExternalChain::Ethereum,
                target_address: "0x00000000000000000000000000000000000000C3".into(),
                payload_hash: [0x52; 32],
            },
            50,
            20,
            1,
            policy.policy_hash(),
            relayer,
        );
        execute_settlement_tx(
            &mut state,
            &ctx(owner),
            &SettlementTx::RelayerIntent(Box::new(crate::relayer::RelayerIntentTx::Open {
                intent: Box::new(intent.clone()),
                policy: Box::new(policy),
            })),
        )
        .unwrap();
        execute_settlement_tx(
            &mut state,
            &ctx(relayer),
            &SettlementTx::RelayerIntent(Box::new(crate::relayer::RelayerIntentTx::Bid(Box::new(
                crate::relayer::SolverBid {
                    intent_id: intent.intent_id,
                    relayer,
                    quoted_fee: 40,
                    proof_commitment: [0x53; 32],
                    bond: 10,
                    // Lapses one block before the intent's deadline.
                    expires_at_block: 19,
                },
            )))),
        )
        .expect("a bid that lapses before the deadline is still an auction bid");
        execute_settlement_tx(
            &mut state,
            &ctx(owner),
            &SettlementTx::RelayerIntent(Box::new(crate::relayer::RelayerIntentTx::Award {
                intent_id: intent.intent_id,
                solver: relayer,
            })),
        )
        .unwrap();
        state.current_block_height = 20;
        execute_settlement_tx(
            &mut state,
            &ctx(owner),
            &SettlementTx::RelayerIntent(Box::new(crate::relayer::RelayerIntentTx::Expire {
                intent_id: intent.intent_id,
            })),
        )
        .unwrap();

        assert_eq!(
            state.get_balance(&owner),
            50 + FEE,
            "the escrow is refunded"
        );
        assert_eq!(
            state
                .registry
                .get(&relayer, crate::registry::role::roles::RELAYER)
                .unwrap()
                .stake,
            relayer_stake,
            "a bid that lapsed before the deadline was never a live commitment"
        );
    }

    #[test]
    fn proof_market_funding_refuses_without_fee_and_escrow_value() {
        let creator = Address::from([0x33; 32]);
        let mut state = AccountState::new();
        state.add_balance(&creator, 5_000 + FEE - 1);
        let root_before = state.proof_market.root();
        let fund = SettlementTx::ProofMarket(Box::new(ProofMarketTx::FundEscrow { amount: 5_000 }));

        let err = execute_settlement_tx(&mut state, &ctx(creator), &fund).unwrap_err();
        assert!(matches!(err, SettlementTxError::BondUnfunded { .. }));
        assert_eq!(state.get_balance(&creator), 5_000 + FEE - 1);
        assert_eq!(state.proof_market.root(), root_before);
    }

    #[test]
    fn a_registration_cannot_claim_committed_history() {
        let mut domain = pow(101);
        domain.last_committed_height = 5;
        let op = operator(&domain);
        let mut state = AccountState::new();
        state.add_balance(&op, MIN_DOMAIN_OPERATOR_BOND + FEE);
        let err = execute_settlement_tx(
            &mut state,
            &ctx(op),
            &SettlementTx::RegisterDomain(Box::new(domain)),
        )
        .unwrap_err();
        assert!(matches!(err, SettlementTxError::Refused(_)));
        assert!(state.settlement.domains.get(1).is_none());
        assert_eq!(state.get_balance(&op), MIN_DOMAIN_OPERATOR_BOND + FEE);
    }

    #[test]
    fn a_commitment_carrier_needs_no_bond_and_the_proof_still_decides() {
        let mut state = AccountState::new();
        let domain = pow(1);
        register_domain(&mut state, domain.clone()).unwrap();
        let carrier = Address::from([0xCA; 32]);
        state.add_balance(&carrier, 1_000_000);
        let genesis = "00".repeat(32);
        let payload = VerifiedDomainCommitment {
            commitment: commitment(&domain, &block(1, &genesis, 1), 1),
            proof: FinalityProof::PoWHeaderChain { headers: vec![] },
        };
        let err = execute_settlement_tx(
            &mut state,
            &ctx(carrier),
            &SettlementTx::SubmitCommitment(Box::new(payload)),
        )
        .unwrap_err();
        // No bond is asked for: the empty header chain is what refuses it.
        assert!(matches!(err, SettlementTxError::Refused(_)), "{err:?}");
        assert_eq!(
            state
                .settlement
                .domains
                .get(1)
                .unwrap()
                .last_committed_height,
            0
        );
    }

    #[test]
    fn only_the_operator_changes_the_zk_allowlist() {
        let mut state = AccountState::new();
        let domain = default_domain(3, ConsensusKind::Zk, 45262, "zk-proof-verification", 1);
        let op = operator(&domain);
        register_domain(&mut state, domain).unwrap();
        let program = [0x42; 32];

        let stranger = Address::from([0xEE; 32]);
        let allow = SettlementTx::SetZkProgram {
            domain_id: 3,
            program,
            allow: true,
        };
        assert_eq!(
            execute_settlement_tx(&mut state, &ctx(stranger), &allow).unwrap_err(),
            SettlementTxError::NotTheOperator(3)
        );
        assert!(state
            .settlement
            .domains
            .get(3)
            .unwrap()
            .zk_program_allowlist
            .is_empty());

        execute_settlement_tx(&mut state, &ctx(op), &allow).unwrap();
        assert!(state
            .settlement
            .domains
            .get(3)
            .unwrap()
            .zk_program_allowlist
            .contains(&program));

        let revoke = SettlementTx::SetZkProgram {
            domain_id: 3,
            program,
            allow: false,
        };
        execute_settlement_tx(&mut state, &ctx(op), &revoke).unwrap();
        assert!(!state
            .settlement
            .domains
            .get(3)
            .unwrap()
            .zk_program_allowlist
            .contains(&program));
    }

    #[test]
    fn an_equivocation_freezes_the_domain_and_governance_unfreezes_it() {
        let mut state = AccountState::new();
        let domain = pow(1);
        register_domain(&mut state, domain.clone()).unwrap();
        let genesis = "00".repeat(32);
        // A pending copy of the same block with another sequence is a replay,
        // not evidence of two finalized block hashes.
        let future = commitment(&domain, &block(3, &genesis, 3), 3);
        assert_eq!(
            accept_commitment(&mut state, future.clone()).unwrap(),
            CommitmentOutcome::Stored
        );
        let mut copied = future;
        copied.sequence += 1;
        assert_eq!(
            accept_commitment(&mut state, copied).unwrap(),
            CommitmentOutcome::Idempotent
        );
        assert_eq!(
            state.settlement.domains.get(1).unwrap().status,
            DomainStatus::Active
        );
        let first = commitment(&domain, &block(1, &genesis, 1), 1);
        let rival = commitment(&domain, &block(1, &genesis, 2), 2);
        assert_eq!(
            accept_commitment(&mut state, first).unwrap(),
            CommitmentOutcome::Advanced
        );
        assert!(matches!(
            accept_commitment(&mut state, rival).unwrap(),
            CommitmentOutcome::Frozen(_)
        ));
        assert_eq!(
            state.settlement.domains.get(1).unwrap().status,
            DomainStatus::Frozen
        );

        // A vote that saw another validator set unfreezes nothing.
        let stale = crate::core::account::PendingDomainUnfreeze {
            domain_id: 1,
            expected_validator_set_hash: [9u8; 32],
            justification_hash: [1u8; 32],
        };
        assert!(apply_domain_unfreezes(&mut state, &[stale]).is_empty());
        assert_eq!(
            state.settlement.domains.get(1).unwrap().status,
            DomainStatus::Frozen
        );

        let matching = crate::core::account::PendingDomainUnfreeze {
            domain_id: 1,
            expected_validator_set_hash: [0u8; 32],
            justification_hash: [1u8; 32],
        };
        assert_eq!(apply_domain_unfreezes(&mut state, &[matching]), vec![1]);
        assert_eq!(
            state.settlement.domains.get(1).unwrap().status,
            DomainStatus::Active
        );
    }

    /// The testnet work domain echoes and carries no value, and its difficulty
    /// floor is one anybody meets in seconds. A rival at a committed height, a
    /// block on another branch and a stored one that the tip then passes by
    /// are refused or dropped; none of them takes the domain down. The same
    /// rivals freeze a work domain whose bridge carries value.
    #[test]
    fn a_rival_block_does_not_freeze_a_work_domain_that_carries_no_value() {
        for carries_value in [false, true] {
            let genesis = "00".repeat(32);
            let mut domain = pow(1);
            domain.bridge_enabled = carries_value;
            let one = block(1, &genesis, 1);
            let two = block(2, &one.hash, 2);
            let rivals = [
                (
                    "a committed height",
                    commitment(&domain, &block(1, &genesis, 9), 1),
                ),
                (
                    "the tip's height",
                    commitment(&domain, &block(2, &one.hash, 9), 1),
                ),
                (
                    "another branch",
                    commitment(&domain, &block(3, &genesis, 9), 0),
                ),
            ];
            for (what, rival) in rivals {
                let mut state = AccountState::new();
                register_domain(&mut state, domain.clone()).unwrap();
                for blk in [&one, &two] {
                    assert_eq!(
                        accept_commitment(&mut state, commitment(&domain, blk, 0)).unwrap(),
                        CommitmentOutcome::Advanced
                    );
                }
                let answer = accept_commitment(&mut state, rival);
                let stored = state.settlement.domains.get(1).unwrap();
                assert_eq!(stored.last_committed_height, 2, "{what}");
                if carries_value {
                    assert!(matches!(answer, Ok(CommitmentOutcome::Frozen(_))), "{what}");
                    assert_eq!(stored.status, DomainStatus::Frozen, "{what}");
                    continue;
                }
                assert!(answer.is_err(), "{what}: {answer:?}");
                assert_eq!(stored.status, DomainStatus::Active, "{what}");
                // The domain's own next block still lands.
                let three = block(3, &two.hash, 3);
                assert_eq!(
                    accept_commitment(&mut state, commitment(&domain, &three, 0)).unwrap(),
                    CommitmentOutcome::Advanced,
                    "{what}"
                );
            }

            // Stored ahead of its parent, and the honest parent is another
            // block than the one it names.
            let mut state = AccountState::new();
            register_domain(&mut state, domain.clone()).unwrap();
            let ahead = commitment(&domain, &block(2, &"ab".repeat(32), 9), 0);
            assert_eq!(
                accept_commitment(&mut state, ahead).unwrap(),
                CommitmentOutcome::Stored
            );
            let answer = accept_commitment(&mut state, commitment(&domain, &one, 0)).unwrap();
            let status = state.settlement.domains.get(1).unwrap().status;
            if carries_value {
                assert!(matches!(answer, CommitmentOutcome::Frozen(_)));
                assert_eq!(status, DomainStatus::Frozen);
                continue;
            }
            assert_eq!(answer, CommitmentOutcome::Advanced);
            assert_eq!(status, DomainStatus::Active);
            assert_eq!(
                accept_commitment(&mut state, commitment(&domain, &two, 0)).unwrap(),
                CommitmentOutcome::Advanced,
                "the stored rival left the store with its broken parent"
            );
        }
    }

    #[test]
    fn a_broken_parent_link_freezes_the_domain() {
        let mut state = AccountState::new();
        let domain = pow(1);
        register_domain(&mut state, domain.clone()).unwrap();
        let first = block(1, &"00".repeat(32), 1);
        let orphan = block(2, &"77".repeat(32), 2);
        accept_commitment(&mut state, commitment(&domain, &first, 1)).unwrap();
        assert!(matches!(
            accept_commitment(&mut state, commitment(&domain, &orphan, 2)).unwrap(),
            CommitmentOutcome::Frozen(_)
        ));
        let stored = state.settlement.domains.get(1).unwrap();
        assert_eq!(stored.status, DomainStatus::Frozen);
        assert_eq!(stored.last_committed_height, 1);
    }

    /// Two nodes that apply the same settlement writes reach the same
    /// settlement root; a node that applied a different commitment does not.
    /// The root is what a fork comparison reads.
    #[test]
    fn the_same_writes_reach_the_same_settlement_root() {
        let domain = pow(1);
        let genesis = "00".repeat(32);
        let first = block(1, &genesis, 1);
        let second = block(2, &first.hash, 2);
        let other = block(2, &first.hash, 3);

        let run = |tip: &Block| {
            let mut state = AccountState::new();
            register_domain(&mut state, domain.clone()).unwrap();
            accept_commitment(&mut state, commitment(&domain, &first, 1)).unwrap();
            assert_eq!(
                accept_commitment(&mut state, commitment(&domain, tip, 2)).unwrap(),
                CommitmentOutcome::Advanced
            );
            state.settlement.root()
        };
        assert_eq!(run(&second), run(&second));
        assert_ne!(run(&second), run(&other));
    }

    #[test]
    fn poa_authorities_require_account_owner_authorization() {
        let mut state = AccountState::new();
        let authority_kp = crate::crypto::primitives::KeyPair::generate().expect("authority key");
        let authority = Address::from(authority_kp.public_key_bytes());
        let victim = Address::from([0xCC; 32]);

        let mut domain = default_domain(99, ConsensusKind::PoA, 99_001, "poa-authority-quorum", 1);
        domain.validator_set_hash = [0u8; 32];
        register_domain(&mut state, domain.clone()).unwrap();

        let blk = block(1, &"00".repeat(32), 1);
        let mut com = commitment(&domain, &blk, 1);
        com.state_updates.insert(victim, 42);
        let signing_msg = crate::domain::finality_adapter::poa_commit_signing_message(
            domain.domain_chain_id,
            com.domain_id,
            &com,
        );
        let sig = authority_kp.sign(&signing_msg).to_vec();
        let proof = FinalityProof::PoA {
            authorities: vec![authority],
            signatures: vec![crate::domain::finality_adapter::PoAAuthoritySignature {
                authority,
                signature: sig,
            }],
        };
        com.finality_proof_hash = crate::domain::hash_finality_proof(&proof).unwrap();

        let err = verify_commitment_finality(
            &state,
            &com,
            &proof,
            crate::cross_domain::external::IntakeState::production_bls,
        )
        .expect_err("self-declared PoA authority set must not license nonce writes");
        assert!(err.contains("account-owner authorization"), "got: {err}");

        state.poa_onboarding.add_admin(domain.id, authority);
        assert!(state.poa_is_permissioned(domain.id));
        let err = verify_commitment_finality(
            &state,
            &com,
            &proof,
            crate::cross_domain::external::IntakeState::production_bls,
        )
        .expect_err("governance admission cannot authorize a native account's nonce");
        assert!(err.contains("account-owner authorization"), "got: {err}");
    }

    #[test]
    fn attestation_finality_rejects_pos_bft_and_zero_stake_unregistered_poa() {
        let state = AccountState::new();
        assert_eq!(
            state
                .registry
                .total_stake(crate::registry::role::roles::ATTESTER),
            0
        );
        let kp = crate::crypto::primitives::KeyPair::generate().unwrap();
        let unregistered = Address::from(kp.public_key_bytes());
        let poa_proof = FinalityProof::PoA {
            authorities: vec![unregistered],
            signatures: Vec::new(),
        };
        let err = require_active_attester_authorities(&state, &poa_proof, "Storage attestation")
            .expect_err("zero total ATTESTER stake must not bypass active-attester check");
        assert!(err.contains("not an active attester"), "got: {err}");

        let empty_poa = FinalityProof::PoA {
            authorities: Vec::new(),
            signatures: Vec::new(),
        };
        let err_empty =
            require_active_attester_authorities(&state, &empty_poa, "Storage attestation")
                .expect_err("empty authority list must be refused");
        assert!(err_empty.contains("no authorities"), "got: {err_empty}");

        let raw_proof = FinalityProof::Raw(vec![1, 2, 3]);
        let err_non_poa =
            require_active_attester_authorities(&state, &raw_proof, "Execution attestation")
                .expect_err("non-PoA/PoAPq proof must be refused for attestation finality");
        assert!(
            err_non_poa.contains("requires PoA or PoAPq"),
            "got: {err_non_poa}"
        );
    }

    #[test]
    fn external_commitment_requires_decided_quorum_attestation_when_quorum_policy_configured() {
        struct AcceptTestBls;
        impl crate::cross_domain::external::BlsVerifier for AcceptTestBls {
            fn verify_aggregate(
                &self,
                _signing_root: &[u8; 32],
                aggregate_pubkey: &[u8],
                signature: &[u8],
                participants: u64,
            ) -> Result<(), String> {
                if participants == 0
                    || signature.iter().all(|b| *b == 0)
                    || aggregate_pubkey.iter().all(|b| *b == 0)
                {
                    return Err("invalid aggregate signature".to_string());
                }
                Ok(())
            }

            fn sync_committee_closed(&self) -> bool {
                false
            }
        }
        fn test_bls() -> Box<dyn crate::cross_domain::external::BlsVerifier> {
            Box::new(AcceptTestBls)
        }

        let mut state = AccountState::new();
        let committee = crate::cross_domain::external::ethereum::PinnedCommittee {
            period: 0,
            aggregate_pubkey: vec![0x11; 96],
            next_committee_root: [0xbb; 32],
        };
        state
            .settlement
            .external_intake
            .pin_ethereum_committee("testnet", committee.clone());
        let spec = crate::cross_domain::external::AdapterSpec::EthereumSync {
            network: "testnet".to_string(),
            committee: Some(committee.clone()),
        };
        let adapter = spec.build(Some(test_bls()), None);
        let adapter_id = adapter.descriptor().id;

        let build_eth_evidence = |height: u64, root: [u8; 32]| {
            let payload = crate::cross_domain::external::ethereum::build_deneb_update_payload(
                height,
                height + 64,
                0,
                &committee,
                &[0x22; 96],
                &[0xff; 64],
                root,
            );
            crate::cross_domain::external::RawConsensusEvidence {
                adapter: adapter_id,
                evidence_version: 2,
                network: "testnet".to_string(),
                payload,
                declared_height: height,
                declared_root: root,
                submitter: Address::from([0x31; 32]),
            }
        };

        let golden = build_eth_evidence(64, [0xcc; 32]);
        let economics =
            crate::cross_domain::external::IntakeState::conservative_economics(1_000_000);
        let bond_atoms = economics.required_bond_atoms();
        let key = state
            .settlement
            .external_intake
            .register_domain(
                crate::cross_domain::external::RegistrationRequest {
                    spec,
                    policy: crate::cross_domain::external::VerificationPolicy::strict(1_000),
                    economics,
                    versions: crate::cross_domain::external::VersionPolicy::single(
                        adapter_id, 2, 0,
                    ),
                    bond_atoms,
                    poster: Address::from([0x39; 32]),
                    golden,
                },
                Some(test_bls()),
            )
            .unwrap();

        let prover = Address::from([0x31; 32]);
        state
            .settlement
            .external_intake
            .bond_prover(&key, prover, bond_atoms)
            .unwrap();
        state
            .settlement
            .external_intake
            .set_quorum_policy(
                &key,
                crate::cross_domain::external::QuorumPolicy::strict(2, 3),
            )
            .unwrap();

        let mut domain = default_domain(
            77,
            ConsensusKind::Custom("external".to_string()),
            45262,
            crate::cross_domain::external::EXTERNAL_DOMAIN_FINALITY_ADAPTER,
            1,
        );
        domain.config_hash = *key.as_bytes();
        domain.last_committed_height = 64;
        domain.last_committed_hash = [0xcc; 32];
        domain.status = DomainStatus::Active;
        state.settlement.domains.register(domain.clone()).unwrap();

        let next_evidence = build_eth_evidence(65, [0xdd; 32]);
        let proof =
            crate::cross_domain::external::encode_external_evidence(&next_evidence).unwrap();
        let mut blk = block(65, &hex::encode([0xcc; 32]), 0xdd);
        blk.state_root = hex::encode([0xdd; 32]);
        blk.hash = blk.calculate_hash();
        let mut com = commitment(&domain, &blk, 0);
        com.finality_proof_hash = hash_finality_proof(&proof).unwrap();

        let err = verify_commitment_finality(&state, &com, &proof, test_bls)
            .expect_err("unattested external height must be refused when quorum policy exists");
        assert!(
            err.contains("requires a decided external quorum attestation"),
            "got: {err}"
        );
    }

    /// Two consensus domains cannot stand on one external chain: a value
    /// ceiling per domain would count the same backing twice.
    #[test]
    fn one_consensus_domain_claims_an_external_key() {
        let mut state = AccountState::new();
        let claim = |id: u32, key: [u8; 32]| {
            let mut domain = default_domain(
                id,
                ConsensusKind::Custom("external".to_string()),
                45262,
                crate::cross_domain::external::EXTERNAL_DOMAIN_FINALITY_ADAPTER,
                1,
            );
            domain.config_hash = key;
            domain.plugin_code_hash = Some([9; 32]);
            domain
        };
        let unbound = register_domain(&mut state, claim(77, [0; 32]))
            .expect_err("a domain that names no external chain");
        assert!(unbound.contains("must bind"), "{unbound}");
        register_domain(&mut state, claim(77, [0x5e; 32])).expect("the first claim stands");
        let second = register_domain(&mut state, claim(78, [0x5e; 32]))
            .expect_err("the chain is another domain's");
        assert!(second.contains("already claimed"), "{second}");
        register_domain(&mut state, claim(78, [0x5f; 32])).expect("another chain is free");
    }

    #[test]
    fn quorum_less_external_domain_not_frozen_by_prefilled_attestation_slot() {
        struct AcceptTestBls;
        impl crate::cross_domain::external::BlsVerifier for AcceptTestBls {
            fn verify_aggregate(
                &self,
                _signing_root: &[u8; 32],
                aggregate_pubkey: &[u8],
                signature: &[u8],
                participants: u64,
            ) -> Result<(), String> {
                if participants == 0
                    || signature.iter().all(|b| *b == 0)
                    || aggregate_pubkey.iter().all(|b| *b == 0)
                {
                    return Err("invalid aggregate signature".to_string());
                }
                Ok(())
            }

            fn sync_committee_closed(&self) -> bool {
                false
            }
        }
        fn test_bls() -> Box<dyn crate::cross_domain::external::BlsVerifier> {
            Box::new(AcceptTestBls)
        }

        let mut state = AccountState::new();
        let committee = crate::cross_domain::external::ethereum::PinnedCommittee {
            period: 0,
            aggregate_pubkey: vec![0x11; 96],
            next_committee_root: [0xbb; 32],
        };
        state
            .settlement
            .external_intake
            .pin_ethereum_committee("testnet", committee.clone());
        let spec = crate::cross_domain::external::AdapterSpec::EthereumSync {
            network: "testnet".to_string(),
            committee: Some(committee.clone()),
        };
        let adapter = spec.build(Some(test_bls()), None);
        let adapter_id = adapter.descriptor().id;
        let prover = Address::from([0x41; 32]);
        let build_eth_evidence = |height: u64, root: [u8; 32]| {
            let payload = crate::cross_domain::external::ethereum::build_deneb_update_payload(
                height,
                height + 64,
                0,
                &committee,
                &[0x22; 96],
                &[0xff; 64],
                root,
            );
            crate::cross_domain::external::RawConsensusEvidence {
                adapter: adapter_id,
                evidence_version: 2,
                network: "testnet".to_string(),
                payload,
                declared_height: height,
                declared_root: root,
                submitter: prover,
            }
        };

        let golden = build_eth_evidence(64, [0xcc; 32]);
        let economics =
            crate::cross_domain::external::IntakeState::conservative_economics(1_000_000);
        let bond_atoms = economics.required_bond_atoms();
        let key = state
            .settlement
            .external_intake
            .register_domain(
                crate::cross_domain::external::RegistrationRequest {
                    spec,
                    policy: crate::cross_domain::external::VerificationPolicy::strict(1_000),
                    economics,
                    versions: crate::cross_domain::external::VersionPolicy::single(
                        adapter_id, 2, 0,
                    ),
                    bond_atoms,
                    poster: prover,
                    golden,
                },
                Some(test_bls()),
            )
            .unwrap();

        // A bonded prover fills height 65 in the intake book on a quorum-less domain.
        let next_evidence = build_eth_evidence(65, [0xdd; 32]);
        state
            .settlement
            .external_intake
            .submit_evidence(&next_evidence, Some(test_bls()))
            .unwrap();

        let mut domain = default_domain(
            78,
            ConsensusKind::Custom("external".to_string()),
            45262,
            crate::cross_domain::external::EXTERNAL_DOMAIN_FINALITY_ADAPTER,
            1,
        );
        domain.config_hash = *key.as_bytes();
        domain.last_committed_height = 64;
        domain.last_committed_hash = [0xcc; 32];
        domain.status = DomainStatus::Active;
        state.settlement.domains.register(domain.clone()).unwrap();

        let proof =
            crate::cross_domain::external::encode_external_evidence(&next_evidence).unwrap();
        let mut blk = block(65, &hex::encode([0xcc; 32]), 0xdd);
        blk.state_root = hex::encode([0xdd; 32]);
        blk.hash = blk.calculate_hash();
        let mut com = commitment(&domain, &blk, 0);
        // A live attestation must bind the commitment's block hash. Do not
        // make this a quorum test of an unauthenticated [0xaa; 32] hash.
        com.domain_block_hash =
            crate::cross_domain::external::ethereum::parse_update(&next_evidence.payload)
                .unwrap()
                .finalized_root;
        com.tx_root = [0u8; 32];
        com.event_root = [0u8; 32];
        com.validator_set_hash = [0u8; 32];
        com.timestamp_ms = 0;
        com.producer = None;
        com.state_updates.clear();
        com.finality_proof_hash = hash_finality_proof(&proof).unwrap();

        verify_commitment_finality(&state, &com, &proof, test_bls)
            .expect("quorum-less external domain commitment must not freeze on prefilled slot");
    }

    #[test]
    fn pre_policy_single_prover_attestation_is_withdrawn_when_quorum_policy_installed() {
        struct AcceptTestBls;
        impl crate::cross_domain::external::BlsVerifier for AcceptTestBls {
            fn verify_aggregate(
                &self,
                _signing_root: &[u8; 32],
                aggregate_pubkey: &[u8],
                signature: &[u8],
                participants: u64,
            ) -> Result<(), String> {
                if participants == 0
                    || signature.iter().all(|b| *b == 0)
                    || aggregate_pubkey.iter().all(|b| *b == 0)
                {
                    return Err("invalid aggregate signature".to_string());
                }
                Ok(())
            }

            fn sync_committee_closed(&self) -> bool {
                false
            }
        }
        fn test_bls() -> Box<dyn crate::cross_domain::external::BlsVerifier> {
            Box::new(AcceptTestBls)
        }

        let mut state = AccountState::new();
        let committee = crate::cross_domain::external::ethereum::PinnedCommittee {
            period: 0,
            aggregate_pubkey: vec![0x11; 96],
            next_committee_root: [0xbb; 32],
        };
        state
            .settlement
            .external_intake
            .pin_ethereum_committee("testnet", committee.clone());
        let spec = crate::cross_domain::external::AdapterSpec::EthereumSync {
            network: "testnet".to_string(),
            committee: Some(committee.clone()),
        };
        let adapter = spec.build(Some(test_bls()), None);
        let adapter_id = adapter.descriptor().id;
        let p1 = Address::from([0x51; 32]);
        let p2 = Address::from([0x52; 32]);
        let build_eth_evidence = |height: u64, root: [u8; 32], submitter: Address| {
            let payload = crate::cross_domain::external::ethereum::build_deneb_update_payload(
                height,
                height + 64,
                0,
                &committee,
                &[0x22; 96],
                &[0xff; 64],
                root,
            );
            crate::cross_domain::external::RawConsensusEvidence {
                adapter: adapter_id,
                evidence_version: 2,
                network: "testnet".to_string(),
                payload,
                declared_height: height,
                declared_root: root,
                submitter,
            }
        };

        let golden = build_eth_evidence(64, [0xcc; 32], p1);
        let economics =
            crate::cross_domain::external::IntakeState::conservative_economics(1_000_000);
        let bond_atoms = economics.required_bond_atoms();
        let key = state
            .settlement
            .external_intake
            .register_domain(
                crate::cross_domain::external::RegistrationRequest {
                    spec,
                    policy: crate::cross_domain::external::VerificationPolicy::strict(1_000),
                    economics,
                    versions: crate::cross_domain::external::VersionPolicy::single(
                        adapter_id, 2, 0,
                    ),
                    bond_atoms,
                    poster: p1,
                    golden,
                },
                Some(test_bls()),
            )
            .unwrap();
        state
            .settlement
            .external_intake
            .bond_prover(&key, p2, bond_atoms)
            .unwrap();

        // Single prover lands height 65 BEFORE quorum policy exists.
        let pre_ev = build_eth_evidence(65, [0xdd; 32], p1);
        state
            .settlement
            .external_intake
            .submit_evidence(&pre_ev, Some(test_bls()))
            .unwrap();

        // What one prover carried stays in the book, without a quorum's word.
        state
            .settlement
            .external_intake
            .set_quorum_policy(
                &key,
                crate::cross_domain::external::QuorumPolicy::strict(2, 3),
            )
            .unwrap();

        let mut domain = default_domain(
            79,
            ConsensusKind::Custom("external".to_string()),
            45262,
            crate::cross_domain::external::EXTERNAL_DOMAIN_FINALITY_ADAPTER,
            1,
        );
        domain.config_hash = *key.as_bytes();
        domain.last_committed_height = 64;
        domain.last_committed_hash = [0xcc; 32];
        domain.status = DomainStatus::Active;
        state.settlement.domains.register(domain.clone()).unwrap();

        let proof = crate::cross_domain::external::encode_external_evidence(&pre_ev).unwrap();
        let mut blk = block(65, &hex::encode([0xcc; 32]), 0xdd);
        blk.state_root = hex::encode([0xdd; 32]);
        blk.hash = blk.calculate_hash();
        let mut com = commitment(&domain, &blk, 0);
        // Keep the commitment's hash authenticated in both the pre-policy
        // rejection and the post-quorum acceptance; otherwise the test is
        // rejected by the block-hash binding before it tests quorum.
        com.domain_block_hash =
            crate::cross_domain::external::ethereum::parse_update(&pre_ev.payload)
                .unwrap()
                .finalized_root;
        com.tx_root = [0u8; 32];
        com.event_root = [0u8; 32];
        com.validator_set_hash = [0u8; 32];
        com.timestamp_ms = 0;
        com.producer = None;
        com.state_updates.clear();
        com.finality_proof_hash = hash_finality_proof(&proof).unwrap();

        let err = verify_commitment_finality(&state, &com, &proof, test_bls)
            .expect_err("pre-policy attestation must not satisfy quorum commitment gate");
        assert!(
            err.contains("requires a decided external quorum attestation"),
            "got: {err}"
        );

        // Honest quorum round can still open and decide height 65 cleanly.
        let r1 = state
            .settlement
            .external_intake
            .submit_evidence(&pre_ev, Some(test_bls()));
        assert!(matches!(
            r1,
            Err(crate::cross_domain::external::IntakeError::RoundPending)
        ));
        let p2_ev = build_eth_evidence(65, [0xdd; 32], p2);
        state
            .settlement
            .external_intake
            .submit_evidence(&p2_ev, Some(test_bls()))
            .expect("second bonded prover closes quorum round");
        verify_commitment_finality(&state, &com, &proof, test_bls)
            .expect("quorum-decided external height must verify");
    }

    #[test]
    fn classical_intake_gate_blocks_classical_messages_under_watch_and_restrict() {
        use crate::crypto::facts::QuantumClass;
        use crate::security::quantum_canary::{CanaryBook, CanaryClaim, CanaryId};

        let alarm_with = |ids: &[CanaryId]| {
            let mut book = CanaryBook::new();
            for id in ids {
                book.force_solved(
                    *id,
                    CanaryClaim {
                        commit_height: 1,
                        claimer: Address::from([1u8; 32]),
                        accepted_height: 2,
                    },
                );
            }
            book.alarm().clone()
        };

        let msg = crate::cross_domain::message::CrossDomainMessage {
            message_id: [0x11; 32],
            correlation_id: None,
            source_domain: 2,
            target_domain: 3,
            source_height: 10,
            event_index: 0,
            nonce: 1,
            sender: Address::from([0x22; 32]),
            recipient: Address::from([0x33; 32]),
            payload_hash: [0x44; 32],
            kind: crate::cross_domain::message::MessageKind::BridgeMint,
            expiry_height: 0,
            sender_public_key: Vec::new(),
            sender_signature: Vec::new(),
            source_quantum_class: Some(QuantumClass::Classical),
        };

        let clear = alarm_with(&[]);
        assert!(
            crate::core::account::enforce_classical_message_intake(&msg, &clear, None, 11).is_ok()
        );

        let watch = alarm_with(&[CanaryId::Ecc192]);
        let unanchored_err =
            crate::core::account::enforce_classical_message_intake(&msg, &watch, None, 10_000_000)
                .expect_err("Watch must refuse classical message whose commitment is not anchored");
        assert!(
            unanchored_err.contains("not anchored on Budlum"),
            "got: {unanchored_err}"
        );
        // Even if the sender sets `source_height = 0`, aging runs strictly from
        // the Budlum consensus anchor height (e.g. 5_000_000), never `source_height`.
        let mut stale_source = msg.clone();
        stale_source.source_height = 0;
        let watch_err = crate::core::account::enforce_classical_message_intake(
            &stale_source,
            &watch,
            Some(5_000_000),
            5_000_010,
        )
        .expect_err("Watch must hold classical message even when source_height is 0");
        assert!(
            watch_err.contains("held by the quantum alarm"),
            "got: {watch_err}"
        );
        let ready_height =
            5_000_000 + crate::security::alarm_effects::CLASSICAL_MESSAGE_WAIT_BLOCKS;
        assert!(crate::core::account::enforce_classical_message_intake(
            &stale_source,
            &watch,
            Some(5_000_000),
            ready_height,
        )
        .is_ok());

        let restrict = alarm_with(&[CanaryId::Ecc224]);
        let restrict_err = crate::core::account::enforce_classical_message_intake(
            &msg,
            &restrict,
            Some(1),
            10_000_000,
        )
        .expect_err("Restrict must refuse classical message");
        assert!(
            restrict_err.contains("stopped the intake"),
            "got: {restrict_err}"
        );
    }

    #[test]
    fn deliver_message_refuses_bridge_disabled_source_domain() {
        use crate::cross_domain::event_tree::DomainEventTree;
        use crate::cross_domain::message::{
            CrossDomainMessage, CrossDomainMessageParams, MessageKind,
        };
        use crate::cross_domain::{DomainEvent, DomainEventKind};
        use crate::domain::default_domain;
        use crate::domain::{ConsensusKind, DomainCommitment, POW_HEADER_CHAIN_ADAPTER};

        let mut state = AccountState::new();
        let operator = Address::from([0x31; 32]);
        let relayer = Address::from([0x32; 32]);
        let min_stake = state.registry.params().min_stake;
        state.add_balance(&relayer, min_stake.saturating_mul(2));
        state
            .bond_relayer(&relayer, min_stake)
            .expect("bond relayer");

        let mut d_disabled =
            default_domain(70, ConsensusKind::PoW, 7000, POW_HEADER_CHAIN_ADAPTER, 1);
        d_disabled.operator = Some(operator);
        d_disabled.bridge_enabled = false;
        d_disabled.last_committed_height = 1;
        state
            .settlement
            .domains
            .register(d_disabled)
            .expect("register disabled");

        let mut d_enabled =
            default_domain(71, ConsensusKind::PoW, 7001, POW_HEADER_CHAIN_ADAPTER, 1);
        d_enabled.operator = Some(operator);
        d_enabled.bridge_enabled = true;
        d_enabled.last_committed_height = 1;
        state
            .settlement
            .domains
            .register(d_enabled)
            .expect("register enabled");

        let make_delivery = |state: &mut AccountState, domain_id: u32, nonce: u64| {
            let msg = CrossDomainMessage::new(CrossDomainMessageParams {
                source_domain: domain_id,
                target_domain: 1,
                source_height: 1,
                event_index: 0,
                nonce,
                sender: relayer,
                recipient: operator,
                payload_hash: [nonce as u8; 32],
                kind: MessageKind::Custom(b"bridge-check".to_vec()),
                expiry_height: 100,
            })
            .with_source_quantum_class(Some(crate::crypto::facts::QuantumClass::Hash));
            let ev = DomainEvent {
                domain_id,
                domain_height: 1,
                event_index: 0,
                kind: DomainEventKind::Custom(b"dispatched".to_vec()),
                emitter: relayer,
                message: Some(msg),
                payload_hash: [0u8; 32],
            };
            let mut tree = DomainEventTree::new();
            tree.push(ev.clone());
            let proof = tree.proof(0).expect("merkle proof");
            let block_hash = [domain_id as u8; 32];
            let comm = DomainCommitment {
                domain_id,
                domain_height: 1,
                domain_block_hash: block_hash,
                parent_domain_block_hash: [0u8; 32],
                state_root: [0x11; 32],
                tx_root: [0u8; 32],
                event_root: tree.root(),
                validator_set_hash: [0u8; 32],
                consensus_kind: ConsensusKind::PoW,
                finality_proof_hash: [0x22; 32],
                timestamp_ms: 1_000,
                sequence: 0,
                producer: None,
                state_updates: std::collections::BTreeMap::new(),
                hub_echo: None,
                echo_opening: None,
                delivered: Vec::new(),
            };
            state
                .settlement
                .commitments
                .insert(comm)
                .expect("insert commitment");
            DeliverMessage {
                domain_id,
                domain_height: 1,
                sequence: 0,
                block_hash,
                event: ev,
                proof,
            }
        };

        let ctx = SettlementTxContext {
            sender: relayer,
            chain_id: 45261,
            fee: 0,
            bls: || Box::new(crate::cross_domain::external::ethereum::AcceptAllBls),
        };
        let disabled_delivery = make_delivery(&mut state, 70, 1);
        let err = deliver_message(&mut state, &ctx, &disabled_delivery)
            .expect_err("bridge_enabled: false domain must be refused");
        assert!(err.to_string().contains("not bridge-enabled"), "got: {err}");

        let enabled_delivery = make_delivery(&mut state, 71, 2);
        deliver_message(&mut state, &ctx, &enabled_delivery)
            .expect("bridge_enabled: true domain must succeed");
    }

    #[test]
    fn poa_finality_rejects_revoked_and_kyc_expired_authorities() {
        let mut state = AccountState::new();
        let admin = Address::from([0x11; 32]);
        let authority_kp = crate::crypto::primitives::KeyPair::generate().expect("authority key");
        let authority = Address::from(authority_kp.public_key_bytes());

        let mut domain = default_domain(98, ConsensusKind::PoA, 98_001, "poa-authority-quorum", 1);
        domain.validator_set_hash = [0u8; 32];
        register_domain(&mut state, domain.clone()).unwrap();

        let ob = &mut state.poa_onboarding;
        ob.add_admin(domain.id, admin);
        ob.submit_application(domain.id, authority, [0x44; 32], 1)
            .unwrap();
        ob.approve(domain.id, admin, authority, 1, 5).unwrap();
        state.current_block_height = 6;

        let blk = block(1, &"00".repeat(32), 1);
        let mut com = commitment(&domain, &blk, 1);
        let signing_msg = crate::domain::finality_adapter::poa_commit_signing_message(
            domain.domain_chain_id,
            com.domain_id,
            &com,
        );
        let sig = authority_kp.sign(&signing_msg).to_vec();
        let proof = FinalityProof::PoA {
            authorities: vec![authority],
            signatures: vec![crate::domain::finality_adapter::PoAAuthoritySignature {
                authority,
                signature: sig,
            }],
        };
        com.finality_proof_hash = crate::domain::hash_finality_proof(&proof).unwrap();

        verify_commitment_finality(
            &state,
            &com,
            &proof,
            crate::cross_domain::external::IntakeState::production_bls,
        )
        .expect("admitted active PoA authority within KYC horizon should verify");

        // After KYC horizon elapses (at_block 1 + 5 = 6; block 7 is expired), reject.
        state.current_block_height = 7;
        let err = verify_commitment_finality(
            &state,
            &com,
            &proof,
            crate::cross_domain::external::IntakeState::production_bls,
        )
        .unwrap_err();
        assert!(err.contains("not admitted"), "got: {err}");

        // Renew KYC then revoke the authority: revoked authorities must fail too.
        let ob = &mut state.poa_onboarding;
        ob.renew_kyc(domain.id, admin, authority, [0x44; 32], 7, 100)
            .unwrap();
        ob.revoke(domain.id, admin, authority, 7, "revoked")
            .unwrap();
        let err = verify_commitment_finality(
            &state,
            &com,
            &proof,
            crate::cross_domain::external::IntakeState::production_bls,
        )
        .unwrap_err();
        assert!(err.contains("not admitted"), "got: {err}");

        // Partial revocation on a multi-authority PoA domain must re-anchor quorum
        // to the remaining live admitted authorities rather than bricking finality.
        let kp_a = crate::crypto::primitives::KeyPair::generate().unwrap();
        let kp_b = crate::crypto::primitives::KeyPair::generate().unwrap();
        let kp_c = crate::crypto::primitives::KeyPair::generate().unwrap();
        let (a, b, c) = (
            Address::from(kp_a.public_key_bytes()),
            Address::from(kp_b.public_key_bytes()),
            Address::from(kp_c.public_key_bytes()),
        );
        let mut domain2 = default_domain(99, ConsensusKind::PoA, 99_001, "poa-authority-quorum", 1);
        let mut initial_set = vec![a, b, c];
        initial_set.sort();
        domain2.validator_set_hash =
            crate::domain::finality_adapter::poa_authority_set_hash(&domain2, &initial_set)
                .unwrap();
        register_domain(&mut state, domain2.clone()).unwrap();
        let ob = &mut state.poa_onboarding;
        ob.add_admin(domain2.id, admin);
        for member in [a, b, c] {
            ob.submit_application(domain2.id, member, [0x55; 32], 7)
                .unwrap();
            ob.approve(domain2.id, admin, member, 7, 100).unwrap();
        }
        ob.revoke(domain2.id, admin, c, 7, "compromised").unwrap();

        let mut com2 = commitment(&domain2, &blk, 1);
        let msg2 = crate::domain::finality_adapter::poa_commit_signing_message(
            domain2.domain_chain_id,
            com2.domain_id,
            &com2,
        );
        let live_proof = FinalityProof::PoA {
            authorities: vec![a, b],
            signatures: vec![
                crate::domain::finality_adapter::PoAAuthoritySignature {
                    authority: a,
                    signature: kp_a.sign(&msg2).to_vec(),
                },
                crate::domain::finality_adapter::PoAAuthoritySignature {
                    authority: b,
                    signature: kp_b.sign(&msg2).to_vec(),
                },
            ],
        };
        com2.finality_proof_hash = crate::domain::hash_finality_proof(&live_proof).unwrap();
        verify_commitment_finality(
            &state,
            &com2,
            &live_proof,
            crate::cross_domain::external::IntakeState::production_bls,
        )
        .expect("remaining admitted authorities must still finalize after partial revocation");
    }

    #[test]
    fn slashed_attester_cannot_regain_finality_authority_by_unbonding() {
        let mut state = AccountState::new();
        let kp = crate::crypto::primitives::KeyPair::generate().unwrap();
        let attester = Address::from(kp.public_key_bytes());
        let stake = state.registry.params().min_stake;
        let attester_role = crate::registry::role::roles::ATTESTER;
        state
            .registry
            .register(attester, attester_role, stake, 0)
            .unwrap();
        state
            .registry
            .slash_role_only(
                attester,
                attester_role,
                crate::registry::permissionless::SlashingCondition::DoubleSign,
                500,
            )
            .unwrap();
        state
            .registry
            .begin_unbonding(attester, attester_role, 1)
            .unwrap();

        let proof = FinalityProof::PoA {
            authorities: vec![attester],
            signatures: Vec::new(),
        };
        let purpose = "Storage attestation";
        let err = require_active_attester_authorities(&state, &proof, purpose).unwrap_err();
        assert!(err.contains("not an active attester"), "got: {err}");

        // A recorded non-liveness slash report in slashing_history_for must also block finality.
        let mut jailed_state = AccountState::new();
        let attester2 = Address::from([0x77; 32]);
        jailed_state
            .registry
            .register(attester2, attester_role, stake, 0)
            .unwrap();
        let report = crate::registry::evidence::SlashingReport::consensus_invalid_attester_proof(
            attester2,
            "bad".into(),
            None,
        );
        jailed_state.registry.slash_from_report(&report).unwrap();
        let proof2 = FinalityProof::PoA {
            authorities: vec![attester2],
            signatures: Vec::new(),
        };
        let err2 = require_active_attester_authorities(&jailed_state, &proof2, purpose);
        let err2 = err2.unwrap_err();
        assert!(err2.contains("not an active attester"), "got: {err2}");
    }

    #[test]
    fn awarded_relayer_intent_solver_cannot_withdraw_bond_before_expiry_and_gets_slashed() {
        let owner = Address::from([0x91; 32]);
        let relayer = Address::from([0x92; 32]);
        let role = crate::registry::role::roles::RELAYER;
        let mut state = AccountState::new();
        state.current_block_height = 10;
        state.add_balance(&owner, 50 + FEE);
        let initial_stake = state.registry.params().min_stake;
        state.add_balance(&relayer, initial_stake);
        state.bond_relayer(&relayer, initial_stake).unwrap();

        let policy = crate::relayer::PolicyEnvelope {
            owner,
            session_key: None,
            spending_cap: 50,
            allowed_domains: vec![1, 2],
            requires_multisig: false,
            requires_hsm: false,
            expires_at_block: 10_000,
        };
        let intent = crate::relayer::UserIntent::new(
            owner,
            2,
            1,
            crate::relayer::RelayerActionKind::ExternalTransaction {
                chain: crate::core::transaction::ExternalChain::Ethereum,
                target_address: "0x0000000000000000000000000000000000000092".into(),
                payload_hash: [0x91; 32],
            },
            50,
            5_000,
            1,
            policy.policy_hash(),
            relayer,
        );
        execute_settlement_tx(
            &mut state,
            &ctx(owner),
            &SettlementTx::RelayerIntent(Box::new(crate::relayer::RelayerIntentTx::Open {
                intent: Box::new(intent.clone()),
                policy: Box::new(policy),
            })),
        )
        .unwrap();
        execute_settlement_tx(
            &mut state,
            &ctx(relayer),
            &SettlementTx::RelayerIntent(Box::new(crate::relayer::RelayerIntentTx::Bid(Box::new(
                crate::relayer::SolverBid {
                    intent_id: intent.intent_id,
                    relayer,
                    quoted_fee: 40,
                    proof_commitment: [0x93; 32],
                    bond: 10,
                    expires_at_block: 5_001,
                },
            )))),
        )
        .unwrap();
        execute_settlement_tx(
            &mut state,
            &ctx(owner),
            &SettlementTx::RelayerIntent(Box::new(crate::relayer::RelayerIntentTx::Award {
                intent_id: intent.intent_id,
                solver: relayer,
            })),
        )
        .unwrap();

        let release_epoch = state.begin_role_bond_unbonding(&relayer, role).unwrap();
        state.epoch_index = release_epoch;
        let err = state.withdraw_role_bond(&relayer, role).unwrap_err();
        assert!(
            err.contains("live awarded intent"),
            "awarded relayer must not withdraw before intent expires: {err}"
        );

        state.current_block_height = 5_000;
        execute_settlement_tx(
            &mut state,
            &ctx(owner),
            &SettlementTx::RelayerIntent(Box::new(crate::relayer::RelayerIntentTx::Expire {
                intent_id: intent.intent_id,
            })),
        )
        .unwrap();
        let stake_after = state.registry.get(&relayer, role).unwrap().stake;
        assert!(
            stake_after < initial_stake,
            "liveness slash must land on the retained unbonding bond ({stake_after} vs {initial_stake})"
        );
    }

    #[test]
    fn assigned_prover_cannot_withdraw_prover_bond_while_task_is_live() {
        let prover = Address::from([0x95; 32]);
        let creator = Address::from([0x96; 32]);
        let role = crate::registry::role::roles::PROVER;
        let mut state = AccountState::new();
        let bond = state.registry.params().min_stake;
        state.add_balance(&prover, bond);
        state.bond_prover(&prover, bond).unwrap();

        let mut task = crate::settlement::proof_market::ProofTask::new(
            crate::settlement::proof_market::ProofTaskKind::SyncCommitteeSig {
                domain_id: 1,
                epoch: 10,
            },
            creator,
            0,
            100,
            100,
            [0x11; 32],
            bond,
        );
        task.status = crate::settlement::proof_market::ProofTaskStatus::Assigned {
            prover,
            assigned_at_epoch: 0,
            assigned_at_height: 0,
        };
        state.proof_market.active_tasks.push(task);

        let release_epoch = state.begin_role_bond_unbonding(&prover, role).unwrap();
        state.epoch_index = release_epoch;
        let err = state.withdraw_role_bond(&prover, role).unwrap_err();
        assert!(
            err.contains("live assigned task"),
            "assigned prover must not withdraw bond while task is live: {err}"
        );

        state.proof_market.active_tasks.clear();
        let returned = state
            .withdraw_role_bond(&prover, role)
            .expect("prover bond withdraws once no assigned task remains");
        assert_eq!(returned, bond);
    }

    #[test]
    fn object_layer_refuses_charter_on_domain_with_unbound_authority() {
        use crate::domain::default_domain;
        use crate::object_layer::charter::{CharterStatus, CodeProof, DataPolicy, DomainCharter};
        use crate::object_layer::family::HomeVmFamily;
        use crate::object_layer::tx::ObjectLayerTx;

        let mut state = AccountState::new();
        let mut dom = default_domain(77, ConsensusKind::PoA, 45262, "poa-multisig-v1", 1);
        dom.validator_set_hash = [0u8; 32];
        let operator = dom.operator.expect("operator set");
        state.settlement.domains.register(dom).unwrap();

        let ctx = SettlementTxContext {
            sender: operator,
            chain_id: crate::core::chain_config::Network::Devnet
                .chain_id()
                .value(),
            fee: 0,
            bls: || Box::new(crate::cross_domain::external::intake::PairingBls),
        };
        let tx = SettlementTx::ObjectLayer(Box::new(ObjectLayerTx::Charter {
            domain: 77,
            charter: DomainCharter {
                vm_family: HomeVmFamily::Evm,
                chain_reference: "1".into(),
                address_prefix: String::new(),
                endpoint: vec![0x11; 20],
                endpoint_code_hash: [0x33; 32],
                verifier: vec![0x22; 20],
                verifier_code_hash: [0x44; 32],
                upgrade_notice: 100,
                silence_window: 100,
                data_policy: DataPolicy::Public,
                status: CharterStatus::Active,
                operator: None,
            },
            proof: CodeProof {
                endpoint_code_hash: [0x33; 32],
                verifier_code_hash: [0x44; 32],
                home_proof: None,
            },
        }));
        let err = execute_settlement_tx(&mut state, &ctx, &tx).unwrap_err();
        assert!(
            format!("{err:?}").contains("authority_unbound"),
            "expected authority_unbound refusal, got {err:?}"
        );
    }

    #[test]
    fn object_layer_register_class_requires_bound_domain_operator() {
        use crate::object_layer::registry::ClassRegistration;
        let mut state = AccountState::new();
        let op = Address([0x51; 32]);
        let squatter = Address([0x52; 32]);
        let mut dom = default_domain(91, ConsensusKind::PoA, 45262, "poa-authority-quorum", 1);
        dom.operator = Some(op);
        dom.validator_set_hash = [0xAA; 32];
        state.add_balance(&op, dom.operator_bond + FEE);
        state.add_balance(&squatter, 10_000_000);
        register_domain(&mut state, dom).unwrap();

        let reg = ClassRegistration {
            home_domain: 91,
            kind: crate::object_layer::AssetKind::Fungible,
            contract: vec![0x11; 20],
            rule: crate::object_layer::ClassRule::Template {
                id: crate::object_layer::TemplateId::FungibleV1,
                params: crate::object_layer::rule::TemplateParams::default(),
            },
            slice: crate::object_layer::rule::ClassSlice::default(),
            slice_source: crate::object_layer::family::SliceSource::AccountAndStorageProof,
            samples: Vec::new(),
            bond: 1_000_000,
            state_proof: None,
        };
        let err = execute_settlement_tx(
            &mut state,
            &ctx(squatter),
            &SettlementTx::ObjectLayer(Box::new(
                crate::object_layer::ObjectLayerTx::RegisterClass(reg),
            )),
        )
        .expect_err("non-operator must not register object class on another operator's domain");
        assert!(
            format!("{err:?}").contains("object_layer_class_requires_domain_operator"),
            "got: {err:?}"
        );
    }

    #[test]
    fn permissionless_register_domain_refuses_reserved_garden_domain_ids_at_ingest_without_breaking_replay(
    ) {
        let garden_id = crate::chain::blockchain::garden_domain_id(42);
        let mut domain = pow(garden_id);
        domain.domain_chain_id = 9_999;
        let op = operator(&domain);
        let ingest_tx = crate::core::transaction::Transaction::new_with_chain_id(
            op,
            Address::zero(),
            0,
            FEE,
            0,
            Vec::new(),
            crate::core::transaction::DEFAULT_CHAIN_ID,
            crate::core::transaction::TransactionType::Settlement(SettlementTx::RegisterDomain(
                Box::new(domain.clone()),
            )),
        );
        let ingest_err = check_ingest_garden_domain_reservation(&ingest_tx).unwrap_err();
        assert!(
            ingest_err.contains("reserved Garden domain id"),
            "{ingest_err}"
        );

        // Historical block replay must still apply a pre-upgrade committed
        // bit-31 registration cleanly: the ingest-time refusal above must not
        // reject history that predates it.
        let mut chain = crate::chain::blockchain::Blockchain::new(
            std::sync::Arc::new(crate::consensus::pow::PoWEngine::new(0)),
            None,
            crate::core::transaction::DEFAULT_CHAIN_ID,
            None,
        );
        chain
            .state
            .add_balance(&op, MIN_DOMAIN_OPERATOR_BOND + FEE * 2);
        execute_settlement_tx(
            &mut chain.state,
            &ctx(op),
            &SettlementTx::RegisterDomain(Box::new(domain)),
        )
        .expect("committed pre-upgrade registration replays cleanly");
        assert!(chain.state.settlement.domains.get(garden_id).is_some());
    }

    #[test]
    fn forged_length_prefix_home_event_proof_is_rejected_without_allocating() {
        // `sequence: u64` + `MerkleProof.siblings: Vec<[u8; 32]>` with a forged
        // count claiming billions of sibling hashes inside a 24-byte buffer.
        let mut forged = Vec::with_capacity(24);
        forged.extend_from_slice(&1u64.to_le_bytes());
        forged.extend_from_slice(&0x0000_FFFF_FFFF_FFFFu64.to_le_bytes());
        forged.extend_from_slice(&[0u8; 8]);
        assert!(crate::network::bounded_bincode::decode_bounded_bincode::<(
            u64,
            crate::cross_domain::event_tree::MerkleProof,
        )>(&forged, 4 * 1024)
        .is_err());
    }

    #[test]
    fn bitcoin_spv_commitment_scrubs_unattested_event_and_state_roots() {
        use crate::cross_domain::event_tree::{DomainEvent, DomainEventTree};
        use crate::cross_domain::DomainEventKind;
        use crate::domain::default_domain;
        use crate::domain::types::BITCOIN_SPV_ADAPTER;
        use crate::settlement::proof_verifier::{ProofVerificationError, SettlementProofVerifier};

        let mut state = AccountState::new();
        let btc_dom = default_domain(709, ConsensusKind::PoW, 70_900, BITCOIN_SPV_ADAPTER, 6);
        state
            .settlement
            .domains
            .register(btc_dom)
            .expect("register bitcoin-spv domain");

        let forged_event = DomainEvent {
            domain_id: 709,
            domain_height: 1,
            event_index: 0,
            kind: DomainEventKind::Custom(b"forged-lock".to_vec()),
            emitter: Address::from([0x33; 32]),
            message: None,
            payload_hash: [0xEE; 32],
        };
        let mut fake_tree = DomainEventTree::new();
        fake_tree.push(forged_event.clone());
        let fake_event_root = fake_tree.root();
        let merkle_proof = fake_tree.proof(0).expect("merkle proof");

        let commitment = DomainCommitment {
            domain_id: 709,
            domain_height: 1,
            domain_block_hash: [0x11; 32],
            parent_domain_block_hash: [0u8; 32],
            state_root: [0xAA; 32],
            tx_root: [0x22; 32],
            event_root: fake_event_root,
            finality_proof_hash: [0x44; 32],
            consensus_kind: ConsensusKind::PoW,
            validator_set_hash: [0u8; 32],
            producer: Some(Address::from([0x55; 32])),
            timestamp_ms: 1_000,
            sequence: 1,
            state_updates: std::collections::BTreeMap::new(),
            hub_echo: None,
            echo_opening: None,
            delivered: Vec::new(),
        };
        let out = accept_commitment(&mut state, commitment).expect("accept bitcoin-spv commitment");
        assert!(matches!(out, CommitmentOutcome::Advanced));

        let stored = state
            .settlement
            .commitments
            .find_by_height(709, 1)
            .expect("stored commitment");
        assert_eq!(stored.tx_root, [0x22; 32]);
        assert_eq!(stored.state_root, [0u8; 32]);
        assert_eq!(stored.event_root, [0u8; 32]);

        let err = SettlementProofVerifier::verify_event_against_commitment(
            &stored,
            forged_event,
            &merkle_proof,
        )
        .expect_err("bitcoin-spv commitment must never attest event_root");
        assert_eq!(err, ProofVerificationError::UnattestedEventRoot);
    }

    #[test]
    fn submit_zk_proof_refuses_vesting_locked_fee_and_frozen_or_non_zk_domain() {
        use crate::cross_domain::message::{CrossDomainMessage, CrossDomainMessageParams};
        use crate::cross_domain::MessageKind;
        use crate::domain::default_domain;
        use crate::execution::zkvm::{prove_bytecode, DEFAULT_CONTRACT_GAS_LIMIT};
        use crate::prover::{zk_program_hash, ZkProofSubmission};
        use crate::tokenomics::VestingSchedule;
        use bud_isa::{Instruction, Opcode};

        let bytecode: Vec<u8> = [
            Instruction {
                opcode: Opcode::Load,
                rd: 1,
                rs1: 0,
                rs2: 0,
                imm: 7,
            }
            .encode(),
            Instruction {
                opcode: Opcode::Halt,
                rd: 0,
                rs1: 0,
                rs2: 0,
                imm: 0,
            }
            .encode(),
        ]
        .into_iter()
        .flat_map(u64::to_le_bytes)
        .collect();
        let (proof, pi, program) =
            prove_bytecode(&bytecode, DEFAULT_CONTRACT_GAS_LIMIT).expect("prove");
        let allow_hash = zk_program_hash(&program);

        let mk_sub = |sender: Address, domain_id: u32, h: u64| -> ZkProofSubmission {
            let payload_hash =
                ZkProofSubmission::payload_binding_hash(&proof, &pi, &program, domain_id, h);
            ZkProofSubmission {
                message: CrossDomainMessage::new(CrossDomainMessageParams {
                    source_domain: domain_id,
                    target_domain: domain_id,
                    source_height: h,
                    event_index: 0,
                    nonce: h,
                    sender,
                    recipient: Address::zero(),
                    payload_hash,
                    kind: MessageKind::Custom(b"zk-proof".to_vec()),
                    expiry_height: 1_000,
                }),
                proof: proof.clone(),
                public_inputs: pi.clone(),
                program: program.clone(),
                parent_state: Vec::new(),
                state: Vec::new(),
                proof_parts: Vec::new(),
            }
        };

        let mut state = AccountState::new();
        state.current_block_height = 10;
        let fee = state.registry.params().proof_submission_fee;

        // 1. Active ZK domain, but submitter's full balance is cliff-locked in team_vesting.
        let mut zk_dom = default_domain(701, ConsensusKind::Zk, 70_100, "budzero-stark-v1", 1);
        zk_dom.zk_program_allowlist = vec![allow_hash];
        state
            .settlement
            .domains
            .register(zk_dom)
            .expect("register zk");

        let vested = Address::from([0x71; 32]);
        let locked = fee.saturating_mul(4);
        state.add_balance(&vested, locked);
        state.team_vesting = Some((
            vested,
            VestingSchedule {
                total: locked,
                start_epoch: 0,
                cliff_epochs: 500,
                duration_epochs: 1_000,
            },
        ));
        assert_eq!(state.spendable_balance(&vested), 0);
        let sub_v = mk_sub(vested, 701, 1);
        let err = submit_zk_proof(&mut state, &sub_v, 45_262, 10, 0)
            .expect_err("cliff-locked vesting balance must never pay proof fee");
        assert!(
            err.contains("insufficient balance"),
            "unexpected err: {err}"
        );
        assert_eq!(state.get_balance(&vested), locked);
        assert_eq!(state.burned_total, 0);

        // 2. Funded submitter, but target domain is non-ZK (Bft) -> refused.
        let funded = Address::from([0x72; 32]);
        state.add_balance(&funded, locked);
        let mut bft_dom = default_domain(702, ConsensusKind::Bft, 70_200, "bft-v1", 1);
        bft_dom.zk_program_allowlist = vec![allow_hash];
        state
            .settlement
            .domains
            .register(bft_dom)
            .expect("register bft");
        let sub_bft = mk_sub(funded, 702, 1);
        let err = submit_zk_proof(&mut state, &sub_bft, 45_262, 10, 0)
            .expect_err("non-ZK domain must refuse submit_zk_proof");
        assert!(err.contains("not Zk"), "unexpected err: {err}");

        // 3. Frozen ZK domain -> refused before burning fee.
        state
            .settlement
            .domains
            .set_status(701, DomainStatus::Frozen)
            .expect("freeze");
        let sub_frz = mk_sub(funded, 701, 1);
        let err = submit_zk_proof(&mut state, &sub_frz, 45_262, 10, 0)
            .expect_err("frozen ZK domain must refuse submit_zk_proof");
        assert!(
            err.contains("not active") || err.contains("frozen"),
            "unexpected err: {err}"
        );
        assert_eq!(state.get_balance(&funded), locked);

        // 4. Retired is distinct from Frozen but is also not an active ZK domain.
        let mut retired_dom =
            default_domain(703, ConsensusKind::Zk, 70_300, "zk-proof-verification", 0);
        retired_dom.zk_program_allowlist = vec![allow_hash];
        state
            .settlement
            .domains
            .register(retired_dom)
            .expect("register retired zk");
        state
            .settlement
            .domains
            .set_status(703, DomainStatus::Retired)
            .expect("retire domain");
        let sub_retired = mk_sub(funded, 703, 1);
        let err = submit_zk_proof(&mut state, &sub_retired, 45_262, 10, 0)
            .expect_err("retired ZK domain must refuse submit_zk_proof");
        assert!(err.contains("not active"), "unexpected err: {err}");
        assert_eq!(state.get_balance(&funded), locked);
    }

    #[test]
    fn domain_tip_reset_rolls_back_commitments_external_roots_and_enforces_pending_quota() {
        let mut state = AccountState::new();
        let mut eth_dom = default_domain(
            1,
            ConsensusKind::PoA,
            crate::core::transaction::ExternalChain::Ethereum.canonical_chain_id(),
            "poa-v1",
            0,
        );
        eth_dom.last_committed_hash = [0x01; 32];
        eth_dom.genesis_state_root = [0x01; 32];
        state.settlement.domains.register(eth_dom).expect("reg");

        let make_poa_com = |h: u64, prev: Hash32, blk: Hash32, root: Hash32| DomainCommitment {
            domain_id: 1,
            domain_height: h,
            domain_block_hash: blk,
            parent_domain_block_hash: prev,
            state_root: root,
            tx_root: [0x22; 32],
            event_root: [0x33; 32],
            finality_proof_hash: [0x44; 32],
            consensus_kind: ConsensusKind::PoA,
            validator_set_hash: [0u8; 32],
            timestamp_ms: u128::from(1_000 + h),
            sequence: h,
            producer: None,
            state_updates: std::collections::BTreeMap::new(),
            hub_echo: None,
            echo_opening: None,
            delivered: Vec::new(),
        };

        state.current_block_height = 5;
        assert_eq!(
            accept_verified_commitment(
                &mut state,
                make_poa_com(1, [0x01; 32], [0x11; 32], [0xA1; 32]),
            )
            .unwrap(),
            CommitmentOutcome::Advanced
        );
        assert_eq!(
            accept_verified_commitment(
                &mut state,
                make_poa_com(2, [0x11; 32], [0x12; 32], [0xA2; 32]),
            )
            .unwrap(),
            CommitmentOutcome::Advanced
        );
        assert_eq!(state.external_roots.get(&1), Some(&[0xA2; 32]));

        // Queue out-of-order commitment above gap height 3 and confirm SLA tracking.
        state.current_block_height = 10;
        assert_eq!(
            accept_commitment(
                &mut state,
                make_poa_com(4, [0x13; 32], [0x14; 32], [0xA4; 32]),
            )
            .unwrap(),
            CommitmentOutcome::Stored
        );
        state.current_block_height = 45;
        let overdue = overdue_pending_commitments_for_domain(&state, 1, 32);
        assert_eq!(overdue.len(), 1);
        assert_eq!(overdue[0].domain_height, 4);

        // Tip reset back to height 1 removes height >= 2 commitments and restores height-1 root.
        let reset = crate::core::account::PendingDomainTipReset {
            domain_id: 1,
            target_height: 1,
            target_hash: [0x11; 32],
            justification_hash: [0x99; 32],
        };
        let reset_domains = apply_domain_tip_resets(&mut state, &[reset]);
        assert_eq!(reset_domains, vec![1]);
        assert_eq!(state.external_roots.get(&1), Some(&[0xA1; 32]));
        assert!(state.settlement.commitments.find_by_height(1, 2).is_none());
        assert!(state.settlement.commitments.find_by_height(1, 4).is_none());

        // Pending quota caps out-of-order backlog at MAX_PENDING_COMMITMENTS_PER_DOMAIN.
        for i in 0..crate::domain::commitment_registry::MAX_PENDING_COMMITMENTS_PER_DOMAIN {
            let h = 10 + u64::try_from(i).unwrap_or(0);
            let mut blk = [0u8; 32];
            blk[..8].copy_from_slice(&h.to_le_bytes());
            accept_commitment(&mut state, make_poa_com(h, [0u8; 32], blk, [0xB0; 32]))
                .expect("within quota");
        }
        let err = accept_commitment(
            &mut state,
            make_poa_com(500, [0u8; 32], [0xFE; 32], [0xB1; 32]),
        )
        .expect_err("out-of-order backlog beyond per-domain quota must be rejected");
        assert!(err.contains("quota exceeded"), "unexpected err: {err}");
    }

    #[test]
    fn pow_domain_refuses_bft_and_pos_finality_proof_families() {
        let mut state = AccountState::new();
        let mut pow_domain = pow(77);
        pow_domain.bridge_enabled = false;
        register_domain(&mut state, pow_domain.clone()).unwrap();

        let block_one = block(1, &"00".repeat(32), 0x51);
        let com = commitment(&pow_domain, &block_one, 0);

        let dummy_cert = crate::chain::finality::FinalityCert {
            epoch: 1,
            checkpoint_height: 1,
            checkpoint_hash: String::new(),
            chain_id: 45262,
            agg_sig_bls: Vec::new(),
            bitmap: Vec::new(),
            set_hash: String::new(),
            seat_table_version: 0,
        };
        let dummy_snapshot = crate::chain::finality::ValidatorSetSnapshot {
            epoch: 1,
            validators: Vec::new(),
            set_hash: String::new(),
            total_stake: 0,
        };
        let bft_proof = FinalityProof::Bft {
            round: 1,
            commit_hash: [0x11; 32],
            cert: dummy_cert.clone(),
            validator_snapshot: dummy_snapshot.clone(),
        };
        let bft_err = verify_commitment_finality(
            &state,
            &com,
            &bft_proof,
            crate::cross_domain::external::IntakeState::production_bls,
        )
        .expect_err("PoW domain must refuse Bft finality proof family");
        assert!(
            !bft_err.is_empty(),
            "refusal must carry explicit family mismatch reason"
        );

        let pos_proof = FinalityProof::PoS {
            cert: dummy_cert,
            validator_snapshot: dummy_snapshot,
        };
        let pos_err = verify_commitment_finality(
            &state,
            &com,
            &pos_proof,
            crate::cross_domain::external::IntakeState::production_bls,
        )
        .expect_err("PoW domain must refuse PoS finality proof family");
        assert!(
            !pos_err.is_empty(),
            "refusal must carry explicit family mismatch reason"
        );
    }

    /// A relayer chooses which of two commitments arrives first, so the
    /// verdict for every shape must be the same from both sides: two
    /// different blocks at one height freeze the domain whichever lands
    /// first, the same commitment twice is idempotent, and a passed height
    /// cannot be rewritten.
    #[test]
    fn a_raw_proof_attests_nothing_whatever_the_domain_kind() {
        let mut domain = default_domain(777, ConsensusKind::Dag, 7777, "dag-v1", 1);
        for kind in [ConsensusKind::Dag, ConsensusKind::PoW, ConsensusKind::PoA] {
            domain.kind = kind;
            let att = CommitmentAttestation::for_proof(&domain, &FinalityProof::Raw(vec![1, 2, 3]));
            assert!(!att.state_root && !att.tx_root && !att.event_root && !att.parent);
            assert!(!att.hub_echo);
        }
    }

    #[test]
    fn accept_commitment_answers_the_same_in_both_arrival_orders() {
        #[derive(Debug, PartialEq)]
        enum Verdict {
            Frozen(String),
            Idempotent,
            Advanced,
            Refused(String),
        }

        fn verdict(outcome: Result<CommitmentOutcome, String>) -> Verdict {
            match outcome {
                Ok(CommitmentOutcome::Frozen(reason)) => Verdict::Frozen(reason),
                Ok(CommitmentOutcome::Idempotent) => Verdict::Idempotent,
                Ok(CommitmentOutcome::Advanced) => Verdict::Advanced,
                // A new outcome is not a pass: it fails until somebody decides
                // what it means for ordering.
                Ok(other) => Verdict::Frozen(format!("unclassified outcome: {other:?}")),
                Err(err) => Verdict::Refused(err),
            }
        }

        fn both(first: DomainCommitment, second: DomainCommitment) -> (Verdict, Verdict) {
            let mut state = AccountState::new();
            register_domain(&mut state, pow(79)).expect("register domain 79");
            let a = verdict(accept_commitment(&mut state, first));
            let b = verdict(accept_commitment(&mut state, second));
            (a, b)
        }

        let dom = pow(79);
        let height_one = block(1, &"00".repeat(32), 0x81);
        let competing = block(1, &"00".repeat(32), 0x82);
        assert_ne!(height_one.hash, competing.hash);

        // Two different blocks at one height: the second freezes the domain
        // as equivocation, in both orders.
        let left = commitment(&dom, &height_one, 0);
        let right = commitment(&dom, &competing, 0);
        for (first, second) in [(left.clone(), right.clone()), (right, left)] {
            let (a, b) = both(first, second);
            assert_eq!(a, Verdict::Advanced);
            match b {
                Verdict::Frozen(reason) => assert!(reason.contains("equivocation"), "{reason}"),
                other => panic!("a competing block must freeze the domain, got {other:?}"),
            }
        }

        // The same commitment twice is idempotent, not a freeze.
        let (a, b) = both(
            commitment(&dom, &height_one, 0),
            commitment(&dom, &height_one, 0),
        );
        assert_eq!(a, Verdict::Advanced);
        assert_eq!(b, Verdict::Idempotent);

        // A different block for a height the domain already passed, with the
        // record still held, is equivocation: the past is not rewritable.
        let mut state = AccountState::new();
        let domain = pow(80);
        register_domain(&mut state, domain.clone()).expect("register domain 80");
        let mut parent = "00".repeat(32);
        for (tag, height) in [(0x91u8, 1u64), (0x92, 2), (0x93, 3)] {
            let blk = block(height, &parent, tag);
            parent = blk.hash.clone();
            accept_commitment(&mut state, commitment(&domain, &blk, 0))
                .expect("contiguous commitments accept");
        }
        let rewrite = commitment(&domain, &block(1, &"00".repeat(32), 0x95), 0);
        match verdict(accept_commitment(&mut state, rewrite)) {
            Verdict::Frozen(reason) => assert!(reason.contains("equivocation"), "{reason}"),
            other => panic!("rewriting a finalized height must freeze, got {other:?}"),
        }

        // With the record gone there is nothing to disagree with: the passed
        // height is refused as stale and the domain does not move.
        let mut restored = AccountState::new();
        let restored_domain = pow(81);
        register_domain(&mut restored, restored_domain.clone()).expect("register domain 81");
        let mut parent = "00".repeat(32);
        for (tag, height) in [(0xa1u8, 1u64), (0xa2, 2), (0xa3, 3)] {
            let blk = block(height, &parent, tag);
            parent = blk.hash.clone();
            accept_commitment(&mut restored, commitment(&restored_domain, &blk, 0))
                .expect("contiguous commitments accept");
        }
        for height in 1..=3u64 {
            restored
                .settlement
                .commitments
                .remove(restored_domain.id, height, 0);
        }
        let orphan = commitment(&restored_domain, &block(1, &"00".repeat(32), 0xa4), 0);
        match verdict(accept_commitment(&mut restored, orphan)) {
            Verdict::Refused(reason) => {
                assert!(reason.contains("Stale or conflicting"), "{reason}");
            }
            other => panic!("a passed height with no record must be refused, got {other:?}"),
        }
        assert_eq!(
            restored
                .settlement
                .domains
                .get(restored_domain.id)
                .map(|d| d.last_committed_height),
            Some(3)
        );
    }

    /// Every order of `items`.
    fn orders<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
        if items.is_empty() {
            return vec![Vec::new()];
        }
        (0..items.len())
            .flat_map(|first| {
                let mut rest = items.to_vec();
                let head = rest.remove(first);
                orders(&rest).into_iter().map(move |mut tail| {
                    tail.insert(0, head.clone());
                    tail
                })
            })
            .collect()
    }

    /// A relayer decides in which order the blocks of a domain land. Four
    /// blocks leave the same domain behind in all 24 orders: the tip, the
    /// anchored root, the messages taken off the queue, the commitments. One
    /// that landed early used to keep its messages due for good, and the
    /// anchor stayed at the block that closed the gap.
    #[test]
    fn the_blocks_of_a_domain_leave_one_state_in_every_order() {
        let domain = default_domain(90, ConsensusKind::PoA, 90_001, "poa-authority-quorum", 1);
        let mut parent = "00".repeat(32);
        let blocks: Vec<DomainCommitment> = (1u8..=4)
            .map(|height| {
                let blk = block(u64::from(height), &parent, 0x90 + height);
                parent.clone_from(&blk.hash);
                let mut com = commitment(&domain, &blk, 0);
                com.delivered = vec![[height; 32]];
                com
            })
            .collect();
        for order in orders(&blocks) {
            let mut state = AccountState::new();
            register_domain(&mut state, domain.clone()).expect("registers");
            for com in &blocks {
                for id in &com.delivered {
                    state.settlement.delivery.enqueue(90, *id, 0, 1_000);
                }
            }
            for com in &order {
                accept_verified_commitment(&mut state, com.clone()).expect("a block of the chain");
            }
            let heights: Vec<u64> = order.iter().map(|com| com.domain_height).collect();
            let after = state.settlement.domains.get(90).expect("the domain");
            assert_eq!(after.last_committed_height, 4, "{heights:?}");
            assert_eq!(after.status, DomainStatus::Active, "{heights:?}");
            assert_eq!(
                state.external_roots.get(&90),
                Some(&[0x94; 32]),
                "{heights:?}"
            );
            assert!(state.settlement.delivery.is_empty(), "{heights:?}");
        }
    }

    /// One of four blocks contradicts another. Whichever order they land in,
    /// the domain ends frozen and takes nothing after it.
    #[test]
    fn a_contradiction_freezes_the_domain_in_every_order() {
        let domain = default_domain(91, ConsensusKind::PoA, 91_001, "poa-authority-quorum", 1);
        let one = block(1, &"00".repeat(32), 0xA1);
        let two = block(2, &one.hash, 0xA2);
        let rival = block(2, &one.hash, 0xB2);
        let three = block(3, &two.hash, 0xA3);
        let four = commitment(&domain, &block(4, &three.hash, 0xA4), 0);
        let blocks = [&one, &two, &rival, &three].map(|blk| commitment(&domain, blk, 0));
        for order in orders(&blocks) {
            let mut state = AccountState::new();
            register_domain(&mut state, domain.clone()).expect("registers");
            let mut frozen = false;
            for com in &order {
                match accept_verified_commitment(&mut state, com.clone()) {
                    Ok(CommitmentOutcome::Frozen(_)) => frozen = true,
                    Ok(_) => assert!(!frozen, "a frozen domain took a block"),
                    Err(refused) => assert!(frozen, "{refused}"),
                }
            }
            assert!(frozen);
            let after = state.settlement.domains.get(91).expect("the domain");
            assert_eq!(after.status, DomainStatus::Frozen);
            assert_eq!(state.finalized_external_root(91), None);
            accept_verified_commitment(&mut state, four.clone()).expect_err("frozen");
        }
    }

    /// The attestation table is checked against `FinalityProof::shape` when a
    /// commitment anchors (`is_bound_by`). This pins the table from both sides:
    /// for every registrable adapter it lists the proof families that adapter
    /// actually verifies (the variant arms of its `verify_finality_in`), and it
    /// requires that the table claims nothing beyond what at least one of them
    /// binds - otherwise no honest commitment of that kind could ever anchor -
    /// and that every family which does not bind the claimed fields is the one
    /// settlement refuses. The guide's section 5 table is read from the file
    /// and must say what the code says.
    #[test]
    fn the_attestation_table_matches_what_the_adapters_actually_bind() {
        use crate::chain::finality::{FinalityCert, ValidatorEntry, ValidatorSetSnapshot};
        use crate::core::address::Address;
        use crate::domain::finality_adapter::{PoAAuthorityKey, PoAAuthoritySignature};
        use crate::domain::finality_proof_model::{BINDS_BLOCK_HASH, BINDS_HEIGHT};

        const Z: [u8; 32] = [0u8; 32];
        let cert = FinalityCert {
            epoch: 1,
            checkpoint_height: 9,
            checkpoint_hash: hex::encode([1u8; 32]),
            chain_id: 1,
            agg_sig_bls: Vec::new(),
            bitmap: Vec::new(),
            set_hash: hex::encode([2u8; 32]),
            seat_table_version: 0,
        };
        let snapshot = ValidatorSetSnapshot {
            epoch: 1,
            validators: vec![ValidatorEntry {
                address: Address::from([3u8; 32]),
                stake: 1,
                bls_public_key: Vec::new(),
                pop_signature: Vec::new(),
                lane_key: Vec::new(),
            }],
            set_hash: hex::encode([2u8; 32]),
            total_stake: 1,
        };
        let who = vec![Address::from([3u8; 32])];
        let no_keys: Vec<PoAAuthorityKey> = Vec::new();
        let no_sigs: Vec<PoAAuthoritySignature> = Vec::new();
        let pos = FinalityProof::PoS {
            cert: cert.clone(),
            validator_snapshot: snapshot.clone(),
        };
        let pos_pq = FinalityProof::PoSPq {
            cert: cert.clone(),
            validator_snapshot: snapshot.clone(),
            lanes: Vec::new(),
        };
        let bft = FinalityProof::Bft {
            round: 1,
            commit_hash: Z,
            cert: cert.clone(),
            validator_snapshot: snapshot.clone(),
        };
        let bft_pq = FinalityProof::BftPq {
            round: 1,
            commit_hash: Z,
            cert,
            validator_snapshot: snapshot,
            lanes: Vec::new(),
        };
        let poa = FinalityProof::PoA {
            authorities: who.clone(),
            signatures: no_sigs.clone(),
        };
        let poa_pq = FinalityProof::PoAPq {
            authorities: no_keys.clone(),
            signatures: no_sigs.clone(),
        };
        let dag = FinalityProof::Dag {
            round: 1,
            anchor: Z,
            parent_anchor: Z,
            authorities: who.clone(),
            signatures: no_sigs.clone(),
        };
        let dag_pq = FinalityProof::DagPq {
            round: 1,
            anchor: Z,
            parent_anchor: Z,
            authorities: no_keys.clone(),
            signatures: no_sigs.clone(),
        };
        let poh = FinalityProof::Poh {
            chain: Vec::new(),
            authorities: who.clone(),
            signatures: no_sigs.clone(),
        };
        let poh_pq = FinalityProof::PohPq {
            chain: Vec::new(),
            authorities: no_keys.clone(),
            signatures: no_sigs.clone(),
        };
        let pospace = FinalityProof::Pospace {
            prover: Address::from([3u8; 32]),
            plot_id: Z,
            quality_bits: 1,
            prover_signature: Vec::new(),
            authorities: who,
            signatures: no_sigs.clone(),
        };
        let pospace_pq = FinalityProof::PospacePq {
            prover: Address::from([3u8; 32]),
            plot_id: Z,
            quality_bits: 1,
            prover_signature: Vec::new(),
            authorities: no_keys,
            signatures: no_sigs,
        };
        let zk = FinalityProof::Zk {
            domain_id: 1,
            target_height: 2,
            final_state_root: Z,
        };
        let pow = FinalityProof::PoWHeaderChain {
            headers: Vec::new(),
        };
        let spv = FinalityProof::BitcoinSpv {
            headers: Vec::new(),
        };

        // (kind, adapter name, the proof families that adapter verifies, the
        // families that bind what the table claims). Custom domains finalize
        // only through the external framework, whose evidence is decoded from
        // the proof envelope and checked by the intake; the table claims
        // nothing for them, so nothing has to bind.
        let rows: Vec<(
            ConsensusKind,
            &str,
            Vec<&FinalityProof>,
            Vec<&FinalityProof>,
        )> = vec![
            (
                ConsensusKind::PoA,
                "poa-authority-quorum",
                vec![&poa, &poa_pq],
                vec![&poa, &poa_pq],
            ),
            (
                ConsensusKind::PoW,
                crate::domain::types::POW_HEADER_CHAIN_ADAPTER,
                vec![&pow],
                vec![&pow],
            ),
            (
                ConsensusKind::PoW,
                crate::domain::types::BITCOIN_SPV_ADAPTER,
                vec![&spv],
                vec![&spv],
            ),
            // The attester quorum also verifies stake certificates, which
            // bind no root: a PoS or BFT certificate reaches the adapter and is
            // then refused by settlement because it does not bind the roots
            // this table licenses for an inference domain.
            (
                ConsensusKind::AiInference,
                crate::domain::types::AI_INFERENCE_ADAPTER,
                vec![&poa, &poa_pq, &pos, &bft],
                vec![&poa, &poa_pq],
            ),
            (
                ConsensusKind::Zk,
                "zk-proof-verification",
                vec![&zk],
                vec![&zk],
            ),
            (
                ConsensusKind::PoS,
                "pos-qc-finality",
                vec![&pos, &pos_pq],
                vec![&pos, &pos_pq],
            ),
            (
                ConsensusKind::Bft,
                "bft-quorum-commit",
                vec![&bft, &bft_pq],
                vec![&bft, &bft_pq],
            ),
            (
                ConsensusKind::Dag,
                "dag-tip-vote-v1",
                vec![&bft, &bft_pq, &dag, &dag_pq],
                vec![&bft, &bft_pq, &dag, &dag_pq],
            ),
            // A PoH or PoSpace domain finalizes on a stake certificate as well
            // as on its own quorum. A certificate binds no parent, so the table
            // must not claim one: the parent is held by the adapter's slot or
            // plot equation instead, which runs before any certificate is read.
            (
                ConsensusKind::Poh,
                "poh-hash-chain-v1",
                vec![&pos, &pos_pq, &bft, &bft_pq, &poh, &poh_pq],
                vec![&pos, &pos_pq, &bft, &bft_pq, &poh, &poh_pq],
            ),
            (
                ConsensusKind::Pospace,
                "pospace-plot-v1",
                vec![&poa, &poa_pq, &bft, &bft_pq, &pospace, &pospace_pq],
                vec![&poa, &poa_pq, &bft, &bft_pq, &pospace, &pospace_pq],
            ),
            (
                ConsensusKind::Custom("external".into()),
                crate::cross_domain::external::EXTERNAL_DOMAIN_FINALITY_ADAPTER,
                Vec::new(),
                Vec::new(),
            ),
        ];

        let mut table: Vec<(String, bool, bool)> = Vec::new();
        for (kind, adapter, verified, binding) in &rows {
            let mut domain = default_domain(40, kind.clone(), 4000, *adapter, 1);
            if matches!(kind, ConsensusKind::Custom(_)) {
                domain.plugin_code_hash = Some([7u8; 32]);
            }
            validate_domain_registration(&domain)
                .unwrap_or_else(|e| panic!("{adapter} must be registrable for {kind:?}: {e}"));
            let attestation = CommitmentAttestation::for_domain(&domain);
            for proof in verified {
                let bound = attestation.is_bound_by(proof.shape().binds);
                let expected = binding.iter().any(|b| std::ptr::eq(*b, *proof));
                assert_eq!(
                    bound, expected,
                    "{adapter}: whether settlement accepts {proof:?} under {attestation:?}"
                );
                // Every family an adapter verifies binds the checkpoint it
                // finalizes.
                assert_eq!(
                    proof.shape().binds & (BINDS_HEIGHT | BINDS_BLOCK_HASH),
                    if matches!(proof, FinalityProof::Zk { .. }) {
                        BINDS_HEIGHT
                    } else {
                        BINDS_HEIGHT | BINDS_BLOCK_HASH
                    },
                    "{adapter}: {proof:?}"
                );
            }
            if !matches!(kind, ConsensusKind::Custom(_)) {
                assert!(
                    !binding.is_empty(),
                    "{adapter}: no proof it verifies binds what the table claims"
                );
            }
            // Raw bytes are refused by every adapter and license nothing.
            let raw = CommitmentAttestation::for_proof(&domain, &FinalityProof::Raw(vec![1]));
            assert!(raw.is_bound_by(0), "{adapter}");
            table.push((
                (*adapter).to_string(),
                attestation.parent,
                attestation.state_root,
            ));
        }

        // The guide's table, row for row.
        let guide = include_str!("../../docs/DOMAIN_ADAPTER_GUIDE.md");
        let section = guide
            .split("## 5. What each adapter actually checks")
            .nth(1)
            .expect("the guide has section 5");
        let mut documented: Vec<(String, bool, bool)> = Vec::new();
        for line in section.lines().skip_while(|l| !l.starts_with("| Adapter")) {
            if !line.starts_with('|') {
                break;
            }
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            if cells.len() < 4 || !cells[1].starts_with('`') {
                continue;
            }
            let yes = |cell: &str| match cell {
                "yes" => true,
                "no" => false,
                other => panic!("guide cell {other:?} must be yes or no"),
            };
            for name in cells[1].split(',') {
                documented.push((
                    name.trim().trim_matches('`').to_string(),
                    yes(cells[2]),
                    yes(cells[3]),
                ));
            }
        }
        table.sort();
        documented.sort();
        assert_eq!(documented, table, "docs/DOMAIN_ADAPTER_GUIDE.md section 5");
    }
}
