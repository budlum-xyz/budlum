//! Bridge writes as signed, in-block transactions.
//!
//! The bridge moves value between the domains Budlum settles: an asset is
//! registered against its home domain, a lock debits the owner and opens a
//! transfer, a mint credits the recipient against a verified lock event, a
//! burn debits the holder and emits the event the way back is proven with,
//! and an unlock returns the burned units to the owner. A relay proof does
//! the mint or the unlock through the universal relayer's pending queue.
//!
//! Every one of those writes used to happen outside a block, through
//! operator RPCs (`bud_registerBridgeAsset`, `bud_mintBridgeTransfer`,
//! `bud_burnBridgeTransferWithEvent`, `bud_unlockBridgeTransferVerified`,
//! `bud_submitRelayProof`) that changed `bridge_state`, the message
//! registry, the relayer ledger and balances on the serving node alone, and
//! persisted them beside the chain. This module
//! moves them into the block: [`execute_bridge_tx`] is the door the executor
//! applies them through, and the functions below are the only writers.
//!
//! Who may sign what:
//!
//! - registering an asset: the operator of the asset's home domain;
//! - a lock: the owner whose balance it debits;
//! - a mint, an unlock and a relay proof: any account, with no bond. The
//!   verdict comes from the proof against the committed event root, not
//!   from the carrier, who brings a self-verifying proof and promises
//!   nothing; the mint's relayer fee is paid to it, and a carriage that
//!   took effect earns it the inclusion share of its own fee;
//! - a burn: the transfer's recipient, who holds the minted units.
//!
//! The door bodies are pub, exposed for the `Blockchain` test harness, which
//! drives the same code the door runs without building a signed block for
//! every bridge scenario.

use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::cross_domain::{
    AssetId, BridgeTransfer, CrossDomainMessage, DomainEvent, DomainEventKind, MerkleProof,
    MessageId, MessageKind,
};
use crate::domain::{DomainId, Hash32, POW_HEADER_CHAIN_ADAPTER};
use crate::settlement::{ProofVerificationError, SettlementProofVerifier, VerifiedDomainEvent};
use serde::{Deserialize, Serialize};

/// A domain event with the inclusion proof that places it under a committed
/// domain block. `expected_block_hash` is mandatory: without it a carrier
/// could pick any commitment at the `(domain, height, sequence)` tuple,
/// stale or equivocated ones included (security audit).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvenBridgeEvent {
    pub domain: DomainId,
    pub height: u64,
    pub sequence: u64,
    pub expected_block_hash: Hash32,
    pub event: DomainEvent,
    pub proof: MerkleProof,
}

/// A lock: the owner is the transaction sender.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockRequest {
    pub source_domain: DomainId,
    pub target_domain: DomainId,
    pub source_height: u64,
    pub event_index: u32,
    pub asset_id: AssetId,
    pub recipient: Address,
    pub amount: u64,
    pub expiry_height: u64,
}

/// A burn of the units held for transfer `message_id`: the burner is the
/// transfer's recipient. `expiry_height` is not zero and `recipient_eth` is
/// (see `ensure_burn_event`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BurnRequest {
    pub message_id: MessageId,
    pub domain: DomainId,
    pub domain_height: u64,
    pub event_index: u32,
    pub expiry_height: u64,
    pub recipient_eth: [u8; 20],
}

/// One bridge write. The actor of every variant is `tx.from`, already
/// signed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum BridgeTx {
    /// Register an asset against its home domain. The sender must operate
    /// that domain.
    RegisterAsset { asset_id: AssetId, domain: DomainId },
    /// Lock `amount` of the sender's balance for a transfer to `recipient`
    /// on `target_domain`.
    Lock(LockRequest),
    /// Mint against a verified lock event of the source domain. Boxed for
    /// the proof.
    Mint(Box<ProvenBridgeEvent>),
    /// Burn the units the sender holds for a transfer and emit the burn
    /// event, naming the Ethereum destination.
    BurnWithEvent(BurnRequest),
    /// Unlock against a verified burn event of the target domain. Boxed for
    /// the proof.
    Unlock(Box<ProvenBridgeEvent>),
    /// Relay a pending message with its inclusion proof against the source
    /// domain's committed event root.
    RelayProof {
        message_id: MessageId,
        source_domain: DomainId,
        proof: MerkleProof,
    },
    /// Post the sender's bond as the slashable prover bond behind `domain`'s
    /// bridge ceiling. The ceiling must already be installed, and the sender
    /// must operate the domain: there is one bond behind a ceiling, and a
    /// stranger's smallest one would keep the operator's own out.
    PostProverBond { domain: DomainId, bond_atoms: u64 },
    /// Pin the Ed25519 key whose state statements for `domain` the bonded
    /// prover answers for. Only the prover whose bond is live may pin.
    PinProver {
        domain: DomainId,
        prover_ed25519_pubkey: [u8; 32],
    },
    /// Report two statements the pinned prover key signed for the same
    /// `domain` height with different state roots: the domain's bridge flows
    /// freeze, its prover bond is slashed and the sender is paid the bounded
    /// finder reward.
    ReportDoubleRoot {
        domain: DomainId,
        domain_height: u64,
        state_root_a: [u8; 32],
        ed25519_sig_a: Vec<u8>,
        state_root_b: [u8; 32],
        ed25519_sig_b: Vec<u8>,
    },
    /// Start the exit of the sender's prover bond behind `domain`. The bond
    /// backs no new flow from here on and stays slashable for the unbonding
    /// window.
    UnbondProver { domain: DomainId },
    /// Take the sender's prover bond out from behind `domain`, once its exit
    /// has served the unbonding window. The key it pinned goes with it.
    WithdrawProverBond { domain: DomainId },
}

/// Equality by wire encoding: the payloads carry event and proof types that
/// define no equality of their own, and two bridge writes are the same write
/// when they encode to the same bytes.
impl PartialEq for BridgeTx {
    fn eq(&self, other: &Self) -> bool {
        match (bincode::serialize(self), bincode::serialize(other)) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for BridgeTx {}

/// What the executor hands the door.
pub struct BridgeTxContext {
    pub sender: Address,
    /// The fee the sender must still hold after the door has run.
    pub fee: u64,
    /// The height of the block being executed.
    pub height: u64,
    /// The chain the block belongs to.
    pub chain_id: u64,
}

/// Why a bridge transaction was refused. A refused transaction changes
/// nothing.
/// exposed for `execute_bridge_tx`: the executor's Bridge arm reports it by its message, not by name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BridgeTxError {
    #[error("only the operator of domain {0} may register its bridge assets")]
    NotTheOperator(DomainId),
    #[error("only the transfer's recipient may burn it")]
    BurnerIsNotSender,
    #[error("the sender holds {balance}, and the transfer plus the fee need {needed}")]
    Unfunded { needed: u64, balance: u64 },
    #[error("{0}")]
    Refused(String),
}

fn refused(e: impl ToString) -> BridgeTxError {
    BridgeTxError::Refused(e.to_string())
}

/// Verify that `event` is included under the commitment `(domain_id,
/// domain_height, sequence)` whose block hash is `expected_block_hash`.
/// Reads the settlement registries only.
///
/// # Errors
///
/// The verifier's refusal: an unknown commitment, a block hash mismatch, or
/// a proof that does not reach the committed event root.
pub fn verify_domain_event_proof(
    state: &AccountState,
    domain_id: DomainId,
    domain_height: u64,
    sequence: u64,
    expected_block_hash: Hash32,
    event: DomainEvent,
    proof: &MerkleProof,
) -> Result<VerifiedDomainEvent, ProofVerificationError> {
    // Check adapter-specific attestation (`for_domain`), not only `for_kind`:
    // a `ConsensusKind::PoW` domain running `bitcoin-spv-v1` attests only
    // `parent` and `tx_root`, never `event_root`.
    let Some(domain) = state.settlement.domains.get(domain_id) else {
        return Err(ProofVerificationError::MissingCommitment {
            domain_id,
            domain_height,
            sequence,
        });
    };
    if !crate::settlement::domains::CommitmentAttestation::for_domain(domain).event_root {
        return Err(ProofVerificationError::UnattestedEventRoot);
    }
    SettlementProofVerifier::verify_event_from_registry(
        &state.settlement.commitments,
        domain_id,
        domain_height,
        sequence,
        expected_block_hash,
        event,
        proof,
    )
}

/// Register a cross-domain message the bridge emitted or a domain's block
/// proved: the id must match its preimage, source and target must differ, and
/// the message must be live at `height`
/// (`CrossDomainMessage::check_live_at`).
///
/// # Errors
///
/// The rule that failed, or the registry's refusal (a duplicate id).
pub fn register_bridge_message(
    state: &mut AccountState,
    message: CrossDomainMessage,
    height: u64,
) -> Result<(), String> {
    if !message.verify_id() {
        return Err(
            "Cross-domain message ID does not match canonical preimage (potential forgery)".into(),
        );
    }
    if message.source_domain == message.target_domain {
        return Err(format!(
            "Cross-domain message source and target domains must differ (both={})",
            message.source_domain
        ));
    }
    message.check_live_at(height)?;
    state.message_registry.insert(message)
}

/// Enqueue a bridge event for the universal relayer.
pub fn enqueue_bridge_relay(
    state: &mut AccountState,
    source_event: &DomainEvent,
    message: &CrossDomainMessage,
    height: u64,
) {
    // The relayer refuses an event that does not carry this message.
    if let Err(error) =
        state
            .settlement
            .relayer
            .enqueue_relay(source_event.clone(), message, height)
    {
        tracing::error!(%error, "bridge relay enqueue refused");
    }
}

/// Register a bridge asset against an active, bridge-enabled domain.
///
/// # Errors
///
/// An unknown or closed domain, or the bridge state's refusal.
pub fn register_asset(
    state: &mut AccountState,
    asset_id: AssetId,
    domain: DomainId,
) -> Result<(), String> {
    let domain_ref = state
        .settlement
        .domains
        .get(domain)
        .ok_or_else(|| format!("Domain {domain} not found"))?;
    if !domain_ref.is_active() || !domain_ref.bridge_enabled {
        return Err(format!("Domain {domain} is not bridge-enabled"));
    }
    state
        .bridge_state
        .register_asset(asset_id, domain)
        .map_err(|e| e.to_string())
}

/// Refuse an event index another pending event of the same domain block holds.
/// A domain block has one event per index, and the fact a mint records names
/// the event by its index: of two events that share one, only the first could
/// ever be minted.
fn ensure_event_index_free(
    state: &AccountState,
    domain: DomainId,
    height: u64,
    index: u32,
) -> Result<(), String> {
    let mut queued = state.settlement.relayer.pending_of(domain, height);
    if queued.any(|relay| relay.source_event.event_index == index) {
        return Err(format!(
            "Event {index} of block {height} on domain {domain} is taken by another transfer"
        ));
    }
    Ok(())
}

/// The rules of both burn doors ([`BridgeTx::BurnWithEvent`] and the
/// `BridgeBurn` transaction) on the event a burn names: its index is free, and
/// its units cannot be stranded.
///
/// Every burn is released on the hub. No contract pays one out on Ethereum, so
/// a burn that names an Ethereum recipient is refused: its holder would give
/// the units up for a claim nobody honours. A burn also names an expiry,
/// because nothing promises the release: the domain may be frozen, its bridge
/// ceiling may be used up or gone, its finality may bind no event, or a later
/// burn of the same holder may be unlocked first and spend this one's nonce.
/// Past the expiry the units go back to the holder, who burns again.
///
/// # Errors
///
/// The rule the burn breaks.
pub(crate) fn ensure_burn_event(
    state: &AccountState,
    burn: &crate::cross_domain::bridge::BridgeBurnParams,
) -> Result<(), String> {
    ensure_event_index_free(state, burn.domain, burn.domain_height, burn.event_index)?;
    // A burn sends a message too: the dust somebody bridged over months must
    // not leave in one block and shut the way out behind it.
    if let Some(transfer) = state.bridge_state.get_transfer(&burn.message_id) {
        ensure_room_is_paid(transfer.amount.get(), state.message_registry.bridge_floor())?;
    }
    if burn.recipient_eth != [0; 20] {
        return Err("a bridge burn names no Ethereum recipient: no contract pays one, and the units are released on the hub".into());
    }
    if burn.expiry_height == 0 {
        return Err(
            "a bridge burn needs an expiry height: without one, units no unlock releases are gone"
                .into(),
        );
    }
    Ok(())
}

/// Refuse a transfer too small for the room it takes in a crowded table.
///
/// The bridge's tables are shared, addresses are free and a lock may be a few
/// atoms, so the fees of 32,768 dust locks once closed the bridge to everybody
/// for 100,000 blocks. The amount stays the sender's own; only the least one
/// rises while the table fills.
fn ensure_room_is_paid(amount: u64, floor: u64) -> Result<(), String> {
    if amount < floor {
        return Err(format!(
            "The bridge is crowded: it takes transfers of at least {floor} atoms until it empties, and this one is {amount}"
        ));
    }
    Ok(())
}

/// Maximum lock expiry window above `source_height`, matching `MAX_BURN_EXPIRY_BLOCKS`.
pub const MAX_BRIDGE_LOCK_EXPIRY_BLOCKS: u64 = 100_000;

/// Lock `amount` of the owner's balance: open the transfer, register its
/// message, debit the owner and enqueue the relay. `reserve` is what the
/// owner must still hold afterwards (the transaction fee).
///
/// # Errors
///
/// A closed domain, a zero amount, a bad expiry, an unfunded owner, or the
/// bridge state's or message registry's refusal. A refusal changes nothing.
pub fn lock(
    state: &mut AccountState,
    owner: Address,
    params: &LockRequest,
    reserve: u64,
    height: u64,
) -> Result<(BridgeTransfer, DomainEvent), String> {
    for domain_id in [params.source_domain, params.target_domain] {
        let domain = state
            .settlement
            .domains
            .get(domain_id)
            .ok_or_else(|| format!("Domain {domain_id} not found"))?;
        if !domain.is_active() || !domain.bridge_enabled {
            return Err(format!("Domain {domain_id} is not bridge-enabled"));
        }
        ensure_classical_bridge_not_stopped(state, domain_id)?;
    }
    if params.source_domain == params.target_domain {
        return Err("Bridge source and target domains must differ".into());
    }
    ensure_event_index_free(
        state,
        params.source_domain,
        params.source_height,
        params.event_index,
    )?;
    if params.amount == 0 {
        return Err("Bridge transfer amount must be non-zero".into());
    }
    // Measure the lock-expiry window strictly from the executing Budlum block
    // height (`height`), never from the caller-chosen `source_height`: the
    // pending-lock sweep compares `expiry_height` against Budlum height, so
    // measuring from an attacker-chosen `source_height` would let one lock
    // carry an unreachable expiry and strand the asset's transfer lane forever.
    if params.expiry_height <= height {
        return Err("Bridge transfer expiry must be after the current height".into());
    }
    if params.expiry_height > height.saturating_add(MAX_BRIDGE_LOCK_EXPIRY_BLOCKS) {
        return Err(format!(
            "Bridge transfer expiry exceeds the protocol window (current height {height}, expiry {}, max window {MAX_BRIDGE_LOCK_EXPIRY_BLOCKS} blocks)",
            params.expiry_height
        ));
    }
    ensure_room_is_paid(
        params.amount,
        state
            .bridge_state
            .lock_floor()
            .max(state.message_registry.bridge_floor()),
    )?;
    // The owner is debited, so the balance is checked before the transfer
    // row exists: a refusal after the insert would leave a lock that never
    // debited anyone, and the expiry sweep would refund units never locked.
    let owner_balance = state.spendable_balance(&owner);
    let needed = params
        .amount
        .checked_add(reserve)
        .ok_or_else(|| "Bridge lock amount + fee overflows u64".to_string())?;
    if owner_balance < needed {
        return Err(format!(
            "Insufficient spendable balance for bridge lock: owner has {owner_balance}, needed {needed}"
        ));
    }
    // The mint splits the relayer's fee off the amount, so a lock the fee
    // would swallow could only wait for its expiry.
    let fees = *state.registry.params();
    crate::cross_domain::bridge::split_bridge_fee(
        crate::core::money::Bud::new(params.amount),
        fees.bridge_relayer_fee_ppm,
        fees.bridge_relayer_min_fee,
    )
    .map_err(|e| e.to_string())?;
    // The message registry refusal takes the row back,
    // so the order row -> registry -> debit leaves nothing behind.
    let result = state
        .bridge_state
        .lock(
            params.source_domain,
            params.target_domain,
            params.source_height,
            params.event_index,
            params.asset_id,
            owner,
            params.recipient,
            params.amount,
            params.expiry_height,
        )
        .map_err(|e| e.to_string())?;
    if let Some(message) = result.1.message.clone() {
        let channel = (
            message.source_domain,
            message.target_domain,
            message.sender,
            message.nonce,
        );
        if let Err(e) = register_bridge_message(state, message, height) {
            state.bridge_state.unwind_lock(&result.0.message_id);
            state.bridge_state.replay.take_back(channel);
            return Err(e);
        }
    }
    let owner_account = state.get_or_create(&owner);
    owner_account.balance = owner_account.balance.saturating_sub(params.amount);
    state.mark_dirty(&owner);
    if let Some(message) = result.1.message.clone() {
        enqueue_bridge_relay(state, &result.1, &message, height);
    }
    Ok(result)
}

/// The hub finality gate of a bridge value door: the hub checkpoint that
/// recorded the source commitment must be LDF-final before value moves on
/// it. A commitment the registry holds no acceptance height for was
/// recorded at genesis.
fn ensure_source_commitment_final(
    state: &AccountState,
    action: crate::consensus::universal_finality::GatedAction,
    proven: &ProvenBridgeEvent,
) -> Result<(), String> {
    let recorded = state
        .settlement
        .commitments
        .accepted_height(proven.domain, proven.height, proven.sequence)
        .unwrap_or(0);
    crate::settlement::hub_gate::admit(state, action, recorded).map_err(|e| {
        format!(
            "Bridge value door waits for hub finality of the commitment recorded at {recorded}: {e}"
        )
    })
}

/// Mint against a verified lock event: the recipient receives the transfer
/// amount less the relayer fee, and `relayer` receives the fee. Both come
/// from the arriving asset, which is what lets a user bridge into Budlum
/// without holding any $BUD yet.
///
/// `BridgeTx::Mint` and `BridgeTx::RelayProof` both come here: the one brings
/// the event, the other names it by its message.
///
/// # Errors
///
/// A closed or unsettled source domain, a proof the verifier refuses, an
/// event that is not this transfer's lock, or a credit that does not fit its
/// balance. Every check runs before the bridge state moves.
pub(crate) fn mint_from_verified_event(
    state: &mut AccountState,
    proven: &ProvenBridgeEvent,
    relayer: Address,
    height: u64,
) -> Result<(), String> {
    let fact = lock_fact(state, proven, height)?;
    let proof_hash = crate::cross_domain::relayer::proof_hash(&proven.proof)?;
    let source_domain = proven.domain;
    let source_height = proven.height;
    // PoW mint is enabled only for domains whose commitments were verified
    // by the bounded header-chain adapter. Legacy self-declared PoW proofs
    // stay readable but can never authorize supply creation.
    let domain = state
        .settlement
        .domains
        .get(source_domain)
        .ok_or_else(|| format!("Unknown bridge source domain {source_domain}"))?;
    if matches!(domain.kind, crate::domain::types::ConsensusKind::PoW)
        && domain.finality_adapter != POW_HEADER_CHAIN_ADAPTER
    {
        return Err("Bridge mint from PoW domains requires pow-header-chain-v1 finality".into());
    }
    if !domain.bridge_enabled {
        return Err(format!("Bridge mint disabled for domain {source_domain}"));
    }
    crate::settlement::finality_gate::enforce_domain_not_refuted(
        &state.settlement,
        height,
        crate::settlement::finality_gate::ValueGate::BridgeMint,
        source_domain,
    )
    .map_err(|e| e.to_string())?;
    crate::settlement::finality_gate::enforce_sentry_circuit_clear(
        &state.bridge_state.consensus_sentry,
        crate::settlement::finality_gate::ValueGate::BridgeMint,
        source_domain,
    )
    .map_err(|e| e.to_string())?;
    ensure_domain_class_intake(state, source_domain, source_height)?;
    // A finalized proof may arrive out of order and be staged in the
    // commitment registry; bridge verification may not consume it until the
    // domain's parent-linked chain has actually advanced past it.
    if source_height > domain.last_committed_height {
        return Err(format!(
            "Bridge source commitment at height {source_height} is not on the applied domain chain (tip {})",
            domain.last_committed_height
        ));
    }
    ensure_source_commitment_final(
        state,
        crate::consensus::universal_finality::GatedAction::BridgeMint,
        proven,
    )?;

    // A transaction that names the lock event's fact (verified once, by
    // whoever proved it first) needs no Merkle path of its own.
    let verified = match fact_backed_event(state, proven) {
        Some(verified) => verified,
        None => verify_domain_event_proof(
            state,
            source_domain,
            source_height,
            proven.sequence,
            proven.expected_block_hash,
            proven.event.clone(),
            &proven.proof,
        )
        .map_err(|e| e.to_string())?,
    };

    if verified.event.kind != DomainEventKind::BridgeLocked {
        return Err("Verified event is not a bridge lock event".into());
    }
    let verified_event_hash = verified.event.leaf_hash();
    let message = verified
        .event
        .message
        .clone()
        .ok_or_else(|| "Verified bridge lock event is missing message".to_string())?;
    if message.kind != MessageKind::BridgeLock {
        return Err("Verified event message is not a bridge lock message".into());
    }
    if !message.verify_id() {
        return Err("Verified bridge lock message id is invalid".into());
    }
    if verified.event.payload_hash != message.payload_hash {
        return Err("Verified bridge event payload hash mismatch".into());
    }
    if let Some(expected_event_hash) = state.bridge_state.source_event_hash(&message.message_id) {
        if expected_event_hash != verified_event_hash {
            return Err("Verified bridge source event hash mismatch".into());
        }
    }

    // Amounts and credits are settled before the bridge state moves: after
    // `mint` the replay id is spent and the transfer reads as minted, so a
    // refusal there would consume the lock and credit nothing.
    let transfer = state
        .bridge_state
        .get_transfer(&message.message_id)
        .ok_or_else(|| "Unknown bridge transfer for mint".to_string())?
        .clone();
    let params = *state.registry.params();
    let (final_amount, fee) = crate::cross_domain::bridge::split_bridge_fee(
        transfer.amount,
        params.bridge_relayer_fee_ppm,
        params.bridge_relayer_min_fee,
    )
    .map_err(|e| e.to_string())?;
    // Lock-and-mint is not the primary value path: it opens for a source
    // domain only once that domain's ceiling is installed (a two-lane
    // governance decision, `InstallBridgeCeiling`), on every chain. Without
    // it the mint is refused, internal and external domains alike.
    state
        .bridge_state
        .economic_guard
        .ensure_domain_configured(message.source_domain)
        .map_err(|e| {
            format!("Bridge mint closed until the source domain's ceiling is installed: {e}")
        })?;
    ensure_relay_credits_fit(
        state,
        (transfer.recipient, final_amount.get()),
        (relayer, fee.get()),
    )?;

    if let Some(finality_cert) = state.settlement.universal_finality_certificate(height) {
        state
            .bridge_state
            .mint_with_certificate(&message, height, &finality_cert)
            .map_err(|e| e.to_string())?;
    } else {
        state
            .bridge_state
            .mint(&message, height)
            .map_err(|e| e.to_string())?;
    }
    // The two legs are the units the lock took from its owner: the bridge
    // held them until the transfer read as minted.
    state
        .try_add_balance(&transfer.recipient, final_amount.get())
        .map_err(|e| format!("Bridge mint (recipient): {e}"))?;
    state
        .try_add_balance(&relayer, fee.get())
        .map_err(|e| format!("Bridge mint fee (relayer): {e}"))?;
    // The lock event is a value-creating fact: its mint uses it up.
    if let Some(fact) = fact {
        let id = fact.id();
        state
            .settlement
            .facts
            .record(fact, relayer, height, None)
            .and_then(|_| state.settlement.consume_fact(&id, height))
            .map_err(|e| e.to_string())?;
    }
    state
        .settlement
        .relayer
        .note_carried(&message.message_id, relayer, proof_hash, height);
    Ok(())
}

/// The lock event of `proven` as the Fact Ledger vouches for it: `Some`
/// when the transaction carries the event's fact, the fact is live, and it
/// names this event under the commitment `proven` points at.
fn fact_backed_event(
    state: &AccountState,
    proven: &ProvenBridgeEvent,
) -> Option<crate::settlement::proof_verifier::VerifiedDomainEvent> {
    let id = crate::settlement::binding_proof::lock_event_fact_id(
        proven.domain,
        proven.height,
        proven.event.event_index,
    );
    if !state.tx_facts.contains(&id) {
        return None;
    }
    let record = state
        .settlement
        .usable_fact(&id, state.current_block_height)
        .ok()?;
    let commitment =
        state
            .settlement
            .commitments
            .get(proven.domain, proven.height, proven.sequence)?;
    (commitment.domain_block_hash == proven.expected_block_hash
        && proven.event.domain_id == proven.domain
        && proven.event.domain_height == proven.height
        && record.fact.value_hash == proven.event.leaf_hash()
        && record.fact.finality_ref == commitment.leaf_hash())
    .then(|| crate::settlement::proof_verifier::VerifiedDomainEvent {
        commitment: commitment.clone(),
        event: proven.event.clone(),
    })
}

/// The fact a mint consumes: the lock event under its commitment. Checked
/// before the mint, so a refusal changes nothing: a live record must name
/// the same value and must not be consumed. `None` when the domain or the
/// commitment is unknown: the mint itself refuses then, with its own reason.
fn lock_fact(
    state: &AccountState,
    proven: &ProvenBridgeEvent,
    height: u64,
) -> Result<Option<crate::settlement::registries::Fact>, String> {
    let Some(domain) = state.settlement.domains.get(proven.domain) else {
        return Ok(None);
    };
    let Some(commitment) =
        state
            .settlement
            .commitments
            .get(proven.domain, proven.height, proven.sequence)
    else {
        return Ok(None);
    };
    let fact = crate::settlement::registries::Fact {
        domain: proven.domain,
        height: proven.height,
        kind: crate::settlement::registries::FactKind::Event,
        subject: crate::settlement::binding_proof::event_subject(proven.event.event_index),
        value_hash: proven.event.leaf_hash(),
        finality_ref: commitment.leaf_hash(),
        guarantee: state.settlement.domain_guarantee(
            proven.domain,
            proven.height,
            crate::consensus::universal_finality::FinalityGuarantee::for_domain(domain),
        ),
    };
    if let Some(record) = state.settlement.facts.live(&fact.id(), height) {
        if record.consumed {
            return Err("the lock event's fact was consumed already".into());
        }
        if record.fact.value_hash != fact.value_hash
            || record.fact.finality_ref != fact.finality_ref
        {
            return Err("the lock event's fact is recorded with another value".into());
        }
    }
    Ok(Some(fact))
}

/// The domain a burn happens on is registered, active, carries the bridge and
/// is not stopped by the quantum alarm. A burn on a domain that left the
/// registry could never be proven: it would only hold the units until its
/// expiry.
///
/// # Errors
///
/// The rule that fails.
pub(crate) fn ensure_burn_domain_open(
    state: &AccountState,
    domain_id: DomainId,
) -> Result<(), String> {
    let domain = state
        .settlement
        .domains
        .get(domain_id)
        .ok_or_else(|| format!("Bridge burn domain {domain_id} is not registered"))?;
    if domain.status != crate::domain::types::DomainStatus::Active {
        return Err(format!(
            "Bridge burn domain {domain_id} is not active (status={:?})",
            domain.status
        ));
    }
    if !domain.bridge_enabled {
        return Err(format!("Bridge burn disabled for domain {domain_id}"));
    }
    ensure_classical_bridge_not_stopped(state, domain_id)
}

/// Burn the units the transfer's recipient holds and emit the burn event.
/// `reserve` is what the burner must still hold afterwards (the fee).
///
/// # Errors
///
/// An unknown transfer, an unfunded burner, or the bridge state's or
/// message registry's refusal. A refusal changes nothing.
pub fn burn_with_event(
    state: &mut AccountState,
    request: &BurnRequest,
    reserve: u64,
    height: u64,
) -> Result<DomainEvent, String> {
    // Without an expiry the burn is refused below; one that is given must
    // still be live.
    if request.expiry_height != 0 && request.expiry_height <= height {
        return Err(format!(
            "Bridge burn expiry must be above current block height (current {height}, expiry {})",
            request.expiry_height
        ));
    }
    if request.expiry_height
        > height.saturating_add(crate::cross_domain::bridge::MAX_BURN_EXPIRY_BLOCKS)
    {
        return Err(format!(
            "Bridge burn expiry exceeds the protocol window (current height {height}, expiry {}, max window {} blocks)",
            request.expiry_height,
            crate::cross_domain::bridge::MAX_BURN_EXPIRY_BLOCKS
        ));
    }
    ensure_burn_domain_open(state, request.domain)?;
    let burn = crate::cross_domain::bridge::BridgeBurnParams {
        message_id: request.message_id,
        domain: request.domain,
        domain_height: request.domain_height,
        event_index: request.event_index,
        expiry_height: request.expiry_height,
        recipient_eth: request.recipient_eth,
    };
    ensure_burn_event(state, &burn)?;
    let message_id = request.message_id;
    // Burn is the debit half of mint. The recipient
    // holds what the mint credited to it - the amount less the relayer fee -
    // so that is what the burn takes back before the row flips.
    let transfer = state
        .bridge_state
        .get_transfer(&message_id)
        .cloned()
        .ok_or_else(|| "Unknown bridge transfer".to_string())?;
    let params = *state.registry.params();
    let (held, _relayer_fee) = crate::cross_domain::bridge::split_bridge_fee(
        transfer.amount,
        params.bridge_relayer_fee_ppm,
        params.bridge_relayer_min_fee,
    )
    .map_err(|e| e.to_string())?;
    let amount = held.get();
    let burner = transfer.recipient;
    // A burn involves two domains: the one it happens on (checked above)
    // and the one its units are released on, the lock's source. The alarm's
    // stop covers both, as it does for a lock.
    ensure_classical_bridge_not_stopped(state, transfer.source_domain)?;
    let burner_balance = state.spendable_balance(&burner);
    let needed = amount
        .checked_add(reserve)
        .ok_or_else(|| "Bridge burn amount + fee overflows u64".to_string())?;
    if burner_balance < needed {
        return Err(format!(
            "Insufficient spendable balance for bridge burn: burner has {burner_balance}, needed {needed}"
        ));
    }
    let event = crate::cross_domain::bridge::burn_and_register(state, &burn, |state, message| {
        register_bridge_message(state, message, height)
    })?;
    let burner_account = state.get_or_create(&burner);
    burner_account.balance = burner_account.balance.saturating_sub(amount);
    state.mark_dirty(&burner);
    state.bridge_state.record_burn_debit(&message_id, held);
    if let Some(message) = event.message.clone() {
        enqueue_bridge_relay(state, &event, &message, height);
    }
    Ok(event)
}

/// Unlock against a verified burn event: the owner receives back exactly
/// the units the burn debited. `BridgeTx::Unlock` and `BridgeTx::RelayProof`
/// both come here; `carrier` is who sent the proof.
///
/// # Errors
///
/// A proof the verifier refuses, an event that is not this transfer's
/// burn, a transfer with no recorded debit, or a balance overflow. Every
/// check runs before the bridge state moves.
pub(crate) fn unlock_from_verified_event(
    state: &mut AccountState,
    proven: &ProvenBridgeEvent,
    carrier: Address,
    height: u64,
) -> Result<(), String> {
    let proof_hash = crate::cross_domain::relayer::proof_hash(&proven.proof)?;
    let domain = state
        .settlement
        .domains
        .get(proven.domain)
        .ok_or_else(|| format!("Bridge target domain {} is not registered", proven.domain))?;
    if !domain.bridge_enabled {
        return Err(format!(
            "Bridge unlock disabled for domain {}",
            proven.domain
        ));
    }
    crate::settlement::finality_gate::enforce_domain_not_refuted(
        &state.settlement,
        height,
        crate::settlement::finality_gate::ValueGate::BridgeUnlock,
        proven.domain,
    )
    .map_err(|e| e.to_string())?;
    crate::settlement::finality_gate::enforce_sentry_circuit_clear(
        &state.bridge_state.consensus_sentry,
        crate::settlement::finality_gate::ValueGate::BridgeUnlock,
        proven.domain,
    )
    .map_err(|e| e.to_string())?;
    ensure_domain_class_intake(state, proven.domain, proven.height)?;
    // A finalized commitment may arrive out of order and sit staged in the
    // commitment registry until its parent chain links up; bridge unlock may
    // not consume it before `last_committed_height` reaches `proven.height`.
    if proven.height > domain.last_committed_height {
        return Err(format!(
            "Bridge target commitment at height {} is not on the applied domain chain (tip {})",
            proven.height, domain.last_committed_height
        ));
    }

    let verified = verify_domain_event_proof(
        state,
        proven.domain,
        proven.height,
        proven.sequence,
        proven.expected_block_hash,
        proven.event.clone(),
        &proven.proof,
    )
    .map_err(|e| e.to_string())?;

    if verified.event.kind != DomainEventKind::BridgeBurned {
        return Err("Verified event is not a bridge burn event".into());
    }
    let message = verified
        .event
        .message
        .clone()
        .ok_or_else(|| "Verified bridge burn event is missing message".to_string())?;
    if message.kind != MessageKind::BridgeBurn {
        return Err("Verified event message is not a bridge burn message".into());
    }
    if !message.verify_id() {
        return Err("Verified bridge burn message id is invalid".into());
    }
    if verified.event.payload_hash != message.payload_hash {
        return Err("Verified bridge burn event payload hash mismatch".into());
    }

    let transfer_id = message
        .correlation_id
        .ok_or_else(|| "Verified bridge burn message is missing correlation id".to_string())?;
    let transfer = state
        .bridge_state
        .verify_burn_message_matches_transfer(&transfer_id, &message)
        .map_err(|e| e.to_string())?;
    crate::cross_domain::bridge::check_burn_matches_lock_domain(
        transfer.source_domain,
        message.target_domain,
    )
    .map_err(|e| e.to_string())?;
    // Credit the exact units the burn debited, never a fresh split from
    // live fee parameters.
    if transfer.burned_amount == 0 {
        return Err("Bridge burn recorded no debit for this transfer".into());
    }
    // The bridge lets go of what it holds: a release. Measured with
    // everything the domain moved in this window, so that an amount in parts
    // waits for what the whole of it waits for.
    let moved = state
        .bridge_state
        .economic_guard
        .window_flow(proven.domain, height)
        .saturating_add(u128::from(transfer.amount.get()));
    let returned = transfer.burned_amount;
    let owner = transfer.owner;
    ensure_source_commitment_final(
        state,
        crate::consensus::universal_finality::GatedAction::release_of(moved),
        proven,
    )?;
    state
        .get_balance(&owner)
        .checked_add(returned)
        .ok_or_else(|| "Bridge unlock (owner credit) would overflow".to_string())?;
    if state.external_roots.contains_key(&message.source_domain) {
        state
            .bridge_state
            .economic_guard
            .ensure_domain_configured(message.source_domain)
            .map_err(|e| e.to_string())?;
    }

    state
        .bridge_state
        .check_burn_message_processable(&message, height)
        .map_err(|e| e.to_string())?;
    if let Some(finality_cert) = state.settlement.universal_finality_certificate(height) {
        state
            .bridge_state
            .unlock_with_certificate(transfer_id, message.source_domain, height, &finality_cert)
            .map_err(|e| e.to_string())?;
    } else {
        state
            .bridge_state
            .unlock(transfer_id, message.source_domain, height)
            .map_err(|e| e.to_string())?;
    }
    state
        .bridge_state
        .record_burn_message_processed(&message, height)
        .map_err(|e| e.to_string())?;
    state
        .try_add_balance(&owner, returned)
        .map_err(|e| format!("Bridge unlock (owner credit): {e}"))?;
    state
        .settlement
        .relayer
        .note_carried(&message.message_id, carrier, proof_hash, height);
    Ok(())
}

/// Relay a pending message: mint or unlock against the event the queue holds
/// for it, as the door that brings the event itself does.
///
/// # Errors
///
/// No pending relay, no committed block that carries it, or the refusal of
/// the mint or the unlock. A refusal changes nothing.
pub fn submit_relay_proof(
    state: &mut AccountState,
    message_id: MessageId,
    relayer: Address,
    proof: &MerkleProof,
    source_domain: DomainId,
    height: u64,
) -> Result<(), String> {
    let proven = pending_event(state, message_id, proof, source_domain)?;
    match proven.event.kind {
        DomainEventKind::BridgeLocked => mint_from_verified_event(state, &proven, relayer, height),
        DomainEventKind::BridgeBurned => {
            unlock_from_verified_event(state, &proven, relayer, height)
        }
        _ => Err(format!(
            "a relay moves a lock or a burn, not {:?}",
            proven.event.kind
        )),
    }
}

/// The event the queue holds for `message_id`, under the commitment of the
/// block that carries it.
///
/// # Errors
///
/// No pending relay, another source domain, no commitment at the event's
/// height, or two different ones.
fn pending_event(
    state: &AccountState,
    message_id: MessageId,
    proof: &MerkleProof,
    source_domain: DomainId,
) -> Result<ProvenBridgeEvent, String> {
    let pending = state
        .settlement
        .relayer
        .pending_relay(&message_id)
        .ok_or_else(|| format!("no pending relay for message {}", hex::encode(message_id)))?;
    let event = &pending.source_event;
    if event.domain_id != source_domain {
        return Err(format!(
            "pending relay originates from domain {}, not caller-supplied domain {source_domain}",
            event.domain_id
        ));
    }
    let height = event.domain_height;
    let mut at_height = state
        .settlement
        .commitments
        .at_height(source_domain, height);
    let commitment = at_height.next().ok_or_else(|| {
        format!("No committed event root for domain {source_domain} at height {height}")
    })?;
    let ambiguous = at_height.any(|other| {
        other.domain_block_hash != commitment.domain_block_hash
            || other.event_root != commitment.event_root
    });
    if ambiguous {
        return Err(format!(
            "conflicting commitments recorded for domain {source_domain} at height {height}; refusing ambiguous relay"
        ));
    }
    Ok(ProvenBridgeEvent {
        domain: source_domain,
        height,
        sequence: commitment.sequence,
        expected_block_hash: commitment.domain_block_hash,
        event: event.clone(),
        proof: proof.clone(),
    })
}

/// Check that two credits fit in their balances. When both go to the same
/// account the two amounts are added first.
fn ensure_relay_credits_fit(
    state: &AccountState,
    first: (Address, u64),
    second: (Address, u64),
) -> Result<(), String> {
    let overflow = || "Bridge relay credit would overflow an account balance".to_string();
    if first.0 == second.0 {
        state
            .get_balance(&first.0)
            .checked_add(first.1)
            .and_then(|total| total.checked_add(second.1))
            .ok_or_else(overflow)?;
    } else {
        state
            .get_balance(&first.0)
            .checked_add(first.1)
            .ok_or_else(overflow)?;
        state
            .get_balance(&second.0)
            .checked_add(second.1)
            .ok_or_else(overflow)?;
    }
    Ok(())
}

/// Refuse a new lock or burn that involves a classical-class domain once the
/// quantum alarm has stopped classical intake (Restrict and above). Value
/// started now could only arrive through a door the alarm already shut, so
/// it is not started. The class is read as [`ensure_domain_class_intake`]
/// reads it.
pub(crate) fn ensure_classical_bridge_not_stopped(
    state: &AccountState,
    domain_id: DomainId,
) -> Result<(), String> {
    use crate::crypto::facts::QuantumClass;
    use crate::security::alarm_effects::{classical_intake, ClassicalIntake};
    let Some(domain) = state.settlement.domains.get(domain_id) else {
        return Ok(());
    };
    let class = state.settlement.domains.quantum_class(domain);
    if class == QuantumClass::Classical
        && classical_intake(state.settlement.quantum.alarm()) == ClassicalIntake::Stopped
    {
        return Err(format!(
            "the quantum alarm has stopped classical-class bridge operations on domain {domain_id}"
        ));
    }
    Ok(())
}

/// The quantum-alarm intake rule for a bridge door. The class of the source
/// domain is the one its finality adapter observed, never one a proof claims;
/// a domain nothing has been observed for falls back to the class its
/// consensus kind implies. Non-active (e.g. Isolate-frozen) domains are
/// refused outright, Watch holds classical-class sources from the Budlum
/// height their commitment was accepted at, and Restrict / Isolate stops them.
fn ensure_domain_class_intake(
    state: &AccountState,
    domain_id: DomainId,
    domain_height: u64,
) -> Result<(), String> {
    use crate::crypto::facts::QuantumClass;
    use crate::security::alarm_effects::{classical_intake, ClassicalIntake};
    let domain = state
        .settlement
        .domains
        .get(domain_id)
        .ok_or_else(|| format!("Unknown bridge domain {domain_id}"))?;
    if domain.status != crate::domain::DomainStatus::Active {
        return Err(format!(
            "Bridge domain {domain_id} is not active (status={:?})",
            domain.status
        ));
    }
    let class = state.settlement.domains.quantum_class(domain);
    if class != QuantumClass::Classical {
        return Ok(());
    }
    match classical_intake(state.settlement.quantum.alarm()) {
        ClassicalIntake::Open => Ok(()),
        ClassicalIntake::Stopped => Err(format!(
            "the quantum alarm has stopped the intake of classical-class value from domain {domain_id}"
        )),
        ClassicalIntake::Wait(blocks) => {
            let anchored_at = state
                .settlement
                .commitments
                .earliest_accepted_height(domain_id, domain_height)
                .ok_or_else(|| {
                    format!(
                        "classical-class bridge event from domain {domain_id} is held by the quantum alarm: its commitment is not anchored on Budlum"
                    )
                })?;
            let ready = anchored_at.saturating_add(blocks);
            if state.current_block_height < ready {
                return Err(format!(
                    "classical-class bridge event from domain {domain_id} is held by the quantum alarm until height {ready} (anchored at {anchored_at})"
                ));
            }
            Ok(())
        }
    }
}

/// Configure or update the adaptive escrow ceiling and optional prover bond
/// guarding bridge flows for `domain_id`.
///
/// # Errors
///
/// Returns an error string when `policy` violates protocol bounds, when the
/// new bond names an address other than `caller`, or when a recorded bond
/// held by someone else would be displaced or released.
pub(crate) fn configure_domain_economic_guard(
    state: &mut AccountState,
    caller: &Address,
    domain_id: DomainId,
    policy: crate::cross_domain::economic_guard::DomainCeilingPolicy,
    prover_bond: Option<crate::cross_domain::external::prover::ProverBond>,
) -> Result<(), String> {
    // The bond is spendable balance moved into slashable escrow: only its
    // owner may pledge it, and only the recorded owner may displace or
    // release what is already locked. Without these two checks any caller
    // could escrow a stranger's balance or evict a domain's live backing.
    if let Some(bond) = &prover_bond {
        if bond.prover != *caller {
            return Err("Bridge economic guard bond must pledge the caller's own balance".into());
        }
    }
    let prior_bond = state
        .bridge_state
        .economic_guard
        .record(domain_id)
        .and_then(|r| r.prover_bond.as_ref())
        .map(|b| (b.prover, b.live_atoms()));
    if let Some((old_prover, old_atoms)) = prior_bond {
        if old_atoms > 0 && old_prover != *caller {
            return Err("Only the recorded bond owner may displace or release its bond".into());
        }
    }
    let new_bond_spec = match &prover_bond {
        None => None,
        Some(b) => {
            let live = u64::try_from(b.live_atoms())
                .map_err(|_| "Prover bond exceeds u64 escrow representation".to_string())?;
            Some((b.prover, live))
        }
    };
    let guard_before = state.bridge_state.economic_guard.clone();
    state
        .bridge_state
        .economic_guard
        .reconfigure_domain(domain_id, policy, prover_bond, state.current_block_height)
        .map_err(|e| e.to_string())?;

    if let Some((old_prover, old_atoms)) = prior_bond {
        if old_atoms > 0 {
            let old_u64 = if let Ok(v) = u64::try_from(old_atoms) {
                v
            } else {
                state.bridge_state.economic_guard = guard_before;
                return Err("Existing prover bond exceeds u64 escrow representation".into());
            };
            if let Err(err) = state.release_external_bond(&old_prover, old_u64) {
                state.bridge_state.economic_guard = guard_before;
                return Err(format!("Bridge economic guard bond release: {err}"));
            }
        }
    }
    if let Some((new_prover, new_u64)) = new_bond_spec {
        if new_u64 > 0 {
            if let Err(err) = state.lock_external_bond(&new_prover, new_u64) {
                if let Some((old_prover, old_atoms)) = prior_bond {
                    if let Ok(old_u64) = u64::try_from(old_atoms) {
                        if old_u64 > 0 {
                            let _ = state.lock_external_bond(&old_prover, old_u64);
                        }
                    }
                }
                state.bridge_state.economic_guard = guard_before;
                return Err(format!("Bridge economic guard bond lock: {err}"));
            }
        }
    }
    Ok(())
}

/// Verify permissionless contradiction or equivocation evidence against a
/// guarded bridge domain, freeze its bridge flows without any admin key, slash
/// its attached prover bond, and credit the challenger's bounded reward.
///
/// # Errors
///
/// Returns an error string if verification fails, the evidence was already
/// consumed, or crediting `challenger` would overflow `u64`.
pub(crate) fn report_bridge_contradiction(
    state: &mut AccountState,
    domain_id: DomainId,
    evidence: &crate::cross_domain::economic_guard::ContradictionEvidence,
    challenger: Address,
    height: u64,
) -> Result<crate::cross_domain::economic_guard::ContradictionOutcome, String> {
    let guard_before = state.bridge_state.economic_guard.clone();
    let outcome = state
        .bridge_state
        .economic_guard
        .submit_contradiction(domain_id, evidence, challenger, height)
        .map_err(|e| e.to_string())?;
    if outcome.slashed_bond_atoms > 0 {
        let Some(prover) = outcome.slashed_prover else {
            state.bridge_state.economic_guard = guard_before;
            return Err("Slashed bond outcome missing prover address".into());
        };
        let slashed_u64 = if let Ok(v) = u64::try_from(outcome.slashed_bond_atoms) {
            v
        } else {
            state.bridge_state.economic_guard = guard_before;
            return Err("Slashed bond exceeds u64 escrow representation".into());
        };
        let reward_u64 = if let Ok(v) = u64::try_from(outcome.challenger_reward_atoms) {
            v
        } else {
            state.bridge_state.economic_guard = guard_before;
            return Err("Challenger reward exceeds u64 escrow representation".into());
        };
        if let Err(err) = state.slash_external_bond(&prover, slashed_u64, reward_u64, &challenger) {
            state.bridge_state.economic_guard = guard_before;
            return Err(format!("Bridge contradiction bond slash: {err}"));
        }
    }
    Ok(outcome)
}

/// Bind `state.bridge_state.economic_guard` to `chain_id`'s fail-closed policy
/// mode: strict mandatory domain policies on mainnet (`45260`) and public
/// testnet (`45261`), permissive internal-domain mode on local devnets.
///
/// WIRING: production chain-mode configuration helper pairing
/// [`crate::cross_domain::economic_guard::BridgeEconomicGuard::for_chain_id`]
/// with consensus-committed bridge state.
pub fn enable_chain_economic_guard_mode(state: &mut AccountState, chain_id: u64) -> bool {
    let strict = crate::cross_domain::economic_guard::BridgeEconomicGuard::for_chain_id(chain_id)
        .requires_configured_domains();
    state
        .bridge_state
        .economic_guard
        .set_require_configured_domains(strict);
    strict
}

/// Test support: install a work-backed bridge ceiling for `domain`, the
/// state an `InstallBridgeCeiling` decision leaves, so a test that is about
/// another part of the mint path can open lock-and-mint for its domain.
#[cfg(test)]
pub(crate) fn install_test_ceiling(state: &mut AccountState, domain: DomainId) {
    use crate::cross_domain::economic_guard::DomainCeilingPolicy;
    use crate::cross_domain::external::spec::SecurityBacking;
    state
        .bridge_state
        .economic_guard
        .configure_domain(
            domain,
            DomainCeilingPolicy {
                backing: SecurityBacking::Work { difficulty_bits: 1 },
                work_window_cap_atoms: u128::from(u64::MAX),
                min_work_difficulty_bits: 0,
                window_blocks: 100,
                ..DomainCeilingPolicy::default()
            },
            None,
        )
        .expect("a test ceiling is within the bounds");
}

/// Apply one bridge write to `state`.
///
/// # Errors
///
/// The [`BridgeTxError`] that names the failed check.
pub fn execute_bridge_tx(
    state: &mut AccountState,
    ctx: &BridgeTxContext,
    tx: &BridgeTx,
) -> Result<(), BridgeTxError> {
    match tx {
        BridgeTx::RegisterAsset { asset_id, domain } => {
            let operator = state
                .settlement
                .domains
                .get(*domain)
                .ok_or_else(|| refused(format!("Domain {domain} not found")))?
                .operator;
            if operator != Some(ctx.sender) {
                return Err(BridgeTxError::NotTheOperator(*domain));
            }
            // Public registrations live in a domain namespace. Existing
            // legacy rows remain readable, but no operator can occupy the id
            // another domain will need: the first four bytes unambiguously
            // name the declaring domain.
            if !asset_id.is_namespaced_for(*domain) {
                return Err(refused(format!(
                    "a bridge asset id must be namespaced by its declaring domain: \
                     the id names domain {}, the transaction declares domain {domain}",
                    asset_id.namespace_domain()
                )));
            }
            register_asset(state, *asset_id, *domain).map_err(refused)
        }
        BridgeTx::Lock(request) => {
            let balance = state.spendable_balance(&ctx.sender);
            let needed = request
                .amount
                .checked_add(ctx.fee)
                .ok_or_else(|| refused("Bridge lock amount + fee overflows u64"))?;
            if balance < needed {
                return Err(BridgeTxError::Unfunded { needed, balance });
            }
            lock(state, ctx.sender, request, ctx.fee, ctx.height)
                .map(|_| ())
                .map_err(refused)
        }
        BridgeTx::Mint(proven) => {
            mint_from_verified_event(state, proven, ctx.sender, ctx.height).map_err(refused)?;
            state.note_useful_carriage();
            Ok(())
        }
        BridgeTx::BurnWithEvent(request) => {
            let recipient = state
                .bridge_state
                .get_transfer(&request.message_id)
                .ok_or_else(|| refused("Unknown bridge transfer"))?
                .recipient;
            if recipient != ctx.sender {
                return Err(BridgeTxError::BurnerIsNotSender);
            }
            burn_with_event(state, request, ctx.fee, ctx.height)
                .map(|_| ())
                .map_err(refused)
        }
        BridgeTx::Unlock(proven) => {
            unlock_from_verified_event(state, proven, ctx.sender, ctx.height).map_err(refused)?;
            state.note_useful_carriage();
            Ok(())
        }
        BridgeTx::RelayProof {
            message_id,
            source_domain,
            proof,
        } => {
            submit_relay_proof(
                state,
                *message_id,
                ctx.sender,
                proof,
                *source_domain,
                ctx.height,
            )
            .map_err(refused)?;
            state.note_useful_carriage();
            Ok(())
        }
        BridgeTx::PostProverBond { domain, bond_atoms } => {
            post_prover_bond(state, &ctx.sender, *domain, *bond_atoms).map_err(refused)
        }
        BridgeTx::PinProver {
            domain,
            prover_ed25519_pubkey,
        } => pin_prover(state, &ctx.sender, *domain, *prover_ed25519_pubkey).map_err(refused),
        BridgeTx::ReportDoubleRoot {
            domain,
            domain_height,
            state_root_a,
            ed25519_sig_a,
            state_root_b,
            ed25519_sig_b,
        } => {
            if ed25519_sig_a.len() != 64 || ed25519_sig_b.len() != 64 {
                return Err(refused(
                    "a double-root report carries two 64-byte signatures",
                ));
            }
            let evidence = crate::cross_domain::economic_guard::ContradictionEvidence::SignedProverDoubleRoot {
                domain_height: *domain_height,
                state_root_a: *state_root_a,
                ed25519_sig_a: ed25519_sig_a.clone(),
                state_root_b: *state_root_b,
                ed25519_sig_b: ed25519_sig_b.clone(),
            };
            report_bridge_contradiction(state, *domain, &evidence, ctx.sender, ctx.height)
                .map(|_| ())
                .map_err(refused)
        }
        BridgeTx::UnbondProver { domain } => {
            let epoch = state.epoch_index;
            state
                .bridge_state
                .economic_guard
                .begin_bond_exit(*domain, &ctx.sender, epoch)
                .map_err(refused)
        }
        BridgeTx::WithdrawProverBond { domain } => {
            withdraw_prover_bond(state, &ctx.sender, *domain).map_err(refused)
        }
    }
}

/// The body of `BridgeTx::PostProverBond`: escrow `bond_atoms` of `prover`'s
/// balance as the slashable bond behind the ceiling governance installed for
/// `domain`. The installed policy is kept as it is.
fn post_prover_bond(
    state: &mut AccountState,
    prover: &Address,
    domain: DomainId,
    bond_atoms: u64,
) -> Result<(), String> {
    if bond_atoms == 0 {
        return Err("a zero prover bond backs nothing".into());
    }
    // There is one bond behind a ceiling and a live one is not displaced, so
    // an open seat would go to whoever puts a single atom in it first, and
    // the domain would carry no value for as long as they liked.
    let operator = state
        .settlement
        .domains
        .get(domain)
        .and_then(|d| d.operator);
    if operator != Some(*prover) {
        return Err(format!(
            "only the operator of domain {domain} may back its bridge ceiling"
        ));
    }
    let record = state
        .bridge_state
        .economic_guard
        .record(domain)
        .ok_or_else(|| format!("domain {domain} has no bridge ceiling to back"))?;
    let mut policy = record.policy.clone();
    // A pinned key answers for the prover that pinned it. When a different
    // prover takes the domain over, the old pin no longer names anyone who
    // can be slashed, and the new prover pins its own.
    if record.prover_bond.as_ref().map(|b| b.prover) != Some(*prover) {
        policy.prover_ed25519_pubkey = None;
    }
    let ceiling_atoms = crate::cross_domain::economic_guard::effective_ceiling_atoms(record);
    // The prover's own standing bond is only ever topped up here. Posting a
    // smaller one, or reposting over a bond that has begun to leave, would
    // release escrow at once and skip the unbonding window the evidence
    // window rests on; a reduction leaves through that window.
    let own_prior = record
        .prover_bond
        .as_ref()
        .filter(|b| b.prover == *prover && b.live_atoms() > 0);
    if let Some(prior) = own_prior {
        if prior.unbonding_epoch.is_some() {
            return Err("a bond that has begun to leave cannot be reposted".into());
        }
        if u128::from(bond_atoms) < prior.live_atoms() {
            return Err("a posted bond only tops up the standing bond".into());
        }
    }
    let bond = crate::cross_domain::external::prover::ProverBond {
        prover: *prover,
        bond_atoms: u128::from(bond_atoms),
        ceiling_atoms,
        slashed_atoms: own_prior.map_or(0, |b| b.slashed_atoms),
        slashings: own_prior.map(|b| b.slashings.clone()).unwrap_or_default(),
        accepted: own_prior.map_or(0, |b| b.accepted),
        refused: own_prior.map_or(0, |b| b.refused),
        unbonding_epoch: None,
    };
    configure_domain_economic_guard(state, prover, domain, policy, Some(bond))
}

/// The body of `BridgeTx::WithdrawProverBond`: the bond goes home when its
/// exit has served the unbonding window, the same one validator stake waits.
fn withdraw_prover_bond(
    state: &mut AccountState,
    prover: &Address,
    domain: DomainId,
) -> Result<(), String> {
    let window = state.registry.params().unbonding_epochs;
    let atoms = state
        .bridge_state
        .economic_guard
        .matured_bond(domain, prover, state.epoch_index, window)
        .map_err(|e| e.to_string())?;
    let atoms = u64::try_from(atoms).map_err(|_| "the bond exceeds the escrow".to_string())?;
    state.release_external_bond(prover, atoms)?;
    state.bridge_state.economic_guard.clear_bond(domain);
    Ok(())
}

/// The body of `BridgeTx::PinProver`: the prover whose bond is live behind
/// `domain` names the key its state statements are signed with.
fn pin_prover(
    state: &mut AccountState,
    prover: &Address,
    domain: DomainId,
    key: [u8; 32],
) -> Result<(), String> {
    if key == [0u8; 32] {
        return Err("a zero prover key pins nothing".into());
    }
    if ed25519_dalek::VerifyingKey::from_bytes(&key).is_err() {
        return Err("the prover key is not an Ed25519 point".into());
    }
    let record = state
        .bridge_state
        .economic_guard
        .record(domain)
        .ok_or_else(|| format!("domain {domain} has no bridge ceiling"))?;
    let owns_live_bond = record
        .prover_bond
        .as_ref()
        .is_some_and(|b| b.prover == *prover && b.live_atoms() > 0);
    if !owns_live_bond {
        return Err("only the prover whose bond is live behind the domain may pin its key".into());
    }
    // A pin is written once per bond. A prover free to re-pin could sign two
    // roots under one key and move the pin before the report lands.
    if record.policy.prover_ed25519_pubkey.is_some() {
        return Err("the domain's prover key is already pinned".into());
    }
    let mut policy = record.policy.clone();
    policy.prover_ed25519_pubkey = Some(key);
    let bond = record.prover_bond.clone();
    state
        .bridge_state
        .economic_guard
        .configure_domain(domain, policy, bond)
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cross_domain::bridge::BridgeStatus;
    use crate::domain::default_domain;
    use crate::domain::ConsensusKind;

    const FEE: u64 = 3;
    const ASSET: AssetId = AssetId([0xA5; 32]);

    fn ctx(sender: Address) -> BridgeTxContext {
        BridgeTxContext {
            sender,
            fee: FEE,
            height: 5,
            chain_id: 45_262,
        }
    }

    /// A state with two bridge-enabled domains (1 and 2) and the asset
    /// registered against domain 1.
    fn bridged() -> (AccountState, Address) {
        let mut state = AccountState::new();
        let pow = default_domain(1, ConsensusKind::PoW, 45262, POW_HEADER_CHAIN_ADAPTER, 1);
        let operator = pow.operator.expect("default domains name an operator");
        crate::settlement::domains::register_domain(&mut state, pow).unwrap();
        crate::settlement::domains::register_domain(
            &mut state,
            default_domain(2, ConsensusKind::PoS, 1338, "pos-qc-finality", 0),
        )
        .unwrap();
        register_asset(&mut state, ASSET, 1).unwrap();
        (state, operator)
    }

    /// The same state with two work domains deep enough to carry value and
    /// their ceilings installed: everything a mint asks of a domain.
    fn value_domains() -> AccountState {
        let mut state = AccountState::new();
        for domain in [1, 2] {
            let row = default_domain(
                domain,
                ConsensusKind::PoW,
                45_262,
                POW_HEADER_CHAIN_ADAPTER,
                6,
            );
            crate::settlement::domains::register_domain(&mut state, row).unwrap();
            install_test_ceiling(&mut state, domain);
        }
        register_asset(&mut state, ASSET, 1).unwrap();
        state
    }

    fn lock_request(amount: u64) -> LockRequest {
        LockRequest {
            source_domain: 1,
            target_domain: 2,
            source_height: 5,
            event_index: 0,
            asset_id: ASSET,
            recipient: Address::from([0x22; 32]),
            amount,
            expiry_height: 500,
        }
    }

    /// `domain` seals `events` into its block `height`, the hub records the
    /// block's commitment at `recorded` and the domain's tip moves there.
    /// What comes back proves each event, in order.
    fn seal_block(
        state: &mut AccountState,
        domain: DomainId,
        height: u64,
        recorded: u64,
        events: &[DomainEvent],
    ) -> Vec<ProvenBridgeEvent> {
        let mut tree = crate::cross_domain::event_tree::DomainEventTree::new();
        for event in events {
            tree.push(event.clone());
        }
        let row = state.settlement.domains.get_mut(domain).unwrap();
        let mut block_hash = [u8::try_from(domain).unwrap(); 32];
        for (slot, byte) in block_hash.iter_mut().zip(height.to_le_bytes()) {
            *slot = byte;
        }
        let commitment = crate::domain::types::DomainCommitment {
            domain_id: domain,
            domain_height: height,
            domain_block_hash: block_hash,
            parent_domain_block_hash: row.last_committed_hash,
            state_root: [0x11; 32],
            tx_root: [0u8; 32],
            event_root: tree.root(),
            validator_set_hash: row.validator_set_hash,
            consensus_kind: row.kind.clone(),
            finality_proof_hash: [0x21; 32],
            timestamp_ms: 1_000,
            sequence: 1,
            producer: None,
            state_updates: std::collections::BTreeMap::new(),
            hub_echo: None,
            echo_opening: None,
            delivered: Vec::new(),
        };
        row.last_committed_height = height;
        row.last_committed_hash = block_hash;
        let commitments = &mut state.settlement.commitments;
        commitments.insert_at_height(commitment, recorded).unwrap();
        let prove = |(index, event): (usize, &DomainEvent)| ProvenBridgeEvent {
            domain,
            height,
            sequence: 1,
            expected_block_hash: block_hash,
            event: event.clone(),
            proof: tree.proof(index).unwrap(),
        };
        events.iter().enumerate().map(prove).collect()
    }

    /// The transaction that carries `proven` by its message alone.
    fn relay_of(proven: &ProvenBridgeEvent) -> BridgeTx {
        BridgeTx::RelayProof {
            message_id: proven.event.message.as_ref().unwrap().message_id,
            source_domain: proven.domain,
            proof: proven.proof.clone(),
        }
    }

    fn proven() -> ProvenBridgeEvent {
        ProvenBridgeEvent {
            domain: 1,
            height: 1,
            sequence: 0,
            expected_block_hash: [1u8; 32],
            event: DomainEvent {
                domain_id: 1,
                domain_height: 1,
                event_index: 0,
                kind: DomainEventKind::BridgeLocked,
                emitter: Address::from([0x11; 32]),
                message: None,
                payload_hash: [2u8; 32],
            },
            proof: MerkleProof {
                leaf: [3u8; 32],
                index: 0,
                siblings: vec![],
            },
        }
    }

    #[test]
    fn only_the_home_domain_operator_registers_an_asset() {
        let (mut state, operator) = bridged();
        let stranger = Address::from([0xEE; 32]);
        let tx = BridgeTx::RegisterAsset {
            asset_id: AssetId::for_domain(1, b"operator-owned asset"),
            domain: 1,
        };
        assert_eq!(
            execute_bridge_tx(&mut state, &ctx(stranger), &tx).unwrap_err(),
            BridgeTxError::NotTheOperator(1)
        );
        let root_before = state.bridge_state.root();
        execute_bridge_tx(&mut state, &ctx(operator), &tx).unwrap();
        assert_ne!(state.bridge_state.root(), root_before);
    }

    #[test]
    fn one_domain_cannot_squat_another_domains_asset_namespace() {
        let (mut state, domain_one_operator) = bridged();
        let domain_two_operator = state
            .settlement
            .domains
            .get(2)
            .and_then(|domain| domain.operator)
            .expect("domain two has an operator");
        let domain_two_asset = AssetId::for_domain(2, b"canonical-local-asset");
        assert_eq!(domain_two_asset.namespace_domain(), 2);
        assert!(!domain_two_asset.is_namespaced_for(1));

        let claim_for_one = BridgeTx::RegisterAsset {
            asset_id: domain_two_asset,
            domain: 1,
        };
        let root_before = state.bridge_state.root();
        let error = execute_bridge_tx(&mut state, &ctx(domain_one_operator), &claim_for_one)
            .expect_err("domain one must not occupy domain two's namespace");
        assert!(error.to_string().contains("namespaced"), "{error}");
        assert_eq!(state.bridge_state.root(), root_before);

        execute_bridge_tx(
            &mut state,
            &ctx(domain_two_operator),
            &BridgeTx::RegisterAsset {
                asset_id: domain_two_asset,
                domain: 2,
            },
        )
        .expect("the namespace owner can register its id");
        assert_ne!(state.bridge_state.root(), root_before);
    }

    #[test]
    fn a_lock_debits_the_sender_registers_its_message_and_enqueues_the_relay() {
        let (mut state, _) = bridged();
        let owner = Address::from([0x33; 32]);
        state.add_balance(&owner, 1_000 + FEE);
        let messages_before = state.message_registry.root();
        execute_bridge_tx(
            &mut state,
            &ctx(owner),
            &BridgeTx::Lock(lock_request(1_000)),
        )
        .unwrap();
        // The fee stays for the executor to take.
        assert_eq!(state.get_balance(&owner), FEE);
        assert_ne!(state.message_registry.root(), messages_before);
        assert_eq!(state.settlement.relayer.pending_count(), 1);
    }

    #[test]
    fn bridge_is_open_on_testnet() {
        let genesis: crate::chain::genesis::GenesisConfig =
            serde_json::from_str(include_str!("../../config/testnet-genesis.json")).unwrap();
        let mut state = AccountState::new();
        for domain in genesis.bootstrap_consensus_domains().unwrap() {
            crate::settlement::domains::register_domain(&mut state, domain).unwrap();
        }
        let asset = AssetId::for_domain(2, b"testnet");
        register_asset(&mut state, asset, 2).unwrap();
        let owner = Address::from([0x33; 32]);
        state.add_balance(&owner, 1_000 + FEE);
        let on_testnet = BridgeTxContext {
            chain_id: genesis.chain_id,
            ..ctx(owner)
        };
        let to = |target_domain| {
            BridgeTx::Lock(LockRequest {
                source_domain: 2,
                target_domain,
                asset_id: asset,
                ..lock_request(1_000)
            })
        };
        // The PoW echo domain and the permissioned one carry no value.
        for closed in [1, 4] {
            assert!(execute_bridge_tx(&mut state, &on_testnet, &to(closed)).is_err());
        }
        let open = to(3);
        execute_bridge_tx(&mut state, &on_testnet, &open).unwrap();
        assert_eq!(state.get_balance(&owner), FEE);
        // An abandoned lock comes back to its owner.
        let back = state.bridge_state.sweep_expired_locks(500);
        assert_eq!(back, vec![(owner, crate::core::money::Bud::new(1_000))]);
    }

    #[test]
    fn an_unfunded_lock_changes_nothing() {
        let (mut state, _) = bridged();
        let owner = Address::from([0x33; 32]);
        state.add_balance(&owner, 1_000);
        let bridge_before = state.bridge_state.root();
        let settlement_before = state.settlement.root();
        let err = execute_bridge_tx(
            &mut state,
            &ctx(owner),
            &BridgeTx::Lock(lock_request(1_000)),
        )
        .unwrap_err();
        assert!(matches!(err, BridgeTxError::Unfunded { .. }));
        assert_eq!(state.get_balance(&owner), 1_000);
        assert_eq!(state.bridge_state.root(), bridge_before);
        assert_eq!(state.settlement.root(), settlement_before);
    }

    #[test]
    fn only_the_transfer_recipient_burns_it() {
        let (mut state, _) = bridged();
        let owner = Address::from([0x33; 32]);
        state.add_balance(&owner, 1_000 + FEE);
        let (transfer, _) = lock(&mut state, owner, &lock_request(1_000), FEE, 5).unwrap();
        let burn = BridgeTx::BurnWithEvent(BurnRequest {
            message_id: transfer.message_id,
            domain: 2,
            domain_height: 6,
            event_index: 0,
            expiry_height: 600,
            recipient_eth: [7u8; 20],
        });
        assert_eq!(
            execute_bridge_tx(&mut state, &ctx(owner), &burn).unwrap_err(),
            BridgeTxError::BurnerIsNotSender
        );
    }

    #[test]
    fn a_carrier_without_a_bond_is_judged_by_the_proof_alone() {
        let (mut state, _) = bridged();
        let carrier = Address::from([0xCA; 32]);
        state.add_balance(&carrier, 1_000_000);
        let root_before = state.settlement.root();
        for tx in [
            BridgeTx::Mint(Box::new(proven())),
            BridgeTx::Unlock(Box::new(proven())),
            BridgeTx::RelayProof {
                message_id: [9u8; 32],
                source_domain: 1,
                proof: proven().proof,
            },
        ] {
            // No bond is asked for; the proof names no accepted
            // commitment, and that is what refuses it.
            assert!(matches!(
                execute_bridge_tx(&mut state, &ctx(carrier), &tx).unwrap_err(),
                BridgeTxError::Refused(_)
            ));
        }
        assert_eq!(state.settlement.root(), root_before);
    }

    #[test]
    fn the_relayer_queue_is_in_the_settlement_root() {
        let (mut state, _) = bridged();
        let owner = Address::from([0x33; 32]);
        state.add_balance(&owner, 1_000);
        let root_before = state.settlement.root();
        lock(&mut state, owner, &lock_request(1_000), 0, 5).unwrap();
        assert_ne!(
            state.settlement.root(),
            root_before,
            "a pending relay must move the settlement root"
        );
    }

    #[test]
    fn bridge_lock_refuses_vesting_locked_balance() {
        let (mut state, _) = bridged();
        let team = Address::from([0x77; 32]);
        state.add_balance(&team, 5_000);
        state.team_vesting = Some((
            team,
            crate::tokenomics::VestingSchedule {
                total: 5_000,
                start_epoch: 0,
                cliff_epochs: 10,
                duration_epochs: 100,
            },
        ));
        assert_eq!(state.spendable_balance(&team), 0);

        let err = execute_bridge_tx(&mut state, &ctx(team), &BridgeTx::Lock(lock_request(1_000)))
            .unwrap_err();
        assert!(matches!(err, BridgeTxError::Unfunded { .. }));
        let req = lock_request(1_000);
        let direct = lock(&mut state, team, &req, FEE, 5);
        assert!(direct.is_err());
    }

    #[test]
    fn a_lock_event_whose_message_id_does_not_derive_mints_nothing() {
        use crate::cross_domain::event_tree::DomainEventTree;
        use crate::domain::types::DomainCommitment;
        use crate::settlement::domains::accept_verified_commitment;

        let mut state = AccountState::new();
        let d10 = default_domain(10, ConsensusKind::PoW, 45262, POW_HEADER_CHAIN_ADAPTER, 6);
        let d11 = default_domain(11, ConsensusKind::PoW, 45263, POW_HEADER_CHAIN_ADAPTER, 6);
        crate::settlement::domains::register_domain(&mut state, d10).unwrap();
        crate::settlement::domains::register_domain(&mut state, d11).unwrap();
        register_asset(&mut state, ASSET, 10).unwrap();
        let owner = Address::from([0x41; 32]);
        let recipient = Address::from([0x22; 32]);
        let carrier = Address::from([0xCA; 32]);
        state.add_balance(&owner, 10_000 + FEE);
        state.add_balance(&carrier, FEE);
        let (_, mut lock_event) = lock(
            &mut state,
            owner,
            &LockRequest {
                source_domain: 10,
                target_domain: 11,
                source_height: 1,
                event_index: 0,
                asset_id: ASSET,
                recipient,
                amount: 1_000,
                expiry_height: 500,
            },
            FEE,
            1,
        )
        .unwrap();
        // The committed event carries a message whose fields no longer
        // derive its id: the transfer it names is the real one.
        lock_event.message.as_mut().unwrap().nonce ^= 1;
        let mut tree = DomainEventTree::new();
        tree.push(lock_event.clone());
        let hash = [0xD1; 32];
        accept_verified_commitment(
            &mut state,
            DomainCommitment {
                domain_id: 10,
                domain_height: 1,
                domain_block_hash: hash,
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
            },
        )
        .unwrap();
        install_test_ceiling(&mut state, 10);
        let err = execute_bridge_tx(
            &mut state,
            &ctx(carrier),
            &BridgeTx::Mint(Box::new(ProvenBridgeEvent {
                domain: 10,
                height: 1,
                sequence: 0,
                expected_block_hash: hash,
                event: lock_event,
                proof: tree.proof(0).unwrap(),
            })),
        )
        .unwrap_err();
        // The message door refuses it before the bridge looks at the id.
        assert!(err.to_string().contains("does not match its id"), "{err}");
        assert_eq!(state.get_balance(&recipient), 0);
    }

    #[test]
    fn bridge_e2e_lock_mint_burn_unlock() {
        use crate::cross_domain::event_tree::DomainEventTree;
        use crate::domain::types::DomainCommitment;
        use crate::registry::role::roles::RELAYER;
        use crate::settlement::domains::accept_verified_commitment;

        let mut state = AccountState::new();
        // Six confirmations: below that a work domain's finality admits no
        // cross-domain value and its installed ceiling reads zero.
        let d10 = default_domain(10, ConsensusKind::PoW, 45262, POW_HEADER_CHAIN_ADAPTER, 6);
        let d11 = default_domain(11, ConsensusKind::PoW, 45263, POW_HEADER_CHAIN_ADAPTER, 6);
        crate::settlement::domains::register_domain(&mut state, d10).unwrap();
        crate::settlement::domains::register_domain(&mut state, d11).unwrap();
        register_asset(&mut state, ASSET, 10).unwrap();

        let owner = Address::from([0x41; 32]);
        let recipient = Address::from([0x22; 32]);
        let carrier = Address::from([0xCA; 32]);
        let min_stake = state.registry.params().min_stake;
        state.add_balance(&owner, 10_000 + FEE);
        state.add_balance(&recipient, FEE);
        state.add_balance(&carrier, min_stake.saturating_add(1_000));
        state
            .registry
            .register(carrier, RELAYER, min_stake, 0)
            .unwrap();

        // 1. Lock 1_000 on domain 10 -> domain 11 at domain_height 1.
        let lock_req = LockRequest {
            source_domain: 10,
            target_domain: 11,
            source_height: 1,
            event_index: 0,
            asset_id: ASSET,
            recipient,
            amount: 1_000,
            expiry_height: 500,
        };
        let locked = lock(&mut state, owner, &lock_req, FEE, 1).unwrap();
        let lock_event = locked.1;
        let lock_id = lock_event.message.as_ref().unwrap().message_id;
        assert_eq!(state.get_balance(&owner), 9_000 + FEE);

        // Anchor domain 10 commitment at height 1 with lock_event in its tree.
        let mut d10_tree = DomainEventTree::new();
        d10_tree.push(lock_event.clone());
        let d10_proof = d10_tree.proof(0).unwrap();
        let d10_hash = [0xD1; 32];
        let d10_comm = DomainCommitment {
            domain_id: 10,
            domain_height: 1,
            domain_block_hash: d10_hash,
            parent_domain_block_hash: [0u8; 32],
            state_root: [0x11; 32],
            tx_root: [0u8; 32],
            event_root: d10_tree.root(),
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
        accept_verified_commitment(&mut state, d10_comm).unwrap();

        // 2. Mint via execute_bridge_tx on target domain. Lock-and-mint is
        // closed for domain 10 until its ceiling is installed.
        let proven_lock = ProvenBridgeEvent {
            domain: 10,
            height: 1,
            sequence: 0,
            expected_block_hash: d10_hash,
            event: lock_event,
            proof: d10_proof,
        };
        let closed = execute_bridge_tx(
            &mut state,
            &ctx(carrier),
            &BridgeTx::Mint(Box::new(proven_lock.clone())),
        )
        .unwrap_err();
        assert!(
            closed.to_string().contains("ceiling is installed"),
            "{closed}"
        );
        assert_eq!(state.get_balance(&recipient), FEE);
        install_test_ceiling(&mut state, 10);
        execute_bridge_tx(
            &mut state,
            &ctx(carrier),
            &BridgeTx::Mint(Box::new(proven_lock)),
        )
        .unwrap();
        let minted_balance = state.get_balance(&recipient) - FEE;
        assert!(minted_balance > 0 && minted_balance <= 1_000);

        // 3. Burn on domain 11 at domain_height 1.
        let burn_req = BurnRequest {
            message_id: lock_id,
            domain: 11,
            domain_height: 1,
            event_index: 0,
            expiry_height: 600,
            recipient_eth: [0; 20],
        };
        let burn_event = burn_with_event(&mut state, &burn_req, FEE, 2).unwrap();
        assert_eq!(state.get_balance(&recipient), FEE);

        // Anchor domain 11 commitment at height 1 with burn_event in its tree.
        let mut d11_tree = DomainEventTree::new();
        d11_tree.push(burn_event.clone());
        let d11_proof = d11_tree.proof(0).unwrap();
        let d11_hash = [0xD2; 32];
        let d11_comm = DomainCommitment {
            domain_id: 11,
            domain_height: 1,
            domain_block_hash: d11_hash,
            parent_domain_block_hash: [0u8; 32],
            state_root: [0x33; 32],
            tx_root: [0u8; 32],
            event_root: d11_tree.root(),
            validator_set_hash: [0u8; 32],
            consensus_kind: ConsensusKind::PoW,
            finality_proof_hash: [0x44; 32],
            timestamp_ms: 2_000,
            sequence: 0,
            producer: None,
            state_updates: std::collections::BTreeMap::new(),
            hub_echo: None,
            echo_opening: None,
            delivered: Vec::new(),
        };
        accept_verified_commitment(&mut state, d11_comm).unwrap();

        // 4. Unlock back to owner on source domain.
        let proven_burn = ProvenBridgeEvent {
            domain: 11,
            height: 1,
            sequence: 0,
            expected_block_hash: d11_hash,
            event: burn_event,
            proof: d11_proof,
        };
        execute_bridge_tx(
            &mut state,
            &ctx(carrier),
            &BridgeTx::Unlock(Box::new(proven_burn)),
        )
        .unwrap();
        assert_eq!(state.get_balance(&owner), 9_000 + FEE + minted_balance);
    }

    /// A state whose bridge holds two burned transfers of `amounts` from
    /// domain 1, burned on domain 2 and sealed there; the hub recorded the
    /// burns at height 25 under a certificate, and only checkpoint 20 is
    /// echoed by an authority domain.
    fn sealed_burns(amounts: [u64; 2]) -> (AccountState, Vec<ProvenBridgeEvent>) {
        use crate::consensus::universal_finality::{FinalityFamily, FinalityGuarantee};
        let mut state = value_domains();
        for domain in [1, 2] {
            // What a window moves is bounded by half of this.
            let row = state.settlement.domains.get_mut(domain).unwrap();
            row.operator_bond = 1 << 40;
        }
        let owner = Address::from([0x71; 32]);
        let recipient = lock_request(1).recipient;
        let carrier = Address::from([0x73; 32]);
        state.add_balance(&owner, amounts[0] + amounts[1] + 2 * FEE);
        state.add_balance(&recipient, 2 * FEE);
        let locks = [0u32, 1].map(|event_index| {
            let request = LockRequest {
                event_index,
                ..lock_request(amounts[usize::try_from(event_index).unwrap()])
            };
            lock(&mut state, owner, &request, FEE, 1).unwrap().1
        });
        let sealed = seal_block(&mut state, 1, 5, 4, &locks);
        let burns = [0u32, 1].map(|event_index| {
            let lock = &sealed[usize::try_from(event_index).unwrap()];
            let mint = BridgeTx::Mint(Box::new(lock.clone()));
            execute_bridge_tx(&mut state, &ctx(carrier), &mint).unwrap();
            let request = BurnRequest {
                message_id: lock.event.message.as_ref().unwrap().message_id,
                domain: 2,
                domain_height: 6,
                event_index,
                expiry_height: 600,
                recipient_eth: [0; 20],
            };
            burn_with_event(&mut state, &request, FEE, 2).unwrap()
        });
        let sealed = seal_block(&mut state, 2, 6, 25, &burns);
        let ldf = &mut state.settlement.ldf;
        ldf.committee_seats = vec![crate::consensus::ldf::lanes::CommitteeSeat {
            seat: 0,
            member: [7; 32],
        }];
        for checkpoint in [20, 30] {
            ldf.record_certificate(checkpoint, [7; 32]).unwrap();
            ldf.checkpoint_hashes.insert(checkpoint, [6; 32]);
        }
        let echo = crate::consensus::ldf::echo::EchoAttestation {
            checkpoint: 20,
            checkpoint_hash: [6; 32],
            certificate_digest: [7; 32],
            domain_id: 4,
            family: FinalityFamily::Authority,
            domain_height: 1,
            commitment_digest: [5; 32],
            domain_finality_digest: [8; 32],
            confirmations: 0,
            guarantee: FinalityGuarantee::settlement_hub(),
        };
        ldf.record_echo_attestation(&echo, &std::collections::BTreeMap::new());
        (state, sealed)
    }

    /// The module contract's `final_dual_family` of the bridge: from the bar
    /// on an unlock waits for an echo of another family, and an amount in two
    /// parts waits with its second part.
    #[test]
    fn a_high_value_unlock_waits_for_an_echo_of_another_family() {
        use crate::consensus::universal_finality::co_finality::HIGH_VALUE_RELEASE_ATOMS as BAR;
        let carrier = Address::from([0x73; 32]);
        let at_30 = BridgeTxContext {
            height: 30,
            ..ctx(carrier)
        };
        let unlock = |event: &ProvenBridgeEvent| BridgeTx::Unlock(Box::new(event.clone()));
        let raised = |state: &AccountState| {
            let mut echoed = state.clone();
            let mut echo = echoed.settlement.ldf.echoes[&(20, 4)].clone();
            echo.checkpoint = 30;
            let signers = std::collections::BTreeMap::new();
            echoed
                .settlement
                .ldf
                .record_echo_attestation(&echo, &signers);
            echoed
        };
        // (amounts, whether the first and the second unlock wait).
        for (amounts, first, second) in [
            ([1_000, 1_000], false, false),
            ([BAR - 1, 1_000], false, true),
            ([BAR, 1_000], true, false),
        ] {
            let (mut state, burns) = sealed_burns(amounts);
            for (burn, waits) in burns.iter().zip([first, second]) {
                let refused = execute_bridge_tx(&mut state.clone(), &at_30, &unlock(burn));
                if waits {
                    let refused = refused
                        .expect_err("no echo covers the burn yet")
                        .to_string();
                    assert!(refused.contains("is below DualFamily"), "{refused}");
                    execute_bridge_tx(&mut state.clone(), &at_30, &relay_of(burn))
                        .expect_err("the relay door asks for the same");
                    execute_bridge_tx(&mut raised(&state), &at_30, &unlock(burn)).unwrap();
                } else {
                    refused.unwrap();
                    execute_bridge_tx(&mut state, &at_30, &unlock(burn)).unwrap();
                }
            }
        }
        // One lane alone lets no unlock out, whatever its size.
        let (mut state, burns) = sealed_burns([1_000, 1_000]);
        state.settlement.ldf.succession.dead = Some(crate::consensus::ldf::sig::Lane::B);
        let refused = execute_bridge_tx(&mut state, &at_30, &unlock(&burns[0]))
            .expect_err("an exit waits for the second lane")
            .to_string();
        assert!(refused.contains("return to two lanes"), "{refused}");
    }

    #[test]
    fn bridge_value_doors_enforce_quantum_alarm_intake_ladder() {
        use crate::crypto::facts::{CryptoFacts, ObservedScheme};
        use crate::domain::types::DomainCommitment;
        use crate::security::quantum_canary::{CanaryClaim, CanaryId};

        let mut state = AccountState::new();
        let mut dom = crate::domain::default_domain(
            7,
            crate::domain::ConsensusKind::PoW,
            7007,
            POW_HEADER_CHAIN_ADAPTER,
            1,
        );
        dom.bridge_enabled = true;
        dom.last_committed_height = 10;
        state.settlement.domains.register(dom).unwrap();

        let mut facts = CryptoFacts::new();
        facts.record(ObservedScheme::Secp256k1);
        state.settlement.domains.record_observed(7, &facts);

        let commitment = DomainCommitment {
            domain_id: 7,
            domain_height: 10,
            domain_block_hash: [0x11; 32],
            parent_domain_block_hash: [0u8; 32],
            state_root: [0x22; 32],
            tx_root: [0x33; 32],
            event_root: [0x44; 32],
            finality_proof_hash: [0x55; 32],
            consensus_kind: crate::domain::ConsensusKind::PoW,
            validator_set_hash: [0u8; 32],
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
            .insert_at_height(commitment, 20)
            .unwrap();

        // Clear alarm: allowed.
        ensure_domain_class_intake(&state, 7, 10).expect("clear alarm allows classical domain");

        // Watch alarm (Ecc192): held before anchored_at + wait, allowed once elapsed.
        state.current_block_height = 25;
        state.settlement.quantum.force_solved(
            CanaryId::Ecc192,
            CanaryClaim {
                commit_height: 24,
                claimer: Address::from([0xAA; 32]),
                accepted_height: 25,
            },
        );
        let held = ensure_domain_class_intake(&state, 7, 10).unwrap_err();
        assert!(held.contains("held by the quantum alarm"), "{held}");

        state.current_block_height =
            20 + crate::security::alarm_effects::CLASSICAL_MESSAGE_WAIT_BLOCKS;
        ensure_domain_class_intake(&state, 7, 10).expect("Watch hold releases after wait blocks");

        // Restrict alarm (Ecc224): stopped outright even after wait.
        state.settlement.quantum.force_solved(
            CanaryId::Ecc224,
            CanaryClaim {
                commit_height: state.current_block_height,
                claimer: Address::from([0xAA; 32]),
                accepted_height: state.current_block_height + 1,
            },
        );
        let stopped = ensure_domain_class_intake(&state, 7, 10).unwrap_err();
        assert!(stopped.contains("stopped the intake"), "{stopped}");
    }

    #[test]
    fn a_stopped_alarm_refuses_new_bridge_value_on_a_classical_domain() {
        use crate::security::quantum_canary::{CanaryClaim, CanaryId};
        let (mut state, _) = bridged();
        let owner = Address::from([0x33; 32]);
        state.add_balance(&owner, 10_000 + FEE);
        let mut facts = crate::crypto::facts::CryptoFacts::new();
        facts.record(crate::crypto::facts::ObservedScheme::Secp256k1);
        state.settlement.domains.record_observed(2, &facts);
        // Watch: a lock still starts (its value waits at the intake).
        state.settlement.quantum.force_solved(
            CanaryId::Ecc192,
            CanaryClaim {
                commit_height: 1,
                claimer: Address::from([0xAA; 32]),
                accepted_height: 2,
            },
        );
        let mut watched = state.clone();
        if let Err(err) = lock(&mut watched, owner, &lock_request(100), FEE, 5) {
            assert!(!err.contains("quantum alarm"), "{err}");
        }
        // Restrict: no new lock involves the classical domain.
        state.settlement.quantum.force_solved(
            CanaryId::Ecc224,
            CanaryClaim {
                commit_height: 3,
                claimer: Address::from([0xAA; 32]),
                accepted_height: 4,
            },
        );
        let balance = state.get_balance(&owner);
        let err = lock(&mut state, owner, &lock_request(100), FEE, 5).unwrap_err();
        assert!(
            err.contains("stopped classical-class bridge operations on domain 2"),
            "{err}"
        );
        assert_eq!(state.get_balance(&owner), balance);
        let burn = burn_with_event(
            &mut state,
            &BurnRequest {
                message_id: [7; 32],
                domain: 2,
                domain_height: 1,
                event_index: 0,
                expiry_height: 600,
                recipient_eth: [0; 20],
            },
            FEE,
            6,
        )
        .unwrap_err();
        assert!(
            burn.contains("stopped classical-class bridge operations"),
            "{burn}"
        );
        // The `BridgeBurn` transaction door applies the same stop: it used
        // to skip the alarm entirely, so the rule depended on which of the
        // two burn doors a holder picked.
        let door = crate::cross_domain::bridge::apply_burn_to_state(
            &mut state,
            &crate::cross_domain::bridge::BridgeBurnParams {
                message_id: [7; 32],
                domain: 2,
                domain_height: 0,
                event_index: 0,
                expiry_height: 600,
                recipient_eth: [0; 20],
            },
            owner,
        )
        .unwrap_err();
        assert!(
            door.contains("stopped classical-class bridge operations"),
            "{door}"
        );
    }

    #[test]
    fn bridge_lock_rejects_unbounded_expiry_height() {
        let (mut state, _) = bridged();
        let owner = Address::from([0x33; 32]);
        state.add_balance(&owner, 1_000 + FEE);
        let base = lock_request(100);
        let over_window = LockRequest {
            expiry_height: base.source_height + MAX_BRIDGE_LOCK_EXPIRY_BLOCKS + 1,
            ..base
        };
        assert!(lock(&mut state, owner, &over_window, FEE, 5).is_err());

        let max_uint = LockRequest {
            expiry_height: u64::MAX,
            ..base
        };
        assert!(lock(&mut state, owner, &max_uint, FEE, 5).is_err());

        let at_limit = LockRequest {
            expiry_height: 5 + MAX_BRIDGE_LOCK_EXPIRY_BLOCKS,
            ..base
        };
        assert!(lock(&mut state, owner, &at_limit, FEE, 5).is_ok());

        // The caller's `source_height` does not extend the expiry window past
        // `height + MAX_BRIDGE_LOCK_EXPIRY_BLOCKS`.
        let forged_source = LockRequest {
            source_height: 10_000_000,
            expiry_height: 10_000_500,
            ..base
        };
        assert!(lock(&mut state, owner, &forged_source, FEE, 5).is_err());
    }

    #[test]
    fn verify_domain_event_proof_refuses_unattested_bitcoin_spv_event_root() {
        use crate::cross_domain::event_tree::DomainEventTree;
        use crate::domain::types::{ConsensusKind, DomainCommitment, BITCOIN_SPV_ADAPTER};
        use std::collections::BTreeMap;

        let mut state = AccountState::new();
        let domain_id = 77;
        let domain = default_domain(domain_id, ConsensusKind::PoW, 8332, BITCOIN_SPV_ADAPTER, 6);
        state.settlement.domains.register(domain).expect("register");

        let forged_event = DomainEvent {
            domain_id,
            domain_height: 1,
            event_index: 0,
            emitter: Address::from([0x12; 32]),
            kind: DomainEventKind::Custom("forged".into()),
            payload_hash: [0xde; 32],
            message: None,
        };
        let mut tree = DomainEventTree::new();
        tree.push(forged_event.clone());
        let proof = tree.proof(0).expect("event proof");
        let commitment = DomainCommitment {
            domain_id,
            domain_height: 1,
            domain_block_hash: [0x42; 32],
            parent_domain_block_hash: [0x01; 32],
            state_root: [0u8; 32],
            tx_root: [0x55; 32],
            event_root: tree.root(),
            finality_proof_hash: [0x66; 32],
            consensus_kind: ConsensusKind::PoW,
            validator_set_hash: [0u8; 32],
            producer: Some(Address::from([0x77; 32])),
            timestamp_ms: 1,
            sequence: 1,
            state_updates: BTreeMap::new(),
            hub_echo: None,
            echo_opening: None,
            delivered: Vec::new(),
        };
        state
            .settlement
            .commitments
            .insert_at_height(commitment, 1)
            .expect("insert commitment");

        let err =
            verify_domain_event_proof(&state, domain_id, 1, 1, [0x42; 32], forged_event, &proof)
                .expect_err("bitcoin-spv-v1 headers never bind event_root");
        assert_eq!(err, ProofVerificationError::UnattestedEventRoot);
    }

    #[test]
    fn burn_with_event_refuses_an_expiry_the_chain_cannot_reach_or_has_passed() {
        let (mut state, _) = bridged();
        state.current_block_height = 50;
        let owner = Address::from([0x51; 32]);
        let recipient = Address::from([0x22; 32]);
        state.add_balance(&owner, 1_000 + FEE);
        state.add_balance(&recipient, 2_000 + FEE);
        let (transfer, lock_ev) = lock(&mut state, owner, &lock_request(1_000), FEE, 10).unwrap();
        state
            .bridge_state
            .mint(&lock_ev.message.unwrap(), 15)
            .unwrap();

        let root_before = state.bridge_state.root();
        let immortal = BurnRequest {
            message_id: transfer.message_id,
            domain: 2,
            domain_height: u64::MAX - 20,
            event_index: 0,
            expiry_height: u64::MAX - 10,
            recipient_eth: [0; 20],
        };
        let err = burn_with_event(&mut state, &immortal, FEE, 50)
            .expect_err("caller domain_height near u64::MAX must be refused");
        assert!(err.contains("expiry"), "got: {err}");
        assert_eq!(state.bridge_state.root(), root_before);

        let same_block = BurnRequest {
            domain_height: 10,
            expiry_height: 50,
            ..immortal
        };
        let serr = burn_with_event(&mut state, &same_block, FEE, 50)
            .expect_err("expiry_height == current block height must be refused");
        assert!(serr.contains("expiry"), "got: {serr}");
        assert_eq!(state.bridge_state.root(), root_before);

        let live = BurnRequest {
            domain_height: 50,
            expiry_height: 51,
            ..immortal
        };
        burn_with_event(&mut state, &live, FEE, 50).expect("a live expiry inside the window");
        assert_ne!(state.bridge_state.root(), root_before);
    }

    /// Nothing promises a burn's release on the hub - the domain may freeze,
    /// its ceiling may be used up, a later burn of the holder may be unlocked
    /// first - and no contract pays one out on Ethereum. Both burn doors
    /// refuse a burn without an expiry or with an Ethereum recipient instead of
    /// taking the units for good, and a burn they take comes back at its
    /// expiry.
    #[test]
    fn a_burn_that_could_strand_its_units_is_refused_at_both_doors() {
        let (mut state, _) = bridged();
        let owner = Address::from([0x51; 32]);
        let recipient = Address::from([0x22; 32]);
        state.add_balance(&owner, 1_000 + FEE);
        state.add_balance(&recipient, 2_000 + FEE);
        let (transfer, event) = lock(&mut state, owner, &lock_request(1_000), FEE, 10).unwrap();
        state
            .bridge_state
            .mint(&event.message.unwrap(), 15)
            .unwrap();
        let request = |expiry_height, recipient_eth| BurnRequest {
            message_id: transfer.message_id,
            domain: 2,
            domain_height: 50,
            event_index: 0,
            expiry_height,
            recipient_eth,
        };
        let balance = state.get_balance(&recipient);
        let bridge = state.bridge_state.root();
        state.current_block_height = 50;
        for (expiry_height, recipient_eth, reason) in [
            (0, [0; 20], "needs an expiry"),
            (0, [0x55; 20], "names no Ethereum recipient"),
            (400, [0x55; 20], "names no Ethereum recipient"),
        ] {
            let burn = request(expiry_height, recipient_eth);
            let refused = burn_with_event(&mut state, &burn, FEE, 50).unwrap_err();
            assert!(refused.contains(reason), "{refused}");
            // The `BridgeBurn` transaction is the other door to the same burn.
            let other_door = crate::cross_domain::bridge::BridgeBurnParams {
                message_id: burn.message_id,
                domain: burn.domain,
                domain_height: burn.domain_height,
                event_index: burn.event_index,
                expiry_height: burn.expiry_height,
                recipient_eth: burn.recipient_eth,
            };
            let refused = crate::cross_domain::bridge::apply_burn_to_state(
                &mut state,
                &other_door,
                recipient,
            )
            .unwrap_err();
            assert!(refused.contains(reason), "{refused}");
        }
        assert_eq!(state.get_balance(&recipient), balance);
        assert_eq!(state.bridge_state.root(), bridge);

        burn_with_event(&mut state, &request(400, [0; 20]), FEE, 50)
            .expect("a burn with an expiry is taken");
        let debited = balance - state.get_balance(&recipient);
        assert!(debited > 0);
        assert_eq!(
            state.bridge_state.sweep_expired_locks(400),
            vec![(recipient, crate::core::money::Bud::new(debited))],
            "an unreleased burn returns to its holder"
        );
    }

    /// The expiry of a lock or burn counts hub blocks and the event height
    /// counts the domain's own, so a domain far ahead of the hub and one far
    /// behind it are bridged alike.
    #[test]
    fn a_domain_of_any_height_locks_and_burns() {
        let hub = 5_000_000;
        for (locked_at, burned_at) in [(1, 2), (hub, hub), (900_000_000, 900_000_000)] {
            for other_door in [false, true] {
                let (mut state, _) = bridged();
                state.current_block_height = hub;
                let owner = Address::from([0x51; 32]);
                let recipient = Address::from([0x22; 32]);
                state.add_balance(&owner, 1_000 + FEE);
                state.add_balance(&recipient, 1_000 + FEE);
                let request = LockRequest {
                    source_height: locked_at,
                    expiry_height: hub + 7_200,
                    ..lock_request(1_000)
                };
                let (transfer, event) = lock(&mut state, owner, &request, FEE, hub).unwrap();
                let message = event.message.unwrap();
                state.bridge_state.mint(&message, hub).unwrap();
                let burn = crate::cross_domain::bridge::BridgeBurnParams {
                    message_id: transfer.message_id,
                    domain: 2,
                    domain_height: burned_at,
                    event_index: 0,
                    expiry_height: hub + 7_200,
                    recipient_eth: [0; 20],
                };
                if other_door {
                    crate::cross_domain::bridge::apply_burn_to_state(&mut state, &burn, recipient)
                } else {
                    let request = BurnRequest {
                        message_id: burn.message_id,
                        domain: burn.domain,
                        domain_height: burn.domain_height,
                        event_index: burn.event_index,
                        expiry_height: burn.expiry_height,
                        recipient_eth: burn.recipient_eth,
                    };
                    burn_with_event(&mut state, &request, FEE, hub)
                }
                .unwrap_or_else(|e| panic!("domain height {burned_at}: {e}"));
            }
        }
    }

    /// What the message registry refuses leaves no row, no sweep entry and no
    /// spent nonce behind, and a lock the relayer fee would swallow is not
    /// taken: no mint could ever pay it out.
    #[test]
    fn a_refused_lock_or_burn_leaves_the_bridge_as_it_was() {
        let (mut state, _) = bridged();
        let nobody = Address::zero();
        state.add_balance(&nobody, 5_000);
        let roots = |state: &AccountState| {
            (
                state.bridge_state.root(),
                state.bridge_state.replay_root(),
                state.get_balance(&nobody),
            )
        };
        let before = roots(&state);
        // The registry takes no message of the zero address.
        assert!(lock(&mut state, nobody, &lock_request(1_000), FEE, 10).is_err());
        assert_eq!(roots(&state), before);

        let owner = Address::from([0x51; 32]);
        state.add_balance(&owner, 5_000);
        let least = state.registry.params().bridge_relayer_min_fee;
        let refused = lock(&mut state, owner, &lock_request(least), FEE, 10).unwrap_err();
        assert!(refused.contains("minimum relayer fee"), "{refused}");
        assert_eq!(state.get_balance(&owner), 5_000);

        let to_nobody = LockRequest {
            recipient: nobody,
            ..lock_request(1_000)
        };
        let (transfer, event) = lock(&mut state, owner, &to_nobody, FEE, 10).unwrap();
        state
            .bridge_state
            .mint(&event.message.unwrap(), 15)
            .unwrap();
        let before = roots(&state);
        let burn = BurnRequest {
            message_id: transfer.message_id,
            domain: 2,
            domain_height: 50,
            event_index: 0,
            expiry_height: 400,
            recipient_eth: [0; 20],
        };
        assert!(burn_with_event(&mut state, &burn, FEE, 50).is_err());
        assert_eq!(roots(&state), before);
        state.current_block_height = 50;
        let other_door = crate::cross_domain::bridge::BridgeBurnParams {
            message_id: transfer.message_id,
            domain: 2,
            domain_height: 50,
            event_index: 0,
            expiry_height: 400,
            recipient_eth: [0; 20],
        };
        assert!(
            crate::cross_domain::bridge::apply_burn_to_state(&mut state, &other_door, nobody)
                .is_err()
        );
        assert_eq!(roots(&state), before);
    }

    /// Dust locks of throwaway accounts took every row of the message
    /// registry and closed the bridge. Once half of them are taken a transfer
    /// must be worth its row; what expires brings the small ones back.
    #[test]
    fn dust_does_not_crowd_the_bridge_shut() {
        use crate::cross_domain::message::CrossDomainMessageParams;
        let (mut state, _) = bridged();
        let owner = Address::from([0x51; 32]);
        let recipient = Address::from([0x22; 32]);
        for account in [owner, recipient] {
            state.add_balance(&account, crate::tokenomics::BUD_UNIT);
        }
        let (small, event) = lock(&mut state, owner, &lock_request(1_000), FEE, 5).unwrap();
        state.bridge_state.mint(&event.message.unwrap(), 5).unwrap();
        for n in 0u64..16_383 {
            let mut sender = [0xD0; 32];
            sender[..8].copy_from_slice(&n.to_le_bytes());
            let message = CrossDomainMessage::new(CrossDomainMessageParams {
                source_domain: 1,
                target_domain: 2,
                source_height: 5,
                event_index: 0,
                nonce: 0,
                sender: Address::from(sender),
                recipient,
                payload_hash: [9; 32],
                kind: MessageKind::BridgeLock,
                expiry_height: 400,
            });
            register_bridge_message(&mut state, message, 5).unwrap();
        }
        let at = |event_index, amount| LockRequest {
            event_index,
            ..lock_request(amount)
        };
        let before = (state.bridge_state.root(), state.get_balance(&owner));
        let refused = lock(&mut state, owner, &at(1, 9_999), FEE, 5).unwrap_err();
        assert!(refused.contains("crowded"), "{refused}");
        assert_eq!(
            (state.bridge_state.root(), state.get_balance(&owner)),
            before
        );
        lock(&mut state, owner, &at(1, 10_000), FEE, 5).expect("a transfer worth its row");

        let burn = BurnRequest {
            message_id: small.message_id,
            domain: 2,
            domain_height: 9,
            event_index: 0,
            expiry_height: 1_000_000,
            recipient_eth: [0; 20],
        };
        let refused = burn_with_event(
            &mut state,
            &BurnRequest {
                expiry_height: 400,
                ..burn.clone()
            },
            FEE,
            5,
        )
        .unwrap_err();
        assert!(refused.contains("crowded"), "{refused}");

        let later = 400 + crate::cross_domain::message_registry::MESSAGE_RETENTION_BLOCKS;
        state
            .message_registry
            .prune_expired(later, later.saturating_sub(400));
        let fresh = LockRequest {
            expiry_height: later + 100,
            ..at(2, 1_000)
        };
        lock(&mut state, owner, &fresh, FEE, later).expect("small transfers are back");
        let burn = BurnRequest {
            expiry_height: later + 100,
            ..burn
        };
        burn_with_event(&mut state, &burn, FEE, later).expect("and so is the way out");
    }

    /// Two transfers that name one event of one block could not both be
    /// minted, so the second is refused before any value moves.
    #[test]
    fn a_domain_block_has_one_transfer_per_event_index() {
        let (mut state, _) = bridged();
        let other_asset = AssetId::for_domain(1, b"second");
        register_asset(&mut state, other_asset, 1).unwrap();
        let (first, second) = (Address::from([0x33; 32]), Address::from([0x34; 32]));
        state.add_balance(&first, 1_000);
        state.add_balance(&second, 1_000);
        lock(&mut state, first, &lock_request(1_000), 0, 5).unwrap();
        let request = LockRequest {
            asset_id: other_asset,
            ..lock_request(1_000)
        };
        let refused = lock(&mut state, second, &request, 0, 5).unwrap_err();
        assert!(refused.contains("is taken"), "{refused}");
        assert_eq!(state.get_balance(&second), 1_000);
        let next = LockRequest {
            event_index: 1,
            ..request
        };
        lock(&mut state, second, &next, 0, 5).expect("the next index is free");
    }

    /// A burn event of the right transfer with another sender and payload is
    /// refused even when the domain put it into its block, and the burn the
    /// hub recorded is released to the owner by its relay.
    #[test]
    fn an_unlock_refuses_forged_burn_fields() {
        use crate::cross_domain::message::CrossDomainMessageParams;

        let mut state = value_domains();
        let owner = Address::from([0x61; 32]);
        let recipient = Address::from([0x22; 32]);
        let relayer = Address::from([0xCA; 32]);
        state.add_balance(&owner, 1_000 + FEE);
        state.add_balance(&recipient, 2_000 + FEE);
        let (transfer, lock_ev) = lock(&mut state, owner, &lock_request(1_000), FEE, 10).unwrap();
        state
            .bridge_state
            .mint(&lock_ev.message.unwrap(), 12)
            .unwrap();
        let burn = BurnRequest {
            message_id: transfer.message_id,
            domain: 2,
            domain_height: 20,
            event_index: 0,
            expiry_height: 400,
            recipient_eth: [0; 20],
        };
        let burned = burn_with_event(&mut state, &burn, FEE, 20).unwrap();

        let message = CrossDomainMessage::new_correlated(
            CrossDomainMessageParams {
                source_domain: 2,
                target_domain: 1,
                source_height: 20,
                event_index: 1,
                nonce: 99,
                sender: Address::from([0xEE; 32]),
                recipient: owner,
                payload_hash: [0xFF; 32],
                kind: MessageKind::BridgeBurn,
                expiry_height: 400,
            },
            transfer.message_id,
        );
        let forged = DomainEvent {
            event_index: 1,
            payload_hash: message.payload_hash,
            message: Some(message),
            ..burned.clone()
        };
        let sealed = seal_block(&mut state, 2, 20, 21, &[burned, forged]);
        let owner_before = state.get_balance(&owner);
        let refused = unlock_from_verified_event(&mut state, &sealed[1], relayer, 25)
            .expect_err("forged burn sender/payload must never unlock transfer");
        assert!(
            refused.contains("sender") || refused.contains("payload"),
            "got: {refused}"
        );
        assert_eq!(state.get_balance(&owner), owner_before);

        let relay = relay_of(&sealed[0]);
        let at = BridgeTxContext {
            height: 25,
            ..ctx(relayer)
        };
        execute_bridge_tx(&mut state, &at, &relay).expect("the burn itself unlocks");
        assert!(state.get_balance(&owner) > owner_before);
    }

    /// A message is registered once in its life. It names an expiry inside the
    /// lifetime ceiling, and when the registry has forgotten it, it is long
    /// expired, whatever the heights of its source domain are.
    #[test]
    fn a_message_the_registry_forgot_is_not_registered_again() {
        use crate::cross_domain::message::{CrossDomainMessage, CrossDomainMessageParams};
        use crate::cross_domain::message_registry::MAX_MESSAGE_LIFETIME_BLOCKS;
        const RETENTION: u64 = 10_000;
        let message = |source_height: u64, expiry_height: u64| {
            CrossDomainMessage::new(CrossDomainMessageParams {
                source_domain: 1,
                target_domain: 2,
                source_height,
                event_index: 0,
                nonce: 1,
                sender: Address::from([0x31; 32]),
                recipient: Address::from([0x32; 32]),
                payload_hash: [0x33; 32],
                kind: MessageKind::Custom(b"statement/v1".to_vec()),
                expiry_height,
            })
        };
        let now = 200_000;
        for source_height in [1, now, 900_000_000] {
            let mut state = AccountState::new();
            for (expiry, reason) in [
                (0, "needs an expiry"),
                (now, "expired"),
                (now + MAX_MESSAGE_LIFETIME_BLOCKS + 1, "lifetime ceiling"),
                (u64::MAX, "lifetime ceiling"),
            ] {
                let refused =
                    register_bridge_message(&mut state, message(source_height, expiry), now)
                        .expect_err(reason);
                assert!(refused.contains(reason), "{refused}");
            }
            let live = message(source_height, now + 1);
            register_bridge_message(&mut state, live.clone(), now).expect("one block to live");
            for height in now..=now + RETENTION {
                let dropped = state.message_registry.prune_expired(height, RETENTION);
                assert_eq!(dropped, 0, "the row is kept at {height}");
            }
            let forgotten = now + 1 + RETENTION;
            assert_eq!(
                state.message_registry.prune_expired(forgotten, RETENTION),
                1
            );
            let refused = register_bridge_message(&mut state, live, forgotten)
                .expect_err("the message is not delivered again");
            assert!(refused.contains("expired"), "{refused}");
        }
    }

    /// A sealed lock of 1,000 units from domain 1 to domain 2.
    fn sealed_lock() -> (AccountState, ProvenBridgeEvent) {
        let mut state = value_domains();
        let owner = Address::from([0x71; 32]);
        state.add_balance(&owner, 1_000 + FEE);
        let (_, event) = lock(&mut state, owner, &lock_request(1_000), FEE, 1).unwrap();
        let sealed = seal_block(&mut state, 1, 5, 4, &[event]).remove(0);
        (state, sealed)
    }

    /// A domain that retires holds nobody's units: a lock from it and a burn
    /// on it both expire by hub blocks and pay back in full, and what was
    /// sealed before can no longer be carried.
    #[test]
    fn a_retired_domain_holds_no_transfer() {
        use crate::domain::registry::DOMAIN_INACTIVITY_RETIREMENT_BLOCKS;
        use crate::settlement::domains::{
            execute_settlement_tx, SettlementTx, SettlementTxContext,
        };
        let retire = |state: &mut AccountState, domain: DomainId| {
            let row = state.settlement.domains.get(domain).unwrap();
            let (operator, bond) = (row.operator.unwrap(), row.operator_bond);
            state.add_balance(&operator, bond);
            state.lock_external_bond(&operator, bond).unwrap();
            state.settlement.domains.open_lease(domain, 0);
            state.current_block_height = DOMAIN_INACTIVITY_RETIREMENT_BLOCKS;
            let context = SettlementTxContext {
                sender: operator,
                fee: FEE,
                chain_id: 45_262,
                bls: crate::cross_domain::external::intake::IntakeState::production_bls,
            };
            let tx = SettlementTx::RetireDomain { domain_id: domain };
            execute_settlement_tx(state, &context, &tx).expect("the domain retires");
        };
        let sweep = |state: &mut AccountState| {
            let released = state.bridge_state.sweep_expired_locks(u64::MAX);
            for (to, amount) in &released {
                state.add_balance(to, amount.get());
            }
            released.len()
        };
        let owner = Address::from([0x71; 32]);
        let holder = lock_request(1).recipient;
        let carrier = Address::from([0x73; 32]);

        let (mut locked, sealed) = sealed_lock();
        retire(&mut locked, 1);
        execute_bridge_tx(
            &mut locked,
            &ctx(carrier),
            &BridgeTx::Mint(Box::new(sealed.clone())),
        )
        .expect_err("a retired domain proves no lock");
        assert_eq!(sweep(&mut locked), 1);
        assert_eq!(locked.get_balance(&owner), 1_000 + FEE);

        let (mut burned, sealed) = sealed_lock();
        execute_bridge_tx(
            &mut burned,
            &ctx(carrier),
            &BridgeTx::Mint(Box::new(sealed.clone())),
        )
        .unwrap();
        burned.add_balance(&holder, FEE);
        let held = burned.get_balance(&holder);
        let request = BurnRequest {
            message_id: sealed.event.message.as_ref().unwrap().message_id,
            domain: 2,
            domain_height: 9,
            event_index: 0,
            expiry_height: 600,
            recipient_eth: [0; 20],
        };
        burn_with_event(&mut burned, &request, FEE, 6).unwrap();
        assert!(burned.get_balance(&holder) < held);
        retire(&mut burned, 2);
        assert_eq!(sweep(&mut burned), 1);
        assert_eq!(burned.get_balance(&holder), held);
        // A second burn there could never be proven, so it is refused.
        let refused = burn_with_event(
            &mut burned,
            &BurnRequest {
                domain_height: 10,
                expiry_height: 700,
                ..request
            },
            FEE,
            650,
        )
        .expect_err("a retired domain takes no burn");
        assert!(refused.contains("not registered"), "{refused}");
    }

    /// Both doors that carry a lock ask for the same things: the relay door
    /// that names the event by its message is no way around the finality of
    /// the hub, the ceiling of the domain, a frozen domain or a second
    /// commitment of the block, and a refusal leaves every root in place.
    #[test]
    fn a_relay_asks_for_what_a_mint_asks_for() {
        use crate::consensus::ldf::lanes::{CommitteeSeat, LaneMember, LaneSet};
        use crate::consensus::ldf::sig::{Lane, LaneSigner};
        type Break = fn(&mut AccountState);
        let carrier = Address::from([0x73; 32]);
        let not_final: Break = |state| {
            let key = LaneSigner::lms(budlum_budl::lms::LmsHeight::H5, [7; 32], [7; 16]).key();
            let mut committee = LaneSet::new(Lane::B);
            let member = LaneMember {
                id: [7; 32],
                weight: 1,
                key,
                export_key: Vec::new(),
                next: None,
                standby: None,
            };
            committee.insert(member).unwrap();
            let ldf = &mut state.settlement.ldf;
            ldf.committee = committee;
            ldf.committee_seats = vec![CommitteeSeat {
                seat: 0,
                member: [7; 32],
            }];
            ldf.final_height = 3;
        };
        let no_ceiling: Break = |state| {
            state.bridge_state.economic_guard =
                crate::cross_domain::economic_guard::BridgeEconomicGuard::default();
        };
        let frozen: Break = |state| {
            let domain = state.settlement.domains.get_mut(1).unwrap();
            domain.status = crate::domain::types::DomainStatus::Frozen;
        };
        let expired: Break = |state| state.current_block_height = 500;
        for (what, reason, spoil) in [
            ("not final", "waits for hub finality", not_final),
            ("no ceiling", "ceiling is installed", no_ceiling),
            ("frozen", "", frozen),
            ("expired", "expired", expired),
        ] {
            let (mut state, sealed) = sealed_lock();
            spoil(&mut state);
            let at = BridgeTxContext {
                height: state.current_block_height.max(5),
                ..ctx(carrier)
            };
            let before = (
                state.bridge_state.root(),
                state.settlement.root(),
                state.total_bud_committed(),
            );
            for door in [BridgeTx::Mint(Box::new(sealed.clone())), relay_of(&sealed)] {
                let refused = execute_bridge_tx(&mut state, &at, &door).unwrap_err();
                assert!(refused.to_string().contains(reason), "{what}: {refused}");
                let after = (
                    state.bridge_state.root(),
                    state.settlement.root(),
                    state.total_bud_committed(),
                );
                assert_eq!(after, before, "{what}: a refusal changes nothing");
            }
        }
    }

    /// A freeze counts from its place in the block. The value that moved in
    /// front of it stands, and behind it no door moves any: not the carrier of
    /// a lock that is already sealed, not a new lock out of the domain or into
    /// it, not a fact the domain vouched for.
    #[test]
    fn a_freeze_in_the_middle_of_a_block_stops_every_value_door_behind_it() {
        use crate::settlement::domains::{accept_commitment, CommitmentOutcome};
        type Contradiction = fn(&mut crate::domain::types::DomainCommitment);
        let rival: Contradiction = |tip| {
            tip.domain_block_hash = [0xEE; 32];
            tip.state_root = [0xEF; 32];
        };
        let broken_parent: Contradiction = |tip| {
            tip.domain_height += 1;
            tip.domain_block_hash = [0xEE; 32];
            tip.parent_domain_block_hash = [0xED; 32];
        };
        let owner = Address::from([0x71; 32]);
        let carrier = Address::from([0x73; 32]);
        for contradiction in [rival, broken_parent] {
            let mut state = value_domains();
            let at_home_in_2 = AssetId([0xA2; 32]);
            register_asset(&mut state, at_home_in_2, 2).unwrap();
            state.add_balance(&owner, 5_000);
            let locks = [0, 1].map(|event_index| {
                let request = LockRequest {
                    event_index,
                    ..lock_request(1_000)
                };
                lock(&mut state, owner, &request, FEE, 1).unwrap().1
            });
            let sealed = seal_block(&mut state, 1, 5, 4, &locks);
            let mut tip = state
                .settlement
                .commitments
                .find_by_height(1, 5)
                .unwrap()
                .clone();
            contradiction(&mut tip);
            let fact = crate::settlement::binding_proof::lock_event_fact_id(1, 5, 0);
            let out_of = |source_domain, target_domain, asset_id| {
                BridgeTx::Lock(LockRequest {
                    source_domain,
                    target_domain,
                    asset_id,
                    source_height: 9,
                    ..lock_request(500)
                })
            };
            let mint = |event: &ProvenBridgeEvent| BridgeTx::Mint(Box::new(event.clone()));

            // One block, transaction by transaction.
            let block = state.clone();
            execute_bridge_tx(&mut state, &ctx(carrier), &mint(&sealed[0])).unwrap();
            assert!(state.settlement.facts.get(&fact).is_some());
            assert!(matches!(
                accept_commitment(&mut state, tip.clone()).unwrap(),
                CommitmentOutcome::Frozen(_)
            ));
            let frozen = (state.bridge_state.root(), state.total_bud_committed());
            let behind = [
                (carrier, mint(&sealed[1])),
                (carrier, relay_of(&sealed[1])),
                (owner, out_of(1, 2, ASSET)),
                (owner, out_of(2, 1, at_home_in_2)),
            ];
            for (sender, door) in &behind {
                // Each of them goes through while the domain is whole.
                execute_bridge_tx(&mut block.clone(), &ctx(*sender), door).unwrap();
                execute_bridge_tx(&mut state, &ctx(*sender), door).unwrap_err();
            }
            assert!(state.settlement.usable_fact(&fact, 5).is_err());
            assert_eq!(
                (state.bridge_state.root(), state.total_bud_committed()),
                frozen
            );

            // The same block with the contradiction in front.
            let mut state = block;
            accept_commitment(&mut state, tip).unwrap();
            for door in [mint(&sealed[0]), relay_of(&sealed[0])] {
                execute_bridge_tx(&mut state, &ctx(carrier), &door).unwrap_err();
            }
            // Nothing is lost: what no carrier can move goes home at its end.
            let before = state.get_balance(&owner);
            crate::chain::blockchain::Blockchain::apply_bridge_sweep_to_state(&mut state, 500)
                .unwrap();
            assert_eq!(state.get_balance(&owner), before + 2_000);
        }
    }

    /// Whichever door carries the lock, its value moves once, its fact is
    /// used up, and the event leaves the queue with its carrier's name.
    #[test]
    fn a_lock_is_carried_once_through_either_door() {
        let carrier = Address::from([0x73; 32]);
        for first_relays in [true, false] {
            let (mut state, sealed) = sealed_lock();
            let message_id = sealed.event.message.as_ref().unwrap().message_id;
            let doors = [relay_of(&sealed), BridgeTx::Mint(Box::new(sealed.clone()))];
            let (first, second) = if first_relays {
                (&doors[0], &doors[1])
            } else {
                (&doors[1], &doors[0])
            };
            execute_bridge_tx(&mut state, &ctx(carrier), first).unwrap();
            let queue = &state.settlement.relayer;
            assert_eq!(queue.pending_count(), 0);
            assert_eq!(
                queue.ledger.get_record(&message_id).unwrap().relayer,
                carrier
            );
            let fact = crate::settlement::binding_proof::lock_event_fact_id(1, 5, 0);
            assert!(state.settlement.facts.get(&fact).unwrap().consumed);
            let supply = state.total_bud_committed();
            for again in [first, second] {
                assert!(execute_bridge_tx(&mut state, &ctx(carrier), again).is_err());
            }
            assert_eq!(state.total_bud_committed(), supply);
        }
    }

    #[test]
    fn a_relay_refuses_two_commitments_of_one_height() {
        let (mut state, sealed) = sealed_lock();
        let commitments = &mut state.settlement.commitments;
        let other = crate::domain::types::DomainCommitment {
            domain_block_hash: [0xB2; 32],
            event_root: [0xEE; 32],
            sequence: 2,
            ..commitments.find_by_height(1, 5).unwrap()
        };
        commitments.insert_at_height(other, 4).unwrap();
        let carrier = Address::from([0x73; 32]);
        let refused = execute_bridge_tx(&mut state, &ctx(carrier), &relay_of(&sealed))
            .expect_err("conflicting commitments at same (domain, height) must fail closed");
        assert!(refused.to_string().contains("conflicting"), "{refused}");
    }

    /// A bridge between domains 1 and 2 that random steps drive, and what
    /// those steps did to it.
    struct History {
        state: AccountState,
        random: u64,
        now: u64,
        /// The events of each domain's open block.
        open: [Vec<DomainEvent>; 2],
        /// Every event a block sealed, carried already or not.
        sealed: Vec<ProvenBridgeEvent>,
        /// Steps that landed, by name.
        landed: std::collections::BTreeMap<&'static str, u32>,
    }

    impl History {
        const USERS: [Address; 4] = [
            Address([0x91; 32]),
            Address([0x92; 32]),
            Address([0x93; 32]),
            Address([0x94; 32]),
        ];

        /// The users hold the whole supply: a unit the bridge made up would
        /// cross the cap, and a unit it lost would show.
        fn new(seed: u64) -> Self {
            let mut state = value_domains();
            register_asset(&mut state, AssetId::for_domain(2, b"other"), 2).unwrap();
            for user in Self::USERS {
                state.add_balance(&user, crate::tokenomics::BUD_TOTAL_SUPPLY / 4);
            }
            Self {
                state,
                random: seed,
                now: 1,
                open: [Vec::new(), Vec::new()],
                sealed: Vec::new(),
                landed: std::collections::BTreeMap::new(),
            }
        }

        /// A number below `bound`, from a splitmix sequence.
        fn below(&mut self, bound: u64) -> u64 {
            self.random = self.random.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.random;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            (z ^ (z >> 31)) % bound
        }

        fn user(&mut self) -> Address {
            Self::USERS[usize::try_from(self.below(4)).unwrap()]
        }

        /// The block `domain` builds and the index its next event takes.
        fn slot(&self, domain: DomainId) -> (u64, u32) {
            let row = self.state.settlement.domains.get(domain).unwrap();
            let events = self.open[usize::from(domain == 2)].len();
            (
                row.last_committed_height + 1,
                u32::try_from(events).unwrap(),
            )
        }

        /// Run a transaction. A refused one changes nothing at all.
        fn run(&mut self, name: &'static str, sender: Address, tx: &BridgeTx) -> bool {
            let books = |state: &AccountState| {
                let mut balances: Vec<_> = state.get_all_balances().into_iter().collect();
                balances.sort_unstable();
                (
                    state.bridge_state.root(),
                    state.settlement.root(),
                    state.message_registry.root(),
                    balances,
                )
            };
            let before = books(&self.state);
            let at = BridgeTxContext {
                height: self.now,
                ..ctx(sender)
            };
            if let Err(refused) = execute_bridge_tx(&mut self.state, &at, tx) {
                assert_eq!(books(&self.state), before, "{name} refused: {refused}");
                *self.landed.entry("refusal").or_default() += 1;
                return false;
            }
            *self.landed.entry(name).or_default() += 1;
            true
        }

        /// The event the step just queued goes into `domain`'s open block.
        fn note_event(&mut self, domain: DomainId) {
            let (height, index) = self.slot(domain);
            let queue = &self.state.settlement.relayer;
            let event = queue
                .pending_of(domain, height)
                .map(|relay| &relay.source_event)
                .find(|event| event.event_index == index)
                .cloned()
                .expect("a lock or a burn queues its event");
            self.open[usize::from(domain == 2)].push(event);
        }

        fn lock_step(&mut self) {
            let (source_domain, asset_id) = match self.below(2) {
                0 => (1, ASSET),
                _ => (2, AssetId::for_domain(2, b"other")),
            };
            let (source_height, event_index) = self.slot(source_domain);
            let (owner, recipient) = (self.user(), self.user());
            // Mostly amounts the ceiling lets through, now and then one it
            // stops or the owner does not have.
            let most = if self.below(8) == 0 {
                crate::tokenomics::BUD_TOTAL_SUPPLY / 3
            } else {
                400_000
            };
            let amount = self.below(most);
            let request = LockRequest {
                source_domain,
                target_domain: 3 - source_domain,
                source_height,
                event_index,
                asset_id,
                recipient,
                amount,
                expiry_height: self.now + self.below(60),
            };
            if self.run("lock", owner, &BridgeTx::Lock(request)) {
                self.note_event(source_domain);
            }
        }

        fn burn_step(&mut self) {
            let minted: Vec<_> = self
                .sealed
                .iter()
                .filter_map(|proven| proven.event.message.as_ref())
                .filter_map(|m| self.state.bridge_state.get_transfer(&m.message_id))
                .filter_map(|transfer| match transfer.status {
                    BridgeStatus::Minted { domain } => {
                        Some((transfer.message_id, transfer.recipient, domain))
                    }
                    _ => None,
                })
                .collect();
            if minted.is_empty() {
                return;
            }
            let at = usize::try_from(self.below(minted.len() as u64)).unwrap();
            let (message_id, holder, domain) = minted[at];
            let (domain_height, event_index) = self.slot(domain);
            let burn = BurnRequest {
                message_id,
                domain,
                domain_height,
                event_index,
                expiry_height: self.now + self.below(60),
                recipient_eth: [0; 20],
            };
            let burner = if self.below(5) == 0 {
                self.user()
            } else {
                holder
            };
            if self.run("burn", burner, &BridgeTx::BurnWithEvent(burn)) {
                self.note_event(domain);
            }
        }

        fn seal_step(&mut self) {
            let domain = if self.below(2) == 0 { 1 } else { 2 };
            let events = std::mem::take(&mut self.open[usize::from(domain == 2)]);
            let (height, _) = self.slot(domain);
            let sealed = seal_block(&mut self.state, domain, height, self.now, &events);
            self.sealed.extend(sealed);
        }

        /// Carry some sealed event, new or old, through some door.
        fn carry_step(&mut self) {
            if self.sealed.is_empty() {
                return;
            }
            // Mostly a recent event, sometimes any event there ever was.
            let len = self.sealed.len() as u64;
            let window = if self.below(4) == 0 { len } else { len.min(12) };
            let at = usize::try_from(len - 1 - self.below(window)).unwrap();
            let proven = self.sealed[at].clone();
            let (name, tx) = match self.below(3) {
                0 => ("mint", BridgeTx::Mint(Box::new(proven))),
                1 => ("unlock", BridgeTx::Unlock(Box::new(proven))),
                _ => ("relay", relay_of(&proven)),
            };
            let carrier = self.user();
            self.run(name, carrier, &tx);
        }

        fn freeze_step(&mut self) {
            use crate::domain::types::DomainStatus;
            let domain = if self.below(2) == 0 { 1 } else { 2 };
            let thaw = self.below(4) != 0;
            let row = self.state.settlement.domains.get_mut(domain).unwrap();
            row.status = if thaw {
                DomainStatus::Active
            } else {
                DomainStatus::Frozen
            };
        }

        /// Blocks go by, and each of them pays the expired rows back.
        fn time_step(&mut self, blocks: u64) {
            for _ in 0..blocks {
                self.now += 1;
                let paid = crate::chain::blockchain::Blockchain::apply_bridge_sweep_to_state(
                    &mut self.state,
                    self.now,
                )
                .unwrap();
                *self.landed.entry("expiry").or_default() += u32::try_from(paid.len()).unwrap();
            }
            self.state.settlement.relayer.sweep_retired(self.now);
            self.state.settlement.facts.expire(self.now);
            self.state.current_block_height = self.now;
        }

        /// Every unit is in a balance or in a bridge row, and they are all
        /// the units there ever were.
        fn check(&self) {
            let supply = u128::from(crate::tokenomics::BUD_TOTAL_SUPPLY);
            let held = self.state.bridge_state.held_units();
            assert_eq!(self.state.circulating_supply() + held, supply);
            assert_eq!(self.state.total_bud_committed(), supply);
        }
    }

    /// The bridge moves units and never makes or loses one. Locks, mints,
    /// relays, burns, unlocks, replays, expiries, freezes and thaws of two
    /// domains come in a random order. After each of them the supply is what
    /// it was and a refused one has changed nothing; and when the last expiry
    /// has passed no unit is left in the bridge.
    #[test]
    fn a_random_bridge_history_conserves_every_unit() {
        let mut landed = std::collections::BTreeMap::new();
        for seed in 0..12 {
            let mut history = History::new(crate::tests::random_history::salt() ^ seed);
            for _ in 0..600 {
                match history.below(20) {
                    0..=4 => history.lock_step(),
                    5..=6 => history.burn_step(),
                    7..=9 => history.seal_step(),
                    10..=16 => history.carry_step(),
                    17 => history.freeze_step(),
                    18 => {
                        let blocks = 1 + history.below(8);
                        history.time_step(blocks);
                    }
                    // Longer than the rows, the relay ledger and the queue
                    // are kept: an old event meets a bridge that forgot it.
                    _ if history.below(30) == 0 => history.time_step(12_000),
                    _ => history.time_step(1),
                }
                history.check();
            }
            history.time_step(60);
            history.check();
            assert_eq!(history.state.bridge_state.held_units(), 0);
            for (name, count) in history.landed {
                *landed.entry(name).or_insert(0) += count;
            }
        }
        for name in [
            "lock", "mint", "relay", "burn", "unlock", "expiry", "refusal",
        ] {
            let count = landed.get(name).copied().unwrap_or(0);
            assert!(count > 50, "{name} landed {count} times: {landed:?}");
        }
    }

    /// The prover bond, the key pin and the double-root report are three
    /// signed doors: a prover backs a governed ceiling with its own balance,
    /// pins its key once, and any sender who holds two roots that key signed
    /// for one height freezes the domain, slashes the bond and is paid.
    #[test]
    fn a_bonded_prover_pins_once_and_a_double_root_report_slashes_it() {
        use crate::crypto::primitives::KeyPair;
        let (mut state, prover) = bridged();
        install_test_ceiling(&mut state, 1);
        let stranger = Address::from([0x72; 32]);
        let reporter = Address::from([0x73; 32]);
        state.add_balance(&prover, 10_000);
        state.add_balance(&stranger, 10_000);
        let key = KeyPair::from_seed(&[0x71; 32]).unwrap();
        let stranger_key = KeyPair::from_seed(&[0x72; 32]).unwrap();

        let pin = |k: &KeyPair| BridgeTx::PinProver {
            domain: 1,
            prover_ed25519_pubkey: k.public_key_bytes(),
        };
        assert!(execute_bridge_tx(&mut state, &ctx(prover), &pin(&key)).is_err());
        let post = |atoms| BridgeTx::PostProverBond {
            domain: 1,
            bond_atoms: atoms,
        };
        assert!(execute_bridge_tx(&mut state, &ctx(prover), &post(0)).is_err());
        assert!(execute_bridge_tx(
            &mut state,
            &ctx(prover),
            &BridgeTx::PostProverBond {
                domain: 9,
                bond_atoms: 1
            }
        )
        .is_err());
        execute_bridge_tx(&mut state, &ctx(prover), &post(4_000)).unwrap();
        assert_eq!(state.get_balance(&prover), 6_000);
        // A live bond is neither displaced by a stranger nor shrunk by its owner.
        assert!(execute_bridge_tx(&mut state, &ctx(stranger), &post(5_000)).is_err());
        assert!(execute_bridge_tx(&mut state, &ctx(prover), &post(3_000)).is_err());
        execute_bridge_tx(&mut state, &ctx(prover), &post(5_000)).unwrap();
        assert_eq!(state.get_balance(&prover), 5_000);

        assert!(execute_bridge_tx(&mut state, &ctx(stranger), &pin(&stranger_key)).is_err());
        execute_bridge_tx(&mut state, &ctx(prover), &pin(&key)).unwrap();
        assert!(execute_bridge_tx(&mut state, &ctx(prover), &pin(&stranger_key)).is_err());

        let root_a = [0xAA; 32];
        let root_b = [0xBB; 32];
        let stmt_a =
            crate::cross_domain::economic_guard::contradiction_statement_bytes(1, 77, &root_a);
        let stmt_b =
            crate::cross_domain::economic_guard::contradiction_statement_bytes(1, 77, &root_b);
        let report = |sig_a: Vec<u8>| BridgeTx::ReportDoubleRoot {
            domain: 1,
            domain_height: 77,
            state_root_a: root_a,
            ed25519_sig_a: sig_a,
            state_root_b: root_b,
            ed25519_sig_b: key.sign(&stmt_b).to_vec(),
        };
        assert!(execute_bridge_tx(&mut state, &ctx(reporter), &report(vec![0; 63])).is_err());
        assert!(execute_bridge_tx(
            &mut state,
            &ctx(reporter),
            &report(stranger_key.sign(&stmt_a).to_vec())
        )
        .is_err());
        execute_bridge_tx(
            &mut state,
            &ctx(reporter),
            &report(key.sign(&stmt_a).to_vec()),
        )
        .unwrap();
        assert!(state.get_balance(&reporter) > 0);
        let record = state.bridge_state.economic_guard.record(1).unwrap();
        assert!(matches!(
            record.status,
            crate::cross_domain::economic_guard::DomainGuardStatus::FrozenByContradiction { .. }
        ));
        assert_eq!(record.prover_bond.as_ref().map(|b| b.live_atoms()), Some(0));
        assert!(execute_bridge_tx(
            &mut state,
            &ctx(reporter),
            &report(key.sign(&stmt_a).to_vec())
        )
        .is_err());
    }

    /// Domain 1 under a ceiling of authorities, where nothing but the prover
    /// bond backs a transfer, with its operator's bond of 5,000 behind it and
    /// its key pinned.
    fn backed_by_a_bond() -> (AccountState, Address, crate::crypto::primitives::KeyPair) {
        use crate::cross_domain::economic_guard::DomainCeilingPolicy;
        use crate::cross_domain::external::spec::SecurityBacking;
        let (mut state, prover) = bridged();
        let policy = DomainCeilingPolicy {
            backing: SecurityBacking::Authority { count: 3 },
            ..DomainCeilingPolicy::default()
        };
        state
            .bridge_state
            .economic_guard
            .configure_domain(1, policy, None)
            .unwrap();
        state.add_balance(&prover, 10_000);
        let key = crate::crypto::primitives::KeyPair::from_seed(&[0x71; 32]).unwrap();
        for write in [
            BridgeTx::PostProverBond {
                domain: 1,
                bond_atoms: 5_000,
            },
            BridgeTx::PinProver {
                domain: 1,
                prover_ed25519_pubkey: key.public_key_bytes(),
            },
        ] {
            execute_bridge_tx(&mut state, &ctx(prover), &write).unwrap();
        }
        (state, prover, key)
    }

    fn ceiling_of(state: &AccountState, domain: DomainId) -> u128 {
        crate::cross_domain::economic_guard::effective_ceiling_atoms(
            state.bridge_state.economic_guard.record(domain).unwrap(),
        )
    }

    /// `key` signed two roots for height 77 of domain 1.
    fn double_root(key: &crate::crypto::primitives::KeyPair) -> BridgeTx {
        let signed = |root: [u8; 32]| {
            key.sign(
                &crate::cross_domain::economic_guard::contradiction_statement_bytes(1, 77, &root),
            )
            .to_vec()
        };
        BridgeTx::ReportDoubleRoot {
            domain: 1,
            domain_height: 77,
            state_root_a: [0xAA; 32],
            ed25519_sig_a: signed([0xAA; 32]),
            state_root_b: [0xBB; 32],
            ed25519_sig_b: signed([0xBB; 32]),
        }
    }

    /// There is one bond behind a ceiling and a live one is not displaced. A
    /// stranger who could put one atom there would shut the domain's bridge
    /// for as long as they liked, so the place is the operator's.
    #[test]
    fn a_stranger_cannot_take_the_bond_seat_of_a_domain() {
        let (mut state, operator) = bridged();
        install_test_ceiling(&mut state, 1);
        let open = ceiling_of(&state, 1);
        let stranger = Address::from([0x72; 32]);
        for who in [stranger, operator] {
            state.add_balance(&who, 10_000);
        }
        let post = |bond_atoms| BridgeTx::PostProverBond {
            domain: 1,
            bond_atoms,
        };
        let refusal = execute_bridge_tx(&mut state, &ctx(stranger), &post(1)).unwrap_err();
        assert!(refusal.to_string().contains("operator"), "{refusal}");
        assert_eq!(ceiling_of(&state, 1), open);
        assert_eq!(state.get_balance(&stranger), 10_000);
        execute_bridge_tx(&mut state, &ctx(operator), &post(4_000)).unwrap();
    }

    /// A prover bond comes home: it backs nothing from the moment its exit
    /// begins, stays in escrow for the unbonding window, and is paid out once
    /// and whole. The seat is then free for a new bond with a new key.
    #[test]
    fn a_prover_bond_leaves_after_its_window_and_backs_nothing_meanwhile() {
        let (mut state, prover, _) = backed_by_a_bond();
        let supply = state.total_bud_committed();
        let leave = BridgeTx::UnbondProver { domain: 1 };
        let withdraw = BridgeTx::WithdrawProverBond { domain: 1 };
        let post = BridgeTx::PostProverBond {
            domain: 1,
            bond_atoms: 6_000,
        };
        assert_eq!(ceiling_of(&state, 1), 4_500);
        let early = execute_bridge_tx(&mut state, &ctx(prover), &withdraw).unwrap_err();
        assert!(early.to_string().contains("not begun"), "{early}");
        let stranger = Address::from([0x72; 32]);
        for write in [&leave, &withdraw] {
            assert!(execute_bridge_tx(&mut state, &ctx(stranger), write).is_err());
        }

        state.epoch_index = 40;
        let standing = state.bridge_state.economic_guard.root();
        execute_bridge_tx(&mut state, &ctx(prover), &leave).unwrap();
        assert_ne!(state.bridge_state.economic_guard.root(), standing);
        assert_eq!(ceiling_of(&state, 1), 0);
        assert!(execute_bridge_tx(&mut state, &ctx(prover), &leave).is_err());
        assert!(execute_bridge_tx(&mut state, &ctx(prover), &post).is_err());

        let window = state.registry.params().unbonding_epochs;
        state.epoch_index = 40 + window - 1;
        let waiting = execute_bridge_tx(&mut state, &ctx(prover), &withdraw).unwrap_err();
        assert!(waiting.to_string().contains("window"), "{waiting}");
        assert_eq!(state.get_balance(&prover), 5_000);
        state.epoch_index += 1;
        execute_bridge_tx(&mut state, &ctx(prover), &withdraw).unwrap();
        assert_eq!(state.get_balance(&prover), 10_000);
        assert!(state.external_bond_escrow.is_empty());
        assert_eq!(state.total_bud_committed(), supply);
        assert!(execute_bridge_tx(&mut state, &ctx(prover), &withdraw).is_err());

        execute_bridge_tx(&mut state, &ctx(prover), &post).unwrap();
        let next = crate::crypto::primitives::KeyPair::from_seed(&[0x73; 32]).unwrap();
        let pin = BridgeTx::PinProver {
            domain: 1,
            prover_ed25519_pubkey: next.public_key_bytes(),
        };
        execute_bridge_tx(&mut state, &ctx(prover), &pin).unwrap();
        assert_eq!(ceiling_of(&state, 1), 5_400);
    }

    /// The way out is no way around the evidence: a double root reported on
    /// the last epoch of the window takes the bond that is leaving.
    #[test]
    fn a_leaving_prover_bond_still_answers_for_a_double_root() {
        let (mut state, prover, key) = backed_by_a_bond();
        let reporter = Address::from([0x73; 32]);
        execute_bridge_tx(
            &mut state,
            &ctx(prover),
            &BridgeTx::UnbondProver { domain: 1 },
        )
        .unwrap();
        let window = state.registry.params().unbonding_epochs;
        state.epoch_index += window - 1;
        execute_bridge_tx(&mut state, &ctx(reporter), &double_root(&key)).unwrap();
        assert!(state.get_balance(&reporter) > 0);
        state.epoch_index += 1;
        assert!(execute_bridge_tx(
            &mut state,
            &ctx(prover),
            &BridgeTx::WithdrawProverBond { domain: 1 }
        )
        .is_err());
        assert_eq!(state.get_balance(&prover), 5_000);
        assert!(state.external_bond_escrow.is_empty());
    }

    /// The freeze of a contradiction has no end, and a bond the contradiction
    /// did not take is not held by it: it leaves through the same window.
    #[test]
    fn a_bond_behind_a_frozen_ceiling_leaves_too() {
        let (mut state, prover, _) = backed_by_a_bond();
        state
            .bridge_state
            .economic_guard
            .freeze_from_intake_contradiction(1, [0xEE; 32], 5);
        execute_bridge_tx(
            &mut state,
            &ctx(prover),
            &BridgeTx::UnbondProver { domain: 1 },
        )
        .unwrap();
        state.epoch_index += state.registry.params().unbonding_epochs;
        execute_bridge_tx(
            &mut state,
            &ctx(prover),
            &BridgeTx::WithdrawProverBond { domain: 1 },
        )
        .unwrap();
        assert_eq!(state.get_balance(&prover), 10_000);
        assert_eq!(ceiling_of(&state, 1), 0);
    }

    /// A relay mint credits the recipient and then the relayer with no
    /// rollback between, so the pre-check is what keeps a mint from landing
    /// half: when both credits go to one account, each fits alone and only
    /// their sum overflows, and the sum is what is refused.
    #[test]
    fn the_relay_credit_pre_check_catches_the_sum() {
        let mut state = AccountState::new();
        let both = Address::from([0x31; 32]);
        let other = Address::from([0x32; 32]);
        state.add_balance(&both, u64::MAX - 10);
        assert!(ensure_relay_credits_fit(&state, (both, 6), (other, 6)).is_ok());
        assert!(ensure_relay_credits_fit(&state, (both, 6), (both, 4)).is_ok());
        assert!(ensure_relay_credits_fit(&state, (both, 6), (both, 6)).is_err());
        assert!(ensure_relay_credits_fit(&state, (both, 11), (other, 0)).is_err());
    }

    /// A lock-and-mint opens only when the domain is priced, backed and
    /// bonded: with no ceiling the mint is refused, with a ceiling but no
    /// verified backing it reads zero, a backing with no bond earns nothing,
    /// and once a prover bond stands behind the verified backing the same
    /// mint lands within the bond's haircut.
    #[test]
    fn a_mint_lands_only_once_the_domain_is_priced_backed_and_bonded() {
        use crate::cross_domain::economic_guard::DomainCeilingPolicy;
        use crate::cross_domain::event_tree::DomainEventTree;
        use crate::cross_domain::external::spec::SecurityBacking;
        use crate::crypto::facts::ObservedScheme;
        use crate::crypto::scheme::SchemeId;
        use crate::domain::types::DomainCommitment;
        use crate::registry::role::roles::RELAYER;
        use crate::settlement::domains::accept_verified_commitment;

        let mut state = AccountState::new();
        let d10 = default_domain(10, ConsensusKind::PoW, 45262, POW_HEADER_CHAIN_ADAPTER, 6);
        let d11 = default_domain(11, ConsensusKind::PoW, 45263, POW_HEADER_CHAIN_ADAPTER, 6);
        let d10_operator = d10.operator.expect("an operated domain");
        crate::settlement::domains::register_domain(&mut state, d10).unwrap();
        crate::settlement::domains::register_domain(&mut state, d11).unwrap();
        register_asset(&mut state, ASSET, 10).unwrap();
        let owner = Address::from([0x41; 32]);
        let recipient = Address::from([0x22; 32]);
        let carrier = Address::from([0xCA; 32]);
        let prover = d10_operator;
        let min_stake = state.registry.params().min_stake;
        state.add_balance(&owner, 10_000 + FEE);
        state.add_balance(&recipient, FEE);
        state.add_balance(&prover, 10_000);
        state.add_balance(&carrier, min_stake.saturating_add(1_000));
        state
            .registry
            .register(carrier, RELAYER, min_stake, 0)
            .unwrap();

        let lock_req = LockRequest {
            source_domain: 10,
            target_domain: 11,
            source_height: 1,
            event_index: 0,
            asset_id: ASSET,
            recipient,
            amount: 500,
            expiry_height: 500,
        };
        let (_, lock_event) = lock(&mut state, owner, &lock_req, FEE, 1).unwrap();
        let mut tree = DomainEventTree::new();
        tree.push(lock_event.clone());
        let proof = tree.proof(0).unwrap();
        let block_hash = [0xD1; 32];
        accept_verified_commitment(
            &mut state,
            DomainCommitment {
                domain_id: 10,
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
            },
        )
        .unwrap();
        let mint = BridgeTx::Mint(Box::new(ProvenBridgeEvent {
            domain: 10,
            height: 1,
            sequence: 0,
            expected_block_hash: block_hash,
            event: lock_event,
            proof,
        }));

        assert!(execute_bridge_tx(&mut state, &ctx(carrier), &mint).is_err());
        state
            .bridge_state
            .economic_guard
            .configure_domain(
                10,
                DomainCeilingPolicy {
                    window_blocks: 100,
                    ..DomainCeilingPolicy::default()
                },
                None,
            )
            .unwrap();
        assert!(execute_bridge_tx(&mut state, &ctx(carrier), &mint).is_err());
        state
            .bridge_state
            .economic_guard
            .adopt_intake_backing(
                10,
                SecurityBacking::SignatureSet {
                    scheme: ObservedScheme::Scheme(SchemeId::ED25519),
                    signers: 4,
                    required: 3,
                    total_weight: 1_000_000,
                    slashable: true,
                },
            )
            .unwrap();
        assert!(
            execute_bridge_tx(&mut state, &ctx(carrier), &mint).is_err(),
            "a backing with no bond earns nothing"
        );
        execute_bridge_tx(
            &mut state,
            &ctx(prover),
            &BridgeTx::PostProverBond {
                domain: 10,
                bond_atoms: 2_000,
            },
        )
        .unwrap();
        execute_bridge_tx(&mut state, &ctx(carrier), &mint).unwrap();
        assert!(state.get_balance(&recipient) > FEE);
    }
}
