//! WIRING: wired - `SettlementTx::RelayerIntent` carries intent, bid,
//! award, fulfilment and expiry writes through the consensus settlement door.
//!
//! Relayer Policy Layer primitives.
//!
//! Relayers remain permissionless; safety comes from signed intent bounds,
//! deadlines, replay ids, fee caps, explicit owner escrow, anchored receipt
//! proofs and slashable RELAYER bonds. The settlement door pays the winning
//! solver from the locked maximum fee and refunds the remainder. An overdue
//! intent cannot be pruned silently: its owner is refunded and an unhonoured
//! active award may be slashed before the rows leave consensus state.
//!
//! The inbound bridge direction remains separate: `split_bridge_fee` pays the
//! relayer out of an arriving asset. This module is the outbound intent layer,
//! and it deliberately accepts only externally anchored receipt proofs for the
//! settlement operation; unsupported action adapters fail closed rather than
//! claiming that a request completed.

use crate::core::address::Address;
use crate::core::transaction::{ExternalChain, RelayerExternalResult};
use crate::crypto::facts::QuantumClass;
use crate::security::quantum_canary::{AlarmKind, AlarmLevel, QuantumAlarmState};
use bincode::Options;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const MAX_RELAYER_INTENTS: usize = 10_000;
pub(crate) const MAX_RELAYER_BIDS_PER_INTENT: usize = 64;
pub(crate) const MAX_RELAYER_SETTLEMENTS: usize = 10_000;
/// Longest time an intent may hold one of the `MAX_RELAYER_INTENTS` slots.
///
/// The prune sweep keeps every escrowed row until its deadline, so an unbounded
/// deadline rents a global slot for the life of the chain. 259,200 blocks is
/// about nine days at the three-second testnet slot.
const MAX_RELAYER_INTENT_LIFETIME_BLOCKS: u64 = 259_200;

/// The longest a domain freeze may carry an intent past its signed deadline.
/// Only governance thaws a domain and nothing obliges it to, so a suspension
/// without an end would hold the owner's escrow and the awarded relayer's
/// bond for as long as the domain stays frozen.
pub(crate) const MAX_FREEZE_GRACE_BLOCKS: u64 = 100_800;
/// Minimum time a new award must leave both the selected solver and the
/// intent to deliver an anchored proof; operators should use longer windows
/// when the target chain's finality needs them.
pub(crate) const MIN_RELAYER_AWARD_WINDOW_BLOCKS: u64 = 8;
/// Consensus accepts a bounded Merkle receipt for an external intent. The
/// bridge result path uses the same ceiling, so an intent cannot smuggle a
/// larger proof through a different transaction door.
const MAX_RELAYER_INTENT_PROOF_BYTES: u64 = 4 * 1024;

/// A block-only intent-layer write. The signed transaction sender is the actor:
/// the intent owner opens, the relayer bids and fulfills, and anyone may expire
/// an overdue intent to return its escrow and slash unhonoured bids.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RelayerIntentTx {
    /// Open an intent and lock `intent.max_fee` from its owner.
    Open {
        intent: Box<UserIntent>,
        policy: Box<PolicyEnvelope>,
    },
    /// Commit a solver quote and slashable proof commitment.
    Bid(Box<SolverBid>),
    /// Fulfil the sender's bid with an anchored external receipt proof.
    Settle {
        intent_id: [u8; 32],
        paid_fee: u64,
        result: Box<RelayerExternalResult>,
    },
    /// Expire an intent after its deadline, refunding its owner and slashing
    /// a still-live awarded bid that was not honoured.
    Expire { intent_id: [u8; 32] },
    /// Freeze the bid of the solver the owner names, before that solver acts.
    /// Only the owner may award, and an active award cannot be displaced.
    ///
    /// The owner names the solver because this door is irrevocable while the
    /// awarded bid is live, and `settle_intent` requires the award before any
    /// bid may be fulfilled or refunded. Awarding the cheapest bid instead
    /// turned the door into a price auction that any bonded relayer could win
    /// with one atom and then never honour, locking the owner's escrow until
    /// the deadline. The named bid must also leave at least
    /// `MIN_RELAYER_AWARD_WINDOW_BLOCKS` before it expires, so a bid expiring
    /// exactly at the intent deadline can no longer take the intent for its
    /// whole life.
    ///
    /// Appended to preserve existing bincode enum discriminants.
    Award {
        intent_id: [u8; 32],
        solver: Address,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelayerActionKind {
    ExternalTransaction {
        chain: ExternalChain,
        target_address: String,
        payload_hash: [u8; 32],
    },
    DwebResolve {
        name: String,
    },
    PollenRead {
        asset_id: crate::data_market::AssetId,
        grant_id: crate::data_market::GrantId,
    },
}

const fn is_bidi_or_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

impl RelayerActionKind {
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::ExternalTransaction {
                target_address,
                payload_hash,
                ..
            } => {
                if target_address.is_empty() || target_address.len() > 256 {
                    return Err("RelayerAction external target_address length invalid".into());
                }
                if target_address
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || is_bidi_or_invisible_format(c))
                {
                    return Err(
                        "RelayerAction external target_address contains disallowed characters"
                            .into(),
                    );
                }
                if *payload_hash == [0u8; 32] {
                    return Err("RelayerAction external payload_hash cannot be zero".into());
                }
            }
            Self::DwebResolve { name } => {
                if name.is_empty() || name.len() > 253 {
                    return Err("RelayerAction dweb name length invalid".into());
                }
                if name.contains("..")
                    || name.contains('/')
                    || name.chars().any(|c| {
                        c.is_control() || c.is_whitespace() || is_bidi_or_invisible_format(c)
                    })
                {
                    return Err("RelayerAction dweb name contains an invalid label".into());
                }
            }
            Self::PollenRead { asset_id, grant_id } => {
                if *asset_id == crate::data_market::AssetId::zero()
                    || *grant_id == crate::data_market::GrantId::zero()
                {
                    return Err("RelayerAction pollen ids cannot be zero".into());
                }
            }
        }
        Ok(())
    }
}

/// This type is exposed for the callers of `Open::policy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEnvelope {
    pub owner: Address,
    pub session_key: Option<Address>,
    pub spending_cap: u64,
    pub allowed_domains: Vec<u32>,
    pub requires_multisig: bool,
    pub requires_hsm: bool,
    pub expires_at_block: u64,
}

impl PolicyEnvelope {
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub(crate) fn validate_for_owner(
        &self,
        owner: &Address,
        current_block: u64,
    ) -> Result<(), String> {
        if self.owner == Address::zero() {
            return Err("PolicyEnvelope owner cannot be zero".into());
        }
        if &self.owner != owner {
            return Err("PolicyEnvelope owner mismatch".into());
        }
        if let Some(session_key) = self.session_key {
            if session_key == Address::zero() {
                return Err("PolicyEnvelope session_key cannot be zero".into());
            }
        }
        if self.expires_at_block <= current_block {
            return Err("PolicyEnvelope expired".into());
        }
        if self.spending_cap == 0 {
            return Err("PolicyEnvelope spending_cap must be >= 1".into());
        }
        if self.allowed_domains.len() > 64 {
            return Err("PolicyEnvelope allowed_domains too large".into());
        }
        if self.allowed_domains.contains(&0) {
            return Err("PolicyEnvelope allowed_domains cannot contain zero".into());
        }
        Ok(())
    }

    #[must_use]
    pub fn policy_hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_RELAYER_POLICY_ENVELOPE_V1");
        hasher.update(self.owner.as_bytes());
        match self.session_key {
            Some(session) => {
                hasher.update([1u8]);
                hasher.update(session.as_bytes());
            }
            None => hasher.update([0u8]),
        }
        hasher.update(self.spending_cap.to_le_bytes());
        hasher.update((self.allowed_domains.len() as u64).to_le_bytes());
        for domain in &self.allowed_domains {
            hasher.update(domain.to_le_bytes());
        }
        hasher.update([u8::from(self.requires_multisig)]);
        hasher.update([u8::from(self.requires_hsm)]);
        hasher.update(self.expires_at_block.to_le_bytes());
        hasher.finalize().into()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserIntent {
    pub intent_id: [u8; 32],
    pub owner: Address,
    pub source_domain: u32,
    pub target_domain: u32,
    pub action: RelayerActionKind,
    pub max_fee: u64,
    pub deadline_block: u64,
    pub replay_nonce: u64,
    pub policy_hash: [u8; 32],
    /// The only address on the target chain whose `intent-executed` event may
    /// settle this intent.
    ///
    /// The settlement receipt proves a root the chain anchored; it does not
    /// prove who emitted the event under it. Without this field every account
    /// on the target chain could emit an event naming the intent id, repeating
    /// the action's payload hash and carrying the right kind, and collect the
    /// escrow without doing the work. The owner names the emitter it expects
    /// when it locks the fee, and the id commits to it.
    #[serde(default)]
    pub expected_emitter: Address,
    /// Settlement chain identifier binding this intent to one network (K4-J O-J.3).
    /// Zero preserves V2 compatibility for legacy callers; non-zero binds `chain_id`
    /// under `BDLM_RELAYER_USER_INTENT_V3` so cross-chain / testnet->mainnet replay
    /// changes `intent_id` and fails closed.
    #[serde(default)]
    pub chain_id: u64,
}

const UNBOUND_INTENT_CHAIN_ID: u64 = 0;

impl UserIntent {
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        owner: Address,
        source_domain: u32,
        target_domain: u32,
        action: RelayerActionKind,
        max_fee: u64,
        deadline_block: u64,
        replay_nonce: u64,
        policy_hash: [u8; 32],
        expected_emitter: Address,
    ) -> Self {
        let mut intent = Self {
            intent_id: [0u8; 32],
            owner,
            source_domain,
            target_domain,
            action,
            max_fee,
            deadline_block,
            replay_nonce,
            policy_hash,
            expected_emitter,
            chain_id: UNBOUND_INTENT_CHAIN_ID,
        };
        intent.intent_id = intent.calculate_id();
        intent
    }

    /// Bind this intent to a specific settlement `chain_id` and recompute its
    /// canonical `intent_id` under `BDLM_RELAYER_USER_INTENT_V3` (K4-J O-J.3).
    #[must_use]
    pub fn with_chain_id(mut self, chain_id: u64) -> Self {
        self.chain_id = chain_id;
        self.intent_id = self.calculate_id();
        self
    }

    #[must_use]
    pub fn calculate_id(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        if self.chain_id != 0 {
            hasher.update(b"BDLM_RELAYER_USER_INTENT_V3");
            hasher.update(self.chain_id.to_le_bytes());
        } else {
            // V2: the emitter is part of the id. A `V1` id did not commit to one,
            // so it could name a different emitter than the owner chose.
            hasher.update(b"BDLM_RELAYER_USER_INTENT_V2");
        }
        hasher.update(self.owner.as_bytes());
        hasher.update(self.source_domain.to_le_bytes());
        hasher.update(self.target_domain.to_le_bytes());
        encode_action(&self.action, &mut hasher);
        hasher.update(self.max_fee.to_le_bytes());
        hasher.update(self.deadline_block.to_le_bytes());
        hasher.update(self.replay_nonce.to_le_bytes());
        hasher.update(self.policy_hash);
        hasher.update(self.expected_emitter.as_bytes());
        hasher.finalize().into()
    }

    #[must_use]
    pub fn verify_id(&self) -> bool {
        self.intent_id == self.calculate_id()
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate(&self, policy: &PolicyEnvelope, current_block: u64) -> Result<(), String> {
        if !self.verify_id() {
            return Err("UserIntent id mismatch".into());
        }
        if self.expected_emitter == Address::zero() {
            return Err("UserIntent expected_emitter cannot be zero".into());
        }
        if self.owner == Address::zero() {
            return Err("UserIntent owner cannot be zero".into());
        }
        if self.source_domain == 0 || self.target_domain == 0 {
            return Err("UserIntent domains cannot be zero".into());
        }
        self.action.validate()?;
        policy.validate_for_owner(&self.owner, current_block)?;
        if self.policy_hash == [0u8; 32] || self.policy_hash != policy.policy_hash() {
            return Err("UserIntent policy_hash mismatch".into());
        }
        if self.deadline_block <= current_block {
            return Err("UserIntent expired".into());
        }
        if self.deadline_block > current_block.saturating_add(MAX_RELAYER_INTENT_LIFETIME_BLOCKS) {
            return Err("UserIntent deadline is too far ahead".into());
        }
        if self.max_fee == 0 {
            return Err("UserIntent max_fee must be >= 1".into());
        }
        if self.max_fee > policy.spending_cap {
            return Err("UserIntent max_fee exceeds policy spending_cap".into());
        }
        if !policy.allowed_domains.is_empty()
            && (!policy.allowed_domains.contains(&self.source_domain)
                || !policy.allowed_domains.contains(&self.target_domain))
        {
            return Err("UserIntent domain not allowed by policy".into());
        }
        Ok(())
    }
}

/// This type is exposed for the callers of `Bid::0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolverBid {
    pub intent_id: [u8; 32],
    pub relayer: Address,
    pub quoted_fee: u64,
    pub proof_commitment: [u8; 32],
    pub bond: u64,
    pub expires_at_block: u64,
}

impl SolverBid {
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub(crate) fn validate_for_intent(
        &self,
        intent: &UserIntent,
        current_block: u64,
    ) -> Result<(), String> {
        if self.intent_id != intent.intent_id {
            return Err("SolverBid intent_id mismatch".into());
        }
        if self.relayer == Address::zero() {
            return Err("SolverBid relayer cannot be zero".into());
        }
        if self.quoted_fee == 0 || self.quoted_fee > intent.max_fee {
            return Err("SolverBid quoted_fee must be >0 and <= intent.max_fee".into());
        }
        if self.proof_commitment == [0u8; 32] {
            return Err("SolverBid proof_commitment cannot be zero".into());
        }
        if self.bond == 0 {
            return Err("SolverBid bond must be >= 1".into());
        }
        if self.expires_at_block <= current_block {
            return Err("SolverBid expired".into());
        }
        // A bid may lapse before the intent's deadline. `expire_intent` only
        // hands back - and the settlement only slashes - the bids still live
        // at the deadline (`expires_at_block >= intent.deadline_block`), so a
        // solver that signed a shorter window is dropped from the auction
        // rather than punished for a block it never promised. Refusing the bid
        // here would instead make a long-deadline intent unservable whenever
        // the deadline outlives the bid lifetime a solver is willing to sign.
        Ok(())
    }
}

/// This type is exposed for the callers of `IntentSettlement::status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IntentSettlementStatus {
    Pending,
    Executed,
    Expired,
    Slashed,
}

/// This type is exposed for the callers of `RelayerPolicyRegistry::settlements`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntentSettlement {
    pub intent_id: [u8; 32],
    pub relayer: Address,
    pub paid_fee: u64,
    pub settled_at_block: u64,
    pub status: IntentSettlementStatus,
}

/// Verify that `result` is anchored, and hand back the message it proves.
///
/// The checks every message-carrying external result needs before anyone
/// reads its message: success, a bounded transaction hash and proof, a
/// non-zero root that is the one anchored in consensus state for the
/// result's chain, a well-formed message id with no sender envelope, and a
/// Merkle path from the result leaf (which commits to the message fields)
/// to that root. What the message must say is the caller's question.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn verify_anchored_result<'a>(
    external_roots: &BTreeMap<u32, [u8; 32]>,
    result: &'a RelayerExternalResult,
) -> Result<&'a crate::cross_domain::message::CrossDomainMessage, String> {
    if !result.success {
        return Err("external result reports failure".into());
    }
    if result.tx_hash.is_empty() || result.tx_hash.len() > 256 {
        return Err("external result tx_hash length invalid".into());
    }
    if result.external_state_root == [0u8; 32] {
        return Err("external result root cannot be zero".into());
    }
    if result.receipt_proof.len() as u64 > MAX_RELAYER_INTENT_PROOF_BYTES {
        return Err("external result receipt proof exceeds the consensus bound".into());
    }
    let message = result
        .message
        .as_ref()
        .ok_or_else(|| "external result carries no message".to_string())?;
    if !message.verify_id() {
        return Err("external result message id is invalid".into());
    }
    if !message.sender_public_key.is_empty() || !message.sender_signature.is_empty() {
        return Err("external result message carries a sender envelope".into());
    }
    if message.source_domain != result.chain.domain_id() {
        return Err("external result message comes from another domain than its chain".into());
    }
    match external_roots.get(&result.chain.domain_id()) {
        Some(root) if *root == result.external_state_root => {}
        _ => return Err("external result root is not anchored for its chain".into()),
    }
    let proof: crate::cross_domain::event_tree::MerkleProof = bincode::options()
        .with_fixint_encoding()
        .with_limit(MAX_RELAYER_INTENT_PROOF_BYTES)
        .deserialize(&result.receipt_proof)
        .map_err(|e| format!("invalid external result receipt proof: {e}"))?;
    if proof.siblings.len() > 64 || proof.leaf != result.result_leaf() {
        return Err("external result receipt proof leaf/path is invalid".into());
    }
    if !proof.verify(result.external_state_root) {
        return Err("external result receipt proof does not reach the anchored root".into());
    }
    Ok(message)
}

/// The message kind an external executor emits when it has carried out an
/// intent: the adapter turns that event into the cross-domain message a
/// settlement result carries.
pub const INTENT_EXECUTED_KIND: &[u8] = b"budlum/relayer/intent-executed/v1";

/// Verify an external receipt used to fulfil a relayer intent.
///
/// The result has to prove that *this* intent was carried out, not merely
/// that something happened on the target chain: on top of
/// [`verify_anchored_result`], its message must name the intent
/// (`correlation_id`), repeat the action's payload hash, name the awarded
/// solver as recipient, and carry the intent-executed kind. A solver cannot
/// settle with another solver's receipt or with a self-signed receipt,
/// with a root nobody anchored, or with a real but unrelated event.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn verify_intent_result(
    external_roots: &BTreeMap<u32, [u8; 32]>,
    intent: &UserIntent,
    result: &RelayerExternalResult,
    relayer: Address,
) -> Result<(), String> {
    let RelayerActionKind::ExternalTransaction {
        chain,
        payload_hash,
        ..
    } = &intent.action
    else {
        return Err("only externally anchored relayer intents have a settlement verifier".into());
    };
    if result.chain != *chain {
        return Err("relayer intent result names another chain than the intent".into());
    }
    let message = verify_anchored_result(external_roots, result)?;
    if message.correlation_id != Some(intent.intent_id)
        || message.target_domain != intent.source_domain
        || message.recipient != relayer
        || message.payload_hash != *payload_hash
        || message.kind
            != crate::cross_domain::message::MessageKind::Custom(INTENT_EXECUTED_KIND.to_vec())
    {
        return Err("relayer intent result does not prove this intent was executed".into());
    }
    // Who emitted it. The message's `sender` is the emitting account on the
    // source chain, and the owner fixed which one counts when it opened the
    // intent. Without this an id, a payload hash and a kind are enough for any
    // account on the target chain to claim the work.
    if message.sender != intent.expected_emitter {
        return Err(format!(
            "relayer intent result was emitted by {} and not by the intent's emitter {}",
            message.sender, intent.expected_emitter
        ));
    }
    Ok(())
}

/// A consensus-rooted choice made before external execution. Its bid remains
/// immutable; a new award is permitted only after this bid's own window ends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayerAward {
    pub relayer: Address,
    pub awarded_at_block: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RelayerPolicyRegistry {
    #[serde(with = "crate::core::map_keys")]
    pub intents: BTreeMap<[u8; 32], UserIntent>,
    #[serde(with = "crate::core::map_keys")]
    pub bids: BTreeMap<[u8; 32], Vec<SolverBid>>,
    /// Maximum fee locked by the intent owner. This is explicit consensus
    /// state: it is debited from the owner and cannot disappear in a prune.
    #[serde(default, with = "crate::core::map_keys")]
    pub escrowed: BTreeMap<[u8; 32], u64>,
    #[serde(with = "crate::core::map_keys")]
    pub settlements: BTreeMap<[u8; 32], IntentSettlement>,
    /// Every intent id that was ever settled. Settlement rows are pruned by
    /// age to bound the map; this set is what keeps a pruned intent from
    /// being settled a second time, so it is never pruned while the intent
    /// itself is still known.
    #[serde(default)]
    pub settled_intents: BTreeSet<[u8; 32]>,
    /// The locked winner of each currently awarded intent.
    #[serde(default, with = "crate::core::map_keys")]
    pub awards: BTreeMap<[u8; 32], RelayerAward>,
    /// Currently frozen domains mapped to the settlement block height at which
    /// each freeze began (K4-J O-J.4). Empty on normal chains so pinned roots
    /// remain unchanged.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub frozen_domains: BTreeMap<u32, u64>,
    /// Accumulated freeze grace blocks per open intent id (K4-J O-J.4).
    /// Extended when a frozen source or target domain unfreezes so honest
    /// solvers are never slashed for domain freezes.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        with = "crate::core::map_keys"
    )]
    pub freeze_grace_blocks: BTreeMap<[u8; 32], u64>,
    /// External delivery transfers (`delivery_transfer_key(chain, tx_hash)`)
    /// already consumed to close an intent (K4-C O-C.7). Prevents one external
    /// transfer from closing two separate intents.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub consumed_delivery_transfers: BTreeSet<[u8; 32]>,
    /// Settled value outflow in atoms per domain in the running epoch (K4-C
    /// O-C.10), checked against the universal finality certificate's
    /// `safe_value_outflow_ceiling_atoms`. That ceiling is a per-epoch bound,
    /// so [`Self::open_epoch`] clears this map: a sum over the life of the
    /// chain would close every domain for good once it reached one bond.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub domain_outflow_atoms: BTreeMap<u32, u128>,
    /// The keys of `consumed_delivery_transfers` by the block that consumed
    /// them, so a full table gives up its oldest key and never the next
    /// solver's payment.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub consumed_delivery_order: BTreeSet<(u64, [u8; 32])>,
}

/// Maximum number of consumed external delivery transfer keys retained in
/// consensus state to bound memory growth (A-F.1 / K4-C O-C.7). Past it the
/// oldest key leaves. A receipt names the one intent it executed whether or
/// not its key is still held.
pub(crate) const MAX_CONSUMED_DELIVERY_TRANSFERS: usize = 65_536;

/// Domain-separated canonical key for an external delivery transfer `(chain, tx_hash)`
/// used to enforce K4-C O-C.7 (one external transfer cannot close two intents).
///
/// Canonicalizes `tx_hash` by trimming ASCII whitespace, stripping any `0x`/`0X`
/// hex prefix, and lowercasing ASCII hex digits so `"0xAABB"`, `"0xaabb"`, and
/// `"aabb"` all collide onto the same single-use key.
#[must_use]
fn delivery_transfer_key(chain: ExternalChain, tx_hash: &str) -> [u8; 32] {
    let trimmed = tx_hash.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let canonical = stripped.to_ascii_lowercase();
    let mut hasher = Sha256::new();
    hasher.update(b"BDLM_RELAYER_DELIVERY_TX_V1");
    hasher.update(chain.domain_id().to_be_bytes());
    hasher.update((canonical.len() as u64).to_be_bytes());
    hasher.update(canonical.as_bytes());
    hasher.finalize().into()
}

/// Default single-solver concentration warning threshold (`5_000` bps = `50%`,
/// K4-G O-G.6).
pub const DEFAULT_SOLVER_CONCENTRATION_WARN_BPS: u64 = 5_000;

/// Single-solver market concentration telemetry derived from executed intent
/// settlements (K4-G O-G.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolverConcentrationReport {
    /// Total number of `Executed` intent settlements measured.
    pub total_executed_settlements: u64,
    /// Number of distinct solvers that executed at least one settlement.
    pub distinct_solvers: usize,
    /// Solver with the highest executed settlement count (`None` when empty).
    pub top_solver: Option<Address>,
    /// Number of executed settlements completed by `top_solver`.
    pub top_solver_settlements: u64,
    /// Top solver's share of executed settlements in basis points (`0..=10_000`).
    pub top_solver_share_bps: u64,
    /// Configured concentration warning threshold in basis points.
    pub warn_threshold_bps: u64,
    /// `true` when `total_executed_settlements > 0` and
    /// `top_solver_share_bps > warn_threshold_bps`.
    pub concentration_alert: bool,
}

/// Enforce K4-J O-J.5 quantum canary posture on a payment/intent leg.
///
/// Classical-signature legs close fail-closed at `AlarmLevel::Restrict`
/// and `AlarmLevel::Isolate`, while hash-based legs remain open unless
/// their own hash family breaks.
///
/// # Errors
///
/// Returns an error string naming the active quantum canary refusal.
pub fn check_quantum_leg_posture(
    alarm: &QuantumAlarmState,
    leg_posture: QuantumClass,
) -> Result<(), String> {
    match leg_posture {
        QuantumClass::Classical => {
            if alarm.level() >= AlarmLevel::Restrict {
                return Err(format!(
                    "RelayerPolicyRegistry classical payment leg closed by quantum canary alarm ({:?})",
                    alarm.level()
                ));
            }
        }
        QuantumClass::Hash => {
            if alarm.has(AlarmKind::HashBreakShake) || alarm.has(AlarmKind::HashBreakSha2) {
                return Err(
                    "RelayerPolicyRegistry hash payment leg closed by quantum canary alarm".into(),
                );
            }
        }
    }
    Ok(())
}

impl RelayerPolicyRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.intents.is_empty()
            && self.bids.is_empty()
            && self.escrowed.is_empty()
            && self.settlements.is_empty()
            && self.settled_intents.is_empty()
            && self.awards.is_empty()
            && self.frozen_domains.is_empty()
            && self.freeze_grace_blocks.is_empty()
            && self.consumed_delivery_transfers.is_empty()
            && self.domain_outflow_atoms.is_empty()
            && self.consumed_delivery_order.is_empty()
    }

    /// Ensure `(chain, tx_hash)` has not already been consumed to settle another
    /// intent (K4-C O-C.7), returning its canonical key.
    ///
    /// # Errors
    ///
    /// Returns an error if the external delivery transfer was already used.
    pub fn ensure_delivery_transfer_unused(
        &self,
        chain: ExternalChain,
        tx_hash: &str,
    ) -> Result<[u8; 32], String> {
        let key = delivery_transfer_key(chain, tx_hash);
        if self.consumed_delivery_transfers.contains(&key) {
            return Err(format!(
                "relayer delivery transfer `{tx_hash}` on domain {} was already consumed by another intent",
                chain.domain_id()
            ));
        }
        Ok(key)
    }

    /// Record a consumed external delivery transfer key and accumulate
    /// settled outflow atoms across each distinct touched domain (K4-C O-C.7 / O-C.10).
    /// A full table drops its oldest key first: refusing the new one would
    /// leave every solver after it unpaid and then slashed at the deadline.
    pub fn record_delivery_transfer_and_outflow(
        &mut self,
        transfer_key: [u8; 32],
        source_domain: u32,
        target_domain: u32,
        amount_atoms: u128,
        current_block: u64,
    ) {
        while self.consumed_delivery_transfers.len() >= MAX_CONSUMED_DELIVERY_TRANSFERS {
            // A key recorded before the order was kept has no block: it is
            // older than every key that has one.
            let undated =
                if self.consumed_delivery_order.len() < self.consumed_delivery_transfers.len() {
                    let dated: BTreeSet<[u8; 32]> = self
                        .consumed_delivery_order
                        .iter()
                        .map(|(_, k)| *k)
                        .collect();
                    self.consumed_delivery_transfers
                        .iter()
                        .find(|key| !dated.contains(*key))
                        .copied()
                } else {
                    None
                };
            let Some(oldest) =
                undated.or_else(|| self.consumed_delivery_order.pop_first().map(|(_, k)| k))
            else {
                break;
            };
            self.consumed_delivery_transfers.remove(&oldest);
        }
        if self.consumed_delivery_transfers.insert(transfer_key) {
            self.consumed_delivery_order
                .insert((current_block, transfer_key));
        }
        let entry = self.domain_outflow_atoms.entry(source_domain).or_insert(0);
        *entry = entry.saturating_add(amount_atoms);
        if target_domain != source_domain {
            let dst = self.domain_outflow_atoms.entry(target_domain).or_insert(0);
            *dst = dst.saturating_add(amount_atoms);
        }
    }

    /// Open an epoch: the outflow of the last one no longer counts against
    /// the per-epoch ceiling.
    pub fn open_epoch(&mut self) {
        self.domain_outflow_atoms.clear();
    }

    /// Measure single-solver concentration across `Executed` settlements and
    /// raise `concentration_alert` whenever the leading solver's basis-point
    /// share exceeds `warn_threshold_bps` (K4-G O-G.6).
    #[must_use]
    pub fn get_solver_concentration_report(
        &self,
        warn_threshold_bps: u64,
    ) -> SolverConcentrationReport {
        let mut counts: BTreeMap<Address, u64> = BTreeMap::new();
        let mut total: u64 = 0;
        for settlement in self.settlements.values() {
            if settlement.status == IntentSettlementStatus::Executed {
                let entry = counts.entry(settlement.relayer).or_insert(0);
                *entry = entry.saturating_add(1);
                total = total.saturating_add(1);
            }
        }
        let mut top_solver: Option<Address> = None;
        let mut top_count: u64 = 0;
        for (solver, count) in &counts {
            if *count > top_count {
                top_count = *count;
                top_solver = Some(*solver);
            }
        }
        let share_bps = if total == 0 {
            0
        } else {
            let wide = u128::from(top_count).saturating_mul(10_000) / u128::from(total);
            u64::try_from(wide).unwrap_or(10_000)
        };
        SolverConcentrationReport {
            total_executed_settlements: total,
            distinct_solvers: counts.len(),
            top_solver,
            top_solver_settlements: top_count,
            top_solver_share_bps: share_bps,
            warn_threshold_bps,
            concentration_alert: total > 0 && share_bps > warn_threshold_bps,
        }
    }

    /// Record that `domain_id` entered `DomainStatus::Frozen` at `block_height`
    /// (idempotent if already frozen), suspending open intents on that domain
    /// so solvers are not penalized during the freeze (K4-J O-J.4).
    pub fn record_domain_freeze(&mut self, domain_id: u32, block_height: u64) {
        self.frozen_domains.entry(domain_id).or_insert(block_height);
    }

    /// Record that `domain_id` returned to `DomainStatus::Active` at
    /// `block_height`, extending `freeze_grace_blocks` for every open intent
    /// touching `domain_id` by the exact freeze duration (K4-J O-J.4).
    ///
    /// An intent whose other domain is still frozen is credited only up to the
    /// block that freeze began: the rest is counted when that domain returns,
    /// and one block of suspension is one block of grace.
    pub fn record_domain_unfreeze(&mut self, domain_id: u32, block_height: u64) {
        let Some(started) = self.frozen_domains.remove(&domain_id) else {
            return;
        };
        for (id, intent) in &self.intents {
            if intent.source_domain == domain_id || intent.target_domain == domain_id {
                let other = if intent.source_domain == domain_id {
                    intent.target_domain
                } else {
                    intent.source_domain
                };
                let until = self
                    .frozen_domains
                    .get(&other)
                    .map_or(block_height, |&other_started| {
                        other_started.min(block_height)
                    });
                let duration = until.saturating_sub(started);
                if duration == 0 {
                    continue;
                }
                let entry = self.freeze_grace_blocks.entry(*id).or_insert(0);
                *entry = entry.saturating_add(duration);
            }
        }
    }

    /// Record that `domain_id` left the registry at `block_height`. An open
    /// intent on it is suspended as on a frozen domain: its solver can no
    /// longer deliver there, and must not pay for that. `stands` tells which
    /// domains are still registered; the mark of one that is gone stays only
    /// while an open intent names it.
    pub fn record_domain_departure(
        &mut self,
        domain_id: u32,
        block_height: u64,
        stands: impl Fn(u32) -> bool,
    ) {
        self.record_domain_freeze(domain_id, block_height);
        let named: BTreeSet<u32> = self.open_domains().collect();
        self.frozen_domains
            .retain(|id, _| stands(*id) || named.contains(id));
    }

    /// The domains the open intents deliver between, with repeats.
    pub(crate) fn open_domains(&self) -> impl Iterator<Item = u32> + '_ {
        self.intents
            .values()
            .flat_map(|intent| [intent.source_domain, intent.target_domain])
    }

    fn intent_has_frozen_domain(&self, intent: &UserIntent) -> bool {
        self.frozen_domains.contains_key(&intent.source_domain)
            || self.frozen_domains.contains_key(&intent.target_domain)
    }

    /// The blocks a freeze carries the intent past its signed deadline: the
    /// blocks it was suspended for, up to [`MAX_FREEZE_GRACE_BLOCKS`].
    fn intent_grace_at(
        &self,
        intent_id: &[u8; 32],
        intent: &UserIntent,
        current_block: u64,
    ) -> u64 {
        self.suspended_blocks(intent_id, intent, current_block)
            .min(MAX_FREEZE_GRACE_BLOCKS)
    }

    /// The blocks the intent was suspended for.
    fn suspended_blocks(
        &self,
        intent_id: &[u8; 32],
        intent: &UserIntent,
        current_block: u64,
    ) -> u64 {
        let stored = self
            .freeze_grace_blocks
            .get(intent_id)
            .copied()
            .unwrap_or(0);
        let active_src = self
            .frozen_domains
            .get(&intent.source_domain)
            .map_or(0, |&s| current_block.saturating_sub(s));
        let active_dst = self
            .frozen_domains
            .get(&intent.target_domain)
            .map_or(0, |&s| current_block.saturating_sub(s));
        stored.saturating_add(active_src.max(active_dst))
    }

    /// The deadline of an open intent with its freeze grace.
    fn effective_deadline(&self, intent: &UserIntent, current_block: u64) -> u64 {
        intent.deadline_block.saturating_add(self.intent_grace_at(
            &intent.intent_id,
            intent,
            current_block,
        ))
    }

    /// Submit a chain-bound intent, refusing cross-chain or testnet-to-mainnet
    /// replay when `intent.chain_id != expected_chain_id` (K4-J O-J.3).
    ///
    /// # Errors
    ///
    /// Refuses zero `expected_chain_id`, mismatched `intent.chain_id`, or any
    /// standard [`Self::submit_intent`] validation failure.
    pub fn submit_intent_for_chain(
        &mut self,
        intent: UserIntent,
        policy: &PolicyEnvelope,
        expected_chain_id: u64,
        current_block: u64,
    ) -> Result<[u8; 32], String> {
        if expected_chain_id == 0 {
            return Err("RelayerPolicyRegistry expected_chain_id must be non-zero".into());
        }
        if intent.chain_id != 0 {
            if intent.chain_id != expected_chain_id {
                return Err(format!(
                    "RelayerPolicyRegistry intent chain_id {} does not match settlement chain_id {} (cross-chain replay refused)",
                    intent.chain_id, expected_chain_id
                ));
            }
            let rebound = intent.clone().with_chain_id(expected_chain_id);
            if rebound.intent_id != intent.intent_id {
                return Err(
                    "RelayerPolicyRegistry intent_id does not match chain_id V3 digest".into(),
                );
            }
        }
        self.submit_intent(intent, policy, current_block)
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn submit_intent(
        &mut self,
        intent: UserIntent,
        policy: &PolicyEnvelope,
        current_block: u64,
    ) -> Result<[u8; 32], String> {
        intent.validate(policy, current_block)?;
        self.prune_expired(current_block);
        if self.intents.contains_key(&intent.intent_id) || self.is_settled(&intent.intent_id) {
            return Err("RelayerPolicyRegistry intent already exists".into());
        }
        // The grace of a freeze is measured from its start, so an intent
        // opened inside one would inherit the time before it existed and hold
        // its owner's escrow that much past the deadline the owner signed.
        if self.intent_has_frozen_domain(&intent) {
            return Err("RelayerPolicyRegistry intent names a frozen domain".into());
        }
        if self.intents.len() >= MAX_RELAYER_INTENTS {
            return Err("RelayerPolicyRegistry intent limit exceeded".into());
        }
        // The table is one for every owner and a row stands for days, so a
        // crowded one asks a fee worth the slot: with one atom each, ten
        // thousand rows shut the market for the price of their base fees.
        let floor = crate::tokenomics::pool_deposit::crowding_floor(
            self.intents.len(),
            MAX_RELAYER_INTENTS,
        );
        if intent.max_fee < floor {
            return Err(format!(
                "RelayerPolicyRegistry is crowded: an intent must offer at least {floor} atoms"
            ));
        }
        let id = intent.intent_id;
        self.intents.insert(id, intent);
        Ok(id)
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn lock_escrow(&mut self, intent_id: [u8; 32], amount: u64) -> Result<(), String> {
        if amount == 0 {
            return Err("RelayerPolicyRegistry cannot lock zero escrow".into());
        }
        if !self.intents.contains_key(&intent_id) {
            return Err("RelayerPolicyRegistry intent not found".into());
        }
        if self.escrowed.contains_key(&intent_id) {
            return Err("RelayerPolicyRegistry intent escrow already exists".into());
        }
        self.escrowed.insert(intent_id, amount);
        Ok(())
    }

    /// Intent fees locked from their owners and not yet paid or refunded.
    #[must_use]
    pub fn total_escrowed_supply(&self) -> u128 {
        self.escrowed.values().fold(0u128, |total, amount| {
            total.saturating_add(u128::from(*amount))
        })
    }

    #[must_use]
    pub fn escrowed_amount(&self, intent_id: &[u8; 32]) -> u64 {
        self.escrowed.get(intent_id).copied().unwrap_or(0)
    }

    pub fn take_escrow(&mut self, intent_id: &[u8; 32]) -> Option<u64> {
        self.escrowed.remove(intent_id)
    }

    /// Remove an overdue intent and mark it settled as expired. The returned
    /// bids are the exact commitments that the transaction door must slash;
    /// pruning cannot silently erase an unhonoured bid or its owner's refund.
    ///
    /// A freeze moves the deadline instead of shutting this door, so an intent
    /// whose domain never thaws is refunded once its grace is used up. Its
    /// awarded relayer could not deliver while the domain was frozen and owes
    /// nothing for it.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn expire_intent(
        &mut self,
        intent_id: [u8; 32],
        current_block: u64,
    ) -> Result<(Address, u64, Vec<SolverBid>), String> {
        let intent = self
            .intents
            .get(&intent_id)
            .ok_or_else(|| "RelayerPolicyRegistry intent not found".to_string())?;
        if self.is_settled(&intent_id) {
            return Err("RelayerPolicyRegistry intent already settled".into());
        }
        let deadline = self.effective_deadline(intent, current_block);
        if deadline > current_block {
            return Err(format!(
                "RelayerPolicyRegistry intent is not expired: its deadline is block {deadline}"
            ));
        }
        let stranded =
            self.suspended_blocks(&intent_id, intent, current_block) > MAX_FREEZE_GRACE_BLOCKS;
        let owner = intent.owner;
        let escrow = self
            .escrowed
            .remove(&intent_id)
            .ok_or_else(|| "RelayerPolicyRegistry intent has no escrow".to_string())?;
        // A bidder that was not awarded work, or whose own window closed
        // before the intent deadline, did not hold that deadline open.
        let awarded = self.awards.remove(&intent_id).map(|award| award.relayer);
        let bids: Vec<SolverBid> = self
            .bids
            .remove(&intent_id)
            .unwrap_or_default()
            .into_iter()
            .filter(|bid| {
                !stranded
                    && Some(bid.relayer) == awarded
                    && bid.expires_at_block > intent.deadline_block
            })
            .collect();
        self.intents.remove(&intent_id);
        self.freeze_grace_blocks.remove(&intent_id);
        self.settled_intents.remove(&intent_id);
        let settlement = IntentSettlement {
            intent_id,
            relayer: Address::zero(),
            paid_fee: 0,
            settled_at_block: current_block,
            status: IntentSettlementStatus::Expired,
        };
        if self.settlements.len() >= MAX_RELAYER_SETTLEMENTS {
            self.prune_settlements(MAX_RELAYER_SETTLEMENTS.saturating_sub(1));
        }
        self.settlements.insert(intent_id, settlement);
        Ok((owner, escrow, bids))
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn submit_bid(&mut self, bid: SolverBid, current_block: u64) -> Result<(), String> {
        let intent = self
            .intents
            .get(&bid.intent_id)
            .ok_or_else(|| "RelayerPolicyRegistry intent not found".to_string())?;
        if self.is_settled(&bid.intent_id) {
            return Err("RelayerPolicyRegistry intent already settled".into());
        }
        if self.effective_deadline(intent, current_block) <= current_block {
            return Err("RelayerPolicyRegistry intent expired".into());
        }
        bid.validate_for_intent(intent, current_block)?;
        let bids = self.bids.entry(bid.intent_id).or_default();
        if bids.len() >= MAX_RELAYER_BIDS_PER_INTENT {
            return Err("RelayerPolicyRegistry bid limit exceeded".into());
        }
        if bids.iter().any(|existing| existing.relayer == bid.relayer) {
            return Err("RelayerPolicyRegistry duplicate relayer bid".into());
        }
        bids.push(bid);
        Ok(())
    }

    /// Test-only view of the lowest eligible quote. Production awards name
    /// an owner-selected solver; they do not run an automatic auction.
    #[cfg(test)]
    fn best_bid_at(&self, intent_id: &[u8; 32], current_block: u64) -> Option<&SolverBid> {
        self.bids.get(intent_id).and_then(|bids| {
            bids.iter()
                .filter(|bid| {
                    bid.expires_at_block.saturating_sub(current_block)
                        >= MIN_RELAYER_AWARD_WINDOW_BLOCKS
                })
                .min_by(|a, b| {
                    a.quoted_fee
                        .cmp(&b.quoted_fee)
                        .then_with(|| b.bond.cmp(&a.bond))
                        .then_with(|| a.relayer.as_bytes().cmp(b.relayer.as_bytes()))
                })
        })
    }

    /// Lock the solver the owner names before external execution. An owner can
    /// replace an expired award, but never displace a still-live one.
    ///
    /// The solver is named, not auctioned: see [`RelayerIntentTx::Award`]. The
    /// named bid must still leave `MIN_RELAYER_AWARD_WINDOW_BLOCKS` of its own
    /// life, so a bid that expires at the intent deadline cannot be frozen for
    /// the whole intent and then left unhonoured.
    ///
    /// # Errors
    ///
    /// Returns an error if the intent is unknown or settled, the caller is not
    /// the owner, the intent is too close to its deadline, a live award already
    /// exists, the named solver has no bid, or that bid expires too soon.
    pub fn award_intent(
        &mut self,
        intent_id: [u8; 32],
        owner: Address,
        solver: Address,
        current_block: u64,
    ) -> Result<RelayerAward, String> {
        let intent = self
            .intents
            .get(&intent_id)
            .ok_or_else(|| "RelayerPolicyRegistry intent not found".to_string())?;
        if self.is_settled(&intent_id) {
            return Err("RelayerPolicyRegistry intent already settled".into());
        }
        if intent.owner != owner {
            return Err("only the intent owner may award a relayer bid".into());
        }
        let grace = self.intent_grace_at(&intent_id, intent, current_block);
        if self
            .effective_deadline(intent, current_block)
            .saturating_sub(current_block)
            < MIN_RELAYER_AWARD_WINDOW_BLOCKS
        {
            return Err("relayer award leaves too little time to fulfil".into());
        }
        if let Some(existing) = self.awards.get(&intent_id) {
            if self.bids.get(&intent_id).into_iter().flatten().any(|bid| {
                // The same window `settle_intent` honours: an award a
                // freeze suspended is still the solver's to deliver.
                bid.relayer == existing.relayer
                    && bid.expires_at_block.saturating_add(grace) > current_block
            }) {
                return Err("RelayerPolicyRegistry already has an active award".into());
            }
        }
        let bid = self
            .bids
            .get(&intent_id)
            .into_iter()
            .flatten()
            .find(|bid| bid.relayer == solver)
            .ok_or_else(|| "RelayerPolicyRegistry solver has no bid".to_string())?;
        if bid.expires_at_block.saturating_sub(current_block) < MIN_RELAYER_AWARD_WINDOW_BLOCKS {
            return Err("RelayerPolicyRegistry selected bid expires too soon".into());
        }
        let relayer = bid.relayer;
        let award = RelayerAward {
            relayer,
            awarded_at_block: current_block,
        };
        self.awards.insert(intent_id, award.clone());
        Ok(award)
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn settle_intent(
        &mut self,
        intent_id: [u8; 32],
        relayer: Address,
        paid_fee: u64,
        current_block: u64,
    ) -> Result<IntentSettlement, String> {
        let intent = self
            .intents
            .get(&intent_id)
            .ok_or_else(|| "RelayerPolicyRegistry intent not found".to_string())?;
        if self.is_settled(&intent_id) {
            return Err("RelayerPolicyRegistry intent already settled".into());
        }
        let grace = self.intent_grace_at(&intent_id, intent, current_block);
        let effective_deadline = intent.deadline_block.saturating_add(grace);
        if effective_deadline <= current_block {
            return Err("RelayerPolicyRegistry intent expired".into());
        }
        // The owner fixed the winner before execution. Looking up the cheapest
        // bid only at settlement would let a late underbid steal a public
        // receipt after the delivering solver paid the external-chain cost.
        let award = self
            .awards
            .get(&intent_id)
            .ok_or_else(|| "RelayerPolicyRegistry intent has no award".to_string())?;
        if award.relayer != relayer {
            return Err("RelayerPolicyRegistry settlement sender is not the awarded solver".into());
        }
        let bid = self
            .bids
            .get(&intent_id)
            .into_iter()
            .flatten()
            .find(|bid| bid.relayer == award.relayer)
            .ok_or_else(|| "RelayerPolicyRegistry awarded bid not found".to_string())?;
        if bid.expires_at_block.saturating_add(grace) <= current_block {
            return Err("RelayerPolicyRegistry selected bid expired".into());
        }
        if paid_fee == 0 || paid_fee > bid.quoted_fee {
            return Err("RelayerPolicyRegistry paid_fee exceeds bid quote".into());
        }
        if self.settlements.len() >= MAX_RELAYER_SETTLEMENTS {
            self.prune_settlements(MAX_RELAYER_SETTLEMENTS.saturating_sub(1));
        }
        let settlement = IntentSettlement {
            intent_id,
            relayer,
            paid_fee,
            settled_at_block: current_block,
            status: IntentSettlementStatus::Executed,
        };
        self.settlements.insert(intent_id, settlement.clone());
        self.settled_intents.insert(intent_id);
        self.awards.remove(&intent_id);
        self.freeze_grace_blocks.remove(&intent_id);
        Ok(settlement)
    }

    /// Whether the intent was settled, including settlements whose row has
    /// since been pruned.
    fn is_settled(&self, intent_id: &[u8; 32]) -> bool {
        self.settled_intents.contains(intent_id) || self.settlements.contains_key(intent_id)
    }

    /// Drop only legacy/unescrowed intents past their deadline. Escrowed
    /// intents must go through the block-only `Expire` door so the owner is
    /// refunded and every unhonoured bid is slashed before the rows vanish.
    pub fn prune_expired(&mut self, current_block: u64) -> usize {
        let expired: Vec<[u8; 32]> = self
            .intents
            .iter()
            .filter_map(|(id, intent)| {
                (self.effective_deadline(intent, current_block) <= current_block
                    && !self.escrowed.contains_key(id))
                .then_some(*id)
            })
            .collect();
        for id in &expired {
            self.intents.remove(id);
            self.bids.remove(id);
            self.awards.remove(id);
            self.freeze_grace_blocks.remove(id);
            self.settled_intents.remove(id);
        }
        expired.len()
    }

    /// Bound the settlement rows, evicting the oldest `settled_at_block`
    /// first (ties broken by id, so every node evicts the same rows). The
    /// intent id stays in `settled_intents`, so a pruned settlement cannot be
    /// paid twice.
    pub(crate) fn prune_settlements(&mut self, max_settlements: usize) -> usize {
        if self.settlements.len() <= max_settlements {
            return 0;
        }
        let to_remove = self.settlements.len() - max_settlements;
        let mut by_age: Vec<(u64, [u8; 32])> = self
            .settlements
            .iter()
            .map(|(id, settlement)| (settlement.settled_at_block, *id))
            .collect();
        by_age.sort_unstable();
        for (_, key) in by_age.iter().take(to_remove) {
            self.settlements.remove(key);
        }
        to_remove
    }

    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_RELAYER_POLICY_REGISTRY_V1");
        hasher.update((self.intents.len() as u64).to_le_bytes());
        for (id, intent) in &self.intents {
            hasher.update(b"intent");
            hasher.update(id);
            hasher.update(intent.calculate_id());
        }
        hasher.update((self.escrowed.len() as u64).to_le_bytes());
        for (intent_id, amount) in &self.escrowed {
            hasher.update(b"escrow");
            hasher.update(intent_id);
            hasher.update(amount.to_le_bytes());
        }
        hasher.update((self.bids.len() as u64).to_le_bytes());
        for (intent_id, bids) in &self.bids {
            hasher.update(b"bids");
            hasher.update(intent_id);
            hasher.update((bids.len() as u64).to_le_bytes());
            for bid in bids {
                hasher.update(bid.intent_id);
                hasher.update(bid.relayer.as_bytes());
                hasher.update(bid.quoted_fee.to_le_bytes());
                hasher.update(bid.proof_commitment);
                hasher.update(bid.bond.to_le_bytes());
                hasher.update(bid.expires_at_block.to_le_bytes());
            }
        }
        hasher.update((self.awards.len() as u64).to_le_bytes());
        for (id, award) in &self.awards {
            hasher.update(b"award");
            hasher.update(id);
            hasher.update(award.relayer.as_bytes());
            hasher.update(award.awarded_at_block.to_le_bytes());
        }
        hasher.update((self.settlements.len() as u64).to_le_bytes());
        for (id, settlement) in &self.settlements {
            hasher.update(b"settlement");
            hasher.update(id);
            hasher.update(settlement.relayer.as_bytes());
            hasher.update(settlement.paid_fee.to_le_bytes());
            hasher.update(settlement.settled_at_block.to_le_bytes());
            hasher.update([match settlement.status {
                IntentSettlementStatus::Pending => 1,
                IntentSettlementStatus::Executed => 2,
                IntentSettlementStatus::Expired => 3,
                IntentSettlementStatus::Slashed => 4,
            }]);
        }
        hasher.update((self.settled_intents.len() as u64).to_le_bytes());
        for id in &self.settled_intents {
            hasher.update(b"settled");
            hasher.update(id);
        }
        if !self.frozen_domains.is_empty() || !self.freeze_grace_blocks.is_empty() {
            hasher.update(b"freeze_grace_v1");
            hasher.update((self.frozen_domains.len() as u64).to_le_bytes());
            for (dom, started) in &self.frozen_domains {
                hasher.update(dom.to_le_bytes());
                hasher.update(started.to_le_bytes());
            }
            hasher.update((self.freeze_grace_blocks.len() as u64).to_le_bytes());
            for (id, grace) in &self.freeze_grace_blocks {
                hasher.update(id);
                hasher.update(grace.to_le_bytes());
            }
        }
        if !self.consumed_delivery_transfers.is_empty() || !self.domain_outflow_atoms.is_empty() {
            hasher.update(b"BDLM_RELAYER_POLICY_DELIVERY_V1");
            hasher.update((self.consumed_delivery_transfers.len() as u64).to_le_bytes());
            for key in &self.consumed_delivery_transfers {
                hasher.update(key);
            }
            hasher.update((self.domain_outflow_atoms.len() as u64).to_le_bytes());
            for (dom, atoms) in &self.domain_outflow_atoms {
                hasher.update(dom.to_le_bytes());
                hasher.update(atoms.to_le_bytes());
            }
        }
        if !self.consumed_delivery_order.is_empty() {
            hasher.update(b"BDLM_RELAYER_POLICY_DELIVERY_ORDER_V1");
            hasher.update((self.consumed_delivery_order.len() as u64).to_le_bytes());
            for (block, key) in &self.consumed_delivery_order {
                hasher.update(block.to_le_bytes());
                hasher.update(key);
            }
        }
        hasher.finalize().into()
    }
}

/// Fixed byte tag of an external chain. It does not depend on the variant
/// name, so renaming a variant never changes an intent id.
fn chain_tag(chain: &ExternalChain) -> Vec<u8> {
    match chain {
        ExternalChain::Ethereum => vec![0],
        ExternalChain::Solana => vec![1],
        ExternalChain::Bitcoin => vec![2],
        ExternalChain::Avalanche => vec![3],
        ExternalChain::Polygon => vec![4],
        ExternalChain::Arbitrum => vec![5],
        ExternalChain::Optimism => vec![6],
        ExternalChain::Custom(id) => {
            let mut tag = vec![7];
            tag.extend_from_slice(&id.to_le_bytes());
            tag
        }
    }
}

fn encode_action(action: &RelayerActionKind, hasher: &mut Sha256) {
    match action {
        RelayerActionKind::ExternalTransaction {
            chain,
            target_address,
            payload_hash,
        } => {
            hasher.update([0u8]);
            hasher.update(chain_tag(chain));
            hasher.update((target_address.len() as u64).to_le_bytes());
            hasher.update(target_address.as_bytes());
            hasher.update(payload_hash);
        }
        RelayerActionKind::DwebResolve { name } => {
            hasher.update([1u8]);
            hasher.update((name.len() as u64).to_le_bytes());
            hasher.update(name.as_bytes());
        }
        RelayerActionKind::PollenRead { asset_id, grant_id } => {
            hasher.update([2u8]);
            hasher.update(asset_id.0);
            hasher.update(grant_id.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_tags_are_fixed_bytes() {
        assert_eq!(chain_tag(&ExternalChain::Ethereum), vec![0]);
        assert_eq!(chain_tag(&ExternalChain::Custom(5)), vec![7, 5, 0, 0, 0]);
    }

    fn addr(byte: u8) -> Address {
        Address::from([byte; 32])
    }

    fn make_policy(owner: Address) -> PolicyEnvelope {
        PolicyEnvelope {
            owner,
            session_key: None,
            spending_cap: 100,
            allowed_domains: vec![1, 2],
            requires_multisig: false,
            requires_hsm: false,
            expires_at_block: 100,
        }
    }

    fn intent(owner: Address, policy: &PolicyEnvelope) -> UserIntent {
        long_intent(owner, policy, 50)
    }

    fn long_intent(owner: Address, policy: &PolicyEnvelope, deadline: u64) -> UserIntent {
        let action = RelayerActionKind::DwebResolve {
            name: "ayaz.bud".into(),
        };
        let hash = policy.policy_hash();
        UserIntent::new(owner, 1, 2, action, 50, deadline, 7, hash, addr(9))
    }

    fn bid(id: [u8; 32], relayer: Address, expires_at_block: u64) -> SolverBid {
        SolverBid {
            intent_id: id,
            relayer,
            quoted_fee: 10,
            proof_commitment: [1; 32],
            bond: 1,
            expires_at_block,
        }
    }

    /// The outflow ceiling is a per-epoch bound, so a new epoch starts at zero.
    #[test]
    fn an_epoch_starts_with_no_outflow() {
        let mut reg = RelayerPolicyRegistry::new();
        reg.record_delivery_transfer_and_outflow([1; 32], 1, 2, 70, 5);
        assert_eq!(reg.domain_outflow_atoms.get(&1), Some(&70));
        reg.open_epoch();
        assert!(reg.domain_outflow_atoms.is_empty());
        assert!(
            reg.consumed_delivery_transfers.contains(&[1; 32]),
            "a consumed transfer stays consumed"
        );
    }

    /// A full table never refuses the next delivery; it gives up the oldest
    /// key, and a key from before the order was kept goes before a dated one.
    #[test]
    fn a_full_transfer_table_drops_its_oldest_key() {
        let key = |n: usize| {
            let mut k = [0u8; 32];
            k[24..].copy_from_slice(&(n as u64).to_be_bytes());
            k
        };
        let mut reg = RelayerPolicyRegistry::new();
        // The largest key is undated; the dated ones run against key order.
        reg.consumed_delivery_transfers.insert([0xFF; 32]);
        for n in 1..MAX_CONSUMED_DELIVERY_TRANSFERS {
            let block = (MAX_CONSUMED_DELIVERY_TRANSFERS - n) as u64;
            reg.consumed_delivery_transfers.insert(key(n));
            reg.consumed_delivery_order.insert((block, key(n)));
        }
        assert!(reg
            .ensure_delivery_transfer_unused(ExternalChain::Ethereum, "0x01")
            .is_ok());
        reg.record_delivery_transfer_and_outflow([0xAA; 32], 1, 2, 1, 1_000_000);
        assert!(!reg.consumed_delivery_transfers.contains(&[0xFF; 32]));
        reg.record_delivery_transfer_and_outflow([0xBB; 32], 1, 2, 1, 1_000_000);
        let oldest = key(MAX_CONSUMED_DELIVERY_TRANSFERS - 1);
        assert!(!reg.consumed_delivery_transfers.contains(&oldest));
        for held in [key(1), [0xAA; 32], [0xBB; 32]] {
            assert!(reg.consumed_delivery_transfers.contains(&held));
        }
        assert_eq!(
            reg.consumed_delivery_transfers.len(),
            MAX_CONSUMED_DELIVERY_TRANSFERS
        );
        assert_eq!(
            reg.consumed_delivery_order.len(),
            MAX_CONSUMED_DELIVERY_TRANSFERS
        );
    }

    /// Both domains frozen over 10..=30 and 20..=40 suspend the intent for 30
    /// blocks, whichever returns first.
    #[test]
    fn overlapping_freezes_count_each_block_once() {
        let owner = addr(1);
        let policy = make_policy(owner);
        for (first, second) in [(1, 2), (2, 1)] {
            let mut reg = RelayerPolicyRegistry::new();
            let intent = intent(owner, &policy);
            let id = reg.submit_intent(intent.clone(), &policy, 1).unwrap();
            reg.record_domain_freeze(first, 10);
            reg.record_domain_freeze(second, 20);
            assert_eq!(reg.intent_grace_at(&id, &intent, 30), 20);
            reg.record_domain_unfreeze(first, 30);
            assert_eq!(reg.intent_grace_at(&id, &intent, 30), 20);
            reg.record_domain_unfreeze(second, 40);
            assert_eq!(reg.intent_grace_at(&id, &intent, 40), 30);
        }
        // One freeze inside the other adds nothing of its own.
        let mut reg = RelayerPolicyRegistry::new();
        let intent = intent(owner, &policy);
        let id = reg.submit_intent(intent.clone(), &policy, 1).unwrap();
        reg.record_domain_freeze(1, 10);
        reg.record_domain_freeze(2, 20);
        reg.record_domain_unfreeze(2, 30);
        reg.record_domain_unfreeze(1, 40);
        assert_eq!(reg.intent_grace_at(&id, &intent, 40), 30);
    }

    /// Only governance thaws a domain, and nothing obliges it to. The escrow
    /// comes back once the freeze used up its grace, the relayer that could
    /// not deliver is not charged, and an intent that was overdue before the
    /// freeze gains nothing from it.
    #[test]
    fn a_domain_that_never_thaws_does_not_hold_the_escrow() {
        let owner = addr(1);
        let solver = addr(2);
        let policy = make_policy(owner);
        let open = || {
            let mut reg = RelayerPolicyRegistry::new();
            let intent = intent(owner, &policy);
            let deadline = intent.deadline_block;
            let id = reg.submit_intent(intent, &policy, 1).unwrap();
            reg.lock_escrow(id, 40).unwrap();
            reg.submit_bid(bid(id, solver, deadline + 1), 1).unwrap();
            reg.award_intent(id, owner, solver, 1).unwrap();
            (reg, id, deadline)
        };

        let (mut reg, id, deadline) = open();
        reg.record_domain_freeze(2, 5);
        let last = deadline + MAX_FREEZE_GRACE_BLOCKS - 1;
        let early = reg.expire_intent(id, last).unwrap_err();
        assert!(early.contains("not expired"), "{early}");
        assert_eq!(reg.total_escrowed_supply(), 40);
        let (paid, escrow, slashed) = reg.expire_intent(id, last + 1).unwrap();
        assert_eq!((paid, escrow), (owner, 40));
        assert!(
            slashed.is_empty(),
            "a frozen domain is not the relayer's fault"
        );
        assert_eq!(reg.total_escrowed_supply(), 0);

        // Overdue at `deadline`, frozen only after it.
        let (mut reg, id, deadline) = open();
        reg.record_domain_freeze(2, deadline + 5);
        let (_, escrow, slashed) = reg.expire_intent(id, deadline + 6).unwrap();
        assert_eq!(escrow, 40);
        assert_eq!(slashed.len(), 1, "the job was already unhonoured");
    }

    /// A domain that left the registry suspends the intents that name it, and
    /// its mark leaves with the last of them.
    #[test]
    fn a_departed_domain_suspends_its_open_intents_only() {
        let owner = addr(1);
        let policy = make_policy(owner);
        let mut reg = RelayerPolicyRegistry::new();
        reg.record_domain_departure(9, 3, |_| false);
        assert!(reg.frozen_domains.is_empty(), "no intent names domain 9");

        let intent = intent(owner, &policy);
        let deadline = intent.deadline_block;
        let id = reg.submit_intent(intent, &policy, 1).unwrap();
        reg.lock_escrow(id, 40).unwrap();
        reg.submit_bid(bid(id, addr(2), deadline + 1), 1).unwrap();
        reg.award_intent(id, owner, addr(2), 1).unwrap();
        reg.record_domain_departure(2, 5, |_| false);
        reg.record_domain_departure(9, 6, |_| false);
        assert_eq!(reg.frozen_domains.keys().copied().collect::<Vec<_>>(), [2]);

        let (_, escrow, slashed) = reg
            .expire_intent(id, deadline + MAX_FREEZE_GRACE_BLOCKS)
            .unwrap();
        assert_eq!(escrow, 40);
        assert!(
            slashed.is_empty(),
            "nobody can deliver to a domain that left"
        );
        reg.record_domain_departure(9, 7, |_| false);
        assert!(reg.frozen_domains.is_empty());
    }

    #[test]
    fn an_intent_does_not_open_on_a_frozen_domain() {
        let owner = addr(1);
        let policy = make_policy(owner);
        let mut reg = RelayerPolicyRegistry::new();
        reg.record_domain_freeze(2, 1);
        let intent = intent(owner, &policy);
        assert!(reg.submit_intent(intent.clone(), &policy, 40).is_err());
        reg.record_domain_unfreeze(2, 41);
        let id = reg.submit_intent(intent, &policy, 41).unwrap();
        assert!(!reg.freeze_grace_blocks.contains_key(&id));
    }

    /// A freeze suspends the award with the intent: the owner cannot hand the
    /// job to another solver while the first may still settle it, and an intent
    /// the freeze carried past its signed deadline can still be bid and awarded.
    #[test]
    fn a_freeze_keeps_the_award_and_the_door_open() {
        let owner = addr(1);
        let mut policy = make_policy(owner);
        policy.expires_at_block = 1_000;
        let mut reg = RelayerPolicyRegistry::new();
        let intent = long_intent(owner, &policy, 100);
        let id = reg.submit_intent(intent, &policy, 1).unwrap();
        reg.submit_bid(bid(id, addr(3), 40), 2).unwrap();
        reg.submit_bid(bid(id, addr(4), 400), 2).unwrap();
        reg.award_intent(id, owner, addr(3), 3).unwrap();
        reg.record_domain_freeze(2, 20);
        reg.record_domain_unfreeze(2, 120);
        // The awarded window is 40 + 100.
        assert!(reg.award_intent(id, owner, addr(4), 130).is_err());
        reg.submit_bid(bid(id, addr(5), 300), 130).unwrap();
        assert!(reg.settle_intent(id, addr(3), 10, 140).is_err());
        reg.award_intent(id, owner, addr(5), 141).unwrap();
        assert!(reg.submit_bid(bid(id, addr(6), 300), 200).is_err());
    }

    /// An anchored, well-formed result settles an intent only when its
    /// message names that intent and repeats its payload hash.
    #[test]
    fn an_intent_result_must_prove_this_intent() {
        use crate::cross_domain::message::{
            CrossDomainMessage, CrossDomainMessageParams, MessageKind,
        };
        let owner = addr(1);
        let policy = make_policy(owner);
        let chain = ExternalChain::Custom(2);
        let payload_hash = [0x5A; 32];
        let intent = UserIntent::new(
            owner,
            1,
            2,
            RelayerActionKind::ExternalTransaction {
                chain,
                target_address: "0xabc".into(),
                payload_hash,
            },
            50,
            50,
            7,
            policy.policy_hash(),
            addr(9),
        );
        let result_for = |correlation: [u8; 32], payload: [u8; 32]| {
            let message = CrossDomainMessage::new_correlated(
                CrossDomainMessageParams {
                    source_domain: chain.domain_id(),
                    target_domain: 1,
                    source_height: 9,
                    event_index: 0,
                    nonce: 0,
                    sender: addr(9),
                    recipient: addr(7),
                    payload_hash: payload,
                    kind: MessageKind::Custom(INTENT_EXECUTED_KIND.to_vec()),
                    expiry_height: 0,
                },
                correlation,
            );
            let mut result = RelayerExternalResult {
                chain,
                tx_hash: "0x01".into(),
                success: true,
                message: Some(message),
                receipt_proof: Vec::new(),
                external_state_root: [0u8; 32],
            };
            // A one-leaf tree: the anchored root is the leaf itself.
            let leaf = result.result_leaf();
            result.receipt_proof =
                bincode::serialize(&crate::cross_domain::event_tree::MerkleProof {
                    leaf,
                    index: 0,
                    siblings: Vec::new(),
                })
                .unwrap();
            result.external_state_root = leaf;
            result
        };

        let good = result_for(intent.intent_id, payload_hash);
        let roots = BTreeMap::from([(chain.domain_id(), good.external_state_root)]);
        assert!(verify_intent_result(&roots, &intent, &good, addr(7)).is_ok());
        // The same anchored receipt cannot pay another, later bidder.
        assert!(verify_intent_result(&roots, &intent, &good, addr(8)).is_err());

        // A real, anchored event about another intent settles nothing.
        let other = result_for([0x77; 32], payload_hash);
        let roots = BTreeMap::from([(chain.domain_id(), other.external_state_root)]);
        assert!(verify_intent_result(&roots, &intent, &other, addr(7)).is_err());

        // Nor does one with another payload.
        let wrong = result_for(intent.intent_id, [0x5B; 32]);
        let roots = BTreeMap::from([(chain.domain_id(), wrong.external_state_root)]);
        assert!(verify_intent_result(&roots, &intent, &wrong, addr(7)).is_err());

        // Nor an unanchored root.
        assert!(verify_intent_result(&BTreeMap::new(), &intent, &good, addr(7)).is_err());

        // Nor an event naming the intent, its payload and its kind but emitted
        // by somebody else: the owner fixed the emitter when it locked the fee.
        let impostor = {
            let message = CrossDomainMessage::new_correlated(
                CrossDomainMessageParams {
                    source_domain: chain.domain_id(),
                    target_domain: 1,
                    source_height: 9,
                    event_index: 0,
                    nonce: 0,
                    sender: addr(0xAB),
                    recipient: owner,
                    payload_hash,
                    kind: MessageKind::Custom(INTENT_EXECUTED_KIND.to_vec()),
                    expiry_height: 0,
                },
                intent.intent_id,
            );
            let mut result = RelayerExternalResult {
                chain,
                tx_hash: "0x02".into(),
                success: true,
                message: Some(message),
                receipt_proof: Vec::new(),
                external_state_root: [0u8; 32],
            };
            let leaf = result.result_leaf();
            result.receipt_proof =
                bincode::serialize(&crate::cross_domain::event_tree::MerkleProof {
                    leaf,
                    index: 0,
                    siblings: Vec::new(),
                })
                .unwrap();
            result.external_state_root = leaf;
            result
        };
        let roots = BTreeMap::from([(chain.domain_id(), impostor.external_state_root)]);
        assert!(verify_intent_result(&roots, &intent, &impostor, addr(7)).is_err());
    }

    #[test]
    fn intent_validates_without_relayer_whitelist() {
        let owner = addr(1);
        let policy = make_policy(owner);
        let intent = intent(owner, &policy);
        assert!(intent.validate(&policy, 10).is_ok());
    }

    /// A deadline is how long an intent holds one of the chain-wide slots.
    ///
    /// `validate` only checked that the deadline was in the future, and the
    /// prune sweep keeps every escrowed row, so ten thousand opens with a
    /// deadline of `u64::MAX` filled `MAX_RELAYER_INTENTS` for the life of the
    /// chain and every other user was refused. The longest lifetime is 259,200
    /// blocks, about nine days at the three-second testnet slot.
    #[test]
    fn an_intent_cannot_hold_a_slot_beyond_the_longest_lifetime() {
        let owner = addr(1);
        let policy = make_policy(owner);
        let current = 10u64;
        let with_deadline = |deadline: u64| {
            let mut intent = intent(owner, &policy);
            intent.deadline_block = deadline;
            intent.intent_id = intent.calculate_id();
            intent
        };
        assert!(
            with_deadline(current + 259_200)
                .validate(&policy, current)
                .is_ok(),
            "the longest allowed lifetime is accepted"
        );
        assert!(
            with_deadline(current + 259_201)
                .validate(&policy, current)
                .is_err(),
            "one block past the longest lifetime is refused"
        );
        assert!(
            with_deadline(u64::MAX).validate(&policy, current).is_err(),
            "an intent that never expires is refused"
        );
    }

    #[test]
    fn dust_intents_do_not_crowd_the_market_shut() {
        let owner = addr(1);
        let mut policy = make_policy(owner);
        policy.spending_cap = u64::MAX;
        let offer = |nonce: u64, max_fee: u64| {
            let mut intent = intent(owner, &policy);
            intent.replay_nonce = nonce;
            intent.max_fee = max_fee;
            intent.intent_id = intent.calculate_id();
            intent
        };
        let mut registry = RelayerPolicyRegistry::default();
        // The rows go in directly: only the count matters, and each door call
        // sweeps the whole table.
        for nonce in 0..(MAX_RELAYER_INTENTS as u64 / 2) - 1 {
            let intent = offer(nonce, 1);
            registry.intents.insert(intent.intent_id, intent);
        }
        registry
            .submit_intent(offer(1 << 40, 1), &policy, 10)
            .expect("a table less than half full asks nothing");
        let floor = crate::tokenomics::pool_deposit::crowding_floor(1, 2);
        let held = registry.intents.len();
        let refused = registry
            .submit_intent(offer(1 << 41, floor - 1), &policy, 10)
            .unwrap_err();
        assert!(refused.contains("crowded"), "{refused}");
        assert_eq!(registry.intents.len(), held);
        registry
            .submit_intent(offer(1 << 41, floor), &policy, 10)
            .expect("whoever pays for the room still gets in");
    }

    #[test]
    fn intent_replay_nonce_changes_id() {
        let owner = addr(1);
        let policy = make_policy(owner);
        let a = intent(owner, &policy);
        let mut b = intent(owner, &policy);
        b.replay_nonce = 8;
        b.intent_id = b.calculate_id();
        assert_ne!(a.intent_id, b.intent_id);
    }

    #[test]
    fn fee_cap_is_enforced() {
        let owner = addr(1);
        let policy = make_policy(owner);
        let mut intent = intent(owner, &policy);
        intent.max_fee = 101;
        intent.intent_id = intent.calculate_id();
        assert!(intent
            .validate(&policy, 10)
            .unwrap_err()
            .contains("spending_cap"));
    }

    #[test]
    fn solver_bid_cannot_exceed_user_fee_cap() {
        let owner = addr(1);
        let policy = make_policy(owner);
        let intent = intent(owner, &policy);
        let bid = SolverBid {
            intent_id: intent.intent_id,
            relayer: addr(9),
            quoted_fee: 51,
            proof_commitment: [3u8; 32],
            bond: 10,
            expires_at_block: 80,
        };
        assert!(bid.validate_for_intent(&intent, 10).is_err());
    }

    #[test]
    fn policy_rejects_zero_owner_session_or_domain() {
        let mut policy = make_policy(addr(1));
        policy.owner = Address::zero();
        assert!(policy
            .validate_for_owner(&Address::zero(), 10)
            .unwrap_err()
            .contains("owner cannot be zero"));

        let mut policy = make_policy(addr(1));
        policy.session_key = Some(Address::zero());
        assert!(policy
            .validate_for_owner(&addr(1), 10)
            .unwrap_err()
            .contains("session_key"));

        let mut policy = make_policy(addr(1));
        policy.allowed_domains.push(0);
        assert!(policy
            .validate_for_owner(&addr(1), 10)
            .unwrap_err()
            .contains("allowed_domains"));
    }

    #[test]
    fn dweb_action_rejects_invalid_names() {
        for name in ["", "../ayaz.bud", "ayaz/bud", "bad..bud"] {
            assert!(RelayerActionKind::DwebResolve { name: name.into() }
                .validate()
                .is_err());
        }
    }

    #[test]
    fn pollen_read_action_requires_nonzero_ids() {
        let action = RelayerActionKind::PollenRead {
            asset_id: crate::data_market::AssetId::zero(),
            grant_id: crate::data_market::GrantId::from([1u8; 32]),
        };
        assert!(action.validate().unwrap_err().contains("cannot be zero"));
    }

    #[test]
    fn intent_rejects_zero_domain() {
        let owner = addr(1);
        let policy = make_policy(owner);
        let mut intent = intent(owner, &policy);
        intent.target_domain = 0;
        intent.intent_id = intent.calculate_id();
        assert!(intent
            .validate(&policy, 10)
            .unwrap_err()
            .contains("domains cannot be zero"));
    }

    #[test]
    fn solver_bid_requires_proof_commitment() {
        let owner = addr(1);
        let policy = make_policy(owner);
        let intent = intent(owner, &policy);
        let bid = SolverBid {
            intent_id: intent.intent_id,
            relayer: addr(9),
            quoted_fee: 50,
            proof_commitment: [0u8; 32],
            bond: 10,
            expires_at_block: 80,
        };
        assert!(bid
            .validate_for_intent(&intent, 10)
            .unwrap_err()
            .contains("proof_commitment"));
    }

    #[test]
    fn registry_settles_best_bid_and_changes_root() {
        let owner = addr(1);
        let policy = make_policy(owner);
        let intent = intent(owner, &policy);
        let mut registry = RelayerPolicyRegistry::new();
        let intent_id = registry.submit_intent(intent, &policy, 10).unwrap();
        let first = SolverBid {
            intent_id,
            relayer: addr(9),
            quoted_fee: 40,
            proof_commitment: [3u8; 32],
            bond: 10,
            expires_at_block: 80,
        };
        let second = SolverBid {
            intent_id,
            relayer: addr(8),
            quoted_fee: 30,
            proof_commitment: [4u8; 32],
            bond: 20,
            expires_at_block: 80,
        };
        registry.submit_bid(first, 10).unwrap();
        registry.submit_bid(second.clone(), 10).unwrap();
        assert_eq!(
            registry.best_bid_at(&intent_id, 10).unwrap().relayer,
            second.relayer
        );
        let before = registry.root();
        registry
            .award_intent(intent_id, owner, second.relayer, 10)
            .unwrap();
        let settlement = registry
            .settle_intent(intent_id, second.relayer, second.quoted_fee, 20)
            .unwrap();
        assert_eq!(settlement.status, IntentSettlementStatus::Executed);
        assert_ne!(before, registry.root());
    }

    #[test]
    fn the_owner_names_the_solver_and_a_deadline_long_one_atom_bid_cannot_take_the_intent() {
        let owner = addr(1);
        let policy = make_policy(owner);
        let mut registry = RelayerPolicyRegistry::new();
        let id = registry
            .submit_intent(intent(owner, &policy), &policy, 10)
            .unwrap();
        let deadline = registry.intents[&id].deadline_block;
        let bid = |relayer, quoted_fee, expires_at_block| SolverBid {
            intent_id: id,
            relayer,
            quoted_fee,
            proof_commitment: [3; 32],
            bond: 10,
            expires_at_block,
        };
        // The griefing bid: one atom, expiring exactly at the intent deadline,
        // so it is live at every height an award is allowed and the expiry
        // sweep never slashes it.
        registry.submit_bid(bid(addr(9), 1, deadline), 10).unwrap();
        // The solver the owner actually wants to pay.
        registry
            .submit_bid(bid(addr(8), 40, deadline + 40), 10)
            .unwrap();
        assert_eq!(registry.best_bid_at(&id, 10).unwrap().relayer, addr(9));

        // The award goes to the named solver, not to the cheapest bid.
        let award = registry.award_intent(id, owner, addr(8), 10).unwrap();
        assert_eq!(award.relayer, addr(8));
        assert_eq!(registry.awards[&id].relayer, addr(8));

        // A solver with no bid cannot be named.
        let mut other = RelayerPolicyRegistry::new();
        let oid = other
            .submit_intent(intent(owner, &policy), &policy, 10)
            .unwrap();
        other.submit_bid(bid(addr(9), 1, deadline), 10).unwrap();
        assert!(other
            .award_intent(oid, owner, addr(7), 10)
            .unwrap_err()
            .contains("solver has no bid"));

        // A bid that lapses before the intent deadline is refused once it no
        // longer leaves the award window of its own life. The intent itself is
        // still far enough from its deadline here, so this is the bid's own
        // expiry that refuses the award, not the intent-level window check.
        let mut short = RelayerPolicyRegistry::new();
        let sid = short
            .submit_intent(intent(owner, &policy), &policy, 10)
            .unwrap();
        let short_deadline = short.intents[&sid].deadline_block;
        short
            .submit_bid(
                SolverBid {
                    intent_id: sid,
                    relayer: addr(9),
                    quoted_fee: 1,
                    proof_commitment: [3; 32],
                    bond: 10,
                    expires_at_block: short_deadline - MIN_RELAYER_AWARD_WINDOW_BLOCKS / 2,
                },
                10,
            )
            .unwrap();
        let at = short_deadline - MIN_RELAYER_AWARD_WINDOW_BLOCKS;
        assert!(short_deadline - at >= MIN_RELAYER_AWARD_WINDOW_BLOCKS);
        assert!(short
            .award_intent(sid, owner, addr(9), at)
            .unwrap_err()
            .contains("expires too soon"));
    }

    #[test]
    fn awards_freeze_the_winner_and_expired_offers_do_not_block_reaward() {
        let owner = addr(1);
        let policy = make_policy(owner);
        let mut registry = RelayerPolicyRegistry::new();
        let id = registry
            .submit_intent(intent(owner, &policy), &policy, 10)
            .unwrap();
        let bid = |relayer, quoted_fee, expires_at_block| SolverBid {
            intent_id: id,
            relayer,
            quoted_fee,
            proof_commitment: [3; 32],
            bond: 10,
            expires_at_block,
        };
        registry.submit_bid(bid(addr(9), 10, 20), 10).unwrap();
        registry.submit_bid(bid(addr(8), 20, 45), 10).unwrap();
        assert!(registry.award_intent(id, addr(7), addr(9), 10).is_err());
        let before_award = registry.root();
        assert_eq!(
            registry
                .award_intent(id, owner, addr(9), 10)
                .unwrap()
                .relayer,
            addr(9)
        );
        assert_ne!(before_award, registry.root());
        let restored: RelayerPolicyRegistry =
            serde_json::from_str(&serde_json::to_string(&registry).unwrap()).unwrap();
        assert_eq!(restored.root(), registry.root());
        assert_eq!(restored.awards[&id].relayer, addr(9));
        registry.submit_bid(bid(addr(6), 1, 45), 11).unwrap();
        assert!(
            registry.award_intent(id, owner, addr(6), 11).is_err(),
            "a later underbid cannot change a live award"
        );
        let mut original_winner = registry.clone();
        assert!(original_winner.settle_intent(id, addr(6), 1, 12).is_err());
        original_winner.settle_intent(id, addr(9), 10, 12).unwrap();
        assert_eq!(
            registry
                .award_intent(id, owner, addr(6), 20)
                .unwrap()
                .relayer,
            addr(6)
        );
        assert!(registry.settle_intent(id, addr(9), 10, 21).is_err());
        registry.settle_intent(id, addr(6), 1, 21).unwrap();
    }

    #[test]
    fn registry_rejects_unknown_intent_bid_and_duplicate_relayer_bid() {
        let owner = addr(1);
        let policy = make_policy(owner);
        let intent = intent(owner, &policy);
        let mut registry = RelayerPolicyRegistry::new();
        let bid = SolverBid {
            intent_id: intent.intent_id,
            relayer: addr(9),
            quoted_fee: 40,
            proof_commitment: [3u8; 32],
            bond: 10,
            expires_at_block: 80,
        };
        assert!(registry
            .submit_bid(bid.clone(), 10)
            .unwrap_err()
            .contains("not found"));
        registry.submit_intent(intent, &policy, 10).unwrap();
        registry.submit_bid(bid.clone(), 10).unwrap();
        assert!(registry
            .submit_bid(bid, 10)
            .unwrap_err()
            .contains("duplicate relayer"));
    }

    #[test]
    fn registry_rejects_expired_intent_settlement() {
        let owner = addr(1);
        let policy = make_policy(owner);
        let intent = intent(owner, &policy);
        let mut registry = RelayerPolicyRegistry::new();
        let intent_id = registry.submit_intent(intent, &policy, 10).unwrap();
        let bid = SolverBid {
            intent_id,
            relayer: addr(9),
            quoted_fee: 40,
            proof_commitment: [3u8; 32],
            bond: 10,
            expires_at_block: 80,
        };
        registry.submit_bid(bid, 10).unwrap();
        registry
            .award_intent(intent_id, owner, addr(9), 10)
            .unwrap();
        assert!(registry
            .settle_intent(intent_id, addr(9), 40, 50)
            .unwrap_err()
            .contains("expired"));
    }

    #[test]
    fn registry_prunes_expired_intents_and_bids() {
        let owner = addr(1);
        let policy = make_policy(owner);
        let intent = intent(owner, &policy);
        let mut registry = RelayerPolicyRegistry::new();
        let intent_id = registry.submit_intent(intent, &policy, 10).unwrap();
        registry
            .submit_bid(
                SolverBid {
                    intent_id,
                    relayer: addr(9),
                    quoted_fee: 40,
                    proof_commitment: [3u8; 32],
                    bond: 10,
                    expires_at_block: 80,
                },
                10,
            )
            .unwrap();
        assert_eq!(registry.prune_expired(50), 1);
        assert!(!registry.intents.contains_key(&intent_id));
        assert!(!registry.bids.contains_key(&intent_id));
    }

    #[test]
    fn registry_rejects_over_quote_and_expired_bid_settlement() {
        let owner = addr(1);
        let policy = make_policy(owner);
        let intent = intent(owner, &policy);
        let mut registry = RelayerPolicyRegistry::new();
        let intent_id = registry.submit_intent(intent, &policy, 10).unwrap();
        let bid = SolverBid {
            intent_id,
            relayer: addr(9),
            quoted_fee: 40,
            proof_commitment: [3u8; 32],
            bond: 10,
            expires_at_block: 30,
        };
        registry.submit_bid(bid, 10).unwrap();
        registry
            .award_intent(intent_id, owner, addr(9), 10)
            .unwrap();
        assert!(registry
            .settle_intent(intent_id, addr(9), 41, 20)
            .unwrap_err()
            .contains("paid_fee"));
        assert!(registry
            .settle_intent(intent_id, addr(9), 40, 30)
            .unwrap_err()
            .contains("bid expired"));
    }

    /// Pruning settlement rows must not reopen a settled intent. Rows go
    /// oldest first by `settled_at_block`, the replay guard stays until the
    /// intent itself expires.
    #[test]
    fn pruned_settlement_still_blocks_a_second_settlement() {
        let owner = addr(1);
        let policy = make_policy(owner);
        let mut registry = RelayerPolicyRegistry::new();
        let bid_for = |intent_id, relayer, quoted_fee| SolverBid {
            intent_id,
            relayer,
            quoted_fee,
            proof_commitment: [3u8; 32],
            bond: 10,
            expires_at_block: 80,
        };
        let mut ids = Vec::new();
        for nonce in 0..3u64 {
            let mut intent = intent(owner, &policy);
            intent.replay_nonce = nonce;
            intent.intent_id = intent.calculate_id();
            let id = registry.submit_intent(intent, &policy, 10).unwrap();
            registry.submit_bid(bid_for(id, addr(9), 40), 10).unwrap();
            registry.award_intent(id, owner, addr(9), 10).unwrap();
            ids.push(id);
        }
        // Settled out of key order: the age order is ids[1], ids[2], ids[0].
        registry.settle_intent(ids[0], addr(9), 40, 30).unwrap();
        registry.settle_intent(ids[1], addr(9), 40, 20).unwrap();
        registry.settle_intent(ids[2], addr(9), 40, 25).unwrap();

        // Keeping one row evicts the two oldest, whatever their ids sort to.
        assert_eq!(registry.prune_settlements(1), 2);
        assert_eq!(
            registry.settlements.keys().copied().collect::<Vec<_>>(),
            vec![ids[0]]
        );

        // Every intent stays settled: no second payment and no fresh bid.
        for id in &ids {
            assert!(registry.is_settled(id));
            assert!(registry
                .settle_intent(*id, addr(9), 40, 35)
                .unwrap_err()
                .contains("already settled"));
        }
        assert!(registry
            .submit_bid(bid_for(ids[1], addr(8), 30), 35)
            .unwrap_err()
            .contains("already settled"));

        // The guard lives exactly as long as the intent it protects.
        assert_eq!(registry.prune_expired(50), 3);
        assert!(registry.settled_intents.is_empty());
        assert!(registry
            .settle_intent(ids[1], addr(9), 40, 50)
            .unwrap_err()
            .contains("not found"));
    }

    #[test]
    fn escrowed_expiry_returns_owner_value_and_marks_intent_settled() {
        let owner = addr(1);
        let policy = make_policy(owner);
        let intent = intent(owner, &policy);
        let mut registry = RelayerPolicyRegistry::new();
        let intent_id = registry.submit_intent(intent, &policy, 10).unwrap();
        registry.lock_escrow(intent_id, 50).unwrap();
        registry
            .submit_bid(
                SolverBid {
                    intent_id,
                    relayer: addr(9),
                    quoted_fee: 40,
                    proof_commitment: [3u8; 32],
                    bond: 10,
                    expires_at_block: 80,
                },
                10,
            )
            .unwrap();
        registry
            .award_intent(intent_id, owner, addr(9), 10)
            .unwrap();
        assert_eq!(registry.prune_expired(50), 0);
        let (returned_owner, escrow, bids) = registry.expire_intent(intent_id, 50).unwrap();
        assert_eq!(returned_owner, owner);
        assert_eq!(escrow, 50);
        assert_eq!(bids.len(), 1);
        assert!(registry.is_settled(&intent_id));
        assert!(registry.escrowed.is_empty());
        // Expired intents must not leak permanent unprunable entries into
        // `settled_intents` after their settlement history row rotates out.
        assert!(registry.settled_intents.is_empty());
        assert_eq!(registry.prune_settlements(0), 1);
        assert!(registry.is_empty());

        // Control and bidi-override characters in action targets are refused.
        assert!(RelayerActionKind::ExternalTransaction {
            chain: ExternalChain::Ethereum,
            target_address: "0x1234\u{202E}abcd".into(),
            payload_hash: [0x11; 32],
        }
        .validate()
        .is_err());
        assert!(RelayerActionKind::ExternalTransaction {
            chain: ExternalChain::Ethereum,
            target_address: "0x1234\x07abcd".into(),
            payload_hash: [0x11; 32],
        }
        .validate()
        .is_err());
    }
}
