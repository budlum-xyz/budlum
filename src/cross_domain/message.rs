use crate::core::address::Address;
use crate::core::hash::hash_fields_bytes;
use crate::crypto::facts::QuantumClass;
use crate::domain::types::{DomainId, Hash32};
use serde::{Deserialize, Serialize};

pub type MessageId = Hash32;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum MessageKind {
    BridgeLock,
    BridgeMint,
    BridgeBurn,
    BridgeUnlock,
    Custom(Vec<u8>),
}

impl MessageKind {
    /// The variant's name, for error text that reports what arrived.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::BridgeLock => "BridgeLock",
            Self::BridgeMint => "BridgeMint",
            Self::BridgeBurn => "BridgeBurn",
            Self::BridgeUnlock => "BridgeUnlock",
            Self::Custom(_) => "Custom",
        }
    }

    /// Whether the kind is one the hub's bridge writes for its own transfers.
    #[must_use]
    pub const fn is_bridge(&self) -> bool {
        !matches!(self, Self::Custom(_))
    }

    #[must_use]
    pub fn as_bytes(&self) -> Vec<u8> {
        match self {
            Self::BridgeLock => b"bridge-lock".to_vec(),
            Self::BridgeMint => b"bridge-mint".to_vec(),
            Self::BridgeBurn => b"bridge-burn".to_vec(),
            Self::BridgeUnlock => b"bridge-unlock".to_vec(),
            Self::Custom(bytes) => {
                let mut out = b"custom:".to_vec();
                out.extend_from_slice(bytes);
                out
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CrossDomainMessage {
    pub message_id: MessageId,
    #[serde(default)]
    pub correlation_id: Option<MessageId>,
    pub source_domain: DomainId,
    pub target_domain: DomainId,
    pub source_height: u64,
    pub event_index: u32,
    pub nonce: u64,
    pub sender: Address,
    pub recipient: Address,
    pub payload_hash: Hash32,
    pub kind: MessageKind,
    pub expiry_height: u64,
    /// The sender's authentication over
    /// [`CrossDomainMessage::message_id`]. Envelope, not payload - the id
    /// binds the fields above and nothing here, exactly like a
    /// transaction's signature over its signing hash. An empty envelope is
    /// refused at the relayed-message door: the self-declared `sender`
    /// field alone let anybody name an active relayer and register
    /// arbitrary messages (or pre-register a predictable lock id).
    ///
    /// IDENTITY: excluded - the key is the envelope that authenticates the
    /// id, and [`CrossDomainMessage::verify_sender_signature_in`] requires it
    /// to derive the `sender` the id already binds, so a different key
    /// under the same id proves control of nothing new.
    #[serde(default)]
    pub sender_public_key: Vec<u8>,
    /// IDENTITY: excluded - the signature is computed over the id, so it
    /// cannot be an input to it; the door verifies it against
    /// `sender_public_key` and the id instead.
    #[serde(default)]
    pub sender_signature: Vec<u8>,
    /// The quantum class of the source domain when the message was relayed
    /// the weakest class among the schemes its adapter has observed,
    /// `None` while nothing is observed. A receiver reads it from the message
    /// and does not have to look the source domain up.
    ///
    /// IDENTITY: included - the id commits to it (envelope version 3).
    ///
    /// SIGNING: included - the relay transaction's preimage carries it, and
    /// the door refuses a class that differs from the one the chain derives
    /// for the source domain.
    #[serde(default)]
    pub source_quantum_class: Option<QuantumClass>,
}

/// The envelope version: the tag the message id is hashed under. Version 3
/// added `source_quantum_class`.
/// WIRING: cross-domain surface - the relayer/bridge doors that read it land with their wiring.
pub const MESSAGE_ENVELOPE_VERSION: u8 = 3;

/// The byte a class takes in the id and in the signed relay preimage:
/// `0` for no class, `1` classical, `3` hash. `2` named the retired lattice
/// class and is refused.
#[must_use]
pub const fn quantum_class_code(class: Option<QuantumClass>) -> u8 {
    match class {
        None => 0,
        Some(QuantumClass::Classical) => 1,
        Some(QuantumClass::Hash) => 3,
    }
}

/// The inverse of [`quantum_class_code`]; `None` for a byte that names no
/// class (the caller refuses it rather than reading it as "no class").
#[must_use]
pub const fn quantum_class_from_code(code: u8) -> Option<Option<QuantumClass>> {
    match code {
        0 => Some(None),
        1 => Some(Some(QuantumClass::Classical)),
        3 => Some(Some(QuantumClass::Hash)),
        _ => None,
    }
}

impl CrossDomainMessage {
    #[must_use]
    pub fn new(params: CrossDomainMessageParams) -> Self {
        let mut message = Self {
            message_id: [0u8; 32],
            correlation_id: None,
            source_domain: params.source_domain,
            target_domain: params.target_domain,
            source_height: params.source_height,
            event_index: params.event_index,
            nonce: params.nonce,
            sender: params.sender,
            recipient: params.recipient,
            payload_hash: params.payload_hash,
            kind: params.kind,
            expiry_height: params.expiry_height,
            sender_public_key: Vec::new(),
            sender_signature: Vec::new(),
            source_quantum_class: None,
        };
        message.message_id = message.calculate_message_id();
        message
    }

    /// The message with the source domain's quantum class set and the id
    /// recomputed over it.
    #[must_use]
    /// WIRING: cross-domain surface - the relayer/bridge doors that read it land with their wiring.
    pub fn with_source_quantum_class(mut self, class: Option<QuantumClass>) -> Self {
        self.source_quantum_class = class;
        self.message_id = self.calculate_message_id();
        self
    }

    #[must_use]
    pub fn new_correlated(params: CrossDomainMessageParams, correlation_id: MessageId) -> Self {
        let mut message = Self::new(params);
        message.correlation_id = Some(correlation_id);
        message.message_id = message.calculate_message_id();
        message
    }

    /// Whether someone else than the bridge may bring this message in. The
    /// bridge's kinds say that units moved, and the message root commits them:
    /// only the bridge writes them, with the units.
    ///
    /// # Errors
    ///
    /// A kind of the bridge.
    pub(crate) fn check_carried(&self) -> Result<(), String> {
        if self.kind.is_bridge() {
            return Err(format!(
                "a {} message is the bridge's own; a carried message has a custom kind",
                self.kind.name()
            ));
        }
        Ok(())
    }

    /// Whether the hub may register this message at hub height `height`: the
    /// message lives until `expiry_height`, a hub height no further ahead than
    /// `MAX_MESSAGE_LIFETIME_BLOCKS`. Every door that registers a message
    /// asks this.
    ///
    /// The expiry is what stops a second delivery. The registry forgets a
    /// message some time after its expiry, and from then on only the expiry
    /// tells an old proof from a new one; a message without one could be
    /// delivered again and again. The source height says nothing here: it
    /// counts the blocks of the source domain.
    ///
    /// # Errors
    ///
    /// No expiry, one that has passed, or one too far ahead.
    pub(crate) fn check_live_at(&self, height: u64) -> Result<(), String> {
        let expiry = self.expiry_height;
        if expiry == 0 {
            return Err("a cross-domain message needs an expiry, a hub height: without one it could be delivered again once the hub has forgotten it".into());
        }
        if height >= expiry {
            return Err(format!(
                "Cross-domain message expired (expiry={expiry}, current={height})"
            ));
        }
        let ceiling = height.saturating_add(super::message_registry::MAX_MESSAGE_LIFETIME_BLOCKS);
        if expiry > ceiling {
            return Err(format!(
                "Cross-domain message expiry {expiry} exceeds the lifetime ceiling {ceiling}"
            ));
        }
        Ok(())
    }

    /// Signs [`CrossDomainMessage::message_id`] with the sender's Ed25519
    /// account key. The V4 derivation makes the key
    /// bytes the address itself, so the envelope is self-identifying.
    ///
    /// WIRING: exposed for the sender side of the relayed-message door:
    /// whoever originates a message signs the envelope here before the
    /// chain verifies it; in-tree origination is chain-built, so tests
    /// pin this half.
    pub fn sign_sender_ed25519(&mut self, keypair: &crate::crypto::primitives::KeyPair) {
        self.sender_public_key = keypair.public_key_bytes().to_vec();
        self.sender_signature = keypair.sign(&self.message_id).to_vec();
    }

    /// Verifies the sender envelope: the signature must
    /// open over [`CrossDomainMessage::message_id`] under a key that IS the
    /// declared sender - Ed25519 (the key bytes are the address) or
    /// ML-DSA-87 (the wallet address derives from the key). An empty
    /// envelope is a refusal, not a pass: the self-declared `sender` field
    /// alone cannot authenticate a transaction without valid cryptographic envelope.
    ///
    /// # Errors
    ///
    /// A message naming what failed: missing envelope, a signer that is
    /// not the sender, or a signature that does not open.
    /// WIRING: called by `register_relayed_on_state`, the body of the
    /// `CrossDomainMessage` transaction, and by the relayer suite that asserts
    /// an unsigned or wrongly signed message is refused.
    /// Convenience: kept for the CLI and stateless tests; relayed chain ingress
    /// calls [`Self::verify_sender_signature_in`].
    #[cfg(test)]
    pub fn verify_sender_signature(&self) -> Result<(), String> {
        self.verify_sender_signature_in(&crate::crypto::scheme::SchemeStatusRegistry::genesis())
    }

    /// WIRING: wired into `register_relayed_on_state` so relayed cross-domain
    /// messages consult the chain's live `SchemeStatusRegistry`.
    pub fn verify_sender_signature_in(
        &self,
        scheme_registry: &crate::crypto::scheme::SchemeStatusRegistry,
    ) -> Result<(), String> {
        if self.sender_public_key.is_empty() || self.sender_signature.is_empty() {
            return Err("cross-domain message carries no sender signature".into());
        }
        if self.message_id != self.calculate_message_id() {
            return Err("message_id does not match message fields".into());
        }
        // Ed25519: the 32-byte address IS the public key (V4 derivation).
        if self.sender_public_key.len() == 32 {
            if !scheme_registry.scheme_verifies(crate::crypto::scheme::SchemeId::ED25519) {
                return Err("message sender scheme Ed25519 is disabled".to_string());
            }
            let mut pk = [0u8; 32];
            pk.copy_from_slice(&self.sender_public_key);
            if Address::from(pk) != self.sender {
                return Err("message signer is not the declared sender".into());
            }
            return crate::crypto::primitives::verify_signature(
                &self.message_id,
                &self.sender_signature,
                &self.sender_public_key,
            )
            .map_err(|e| format!("message sender signature does not verify: {e}"));
        }
        // ML-DSA-87: the wallet address derives from the 2592-byte key.
        let addr = crate::crypto::primitives::wallet_address_from_ml_dsa_87_public_key(
            &self.sender_public_key,
        )
        .map_err(|e| format!("message signer key is invalid: {e}"))?;
        if addr != self.sender {
            return Err("message signer is not the declared sender".into());
        }
        crate::crypto::primitives::verify_ml_dsa_87_signature_in(
            scheme_registry,
            crate::crypto::ctx::CROSS_DOMAIN_V1,
            &self.message_id,
            &self.sender_signature,
            &self.sender_public_key,
        )
        .map_err(|e| format!("message sender signature does not verify: {e}"))
    }

    #[must_use]
    pub(crate) fn calculate_message_id(&self) -> MessageId {
        let kind = self.kind.as_bytes();
        // Presence is folded in through the shared
        // `presence_tagged` helper - `None` and `Some([0; 32])` used to
        // hash identically (the zero-id collision class the header fix
        // closed in core/hash.rs:22).
        let correlation_id = crate::core::hash::presence_tagged(self.correlation_id);
        hash_fields_bytes(&[
            b"BDLM_CROSS_DOMAIN_MESSAGE_V3",
            &correlation_id,
            &self.source_domain.to_le_bytes(),
            &self.target_domain.to_le_bytes(),
            &self.source_height.to_le_bytes(),
            &self.event_index.to_le_bytes(),
            &self.nonce.to_le_bytes(),
            self.sender.as_bytes(),
            self.recipient.as_bytes(),
            &self.payload_hash,
            &kind,
            &self.expiry_height.to_le_bytes(),
            &[quantum_class_code(self.source_quantum_class)],
        ])
    }

    #[must_use]
    pub fn verify_id(&self) -> bool {
        let expected = self.calculate_message_id();
        bool::from(subtle::ConstantTimeEq::ct_eq(
            self.message_id.as_slice(),
            expected.as_slice(),
        ))
    }
}

#[derive(Debug, Clone)]
pub struct CrossDomainMessageParams {
    pub source_domain: DomainId,
    pub target_domain: DomainId,
    pub source_height: u64,
    pub event_index: u32,
    pub nonce: u64,
    pub sender: Address,
    pub recipient: Address,
    pub payload_hash: Hash32,
    pub kind: MessageKind,
    pub expiry_height: u64,
}

/// The consensus half of registering a cross-domain message: what block
/// execution does.
///
/// Chain-built messages (lock, mint, burn, unlock) are the chain's own word and
/// skip the relayer gate; a RELAYED message must clear two more gates first,
/// and [`register_relayed_on_state`] is the one that applies them. Both halves
/// live here so the gates and the insert cannot drift apart.
///
/// # Errors
///
/// The message's own refusals: an id that does not match its fields, a message
/// addressed to its own source domain, one that is not live
/// ([`CrossDomainMessage::check_live_at`]), and the registry's duplicate and
/// size limits.
pub fn register_cross_domain_on_state(
    state: &mut crate::core::account::AccountState,
    message: &CrossDomainMessage,
) -> Result<(), String> {
    if !message.verify_id() {
        return Err(
            "Cross-domain message ID does not match canonical preimage (potential forgery)".into(),
        );
    }
    if message.source_domain == 0 || message.target_domain == 0 {
        return Err("Cross-domain message source_domain and target_domain must be non-zero".into());
    }
    if message.sender == Address::zero() || message.recipient == Address::zero() {
        return Err("Cross-domain message sender and recipient must be non-zero".into());
    }
    if let MessageKind::Custom(ref kind_bytes) = message.kind {
        if kind_bytes.is_empty() || kind_bytes.len() > 256 {
            return Err(format!(
                "Cross-domain Custom message kind length {} outside 1..=256 bytes",
                kind_bytes.len()
            ));
        }
    }
    if message.source_domain == message.target_domain {
        return Err(format!(
            "Cross-domain message source and target domains must differ (both={})",
            message.source_domain
        ));
    }
    message.check_live_at(state.current_block_height)?;
    state.message_registry.insert(message.clone())
}

/// Register a RELAYED message, with the relayer gate and the sender's
/// signature.
///
/// `relayer` is the transaction's `from`. The message names its own sender and
/// must prove it (`verify_sender_signature`); `relayer` is who pays for and
/// carries the submission, and it must be an active relayer on this chain. The
/// two are checked separately because they answer different questions: a
/// message signed by an active relayer still has to be delivered by one, and
/// the delivery is what this transaction is.
///
/// # Errors
///
/// [`register_cross_domain_on_state`]'s refusals, plus a relayer that is not
/// active and a message whose sender signature does not verify.
pub fn register_relayed_on_state(
    state: &mut crate::core::account::AccountState,
    message: &CrossDomainMessage,
    relayer: crate::core::address::Address,
) -> Result<(), String> {
    state
        .registry
        .ensure_active_relayer(&relayer)
        .map_err(|e| e.to_string())?;
    // The sender must SIGN the message id. The
    // self-declared field alone let anybody name an active relayer and
    // register arbitrary messages - or pre-register a predictable lock id out
    // from under the real one.
    message.verify_sender_signature_in(&state.scheme_registry)?;
    register_relayed_cross_domain_on_state(state, message)
}

/// Register a message a relayer supplied, with the two gates that belong to
/// that ingress and not to chain-built messages.
///
/// A relayer-supplied message proves nothing about its source domain: the
/// domain, the height and the class are all the relayer's word. The class is
/// the one field the record claims to know about the source domain, so it is
/// derived from what that domain's adapter observed rather than read from the
/// payload, and the quantum-alarm intake gate applies to it exactly as it does
/// at delivery. Chain-built messages reach
/// [`register_cross_domain_on_state`] directly and skip this.
///
/// # Errors
///
/// A class that differs from the one the chain derives for the source domain,
/// the alarm's hold on classical-class messages, and
/// [`register_cross_domain_on_state`]'s refusals.
pub fn register_relayed_cross_domain_on_state(
    state: &mut crate::core::account::AccountState,
    message: &CrossDomainMessage,
) -> Result<(), String> {
    let source_domain = state
        .settlement
        .domains
        .get(message.source_domain)
        .ok_or_else(|| format!("unknown source domain {}", message.source_domain))?;
    if source_domain.status != crate::domain::types::DomainStatus::Active {
        return Err(format!(
            "source domain {} is not active (status={:?})",
            message.source_domain, source_domain.status
        ));
    }
    if !source_domain.bridge_enabled {
        return Err(format!(
            "source domain {} is not bridge-enabled",
            message.source_domain
        ));
    }
    let target_domain = state
        .settlement
        .domains
        .get(message.target_domain)
        .ok_or_else(|| format!("unknown target domain {}", message.target_domain))?;
    if target_domain.status != crate::domain::types::DomainStatus::Active {
        return Err(format!(
            "target domain {} is not active (status={:?})",
            message.target_domain, target_domain.status
        ));
    }
    if !target_domain.bridge_enabled {
        return Err(format!(
            "target domain {} is not bridge-enabled",
            message.target_domain
        ));
    }
    let derived = Some(state.settlement.domains.quantum_class(source_domain));
    if message.source_quantum_class != derived {
        return Err(format!(
            "relayed message carries source quantum class {:?}, the chain derives {:?} for source domain {}",
            message.source_quantum_class, derived, message.source_domain
        ));
    }
    // A relayed message carries no Merkle inclusion proof tying it to
    // `message.source_height`, so that height is relayer-chosen and cannot
    // anchor the Watch wait (naming an older committed height would let a
    // brand-new message bypass the hold). Unproven relayed classical messages
    // pass `None` and stay held during Watch; proven messages enter through
    // `DeliverMessage` against their verified commitment's acceptance height.
    crate::core::account::enforce_classical_message_intake(
        message,
        state.settlement.quantum.alarm(),
        None,
        state.current_block_height,
    )?;
    register_cross_domain_on_state(state, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(label: &[u8]) -> Hash32 {
        crate::core::hash::hash_fields_bytes(&[label])
    }

    #[test]
    fn message_id_is_deterministic_and_tamper_evident() {
        let params = CrossDomainMessageParams {
            source_domain: 1,
            target_domain: 2,
            source_height: 42,
            event_index: 7,
            nonce: 3,
            sender: Address::from([1u8; 32]),
            recipient: Address::from([2u8; 32]),
            payload_hash: hash(b"payload"),
            kind: MessageKind::BridgeLock,
            expiry_height: 100,
        };

        let message_a = CrossDomainMessage::new(params.clone());
        let message_b = CrossDomainMessage::new(params);
        assert_eq!(message_a.message_id, message_b.message_id);
        assert!(message_a.verify_id());

        let mut tampered = message_a;
        tampered.nonce += 1;
        assert!(!tampered.verify_id());
    }

    /// the class is part of the identity. Changing it, or removing
    /// it, produces another id, so a relay cannot rewrite what the receiver
    /// reads without the id check failing.
    #[test]
    fn the_source_quantum_class_is_part_of_the_message_id() {
        let params = CrossDomainMessageParams {
            source_domain: 1,
            target_domain: 2,
            source_height: 3,
            event_index: 0,
            nonce: 4,
            sender: Address::from([1u8; 32]),
            recipient: Address::from([2u8; 32]),
            payload_hash: [7u8; 32],
            kind: MessageKind::BridgeLock,
            expiry_height: 500,
        };
        let plain = CrossDomainMessage::new(params);
        assert_eq!(plain.source_quantum_class, None);
        let mut ids = vec![plain.message_id];
        for class in [QuantumClass::Classical, QuantumClass::Hash] {
            let classed = plain.clone().with_source_quantum_class(Some(class));
            assert_eq!(classed.source_quantum_class, Some(class));
            assert!(classed.verify_id());
            ids.push(classed.message_id);
            let mut rewritten = classed.clone();
            rewritten.source_quantum_class = None;
            assert!(!rewritten.verify_id(), "dropping the class breaks the id");
        }
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), 3, "every class names another message");
    }

    #[test]
    fn class_codes_round_trip_and_refuse_unknown_bytes() {
        for class in [
            None,
            Some(QuantumClass::Classical),
            Some(QuantumClass::Hash),
        ] {
            assert_eq!(
                quantum_class_from_code(quantum_class_code(class)),
                Some(class)
            );
        }
        assert_eq!(quantum_class_from_code(4), None);
        assert_eq!(
            quantum_class_from_code(2),
            None,
            "the retired lattice code is refused"
        );
        assert_eq!(MESSAGE_ENVELOPE_VERSION, 3);
    }

    /// A `None` correlation and a present one are
    /// DIFFERENT identities - the id folds presence, not just bytes. A
    /// correlated id of all zeros must not collapse into "no correlation".
    #[test]
    fn correlation_presence_changes_the_message_id() {
        let base = CrossDomainMessageParams {
            source_domain: 1,
            target_domain: 2,
            source_height: 3,
            event_index: 0,
            nonce: 4,
            sender: crate::core::address::Address::from([1u8; 32]),
            recipient: crate::core::address::Address::from([2u8; 32]),
            payload_hash: [7u8; 32],
            kind: MessageKind::BridgeLock,
            expiry_height: 500,
        };
        let plain = CrossDomainMessage::new(base.clone());
        let zeros = CrossDomainMessage::new_correlated(base.clone(), [0u8; 32]);
        let real = CrossDomainMessage::new_correlated(base, [5u8; 32]);
        assert_ne!(
            plain.message_id, zeros.message_id,
            "Some(all-zeros) must not equal None"
        );
        assert_ne!(plain.message_id, real.message_id);
        assert_ne!(zeros.message_id, real.message_id);
    }

    #[test]
    fn relayed_doors_enforce_derived_quantum_class_and_alarm_intake() {
        use crate::core::account::AccountState;
        use crate::core::transaction::{Transaction, TransactionType};
        use crate::crypto::facts::{CryptoFacts, ObservedScheme};
        use crate::crypto::primitives::KeyPair;
        use crate::execution::executor::Executor;
        use crate::security::quantum_canary::{CanaryClaim, CanaryId};

        let mut state = AccountState::new();
        let kp = KeyPair::generate().expect("ed25519 key");
        let relayer = crate::core::address::Address::from(kp.public_key_bytes());
        let min_stake = state.registry.params().min_stake;
        state.add_balance(
            &relayer,
            min_stake.saturating_mul(4).saturating_add(1_000_000),
        );
        state
            .bond_relayer(&relayer, min_stake)
            .expect("bond relayer");

        // Register domain 2 and record Classical observation on it.
        state
            .settlement
            .domains
            .register(crate::domain::plugin::default_domain(
                2,
                crate::domain::ConsensusKind::PoW,
                2000,
                crate::domain::POW_HEADER_CHAIN_ADAPTER,
                1,
            ))
            .expect("register domain 2");
        state
            .settlement
            .domains
            .register(crate::domain::plugin::default_domain(
                3,
                crate::domain::ConsensusKind::PoS,
                3000,
                "pos",
                0,
            ))
            .expect("register domain 3");
        let mut facts = CryptoFacts::new();
        facts.record(ObservedScheme::Secp256k1);
        state.settlement.domains.record_observed(2, &facts);
        assert_eq!(
            state.settlement.domains.observed(2).quantum_class(),
            Some(QuantumClass::Classical)
        );

        let build_msg = |nonce: u64, class: Option<QuantumClass>, sign_sender: bool| {
            let mut m = CrossDomainMessage::new(CrossDomainMessageParams {
                source_domain: 2,
                target_domain: 3,
                source_height: 10,
                event_index: 0,
                nonce,
                sender: relayer,
                recipient: crate::core::address::Address::from([0x77; 32]),
                payload_hash: [nonce as u8; 32],
                kind: MessageKind::Custom(b"relayed".to_vec()),
                expiry_height: 500,
            })
            .with_source_quantum_class(class);
            if sign_sender {
                m.sender_public_key = kp.public_key_bytes().to_vec();
                m.message_id = m.calculate_message_id();
                m.sender_signature = kp.sign(&m.message_id).to_vec();
            }
            m
        };

        // 1) CrossDomainMessage door refuses a forged hash label on Classical domain 2.
        let forged_signed = build_msg(1, Some(QuantumClass::Hash), true);
        let err = register_relayed_on_state(&mut state, &forged_signed, relayer)
            .expect_err("forged hash class on Classical domain must be refused");
        assert!(err.contains("carries source quantum class"), "got: {err}");

        // 2) RelayCrossDomainMessage transaction door also refuses the forged label.
        let forged_tx_msg = build_msg(2, Some(QuantumClass::Hash), false);
        let relay_tx = Transaction::new_with_chain_id(
            relayer,
            crate::core::address::Address::zero(),
            0,
            1_000,
            0,
            Vec::new(),
            45261,
            TransactionType::RelayCrossDomainMessage(forged_tx_msg),
        );
        let tx_err = Executor::apply_transaction_checked(&mut state, &relay_tx)
            .expect_err("RelayCrossDomainMessage must refuse forged quantum class");
        assert_eq!(tx_err.code(), "cross_domain_message_failed");

        // 3) Matching Classical class succeeds when alarm is clear.
        let valid_tx_msg = build_msg(3, Some(QuantumClass::Classical), false);
        let ok_tx = Transaction::new_with_chain_id(
            relayer,
            crate::core::address::Address::zero(),
            0,
            1_000,
            0,
            Vec::new(),
            45261,
            TransactionType::RelayCrossDomainMessage(valid_tx_msg),
        );
        Executor::apply_transaction_checked(&mut state, &ok_tx)
            .expect("matching derived class passes when alarm is clear");

        // 4) Activate Watch alarm -> relayed door holds Classical intake even if
        // a historical commitment at `source_height = 10` was accepted long ago.
        state
            .settlement
            .commitments
            .insert_at_height(
                crate::domain::types::DomainCommitment {
                    domain_id: 2,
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
                },
                1,
            )
            .unwrap();
        state.current_block_height = 700_000;
        state.settlement.quantum.force_solved(
            CanaryId::Ecc192,
            CanaryClaim {
                commit_height: 19,
                claimer: relayer,
                accepted_height: 20,
            },
        );
        let mut held_signed = build_msg(4, Some(QuantumClass::Classical), true);
        held_signed.expiry_height = 800_000;
        held_signed.message_id = held_signed.calculate_message_id();
        held_signed.sender_signature = kp.sign(&held_signed.message_id).to_vec();
        let held_err = register_relayed_on_state(&mut state, &held_signed, relayer).expect_err(
            "Watch alarm must hold classical relayed message even with historical committed height",
        );
        assert!(
            held_err.contains("held by the quantum alarm"),
            "got: {held_err}"
        );
    }

    #[test]
    fn register_cross_domain_refuses_exact_expiry_boundary() {
        let mut state = crate::core::account::AccountState::new();
        state.current_block_height = 250;
        let msg = CrossDomainMessage::new(CrossDomainMessageParams {
            source_domain: 1,
            target_domain: 2,
            source_height: 200,
            event_index: 0,
            nonce: 0,
            sender: Address::from([1u8; 32]),
            recipient: Address::from([2u8; 32]),
            payload_hash: [0xAA; 32],
            kind: MessageKind::BridgeLock,
            expiry_height: 250,
        });
        let err = register_cross_domain_on_state(&mut state, &msg)
            .expect_err("exact expiry_height == current_block_height must be refused");
        assert!(err.contains("expired"), "got: {err}");
    }

    #[test]
    fn register_relayed_refuses_disabled_target_and_unbounded_horizon() {
        use crate::crypto::facts::QuantumClass;
        use crate::domain::plugin::default_domain;
        use crate::domain::ConsensusKind;

        let mut state = crate::core::account::AccountState::new();
        state.current_block_height = 100;
        let d10 = default_domain(10, ConsensusKind::PoS, 46010, "pos-checkpoint-v1", 1);
        let mut d20 = default_domain(20, ConsensusKind::PoS, 46020, "pos-checkpoint-v1", 1);
        d20.bridge_enabled = false;
        let d30 = default_domain(30, ConsensusKind::PoS, 46030, "pos-checkpoint-v1", 1);
        for row in [d10, d20, d30] {
            state.settlement.domains.register(row).unwrap();
        }

        let mut to_disabled = CrossDomainMessage::new(CrossDomainMessageParams {
            source_domain: 10,
            target_domain: 20,
            source_height: 50,
            event_index: 0,
            nonce: 1,
            sender: Address::from([0x10; 32]),
            recipient: Address::from([0x20; 32]),
            payload_hash: [0xBB; 32],
            kind: MessageKind::Custom(b"relayed".to_vec()),
            expiry_height: 500,
        });
        to_disabled.source_quantum_class = Some(QuantumClass::Hash);
        to_disabled.message_id = to_disabled.calculate_message_id();
        let derr = register_relayed_cross_domain_on_state(&mut state, &to_disabled)
            .expect_err("relayed message to bridge-disabled target domain must be refused");
        assert!(derr.contains("target domain"), "got: {derr}");

        // A domain that is not in the registry (it never was, or it retired)
        // would hold the message for ever.
        let mut to_nobody = to_disabled;
        to_nobody.target_domain = 99;
        to_nobody.message_id = to_nobody.calculate_message_id();
        let nobody = register_relayed_cross_domain_on_state(&mut state, &to_nobody)
            .expect_err("a relayed message names a registered target");
        assert!(nobody.contains("unknown target domain 99"), "got: {nobody}");

        let mut far_horizon = CrossDomainMessage::new(CrossDomainMessageParams {
            source_domain: 10,
            target_domain: 30,
            source_height: 50,
            event_index: 1,
            nonce: 2,
            sender: Address::from([0x10; 32]),
            recipient: Address::from([0x20; 32]),
            payload_hash: [0xCC; 32],
            kind: MessageKind::Custom(b"relayed".to_vec()),
            expiry_height: u64::MAX - 1,
        });
        far_horizon.source_quantum_class = Some(QuantumClass::Classical);
        far_horizon.message_id = far_horizon.calculate_message_id();
        let herr = register_relayed_cross_domain_on_state(&mut state, &far_horizon)
            .expect_err("relayed message with immortal expiry horizon must be refused");
        assert!(herr.contains("lifetime ceiling"), "got: {herr}");
    }
}
