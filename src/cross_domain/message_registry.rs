use crate::core::address::Address;
use crate::core::chunk_map::ChunkMap;
use crate::core::hash::hash_fields_bytes;
use crate::core::shared::Shared;
use crate::cross_domain::message::{CrossDomainMessage, MessageId, MessageKind};
use crate::domain::types::{DomainId, Hash32};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Longest `Custom` kind tag the registry accepts. The registry keeps every
/// message and hashes it into the state root, so an unbounded tag lets one
/// message cost memory and hashing time without limit.
const MAX_CUSTOM_KIND_BYTES: usize = 256;

/// Most messages the registry holds. Expired messages are pruned, so this
/// bounds a burst, not the registry's lifetime.
const MAX_REGISTERED_MESSAGES: usize = 65_536;

/// Most of them that domains sent. The other half is the bridge's own: what a
/// domain writes into its blocks costs its sender a fee, and nobody closes the
/// value path by filling the registry with such messages.
const MAX_CARRIED_MESSAGES: usize = MAX_REGISTERED_MESSAGES / 2;

/// Live messages a source domain sends whatever the others hold: a registry
/// that domains filled still takes the messages of every other domain.
const SOURCE_SHARE: usize = 16;

/// Most live messages one sender holds from one source domain, so one sender
/// cannot fill the registry every other sender shares. The source domain
/// counts with it, because it is the source that says who sent a message: a
/// domain that writes another account's address spends its own room, not that
/// account's.
const MAX_MESSAGES_PER_SENDER: usize = 256;

/// How long the registry keeps a message past its expiry.
pub(crate) const MESSAGE_RETENTION_BLOCKS: u64 =
    10 * crate::cross_domain::nonce::FINALITY_PRUNE_DEPTH;

/// Most bytes of sender key or signature a message carries.
const MAX_MESSAGE_AUTH_BYTES: usize = 8_192;

/// Furthest ahead of the hub height a message may expire. `expiry_height` is
/// chosen by whoever built the message, so a row that names `u64::MAX` would
/// otherwise never be pruned and the registry would grow without bound.
/// Ten years of six-second blocks.
pub(crate) const MAX_MESSAGE_LIFETIME_BLOCKS: u64 = 52_560_000;

/// Whose the messages are, counted, so that a new one does not walk them all.
#[derive(Debug, Clone, Default)]
struct Tally {
    /// Messages of the bridge.
    bridge: usize,
    /// Messages domains sent.
    carried: usize,
    /// Those, by source domain.
    by_source: BTreeMap<DomainId, usize>,
    /// Every message, by source domain and sender.
    by_sender: BTreeMap<(DomainId, Address), usize>,
}

impl Tally {
    fn add(&mut self, message: &CrossDomainMessage) {
        if message.kind.is_bridge() {
            self.bridge += 1;
        } else {
            self.carried += 1;
            *self.by_source.entry(message.source_domain).or_default() += 1;
        }
        let sender = (message.source_domain, message.sender);
        *self.by_sender.entry(sender).or_default() += 1;
    }

    fn of<'a>(messages: impl Iterator<Item = &'a CrossDomainMessage>) -> Self {
        let mut tally = Self::default();
        messages.for_each(|message| tally.add(message));
        tally
    }

    /// Whether one more message has room.
    fn check_room(&self, message: &CrossDomainMessage) -> Result<(), String> {
        let sender = (message.source_domain, message.sender);
        if self.by_sender.get(&sender).copied().unwrap_or(0) >= MAX_MESSAGES_PER_SENDER {
            return Err(format!(
                "Sender holds its maximum of {MAX_MESSAGES_PER_SENDER} live messages from domain {}",
                message.source_domain
            ));
        }
        if message.kind.is_bridge() {
            if self.bridge >= MAX_REGISTERED_MESSAGES - MAX_CARRIED_MESSAGES {
                return Err(format!(
                    "The message registry holds its maximum of {} bridge messages",
                    MAX_REGISTERED_MESSAGES - MAX_CARRIED_MESSAGES
                ));
            }
            return Ok(());
        }
        let from_source = self
            .by_source
            .get(&message.source_domain)
            .copied()
            .unwrap_or(0);
        if self.carried >= MAX_CARRIED_MESSAGES && from_source >= SOURCE_SHARE {
            return Err(format!(
                "The message registry holds its maximum of {MAX_CARRIED_MESSAGES} messages of domains, and domain {} its own {SOURCE_SHARE}",
                message.source_domain
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(from = "RegistryRows")]
pub struct CrossDomainMessageRegistry {
    #[serde(with = "crate::core::map_keys::chunked")]
    messages: ChunkMap<MessageId, Shared<CrossDomainMessage>>,
    /// Derived from the messages, never stored.
    #[serde(skip)]
    tally: Tally,
}

/// The stored form of the registry.
#[derive(Deserialize)]
struct RegistryRows {
    #[serde(with = "crate::core::map_keys::chunked")]
    messages: ChunkMap<MessageId, Shared<CrossDomainMessage>>,
}

impl From<RegistryRows> for CrossDomainMessageRegistry {
    fn from(rows: RegistryRows) -> Self {
        Self {
            tally: Tally::of(rows.messages.values().map(|message| &**message)),
            messages: rows.messages,
        }
    }
}

impl CrossDomainMessageRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Drops messages whose useful life is over: the
    /// registry hashes EVERY message into the state root, so a registry
    /// that never forgets is unbounded per-block cost and unbounded state.
    /// A message past `expiry_height + retention` can never again be
    /// consumed (mint/unlock refuse expired messages), so keeping it buys
    /// nothing - every door refuses to register it again
    /// (`CrossDomainMessage::check_live_at`). A row is dropped on its expiry
    /// alone: its source height counts another chain's blocks. Returns the
    /// drop count.
    pub fn prune_expired(&mut self, current_height: u64, retention_blocks: u64) -> usize {
        let over: Vec<MessageId> = self
            .messages
            .iter()
            .filter(|(_, m)| m.expiry_height.saturating_add(retention_blocks) <= current_height)
            .map(|(id, _)| *id)
            .collect();
        for id in &over {
            self.messages.remove(id);
        }
        if !over.is_empty() {
            self.tally = Tally::of(self.messages());
        }
        over.len()
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn insert(&mut self, message: CrossDomainMessage) -> Result<(), String> {
        if !message.verify_id() {
            return Err("Invalid message id".into());
        }
        if message.source_domain == message.target_domain {
            return Err(format!(
                "Cross-domain message source and target domains must differ (both={})",
                message.source_domain
            ));
        }
        if let MessageKind::Custom(tag) = &message.kind {
            if tag.len() > MAX_CUSTOM_KIND_BYTES {
                return Err(format!(
                    "Custom message kind is {} bytes, the limit is {MAX_CUSTOM_KIND_BYTES}",
                    tag.len()
                ));
            }
        }
        if self.messages.contains_key(&message.message_id) {
            return Err(format!(
                "Message {} already registered",
                hex::encode(message.message_id)
            ));
        }
        if message.sender == crate::core::address::Address::zero() {
            return Err("A cross-domain message names a zero sender".into());
        }
        if message.payload_hash == [0u8; 32] {
            return Err("A cross-domain message commits to a zero payload".into());
        }
        if message.sender_public_key.len() > MAX_MESSAGE_AUTH_BYTES
            || message.sender_signature.len() > MAX_MESSAGE_AUTH_BYTES
        {
            return Err(format!(
                "A cross-domain message's sender key or signature exceeds {MAX_MESSAGE_AUTH_BYTES} bytes"
            ));
        }
        self.tally.check_room(&message)?;
        self.tally.add(&message);
        self.messages.insert(message.message_id, message.into());
        Ok(())
    }

    /// The least amount a transfer must carry for the bridge to send one more
    /// message: nothing while there is plenty of room.
    pub(crate) fn bridge_floor(&self) -> u64 {
        crate::tokenomics::pool_deposit::crowding_floor(
            self.tally.bridge,
            MAX_REGISTERED_MESSAGES - MAX_CARRIED_MESSAGES,
        )
    }

    #[must_use]
    pub fn get(&self, message_id: &MessageId) -> Option<&CrossDomainMessage> {
        self.messages.get(message_id).map(|message| &**message)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.messages.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }

    /// Whether every message is filed under its own id, which the root takes
    /// from the row.
    pub(crate) fn filed_by_id(&self) -> bool {
        self.messages.iter().all(|(id, row)| row.message_id == *id)
    }

    pub fn messages(&self) -> impl Iterator<Item = &CrossDomainMessage> {
        self.messages.values().map(|message| &**message)
    }

    #[must_use]
    pub fn root(&self) -> Hash32 {
        // The leaf of a message is kept with it, so a block hashes only the
        // messages it brought.
        let leaves = self.messages.par_map(|_, held| {
            held.root_of(|msg| {
                let kind = msg.kind.as_bytes();
                let mut corr_tag = Vec::with_capacity(33);
                match msg.correlation_id {
                    Some(id) => {
                        corr_tag.push(1);
                        corr_tag.extend_from_slice(&id);
                    }
                    None => corr_tag.push(0),
                }
                let qclass_tag: u8 = match msg.source_quantum_class {
                    None => 0,
                    Some(crate::crypto::facts::QuantumClass::Classical) => 1,
                    Some(crate::crypto::facts::QuantumClass::Hash) => 3,
                };
                hash_fields_bytes(&[
                    b"BDLM_MESSAGE_LEAF_V1",
                    &msg.message_id,
                    &corr_tag,
                    &msg.source_domain.to_le_bytes(),
                    &msg.target_domain.to_le_bytes(),
                    &msg.source_height.to_le_bytes(),
                    &msg.event_index.to_le_bytes(),
                    &msg.nonce.to_le_bytes(),
                    &msg.sender.0,
                    &msg.recipient.0,
                    &msg.payload_hash,
                    &kind,
                    &msg.expiry_height.to_le_bytes(),
                    &msg.sender_public_key,
                    &msg.sender_signature,
                    &[qclass_tag],
                ])
            })
        });
        crate::settlement::commitment_tree::merkle_root(&leaves)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(test)]
    fn test_addr_from_byte(byte: u8) -> crate::core::address::Address {
        let mut b = [0u8; 32];
        b[0] = byte;
        crate::core::address::Address::from(b)
    }

    use crate::cross_domain::message::CrossDomainMessageParams;

    fn hash(label: &[u8]) -> Hash32 {
        crate::core::hash::hash_fields_bytes(&[label])
    }

    fn params(nonce: u64) -> CrossDomainMessageParams {
        CrossDomainMessageParams {
            source_domain: 1,
            target_domain: 2,
            source_height: 10,
            event_index: 0,
            nonce,
            sender: test_addr_from_byte(1u8),
            recipient: test_addr_from_byte(2u8),
            payload_hash: hash(b"payload"),
            kind: MessageKind::BridgeLock,
            expiry_height: 100,
        }
    }

    fn make_message(nonce: u64) -> CrossDomainMessage {
        CrossDomainMessage::new(params(nonce))
    }

    /// A domain message from `source`, sent by its own numbered sender.
    fn carried(source: u32, sender: u64) -> CrossDomainMessage {
        let mut address = [0xC0; 32];
        for (slot, byte) in address.iter_mut().zip(sender.to_le_bytes()) {
            *slot = byte;
        }
        CrossDomainMessage::new(CrossDomainMessageParams {
            source_domain: source,
            target_domain: 1,
            sender: Address::from(address),
            kind: MessageKind::Custom(b"note".to_vec()),
            ..params(sender)
        })
    }

    /// Domains that filled their half of the registry close neither the
    /// bridge nor the domains that hold little, and what expires makes room.
    #[test]
    fn a_registry_full_of_domain_messages_takes_transfers_and_other_domains() {
        let mut registry = CrossDomainMessageRegistry::new();
        for sender in 0..MAX_CARRIED_MESSAGES as u64 {
            registry.insert(carried(2, sender)).expect("room is left");
        }
        let one_more = MAX_CARRIED_MESSAGES as u64;
        let refused = registry
            .insert(carried(2, one_more))
            .expect_err("the domain holds more than its share");
        assert!(refused.contains("domain 2"), "{refused}");
        for sender in 0..SOURCE_SHARE as u64 {
            registry.insert(carried(3, sender)).expect("its share");
        }
        assert!(registry.insert(carried(3, one_more)).is_err());
        registry.insert(make_message(1)).expect("a transfer");

        // The counts are derived: a stored registry reads back with them.
        let stored = serde_json::to_string(&registry).unwrap();
        let mut restored: CrossDomainMessageRegistry = serde_json::from_str(&stored).unwrap();
        assert_eq!(restored.root(), registry.root());
        assert!(restored.insert(carried(3, one_more)).is_err());
        assert_eq!(restored.prune_expired(200, 0), registry.len());
        restored.insert(carried(3, one_more)).expect("room again");
    }

    /// The source domain says who sent a message, so a domain that writes
    /// another account's address does not spend that account's room.
    #[test]
    fn a_domain_cannot_use_up_the_room_of_an_account_elsewhere() {
        let mut registry = CrossDomainMessageRegistry::new();
        let owner = test_addr_from_byte(1);
        for nonce in 0..MAX_MESSAGES_PER_SENDER as u64 {
            let posing = CrossDomainMessage::new(CrossDomainMessageParams {
                source_domain: 9,
                sender: owner,
                kind: MessageKind::Custom(b"note".to_vec()),
                ..params(nonce)
            });
            registry.insert(posing).expect("room is left");
        }
        let lock = make_message(0);
        assert_eq!(lock.sender, owner);
        registry.insert(lock).expect("the owner's lock has room");
    }

    /// A message with a zero sender, a zero payload or an oversized
    /// authentication blob is refused, and one sender cannot hold more than
    /// its share of the registry.
    #[test]
    fn the_registry_refuses_blank_oversized_and_one_sender_floods() {
        let mut registry = CrossDomainMessageRegistry::new();
        let blank_sender = CrossDomainMessage::new(CrossDomainMessageParams {
            sender: crate::core::address::Address::zero(),
            ..params(0)
        });
        assert!(registry.insert(blank_sender).is_err());
        let blank_payload = CrossDomainMessage::new(CrossDomainMessageParams {
            payload_hash: [0u8; 32],
            ..params(0)
        });
        assert!(registry.insert(blank_payload).is_err());
        let mut oversized = make_message(0);
        oversized.sender_signature = vec![1; MAX_MESSAGE_AUTH_BYTES + 1];
        assert!(registry.insert(oversized).is_err());
        assert!(registry.is_empty());
        for nonce in 0..MAX_MESSAGES_PER_SENDER as u64 {
            registry.insert(make_message(nonce)).unwrap();
        }
        assert!(registry
            .insert(make_message(MAX_MESSAGES_PER_SENDER as u64))
            .is_err());
        let other = CrossDomainMessage::new(CrossDomainMessageParams {
            sender: test_addr_from_byte(9u8),
            ..params(0)
        });
        registry.insert(other).unwrap();
    }

    #[test]
    fn insert_and_retrieve_message() {
        let mut registry = CrossDomainMessageRegistry::new();
        let msg = make_message(0);
        let id = msg.message_id;
        registry.insert(msg).unwrap();
        assert!(registry.get(&id).is_some());
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn duplicate_message_rejected() {
        let mut registry = CrossDomainMessageRegistry::new();
        let msg = make_message(0);
        registry.insert(msg.clone()).unwrap();
        assert!(registry.insert(msg).is_err());
    }

    #[test]
    fn tampered_message_rejected() {
        let mut registry = CrossDomainMessageRegistry::new();
        let mut msg = make_message(0);
        msg.nonce = 999;
        assert!(registry.insert(msg).is_err());
    }

    #[test]
    fn root_changes_with_different_messages() {
        let mut r1 = CrossDomainMessageRegistry::new();
        r1.insert(make_message(0)).unwrap();

        let mut r2 = CrossDomainMessageRegistry::new();
        r2.insert(make_message(1)).unwrap();

        assert_ne!(r1.root(), r2.root());
    }

    /// A Custom kind tag has a length bound.
    #[test]
    fn an_oversized_custom_kind_is_rejected() {
        let mut registry = CrossDomainMessageRegistry::new();
        let make = |len: usize| {
            CrossDomainMessage::new(CrossDomainMessageParams {
                source_domain: 1,
                target_domain: 2,
                source_height: 10,
                event_index: 0,
                nonce: 0,
                sender: test_addr_from_byte(1u8),
                recipient: test_addr_from_byte(2u8),
                payload_hash: hash(b"payload"),
                kind: MessageKind::Custom(vec![7u8; len]),
                expiry_height: 100,
            })
        };
        assert!(registry.insert(make(MAX_CUSTOM_KIND_BYTES + 1)).is_err());
        assert!(registry.is_empty());
        registry.insert(make(MAX_CUSTOM_KIND_BYTES)).unwrap();
    }

    /// Expired messages are pruned; live ones stay.
    #[test]
    fn expired_messages_are_pruned_and_live_ones_stay() {
        let mut registry = CrossDomainMessageRegistry::new();
        let mut old = make_message(1);
        old.expiry_height = 10;
        old.message_id = old.calculate_message_id();
        let mut fresh = make_message(2);
        fresh.expiry_height = 100_000;
        fresh.message_id = fresh.calculate_message_id();
        registry.insert(old).unwrap();
        registry.insert(fresh).unwrap();
        let dropped = registry.prune_expired(100_000, 1_000);
        assert_eq!(dropped, 1);
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn registry_refuses_self_domain_and_root_commits_envelope() {
        let mut self_msg = CrossDomainMessage::new(CrossDomainMessageParams {
            source_domain: 7,
            target_domain: 7,
            source_height: 10,
            event_index: 0,
            nonce: 1,
            sender: test_addr_from_byte(1),
            recipient: test_addr_from_byte(2),
            payload_hash: hash(b"self-domain"),
            kind: MessageKind::Custom(b"self".to_vec()),
            expiry_height: 100,
        });
        self_msg.message_id = self_msg.calculate_message_id();
        let mut reg = CrossDomainMessageRegistry::new();
        let err = reg
            .insert(self_msg)
            .expect_err("self-domain message must be refused by registry insert");
        assert!(err.contains("differ"), "got: {err}");

        let mut msg_a = make_message(11);
        msg_a.sender_public_key = vec![0xAA; 32];
        msg_a.sender_signature = vec![0x11; 64];
        let mut msg_b = msg_a.clone();
        msg_b.sender_signature = vec![0x22; 64];

        let mut reg_a = CrossDomainMessageRegistry::new();
        let mut reg_b = CrossDomainMessageRegistry::new();
        reg_a.insert(msg_a).unwrap();
        reg_b.insert(msg_b).unwrap();
        assert_ne!(
            reg_a.root(),
            reg_b.root(),
            "message registry root must bind sender signature envelope"
        );
    }
}
