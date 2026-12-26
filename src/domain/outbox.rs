//! The messages a domain sends to other domains.
//!
//! A domain's operators agree on a message outside the chain and each of them
//! puts it into its own outbox. A block of the domain carries it as an event;
//! once the hub holds the block's commitment, anybody delivers the message
//! with a proof of that event (`SettlementTx::DeliverMessage`), and the target
//! domain has to take it in within its deadline.
//!
//! The chain holds the hash of the payload alone. What a topic means is
//! between the two domains.
//!
//! WIRING: `budlum-domain-producer --outbox` keeps the files and writes the
//! delivery of each message that was sent.

use serde::{Deserialize, Serialize};

use crate::core::address::Address;
use crate::cross_domain::event_tree::{DomainEvent, DomainEventKind};
use crate::cross_domain::hub_events::{events_root, EventList};
use crate::cross_domain::message::{CrossDomainMessage, CrossDomainMessageParams, MessageKind};
use crate::crypto::facts::QuantumClass;
use crate::domain::types::{DomainId, Hash32};

/// The messages one block sends at most.
const MAX_SENT_PER_BLOCK: usize = 64;

/// The longest topic (the message bus takes no longer one).
const MAX_TOPIC_BYTES: usize = 128;

/// One message, as every operator of the sending domain holds it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboxMessage {
    pub target_domain: DomainId,
    /// The account on this domain the message speaks for.
    pub sender: Address,
    /// The account on the target domain it is meant for.
    pub recipient: Address,
    /// What the message is about, in the words the two domains agreed on.
    pub topic: String,
    /// The hash of the payload.
    #[serde(with = "budlum_types::ldf::hex32")]
    pub payload_hash: Hash32,
    /// Tells two messages with the same content apart.
    #[serde(default)]
    pub nonce: u64,
    /// The hub height at which nobody delivers it any more. The hub takes no
    /// message without one: it forgets a message some time after its expiry,
    /// and one that never expires could then be delivered again.
    pub expiry_height: u64,
}

impl OutboxMessage {
    /// Check that a block of `source` may carry the message.
    ///
    /// # Errors
    ///
    /// A topic of the wrong length, no expiry, or a message to the domain
    /// itself.
    pub fn check(&self, source: DomainId) -> Result<(), String> {
        if self.topic.is_empty() || self.topic.len() > MAX_TOPIC_BYTES {
            return Err(format!("the topic must have 1 to {MAX_TOPIC_BYTES} bytes"));
        }
        if self.expiry_height == 0 {
            return Err("the message needs an expiry: a hub height, not 0".into());
        }
        if self.target_domain == source {
            return Err("the message is addressed to the domain that sends it".into());
        }
        Ok(())
    }

    /// The message a block's event sends, if the event sends one.
    #[must_use]
    pub fn of(event: &DomainEvent) -> Option<Self> {
        let message = event.message.as_ref()?;
        let MessageKind::Custom(topic) = &message.kind else {
            return None;
        };
        Some(Self {
            target_domain: message.target_domain,
            sender: message.sender,
            recipient: message.recipient,
            topic: String::from_utf8(topic.clone()).ok()?,
            payload_hash: message.payload_hash,
            nonce: message.nonce,
            expiry_height: message.expiry_height,
        })
    }

    fn event(&self, source: Source, height: u64, index: u32) -> DomainEvent {
        let topic = self.topic.as_bytes().to_vec();
        let message = CrossDomainMessage::new(CrossDomainMessageParams {
            source_domain: source.domain,
            target_domain: self.target_domain,
            source_height: height,
            event_index: index,
            nonce: self.nonce,
            sender: self.sender,
            recipient: self.recipient,
            payload_hash: self.payload_hash,
            kind: MessageKind::Custom(topic.clone()),
            expiry_height: self.expiry_height,
        })
        .with_source_quantum_class(Some(source.class));
        DomainEvent {
            domain_id: source.domain,
            domain_height: height,
            event_index: index,
            kind: DomainEventKind::Custom(topic),
            emitter: self.sender,
            message: Some(message),
            payload_hash: self.payload_hash,
        }
    }
}

/// The sending domain, with the quantum class the hub derives for it: the
/// delivery is refused when the message names another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Source {
    pub domain: DomainId,
    pub class: QuantumClass,
}

/// The events that send `messages` in block `height`: the first of them, up to
/// what one block sends.
#[must_use]
pub fn send(messages: &[OutboxMessage], source: Source, height: u64) -> Vec<DomainEvent> {
    (0u32..)
        .zip(messages.iter().take(MAX_SENT_PER_BLOCK))
        .map(|(index, message)| message.event(source, height, index))
        .collect()
}

/// Check the events a proposed block sends against this signer's `outbox`.
///
/// # Errors
///
/// A message the outbox does not hold, one that is sent twice, or an event in
/// another form than [`send`] gives.
fn check_sent(
    sent: &[DomainEvent],
    outbox: &[OutboxMessage],
    source: Source,
    height: u64,
) -> Result<(), String> {
    let messages: Vec<OutboxMessage> = sent.iter().filter_map(OutboxMessage::of).collect();
    if send(&messages, source, height) != sent {
        return Err("the block's messages are not in the form a domain sends them".into());
    }
    let mut seen = std::collections::BTreeSet::new();
    for message in &messages {
        if !outbox.contains(message) {
            return Err(format!(
                "the block sends a message to domain {} (topic {:?}, nonce {}) that is not in this signer's outbox",
                message.target_domain, message.topic, message.nonce
            ));
        }
        if !seen.insert(message) {
            return Err("the block sends one message twice".into());
        }
    }
    Ok(())
}

/// What the event root of a domain block commits: the bridge events the hub
/// recorded for the block or, when there are none, the messages the domain
/// sends itself. Never both, so that the proof of a bridge event follows from
/// the hub's list alone.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockEvents {
    root: Option<Hash32>,
    sent: Vec<DomainEvent>,
}

impl BlockEvents {
    /// The events of a block built on hub checkpoint `checkpoint`. `recorded`
    /// is the hub's list for the block; `sent` is used when it is empty.
    #[must_use]
    pub fn new(recorded: &EventList, checkpoint: u64, sent: Vec<DomainEvent>) -> Self {
        let recorded = recorded.for_block(checkpoint);
        if recorded.is_empty() {
            return Self {
                root: Some(events_root(&sent)),
                sent,
            };
        }
        Self {
            root: Some(events_root(&recorded)),
            sent: Vec::new(),
        }
    }

    /// The events a signer finds for a proposed block that sends `sent`.
    ///
    /// # Errors
    ///
    /// Messages beside bridge events, or a message the signer's `outbox` does
    /// not hold.
    pub fn check(
        recorded: &EventList,
        checkpoint: u64,
        sent: &[DomainEvent],
        outbox: &[OutboxMessage],
        source: Source,
        height: u64,
    ) -> Result<Self, String> {
        check_sent(sent, outbox, source, height)?;
        let events = Self::new(recorded, checkpoint, sent.to_vec());
        if events.sent != sent {
            return Err("the block sends messages beside the bridge events it has to carry".into());
        }
        Ok(events)
    }

    #[must_use]
    pub fn root(&self) -> Hash32 {
        self.root.unwrap_or_else(|| events_root(&[]))
    }

    /// The messages the domain sends itself.
    #[must_use]
    pub fn sent(&self) -> &[DomainEvent] {
        &self.sent
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCE: Source = Source {
        domain: 4,
        class: QuantumClass::Classical,
    };

    fn message(nonce: u64) -> OutboxMessage {
        OutboxMessage {
            target_domain: 1,
            sender: Address::from([7; 32]),
            recipient: Address::from([8; 32]),
            topic: "statement/v1".into(),
            payload_hash: [9; 32],
            nonce,
            expiry_height: 500,
        }
    }

    #[test]
    fn a_message_is_the_same_read_back_from_its_event_and_from_its_file() {
        let one = message(3);
        one.check(4).unwrap();
        assert!(one.check(1).is_err(), "a domain writes to another one");
        let long = OutboxMessage {
            topic: "x".repeat(MAX_TOPIC_BYTES + 1),
            ..message(0)
        };
        assert!(long.check(4).is_err());
        let immortal = OutboxMessage {
            expiry_height: 0,
            ..message(0)
        };
        assert!(immortal.check(4).unwrap_err().contains("expiry"));

        let events = send(std::slice::from_ref(&one), SOURCE, 12);
        assert_eq!(OutboxMessage::of(&events[0]), Some(one.clone()));
        let text = serde_json::to_string(&one).unwrap();
        assert!(text.contains(&hex::encode([9; 32])), "{text}");
        assert_eq!(serde_json::from_str::<OutboxMessage>(&text).unwrap(), one);
        assert!(
            serde_json::from_str::<OutboxMessage>(&text.replace("nonce", "nonse")).is_err(),
            "a misspelled field is not left out silently"
        );
    }

    /// A signer signs for the messages its own operator put into its outbox
    /// and for no other one.
    #[test]
    fn a_signer_sends_only_what_its_own_outbox_holds() {
        let none = EventList::default();
        let outbox = [message(1), message(2)];
        let check = |sent: &[DomainEvent], height| {
            BlockEvents::check(&none, 10, sent, &outbox, SOURCE, height)
        };
        let good = send(&outbox, SOURCE, 12);
        assert_eq!(check(&good, 12).unwrap().root(), events_root(&good));
        assert_eq!(check(&good, 12).unwrap().sent(), good);
        assert_eq!(check(&[], 12).unwrap(), BlockEvents::new(&none, 10, vec![]));

        let foreign = send(&[message(1), message(3)], SOURCE, 12);
        assert!(check(&foreign, 12).unwrap_err().contains("outbox"));
        let twice = send(&[message(1), message(1)], SOURCE, 12);
        assert!(check(&twice, 12).unwrap_err().contains("twice"));
        assert!(check(&good, 13).is_err(), "another height");
        let mut bent = good.clone();
        bent[1].emitter = Address::from([1; 32]);
        assert!(check(&bent, 12).is_err(), "another emitter");
        let mut silent = good;
        silent[0].message = None;
        assert!(check(&silent, 12).is_err(), "an event that sends nothing");
    }

    #[test]
    fn a_block_sends_a_bounded_number_of_messages() {
        let many: Vec<OutboxMessage> = (0..100).map(message).collect();
        let sent = send(&many, SOURCE, 12);
        assert_eq!(sent.len(), MAX_SENT_PER_BLOCK);
        let indexes: Vec<u32> = sent.iter().map(|event| event.event_index).collect();
        assert!(indexes.iter().copied().eq(0..64));
    }
}
