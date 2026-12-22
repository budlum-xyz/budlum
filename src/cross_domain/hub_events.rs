//! The bridge events the hub recorded for one block of a domain.
//!
//! A lock and a burn run on the hub, and each names the domain block that
//! will carry its event. Until the domain finalizes that block with the event
//! in its event root, nothing can be minted or released on it. This module is
//! both ends of that step: the events a producer puts into its next block
//! ([`EventList::for_block`]) and, once the hub holds the block's commitment,
//! the proof of one of them ([`EventList::prove`]).
//!
//! Both follow from the hub's own answer (`bud_getDomainEvents`) in one fixed
//! order, so a proposer, its co-signers and a relayer build the same tree
//! without asking one another.
//!
//! WIRING: `budlum-domain-producer --follow` reads the list through
//! `crate::domain::follow`, and `bud bridge mint`, `unlock` and `relay` prove
//! with it.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::cross_domain::event_tree::{DomainEvent, DomainEventKind, DomainEventTree, MerkleProof};
use crate::cross_domain::message::{CrossDomainMessage, MessageId, MessageKind};
use crate::domain::types::{DomainId, Hash32};

/// The most events one block carries. The order they are taken in is fixed,
/// so an event past the limit is left out by everyone; its transfer returns
/// to the owner at its expiry.
const MAX_BLOCK_EVENTS: usize = 1_024;

/// One event the hub recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordedEvent {
    /// The hub height that recorded it, `None` once it was relayed: a relay
    /// is proven, so the block carries the event.
    pub recorded_at: Option<u64>,
    /// The event, as the domain's block carries it.
    pub event: DomainEvent,
}

/// The events the hub recorded for one block of a domain, oldest first. The
/// block carries those recorded up to the hub checkpoint its producer built
/// on.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventList(Vec<RecordedEvent>);

impl EventList {
    /// What `state` holds for block `height` of `domain`.
    #[must_use]
    pub fn read(state: &AccountState, domain: DomainId, height: u64) -> Self {
        let mut rows: BTreeMap<MessageId, RecordedEvent> = state
            .message_registry
            .messages()
            .filter(|m| m.source_domain == domain && m.source_height == height)
            // A carried message may name any kind; only the bridge's own rows
            // are events this hub recorded.
            .filter(|m| {
                state.settlement.relayer.is_relayed(&m.message_id)
                    || state.bridge_state.get_transfer(&m.message_id).is_some()
            })
            .filter_map(|message| {
                let row = RecordedEvent {
                    recorded_at: None,
                    event: bridge_event(message)?,
                };
                Some((message.message_id, row))
            })
            .collect();
        for relay in state.settlement.relayer.pending_of(domain, height) {
            let row = RecordedEvent {
                recorded_at: Some(relay.created_height),
                event: relay.source_event.clone(),
            };
            rows.insert(relay.message_id, row);
        }
        let mut events: Vec<RecordedEvent> = rows.into_values().collect();
        events.sort_by_key(|row| (row.recorded_at, place(&row.event)));
        events.truncate(MAX_BLOCK_EVENTS);
        Self(events)
    }

    /// Read the answer of `bud_getDomainEvents`.
    ///
    /// # Errors
    ///
    /// An answer that is not a list of recorded events.
    pub fn from_json(answer: &serde_json::Value) -> Result<Self, String> {
        serde_json::from_value(answer.clone()).map_err(|e| format!("bud_getDomainEvents: {e}"))
    }

    /// The first event index no event of the list takes, or `None` when the
    /// last one is taken.
    #[must_use]
    pub fn free_index(&self) -> Option<u32> {
        let taken: BTreeSet<u32> = self.0.iter().map(|row| row.event.event_index).collect();
        (0..=u32::MAX).find(|index| !taken.contains(index))
    }

    /// The event `emitter` recorded at `index`.
    #[must_use]
    pub fn at_index(&self, emitter: &Address, index: u32) -> Option<&DomainEvent> {
        self.0
            .iter()
            .map(|row| &row.event)
            .find(|event| event.emitter == *emitter && event.event_index == index)
    }

    /// The events a block carries that was built on hub checkpoint
    /// `checkpoint`, in the order its event root commits them.
    #[must_use]
    pub fn for_block(&self, checkpoint: u64) -> Vec<DomainEvent> {
        let mut events: Vec<DomainEvent> = self
            .0
            .iter()
            .filter(|row| row.recorded_at.is_none_or(|at| at <= checkpoint))
            .map(|row| row.event.clone())
            .collect();
        events.sort_by_key(place);
        events
    }

    /// The event of `message` with its proof against `event_root`, the root
    /// the domain's commitment holds. The checkpoint the block was built on
    /// is not in the commitment, so every height that added an event is
    /// tried.
    ///
    /// # Errors
    ///
    /// The list does not hold the message, or the block was finalized without
    /// it.
    pub fn prove(
        &self,
        message: &MessageId,
        event_root: &Hash32,
    ) -> Result<(DomainEvent, MerkleProof), String> {
        if !self.0.iter().any(|row| place(&row.event).1 == *message) {
            return Err("the hub holds no such event for this block".into());
        }
        let marks: BTreeSet<u64> = self
            .0
            .iter()
            .map(|row| row.recorded_at.unwrap_or(0))
            .collect();
        for mark in marks {
            let events = self.for_block(mark);
            if events_root(&events) != *event_root {
                continue;
            }
            let Some(at) = events.iter().position(|event| place(event).1 == *message) else {
                break;
            };
            if let (Some(proof), Some(event)) = (prove_event(&events, at), events.get(at)) {
                return Ok((event.clone(), proof));
            }
        }
        Err(
            "the domain finalized this block without the event: it was recorded too late, and \
             the transfer returns to its owner at its expiry"
                .into(),
        )
    }
}

fn tree_of(events: &[DomainEvent]) -> DomainEventTree {
    let mut tree = DomainEventTree::new();
    for event in events {
        tree.push(event.clone());
    }
    tree
}

/// The proof of event `at` in a block that carries `events`.
#[must_use]
pub fn prove_event(events: &[DomainEvent], at: usize) -> Option<MerkleProof> {
    tree_of(events).proof(at)
}

/// The event root of a block that carries `events`.
#[must_use]
pub fn events_root(events: &[DomainEvent]) -> Hash32 {
    if events.is_empty() {
        return crate::domain::finality_adapter::empty_event_root();
    }
    tree_of(events).root()
}

/// Where an event stands among the events of its block: by index, then by
/// message id.
fn place(event: &DomainEvent) -> (u32, MessageId) {
    let id = event
        .message
        .as_ref()
        .map_or([0; 32], |message| message.message_id);
    (event.event_index, id)
}

/// The event a bridge message was recorded with. A message of another kind
/// comes from its domain's own block, not from the hub.
fn bridge_event(message: &CrossDomainMessage) -> Option<DomainEvent> {
    let kind = match message.kind {
        MessageKind::BridgeLock => DomainEventKind::BridgeLocked,
        MessageKind::BridgeBurn => DomainEventKind::BridgeBurned,
        MessageKind::BridgeMint | MessageKind::BridgeUnlock | MessageKind::Custom(_) => {
            return None
        }
    };
    Some(DomainEvent {
        domain_id: message.source_domain,
        domain_height: message.source_height,
        event_index: message.event_index,
        kind,
        emitter: message.sender,
        message: Some(message.clone()),
        payload_hash: message.payload_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cross_domain::message::CrossDomainMessageParams;

    const DOMAIN: DomainId = 4;
    const HEIGHT: u64 = 9;

    fn message(index: u32, height: u64, kind: MessageKind) -> CrossDomainMessage {
        CrossDomainMessage::new(CrossDomainMessageParams {
            source_domain: DOMAIN,
            target_domain: 1,
            source_height: height,
            event_index: index,
            nonce: u64::from(index),
            sender: Address::from([7; 32]),
            recipient: Address::from([8; 32]),
            payload_hash: [9; 32],
            kind,
            expiry_height: 500,
        })
    }

    /// Record `message` on the hub at `at`, as a lock or a burn does.
    fn record(state: &mut AccountState, message: &CrossDomainMessage, at: u64) {
        state.message_registry.insert(message.clone()).unwrap();
        let event = bridge_event(message).unwrap();
        state
            .settlement
            .relayer
            .enqueue_relay(event, message, at)
            .unwrap();
    }

    fn id_of(event: &DomainEvent) -> MessageId {
        place(event).1
    }

    #[test]
    fn a_block_carries_what_its_checkpoint_recorded_and_each_event_proves() {
        let mut state = AccountState::default();
        let late = message(0, HEIGHT, MessageKind::BridgeLock);
        let burn = message(1, HEIGHT, MessageKind::BridgeBurn);
        let early = message(3, HEIGHT, MessageKind::BridgeLock);
        record(&mut state, &late, 30);
        record(&mut state, &early, 10);
        record(&mut state, &burn, 20);
        record(
            &mut state,
            &message(0, HEIGHT + 1, MessageKind::BridgeLock),
            5,
        );
        // A message the domain itself emitted is not the hub's to place, and a
        // carried one that calls itself a lock is not a transfer.
        for carried in [
            message(4, HEIGHT, MessageKind::Custom(b"note".to_vec())),
            message(2, HEIGHT, MessageKind::BridgeLock),
        ] {
            state.message_registry.insert(carried).unwrap();
        }

        let answer = serde_json::to_value(EventList::read(&state, DOMAIN, HEIGHT)).unwrap();
        let list = EventList::from_json(&answer).unwrap();
        assert_eq!(list.free_index(), Some(2));
        assert_eq!(
            list.at_index(&early.sender, 3).map(id_of),
            Some(early.message_id)
        );
        assert!(list.at_index(&early.recipient, 3).is_none());
        let carried = list.for_block(20);
        let ids: Vec<MessageId> = carried.iter().map(id_of).collect();
        assert_eq!(ids, [burn.message_id, early.message_id]);

        let root = events_root(&carried);
        for held in [&early, &burn] {
            let (event, proof) = list.prove(&held.message_id, &root).unwrap();
            assert_eq!(event.message.as_ref(), Some(held));
            assert_eq!(proof.leaf, event.leaf_hash());
            assert!(proof.verify(root));
        }
        let missed = list.prove(&late.message_id, &root).unwrap_err();
        assert!(missed.contains("without the event"), "{missed}");
        assert!(list.prove(&[1; 32], &root).is_err());
    }

    /// An event proves after another one of its block was relayed, whichever
    /// of the two the hub recorded first.
    #[test]
    fn a_relayed_event_keeps_its_place_in_the_tree() {
        let first = message(0, HEIGHT, MessageKind::BridgeLock);
        let second = message(1, HEIGHT, MessageKind::BridgeLock);
        let late = message(2, HEIGHT, MessageKind::BridgeLock);
        for (relayed, left) in [(&first, &second), (&second, &first)] {
            let mut state = AccountState::default();
            record(&mut state, &first, 10);
            record(&mut state, &second, 11);
            record(&mut state, &late, 40);
            let list = EventList::read(&state, DOMAIN, HEIGHT);
            let root = events_root(&list.for_block(11));
            let (_, proof) = list.prove(&relayed.message_id, &root).unwrap();
            state
                .settlement
                .relayer
                .process_relay(
                    relayed.message_id,
                    Address::from([0xAA; 32]),
                    &proof,
                    DOMAIN,
                    root,
                    50,
                )
                .unwrap();
            let list = EventList::read(&state, DOMAIN, HEIGHT);
            let (_, proof) = list.prove(&left.message_id, &root).unwrap();
            assert!(proof.verify(root));
        }
    }

    #[test]
    fn a_block_without_events_has_the_empty_root() {
        let list = EventList::read(&AccountState::default(), DOMAIN, HEIGHT);
        assert!(list.for_block(u64::MAX).is_empty());
        assert_eq!(
            events_root(&[]),
            crate::domain::finality_adapter::empty_event_root()
        );
        assert_eq!(list.free_index(), Some(0));
    }
}
