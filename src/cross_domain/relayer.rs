//! The relay queue: the bridge events that wait for a carrier, and who carried
//! the ones that came.
//!
//! A lock or a burn puts its event in the queue. The event's domain takes it
//! into a block, and any account may then prove that block's event to the hub
//! through a bridge door ([`crate::cross_domain::bridge_tx`]). The door proves
//! the event, moves its value and tells the queue; nothing here moves value or
//! checks a proof.

use crate::core::address::Address;
use crate::core::hash::hash_fields_bytes;
use crate::cross_domain::event_tree::{DomainEvent, MerkleProof};
use crate::cross_domain::message::{CrossDomainMessage, MessageId};
use crate::domain::types::{DomainId, Hash32};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// This type is exposed for the callers of `UniversalRelayer::ledger`.
///
/// Tracks which messages have been carried, and by whom.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RelayLedger {
    /// `Message_id` -> (`relayer_address`, `relay_height`, `proof_hash`)
    #[serde(with = "crate::core::map_keys")]
    relayed: BTreeMap<MessageId, RelayRecord>,
}

/// This type is exposed for the callers of `RelayLedger::get_record`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelayRecord {
    pub relayer: Address,
    pub relay_height: u64,
    pub proof_hash: Hash32,
}

impl RelayLedger {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn is_relayed(&self, message_id: &MessageId) -> bool {
        self.relayed.contains_key(message_id)
    }

    #[must_use]
    pub fn get_record(&self, message_id: &MessageId) -> Option<&RelayRecord> {
        self.relayed.get(message_id)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.relayed.len()
    }

    /// Whether the ledger holds no relay record at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.relayed.is_empty()
    }

    /// Drop records of relays that completed at or before `cutoff`.
    ///
    /// A record says who carried an event and protects nothing: the bridge
    /// row is what a second proof of the event fails on. Kept for ever it
    /// would only make [`Self::root`] hash one more leaf per block. Called
    /// from the same deterministic sweep on every node, so the root stays
    /// consensus-equal.
    fn drop_records_through(&mut self, cutoff: u64) {
        self.relayed.retain(|_, rec| rec.relay_height > cutoff);
    }

    /// Merkle root of all relay records (for on-chain commitment).
    #[must_use]
    pub fn root(&self) -> Hash32 {
        let leaves: Vec<Hash32> = self
            .relayed
            .iter()
            .map(|(mid, rec)| {
                hash_fields_bytes(&[
                    b"BDLM_RELAY_RECORD_V1",
                    mid,
                    rec.relayer.as_bytes(),
                    &rec.relay_height.to_le_bytes(),
                    &rec.proof_hash,
                ])
            })
            .collect();
        crate::settlement::commitment_tree::merkle_root(&leaves)
    }
}

/// How long an expired pending relay and a completed relay record are kept
/// past the point they stopped mattering. Ten finality depths, the same
/// window the bridge uses for its settled rows.
const RELAY_RETENTION_BLOCKS: u64 = 10 * crate::cross_domain::nonce::FINALITY_PRUNE_DEPTH;

/// Configuration for the Universal Relayer.
///
/// (design option B): the `relay_window_blocks`, `min_relayer_stake`
/// and `slash_ratio_*` fields are gone - nothing outside this file ever read
/// them, and a config field nobody reads is a promise nobody keeps. Serde
/// ignores them if an old config still carries them.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RelayerConfig {}

/// The bridge events that wait for a carrier, and the ledger of those that
/// were carried. Part of the settlement state root.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UniversalRelayer {
    pub config: RelayerConfig,
    pub ledger: RelayLedger,
    /// Pending relay requests: `message_id` -> (`source_event`, `target_domain`).
    /// Populated when a bridge lock/burn creates a cross-domain message.
    #[serde(with = "crate::core::map_keys")]
    pending: BTreeMap<MessageId, PendingRelay>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
///
/// Convenience: pub because the pending queue is consensus state the
/// settlement registries carry with the relayer; the queue itself stays
/// private to `UniversalRelayer`.
pub struct PendingRelay {
    pub message_id: MessageId,
    pub source_domain: DomainId,
    pub target_domain: DomainId,
    pub source_event: DomainEvent,
    pub created_height: u64,
    pub expiry_height: u64,
}

impl Default for UniversalRelayer {
    fn default() -> Self {
        Self::new(RelayerConfig::default())
    }
}

impl UniversalRelayer {
    #[must_use]
    pub fn new(config: RelayerConfig) -> Self {
        Self {
            config,
            ledger: RelayLedger::new(),
            pending: BTreeMap::new(),
        }
    }

    /// Register a new relay request from a bridge lock event.
    /// Called by the bridge state machine when a lock creates a cross-domain message.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn enqueue_relay(
        &mut self,
        source_event: DomainEvent,
        message: &CrossDomainMessage,
        created_height: u64,
    ) -> Result<(), String> {
        // The event and the message must be the SAME
        // relay. Storing one while keying the other let a pending row hold
        // an event whose message was never the one being relayed.
        if source_event.message.as_ref() != Some(message) {
            return Err(format!(
                "source event does not carry the enqueued message {}",
                hex::encode(message.message_id)
            ));
        }
        let relay = PendingRelay {
            message_id: message.message_id,
            source_domain: message.source_domain,
            target_domain: message.target_domain,
            source_event,
            created_height,
            expiry_height: message.expiry_height,
        };
        self.pending.insert(message.message_id, relay);
        Ok(())
    }

    /// `carrier` proved the event of `message_id` and its value moved at hub
    /// height `height`: the event leaves the queue and the ledger remembers
    /// its carrier. Every bridge door that moves value calls this, so an event
    /// carried through one door does not wait for another one.
    ///
    /// An event that is not in the queue leaves no record: its row was swept,
    /// long after its expiry.
    pub fn note_carried(
        &mut self,
        message_id: &MessageId,
        carrier: Address,
        proof_hash: Hash32,
        height: u64,
    ) {
        if self.pending.remove(message_id).is_some() {
            let record = RelayRecord {
                relayer: carrier,
                relay_height: height,
                proof_hash,
            };
            self.ledger.relayed.insert(*message_id, record);
        }
    }

    /// Get a pending relay by message ID.
    #[must_use]
    pub fn pending_relay(&self, message_id: &MessageId) -> Option<&PendingRelay> {
        self.pending.get(message_id)
    }

    /// The relays waiting for block `height` of `domain`, in message id
    /// order.
    pub fn pending_of(&self, domain: DomainId, height: u64) -> impl Iterator<Item = &PendingRelay> {
        self.pending.values().filter(move |relay| {
            relay.source_domain == domain && relay.source_event.domain_height == height
        })
    }

    /// Check if a message has been relayed.
    #[must_use]
    pub fn is_relayed(&self, message_id: &MessageId) -> bool {
        self.ledger.is_relayed(message_id)
    }

    /// Get the number of pending relays.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Number of retained successful relay records.
    #[must_use]
    pub fn relayed_count(&self) -> usize {
        self.ledger.len()
    }

    /// Height-keyed retention for both maps, run once per applied block.
    ///
    /// The bridge sweeps its own rows on a height key; this is the same
    /// discipline.
    ///
    /// Two windows, both measured in blocks past the point at which the
    /// entry stopped mattering:
    ///
    /// * a pending relay whose expiry is more than
    ///   `RELAY_RETENTION_BLOCKS` behind `current_height` is dropped. The
    ///   doors refused it as expired the whole time;
    /// * a ledger record older than `RELAY_RETENTION_BLOCKS` is dropped.
    ///
    /// Relays without an expiry (`expiry_height == 0`) are kept: nothing
    /// says they stopped mattering.
    ///
    /// Deterministic in `current_height` and the maps' contents, so every
    /// node drops the same entries at the same block and the ledger root
    /// stays consensus-equal. Returns how many entries were dropped.
    pub fn sweep_retired(&mut self, current_height: u64) -> usize {
        let cutoff = current_height.saturating_sub(RELAY_RETENTION_BLOCKS);
        let before = self.pending.len() + self.ledger.relayed.len();
        self.pending
            .retain(|_, relay| !Self::expired(relay, cutoff));
        self.ledger.drop_records_through(cutoff);
        before - (self.pending.len() + self.ledger.relayed.len())
    }

    const fn expired(relay: &PendingRelay, cutoff: u64) -> bool {
        relay.expiry_height != 0 && relay.expiry_height <= cutoff
    }

    /// Whether [`Self::sweep_retired`] at `current_height` finds anything.
    pub(crate) fn holds_retired(&self, current_height: u64) -> bool {
        let cutoff = current_height.saturating_sub(RELAY_RETENTION_BLOCKS);
        self.pending.values().any(|r| Self::expired(r, cutoff))
            || self
                .ledger
                .relayed
                .values()
                .any(|record| record.relay_height <= cutoff)
    }

    /// Merkle root of the relay ledger (for on-chain commitment).
    #[must_use]
    pub fn ledger_root(&self) -> Hash32 {
        self.ledger.root()
    }

    /// True when no relay is pending and the ledger holds no record.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty() && self.ledger.relayed.is_empty()
    }

    /// Whether every waiting relay is filed under its own message, which the
    /// root takes from the row.
    pub(crate) fn filed_by_message(&self) -> bool {
        self.pending.iter().all(|(id, row)| row.message_id == *id)
    }

    /// The commitment the settlement registries fold into the state root:
    /// the ledger root and every pending relay in key order. The relayer is
    /// consensus state, so two nodes that disagree
    /// on the queue must disagree on the root.
    #[must_use]
    pub fn state_root(&self) -> Hash32 {
        let mut pending = Vec::new();
        for relay in self.pending.values() {
            pending.extend_from_slice(&relay.message_id);
            pending.extend_from_slice(&relay.source_domain.to_le_bytes());
            pending.extend_from_slice(&relay.target_domain.to_le_bytes());
            // Whole, not as its event leaf: the leaf names the message by its
            // id, and a carrier reads the message.
            let event =
                bincode::serialize(&relay.source_event).unwrap_or_else(|_| b"unencodable".to_vec());
            pending.extend_from_slice(&hash_fields_bytes(&[&event]));
            pending.extend_from_slice(&relay.created_height.to_le_bytes());
            pending.extend_from_slice(&relay.expiry_height.to_le_bytes());
        }
        let count = u64::try_from(self.pending.len()).unwrap_or(u64::MAX);
        hash_fields_bytes(&[
            b"BDLM_RELAYER_STATE_V2",
            &self.ledger.root(),
            &count.to_le_bytes(),
            &pending,
        ])
    }
}

/// What the ledger keeps of the proof a carrier brought.
///
/// # Errors
///
/// A proof that does not serialize.
pub(crate) fn proof_hash(proof: &MerkleProof) -> Result<Hash32, String> {
    let bytes =
        bincode::serialize(proof).map_err(|e| format!("proof serialization failed: {e}"))?;
    Ok(hash_fields_bytes(&[b"BDLM_RELAY_PROOF_HASH_V1", &bytes]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cross_domain::message::{CrossDomainMessageParams, MessageKind};

    fn make_event_and_message(
        source_domain: DomainId,
        target_domain: DomainId,
        height: u64,
    ) -> (DomainEvent, CrossDomainMessage) {
        let payload_hash = hash(b"test-payload");
        let message = CrossDomainMessage::new(CrossDomainMessageParams {
            source_domain,
            target_domain,
            source_height: height,
            event_index: 0,
            nonce: 0,
            sender: Address::from([1u8; 32]),
            recipient: Address::from([2u8; 32]),
            payload_hash,
            kind: MessageKind::BridgeLock,
            expiry_height: height + 100,
        });
        let event = DomainEvent {
            domain_id: source_domain,
            domain_height: height,
            event_index: 0,
            kind: crate::cross_domain::event_tree::DomainEventKind::BridgeLocked,
            emitter: Address::from([1u8; 32]),
            message: Some(message.clone()),
            payload_hash,
        };
        (event, message)
    }

    fn hash(label: &[u8]) -> Hash32 {
        crate::core::hash::hash_fields_bytes(&[label])
    }

    #[test]
    fn relay_ledger_empty_root_is_deterministic() {
        let ledger = RelayLedger::new();
        let root1 = ledger.root();
        let root2 = ledger.root();
        assert_eq!(root1, root2);
        // Empty root should be a specific value (merkle_root of empty vec)
        assert_ne!(root1, [0u8; 32]);
    }

    #[test]
    fn universal_relayer_new_has_empty_state() {
        let relayer = UniversalRelayer::new(RelayerConfig::default());
        assert_eq!(relayer.pending_count(), 0);
        assert!(!relayer.is_relayed(&hash(b"anything")));
    }

    /// An event is carried once, the ledger commits its carrier, and an event
    /// nobody queued leaves no record.
    #[test]
    fn a_carried_event_leaves_the_queue_for_the_ledger() {
        let (event, message) = make_event_and_message(1, 2, 10);
        let id = message.message_id;
        let mut roots = std::collections::BTreeSet::new();
        for carrier in [0xAA, 0xBB] {
            let mut relayer = UniversalRelayer::default();
            roots.insert(relayer.ledger_root());
            relayer.enqueue_relay(event.clone(), &message, 10).unwrap();
            let carrier = Address::from([carrier; 32]);
            relayer.note_carried(&id, carrier, hash(b"proof"), 15);
            assert_eq!(relayer.pending_count(), 0);
            assert_eq!(relayer.ledger.get_record(&id).unwrap().relayer, carrier);
            roots.insert(relayer.ledger_root());
            relayer.note_carried(&id, Address::from([1; 32]), hash(b"again"), 16);
            relayer.note_carried(&hash(b"unknown"), carrier, hash(b"proof"), 16);
            assert_eq!(relayer.relayed_count(), 1);
            assert_eq!(relayer.ledger.get_record(&id).unwrap().relay_height, 15);
        }
        assert_eq!(roots.len(), 3, "the empty ledger and one per carrier");
    }

    /// Retention: an expired pending relay and an old ledger record are
    /// dropped once they are `RELAY_RETENTION_BLOCKS` past mattering, and
    /// not one block sooner. A relay without an expiry stays.
    #[test]
    fn sweep_retired_drops_expired_pending_and_old_records_on_a_height_key() {
        let mut relayer = UniversalRelayer::new(RelayerConfig::default());
        let relayer_addr = Address::from([0xAA; 32]);

        // One relay that completes at height 15.
        let (event_a, message_a) = make_event_and_message(1, 2, 10);
        relayer.enqueue_relay(event_a, &message_a, 10).unwrap();
        relayer.note_carried(&message_a.message_id, relayer_addr, hash(b"proof"), 15);
        assert!(relayer.is_relayed(&message_a.message_id));

        // One relay that is never relayed and expires at 120 (a different
        // height, so a different message id from the first).
        let (event_b, message_b) = make_event_and_message(1, 2, 20);
        relayer.enqueue_relay(event_b, &message_b, 20).unwrap();
        // One relay with no expiry at all.
        let (mut event_c, mut message_c) = make_event_and_message(1, 2, 30);
        message_c.expiry_height = 0;
        message_c.message_id = message_c.calculate_message_id();
        event_c.message = Some(message_c.clone());
        relayer.enqueue_relay(event_c, &message_c, 30).unwrap();
        assert_ne!(message_a.message_id, message_b.message_id);
        assert_eq!(relayer.pending_count(), 2);
        let root_before = relayer.ledger_root();

        // One block short of the record's cutoff: nothing moves.
        assert_eq!(relayer.sweep_retired(14 + RELAY_RETENTION_BLOCKS), 0);
        assert_eq!(relayer.pending_count(), 2);
        assert_eq!(relayer.ledger_root(), root_before);
        assert!(relayer.is_relayed(&message_a.message_id));

        // The record retires first (relayed at 15, so exactly the retention
        // window later), the expired relay a full window after its expiry.
        assert_eq!(relayer.sweep_retired(15 + RELAY_RETENTION_BLOCKS), 1);
        assert!(!relayer.is_relayed(&message_a.message_id));
        assert_ne!(relayer.ledger_root(), root_before);
        assert_eq!(relayer.pending_count(), 2);

        assert_eq!(relayer.sweep_retired(119 + RELAY_RETENTION_BLOCKS), 0);
        assert_eq!(relayer.sweep_retired(120 + RELAY_RETENTION_BLOCKS), 1);
        assert_eq!(relayer.pending_count(), 1, "the relay with no expiry stays");
        assert!(relayer.pending_relay(&message_c.message_id).is_some());
        assert!(relayer.pending_relay(&message_b.message_id).is_none());
    }
}
