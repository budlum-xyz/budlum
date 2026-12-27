//! Hub-to-domain delivery: mandatory inclusion for in-tree domains.
//!
//! A message the hub registers for a domain it settles (an in-tree domain:
//! one in the domain registry, whose producer runs the hub's light client
//! for its echo anyway) enters the delivery queue with the hub height it
//! arrived at. The target domain's blocks name the messages they take in
//! ([`crate::domain::types::DomainCommitment::delivered`]); the block header
//! commits the list's root through its hub echo
//! ([`crate::domain::types::HubEcho::delivered_root`]), so the domain's
//! finality proof, which signs the header hash, binds the list
//! ([`check_delivery_binding`]). A message still queued
//! `DELIVERY_DEADLINE_CHECKPOINTS` checkpoints after it arrived is due:
//! a block of the target domain that leaves a due message out is invalid,
//! at the hub (its commitment is refused) and under the domain's own rules
//! ([`check_domain_block_delivery`]).
//!
//! What a block owes is read at the hub height it was built against, the
//! checkpoint its header echoes, and never at the height its commitment
//! reaches the hub: a certified block cannot be built again, so a carrier
//! that is late, or a message that arrives meanwhile, must not turn a valid
//! block into one that stops its domain for good. For the same reason a
//! block owes at most one full list, the oldest messages first. A block
//! without an echo names no hub height and owes nothing. A domain whose own
//! majority refuses its messages can therefore keep echoing an old
//! checkpoint, or none: its waiting messages stay in sight
//! ([`pending_deliveries_json`]), and an echo that is stale or missing earns
//! the domain no grade.
//!
//! No relayer carries anything here: the domain producer reads the queue
//! from its hub light client, and the carriage of the commitment that names
//! the deliveries is the ordinary, unbonded commitment carriage.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::core::hash::hash_fields_bytes;
use crate::cross_domain::message::MessageId;
use crate::domain::types::DomainId;

/// Checkpoints a queued message may wait before every block of its target
/// domain must carry it.
const DELIVERY_DEADLINE_CHECKPOINTS: u64 = 8;

/// Messages a single domain commitment may name as delivered.
const MAX_DELIVERIES_PER_COMMITMENT: usize = 256;

/// Messages that wait for one domain. A message past it is registered and
/// not queued: a relayer carries it, as for a domain that takes none in.
const MAX_WAITING_PER_DOMAIN: usize = 16_384;

/// Messages waiting for their in-tree target domain to take them in.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryQueue {
    /// `(target domain, message id)` to the hub height it was queued at.
    #[serde(with = "crate::core::map_keys")]
    pending: BTreeMap<(DomainId, MessageId), u64>,
}

/// This type is exposed for the tests in `src/settlement/hub_echo.rs`.
///
/// Why a commitment's delivery list was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DeliveryError {
    /// The commitment names a message the hub never queued for the domain.
    #[error("domain {domain} names message {id} as delivered, but the hub queued no such message for it")]
    NotQueued {
        /// The domain.
        domain: DomainId,
        /// The message id, hex.
        id: String,
    },
    /// A due message is missing from the block.
    #[error("domain {domain} block omits hub message {id}, overdue since hub height {due_at}")]
    Overdue {
        /// The domain.
        domain: DomainId,
        /// The message id, hex.
        id: String,
        /// The hub height the message became due at.
        due_at: u64,
    },
    /// The list names a message twice or exceeds the bound.
    #[error("the delivery list of domain {0} repeats a message or exceeds {MAX_DELIVERIES_PER_COMMITMENT} entries")]
    Malformed(DomainId),
    /// The list is not the one the certified block header commits.
    #[error("the delivery list of domain {0} is not bound by the certified block header")]
    Unbound(DomainId),
}

impl DeliveryQueue {
    /// Whether nothing waits.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Queue `id` for `domain` at hub height `height`. A message queued
    /// already keeps its first height.
    pub fn enqueue(&mut self, domain: DomainId, id: MessageId, height: u64) {
        if self.count(domain) < MAX_WAITING_PER_DOMAIN {
            self.pending.entry((domain, id)).or_insert(height);
        }
    }

    /// How many messages wait for `domain`.
    fn count(&self, domain: DomainId) -> usize {
        self.pending
            .range((domain, [0u8; 32])..=(domain, [0xFF; 32]))
            .count()
    }

    /// The messages waiting for `domain`, oldest first, with the hub height
    /// each one becomes due at.
    #[must_use]
    pub fn waiting(&self, domain: DomainId, checkpoint_blocks: u64) -> Vec<(MessageId, u64)> {
        let mut out: Vec<(MessageId, u64)> = self
            .pending
            .range((domain, [0u8; 32])..=(domain, [0xFF; 32]))
            .map(|((_, id), queued)| (*id, due_height(*queued, checkpoint_blocks)))
            .collect();
        out.sort_by_key(|(id, due)| (*due, *id));
        out
    }

    /// Check the delivery list of a block of `domain` built against hub
    /// height `height`: every named message is queued for the domain, no
    /// message is named twice, and every due message is named, up to one
    /// full list, the oldest first.
    ///
    /// # Errors
    ///
    /// The first [`DeliveryError`].
    pub fn check(
        &self,
        domain: DomainId,
        delivered: &[MessageId],
        height: u64,
        checkpoint_blocks: u64,
    ) -> Result<(), DeliveryError> {
        if delivered.len() > MAX_DELIVERIES_PER_COMMITMENT {
            return Err(DeliveryError::Malformed(domain));
        }
        let named: std::collections::BTreeSet<&MessageId> = delivered.iter().collect();
        if named.len() != delivered.len() {
            return Err(DeliveryError::Malformed(domain));
        }
        for id in delivered {
            if !self.pending.contains_key(&(domain, *id)) {
                return Err(DeliveryError::NotQueued {
                    domain,
                    id: hex::encode(id),
                });
            }
        }
        for (id, due_at) in self
            .waiting(domain, checkpoint_blocks)
            .into_iter()
            .take(MAX_DELIVERIES_PER_COMMITMENT)
        {
            if due_at <= height && !named.contains(&id) {
                return Err(DeliveryError::Overdue {
                    domain,
                    id: hex::encode(id),
                    due_at,
                });
            }
        }
        Ok(())
    }

    /// Take the delivered messages of `domain` out of the queue.
    pub fn take(&mut self, domain: DomainId, delivered: &[MessageId]) {
        for id in delivered {
            self.pending.remove(&(domain, *id));
        }
    }

    /// The queue's commitment.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        let mut rows: Vec<[u8; 32]> = Vec::with_capacity(self.pending.len());
        for ((domain, id), height) in &self.pending {
            rows.push(hash_fields_bytes(&[
                b"BDLM_DELIVERY_ROW_V1",
                &domain.to_le_bytes(),
                id,
                &height.to_le_bytes(),
            ]));
        }
        let mut fields: Vec<&[u8]> = vec![b"BDLM_DELIVERY_QUEUE_V1"];
        for row in &rows {
            fields.push(row);
        }
        hash_fields_bytes(&fields)
    }
}

/// The root a block's hub echo commits for its delivery list: zero for an
/// empty list.
#[must_use]
pub fn delivered_root(delivered: &[MessageId]) -> [u8; 32] {
    if delivered.is_empty() {
        return [0u8; 32];
    }
    let mut fields: Vec<&[u8]> = Vec::with_capacity(delivered.len() + 1);
    fields.push(b"BDLM_DELIVERED_LIST_V1");
    for id in delivered {
        fields.push(id);
    }
    hash_fields_bytes(&fields)
}

/// The hub-side binding rule: a commitment that names deliveries must come
/// from an in-tree domain whose proof binds the block header, open that
/// header ([`crate::domain::types::EchoOpening`]) and carry the echo the
/// header commits, whose `delivered_root` is the root of the list. A
/// commitment that names none must not carry an echo with a delivery root.
/// A carrier that strips the list only delays the messages: they stay
/// queued, and the domain takes them in again (by message id, once).
///
/// # Errors
///
/// [`DeliveryError::Unbound`].
pub fn check_delivery_binding(
    hub: &crate::core::account::AccountState,
    commitment: &crate::domain::types::DomainCommitment,
    proof: &crate::domain::finality_adapter::FinalityProof,
) -> Result<(), DeliveryError> {
    let domain_id = commitment.domain_id;
    let root = delivered_root(&commitment.delivered);
    if commitment.delivered.is_empty() {
        return match commitment.hub_echo {
            Some(echo) if echo.delivered_root != root => Err(DeliveryError::Unbound(domain_id)),
            _ => Ok(()),
        };
    }
    let Some(domain) = hub.settlement.domains.get(domain_id) else {
        return Err(DeliveryError::Unbound(domain_id));
    };
    if !crate::settlement::domains::CommitmentAttestation::for_proof(domain, proof).hub_echo {
        return Err(DeliveryError::Unbound(domain_id));
    }
    match certified_echo(domain, commitment) {
        Some(echo) if echo.delivered_root == root => Ok(()),
        _ => Err(DeliveryError::Unbound(domain_id)),
    }
}

/// The echo of `commitment` if the block header of its domain carries it.
fn certified_echo(
    domain: &crate::domain::types::ConsensusDomain,
    commitment: &crate::domain::types::DomainCommitment,
) -> Option<crate::domain::types::HubEcho> {
    let digest = commitment.echo_opening.as_ref()?.open(
        domain,
        commitment.domain_height,
        &commitment.domain_block_hash,
    )?;
    commitment.hub_echo.filter(|echo| echo.digest() == digest)
}

/// Whether the blocks of `domain` can take hub messages in: their headers
/// carry a hub echo, which commits the list. Relayers carry the messages of
/// every other domain.
#[must_use]
pub fn takes_messages_in(domain: &crate::domain::types::ConsensusDomain) -> bool {
    domain.status != crate::domain::types::DomainStatus::Retired
        && crate::settlement::domains::CommitmentAttestation::for_domain(domain).hub_echo
}

/// The hub-side inclusion rule: [`check_domain_block_delivery`] with the
/// echo the certified header carries.
///
/// # Errors
///
/// The first [`DeliveryError`].
pub fn check_commitment_delivery(
    hub: &crate::core::account::AccountState,
    hub_chain_id: u64,
    commitment: &crate::domain::types::DomainCommitment,
) -> Result<(), DeliveryError> {
    let echo = hub
        .settlement
        .domains
        .get(commitment.domain_id)
        .and_then(|domain| certified_echo(domain, commitment));
    check_domain_block_delivery(
        hub,
        hub_chain_id,
        commitment.domain_id,
        echo.as_ref(),
        &commitment.delivered,
    )
}

/// The hub height a message queued at `queued` becomes due at.
#[must_use]
const fn due_height(queued: u64, checkpoint_blocks: u64) -> u64 {
    queued.saturating_add(DELIVERY_DEADLINE_CHECKPOINTS.saturating_mul(checkpoint_blocks))
}

/// The domain-side rule: a block of `domain` that echoes a hub checkpoint
/// must name the messages due at that checkpoint. The domain producer calls
/// it before it seals a block, and the domain's validators before they
/// accept one. A block without an echo owes nothing.
///
/// # Errors
///
/// The first [`DeliveryError`].
pub fn check_domain_block_delivery(
    hub: &crate::core::account::AccountState,
    hub_chain_id: u64,
    domain: DomainId,
    echo: Option<&crate::domain::types::HubEcho>,
    delivered: &[MessageId],
) -> Result<(), DeliveryError> {
    let built_at = echo.map_or(0, |e| e.checkpoint_height.min(hub.current_block_height));
    let blocks = crate::consensus::ldf::params::LdfParams::for_chain(hub_chain_id)
        .checkpoint_blocks
        .max(1);
    hub.settlement
        .delivery
        .check(domain, delivered, built_at, blocks)
}

/// The messages a block of `domain` built against `hub` must carry now, and
/// every other waiting one it may carry: all waiting messages, oldest first,
/// within the per-commitment bound.
#[must_use]
fn deliveries_for_block(
    hub: &crate::core::account::AccountState,
    hub_chain_id: u64,
    domain: DomainId,
) -> Vec<MessageId> {
    let blocks = crate::consensus::ldf::params::LdfParams::for_chain(hub_chain_id)
        .checkpoint_blocks
        .max(1);
    hub.settlement
        .delivery
        .waiting(domain, blocks)
        .into_iter()
        .take(MAX_DELIVERIES_PER_COMMITMENT)
        .map(|(id, _)| id)
        .collect()
}

/// The read view of the queue for `domain` (`bud_getPendingDeliveries`):
/// the hub height, each waiting message with its due height, and the list
/// the domain's next block takes in.
#[must_use]
pub fn pending_deliveries_json(
    hub: &crate::core::account::AccountState,
    hub_chain_id: u64,
    domain: DomainId,
) -> serde_json::Value {
    let blocks = crate::consensus::ldf::params::LdfParams::for_chain(hub_chain_id)
        .checkpoint_blocks
        .max(1);
    let height = hub.current_block_height;
    let waiting: Vec<serde_json::Value> = hub
        .settlement
        .delivery
        .waiting(domain, blocks)
        .into_iter()
        .map(|(id, due_at)| {
            serde_json::json!({
                "messageId": format!("0x{}", hex::encode(id)),
                "dueAt": due_at,
                "due": due_at <= height,
            })
        })
        .collect();
    let next_ids = deliveries_for_block(hub, hub_chain_id, domain);
    let next: Vec<String> = next_ids
        .iter()
        .map(|id| format!("0x{}", hex::encode(id)))
        .collect();
    serde_json::json!({
        "domainId": domain,
        "hubHeight": height,
        "deadlineCheckpoints": DELIVERY_DEADLINE_CHECKPOINTS,
        "waiting": waiting,
        "nextBlockDelivers": next,
        "nextBlockDeliveredRoot": format!("0x{}", hex::encode(delivered_root(&next_ids))),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BLOCKS: u64 = 5;

    #[test]
    fn a_due_message_must_be_named_and_a_waiting_one_may_be() {
        let mut q = DeliveryQueue::default();
        q.enqueue(4, [1; 32], 10);
        q.enqueue(4, [2; 32], 30);
        let due = due_height(10, BLOCKS);
        // Before the deadline nothing has to be named.
        assert!(q.check(4, &[], due - 1, BLOCKS).is_ok());
        // At the deadline the first message is due.
        assert!(matches!(
            q.check(4, &[], due, BLOCKS),
            Err(DeliveryError::Overdue { .. })
        ));
        assert!(q.check(4, &[[1; 32]], due, BLOCKS).is_ok());
        // The second may come early.
        assert!(q.check(4, &[[1; 32], [2; 32]], due, BLOCKS).is_ok());
        // Another domain's queue is its own.
        assert!(q.check(3, &[], due, BLOCKS).is_ok());
    }

    #[test]
    fn a_block_owes_one_full_list_and_never_more() {
        let mut q = DeliveryQueue::default();
        let id = |n: usize| {
            let mut id = [0u8; 32];
            for (slot, byte) in id.iter_mut().zip(n.to_be_bytes()) {
                *slot = byte;
            }
            id
        };
        for n in 0..=MAX_DELIVERIES_PER_COMMITMENT {
            q.enqueue(4, id(n), 10);
        }
        let due = due_height(10, BLOCKS);
        let list: Vec<MessageId> = (0..MAX_DELIVERIES_PER_COMMITMENT).map(id).collect();
        // One more is due than a list holds: the oldest full list is enough,
        // and one short of it is not.
        assert!(q.check(4, &list, due, BLOCKS).is_ok());
        assert!(matches!(
            q.check(4, list.split_last().unwrap().1, due, BLOCKS),
            Err(DeliveryError::Overdue { .. })
        ));
        q.take(4, &list);
        assert!(q
            .check(4, &[id(MAX_DELIVERIES_PER_COMMITMENT)], due, BLOCKS)
            .is_ok());
    }

    #[test]
    fn a_queue_nobody_empties_stops_growing() {
        let mut q = DeliveryQueue::default();
        for n in 0..=MAX_WAITING_PER_DOMAIN {
            let mut id = [0u8; 32];
            for (slot, byte) in id.iter_mut().zip(n.to_be_bytes()) {
                *slot = byte;
            }
            q.pending.insert((4, id), 1);
        }
        let held = q.count(4);
        q.enqueue(4, [0xEE; 32], 2);
        assert_eq!(q.count(4), held);
        // Another domain's queue has its own room.
        q.enqueue(5, [0xEE; 32], 2);
        assert_eq!(q.count(5), 1);
    }

    #[test]
    fn an_unqueued_or_repeated_message_is_refused_and_taking_clears_it() {
        let mut q = DeliveryQueue::default();
        q.enqueue(4, [1; 32], 10);
        assert!(matches!(
            q.check(4, &[[9; 32]], 0, BLOCKS),
            Err(DeliveryError::NotQueued { .. })
        ));
        assert!(matches!(
            q.check(4, &[[1; 32], [1; 32]], 0, BLOCKS),
            Err(DeliveryError::Malformed(4))
        ));
        let before = q.root();
        q.take(4, &[[1; 32]]);
        assert!(q.is_empty());
        assert_ne!(q.root(), before);
        assert!(q.check(4, &[], u64::MAX, BLOCKS).is_ok());
    }
}
