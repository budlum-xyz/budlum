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
//! `DELIVERY_DEADLINE_CHECKPOINTS` checkpoints after it arrived is due, and
//! the first block built after the hub took a block past that height has to
//! name it. A block that leaves it out is invalid, at the hub (its commitment
//! is refused) and under the domain's own rules
//! ([`check_domain_block_delivery`]). An in-tree domain cannot pass a message
//! over while it lives; it stops instead.
//!
//! What a block has to name is settled when the block before it lands, never
//! by the time it lands itself. Signers sign one block per height, so a rule
//! that grew while a signed block was on its way would leave the domain with
//! a height it can neither commit nor sign again. For the same reason:
//!
//! * a full list (`MAX_DELIVERIES_PER_COMMITMENT`) is complete when it takes
//!   the oldest messages; the rest waits for the next block;
//! * a message past its expiry need not be named, and may be;
//! * only a domain whose proof binds its header, and with it a list, is asked
//!   for one ([`takes_deliveries`]). A message for any other domain is
//!   registered and read from there.
//!
//! No relayer carries anything here: the domain producer reads the queue
//! from its hub light client, and the carriage of the commitment that names
//! the deliveries is the ordinary, unbonded commitment carriage.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::core::hash::hash_fields_bytes;
use crate::cross_domain::message::MessageId;
use crate::cross_domain::message_registry::MESSAGE_RETENTION_BLOCKS;
use crate::domain::types::DomainId;

/// Checkpoints a queued message may wait before every block of its target
/// domain must carry it.
const DELIVERY_DEADLINE_CHECKPOINTS: u64 = 8;

/// Messages a single domain commitment may name as delivered.
const MAX_DELIVERIES_PER_COMMITMENT: usize = 256;

/// The clock of one queued message, in hub heights.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Queued {
    /// When it arrived.
    at: u64,
    /// When it expires.
    expires: u64,
}

/// Messages waiting for their in-tree target domain to take them in. The
/// queue holds no message the registry has forgotten, so the registry's bound
/// is its own.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryQueue {
    #[serde(with = "crate::core::map_keys")]
    pending: BTreeMap<(DomainId, MessageId), Queued>,
}

/// One message that waits for a domain, as the domain's next block sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Waiting {
    /// The message.
    pub id: MessageId,
    /// The hub height it is due at.
    pub due_at: u64,
    /// The next block has to take it in.
    pub required: bool,
    /// It is past its expiry: the domain has nothing left to do for it.
    pub expired: bool,
}

/// The waiting messages of one domain, oldest first, and the hub height they
/// were read at.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WaitingList {
    /// The hub height.
    pub height: u64,
    /// The messages.
    pub messages: Vec<Waiting>,
}

impl WaitingList {
    /// Read the answer of `bud_getPendingDeliveries`
    /// ([`pending_deliveries_json`]).
    ///
    /// # Errors
    ///
    /// An answer without a height or a message list, or an entry that lacks a
    /// field.
    pub fn from_json(answer: &serde_json::Value) -> Result<Self, String> {
        let height = answer
            .get("hubHeight")
            .and_then(serde_json::Value::as_u64)
            .ok_or("the hub answered no height")?;
        let entries = answer
            .get("waiting")
            .and_then(serde_json::Value::as_array)
            .ok_or("the hub answered no list of waiting messages")?;
        let messages = entries
            .iter()
            .map(|entry| {
                let flag = |name: &str| {
                    entry
                        .get(name)
                        .and_then(serde_json::Value::as_bool)
                        .ok_or(format!(
                            "a waiting message does not say whether it is {name}"
                        ))
                };
                let id = entry
                    .get("messageId")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|text| hex::decode(text.trim_start_matches("0x")).ok())
                    .and_then(|bytes| MessageId::try_from(bytes.as_slice()).ok())
                    .ok_or("a waiting message has no id")?;
                let due_at = entry
                    .get("dueAt")
                    .and_then(serde_json::Value::as_u64)
                    .ok_or("a waiting message has no due height")?;
                Ok(Waiting {
                    id,
                    due_at,
                    required: flag("due")?,
                    expired: flag("expired")?,
                })
            })
            .collect::<Result<_, String>>()?;
        Ok(Self { height, messages })
    }

    /// Check the list `delivered` of a block of `domain` whose echo names the
    /// hub checkpoint `echoed`: every message waits, none is named twice and
    /// none the block has to take in is missing.
    ///
    /// # Errors
    ///
    /// The first [`DeliveryError`].
    pub fn check(
        &self,
        domain: DomainId,
        delivered: &[MessageId],
        echoed: Option<u64>,
    ) -> Result<(), DeliveryError> {
        let named: std::collections::BTreeSet<&MessageId> = delivered.iter().collect();
        if named.len() != delivered.len() || delivered.len() > MAX_DELIVERIES_PER_COMMITMENT {
            return Err(DeliveryError::Malformed(domain));
        }
        // A message is named while it lives, and the queue keeps it for
        // `MESSAGE_RETENTION_BLOCKS` after. A block older than that may name
        // one the hub has forgotten by now.
        let outlived =
            echoed.is_some_and(|at| at.saturating_add(MESSAGE_RETENTION_BLOCKS) <= self.height);
        let waits: std::collections::BTreeSet<&MessageId> =
            self.messages.iter().map(|message| &message.id).collect();
        if let Some(id) = named.difference(&waits).next().filter(|_| !outlived) {
            return Err(DeliveryError::NotQueued {
                domain,
                id: hex::encode(id),
            });
        }
        // A full list has to be the oldest ones, so what it leaves out comes
        // after everything it names.
        let full = delivered.len() == MAX_DELIVERIES_PER_COMMITMENT;
        let last_named = self
            .messages
            .iter()
            .rposition(|message| named.contains(&message.id));
        self.messages
            .iter()
            .enumerate()
            .find(|(place, message)| {
                let later = full && last_named.is_none_or(|last| *place > last);
                message.required && !named.contains(&message.id) && !later
            })
            .map_or(Ok(()), |(_, message)| {
                Err(DeliveryError::Overdue {
                    domain,
                    id: hex::encode(message.id),
                    due_at: message.due_at,
                })
            })
    }

    /// What the next block takes in: the oldest living messages the bound
    /// leaves room for, without `named`, the messages blocks on their way
    /// already take in.
    #[must_use]
    pub fn next(&self, named: &std::collections::BTreeSet<MessageId>) -> Vec<MessageId> {
        self.messages
            .iter()
            .filter(|message| !message.expired && !named.contains(&message.id))
            .take(MAX_DELIVERIES_PER_COMMITMENT)
            .map(|message| message.id)
            .collect()
    }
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

/// Whether a message that expires at `expires` left the queue by `height`.
const fn forgotten(expires: u64, height: u64) -> bool {
    expires.saturating_add(MESSAGE_RETENTION_BLOCKS) <= height
}

impl DeliveryQueue {
    /// Whether nothing waits.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Queue `id`, which lives until `expires`, for `domain` at hub height
    /// `height`. A message queued already keeps its first height.
    pub fn enqueue(&mut self, domain: DomainId, id: MessageId, height: u64, expires: u64) {
        self.pending.entry((domain, id)).or_insert(Queued {
            at: height,
            expires,
        });
    }

    /// Forget at hub height `height` what the message registry forgets with
    /// it: a message `MESSAGE_RETENTION_BLOCKS` past its expiry.
    pub fn forget_expired(&mut self, height: u64) {
        self.pending
            .retain(|_, row| !forgotten(row.expires, height));
    }

    /// Whether [`Self::forget_expired`] at `height` finds anything.
    pub(crate) fn holds_expired(&self, height: u64) -> bool {
        self.pending
            .values()
            .any(|row| forgotten(row.expires, height))
    }

    /// Drop what waits for `domain`, a domain that left the registry: no
    /// block of it will name a message again.
    pub fn forget_domain(&mut self, domain: DomainId) {
        self.pending.retain(|key, _| key.0 != domain);
    }

    /// The messages waiting for `domain` at hub height `height`, oldest
    /// first. The next block has to take in those that were due by
    /// `last_landed`, the height the hub took the domain's last block at;
    /// a domain without one owes nothing yet.
    #[must_use]
    fn waiting(
        &self,
        domain: DomainId,
        height: u64,
        last_landed: Option<u64>,
        checkpoint_blocks: u64,
    ) -> WaitingList {
        let mut messages: Vec<Waiting> = self
            .pending
            .range((domain, [0u8; 32])..=(domain, [0xFF; 32]))
            .map(|((_, id), row)| {
                let due_at = due_height(row.at, checkpoint_blocks);
                let expired = row.expires <= height;
                Waiting {
                    id: *id,
                    due_at,
                    required: !expired && last_landed.is_some_and(|landed| due_at <= landed),
                    expired,
                }
            })
            .collect();
        messages.sort_by_key(|message| (message.due_at, message.id));
        WaitingList { height, messages }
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
        for ((domain, id), row) in &self.pending {
            rows.push(hash_fields_bytes(&[
                b"BDLM_DELIVERY_ROW_V2",
                &domain.to_le_bytes(),
                id,
                &row.at.to_le_bytes(),
                &row.expires.to_le_bytes(),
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
    let header_echo = commitment
        .echo_opening
        .as_ref()
        .and_then(|opening| {
            opening.header_echo(
                domain,
                commitment.domain_height,
                &commitment.domain_block_hash,
            )
        })
        .flatten();
    match (header_echo, commitment.hub_echo) {
        (Some(digest), Some(echo)) if echo.digest() == digest && echo.delivered_root == root => {
            Ok(())
        }
        _ => Err(DeliveryError::Unbound(domain_id)),
    }
}

/// The hub height a message queued at `queued` becomes due at.
#[must_use]
const fn due_height(queued: u64, checkpoint_blocks: u64) -> u64 {
    queued.saturating_add(DELIVERY_DEADLINE_CHECKPOINTS.saturating_mul(checkpoint_blocks))
}

/// Whether the hub asks `domain` to take its messages in: the domain's proof
/// binds the block header, and the header the list
/// ([`check_delivery_binding`]). A domain that cannot show a list could never
/// commit again once a message for it fell due.
#[must_use]
pub fn takes_deliveries(domain: &crate::domain::types::ConsensusDomain) -> bool {
    crate::settlement::domains::CommitmentAttestation::for_domain(domain).hub_echo
}

/// What waits for `domain` at the hub state `hub`.
#[must_use]
fn waiting_for(
    hub: &crate::core::account::AccountState,
    hub_chain_id: u64,
    domain: DomainId,
) -> WaitingList {
    let blocks = crate::consensus::ldf::params::LdfParams::for_chain(hub_chain_id)
        .checkpoint_blocks
        .max(1);
    let settlement = &hub.settlement;
    let last_landed = settlement.domains.get(domain).and_then(|record| {
        settlement
            .commitments
            .earliest_accepted_height(domain, record.last_committed_height)
    });
    settlement
        .delivery
        .waiting(domain, hub.current_block_height, last_landed, blocks)
}

/// The domain-side rule: a block of `domain` on the hub state `hub` must name
/// every message it owes ([`WaitingList::check`]). `echoed` is the hub
/// checkpoint its echo names. The domain producer calls it before it seals a
/// block, and the domain's validators before they accept one.
///
/// # Errors
///
/// The first [`DeliveryError`].
pub fn check_domain_block_delivery(
    hub: &crate::core::account::AccountState,
    hub_chain_id: u64,
    domain: DomainId,
    delivered: &[MessageId],
    echoed: Option<u64>,
) -> Result<(), DeliveryError> {
    waiting_for(hub, hub_chain_id, domain).check(domain, delivered, echoed)
}

/// The read view of the queue for `domain` (`bud_getPendingDeliveries`):
/// the hub height, whether the hub makes the domain take messages in, each
/// waiting message with its due height, and the list the domain's next block
/// takes in.
#[must_use]
pub fn pending_deliveries_json(
    hub: &crate::core::account::AccountState,
    hub_chain_id: u64,
    domain: DomainId,
) -> serde_json::Value {
    let list = waiting_for(hub, hub_chain_id, domain);
    let waiting: Vec<serde_json::Value> = list
        .messages
        .iter()
        .map(|message| {
            serde_json::json!({
                "messageId": format!("0x{}", hex::encode(message.id)),
                "dueAt": message.due_at,
                "due": message.required,
                "expired": message.expired,
            })
        })
        .collect();
    let next_ids = list.next(&std::collections::BTreeSet::new());
    let next: Vec<String> = next_ids
        .iter()
        .map(|id| format!("0x{}", hex::encode(id)))
        .collect();
    serde_json::json!({
        "domainId": domain,
        "hubHeight": list.height,
        "mandatory": hub.settlement.domains.get(domain).is_some_and(takes_deliveries),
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
    const FAR: u64 = 1_000_000;

    fn id(n: u16) -> MessageId {
        let mut id = [0u8; 32];
        for (slot, byte) in id.iter_mut().zip(n.to_be_bytes()) {
            *slot = byte;
        }
        id
    }

    #[test]
    fn a_block_owes_what_was_due_when_the_block_before_it_landed() {
        let mut q = DeliveryQueue::default();
        q.enqueue(4, id(1), 10, FAR);
        q.enqueue(4, id(2), 30, FAR);
        let due = due_height(10, BLOCKS);
        let at = |height, landed| q.waiting(4, height, landed, BLOCKS);
        // A block built before the deadline stays good however late it lands:
        // its signers cannot sign another one at its height.
        assert_eq!(at(FAR - 1, Some(due - 1)).check(4, &[], None), Ok(()));
        // The first one after a block landed at the deadline names the first
        // message; it may take the second in early.
        let list = at(due, Some(due));
        assert!(matches!(
            list.check(4, &[], None),
            Err(DeliveryError::Overdue { due_at, .. }) if due_at == due
        ));
        assert_eq!(list.check(4, &[id(1)], None), Ok(()));
        assert_eq!(list.check(4, &[id(1), id(2)], None), Ok(()));
        // A domain without a committed block owes nothing yet, and another
        // domain's queue is its own.
        assert_eq!(at(FAR - 1, None).check(4, &[], None), Ok(()));
        assert_eq!(
            q.waiting(3, due, Some(due), BLOCKS).check(3, &[], None),
            Ok(())
        );
    }

    /// The bound of a list never closes a domain: a block that takes the
    /// oldest messages is complete, and one that picks others is not.
    #[test]
    fn a_full_list_of_the_oldest_messages_is_complete() {
        let mut q = DeliveryQueue::default();
        let bound = u16::try_from(MAX_DELIVERIES_PER_COMMITMENT).unwrap();
        for n in 0..=bound {
            q.enqueue(4, id(n), 10 + u64::from(n), FAR);
        }
        let list = q.waiting(4, FAR - 1, Some(FAR - 1), BLOCKS);
        assert!(list.messages.iter().all(|message| message.required));
        let oldest = list.next(&std::collections::BTreeSet::new());
        assert_eq!(oldest, (0..bound).map(id).collect::<Vec<_>>());
        assert_eq!(list.check(4, &oldest, None), Ok(()));
        let passed_over: Vec<MessageId> = (1..=bound).map(id).collect();
        assert!(matches!(
            list.check(4, &passed_over, None),
            Err(DeliveryError::Overdue { id: missing, .. }) if missing == hex::encode(id(0))
        ));
        // One short of full, the last one is missing.
        assert!(list.check(4, &oldest[1..], None).is_err());
        q.take(4, &oldest);
        let rest = q.waiting(4, FAR - 1, Some(FAR - 1), BLOCKS);
        assert_eq!(
            rest.next(&std::collections::BTreeSet::new()),
            vec![id(bound)]
        );
    }

    /// An expired message is owed no more, and a block that names it is still
    /// good, also after the hub has forgotten the message.
    #[test]
    fn an_expired_message_neither_stops_nor_spoils_a_block() {
        let mut q = DeliveryQueue::default();
        q.enqueue(4, id(1), 10, 100);
        let at = |q: &DeliveryQueue, height| q.waiting(4, height, Some(height), BLOCKS);
        assert!(at(&q, 99).check(4, &[], Some(95)).is_err());
        let list = at(&q, 100);
        assert_eq!(list.check(4, &[], Some(95)), Ok(()));
        assert_eq!(list.check(4, &[id(1)], Some(95)), Ok(()));
        assert!(list.next(&std::collections::BTreeSet::new()).is_empty());
        let forgotten = 100 + MESSAGE_RETENTION_BLOCKS;
        q.forget_expired(forgotten - 1);
        assert!(!q.is_empty());
        q.forget_expired(forgotten);
        assert!(q.is_empty());
        assert_eq!(at(&q, forgotten).check(4, &[id(1)], Some(95)), Ok(()));
        assert!(matches!(
            at(&q, forgotten).check(4, &[id(1)], Some(forgotten - 5)),
            Err(DeliveryError::NotQueued { .. })
        ));
    }

    #[test]
    fn an_unqueued_or_repeated_message_is_refused_and_taking_clears_it() {
        let mut q = DeliveryQueue::default();
        q.enqueue(4, id(1), 10, FAR);
        let list = q.waiting(4, 0, None, BLOCKS);
        assert!(matches!(
            list.check(4, &[id(9)], None),
            Err(DeliveryError::NotQueued { .. })
        ));
        assert_eq!(
            list.check(4, &[id(1), id(1)], None),
            Err(DeliveryError::Malformed(4))
        );
        let before = q.root();
        q.take(4, &[id(1)]);
        assert!(q.is_empty());
        assert_ne!(q.root(), before);
    }
}
