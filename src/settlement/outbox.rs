//! Messages to external domains, carried by no one.
//!
//! An in-tree domain cannot leave a hub message out: its block would be
//! invalid ([`crate::settlement::delivery`]). An external chain (Ethereum,
//! Bitcoin, a Cosmos chain) answers to no hub rule, so a message to it may
//! never arrive. The outbox makes that case settle by proof instead of by an
//! actor:
//!
//! * the sender posts the message with the BUD it pays for its effect, a
//!   hub beneficiary (the solver or remote account the effect pays), and a
//!   deadline in the target's own heights. The target's receiver refuses to
//!   take the message after that height.
//! * **delivered.** The receiver writes the message digest at the inbox
//!   slot of its sequence ([`inbox_slot_key`]). A live storage fact of the
//!   target with that value pays the beneficiary.
//! * **not delivered.** A live storage fact of the target at a height past
//!   the deadline whose inbox slot is still empty is an absence proof: the
//!   receiver can no longer take the message, so the hub refunds the
//!   sender by itself. No timeout keeper, no relayer.
//!
//! Either fact is used up. Anyone may present it; the payee is fixed by the
//! message.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::hash::hash_fields_bytes;
use crate::domain::types::DomainId;
use crate::settlement::binding_proof::{slot_subject, slot_value_hash};
use crate::settlement::domains::{SettlementTxContext, SettlementTxError};
use crate::settlement::registries::{FactId, FactKind};

/// Messages one sender may hold in flight at once.
const MAX_IN_FLIGHT_PER_SENDER: usize = 256;

/// The inbox key the external receiver keeps for hub sequence `sequence`:
/// `"bdlm/inbox/" ‖ be64(sequence)`. Empty while the message is not taken
/// in; the message digest once it is.
#[must_use]
fn inbox_slot_key(sequence: u64) -> Vec<u8> {
    let mut key = b"bdlm/inbox/".to_vec();
    key.extend_from_slice(&sequence.to_be_bytes());
    key
}

/// This type is exposed for callers of `get`, which name it in their signatures.
///
/// One message in flight.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundMessage {
    /// Who sent it; an absence refund goes here.
    pub sender: Address,
    /// The external domain it is for.
    pub target: DomainId,
    /// Its sequence in the target's hub inbox.
    pub sequence: u64,
    /// The hash of what the receiver executes.
    pub payload_hash: [u8; 32],
    /// The BUD the effect pays.
    pub value: u64,
    /// Who the value goes to once delivery is proven.
    pub beneficiary: Address,
    /// The last target height at which the receiver takes it in.
    pub deadline_target_height: u64,
    /// The hub height it was sent at.
    pub sent_at: u64,
}

impl OutboundMessage {
    /// The digest the receiver writes at the inbox slot when it takes the
    /// message in.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        hash_fields_bytes(&[
            b"BDLM_OUTBOUND_MESSAGE_V1",
            self.sender.as_bytes(),
            &self.target.to_le_bytes(),
            &self.sequence.to_le_bytes(),
            &self.payload_hash,
            &self.value.to_le_bytes(),
            self.beneficiary.as_bytes(),
            &self.deadline_target_height.to_le_bytes(),
        ])
    }

    fn row(&self) -> [u8; 32] {
        hash_fields_bytes(&[
            b"BDLM_OUTBOX_ROW_V1",
            &self.digest(),
            &self.sent_at.to_le_bytes(),
        ])
    }
}

/// The messages in flight to external domains.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalOutbox {
    /// The next sequence per target.
    next_sequence: BTreeMap<DomainId, u64>,
    /// `(target, sequence)` to the message.
    #[serde(with = "crate::core::map_keys")]
    in_flight: BTreeMap<(DomainId, u64), OutboundMessage>,
}

impl ExternalOutbox {
    /// Whether nothing was ever sent.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.in_flight.is_empty() && self.next_sequence.is_empty()
    }

    /// The message in flight at `(target, sequence)`.
    #[must_use]
    pub fn get(&self, target: DomainId, sequence: u64) -> Option<&OutboundMessage> {
        self.in_flight.get(&(target, sequence))
    }

    /// The BUD the messages in flight hold.
    #[must_use]
    pub fn total_escrowed_supply(&self) -> u128 {
        self.in_flight
            .values()
            .fold(0u128, |total, m| total.saturating_add(u128::from(m.value)))
    }

    /// The messages in flight to `target`, by sequence.
    #[must_use]
    fn in_flight_to(&self, target: DomainId) -> Vec<&OutboundMessage> {
        self.in_flight
            .range((target, 0)..=(target, u64::MAX))
            .map(|(_, m)| m)
            .collect()
    }

    /// The outbox's commitment.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        let mut rows: Vec<[u8; 32]> = Vec::new();
        for (target, next) in &self.next_sequence {
            rows.push(hash_fields_bytes(&[
                b"BDLM_OUTBOX_SEQUENCE_V1",
                &target.to_le_bytes(),
                &next.to_le_bytes(),
            ]));
        }
        rows.extend(self.in_flight.values().map(OutboundMessage::row));
        let mut fields: Vec<&[u8]> = Vec::with_capacity(rows.len() + 1);
        fields.push(b"BDLM_EXTERNAL_OUTBOX_V1");
        for row in &rows {
            fields.push(row);
        }
        hash_fields_bytes(&fields)
    }

    fn in_flight_from(&self, sender: &Address) -> usize {
        self.in_flight
            .values()
            .filter(|m| m.sender == *sender)
            .count()
    }
}

/// An outbox write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutboxTx {
    /// Send a message to an external domain, escrowing `value`.
    Send {
        /// The external domain.
        target: DomainId,
        /// The hash of what the receiver executes.
        payload_hash: [u8; 32],
        /// The BUD its effect pays.
        value: u64,
        /// Who is paid once delivery is proven.
        beneficiary: Address,
        /// The last target height the receiver takes it in at.
        deadline_target_height: u64,
    },
    /// Settle a delivered message with the target's storage fact.
    ConfirmDelivery {
        /// The target.
        target: DomainId,
        /// The sequence.
        sequence: u64,
        /// The fact of its inbox slot holding the message digest.
        fact: FactId,
    },
    /// Refund an undelivered message with the target's absence proof.
    RefundByAbsence {
        /// The target.
        target: DomainId,
        /// The sequence.
        sequence: u64,
        /// The fact of its inbox slot still empty past the deadline.
        fact: FactId,
    },
}

fn refused(msg: impl Into<String>) -> SettlementTxError {
    SettlementTxError::Refused(msg.into())
}

/// Whether `target` is an external chain: one the hub settles but whose
/// blocks answer to no hub inclusion rule.
fn is_external(target: DomainId) -> bool {
    crate::core::transaction::ExternalChain::from_domain_id(target).is_some()
}

/// Apply one outbox write.
///
/// # Errors
///
/// Why the write was refused; a refused write changes nothing.
pub fn execute_outbox_tx(
    state: &mut AccountState,
    ctx: &SettlementTxContext,
    tx: &OutboxTx,
) -> Result<(), SettlementTxError> {
    let height = state.current_block_height;
    match tx {
        OutboxTx::Send {
            target,
            payload_hash,
            value,
            beneficiary,
            deadline_target_height,
        } => {
            if !is_external(*target) {
                return Err(refused(format!(
                    "domain {target} is not an external chain; an in-tree domain takes hub \
                     messages by its own block rule"
                )));
            }
            let domain = state
                .settlement
                .domains
                .get(*target)
                .ok_or_else(|| refused(format!("unknown domain {target}")))?;
            if !domain.is_active() {
                return Err(refused(format!("domain {target} is not active")));
            }
            if *deadline_target_height <= domain.last_committed_height {
                return Err(refused(format!(
                    "the deadline {deadline_target_height} is not past the target's committed \
                     height {}",
                    domain.last_committed_height
                )));
            }
            if *payload_hash == [0u8; 32] {
                return Err(refused("a message names a nonzero payload hash"));
            }
            if state.settlement.outbox.in_flight_from(&ctx.sender) >= MAX_IN_FLIGHT_PER_SENDER {
                return Err(refused(format!(
                    "a sender holds at most {MAX_IN_FLIGHT_PER_SENDER} messages in flight"
                )));
            }
            let needed = value
                .checked_add(ctx.fee)
                .ok_or_else(|| refused("message value plus fee overflows"))?;
            let balance = state.spendable_balance(&ctx.sender);
            if balance < needed {
                return Err(SettlementTxError::BondUnfunded { needed, balance });
            }
            let sequence = state
                .settlement
                .outbox
                .next_sequence
                .get(target)
                .copied()
                .unwrap_or(0);
            let next = sequence
                .checked_add(1)
                .ok_or_else(|| refused("the target's inbox sequence is exhausted"))?;
            if *value > 0 {
                let account = state.get_or_create(&ctx.sender);
                account.balance = account
                    .balance
                    .checked_sub(*value)
                    .ok_or_else(|| refused("message debit underflow"))?;
                state.mark_dirty(&ctx.sender);
            }
            let outbox = &mut state.settlement.outbox;
            outbox.next_sequence.insert(*target, next);
            outbox.in_flight.insert(
                (*target, sequence),
                OutboundMessage {
                    sender: ctx.sender,
                    target: *target,
                    sequence,
                    payload_hash: *payload_hash,
                    value: *value,
                    beneficiary: *beneficiary,
                    deadline_target_height: *deadline_target_height,
                    sent_at: height,
                },
            );
            Ok(())
        }
        OutboxTx::ConfirmDelivery {
            target,
            sequence,
            fact,
        } => {
            let message = in_flight(state, *target, *sequence)?;
            let expected = slot_value_hash(&message.digest());
            check_inbox_fact(state, &message, fact, expected)?;
            settle(state, &message, fact, message.beneficiary)
        }
        OutboxTx::RefundByAbsence {
            target,
            sequence,
            fact,
        } => {
            let message = in_flight(state, *target, *sequence)?;
            let record = check_inbox_fact(state, &message, fact, slot_value_hash(&[]))?;
            if record <= message.deadline_target_height {
                return Err(refused(format!(
                    "the absence proof stands at target height {record}; the receiver takes \
                     the message in until {}",
                    message.deadline_target_height
                )));
            }
            settle(state, &message, fact, message.sender)
        }
    }
}

fn in_flight(
    state: &AccountState,
    target: DomainId,
    sequence: u64,
) -> Result<OutboundMessage, SettlementTxError> {
    state
        .settlement
        .outbox
        .get(target, sequence)
        .cloned()
        .ok_or_else(|| {
            refused(format!(
                "no message {sequence} in flight to domain {target}"
            ))
        })
}

/// Check that `fact` is a live storage fact of the message's inbox slot
/// with `value_hash`, recorded in a hub checkpoint that is LDF-final (a
/// single-use fact is not consumed before); returns the target height it
/// stands at.
fn check_inbox_fact(
    state: &AccountState,
    message: &OutboundMessage,
    fact: &FactId,
    value_hash: [u8; 32],
) -> Result<u64, SettlementTxError> {
    let record = state
        .settlement
        .usable_fact(fact, state.current_block_height)
        .map_err(|e| refused(e.to_string()))?;
    if record.fact.domain != message.target
        || record.fact.kind != FactKind::StorageSlot
        || record.fact.subject != slot_subject(&inbox_slot_key(message.sequence))
    {
        return Err(refused("the fact is not the message's inbox slot"));
    }
    if record.fact.value_hash != value_hash {
        return Err(refused("the inbox slot holds another value"));
    }
    crate::settlement::hub_gate::admit_fact_consumption(state, record)
        .map_err(|e| refused(format!("the inbox slot fact waits for hub finality: {e}")))?;
    Ok(record.fact.height)
}

fn settle(
    state: &mut AccountState,
    message: &OutboundMessage,
    fact: &FactId,
    payee: Address,
) -> Result<(), SettlementTxError> {
    let height = state.current_block_height;
    state
        .settlement
        .consume_fact(fact, height)
        .map_err(|e| refused(e.to_string()))?;
    if message.value > 0 {
        state
            .try_add_balance(&payee, message.value)
            .map_err(refused)?;
    }
    state
        .settlement
        .outbox
        .in_flight
        .remove(&(message.target, message.sequence));
    Ok(())
}

/// The read view of the messages in flight to `target`.
#[must_use]
pub fn outbound_json(state: &AccountState, target: DomainId) -> serde_json::Value {
    let hex32 = |b: &[u8; 32]| format!("0x{}", hex::encode(b));
    let messages: Vec<serde_json::Value> = state
        .settlement
        .outbox
        .in_flight_to(target)
        .into_iter()
        .map(|m| {
            serde_json::json!({
                "sequence": m.sequence,
                "sender": hex32(&m.sender.0),
                "payloadHash": hex32(&m.payload_hash),
                "value": m.value,
                "beneficiary": hex32(&m.beneficiary.0),
                "deadlineTargetHeight": m.deadline_target_height,
                "sentAt": m.sent_at,
                "digest": hex32(&m.digest()),
                "inboxKey": format!("0x{}", hex::encode(inbox_slot_key(m.sequence))),
            })
        })
        .collect();
    serde_json::json!({
        "target": target,
        "caip2": state.settlement.domains.caip2_for_domain(target),
        "messages": messages,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settlement::registries::Fact;

    const DEV: u64 = 45_262;
    const ETHEREUM: DomainId = 1;

    fn ctx(sender: Address) -> SettlementTxContext {
        SettlementTxContext {
            sender,
            chain_id: DEV,
            fee: 0,
            bls: crate::cross_domain::external::IntakeState::production_bls,
        }
    }

    fn setup(sender: Address) -> AccountState {
        let mut state = AccountState::new();
        state.current_block_height = 50;
        state.try_add_balance(&sender, 100).unwrap();
        let mut domain = crate::domain::plugin::default_domain(
            ETHEREUM,
            crate::domain::types::ConsensusKind::PoS,
            DEV,
            "pos-qc-finality",
            1,
        );
        domain.last_committed_height = 1_000;
        crate::settlement::domains::register_domain(&mut state, domain).unwrap();
        state
    }

    fn send(state: &mut AccountState, sender: Address, beneficiary: Address) -> OutboundMessage {
        execute_outbox_tx(
            state,
            &ctx(sender),
            &OutboxTx::Send {
                target: ETHEREUM,
                payload_hash: [7u8; 32],
                value: 30,
                beneficiary,
                deadline_target_height: 1_100,
            },
        )
        .unwrap();
        state.settlement.outbox.get(ETHEREUM, 0).unwrap().clone()
    }

    fn slot_fact(state: &mut AccountState, at: u64, value: &[u8]) -> FactId {
        let fact = Fact {
            domain: ETHEREUM,
            height: at,
            kind: FactKind::StorageSlot,
            subject: slot_subject(&inbox_slot_key(0)),
            value_hash: slot_value_hash(value),
            finality_ref: [1u8; 32],
            guarantee: crate::consensus::universal_finality::FinalityGuarantee::settlement_hub(),
        };
        let id = fact.id();
        let height = state.current_block_height;
        state
            .settlement
            .facts
            .record(fact, Address::from([9u8; 32]), height, None)
            .unwrap();
        id
    }

    #[test]
    fn a_delivered_message_pays_its_beneficiary_by_the_targets_fact() {
        let alice = Address::from([1u8; 32]);
        let solver = Address::from([2u8; 32]);
        let mut state = setup(alice);
        let before = state.total_bud_committed();
        let message = send(&mut state, alice, solver);
        assert_eq!(state.get_balance(&alice), 70);
        assert_eq!(state.total_bud_committed(), before);
        // An empty slot is no delivery.
        let empty = slot_fact(&mut state, 1_050, &[]);
        let not_yet = execute_outbox_tx(
            &mut state,
            &ctx(solver),
            &OutboxTx::ConfirmDelivery {
                target: ETHEREUM,
                sequence: 0,
                fact: empty,
            },
        );
        assert!(not_yet.is_err());
        let delivered = slot_fact(&mut state, 1_060, &message.digest());
        execute_outbox_tx(
            &mut state,
            &ctx(Address::from([5u8; 32])),
            &OutboxTx::ConfirmDelivery {
                target: ETHEREUM,
                sequence: 0,
                fact: delivered,
            },
        )
        .unwrap();
        assert_eq!(state.get_balance(&solver), 30);
        assert!(state.settlement.outbox.get(ETHEREUM, 0).is_none());
        assert_eq!(state.total_bud_committed(), before);
    }

    #[test]
    fn an_absence_proof_past_the_deadline_refunds_the_sender_by_itself() {
        let alice = Address::from([1u8; 32]);
        let solver = Address::from([2u8; 32]);
        let mut state = setup(alice);
        send(&mut state, alice, solver);
        // Empty at the deadline proves nothing: the receiver may still take it.
        let early = slot_fact(&mut state, 1_100, &[]);
        let refused_early = execute_outbox_tx(
            &mut state,
            &ctx(alice),
            &OutboxTx::RefundByAbsence {
                target: ETHEREUM,
                sequence: 0,
                fact: early,
            },
        );
        assert!(refused_early
            .unwrap_err()
            .to_string()
            .contains("until 1100"));
        let late = slot_fact(&mut state, 1_101, &[]);
        execute_outbox_tx(
            &mut state,
            &ctx(Address::from([5u8; 32])),
            &OutboxTx::RefundByAbsence {
                target: ETHEREUM,
                sequence: 0,
                fact: late,
            },
        )
        .unwrap();
        assert_eq!(state.get_balance(&alice), 100);
        assert_eq!(state.get_balance(&solver), 0);
        assert!(state.settlement.facts.get(&late).unwrap().consumed);
    }

    #[test]
    fn only_external_chains_take_outbox_messages_and_sequences_advance() {
        let alice = Address::from([1u8; 32]);
        let mut state = setup(alice);
        let in_tree = execute_outbox_tx(
            &mut state,
            &ctx(alice),
            &OutboxTx::Send {
                target: 4_242,
                payload_hash: [7u8; 32],
                value: 1,
                beneficiary: alice,
                deadline_target_height: 10,
            },
        );
        assert!(in_tree.unwrap_err().to_string().contains("in-tree"));
        let stale = execute_outbox_tx(
            &mut state,
            &ctx(alice),
            &OutboxTx::Send {
                target: ETHEREUM,
                payload_hash: [7u8; 32],
                value: 1,
                beneficiary: alice,
                deadline_target_height: 1_000,
            },
        );
        assert!(stale.is_err());
        send(&mut state, alice, alice);
        execute_outbox_tx(
            &mut state,
            &ctx(alice),
            &OutboxTx::Send {
                target: ETHEREUM,
                payload_hash: [8u8; 32],
                value: 0,
                beneficiary: alice,
                deadline_target_height: 2_000,
            },
        )
        .unwrap();
        assert_eq!(state.settlement.outbox.in_flight_to(ETHEREUM).len(), 2);
        assert_eq!(
            state
                .settlement
                .outbox
                .get(ETHEREUM, 1)
                .unwrap()
                .payload_hash,
            [8u8; 32]
        );
    }
}
