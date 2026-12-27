//! Atomic swaps with chains that cannot verify the hub.
//!
//! No custody: the hub never holds a user's asset in a vault that a
//! committee unlocks. With a chain that can run the hub's verifier, value
//! moves as a proof-carrying object or a remote account. With a chain that
//! cannot (Bitcoin), the two sides swap directly, and the hub side is a
//! swap the hub closes by itself:
//!
//! * **hash lock.** The opener locks BUD for a counterparty under
//!   `SHA-256(secret)`, the same lock a Bitcoin script checks with
//!   `OP_SHA256`. Whoever shows the 32-byte secret before the timeout pays
//!   the counterparty; the secret then stands in the hub transaction for
//!   the opener to use on the other chain.
//! * **fact close.** The opener names the payment it wants on the other
//!   chain: its domain, who there emits the event that records it, and what
//!   that event says. Anyone proves the event once into the Fact Ledger;
//!   once that fact is live the swap pays the counterparty, nobody signs for
//!   it and nobody can stop it. An event of another emitter is no payment,
//!   and neither is one the hub knew before the swap opened. An opener
//!   holds one open swap for one payment, so one payment closes one of its
//!   swaps; the fact itself is not used up, or a stranger's swap naming the
//!   same payment would take it from this one. A storage slot is not a
//!   payment: it keeps its value, so one payment could be shown again at
//!   every later height.
//!
//! A swap can carry both conditions; the first one met closes it. A swap
//! still open at its timeout returns to the opener on request. Nothing in
//! the book is a pool: every escrowed unit belongs to exactly one swap and
//! counts against the supply cap as committed value.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::hash::hash_fields_bytes;
use crate::cross_domain::DomainEvent;
use crate::domain::types::DomainId;
use crate::settlement::domains::{SettlementTxContext, SettlementTxError};
use crate::settlement::registries::{FactId, FactKind};

/// A swap id: `H(tag, opener, salt)`, so an opener cannot take another
/// opener's id.
pub type SwapId = [u8; 32];

/// The shortest window a swap may give its counterparty, in hub blocks.
const MIN_SWAP_WINDOW_BLOCKS: u64 = 10;

/// The longest window, in hub blocks: a swap cannot hold value for longer.
const MAX_SWAP_WINDOW_BLOCKS: u64 = 1_000_000;

/// The secret's length: Bitcoin hash-lock scripts pin it with `OP_SIZE 32`
/// so a longer secret cannot make the other side's claim unspendable.
const SWAP_SECRET_LEN: usize = 32;

/// Open swaps a single opener may hold at once.
const MAX_OPEN_SWAPS_PER_OPENER: usize = 64;

/// The swap id `opener` gets for `salt`.
#[must_use]
pub fn swap_id(opener: &Address, salt: &[u8; 32]) -> SwapId {
    hash_fields_bytes(&[b"BDLM_SWAP_ID_V1", opener.as_bytes(), salt])
}

/// This type is exposed for readers of the `payment` field(s) that carry it.
///
/// The payment the opener wants on the other chain: an event of `domain`.
/// Its height and place in the block are not known before it happens, so the
/// swap names what is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterPayment {
    /// The domain the payment happens in.
    pub domain: DomainId,
    /// Who emits the event: the contract that takes the payment.
    pub emitter: Address,
    /// What the event says.
    pub payload_hash: [u8; 32],
}

/// One open swap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Swap {
    /// Who locked the BUD; a refund goes here.
    pub opener: Address,
    /// Who the BUD go to when the swap closes.
    pub counterparty: Address,
    /// The escrowed amount.
    pub amount: u64,
    /// `SHA-256(secret)`, if the swap closes by its secret.
    pub hash_lock: Option<[u8; 32]>,
    /// The payment, if the swap closes by the other chain's payment.
    pub payment: Option<CounterPayment>,
    /// The other chain's height the hub had when the swap opened: a payment
    /// happens above it. Zero without a payment.
    pub paid_above: u64,
    /// The hub height from which the opener may take the BUD back.
    pub timeout_height: u64,
    /// The hub height it was opened at.
    pub opened_at: u64,
}

impl Swap {
    fn row(&self, id: &SwapId) -> [u8; 32] {
        let lock = self.hash_lock.map_or([0u8; 33], |h| {
            let mut tagged = [1u8; 33];
            for (slot, byte) in tagged.iter_mut().skip(1).zip(h) {
                *slot = byte;
            }
            tagged
        });
        let payment = self.payment.map_or([0u8; 69], |p| {
            let mut tagged = [1u8; 69];
            let bytes = p
                .domain
                .to_le_bytes()
                .into_iter()
                .chain(*p.emitter.as_bytes())
                .chain(p.payload_hash);
            for (slot, byte) in tagged.iter_mut().skip(1).zip(bytes) {
                *slot = byte;
            }
            tagged
        });
        hash_fields_bytes(&[
            b"BDLM_SWAP_ROW_V2",
            id,
            self.opener.as_bytes(),
            self.counterparty.as_bytes(),
            &self.amount.to_le_bytes(),
            &lock,
            &payment,
            &self.paid_above.to_le_bytes(),
            &self.timeout_height.to_le_bytes(),
            &self.opened_at.to_le_bytes(),
        ])
    }
}

/// The open swaps, by id.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwapBook {
    #[serde(with = "crate::core::map_keys")]
    open: BTreeMap<SwapId, Swap>,
}

impl SwapBook {
    /// Whether no swap is open.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.open.is_empty()
    }

    /// The open swap `id`.
    #[must_use]
    pub fn get(&self, id: &SwapId) -> Option<&Swap> {
        self.open.get(id)
    }

    /// The BUD the open swaps hold.
    #[must_use]
    pub fn total_escrowed_supply(&self) -> u128 {
        self.open
            .values()
            .fold(0u128, |total, s| total.saturating_add(u128::from(s.amount)))
    }

    /// The book's commitment.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        let rows: Vec<[u8; 32]> = self.open.iter().map(|(id, s)| s.row(id)).collect();
        let mut fields: Vec<&[u8]> = Vec::with_capacity(rows.len() + 1);
        fields.push(b"BDLM_SWAP_BOOK_V1");
        for row in &rows {
            fields.push(row);
        }
        hash_fields_bytes(&fields)
    }

    /// Whether `opener` holds an open swap for `payment`.
    fn waits_for(&self, opener: &Address, payment: &CounterPayment) -> bool {
        self.open
            .values()
            .any(|s| s.opener == *opener && s.payment == Some(*payment))
    }

    fn open_count(&self, opener: &Address) -> usize {
        self.open.values().filter(|s| s.opener == *opener).count()
    }
}

/// A swap write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SwapTx {
    /// Lock `amount` from the sender for `counterparty`.
    Open {
        /// Picks the id with the sender: [`swap_id`].
        salt: [u8; 32],
        /// Who is paid when the swap closes.
        counterparty: Address,
        /// The BUD to lock.
        amount: u64,
        /// `SHA-256(secret)`, or none.
        hash_lock: Option<[u8; 32]>,
        /// The other chain's payment, or none.
        payment: Option<CounterPayment>,
        /// The hub height from which a refund is possible.
        timeout_height: u64,
    },
    /// Close a hash-locked swap with its secret. Anyone may send it; the
    /// counterparty is paid.
    Claim {
        /// The swap.
        id: SwapId,
        /// The 32-byte secret.
        secret: Vec<u8>,
    },
    /// Close a swap with the live fact of the other chain's payment. Anyone
    /// may send it; the counterparty is paid.
    ClaimByFact {
        /// The swap.
        id: SwapId,
        /// The payment's fact.
        fact: FactId,
        /// The payment event (its leaf hash is the fact's value).
        event: Box<DomainEvent>,
    },
    /// Return a swap still open at its timeout to its opener. Anyone may
    /// send it.
    Refund {
        /// The swap.
        id: SwapId,
    },
}

fn refused(msg: impl Into<String>) -> SettlementTxError {
    SettlementTxError::Refused(msg.into())
}

/// Apply one swap write.
///
/// # Errors
///
/// Why the write was refused; a refused write changes nothing.
pub fn execute_swap_tx(
    state: &mut AccountState,
    ctx: &SettlementTxContext,
    tx: &SwapTx,
) -> Result<(), SettlementTxError> {
    let height = state.current_block_height;
    match tx {
        SwapTx::Open {
            salt,
            counterparty,
            amount,
            hash_lock,
            payment,
            timeout_height,
        } => {
            if *amount == 0 {
                return Err(refused("a swap locks a nonzero amount"));
            }
            if *counterparty == ctx.sender {
                return Err(refused("a swap pays someone other than its opener"));
            }
            if hash_lock.is_none() && payment.is_none() {
                return Err(refused(
                    "a swap closes by a hash lock, a payment fact, or both",
                ));
            }
            if hash_lock.is_some_and(|h| h == [0u8; 32]) {
                return Err(refused("a zero hash lock locks nothing"));
            }
            let mut paid_above = 0;
            if let Some(p) = payment {
                if p.payload_hash == [0u8; 32] || p.emitter == Address::zero() {
                    return Err(refused("a payment names its emitter and what it says"));
                }
                let domain = state
                    .settlement
                    .domains
                    .get(p.domain)
                    .ok_or_else(|| refused(format!("unknown payment domain {}", p.domain)))?;
                if !domain.is_active() {
                    return Err(refused(format!(
                        "payment domain {} is not active",
                        p.domain
                    )));
                }
                if state.settlement.swaps.waits_for(&ctx.sender, p) {
                    return Err(refused("another open swap waits for this payment"));
                }
                paid_above = domain.last_committed_height;
            }
            let earliest = height.saturating_add(MIN_SWAP_WINDOW_BLOCKS);
            let latest = height.saturating_add(MAX_SWAP_WINDOW_BLOCKS);
            if *timeout_height < earliest || *timeout_height > latest {
                return Err(refused(format!(
                    "a swap times out between heights {earliest} and {latest}, not {timeout_height}"
                )));
            }
            let id = swap_id(&ctx.sender, salt);
            if state.settlement.swaps.open.contains_key(&id) {
                return Err(refused(format!("swap {} is open already", hex::encode(id))));
            }
            if state.settlement.swaps.open_count(&ctx.sender) >= MAX_OPEN_SWAPS_PER_OPENER {
                return Err(refused(format!(
                    "an opener holds at most {MAX_OPEN_SWAPS_PER_OPENER} open swaps"
                )));
            }
            let needed = amount
                .checked_add(ctx.fee)
                .ok_or_else(|| refused("swap amount plus fee overflows"))?;
            let balance = state.spendable_balance(&ctx.sender);
            if balance < needed {
                return Err(SettlementTxError::BondUnfunded { needed, balance });
            }
            let account = state.get_or_create(&ctx.sender);
            account.balance = account
                .balance
                .checked_sub(*amount)
                .ok_or_else(|| refused("swap debit underflow"))?;
            state.mark_dirty(&ctx.sender);
            state.settlement.swaps.open.insert(
                id,
                Swap {
                    opener: ctx.sender,
                    counterparty: *counterparty,
                    amount: *amount,
                    hash_lock: *hash_lock,
                    payment: *payment,
                    paid_above,
                    timeout_height: *timeout_height,
                    opened_at: height,
                },
            );
            Ok(())
        }
        SwapTx::Claim { id, secret } => {
            let swap = open_swap(state, id)?;
            let lock = swap
                .hash_lock
                .ok_or_else(|| refused("this swap has no hash lock"))?;
            if height >= swap.timeout_height {
                return Err(refused("the swap timed out; only a refund closes it now"));
            }
            if secret.len() != SWAP_SECRET_LEN {
                return Err(refused(format!(
                    "a swap secret is {SWAP_SECRET_LEN} bytes, not {}",
                    secret.len()
                )));
            }
            let digest: [u8; 32] = Sha256::digest(secret).into();
            if digest != lock {
                return Err(refused("the secret does not open the hash lock"));
            }
            pay_out(state, id, swap.counterparty, swap.amount)
        }
        SwapTx::ClaimByFact { id, fact, event } => {
            let swap = open_swap(state, id)?;
            let payment = swap
                .payment
                .ok_or_else(|| refused("this swap names no payment fact"))?;
            if height >= swap.timeout_height {
                return Err(refused("the swap timed out; only a refund closes it now"));
            }
            let record = state
                .settlement
                .usable_fact(fact, height)
                .map_err(|e| refused(e.to_string()))?;
            if record.fact.kind != FactKind::Event
                || record.fact.domain != payment.domain
                || event.leaf_hash() != record.fact.value_hash
                || event.emitter != payment.emitter
                || event.payload_hash != payment.payload_hash
            {
                return Err(refused("the fact records another payment"));
            }
            if record.fact.height <= swap.paid_above {
                return Err(refused(format!(
                    "the payment happened at height {} of its chain; the swap opened above {}",
                    record.fact.height, swap.paid_above
                )));
            }
            crate::settlement::hub_gate::admit_fact_consumption(state, record)
                .map_err(|e| refused(format!("the payment fact waits for hub finality: {e}")))?;
            pay_out(state, id, swap.counterparty, swap.amount)
        }
        SwapTx::Refund { id } => {
            let swap = open_swap(state, id)?;
            if height < swap.timeout_height {
                return Err(refused(format!(
                    "the swap is refundable from height {}, now {height}",
                    swap.timeout_height
                )));
            }
            pay_out(state, id, swap.opener, swap.amount)
        }
    }
}

fn open_swap(state: &AccountState, id: &SwapId) -> Result<Swap, SettlementTxError> {
    state
        .settlement
        .swaps
        .get(id)
        .cloned()
        .ok_or_else(|| refused(format!("no open swap {}", hex::encode(id))))
}

fn pay_out(
    state: &mut AccountState,
    id: &SwapId,
    to: Address,
    amount: u64,
) -> Result<(), SettlementTxError> {
    state.try_add_balance(&to, amount).map_err(refused)?;
    state.settlement.swaps.open.remove(id);
    Ok(())
}

/// The read view of one swap.
#[must_use]
pub fn swap_json(state: &AccountState, id: &SwapId) -> serde_json::Value {
    let hex32 = |b: &[u8; 32]| format!("0x{}", hex::encode(b));
    let Some(swap) = state.settlement.swaps.get(id) else {
        return serde_json::json!({ "swapId": hex32(id), "swap": null });
    };
    serde_json::json!({
        "swapId": hex32(id),
        "swap": {
            "opener": hex32(&swap.opener.0),
            "counterparty": hex32(&swap.counterparty.0),
            "amount": swap.amount,
            "hashLock": swap.hash_lock.as_ref().map(hex32),
            "payment": swap.payment.map(|p| serde_json::json!({
                "domain": p.domain,
                "caip2": state.settlement.domains.caip2_for_domain(p.domain),
                "emitter": hex32(&p.emitter.0),
                "payloadHash": hex32(&p.payload_hash),
                "above": swap.paid_above,
            })),
            "timeoutHeight": swap.timeout_height,
            "openedAt": swap.opened_at,
            "refundable": state.current_block_height >= swap.timeout_height,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cross_domain::DomainEventKind;
    use crate::settlement::registries::Fact;

    const DEV: u64 = 45_262;

    fn ctx(sender: Address) -> SettlementTxContext {
        SettlementTxContext {
            sender,
            chain_id: DEV,
            fee: 0,
            bls: crate::cross_domain::external::IntakeState::production_bls,
        }
    }

    fn funded(who: Address, amount: u64) -> AccountState {
        let mut state = AccountState::new();
        state.current_block_height = 100;
        state.try_add_balance(&who, amount).unwrap();
        state
    }

    fn open(
        state: &mut AccountState,
        opener: Address,
        counterparty: Address,
        lock: Option<[u8; 32]>,
        payment: Option<CounterPayment>,
    ) -> Result<SwapId, SettlementTxError> {
        let salt = [9u8; 32];
        execute_swap_tx(
            state,
            &ctx(opener),
            &SwapTx::Open {
                salt,
                counterparty,
                amount: 40,
                hash_lock: lock,
                payment,
                timeout_height: 200,
            },
        )?;
        Ok(swap_id(&opener, &salt))
    }

    #[test]
    fn the_secret_pays_the_counterparty_and_the_book_holds_the_value_until_then() {
        let alice = Address::from([1u8; 32]);
        let bob = Address::from([2u8; 32]);
        let secret = vec![7u8; 32];
        let lock: [u8; 32] = Sha256::digest(&secret).into();
        let mut state = funded(alice, 100);
        let before = state.total_bud_committed();
        let id = open(&mut state, alice, bob, Some(lock), None).unwrap();
        assert_eq!(state.get_balance(&alice), 60);
        assert_eq!(state.settlement.swaps.total_escrowed_supply(), 40);
        assert_eq!(state.total_bud_committed(), before);
        let wrong = execute_swap_tx(
            &mut state,
            &ctx(bob),
            &SwapTx::Claim {
                id,
                secret: vec![8u8; 32],
            },
        );
        assert!(wrong.is_err());
        let short = execute_swap_tx(
            &mut state,
            &ctx(bob),
            &SwapTx::Claim {
                id,
                secret: vec![7u8; 31],
            },
        );
        assert!(short.is_err());
        execute_swap_tx(&mut state, &ctx(alice), &SwapTx::Claim { id, secret }).unwrap();
        assert_eq!(state.get_balance(&bob), 40);
        assert!(state.settlement.swaps.is_empty());
        assert_eq!(state.total_bud_committed(), before);
    }

    const BITCOIN: DomainId = 3;
    /// The other chain's height when the swaps of these tests open.
    const OTHER_TIP: u64 = 812_000;

    fn with_bitcoin(state: &mut AccountState) {
        let domain = crate::domain::plugin::default_domain(
            BITCOIN,
            crate::domain::types::ConsensusKind::PoW,
            DEV,
            crate::domain::types::BITCOIN_SPV_ADAPTER,
            6,
        );
        crate::settlement::domains::register_domain(state, domain).unwrap();
        state
            .settlement
            .domains
            .get_mut(BITCOIN)
            .unwrap()
            .last_committed_height = OTHER_TIP;
    }

    /// An event of the other chain, recorded in the ledger as it stands.
    fn paid(state: &mut AccountState, height: u64, emitter: u8, says: u8) -> (FactId, DomainEvent) {
        let event = DomainEvent {
            domain_id: BITCOIN,
            domain_height: height,
            event_index: 0,
            kind: DomainEventKind::Custom(b"paid".to_vec()),
            emitter: Address::from([emitter; 32]),
            message: None,
            payload_hash: [says; 32],
        };
        let fact = Fact {
            domain: BITCOIN,
            height,
            kind: FactKind::Event,
            subject: crate::settlement::binding_proof::event_subject(0),
            value_hash: event.leaf_hash(),
            finality_ref: [6u8; 32],
            guarantee: crate::consensus::universal_finality::FinalityGuarantee::settlement_hub(),
        };
        let id = fact.id();
        state
            .settlement
            .facts
            .record(fact, Address::from([3u8; 32]), 100, None)
            .unwrap();
        (id, event)
    }

    fn claim(
        state: &mut AccountState,
        id: SwapId,
        (fact, event): (FactId, DomainEvent),
    ) -> Result<(), SettlementTxError> {
        let stranger = Address::from([8u8; 32]);
        execute_swap_tx(
            state,
            &ctx(stranger),
            &SwapTx::ClaimByFact {
                id,
                fact,
                event: Box::new(event),
            },
        )
    }

    #[test]
    fn the_other_chains_payment_closes_the_swap_by_itself_once() {
        let alice = Address::from([1u8; 32]);
        let bob = Address::from([2u8; 32]);
        let mut state = funded(alice, 100);
        with_bitcoin(&mut state);
        let payment = CounterPayment {
            domain: BITCOIN,
            emitter: Address::from([4u8; 32]),
            payload_hash: [5u8; 32],
        };
        let id = open(&mut state, alice, bob, None, Some(payment)).unwrap();
        // Somebody else saying the same, the right one saying another thing
        // and a payment from before the swap close nothing.
        for (height, emitter, says) in [
            (OTHER_TIP + 1, 9, 5),
            (OTHER_TIP + 2, 4, 6),
            (OTHER_TIP, 4, 5),
        ] {
            let shown = paid(&mut state, height, emitter, says);
            assert!(claim(&mut state, id, shown).is_err());
        }
        // The event has to be the one the fact records.
        let (fact, event) = paid(&mut state, OTHER_TIP + 3, 4, 5);
        let mut moved = event.clone();
        moved.event_index = 1;
        assert!(claim(&mut state, id, (fact, moved)).is_err());
        assert_eq!(state.get_balance(&bob), 0);

        // One opener waits for one payment once.
        let twice = |state: &mut AccountState| {
            execute_swap_tx(
                state,
                &ctx(alice),
                &SwapTx::Open {
                    salt: [10u8; 32],
                    counterparty: bob,
                    amount: 10,
                    hash_lock: None,
                    payment: Some(payment),
                    timeout_height: 200,
                },
            )
        };
        assert!(twice(&mut state).is_err());

        // A third person's swap for the same payment takes nothing from
        // this one, whichever closes first.
        let mallory = Address::from([7u8; 32]);
        state.try_add_balance(&mallory, 40).unwrap();
        let hers = open(&mut state, mallory, bob, None, Some(payment)).unwrap();
        claim(&mut state, hers, (fact, event.clone())).unwrap();
        claim(&mut state, id, (fact, event.clone())).unwrap();
        assert_eq!(state.get_balance(&bob), 80);

        // The payment is old for every swap opened once the hub knew it,
        // and stays so when its fact expires and is proven again.
        state
            .settlement
            .domains
            .get_mut(BITCOIN)
            .unwrap()
            .last_committed_height = OTHER_TIP + 3;
        twice(&mut state).unwrap();
        let again = swap_id(&alice, &[10u8; 32]);
        assert!(claim(&mut state, again, (fact, event)).is_err());
        assert_eq!(state.get_balance(&bob), 80);
    }

    #[test]
    fn a_slot_that_holds_the_payments_bytes_is_no_payment() {
        let alice = Address::from([1u8; 32]);
        let bob = Address::from([2u8; 32]);
        let mut state = funded(alice, 100);
        with_bitcoin(&mut state);
        let payment = CounterPayment {
            domain: BITCOIN,
            emitter: Address::from([4u8; 32]),
            payload_hash: [5u8; 32],
        };
        let id = open(&mut state, alice, bob, None, Some(payment)).unwrap();
        let (_, event) = paid(&mut state, OTHER_TIP + 1, 4, 5);
        // The counterparty writes the same value into a slot of its own.
        let slot = Fact {
            domain: BITCOIN,
            height: OTHER_TIP + 1,
            kind: FactKind::StorageSlot,
            subject: [7u8; 32],
            value_hash: event.leaf_hash(),
            finality_ref: [6u8; 32],
            guarantee: crate::consensus::universal_finality::FinalityGuarantee::settlement_hub(),
        };
        let slot_id = slot.id();
        state.settlement.facts.record(slot, bob, 100, None).unwrap();
        assert!(claim(&mut state, id, (slot_id, event)).is_err());
        assert_eq!(state.get_balance(&bob), 0);
    }

    #[test]
    fn a_swap_open_at_its_timeout_returns_to_the_opener_and_not_before() {
        let alice = Address::from([1u8; 32]);
        let bob = Address::from([2u8; 32]);
        let lock = [3u8; 32];
        let mut state = funded(alice, 100);
        let id = open(&mut state, alice, bob, Some(lock), None).unwrap();
        assert!(execute_swap_tx(&mut state, &ctx(alice), &SwapTx::Refund { id }).is_err());
        state.current_block_height = 200;
        let late = execute_swap_tx(
            &mut state,
            &ctx(bob),
            &SwapTx::Claim {
                id,
                secret: vec![0u8; 32],
            },
        );
        assert!(late.unwrap_err().to_string().contains("timed out"));
        execute_swap_tx(&mut state, &ctx(bob), &SwapTx::Refund { id }).unwrap();
        assert_eq!(state.get_balance(&alice), 100);
        assert!(state.settlement.swaps.is_empty());
    }

    #[test]
    fn an_open_is_refused_without_a_condition_a_window_or_the_funds() {
        let alice = Address::from([1u8; 32]);
        let bob = Address::from([2u8; 32]);
        let mut state = funded(alice, 30);
        assert!(open(&mut state, alice, bob, None, None).is_err());
        assert!(open(&mut state, alice, alice, Some([1u8; 32]), None).is_err());
        assert!(matches!(
            open(&mut state, alice, bob, Some([1u8; 32]), None),
            Err(SettlementTxError::BondUnfunded { .. })
        ));
        let mut rich = funded(alice, 100);
        let too_soon = execute_swap_tx(
            &mut rich,
            &ctx(alice),
            &SwapTx::Open {
                salt: [0u8; 32],
                counterparty: bob,
                amount: 1,
                hash_lock: Some([1u8; 32]),
                payment: None,
                timeout_height: 105,
            },
        );
        assert!(too_soon.is_err());
        let unknown_domain = open(
            &mut rich,
            alice,
            bob,
            None,
            Some(CounterPayment {
                domain: BITCOIN,
                emitter: Address::from([1u8; 32]),
                payload_hash: [1u8; 32],
            }),
        );
        assert!(unknown_domain.is_err());
        assert!(rich.settlement.swaps.is_empty());
        assert_eq!(rich.get_balance(&alice), 100);
    }
}
