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
//!   chain: a storage slot and the value it will hold, or an event of a
//!   contract that names this swap ([`CounterPayment`]). Anyone proves it
//!   once into the Fact Ledger. Once that fact is live the swap pays the
//!   counterparty; nobody signs for it and nobody can stop it. The fact is
//!   used up, so one payment closes one swap, and a slot is waited for by one
//!   open swap at a time, so nobody uses its fact up in another.
//!
//! The two sides time out in order. Whoever holds the secret claims first,
//! and the other side has to have time left after the secret is public. The
//! counterparty holds it here, so the opener's lock on this hub times out
//! first and the counterparty's lock on the other chain later, by more than
//! a claim there takes. A payment that closes a swap by its fact has to
//! reach the hub, proven and final, before the timeout. While its domain is
//! frozen no fact of it closes anything, so those blocks do not count: the
//! refund and the fact close move by them, up to `MAX_FREEZE_GRACE_BLOCKS`.
//! The secret's own timeout stands where it was signed, because the lock on
//! the other chain is timed against it.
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
use crate::relayer::policy::MAX_FREEZE_GRACE_BLOCKS;
use crate::settlement::domains::{SettlementTxContext, SettlementTxError};
use crate::settlement::registries::{Fact, FactId, FactKind};
use crate::tokenomics::pool_deposit::occupancy_floor;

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

/// Open swaps the hub holds in all. Every swap write hashes and walks the
/// whole book, and an address costs nothing, so the limit of one opener
/// bounds no table.
const MAX_OPEN_SWAPS: usize = 16_384;

/// The open swaps the book takes before a new one has to lock at least what
/// `occupancy_floor` asks.
const FREE_OPEN_SWAPS: usize = 1_024;

/// The swap id `opener` gets for `salt`.
#[must_use]
pub fn swap_id(opener: &Address, salt: &[u8; 32]) -> SwapId {
    hash_fields_bytes(&[b"BDLM_SWAP_ID_V1", opener.as_bytes(), salt])
}

/// This type is exposed for readers of the `payment` field(s) that carry it.
///
/// The payment the opener wants on the other chain.
///
/// It names where the payment stands, not only what it says: the value of a
/// slot alone would be met by the same bytes in any slot of the chain, one
/// the counterparty writes for itself included.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CounterPayment {
    /// A storage slot of `domain` holds a value.
    Slot {
        /// The domain the payment happens in.
        domain: DomainId,
        /// The slot (`binding_proof::slot_subject` of its key).
        subject: [u8; 32],
        /// The value (`binding_proof::slot_value_hash` of its bytes).
        value_hash: [u8; 32],
    },
    /// `emitter` emits an event of `domain` whose payload is
    /// `payment_digest` of this swap and `terms`.
    Event {
        /// The domain the payment happens in.
        domain: DomainId,
        /// The contract that takes the payment and speaks for it.
        emitter: Address,
        /// What the contract has to see before it emits the event, by hash.
        terms: [u8; 32],
    },
}

/// The payload of the event that pays the swap `id` under `terms`. It names
/// the swap, so a payment made for something else closes nothing.
#[must_use]
fn payment_digest(id: &SwapId, terms: &[u8; 32]) -> [u8; 32] {
    hash_fields_bytes(&[b"BDLM_SWAP_PAYMENT_V1", id, terms])
}

impl CounterPayment {
    /// The domain the payment happens in.
    #[must_use]
    pub const fn domain(&self) -> DomainId {
        match self {
            Self::Slot { domain, .. } | Self::Event { domain, .. } => *domain,
        }
    }

    /// Why the payment names nothing a fact could show.
    fn check(&self) -> Result<(), &'static str> {
        let named = match self {
            Self::Slot {
                subject,
                value_hash,
                ..
            } => *subject != [0u8; 32] && *value_hash != [0u8; 32],
            Self::Event { emitter, terms, .. } => {
                *emitter != Address::zero() && *terms != [0u8; 32]
            }
        };
        named
            .then_some(())
            .ok_or("a payment names a nonzero slot and value, or a nonzero emitter and terms")
    }

    /// Whether `fact` records this payment of the swap `id`. An event is
    /// opened by the event itself: the fact carries only its leaf hash.
    fn is_shown_by(&self, id: &SwapId, fact: &Fact, event: Option<&DomainEvent>) -> bool {
        if fact.domain != self.domain() {
            return false;
        }
        match self {
            Self::Slot {
                subject,
                value_hash,
                ..
            } => {
                fact.kind == FactKind::StorageSlot
                    && fact.subject == *subject
                    && fact.value_hash == *value_hash
            }
            Self::Event { emitter, terms, .. } => event.is_some_and(|event| {
                fact.kind == FactKind::Event
                    && event.leaf_hash() == fact.value_hash
                    && event.domain_id == fact.domain
                    && event.emitter == *emitter
                    && event.payload_hash == payment_digest(id, terms)
            }),
        }
    }

    fn row(&self) -> [u8; 32] {
        match self {
            Self::Slot {
                domain,
                subject,
                value_hash,
            } => hash_fields_bytes(&[
                b"BDLM_SWAP_PAYMENT_ROW_V1",
                b"slot",
                &domain.to_le_bytes(),
                subject,
                value_hash,
            ]),
            Self::Event {
                domain,
                emitter,
                terms,
            } => hash_fields_bytes(&[
                b"BDLM_SWAP_PAYMENT_ROW_V1",
                b"event",
                &domain.to_le_bytes(),
                emitter.as_bytes(),
                terms,
            ]),
        }
    }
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
    /// The payment fact, if the swap closes by the other chain's payment.
    pub payment: Option<CounterPayment>,
    /// The hub height from which the opener may take the BUD back.
    pub timeout_height: u64,
    /// The hub height it was opened at.
    pub opened_at: u64,
    /// The blocks before its end in which the payment's domain was frozen.
    pub frozen_blocks: u64,
}

impl Swap {
    /// The hub height from which the opener may take the BUD back, and before
    /// which the payment's fact closes the swap.
    const fn ends_at(&self) -> u64 {
        self.timeout_height.saturating_add(self.frozen_blocks)
    }

    fn row(&self, id: &SwapId) -> [u8; 32] {
        let lock = self.hash_lock.map_or([0u8; 33], |h| {
            let mut tagged = [1u8; 33];
            for (slot, byte) in tagged.iter_mut().skip(1).zip(h) {
                *slot = byte;
            }
            tagged
        });
        let payment = self.payment.map_or([0u8; 32], |p| p.row());
        hash_fields_bytes(&[
            b"BDLM_SWAP_ROW_V2",
            id,
            self.opener.as_bytes(),
            self.counterparty.as_bytes(),
            &self.amount.to_le_bytes(),
            &lock,
            &payment,
            &self.timeout_height.to_le_bytes(),
            &self.opened_at.to_le_bytes(),
            &self.frozen_blocks.to_le_bytes(),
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

    /// The open swap that waits for the slot `payment` names. An event names
    /// its own swap, so two swaps never wait for the same one.
    fn waiting_for(&self, payment: &CounterPayment) -> Option<&SwapId> {
        if !matches!(payment, CounterPayment::Slot { .. }) {
            return None;
        }
        self.open
            .iter()
            .find(|(_, swap)| swap.payment.as_ref() == Some(payment))
            .map(|(id, _)| id)
    }

    /// Whether the block `height` does not count for `swap`: it is open, and
    /// its payment could not be shown in that block.
    fn is_held(swap: &Swap, height: u64, frozen: &impl Fn(DomainId) -> bool) -> bool {
        height < swap.ends_at()
            && swap.frozen_blocks < MAX_FREEZE_GRACE_BLOCKS
            && swap.payment.is_some_and(|p| frozen(p.domain()))
    }

    /// Whether [`Self::hold`] would move the end of any swap.
    pub(crate) fn holds_any(&self, height: u64, frozen: impl Fn(DomainId) -> bool) -> bool {
        self.open
            .values()
            .any(|swap| Self::is_held(swap, height, &frozen))
    }

    /// Move the end of every swap whose payment stands on a frozen domain by
    /// the block `height` that ends now.
    pub(crate) fn hold(&mut self, height: u64, frozen: impl Fn(DomainId) -> bool) {
        for swap in self.open.values_mut() {
            if Self::is_held(swap, height, &frozen) {
                swap.frozen_blocks = swap.frozen_blocks.saturating_add(1);
            }
        }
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
    /// may send it; the counterparty is paid and the fact is used up.
    ClaimByFact {
        /// The swap.
        id: SwapId,
        /// The payment's fact.
        fact: FactId,
        /// The event behind the fact, for a payment named by its event.
        event: Option<Box<DomainEvent>>,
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
            if let Some(p) = payment {
                p.check().map_err(refused)?;
                let id = p.domain();
                let domain = state
                    .settlement
                    .domains
                    .get(id)
                    .ok_or_else(|| refused(format!("unknown payment domain {id}")))?;
                if !domain.is_active() || state.settlement.domain_frozen(id) {
                    return Err(refused(format!("payment domain {id} is not active")));
                }
                // The payment's fact closes one swap. Were a second one to
                // wait for the same slot, its opener could spend the fact on a
                // swap of one unit and take the first swap back at its
                // timeout, with the payment received.
                if let Some(other) = state.settlement.swaps.waiting_for(p) {
                    return Err(refused(format!(
                        "swap {} waits for this payment already",
                        hex::encode(other)
                    )));
                }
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
            let rows = state.settlement.swaps.open.len();
            if rows >= MAX_OPEN_SWAPS {
                return Err(refused(format!(
                    "the hub holds at most {MAX_OPEN_SWAPS} open swaps"
                )));
            }
            // A swap holds its opener's own money, so it needs no deposit
            // beside it: a book filling up takes only the larger ones.
            let floor = occupancy_floor(rows, FREE_OPEN_SWAPS, MAX_OPEN_SWAPS);
            if *amount < floor {
                return Err(refused(format!(
                    "the swap book is crowded: a new swap locks at least {floor} atoms"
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
                    timeout_height: *timeout_height,
                    opened_at: height,
                    frozen_blocks: 0,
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
            if height >= swap.ends_at() {
                return Err(refused("the swap timed out; only a refund closes it now"));
            }
            let record = state
                .settlement
                .usable_fact(fact, height)
                .map_err(|e| refused(e.to_string()))?;
            if !payment.is_shown_by(id, &record.fact, event.as_deref()) {
                return Err(refused("the fact records another payment"));
            }
            crate::settlement::hub_gate::admit_fact_consumption(state, record)
                .map_err(|e| refused(format!("the payment fact waits for hub finality: {e}")))?;
            // One payment closes one swap.
            state
                .settlement
                .consume_fact(fact, height)
                .map_err(|e| refused(e.to_string()))?;
            pay_out(state, id, swap.counterparty, swap.amount)
        }
        SwapTx::Refund { id } => {
            let swap = open_swap(state, id)?;
            if height < swap.ends_at() {
                return Err(refused(format!(
                    "the swap is refundable from height {}, now {height}",
                    swap.ends_at()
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

/// What the counterparty has to do on the other chain, as a wallet reads it.
fn payment_json(state: &AccountState, id: &SwapId, payment: &CounterPayment) -> serde_json::Value {
    let hex32 = |b: &[u8; 32]| format!("0x{}", hex::encode(b));
    let domain = payment.domain();
    let caip2 = state.settlement.domains.caip2_for_domain(domain);
    match payment {
        CounterPayment::Slot {
            subject,
            value_hash,
            ..
        } => serde_json::json!({
            "kind": "slot",
            "domain": domain,
            "caip2": caip2,
            "subject": hex32(subject),
            "valueHash": hex32(value_hash),
        }),
        CounterPayment::Event { emitter, terms, .. } => serde_json::json!({
            "kind": "event",
            "domain": domain,
            "caip2": caip2,
            "emitter": hex32(&emitter.0),
            "terms": hex32(terms),
            "payloadHash": hex32(&payment_digest(id, terms)),
        }),
    }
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
            "payment": swap.payment.map(|p| payment_json(state, id, &p)),
            "timeoutHeight": swap.timeout_height,
            "openedAt": swap.opened_at,
            "refundableFrom": swap.ends_at(),
            "refundable": state.current_block_height >= swap.ends_at(),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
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

    /// A state in which domain 3 is an outside chain and `alice` holds 100.
    fn with_a_payment_domain(alice: Address) -> AccountState {
        let mut state = funded(alice, 100);
        let domain = crate::domain::default_domain(
            3,
            crate::domain::types::ConsensusKind::PoW,
            DEV,
            crate::domain::types::BITCOIN_SPV_ADAPTER,
            6,
        );
        crate::settlement::domains::register_domain(&mut state, domain).unwrap();
        state
    }

    /// Record a fact of domain 3 as somebody's proof would.
    fn fact_of_domain_3(
        state: &mut AccountState,
        height: u64,
        (kind, subject): (FactKind, [u8; 32]),
        value_hash: [u8; 32],
    ) -> FactId {
        let fact = Fact {
            domain: 3,
            height,
            kind,
            subject,
            value_hash,
            finality_ref: [6u8; 32],
            guarantee: crate::consensus::universal_finality::FinalityGuarantee::settlement_hub(),
        };
        let id = fact.id();
        let prover = Address::from([3u8; 32]);
        state
            .settlement
            .facts
            .record(fact, prover, 100, None)
            .unwrap();
        id
    }

    #[test]
    fn the_other_chains_payment_closes_the_swap_by_itself_once() {
        use crate::settlement::binding_proof::{slot_subject, slot_value_hash};
        let alice = Address::from([1u8; 32]);
        let bob = Address::from([2u8; 32]);
        let mut state = with_a_payment_domain(alice);
        let value_hash = slot_value_hash(b"40 paid to alice");
        let payment = CounterPayment::Slot {
            domain: 3,
            subject: slot_subject(b"alice/invoice/1"),
            value_hash,
        };
        let id = open(&mut state, alice, bob, None, Some(payment)).unwrap();
        // The same bytes in a slot the counterparty writes for itself, and
        // another value in the right slot, are not the payment.
        let own_slot = (FactKind::StorageSlot, slot_subject(b"bob/anything"));
        let copied = fact_of_domain_3(&mut state, 7, own_slot, value_hash);
        let slot = (FactKind::StorageSlot, slot_subject(b"alice/invoice/1"));
        let short = fact_of_domain_3(&mut state, 7, slot, slot_value_hash(b"4 paid to alice"));
        let paid = fact_of_domain_3(&mut state, 8, slot, value_hash);
        // The payment is in: the opener cannot spend its fact on another swap
        // of theirs, or of a friend's, and wait for the refund.
        let stranger = Address::from([8u8; 32]);
        state.try_add_balance(&stranger, 1).unwrap();
        for opener in [alice, stranger] {
            let decoy = SwapTx::Open {
                salt: [1u8; 32],
                counterparty: Address::from([4u8; 32]),
                amount: 1,
                hash_lock: None,
                payment: Some(payment),
                timeout_height: 200,
            };
            let refused = execute_swap_tx(&mut state, &ctx(opener), &decoy)
                .expect_err("one open swap waits for a slot");
            assert!(refused.to_string().contains("already"), "{refused}");
        }
        let claim = |fact| SwapTx::ClaimByFact {
            id,
            fact,
            event: None,
        };
        for wrong in [copied, short] {
            let refused = execute_swap_tx(&mut state, &ctx(bob), &claim(wrong))
                .expect_err("another slot or value is no payment");
            assert!(refused.to_string().contains("another payment"), "{refused}");
        }
        assert_eq!(state.get_balance(&bob), 0);
        // A stranger closes it with the payment; the counterparty is paid.
        execute_swap_tx(&mut state, &ctx(stranger), &claim(paid)).unwrap();
        assert_eq!(state.get_balance(&bob), 40);
        assert!(state.settlement.facts.get(&paid).unwrap().consumed);
    }

    /// An event pays the swap its payload names, from the contract the
    /// opener named; a payment of the same terms for another swap does not.
    #[test]
    fn an_event_closes_only_the_swap_it_names() {
        use crate::cross_domain::DomainEventKind;
        let alice = Address::from([1u8; 32]);
        let bob = Address::from([2u8; 32]);
        let teller = Address::from([0xE1; 32]);
        let terms = [0x7E; 32];
        let mut state = with_a_payment_domain(alice);
        let payment = CounterPayment::Event {
            domain: 3,
            emitter: teller,
            terms,
        };
        let id = open(&mut state, alice, bob, None, Some(payment)).unwrap();
        let event = |domain_height, emitter, payload_hash| DomainEvent {
            domain_id: 3,
            domain_height,
            event_index: 4,
            kind: DomainEventKind::Custom(b"paid".to_vec()),
            emitter,
            message: None,
            payload_hash,
        };
        let paid = event(10, teller, payment_digest(&id, &terms));
        let fourth = crate::settlement::binding_proof::event_subject(4);
        let place = (FactKind::Event, fourth);
        for wrong in [
            event(7, bob, payment_digest(&id, &terms)),
            event(8, teller, payment_digest(&[9u8; 32], &terms)),
            event(9, teller, payment_digest(&id, &[1u8; 32])),
        ] {
            let height = wrong.domain_height;
            let fact = fact_of_domain_3(&mut state, height, place, wrong.leaf_hash());
            // Neither the event the fact records nor the one it does not.
            for shown in [Some(Box::new(wrong)), Some(Box::new(paid.clone())), None] {
                let claim = SwapTx::ClaimByFact {
                    id,
                    fact,
                    event: shown,
                };
                let refused = execute_swap_tx(&mut state, &ctx(bob), &claim)
                    .expect_err("this event pays something else");
                assert!(refused.to_string().contains("another payment"), "{refused}");
            }
        }
        let fact = fact_of_domain_3(&mut state, 10, place, paid.leaf_hash());
        let claim = SwapTx::ClaimByFact {
            id,
            fact,
            event: Some(Box::new(paid)),
        };
        execute_swap_tx(&mut state, &ctx(bob), &claim).unwrap();
        assert_eq!(state.get_balance(&bob), 40);
    }

    /// No fact of a frozen domain closes a swap, so the counterparty that
    /// had paid waited out the timeout before a shut door, and the opener took
    /// the BUD back with the payment received.
    #[test]
    fn a_freeze_of_the_payment_domain_does_not_run_the_swap_out() {
        use crate::settlement::binding_proof::{slot_subject, slot_value_hash};
        let alice = Address::from([1u8; 32]);
        let bob = Address::from([2u8; 32]);
        let secret = vec![7u8; 32];
        let lock: [u8; 32] = Sha256::digest(&secret).into();
        let mut state = with_a_payment_domain(alice);
        let subject = slot_subject(b"alice/invoice/1");
        let value_hash = slot_value_hash(b"40 paid to alice");
        let payment = CounterPayment::Slot {
            domain: 3,
            subject,
            value_hash,
        };
        let id = open(&mut state, alice, bob, Some(lock), Some(payment)).unwrap();
        let place = (FactKind::StorageSlot, subject);
        let fact = fact_of_domain_3(&mut state, 8, place, value_hash);
        let end_blocks = |state: &mut AccountState, from: u64, to: u64| {
            for height in from..to {
                state.settlement.on_block_end(height);
            }
            state.current_block_height = to;
        };
        end_blocks(&mut state, 100, 190);
        let opened = state.settlement.root();
        crate::settlement::domains::freeze_domain(&mut state, 3, "a rival block".into());
        end_blocks(&mut state, 190, 300);
        assert_ne!(state.settlement.root(), opened);
        let claim = SwapTx::ClaimByFact {
            id,
            fact,
            event: None,
        };
        let refused = execute_swap_tx(&mut state, &ctx(bob), &claim)
            .expect_err("a frozen domain shows no payment");
        assert!(refused.to_string().contains("frozen"), "{refused}");
        // The secret keeps the time the lock on the other chain was set by.
        let late = execute_swap_tx(&mut state, &ctx(bob), &SwapTx::Claim { id, secret })
            .expect_err("the secret ran out at 200");
        assert!(late.to_string().contains("timed out"), "{late}");
        let refused = execute_swap_tx(&mut state, &ctx(alice), &SwapTx::Refund { id })
            .expect_err("ten blocks are left to show the payment");
        assert!(refused.to_string().contains("310"), "{refused}");
        let vote = crate::core::account::PendingDomainUnfreeze {
            domain_id: 3,
            expected_validator_set_hash: [0; 32],
            justification_hash: [1; 32],
        };
        let thawed = crate::settlement::domains::apply_domain_unfreezes(&mut state, &[vote]);
        assert_eq!(thawed, [3]);
        end_blocks(&mut state, 300, 309);
        let mut unpaid = state.clone();
        execute_swap_tx(&mut state, &ctx(bob), &claim).unwrap();
        assert_eq!(state.get_balance(&bob), 40);
        // Nobody shows it: the opener has the BUD back at the moved end.
        end_blocks(&mut unpaid, 309, 310);
        assert!(execute_swap_tx(&mut unpaid, &ctx(bob), &claim).is_err());
        execute_swap_tx(&mut unpaid, &ctx(alice), &SwapTx::Refund { id }).unwrap();
        assert_eq!(unpaid.get_balance(&alice), 100);
    }

    /// A domain that never thaws does not hold the opener's BUD for good.
    #[test]
    fn a_domain_that_stays_frozen_holds_a_swap_for_a_bounded_time() {
        let alice = Address::from([1u8; 32]);
        let bob = Address::from([2u8; 32]);
        let mut state = with_a_payment_domain(alice);
        let payment = CounterPayment::Event {
            domain: 3,
            emitter: Address::from([0xE1; 32]),
            terms: [0x7E; 32],
        };
        let id = open(&mut state, alice, bob, None, Some(payment)).unwrap();
        crate::settlement::domains::freeze_domain(&mut state, 3, "a rival block".into());
        let last = 200 + MAX_FREEZE_GRACE_BLOCKS;
        for height in 100..last {
            state.settlement.on_block_end(height);
        }
        let refund = SwapTx::Refund { id };
        state.current_block_height = last - 1;
        assert!(execute_swap_tx(&mut state, &ctx(alice), &refund).is_err());
        state.current_block_height = last;
        execute_swap_tx(&mut state, &ctx(alice), &refund).unwrap();
        assert_eq!(state.get_balance(&alice), 100);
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
            Some(CounterPayment::Slot {
                domain: 3,
                subject: [1u8; 32],
                value_hash: [1u8; 32],
            }),
        );
        assert!(unknown_domain.is_err());
        for nothing in [
            CounterPayment::Slot {
                domain: 3,
                subject: [0u8; 32],
                value_hash: [1u8; 32],
            },
            CounterPayment::Event {
                domain: 3,
                emitter: Address::zero(),
                terms: [1u8; 32],
            },
        ] {
            assert!(nothing.check().is_err());
        }
        assert!(rich.settlement.swaps.is_empty());
        assert_eq!(rich.get_balance(&alice), 100);
    }

    /// Sixty-four open swaps an opener bound no table when addresses cost
    /// nothing: swaps of one atom held for a million blocks made every later
    /// swap write hash and walk them all.
    #[test]
    fn a_filling_book_takes_no_dust_and_a_full_one_no_swap() {
        let alice = Address::from([1u8; 32]);
        let bob = Address::from([2u8; 32]);
        let mut state = funded(alice, 1_000_000_000);
        let fill = |state: &mut AccountState, rows: usize| {
            for n in state.settlement.swaps.open.len()..rows {
                let mut id = [0xAA; 32];
                id[..8].copy_from_slice(&(n as u64).to_be_bytes());
                state.settlement.swaps.open.insert(
                    id,
                    Swap {
                        opener: Address::from(id),
                        counterparty: bob,
                        amount: 1,
                        hash_lock: Some([1u8; 32]),
                        payment: None,
                        timeout_height: 200,
                        opened_at: 100,
                        frozen_blocks: 0,
                    },
                );
            }
        };
        let open_for = |state: &mut AccountState, salt: u8, amount: u64| {
            execute_swap_tx(
                state,
                &ctx(alice),
                &SwapTx::Open {
                    salt: [salt; 32],
                    counterparty: bob,
                    amount,
                    hash_lock: Some([1u8; 32]),
                    payment: None,
                    timeout_height: 200,
                },
            )
            .map_err(|e| e.to_string())
        };
        fill(&mut state, FREE_OPEN_SWAPS - 1);
        open_for(&mut state, 1, 1).unwrap();
        let floor = occupancy_floor(FREE_OPEN_SWAPS, FREE_OPEN_SWAPS, MAX_OPEN_SWAPS);
        assert!(floor > 1);
        let before = state.get_balance(&alice);
        let dust = open_for(&mut state, 2, floor - 1).unwrap_err();
        assert!(dust.contains("crowded"), "{dust}");
        assert_eq!(state.get_balance(&alice), before);
        open_for(&mut state, 2, floor).unwrap();
        fill(&mut state, MAX_OPEN_SWAPS - 1);
        let last = occupancy_floor(MAX_OPEN_SWAPS - 1, FREE_OPEN_SWAPS, MAX_OPEN_SWAPS);
        assert!(open_for(&mut state, 3, last - 1).is_err());
        open_for(&mut state, 3, last).unwrap();
        let full = open_for(&mut state, 4, last).unwrap_err();
        assert!(full.contains("at most"), "{full}");
        // A swap that closes makes room again.
        state.current_block_height = 200;
        let id = swap_id(&alice, &[3u8; 32]);
        execute_swap_tx(&mut state, &ctx(bob), &SwapTx::Refund { id }).unwrap();
        assert_eq!(state.settlement.swaps.open.len(), MAX_OPEN_SWAPS - 1);
    }
}
