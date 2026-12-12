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
//!   chain: its domain and the value hash of the fact that records it (an
//!   event or a storage slot of that domain, proven once into the Fact
//!   Ledger by anyone). Once that fact is live the swap pays the
//!   counterparty; nobody signs for it and nobody can stop it. The fact is
//!   used up, so one payment closes one swap.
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
/// The payment the opener wants on the other chain: a fact of `domain`
/// whose value hash is `value_hash`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterPayment {
    /// The domain the payment happens in.
    pub domain: DomainId,
    /// The value hash its fact carries.
    pub value_hash: [u8; 32],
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
        let payment = self.payment.map_or([0u8; 37], |p| {
            let mut tagged = [1u8; 37];
            let bytes = p.domain.to_le_bytes().into_iter().chain(p.value_hash);
            for (slot, byte) in tagged.iter_mut().skip(1).zip(bytes) {
                *slot = byte;
            }
            tagged
        });
        hash_fields_bytes(&[
            b"BDLM_SWAP_ROW_V1",
            id,
            self.opener.as_bytes(),
            self.counterparty.as_bytes(),
            &self.amount.to_le_bytes(),
            &lock,
            &payment,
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
                if p.value_hash == [0u8; 32] {
                    return Err(refused("a payment fact names a nonzero value hash"));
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
        SwapTx::ClaimByFact { id, fact } => {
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
            if record.fact.domain != payment.domain || record.fact.value_hash != payment.value_hash
            {
                return Err(refused("the fact records another payment"));
            }
            if !matches!(
                record.fact.kind,
                FactKind::Transaction | FactKind::Event | FactKind::StorageSlot
            ) {
                return Err(refused(format!(
                    "a {:?} fact does not record a payment",
                    record.fact.kind
                )));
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
                "valueHash": hex32(&p.value_hash),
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

    #[test]
    fn the_other_chains_payment_closes_the_swap_by_itself_once() {
        let alice = Address::from([1u8; 32]);
        let bob = Address::from([2u8; 32]);
        let mut state = funded(alice, 100);
        let domain = crate::domain::plugin::default_domain(
            3,
            crate::domain::types::ConsensusKind::PoW,
            DEV,
            crate::domain::types::BITCOIN_SPV_ADAPTER,
            6,
        );
        crate::settlement::domains::register_domain(&mut state, domain).unwrap();
        let fact = Fact {
            domain: 3,
            height: 812_000,
            kind: FactKind::Event,
            subject: [4u8; 32],
            value_hash: [5u8; 32],
            finality_ref: [6u8; 32],
            guarantee: crate::consensus::universal_finality::FinalityGuarantee::settlement_hub(),
        };
        let fact_id = fact.id();
        state
            .settlement
            .facts
            .record(fact, Address::from([3u8; 32]), 100, None)
            .unwrap();
        let payment = CounterPayment {
            domain: 3,
            value_hash: [5u8; 32],
        };
        let id = open(&mut state, alice, bob, None, Some(payment)).unwrap();
        // A fact of another value does not close it.
        let other = CounterPayment {
            domain: 3,
            value_hash: [6u8; 32],
        };
        let other_id = {
            let salt = [10u8; 32];
            execute_swap_tx(
                &mut state,
                &ctx(alice),
                &SwapTx::Open {
                    salt,
                    counterparty: bob,
                    amount: 10,
                    hash_lock: None,
                    payment: Some(other),
                    timeout_height: 200,
                },
            )
            .unwrap();
            swap_id(&alice, &salt)
        };
        assert!(execute_swap_tx(
            &mut state,
            &ctx(bob),
            &SwapTx::ClaimByFact {
                id: other_id,
                fact: fact_id,
            },
        )
        .is_err());
        // A stranger closes the right one; the counterparty is paid.
        let stranger = Address::from([8u8; 32]);
        execute_swap_tx(
            &mut state,
            &ctx(stranger),
            &SwapTx::ClaimByFact { id, fact: fact_id },
        )
        .unwrap();
        assert_eq!(state.get_balance(&bob), 40);
        assert!(state.settlement.facts.get(&fact_id).unwrap().consumed);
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
                domain: 3,
                value_hash: [1u8; 32],
            }),
        );
        assert!(unknown_domain.is_err());
        assert!(rich.settlement.swaps.is_empty());
        assert_eq!(rich.get_balance(&alice), 100);
    }
}
