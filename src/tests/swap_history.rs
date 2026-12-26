//! A long random history of swaps and outbound messages with one outside
//! chain: payments made, made for something else, shown late or twice,
//! messages taken in or left out, secrets told at the last block, and the
//! chain freezing and coming back meanwhile. A ledger kept beside the state
//! says who is paid, and each lock ends once and for its own reason.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use crate::consensus::universal_finality::FinalityGuarantee;
use crate::core::account::{AccountState, PendingDomainUnfreeze};
use crate::core::address::Address;
use crate::core::transaction::ExternalChain;
use crate::domain::types::ConsensusKind;
use crate::relayer::policy::MAX_FREEZE_GRACE_BLOCKS;
use crate::settlement::binding_proof::{slot_subject, slot_value_hash};
use crate::settlement::domains::{
    apply_domain_unfreezes, execute_settlement_tx, freeze_domain, SettlementTx, SettlementTxContext,
};
use crate::settlement::outbox::{OutboundMessage, OutboxTx};
use crate::settlement::registries::{Fact, FactId, FactKind, FACT_TTL_BLOCKS};
use crate::settlement::swap::{swap_id, CounterPayment, SwapId, SwapTx};

const CHAIN: u32 = ExternalChain::Ethereum.domain_id();
const PEOPLE: u64 = 4;

struct Dice(u64);

impl Dice {
    fn roll(&mut self, below: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % below.max(1)
    }

    fn index(&mut self, len: usize) -> usize {
        self.roll(len as u64) as usize
    }
}

/// A swap as its two sides see it.
struct Deal {
    id: SwapId,
    opener: Address,
    counterparty: Address,
    amount: u64,
    secret: Option<[u8; 32]>,
    /// The slot the payment is made in.
    invoice: Option<[u8; 32]>,
    timeout: u64,
    frozen_blocks: u64,
}

/// A message in flight.
struct Letter {
    message: OutboundMessage,
}

/// A fact somebody showed: the slot, what it held, where and when.
#[derive(Clone, Copy)]
struct Shown {
    fact: FactId,
    subject: [u8; 32],
    value: [u8; 32],
    chain_height: u64,
    at: u64,
    used: bool,
}

struct Story {
    state: AccountState,
    dice: Dice,
    height: u64,
    chain_height: u64,
    frozen: bool,
    made: u64,
    ledger: BTreeMap<Address, u64>,
    deals: Vec<Deal>,
    letters: Vec<Letter>,
    shown: Vec<Shown>,
    counts: BTreeMap<&'static str, usize>,
}

fn person(n: u64) -> Address {
    Address([1 + n as u8; 32])
}

fn paid() -> [u8; 32] {
    slot_value_hash(b"paid")
}

fn inbox(sequence: u64) -> [u8; 32] {
    let mut key = b"bdlm/inbox/".to_vec();
    key.extend_from_slice(&sequence.to_be_bytes());
    slot_subject(&key)
}

/// A fact that shows the payment `invoice` asks for.
fn known_paid(shown: &[Shown], invoice: Option<[u8; 32]>) -> Option<Shown> {
    let pays = |s: &&Shown| Some(s.subject) == invoice && s.value == paid();
    shown.iter().rev().find(pays).copied()
}

impl Story {
    fn new(seed: u64) -> Self {
        let mut state = AccountState::new();
        let adapter = crate::domain::POW_HEADER_CHAIN_ADAPTER;
        let chain_id = ExternalChain::Ethereum.canonical_chain_id();
        let domain = crate::domain::default_domain(CHAIN, ConsensusKind::PoW, chain_id, adapter, 6);
        state.settlement.domains.register(domain).expect("domain");
        let mut ledger = BTreeMap::new();
        for n in 0..PEOPLE {
            state.add_balance(&person(n), 10_000_000);
            ledger.insert(person(n), 10_000_000);
        }
        state.current_block_height = 1;
        Self {
            state,
            dice: Dice(seed | 1),
            height: 1,
            chain_height: 1,
            frozen: false,
            made: 0,
            ledger,
            deals: Vec::new(),
            letters: Vec::new(),
            shown: Vec::new(),
            counts: BTreeMap::new(),
        }
    }

    /// Send `tx` and hold the hub to what the parties expect of it.
    fn send(&mut self, sender: Address, tx: &SettlementTx, expected: bool, name: &'static str) {
        let before = self.state.settlement.root();
        let ctx = SettlementTxContext {
            sender,
            chain_id: 45_262,
            fee: 0,
            bls: crate::cross_domain::external::IntakeState::production_bls,
        };
        let done = execute_settlement_tx(&mut self.state, &ctx, tx);
        assert_eq!(
            done.is_ok(),
            expected,
            "{name} at {}: {done:?}",
            self.height
        );
        if !expected {
            assert_eq!(self.state.settlement.root(), before, "{name}");
        }
        let name = if expected { name } else { "a refusal" };
        *self.counts.entry(name).or_default() += 1;
    }

    fn swap(&mut self, tx: SwapTx, expected: bool, name: &'static str) {
        let sender = person(self.dice.roll(PEOPLE));
        self.send(sender, &SettlementTx::Swap(Box::new(tx)), expected, name);
    }

    fn post(&mut self, tx: OutboxTx, expected: bool, name: &'static str) {
        let sender = person(self.dice.roll(PEOPLE));
        self.send(sender, &SettlementTx::Outbox(Box::new(tx)), expected, name);
    }

    fn pay(&mut self, who: Address, amount: u64) {
        *self.ledger.get_mut(&who).expect("a person") += amount;
    }

    fn number(&mut self) -> [u8; 32] {
        self.made += 1;
        let mut bytes = [0x5A; 32];
        bytes[..8].copy_from_slice(&self.made.to_le_bytes());
        bytes
    }

    fn open(&mut self) {
        let from = self.dice.roll(PEOPLE);
        let to = (from + 1 + self.dice.roll(PEOPLE - 1)) % PEOPLE;
        let (opener, counterparty) = (person(from), person(to));
        let salt = self.number();
        let kind = self.dice.roll(3);
        let secret = (kind != 0).then(|| self.number());
        let invoice = (kind != 1).then(|| slot_subject(&self.number()));
        let amount = 1 + self.dice.roll(1_000);
        let timeout = self.height + 10 + self.dice.roll(200);
        let tx = SwapTx::Open {
            salt,
            counterparty,
            amount,
            hash_lock: secret.map(|secret| Sha256::digest(secret).into()),
            payment: invoice.map(|subject| CounterPayment::Slot {
                domain: CHAIN,
                subject,
                value_hash: paid(),
            }),
            timeout_height: timeout,
        };
        let expected = invoice.is_none() || !self.frozen;
        let tx = SettlementTx::Swap(Box::new(tx));
        self.send(opener, &tx, expected, "a swap");
        if expected {
            *self.ledger.get_mut(&opener).expect("a person") -= amount;
            self.deals.push(Deal {
                id: swap_id(&opener, &salt),
                opener,
                counterparty,
                amount,
                secret,
                invoice,
                timeout,
                frozen_blocks: 0,
            });
        }
    }

    /// Somebody proves what a slot of the chain holds at its newest block.
    fn show(&mut self) {
        let letter = self.letters.get(self.dice.index(self.letters.len()));
        let deal = self.deals.get(self.dice.index(self.deals.len()));
        let (subject, value) = match (self.dice.roll(7), deal, letter) {
            (0, Some(deal), _) => {
                let Some(invoice) = deal.invoice else {
                    return;
                };
                (invoice, slot_value_hash(b"half of it"))
            }
            (4.., Some(deal), _) => {
                let Some(invoice) = deal.invoice else {
                    return;
                };
                (invoice, paid())
            }
            (2, _, Some(letter)) => (
                inbox(letter.message.sequence),
                slot_value_hash(&letter.message.digest()),
            ),
            (1 | 3, _, Some(letter)) => (inbox(letter.message.sequence), slot_value_hash(&[])),
            _ => return,
        };
        self.chain_height += 1;
        let fact = Fact {
            domain: CHAIN,
            height: self.chain_height,
            kind: FactKind::StorageSlot,
            subject,
            value_hash: value,
            finality_ref: [6; 32],
            guarantee: FinalityGuarantee::settlement_hub(),
        };
        self.shown.push(Shown {
            fact: fact.id(),
            subject,
            value,
            chain_height: self.chain_height,
            at: self.height,
            used: false,
        });
        let facts = &mut self.state.settlement.facts;
        facts
            .record(fact, person(9), self.height, None)
            .expect("a new height of the chain");
    }

    /// Whether the hub takes the word of `shown` now.
    fn stands(&self, shown: &Shown) -> bool {
        !self.frozen && self.height < shown.at + FACT_TTL_BLOCKS
    }

    fn close_swap(&mut self) {
        if self.deals.is_empty() {
            return;
        }
        let at = self.dice.index(self.deals.len());
        let deal = &self.deals[at];
        let (id, amount) = (deal.id, deal.amount);
        let ends = deal.timeout + deal.frozen_blocks;
        match self.dice.roll(3) {
            0 => {
                let secret = if self.dice.roll(4) == 0 {
                    None
                } else {
                    self.deals[at].secret
                };
                let due = secret.is_some() && self.height < self.deals[at].timeout;
                let secret = secret.unwrap_or([0xBD; 32]).to_vec();
                self.swap(SwapTx::Claim { id, secret }, due, "a secret told");
                if due {
                    let deal = self.deals.swap_remove(at);
                    self.pay(deal.counterparty, amount);
                }
            }
            1 => {
                let invoice = deal.invoice;
                // The one that shows the payment, or whichever is newest.
                let paying = known_paid(&self.shown, invoice);
                let mut newest = self.shown.iter().rev();
                let newest = newest.find(|s| Some(s.subject) == invoice).copied();
                let known = if self.dice.roll(4) == 0 {
                    newest
                } else {
                    paying.or(newest)
                };
                let Some(shown) = known else {
                    return;
                };
                let due = shown.value == paid()
                    && !shown.used
                    && self.stands(&shown)
                    && self.height < ends;
                let late = self.height >= self.deals[at].timeout;
                let tx = SwapTx::ClaimByFact {
                    id,
                    fact: shown.fact,
                    event: None,
                };
                let name = if late {
                    "a payment shown in the blocks a freeze gave back"
                } else {
                    "a payment shown"
                };
                self.swap(tx, due, name);
                if due {
                    let deal = self.deals.swap_remove(at);
                    self.pay(deal.counterparty, amount);
                    let used = self.shown.iter_mut().find(|s| s.fact == shown.fact);
                    used.expect("shown").used = true;
                }
            }
            _ => {
                let due = self.height >= ends;
                self.swap(SwapTx::Refund { id }, due, "a swap taken back");
                if due {
                    let deal = self.deals.swap_remove(at);
                    self.pay(deal.opener, amount);
                }
            }
        }
    }

    fn write(&mut self) {
        let (from, to) = (self.dice.roll(PEOPLE), self.dice.roll(PEOPLE));
        let sender = person(from);
        let value = self.dice.roll(1_000);
        let payload_hash = self.number();
        let deadline = self.chain_height + 1 + self.dice.roll(40);
        let sequence = self.counts.get("a message").copied().unwrap_or(0) as u64;
        let tx = OutboxTx::Send {
            target: CHAIN,
            payload_hash,
            value,
            beneficiary: person(to),
            deadline_target_height: deadline,
        };
        let expected = !self.frozen;
        let tx = SettlementTx::Outbox(Box::new(tx));
        self.send(sender, &tx, expected, "a message");
        if expected {
            *self.ledger.get_mut(&sender).expect("a person") -= value;
            let held = self.state.settlement.outbox.get(CHAIN, sequence);
            let message = held.expect("the next sequence").clone();
            assert_eq!((message.value, message.sent_at), (value, self.height));
            self.letters.push(Letter { message });
        }
    }

    fn close_letter(&mut self) {
        if self.letters.is_empty() {
            return;
        }
        let at = self.dice.index(self.letters.len());
        let message = self.letters[at].message.clone();
        let (target, sequence) = (CHAIN, message.sequence);
        let known = self.shown.iter().rev();
        let mut known = known.filter(|shown| shown.subject == inbox(sequence));
        let shown = known.next().copied();
        let payee = match (self.dice.roll(3), shown) {
            (0, Some(shown)) => {
                let taken_in = slot_value_hash(&message.digest());
                let due = shown.value == taken_in && self.stands(&shown);
                let fact = shown.fact;
                let tx = OutboxTx::ConfirmDelivery {
                    target,
                    sequence,
                    fact,
                };
                self.post(tx, due, "a delivery");
                due.then_some(message.beneficiary)
            }
            (1, Some(shown)) => {
                let due = shown.value == slot_value_hash(&[])
                    && shown.chain_height > message.deadline_target_height
                    && self.stands(&shown);
                let fact = shown.fact;
                let tx = OutboxTx::RefundByAbsence {
                    target,
                    sequence,
                    fact,
                };
                self.post(tx, due, "an absence");
                due.then_some(message.sender)
            }
            _ => {
                let due = self.height >= message.sent_at + 2 * FACT_TTL_BLOCKS;
                let tx = OutboxTx::Refund { target, sequence };
                self.post(tx, due, "a message given up");
                due.then_some(message.sender)
            }
        };
        if let Some(payee) = payee {
            self.letters.swap_remove(at);
            self.pay(payee, message.value);
        }
    }

    fn trouble(&mut self) {
        if self.frozen {
            let vote = PendingDomainUnfreeze {
                domain_id: CHAIN,
                expected_validator_set_hash: [0; 32],
                justification_hash: [1; 32],
            };
            assert_eq!(apply_domain_unfreezes(&mut self.state, &[vote]), [CHAIN]);
        } else {
            freeze_domain(&mut self.state, CHAIN, "a rival block".into());
        }
        self.frozen = !self.frozen;
    }

    fn pass(&mut self, blocks: u64) {
        for _ in 0..blocks {
            self.state.settlement.on_block_end(self.height);
            for deal in self.deals.iter_mut().filter(|_| self.frozen) {
                if deal.invoice.is_some() && self.height < deal.timeout + deal.frozen_blocks {
                    assert!(deal.frozen_blocks < MAX_FREEZE_GRACE_BLOCKS);
                    deal.frozen_blocks += 1;
                }
            }
            self.height += 1;
        }
        self.state.current_block_height = self.height;
    }

    fn step(&mut self) {
        match self.dice.roll(24) {
            0..=2 if self.deals.len() < 12 => self.open(),
            3..=8 => self.show(),
            9..=13 => self.close_swap(),
            14 | 15 if self.letters.len() < 20 => self.write(),
            16..=18 => self.close_letter(),
            19 if self.frozen || self.dice.roll(3) == 0 => self.trouble(),
            20 if !self.frozen && self.dice.roll(60) == 0 => {
                // Most of a fact's life goes by at once.
                self.height += FACT_TTL_BLOCKS - 100;
                self.pass(1);
            }
            _ => {
                let blocks = 1 + self.dice.roll(12);
                self.pass(blocks);
            }
        }
        self.check();
    }

    fn check(&self) {
        for (who, amount) in &self.ledger {
            assert_eq!(self.state.get_balance(who), *amount, "{who}");
        }
        let settlement = &self.state.settlement;
        let locked: u64 = self.deals.iter().map(|deal| deal.amount).sum();
        assert_eq!(settlement.swaps.total_escrowed_supply(), locked.into());
        let carried: u64 = self.letters.iter().map(|l| l.message.value).sum();
        assert_eq!(settlement.outbox.total_escrowed_supply(), carried.into());
    }
}

#[test]
fn a_random_history_of_swaps_and_messages_pays_each_lock_once() {
    let steps: u32 = std::env::var("HISTORY_STEPS")
        .ok()
        .and_then(|steps| steps.parse().ok())
        .unwrap_or(6_000);
    let mut counts = BTreeMap::<&'static str, usize>::new();
    for seed in 1..=8u64 {
        let mut story =
            Story::new(super::random_history::salt() ^ seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        for _ in 0..steps {
            story.step();
        }
        for (name, n) in story.counts {
            *counts.entry(name).or_default() += n;
        }
    }
    println!("{counts:#?}");
    for name in [
        "a swap",
        "a secret told",
        "a payment shown",
        "a payment shown in the blocks a freeze gave back",
        "a swap taken back",
        "a message",
        "a delivery",
        "an absence",
        "a message given up",
        "a refusal",
    ] {
        let n = counts.get(name).copied().unwrap_or(0);
        assert!(n >= 10, "{name}: {n} times only");
    }
}
