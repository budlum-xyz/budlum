//! A long random history of awarded work: owners lock money for calls and
//! transfers on two other chains, solvers bid, win, deliver in time, late or
//! never, while the chains fall silent, are frozen and come back. A ledger
//! kept beside the state says who holds what after every step, and which
//! solver answers with its bond: one that had every block its award promised
//! it at an open door, and did not deliver.

use std::collections::{BTreeMap, BTreeSet};

use crate::core::account::{AccountState, PendingDomainUnfreeze};
use crate::core::address::Address;
use crate::core::transaction::{ExternalChain, RelayerExternalResult};
use crate::cross_domain::message::{CrossDomainMessage, CrossDomainMessageParams, MessageKind};
use crate::domain::types::{ConsensusKind, DomainCommitment};
use crate::registry::role::roles::RELAYER;
use crate::relayer::policy::{INTENT_EXECUTED_KIND, MAX_FREEZE_GRACE_BLOCKS};
use crate::relayer::{PolicyEnvelope, RelayerActionKind, RelayerIntentTx, SolverBid, UserIntent};
use crate::settlement::app_binding::{self as binding, AppBindingTx};
use crate::settlement::domains::{
    apply_domain_unfreezes, execute_settlement_tx, freeze_domain, SettlementTx, SettlementTxContext,
};
use crate::settlement::finality_gate::{enforce_sentry_circuit_clear, ValueGate};

const CHAIN_ID: u64 = 45262;
const CHAINS: [ExternalChain; 2] = [ExternalChain::Ethereum, ExternalChain::Avalanche];
const OPERATOR: Address = Address([0xEE; 32]);
const EMITTER: Address = Address([0xED; 32]);
const EXECUTOR: [u8; 20] = [0xCD; 20];
const ORIGIN_APP: [u8; 20] = [0xAB; 20];
const RELAY_PAYLOAD: [u8; 32] = [0x51; 32];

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Door {
    App,
    Relay,
}

/// The promise a solver was given with its award.
#[derive(Debug, Clone, Copy)]
struct Award {
    solver: Address,
    /// The blocks of its window that were left.
    promised: u64,
    /// The blocks since the award in which the door stood open.
    open_blocks: u64,
}

/// An intent as its owner and its solver see it.
struct Known {
    door: Door,
    id: [u8; 32],
    /// The chain of the delivery first.
    domains: Vec<u32>,
    owner: Address,
    locked: u64,
    service_price: u64,
    deadline: u64,
    closed_blocks: u64,
    /// What each solver asks, and the last block of its offer.
    bids: BTreeMap<Address, (u64, u64)>,
    award: Option<Award>,
}

impl Known {
    fn grace(&self) -> u64 {
        self.closed_blocks.min(MAX_FREEZE_GRACE_BLOCKS)
    }

    fn overdue(&self, height: u64) -> bool {
        let last = self.deadline + self.grace();
        match self.door {
            Door::App => height > last,
            Door::Relay => height >= last,
        }
    }
}

struct Story {
    state: AccountState,
    dice: Dice,
    height: u64,
    secs: u64,
    tips: BTreeMap<u32, u64>,
    ledger: BTreeMap<Address, u64>,
    solvers: Vec<Address>,
    punished: BTreeSet<Address>,
    open: Vec<Known>,
    made: u64,
    counts: BTreeMap<&'static str, usize>,
}

fn owner(n: u64) -> Address {
    Address([1 + n as u8; 32])
}

fn numbered(n: u64, tag: u8) -> [u8; 32] {
    let mut bytes = [tag; 32];
    bytes[..8].copy_from_slice(&n.to_le_bytes());
    bytes
}

fn commitment(domain_id: u32, domain_height: u64) -> DomainCommitment {
    DomainCommitment {
        domain_id,
        domain_height,
        domain_block_hash: numbered(domain_height, domain_id as u8),
        parent_domain_block_hash: [0; 32],
        state_root: numbered(domain_height, 0xB1),
        tx_root: [0xC1; 32],
        event_root: [0xE5; 32],
        finality_proof_hash: [0xD1; 32],
        consensus_kind: ConsensusKind::PoW,
        validator_set_hash: [0; 32],
        timestamp_ms: 1_000,
        sequence: domain_height,
        producer: None,
        state_updates: BTreeMap::new(),
        hub_echo: None,
        echo_opening: None,
        delivered: Vec::new(),
    }
}

impl Story {
    fn new(seed: u64) -> Self {
        let mut story = Self {
            state: AccountState::new(),
            dice: Dice(seed | 1),
            height: 1,
            secs: 1_000,
            tips: BTreeMap::new(),
            ledger: BTreeMap::new(),
            solvers: Vec::new(),
            punished: BTreeSet::new(),
            open: Vec::new(),
            made: 0,
            counts: BTreeMap::new(),
        };
        for chain in CHAINS {
            let id = chain.domain_id();
            let adapter = crate::domain::POW_HEADER_CHAIN_ADAPTER;
            let mut domain =
                crate::domain::default_domain(id, ConsensusKind::PoW, 7_000, adapter, 6);
            domain.operator = Some(OPERATOR);
            domain.bridge_enabled = true;
            story.state.settlement.domains.register(domain).unwrap();
            crate::cross_domain::bridge_tx::install_test_ceiling(&mut story.state, id);
            story.progress(id);
            let executor = AppBindingTx::SetExecutor {
                domain_key: id,
                executor: EXECUTOR.to_vec(),
            };
            let register = AppBindingTx::Register {
                domain_key: id,
                origin_app: ORIGIN_APP.to_vec(),
                manifest_hash: [0x11; 32],
            };
            story.state.add_balance(&OPERATOR, 1_000_000);
            for tx in [executor, register] {
                story.app(OPERATOR, tx).expect("an application");
            }
            let app = binding::app_binding_id(id, &ORIGIN_APP);
            story.ledger.insert(binding::mirror_account(app), 0);
        }
        for n in 0..3 {
            story.state.add_balance(&owner(n), 100_000_000);
            story.ledger.insert(owner(n), 100_000_000);
        }
        for _ in 0..3 {
            story.solver();
        }
        story.state.current_block_height = 1;
        story.state.refresh_consensus_sentry(story.secs);
        story
    }

    /// A new solver with a whole bond.
    fn solver(&mut self) {
        self.made += 1;
        let solver = Address(numbered(self.made, 0x50));
        let stake = self.state.registry.params().min_stake;
        let registry = &mut self.state.registry;
        registry.register(solver, RELAYER, stake, 0).unwrap();
        self.solvers.push(solver);
        self.ledger.insert(solver, 0);
    }

    /// The domain finalizes one more block.
    fn progress(&mut self, id: u32) {
        let tip = self.tips.entry(id).or_default();
        *tip += 1;
        let tip = commitment(id, *tip);
        let row = self.state.settlement.domains.get_mut(id).unwrap();
        row.last_committed_height = tip.domain_height;
        row.last_committed_hash = tip.domain_block_hash;
        let commitments = &mut self.state.settlement.commitments;
        commitments.insert_at_height(tip, self.height).unwrap();
    }

    fn send(&mut self, sender: Address, tx: &SettlementTx) -> Result<(), String> {
        let ctx = SettlementTxContext {
            sender,
            chain_id: CHAIN_ID,
            fee: 0,
            bls: crate::cross_domain::external::IntakeState::production_bls,
        };
        execute_settlement_tx(&mut self.state, &ctx, tx).map_err(|e| e.to_string())
    }

    fn app(&mut self, sender: Address, tx: AppBindingTx) -> Result<(), String> {
        self.send(sender, &SettlementTx::AppBinding(Box::new(tx)))
    }

    fn relay(&mut self, sender: Address, tx: RelayerIntentTx) -> Result<(), String> {
        self.send(sender, &SettlementTx::RelayerIntent(Box::new(tx)))
    }

    fn count(&mut self, name: &'static str) {
        *self.counts.entry(name).or_default() += 1;
    }

    fn pay(&mut self, who: Address, amount: u64) {
        *self.ledger.entry(who).or_default() += amount;
    }

    fn door_is_open(&self, id: u32) -> bool {
        let sentry = &self.state.bridge_state.consensus_sentry;
        let row = self.state.settlement.domains.get(id).expect("a domain");
        row.is_active()
            && enforce_sentry_circuit_clear(sentry, ValueGate::RelayerIntentSettle, id).is_ok()
    }

    /// Whether every chain of `intent` takes work now.
    fn all_open(&self, domains: &[u32]) -> bool {
        domains.iter().all(|id| self.door_is_open(*id))
    }

    /// `blocks` pass with the doors as they stand.
    fn wait(&mut self, blocks: u64) {
        self.height += blocks;
        self.secs += blocks * 3;
        self.state.current_block_height = self.height;
        let open: Vec<bool> = self
            .open
            .iter()
            .map(|intent| self.all_open(&intent.domains))
            .collect();
        for (intent, open) in self.open.iter_mut().zip(open) {
            if !open {
                intent.closed_blocks += blocks;
            } else if let Some(award) = &mut intent.award {
                award.open_blocks += blocks;
            }
        }
    }

    fn open_intent(&mut self) {
        let door = [Door::App, Door::Relay][self.dice.index(2)];
        let who = owner(self.dice.roll(3));
        let at = self.dice.index(CHAINS.len());
        let (target, source) = (CHAINS[at], CHAINS[1 - at]);
        let locked = 1_000 + self.dice.roll(9_000);
        let deadline = self.height + 601 + self.dice.roll(2_000);
        self.made += 1;
        let (id, domains, service_price, done) = match door {
            Door::App => {
                let app = binding::app_binding_id(target.domain_id(), &ORIGIN_APP);
                let call_hash = numbered(self.made, 0x91);
                let service_price = self.dice.roll(200);
                let done = self.app(
                    who,
                    AppBindingTx::OpenIntent {
                        app_binding_id: app,
                        call_hash,
                        value: 0,
                        max_payment: locked,
                        solver_fee_cap: 500,
                        service_price,
                        origin_beneficiary: vec![0x33; 20],
                        deadline_block: deadline,
                    },
                );
                let rows = &self.state.settlement.app_binding.intents;
                let id = rows
                    .values()
                    .find(|row| row.call_hash == call_hash)
                    .map_or([0; 32], |row| row.intent_id);
                (id, vec![target.domain_id()], service_price, done)
            }
            Door::Relay => {
                let policy = PolicyEnvelope {
                    owner: who,
                    session_key: None,
                    spending_cap: locked,
                    allowed_domains: vec![],
                    requires_multisig: false,
                    requires_hsm: false,
                    expires_at_block: self.height + 10,
                };
                let action = RelayerActionKind::ExternalTransaction {
                    chain: target,
                    target_address: "0x00000000000000000000000000000000000000B2".into(),
                    payload_hash: RELAY_PAYLOAD,
                };
                let domains = vec![target.domain_id(), source.domain_id()];
                let intent = UserIntent::new(
                    who,
                    domains[1],
                    domains[0],
                    action,
                    locked,
                    deadline,
                    self.made,
                    policy.policy_hash(),
                    EMITTER,
                )
                .with_chain_id(CHAIN_ID);
                let id = intent.intent_id;
                let open = RelayerIntentTx::Open {
                    intent: Box::new(intent),
                    policy: Box::new(policy),
                };
                (id, domains, 0, self.relay(who, open))
            }
        };
        // An opening looks for overdue calls first.
        if door == Door::App {
            self.swept();
        }
        if let Err(reason) = &done {
            assert!(!self.all_open(&domains), "{door:?} refused: {reason}");
            return self.count("an opening at a closed door");
        }
        assert!(
            self.all_open(&domains),
            "{door:?} opened at a closed door at {}",
            self.height
        );
        let held = self.ledger.get_mut(&who).unwrap();
        *held -= locked;
        self.open.push(Known {
            door,
            id,
            domains,
            owner: who,
            locked,
            service_price,
            deadline,
            closed_blocks: 0,
            bids: BTreeMap::new(),
            award: None,
        });
        self.count("an intent");
    }

    fn bid(&mut self, at: usize) {
        let solver = self.solvers[self.dice.index(self.solvers.len())];
        let ask = 2 + self.dice.roll(498);
        let expires = self.open[at].deadline + self.dice.roll(3);
        let intent = &self.open[at];
        let fits = !intent.bids.contains_key(&solver)
            && !intent.overdue(self.height)
            && expires > self.height
            && (intent.door == Door::Relay || intent.award.is_none())
            && !self.punished.contains(&solver);
        let intent_id = intent.id;
        let done = match intent.door {
            Door::App => {
                let (cost, fee) = (ask - 1, 1);
                self.app(
                    solver,
                    AppBindingTx::Bid {
                        intent_id,
                        cost,
                        fee,
                    },
                )
            }
            Door::Relay => {
                let bid = SolverBid {
                    intent_id,
                    relayer: solver,
                    quoted_fee: ask,
                    proof_commitment: [1; 32],
                    bond: 1,
                    expires_at_block: expires,
                };
                self.relay(solver, RelayerIntentTx::Bid(Box::new(bid)))
            }
        };
        // An application's bid names no end of its own.
        if done.is_ok() {
            self.open[at].bids.insert(solver, (ask, expires));
            self.count("a bid");
        } else if fits {
            panic!("a fair bid was refused: {done:?}");
        }
    }

    fn award(&mut self, at: usize) {
        let intent = &self.open[at];
        let Some(solver) = intent.bids.keys().nth(self.dice.index(intent.bids.len())) else {
            return;
        };
        let (solver, intent_id, who) = (*solver, intent.id, intent.owner);
        let (deadline, height) = (intent.deadline + intent.grace(), self.height);
        let standing = intent.award.is_some();
        let done = match intent.door {
            Door::App => self.app(who, AppBindingTx::Award { intent_id, solver }),
            Door::Relay => self.relay(who, RelayerIntentTx::Award { intent_id, solver }),
        };
        if done.is_ok() {
            self.open[at].award = Some(Award {
                solver,
                promised: deadline - height,
                open_blocks: 0,
            });
            self.count(if standing {
                "a second award"
            } else {
                "an award"
            });
        }
    }

    /// The solver hands in the work, or somebody else tries to.
    fn deliver(&mut self, at: usize) {
        let Some(award) = self.open[at].award else {
            return;
        };
        let sender = if self.dice.roll(10) == 0 {
            self.solvers[self.dice.index(self.solvers.len())]
        } else {
            award.solver
        };
        let intent = &self.open[at];
        let (door, intent_id, target) = (intent.door, intent.id, intent.domains[0]);
        let chain = ExternalChain::Custom(target);
        let chain = CHAINS
            .into_iter()
            .find(|c| c.domain_id() == target)
            .unwrap_or(chain);
        let (ask, expires) = intent.bids[&award.solver];
        let in_time = !intent.overdue(self.height)
            && (door == Door::App || expires + intent.grace() > self.height);
        let door_open = self.all_open(&intent.domains);
        let (payload_hash, emitter, kind, target_domain) = match door {
            Door::App => {
                let row = &self.state.settlement.app_binding.intents[&intent_id];
                (
                    binding::fulfilled_payload_hash(row, &ORIGIN_APP, sender),
                    binding::origin_emitter(&EXECUTOR),
                    binding::APP_BINDING_FULFILLED_KIND,
                    1,
                )
            }
            Door::Relay => (
                RELAY_PAYLOAD,
                EMITTER,
                INTENT_EXECUTED_KIND,
                intent.domains[1],
            ),
        };
        let (who, locked, service) = (intent.owner, intent.locked, intent.service_price);
        self.made += 1;
        let params = CrossDomainMessageParams {
            source_domain: target,
            target_domain,
            source_height: self.made,
            event_index: 0,
            nonce: 0,
            sender: emitter,
            recipient: sender,
            payload_hash,
            kind: MessageKind::Custom(kind.to_vec()),
            expiry_height: 0,
        };
        let mut result = RelayerExternalResult {
            chain,
            tx_hash: format!("0x{:x}", self.made),
            success: true,
            message: Some(CrossDomainMessage::new_correlated(params, intent_id)),
            receipt_proof: Vec::new(),
            external_state_root: [0; 32],
        };
        let leaf = result.result_leaf();
        let path = crate::cross_domain::event_tree::MerkleProof {
            leaf,
            index: 0,
            siblings: Vec::new(),
        };
        result.receipt_proof = bincode::serialize(&path).unwrap();
        result.external_state_root = leaf;
        assert!(self.state.anchor_external_root(target, leaf));
        let result = Box::new(result);
        let done = match door {
            Door::App => self.app(
                sender,
                AppBindingTx::Fulfill {
                    intent_id,
                    evidence: result,
                },
            ),
            Door::Relay => self.relay(
                sender,
                RelayerIntentTx::Settle {
                    intent_id,
                    paid_fee: ask,
                    result,
                },
            ),
        };
        let due = sender == award.solver && in_time && door_open;
        assert_eq!(
            done.is_ok(),
            due,
            "{door:?} at {}: in time {in_time}, open {door_open}: {done:?}",
            self.height
        );
        if !due {
            return self.count(if door_open {
                "work refused at an open door"
            } else {
                "work refused at a closed door"
            });
        }
        let extended = self.height > self.open[at].deadline;
        self.pay(sender, ask);
        self.pay(who, locked - ask - service);
        if service > 0 {
            let app = binding::app_binding_id(target, &ORIGIN_APP);
            self.pay(binding::mirror_account(app), service);
        }
        self.open.swap_remove(at);
        self.count(if extended {
            "work paid past the signed deadline"
        } else {
            "work paid"
        });
    }

    /// The money goes home, and a solver that owed the work answers for it.
    fn close(&mut self, at: usize) {
        let intent = self.open.swap_remove(at);
        self.pay(intent.owner, intent.locked);
        self.count("a refund");
        let Some(award) = intent.award else {
            return;
        };
        let promised_to_the_end =
            intent.door == Door::App || intent.bids[&award.solver].1 > intent.deadline;
        let stranded = intent.closed_blocks > MAX_FREEZE_GRACE_BLOCKS;
        if self.all_open(&intent.domains) && promised_to_the_end && !stranded {
            assert!(
                award.open_blocks >= award.promised,
                "{:?}: {} of {} blocks at an open door",
                intent.door,
                award.open_blocks,
                award.promised
            );
            if self.punished.insert(award.solver) {
                self.count("a bond burned");
            }
        } else {
            self.count("a solver that owes nothing");
        }
    }

    fn expire(&mut self, at: usize) {
        let intent = &self.open[at];
        let (door, intent_id, due) = (intent.door, intent.id, intent.overdue(self.height));
        let stranger = Address([0x77; 32]);
        let done = match door {
            Door::App => self.app(stranger, AppBindingTx::Refund { intent_id }),
            Door::Relay => self.relay(stranger, RelayerIntentTx::Expire { intent_id }),
        };
        assert_eq!(done.is_ok(), due, "{door:?} at {}: {done:?}", self.height);
        if due {
            self.close(at);
        }
    }

    /// Trouble on a chain, and governance after it.
    fn trouble(&mut self) {
        let id = CHAINS[self.dice.index(CHAINS.len())].domain_id();
        let row = self.state.settlement.domains.get(id).unwrap();
        if row.is_active() {
            if self.dice.roll(3) == 0 {
                freeze_domain(&mut self.state, id, "a rival block".into());
                self.count("a freeze");
            }
        } else {
            let vote = PendingDomainUnfreeze {
                domain_id: id,
                expected_validator_set_hash: [0; 32],
                justification_hash: [1; 32],
            };
            assert_eq!(apply_domain_unfreezes(&mut self.state, &[vote]), [id]);
            self.count("a thaw");
        }
    }

    /// The overdue calls went home in one pass.
    fn swept(&mut self) {
        let height = self.height;
        while let Some(at) = self
            .open
            .iter()
            .position(|intent| intent.door == Door::App && intent.overdue(height))
        {
            self.close(at);
        }
    }

    fn end_block(&mut self) {
        let height = self.height;
        binding::sweep_expired_intents(&mut self.state, height).unwrap();
        self.swept();
        self.state.settlement.relayer_policy.open_epoch();
        for chain in CHAINS {
            if self.dice.roll(3) != 0 {
                self.progress(chain.domain_id());
            }
        }
        // Now and then the next block is an hour away: a chain that did not
        // move meanwhile has fallen silent.
        if self.dice.roll(12) == 0 {
            self.secs += 3_000;
        }
        self.state.refresh_consensus_sentry(self.secs);
    }

    fn step(&mut self) {
        let longest = if self.dice.roll(5) == 0 { 400 } else { 30 };
        let blocks = 1 + self.dice.roll(longest);
        self.wait(blocks);
        for _ in 0..4 {
            let at = self.dice.index(self.open.len());
            match self.dice.roll(12) {
                0..=2 if self.open.len() < 40 => self.open_intent(),
                _ if self.open.is_empty() => {}
                3..=5 => self.bid(at),
                6 | 7 => self.award(at),
                8 | 9 => self.deliver(at),
                10 => self.expire(at),
                _ => {}
            }
        }
        if self.dice.roll(12) == 0 {
            self.trouble();
        }
        self.end_block();
        while self.solvers.len() - self.punished.len() < 3 {
            self.solver();
        }
        self.check();
    }

    fn check(&self) {
        for (who, amount) in &self.ledger {
            assert_eq!(
                self.state.get_balance(who),
                *amount,
                "{who} at {}",
                self.height
            );
        }
        let locked: u64 = self.open.iter().map(|intent| intent.locked).sum();
        let held = self.state.settlement.app_binding.total_escrowed_supply()
            + self.state.settlement.relayer_policy.total_escrowed_supply();
        assert_eq!(held, u128::from(locked), "escrow at {}", self.height);
        let whole = self.state.registry.params().min_stake;
        for solver in &self.solvers {
            let row = self.state.registry.get(solver, RELAYER).unwrap();
            assert_eq!(
                row.stake < whole,
                self.punished.contains(solver),
                "the bond of {solver} at {}",
                self.height
            );
        }
    }
}

#[test]
fn a_random_history_of_awarded_work_pays_and_punishes_whom_it_should() {
    let steps = std::env::var("HISTORY_STEPS")
        .ok()
        .and_then(|steps| steps.parse().ok())
        .unwrap_or(1_500);
    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for seed in 1..=6u64 {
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
        "an intent",
        "an opening at a closed door",
        "an award",
        "work paid",
        "work paid past the signed deadline",
        "work refused at a closed door",
        "work refused at an open door",
        "a refund",
        "a bond burned",
        "a solver that owes nothing",
        "a freeze",
        "a thaw",
    ] {
        let n = counts.get(name).copied().unwrap_or(0);
        assert!(n >= 10, "{name}: {n} times only");
    }
}
