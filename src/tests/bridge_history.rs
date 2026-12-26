//! A long random history of the hub's bridge: locks and burns whose events
//! are committed late or not at all, carried twice, by the event or by the
//! queue, changed on the way, after their expiry or from a frozen domain,
//! while governance moves the carrier's fee. A ledger kept beside the state
//! says what every account must hold after every step.

use std::collections::BTreeMap;

use crate::chain::blockchain::Blockchain;
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::money::Bud;
use crate::core::transaction::DEFAULT_CHAIN_ID;
use crate::cross_domain::bridge::{split_bridge_fee, AssetId};
use crate::cross_domain::bridge_tx::{
    execute_bridge_tx, install_test_ceiling, BridgeTx, BridgeTxContext, BurnRequest, LockRequest,
    ProvenBridgeEvent,
};
use crate::cross_domain::event_tree::{DomainEvent, DomainEventKind, DomainEventTree};
use crate::cross_domain::message::MessageId;
use crate::domain::types::{ConsensusKind, DomainCommitment, DomainStatus, Hash32};

const DOMAINS: [u32; 2] = [11, 12];
const OPERATOR: Address = Address([0xEE; 32]);
/// The height every domain claims to have reached.
const TIP: u64 = 1_000_000;
/// The events of the history lie in the first blocks of each domain.
const HEIGHTS: u64 = 400;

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
enum Stage {
    Locked,
    Minted,
    Burned(u64),
    Home,
    Lapsed,
}

/// A transfer as its owner and its recipient see it.
struct Known {
    id: MessageId,
    owner: Address,
    recipient: Address,
    amount: u64,
    expiry: u64,
    stage: Stage,
}

/// An event a domain block may carry.
struct Emitted {
    event: DomainEvent,
    /// The transfer it is about.
    of: usize,
    /// The hub expiry its message names.
    expiry: u64,
    lock: bool,
    proven: Option<ProvenBridgeEvent>,
}

struct Story {
    state: AccountState,
    dice: Dice,
    height: u64,
    ledger: BTreeMap<Address, u64>,
    known: Vec<Known>,
    events: Vec<Emitted>,
    /// The highest nonce taken in per direction and sender.
    marks: BTreeMap<(u32, u32, Address), u64>,
    counts: BTreeMap<&'static str, usize>,
}

fn person(n: u64) -> Address {
    Address([1 + n as u8; 32])
}

fn commitment(domain_id: u32, domain_height: u64, event_root: Hash32) -> DomainCommitment {
    let mut block_hash = [domain_id as u8; 32];
    block_hash[..8].copy_from_slice(&domain_height.to_le_bytes());
    DomainCommitment {
        domain_id,
        domain_height,
        domain_block_hash: block_hash,
        parent_domain_block_hash: [0; 32],
        state_root: [0xB1; 32],
        tx_root: [0xC1; 32],
        event_root,
        finality_proof_hash: [0xD1; 32],
        consensus_kind: ConsensusKind::PoW,
        validator_set_hash: [0; 32],
        timestamp_ms: 1_000,
        sequence: 1,
        producer: None,
        state_updates: BTreeMap::new(),
        hub_echo: None,
        echo_opening: None,
        delivered: Vec::new(),
    }
}

impl Story {
    fn new(seed: u64) -> Self {
        let mut state = AccountState::new();
        let mut ledger = BTreeMap::new();
        for id in DOMAINS {
            let adapter = crate::domain::POW_HEADER_CHAIN_ADAPTER;
            let mut domain =
                crate::domain::default_domain(id, ConsensusKind::PoW, 7_000, adapter, 6);
            let tip = commitment(id, TIP, [0xE5; 32]);
            domain.operator = Some(OPERATOR);
            domain.bridge_enabled = true;
            domain.last_committed_height = TIP;
            domain.last_committed_hash = tip.domain_block_hash;
            state.settlement.domains.register(domain).expect("domain");
            state.settlement.commitments.insert(tip).expect("tip");
            install_test_ceiling(&mut state, id);
        }
        for n in 0..5 {
            state.add_balance(&person(n), 1_000_000);
            ledger.insert(person(n), 1_000_000);
        }
        let mut story = Self {
            state,
            dice: Dice(seed | 1),
            height: 1,
            ledger,
            known: Vec::new(),
            events: Vec::new(),
            marks: BTreeMap::new(),
            counts: BTreeMap::new(),
        };
        for domain in DOMAINS {
            let asset_id = AssetId::for_domain(domain, &[0x77; 32]);
            story
                .send(OPERATOR, &BridgeTx::RegisterAsset { asset_id, domain })
                .expect("an asset");
        }
        story
    }

    /// Hand `tx` to the door; a refusal must leave the state as it was.
    fn send(&mut self, sender: Address, tx: &BridgeTx) -> Result<(), String> {
        let before = self.fingerprint();
        let ctx = BridgeTxContext {
            sender,
            fee: 0,
            height: self.height,
            chain_id: DEFAULT_CHAIN_ID,
        };
        let done = execute_bridge_tx(&mut self.state, &ctx, tx).map_err(|e| e.to_string());
        if let Err(reason) = &done {
            assert_eq!(self.fingerprint(), before, "refused, and written: {reason}");
        }
        done
    }

    fn fingerprint(&self) -> [[u8; 32]; 4] {
        [
            self.state.bridge_state.root(),
            self.state.message_registry.root(),
            self.state.settlement.relayer.state_root(),
            self.state.settlement.facts.root(),
        ]
    }

    fn count(&mut self, name: &'static str) {
        *self.counts.entry(name).or_default() += 1;
    }

    fn pay(&mut self, who: Address, amount: u64) {
        *self.ledger.entry(who).or_default() += amount;
    }

    fn take(&mut self, who: Address, amount: u64) {
        let held = self.ledger.get_mut(&who).expect("somebody");
        *held = held.checked_sub(amount).expect("they hold it");
    }

    fn split(&self, amount: u64) -> Option<(u64, u64)> {
        let params = self.state.registry.params();
        split_bridge_fee(
            Bud::new(amount),
            params.bridge_relayer_fee_ppm,
            params.bridge_relayer_min_fee,
        )
        .ok()
        .map(|(held, fee)| (held.get(), fee.get()))
    }

    fn open(&self, domain: u32) -> bool {
        self.state
            .settlement
            .domains
            .get(domain)
            .is_some_and(|row| row.status == DomainStatus::Active)
    }

    /// The event the queue holds for a message the door just sent.
    fn queued(&self, about: impl Fn(&DomainEvent) -> bool) -> DomainEvent {
        DOMAINS
            .into_iter()
            .flat_map(|domain| (1..=HEIGHTS).map(move |height| (domain, height)))
            .flat_map(|(domain, height)| self.state.settlement.relayer.pending_of(domain, height))
            .map(|relay| relay.source_event.clone())
            .find(|event| {
                let id = event.message.as_ref().expect("a message").message_id;
                about(event)
                    && self
                        .events
                        .iter()
                        .all(|old| old.event.message.as_ref().unwrap().message_id != id)
            })
            .expect("the door queues what it sent")
    }

    fn lock(&mut self) {
        let way = self.dice.index(2);
        let (owner, recipient) = (person(self.dice.roll(4)), person(self.dice.roll(4)));
        let amount = self.dice.roll(3_000);
        let expiry = self.height + self.dice.roll(160);
        let request = LockRequest {
            source_domain: DOMAINS[way],
            target_domain: DOMAINS[1 - way],
            source_height: 1 + self.dice.roll(HEIGHTS),
            event_index: self.dice.roll(6) as u32,
            asset_id: AssetId::for_domain(DOMAINS[way], &[0x77; 32]),
            recipient,
            amount,
            expiry_height: expiry,
        };
        if self.send(owner, &BridgeTx::Lock(request)).is_err() {
            return self.count("lock refused");
        }
        assert!(amount > 0 && expiry > self.height && self.open(11) && self.open(12));
        self.take(owner, amount);
        let event = self.queued(|_| true);
        let id = event.message.as_ref().expect("a message").message_id;
        self.known.push(Known {
            id,
            owner,
            recipient,
            amount,
            expiry,
            stage: Stage::Locked,
        });
        self.events.push(Emitted {
            event,
            of: self.known.len() - 1,
            expiry,
            lock: true,
            proven: None,
        });
        self.count("locked");
    }

    fn burn(&mut self) {
        let Some(of) = self.pick_transfer() else {
            return;
        };
        let known = &self.known[of];
        let (id, stage, recipient, amount) = (known.id, known.stage, known.recipient, known.amount);
        let stranger = self.dice.roll(8) == 0;
        let sender = if stranger { person(4) } else { recipient };
        let target = self
            .state
            .bridge_state
            .get_transfer(&id)
            .map_or(DOMAINS[0], |row| row.target_domain);
        let expiry = self.height + self.dice.roll(120);
        let request = BurnRequest {
            message_id: id,
            domain: target,
            domain_height: 1 + self.dice.roll(HEIGHTS),
            event_index: self.dice.roll(6) as u32,
            expiry_height: expiry,
            recipient_eth: [u8::from(self.dice.roll(12) == 0); 20],
        };
        let named_eth = request.recipient_eth != [0; 20];
        if self
            .send(sender, &BridgeTx::BurnWithEvent(request))
            .is_err()
        {
            return self.count("burn refused");
        }
        assert!(!stranger && !named_eth && stage == Stage::Minted && expiry > self.height);
        let (held, _) = self.split(amount).expect("the door split it");
        self.take(recipient, held);
        self.known[of].stage = Stage::Burned(held);
        self.known[of].expiry = expiry;
        let event = self.queued(|event| event.message.as_ref().unwrap().correlation_id == Some(id));
        self.events.push(Emitted {
            event,
            of,
            expiry,
            lock: false,
            proven: None,
        });
        self.count("burned");
    }

    /// One of the newest transfers.
    fn pick_transfer(&mut self) -> Option<usize> {
        let newest = self.known.len().saturating_sub(16);
        (!self.known.is_empty()).then(|| newest + self.dice.index(self.known.len() - newest))
    }

    /// A domain block becomes final with the events of one height.
    fn commit(&mut self) {
        let newest = self.events.len().saturating_sub(20);
        if self.events.is_empty() {
            return;
        }
        let at = newest + self.dice.index(self.events.len() - newest);
        let (domain, height) = {
            let event = &self.events[at].event;
            (event.domain_id, event.domain_height)
        };
        let carried: Vec<usize> = (0..self.events.len())
            .filter(|n| {
                let emitted = &self.events[*n];
                emitted.proven.is_none()
                    && (emitted.event.domain_id, emitted.event.domain_height) == (domain, height)
            })
            .collect();
        let mut tree = DomainEventTree::new();
        // An event stands in its block at the place its index names.
        let places: BTreeMap<u32, usize> = carried
            .iter()
            .map(|n| (self.events[*n].event.event_index, *n))
            .collect();
        assert_eq!(places.len(), carried.len(), "one event per place");
        let Some(last) = places.keys().next_back().copied() else {
            return;
        };
        for place in 0..=last {
            let other = || DomainEvent {
                domain_id: domain,
                domain_height: height,
                event_index: place,
                kind: DomainEventKind::BridgeMinted,
                emitter: person(4),
                message: None,
                payload_hash: [8; 32],
            };
            let here = places.get(&place);
            tree.push(here.map_or_else(other, |n| self.events[*n].event.clone()));
        }
        let block = commitment(domain, height, tree.root());
        let expected_block_hash = block.domain_block_hash;
        // One block per height: an event that came late is in none.
        if self
            .state
            .settlement
            .commitments
            .insert_at_height(block, self.height)
            .is_err()
        {
            return;
        }
        for (place, n) in places {
            self.events[n].proven = Some(ProvenBridgeEvent {
                domain,
                height,
                sequence: 1,
                expected_block_hash,
                event: self.events[n].event.clone(),
                proof: tree.proof(place as usize).expect("a leaf"),
            });
        }
        self.count("committed");
    }

    /// Somebody carries an event, right or changed on the way.
    fn carry(&mut self) {
        let newest = self.events.len().saturating_sub(40);
        if self.events.is_empty() {
            return;
        }
        let at = newest + self.dice.index(self.events.len() - newest);
        let emitted = &self.events[at];
        let Some(mut proven) = emitted.proven.clone() else {
            return;
        };
        let (of, lock, message_expiry) = (emitted.of, emitted.lock, emitted.expiry);
        let message = proven.event.message.clone().expect("a message");
        let carrier = person(3 + self.dice.roll(2));
        let mut honest = true;
        let door = self.dice.roll(3);
        if door != 0 && self.dice.roll(4) == 0 {
            honest = false;
            let changed = proven.event.message.as_mut().expect("a message");
            match self.dice.roll(6) {
                0 => changed.recipient = person(4),
                1 => changed.payload_hash = [9; 32],
                2 => proven.event.payload_hash = [9; 32],
                3 => proven.event.event_index ^= 1,
                4 => proven.expected_block_hash = [9; 32],
                _ => changed.nonce += 1,
            }
        }
        let tx = match (door, lock) {
            (0, _) => BridgeTx::RelayProof {
                message_id: message.message_id,
                source_domain: proven.domain,
                proof: proven.proof.clone(),
            },
            (_, true) => BridgeTx::Mint(Box::new(proven.clone())),
            (_, false) => BridgeTx::Unlock(Box::new(proven.clone())),
        };
        let queued = self
            .state
            .settlement
            .relayer
            .pending_relay(&message.message_id)
            .is_some();
        let known = &self.known[of];
        let (stage, owner, recipient) = (known.stage, known.owner, known.recipient);
        let (amount, expiry) = (known.amount, known.expiry);
        let channel = (message.source_domain, message.target_domain, message.sender);
        let fresh = self
            .marks
            .get(&channel)
            .is_none_or(|mark| message.nonce > *mark);
        let due = honest
            && fresh
            && self.height < expiry
            && self.open(proven.domain)
            && (door != 0 || queued)
            && match stage {
                Stage::Locked => lock,
                Stage::Burned(_) => !lock,
                Stage::Minted | Stage::Home | Stage::Lapsed => false,
            };
        let split = self.split(amount);
        let done = self.send(carrier, &tx);
        // The event of a burn that lapsed is no proof of the burn after it.
        let due = due && (lock || message_expiry == expiry);
        if let Err(reason) = done {
            assert!(!due || split.is_none(), "an honest event waits: {reason}");
            return self.count("carry refused");
        }
        assert!(due, "taken in at stage {stage:?}, lock {lock}");
        self.marks.insert(channel, message.nonce);
        if lock {
            let (held, fee) = split.expect("the door split it");
            assert_eq!(held + fee, amount);
            self.pay(recipient, held);
            self.pay(carrier, fee);
            self.known[of].stage = Stage::Minted;
            self.count("minted");
        } else {
            let Stage::Burned(held) = stage else {
                unreachable!("checked above")
            };
            self.pay(owner, held);
            self.known[of].stage = Stage::Home;
            self.count("home");
        }
    }

    fn close_block(&mut self) {
        self.height += 1 + self.dice.roll(4);
        self.state.current_block_height = self.height;
        Blockchain::apply_bridge_sweep_to_state(&mut self.state, self.height).expect("a sweep");
        for of in 0..self.known.len() {
            let known = &self.known[of];
            if known.expiry > self.height {
                continue;
            }
            match known.stage {
                Stage::Locked => {
                    let (owner, amount) = (known.owner, known.amount);
                    self.pay(owner, amount);
                    self.known[of].stage = Stage::Lapsed;
                    self.count("lock lapsed");
                }
                Stage::Burned(held) => {
                    let recipient = known.recipient;
                    self.pay(recipient, held);
                    self.known[of].stage = Stage::Minted;
                    self.count("burn lapsed");
                }
                Stage::Minted | Stage::Home | Stage::Lapsed => {}
            }
        }
    }

    fn govern(&mut self) {
        match self.dice.roll(3) {
            0 => {
                let mut params = *self.state.registry.params();
                params.bridge_relayer_fee_ppm = self.dice.roll(200_000);
                params.bridge_relayer_min_fee = self.dice.roll(30);
                self.state.registry.set_params(params);
            }
            _ => {
                let domain = DOMAINS[self.dice.index(2)];
                let status = if self.open(domain) && self.dice.roll(2) == 0 {
                    DomainStatus::Frozen
                } else {
                    DomainStatus::Active
                };
                self.state
                    .settlement
                    .domains
                    .set_status(domain, status)
                    .expect("a known domain");
            }
        }
    }

    fn step(&mut self) {
        match self.dice.roll(100) {
            0..10 => self.lock(),
            10..30 => self.burn(),
            30..50 => self.commit(),
            50..88 => self.carry(),
            88..97 => self.close_block(),
            _ => self.govern(),
        }
        self.check();
    }

    fn check(&self) {
        let mut held = 0u128;
        for known in &self.known {
            held += u128::from(match known.stage {
                Stage::Locked => known.amount,
                Stage::Burned(held) => held,
                Stage::Minted | Stage::Home | Stage::Lapsed => 0,
            });
        }
        assert_eq!(self.state.bridge_state.held_units(), held);
        for (who, amount) in &self.ledger {
            assert_eq!(self.state.get_balance(who), *amount, "{who}");
        }
        let owned: u128 = self.ledger.values().map(|v| u128::from(*v)).sum();
        assert_eq!(owned + held, 5_000_000, "a unit appeared or vanished");
    }
}

#[test]
fn a_random_history_of_the_bridge_pays_every_unit_to_whom_it_belongs() {
    let steps: u32 = std::env::var("HISTORY_STEPS")
        .ok()
        .and_then(|steps| steps.parse().ok())
        .unwrap_or(1_200);
    let mut counts = BTreeMap::<&str, usize>::new();
    for seed in 1..=8u64 {
        let mut story =
            Story::new(super::random_history::salt() ^ seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        for _ in 0..steps {
            story.step();
        }
        for (name, count) in story.counts {
            *counts.entry(name).or_default() += count;
        }
    }
    for name in ["minted", "burned", "home", "lock lapsed", "burn lapsed"] {
        assert!(counts.get(name).is_some_and(|n| *n > 40), "{counts:?}");
    }
}
