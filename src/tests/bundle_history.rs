//! A long random history of atomic bundles over three domains: locks shown
//! late, twice, for the wrong step or by the wrong contract, domains that
//! freeze, come back and lose their newest blocks, checkpoints that become
//! final out of step, and the book forgetting what it decided. One bundle is
//! decided once, and only for the reason its decision names.

use std::collections::BTreeMap;

use crate::consensus::universal_finality::FinalityGuarantee;
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::transaction::DEFAULT_CHAIN_ID;
use crate::cross_domain::{DomainEvent, DomainEventKind};
use crate::domain::types::{ConsensusKind, DomainStatus};
use crate::settlement::binding_proof::event_subject;
use crate::settlement::bundle::{
    decision_value, execute_bundle_tx, step_lock_digest, BundleId, BundleSpec, BundleStep,
    BundleTx, Outcome,
};
use crate::settlement::domains::SettlementTxContext;
use crate::settlement::registries::{fact_id, Fact, FactId, FactKind, FACT_TTL_BLOCKS};

const DOMAINS: [u32; 3] = [7, 8, 9];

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

/// A bundle as its parties see it.
struct Known {
    id: BundleId,
    spec: BundleSpec,
    /// The locks the hub took and still counts, with the height it took them.
    locks: BTreeMap<u32, u64>,
    decision: Option<(Outcome, u64)>,
}

struct Story {
    state: AccountState,
    dice: Dice,
    /// The newest block each domain has shown an event at.
    heights: BTreeMap<u32, u64>,
    bundles: Vec<Known>,
    /// Every event shown, with the bundle and the step it was made for.
    shown: Vec<(FactId, DomainEvent, usize, u32)>,
    outcomes: BTreeMap<&'static str, usize>,
}

impl Story {
    fn new(seed: u64) -> Self {
        let mut state = AccountState::new();
        for id in DOMAINS {
            let kind = ConsensusKind::PoA;
            let domain = crate::domain::default_domain(id, kind, 7_000, "poa-authority-quorum", 1);
            state.settlement.domains.register(domain).expect("domain");
        }
        state.current_block_height = 1;
        Self {
            state,
            dice: Dice(seed | 1),
            heights: BTreeMap::new(),
            bundles: Vec::new(),
            shown: Vec::new(),
            outcomes: BTreeMap::new(),
        }
    }

    fn apply(&mut self, who: u8, tx: &BundleTx) -> bool {
        let before = self.state.settlement.bundles.root();
        let facts = self.state.settlement.facts.root();
        let ctx = SettlementTxContext {
            sender: Address::from([who; 32]),
            chain_id: DEFAULT_CHAIN_ID,
            fee: 0,
            bls: crate::cross_domain::external::IntakeState::production_bls,
        };
        let done = execute_bundle_tx(&mut self.state, &ctx, tx).is_ok();
        if !done {
            assert_eq!(self.state.settlement.bundles.root(), before);
            assert_eq!(self.state.settlement.facts.root(), facts);
        }
        done
    }

    fn open(&mut self) {
        let height = self.state.current_block_height;
        let steps = (0..=self.dice.roll(3))
            .map(|n| BundleStep {
                domain: DOMAINS[self.dice.index(3)],
                action_digest: [n as u8; 32],
                emitter: Address::from([0xE0; 32]),
            })
            .collect();
        let spec = BundleSpec {
            steps,
            deadline: height + 1 + self.dice.roll(60),
        };
        let who = 1 + self.dice.roll(2) as u8;
        let id = spec.id(&Address::from([who; 32]));
        if self.apply(who, &BundleTx::Open { spec: spec.clone() }) {
            assert!(
                self.bundles.iter().all(|known| known.id != id),
                "one bundle opened twice"
            );
            self.bundles.push(Known {
                id,
                spec,
                locks: BTreeMap::new(),
                decision: None,
            });
        }
    }

    /// A contract of a step's domain emits an event, right or slightly wrong,
    /// and somebody proves it.
    fn show(&mut self) {
        if self.bundles.is_empty() {
            return;
        }
        let newest = self.bundles.len().saturating_sub(4);
        let at = newest + self.dice.index(self.bundles.len() - newest);
        let known = &self.bundles[at];
        let index = self.dice.index(known.spec.steps.len());
        let step = known.spec.steps[index];
        let wrong = self.dice.roll(8);
        let named = if wrong == 0 {
            index as u32 + 1
        } else {
            index as u32
        };
        let emitter = if wrong == 1 {
            Address::from([0xBA; 32])
        } else {
            step.emitter
        };
        let height = self.heights.entry(step.domain).or_default();
        *height += 1;
        let event = DomainEvent {
            domain_id: step.domain,
            domain_height: *height,
            event_index: 0,
            kind: DomainEventKind::Custom(b"bundle-lock".to_vec()),
            emitter,
            message: None,
            payload_hash: step_lock_digest(&known.id, named, &step),
        };
        let fact = Fact {
            domain: step.domain,
            height: *height,
            kind: FactKind::Event,
            subject: event_subject(0),
            value_hash: event.leaf_hash(),
            finality_ref: [step.domain as u8; 32],
            guarantee: FinalityGuarantee::settlement_hub(),
        };
        let id = fact.id();
        let now = self.state.current_block_height;
        let facts = &mut self.state.settlement.facts;
        facts
            .record(fact, Address::from([3; 32]), now, None)
            .expect("a new event");
        self.shown.push((id, event, at, index as u32));
    }

    fn prepare(&mut self) {
        if self.shown.is_empty() {
            return;
        }
        let from = self.shown.len().saturating_sub(12);
        let at = from + self.dice.index(self.shown.len() - from);
        let (fact, event, meant, own_step) = self.shown[at].clone();
        let from = self.bundles.len().saturating_sub(4);
        let (which, step) = if self.dice.roll(5) == 0 {
            let which = from + self.dice.index(self.bundles.len() - from);
            (which, self.dice.roll(4) as u32)
        } else {
            (meant, own_step)
        };
        let bundle = self.bundles[which].id;
        let now = self.state.current_block_height;
        let live = self.state.settlement.usable_fact(&fact, now).is_ok();
        let known = &self.bundles[which];
        let right = known.spec.steps.get(step as usize).is_some_and(|named| {
            event.domain_id == named.domain
                && event.emitter == named.emitter
                && event.payload_hash == step_lock_digest(&bundle, step, named)
        });
        let expected = live
            && right
            && now <= known.spec.deadline
            && known.decision.is_none()
            && !known.locks.contains_key(&step);
        let event = Box::new(event);
        let done = self.apply(
            4,
            &BundleTx::Prepare {
                bundle,
                step,
                fact,
                event,
            },
        );
        assert_eq!(done, expected, "step {step} at {now}");
        if done {
            self.bundles[which].locks.insert(step, now);
        }
    }

    fn final_from(&self, height: u64) -> bool {
        let certificates = &self.state.settlement.ldf.certificates;
        certificates.keys().any(|checkpoint| *checkpoint >= height)
    }

    /// What the parties expect the hub to say about `known` now, if anything.
    fn due(&self, known: &Known) -> Option<Outcome> {
        let sound = known.spec.steps.iter().all(|step| {
            let domain = self.state.settlement.domains.get(step.domain);
            domain.is_some_and(|domain| domain.status == DomainStatus::Active)
        });
        if sound && known.locks.len() == known.spec.steps.len() {
            let last = known.locks.values().copied().max().unwrap_or(0);
            return self.final_from(last).then_some(Outcome::Committed);
        }
        let over = self.state.current_block_height > known.spec.deadline;
        (over && self.final_from(known.spec.deadline)).then_some(Outcome::Aborted)
    }

    fn decide(&mut self) {
        if self.bundles.is_empty() {
            return;
        }
        let which = self.dice.index(self.bundles.len());
        let known = &self.bundles[which];
        let expected = if known.decision.is_none() {
            self.due(known)
        } else {
            None
        };
        let bundle = known.id;
        let done = self.apply(5, &BundleTx::Decide { bundle });
        assert_eq!(done, expected.is_some());
        if let Some(outcome) = expected {
            self.note(which, outcome);
        }
    }

    fn note(&mut self, which: usize, outcome: Outcome) {
        self.bundles[which].decision = Some((outcome, self.state.current_block_height));
        let name = match outcome {
            Outcome::Committed => "committed",
            Outcome::Aborted => "aborted",
        };
        *self.outcomes.entry(name).or_default() += 1;
    }

    fn close_block(&mut self) {
        let height = self.state.current_block_height;
        let due: Vec<(usize, Outcome)> = self
            .bundles
            .iter()
            .enumerate()
            .filter(|(_, known)| known.decision.is_none() && known.spec.deadline < height)
            .filter_map(|(at, known)| Some((at, self.due(known)?)))
            .collect();
        self.state.settlement.on_block_end(height);
        for (at, outcome) in due {
            self.note(at, outcome);
        }
        self.check();
        self.state.current_block_height += 1;
    }

    fn frozen(&self, domain: u32) -> bool {
        self.state.settlement.domain_frozen(domain)
    }

    fn step(&mut self) {
        let domain = DOMAINS[self.dice.index(3)];
        match self.dice.roll(24) {
            0 | 1 => self.open(),
            2..=9 => self.show(),
            10..=16 => self.prepare(),
            17 => self.decide(),
            18 => {
                let height = self.state.current_block_height;
                let checkpoint = height.saturating_sub(self.dice.roll(20));
                let certificates = &mut self.state.settlement.ldf.certificates;
                certificates.insert(checkpoint, [0xCE; 32]);
            }
            19 if self.dice.roll(3) == 0 || self.frozen(domain) => {
                let entry = self
                    .state
                    .settlement
                    .domains
                    .get_mut(domain)
                    .expect("known");
                entry.status = match entry.status {
                    DomainStatus::Active => DomainStatus::Frozen,
                    _ => DomainStatus::Active,
                };
            }
            20 if self.dice.roll(4) == 0 => {
                // The domain loses its newest blocks, and the locks in them.
                let tip = self.heights.get(&domain).copied().unwrap_or(0);
                let kept = tip.saturating_sub(self.dice.roll(3));
                self.state.settlement.take_back_above(domain, kept);
                for known in self.bundles.iter_mut().filter(|b| b.decision.is_none()) {
                    let steps = &known.spec.steps;
                    known
                        .locks
                        .retain(|at, _| steps[*at as usize].domain != domain);
                }
            }
            21 if self.dice.roll(40) == 0 => {
                self.close_block();
                self.state.current_block_height += FACT_TTL_BLOCKS;
            }
            _ => {
                self.close_block();
                self.state.current_block_height += self.dice.roll(6);
            }
        }
    }

    fn check(&self) {
        let height = self.state.current_block_height;
        for known in &self.bundles {
            let Some(held) = self.state.settlement.bundles.get(&known.id) else {
                let decided = known
                    .decision
                    .expect("an undecided bundle is never forgotten");
                assert!(height >= decided.1 + FACT_TTL_BLOCKS);
                continue;
            };
            assert_eq!(held.decision, known.decision);
            let locks: BTreeMap<u32, u64> = held
                .prepared
                .iter()
                .map(|(at, lock)| (*at, lock.1))
                .collect();
            assert_eq!(locks, known.locks);
            if let Some((outcome, at)) = known.decision {
                let id = fact_id(0, FactKind::BundleDecision, &known.id, at);
                let fact = self.state.settlement.facts.live(&id, height);
                let fact = fact.expect("a decision the book holds can be proven");
                assert_eq!(fact.fact.value_hash, decision_value(&known.id, outcome));
            }
        }
    }
}

#[test]
fn a_random_history_of_bundles_decides_each_one_once_and_for_its_reason() {
    let steps: u32 = std::env::var("HISTORY_STEPS")
        .ok()
        .and_then(|steps| steps.parse().ok())
        .unwrap_or(1_500);
    let mut outcomes = BTreeMap::<&str, usize>::new();
    for seed in 1..=8u64 {
        let mut story =
            Story::new(super::random_history::salt() ^ seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        for _ in 0..steps {
            story.step();
        }
        // Once a checkpoint past every deadline is final, nothing waits.
        story.state.current_block_height += 100;
        let height = story.state.current_block_height;
        let certificates = &mut story.state.settlement.ldf.certificates;
        certificates.insert(height, [0xCF; 32]);
        story.close_block();
        assert!(story.bundles.iter().all(|known| known.decision.is_some()));
        for (name, count) in story.outcomes {
            *outcomes.entry(name).or_default() += count;
        }
    }
    for name in ["committed", "aborted"] {
        assert!(outcomes.get(name).is_some_and(|n| *n > 50), "{outcomes:?}");
    }
}
