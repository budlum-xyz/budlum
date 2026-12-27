//! Atomic bundles end to end: two domains lock their steps, the lock events
//! become facts, and the hub decides only once LDF finality allows it. A
//! bundle with a missing step aborts after its deadline.

use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};
use crate::cross_domain::event_tree::DomainEventTree;
use crate::cross_domain::{DomainEvent, DomainEventKind};
use crate::domain::plugin::default_domain;
use crate::domain::types::{ConsensusKind, DomainCommitment};
use crate::execution::executor::Executor;
use crate::settlement::binding_proof::{
    encode_opening, event_subject, BindingProof, CommitmentPointer, Opening, OpeningScheme,
};
use crate::settlement::bundle::{
    decision_value, step_lock_digest, BundleId, BundleSpec, BundleStep, BundleTx, Outcome,
};
use crate::settlement::domains::SettlementTx;
use crate::settlement::registries::{fact_id, FactId, FactKind};

const DOMAIN_HEIGHT: u64 = 3;

/// The contract that holds the locks on every domain of these tests.
const LOCKER: Address = Address([0xE0; 32]);

fn settle(from: Address, nonce: u64, inner: BundleTx) -> Transaction {
    Transaction::new_with_chain_id(
        from,
        Address::zero(),
        0,
        1,
        nonce,
        Vec::new(),
        DEFAULT_CHAIN_ID,
        TransactionType::Settlement(SettlementTx::Bundle(Box::new(inner))),
    )
}

fn apply(state: &mut AccountState, t: &Transaction) -> Result<(), String> {
    Executor::apply_transaction_checked(state, t).map_err(|e| e.to_string())
}

fn hub(domains: &[u32]) -> AccountState {
    let mut state = AccountState::new();
    for id in domains {
        let domain = default_domain(*id, ConsensusKind::PoA, 7_000, "poa-authority-quorum", 1);
        state.settlement.domains.register(domain).unwrap();
    }
    state
}

fn lock_event(domain: u32, payload_hash: [u8; 32]) -> DomainEvent {
    DomainEvent {
        domain_id: domain,
        domain_height: DOMAIN_HEIGHT,
        event_index: 0,
        kind: DomainEventKind::Custom(b"bundle-lock".to_vec()),
        emitter: LOCKER,
        message: None,
        payload_hash,
    }
}

/// Commit `event` on its domain, verify its binding proof against the hub
/// state and record the fact, as a carrier's attachment would.
fn commit_and_prove(state: &mut AccountState, event: &DomainEvent, prover: Address) -> FactId {
    let domain = event.domain_id;
    let mut tree = DomainEventTree::default();
    tree.push(event.clone());
    let commitment = DomainCommitment {
        domain_id: domain,
        domain_height: DOMAIN_HEIGHT,
        domain_block_hash: [domain as u8; 32],
        parent_domain_block_hash: [0xAA; 32],
        state_root: [5; 32],
        tx_root: [6; 32],
        event_root: tree.root(),
        finality_proof_hash: [1; 32],
        consensus_kind: ConsensusKind::PoA,
        validator_set_hash: [0; 32],
        timestamp_ms: 1,
        sequence: 1,
        producer: None,
        state_updates: std::collections::BTreeMap::new(),
        hub_echo: None,
        echo_opening: None,
        delivered: Vec::new(),
    };
    state.settlement.commitments.insert(commitment).unwrap();
    state
        .settlement
        .domains
        .get_mut(domain)
        .unwrap()
        .last_committed_height = DOMAIN_HEIGHT;
    let proof = BindingProof {
        domain,
        height: DOMAIN_HEIGHT,
        kind: FactKind::Event,
        subject: event_subject(0),
        value_hash: event.leaf_hash(),
        opening: Opening {
            scheme: OpeningScheme::EventTree,
            bytes: encode_opening(&(event.clone(), tree.proof(0).unwrap())).unwrap(),
        },
        commitment: CommitmentPointer {
            sequence: 1,
            block_hash: [domain as u8; 32],
        },
        archive: None,
    };
    let fact = proof.verify(state).unwrap();
    let id = fact.id();
    let height = state.current_block_height;
    state
        .settlement
        .facts
        .record(fact, prover, height, None)
        .unwrap();
    id
}

fn spec(domains: &[u32], deadline: u64) -> BundleSpec {
    BundleSpec {
        steps: domains
            .iter()
            .map(|d| BundleStep {
                domain: *d,
                locker: LOCKER,
                action_digest: [*d as u8; 32],
            })
            .collect(),
        deadline,
    }
}

fn decision_fact(bundle: &BundleId, height: u64) -> FactId {
    fact_id(0, FactKind::BundleDecision, bundle, height)
}

#[test]
fn every_step_prepared_commits_after_ldf_finality() {
    let opener = Address::from([1u8; 32]);
    let mut state = hub(&[7, 8]);
    state.add_balance(&opener, 10_000);
    state.current_block_height = 10;
    let spec = spec(&[7, 8], 40);
    let id = spec.id(&opener);
    apply(
        &mut state,
        &settle(opener, 0, BundleTx::Open { spec: spec.clone() }),
    )
    .unwrap();
    // The same bundle twice is one bundle.
    assert!(apply(
        &mut state,
        &settle(opener, 1, BundleTx::Open { spec: spec.clone() })
    )
    .is_err());

    state.current_block_height = 20;
    let mut nonce = 1;
    for (index, step) in spec.steps.iter().enumerate() {
        let index = u32::try_from(index).unwrap();
        let event = lock_event(step.domain, step_lock_digest(&id, index, step));
        let fact = commit_and_prove(&mut state, &event, opener);
        // A lock event of another step does not prepare this one.
        if index == 1 {
            let wrong = BundleTx::Prepare {
                bundle: id,
                step: 0,
                fact,
                event: Box::new(event.clone()),
            };
            assert!(apply(&mut state, &settle(opener, nonce, wrong)).is_err());
        }
        apply(
            &mut state,
            &settle(
                opener,
                nonce,
                BundleTx::Prepare {
                    bundle: id,
                    step: index,
                    fact,
                    event: Box::new(event),
                },
            ),
        )
        .unwrap();
        nonce += 1;
    }

    // Before LDF finality there is no decision.
    state.current_block_height = 25;
    assert!(apply(
        &mut state,
        &settle(opener, nonce, BundleTx::Decide { bundle: id })
    )
    .is_err());
    state.settlement.ldf.certificates.insert(24, [0xCE; 32]);
    apply(
        &mut state,
        &settle(opener, nonce, BundleTx::Decide { bundle: id }),
    )
    .unwrap();
    let decided = state.settlement.bundles.get(&id).unwrap();
    assert_eq!(decided.decision, Some((Outcome::Committed, 25)));
    let record = state
        .settlement
        .facts
        .live(&decision_fact(&id, 25), 25)
        .unwrap();
    assert_eq!(
        record.fact.value_hash,
        decision_value(&id, Outcome::Committed)
    );
}

#[test]
fn a_missing_step_aborts_every_step_after_the_deadline() {
    let opener = Address::from([2u8; 32]);
    let mut state = hub(&[7, 8]);
    state.add_balance(&opener, 10_000);
    state.current_block_height = 10;
    let spec = spec(&[7, 8], 30);
    let id = spec.id(&opener);
    apply(
        &mut state,
        &settle(opener, 0, BundleTx::Open { spec: spec.clone() }),
    )
    .unwrap();

    state.current_block_height = 20;
    let step = spec.steps[0];
    let event = lock_event(step.domain, step_lock_digest(&id, 0, &step));
    let fact = commit_and_prove(&mut state, &event, opener);
    apply(
        &mut state,
        &settle(
            opener,
            1,
            BundleTx::Prepare {
                bundle: id,
                step: 0,
                fact,
                event: Box::new(event),
            },
        ),
    )
    .unwrap();

    // Before the deadline a missing step decides nothing.
    state.settlement.ldf.certificates.insert(22, [0xCE; 32]);
    assert!(apply(
        &mut state,
        &settle(opener, 2, BundleTx::Decide { bundle: id })
    )
    .is_err());

    // Past the deadline, a late preparation is refused and, once a
    // checkpoint past the deadline is final, the bundle aborts.
    state.current_block_height = 31;
    let late = spec.steps[1];
    let late_event = lock_event(late.domain, step_lock_digest(&id, 1, &late));
    let late_fact = commit_and_prove(&mut state, &late_event, opener);
    assert!(apply(
        &mut state,
        &settle(
            opener,
            2,
            BundleTx::Prepare {
                bundle: id,
                step: 1,
                fact: late_fact,
                event: Box::new(late_event),
            }
        )
    )
    .is_err());
    assert!(apply(
        &mut state,
        &settle(opener, 2, BundleTx::Decide { bundle: id })
    )
    .is_err());
    state.settlement.ldf.certificates.insert(30, [0xCF; 32]);
    apply(
        &mut state,
        &settle(opener, 2, BundleTx::Decide { bundle: id }),
    )
    .unwrap();
    assert_eq!(
        state.settlement.bundles.get(&id).unwrap().decision,
        Some((Outcome::Aborted, 31))
    );
    let record = state
        .settlement
        .facts
        .live(&decision_fact(&id, 31), 31)
        .unwrap();
    assert_eq!(
        record.fact.value_hash,
        decision_value(&id, Outcome::Aborted)
    );
}

#[test]
fn a_lock_nobody_holds_prepares_no_step() {
    let opener = Address::from([3u8; 32]);
    let mut state = hub(&[7, 8]);
    state.add_balance(&opener, 10_000);
    state.current_block_height = 10;
    let nameless = BundleSpec {
        steps: vec![BundleStep {
            domain: 7,
            locker: Address::zero(),
            action_digest: [7; 32],
        }],
        deadline: 40,
    };
    assert!(apply(
        &mut state,
        &settle(opener, 0, BundleTx::Open { spec: nameless })
    )
    .is_err());

    let spec = spec(&[7, 8], 40);
    let id = spec.id(&opener);
    apply(
        &mut state,
        &settle(opener, 0, BundleTx::Open { spec: spec.clone() }),
    )
    .unwrap();
    // A party of the bundle says the step is locked from an address of its
    // own: the event is real, and no lock stands behind it.
    let step = spec.steps[0];
    let mut event = lock_event(step.domain, step_lock_digest(&id, 0, &step));
    event.emitter = opener;
    let fact = commit_and_prove(&mut state, &event, opener);
    let said = BundleTx::Prepare {
        bundle: id,
        step: 0,
        fact,
        event: Box::new(event),
    };
    assert!(apply(&mut state, &settle(opener, 1, said)).is_err());
    assert!(state
        .settlement
        .bundles
        .get(&id)
        .unwrap()
        .prepared
        .is_empty());
}
