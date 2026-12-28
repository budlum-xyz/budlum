//! What a passed decision does when it comes due.
//!
//! A decision ends in one of two records: `Executed`, with its effect in the
//! state, or `Refused`, with nothing written. Several kinds are queued and
//! applied later in the block, and a queue that drops a request in silence
//! leaves a vote recorded as executed with nothing behind it. Every test here
//! compares the record with the state.

use crate::core::account::{AccountState, PendingDomainTipReset, PendingDomainUnfreeze};
use crate::core::address::Address;
use crate::core::governance::{Proposal, ProposalStatus, ProposalType};
use crate::core::transaction::DEFAULT_CHAIN_ID;
use crate::domain::default_domain;
use crate::domain::types::{Hash32, POW_HEADER_CHAIN_ADAPTER};
use crate::domain::{ConsensusDomain, ConsensusKind, DomainCommitment, DomainStatus};
use crate::execution::executor::Executor;
use crate::settlement::domains::{
    accept_verified_commitment, apply_domain_tip_resets, apply_domain_unfreezes,
};
use crate::settlement::finality_gate::{enforce_sentry_circuit_clear, ValueGate};

const SET_HASH: Hash32 = [0x11; 32];
const REASON: Hash32 = [0x22; 32];

fn addr(byte: u8) -> Address {
    Address::from([byte; 32])
}

/// A state whose proposal table holds `kinds` as passed decisions, all due,
/// with ids from 1 in the given order.
fn due(mut state: AccountState, kinds: Vec<ProposalType>) -> AccountState {
    for (id, kind) in (1u64..).zip(kinds) {
        let mut proposal = Proposal::new(id, addr(0x51), kind, 0, 10);
        proposal.status = ProposalStatus::Passed;
        state.governance.proposals.push(proposal);
    }
    state.epoch_index = 50;
    state
}

fn status(state: &AccountState, id: u64) -> ProposalStatus {
    state
        .governance
        .proposals
        .iter()
        .find(|p| p.id == id)
        .map(|p| p.status.clone())
        .expect("the proposal stays in the table")
}

fn apply_due(state: &mut AccountState) {
    Executor::finalize_block_checked(state, &[], None)
        .expect("no decision may stop the block it comes due in");
}

fn pow_domain(id: u32) -> ConsensusDomain {
    let mut domain = default_domain(
        id,
        ConsensusKind::PoW,
        u64::from(id) + 900,
        POW_HEADER_CHAIN_ADAPTER,
        1,
    );
    domain.validator_set_hash = SET_HASH;
    domain
}

/// A state with `id` registered as a proof-of-work domain in `status`.
fn with_domain(id: u32, status: DomainStatus) -> AccountState {
    let mut state = AccountState::new();
    state
        .settlement
        .domains
        .register(pow_domain(id))
        .expect("the domain registers");
    state
        .settlement
        .domains
        .set_status(id, status)
        .expect("the domain is known");
    state
}

const fn unfreeze(domain_id: u32, expected_validator_set_hash: Hash32) -> ProposalType {
    ProposalType::UnfreezeConsensusDomain {
        domain_id,
        expected_validator_set_hash,
        justification_hash: REASON,
    }
}

const fn tip_reset(domain_id: u32, target_height: u64, target_hash: Hash32) -> ProposalType {
    ProposalType::ResetConsensusDomainTip {
        domain_id,
        target_height,
        target_hash,
        justification_hash: REASON,
    }
}

/// A vote that unfroze nothing is not recorded as executed: an unknown
/// domain, an active one, and one whose validator set changed since the vote.
#[test]
fn an_unfreeze_the_domain_does_not_allow_is_refused() {
    let cases = [
        (
            "unknown",
            with_domain(40, DomainStatus::Frozen),
            41,
            SET_HASH,
        ),
        (
            "active",
            with_domain(40, DomainStatus::Active),
            40,
            SET_HASH,
        ),
        (
            "another validator set",
            with_domain(40, DomainStatus::Frozen),
            40,
            [0x12; 32],
        ),
    ];
    for (name, state, target, expected) in cases {
        let before = state.settlement.domains.get(40).unwrap().status;
        let mut state = due(state, vec![unfreeze(target, expected)]);
        apply_due(&mut state);
        assert_eq!(status(&state, 1), ProposalStatus::Refused, "{name}");
        assert!(state.pending_domain_unfreezes.is_empty(), "{name}");
        assert_eq!(
            state.settlement.domains.get(40).unwrap().status,
            before,
            "{name}"
        );
        assert!(
            state.governance.applied_domain_unfreezes.is_empty(),
            "{name}"
        );
    }
}

/// Two votes to unfreeze one domain can both pass. The first unfreezes it;
/// the second finds nothing left to do and says so.
#[test]
fn one_block_unfreezes_a_domain_once() {
    let state = with_domain(40, DomainStatus::Frozen);
    let mut state = due(state, vec![unfreeze(40, SET_HASH), unfreeze(40, [0; 32])]);
    apply_due(&mut state);
    assert_eq!(status(&state, 1), ProposalStatus::Executed);
    assert_eq!(status(&state, 2), ProposalStatus::Refused);
    assert_eq!(state.pending_domain_unfreezes.len(), 1);

    let pending = std::mem::take(&mut state.pending_domain_unfreezes);
    assert_eq!(apply_domain_unfreezes(&mut state, &pending), vec![40]);
    assert_eq!(
        state.settlement.domains.get(40).unwrap().status,
        DomainStatus::Active
    );
    assert_eq!(state.governance.applied_domain_unfreezes, pending);
}

/// The ledger of applied unfreezes holds decisions that applied. A request the
/// drain refuses used to be written to it as well.
#[test]
fn a_dropped_unfreeze_is_not_recorded_as_applied() {
    let mut state = with_domain(40, DomainStatus::Frozen);
    let request = |domain_id, expected_validator_set_hash| PendingDomainUnfreeze {
        domain_id,
        expected_validator_set_hash,
        justification_hash: REASON,
    };
    let unfrozen = apply_domain_unfreezes(
        &mut state,
        &[
            request(41, SET_HASH),
            request(40, [0x12; 32]),
            request(40, SET_HASH),
        ],
    );
    assert_eq!(unfrozen, vec![40]);
    assert_eq!(
        state.governance.applied_domain_unfreezes,
        vec![request(40, SET_HASH)]
    );
}

fn poa_commitment(height: u64, parent: u8, block: u8) -> DomainCommitment {
    DomainCommitment {
        domain_id: 60,
        domain_height: height,
        domain_block_hash: [block; 32],
        parent_domain_block_hash: [parent; 32],
        state_root: [block ^ 0x80; 32],
        tx_root: [0x22; 32],
        event_root: [0x33; 32],
        finality_proof_hash: [0x44; 32],
        consensus_kind: ConsensusKind::PoA,
        validator_set_hash: [0u8; 32],
        timestamp_ms: u128::from(1_000 + height),
        sequence: height,
        producer: None,
        state_updates: std::collections::BTreeMap::new(),
        hub_echo: None,
        echo_opening: None,
        delivered: Vec::new(),
    }
}

/// A `PoA` domain with id 60, committed up to height 3: block hashes `0x71`,
/// `0x72` and `0x73` over the genesis `0x70`.
fn committed_domain() -> AccountState {
    let mut state = AccountState::new();
    let mut domain = default_domain(60, ConsensusKind::PoA, 960, "poa-v1", 0);
    domain.last_committed_hash = [0x70; 32];
    domain.genesis_state_root = [0x70; 32];
    state
        .settlement
        .domains
        .register(domain)
        .expect("the domain registers");
    for height in 1u8..=3 {
        accept_verified_commitment(
            &mut state,
            poa_commitment(u64::from(height), 0x6F + height, 0x70 + height),
        )
        .expect("the domain commits");
    }
    assert_eq!(
        state
            .settlement
            .domains
            .get(60)
            .unwrap()
            .last_committed_height,
        3
    );
    state
}

/// The tip goes back to a block the domain committed. A vote that names
/// another hash at that height left the tip and the stored commitment
/// disagreeing, and the next honest commitment then froze the domain.
#[test]
fn a_tip_reset_names_the_block_the_domain_committed() {
    let cases = [
        ("unknown domain", tip_reset(61, 1, [0x71; 32])),
        ("above the tip", tip_reset(60, 4, [0x74; 32])),
        ("another block at the height", tip_reset(60, 2, [0x7F; 32])),
        (
            "height 0 without the genesis root",
            tip_reset(60, 0, [0x71; 32]),
        ),
    ];
    for (name, kind) in cases {
        let mut state = due(committed_domain(), vec![kind]);
        apply_due(&mut state);
        assert_eq!(status(&state, 1), ProposalStatus::Refused, "{name}");
        assert!(state.pending_domain_tip_resets.is_empty(), "{name}");
    }

    let mut state = due(committed_domain(), vec![tip_reset(60, 2, [0x72; 32])]);
    apply_due(&mut state);
    assert_eq!(status(&state, 1), ProposalStatus::Executed);
    let pending = std::mem::take(&mut state.pending_domain_tip_resets);
    assert_eq!(apply_domain_tip_resets(&mut state, &pending), vec![60]);
    let domain = state.settlement.domains.get(60).unwrap();
    assert_eq!(domain.last_committed_height, 2);
    assert_eq!(domain.last_committed_hash, [0x72; 32]);
    // The honest successor still links to the tip.
    accept_verified_commitment(&mut state, poa_commitment(3, 0x72, 0x73))
        .expect("the domain goes on from the restored tip");
    assert_eq!(
        state.settlement.domains.get(60).unwrap().status,
        DomainStatus::Active
    );
}

/// What the dropped blocks had shown goes with them. Their facts stayed live:
/// a payment that no longer happened still closed a swap, and the restored
/// chain could not prove its own event at the same place.
#[test]
fn a_tip_reset_takes_back_what_the_dropped_blocks_showed() {
    use crate::consensus::universal_finality::FinalityGuarantee;
    use crate::cross_domain::message::{CrossDomainMessage, CrossDomainMessageParams, MessageKind};
    use crate::settlement::bundle::{step_lock_digest, BundleSpec, BundleStep, BundleTx};
    use crate::settlement::domains::{execute_settlement_tx, SettlementTx, SettlementTxContext};
    use crate::settlement::registries::{Fact, FactKind};

    let event = |height: u64, payload_hash: [u8; 32]| crate::cross_domain::DomainEvent {
        domain_id: 60,
        domain_height: height,
        event_index: 0,
        kind: crate::cross_domain::DomainEventKind::Custom(b"lock".to_vec()),
        emitter: addr(0xE0),
        message: None,
        payload_hash,
    };
    let fact = |height: u64, value_hash: [u8; 32]| Fact {
        domain: 60,
        height,
        kind: FactKind::Event,
        subject: crate::settlement::binding_proof::event_subject(0),
        value_hash,
        finality_ref: [6; 32],
        guarantee: FinalityGuarantee::settlement_hub(),
    };
    let message = CrossDomainMessage::new(CrossDomainMessageParams {
        source_domain: 7,
        target_domain: 60,
        source_height: 3,
        event_index: 0,
        nonce: 0,
        sender: addr(1),
        recipient: addr(2),
        payload_hash: [9; 32],
        kind: MessageKind::Custom(b"note".to_vec()),
        expiry_height: 500,
    });

    let mut state = committed_domain();
    // The dropped block took a hub message in.
    let mut taking = poa_commitment(4, 0x73, 0x74);
    taking.delivered = vec![message.message_id];
    state.message_registry.insert(message.clone()).unwrap();
    let queued = |state: &AccountState| {
        crate::settlement::delivery::pending_deliveries_json(state, DEFAULT_CHAIN_ID, 60)["waiting"]
            .as_array()
            .map_or(0, Vec::len)
    };
    let delivery = &mut state.settlement.delivery;
    delivery.enqueue(60, message.message_id, 1, 500);
    accept_verified_commitment(&mut state, taking).expect("the domain commits");
    assert_eq!(queued(&state), 0);

    // A bundle whose only step the dropped block locked.
    let ctx = SettlementTxContext {
        sender: addr(5),
        chain_id: DEFAULT_CHAIN_ID,
        fee: 0,
        bls: crate::cross_domain::external::IntakeState::production_bls,
    };
    let spec = BundleSpec {
        steps: vec![BundleStep {
            domain: 60,
            action_digest: [1; 32],
            emitter: addr(0xE0),
        }],
        deadline: 100,
    };
    let bundle = spec.id(&addr(5));
    let lock = event(4, step_lock_digest(&bundle, 0, &spec.steps[0]));
    let open = SettlementTx::Bundle(Box::new(BundleTx::Open { spec }));
    execute_settlement_tx(&mut state, &ctx, &open).expect("opens");
    let kept = fact(2, [2; 32]);
    let gone = fact(4, lock.leaf_hash());
    for known in [&kept, &gone] {
        let facts = &mut state.settlement.facts;
        facts.record(known.clone(), addr(3), 0, None).unwrap();
    }
    let prepare = SettlementTx::Bundle(Box::new(BundleTx::Prepare {
        bundle,
        step: 0,
        fact: gone.id(),
        event: Box::new(lock),
    }));
    execute_settlement_tx(&mut state, &ctx, &prepare).expect("prepares");
    state.settlement.consume_fact(&gone.id(), 0).unwrap();

    let mut state = due(state, vec![tip_reset(60, 2, [0x72; 32])]);
    apply_due(&mut state);
    let pending = std::mem::take(&mut state.pending_domain_tip_resets);
    assert_eq!(apply_domain_tip_resets(&mut state, &pending), vec![60]);

    assert!(state.settlement.usable_fact(&kept.id(), 0).is_ok());
    assert!(state.settlement.usable_fact(&gone.id(), 0).is_err());
    let honest = fact(4, [7; 32]);
    assert_eq!(honest.id(), gone.id());
    let facts = &mut state.settlement.facts;
    assert_eq!(facts.record(honest, addr(3), 0, None), Ok(true));
    let held = state.settlement.bundles.get(&bundle).expect("still open");
    assert!(held.prepared.is_empty(), "its lock is gone");
    assert_eq!(queued(&state), 1, "the message waits for the domain again");
}

fn mint_door(state: &AccountState, domain_id: u32) -> bool {
    enforce_sentry_circuit_clear(
        &state.bridge_state.consensus_sentry,
        ValueGate::BridgeMint,
        domain_id,
    )
    .is_ok()
}

/// A tip reset is a decision about the past, not a reorg. The sentry read the
/// lower tip as one in the same block and closed the domain to value, and no
/// later vote could open it again.
#[test]
fn a_tip_reset_does_not_look_like_a_reorg_to_the_sentry() {
    let mut state = committed_domain();
    state.refresh_consensus_sentry(1_000);
    assert!(mint_door(&state, 60));
    let mut state = due(state, vec![tip_reset(60, 1, [0x71; 32])]);
    apply_due(&mut state);
    let pending = std::mem::take(&mut state.pending_domain_tip_resets);
    state.current_block_unix_secs = 1_003;
    assert_eq!(apply_domain_tip_resets(&mut state, &pending), vec![60]);
    assert_eq!(state.refresh_consensus_sentry(1_003), 0, "no alert");
    assert!(mint_door(&state, 60));
    // The replacement block at the next height is progress, not a conflict
    // with the one the vote gave up.
    accept_verified_commitment(&mut state, poa_commitment(2, 0x71, 0x82))
        .expect("the domain goes on from the restored tip");
    assert_eq!(state.refresh_consensus_sentry(1_006), 0, "no alert");
    assert!(mint_door(&state, 60));
}

/// A safety fault the sentry saw freezes the circuit and leaves the registry
/// record active. The unfreeze vote refused such a domain as "not frozen", so
/// nothing could open it.
#[test]
fn an_unfreeze_vote_opens_a_circuit_the_sentry_froze() {
    let mut state = committed_domain();
    state.refresh_consensus_sentry(1_000);
    // The tip falls back behind the sentry's six block allowance.
    let domain = state.settlement.domains.get_mut(60).unwrap();
    domain.last_committed_height = 30;
    domain.last_committed_hash = [0x30; 32];
    state.refresh_consensus_sentry(1_003);
    let domain = state.settlement.domains.get_mut(60).unwrap();
    domain.last_committed_height = 3;
    domain.last_committed_hash = [0x73; 32];
    let set_hash = domain.validator_set_hash;
    state.refresh_consensus_sentry(1_006);
    assert!(!mint_door(&state, 60));
    assert_eq!(
        state.settlement.domains.get(60).unwrap().status,
        DomainStatus::Active
    );

    let mut state = due(state, vec![unfreeze(60, set_hash)]);
    apply_due(&mut state);
    assert_eq!(status(&state, 1), ProposalStatus::Executed);
    let pending = std::mem::take(&mut state.pending_domain_unfreezes);
    state.current_block_unix_secs = 2_000;
    assert_eq!(apply_domain_unfreezes(&mut state, &pending), vec![60]);
    // The cooldown runs from the fault, and the vote cannot shorten it.
    state.refresh_consensus_sentry(1_006 + 3_599);
    assert!(!mint_door(&state, 60));
    state.refresh_consensus_sentry(1_006 + 3_600);
    assert!(mint_door(&state, 60));

    // A domain with nothing frozen is still refused.
    state.governance.proposals.clear();
    let mut state = due(state, vec![unfreeze(60, set_hash)]);
    apply_due(&mut state);
    assert_eq!(status(&state, 1), ProposalStatus::Refused);
}

/// A thaw reaches the circuit in the block that applies it.
#[test]
fn an_unfrozen_domain_is_open_to_value_again() {
    let mut state = with_domain(40, DomainStatus::Frozen);
    state.refresh_consensus_sentry(1_000);
    assert!(!mint_door(&state, 40));
    let mut state = due(state, vec![unfreeze(40, SET_HASH)]);
    apply_due(&mut state);
    let pending = std::mem::take(&mut state.pending_domain_unfreezes);
    assert_eq!(apply_domain_unfreezes(&mut state, &pending), vec![40]);
    state.refresh_consensus_sentry(1_003);
    assert!(mint_door(&state, 40));
}

/// Two resets of one domain in one block: the second is measured against the
/// tip the first leaves, so it may go further back and never forward again.
#[test]
fn a_second_tip_reset_of_a_block_only_goes_further_back() {
    let mut state = due(
        committed_domain(),
        vec![
            tip_reset(60, 1, [0x71; 32]),
            tip_reset(60, 2, [0x72; 32]),
            tip_reset(60, 0, [0x70; 32]),
        ],
    );
    apply_due(&mut state);
    assert_eq!(status(&state, 1), ProposalStatus::Executed);
    assert_eq!(status(&state, 2), ProposalStatus::Refused);
    assert_eq!(status(&state, 3), ProposalStatus::Executed);
    let heights: Vec<u64> = state
        .pending_domain_tip_resets
        .iter()
        .map(|reset: &PendingDomainTipReset| reset.target_height)
        .collect();
    assert_eq!(heights, vec![1, 0]);
    let pending = std::mem::take(&mut state.pending_domain_tip_resets);
    assert_eq!(apply_domain_tip_resets(&mut state, &pending), vec![60, 60]);
    assert_eq!(
        state
            .settlement
            .domains
            .get(60)
            .unwrap()
            .last_committed_height,
        0
    );
}

/// The epoch boundary has no writer for the kinds the executor applies. It
/// recorded them as executed anyway, so a decision whose tally became final in
/// the boundary block was closed there and never reached the executor.
#[test]
fn the_epoch_boundary_leaves_the_executors_decisions_open() {
    use crate::cross_domain::economic_guard::DomainCeilingPolicy;
    use crate::cross_domain::external::intake::PinnedExternalAnchor;
    use crate::cross_domain::external::spec::SecurityBacking;

    let (anchor, _, golden) = crate::cross_domain::external::nipopow::tests::make_golden_fixture();
    let kinds = vec![
        unfreeze(60, [0; 32]),
        tip_reset(60, 1, [0x71; 32]),
        ProposalType::PinExternalAnchor {
            network: golden.network,
            anchor: PinnedExternalAnchor::Nipopow(anchor),
            expected_previous: None,
            justification_hash: REASON,
        },
        ProposalType::InstallBridgeCeiling {
            domain_id: 60,
            policy: DomainCeilingPolicy {
                backing: SecurityBacking::Work {
                    difficulty_bits: 20,
                },
                work_window_cap_atoms: 1_000_000,
                ..DomainCeilingPolicy::default()
            },
            justification_hash: REASON,
        },
        ProposalType::ChangeBaseFee(100),
    ];
    for kind in &kinds[..4] {
        assert!(kind.applied_by_the_executor_alone(), "{kind:?}");
        let proposal = Proposal::new(9, addr(0x51), kind.clone(), 0, 10);
        assert!(
            committed_domain().execute_proposal(&proposal).is_err(),
            "{kind:?} has no writer outside the executor"
        );
    }
    let mut state = due(committed_domain(), kinds);
    state
        .settlement
        .domains
        .set_status(60, DomainStatus::Frozen)
        .unwrap();
    state.advance_epoch(1_000, DEFAULT_CHAIN_ID);
    for id in 1..=4 {
        assert_eq!(status(&state, id), ProposalStatus::Passed, "proposal {id}");
    }
    assert_eq!(
        status(&state, 5),
        ProposalStatus::Executed,
        "the boundary still applies its own kinds"
    );

    apply_due(&mut state);
    for id in 1..=2 {
        assert_eq!(
            status(&state, id),
            ProposalStatus::Executed,
            "the next block applies proposal {id}"
        );
    }
}

/// A freeze or an unfreeze by an admin without a seat on the domain, or for an
/// account nobody froze, is refused at the vote instead of dropped at the end
/// of the block.
#[test]
fn a_compliance_decision_without_its_ground_is_refused() {
    let operator = addr(70);
    let base = || {
        let mut state = AccountState::new();
        let mut domain = default_domain(70, ConsensusKind::PoA, 970, "poa-authority-quorum", 0);
        domain.operator = Some(operator);
        state
            .settlement
            .domains
            .register(domain)
            .expect("the domain registers");
        state
    };
    let freeze = |domain_id, admin, address| ProposalType::FreezePoaAccount {
        domain_id,
        admin,
        address,
        reason_hash: REASON,
    };
    let release = |domain_id, admin, address| ProposalType::UnfreezePoaAccount {
        domain_id,
        admin,
        address,
        reason_hash: REASON,
    };
    let member = addr(0x44);

    let mut state = due(
        base(),
        vec![
            freeze(70, addr(0x45), member),
            freeze(71, operator, member),
            release(70, operator, member),
        ],
    );
    state.advance_epoch(1_000, DEFAULT_CHAIN_ID);
    for id in 1..=3 {
        assert_eq!(status(&state, id), ProposalStatus::Refused, "proposal {id}");
    }
    assert!(state.pending_poa_freezes.is_empty());
    assert!(state.pending_poa_unfreezes.is_empty());

    // The operator's freeze lands, and a release of the same block answers it.
    let mut state = due(
        base(),
        vec![freeze(70, operator, member), release(70, operator, member)],
    );
    state.advance_epoch(1_000, DEFAULT_CHAIN_ID);
    assert_eq!(status(&state, 1), ProposalStatus::Executed);
    assert_eq!(status(&state, 2), ProposalStatus::Executed);
    assert_eq!(state.drain_pending_poa_compliance(1), 2);
    assert!(!state.poa_compliance.is_frozen(
        crate::registry::ComplianceDomainKind::PoA,
        70,
        &member
    ));

    // A freeze decided after a release stands, whether or not the account was
    // frozen before the block.
    let frozen = |state: &AccountState, domain_id| {
        state.poa_compliance.is_frozen(
            crate::registry::ComplianceDomainKind::PoA,
            domain_id,
            &member,
        )
    };
    let mut state = due(
        base(),
        vec![
            freeze(70, operator, member),
            release(70, operator, member),
            freeze(70, operator, member),
        ],
    );
    state.advance_epoch(1_000, DEFAULT_CHAIN_ID);
    state.drain_pending_poa_compliance(1);
    assert!(frozen(&state, 70));

    let mut held = due(base(), vec![freeze(70, operator, member)]);
    held.advance_epoch(1_000, DEFAULT_CHAIN_ID);
    held.drain_pending_poa_compliance(1);
    assert!(frozen(&held, 70));
    let mut state = base();
    state.poa_compliance = held.poa_compliance;
    let mut state = due(
        state,
        vec![release(70, operator, member), freeze(70, operator, member)],
    );
    state.advance_epoch(1_000, DEFAULT_CHAIN_ID);
    assert_eq!(status(&state, 1), ProposalStatus::Executed);
    assert_eq!(status(&state, 2), ProposalStatus::Executed);
    state.drain_pending_poa_compliance(2);
    assert!(frozen(&state, 70), "the later freeze was undone");
}

/// A tip that goes back to height 0 leaves the domain as it registered: with
/// no block behind it. The state root it starts from stood there as if it were
/// a block hash, and the domain's own first block, sent again, froze it.
#[test]
fn a_tip_reset_to_the_start_takes_the_first_block_again() {
    let mut state = AccountState::new();
    let mut domain = default_domain(60, ConsensusKind::PoA, 960, "poa-v1", 0);
    domain.genesis_state_root = [0x55; 32];
    state
        .settlement
        .domains
        .register(domain)
        .expect("the domain registers");
    let tip = |state: &AccountState| {
        let domain = state.settlement.domains.get(60).expect("the domain");
        (
            domain.last_committed_height,
            domain.last_committed_hash,
            domain.status,
        )
    };
    let start = tip(&state);
    accept_verified_commitment(&mut state, poa_commitment(1, 0x70, 0x71)).expect("block 1");

    let mut state = due(state, vec![tip_reset(60, 0, [0x55; 32])]);
    apply_due(&mut state);
    assert_eq!(status(&state, 1), ProposalStatus::Executed);
    let pending = std::mem::take(&mut state.pending_domain_tip_resets);
    assert_eq!(apply_domain_tip_resets(&mut state, &pending), vec![60]);
    assert_eq!(tip(&state), start);

    accept_verified_commitment(&mut state, poa_commitment(1, 0x70, 0x71))
        .expect("the same first block");
    assert_eq!(tip(&state), (1, [0x71; 32], DomainStatus::Active));
}

/// A frozen domain can commit nothing, so the time it was frozen is no
/// silence of its own. The vote that thawed it left it due for retirement in
/// the same block: a stolen operator key ended it, or the next registration
/// took its slot, before its first block could land.
#[test]
fn a_thawed_domain_gets_its_whole_window_back() {
    use crate::domain::registry::DOMAIN_INACTIVITY_RETIREMENT_BLOCKS as WINDOW;
    let mut state = with_domain(40, DomainStatus::Frozen);
    state.settlement.domains.open_lease(40, 5);
    let thawed_at = 5 + 3 * WINDOW;
    state.current_block_height = thawed_at;
    let request = PendingDomainUnfreeze {
        domain_id: 40,
        expected_validator_set_hash: SET_HASH,
        justification_hash: REASON,
    };
    assert_eq!(apply_domain_unfreezes(&mut state, &[request]), vec![40]);

    let domains = &state.settlement.domains;
    for (height, due) in [
        (thawed_at, false),
        (thawed_at + WINDOW - 1, false),
        (thawed_at + WINDOW, true),
    ] {
        assert_eq!(
            domains.check_retirement(40, height, WINDOW).is_ok(),
            due,
            "retires at {height}"
        );
        assert_eq!(
            domains.reclaimable_domains(height, WINDOW),
            if due { vec![40] } else { Vec::new() },
            "gives its slot back at {height}"
        );
    }
}
