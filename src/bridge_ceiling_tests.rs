//! The governance door that opens the bridge ceiling guard - and the proof that
//! the ceiling it installs is priced from what the chain *recorded*, never from
//! what the proposal *declared*.
//!
//! # The gap these tests were written against (measured on `slice@92d30abc79`)
//!
//! `BridgeEconomicGuard` enforces a per-domain window ceiling on every bridge
//! mint and unlock (`bridge.rs` -> `check_and_record_flow`). The guard is
//! **strict** on mainnet and public testnet: `enable_chain_economic_guard_mode`
//! sets `require_configured_domains`, so an unconfigured domain is refused
//! outright. But:
//!
//! * `configure_domain_economic_guard` had no caller outside its own unit tests
//!   (`grep -rn configure_domain_economic_guard src/` -> definition + three
//!   test call sites),
//! * `BridgeTx` had no variant carrying a ceiling policy, and
//! * no `GovernanceAction`/`ProposalType` wrote one.
//!
//! Consequence: **no external bridge flow can pass on a public network**. That
//! is the fail-closed direction the design wants, arrived at through a door
//! nobody could open. These tests are the door.
//!
//! # Why the backing is read, not written
//!
//! `DomainCeilingPolicy.backing` is the input `effective_ceiling_atoms` prices.
//! A vote that wrote it would *be* the security claim: "this domain is backed by
//! N atoms of slashable stake" would be true because it was typed into a
//! proposal. The executor therefore overwrites `backing` with a backing the
//! chain produced ([`recorded_backing_for_domain`]) and refuses a vote whose
//! declared backing disagrees.

use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::governance::{
    GovernanceAction, GovernanceState, Proposal, ProposalStatus, ProposalType,
};
use crate::cross_domain::bridge_tx::{
    apply_configure_bridge_ceiling, recorded_backing_for_domain, recorded_prover_bond_for_domain,
    BridgeTx, BridgeTxContext, BridgeTxError,
};
use crate::cross_domain::economic_guard::{effective_ceiling_atoms, DomainCeilingPolicy};
use crate::cross_domain::external::spec::SecurityBacking;
use crate::domain::plugin::default_domain;
use crate::domain::types::{ConsensusDomain, ConsensusKind, DomainId, DomainStatus, RootScheme};

fn addr(byte: u8) -> Address {
    Address::from([byte; 32])
}

/// A domain the intake registry knows nothing about: no accepted attestation,
/// therefore no recorded `last_backing`. This is the shape of a freshly
/// registered external bridge - and the shape that must **not** receive a
/// ceiling, because there is nothing to price.
fn external_domain(id: DomainId, chain_id: u64) -> ConsensusDomain {
    ConsensusDomain {
        id,
        kind: ConsensusKind::Custom("external".into()),
        status: DomainStatus::Active,
        domain_chain_id: chain_id,
        operator: Some(addr(0x11)),
        operator_bond: crate::domain::registry::MIN_DOMAIN_OPERATOR_BOND,
        config_hash: [0xE1; 32],
        validator_set_hash: [0u8; 32],
        finality_adapter: crate::cross_domain::external::EXTERNAL_DOMAIN_FINALITY_ADAPTER
            .to_string(),
        min_confirmations: 1,
        bridge_enabled: true,
        block_hash_scheme: RootScheme::Sha256,
        state_root_scheme: RootScheme::Sha256,
        tx_root_scheme: RootScheme::Sha256,
        last_committed_height: 0,
        last_committed_hash: [0u8; 32],
        pow_parameters: None,
        zk_program_allowlist: Vec::new(),
        plugin_code_hash: None,
        genesis_state_root: [0x01; 32],
    }
}

/// A native `PoS` domain with a pinned validator set: the one registered shape
/// whose kind reports a signature set at all (unslashable by construction, see
/// `recorded_backing_for_domain`). It stands in for "a domain the record can
/// price above zero once a prover bond exists".
fn bonded_pos_domain(id: DomainId) -> ConsensusDomain {
    let mut domain = default_domain(id, ConsensusKind::PoS, 9000, "pos-qc-finality", 0);
    domain.validator_set_hash = [0x42; 32];
    domain.bridge_enabled = true;
    domain
}

fn state_with(domains: &[ConsensusDomain]) -> AccountState {
    let mut state = AccountState::new();
    state.current_block_height = 1_000;
    for domain in domains {
        state
            .settlement
            .domains
            .register(domain.clone())
            .expect("register the domain");
    }
    state
}

/// A bond the guard can read: the fields `effective_ceiling_atoms` prices are
/// `bond_atoms` through `bond_haircut_bps`, so the rest are zero because
/// nothing in this test has slashed.
fn test_bond(
    prover: Address,
    bond_atoms: u128,
) -> crate::cross_domain::external::prover::ProverBond {
    crate::cross_domain::external::prover::ProverBond {
        prover,
        bond_atoms,
        ceiling_atoms: 0,
        slashed_atoms: 0,
        slashings: Vec::new(),
        accepted: 0,
        refused: 0,
    }
}

/// A `DomainCeilingPolicy` a prover bond can price: everything else at the
/// defaults, the backing filled from the record.
fn policy_from_record(state: &AccountState, domain_id: DomainId) -> DomainCeilingPolicy {
    DomainCeilingPolicy {
        backing: recorded_backing_for_domain(state, domain_id)
            .expect("the domain must have a recorded backing for this test"),
        ..DomainCeilingPolicy::default()
    }
}

// ---------------------------------------------------------------------------
// 1. The proposal door validates before a vote is spent.
// ---------------------------------------------------------------------------

#[test]
fn configure_bridge_ceiling_proposal_requires_reason_and_known_domain() {
    let mut gov = GovernanceState::default();

    // No reason. A ceiling is trusted rather than proved - it decides what a
    // wrong finality verdict may cost - so it carries the mandatory published
    // justification a pinned anchor carries.
    let err = gov
        .create_proposal(
            addr(0x22),
            ProposalType::ConfigureBridgeCeiling {
                domain_id: 7,
                policy: DomainCeilingPolicy::default(),
                expected_previous: None,
                justification_hash: [0u8; 32],
            },
            0,
            10,
        )
        .expect_err("a zero justification must be refused");
    assert!(err.contains("justification"), "{err}");

    // Domain 0 is the reserved none-domain; a policy for it configures nothing.
    let err = gov
        .create_proposal(
            addr(0x22),
            ProposalType::ConfigureBridgeCeiling {
                domain_id: 0,
                policy: DomainCeilingPolicy::default(),
                expected_previous: None,
                justification_hash: [0xAB; 32],
            },
            0,
            10,
        )
        .expect_err("domain 0 must be refused");
    assert!(err.contains("domain"), "{err}");

    // The policy's own bounds are checked at submission, not at activation: a
    // vote must not spend itself on a shape the install would refuse anyway.
    let bad = DomainCeilingPolicy {
        window_blocks: 0,
        ..DomainCeilingPolicy::default()
    };
    let err = gov
        .create_proposal(
            addr(0x22),
            ProposalType::ConfigureBridgeCeiling {
                domain_id: 7,
                policy: bad,
                expected_previous: None,
                justification_hash: [0xAB; 32],
            },
            0,
            10,
        )
        .expect_err("window_blocks == 0 must be refused");
    assert!(err.contains("window"), "{err}");

    // And a well-formed one is accepted, so the door is a filter, not a wall.
    gov.create_proposal(
        addr(0x22),
        ProposalType::ConfigureBridgeCeiling {
            domain_id: 7,
            policy: DomainCeilingPolicy::default(),
            expected_previous: None,
            justification_hash: [0xAB; 32],
        },
        0,
        10,
    )
    .expect("a well-formed ceiling proposal is accepted");
    assert_eq!(gov.proposal_count(), 1);
}

// ---------------------------------------------------------------------------
// 2. Only a passed proposal emits the action, and it emits it once.
// ---------------------------------------------------------------------------

#[test]
fn configure_bridge_ceiling_is_queued_by_governance_and_applied_once() {
    let mut gov = GovernanceState::default();
    let mut proposal = Proposal::new(
        1,
        addr(0x22),
        ProposalType::ConfigureBridgeCeiling {
            domain_id: 7,
            policy: DomainCeilingPolicy::default(),
            expected_previous: None,
            justification_hash: [0xC0; 32],
        },
        0,
        10,
    );
    gov.proposals.push(proposal.clone());

    // Active: emits nothing. A ceiling does not move on submission.
    assert!(gov.execute_passed_proposals(u64::MAX).is_empty());

    // Passed with its activation delay elapsed: exactly one action.
    proposal.status = ProposalStatus::Passed;
    proposal.activation_epoch = Some(0);
    gov.proposals[0] = proposal;
    let actions = gov.execute_passed_proposals(u64::MAX);
    assert_eq!(actions.len(), 1);
    assert!(matches!(
        actions[0],
        GovernanceAction::ConfigureBridgeCeiling { domain_id: 7, .. }
    ));
    // The proposal is spent: a second drain emits nothing.
    assert!(gov.execute_passed_proposals(u64::MAX).is_empty());
}

// ---------------------------------------------------------------------------
// 3. The executor refuses a declared backing the record does not carry.
// ---------------------------------------------------------------------------

#[test]
fn ceiling_declared_backing_is_refused_when_the_record_says_otherwise() {
    let mut state = state_with(&[external_domain(77, 45261)]);
    // No accepted attestation -> the chain recorded *nothing*. A vote that
    // declares a ZK backing and a ZK cap is claiming a security level nobody
    // observed. Installing it would price the bridge off a proposal.
    let declared = DomainCeilingPolicy {
        backing: SecurityBacking::Zk {
            system: crate::cross_domain::external::spec::ProofSystem::BudlumZkVm,
            public_inputs_digest: [0x01; 32],
        },
        zk_window_cap_atoms: 1_000_000_000,
        ..DomainCeilingPolicy::default()
    };

    let err = apply_configure_bridge_ceiling(&mut state, 77, &declared, None)
        .expect_err("a declared backing the record does not carry must be refused");
    assert!(err.contains("backing"), "{err}");
    // Nothing moved: no record, no half-installed policy.
    assert!(state.bridge_state.economic_guard.record(77).is_none());
}

// ---------------------------------------------------------------------------
// 4. A ceiling the record cannot price above zero is refused, not installed.
// ---------------------------------------------------------------------------

#[test]
fn ceiling_the_record_cannot_back_is_refused_not_installed() {
    let mut state = state_with(&[external_domain(77, 45261)]);
    // The record carries `SecurityBacking::None`, which prices to exactly zero.
    // Installing that would leave a closed bridge wearing the shape of a
    // configured one; the fail-closed answer is to refuse the install.
    let declared = DomainCeilingPolicy::default();
    assert_eq!(declared.backing, SecurityBacking::None);

    let err = apply_configure_bridge_ceiling(&mut state, 77, &declared, None)
        .expect_err("a zero ceiling must not be installable");
    assert!(err.contains("ceiling") || err.contains("backing"), "{err}");
    assert!(state.bridge_state.economic_guard.record(77).is_none());
}

// ---------------------------------------------------------------------------
// 5. Anti-retargeting: a vote taken against one ceiling cannot land on its
//    successor. Same invariant `PinExternalAnchor` and
//    `UnfreezeConsensusDomain` established, same shape here.
// ---------------------------------------------------------------------------

#[test]
fn ceiling_vote_cannot_retarget_onto_a_successor_policy() {
    let mut state = state_with(&[bonded_pos_domain(88)]);
    let operator = state
        .settlement
        .domains
        .get(88)
        .and_then(|d| d.operator)
        .expect("the default domain names an operator");
    // The record's backing is an unslashable signature set, so the ceiling only
    // becomes positive once a prover bond prices it, and the governance door
    // reads that bond from the escrow the chain holds. Lock one, then install
    // the first ceiling through the door into an empty slot.
    state.add_balance(&operator, 1_000_000);
    state
        .lock_external_bond(&operator, 100_000)
        .expect("the operator locks a bond");
    let mut policy = policy_from_record(&state, 88);
    policy.bond_haircut_bps = 5_000;
    let installed = apply_configure_bridge_ceiling(&mut state, 88, &policy, None)
        .expect("the first ceiling installs into an empty slot");
    assert_eq!(
        state.bridge_state.economic_guard.ceiling_digest(88),
        Some(installed)
    );

    // ...and the *governance* door refuses a second install that names no
    // predecessor, because that vote was debated against an empty slot.
    let unnamed = apply_configure_bridge_ceiling(&mut state, 88, &policy, None)
        .expect_err("a second install must name the ceiling it replaces");
    assert!(unnamed.contains("ceiling"), "{unnamed}");

    // A vote that names a different previous ceiling must not land.
    let err = apply_configure_bridge_ceiling(&mut state, 88, &policy, Some([0xFF; 32]))
        .expect_err("a retargeted ceiling vote must be refused");
    assert!(
        err.contains("retarget") || err.contains("expected"),
        "{err}"
    );

    // A vote bound to the installed digest lands and moves the ceiling.
    let mut wider = policy.clone();
    wider.bond_haircut_bps = 6_000;
    let moved = apply_configure_bridge_ceiling(&mut state, 88, &wider, Some(installed))
        .expect("a vote bound to the installed ceiling lands");
    assert_ne!(moved, installed, "the digest must move with the policy");
    assert_eq!(
        state.bridge_state.economic_guard.ceiling_digest(88),
        Some(moved)
    );
}

// ---------------------------------------------------------------------------
// 6. The transaction door refuses the operator and a stranger alike.
// ---------------------------------------------------------------------------

#[test]
fn ceiling_is_not_settable_by_the_operator_through_the_bridge_tx_door() {
    let mut state = state_with(&[bonded_pos_domain(88)]);
    crate::cross_domain::bridge_tx::enable_chain_economic_guard_mode(&mut state, 45261);

    let tx = BridgeTx::ConfigureCeiling {
        domain_id: 88,
        policy: Box::new(policy_from_record(&state, 88)),
        expected_previous: None,
        justification_hash: [0xD3; 32],
    };
    // The operator is the party the ceiling constrains; it may not set it.
    let operator = BridgeTxContext {
        sender: addr(0x11),
        fee: 0,
        height: 1_000,
    };
    let err = crate::cross_domain::bridge_tx::execute_bridge_tx(&mut state, &operator, &tx)
        .expect_err("the operator may not set its own ceiling");
    assert!(matches!(err, BridgeTxError::Refused(_)), "{err:?}");
    // A stranger gets the same answer: the door exists so the refusal is
    // explicit ("governance"), not so somebody can slip through.
    let stranger = BridgeTxContext {
        sender: addr(0x99),
        fee: 0,
        height: 1_000,
    };
    let err = crate::cross_domain::bridge_tx::execute_bridge_tx(&mut state, &stranger, &tx)
        .expect_err("a stranger may not set a ceiling");
    assert!(matches!(err, BridgeTxError::Refused(_)), "{err:?}");
    // Neither path wrote a record.
    assert!(state.bridge_state.economic_guard.record(88).is_none());
}

// ---------------------------------------------------------------------------
// 7. The named governance invariant the `governance-invariants` gate reads.
// ---------------------------------------------------------------------------

#[test]
fn governance_bridge_ceiling_installs_only_the_recorded_backing() {
    let mut state = state_with(&[bonded_pos_domain(88)]);
    // A declared backing that is not the record's must be refused by the
    // executor, not warned about and overwritten quietly: a vote that asserts
    // its own security level is the failure this door exists to prevent.
    let declared = DomainCeilingPolicy {
        backing: SecurityBacking::Work {
            difficulty_bits: 128,
        },
        work_window_cap_atoms: u128::MAX,
        ..DomainCeilingPolicy::default()
    };
    let err = apply_configure_bridge_ceiling(&mut state, 88, &declared, None)
        .expect_err("declared work backing over a PoS record must be refused");
    assert!(err.contains("backing"), "{err}");

    // The record's own backing is what installs. With no prover bond the
    // ceiling is zero and the install is refused (test 4) - so this test pins
    // the first half only: the refusal names the backing, not the ceiling.
    let recorded = policy_from_record(&state, 88);
    assert_eq!(
        recorded.backing,
        SecurityBacking::SignatureSet {
            scheme: crate::crypto::facts::ObservedScheme::Scheme(
                crate::crypto::scheme::SchemeId::BLS12381_MINSIG
            ),
            signers: 3,
            required: 2,
            total_weight: 0,
            slashable: false,
        }
    );
}

// ---------------------------------------------------------------------------
// 8. The reader a monitoring loop calls: the installed ceiling and the atoms
//    it prices are readable from the guard, not recomputed by the caller.
// ---------------------------------------------------------------------------

#[test]
fn installed_ceiling_reports_digest_and_atoms() {
    let mut state = state_with(&[bonded_pos_domain(88)]);
    let mut policy = policy_from_record(&state, 88);
    policy.bond_haircut_bps = 9_000;
    let bond = test_bond(addr(0x55), 1_000_000);
    state
        .bridge_state
        .economic_guard
        .configure_domain(88, policy, Some(bond))
        .expect("configure");
    let installed = state
        .bridge_state
        .economic_guard
        .installed_ceiling(88)
        .expect("installed ceiling");
    let record = state
        .bridge_state
        .economic_guard
        .record(88)
        .expect("record");
    assert_eq!(installed.ceiling_atoms, effective_ceiling_atoms(record));
    assert!(
        installed.ceiling_atoms > 0,
        "a 90% bond haircut over a 1M bond prices above zero"
    );
    // The digest is stable: reading it twice yields the same value.
    assert_eq!(
        state.bridge_state.economic_guard.ceiling_digest(88),
        Some(installed.digest)
    );
}

// ---------------------------------------------------------------------------
// 9. The bond half: a ceiling is priced from the collateral the chain holds,
//    and the collateral is the escrow inside the state root - not a number a
//    vote names.
// ---------------------------------------------------------------------------

#[test]
fn ceiling_is_priced_from_the_escrowed_bond_not_from_the_proposal() {
    let mut state = state_with(&[bonded_pos_domain(88)]);
    let operator = state
        .settlement
        .domains
        .get(88)
        .and_then(|d| d.operator)
        .expect("the default domain names an operator");

    // No escrow yet: the bond the record yields is `None`, so any install is
    // refused rather than priced off a vote's declaration.
    assert!(recorded_prover_bond_for_domain(&state, 88).is_none());
    let policy = policy_from_record(&state, 88);
    let err = apply_configure_bridge_ceiling(&mut state, 88, &policy, None)
        .expect_err("a domain with no escrowed bond cannot have a ceiling");
    assert!(err.contains("ceiling") || err.contains("zero"), "{err}");
    assert!(state.bridge_state.economic_guard.record(88).is_none());

    // The operator locks 250 atoms. The escrow is `external_bond_escrow`,
    // which `calculate_state_root` hashes, so this is consensus state and the
    // ceiling below is priced by a fact the chain can prove.
    state.add_balance(&operator, 1_000);
    state
        .lock_external_bond(&operator, 250)
        .expect("the operator locks a bond");
    assert_eq!(state.external_bond_escrow.get(&operator), Some(&250));

    let bond = recorded_prover_bond_for_domain(&state, 88).expect("the escrow now backs a bond");
    assert_eq!(bond.prover, operator);
    assert_eq!(bond.bond_atoms, 250);
    // The derived bond is never larger than what the chain holds: an escrow of
    // 250 atoms cannot price more than 250 atoms of collateral.
    assert!(bond.bond_atoms <= u128::from(state.external_bond_escrow[&operator]));

    // And the install the vote could not obtain a moment ago now lands, because
    // the chain - not the proposal - supplied the missing input.
    let digest = apply_configure_bridge_ceiling(&mut state, 88, &policy, None)
        .expect("with the escrow in place the ceiling installs");
    let installed = state
        .bridge_state
        .economic_guard
        .installed_ceiling(88)
        .expect("installed ceiling");
    assert_eq!(installed.digest, digest);
    assert!(
        installed.ceiling_atoms > 0,
        "a 250-atom bond at the default 9_000 bps haircut must price above zero"
    );
    // The ceiling can never exceed the collateral: 250 atoms at a 90% haircut
    // is 225, and anything above the bond would be money the chain cannot take.
    assert!(installed.ceiling_atoms <= 250);
}

#[test]
fn a_bond_posted_by_a_key_outside_the_record_cannot_price_the_ceiling() {
    let mut state = state_with(&[bonded_pos_domain(88)]);
    let stranger = addr(0x99);
    // A stranger locks their own money. The escrow is real, but it is not the
    // key the domain's record names, so it must not become the domain's
    // pricing bond: otherwise anyone could raise another domain's ceiling by
    // posting collateral the chain would never seize for it.
    state.add_balance(&stranger, 10_000);
    state
        .lock_external_bond(&stranger, 10_000)
        .expect("the stranger locks a bond");

    let bond = recorded_prover_bond_for_domain(&state, 88);
    // The operator holds no escrow, so the record yields no bond at all - the
    // stranger's 10_000 atoms are invisible to this domain's ceiling.
    assert!(bond.is_none(), "got {bond:?}");
    let policy = policy_from_record(&state, 88);
    apply_configure_bridge_ceiling(&mut state, 88, &policy, None)
        .expect_err("a stranger's bond must not open the domain's ceiling");
}

// ---------------------------------------------------------------------------
// 10. A refused vote must leave every counter it did not name exactly where it
//     was. Otherwise the governance door becomes a window-reset primitive: file
//     a vote that is guaranteed to fail, and the drain window starts over.
// ---------------------------------------------------------------------------

#[test]
fn a_refused_ceiling_vote_preserves_window_counters_and_frozen_status() {
    let mut state = state_with(&[bonded_pos_domain(88)]);
    let operator = state
        .settlement
        .domains
        .get(88)
        .and_then(|d| d.operator)
        .expect("operator");

    // Real collateral, so the ceiling is non-zero from the start.
    state.add_balance(&operator, 10_000);
    state
        .lock_external_bond(&operator, 5_000)
        .expect("lock bond");

    let policy = policy_from_record(&state, 88);
    let installed =
        apply_configure_bridge_ceiling(&mut state, 88, &policy, None).expect("first install");
    assert_eq!(
        state.bridge_state.economic_guard.ceiling_digest(88),
        Some(installed)
    );

    // Spend part of the window, so `window_used_atoms` is non-zero and the
    // next rollover is not yet due.
    let spent = state
        .bridge_state
        .economic_guard
        .installed_ceiling(88)
        .expect("installed")
        .ceiling_atoms
        / 2;
    assert!(
        spent > 0,
        "the ceiling must be large enough to spend against"
    );
    state
        .bridge_state
        .economic_guard
        .check_and_record_flow(88, spent, 1_000)
        .expect("a flow inside the window is recorded");
    let before = state
        .bridge_state
        .economic_guard
        .record(88)
        .expect("record")
        .window_used_atoms;
    assert_eq!(before, spent);

    // A vote with a stale `expected_previous` is refused...
    let mut wider = policy.clone();
    wider.window_blocks = 77;
    let err = apply_configure_bridge_ceiling(&mut state, 88, &wider, Some([0xAB; 32]))
        .expect_err("a retargeted vote is refused");
    assert!(
        err.contains("retarget") || err.contains("expected"),
        "{err}"
    );

    // ...and both the ceiling digest and the window are exactly where they were.
    let after = state
        .bridge_state
        .economic_guard
        .record(88)
        .expect("record");
    assert_eq!(
        after.window_used_atoms, before,
        "a refused vote must not reset the drain window"
    );
    assert_eq!(
        state.bridge_state.economic_guard.ceiling_digest(88),
        Some(installed),
        "a refused vote must not move the ceiling"
    );
    assert_ne!(
        after.policy.window_blocks, 77,
        "the refused vote's policy must not be installed"
    );
}

// ---------------------------------------------------------------------------
// 11. The certificate route must price the ceiling from the ceiling, not from
//     the bond: a row whose bond is large but whose guarantee is weak must not
//     read as a large ceiling.
// ---------------------------------------------------------------------------

fn certificate_row_over(
    bond_atoms: u128,
    guarantee: crate::settlement::universal_finality::FinalityGuarantee,
) -> crate::settlement::universal_finality::DomainFinalityEntry {
    use crate::settlement::universal_finality::{
        DomainFinalityEntry, FinalityBinds, FinalityVerdict,
    };
    DomainFinalityEntry {
        domain_id: 88,
        height: 1,
        checkpoint_height: 1,
        state_root: [0x11; 32],
        adapter_id: "pos-qc-finality".to_string(),
        adapter_version: 1,
        finality_proof_hash: [0x22; 32],
        guarantee_backing_hash: [0x33; 32],
        bond_atoms,
        binds: FinalityBinds::ALL,
        guarantee,
        verdict: FinalityVerdict::Established,
    }
}

#[test]
fn certificate_route_prices_the_ceiling_from_the_ceiling_not_the_bond() {
    use crate::cross_domain::economic_guard::effective_ceiling_from_certificate_row;
    use crate::settlement::universal_finality::FinalityGuarantee;

    // A guarantee that does NOT admit slashable backing: this is the shape
    // every domain in this slice produces (`SignatureSet { slashable: false }`,
    // `Work`, `Zk`). `EconomicSecurityBound::derive` returns
    // `routing_ceiling_atoms` unchanged for it, so whatever the caller passes
    // as the third argument *is* the bound.
    let mut guarantee = FinalityGuarantee::settlement_hub();
    guarantee.slashable_backing = false;
    guarantee.reversibility =
        crate::settlement::universal_finality::FinalityReversibility::CryptographicValidity;
    assert!(guarantee.admits_cross_domain_value());

    // The record: a 1_000-atom bond, a 9_000 bps haircut -> ceiling 900.
    let mut record = crate::cross_domain::economic_guard::DomainEconomicRecord {
        policy: DomainCeilingPolicy::default(),
        status: crate::cross_domain::economic_guard::DomainGuardStatus::Active,
        active_window: 0,
        window_used_atoms: 0,
        prover_bond: Some(test_bond(addr(0x55), 1_000)),
        window_breach: None,
    };
    record.policy.bond_haircut_bps = 9_000;
    record.policy.backing = recorded_backing_for_domain_record();

    let ceiling = crate::cross_domain::economic_guard::effective_ceiling_atoms(&record);
    assert_eq!(ceiling, 900, "the policy ceiling is bond x haircut");

    // The certificate row carries the SAME bond, so the bound derived from the
    // row is 1_000 - larger than the policy ceiling. Before the fix the caller
    // passed this bond as `routing_ceiling_atoms`, and the min() below returned
    // 900 only because the policy cap did the work; the bound itself never saw
    // the ceiling. After the fix the row is asked what the ceiling admits, and
    // the answer is the ceiling.
    let row = certificate_row_over(1_000, guarantee);
    let bounded = effective_ceiling_from_certificate_row(&record, &row);
    assert!(
        bounded <= ceiling,
        "the certificate route must never admit more than the policy ceiling: \
         got {bounded}, ceiling {ceiling}"
    );
    assert_eq!(
        bounded, ceiling,
        "a row that admits the full policy ceiling must not shrink it"
    );

    // The bug this test locks: a row whose `bond_atoms` EXCEEDS the record's
    // ceiling must not lift the ceiling. If the third argument of
    // `EconomicSecurityBound::derive` is the bond, a row with a bigger bond
    // silently multiplies the outflow bound.
    let rich_row = certificate_row_over(1_000_000, guarantee);
    let bounded_rich = effective_ceiling_from_certificate_row(&record, &rich_row);
    assert_eq!(
        bounded_rich, ceiling,
        "a row carrying a larger bond than the record must not lift the ceiling"
    );
}

/// The recorded backing of a bonded PoS domain, as
/// `recorded_backing_for_domain` reports it. Kept as a tiny helper so the
/// certificate test builds a record whose `backing` is one the guard accepts.
fn recorded_backing_for_domain_record() -> SecurityBacking {
    SecurityBacking::SignatureSet {
        scheme: crate::crypto::facts::ObservedScheme::Scheme(
            crate::crypto::scheme::SchemeId::BLS12381_MINSIG,
        ),
        signers: 3,
        required: 2,
        total_weight: 0,
        slashable: false,
    }
}

// ---------------------------------------------------------------------------
// 12. A ceiling may only re-stamp a bond that is REALLY escrowed. The guard
//     record and `external_bond_escrow` are two ledgers; `install` writes the
//     first, and if it did so without the second already holding the money the
//     chain would price - and later try to slash - collateral nobody locked.
// ---------------------------------------------------------------------------

#[test]
fn a_ceiling_cannot_stamp_a_bond_the_escrow_does_not_hold() {
    use crate::cross_domain::external::prover::ProverBond;

    let mut state = state_with(&[bonded_pos_domain(88)]);
    let operator = state
        .settlement
        .domains
        .get(88)
        .and_then(|d| d.operator)
        .expect("operator");

    // The two ledgers disagree on purpose: the guard already carries a
    // `ProverBond` (as a direct `configure_domain` would leave it) while the
    // escrow is empty. This is the state a ceiling must refuse to price.
    let mut policy = policy_from_record(&state, 88);
    policy.bond_haircut_bps = 9_000;
    state
        .bridge_state
        .economic_guard
        .configure_domain(88, policy.clone(), Some(test_bond(operator, 40_000)))
        .expect("the guard record is written directly");
    assert!(
        state.external_bond_escrow.is_empty(),
        "nothing was ever escrowed"
    );

    // `recorded_prover_bond_for_domain` reads the ESCROW, so it sees nothing and
    // the install fails on the zero ceiling - both refusals are correct, but the
    // stronger one is what this test pins: the guard's unbacked bond is not used.
    assert!(recorded_prover_bond_for_domain(&state, 88).is_none());
    apply_configure_bridge_ceiling(&mut state, 88, &policy, None)
        .expect_err("a bond the escrow does not hold cannot price a ceiling");

    // Now escrow a DIFFERENT amount than the guard record names (20_000 vs
    // 40_000). The record and the money disagree, so the ceiling must refuse
    // rather than pick one of the two numbers.
    state.add_balance(&operator, 100_000);
    state
        .lock_external_bond(&operator, 20_000)
        .expect("escrow 20_000");
    // The record exists (written directly above), so a vote names the ceiling
    // it replaces; the refusal under test is the escrow's, not the retarget's.
    let replaces = state
        .bridge_state
        .economic_guard
        .ceiling_digest(88)
        .expect("the directly written record has a digest");
    let err = apply_configure_bridge_ceiling(&mut state, 88, &policy, Some(replaces))
        .expect_err("a bond whose size the escrow does not match must be refused");
    assert!(err.contains("escrow"), "{err}");

    // Align the two ledgers: the escrow now holds exactly what the record names,
    // so the install lands and the ceiling is priced from the escrowed amount.
    state
        .lock_external_bond(&operator, 20_000)
        .expect("escrow 40_000 total");
    assert_eq!(state.external_bond_escrow.get(&operator), Some(&40_000));
    let digest = apply_configure_bridge_ceiling(&mut state, 88, &policy, Some(replaces))
        .expect("aligned ledgers install");
    let installed = state
        .bridge_state
        .economic_guard
        .installed_ceiling(88)
        .expect("installed");
    assert_eq!(installed.digest, digest);
    // 40_000 at a 9_000 bps haircut is 36_000, and never more than the escrow.
    assert_eq!(installed.ceiling_atoms, 36_000);
    let _ = ProverBond::is_sufficient;
}

// ---------------------------------------------------------------------------
// 14. The retarget digest must be a function of the WHOLE ceiling. If a knob
//     that moves the price is outside the digest, two different ceilings share
//     a digest and a vote pinned to one lands on the other - which is the exact
//     thing `expected_previous` exists to prevent.
// ---------------------------------------------------------------------------

#[test]
fn ceiling_digest_covers_every_priced_field() {
    let mut state = state_with(&[bonded_pos_domain(88)]);
    let operator = state
        .settlement
        .domains
        .get(88)
        .and_then(|d| d.operator)
        .expect("operator");
    state.add_balance(&operator, 100_000);
    state.lock_external_bond(&operator, 40_000).expect("bond");

    let base = policy_from_record(&state, 88);
    let digest_of = |policy: &DomainCeilingPolicy, st: &AccountState| {
        let mut probe = st.bridge_state.economic_guard.clone();
        probe
            .configure_domain(88, policy.clone(), Some(test_bond(operator, 40_000)))
            .expect("probe install");
        probe.ceiling_digest(88).expect("digest")
    };
    let base_digest = digest_of(&base, &state);

    // Every field a caller can move. Each one must change the digest: if any of
    // these does not, a vote bound to `base_digest` would also match the mutated
    // ceiling and land on it.
    let mutations: Vec<(&str, DomainCeilingPolicy)> = vec![
        ("backing", {
            let mut p = base.clone();
            p.backing = SecurityBacking::Work {
                difficulty_bits: 96,
            };
            p
        }),
        ("shared_consumer_count", {
            let mut p = base.clone();
            p.shared_consumer_count = 7;
            p
        }),
        ("stake_haircut_bps", {
            let mut p = base.clone();
            p.stake_haircut_bps = 1_234;
            p
        }),
        ("bond_haircut_bps", {
            let mut p = base.clone();
            p.bond_haircut_bps = 1_234;
            p
        }),
        ("finder_reward_bps", {
            let mut p = base.clone();
            p.finder_reward_bps = 1_111;
            p
        }),
        ("work_window_cap_atoms", {
            let mut p = base.clone();
            p.work_window_cap_atoms = 42;
            p
        }),
        ("zk_window_cap_atoms", {
            let mut p = base.clone();
            p.zk_window_cap_atoms = 42;
            p
        }),
        ("window_blocks", {
            let mut p = base.clone();
            p.window_blocks = 42;
            p
        }),
    ];

    for (field, mutated) in mutations {
        let got = digest_of(&mutated, &state);
        assert_ne!(
            got, base_digest,
            "changing `{field}` left the ceiling digest unchanged: a vote pinned to \
             the old digest would land on the new ceiling"
        );
    }

    // And determinism: the same policy over the same record yields the same
    // digest every time, otherwise the anti-retarget check is a lottery.
    assert_eq!(digest_of(&base, &state), base_digest);
    assert_eq!(digest_of(&base, &state), base_digest);
}
