//! A proof-of-work reorganisation after settlement.
//!
//! For a `PoW` domain "settled" is probabilistic
//! (`FinalityReversibility::ProbabilisticWork`). A rival root at the accepted
//! height must freeze the domain, take it out of the `established` bucket of
//! every later checkpoint certificate, keep every previously applied
//! commitment in place (settlement never rolls back), and never treat two
//! rival roots at one height as equivalent.
//!
//! The file drives only the public settlement door (`execute_settlement_tx`),
//! the state-derived certificate
//! (`SettlementRegistries::universal_finality_certificate`) and the public
//! value contract (`FinalityGuarantee::admits_cross_domain_value`, whose
//! value-safe depth this test pins to six confirmations).

use budlum_core::consensus::universal_finality::{
    FinalityGuarantee, FinalityReversibility, FinalityVerdict,
};
use budlum_core::core::account::AccountState;
use budlum_core::core::address::Address;
use budlum_core::cross_domain::external::IntakeState;
use budlum_core::domain::producer::{build_pow_commitment, PowBlockContent, PowChainSpec};
use budlum_core::domain::registry::MIN_DOMAIN_OPERATOR_BOND;
use budlum_core::domain::{
    default_domain, ConsensusDomain, ConsensusKind, DomainStatus, PoWDomainParameters,
    VerifiedDomainCommitment, POW_HEADER_CHAIN_ADAPTER,
};
use budlum_core::registry::role::roles::RELAYER;
use budlum_core::settlement::domains::{
    execute_settlement_tx, SettlementTx, SettlementTxContext, SettlementTxError,
};

const HUB_CHAIN_ID: u64 = 45_262;
const FEE_ATOMS: u64 = 1_000;
const CHECKPOINT_HEIGHT: u64 = 100;
const POW_DOMAIN_ID: u32 = 101;
const POW_CHAIN_ID: u64 = 9_101;
const SECOND_DOMAIN_ID: u32 = 102;
const SECOND_CHAIN_ID: u64 = 9_102;
/// The depth at which probabilistic `PoW` finality may carry cross-domain
/// value without slashable stake.
const VALUE_SAFE_CONFIRMATIONS: u64 = 6;

fn tx_ctx(sender: Address) -> SettlementTxContext {
    SettlementTxContext {
        sender,
        chain_id: HUB_CHAIN_ID,
        fee: FEE_ATOMS,
        bls: IntakeState::production_bls,
    }
}

fn pow_domain(id: u32, chain_id: u64, min_confirmations: u64) -> ConsensusDomain {
    let mut domain = default_domain(
        id,
        ConsensusKind::PoW,
        chain_id,
        POW_HEADER_CHAIN_ADAPTER,
        min_confirmations,
    );
    domain.config_hash = [0x11; 32];
    domain.pow_parameters = Some(PoWDomainParameters {
        min_difficulty_bits: 1,
        max_difficulty_bits: 16,
        min_cumulative_work: 4,
        max_headers: 8,
    });
    domain
}

fn funded_state() -> (AccountState, Address) {
    let mut state = AccountState::default();
    state.current_block_height = CHECKPOINT_HEIGHT;
    let operator = Address::from([0xA1; 32]);
    state.get_or_create(&operator).balance = 50_000_000_000;
    let min_relayer_stake = state.registry.params().min_stake.max(10_000);
    // The commitment door requires its sender to be an active relayer; the
    // tests submit as the domain operator, so the operator carries the role.
    if let Err(err) = state
        .registry
        .register(operator, RELAYER, min_relayer_stake, 0)
    {
        panic!("operator relayer registration must succeed: {err}");
    }
    (state, operator)
}

fn register_pow(state: &mut AccountState, operator: Address, mut domain: ConsensusDomain) {
    domain.operator = Some(operator);
    domain.operator_bond = MIN_DOMAIN_OPERATOR_BOND.max(100_000);
    domain.last_committed_height = 0;
    domain.last_committed_hash = [0u8; 32];
    if let Err(err) = execute_settlement_tx(
        state,
        &tx_ctx(operator),
        &SettlementTx::RegisterDomain(Box::new(domain)),
    ) {
        panic!("domain registration must succeed: {err:?}");
    }
}

/// A valid deep header chain whose roots carry `marker`, so two calls with
/// different markers are two rival chains of the same height.
fn pow_commitment(
    state: &AccountState,
    operator: Address,
    domain_id: u32,
    height: u64,
    marker: u8,
) -> Box<VerifiedDomainCommitment> {
    let Some(registered) = state.settlement.domains.get(domain_id).cloned() else {
        panic!("domain {domain_id} must be registered first");
    };
    let blocks = (0..8u8)
        .map(|i| {
            let m = marker.wrapping_add(i);
            PowBlockContent {
                timestamp_ms: 1_700_000_000_000u128 + u128::from(i) * 1_000,
                state_root: [m; 32],
                tx_root: [m.wrapping_add(0x10); 32],
                event_root: [m.wrapping_add(0x20); 32],
                hub_echo: None,
                delivered: Vec::new(),
            }
        })
        .collect();
    match build_pow_commitment(&PowChainSpec {
        domain: registered,
        parent_hash: [0u8; 32],
        height,
        difficulty_bits: 1,
        sequence: 0,
        producer: Some(operator),
        blocks,
    }) {
        Ok(built) => Box::new(built),
        Err(err) => panic!("a well-formed PoW header chain must build: {err}"),
    }
}

fn submit(
    state: &mut AccountState,
    sender: Address,
    commitment: Box<VerifiedDomainCommitment>,
) -> Result<(), SettlementTxError> {
    execute_settlement_tx(
        state,
        &tx_ctx(sender),
        &SettlementTx::SubmitCommitment(commitment),
    )
}

fn domain_status(state: &AccountState, id: u32) -> (DomainStatus, u64, [u8; 32]) {
    let Some(domain) = state.settlement.domains.get(id) else {
        panic!("domain {id} stays registered");
    };
    (
        domain.status,
        domain.last_committed_height,
        domain.last_committed_hash,
    )
}

#[test]
fn six_confirmations_admit_cross_domain_value_and_five_do_not() {
    let deep = pow_domain(POW_DOMAIN_ID, POW_CHAIN_ID, VALUE_SAFE_CONFIRMATIONS);
    let deep_guarantee = FinalityGuarantee::for_domain(&deep, false);
    assert_eq!(
        deep_guarantee.reversibility,
        FinalityReversibility::ProbabilisticWork {
            confirmations: VALUE_SAFE_CONFIRMATIONS
        },
        "a PoW domain's guarantee carries its confirmation depth"
    );
    assert!(deep_guarantee.admits_cross_domain_value());

    let shallow = pow_domain(POW_DOMAIN_ID, POW_CHAIN_ID, VALUE_SAFE_CONFIRMATIONS - 1);
    assert!(
        !FinalityGuarantee::for_domain(&shallow, false).admits_cross_domain_value(),
        "one confirmation below the threshold must not open the value path"
    );
}

#[test]
fn a_rival_root_at_the_accepted_height_freezes_the_domain_without_rolling_back() {
    let (mut state, operator) = funded_state();
    register_pow(
        &mut state,
        operator,
        pow_domain(POW_DOMAIN_ID, POW_CHAIN_ID, VALUE_SAFE_CONFIRMATIONS),
    );

    // A deep-enough commitment is accepted and opens the value path.
    let first = pow_commitment(&state, operator, POW_DOMAIN_ID, 1, 0x21);
    if let Err(err) = submit(&mut state, operator, first) {
        panic!("the first well-formed commitment must be accepted: {err:?}");
    }
    let (status, _, accepted_hash) = domain_status(&state, POW_DOMAIN_ID);
    assert_eq!(status, DomainStatus::Active);
    let Some(before) = state
        .settlement
        .universal_finality_certificate(CHECKPOINT_HEIGHT)
    else {
        panic!("a registered domain produces a checkpoint certificate");
    };
    let Some(row) = before
        .established
        .iter()
        .find(|row| row.domain_id == POW_DOMAIN_ID)
    else {
        panic!("the accepted commitment must sit in the established bucket");
    };
    assert!(row.guarantee.admits_cross_domain_value());

    // A rival root at the same height contradicts the settled commitment.
    let rival = pow_commitment(&state, operator, POW_DOMAIN_ID, 1, 0xEE);
    if let Err(err) = submit(&mut state, operator, rival) {
        panic!("the rival verifies as PoW; the freeze happens inside the door: {err:?}");
    }
    let (status, height, hash) = domain_status(&state, POW_DOMAIN_ID);
    assert_eq!(status, DomainStatus::Frozen);
    assert_eq!(height, 1, "settlement never rolls back the applied height");
    assert_eq!(hash, accepted_hash, "nor the applied commitment hash");

    // Later certificates carry the domain as refuted, never as established.
    let Some(after) = state
        .settlement
        .universal_finality_certificate(CHECKPOINT_HEIGHT)
    else {
        panic!("the frozen domain still appears in a certificate");
    };
    assert!(after
        .established
        .iter()
        .all(|row| row.domain_id != POW_DOMAIN_ID));
    let Some(refuted) = after
        .refuted
        .iter()
        .find(|row| row.domain_id == POW_DOMAIN_ID)
    else {
        panic!("the frozen domain must be refuted in every later certificate");
    };
    assert!(matches!(refuted.verdict, FinalityVerdict::Refuted { .. }));

    // The door stays closed to every later commitment.
    let next = pow_commitment(&state, operator, POW_DOMAIN_ID, 2, 0x21);
    let Err(err) = submit(&mut state, operator, next) else {
        panic!("a frozen domain must refuse every later commitment");
    };
    assert!(
        matches!(&err, SettlementTxError::Refused(msg) if msg.contains("frozen")),
        "the refusal must name the frozen status, got: {err:?}"
    );
}

#[test]
fn two_rival_roots_at_one_height_are_never_both_accepted() {
    let (mut state, operator) = funded_state();
    register_pow(
        &mut state,
        operator,
        pow_domain(POW_DOMAIN_ID, POW_CHAIN_ID, VALUE_SAFE_CONFIRMATIONS),
    );
    let first = pow_commitment(&state, operator, POW_DOMAIN_ID, 1, 0x21);
    if let Err(err) = submit(&mut state, operator, first) {
        panic!("first commitment: {err:?}");
    }
    let (_, _, first_hash) = domain_status(&state, POW_DOMAIN_ID);

    // The rival is not an idempotent resubmission: it freezes instead.
    let rival = pow_commitment(&state, operator, POW_DOMAIN_ID, 1, 0xEE);
    if let Err(err) = submit(&mut state, operator, rival) {
        panic!("rival commitment: {err:?}");
    }
    let (status, _, hash) = domain_status(&state, POW_DOMAIN_ID);
    assert_eq!(status, DomainStatus::Frozen);
    assert_eq!(hash, first_hash, "the rival must not overwrite the root");
}

#[test]
fn a_domain_without_its_own_evidence_does_not_stay_established_after_a_freeze() {
    let (mut state, operator) = funded_state();
    register_pow(
        &mut state,
        operator,
        pow_domain(POW_DOMAIN_ID, POW_CHAIN_ID, VALUE_SAFE_CONFIRMATIONS),
    );
    register_pow(
        &mut state,
        operator,
        pow_domain(SECOND_DOMAIN_ID, SECOND_CHAIN_ID, VALUE_SAFE_CONFIRMATIONS),
    );
    for marker in [0x21, 0xEE] {
        let commitment = pow_commitment(&state, operator, POW_DOMAIN_ID, 1, marker);
        if let Err(err) = submit(&mut state, operator, commitment) {
            panic!("commitment {marker:#x}: {err:?}");
        }
    }
    assert_eq!(domain_status(&state, POW_DOMAIN_ID).0, DomainStatus::Frozen);

    let Some(cert) = state
        .settlement
        .universal_finality_certificate(CHECKPOINT_HEIGHT)
    else {
        panic!("a certificate is derived");
    };
    assert!(
        cert.established.is_empty(),
        "no domain may stay established once the only committed one is frozen"
    );
    assert!(cert
        .pending
        .iter()
        .any(|row| row.domain_id == SECOND_DOMAIN_ID));
    assert!(
        cert.guarantee.is_none(),
        "with no established leg the certificate carries no value-path guarantee"
    );
}
