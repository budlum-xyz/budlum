//! Quarantine: a frozen domain leaves every composed grade and its facts
//! freeze, at once and whichever path froze it; the thaw makes them usable
//! again.

use crate::consensus::ldf::echo::EchoAttestation;
use crate::consensus::universal_finality::{FinalityFamily, FinalityGrade, FinalityGuarantee};
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};
use crate::domain::plugin::default_domain;
use crate::domain::types::{ConsensusKind, DomainStatus};
use crate::settlement::binding_proof::{
    apply_attachments, event_subject, fact_json, ProofAttachment,
};
use crate::settlement::hub_gate::{echo_live, grade_at};
use crate::settlement::registries::{Fact, FactError, FactId, FactKind};

const DOMAIN: u32 = 7;
const CHECKPOINT: u64 = 10;

fn echo() -> EchoAttestation {
    EchoAttestation {
        checkpoint: CHECKPOINT,
        checkpoint_hash: [0xC4; 32],
        certificate_digest: [0xCE; 32],
        domain_id: DOMAIN,
        family: FinalityFamily::Authority,
        domain_height: 3,
        commitment_digest: [0x07; 32],
        domain_finality_digest: [0xEC; 32],
        confirmations: 0,
        guarantee: FinalityGuarantee::settlement_hub(),
    }
}

/// A hub with the domain registered, a certified checkpoint the domain
/// echoed and one event fact of the domain.
fn hub() -> (AccountState, FactId) {
    let mut state = AccountState::new();
    let domain = default_domain(
        DOMAIN,
        ConsensusKind::PoA,
        DEFAULT_CHAIN_ID,
        "poa-authority-quorum",
        1,
    );
    state.settlement.domains.register(domain).unwrap();
    state.current_block_height = 12;
    let ldf = &mut state.settlement.ldf;
    ldf.record_certificate(CHECKPOINT, [0xCE; 32]).unwrap();
    ldf.checkpoint_hashes.insert(CHECKPOINT, [0xC4; 32]);
    ldf.record_echo_attestation(&echo(), &std::collections::BTreeMap::new());
    let fact = Fact {
        domain: DOMAIN,
        height: 3,
        kind: FactKind::Event,
        subject: event_subject(0),
        value_hash: [5; 32],
        finality_ref: [6; 32],
        guarantee: FinalityGuarantee::settlement_hub(),
    };
    let id = fact.id();
    state
        .settlement
        .facts
        .record(fact, Address::from([9; 32]), 12, None)
        .unwrap();
    (state, id)
}

fn naming(user: Address, id: FactId) -> Transaction {
    let mut tx = Transaction::new_with_chain_id(
        user,
        Address::zero(),
        0,
        1,
        0,
        Vec::new(),
        DEFAULT_CHAIN_ID,
        TransactionType::Transfer,
    );
    tx.proofs = vec![ProofAttachment::Fact(id)];
    tx
}

#[test]
fn a_frozen_domain_leaves_every_grade_and_its_facts_freeze_at_once() {
    let (mut state, id) = hub();
    let user = Address::from([2; 32]);
    state.add_balance(&user, 1_000);
    assert_eq!(grade_at(&state, CHECKPOINT), FinalityGrade::DualFamily);
    assert!(echo_live(&state, 4));
    apply_attachments(&mut state, &naming(user, id)).unwrap();

    // Frozen by a path that never touches the echo window: the reads take
    // the status into account, with no epoch boundary between.
    let epoch = state.epoch_index;
    state
        .settlement
        .domains
        .set_status(DOMAIN, DomainStatus::Frozen)
        .unwrap();
    assert_eq!(state.epoch_index, epoch);
    assert_eq!(grade_at(&state, CHECKPOINT), FinalityGrade::Dual);
    assert!(!echo_live(&state, 4));
    assert!(matches!(
        state.settlement.usable_fact(&id, 12),
        Err(FactError::Frozen { domain: DOMAIN, .. })
    ));
    assert!(state.settlement.consume_fact(&id, 12).is_err());
    assert!(
        !state.settlement.facts.get(&id).unwrap().consumed,
        "a frozen fact is held, not used up"
    );
    let refused = apply_attachments(&mut state, &naming(user, id)).unwrap_err();
    assert!(refused.contains("quarantined"), "{refused}");
    assert_eq!(fact_json(&state, &id)["frozen"], true);

    // The thaw makes the fact usable again.
    state
        .settlement
        .domains
        .set_status(DOMAIN, DomainStatus::Active)
        .unwrap();
    assert_eq!(grade_at(&state, CHECKPOINT), FinalityGrade::DualFamily);
    state.settlement.consume_fact(&id, 12).unwrap();
}

#[test]
fn freezing_takes_the_domain_out_of_the_echo_window() {
    let (mut state, _) = hub();
    assert_eq!(state.settlement.ldf.echoes.len(), 1);
    let _ = crate::settlement::domains::freeze_domain(
        &mut state,
        DOMAIN,
        "contradicted its committed history".into(),
    );
    assert_eq!(
        state.settlement.domains.get(DOMAIN).unwrap().status,
        DomainStatus::Frozen
    );
    assert!(state.settlement.ldf.echoes.is_empty());
    assert_eq!(
        state.settlement.co_finality(CHECKPOINT).unwrap().grade,
        FinalityGrade::Dual
    );
}
