//! B.U.D. content facts end to end: the record fact a requester proves, the
//! mirror the owner names, the deletion fact and mirror notice the block end
//! writes once the object is deleted, the custody fact that sets a domain's
//! data availability, and the finality those facts wait for before they
//! leave the hub.

use crate::bud::limits::{BudLimits, Profile};
use crate::bud::pipeline::prepare_public_upload;
use crate::bud::tx::BudTx;
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};
use crate::domain::default_domain;
use crate::domain::types::ConsensusKind;
use crate::execution::executor::Executor;
use crate::settlement::content_facts::{
    content_record_fact, custody_fact, deletion_fact, record_deletions, ContentFactTx,
    ContentRecord, CustodyRecord, DeletionRecord, Mirror, VisibilityClass,
};
use crate::settlement::domains::SettlementTx;
use crate::settlement::registries::FactError;

const P: Profile = Profile {
    id: 0,
    qr_version: 40,
    symbol_size: 128,
    fps: 10,
    k_max: 16,
};
const MIRROR_DOMAIN: u32 = 7;

fn tx(from: Address, nonce: u64, kind: TransactionType) -> Transaction {
    Transaction::new_with_chain_id(
        from,
        Address::zero(),
        0,
        1,
        nonce,
        Vec::new(),
        DEFAULT_CHAIN_ID,
        kind,
    )
}

fn content_tx(from: Address, nonce: u64, inner: ContentFactTx) -> Transaction {
    tx(
        from,
        nonce,
        TransactionType::Settlement(SettlementTx::ContentFacts(Box::new(inner))),
    )
}

fn apply(state: &mut AccountState, t: &Transaction) -> Result<(), String> {
    Executor::apply_transaction_checked(state, t).map_err(|e| e.to_string())
}

/// A hub with four custodians, a mirror domain and one public object.
fn hub_with_object(uploader: Address) -> (AccountState, [u8; 32]) {
    let mut state = AccountState::new();
    state.add_balance(&uploader, 10_000);
    for id in [10u8, 11, 12, 13] {
        state.add_validator(Address::from([id; 32]), 50_000);
    }
    state.install_bud_directory();
    let domain = default_domain(
        MIRROR_DOMAIN,
        ConsensusKind::PoA,
        DEFAULT_CHAIN_ID,
        "poa-authority-quorum",
        1,
    );
    state.settlement.domains.register(domain).unwrap();
    let space =
        crate::bud::pipeline::committed_symbols(&P, &crate::bud::BudParams::default()).unwrap();
    let up = prepare_public_upload(
        &b"content other chains point at".repeat(16),
        &P,
        &BudLimits::default(),
        space,
    )
    .unwrap();
    let key = up.record.commitment;
    let register = tx(
        uploader,
        0,
        TransactionType::Bud(Box::new(BudTx::RegisterObject {
            record: up.record,
            lifetime_epochs: 100,
            gateway: None,
            max_fee: None,
            ticket: None,
        })),
    );
    apply(&mut state, &register).unwrap();
    (state, key)
}

#[test]
fn a_content_record_fact_is_proven_on_request() {
    let uploader = Address::from([1u8; 32]);
    let requester = Address::from([2u8; 32]);
    let (mut state, key) = hub_with_object(uploader);
    state.add_balance(&requester, 1_000);
    state.current_block_height = 12;

    apply(
        &mut state,
        &content_tx(requester, 0, ContentFactTx::Prove { object: key }),
    )
    .unwrap();
    let entry = state.bud.object(&key).unwrap();
    let record = ContentRecord::of(&key, entry, false);
    assert_eq!(record.visibility, VisibilityClass::Public);
    assert_eq!(record.owner, uploader.0);
    // Placement is drawn later: the custody does not stand yet.
    assert!(!record.custody_healthy);
    let id = content_record_fact(&record, 12).id();
    let stored = state.settlement.facts.live(&id, 12).unwrap();
    assert_eq!(stored.first_prover, requester);
    assert_eq!(stored.fact.value_hash, record.value_hash());

    // An object that is not live has no record.
    assert!(apply(
        &mut state,
        &content_tx(requester, 1, ContentFactTx::Prove { object: [0xEE; 32] }),
    )
    .is_err());
}

#[test]
fn a_deleted_object_leaves_a_fact_and_notifies_its_mirrors() {
    let uploader = Address::from([1u8; 32]);
    let stranger = Address::from([3u8; 32]);
    let (mut state, key) = hub_with_object(uploader);
    state.add_balance(&stranger, 1_000);
    let mirror = Mirror {
        domain: MIRROR_DOMAIN,
        contract: [0xC0; 32],
        token: [0x01; 32],
    };

    // Only the owner names a mirror, and only on a registered domain.
    assert!(apply(
        &mut state,
        &content_tx(
            stranger,
            0,
            ContentFactTx::RegisterMirror {
                object: key,
                mirror
            }
        ),
    )
    .is_err());
    let unknown = Mirror {
        domain: 999,
        ..mirror
    };
    assert!(apply(
        &mut state,
        &content_tx(
            uploader,
            1,
            ContentFactTx::RegisterMirror {
                object: key,
                mirror: unknown
            }
        ),
    )
    .is_err());
    apply(
        &mut state,
        &content_tx(
            uploader,
            1,
            ContentFactTx::RegisterMirror {
                object: key,
                mirror,
            },
        ),
    )
    .unwrap();
    assert_eq!(state.settlement.mirrors.mirrors_of(&key), vec![mirror]);

    // The owner deletes the object; the block end writes the fact.
    state.current_block_height = 20;
    apply(
        &mut state,
        &tx(
            uploader,
            2,
            TransactionType::Bud(Box::new(BudTx::DeleteObject { object: key })),
        ),
    )
    .unwrap();
    assert!(state.bud.object(&key).is_none());
    record_deletions(&mut state, 20);

    let record = DeletionRecord {
        commitment: key,
        kind: crate::bud::registry::TombstoneKind::OwnerDeleted,
        epoch: state.bud.epoch(),
    };
    let id = deletion_fact(&record, 20).id();
    let stored = state.settlement.facts.live(&id, 20).unwrap();
    assert_eq!(stored.first_prover, Address::zero());
    let notices = state.settlement.mirrors.notices_for(MIRROR_DOMAIN);
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].1.deletion_fact, id);
    assert_eq!(notices[0].1.mirror, mirror);
    assert!(state.settlement.mirrors.mirrors_of(&key).is_empty());
    // The queue was drained: a second block end writes nothing new.
    record_deletions(&mut state, 21);
    assert_eq!(state.settlement.mirrors.notices_for(MIRROR_DOMAIN).len(), 1);
}

/// One block deletes an object, takes it in again and takes it down: two
/// deletions of different kinds under one fact id. The mirror of the second
/// upload hears of it as well.
#[test]
fn a_second_deletion_in_a_block_reaches_the_mirrors_of_the_second_upload() {
    use crate::bud::registry::TombstoneKind;
    let (mut state, key) = hub_with_object(Address::from([1u8; 32]));
    let mirror = Mirror {
        domain: MIRROR_DOMAIN,
        contract: [0xC0; 32],
        token: [0x02; 32],
    };
    let fact = |kind| {
        let epoch = state.bud.epoch();
        let commitment = key;
        deletion_fact(
            &DeletionRecord {
                commitment,
                kind,
                epoch,
            },
            20,
        )
    };
    let (first, second) = (
        fact(TombstoneKind::OwnerDeleted),
        fact(TombstoneKind::Takedown),
    );
    assert_eq!(first.id(), second.id());
    state
        .settlement
        .facts
        .record(first.clone(), Address::zero(), 20, None)
        .unwrap();
    state.settlement.mirrors.register(key, mirror).unwrap();
    state.bud.note_deletion(&key, TombstoneKind::Takedown);
    record_deletions(&mut state, 20);
    let notices = state.settlement.mirrors.notices_for(MIRROR_DOMAIN);
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].1.deletion_fact, first.id());
    assert!(state.settlement.mirrors.mirrors_of(&key).is_empty());
}

/// Seat a one-member work-lane committee: the chain runs LDF from here on.
fn run_ldf(state: &mut AccountState) {
    use crate::consensus::ldf::lanes::{CommitteeSeat, LaneMember, LaneSet};
    use crate::consensus::ldf::sig::{Lane, LaneSigner};
    let signer = LaneSigner::lms(budlum_budl::lms::LmsHeight::H5, [7; 32], [7; 16]);
    let mut committee = LaneSet::new(Lane::B);
    committee
        .insert(LaneMember {
            id: [7; 32],
            weight: 1,
            key: signer.key(),
            export_key: Vec::new(),
            next: None,
            standby: None,
        })
        .unwrap();
    state.settlement.ldf.committee = committee;
    state.settlement.ldf.committee_seats = vec![CommitteeSeat {
        seat: 0,
        member: [7; 32],
    }];
}

#[test]
fn a_custody_proof_sets_the_data_availability_of_the_domain_whose_data_it_holds() {
    let uploader = Address::from([1u8; 32]);
    let requester = Address::from([2u8; 32]);
    let (mut state, key) = hub_with_object(uploader);
    state.add_balance(&requester, 1_000);
    let operator = state
        .settlement
        .domains
        .get(MIRROR_DOMAIN)
        .unwrap()
        .operator
        .unwrap();
    state.add_balance(&operator, 1_000);
    state
        .settlement
        .domains
        .get_mut(MIRROR_DOMAIN)
        .unwrap()
        .last_committed_height = 40;
    state.current_block_height = 30;

    // Only the operator names the domain's data, and only up to a committed
    // height.
    let bind = |through_height| ContentFactTx::BindDomainData {
        domain: MIRROR_DOMAIN,
        object: key,
        through_height,
    };
    assert!(apply(&mut state, &content_tx(requester, 0, bind(32))).is_err());
    assert!(apply(&mut state, &content_tx(operator, 0, bind(41))).is_err());
    apply(&mut state, &content_tx(operator, 0, bind(32))).unwrap();
    assert!(
        apply(&mut state, &content_tx(operator, 1, bind(32))).is_err(),
        "a new binding covers more heights"
    );
    assert!(!state.settlement.domain_data.available(MIRROR_DOMAIN, 10));

    // Before placement the custody does not stand: the fact says so and the
    // flag stays down.
    apply(
        &mut state,
        &content_tx(requester, 0, ContentFactTx::ProveCustody { object: key }),
    )
    .unwrap();
    let early = CustodyRecord::of(&key, state.bud.object(&key).unwrap(), state.epoch_index);
    assert!(!early.healthy);
    assert!(state
        .settlement
        .facts
        .live(&custody_fact(&early, 30).id(), 30)
        .is_some());
    assert!(!state.settlement.domain_data.available(MIRROR_DOMAIN, 10));

    // Placed and acknowledged: a new proof sets the flag up to the covered
    // height.
    state.bud.ack_all(&key);
    state.current_block_height = 31;
    apply(
        &mut state,
        &content_tx(requester, 1, ContentFactTx::ProveCustody { object: key }),
    )
    .unwrap();
    let record = CustodyRecord::of(&key, state.bud.object(&key).unwrap(), state.epoch_index);
    assert!(record.healthy);
    assert!(record.placement_epoch.is_some());
    assert!(state.settlement.domain_data.available(MIRROR_DOMAIN, 32));
    assert!(!state.settlement.domain_data.available(MIRROR_DOMAIN, 33));
    let base = crate::consensus::universal_finality::FinalityGuarantee::settlement_hub();
    let guarantee = state.settlement.domain_guarantee(MIRROR_DOMAIN, 20, base);
    assert!(guarantee.data_availability);
    assert!(guarantee.label().ends_with("|data-available"));
    assert!(
        !state
            .settlement
            .domain_guarantee(MIRROR_DOMAIN, 33, base)
            .data_availability
    );
    assert!(
        !guarantee.meet(&base).data_availability,
        "a route keeps the flag only when every leg has it"
    );

    // The owner deletes the object: the end of the block clears the flag.
    apply(
        &mut state,
        &tx(
            uploader,
            1,
            TransactionType::Bud(Box::new(BudTx::DeleteObject { object: key })),
        ),
    )
    .unwrap();
    record_deletions(&mut state, 31);
    assert!(!state.settlement.domain_data.available(MIRROR_DOMAIN, 20));
    assert!(state.settlement.domain_data.get(MIRROR_DOMAIN).is_some());
}

#[test]
fn content_facts_leave_the_hub_only_from_final_checkpoints() {
    let uploader = Address::from([1u8; 32]);
    let requester = Address::from([2u8; 32]);
    let (mut state, key) = hub_with_object(uploader);
    state.add_balance(&requester, 1_000);
    state.current_block_height = 12;
    apply(
        &mut state,
        &content_tx(requester, 0, ContentFactTx::Prove { object: key }),
    )
    .unwrap();
    let record = ContentRecord::of(&key, state.bud.object(&key).unwrap(), false);
    let id = content_record_fact(&record, 12).id();
    // Without LDF the hub height is final as soon as it is written.
    assert!(state.settlement.usable_fact(&id, 12).is_ok());

    run_ldf(&mut state);
    state.settlement.ldf.final_height = 11;
    assert!(matches!(
        state.settlement.usable_fact(&id, 12),
        Err(FactError::NotFinal(_))
    ));
    let view = crate::settlement::binding_proof::fact_json(&state, &id);
    assert_eq!(view["final"], false);
    assert!(state.settlement.consume_fact(&id, 12).is_err());

    state.settlement.ldf.final_height = 12;
    assert!(state.settlement.usable_fact(&id, 12).is_ok());
    assert_eq!(
        crate::settlement::binding_proof::fact_json(&state, &id)["final"],
        true
    );
}
