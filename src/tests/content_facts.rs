//! B.U.D. content facts end to end: the record fact a requester proves, the
//! mirror the owner names, and the deletion fact and mirror notice the block
//! end writes once the object is deleted.

use crate::bud::limits::{BudLimits, Profile};
use crate::bud::pipeline::prepare_public_upload;
use crate::bud::tx::BudTx;
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};
use crate::domain::plugin::default_domain;
use crate::domain::types::ConsensusKind;
use crate::execution::executor::Executor;
use crate::settlement::content_facts::{
    content_record_fact, deletion_fact, record_deletions, ContentFactTx, ContentRecord,
    DeletionRecord, Mirror, VisibilityClass,
};
use crate::settlement::domains::SettlementTx;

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
