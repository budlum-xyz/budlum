use super::*;
use crate::bud::custody::{symbol_leaf, Audit};
use crate::bud::limits::{BudLimits, Profile};
use crate::bud::pipeline::{prepare_public_upload, test_space, PreparedUpload};
use crate::bud::registry::{Address, BudRegistry, ObjectKey};
use crate::bud::symbol_protocol::{
    build_symbol_range_response_with_path, SymbolRangeRequest, VerifiedSymbolItem,
};
use crate::core::hash::hash_fields_bytes;
use std::collections::BTreeMap;

const P: Profile = Profile {
    id: 0,
    qr_version: 40,
    symbol_size: 128,
    fps: 10,
    k_max: 16,
};

const NODE: Address = [10; 32];

/// A store that holds what the test hands it.
#[derive(Default)]
struct Store(BTreeMap<(ObjectKey, u64, u32), VerifiedSymbolItem>);

impl ShareStore for Store {
    fn item(&self, object: &ObjectKey, segment: u64, esi: u32) -> Option<VerifiedSymbolItem> {
        self.0.get(&(*object, segment, esi)).cloned()
    }

    fn holds_range(&self, object: &ObjectKey, segment: u64, first_esi: u32, count: u32) -> bool {
        (first_esi..first_esi.saturating_add(count))
            .all(|esi| self.0.contains_key(&(*object, segment, esi)))
    }
}

fn noise(tag: u8, n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0u64;
    while out.len() < n {
        out.extend_from_slice(&hash_fields_bytes(&[&[tag], &i.to_le_bytes()]));
        i += 1;
    }
    out.truncate(n);
    out
}

fn upload(tag: u8) -> PreparedUpload {
    prepare_public_upload(&noise(tag, 900), &P, &BudLimits::default(), test_space(&P)).unwrap()
}

/// Store every symbol of `node`'s shares of `up`, except `skip`.
fn deliver(
    r: &BudRegistry,
    store: &mut Store,
    up: &PreparedUpload,
    node: Address,
    skip: Option<u32>,
) {
    let key = up.record.commitment;
    for share in r.holder_shares(&key, &node) {
        let segment = share.segment;
        let seg = usize::try_from(segment).unwrap();
        let leaves: Vec<(u32, [u8; 32])> = up
            .segments
            .get(seg)
            .expect("the upload codes this segment")
            .iter()
            .map(|s| (s.esi, symbol_leaf(&s.data)))
            .collect();
        let path = up.segment_path(segment).unwrap();
        for esi in share.share.first_esi..share.share.first_esi + share.share.symbols {
            if Some(esi) == skip {
                continue;
            }
            let items = build_symbol_range_response_with_path(
                &SymbolRangeRequest {
                    object: key,
                    segment,
                    first_esi: esi,
                    count: 1,
                },
                &leaves,
                &path,
                up.segments.get(seg).expect("the upload codes this segment"),
            )
            .unwrap()
            .items;
            for item in items {
                store.0.insert((key, segment, esi), item);
            }
        }
    }
}

fn at(height: u64) -> DutyAt {
    DutyAt {
        node: NODE,
        epoch: 3,
        height,
        blocks_per_epoch: 50,
        lane_bytes: crate::mempool::pool::DEFAULT_DUTY_BLOCK_BYTES,
    }
}

#[test]
fn a_full_node_acknowledges_only_shares_it_holds_whole() {
    let mut r = BudRegistry::with_full_custodians(4);
    let (a, b) = (upload(1), upload(2));
    for up in [&a, &b] {
        r.register_object([1; 32], up.record.clone(), 0, 40)
            .unwrap();
    }
    r.place_pending(0);
    let mut store = Store::default();
    deliver(&r, &mut store, &a, NODE, None);
    let first_of_b = r.holder_shares(&b.record.commitment, &NODE)[0]
        .share
        .first_esi;
    deliver(&r, &mut store, &b, NODE, Some(first_of_b));

    let plan = plan(&r, &store, &at(150));
    assert_eq!(plan.tasks, vec![DutyTask::Ack(vec![a.record.commitment])]);
    assert_eq!(plan.withheld, 1, "the object with one symbol missing waits");

    // The batch the plan names is what the chain takes.
    let Some(BudTx::CustodyAckBatch { objects }) = plan.tasks[0].transaction() else {
        panic!("an acknowledgment batch");
    };
    assert_eq!(r.ack_batch(&objects, &NODE), Ok(1));
    let again = super::plan(&r, &store, &at(151));
    assert!(again.tasks.is_empty(), "nothing left it holds whole");
    assert_eq!(again.withheld, 1);

    // A node that stores nothing acknowledges nothing.
    let empty = super::plan(
        &r,
        &Store::default(),
        &DutyAt {
            node: [11; 32],
            ..at(152)
        },
    );
    assert!(empty.tasks.is_empty());
    assert_eq!(empty.withheld, 2);
}

#[test]
fn an_open_audit_is_answered_from_the_store_and_the_chain_takes_it() {
    let mut r = BudRegistry::with_full_custodians(4);
    let up = upload(3);
    let key = up.record.commitment;
    r.register_placed([1; 32], up.record.clone(), 0, 40)
        .unwrap();
    let mut store = Store::default();
    deliver(&r, &mut store, &up, NODE, None);
    let share = r.holder_shares(&key, &NODE)[0];
    let view = r.object_view(&key).unwrap();
    let position = view.share_ref(&share).unwrap().first_position + 1;
    let audit = Audit {
        segment: share.segment,
        position,
        sub_block: 1,
    };
    r.open_audit(&key, NODE, audit, 5);
    let plan = plan(&r, &store, &at(150));
    let Some(DutyTask::Prove(proofs)) = plan.tasks.first() else {
        panic!("a proof batch first, got {:?}", plan.tasks);
    };
    assert_eq!(proofs.len(), 1);
    assert_eq!(r.submit_proofs(&NODE, proofs, 3), Ok(1));
    assert!(r.open_audits_for(&NODE).is_empty());
}

#[test]
fn the_duty_loop_sends_one_duty_transaction_and_waits_for_it() {
    let tx = |n: u8| BudTx::CustodyAckBatch {
        objects: vec![[n; 32]],
    };
    let plan_of = |n: u8| DutyPlan {
        tasks: vec![DutyTask::Ack(vec![[n; 32]])],
        ..DutyPlan::default()
    };
    let mut w = DutyWorker::new();
    assert_eq!(
        w.step(10, 7, &plan_of(1)),
        DutyStep::Send {
            tx: Box::new(tx(1)),
            nonce: 7
        }
    );
    w.sent(7, 10);
    // The same block again does nothing.
    assert_eq!(w.step(10, 7, &plan_of(1)), DutyStep::Idle);
    // Blocks pass without it: the worker waits, sending nothing else.
    for h in 11..10 + PENDING_TIMEOUT_BLOCKS {
        assert_eq!(w.step(h, 7, &plan_of(2)), DutyStep::Wait, "height {h}");
    }
    // It lands: the chain's nonce moves past it, and the next duty goes.
    assert_eq!(
        w.step(30, 8, &plan_of(2)),
        DutyStep::Send {
            tx: Box::new(tx(2)),
            nonce: 8
        }
    );
    w.sent(8, 30);
    // A duty transaction the pool dropped stops being waited for.
    assert_eq!(w.step(31, 8, &plan_of(3)), DutyStep::Wait);
    assert_eq!(
        w.step(30 + PENDING_TIMEOUT_BLOCKS, 8, &plan_of(3)),
        DutyStep::Send {
            tx: Box::new(tx(3)),
            nonce: 8
        }
    );
    // No duty, no transaction.
    let mut idle = DutyWorker::new();
    assert_eq!(idle.step(1, 0, &DutyPlan::default()), DutyStep::Idle);
    assert!(idle.pending().is_none());
}

#[test]
fn an_ack_batch_is_cut_to_the_duty_lane_share() {
    let mut r = BudRegistry::with_full_custodians(4);
    let mut store = Store::default();
    let mut keys = Vec::new();
    for tag in 0..40u8 {
        let up = upload(100 + tag);
        r.register_object([1; 32], up.record.clone(), 0, 40)
            .unwrap();
        keys.push(up);
    }
    r.place_pending(0);
    for up in &keys {
        deliver(&r, &mut store, up, NODE, None);
    }
    let narrow = DutyAt {
        lane_bytes: SIGNATURE_ROOM_BYTES + 2_000,
        ..at(150)
    };
    let plan = plan(&r, &store, &narrow);
    let Some(DutyTask::Ack(objects)) = plan.tasks.first() else {
        panic!("an acknowledgment batch");
    };
    assert!(!objects.is_empty() && objects.len() < keys.len());
    assert!(
        objects.windows(2).all(|w| w[0] < w[1]),
        "strictly ascending"
    );
}
