//! The readiness and storage-health series
//! are computed from the chain, not from a number a test writes by hand.
//!
//! Each test here drives the production emit path (`emit_chain_metrics`), or
//! the refusal path that feeds it, and then reads the series out of the
//! Prometheus scrape body. A gauge that is registered and never written is the
//! failure this file exists to catch, and the `metrics_are_written` gate is the
//! static half of the same bar.

use crate::bud::placement::{Class, Directory, Holder};
use crate::chain::blockchain::Blockchain;
use crate::consensus::pow::PoWEngine;
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::metrics::Metrics;
use std::sync::Arc;

/// A chain with metrics bound and no store: the same shape the node builds
/// before it has a database, which is all the emit path needs.
fn chain_with_metrics(chain_id: u64) -> (Blockchain, Arc<Metrics>) {
    let consensus = Arc::new(PoWEngine::new(0));
    let metrics = Arc::new(Metrics::new().expect("metric names are literals in metrics.rs"));
    let bc = Blockchain::new(consensus, None, chain_id, None).with_metrics(metrics.clone());
    (bc, metrics)
}

/// The custodian directory these tests place under: twelve Full holders
/// and two Mobile ones.
fn install_directory(state: &mut AccountState) -> Directory {
    let full = (0..12u8).map(|i| Holder {
        address: [20 + i; 32],
        class: Class::Full,
        quota_bytes: 1 << 40,
        domain: u32::from(i),
    });
    let mobile = (0..2u8).map(|i| Holder {
        address: [40 + i; 32],
        class: Class::Mobile,
        quota_bytes: 1 << 30,
        domain: 99,
    });
    let directory = Directory::new(full.chain(mobile).collect());
    state.bud.set_directory(directory.clone());
    directory
}

/// Register one small object, draw its placement at its seed epoch, and
/// return its key and the physical bytes its live shares hold per class,
/// counted here from the shares so the test does not restate the
/// registry's own sum.
fn register_object(
    state: &mut AccountState,
    owner: Address,
    symbol_size: u16,
) -> (crate::bud::registry::ObjectKey, u64, u64) {
    use crate::bud::limits::{BudLimits, Profile};
    use crate::bud::pipeline::{prepare_public_upload, SpacePlan};
    use crate::bud::placement::Durability;

    let profile = Profile {
        id: 0,
        qr_version: 40,
        symbol_size,
        fps: 10,
        k_max: 16,
    };
    // One segment of fourteen symbols: a Mobile share is an extra a segment of
    // one symbol has no room for.
    let noise: Vec<u8> = (0..u32::from(symbol_size) * 14 / 32)
        .flat_map(|i| {
            crate::core::hash::hash_fields_bytes(&[&symbol_size.to_le_bytes(), &i.to_le_bytes()])
        })
        .collect();
    let space = SpacePlan::of(&profile, state.bud.params(), 0, Durability::Kale).expect("space");
    let upload =
        prepare_public_upload(&noise, &profile, &BudLimits::default(), space).expect("prepare");
    assert_eq!(upload.segments.len(), 1, "the fixture is one segment");
    let key = upload.record.commitment;
    state
        .bud
        .register_object(owner.0, upload.record, 0, 100)
        .expect("register");
    let due = state.bud.params().placement.seed_lag_epochs;
    let directory = state.bud.directory().clone();
    state
        .bud
        .begin_epoch(due, [0x5A; 32], [0x5A; 32], directory);
    let (mut full, mut mobile) = (0u64, 0u64);
    for live in state.bud.shares_of(&key) {
        let bytes = u64::from(live.share.symbols) * u64::from(symbol_size);
        match live.share.class {
            Class::Full => full += bytes,
            Class::Mobile => mobile += bytes,
        }
    }
    (key, full, mobile)
}

/// The recovery trigger is stated in checkpoints, so the export is
/// in checkpoints, and the stall gauge turns on at the threshold.
///
/// The unit is the point. The same lag in blocks means different things on two
/// networks: eight checkpoints is 40 blocks on the testnet and 80 on mainnet, so
/// a rule written against blocks would be wrong on one of them.
///
/// This is a unit test of `emit_chain_metrics` over its own fields rather than
/// of block production: the chain a test can build here is not a testnet one
/// (a testnet chain has to satisfy the genesis ceremony first), so the height
/// the emit path reads is set directly. `integration.rs` already covers the
/// emit path over a real chain.
#[test]
fn finality_gauges_follow_the_chain() {
    use crate::core::chain_config::finality_checkpoint_interval_for_chain_id;
    assert_eq!(
        finality_checkpoint_interval_for_chain_id(45260),
        10,
        "mainnet checkpoints are ten blocks"
    );
    assert_eq!(
        finality_checkpoint_interval_for_chain_id(45261),
        5,
        "testnet checkpoints are five blocks"
    );

    let (mut bc, metrics) = chain_with_metrics(45262);
    let checkpoint = finality_checkpoint_interval_for_chain_id(45262);
    assert_eq!(checkpoint, 2, "devnet checkpoints are two blocks");
    assert_eq!(
        finality_checkpoint_interval_for_chain_id(9999),
        10,
        "a chain id with no network falls back to the mainnet interval"
    );

    // The genesis block is block 0 and is final. Finality lag uses the actual
    // tip index, not the number of blocks retained in memory.
    let genesis = bc.chain[0].clone();
    bc.finalized_height = 0;

    // Under eight intervals this is a lag, not a stall.
    bc.chain = vec![genesis.clone(); 1 + (checkpoint * 4) as usize];
    bc.chain.last_mut().expect("tip").index = checkpoint * 4;
    bc.emit_chain_metrics();
    assert_eq!(metrics.finality_lag.get(), (checkpoint * 4) as i64);
    assert_eq!(metrics.finality_lag_checkpoints.get(), 4);
    assert_eq!(
        metrics.finality_stalled.get(),
        0,
        "four checkpoint intervals is under the recovery trigger"
    );

    bc.chain = vec![genesis; 1 + (checkpoint * 8) as usize];
    bc.chain.last_mut().expect("tip").index = checkpoint * 8;
    bc.emit_chain_metrics();
    assert_eq!(metrics.finality_lag_checkpoints.get(), 8);
    assert_eq!(
        metrics.finality_stalled.get(),
        1,
        "eight checkpoint intervals without finality is the recovery trigger"
    );
    // The block reading of the same moment is the checkpoint reading times the
    // interval, which is exactly why the alert uses the second.
    assert_eq!(metrics.finality_lag.get(), 8 * checkpoint as i64);

    // Finality catching up clears it again: the gauge describes the gap, not a
    // latch, or a node that recovered would alarm forever.
    bc.finalized_height = bc.chain.last().expect("tip").index;
    bc.emit_chain_metrics();
    assert_eq!(metrics.finality_lag.get(), 0);
    assert_eq!(metrics.finality_lag_checkpoints.get(), 0);
    assert_eq!(metrics.finality_stalled.get(), 0);
}

/// A state-root disagreement is counted where it is detected.
///
/// `validate_candidate_chain` returns before any commit, so the counter
/// cannot wait for the next successful block: on a node that refuses every
/// candidate there is no next block, and the one series that explains the
/// outage would stay at zero.
#[test]
fn state_root_mismatch_is_counted_at_the_refusal() {
    let (bc, metrics) = chain_with_metrics(45262);
    let good = bc.chain.clone();
    assert!(
        bc.is_valid_chain(&good),
        "the chain this node built is valid"
    );
    assert_eq!(
        metrics.state_root_mismatch_total.get(),
        0,
        "a valid chain is not a mismatch"
    );

    // Same blocks, one committed root replaced: this node re-executes them and
    // computes a different root, which is the determinism split.
    let mut tampered = good.clone();
    tampered[0].state_root = "ab".repeat(32);
    assert!(!bc.is_valid_chain(&tampered), "the candidate is refused");
    assert_eq!(
        metrics.state_root_mismatch_total.get(),
        1,
        "the refusal is counted"
    );
    assert_eq!(bc.chain, good, "nothing was adopted");
    assert!(metrics
        .encode()
        .contains("budlum_state_root_mismatch_total 1"));
}

/// The B.U.D. health series read the rooted registry.
///
/// Custody is split by validator class because the mobile floor is a promise
/// about how much of the network's custody sits on phones; one total hides it.
/// Segment risk and the repair backlog are different questions and are counted
/// separately: a share that is waiting for its holder's acknowledgement puts
/// its segments at risk while no repair task is open, because repair is lazy
/// and fires only at `f / 2` lost shares.
#[test]
fn bud_health_gauges_read_the_rooted_registry() {
    let (mut bc, metrics) = chain_with_metrics(45262);
    let owner = Address::from([4u8; 32]);
    let directory = install_directory(&mut bc.state);
    let (_wide_key, wide_full, wide_mobile) = register_object(&mut bc.state, owner, 128);
    let (_narrow_key, narrow_full, narrow_mobile) = register_object(&mut bc.state, owner, 64);
    let (full_bytes, mobile_bytes) = (wide_full + narrow_full, wide_mobile + narrow_mobile);
    bc.emit_chain_metrics();

    assert_eq!(metrics.bud_objects.get(), 2);
    assert_eq!(
        metrics.bud_segments_at_risk.get(),
        0,
        "a pending acknowledgement is not a lost share"
    );
    assert_eq!(metrics.bud_repair_backlog.get(), 0);

    let scrape = metrics.encode();
    assert_eq!(
        parse_labelled(&scrape, "budlum_bud_custody_bytes", "full"),
        i64::try_from(full_bytes).expect("fits")
    );
    assert_eq!(
        parse_labelled(&scrape, "budlum_bud_custody_bytes", "mobile"),
        i64::try_from(mobile_bytes).expect("fits")
    );
    assert!(mobile_bytes > 0, "the rule places Mobile shares too");
    assert_ne!(
        full_bytes, mobile_bytes,
        "the two classes are reported apart, not summed"
    );

    // One Full holder goes silent and stays away past its loss time: its
    // shares are renewed at once, and until the new holders acknowledge, the
    // segments are at risk and the renewals are the repair backlog.
    let silent = [20u8; 32];
    let since = bc.state.bud.params().placement.seed_lag_epochs;
    assert!(bc.state.bud.mark_unseen(&silent, since) > 0);
    let lost_at = since + bc.state.bud.params().audit_epochs().full_loss;
    // Every Full custodian holds a share of both objects, so the renewal
    // goes to a custodian that joined after the placement.
    let mut grown = directory.holders().to_vec();
    grown.push(Holder {
        address: [35; 32],
        class: Class::Full,
        quota_bytes: 1 << 40,
        domain: 35,
    });
    bc.state
        .bud
        .begin_epoch(lost_at, [0x5B; 32], [0x5B; 32], Directory::new(grown));
    bc.emit_chain_metrics();
    let registry = &bc.state.bud;
    assert!(
        metrics.bud_segments_at_risk.get() > 0,
        "the loss is visible until its renewal is acknowledged"
    );
    assert_eq!(
        metrics.bud_segments_at_risk.get(),
        i64::try_from(registry.total_segments_at_risk()).expect("fits"),
        "the series is the registry's own answer"
    );
    assert!(
        registry.repair_backlog() > 0,
        "a lost share is renewed at once"
    );
    assert_eq!(
        metrics.bud_repair_backlog.get(),
        i64::try_from(registry.repair_backlog()).expect("fits")
    );

    let body = metrics.encode();
    let backlog_line = format!("budlum_bud_repair_backlog {}", registry.repair_backlog());
    for line in ["budlum_bud_objects 2", backlog_line.as_str()] {
        assert!(body.contains(line), "missing {line} in the scrape");
    }
}

/// Open-audit latency is how long the audits of the book have waited, on the
/// placement rule a new chain runs.
#[test]
fn open_audit_latency_is_read_from_the_book() {
    let (mut bc, metrics) = chain_with_metrics(45262);
    let owner = Address::from([6u8; 32]);
    install_directory(&mut bc.state);
    let (key, _, _) = register_object(&mut bc.state, owner, 128);
    bc.state.bud.ack_all(&key);
    // Someone asks for the segment: every holder of it answers.
    bc.state.bud.request_audit(&key, 0).expect("asked for");
    let epoch = bc.state.bud.epoch() + 1;
    let directory = bc.state.bud.directory().clone();
    bc.state
        .bud
        .begin_epoch(epoch, [0x5C; 32], [0x5C; 32], directory);
    let holders = bc.state.bud.shares_of(&key).len();
    let opened = bc.state.bud.open_audit_ages(epoch).len();
    assert_eq!(opened, holders, "every holder of the segment is asked");
    bc.state.epoch_index = epoch + 2;
    bc.emit_chain_metrics();
    let body = metrics.encode();
    assert_eq!(
        parse_scalar(&body, "budlum_bud_audit_latency_seconds_count"),
        opened as f64
    );
    let expected = 2 * crate::core::chain_config::epoch_seconds_for_chain_id(45262);
    assert_eq!(
        parse_scalar(&body, "budlum_bud_audit_latency_seconds_sum"),
        (expected * opened as u64) as f64
    );
}

/// The custody byte count is the physical count: symbols times the symbol size
/// of the profile that placed them. A logical-size reading would let an
/// operator believe a phone holds a whole object when it holds a share.
#[test]
fn bud_custody_bytes_count_symbols_times_symbol_size() {
    let (mut bc, _metrics) = chain_with_metrics(45262);
    let owner = Address::from([5u8; 32]);
    install_directory(&mut bc.state);
    let (_key, expected_full, expected_mobile) = register_object(&mut bc.state, owner, 128);
    let (full, mobile) = bc.state.bud.custody_bytes_by_class();
    assert_eq!(full, expected_full);
    assert_eq!(mobile, expected_mobile);
    // The helper and the registry must not both be counting zero.
    assert!(expected_full > 0, "a registered object holds bytes");
    assert_eq!(
        bc.state.bud.object_count(),
        1,
        "exactly the object this test registered"
    );
}

/// Read one unlabelled numeric sample from a Prometheus text body.
fn parse_scalar(body: &str, name: &str) -> f64 {
    body.lines()
        .find_map(|line| line.strip_prefix(name))
        .and_then(|rest| rest.trim().parse::<f64>().ok())
        .unwrap_or_else(|| panic!("series {name} missing or non-numeric in: {body}"))
}

/// Read `name{class="value"}` out of a Prometheus text body.
fn parse_labelled(body: &str, name: &str, label: &str) -> i64 {
    let needle = format!("{name}{{class=\"{label}\"}} ");
    body.lines()
        .find_map(|line| line.strip_prefix(&needle))
        .unwrap_or_else(|| panic!("series {name} with class={label} missing from: {body}"))
        .trim()
        .parse()
        .expect("series value is an integer")
}
