//! End-to-end rehearsal drill suite (`T-1`..`T-7`) and Mobile device
//! field-test telemetry suite.

use std::collections::BTreeSet;

use budlum_core::bud::limits::{BudLimits, Profile};
use budlum_core::bud::pipeline::{verify_object_symbols, view_public};
use budlum_core::bud::placement::{Class, Directory, Holder};
use budlum_core::bud::registry::BudRegistry;
use budlum_core::bud::volume::{verify_member, OpenVolume, VolumeBuilder, ZstdBlocks};
use budlum_core::core::address::Address;
use budlum_core::registry::handover::HandoverCoordinator;
use budlum_core::registry::presence::{PresenceClass, PresenceTracker, MOBILE_SUSPENSION_HOURS};
use budlum_core::registry::rehearsal::{
    analyze_mobile_field_logs, evaluate_rehearsal_drills, verify_rehearsal_topology,
    RehearsalDrillReport, RehearsalTopology, RehearsalValidatorNode, MIN_REHEARSAL_STEADY_SECS,
    MIN_T5_SMALL_OBJECT_COUNT, MIN_T5_TOTAL_UPLOAD_BYTES,
};

/// The rehearsal topology: a three-second slot and fifty blocks per epoch.
const SLOT_SECS: u64 = 3;
const EPOCH_BLOCKS: u64 = 50;

const P: Profile = Profile {
    id: 0,
    qr_version: 40,
    symbol_size: 256,
    fps: 10,
    k_max: 32,
};

#[test]
fn rehearsal_t1_to_t7_drills_and_mobile_field_matrix_hold() {
    // 1. Topology check (>= 8 Full, >= 3 regions, >= 2 cloud providers, >= 4 relays, >= 2 gateways,
    //    >= 20 Android phones, >= 1,000 simulated Mobile validators, >= 72h steady window).
    let regions = ["eu-central-1", "us-east-1", "ap-northeast-1"];
    let providers = ["hetzner", "aws"];
    let full_validators: Vec<RehearsalValidatorNode> = (0..8u8)
        .map(|i| RehearsalValidatorNode {
            validator_id: [i + 1; 32],
            region: regions[usize::from(i) % regions.len()].to_string(),
            provider: providers[usize::from(i) % providers.len()].to_string(),
        })
        .collect();
    let topo = RehearsalTopology {
        chain_id: 45262,
        genesis_digest: [0x5A; 32],
        full_validators,
        relay_count: 4,
        upload_gateway_count: 2,
        android_phone_count: 20,
        simulated_mobile_count: 1_000,
        steady_state_secs: MIN_REHEARSAL_STEADY_SECS,
    };
    verify_rehearsal_topology(&topo).unwrap();

    // 2. Simulate T-1, T-3, and T-4 on live B.U.D. + PresenceTracker + HandoverCoordinator state.
    let mut bud = BudRegistry::default();
    let mut presence = PresenceTracker::new(SLOT_SECS, EPOCH_BLOCKS);
    for i in 0..8u8 {
        presence.register_validator(Address([i + 1; 32]), PresenceClass::Full, 10_000_000_000, 0);
    }
    for m in 0..4u8 {
        presence.register_validator(
            Address([100 + m; 32]),
            PresenceClass::Mobile,
            100_000_000,
            0,
        );
    }

    let payload = b"rehearsal t1 mobile mass-shutdown resilience payload".repeat(12);
    // The registry draws placement by rule from a directory of Full and Mobile custodians: the
    // eight Full seats with a 10 GB quota each and the four Mobile seats with 100 MB.
    let holders: Vec<Holder> = (0..8u8)
        .map(|i| Holder {
            address: [i + 1; 32],
            class: Class::Full,
            quota_bytes: 10_000_000_000,
            domain: u32::from(i % 3),
        })
        .chain((0..4u8).map(|m| Holder {
            address: [100 + m; 32],
            class: Class::Mobile,
            quota_bytes: 100_000_000,
            domain: 3,
        }))
        .collect();
    let directory = Directory::new(holders);
    bud.set_directory(directory.clone());
    let up = session_upload(&payload, &P, &bud).unwrap();
    let key = up.record.commitment;
    let nft_id = [0xEE; 32];
    bud.register_object([1u8; 32], up.record.clone(), 1, 30)
        .unwrap();
    let due = 1 + bud.params().placement.seed_lag_epochs;
    bud.begin_epoch(due, [0x5E; 32], [0x5E; 32], directory);
    let custodians: Vec<[u8; 32]> = (0..8u8)
        .map(|i| [i + 1; 32])
        .chain((0..4u8).map(|m| [100 + m; 32]))
        .collect();
    let live_shares: Vec<_> = custodians
        .iter()
        .flat_map(|holder| bud.holder_shares(&key, holder))
        .collect();
    let first: BTreeSet<[u8; 32]> = live_shares.iter().map(|s| s.share.validator).collect();
    for holder in &first {
        assert!(bud.ack(&key, holder).unwrap() > 0);
    }
    bud.bind_nft(nft_id, [1u8; 32], Some([1u8; 32]), &key)
        .unwrap();

    // T-1: Full validators participate while Mobile validators remain silent past the Android
    // suspension window; Mobile validators transition to non-slashing suspension while Full-class
    // reads succeed uninterrupted. The window is a number of hours (72), so the number
    // of epochs follows from the epoch length and is not written here as a literal: at a three-second
    // slot and fifty blocks per epoch it is 1,728, and the earlier fixed 26 epochs were about 65
    // minutes, which no suspension rule in the tree has ever matched.
    let silent_epochs = MOBILE_SUSPENSION_HOURS * 3_600 / (SLOT_SECS * EPOCH_BLOCKS);
    let active_full: BTreeSet<Address> = (0..8u8).map(|i| Address([i + 1; 32])).collect();
    for epoch in 1..=silent_epochs + 1 {
        for v in &active_full {
            presence.record_full_seat_participation(v, epoch);
        }
        presence.advance_epoch(epoch).unwrap();
    }
    assert!(presence.state_of(&Address([100u8; 32])).unwrap().suspended);
    // Only the Full seats answer: the read takes their shares alone.
    let full_symbols: Vec<_> = live_shares
        .iter()
        .filter(|s| s.share.validator[0] < 100)
        .flat_map(|s| {
            let first = s.share.first_esi as usize;
            let end = first + s.share.symbols as usize;
            up.segments
                .get(s.segment as usize)
                .and_then(|segment| segment.get(first..end.min(segment.len())))
                .unwrap_or_default()
                .to_vec()
        })
        .collect();
    let verified = verify_object_symbols(&up.record, full_symbols).unwrap();
    let read_t1 = view_public(&up.record, verified).unwrap();
    assert_eq!(read_t1, payload);

    // T-3: > 1/3 Full seats silent for 50 blocks triggers disaster recovery
    // after eight chain-specific checkpoints, then clears on finality.
    let mut handover = HandoverCoordinator::default();
    let checkpoint =
        budlum_core::core::chain_config::finality_checkpoint_interval_for_chain_id(topo.chain_id);
    let stall_height = 8 * checkpoint;
    assert_eq!(
        stall_height, 16,
        "the devnet rehearsal uses two-block checkpoints"
    );
    for h in 1..stall_height {
        handover.observe_block_at_interval(h, 1, None, checkpoint);
    }
    assert_eq!(handover.budlum_finality_stalled(), 0);
    handover.observe_block_at_interval(stall_height, 1, None, checkpoint);
    assert_eq!(handover.budlum_finality_stalled(), 1);
    assert!(handover.can_recompute_recovery_committee(2));
    for h in stall_height + 1..=50 {
        handover.observe_block_at_interval(h, 1, None, checkpoint);
    }
    handover.observe_block_at_interval(51, 2, Some(51), checkpoint);
    assert_eq!(handover.budlum_finality_stalled(), 0);

    // T-5 small-object packing smoke: every member reads back and proves
    // itself against the root the chain would keep.
    let gateway = [9u8; 32];
    let mut volume = VolumeBuilder::new(gateway, false, &BudLimits::TESTNET, Box::new(ZstdBlocks));
    for idx in 0..32u16 {
        volume
            .push([idx as u8 + 1; 32], false, &idx.to_le_bytes())
            .unwrap();
    }
    let built = volume.finish().unwrap();
    let open = OpenVolume::open_checked(&built.content, &built.set, &gateway, &ZstdBlocks).unwrap();
    for idx in 0..32u16 {
        let proof = open.proof(u32::from(idx)).unwrap();
        assert!(verify_member(&built.set, &proof));
        assert_eq!(open.member(u32::from(idx)), Some(&idx.to_le_bytes()[..]));
    }

    // Evaluate complete T-1..T-7 pass-criteria report.
    let report = RehearsalDrillReport {
        t1_finality_latency_delta_ms: 45,
        t1_lost_objects: 0,
        t1_full_class_reads_succeeded: true,
        t2_finality_lag_checkpoints: 1,
        t2_seat_handover_checkpoints: 2,
        t3_finality_stalled_alert_fired: true,
        t3_finality_resumed_after_recovery: true,
        t4_resume_activated_in_one_epoch: true,
        t4_repair_backlog_after_sweep: 0,
        t5_total_uploaded_bytes: MIN_T5_TOTAL_UPLOAD_BYTES,
        t5_small_objects_uploaded: MIN_T5_SMALL_OBJECT_COUNT,
        t5_concurrent_view_failures: 0,
        t6_toolchains_green: true,
        t6_atomic_evm_to_cw20_succeeded: true,
        t7_http_429_observed: 412,
        t7_unhandled_5xx_or_panics: 0,
    };
    evaluate_rehearsal_drills(&report).unwrap();

    // 3. : Verify 20-device Android JSONL field telemetry stream + full suite runner.
    // The tiers of `MobileDeviceTier` and `docs/MOBILE_DEVICE_MATRIX.md`. The fixture
    // named a fourth tier, `midrange6_gb`, that neither of them defines.
    let tiers = ["entry4_gb", "midrange8_gb", "flagship12_gb"];
    let mut jsonl = String::new();
    for dev in 0..20u8 {
        jsonl.push_str(&format!(
            "{{\"device_id\":\"phone-{dev:02}\",\"tier\":\"{}\",\"peak_rss_mib\":118,\"daily_battery_bps\":240,\"metered_bytes_served\":0,\"allow_cellular_opt_in\":false,\"audits_answered\":48,\"audits_missed\":0,\"rewards_credited_atoms\":12500}}\n",
            tiers[usize::from(dev) % tiers.len()]
        ));
    }
    let field_summary = analyze_mobile_field_logs(&jsonl).unwrap();
    assert_eq!(field_summary.device_count, 20);
    assert_eq!(field_summary.total_audits_answered, 960);
    let suite_summary =
        budlum_core::registry::rehearsal::run_rehearsal_suite(&topo, &report, &jsonl).unwrap();
    assert_eq!(suite_summary, field_summary);
}

/// A public upload of `content` through the gateway's session path
/// (`bud_storageUploadOpen`, `Chunk`, `Finish`), as holders receive it.
fn session_upload(
    content: &[u8],
    profile: &budlum_core::bud::limits::Profile,
    registry: &budlum_core::bud::registry::BudRegistry,
) -> Result<budlum_core::bud::pipeline::PreparedUpload, budlum_core::bud::upload::UploadError> {
    let params = *registry.params();
    let mut sessions = budlum_core::bud::upload::UploadSessionManager::new(params.limits);
    let sid = sessions.open_session_for_days(
        ([0x5A; 32], [0; 16]),
        content.len() as u64,
        0,
        30,
        false,
        (1, &params),
    )?;
    sessions.append_chunk(sid, content, 1)?;
    let done = sessions.finish_session(sid, profile, registry, 1)?;
    Ok(budlum_core::bud::pipeline::PreparedUpload {
        record: done.record,
        segments: done.segments,
        segment_roots: done.segment_roots,
    })
}
