//! Gateway memory under a long upload: content waits on disk, is coded with
//! one segment in memory and is coded again segment by segment for its
//! holders, so the process stays under 256 MB whatever the content's size.
//!
//! `BUD_STREAM_TEST_BYTES` sets the content length in bytes: 48 MiB by
//! default, 4 GiB in the nightly run.

use budlum_core::bud::client::Share;
use budlum_core::bud::content_id::PublicHasher;
use budlum_core::bud::gateway_spool::{SegmentJob, SpoolFile, SpoolJob};
use budlum_core::bud::limits::{BudLimits, Profile};
use budlum_core::bud::params::BudParams;
use budlum_core::bud::pipeline::SpacePlan;
use budlum_core::bud::placement::Durability;
use std::sync::Arc;

const BOUND: u64 = 256_000_000;
const DEFAULT_BYTES: u64 = 48 << 20;

fn status_bytes(field: &str) -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with(field))?;
    line.split_whitespace()
        .nth(1)?
        .parse::<u64>()
        .ok()
        .map(|kib| kib * 1_024)
}

/// Bytes no codec shrinks.
fn fill(state: &mut u64, out: &mut [u8]) {
    for word in out.chunks_mut(8) {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        let bytes = state.to_le_bytes();
        word.copy_from_slice(&bytes[..word.len()]);
    }
}

#[test]
fn a_four_gib_gateway_upload_holds_one_segment_in_memory() {
    let len: u64 = std::env::var("BUD_STREAM_TEST_BYTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_BYTES);
    let dir = tempfile::tempdir().unwrap();
    let mut file = SpoolFile::create(dir.path()).unwrap();
    let mut hasher = PublicHasher::new();
    let (mut state, mut at) = (0x9E37_79B9_7F4A_7C15u64, 0u64);
    let mut chunk = vec![0u8; 1 << 20];
    while at < len {
        let take = usize::try_from((len - at).min(chunk.len() as u64)).unwrap();
        fill(&mut state, &mut chunk[..take]);
        file.write_at(at, &chunk[..take]).unwrap();
        hasher.update(&chunk[..take]);
        at += take as u64;
    }
    let params = BudParams::NEW_CHAIN;
    let job = SpoolJob {
        session: 1,
        dir: dir.path().to_path_buf(),
        file: file.name.clone(),
        len,
        sealed: false,
        content_id: hasher.finish(),
        plan: SpacePlan::of(&Profile::P0, &params, 0, Durability::Kale).unwrap(),
        limits: BudLimits::TESTNET,
    };
    let objects = job.run().result.unwrap();
    for object in objects {
        let object = Arc::new(object.stored);
        for segment in 0..object.segments() as u64 {
            let pushes = SegmentJob {
                dir: dir.path().to_path_buf(),
                upload: (object.record.commitment, [0; 32]),
                key: object.record.commitment,
                object: Arc::clone(&object),
                segment,
                shares: vec![Share {
                    mobile: false,
                    segment,
                    first_esi: 0,
                    symbols: 64,
                    holder: [1; 32],
                }],
            }
            .run()
            .unwrap();
            assert_eq!(pushes.iter().map(|p| p.items.len()).sum::<usize>(), 64);
        }
    }
    let Some(peak) = status_bytes("VmHWM:") else {
        eprintln!("no /proc/self/status: the memory bound is not measured here");
        return;
    };
    assert!(
        peak <= BOUND,
        "a {len}-byte gateway upload peaked at {peak} resident bytes, over {BOUND}"
    );
}
