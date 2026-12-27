//! Node memory while a holder keeps its share: writing a large share
//! through the node's store grows the process by the store's cache, not by
//! the share.
//!
//! Every symbol a holder keeps is written once and read back only when a
//! viewer or a repair asks. The store's page cache kept each written page
//! resident until it reached its own limit, which was sled's default of
//! 1 GiB: on the B.U.D. nightly nine nodes on one runner grew by about
//! 830 MiB each during a 4 GiB upload, the runner swapped, and holders
//! answered custody pushes too late.
//!
//! The test writes 640 MiB of symbols the way a holder's custody push does
//! (one flushed batch per push) and bounds the growth of the kernel's
//! resident high-water mark for the whole test process, harness included.

use budlum_core::bud::custody::{CustodyProof, SUB_BLOCK};
use budlum_core::bud::fountain::Symbol;
use budlum_core::bud::symbol_protocol::VerifiedSymbolItem;
use budlum_core::persistence::db::Storage;

/// Bytes of symbols written.
const WRITTEN: u64 = 640 << 20;

/// The growth allowed: the store's cache with room for its overshoot and
/// the allocator, and well under what was written.
const BOUND: u64 = 448 << 20;

/// A symbol's length on the nightly's 4 GiB object.
const SYMBOL: usize = 2_911;

/// Symbols in one custody push.
const PER_PUSH: u32 = 64;

/// The proof depths of a 5,464-symbol segment under a 366-segment object.
const ROOT_PATH: usize = 13;
const SEGMENT_PATH: usize = 9;
const SYMBOL_PATH: usize = 6;

fn status_bytes(field: &str) -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with(field))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kib * 1024)
}

fn item(segment: u64, esi: u32) -> VerifiedSymbolItem {
    let mut data = vec![0u8; SYMBOL];
    data[..8].copy_from_slice(&segment.to_be_bytes());
    data[8..12].copy_from_slice(&esi.to_be_bytes());
    for (i, b) in data.iter_mut().enumerate().skip(12) {
        // Incompressible enough that the store keeps every byte.
        *b = (i as u32).wrapping_mul(2_654_435_761).wrapping_add(esi) as u8;
    }
    let step = Some([esi as u8; 32]);
    VerifiedSymbolItem {
        symbol: Symbol { segment, esi, data },
        proof: CustodyProof {
            segment,
            esi,
            position: u64::from(esi),
            sub_block: 0,
            bytes: [7u8; SUB_BLOCK],
            symbol_path: vec![step; SYMBOL_PATH],
            root_path: vec![step; ROOT_PATH],
            segment_root: [9u8; 32],
            segment_path: vec![step; SEGMENT_PATH],
        },
        hint: None,
    }
}

#[test]
fn a_holder_keeping_a_large_share_grows_by_the_cache_not_the_share() {
    let dir = tempfile::tempdir().unwrap();
    let store = Storage::new(dir.path().join("db").to_str().unwrap()).unwrap();
    let holder = [3u8; 32];
    let object = [5u8; 32];
    let pushes = WRITTEN / (SYMBOL as u64 * u64::from(PER_PUSH));
    let Some(baseline) = status_bytes("VmRSS:") else {
        eprintln!("no /proc/self/status: the memory bound is not measured here");
        return;
    };
    for push in 0..pushes {
        let segment = push / 85;
        let first = u32::try_from(push % 85).unwrap() * PER_PUSH;
        let items: Vec<_> = (first..first + PER_PUSH)
            .map(|esi| item(segment, esi))
            .collect();
        store
            .put_bud_verified_symbols(&holder, &object, segment, &items)
            .unwrap();
    }
    let peak = status_bytes("VmHWM:").unwrap();
    let grown = peak.saturating_sub(baseline);
    eprintln!("kept {WRITTEN} bytes of symbols: resident grew by {grown} bytes to {peak}");
    assert!(
        grown <= BOUND,
        "keeping {WRITTEN} bytes of symbols grew the node by {grown} bytes, over {BOUND}"
    );
    // The share is all there: the store did not keep it small by losing it.
    let last = pushes - 1;
    let got = store
        .get_bud_verified_symbols(
            &holder,
            &object,
            last / 85,
            u32::try_from(last % 85).unwrap() * PER_PUSH,
            PER_PUSH,
        )
        .unwrap();
    assert_eq!(got.len(), PER_PUSH as usize);
    assert_eq!(
        got[0],
        item(last / 85, u32::try_from(last % 85).unwrap() * PER_PUSH)
    );
}
