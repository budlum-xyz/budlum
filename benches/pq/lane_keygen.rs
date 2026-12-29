//! `benches/pq/lane_keygen.rs` - lane key generation, per tree.
//!
//! A lane member generates two trees per era: a lane A BUDL-2 tree
//! (`BUDL2_L5_W8`, 2^20 leaves) and an LMS standby or lane B tree
//! (`LMS_SHA256_W8`, H20). A full tree takes minutes, so by default the
//! harness generates the H10 LMS tree and the W=256 test row of BUDL-2,
//! measures the time per leaf and prints the 2^20 figure as an
//! extrapolation, named as one. `LANE_KEYGEN_FULL=1` generates the real
//! production trees and prints measured figures only.
//!
//! The work is one core's; the 8-core figure divides by eight only when the
//! leaves are generated in parallel, which the extrapolation does not
//! assume. Lines starting with `lane_keygen:` are the machine-readable
//! record.

use std::process::exit;
use std::time::Instant;

use budlum_budl::lms::{LmotsType, LmsHeight, LmsSigner};
use budlum_core::consensus::ldf::sig::{BudlRow, LaneSigner};

/// Leaves of a production tree.
const PRODUCTION_LEAVES: f64 = 1_048_576.0;

fn fail(reason: &str) -> ! {
    eprintln!("lane_keygen: {reason}");
    exit(2);
}

fn main() {
    let full = std::env::var("LANE_KEYGEN_FULL").is_ok_and(|v| v == "1");
    let (lms_height, lms_leaves) = if full {
        (LmsHeight::H20, PRODUCTION_LEAVES)
    } else {
        (LmsHeight::H10, 1024.0)
    };
    let start = Instant::now();
    let signer = LmsSigner::new_with(LmotsType::W8, lms_height, [0x11; 32], [0x22; 16]);
    let lms_seconds = start.elapsed().as_secs_f64();
    let _ = signer.public().to_bytes();
    let (row, row_name, budl_leaves) = if full {
        (BudlRow::L5W8, "BUDL2_L5_W8", PRODUCTION_LEAVES)
    } else {
        (BudlRow::TestFastW8, "BUDL2 W8 test row (16 leaves)", 16.0)
    };
    let start = Instant::now();
    let lane = LaneSigner::lane_a(row, [0x33; 32], 100)
        .unwrap_or_else(|e| fail(&format!("BUDL-2 key generation failed: {e}")));
    let budl_seconds = start.elapsed().as_secs_f64();
    let _ = lane.key();
    let lms_per_leaf = lms_seconds / lms_leaves;
    let budl_per_leaf = budl_seconds / budl_leaves;
    let kind = if full { "measured" } else { "extrapolated" };
    println!("LANE KEY GENERATION (one core)");
    println!(
        "LMS_SHA256_W8 {lms_leaves} leaves: {lms_seconds:.2} s; 2^20 leaves {kind}: {:.1} min",
        lms_per_leaf * PRODUCTION_LEAVES / 60.0
    );
    println!(
        "{row_name}: {budl_seconds:.3} s; 2^20 leaves {kind}: {:.1} min",
        budl_per_leaf * PRODUCTION_LEAVES / 60.0
    );
    println!(
        "lane_keygen: mode={kind} lms_seconds={lms_seconds:.3} lms_leaves={lms_leaves} lms_tree_min={:.2} budl_seconds={budl_seconds:.3} budl_leaves={budl_leaves} budl_tree_min={:.2}",
        lms_per_leaf * PRODUCTION_LEAVES / 60.0,
        budl_per_leaf * PRODUCTION_LEAVES / 60.0
    );
}
