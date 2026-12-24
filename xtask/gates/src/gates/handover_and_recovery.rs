//! Static gate: `handover-and-recovery`.
//!
//! Verifies:
//! 1. `src/registry/handover.rs` implements all Instant Task Handover
//!    deadlines (`SEAT_ABSENCE_HANDOVER_CHECKPOINTS = 2`, `CUSTODY_READ_TIMEOUT_MS = 2_000`,
//!    share ack handover at the ack deadline, 20-block repair duty handover, next-block presence
//!    aggregate fallback).
//! 2. The stall reading the node acts on: `src/validators/handover.rs` calls
//!    finality stalled after eight checkpoint intervals (40 blocks on testnet),
//!    `src/chain/blockchain.rs` writes the answer to the gauge, and
//!    `src/core/metrics.rs` registers `"budlum_finality_stalled"`.
//! 3. `tests/churn/main.rs` exercises all seven churn scenarios.

use std::fs;
use std::path::Path;

pub fn run(root: &Path) -> Result<String, String> {
    let handover_src = fs::read_to_string(root.join("src/registry/handover.rs"))
        .map_err(|e| format!("missing src/registry/handover.rs: {e}"))?;
    let handover_prod = handover_src
        .split("#[cfg(test)]")
        .next()
        .unwrap_or_default();

    for token in [
        "R-03",
        "SEAT_ABSENCE_HANDOVER_CHECKPOINTS: u64 = 2",
        "CUSTODY_READ_TIMEOUT_MS: u64 = 2_000",
        "pub fn proposer_for_round",
        "pub fn record_checkpoint_participation",
        "pub fn handover_unacked_share",
        "pub fn handover_repair_duty",
        "pub fn flush_pending_presence_aggregates",
        "finality_stalled",
    ] {
        if !handover_prod.contains(token) && !handover_src.contains(token) {
            return Err(format!(
                "src/registry/handover.rs missing required token `{token}`"
            ));
        }
    }

    for (file, token) in [
        (
            "src/validators/handover.rs",
            "FINALITY_STALL_CHECKPOINTS: u64 = 8",
        ),
        ("src/chain/blockchain.rs", ".finality_stalled.set("),
    ] {
        let source =
            fs::read_to_string(root.join(file)).map_err(|e| format!("missing {file}: {e}"))?;
        if !source.contains(token) {
            return Err(format!("{file} missing required token `{token}`"));
        }
    }

    let metrics_src = fs::read_to_string(root.join("src/core/metrics.rs"))
        .map_err(|e| format!("missing src/core/metrics.rs: {e}"))?;
    if !metrics_src.contains("\"budlum_finality_stalled\"") {
        return Err("src/core/metrics.rs missing `budlum_finality_stalled`".to_owned());
    }

    let churn_src = fs::read_to_string(root.join("tests/churn/main.rs"))
        .map_err(|e| format!("missing tests/churn/main.rs: {e}"))?;
    for test_fn in [
        "fn proposer_round_handover",
        "fn repair_task_handover_after_20_blocks",
        "fn custody_assignment_handover_after_the_ack_deadline",
        "fn presence_aggregate_fallback_next_block",
        "fn ten_percent_full_departure_keeps_finality",
        "fn all_mobile_departure_does_not_touch_finality",
        "fn finality_stall_enters_recovery_mode",
    ] {
        if !churn_src.contains(test_fn) {
            return Err(format!("tests/churn/main.rs missing `{test_fn}`"));
        }
    }

    Ok("handover-and-recovery: Instant Task Handover, 40-block disaster recovery, and churn suite verified".to_owned())
}

pub fn self_test() -> Result<String, String> {
    let dir = std::env::temp_dir().join(format!(
        "budlum_handover_recovery_gate_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src/registry")).map_err(|e| e.to_string())?;
    for folder in ["src/core", "src/validators", "src/chain"] {
        fs::create_dir_all(dir.join(folder)).map_err(|e| e.to_string())?;
    }
    fs::create_dir_all(dir.join("tests/churn")).map_err(|e| e.to_string())?;

    let valid_handover = r"
//! R-03 documented.
pub const SEAT_ABSENCE_HANDOVER_CHECKPOINTS: u64 = 2;
pub const CUSTODY_READ_TIMEOUT_MS: u64 = 2_000;
pub fn proposer_for_round() {}
pub fn record_checkpoint_participation() {}
pub fn handover_unacked_share() {}
pub fn handover_repair_duty() {}
pub fn flush_pending_presence_aggregates() {}
pub fn sync_finality_stalled() {}
";
    let valid_stall = "pub(crate) const FINALITY_STALL_CHECKPOINTS: u64 = 8;";
    let valid_chain = "fn stall(m: &Metrics) { m.finality_stalled.set(1); }";
    let valid_metrics = r#"pub const M: &str = "budlum_finality_stalled";"#;
    let valid_churn = r"
fn proposer_round_handover() {}
fn repair_task_handover_after_20_blocks() {}
fn custody_assignment_handover_after_the_ack_deadline() {}
fn presence_aggregate_fallback_next_block() {}
fn ten_percent_full_departure_keeps_finality() {}
fn all_mobile_departure_does_not_touch_finality() {}
fn finality_stall_enters_recovery_mode() {}
";
    fs::write(dir.join("src/registry/handover.rs"), valid_handover).map_err(|e| e.to_string())?;
    fs::write(dir.join("src/core/metrics.rs"), valid_metrics).map_err(|e| e.to_string())?;
    fs::write(dir.join("src/validators/handover.rs"), valid_stall).map_err(|e| e.to_string())?;
    fs::write(dir.join("src/chain/blockchain.rs"), valid_chain).map_err(|e| e.to_string())?;
    fs::write(dir.join("tests/churn/main.rs"), valid_churn).map_err(|e| e.to_string())?;
    run(&dir)?;

    for (file, good, bad) in [
        (
            "src/validators/handover.rs",
            valid_stall,
            "pub(crate) const FINALITY_STALL_CHECKPOINTS: u64 = 2;",
        ),
        (
            "src/chain/blockchain.rs",
            valid_chain,
            "fn stall(_: &Metrics) {}",
        ),
    ] {
        fs::write(dir.join(file), bad).map_err(|e| e.to_string())?;
        let accepted = run(&dir).is_ok();
        fs::write(dir.join(file), good).map_err(|e| e.to_string())?;
        if accepted {
            let _ = fs::remove_dir_all(&dir);
            return Err(format!("handover-and-recovery accepted a wrong {file}"));
        }
    }
    let _ = fs::remove_dir_all(&dir);
    Ok("handover-and-recovery self-test OK".to_owned())
}
