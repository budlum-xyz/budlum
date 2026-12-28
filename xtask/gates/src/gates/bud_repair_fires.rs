//! B.U.D. repair, handover, and reassignment gate (`bud-repair-fires`).
//!
//! Enforces statically that:
//! 1. `crates/bud-core/src/repair.rs` implements 20-block Instant Task Handover
//!    (`REPAIR_HANDOVER_BLOCKS`), fresh-ESI repair generation
//!    (`build_segment_repair`), checks of renewed and repaired symbols against
//!    the chain's roots (`verify_renewal_symbol`, `verify_repaired_symbol`),
//!    and 1% stake slashing (`BAD_REPAIR_SLASH_BPS`, `bad_repair_slash_amount`).
//! 2. `src/bud/maintenance.rs` orders repairs by smallest remaining fault
//!    margin (`prioritize_shrink_repairs`) and exports the four `budlum_bud_*`
//!    Prometheus series.
//! 3. `crates/bud-core/src/placement.rs` draws the new holder of a renewal by rule
//!    (`renewal_holder`).
//! 4. `src/bud/registry.rs` turns a final loss into a renewal at once
//!    (`mark_losses`, `renew_object`, `repairs_due`), lets a holder reclaim a
//!    share not replaced yet (`reclaim`), opens a new space when one runs out
//!    (`recommit_segment`), and wires `decline` and voluntary `release_shares`.
//! 5. A repair carries no symbols on chain: neither witness kind that put
//!    symbols or attestations into a repair transaction exists in `src/bud`.

use std::path::Path;

fn read_rel(root: &Path, rel: &str) -> Result<String, String> {
    let path = root.join(rel);
    if !path.is_file() {
        return Err(format!("missing required file: {rel}"));
    }
    std::fs::read_to_string(&path).map_err(|e| format!("{rel}: {e}"))
}

/// The source before its test module. A `#[cfg(test)]` helper earlier in the
/// file does not end the production code.
fn strip_cfg_test(src: &str) -> &str {
    match src.find("#[cfg(test)]\nmod tests") {
        Some(idx) => src.get(..idx).unwrap_or(src),
        None => src,
    }
}

fn strip_line_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    for line in src.lines() {
        let code = match line.find("//") {
            Some(idx) => line.get(..idx).unwrap_or(line),
            None => line,
        };
        out.push_str(code);
        out.push('\n');
    }
    out
}

/// Run the `bud-repair-fires` gate against `root`.
///
/// # Errors
///
/// Returns an error if any  lazy-repair, 20-block handover, 1% bad-repair
/// slash, or reassignment invariant is missing.
pub fn run(root: &Path) -> Result<String, String> {
    let repair_src = strip_line_comments(strip_cfg_test(&read_rel(
        root,
        "crates/bud-core/src/repair.rs",
    )?));
    for required in [
        "REPAIR_HANDOVER_BLOCKS: u64 = 20",
        "BAD_REPAIR_SLASH_BPS: u64 = 100",
        "pub fn assign_repairer",
        "pub fn build_segment_repair",
        "pub fn verify_repaired_symbol",
        "pub fn verify_renewal_symbol",
        "pub const fn bad_repair_slash_amount",
    ] {
        if !repair_src.contains(required) {
            return Err(format!(
                "bud-repair-fires: crates/bud-core/src/repair.rs missing `{required}`"
            ));
        }
    }

    let maint_src = strip_line_comments(strip_cfg_test(&read_rel(root, "src/bud/maintenance.rs")?));
    for required in [
        "pub fn prioritize_shrink_repairs",
        "budlum_bud_segments_at_risk",
        "budlum_bud_repair_backlog",
        "budlum_bud_audit_latency",
        "budlum_bud_custody_bytes",
    ] {
        if !maint_src.contains(required) {
            return Err(format!(
                "bud-repair-fires: src/bud/maintenance.rs missing `{required}`"
            ));
        }
    }

    let place_src = strip_line_comments(strip_cfg_test(&read_rel(
        root,
        "crates/bud-core/src/placement.rs",
    )?));
    if !place_src.contains("pub fn renewal_holder") {
        return Err(String::from(
            "bud-repair-fires: crates/bud-core/src/placement.rs missing `pub fn renewal_holder`",
        ));
    }

    let reg_src = strip_line_comments(strip_cfg_test(&read_rel(root, "src/bud/registry.rs")?));
    for required in [
        "fn mark_losses",
        "fn renew_object",
        "pub fn repairs_due",
        "pub fn reclaim",
        "pub fn recommit_segment",
        "pub fn decline",
        "pub fn release_shares",
    ] {
        if !reg_src.contains(required) {
            return Err(format!(
                "bud-repair-fires: src/bud/registry.rs missing `{required}`"
            ));
        }
    }

    let witness_kinds = [
        ["Proven", "Symbols"].concat(),
        ["Validator", "Attestations"].concat(),
    ];
    for rel in [
        "crates/bud-core/src/repair.rs",
        "src/bud/registry.rs",
        "src/bud/tx.rs",
    ] {
        let Ok(text) = read_rel(root, rel) else {
            continue;
        };
        let code = strip_line_comments(strip_cfg_test(&text));
        if let Some(kind) = witness_kinds.iter().find(|k| code.contains(k.as_str())) {
            return Err(format!(
                "bud-repair-fires: {rel} still carries the `{kind}` repair witness; a repair puts no symbols on chain"
            ));
        }
    }

    Ok(String::from(
        "bud-repair-fires OK: renewal at the first final loss, reclaim, recommit, 20-block handover, fresh-ESI repair, 1% bad-repair slash, and metrics wired.",
    ))
}

/// Self-test with positive and negative synthetic trees.
///
/// # Errors
///
/// Returns an error if a clean synthetic tree fails or a broken canary passes.
pub fn self_test() -> Result<String, String> {
    let dir = crate::gates::rust_literals::exclusive_scratch_dir("budlum-gates-bud-repair-fires")?;
    let result = (|| {
        let put = |rel: &str, body: &str| -> Result<(), String> {
            let p = dir.join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(&p, body).map_err(|e| e.to_string())
        };

        let clean_repair = "\
pub const REPAIR_HANDOVER_BLOCKS: u64 = 20;
pub const BAD_REPAIR_SLASH_BPS: u64 = 100;
pub fn assign_repairer() {}
pub fn build_segment_repair() {}
pub fn verify_repaired_symbol() {}
pub fn verify_renewal_symbol() {}
pub const fn bad_repair_slash_amount() -> u64 { 0 }
";
        let clean_maint = "\
pub fn prioritize_shrink_repairs() {}
pub fn m() { let _ = (\"budlum_bud_segments_at_risk\", \"budlum_bud_repair_backlog\", \"budlum_bud_audit_latency\", \"budlum_bud_custody_bytes\"); }
";
        let clean_reg = "\
fn mark_losses() {}
fn renew_object() {}
pub fn repairs_due() {}
pub fn reclaim() {}
pub fn recommit_segment() {}
pub fn decline() {}
pub fn release_shares() {}
";
        put("crates/bud-core/src/repair.rs", clean_repair)?;
        put("src/bud/maintenance.rs", clean_maint)?;
        put(
            "crates/bud-core/src/placement.rs",
            "pub fn renewal_holder() {}\n",
        )?;
        put("src/bud/registry.rs", clean_reg)?;
        run(&dir).map_err(|e| format!("canary: clean tree failed: {e}"))?;

        put("src/bud/registry.rs", "pub fn repairs_due() {}\n")?;
        if run(&dir).is_ok() {
            return Err(String::from(
                "canary: registry.rs missing renewal/reclaim/release wiring passed",
            ));
        }
        put("src/bud/registry.rs", clean_reg)?;
        let witness = ["pub enum W { ", "Proven", "Symbols", " }\n"].concat();
        put("src/bud/tx.rs", &witness)?;
        if run(&dir).is_ok() {
            return Err(String::from(
                "canary: a symbol-carrying repair witness passed",
            ));
        }

        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result?;
    Ok(String::from(
        "bud-repair-fires canary OK: clean tree passed; incomplete repair/release wiring failed.",
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn bud_repair_fires_canary() {
        assert!(super::self_test().is_ok());
    }
}
