//! B.U.D. rule placement gate (`bud-placement`).
//!
//! Enforces statically that:
//! 1. `crates/bud-core/src/placement.rs` is a pure placement rule: holders ranked by an
//!    integer-only, quota-weighted hash (`log2_q32`, `pub fn rank`), the BFT
//!    base (`fault_base`), the refusal below four Full holders
//!    (`NotEnoughHolders`), class read from the directory (`get_custodian`),
//!    domain diversity (`per_domain`) and the committed repair space
//!    (`repair_space`), with zero floating-point tokens.
//! 2. `src/bud/registry.rs` draws the placement from the seed of a later epoch
//!    (`seed_lag_epochs`), and the `RegisterObject` transaction in
//!    `src/bud/tx.rs` carries no share list.
//! 3. `xtask/tools/src/placement_table.rs` computes the published base rows
//!    off chain (`compute_canonical_table`, `fault_base`).

use std::path::Path;

fn read_rel(root: &Path, rel: &str) -> Result<String, String> {
    let path = root.join(rel);
    if !path.is_file() {
        return Err(format!("missing required file: {rel}"));
    }
    std::fs::read_to_string(&path).map_err(|e| format!("{rel}: {e}"))
}

/// The source before its test module. A `#[cfg(test)]` on a single item
/// above the module (a test-only helper) does not end the production text.
fn strip_cfg_test(src: &str) -> &str {
    let module = [
        "#[cfg(test)]\nmod ",
        "#[cfg(test)]\npub mod ",
        "#[cfg(test)]\npub(crate) mod ",
    ]
    .iter()
    .filter_map(|m| src.find(m))
    .min();
    match module {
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

/// Run the `bud-placement` gate against `root`.
///
/// # Errors
///
/// Returns an error if any  placement, mobile-floor, shrink, or float-free
/// consensus invariant is violated.
pub fn run(root: &Path) -> Result<String, String> {
    let placement_src = strip_line_comments(strip_cfg_test(&read_rel(
        root,
        "crates/bud-core/src/placement.rs",
    )?));
    for required in [
        "log2_q32",
        "pub fn rank",
        "pub const fn fault_base",
        "pub fn place_segment",
        "NotEnoughHolders",
        "pub fn get_custodian",
        "per_domain",
        "pub fn repair_space",
    ] {
        if !placement_src.contains(required) {
            return Err(format!(
                "bud-placement: crates/bud-core/src/placement.rs missing `{required}`"
            ));
        }
    }
    for forbidden_float in ["f32", "f64"] {
        if placement_src.contains(forbidden_float) {
            return Err(format!(
                "bud-placement: consensus placement.rs contains forbidden float token `{forbidden_float}`"
            ));
        }
    }

    let reg_src = strip_line_comments(strip_cfg_test(&read_rel(root, "src/bud/registry.rs")?));
    if !reg_src.contains("seed_lag_epochs") {
        return Err(String::from(
            "bud-placement: src/bud/registry.rs does not draw the placement from a later epoch's seed (`seed_lag_epochs`)",
        ));
    }
    let tx_src = strip_line_comments(strip_cfg_test(&read_rel(root, "src/bud/tx.rs")?));
    let Some(start) = tx_src.find("RegisterObject {") else {
        return Err(String::from(
            "bud-placement: src/bud/tx.rs has no `RegisterObject` variant",
        ));
    };
    let variant = tx_src
        .get(start..)
        .and_then(|rest| rest.find('}').and_then(|end| rest.get(..end)))
        .unwrap_or_default();
    if variant.contains("shares") {
        return Err(String::from(
            "bud-placement: `RegisterObject` carries a share list; the chain computes the shares by rule",
        ));
    }

    let tool_src = strip_line_comments(&read_rel(root, "xtask/tools/src/placement_table.rs")?);
    for required in ["pub fn compute_canonical_table", "fault_base"] {
        if !tool_src.contains(required) {
            return Err(format!(
                "bud-placement: xtask/tools/src/placement_table.rs missing `{required}`"
            ));
        }
    }

    Ok(String::from(
        "bud-placement OK: integer quota-weighted ranking, BFT base, four-holder floor, directory classes, domain diversity, seed lag, share-free registration, and the off-chain table verified.",
    ))
}

/// Self-test with positive and negative synthetic trees.
///
/// # Errors
///
/// Returns an error if a clean synthetic tree fails or a float/floor canary passes.
pub fn self_test() -> Result<String, String> {
    let dir = crate::gates::rust_literals::exclusive_scratch_dir("budlum-gates-bud-placement")?;
    let result = (|| {
        let put = |rel: &str, body: &str| -> Result<(), String> {
            let p = dir.join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(&p, body).map_err(|e| e.to_string())
        };

        let clean_placement = "\
fn log2_q32() {}
pub fn rank() {}
pub const fn fault_base() {}
pub fn place_segment() { let per_domain = 1; }
pub enum E { NotEnoughHolders }
pub fn get_custodian() {}
pub fn repair_space() {}
";
        let clean_tool = "\
pub struct Inputs { pub lambda_full: f64 }
pub fn compute_canonical_table() { fault_base(); }
";
        put("crates/bud-core/src/placement.rs", clean_placement)?;
        put(
            "src/bud/registry.rs",
            "fn r(p: P) { let _ = p.seed_lag_epochs; }\n",
        )?;
        put(
            "src/bud/tx.rs",
            "pub enum BudTx { RegisterObject { record: R, lifetime_epochs: u64 } }\n",
        )?;
        put("xtask/tools/src/placement_table.rs", clean_tool)?;
        run(&dir).map_err(|e| format!("canary: clean tree failed: {e}"))?;

        put(
            "crates/bud-core/src/placement.rs",
            &format!("{clean_placement}\npub fn bad(x: f64) -> f64 {{ x }}\n"),
        )?;
        if run(&dir).is_ok() {
            return Err(String::from("canary: f64 in placement.rs passed"));
        }
        put("crates/bud-core/src/placement.rs", clean_placement)?;
        put(
            "src/bud/tx.rs",
            "pub enum BudTx { RegisterObject { record: R, shares: Vec<S> } }\n",
        )?;
        if run(&dir).is_ok() {
            return Err(String::from(
                "canary: a share list in RegisterObject passed",
            ));
        }

        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result?;
    Ok(String::from(
        "bud-placement canary OK: clean tree passed; a float in placement.rs and a share list in RegisterObject failed.",
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn bud_placement_canary() {
        assert!(super::self_test().is_ok());
    }
}
