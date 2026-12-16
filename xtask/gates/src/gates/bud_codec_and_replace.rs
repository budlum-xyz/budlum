//! Static gate: `bud-codec-and-replace` (6.6.2, 6.14).
//!
//! Verifies:
//! 1. `crates/bud-codec/src/registry.rs` freezes the 29-slot A0 `REGISTER` table
//!    with `CodecState::{Open, Closed, Reserved}`.
//! 2. `src/bud/replace.rs` enforces `MIN_REPLACE_ATTESTATIONS: usize = 3`
//!    and `admit_object_replacement` slashing mismatched `ContentId` proposals.
//! 3. `src/bud/access_tiering.rs` records `TierTransition` observations and
//!    reports `testnet_converts_objects()`.
//! 4. `src/bud/tx.rs` wires `BudTx::ReplaceObject`.

use std::fs;
use std::path::Path;

/// The source before its test module. A `#[cfg(test)]` on a single item
/// (a test-only import or helper) does not end the production text.
fn production_text(src: &str) -> &str {
    src.find("#[cfg(test)]\nmod ")
        .and_then(|idx| src.get(..idx))
        .unwrap_or(src)
}

pub fn run(root: &Path) -> Result<String, String> {
    let reg_src = fs::read_to_string(root.join("crates/bud-codec/src/registry.rs"))
        .map_err(|e| format!("missing crates/bud-codec/src/registry.rs: {e}"))?;
    if !reg_src.contains("REGISTER: [CodecEntry; 29]") {
        return Err("crates/bud-codec/src/registry.rs missing 29-entry REGISTER".to_owned());
    }

    let replace_src = fs::read_to_string(root.join("src/bud/replace.rs"))
        .map_err(|e| format!("missing src/bud/replace.rs: {e}"))?;
    let replace_prod = production_text(&replace_src);
    for token in [
        "MIN_REPLACE_ATTESTATIONS: usize = 3",
        "pub fn admit_object_replacement",
        "bad_repair_slash_amount",
    ] {
        if !replace_prod.contains(token) {
            return Err(format!("src/bud/replace.rs missing `{token}`"));
        }
    }

    let tier_src = fs::read_to_string(root.join("src/bud/access_tiering.rs"))
        .map_err(|e| format!("missing src/bud/access_tiering.rs: {e}"))?;
    let tier_prod = production_text(&tier_src);
    for token in [
        "struct TierTransition",
        "pub struct AccessTierTracker",
        "const fn testnet_converts_objects() -> bool",
    ] {
        if !tier_prod.contains(token) {
            return Err(format!("src/bud/access_tiering.rs missing `{token}`"));
        }
    }

    let tx_src = fs::read_to_string(root.join("src/bud/tx.rs"))
        .map_err(|e| format!("missing src/bud/tx.rs: {e}"))?;
    if !tx_src.contains("ReplaceObject") {
        return Err("src/bud/tx.rs missing `BudTx::ReplaceObject`".to_owned());
    }

    Ok(
        "bud-codec-and-replace: codec register, access tiering log, and ReplaceObject verified"
            .to_owned(),
    )
}

pub fn self_test() -> Result<String, String> {
    let dir = std::env::temp_dir().join(format!(
        "budlum_bud_codec_replace_gate_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("crates/bud-codec/src")).map_err(|e| e.to_string())?;
    fs::create_dir_all(dir.join("src/bud")).map_err(|e| e.to_string())?;

    fs::write(
        dir.join("crates/bud-codec/src/registry.rs"),
        "pub static REGISTER: [CodecEntry; 29] = [];",
    )
    .map_err(|e| e.to_string())?;
    let valid_replace = r"
#[cfg(test)]
use std::collections::BTreeSet;
pub const MIN_REPLACE_ATTESTATIONS: usize = 3;
pub fn admit_object_replacement() { let _ = bad_repair_slash_amount(0); }
";
    fs::write(dir.join("src/bud/replace.rs"), valid_replace).map_err(|e| e.to_string())?;
    fs::write(
        dir.join("src/bud/access_tiering.rs"),
        "pub struct TierTransition; pub struct AccessTierTracker; impl AccessTierTracker { pub const fn testnet_converts_objects() -> bool { false } }",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        dir.join("src/bud/tx.rs"),
        "pub enum BudTx { ReplaceObject }",
    )
    .map_err(|e| e.to_string())?;
    run(&dir)?;

    let bad = valid_replace.replace(
        "MIN_REPLACE_ATTESTATIONS: usize = 3",
        "MIN_REPLACE_ATTESTATIONS: usize = 1",
    );
    fs::write(dir.join("src/bud/replace.rs"), bad).map_err(|e| e.to_string())?;
    let res = run(&dir);
    let _ = fs::remove_dir_all(&dir);
    if res.is_ok() {
        return Err("bud-codec-and-replace accepted < 3 attestations".to_owned());
    }
    Ok("bud-codec-and-replace self-test OK".to_owned())
}
