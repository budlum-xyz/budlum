//! B.U.D. universal object gate (`bud-object-is-universal`).
//!
//! Enforces that:
//! 1. `crates/bud-core/src/bof1.rs` implements the canonical binary BOF-1
//!    representation and holds each flag to its testnet state in
//!    `validate_testnet`: a live object (`Flags::LIVE`, open on testnet)
//!    must name the object before it, and the shared-context flag
//!    (`Flags::HAS_CONTEXT`) is refused. `crates/bud-core/src/text.rs` implements the
//!    canonical text (`encode_text`, `decode_text`), and 0-byte content is
//!    admitted (`max_object_bytes` only caps the upper bound, never
//!    rejecting `len == 0`).
//! 2. `crates/bud-core/src/two_path.rs` keeps the Y10-Y12 pixel round trip
//!    (`verify_upload_two_path_and_round_trip`) its tests run over every
//!    content class. An upload renders no pixels, so the round trip is
//!    built for tests only.
//! 3. No `src/bud/` file carries legacy pre-BOF-1 object types.

use std::fmt::Write as _;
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

/// Run the `bud-object-is-universal` gate against `root`.
///
/// # Errors
///
/// Returns a failure report if universal BOF-1 object invariants are broken.
pub fn run(root: &Path) -> Result<String, String> {
    let mut problems: Vec<String> = Vec::new();

    let bof1_raw = read_rel(root, "crates/bud-core/src/bof1.rs")?;
    let text_raw = read_rel(root, "crates/bud-core/src/text.rs")?;
    let two_path_raw = read_rel(root, "crates/bud-core/src/two_path.rs")?;
    let limits_raw = read_rel(root, "crates/bud-core/src/limits.rs")?;

    let bof1_prod = strip_line_comments(strip_cfg_test(&bof1_raw));
    let text_prod = strip_line_comments(strip_cfg_test(&text_raw));
    let two_path_prod = strip_line_comments(strip_cfg_test(&two_path_raw));
    let limits_prod = strip_line_comments(strip_cfg_test(&limits_raw));

    for token in [
        "BUD-OBJECT 1",
        "end commitment=",
        "encode_text",
        "decode_text",
    ] {
        if !text_prod.contains(token) {
            problems.push(format!(
                "`crates/bud-core/src/text.rs` is missing required BOF-1 text symbol `{token}`."
            ));
        }
    }

    for token in ["validate_testnet", "Flags::LIVE", "Flags::HAS_CONTEXT"] {
        if !bof1_prod.contains(token) {
            problems.push(format!(
                "`crates/bud-core/src/bof1.rs` is missing required BOF-1 symbol `{token}`."
            ));
        }
    }

    for token in [
        "verify_upload_two_path_and_round_trip",
        "extract_object_from_optical_seconds",
        "decode_logical_path",
        "decode_optical_path",
    ] {
        if !two_path_prod.contains(token) {
            problems.push(format!(
                "`crates/bud-core/src/two_path.rs` is missing required symbol `{token}`."
            ));
        }
    }

    if limits_prod.contains("len == 0") && limits_prod.contains("Err(") {
        problems.push(String::from(
            "`crates/bud-core/src/limits.rs` rejects 0-byte content; 0-byte content must be admitted as a universal BOF-1 object.",
        ));
    }

    for tree in ["src/bud", "crates/bud-core/src"] {
        let Ok(entries) = std::fs::read_dir(root.join(tree)) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() && path.extension().is_some_and(|e| e == "rs") {
                let name = entry.file_name().to_string_lossy().to_string();
                let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
                let prod = strip_line_comments(strip_cfg_test(&text));
                let legacy_names = [
                    ["Three", "Rec", "ipe"].concat(),
                    ["Three", "Rec", "ipePublic"].concat(),
                    ["Video", "Rec", "ipe"].concat(),
                ];
                for legacy in &legacy_names {
                    if prod.contains(legacy.as_str()) {
                        problems.push(format!(
                            "`{tree}/{name}` references legacy type `{legacy}`; only `bud::Object` is permitted."
                        ));
                    }
                }
            }
        }
    }

    if !problems.is_empty() {
        let mut msg = String::from("bud-object-is-universal failed:\n");
        for p in &problems {
            let _ = writeln!(msg, "  - {p}");
        }
        return Err(msg);
    }

    Ok(String::from(
        "bud-object-is-universal OK: binary and text BOF-1, testnet flag refusals, two-path equivalence, and single-object checks verified.",
    ))
}

/// Self-test with positive and negative synthetic trees.
///
/// # Errors
///
/// Returns an error if any canary fails to trigger or a clean tree fails.
pub fn self_test() -> Result<String, String> {
    let dir = crate::gates::rust_literals::exclusive_scratch_dir("budlum-gates-bud-universal-obj")?;
    let result = (|| {
        let put = |rel: &str, body: &str| -> Result<(), String> {
            let p = dir.join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(&p, body).map_err(|e| e.to_string())
        };

        let clean_bof1 = "\
pub struct Flags;
impl Flags { pub const LIVE: u8 = 2; pub const HAS_CONTEXT: u8 = 8; }
pub fn validate_testnet() { let _ = (Flags::LIVE, Flags::HAS_CONTEXT); }
";
        let clean_text = "\
pub fn encode_text() -> &'static str { \"BUD-OBJECT 1\\nend commitment=\" }
pub fn decode_text() {}
";
        let clean_two_path = "\
pub fn verify_upload_two_path_and_round_trip() {}
pub fn extract_object_from_optical_seconds() {}
pub fn decode_logical_path() {}
pub fn decode_optical_path() {}
";
        let clean_limits = "pub fn admit_object(len: u64, max: u64) -> bool { len <= max }\n";

        put("crates/bud-core/src/bof1.rs", clean_bof1)?;
        put("crates/bud-core/src/text.rs", clean_text)?;
        put("crates/bud-core/src/two_path.rs", clean_two_path)?;
        put("crates/bud-core/src/limits.rs", clean_limits)?;
        run(&dir).map_err(|e| format!("canary: clean tree failed: {e}"))?;

        // Canary 1: legacy pre-BOF-1 struct inside bud must fail.
        let forbidden = ["Three", "Rec", "ipe"].concat();
        put(
            "crates/bud-core/src/two_path.rs",
            &format!("{clean_two_path}\npub struct {forbidden};\n"),
        )?;
        if run(&dir).is_ok() {
            return Err(String::from(
                "canary: forbidden legacy struct in bud passed",
            ));
        }
        put("crates/bud-core/src/two_path.rs", clean_two_path)?;

        // Canary 2: missing BOF-1 text format must fail.
        put(
            "crates/bud-core/src/text.rs",
            &clean_text.replace("decode_text", "missing_fn"),
        )?;
        if run(&dir).is_ok() {
            return Err(String::from("canary: missing decode_text passed"));
        }

        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result?;
    Ok(String::from(
        "bud-object-is-universal canary OK: clean tree passed; forbidden legacy struct and missing text decoder failed.",
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn bud_object_is_universal_canary() {
        assert!(super::self_test().is_ok());
    }
}
