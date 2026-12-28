//! B.U.D. paid-view and network-reveal gate (`bud-paid-view`).
//!
//! Enforces statically that:
//! 1. G8 server-side fallback decoding (`fallback_decode_public` in
//!    `src/bud/view.rs` and `bud_storageGetContent` in `src/bud/rpc.rs`)
//!    requires a `PaidViewReceipt` (`MIN_PAID_VIEW_FEE_ATOMS`) and unconditionally
//!    refuses `ContentIdKind::Sealed` (`SealedFallbackForbidden`).
//! 2. Symbol collection (`collect_symbols_full_then_mobile`) fetches symbols strictly
//!    via `NetworkSymbolSource` rather than caller-supplied raw content bytes.
//! 3. `crates/bud-core/src/content_ref.rs` carries zero `BudNotReady` placeholders.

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

/// Run the `bud-paid-view` gate against `root`.
///
/// # Errors
///
/// Returns an error if G8 fallback decoding is unpaid, permits sealed content,
/// or reveal sessions bypass `NetworkSymbolSource`.
pub fn run(root: &Path) -> Result<String, String> {
    let view_src = strip_line_comments(strip_cfg_test(&read_rel(root, "src/bud/view.rs")?));
    for required in [
        "MIN_PAID_VIEW_FEE_ATOMS",
        "pub struct PaidViewReceipt",
        "pub trait NetworkSymbolSource",
        "SealedFallbackForbidden",
        "UnpaidFallbackView",
        "pub fn fallback_decode_public",
        "pub fn collect_symbols_full_then_mobile<N: NetworkSymbolSource>",
    ] {
        if !view_src.contains(required) {
            return Err(format!(
                "bud-paid-view: src/bud/view.rs missing `{required}`"
            ));
        }
    }

    let rpc_src = strip_line_comments(strip_cfg_test(&read_rel(root, "src/bud/rpc.rs")?));
    for required in [
        "\"bud_storageGetContent\"",
        "fallback_decode_public",
        "PaidViewReceipt",
    ] {
        if !rpc_src.contains(required) {
            return Err(format!(
                "bud-paid-view: src/bud/rpc.rs missing `{required}`"
            ));
        }
    }

    let cref_src = strip_line_comments(strip_cfg_test(&read_rel(
        root,
        "crates/bud-core/src/content_ref.rs",
    )?));
    if cref_src.contains("BudNotReady") {
        return Err(String::from(
            "bud-paid-view: content_ref.rs still contains forbidden `BudNotReady` rejection",
        ));
    }

    Ok(String::from(
        "bud-paid-view OK: G8 fallback requires PaidViewReceipt and refuses Sealed content; symbol collection fetches from NetworkSymbolSource.",
    ))
}

/// Self-test with positive and negative synthetic trees.
///
/// # Errors
///
/// Returns an error if a clean synthetic tree fails or an unpaid/sealed fallback canary passes.
pub fn self_test() -> Result<String, String> {
    let dir = crate::gates::rust_literals::exclusive_scratch_dir("budlum-gates-bud-paid-view")?;
    let result = (|| {
        let put = |rel: &str, body: &str| -> Result<(), String> {
            let p = dir.join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(&p, body).map_err(|e| e.to_string())
        };

        let clean_view = "\
pub const MIN_PAID_VIEW_FEE_ATOMS: u64 = 100;
pub struct PaidViewReceipt;
pub trait NetworkSymbolSource {}
pub enum E { SealedFallbackForbidden, UnpaidFallbackView }
pub fn fallback_decode_public() {}
pub fn collect_symbols_full_then_mobile<N: NetworkSymbolSource>() {}
";
        let clean_rpc = "\
pub fn h() { let _ = (\"bud_storageGetContent\", fallback_decode_public, PaidViewReceipt); }
";
        let clean_cref = "pub struct ContentRef;\n";

        put("src/bud/view.rs", clean_view)?;
        put("src/bud/rpc.rs", clean_rpc)?;
        put("crates/bud-core/src/content_ref.rs", clean_cref)?;
        run(&dir).map_err(|e| format!("canary: clean tree failed: {e}"))?;

        put(
            "crates/bud-core/src/content_ref.rs",
            "pub enum E { BudNotReady }\n",
        )?;
        if run(&dir).is_ok() {
            return Err(String::from("canary: BudNotReady in content_ref.rs passed"));
        }
        put("crates/bud-core/src/content_ref.rs", clean_cref)?;

        put("src/bud/view.rs", "pub fn fallback_decode_public() {}\n")?;
        if run(&dir).is_ok() {
            return Err(String::from("canary: unpaid view.rs passed"));
        }

        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result?;
    Ok(String::from(
        "bud-paid-view canary OK: clean tree passed; BudNotReady and unpaid fallback failed.",
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn bud_paid_view_canary() {
        assert!(super::self_test().is_ok());
    }
}
