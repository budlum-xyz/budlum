//! Production verification reads the chain's scheme registry.
//!
//! A scheme the chain retired by governance must stop verifying on every
//! node at once. That only holds if every production verifier is handed the
//! chain's own `SchemeStatusRegistry` (`state.scheme_registry`). A verifier
//! that builds a fresh genesis registry instead keeps accepting the retired
//! scheme forever, so production code may not call
//! `SchemeStatusRegistry::genesis()` outside the few places that build the
//! chain's initial state.
//!
//! Test code (`#[cfg(test)]` items and test-support files) is exempt: a test
//! is free to verify under genesis statuses.

use std::fmt::Write as _;
use std::path::Path;

/// The call this gate forbids in production code.
const CALL: &str = "SchemeStatusRegistry::genesis(";

/// `(file, function)`: the constructors of initial state. Each builds the
/// registry the chain then owns and governs; none verifies a signature. The
/// last entry serves tools that run without a node, and the chain repeats
/// their checks under its own registry.
const INITIAL_STATE: &[(&str, &str, &str)] = &[
    (
        "src/core/account.rs",
        "new",
        "a fresh account state starts at genesis statuses",
    ),
    (
        "src/core/account.rs",
        "with_storage",
        "a fresh account state over a store starts at genesis statuses",
    ),
    (
        "src/core/account.rs",
        "from_snapshot",
        "a snapshot written before the registry existed restores genesis statuses",
    ),
    (
        "src/chain/blockchain.rs",
        "new_with_genesis",
        "a new chain starts from the genesis state",
    ),
    (
        "src/mempool/pool.rs",
        "new",
        "a pool starts at genesis statuses and is set from the chain on sync",
    ),
    (
        "src/consensus/poa.rs",
        "standalone_registry",
        "the registry-less PoA trait methods score under genesis statuses; the chain's fork choice calls is_better_chain_under with its own registry",
    ),
    (
        "src/domain/producer.rs",
        "offline_registry",
        "a domain signer's own tool checks a payload before it is sent; the settlement door checks it again under the chain's registry",
    ),
    (
        "src/chain/genesis.rs",
        "validate_launch_lanes",
        "a launch genesis is checked before any block exists, so the statuses are the genesis ones; it verifies no signature",
    ),
    (
        "src/crypto/authority.rs",
        "sign",
        "a signer with no chain at hand (a ceremony or a domain tool) signs both halves; it verifies nothing, and the chain verifies under its own registry",
    ),
];

/// Directories that are never production source.
const SKIP_DIRS: &[&str] = &["target", ".git", "tests", "benches", "examples", "fuzz"];

fn walk(dir: &Path, root: &Path, out: &mut Vec<(String, std::path::PathBuf)>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for e in entries {
        let p = e.path();
        let name = e.file_name().to_string_lossy().to_string();
        if p.is_dir() {
            if !SKIP_DIRS.contains(&name.as_str()) {
                walk(&p, root, out);
            }
        } else if p.extension().is_some_and(|x| x == "rs") {
            let rel = p
                .strip_prefix(root)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            if !super::pq_scan::is_test_support(&rel) {
                out.push((rel, p));
            }
        }
    }
}

/// Every `(file, function)` in production code that builds a genesis registry
/// outside the initial-state constructors. Test items are stripped before the
/// scan, so a line number would not match the file; the function names the
/// site.
fn offenders(root: &Path) -> Vec<(String, String)> {
    let mut files = Vec::new();
    walk(&root.join("src"), root, &mut files);
    let mut out = Vec::new();
    for (rel, path) in files {
        let Some(text) = super::pq_scan::production_text(&path) else {
            continue;
        };
        let lines: Vec<&str> = text.lines().collect();
        for (n, line) in lines.iter().enumerate() {
            if !super::pq_scan::code_part(line).contains(CALL) {
                continue;
            }
            let function = super::pq_scan::enclosing_fn(&lines, n);
            let allowed = INITIAL_STATE
                .iter()
                .any(|(file, f, _)| *file == rel && *f == function);
            if !allowed {
                out.push((rel.clone(), function));
            }
        }
    }
    out
}

/// Run the gate.
///
/// # Errors
///
/// A finding, as a sentence.
pub fn run(root: &Path) -> Result<String, String> {
    let found = offenders(root);
    if found.is_empty() {
        return Ok(format!(
            "scheme registry is the chain's OK: production code builds a genesis registry only in {} initial-state constructors",
            INITIAL_STATE.len()
        ));
    }
    let mut list = String::new();
    for (file, function) in &found {
        let _ = writeln!(list, "  {file} (fn {function})");
    }
    Err(format!(
        "FAIL: {} production call(s) verify under a fresh genesis scheme registry:\n{list}\n  \
         Pass the chain's own registry (state.scheme_registry, or the chain actor's \
         scheme_registry()) so a retired scheme stops verifying everywhere at once.",
        found.len()
    ))
}

/// The canary: a clean tree passes, a production call fails, the same call
/// inside a test module passes, and the allowed constructor passes.
///
/// # Errors
///
/// When the gate does not behave.
pub fn self_test() -> Result<String, String> {
    let dir = crate::gates::rust_literals::exclusive_scratch_dir("budlum-gates-scheme-registry")?;
    let result = (|| {
        let src = dir.join("src/core");
        std::fs::create_dir_all(&src).map_err(|e| e.to_string())?;
        let account = src.join("account.rs");
        std::fs::write(
            &account,
            "pub fn new() -> S { S { r: SchemeStatusRegistry::genesis() } }\n\
             #[cfg(test)]\nmod tests {\n    fn t() { let _ = SchemeStatusRegistry::genesis(); }\n}\n",
        )
        .map_err(|e| e.to_string())?;
        run(&dir).map_err(|e| format!("canary: a clean tree was refused: {e}"))?;

        let verifier = src.join("verify.rs");
        std::fs::write(
            &verifier,
            "pub fn check(sig: &[u8]) -> bool {\n    verify_in(&SchemeStatusRegistry::genesis(), sig)\n}\n",
        )
        .map_err(|e| e.to_string())?;
        if run(&dir).is_ok() {
            return Err("canary: a production verifier under a genesis registry passed".into());
        }

        std::fs::write(
            &verifier,
            "pub fn check(r: &SchemeStatusRegistry, sig: &[u8]) -> bool {\n    verify_in(r, sig)\n}\n",
        )
        .map_err(|e| e.to_string())?;
        run(&dir).map_err(|e| format!("canary: a threaded registry was refused: {e}"))?;

        std::fs::write(
            &account,
            "pub fn verify_account() -> bool { verify_in(&SchemeStatusRegistry::genesis(), b\"\") }\n",
        )
        .map_err(|e| e.to_string())?;
        if run(&dir).is_ok() {
            return Err("canary: a non-constructor in an allowed file was let through".into());
        }
        Ok("scheme registry gate self-test OK: production genesis verification refused, tests and constructors pass".to_string())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result
}
