//! Production verification reads the chain's scheme state, not the genesis table.
//!
//! `SchemeStatusRegistry::genesis()` is the status every scheme and suite has
//! in a fresh genesis. A verification path that builds it on the spot answers
//! "is this scheme allowed" for a chain that has never moved a status: a scheme
//! the chain disabled after a canary alarm is still `Active` to it, and a
//! signature under a broken family is accepted. The live answer is the
//! registry in the state at that height.
//!
//! The tree still carries such calls, so this is a ratchet rather than a ban.
//! [`BASELINE_PATH`] records, per file, how many production lines call the
//! genesis table. The gate refuses a file that gains one, a file not on the
//! list that carries one, and a recorded number higher than what the file
//! carries, so every conversion to the live registry is written down in the
//! change that makes it.
//!
//! Test code is not counted: a test that pins a genesis status means to.
//! Excluded are `#[cfg(test)]` items, files under a `tests`, `benches`,
//! `examples` or `fuzz` directory, and `*_tests.rs` files. Comments and string
//! literals are data, not calls.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use super::ratchet_counts;
use super::rust_literals::scrub;

/// The per-file counts the tree may still carry.
pub const BASELINE_PATH: &str = ".github/genesis-scheme-registry-baseline.txt";

/// This gate's own source: its fixtures are the calls it counts.
const SELF_PATH: &str = "xtask/gates/src/gates/scheme_state_is_live.rs";

/// The call that answers for genesis instead of for the chain.
const NEEDLE: &str = "SchemeStatusRegistry::genesis(";

/// Directory names whose files are test, bench or tooling code.
const NON_PRODUCTION_DIRS: &[&str] = &["tests", "benches", "examples", "fuzz"];

/// A scan of fewer files than this looked at nothing.
const VACUITY_FLOOR: usize = 200;

/// Findings printed before the list is summarised.
const REPORT_LIMIT: usize = 40;

const HEADER: &str = "Production lines that build the genesis scheme registry, per file.\n\
\n\
A verification path must read the scheme state of the chain at that height;\n\
the genesis table does not know a scheme the chain has disabled. The numbers\n\
only go down: a file that gains such a line fails, a file not listed here\n\
fails, and a number higher than what the file carries fails too, so a\n\
conversion lowers its number in the same change.\n\
\n\
Regenerate after a conversion with:\n\
  cargo run --release --manifest-path xtask/gates/Cargo.toml -- \\\n\
    scheme-state-is-live --print-baseline > .github/genesis-scheme-registry-baseline.txt\n\
\n\
Format: <path>\\t<lines>";

/// Whether `rel` is a test, bench, example or fuzz file by its path.
fn is_non_production(rel: &str) -> bool {
    let mut parts: Vec<&str> = rel.split('/').collect();
    let file = parts.pop().unwrap_or_default();
    file.ends_with("_tests.rs") || parts.iter().any(|dir| NON_PRODUCTION_DIRS.contains(dir))
}

/// The byte index just past the item that starts at or after `from`: the end
/// of its first `;` if that comes before any `{`, else its matching `}`.
fn item_end(code: &str, from: usize) -> usize {
    let bytes = code.as_bytes();
    let mut depth = 0usize;
    let mut i = from;
    while i < bytes.len() {
        match bytes[i] {
            b';' if depth == 0 => return i + 1,
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    bytes.len()
}

/// `code` with every `#[cfg(test)]` item cut out.
fn without_test_items(code: &str) -> String {
    const ATTR: &str = "#[cfg(test)]";
    let mut out = String::with_capacity(code.len());
    let mut rest = code;
    while let Some(at) = rest.find(ATTR) {
        out.push_str(&rest[..at]);
        let end = item_end(rest, at + ATTR.len());
        // Keep the line count: the cut is replaced by its newlines.
        out.extend(rest[at..end].chars().filter(|c| *c == '\n'));
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

/// Production lines of one file's text that call the genesis table.
fn count_text(text: &str) -> usize {
    without_test_items(&scrub(text))
        .lines()
        .filter(|line| line.contains(NEEDLE))
        .count()
}

/// Measure the tree: per-file counts, and how many files were read.
fn measure(root: &Path) -> Result<(BTreeMap<String, usize>, usize), String> {
    let files = ratchet_counts::walk(root, &["rs"])?;
    let mut counts = BTreeMap::new();
    let mut scanned = 0usize;
    for (rel, path) in &files {
        if rel == SELF_PATH {
            continue;
        }
        let text = fs::read_to_string(path).map_err(|e| format!("cannot read {rel}: {e}"))?;
        scanned += 1;
        if is_non_production(rel) {
            continue;
        }
        let n = count_text(&text);
        if n > 0 {
            counts.insert(rel.clone(), n);
        }
    }
    Ok((counts, scanned))
}

fn evaluate(root: &Path, floor: usize) -> Result<String, String> {
    let (measured, scanned) = measure(root)?;
    if scanned < floor {
        return Err(format!(
            "scheme-state-is-live: only {scanned} files scanned (floor {floor}); the gate would be vacuous"
        ));
    }
    let baseline = ratchet_counts::read_baseline(root, BASELINE_PATH)?;
    let findings = ratchet_counts::compare(&measured, &baseline);
    if findings.is_empty() {
        let total: usize = measured.values().sum();
        Ok(format!(
            "genesis scheme registry ratcheted: {scanned} files scanned, {total} production \
             line(s) in {} file(s) still recorded in {BASELINE_PATH}",
            measured.len()
        ))
    } else {
        Err(ratchet_counts::render(
            "genesis-scheme-registry",
            &findings,
            REPORT_LIMIT,
            "\n  Read the registry from the state at the height being verified \
             (`AccountState::scheme_registry`), and lower the recorded number in the same change.",
        ))
    }
}

/// # Errors
///
/// A file that gained a production call to the genesis table, an unlisted file
/// that carries one, a stale recorded number, an unreadable tree or a vacuous scan.
pub fn run(root: &Path) -> Result<String, String> {
    evaluate(root, VACUITY_FLOOR)
}

/// `--print-baseline` emits the measured baseline.
///
/// # Errors
///
/// An unknown argument, or whatever the measurement returns.
pub fn run_args(root: &Path, args: &[&str]) -> Result<String, String> {
    match args.first().copied() {
        None => run(root),
        Some("--print-baseline") => {
            let (measured, _) = measure(root)?;
            Ok(ratchet_counts::baseline_text(HEADER, &measured))
        }
        Some(other) => Err(format!(
            "unknown argument `{other}`; pass nothing, or `--print-baseline`"
        )),
    }
}

fn write(dir: &Path, rel: &str, body: &str) -> Result<(), String> {
    let path = dir.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    fs::write(&path, body).map_err(|e| format!("cannot write {rel}: {e}"))
}

/// # Errors
///
/// The first canary that misbehaves.
pub fn self_test() -> Result<String, String> {
    let dir = crate::gates::rust_literals::exclusive_scratch_dir("budlum-gates-scheme-live")?;
    let result = canaries(&dir);
    let _ = fs::remove_dir_all(&dir);
    result
}

const FIXTURE_PRODUCTION: &str = "fn verify() {\n    let r = SchemeStatusRegistry::genesis();\n}\n\
// SchemeStatusRegistry::genesis() in a comment is prose.\n\
const S: &str = \"SchemeStatusRegistry::genesis()\";\n\
#[cfg(test)]\nmod tests {\n    fn t() { let r = SchemeStatusRegistry::genesis(); }\n}\n\
#[cfg(test)]\nfn helper() -> u8 { SchemeStatusRegistry::genesis(); 1 }\n";

fn canaries(dir: &Path) -> Result<String, String> {
    write(dir, "src/a.rs", FIXTURE_PRODUCTION)?;
    write(
        dir,
        "src/tests/b.rs",
        "fn t() { SchemeStatusRegistry::genesis(); }\n",
    )?;
    write(
        dir,
        "src/c_tests.rs",
        "fn t() { SchemeStatusRegistry::genesis(); }\n",
    )?;
    write(dir, BASELINE_PATH, "src/a.rs\t1\n")?;
    let mut cases = 0usize;

    evaluate(dir, 2).map_err(|e| format!("canary: the recorded tree was refused: {e}"))?;
    cases += 1;

    write(
        dir,
        "src/a.rs",
        &format!("{FIXTURE_PRODUCTION}fn more() {{ SchemeStatusRegistry::genesis(); }}\n"),
    )?;
    if evaluate(dir, 2).is_ok() {
        return Err(String::from(
            "canary: a file that gained a production call passed",
        ));
    }
    cases += 1;

    write(dir, "src/a.rs", FIXTURE_PRODUCTION)?;
    write(
        dir,
        "src/d.rs",
        "pub fn check() { let _ = SchemeStatusRegistry::genesis(); }\n",
    )?;
    if evaluate(dir, 2).is_ok() {
        return Err(String::from(
            "canary: an unlisted file with a production call passed",
        ));
    }
    cases += 1;

    write(dir, "src/d.rs", "pub fn check() {}\n")?;
    write(dir, BASELINE_PATH, "src/a.rs\t2\n")?;
    if evaluate(dir, 2).is_ok() {
        return Err(String::from("canary: a stale recorded number passed"));
    }
    cases += 1;

    let _ = fs::remove_file(dir.join(BASELINE_PATH));
    if evaluate(dir, 2).is_ok() {
        return Err(String::from("canary: a missing baseline passed"));
    }
    cases += 1;

    write(dir, BASELINE_PATH, "src/a.rs\t1\n")?;
    if evaluate(dir, 1000).is_ok() {
        return Err(String::from("canary: a vacuous scan passed"));
    }
    cases += 1;

    Ok(format!(
        "scheme-state-is-live self-test OK: {cases} canaries (recorded passes; growth, an \
         unlisted file, a stale number, a missing baseline and a vacuous scan fail; test items, \
         test files, comments and literals are not counted)"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_production_calls_are_counted() {
        assert_eq!(count_text(FIXTURE_PRODUCTION), 1);
        assert!(is_non_production("src/aggregation/tests/chain.rs"));
        assert!(is_non_production("src/chain/local_anchor_root_tests.rs"));
        assert!(!is_non_production("src/consensus/qc.rs"));
    }

    #[test]
    fn a_cut_test_item_keeps_the_line_numbers() {
        let code = "a\n#[cfg(test)]\nmod t {\n x\n}\nb\n";
        assert_eq!(
            without_test_items(code).lines().count(),
            code.lines().count()
        );
        assert!(!without_test_items(code).contains('x'));
    }
}
