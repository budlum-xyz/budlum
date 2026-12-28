//! Gate: a test a document or a comment names must exist in the tree.
//!
//! Where this came from: six tests were named as evidence and did not exist.
//! `docs/SECURITY.md` tied the Merkle Kani proof to
//! `qc_merkle_matches_the_kani_mirror`, a comment in `kani/src/lib.rs` named
//! `bitmap_stake_accounting_matches_the_kani_mirror`, and four documents named
//! tests that had been renamed or never written. A Kani proof runs on a mirror
//! model; the test that ties the mirror to production code is the only thing
//! that makes the proof say something about production. Naming a test that
//! does not exist reads as that evidence and is none.
//!
//! What it checks: every tracked `.md` file, and every comment line (`//`,
//! `///`, `//!`) of every tracked `.rs` and `.sol` file. On a line that talks about a
//! test (`test`, `tests`, `pinned by`, `proved by`, `proven by`), each
//! inline-code span that is a Rust identifier or a `::` path ending in one,
//! with at least three underscores in its last segment, is a cited test name.
//! It resolves when the tree holds a `fn`, `mod` or Solidity `function` of
//! that name, a file with
//! that stem, or the same text as a string literal (an error code cited
//! beside a test). A line that says the name is historical (`former`, `the
//! old`, `removed`, `deleted`, `renamed`, `replaced`) cites nothing.
//!
//! The filter is narrow on purpose, as `md-referenced-paths-exist` is: short
//! names are mostly fields and metrics, and a gate that cries wolf gets
//! silenced. Known debt lives in [`BASELINE`], which may only shrink.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const BASELINE: &str = ".github/doc-named-tests-baseline.txt";

/// Underscores a cited name's last segment needs to count as a test name.
const MIN_UNDERSCORES: usize = 3;

fn tracked_files(root: &Path) -> Result<Vec<String>, String> {
    let out = std::process::Command::new("git")
        .args(["-C", &root.display().to_string(), "ls-files"])
        .output()
        .map_err(|e| format!("git ls-files failed: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git ls-files failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect())
}

const fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// The identifier that starts at `text[at..]`, if any.
fn ident_at(text: &str, at: usize) -> Option<&str> {
    let bytes = text.as_bytes();
    let end = bytes[at..]
        .iter()
        .position(|b| !is_ident_byte(*b))
        .map_or(bytes.len(), |n| at + n);
    (end > at).then(|| &text[at..end])
}

/// Every name a Rust or Solidity source defines as `fn`, `mod` or
/// `function`, and every string literal that is a bare identifier.
fn defined_names(text: &str, into: &mut BTreeSet<String>) {
    for keyword in ["fn ", "mod ", "function "] {
        let mut from = 0;
        while let Some(found) = text[from..].find(keyword) {
            let at = from + found;
            let boundary = at == 0 || !is_ident_byte(text.as_bytes()[at - 1]);
            let start = at + keyword.len();
            if boundary {
                if let Some(name) = ident_at(text, start) {
                    into.insert(name.to_string());
                }
            }
            from = start;
        }
    }
    let mut rest = text;
    while let Some(open) = rest.find('"') {
        let after = &rest[open + 1..];
        let Some(close) = after.find('"') else {
            break;
        };
        let literal = &after[..close];
        if !literal.is_empty() && literal.bytes().all(is_ident_byte) {
            into.insert(literal.to_string());
        }
        rest = &after[close + 1..];
    }
}

/// Inline-code spans delimited by single backticks.
fn spans(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut parts = line.split('`');
    parts.next();
    while let (Some(inside), Some(_)) = (parts.next(), parts.next()) {
        out.push(inside);
    }
    out
}

fn words(line: &str) -> Vec<String> {
    line.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

fn talks_about_a_test(line: &str) -> bool {
    let words = words(line);
    let has = |w: &str| words.iter().any(|x| x == w);
    let pair = |a: &str, b: &str| words.windows(2).any(|p| p[0] == a && p[1] == b);
    has("test")
        || has("tests")
        || pair("pinned", "by")
        || pair("proved", "by")
        || pair("proven", "by")
}

fn is_historical(line: &str) -> bool {
    let words = words(line);
    let has = |w: &str| words.iter().any(|x| x == w);
    has("former")
        || has("removed")
        || has("deleted")
        || has("renamed")
        || has("replaced")
        || words.windows(2).any(|p| p[0] == "the" && p[1] == "old")
}

/// The test name a span cites, if it is one.
fn cited_name(span: &str) -> Option<&str> {
    let span = span.trim();
    let last = span.rsplit("::").next()?;
    let segments_ok = span.split("::").all(|seg| {
        !seg.is_empty()
            && seg
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    });
    let starts_with_letter = last.bytes().next().is_some_and(|b| b.is_ascii_lowercase());
    let underscores = last.bytes().filter(|b| *b == b'_').count();
    (segments_ok && starts_with_letter && underscores >= MIN_UNDERSCORES).then_some(last)
}

fn cite_lines(file: &str, text: &str, into: &mut BTreeMap<String, String>) {
    let source = Path::new(file)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("rs") || e.eq_ignore_ascii_case("sol"));
    for (n, line) in text.lines().enumerate() {
        if source && !line.trim_start().starts_with("//") {
            continue;
        }
        if !talks_about_a_test(line) || is_historical(line) {
            continue;
        }
        for span in spans(line) {
            if let Some(name) = cited_name(span) {
                into.entry(name.to_string())
                    .or_insert_with(|| format!("{file}:{}", n + 1));
            }
        }
    }
}

struct Scan {
    /// Cited names that resolve to nothing, as `name (first cited at file:line)`.
    missing: BTreeSet<String>,
    files: usize,
    cited: usize,
}

fn scan(root: &Path) -> Result<Scan, String> {
    let files = tracked_files(root)?;
    let mut known = BTreeSet::new();
    let mut cited = BTreeMap::new();
    let mut scanned = 0usize;
    for file in &files {
        let path = Path::new(file);
        let ext = path.extension().and_then(|e| e.to_str());
        if !matches!(ext, Some("rs" | "sol" | "md")) {
            continue;
        }
        if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
            known.insert(stem.to_string());
        }
        let Ok(text) = std::fs::read_to_string(root.join(file)) else {
            continue;
        };
        scanned += 1;
        if matches!(ext, Some("rs" | "sol")) {
            defined_names(&text, &mut known);
        }
        cite_lines(file, &text, &mut cited);
    }
    if scanned == 0 {
        return Err(String::from(
            "FAIL: no markdown, Rust or Solidity file was scanned - wrong root, the gate would be vacuous",
        ));
    }
    let missing = cited
        .iter()
        .filter(|(name, _)| !known.contains(*name))
        .map(|(name, at)| format!("{name} ({at})"))
        .collect();
    Ok(Scan {
        missing,
        files: scanned,
        cited: cited.len(),
    })
}

/// Baseline lines name a test; the `(file:line)` of a finding is not part
/// of its key, so moving a citation does not churn the file.
fn baseline_entries(root: &Path) -> BTreeSet<String> {
    std::fs::read_to_string(root.join(BASELINE))
        .map(|t| {
            t.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn key(finding: &str) -> &str {
    finding.split(' ').next().unwrap_or(finding)
}

pub fn run(root: &Path) -> Result<String, String> {
    use std::fmt::Write as _;
    let scan = scan(root)?;
    if scan.cited == 0 {
        return Err(String::from(
            "FAIL: no cited test name was found - the filter matched nothing, the gate would be vacuous",
        ));
    }
    let baseline = baseline_entries(root);
    let missing_keys: BTreeSet<&str> = scan.missing.iter().map(|m| key(m)).collect();
    let mut msg = String::new();
    for finding in &scan.missing {
        if !baseline.contains(key(finding)) {
            let _ = writeln!(
                msg,
                "FAIL [gate] doc-named-tests-exist: {finding} is cited as a test and nothing in the tree defines it - write the test or correct the name"
            );
        }
    }
    for entry in &baseline {
        if !missing_keys.contains(entry.as_str()) {
            let _ = writeln!(
                msg,
                "FAIL [gate] doc-named-tests-exist: {BASELINE} still lists {entry}, which now resolves or is no longer cited - delete the line (the ratchet may only shrink)"
            );
        }
    }
    if !msg.is_empty() {
        return Err(msg.trim_end().to_string());
    }
    Ok(format!(
        "OK: {} markdown, Rust and Solidity files, {} cited test name(s), every one exists ({} known-baseline)",
        scan.files,
        scan.cited,
        baseline.len()
    ))
}

pub fn self_test() -> Result<String, String> {
    let tmp = std::env::temp_dir().join(format!("doc-named-tests-gate-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let outcome = canaries(&tmp);
    let _ = std::fs::remove_dir_all(&tmp);
    outcome
}

fn canaries(tmp: &Path) -> Result<String, String> {
    let io = |e: std::io::Error| e.to_string();
    let git = |args: &[&str]| -> Result<(), String> {
        let out = std::process::Command::new("git")
            .args(["-C", &tmp.display().to_string()])
            .args(args)
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).into_owned())
        }
    };
    let write = |file: &str, body: &str| -> Result<(), String> {
        std::fs::write(tmp.join(file), body).map_err(io)?;
        git(&["add", "-A"])
    };
    std::fs::create_dir_all(tmp.join("src")).map_err(io)?;
    std::fs::create_dir_all(tmp.join(".github")).map_err(io)?;
    git(&["init", "-q"])?;
    std::fs::write(tmp.join(BASELINE), "# empty\n").map_err(io)?;
    write(
        "src/lib.rs",
        "#[test]\nfn the_mirror_matches_the_production_tree() {}\n",
    )?;

    // Canary 1: a document citing a test nothing defines fails.
    write(
        "README.md",
        "The proof is tied to production by the test `the_mirror_matches_the_kani_model`.\n",
    )?;
    match run(tmp) {
        Err(msg) if msg.contains("the_mirror_matches_the_kani_model") => {}
        other => {
            return Err(format!(
                "self-test: a missing cited test was NOT caught (got: {other:?})"
            ))
        }
    }

    // Canary 2: the same citation in a Rust comment fails too.
    write(
        "README.md",
        "The proof is tied by the test `the_mirror_matches_the_production_tree`.\n",
    )?;
    write(
        "src/lib.rs",
        "#[test]\nfn the_mirror_matches_the_production_tree() {}\n// pinned by `tests::a_test_that_was_never_written`\n",
    )?;
    match run(tmp) {
        Err(msg) if msg.contains("a_test_that_was_never_written") => {}
        other => {
            return Err(format!(
                "self-test: a missing test cited in a comment was NOT caught (got: {other:?})"
            ))
        }
    }

    // Canary 3 (honest control): a real citation passes, and a historical
    // mention cites nothing.
    write(
        "src/lib.rs",
        "#[test]\nfn the_mirror_matches_the_production_tree() {}\n// The former test `a_test_that_was_never_written` is gone.\n",
    )?;
    match run(tmp) {
        Ok(msg) if msg.contains("every one exists") => {}
        other => {
            return Err(format!(
                "self-test: the honest fixture did NOT pass (got: {other:?})"
            ))
        }
    }

    // Canary 4: a baseline line that no longer fails is refused.
    write(BASELINE, "the_mirror_matches_the_production_tree\n")?;
    match run(tmp) {
        Err(msg) if msg.contains("may only shrink") => {}
        other => {
            return Err(format!(
                "self-test: a stale baseline line was NOT caught (got: {other:?})"
            ))
        }
    }

    // Canary 5: a tree that cites no test at all is vacuous, not green.
    write(BASELINE, "# empty\n")?;
    write("README.md", "Nothing here names a test.\n")?;
    write("src/lib.rs", "fn helper() {}\n")?;
    match run(tmp) {
        Err(msg) if msg.contains("vacuous") => {}
        other => {
            return Err(format!(
                "self-test: a tree citing nothing was NOT refused as vacuous (got: {other:?})"
            ))
        }
    }

    Ok(String::from(
        "OK: canary 1 missing doc citation caught, canary 2 missing comment citation caught, canary 3 honest fixture passes, canary 4 stale baseline caught, canary 5 vacuous tree refused",
    ))
}
