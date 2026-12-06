//! Comments state the invariant the code keeps today; the story of how the
//! code got there belongs to the commit history.
//!
//! A comment that narrates a change ("this used to", "was removed", "no
//! longer", "moved here from") describes a tree the reader cannot see. It
//! goes stale the moment the next change lands, and it hides the one sentence
//! the reader needs: what must stay true here, and why.
//!
//! The tree still carries such comments, so this is a ratchet rather than a
//! ban. [`BASELINE_PATH`] records, per file, how many comment lines narrate
//! history. The gate refuses a file that gains one, a file not on the list
//! that carries one, and a recorded number higher than what the file carries,
//! so every cleanup is written down in the change that makes it.
//!
//! Only the comment part of a line is read: a phrase inside a string literal
//! is data. `used to` preceded by a form of "be" or "get" (`is used to
//! derive`) states a purpose, not a history, and is not counted.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use regex::Regex;

use super::ratchet_counts;

/// The per-file counts the tree may still carry.
pub const BASELINE_PATH: &str = ".github/history-comments-baseline.txt";

/// This gate's own source: its fixtures are the phrases it counts.
const SELF_PATH: &str = "xtask/gates/src/gates/history_comments_are_ratcheted.rs";

/// Extensions whose comments start with `//`.
const SLASH_EXTS: &[&str] = &[
    "rs", "kt", "kts", "swift", "proto", "sol", "move", "ts", "js", "c", "h", "java", "go", "cairo",
];

/// Extensions whose comments start with `#`.
const HASH_EXTS: &[&str] = &["toml", "yml", "yaml", "sh", "py", "nix"];

/// A scan of fewer files than this looked at nothing.
const VACUITY_FLOOR: usize = 200;

/// Findings printed before the list is summarised.
const REPORT_LIMIT: usize = 40;

const HEADER: &str = "Comment lines that narrate the history of a change, per file.\n\
\n\
A comment states the invariant the code keeps today; the history belongs to the\n\
commit log. The numbers only go down: a file that gains such a line fails, a\n\
file not listed here fails, and a number higher than what the file carries\n\
fails too, so a cleanup lowers its number in the same change.\n\
\n\
Regenerate after a cleanup with:\n\
  cargo run --release --manifest-path xtask/gates/Cargo.toml -- \\\n\
    history-comments-are-ratcheted --print-baseline > .github/history-comments-baseline.txt\n\
\n\
Format: <path>\\t<lines>";

fn phrase_regex() -> Result<Regex, String> {
    Regex::new(concat!(
        r"(?i)\b(no longer|previously|formerly|historically|originally|used to|",
        r"(?:was|were|has been|have been) (?:removed|deleted|moved|replaced|renamed|dropped)|",
        r"moved here from|renamed from|in the past|before this change|until now|",
        r"(?:is|are) gone|the old (?:code|path|version|scanner|gate|check|implementation|behavior|behaviour)|",
        r"the previous (?:version|code|implementation|scanner|gate|check))\b"
    ))
    .map_err(|e| format!("history-comments: invalid pattern: {e}"))
}

fn purpose_regex() -> Result<Regex, String> {
    Regex::new(r"(?i)\b(?:is|are|was|were|be|been|being|get|gets|got)\s+used to\b")
        .map_err(|e| format!("history-comments: invalid pattern: {e}"))
}

/// The comment part of `line`, or `None` when the line has no comment.
fn comment_part<'a>(line: &'a str, ext: &str) -> Option<&'a str> {
    if SLASH_EXTS.contains(&ext) {
        let mut from = 0;
        while let Some(at) = line.get(from..).and_then(|rest| rest.find("//")) {
            let abs = from + at;
            // `https://` is a URL, not a comment.
            if abs > 0 && line.as_bytes().get(abs - 1) == Some(&b':') {
                from = abs + 2;
                continue;
            }
            return line.get(abs..);
        }
        None
    } else {
        let bytes = line.as_bytes();
        for (i, b) in bytes.iter().enumerate() {
            if *b == b'#' && (i == 0 || bytes.get(i - 1).is_some_and(u8::is_ascii_whitespace)) {
                return line.get(i..);
            }
        }
        None
    }
}

/// Count the history-narrating comment lines of one file's text.
fn count_text(text: &str, ext: &str, phrases: &Regex, purpose: &Regex) -> usize {
    text.lines()
        .filter_map(|line| comment_part(line, ext))
        .filter(|comment| {
            phrases
                .find_iter(comment)
                .any(|m| !m.as_str().eq_ignore_ascii_case("used to") || !purpose.is_match(comment))
        })
        .count()
}

/// Measure the tree: per-file counts, and how many files were read.
fn measure(root: &Path) -> Result<(BTreeMap<String, usize>, usize), String> {
    let phrases = phrase_regex()?;
    let purpose = purpose_regex()?;
    let exts: Vec<&str> = SLASH_EXTS.iter().chain(HASH_EXTS).copied().collect();
    let files = ratchet_counts::walk(root, &exts)?;
    let mut counts = BTreeMap::new();
    let mut scanned = 0usize;
    for (rel, path) in &files {
        if rel == SELF_PATH {
            continue;
        }
        let bytes = fs::read(path).map_err(|e| format!("cannot read {rel}: {e}"))?;
        let Ok(text) = String::from_utf8(bytes) else {
            continue;
        };
        scanned += 1;
        let ext = path
            .extension()
            .map(|x| x.to_string_lossy().into_owned())
            .unwrap_or_default();
        let n = count_text(&text, &ext, &phrases, &purpose);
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
            "history-comments: only {scanned} files scanned (floor {floor}); the gate would be vacuous"
        ));
    }
    let baseline = ratchet_counts::read_baseline(root, BASELINE_PATH)?;
    let findings = ratchet_counts::compare(&measured, &baseline);
    if findings.is_empty() {
        let total: usize = measured.values().sum();
        Ok(format!(
            "history comments ratcheted: {scanned} files scanned, {total} line(s) in {} file(s) \
             still recorded in {BASELINE_PATH}",
            measured.len()
        ))
    } else {
        Err(ratchet_counts::render(
            "history-comment",
            &findings,
            REPORT_LIMIT,
            "\n  Rewrite the comment as the invariant the code keeps today, and lower the \
             recorded number in the same change.",
        ))
    }
}

/// # Errors
///
/// A file that gained a history-narrating comment, an unlisted file that
/// carries one, a stale recorded number, an unreadable tree or a vacuous scan.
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
    let dir = crate::gates::rust_literals::exclusive_scratch_dir("budlum-gates-history")?;
    let result = canaries(&dir);
    let _ = fs::remove_dir_all(&dir);
    result
}

fn canaries(dir: &Path) -> Result<String, String> {
    let history = "fn a() {}\n// The scanner used to skip this file.\n\
                   // The key is used to derive the tag.\n\
                   let s = \"no longer\"; // a literal is data\n\
                   let u = \"https://example.org\"; // fine\n";
    write(dir, "src/a.rs", history)?;
    write(dir, "ci.yml", "# The step was removed.\nrun: echo '#no'\n")?;
    write(dir, BASELINE_PATH, "src/a.rs\t1\nci.yml\t1\n")?;
    let mut cases = 0usize;

    evaluate(dir, 2).map_err(|e| format!("canary: the recorded tree was refused: {e}"))?;
    cases += 1;

    write(
        dir,
        "src/a.rs",
        &format!("{history}// It was moved here from b.rs.\n"),
    )?;
    if evaluate(dir, 2).is_ok() {
        return Err(String::from(
            "canary: a file that gained a history comment passed",
        ));
    }
    cases += 1;

    write(dir, "src/a.rs", history)?;
    write(dir, "src/b.rs", "// This check is no longer needed.\n")?;
    if evaluate(dir, 2).is_ok() {
        return Err(String::from(
            "canary: an unlisted file with a history comment passed",
        ));
    }
    cases += 1;

    write(dir, "src/b.rs", "// The record must be signed.\n")?;
    write(dir, BASELINE_PATH, "src/a.rs\t2\nci.yml\t1\n")?;
    if evaluate(dir, 2).is_ok() {
        return Err(String::from("canary: a stale recorded number passed"));
    }
    cases += 1;

    let _ = fs::remove_file(dir.join(BASELINE_PATH));
    if evaluate(dir, 2).is_ok() {
        return Err(String::from("canary: a missing baseline passed"));
    }
    cases += 1;

    write(dir, BASELINE_PATH, "src/a.rs\t1\nci.yml\t1\n")?;
    if evaluate(dir, 1000).is_ok() {
        return Err(String::from("canary: a vacuous scan passed"));
    }
    cases += 1;

    Ok(format!(
        "history-comments-are-ratcheted self-test OK: {cases} canaries (recorded passes; growth, \
         an unlisted file, a stale number, a missing baseline and a vacuous scan fail; purpose \
         `used to`, literals and URLs are not counted)"
    ))
}
