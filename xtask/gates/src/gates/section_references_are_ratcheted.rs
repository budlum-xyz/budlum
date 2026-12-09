//! A comment or document does not send the reader to a numbered section of a
//! document the repository does not carry.
//!
//! A reference of the shape "section" followed by a dotted number, or a `§`
//! number, points at a planning document's outline. The outline is not in the
//! tree, so the reference explains nothing, and it goes stale when the outline
//! is renumbered. The sentence should state the rule itself.
//!
//! A reference to a published external standard (an RFC, a FIPS or NIST
//! publication, an EIP, a BIP, an ISO or IETF document, a named specification
//! or paper) names a document a reader can open, and is not counted when that
//! standard is named on the same line.
//!
//! The tree still carries such references, so this is a ratchet:
//! [`BASELINE_PATH`] records the per-file counts and they only go down.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use regex::Regex;

use super::ratchet_counts;

/// The per-file counts the tree may still carry.
pub const BASELINE_PATH: &str = ".github/section-references-baseline.txt";

/// This gate's own source: its fixtures are the references it counts.
const SELF_PATH: &str = "xtask/gates/src/gates/section_references_are_ratcheted.rs";

/// Text files a reference can sit in.
const EXTS: &[&str] = &[
    "rs", "md", "toml", "yml", "yaml", "txt", "proto", "sol", "kt", "kts", "swift", "sh", "py",
    "move", "ts", "js",
];

/// A scan of fewer files than this looked at nothing.
const VACUITY_FLOOR: usize = 200;

/// Findings printed before the list is summarised.
const REPORT_LIMIT: usize = 40;

const HEADER: &str =
    "References to numbered sections of documents the tree does not carry, per file.\n\
\n\
A sentence states the rule itself instead of pointing at an outline that is not\n\
in the repository. References to published standards named on the same line\n\
(RFC, FIPS, NIST, EIP, BIP, ISO, IETF, a named specification or paper) are not\n\
counted. The numbers only go down: growth, an unlisted file and a number higher\n\
than what the file carries all fail.\n\
\n\
Regenerate after a cleanup with:\n\
  cargo run --release --manifest-path xtask/gates/Cargo.toml -- \\\n\
    section-references-are-ratcheted --print-baseline > .github/section-references-baseline.txt\n\
\n\
Format: <path>\\t<lines>";

fn reference_regex() -> Result<Regex, String> {
    Regex::new(r"(?i)\bsection\s+\d+(?:\.\d+)+\b|§\s*\d+(?:\.\d+)*")
        .map_err(|e| format!("section-references: invalid pattern: {e}"))
}

fn standard_regex() -> Result<Regex, String> {
    Regex::new(concat!(
        r"(?i)\b(?:RFC|FIPS|NIST|SP ?800|EIP|BIP|ERC|ISO|IETF|CIP|PKCS|ANSI|SEC ?[12]|",
        r"specification|spec|paper|standard|yellow ?paper)\b|draft-"
    ))
    .map_err(|e| format!("section-references: invalid pattern: {e}"))
}

fn count_text(text: &str, reference: &Regex, standard: &Regex) -> usize {
    text.lines()
        .filter(|line| reference.is_match(line) && !standard.is_match(line))
        .count()
}

fn measure(root: &Path) -> Result<(BTreeMap<String, usize>, usize), String> {
    let reference = reference_regex()?;
    let standard = standard_regex()?;
    let files = ratchet_counts::walk(root, EXTS)?;
    let mut counts = BTreeMap::new();
    let mut scanned = 0usize;
    for (rel, path) in &files {
        if rel == SELF_PATH || rel == BASELINE_PATH {
            continue;
        }
        let bytes = fs::read(path).map_err(|e| format!("cannot read {rel}: {e}"))?;
        let Ok(text) = String::from_utf8(bytes) else {
            continue;
        };
        scanned += 1;
        let n = count_text(&text, &reference, &standard);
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
            "section-references: only {scanned} files scanned (floor {floor}); the gate would be vacuous"
        ));
    }
    let baseline = ratchet_counts::read_baseline(root, BASELINE_PATH)?;
    let findings = ratchet_counts::compare(&measured, &baseline);
    if findings.is_empty() {
        let total: usize = measured.values().sum();
        Ok(format!(
            "section references ratcheted: {scanned} files scanned, {total} line(s) in {} file(s) \
             still recorded in {BASELINE_PATH}",
            measured.len()
        ))
    } else {
        Err(ratchet_counts::render(
            "section-reference",
            &findings,
            REPORT_LIMIT,
            "\n  State the rule in the sentence instead of pointing at a section number, and \
             lower the recorded number in the same change.",
        ))
    }
}

/// # Errors
///
/// A file that gained a section reference, an unlisted file that carries one,
/// a stale recorded number, an unreadable tree or a vacuous scan.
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
    let dir = crate::gates::rust_literals::exclusive_scratch_dir("budlum-gates-sections")?;
    let result = canaries(&dir);
    let _ = fs::remove_dir_all(&dir);
    result
}

fn canaries(dir: &Path) -> Result<String, String> {
    let recorded = "// Refused as required by section 7.4.3.\n\
                    // The root of unity is fixed by FIPS 204, section 7.5.\n\
                    // Section headings are plain text.\n";
    write(dir, "src/a.rs", recorded)?;
    write(dir, "docs/b.md", "See §2.1 of the outline.\n")?;
    write(dir, BASELINE_PATH, "src/a.rs\t1\ndocs/b.md\t1\n")?;
    let mut cases = 0usize;

    evaluate(dir, 2).map_err(|e| format!("canary: the recorded tree was refused: {e}"))?;
    cases += 1;

    write(
        dir,
        "src/a.rs",
        &format!("{recorded}// Checked per Section 2.3.\n"),
    )?;
    if evaluate(dir, 2).is_ok() {
        return Err(String::from(
            "canary: a file that gained a section reference passed",
        ));
    }
    cases += 1;

    write(dir, "src/a.rs", recorded)?;
    write(dir, "src/c.rs", "// See section 1.2.\n")?;
    if evaluate(dir, 2).is_ok() {
        return Err(String::from(
            "canary: an unlisted file with a section reference passed",
        ));
    }
    cases += 1;

    let _ = fs::remove_file(dir.join("src/c.rs"));
    write(dir, "docs/b.md", "The outline is not needed.\n")?;
    if evaluate(dir, 2).is_ok() {
        return Err(String::from("canary: a stale recorded number passed"));
    }
    cases += 1;

    write(dir, "docs/b.md", "See §2.1 of the outline.\n")?;
    if evaluate(dir, 1000).is_ok() {
        return Err(String::from("canary: a vacuous scan passed"));
    }
    cases += 1;

    Ok(format!(
        "section-references-are-ratcheted self-test OK: {cases} canaries (recorded passes; \
         growth, an unlisted file, a stale number and a vacuous scan fail; a named standard \
         is not counted)"
    ))
}
