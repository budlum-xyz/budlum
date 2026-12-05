//! Every root a gate scans exists, and a gate does not quietly skip a
//! directory it cannot read.
//!
//! A gate that walks a directory that is not there reads nothing and reports
//! success. The report reads exactly like a clean tree, so the blind spot is
//! invisible until someone notices the gate never looked: a scan root naming
//! a tree that was later deleted or renamed leaves a whole security gate
//! checking an empty set.
//!
//! Two checks:
//!
//! 1. **Declared roots exist.** Every entry of a gate constant that names scan
//!    roots (a `const` whose name ends in `ROOTS`, or is `SCAN_DIRS` or
//!    `CORPUS_DIRS`, typed `&[&str]`) names a path that exists in the
//!    repository.
//! 2. **Silent skips only go down.** A `let Ok(..) = ..read_dir(..) else {
//!    return/continue }` or an `if let Ok(..) = ..read_dir(..)` turns an
//!    unreadable directory into an empty one. The per-file count of those
//!    shapes in gate code is recorded in [`BASELINE_PATH`] and may only fall:
//!    a new one fails, and a fixed one lowers its number in the same change.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use regex::Regex;

use super::ratchet_counts;

/// Where gate sources live.
const GATES_DIR: &str = "xtask/gates/src/gates";

/// Per-file counts of silent directory skips in gate code.
pub const BASELINE_PATH: &str = ".github/gate-silent-skips-baseline.txt";

/// This gate's own source: its fixtures are the shapes it counts.
const SELF_NAME: &str = "scan_roots_exist.rs";

/// Fewer root constants than this means the parser stopped seeing them.
const VACUITY_FLOOR: usize = 20;

const HEADER: &str = "Silent directory skips in gate code, per file.\n\
\n\
A `let Ok(..) = ..read_dir(..) else { return/continue }` or an\n\
`if let Ok(..) = ..read_dir(..)` turns an unreadable directory into an empty\n\
one, and an empty scan reports success. The numbers only go down: a new skip\n\
fails, and a skip turned into an error lowers its number in the same change.\n\
\n\
Regenerate after a fix with:\n\
  cargo run --release --manifest-path xtask/gates/Cargo.toml -- \\\n\
    scan-roots-exist --print-baseline > .github/gate-silent-skips-baseline.txt\n\
\n\
Format: <path>\\t<skips>";

fn const_regex() -> Result<Regex, String> {
    Regex::new(
        r"(?s)const\s+([A-Z_]*(?:ROOTS|SCAN_DIRS|CORPUS_DIRS))\s*:\s*&\[&str\]\s*=\s*&\[(.*?)\];",
    )
    .map_err(|e| format!("scan-roots-exist: invalid pattern: {e}"))
}

fn skip_regex() -> Result<Regex, String> {
    Regex::new(concat!(
        r"(?s)let\s+Ok\(\s*\w+\s*\)\s*=\s*[^;{]*?read_dir\([^;{]*?\)\s*else\s*\{\s*(?:return|continue)\b",
        r"|if\s+let\s+Ok\(\s*\w+\s*\)\s*=\s*[^;{]*?read_dir\("
    ))
    .map_err(|e| format!("scan-roots-exist: invalid pattern: {e}"))
}

fn literal_regex() -> Result<Regex, String> {
    Regex::new(r#""([^"]*)""#).map_err(|e| format!("scan-roots-exist: invalid pattern: {e}"))
}

/// The gate sources, as `(file name, text)`, sorted.
fn gate_sources(root: &Path) -> Result<Vec<(String, String)>, String> {
    let dir = root.join(GATES_DIR);
    let rd = fs::read_dir(&dir).map_err(|e| format!("cannot read {GATES_DIR}: {e}"))?;
    let mut out = Vec::new();
    for entry in rd {
        let entry = entry.map_err(|e| format!("cannot read an entry of {GATES_DIR}: {e}"))?;
        let path = entry.path();
        if path.extension().is_some_and(|x| x == "rs") {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == SELF_NAME {
                continue;
            }
            let text = fs::read_to_string(&path).map_err(|e| format!("cannot read {name}: {e}"))?;
            out.push((name, text));
        }
    }
    out.sort();
    Ok(out)
}

/// Missing declared roots, and how many root constants were read.
fn missing_roots(
    root: &Path,
    sources: &[(String, String)],
) -> Result<(Vec<String>, usize), String> {
    let consts = const_regex()?;
    let literal = literal_regex()?;
    let mut missing = Vec::new();
    let mut seen = 0usize;
    for (name, text) in sources {
        for cap in consts.captures_iter(text) {
            seen += 1;
            let ident = cap.get(1).map_or("", |m| m.as_str());
            let body = cap.get(2).map_or("", |m| m.as_str());
            for lit in literal.captures_iter(body) {
                let entry = lit.get(1).map_or("", |m| m.as_str());
                let rel = entry.trim_end_matches('/');
                if rel.is_empty() || !root.join(rel).exists() {
                    missing.push(format!(
                        "{GATES_DIR}/{name}: `{ident}` names `{entry}`, which does not exist"
                    ));
                }
            }
        }
    }
    Ok((missing, seen))
}

fn measure_skips(sources: &[(String, String)]) -> Result<BTreeMap<String, usize>, String> {
    let skip = skip_regex()?;
    let mut counts = BTreeMap::new();
    for (name, text) in sources {
        let n = skip.find_iter(text).count();
        if n > 0 {
            counts.insert(format!("{GATES_DIR}/{name}"), n);
        }
    }
    Ok(counts)
}

fn evaluate(root: &Path, floor: usize) -> Result<String, String> {
    let sources = gate_sources(root)?;
    let (missing, seen) = missing_roots(root, &sources)?;
    if seen < floor {
        return Err(format!(
            "scan-roots-exist: only {seen} scan-root constants found (floor {floor}); the parser \
             stopped seeing them and the gate would be vacuous"
        ));
    }
    let measured = measure_skips(&sources)?;
    let baseline = ratchet_counts::read_baseline(root, BASELINE_PATH)?;
    let skips = ratchet_counts::compare(&measured, &baseline);
    if missing.is_empty() && skips.is_empty() {
        let total: usize = measured.values().sum();
        return Ok(format!(
            "scan roots exist: {seen} root constants across {} gate files name only paths that \
             exist; {total} silent skip(s) recorded in {BASELINE_PATH}",
            sources.len()
        ));
    }
    let mut msg = String::new();
    if !missing.is_empty() {
        let _ = writeln!(
            msg,
            "{} scan root(s) name a path that does not exist; a scan over it reads nothing and \
             reports success:",
            missing.len()
        );
        for m in &missing {
            let _ = writeln!(msg, "  {m}");
        }
    }
    if !skips.is_empty() {
        msg.push_str(&ratchet_counts::render(
            "silent-skip",
            &skips,
            40,
            "\n  Return an error when a directory cannot be read, and lower the recorded number \
             in the same change.",
        ));
    }
    Err(msg)
}

/// # Errors
///
/// A declared scan root that does not exist, a new silent directory skip in
/// gate code, a stale recorded number, or an unreadable gate directory.
pub fn run(root: &Path) -> Result<String, String> {
    evaluate(root, VACUITY_FLOOR)
}

/// `--print-baseline` emits the measured silent-skip baseline.
///
/// # Errors
///
/// An unknown argument, or whatever the measurement returns.
pub fn run_args(root: &Path, args: &[&str]) -> Result<String, String> {
    match args.first().copied() {
        None => run(root),
        Some("--print-baseline") => {
            let sources = gate_sources(root)?;
            Ok(ratchet_counts::baseline_text(
                HEADER,
                &measure_skips(&sources)?,
            ))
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
    let dir = crate::gates::rust_literals::exclusive_scratch_dir("budlum-gates-scan-roots")?;
    let result = canaries(&dir);
    let _ = fs::remove_dir_all(&dir);
    result
}

fn canaries(dir: &Path) -> Result<String, String> {
    fs::create_dir_all(dir.join("src")).map_err(|e| format!("cannot create src: {e}"))?;
    let good = "const SCAN_ROOTS: &[&str] = &[\"src\"];\n\
                fn walk(d: &Path) -> Result<(), String> {\n    \
                let rd = fs::read_dir(d).map_err(|e| e.to_string())?;\n    Ok(())\n}\n";
    let skip = "fn walk(d: &Path) {\n    let Ok(rd) = std::fs::read_dir(d) else {\n        \
                return;\n    };\n}\n";
    write(dir, &format!("{GATES_DIR}/a.rs"), good)?;
    write(dir, &format!("{GATES_DIR}/b.rs"), skip)?;
    write(dir, BASELINE_PATH, &format!("{GATES_DIR}/b.rs\t1\n"))?;
    let mut cases = 0usize;

    evaluate(dir, 1).map_err(|e| format!("canary: the recorded tree was refused: {e}"))?;
    cases += 1;

    write(
        dir,
        &format!("{GATES_DIR}/a.rs"),
        &good.replace("[\"src\"]", "[\"src\", \"gone/src\"]"),
    )?;
    if evaluate(dir, 1).is_ok() {
        return Err(String::from(
            "canary: a scan root that does not exist passed",
        ));
    }
    cases += 1;

    write(dir, &format!("{GATES_DIR}/a.rs"), &format!("{good}{skip}"))?;
    if evaluate(dir, 1).is_ok() {
        return Err(String::from("canary: a new silent read_dir skip passed"));
    }
    cases += 1;

    write(
        dir,
        &format!("{GATES_DIR}/a.rs"),
        &format!("{good}fn f(d: &Path) {{ if let Ok(rd) = fs::read_dir(d) {{ }} }}\n"),
    )?;
    if evaluate(dir, 1).is_ok() {
        return Err(String::from("canary: an `if let Ok` read_dir skip passed"));
    }
    cases += 1;

    write(dir, &format!("{GATES_DIR}/a.rs"), good)?;
    write(dir, &format!("{GATES_DIR}/b.rs"), "fn none() {}\n")?;
    if evaluate(dir, 1).is_ok() {
        return Err(String::from("canary: a stale recorded skip count passed"));
    }
    cases += 1;

    write(dir, &format!("{GATES_DIR}/b.rs"), skip)?;
    if evaluate(dir, 5).is_ok() {
        return Err(String::from("canary: a vacuous scan passed"));
    }
    cases += 1;

    Ok(format!(
        "scan-roots-exist self-test OK: {cases} canaries (recorded passes; a missing root, a new \
         let-else skip, a new if-let skip, a stale count and a vacuous scan fail)"
    ))
}
