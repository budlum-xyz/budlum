//! A serialization failure must not turn into fixed bytes.
//!
//! Two shapes did that. One encoded a value and, on failure, used a constant
//! such as `b"budlum/serialize-failed/..."` in its place. The other used
//! `.unwrap_or_default()`, so a failed encode became empty bytes. Either way,
//! every value that failed to encode produced the same bytes: two different
//! states hashed alike, or empty data was written to state where a record
//! belonged. A failure must either be impossible by construction or travel up
//! as an error that refuses the operation.
//!
//! Most sites are gone. What remains are hash preimages of plain derived types
//! whose encoding cannot fail on any input, recorded per file in
//! `.github/constant-fallback-baseline.txt`. The baseline only shrinks: a file
//! not on it fails, a file with more sites than its line fails, and a line
//! that overstates its file fails until it is lowered.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

const BASELINE: &str = ".github/constant-fallback-baseline.txt";

/// Encoders whose `Result` must not be defaulted.
const ENCODERS: &[&str] = &[
    "bincode::serialize(",
    "serde_json::to_vec(",
    "serde_json::to_string(",
    "serde_json::to_string_pretty(",
    "serde_json::to_value(",
    "postcard::to_allocvec(",
];

/// How many lines after an encoder call a defaulting chain is looked for.
const CHAIN_WINDOW: usize = 3;

fn is_test_path(rel: &str) -> bool {
    rel.contains("/tests/") || rel.ends_with("_tests.rs") || rel.ends_with("/tests.rs")
}

fn collect_files(root: &Path) -> Vec<(PathBuf, String)> {
    let mut files = Vec::new();
    for scan_root in super::scan_roots::SHIPPED_RUST {
        let base = root.join(scan_root);
        if !base.is_dir() {
            continue;
        }
        let mut stack = vec![base];
        while let Some(dir) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for e in rd.filter_map(Result::ok) {
                let Ok(kind) = e.file_type() else {
                    continue;
                };
                let path = e.path();
                if kind.is_dir() {
                    let name = e.file_name().to_string_lossy().to_string();
                    if !matches!(name.as_str(), ".git" | "target" | "node_modules") {
                        stack.push(path);
                    }
                } else if path.extension().is_some_and(|x| x == "rs") {
                    let rel = path
                        .strip_prefix(root)
                        .unwrap_or(&path)
                        .to_string_lossy()
                        .replace('\\', "/");
                    if !is_test_path(&rel) {
                        files.push((path, rel));
                    }
                }
            }
        }
    }
    files.sort_by(|a, b| a.1.cmp(&b.1));
    files
}

fn is_comment(line: &str) -> bool {
    line.trim_start().starts_with("//")
}

/// The lines of `src` that carry a constant fallback, 1-based.
fn fallback_lines(src: &str) -> Vec<usize> {
    let lines: Vec<&str> = src.lines().collect();
    let mut found = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if is_comment(line) {
            continue;
        }
        let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("serialize-failed") || compact.contains("SERIALIZE_FAILED.to_vec()") {
            found.push(i + 1);
            continue;
        }
        if !ENCODERS.iter().any(|e| compact.contains(e)) {
            continue;
        }
        // The default may sit on the call's own line or on a continuation
        // line of the same expression.
        let end = (i + 1 + CHAIN_WINDOW).min(lines.len());
        for (offset, next) in lines[i..end].iter().enumerate() {
            if offset > 0 && is_comment(next) {
                continue;
            }
            let c: String = next.chars().filter(|c| !c.is_whitespace()).collect();
            if c.contains(".unwrap_or_default()") {
                found.push(i + 1);
                break;
            }
            if c.ends_with(';') || c.ends_with('}') {
                break;
            }
        }
    }
    found
}

/// Files with at least one fallback, and their sites.
fn scan(root: &Path) -> Result<BTreeMap<String, Vec<usize>>, String> {
    let files = collect_files(root);
    if files.is_empty() {
        return Err(format!(
            "no production .rs files found under {}",
            root.display()
        ));
    }
    let mut out = BTreeMap::new();
    for (path, rel) in files {
        let raw = std::fs::read_to_string(&path).map_err(|e| format!("cannot read {rel}: {e}"))?;
        // Test modules are blanked line for line, so a reported line is the
        // file's own.
        let src = super::refusals_no_mutate::strip_test_mods(&raw);
        let sites = fallback_lines(&src);
        if !sites.is_empty() {
            out.insert(rel, sites);
        }
    }
    Ok(out)
}

fn baseline(root: &Path) -> Result<BTreeMap<String, usize>, String> {
    let text = std::fs::read_to_string(root.join(BASELINE))
        .map_err(|e| format!("cannot read {BASELINE}: {e}"))?;
    let mut out = BTreeMap::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (file, count) = line
            .split_once('\t')
            .ok_or_else(|| format!("{BASELINE}:{}: expected `path<TAB>count`", n + 1))?;
        let count: usize = count
            .trim()
            .parse()
            .map_err(|_| format!("{BASELINE}:{}: `{count}` is not a count", n + 1))?;
        if out.insert(file.trim().to_string(), count).is_some() {
            return Err(format!("{BASELINE}:{}: `{file}` is listed twice", n + 1));
        }
    }
    Ok(out)
}

/// Run the gate.
///
/// # Errors
///
/// A finding per file over its baseline, and per baseline line above its file.
pub fn run(root: &Path) -> Result<String, String> {
    let found = scan(root)?;
    let allowed = baseline(root)?;
    let mut over = String::new();
    for (file, sites) in &found {
        let limit = allowed.get(file).copied().unwrap_or(0);
        if sites.len() > limit {
            let lines: Vec<String> = sites.iter().map(ToString::to_string).collect();
            let _ = writeln!(
                over,
                "  {file}: {} site(s), baseline {limit} (lines {})",
                sites.len(),
                lines.join(", ")
            );
        }
    }
    let mut stale = String::new();
    for (file, limit) in &allowed {
        let have = found.get(file).map_or(0, Vec::len);
        if have < *limit {
            let _ = writeln!(stale, "  {file}: {have} site(s), baseline {limit}");
        }
    }
    if !over.is_empty() {
        return Err(format!(
            "FAIL: a serialization failure turns into fixed bytes:\n{over}\n  \
             Return the error so the operation is refused, or encode with a \
             function that cannot fail. Constant and empty fallbacks make every \
             failed value encode alike."
        ));
    }
    if !stale.is_empty() {
        return Err(format!(
            "FAIL: these files have fewer fallbacks than {BASELINE} allows; lower \
             their lines so the gain cannot be spent again:\n{stale}"
        ));
    }
    let total: usize = found.values().map(Vec::len).sum();
    Ok(format!(
        "constant-fallback gate OK: {total} site(s) in {} file(s), none above the shrinking baseline",
        found.len()
    ))
}

/// The canary: a fallback outside the baseline fails, a propagated error
/// passes, a baselined fallback passes, and an overstated line fails.
///
/// # Errors
///
/// When the gate does not behave.
pub fn self_test() -> Result<String, String> {
    let dir = crate::gates::rust_literals::exclusive_scratch_dir("budlum-gates-ncf")?;
    let result = (|| {
        let put = |rel: &str, body: &str| -> Result<(), String> {
            let p = dir.join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(&p, body).map_err(|e| e.to_string())
        };
        put(BASELINE, "# empty\n")?;
        put(
            "src/lib.rs",
            "fn f(v: &V) -> Result<Vec<u8>, E> {\n    let b = bincode::serialize(v)?;\n    Ok(b)\n}\n",
        )?;
        run(&dir).map_err(|e| format!("canary: a propagated error failed: {e}"))?;
        put(
            "src/lib.rs",
            "fn f(v: &V) -> Vec<u8> {\n    bincode::serialize(v)\n        .unwrap_or_default()\n}\n",
        )?;
        if run(&dir).is_ok() {
            return Err(String::from("canary: an empty fallback passed"));
        }
        put(
            "src/lib.rs",
            "fn f(v: &V) -> Vec<u8> {\n    bincode::serialize(v).unwrap_or_else(|_| b\"x/serialize-failed\".to_vec())\n}\n",
        )?;
        if run(&dir).is_ok() {
            return Err(String::from("canary: a constant fallback passed"));
        }
        put(BASELINE, "src/lib.rs\t1\n")?;
        run(&dir).map_err(|e| format!("canary: a baselined fallback failed: {e}"))?;
        put(BASELINE, "src/lib.rs\t2\n")?;
        if run(&dir).is_ok() {
            return Err(String::from("canary: an overstated baseline line passed"));
        }
        put(BASELINE, "# empty\n")?;
        put(
            "src/lib.rs",
            "#[cfg(test)]\nmod tests {\n    fn f(v: &V) -> Vec<u8> { bincode::serialize(v).unwrap_or_default() }\n}\n",
        )?;
        run(&dir).map_err(|e| format!("canary: a test module counted: {e}"))?;
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result?;
    Ok(String::from(
        "no-constant-fallback canary OK: empty and constant fallbacks fail, a propagated error and a baselined site pass, an overstated line fails.",
    ))
}

#[cfg(test)]
mod tests {
    use super::fallback_lines;

    #[test]
    fn the_canary_holds() {
        assert!(super::self_test().is_ok(), "{:?}", super::self_test());
    }

    #[test]
    fn spellings_across_lines_are_seen() {
        let src = "let a = serde_json::to_vec(&x)\n    .unwrap_or_default();\nlet b = bincode::serialize(&y)\n    .unwrap_or_else(|_| STATE_SERIALIZE_FAILED.to_vec());\n";
        assert_eq!(fallback_lines(src), vec![1, 4]);
    }

    #[test]
    fn a_default_on_a_later_statement_is_not_the_encoders() {
        let src = "let a = bincode::serialize(&x)?;\nlet b = other.unwrap_or_default();\n";
        assert!(fallback_lines(src).is_empty());
    }

    #[test]
    fn comments_do_not_count() {
        let src = "// bincode::serialize(&x).unwrap_or_default()\n// b\"serialize-failed\"\n";
        assert!(fallback_lines(src).is_empty());
    }
}
