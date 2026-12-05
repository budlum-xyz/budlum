//! Per-file count ratchets shared by the comment and reference gates.
//!
//! A ratchet records, for every file that still carries a pattern, how many
//! lines carry it. The recorded numbers only go down:
//!
//! * a file not on the baseline that carries the pattern is refused,
//! * a file that carries more lines than recorded is refused,
//! * a file that carries fewer lines than recorded is refused too, with the
//!   instruction to lower the number, so progress is written down in the same
//!   change that makes it and the next regression is measured against what is
//!   actually there.
//!
//! The walk is strict: a scan root that is missing, or a directory or file that
//! cannot be read, is an error rather than an empty and therefore clean scan.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

/// Directories that never carry repository source or prose.
const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".cargo",
    ".gradle",
    "build",
    "__pycache__",
    "corpus",
];

/// Every regular file under `root` whose extension is in `exts`, as
/// `(relative path, absolute path)`, sorted by relative path.
///
/// # Errors
///
/// A directory or entry that cannot be read.
pub(crate) fn walk(root: &Path, exts: &[&str]) -> Result<Vec<(String, PathBuf)>, String> {
    let mut out = Vec::new();
    walk_into(root, root, exts, &mut out)?;
    out.sort();
    Ok(out)
}

fn walk_into(
    root: &Path,
    dir: &Path,
    exts: &[&str],
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), String> {
    let rd = fs::read_dir(dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
    for entry in rd {
        let entry = entry.map_err(|e| format!("cannot read an entry of {}: {e}", dir.display()))?;
        let kind = entry
            .file_type()
            .map_err(|e| format!("cannot stat {}: {e}", entry.path().display()))?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if kind.is_dir() {
            if !SKIP_DIRS.contains(&name.as_str()) {
                walk_into(root, &path, exts, out)?;
            }
        } else if kind.is_file()
            && path
                .extension()
                .is_some_and(|x| exts.contains(&x.to_string_lossy().as_ref()))
        {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, path));
        }
    }
    Ok(())
}

/// Parse a baseline of `<path>\t<count>` lines; `#` lines and blank lines are
/// commentary.
///
/// # Errors
///
/// A malformed line, a zero count, or a path listed twice.
pub(crate) fn parse_baseline(text: &str) -> Result<BTreeMap<String, usize>, String> {
    let mut out = BTreeMap::new();
    for (n, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let (path, count) = t
            .split_once('\t')
            .ok_or_else(|| format!("baseline line {}: expected `<path>\\t<count>`", n + 1))?;
        let count: usize = count
            .trim()
            .parse()
            .map_err(|e| format!("baseline line {}: bad count: {e}", n + 1))?;
        if count == 0 {
            return Err(format!(
                "baseline line {}: a file at zero leaves the list instead of being recorded",
                n + 1
            ));
        }
        if out.insert(path.trim().to_string(), count).is_some() {
            return Err(format!("baseline line {}: {path} is listed twice", n + 1));
        }
    }
    Ok(out)
}

/// Compare a measurement with its baseline; an empty result is a pass.
pub(crate) fn compare(
    measured: &BTreeMap<String, usize>,
    baseline: &BTreeMap<String, usize>,
) -> Vec<String> {
    let mut findings = Vec::new();
    for (file, count) in measured {
        match baseline.get(file) {
            None => findings.push(format!("{file}: {count} line(s), not on the baseline")),
            Some(allowed) if count > allowed => findings.push(format!(
                "{file}: {count} line(s), the baseline allows {allowed}"
            )),
            Some(_) => {}
        }
    }
    for (file, allowed) in baseline {
        let now = measured.get(file).copied().unwrap_or(0);
        if now < *allowed {
            findings.push(format!(
                "{file}: the baseline says {allowed}, the file carries {now}; lower the number \
                 (delete the line at zero)"
            ));
        }
    }
    findings
}

/// The baseline text for a measurement, with `header` as its `#` commentary.
pub(crate) fn baseline_text(header: &str, measured: &BTreeMap<String, usize>) -> String {
    let mut out = String::new();
    for line in header.lines() {
        if line.is_empty() {
            out.push_str("#\n");
        } else {
            let _ = writeln!(out, "# {line}");
        }
    }
    for (file, count) in measured {
        if *count > 0 {
            let _ = writeln!(out, "{file}\t{count}");
        }
    }
    out
}

/// Read a baseline file under `root`.
///
/// # Errors
///
/// A missing, unreadable or malformed baseline.
pub(crate) fn read_baseline(root: &Path, rel: &str) -> Result<BTreeMap<String, usize>, String> {
    let text = fs::read_to_string(root.join(rel)).map_err(|e| format!("cannot read {rel}: {e}"))?;
    parse_baseline(&text).map_err(|e| format!("{rel}: {e}"))
}

/// Render a failing comparison with at most `limit` lines and a closing hint.
pub(crate) fn render(what: &str, findings: &[String], limit: usize, hint: &str) -> String {
    let mut msg = format!("{} {what} finding(s):\n", findings.len());
    for f in findings.iter().take(limit) {
        let _ = writeln!(msg, "  {f}");
    }
    if findings.len() > limit {
        let _ = writeln!(msg, "  ... and {} more", findings.len() - limit);
    }
    msg.push_str(hint);
    msg
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&str, usize)]) -> BTreeMap<String, usize> {
        pairs.iter().map(|(k, v)| ((*k).to_string(), *v)).collect()
    }

    #[test]
    fn growth_new_files_and_stale_numbers_are_all_refused() {
        let base = map(&[("a.rs", 2), ("b.rs", 1)]);
        assert!(compare(&map(&[("a.rs", 2), ("b.rs", 1)]), &base).is_empty());
        assert_eq!(compare(&map(&[("a.rs", 3), ("b.rs", 1)]), &base).len(), 1);
        assert_eq!(
            compare(&map(&[("a.rs", 2), ("b.rs", 1), ("c.rs", 1)]), &base).len(),
            1
        );
        assert_eq!(compare(&map(&[("a.rs", 1), ("b.rs", 1)]), &base).len(), 1);
        assert_eq!(compare(&map(&[("a.rs", 2)]), &base).len(), 1);
    }

    #[test]
    fn the_printed_baseline_parses_back_to_the_measurement() {
        let measured = map(&[("x/y.rs", 4), ("z.md", 1)]);
        let text = baseline_text("header line\n\nsecond", &measured);
        assert_eq!(parse_baseline(&text).unwrap(), measured);
    }

    #[test]
    fn a_zero_or_duplicate_entry_is_malformed() {
        assert!(parse_baseline("a.rs\t0\n").is_err());
        assert!(parse_baseline("a.rs\t1\na.rs\t2\n").is_err());
        assert!(parse_baseline("a.rs 1\n").is_err());
    }
}
