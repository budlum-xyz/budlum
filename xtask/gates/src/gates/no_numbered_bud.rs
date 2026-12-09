//! No numbered B.U.D.: the storage system is one system with one name.
//!
//! B.U.D. is the Broad Universal Database. It carries no version number in
//! its name, its module path, its types or its prose: there is one model under
//! `src/bud/`, typed `Bud*`. A numbered spelling in the tree is either a
//! leftover of a removed system or the start of a second one, and both are
//! findings.
//!
//! Forbidden, in the content of every text file and in every path:
//!
//! * the module spelling with a trailing digit, in all three letter cases;
//! * the dotted acronym followed by a space and a digit from one to three;
//! * the recipe-era module prefix (the English word for the number three
//!   followed by an underscore) at the start of an identifier or file name.
//!   The same letters inside a longer identifier, as in a test named for a
//!   two-of-three quorum, are ordinary English and are not matched.
//!
//! The patterns are assembled at run time so this file does not name them
//! literally. The baseline `.github/no-numbered-bud-baseline.txt` is empty and
//! stays a ratchet: a file outside it fails, and a listed file that no longer
//! carries a numbered spelling also fails until its line is removed.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;

const BASELINE: &str = ".github/no-numbered-bud-baseline.txt";

/// Directories never scanned: build output, VCS metadata, vendored modules.
const SKIP_DIRS: &[&str] = &["target", ".git", "node_modules"];

const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Substrings forbidden anywhere, assembled so this file stays clean.
fn substrings() -> Vec<String> {
    let mut out = Vec::new();
    for stem in ["bud", "Bud", "BUD"] {
        out.push([stem, "3"].concat());
    }
    for digit in ["1", "2", "3"] {
        out.push(["B.U.D.", " ", digit].concat());
    }
    out
}

/// The recipe-era prefix, forbidden at the start of an identifier.
fn word_start_prefix() -> String {
    ["three", "_"].concat()
}

const fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// The first numbered spelling in `text`, if any.
fn first_finding(text: &str, subs: &[String], prefix: &str) -> Option<String> {
    if let Some(s) = subs.iter().find(|s| text.contains(s.as_str())) {
        return Some(s.clone());
    }
    let bytes = text.as_bytes();
    text.match_indices(prefix)
        .find(|(at, _)| {
            at.checked_sub(1)
                .and_then(|i| bytes.get(i))
                .is_none_or(|b| !is_ident_byte(*b))
        })
        .map(|_| prefix.to_string())
}

fn walk(dir: &Path, root: &Path, out: &mut Vec<String>) {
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
        } else if let Ok(rel) = p.strip_prefix(root) {
            out.push(rel.to_string_lossy().replace('\\', "/"));
        }
    }
}

/// Files whose path or content carries a numbered spelling, with the spelling.
fn offenders(root: &Path) -> Vec<(String, String)> {
    let subs = substrings();
    let prefix = word_start_prefix();
    let mut files = Vec::new();
    walk(root, root, &mut files);
    let mut out = Vec::new();
    for rel in files {
        if rel == BASELINE {
            continue;
        }
        if let Some(found) = rel
            .split('/')
            .find_map(|segment| first_finding(segment, &subs, &prefix))
        {
            out.push((rel, format!("path: {found}")));
            continue;
        }
        let path = root.join(&rel);
        if std::fs::metadata(&path).map_or(true, |m| m.len() > MAX_FILE_BYTES) {
            continue;
        }
        // A file that is not UTF-8 (a fuzz seed, an image) carries no prose.
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        if let Some(found) = first_finding(&text, &subs, &prefix) {
            out.push((rel, found));
        }
    }
    out
}

fn baseline(root: &Path) -> BTreeSet<String> {
    std::fs::read_to_string(root.join(BASELINE))
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

/// Run the gate.
///
/// # Errors
///
/// A finding, as a sentence.
pub fn run(root: &Path) -> Result<String, String> {
    let found = offenders(root);
    let allowed = baseline(root);
    let found_set: BTreeSet<&str> = found.iter().map(|(f, _)| f.as_str()).collect();
    let mut new = String::new();
    for (file, what) in &found {
        if !allowed.contains(file) {
            let _ = writeln!(new, "  {file}: \"{what}\"");
        }
    }
    let mut stale = String::new();
    for file in &allowed {
        if !found_set.contains(file.as_str()) {
            let _ = writeln!(stale, "  {file}");
        }
    }
    if !new.is_empty() {
        return Err(format!(
            "FAIL: numbered B.U.D. spellings in the tree:\n{new}\n  \
             B.U.D. is one system, the Broad Universal Database: module `bud`, types `Bud*`, no number."
        ));
    }
    if !stale.is_empty() {
        return Err(format!(
            "FAIL: these baseline entries no longer carry a numbered spelling; remove their lines from {BASELINE}:\n{stale}"
        ));
    }
    Ok(format!(
        "no numbered bud OK: {} file(s) on the baseline, none elsewhere",
        found_set.len()
    ))
}

/// The canary: each forbidden spelling fails, in content and in a path; the
/// same letters inside a longer identifier pass; a stale baseline fails.
///
/// # Errors
///
/// When the gate does not behave.
pub fn self_test() -> Result<String, String> {
    let dir = crate::gates::rust_literals::exclusive_scratch_dir("budlum-gates-no-numbered-bud")?;
    let result = (|| {
        let put = |rel: &str, body: &str| -> Result<(), String> {
            let p = dir.join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(&p, body).map_err(|e| e.to_string())
        };
        let clear = |rel: &str| -> Result<(), String> {
            std::fs::remove_file(dir.join(rel)).map_err(|e| e.to_string())
        };
        put(BASELINE, "# empty\n")?;
        put(
            "src/clean.rs",
            "// B.U.D. only; a two_of_three_quorum test name is fine.\n",
        )?;
        run(&dir).map_err(|e| format!("canary: a clean tree failed: {e}"))?;
        let prefix = word_start_prefix();
        for bad in substrings()
            .into_iter()
            .chain([format!("fn {prefix}recipe() {{}}")])
        {
            put("src/bad.rs", &format!("// {bad}\n"))?;
            if run(&dir).is_ok() {
                return Err(format!("canary: the spelling {bad:?} passed"));
            }
        }
        put(BASELINE, "src/bad.rs\n")?;
        run(&dir).map_err(|e| format!("canary: a baselined file failed: {e}"))?;
        put("src/bad.rs", "// fixed.\n")?;
        if run(&dir).is_ok() {
            return Err(String::from("canary: a stale baseline line passed"));
        }
        clear("src/bad.rs")?;
        put(BASELINE, "# empty again\n")?;
        let numbered_dir = format!("src/{}/mod.rs", ["bud", "3"].concat());
        put(&numbered_dir, "// clean content, numbered path\n")?;
        if run(&dir).is_ok() {
            return Err(String::from("canary: a numbered path passed"));
        }
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result?;
    Ok(String::from(
        "no-numbered-bud canary OK: every numbered spelling failed in content and in a path, \
         an embedded word passed, a stale baseline failed.",
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn no_numbered_bud_gate_catches_every_spelling() {
        assert!(super::self_test().is_ok(), "{:?}", super::self_test());
    }

    #[test]
    fn an_embedded_word_is_not_a_prefix() {
        let subs = super::substrings();
        let prefix = super::word_start_prefix();
        assert!(super::first_finding("two_of_three_votes", &subs, &prefix).is_none());
        assert!(super::first_finding(&format!(" {prefix}gate"), &subs, &prefix).is_some());
        assert!(super::first_finding(&format!("{prefix}gate"), &subs, &prefix).is_some());
    }
}
