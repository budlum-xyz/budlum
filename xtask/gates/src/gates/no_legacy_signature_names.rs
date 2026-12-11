//! No legacy signature names.
//!
//! The retired signature and hash surface left names behind: the pre-standard
//! lattice signature, its fixed-suite selector, the single default
//! post-quantum scheme constant, the wallet compatibility feature, the
//! anchor-signing path, the mid-level lattice parameter set and the algebraic
//! sponge backend of the hash signatures. None of them may come back, in code,
//! comments, manifests, workflows or documents.
//!
//! The gate runs in absolute mode: one match anywhere fails. The one
//! exception is the upstream Plonky3 crate `p3-poseidon2`, which is a
//! transitive dependency of the proof system's field crate and names no
//! Budlum backend.

use std::fmt::Write as _;
use std::path::Path;

/// Forbidden names, matched case-insensitively.
const NAMES: &[&str] = &[
    "dilithium",
    "suiteid",
    "pq_scheme_name",
    "wallet-ml-dsa",
    "wallet_ml_dsa",
    "pq_anchor",
    "ml_dsa_65",
    "ml-dsa-65",
    "ml_dsa65",
    "mldsa65",
    "mldsa_65",
    "poseidon2",
];

/// A match of `poseidon2` directly preceded by this prefix is the upstream
/// crate name, not a Budlum backend.
const UPSTREAM_CRATE_PREFIX: &str = "p3-";

/// Directories that are never source.
const SKIP_DIRS: &[&str] = &["target", ".git", "node_modules"];

/// The gate's own source names every forbidden word.
const SELF: &str = "xtask/gates/src/gates/no_legacy_signature_names.rs";

const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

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

/// Whether `lower` (already lowercased) carries `name` at a position that
/// counts.
fn hits(lower: &str, name: &str) -> bool {
    let mut from = 0usize;
    while let Some(found) = lower.get(from..).and_then(|rest| rest.find(name)) {
        let at = from + found;
        let upstream = name == "poseidon2"
            && lower
                .get(..at)
                .is_some_and(|before| before.ends_with(UPSTREAM_CRATE_PREFIX));
        if !upstream {
            return true;
        }
        from = at + name.len();
    }
    false
}

/// Every `(file, line, name)` that carries a forbidden name.
fn offenders(root: &Path) -> Vec<(String, usize, &'static str)> {
    let mut files = Vec::new();
    walk(root, root, &mut files);
    let mut out = Vec::new();
    for rel in files {
        if rel == SELF {
            continue;
        }
        let path = root.join(&rel);
        if std::fs::metadata(&path).map_or(true, |m| m.len() > MAX_FILE_BYTES) {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        // Binary files (dictionaries, images, archives) are not source text.
        if bytes.contains(&0) {
            continue;
        }
        let Ok(text) = String::from_utf8(bytes) else {
            continue;
        };
        for (n, line) in text.lines().enumerate() {
            let lower = line.to_ascii_lowercase();
            for name in NAMES {
                if hits(&lower, name) {
                    out.push((rel.clone(), n + 1, *name));
                }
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
            "no legacy signature names OK: none of {} retired names appears in the tree",
            NAMES.len()
        ));
    }
    let mut list = String::new();
    for (file, line, name) in &found {
        let _ = writeln!(list, "  {file}:{line}: \"{name}\"");
    }
    Err(format!(
        "FAIL: {} retired signature or hash name(s) are back in the tree:\n{list}\n  \
         Remove them; the retired schemes have no names, rows or code paths.",
        found.len()
    ))
}

/// The canary: a clean tree passes, each injected name fails, the upstream
/// crate name passes, and a binary file is not read as source.
///
/// # Errors
///
/// When the gate does not behave.
pub fn self_test() -> Result<String, String> {
    let dir = crate::gates::rust_literals::exclusive_scratch_dir("budlum-gates-no-legacy-sig")?;
    let result = (|| {
        let put = |rel: &str, body: &[u8]| -> Result<(), String> {
            let p = dir.join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(&p, body).map_err(|e| e.to_string())
        };
        put(
            "src/clean.rs",
            b"// ML-DSA-87 is an account-policy component.\n",
        )?;
        put(
            "Cargo.toml",
            b"[profile.dev.package.p3-poseidon2]\nopt-level = 3\n",
        )?;
        put("dict/small.zdict", b"dilithium\0binary\n")?;
        run(&dir).map_err(|e| format!("canary: a clean tree failed: {e}"))?;
        for (i, name) in NAMES.iter().enumerate() {
            let rel = format!("docs/bad{i}.md");
            put(
                &rel,
                format!("mentions {} again\n", name.to_ascii_uppercase()).as_bytes(),
            )?;
            if run(&dir).is_ok() {
                return Err(format!("canary: an injected `{name}` passed"));
            }
            put(&rel, b"clean again\n")?;
        }
        put("src/p.rs", b"// p3-poseidon2 then Poseidon2 alone\n")?;
        if run(&dir).is_ok() {
            return Err(String::from(
                "canary: a bare name after an upstream crate name on one line passed",
            ));
        }
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result?;
    Ok(String::from(
        "no-legacy-signature-names canary OK: a clean tree passed, every injected name failed, \
         the upstream crate name passed, a binary file was skipped.",
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn no_legacy_signature_names_gate_catches_every_name() {
        assert!(super::self_test().is_ok(), "{:?}", super::self_test());
    }
}
