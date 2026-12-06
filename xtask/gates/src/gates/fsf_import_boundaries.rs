//! Copyleft projects are a clean-room input, not a source import.
//!
//! Several projects Budlum learns from are GPL/AGPL or have mixed licensing,
//! while this tree is `PolyForm` Shield. The rule (stated in
//! `docs/CONTRIBUTING.md`, "Third-party code") is therefore simple: Budlum may
//! learn protocols, threat models and interface shapes, but product code must
//! be Budlum-native unless a legal and provenance decision creates an explicit
//! boundary.
//!
//! # What this gate checks
//!
//! 1. Controlled project names that are design-only / review-first do not
//!    appear in product code or vendored-looking paths. They may appear in
//!    attribution/provenance files and this gate.
//! 2. A directory that looks like an imported source bundle cannot carry a
//!    GPL/AGPL/LGPL/MPL/copyleft licence marker without an explicit
//!    `BUDLUM_IMPORT_BOUNDARY.md` note beside it or above it.
//!
//! The check is deliberately conservative. It does not ban future
//! implementations; it requires them to be written as Budlum modules, with the
//! outside project named in the design/provenance record rather than smuggled in
//! as a source tree.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

const SELF_PATH: &str = "xtask/gates/src/gates/fsf_import_boundaries.rs";
const BOUNDARY_NOTE: &str = "BUDLUM_IMPORT_BOUNDARY.md";
const VACUITY_FLOOR: usize = 100;
const MAX_REPORTED: usize = 24;

#[derive(Clone, Copy)]
enum Boundary {
    DesignOnly,
    ReviewFirst,
    /// Renamed from `BoundaryOnly`: the variant repeated its own enum name,
    /// which clippy's `enum_variant_names` refuses. The user-visible label is
    /// unchanged.
    InterfaceOnly,
}

impl Boundary {
    const fn label(self) -> &'static str {
        match self {
            Self::DesignOnly => "design-only",
            Self::ReviewFirst => "review-first",
            Self::InterfaceOnly => "boundary-only",
        }
    }
}

struct ControlledProject {
    name: &'static str,
    terms: &'static [&'static str],
    boundary: Boundary,
    reason: &'static str,
}

const CONTROLLED: &[ControlledProject] = &[
    ControlledProject {
        name: "GNU Taler",
        terms: &["gnu taler", "taler"],
        boundary: Boundary::DesignOnly,
        reason: "FSF entry is AGPL/GPL/LGPL mixed; use receipt/accountability ideas only",
    },
    ControlledProject {
        name: "GNUnet",
        terms: &["gnunet", "gnu net"],
        boundary: Boundary::ReviewFirst,
        reason: "network architecture reference with licence/provenance still requiring review",
    },
    ControlledProject {
        name: "GnuPG / Libgcrypt / GnuTLS",
        terms: &["gnupg", "libgcrypt", "gnutls", "gnu privacy guard"],
        boundary: Boundary::ReviewFirst,
        reason: "crypto/key-management references stay as test-vector/protocol knowledge, not vendored code",
    },
    ControlledProject {
        name: "FOSSology / GNU Licenseutils",
        terms: &["fossology", "licenseutils", "gnu licenseutils"],
        boundary: Boundary::InterfaceOnly,
        reason: "compliance tooling inspiration is process/gate-level unless a boundary is documented",
    },
    ControlledProject {
        name: "Monero Core",
        terms: &["monero"],
        boundary: Boundary::ReviewFirst,
        reason: "privacy-crypto research needs a BPQS-like review bar before code exists here",
    },
    ControlledProject {
        name: "Ricochet",
        terms: &["ricochet"],
        boundary: Boundary::ReviewFirst,
        reason: "anonymity-network UX/proxy ideas stay design-only until a network privacy seam is specified",
    },
];

const COPYLEFT_MARKERS: &[&str] = &[
    "gnu general public license",
    "gnu affero general public license",
    "agpl-3.0",
    "agplv3",
    "gpl-3.0",
    "gplv3",
    "gpl-2.0",
    "gplv2",
    "lesser general public license",
    "lgpl-2.1",
    "lgpl-3.0",
    "mozilla public license",
    "mpl-2.0",
];

const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".cargo",
    "__pycache__",
    "dist",
    "build",
    "coverage",
];

const SKIP_EXTS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "ico", "pdf", "zip", "gz", "tar", "bin", "wasm", "so", "a", "o",
    "lock", "svg", "woff", "woff2", "ttf", "webp",
];

fn rel_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn skipped_ext(path: &Path) -> bool {
    path.extension()
        .is_some_and(|e| SKIP_EXTS.contains(&e.to_string_lossy().to_ascii_lowercase().as_str()))
}

/// Directory names that mark imported third-party source.
const SURFACE_DIRS: &[&str] = &[
    "vendor",
    "third_party",
    "third-party",
    "external",
    "upstream",
];

/// Build-output directory names that are only skipped outside an import
/// surface: copied source can sit in `vendor/x/build/`.
const BUILD_OUTPUT_DIRS: &[&str] = &["dist", "build", "coverage"];

fn walk_into(dir: &Path, in_surface: bool, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = entries.flatten().collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if kind.is_dir() {
            let skip = SKIP_DIRS.contains(&name.as_ref())
                && !(in_surface && BUILD_OUTPUT_DIRS.contains(&name.as_ref()));
            if !skip {
                let inside = in_surface || SURFACE_DIRS.contains(&name.as_ref());
                walk_into(&path, inside, out);
            }
        } else if kind.is_file() && !skipped_ext(&path) {
            out.push(path);
        }
    }
}

fn sorted_walk(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    walk_into(root, false, &mut out);
    out.sort();
    out
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

fn contains_term(haystack_lower: &str, term_lower: &str) -> bool {
    let bytes = haystack_lower.as_bytes();
    let term = term_lower.as_bytes();
    let mut from = 0usize;
    while let Some(pos) = haystack_lower[from..].find(term_lower) {
        let at = from + pos;
        let end = at + term.len();
        let before_ok = at == 0 || !is_word_byte(bytes[at - 1]);
        let after_ok = end >= bytes.len() || !is_word_byte(bytes[end]);
        if before_ok && after_ok {
            return true;
        }
        from = at + term.len();
    }
    false
}

fn is_allowed_reference(rel: &str) -> bool {
    rel == SELF_PATH
        || rel == "docs/NOTICE"
        || rel == "LICENSE.md"
        || rel.ends_with(&format!("/{BOUNDARY_NOTE}"))
}

fn is_import_surface(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    lower.starts_with("vendor/")
        || lower.starts_with("third_party/")
        || lower.starts_with("third-party/")
        || lower.starts_with("external/")
        || lower.starts_with("upstream/")
        || lower.contains("/vendor/")
        || lower.contains("/third_party/")
        || lower.contains("/third-party/")
        || lower.contains("/external/")
        || lower.contains("/upstream/")
}

fn has_boundary_note(root: &Path, file: &Path) -> bool {
    let mut dir = file.parent();
    while let Some(d) = dir {
        // One note at the repo root would cover every import surface, so the
        // walk stops before the root. An empty note records nothing.
        if d == root {
            break;
        }
        let note = d.join(BOUNDARY_NOTE);
        if note.metadata().is_ok_and(|m| m.is_file() && m.len() > 0) {
            return true;
        }
        dir = d.parent();
    }
    false
}

fn controlled_hits(rel: &str, text: &str) -> Vec<String> {
    if is_allowed_reference(rel) {
        return Vec::new();
    }
    let lower = text.to_ascii_lowercase();
    let mut hits = Vec::new();
    for project in CONTROLLED {
        if project
            .terms
            .iter()
            .any(|term| contains_term(&lower, &term.to_ascii_lowercase()))
        {
            hits.push(format!(
                "{rel}: names {} ({}) outside the clean-room/provenance boundary: {}",
                project.name,
                project.boundary.label(),
                project.reason
            ));
        }
    }
    hits
}

fn path_hits(rel: &str) -> Vec<String> {
    if is_allowed_reference(rel) {
        return Vec::new();
    }
    let lower: String = rel
        .to_ascii_lowercase()
        .chars()
        .map(|c| if matches!(c, '_' | '-') { ' ' } else { c })
        .collect();
    let mut hits = Vec::new();
    for project in CONTROLLED {
        if project
            .terms
            .iter()
            .any(|term| contains_term(&lower, &term.to_ascii_lowercase()))
        {
            hits.push(format!(
                "{rel}: path names {} ({}) without an import-boundary record",
                project.name,
                project.boundary.label()
            ));
        }
    }
    hits
}

fn copyleft_hits(root: &Path, path: &Path, rel: &str, text: &str) -> Vec<String> {
    if !is_import_surface(rel) || has_boundary_note(root, path) {
        return Vec::new();
    }
    let lower = text.to_ascii_lowercase();
    COPYLEFT_MARKERS
        .iter()
        .filter(|marker| lower.contains(*marker))
        .map(|marker| {
            format!(
                "{rel}: imported-looking source contains `{}` but no {BOUNDARY_NOTE} records the boundary",
                *marker
            )
        })
        .collect()
}

/// # Errors
///
/// Returns every clean-room boundary violation found in the tree.
pub fn run(root: &Path) -> Result<String, String> {
    let mut problems = Vec::new();

    let mut scanned = 0usize;
    for path in sorted_walk(root) {
        let rel = rel_path(root, &path);
        problems.extend(path_hits(&rel));
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        scanned += 1;
        problems.extend(controlled_hits(&rel, &text));
        problems.extend(copyleft_hits(root, &path, &rel, &text));
    }

    if scanned < VACUITY_FLOOR {
        problems.push(format!(
            "only {scanned} files were scanned, below the floor of {VACUITY_FLOOR}; the gate is vacuous"
        ));
    }

    if problems.is_empty() {
        return Ok(format!(
            "clean-room boundaries held: {scanned} text files scanned, {} controlled project families guarded",
            CONTROLLED.len()
        ));
    }

    let mut msg = format!("{} clean-room boundary problem(s):\n", problems.len());
    for problem in problems.iter().take(MAX_REPORTED) {
        let _ = writeln!(msg, "  - {problem}");
    }
    if problems.len() > MAX_REPORTED {
        let _ = writeln!(msg, "  ... and {} more", problems.len() - MAX_REPORTED);
    }
    msg.push_str(
        "Budlum may learn from copyleft projects, but source imports require an explicit boundary record.\n",
    );
    Err(msg)
}

/// # Errors
///
/// Returns the first canary whose boundary expectation is wrong.
pub fn self_test() -> Result<String, String> {
    if !controlled_hits("src/settlement/taler.rs", "pub struct Receipt;").is_empty() {
        return Err(String::from(
            "canary 1: allowed path test used a bad expectation",
        ));
    }
    if path_hits("src/settlement/taler.rs").is_empty() {
        return Err(String::from(
            "canary 2: a product path named after GNU Taler was not caught",
        ));
    }
    if controlled_hits("src/settlement/receipt.rs", "// GNU Taler receipt model").is_empty() {
        return Err(String::from(
            "canary 3: product code naming a design-only project was not caught",
        ));
    }
    if !controlled_hits(
        "vendor/taler/BUDLUM_IMPORT_BOUNDARY.md",
        "GNU Taler boundary",
    )
    .is_empty()
    {
        return Err(String::from(
            "canary 4: an import-boundary note must be allowed to name its source",
        ));
    }
    if controlled_hits("docs/TALER_BRIEF.md", "GNU Taler design brief").is_empty() {
        return Err(String::from(
            "canary 5: a design brief in docs is not a provenance record",
        ));
    }
    if controlled_hits("docs/ARCHITECTURE.md", "GNUnet routing was copied").is_empty() {
        return Err(String::from(
            "canary 6: ordinary docs cannot become an import boundary",
        ));
    }
    if !is_import_surface("vendor/taler/COPYING") {
        return Err(String::from(
            "canary 7: vendor/ was not treated as an import surface",
        ));
    }
    if copyleft_hits(
        Path::new("/nonexistent-root"),
        Path::new("/nonexistent-root/vendor/x/COPYING"),
        "vendor/x/COPYING",
        "GNU AFFERO GENERAL PUBLIC LICENSE",
    )
    .is_empty()
    {
        return Err(String::from(
            "canary 8: copyleft import without a boundary note was not caught",
        ));
    }
    if !copyleft_hits(
        Path::new("/nonexistent-root"),
        Path::new("/nonexistent-root/src/lib.rs"),
        "src/lib.rs",
        "GNU GENERAL PUBLIC LICENSE",
    )
    .is_empty()
    {
        return Err(String::from(
            "canary 9: normal source text was treated as a vendored bundle",
        ));
    }
    Ok(String::from("fsf-import-boundaries: 9 canaries"))
}

#[cfg(test)]
mod boundary_tests {
    use super::*;

    #[test]
    fn root_or_empty_note_is_no_boundary_and_build_dirs_in_vendor_are_read() {
        let root = std::env::temp_dir().join(format!("fsf-boundary-{}", std::process::id()));
        let nested = root.join("vendor/x/build");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(nested.join("a.c"), "gpl-3.0").unwrap();
        std::fs::write(root.join(BOUNDARY_NOTE), "root note").unwrap();
        std::fs::write(root.join("vendor").join(BOUNDARY_NOTE), "").unwrap();
        let file = nested.join("a.c");
        let root_only = has_boundary_note(&root, &file);
        std::fs::write(root.join("vendor/x").join(BOUNDARY_NOTE), "real note").unwrap();
        let with_note = has_boundary_note(&root, &file);
        let walked = sorted_walk(&root);
        std::fs::remove_dir_all(&root).unwrap();
        assert!(!root_only);
        assert!(with_note);
        assert!(walked.iter().any(|p| p.ends_with("vendor/x/build/a.c")));
    }
}
