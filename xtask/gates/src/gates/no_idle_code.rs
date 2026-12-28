//! No new idle code enters the tree.
//!
//! A `pub` item that nothing outside its own file names is idle: it compiles,
//! it is reviewed, it appears in the public surface, and it does no work. The
//! tree has paid for this before - a second proof market sat beside the real
//! one, and a grant validator was documented as running while nothing called
//! it.
//!
//! # Why this gate is not the wiring gate
//!
//! `capability-modules-are-wired` asks the question one level up: is this
//! *module* reached at all. A module passes as soon as a single one of its
//! exports is called, so the nine dead functions beside the live one are
//! invisible to it. `guards-reachable` is narrower still: it only looks at
//! items whose name begins with `check_`, `verify_`, `validate_` and friends.
//!
//! This gate asks the item-level question the other two do not: does anything
//! outside this file name this item.
//!
//! # Why a ratchet and not a ban
//!
//! Measured on the tree at the time of writing: 4600 public items, of which
//! 1962 are idle. A gate that fails on all of them fails on every commit and
//! gets switched off in a week, which is worse than no gate. So this is the
//! same shape as `udeps` and `indexing-is-not-new`: the existing set is
//! recorded in [`BASELINE_PATH`], and the gate fails when an item **not on the
//! baseline** becomes idle.
//!
//! The baseline only shrinks. Wiring an item up, or deleting it, removes its
//! line; the gate reports stale entries so the file cannot rot into a
//! permanent excuse.
//!
//! # Documented-unwired exemption
//!
//! Same convention as `dead_pub_api`: a `WIRING:`, `Convenience:` or
//! `exposed for` line within the fourteen lines above the item, or one in the
//! module's header doc block, records the door that will call the item. The
//! exemption is counted in the report rather than hidden, and the note
//! belongs to whoever reviews the diff: prose is visible, and an unwired
//! item without the note is still the finding.
//!
//! A note names a door outside production code, so there has to be one: a note
//! settles nothing for an item that no test, fuzz target, example, contract
//! crate, tool, page or phone app names either. Such an item has never run. An
//! item handed to a macro (`#[wasm_bindgen]`, `#[rpc]`) is left to its note,
//! because the outside calls the name the macro makes.
//!
//! # What counts as a reference
//!
//! Any mention of the name in another production `.rs` file, after the file
//! has been scrubbed of:
//!
//!   * `#[cfg(test)]` blocks - an item called only by its own tests is idle,
//!     and counting tests as callers reports the whole tree as busy;
//!   * comments and string literals - a name in prose has been mentioned, not
//!     used, which is how `generated.rs` was once reported as reached;
//!   * `use` statements - an import is a declaration of intent. The intent is
//!     checked by looking for the use of the name somewhere else.
//!
//! One part of a `use` statement is kept: a rename. `use bud_vm::POSEIDON_MDS
//! as MDS;` followed by `MDS[i][j]` reaches `POSEIDON_MDS` exactly as the
//! unaliased name would, so the original of an alias counts as mentioned
//! wherever the alias is. An alias nobody uses reaches nothing.
//!
//! A `pub use` re-export is deliberately treated as an import, not a use.
//! `bud/src/lib.rs` re-exports its whole surface, so counting re-exports would
//! mark every item in that crate as reached and measure nothing.
//!
//! A trait is the one kind of item a file can use without ever repeating its
//! name: `use bud_state::StateBackend;` followed by `state.commit()` calls a
//! trait method, and the text shows only the import. So for a `pub trait`, a
//! private `use` in another file counts as a use. The premise is the
//! compiler's: rustc's `unused_imports` lint, denied in CI, refuses a private
//! import that resolves no name and no method call, so such an import cannot
//! land. A `pub use` of a trait is still a re-export and still counts for
//! nothing, and a private import of a function or a type rescues nothing
//! either, because those are named at every use and the text shows it.
//!
//! An item of restricted visibility (`pub(crate)`, `pub(super)`) is not part of
//! the public surface, and rustc's `dead_code` lint already proves, for the
//! build without tests, that something live reaches it. Such an item is widened
//! for the tests of another module, so a use in its own file counts: what this
//! gate still refuses is one nothing but tests names. A plain `pub` item gets
//! no such answer, because rustc has to assume an outside caller.
//!
//! A type is also reached through the signature it stands in: `let row =
//! table.first();` uses the row's type and names it nowhere. Such a type cannot
//! be narrowed either, because `private_interfaces` refuses it in a public
//! signature. So a type a public function, constant, trait or a public field of
//! a live type names in the same file is settled, and the item that carries it
//! answers for itself. Types that only carry one another settle nothing.
//!
//! # What is out of scope
//!
//! * `tests/`, `benches/`, `fuzz/`, `examples/` - not production.
//! * A name defined by more than one file identifies neither, so ambiguous
//!   names are skipped rather than guessed at, and the count of skips is
//!   reported.
//! * Trait method implementations. A `fn` inside `impl Trait for Type` is
//!   called through the trait, so its name need not appear anywhere.
//! * `main`, and the `#[no_mangle]` / `#[export_name]` surface, which is
//!   called from outside the tree by definition.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

/// Roots that hold production code.
const PROD_ROOTS: &[&str] = &["src", "budzero", "crates", "bud"];

/// Directories that are never production, wherever they appear.
const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    "tests",
    "benches",
    "fuzz",
    "examples",
    "corpus",
];

/// The recorded set of items that were already idle.
const BASELINE_PATH: &str = ".github/idle-code-baseline.txt";

/// Every root whose code can be the door a note speaks of.
const NAMING_ROOTS: &[&str] = &[
    "src",
    "budzero",
    "crates",
    "bud",
    "tests",
    "benches",
    "examples",
    "fuzz",
    "mobile",
    "execution",
    "contracts",
    "browser-extension",
    "xtask",
];

/// The languages a caller outside production Rust code is written in: Rust, a
/// web page or script, and the phone apps.
const CALLER_EXTENSIONS: &[&str] = &["rs", "js", "mjs", "html", "kt", "swift"];

/// Names that are reached from outside the tree and can never be proven idle
/// by reading it.
const ALWAYS_REACHED: &[&str] = &["main"];

/// A scan finding too few items is vacuous and must fail rather than pass.
const VACUITY_FLOOR: usize = 2000;

// The tree holds about 4600 public items. A floor of 200 passed a walk that had
// lost 95 percent of them; 2000 still leaves room for the tree to shrink.
const _: () = assert!(VACUITY_FLOOR >= 2000);

/// How many findings are printed before the list is summarised.
const MAX_REPORTED: usize = 40;

/// Exemption tokens, same convention as `dead_pub_api`: a `WIRING:`,
/// `Convenience:` or `exposed for` line above the declaration (within
/// [`EXEMPT_LOOKBACK`] lines), or one in the module's header doc block, names
/// the door that will call the item. The exemption is visible: exempted items
/// are counted in the report, and an idle item without the note is still the
/// finding.
const EXEMPT_TOKENS: &[&str] = &["WIRING:", "Convenience:", "exposed for"];

/// The tree where an exemption has to earn its place: a module header note
/// settles nothing here, and an item note counts only when it is the item's
/// own doc line and names a file the tree holds. The storage layer once
/// carried the same blanket sentence at the top of thirteen files, and every
/// unwired item under it passed.
const STRICT_EXEMPT_PREFIXES: &[&str] = &["src/bud/", "crates/bud-core/src/"];

/// Whether `line` names a file that exists under `root`: a path-shaped word
/// such as `src/bin/support/storage_qr.rs`, backticks allowed around it.
fn names_existing_file(root: &Path, line: &str) -> bool {
    line.split(|c: char| c.is_whitespace() || matches!(c, '`' | ',' | '(' | ')' | ';' | ':'))
        .map(|w| w.trim_end_matches('.'))
        .filter(|w| w.contains('/') && w.rsplit_once('.').is_some_and(|(_, ext)| !ext.is_empty()))
        .any(|w| root.join(w).is_file())
}

/// The note that starts at `lines[0]`: that doc line and the doc lines
/// after it up to an empty doc line or the first line that is not a doc
/// comment. A sentence wrapped over two lines still names its file.
fn note_paragraph(lines: &[&str]) -> String {
    let mut out = String::new();
    for (k, line) in lines.iter().enumerate() {
        let t = line.trim_start();
        let Some(body) = t.strip_prefix("///") else {
            break;
        };
        if k > 0 && body.trim().is_empty() {
            break;
        }
        out.push_str(body);
        out.push(' ');
    }
    out
}

/// How far above a declaration an exemption note is read as belonging to it.
/// Fourteen because that is what the audit used, and a reviewer has to read
/// the sentence next to the item, not a paragraph pages away.
const EXEMPT_LOOKBACK: usize = 14;

/// Report every finding instead of the first [`MAX_REPORTED`], so the output
/// can be turned into a baseline. See the note on the same helper in
/// `tree_is_english`: hand-editing the constant is what let a stray value
/// reach CI.
fn report_limit() -> usize {
    if std::env::var_os("BUDLUM_GATE_REPORT_ALL").is_some() {
        usize::MAX
    } else {
        MAX_REPORTED
    }
}

/// One public item: where it is defined and what kind it is.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Item {
    file: String,
    kind: &'static str,
    name: String,
    /// Declared `pub(crate)`, `pub(super)` or `pub(in ...)`.
    restricted: bool,
}

impl Item {
    /// The baseline line format: one tab-separated record per item.
    fn key(&self) -> String {
        format!("{}\t{}\t{}", self.file, self.kind, self.name)
    }
}

/// Remove every `#[cfg(test)]` block by matching braces.
///
/// A regex cannot do this: test modules nest, and the closing brace of the
/// first inner block would end the match early.
fn strip_cfg_test(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < src.len() {
        let Some((at, after)) = next_test_attr(src, i) else {
            out.push_str(&src[i..]);
            break;
        };
        out.push_str(&src[i..at]);
        i = cfg_test_end(src, after);
    }
    out
}

/// Attribute openers that mark an item as compiled only under test.
///
/// The `testing` feature is the test build of a library crate: only the
/// `[dev-dependencies]` of another crate may turn it on, which
/// [`testing_outside_tests`] holds them to.
const TEST_ATTRS: &[&str] = &[
    "#[cfg(test)]",
    "#[cfg(all(test))]",
    "#[cfg(all(test,",
    "#[cfg(any(test, feature = \"testing\"))]",
];

/// The manifests that turn a `testing` feature on for a shipped build.
fn testing_outside_tests(root: &Path, dir: &Path, found: &mut Vec<String>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
    for entry in entries {
        let path = entry
            .map_err(|e| format!("cannot read {}: {e}", dir.display()))?
            .path();
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        if path.is_dir() {
            if !path.is_symlink() && !matches!(&*name, ".git" | "target" | "node_modules") {
                testing_outside_tests(root, &path, found)?;
            }
            continue;
        }
        if name != "Cargo.toml" {
            continue;
        }
        let text = fs::read_to_string(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let mut section = "";
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with('[') {
                section = line;
            }
            let dependency = section.contains("dependencies") && !section.contains("dev-");
            let default = section == "[features]" && line.starts_with("default");
            if (dependency || default) && line.contains("\"testing\"") {
                let rel = path.strip_prefix(root).unwrap_or(&path);
                found.push(format!("{}: {line}", rel.display()));
            }
        }
    }
    Ok(())
}

/// The earliest test-only attribute at or after `from`: its start and the
/// offset just past the marker text.
fn next_test_attr(src: &str, from: usize) -> Option<(usize, usize)> {
    TEST_ATTRS
        .iter()
        .filter_map(|m| src[from..].find(m).map(|r| (from + r, from + r + m.len())))
        .min()
}

/// Paths (relative to the scan root) of the files that are test code by what
/// `rel` says: those a test-only `mod name;` declaration in it pulls in, and
/// `rel` itself under an inner `#![cfg(test)]`. A directory is returned with a
/// trailing slash and covers everything below it.
fn test_module_paths(rel: &str, src: &str) -> Vec<String> {
    let (dir, file) = rel.rsplit_once('/').unwrap_or(("", rel));
    let stem = file.strip_suffix(".rs").unwrap_or(file);
    let base = if matches!(stem, "lib" | "main" | "mod") {
        dir.to_string()
    } else {
        format!("{dir}/{stem}")
    };
    let mut found = Vec::new();
    if src.lines().any(|line| line.trim_end() == "#![cfg(test)]") {
        found.push(rel.to_string());
    }
    let mut i = 0usize;
    while let Some((_, after)) = next_test_attr(src, i) {
        i = after;
        let rest = src[after..].trim_start();
        let rest = rest.strip_prefix("pub ").unwrap_or(rest).trim_start();
        let Some(rest) = rest.strip_prefix("mod ") else {
            continue;
        };
        let name: String = rest
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if name.is_empty()
            || !rest.trim_start()[name.len()..]
                .trim_start()
                .starts_with(';')
        {
            continue;
        }
        found.push(format!("{base}/{name}.rs"));
        found.push(format!("{base}/{name}/"));
    }
    found
}

/// Byte offset just past the item, block or statement that a `#[cfg(test)]`
/// ending at `from` decorates, so the whole of it can be dropped.
///
/// The decorated thing ends at the first of: a balanced `{ ... }` (an item
/// body, a module, a block), a `;` at brace depth zero (a `use`, a trait
/// method signature, a statement such as `panic!("... {e}");`), or an
/// enclosing `}` (a tail expression). Comments, string and char literals
/// are stepped over on the way, so a `{` inside a format string or a `;`
/// inside a doc comment cannot decide where the item ends. The scan used
/// to take the first `{` it met: for a statement that was the placeholder
/// inside its string, the literal's tail `");` stayed behind, and from that
/// stray quote the rest of the file read as one string, so every call
/// after it went unseen and its callee was reported idle.
fn cfg_test_end(src: &str, from: usize) -> usize {
    let b = src.as_bytes();
    let mut k = from;
    let mut depth = 0usize;
    while k < b.len() {
        // A raw string (`r"..."`, `r#"..."#`, `br##"..."##`) is one literal
        // up to its matching terminator. Read as a plain string, the quote
        // that opens it is closed by the first `"` inside it, and the rest
        // of the literal is scanned as code: a `{` in it opens a block that
        // never closes here, and the scan runs on into the file, dropping
        // the definitions and calls it swallows.
        if let Some(end) = raw_string_end(b, k) {
            k = end;
            continue;
        }
        match b[k] {
            b'/' if k + 1 < b.len() && b[k + 1] == b'/' => {
                while k < b.len() && b[k] != b'\n' {
                    k += 1;
                }
            }
            b'/' if k + 1 < b.len() && b[k + 1] == b'*' => {
                let mut d = 1usize;
                k += 2;
                while k < b.len() && d > 0 {
                    if b[k] == b'/' && k + 1 < b.len() && b[k + 1] == b'*' {
                        d += 1;
                        k += 2;
                    } else if b[k] == b'*' && k + 1 < b.len() && b[k + 1] == b'/' {
                        d -= 1;
                        k += 2;
                    } else {
                        k += 1;
                    }
                }
            }
            b'"' => {
                k += 1;
                while k < b.len() {
                    if b[k] == b'\\' {
                        k += 2;
                        continue;
                    }
                    if b[k] == b'"' {
                        k += 1;
                        break;
                    }
                    k += 1;
                }
            }
            b'\'' => {
                // `'x'`, `'"'`, `'{'` are char literals; `'\n'` is an escaped
                // one; anything else is a lifetime and one byte long.
                if k + 2 < b.len() && b[k + 1] == b'\\' {
                    k += 2;
                    while k < b.len() && b[k] != b'\'' {
                        k += 1;
                    }
                    k += 1;
                } else if k + 2 < b.len() && b[k + 2] == b'\'' {
                    k += 3;
                } else {
                    k += 1;
                }
            }
            b'{' => {
                depth += 1;
                k += 1;
            }
            b'}' => {
                if depth == 0 {
                    return k;
                }
                depth -= 1;
                k += 1;
                if depth == 0 {
                    return k;
                }
            }
            b';' if depth == 0 => return k + 1,
            _ => k += 1,
        }
    }
    src.len()
}

/// The byte offset just past the raw string literal that starts at `at`,
/// or `None` when no raw string starts there.
///
/// `r"..."`, `r#"..."#` and the byte forms `br"..."`, `br#"..."#`, with
/// the hash count matched on the closing side. The `r` has to sit at an
/// identifier boundary: the `r` inside `for` or `user"` is not a prefix.
/// An unterminated raw string runs to the end of the source.
fn raw_string_end(b: &[u8], at: usize) -> Option<usize> {
    let prefix = match (b.get(at)?, b.get(at + 1)) {
        (b'r', Some(b'"' | b'#')) => 1,
        (b'b', Some(b'r')) if matches!(b.get(at + 2), Some(b'"' | b'#')) => 2,
        _ => return None,
    };
    if at > 0 && (b[at - 1].is_ascii_alphanumeric() || b[at - 1] == b'_') {
        return None;
    }
    let mut j = at + prefix;
    let mut hashes = 0usize;
    while j < b.len() && b[j] == b'#' {
        hashes += 1;
        j += 1;
    }
    if b.get(j) != Some(&b'"') {
        return None;
    }
    let mut k = j + 1;
    while k < b.len() {
        if b[k] == b'"'
            && b[k + 1..]
                .iter()
                .take(hashes)
                .filter(|c| **c == b'#')
                .count()
                == hashes
        {
            return Some(k + 1 + hashes);
        }
        k += 1;
    }
    Some(b.len())
}

/// Replace comments and string literals with spaces, preserving byte length
/// where it is cheap to do so. Rust block comments nest, so a depth counter is
/// required; a flat scan stops at the first `*/`.
fn strip_comments_and_strings(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < b.len() {
        if let Some(end) = raw_string_end(b, i) {
            out.push(' ');
            i = end;
            continue;
        }
        match b[i] {
            b'/' if i + 1 < b.len() && b[i + 1] == b'/' => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < b.len() && b[i + 1] == b'*' => {
                let mut depth = 1usize;
                i += 2;
                while i < b.len() && depth > 0 {
                    if b[i] == b'/' && i + 1 < b.len() && b[i + 1] == b'*' {
                        depth += 1;
                        i += 2;
                    } else if b[i] == b'*' && i + 1 < b.len() && b[i + 1] == b'/' {
                        depth -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                out.push(' ');
            }
            b'"' => {
                i += 1;
                while i < b.len() {
                    if b[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if b[i] == b'"' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                out.push(' ');
            }
            b'\'' => {
                // A char literal is a literal and goes the way of a string.
                // Copied through, `'"'` opened a string that ran to the next
                // quote and inverted code and string for the rest of the
                // file: the definitions after it vanished from the scan. A
                // lifetime or a label carries no item name and is copied.
                if let Some(end) = char_literal_end(b, i) {
                    out.push(' ');
                    i = end;
                } else {
                    out.push('\'');
                    i += 1;
                }
            }
            _ => {
                let ch_len = src[i..].chars().next().map_or(1, char::len_utf8);
                out.push_str(&src[i..i + ch_len]);
                i += ch_len;
            }
        }
    }
    out
}

/// The byte just past the char literal that opens at `b[at]`, or [`None`]
/// when the quote begins a lifetime or a label instead. A literal is one
/// character, or a backslash escape (`'\''`, `'\n'`, `'\x41'`,
/// `'\u{1F600}'`), between two quotes.
fn char_literal_end(b: &[u8], at: usize) -> Option<usize> {
    let mut j = at + 1;
    if *b.get(j)? == b'\\' {
        j += 1;
        match *b.get(j)? {
            b'x' => j += 3,
            b'u' => {
                while *b.get(j)? != b'}' {
                    j += 1;
                }
                j += 1;
            }
            _ => j += 1,
        }
    } else {
        let first = *b.get(j)?;
        j += if first < 0x80 {
            1
        } else if first >= 0xF0 {
            4
        } else if first >= 0xE0 {
            3
        } else {
            2
        };
    }
    (*b.get(j)? == b'\'').then_some(j + 1)
}

/// Remove `use` and `pub use` statements. A re-export is an import, not a use.
///
/// A `use` is found wherever it begins, not only at the head of a
/// `;`-delimited segment: after `mod m {`, after a closing brace, after an
/// attribute. Checked at the segment head alone, an import inside a nested
/// module or one that followed an item body stayed in the text, and the
/// name it imported counted as reached.
fn strip_use_statements(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    for segment in src.split_inclusive(';') {
        match use_start(segment) {
            Some(at) => {
                out.push_str(&segment[..at]);
                out.push(' ');
            }
            None => out.push_str(segment),
        }
    }
    out
}

/// Byte offset of the `use` keyword (or the `pub` that introduces it) that
/// begins a `use` item in `segment`, if the segment ends with one. The
/// visibility is read the way `imports_in` reads it: a bare `pub` or a
/// `pub(..)` with any restriction, `crate`, `super`, `self` or `in path`,
/// so no spelling of a re-export stays in the text as a caller.
fn use_start(segment: &str) -> Option<usize> {
    let b = segment.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        let rest = &segment[i..];
        let starts_item = i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
        if starts_item && is_use_head(rest) {
            return Some(i);
        }
        i += rest.chars().next().map_or(1, char::len_utf8);
    }
    None
}

/// Does `rest` begin with a `use` item, with or without a visibility?
fn is_use_head(rest: &str) -> bool {
    if rest.starts_with("use ") {
        return true;
    }
    let Some(after_pub) = rest.strip_prefix("pub") else {
        return false;
    };
    if let Some(after_space) = after_pub.strip_prefix(' ') {
        return after_space.trim_start().starts_with("use ");
    }
    after_pub
        .strip_prefix('(')
        .and_then(|r| r.split_once(')'))
        .is_some_and(|(restriction, tail)| {
            !restriction.is_empty()
                && restriction
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':' || c == ' ')
                && tail.trim_start().starts_with("use ")
        })
}

/// What one file's `use` statements say, kept after the statements themselves
/// are scrubbed away.
#[derive(Default)]
struct Imports {
    /// `use path::Original as Alias;` pairs, alias first.
    aliases: Vec<(String, String)>,
    /// The last path segment of every private (non-`pub`) `use`. Only a
    /// `pub trait` may be reached through one of these: see the module notes.
    private_names: BTreeSet<String>,
}

impl Imports {
    /// Add the original name behind every alias the scrubbed text uses. An
    /// alias that appears nowhere outside its own `use` reaches nothing.
    fn reach_originals(&self, ids: &mut BTreeSet<String>) {
        for (alias, original) in &self.aliases {
            if ids.contains(alias) {
                ids.insert(original.clone());
            }
        }
    }
}

/// Read the aliases and the private imports out of a file whose comments and
/// strings are already gone. Nested groups are handled by looking at each
/// `,`- or `{`-delimited leaf: `use a::{B as C, d::E};` yields the alias
/// `C -> B` and the private names `B`, `E`.
fn imports_in(prose_free: &str) -> Imports {
    let mut out = Imports::default();
    for segment in prose_free.split_inclusive(';') {
        let Some(at) = use_start(segment) else {
            continue;
        };
        let stmt = &segment[at..];
        let is_pub = stmt.starts_with("pub");
        let body = stmt.trim_start_matches("pub").trim_start();
        let body = body
            .strip_prefix('(')
            .and_then(|b| b.split_once(')'))
            .map_or(body, |(_, rest)| rest.trim_start());
        let Some(body) = body.strip_prefix("use ") else {
            continue;
        };
        for leaf in body.split([',', '{', '}', ';']) {
            let leaf = leaf.trim();
            if leaf.is_empty() {
                continue;
            }
            let (path, alias) = match leaf.split_once(" as ") {
                Some((p, a)) => (p.trim(), Some(a.trim())),
                None => (leaf, None),
            };
            let original = path.rsplit("::").next().map_or(path, str::trim);
            if original.is_empty() || original == "*" || original == "self" {
                continue;
            }
            if let Some(alias) = alias.filter(|a| *a != "_" && !a.is_empty()) {
                out.aliases.push((alias.to_string(), original.to_string()));
            }
            if !is_pub {
                out.private_names.insert(original.to_string());
            }
        }
    }
    out
}

/// True when this `fn` at byte offset `at` sits inside an `impl ... for ...`
/// block: a trait method, called through the trait rather than by name.
fn inside_trait_impl(src: &str, at: usize) -> bool {
    // Walk back to the nearest unmatched `{` and check whether the header
    // that opened it was an `impl <Trait> for <Type>`.
    let b = src.as_bytes();
    let mut depth = 0i32;
    let mut i = at;
    while i > 0 {
        i -= 1;
        match b[i] {
            b'}' => depth += 1,
            b'{' => {
                if depth == 0 {
                    let head_start = src[..i].rfind(['}', ';']).map_or(0, |p| p + 1);
                    let head = &src[head_start..i];
                    return head.contains("impl") && head.contains(" for ");
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    false
}

/// Find the public items defined in one scrubbed source file.
fn definitions_in(path: &str, scrubbed: &str) -> Vec<Item> {
    let mut out = Vec::new();
    let bytes = scrubbed.as_bytes();
    let mut i = 0usize;
    while let Some(rel) = scrubbed[i..].find("pub") {
        let at = i + rel;
        i = at + 3;
        // `pub` must be a whole word.
        if at > 0 && (bytes[at - 1].is_ascii_alphanumeric() || bytes[at - 1] == b'_') {
            continue;
        }
        let mut rest = &scrubbed[at + 3..];
        // Skip a visibility restriction: pub(crate), pub(super), pub(in ...)
        let rest_trimmed = rest.trim_start();
        let restricted = rest_trimmed.starts_with('(');
        if restricted {
            let Some(close) = rest_trimmed.find(')') else {
                continue;
            };
            rest = &rest_trimmed[close + 1..];
        }
        let mut rest = rest.trim_start();
        // Skip the modifiers that may sit between `pub` and the keyword.
        loop {
            let mut moved = false;
            for kw in ["async ", "const ", "unsafe ", "default "] {
                if rest.starts_with(kw) {
                    rest = rest[kw.len()..].trim_start();
                    moved = true;
                }
            }
            if rest.starts_with("extern \"") {
                if let Some(p) = rest[8..].find('"') {
                    rest = rest[8 + p + 1..].trim_start();
                    moved = true;
                }
            }
            if !moved {
                break;
            }
        }
        let kinds: [(&str, &str); 6] = [
            ("fn ", "fn"),
            ("struct ", "struct"),
            ("enum ", "enum"),
            ("trait ", "trait"),
            ("type ", "type"),
            ("static ", "const"),
        ];
        let mut matched: Option<(&str, &str)> = None;
        for (prefix, kind) in kinds {
            if let Some(tail) = rest.strip_prefix(prefix) {
                matched = Some((tail, kind));
                break;
            }
        }
        // `pub const NAME` reaches here with `const ` already eaten as a
        // modifier, so a bare identifier following it is a constant unless the
        // `fn` branch above claimed it.
        let Some((after, kind)) = matched else {
            if let Some(name) = bare_const_name(rest) {
                out.push(Item {
                    file: path.to_string(),
                    kind: "const",
                    name,
                    restricted,
                });
            }
            continue;
        };
        let name: String = after
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if name.is_empty() || ALWAYS_REACHED.contains(&name.as_str()) {
            continue;
        }
        if kind == "fn" {
            let abs = after.as_ptr() as usize - scrubbed.as_ptr() as usize;
            if inside_trait_impl(scrubbed, abs) {
                continue;
            }
        }
        out.push(Item {
            file: path.to_string(),
            kind,
            name,
            restricted,
        });
    }
    out
}

/// Every identifier mentioned in a scrubbed file.
fn identifiers_in(scrubbed: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let b = scrubbed.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if b[i].is_ascii_alphabetic() || b[i] == b'_' {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            out.insert(scrubbed[start..i].to_string());
        } else {
            i += 1;
        }
    }
    out
}

/// How often a scrubbed file names `name`, its declarations included.
fn mentions_of(scrubbed: &str, name: &str) -> usize {
    scrubbed
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|word| *word == name)
        .count()
}

/// `pub const NAME: T` reaches the caller with `const ` already eaten as a
/// modifier, so what remains is a bare `SCREAMING_CASE` identifier followed by
/// a type ascription. Returns its name, or [`None`] if this is not that shape.
fn bare_const_name(rest: &str) -> Option<String> {
    let ident: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if ident.is_empty() {
        return None;
    }
    let screaming = ident
        .chars()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
    if screaming && rest.get(ident.len()..)?.trim_start().starts_with(':') {
        Some(ident)
    } else {
        None
    }
}

/// The documented-unwired exemption of one file: whether the module header
/// names a door, and which declarations carry their own note.
struct Exempt {
    module: bool,
    names: BTreeSet<String>,
    /// Items under an attribute whose macro makes the name callers use.
    generated: BTreeSet<String>,
}

/// Attributes that generate the name an outside caller uses.
const GENERATING_ATTRS: &[&str] = &["#[wasm_bindgen", "#[rpc("];

/// Whether an attribute directly above line `at` hands the item to a macro.
fn is_generated(lines: &[&str], at: usize) -> bool {
    lines[..at]
        .iter()
        .rev()
        .map(|line| line.trim_start())
        .take_while(|line| line.starts_with("#[") || line.starts_with("//"))
        .any(|line| GENERATING_ATTRS.iter().any(|attr| line.starts_with(attr)))
}

/// True when the line carries an exemption token followed by some text. A bare
/// token names no door and exempts nothing.
fn has_reasoned_token(line: &str) -> bool {
    EXEMPT_TOKENS.iter().any(|tok| {
        line.find(tok).is_some_and(|at| {
            line[at + tok.len()..]
                .chars()
                .any(|c| c.is_ascii_alphanumeric())
        })
    })
}

/// Read one file's exemption from its original text, before any scrubbing
/// erases the doc comments the exemption lives in.
///
/// A module-level note is a token line inside the header doc block at the top
/// of the file. An item-level note is a token line within the
/// [`EXEMPT_LOOKBACK`] lines above the `pub` declaration it belongs to. Names
/// found here are matched against the scan's own declaration names, so an
/// approximation in this reader can only exempt an item the scan itself
/// reported.
fn exemptions_in(text: &str, rel: &str, root: &Path) -> Exempt {
    let strict = STRICT_EXEMPT_PREFIXES.iter().any(|p| rel.starts_with(p));
    let lines: Vec<&str> = text.lines().collect();
    let mut module = false;
    for line in &lines {
        let t = line.trim_start();
        if t.is_empty() || t.starts_with("//!") || t.starts_with("#![") {
            if has_reasoned_token(t) && !strict {
                module = true;
            }
            continue;
        }
        break;
    }
    let mut names = BTreeSet::new();
    let mut generated = BTreeSet::new();
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim_start();
        // `pub(crate)` is a declaration the scan reports, so the reader has
        // to see it too: matching only the `pub ` spelling left crate-visible
        // items with no way to carry a note.
        let Some(mut rest) = t
            .strip_prefix("pub")
            .filter(|r| r.starts_with(' ') || r.starts_with('('))
        else {
            continue;
        };
        rest = rest.trim_start();
        // Skip a visibility restriction, then the modifiers, in the same
        // spirit as the scan's own extractor.
        if rest.starts_with('(') {
            let Some(close) = rest.find(')') else {
                continue;
            };
            rest = rest[close + 1..].trim_start();
        }
        for kw in ["async ", "const ", "unsafe ", "default "] {
            if let Some(r) = rest.strip_prefix(kw) {
                rest = r.trim_start();
            }
        }
        let rest = rest
            .trim_start_matches("fn ")
            .trim_start_matches("struct ")
            .trim_start_matches("enum ")
            .trim_start_matches("trait ")
            .trim_start_matches("type ")
            .trim_start_matches("static ");
        let ident: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if ident.is_empty()
            || !ident
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        {
            continue;
        }
        if is_generated(&lines, i) {
            generated.insert(ident.clone());
        }
        let from = i.saturating_sub(EXEMPT_LOOKBACK);
        // The note belongs to the nearest declaration below it: another `pub`
        // line between the note and this item ends its reach.
        let noted = (from..i)
            .rev()
            .take_while(|&j| {
                let lt = lines[j].trim_start();
                !(lt.starts_with("pub ") || lt.starts_with("pub("))
            })
            .any(|j| {
                let l = lines[j];
                has_reasoned_token(l)
                    && (!strict
                        || (l.trim_start().starts_with("///")
                            && names_existing_file(root, &note_paragraph(&lines[j..i]))))
            });
        if noted {
            names.insert(ident);
        }
    }
    Exempt {
        module,
        names,
        generated,
    }
}

/// The words a declaration of an item starts with. A name behind one of them
/// is being defined, not used.
const DECLARING: &[&str] = &[
    "fn", "struct", "enum", "trait", "type", "const", "static", "mod", "union",
];

/// Every identifier of a scrubbed file that stands somewhere else than in its
/// own declaration.
fn names_used_in(scrubbed: &str, out: &mut BTreeSet<String>) {
    let mut previous = "";
    for word in scrubbed.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
        if word.is_empty() {
            continue;
        }
        if !DECLARING.contains(&previous) {
            out.insert(word.to_string());
        }
        previous = word;
    }
}

/// Every name some code of the repository uses, tests included. A re-export is
/// a declaration of intent here as well and names nothing.
fn names_used_anywhere(root: &Path) -> BTreeSet<String> {
    let mut files = Vec::new();
    for dir in NAMING_ROOTS {
        walk_callers(&root.join(dir), &mut files);
    }
    let mut out = BTreeSet::new();
    for path in files {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        if path.extension().is_some_and(|ext| ext == "rs") {
            let code = strip_use_statements(&strip_comments_and_strings(&text));
            names_used_in(&code, &mut out);
        } else {
            out.extend(identifiers_in(&text));
        }
    }
    out
}

/// One place of a file's public surface that names types: the public type
/// whose field or variant it is, or [`None`] when it answers for itself.
struct Signature {
    carrier: Option<String>,
    names: BTreeSet<String>,
}

/// The end of the text from `from` up to the first of `stops` outside every
/// bracket.
fn signature_end(code: &str, from: usize, stops: &[u8]) -> usize {
    let bytes = code.as_bytes();
    let mut depth = 0i32;
    let mut at = from;
    while at < bytes.len() {
        let c = bytes[at];
        if depth == 0 && stops.contains(&c) {
            break;
        }
        match c {
            b'(' | b'[' | b'<' => depth += 1,
            // The arrow of a return type closes nothing.
            b'>' if at > 0 && bytes[at - 1] == b'-' => {}
            b')' | b']' | b'>' => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
            }
            _ => {}
        }
        at += 1;
    }
    at
}

/// The matching `}` of the `{` at `open`.
fn block_end(code: &str, open: usize) -> usize {
    let mut depth = 0i32;
    for (at, c) in code.bytes().enumerate().skip(open) {
        match c {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return at;
                }
            }
            _ => {}
        }
    }
    code.len()
}

/// Where a word stands in `code`, as a whole word.
fn word_positions(code: &str, word: &str) -> Vec<usize> {
    let is_word = |c: Option<&u8>| c.is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_');
    let bytes = code.as_bytes();
    code.match_indices(word)
        .map(|(at, _)| at)
        .filter(|&at| {
            !is_word(at.checked_sub(1).and_then(|before| bytes.get(before)))
                && !is_word(bytes.get(at + word.len()))
        })
        .collect()
}

/// The public signatures of one scrubbed file.
fn signatures_in(code: &str) -> Vec<Signature> {
    let mut out = Vec::new();
    let mut add = |carrier: Option<&str>, text: &str| {
        out.push(Signature {
            carrier: carrier.map(str::to_string),
            names: identifiers_in(text),
        });
    };
    for at in word_positions(code, "pub") {
        let rest = code[at + 3..].trim_start();
        if rest.starts_with('(') {
            continue;
        }
        let from = code.len() - rest.len();
        let head = rest
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .find(|word| !["async", "unsafe", "extern", "C", ""].contains(word))
            .unwrap_or("");
        let name = |keyword: &str| {
            rest[keyword.len()..]
                .trim_start()
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .next()
                .unwrap_or("")
                .to_string()
        };
        match head {
            "fn" | "const" | "static" => {
                add(None, &code[from..signature_end(code, from, b"{;=")]);
            }
            "type" => add(
                Some(&name("type")),
                &code[from..signature_end(code, from, b";")],
            ),
            "trait" => {
                let open = signature_end(code, from, b"{;");
                add(Some(&name("trait")), &code[from..block_end(code, open)]);
            }
            "enum" => {
                let open = signature_end(code, from, b"{;");
                add(Some(&name("enum")), &code[open..block_end(code, open)]);
            }
            "struct" => {
                let carrier = name("struct");
                let start = from + "struct".len();
                let open = code[start..]
                    .find(['{', '(', ';'])
                    .map_or(code.len(), |found| start + found);
                let end = match code.as_bytes().get(open) {
                    Some(b'{') => block_end(code, open),
                    Some(b'(') => signature_end(code, open + 1, b";"),
                    _ => open,
                };
                let body = &code[open..end];
                for field in word_positions(body, "pub") {
                    if !body[field + 3..].trim_start().starts_with('(') {
                        let stop = signature_end(body, field, b",}");
                        add(Some(&carrier), &body[field..stop]);
                    }
                }
            }
            _ => {}
        }
    }
    // An associated type of a trait impl is as public as the trait.
    for at in word_positions(code, "type") {
        if inside_trait_impl(code, at) {
            add(None, &code[at..signature_end(code, at, b";")]);
        }
    }
    out
}

/// The idle types a public signature of their own file carries, directly or
/// through the public fields of a type that is itself live or carried.
fn carried_types(idle: &[&Item], scrubbed: &BTreeMap<String, String>) -> BTreeSet<String> {
    let mut carried = BTreeSet::new();
    let mut by_file: BTreeMap<&str, Vec<&Item>> = BTreeMap::new();
    for item in idle {
        if ["struct", "enum", "trait", "type"].contains(&item.kind) {
            by_file.entry(&item.file).or_default().push(item);
        }
    }
    for (file, items) in by_file {
        let Some(code) = scrubbed.get(file) else {
            continue;
        };
        let mut open: BTreeSet<&str> = items.iter().map(|item| item.name.as_str()).collect();
        let signatures = signatures_in(code);
        loop {
            let settled: Vec<&str> = open
                .iter()
                .copied()
                .filter(|name| {
                    signatures.iter().any(|signature| {
                        signature.names.contains(*name)
                            && signature
                                .carrier
                                .as_deref()
                                .is_none_or(|carrier| !open.contains(carrier))
                    })
                })
                .collect();
            if settled.is_empty() {
                break;
            }
            for name in settled {
                open.remove(name);
            }
        }
        carried.extend(
            items
                .iter()
                .filter(|item| !open.contains(item.name.as_str()))
                .map(|item| item.key()),
        );
    }
    carried
}

/// Every source file under `root` that can call, tests and fuzz targets
/// included.
fn walk_callers(root: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(root) else {
        return;
    };
    for entry in rd.filter_map(Result::ok) {
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if kind.is_dir() {
            if !["target", ".git", "node_modules", "corpus"].contains(&name.as_ref()) {
                walk_callers(&entry.path(), out);
            }
        } else if kind.is_file()
            && name
                .rsplit_once('.')
                .is_some_and(|(_, ext)| CALLER_EXTENSIONS.contains(&ext))
        {
            out.push(entry.path());
        }
    }
}

fn walk_rs(root: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(root) else {
        return;
    };
    let mut entries: Vec<_> = rd.filter_map(Result::ok).collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if kind.is_dir() {
            if !SKIP_DIRS.contains(&name_str.as_ref()) {
                walk_rs(&path, out);
            }
        } else if kind.is_file() && name_str.ends_with(".rs") {
            out.push(path);
        }
    }
}

/// The measurement: every public item, and whether any other production file
/// names it.
struct Scan {
    idle: Vec<Item>,
    total_items: usize,
    ambiguous: usize,
    /// Ambiguous names that no file outside their own definitions mentions.
    ///
    /// Skipping every ambiguous name left 1267 items - over a quarter of the
    /// public surface - checked by nothing at all. Most of that skip is
    /// justified: when two files define `is_valid`, a mention of `is_valid`
    /// somewhere else does not say which one it reached, so calling either idle
    /// would be a guess.
    ///
    /// But one case needs no guess. If *no* file outside the defining set
    /// mentions the name at all, then no definition under it was reached,
    /// whichever one a mention would have meant. Ambiguity stops mattering when
    /// the count of mentions is zero.
    unreached_ambiguous: Vec<Item>,
    /// Item keys of idle items carrying a documented-unwired exemption: kept
    /// out of the failure set but counted, so the note is a map, not an
    /// eraser.
    exempt_keys: BTreeSet<String>,
    /// Item keys of idle items whose note settles nothing, because no code of
    /// the repository names them.
    unnamed_keys: BTreeSet<String>,
}

fn read_sources(root: &Path) -> Vec<(String, String)> {
    let mut files: Vec<PathBuf> = Vec::new();
    for r in PROD_ROOTS {
        let p = root.join(r);
        if p.is_dir() {
            walk_rs(&p, &mut files);
        }
    }

    let mut sources: Vec<(String, String)> = Vec::new();
    for path in &files {
        let Ok(text) = fs::read_to_string(path) else {
            continue;
        };
        let rel = path
            .strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        sources.push((rel, text));
    }
    sources
}

/// The noted items a note settles, and those it does not because no code
/// names them.
fn settle_notes<'a>(
    root: &Path,
    noted: impl Iterator<Item = &'a Item>,
    exemptions: &BTreeMap<String, Exempt>,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let named = names_used_anywhere(root);
    let mut settled = BTreeSet::new();
    let mut unnamed = BTreeSet::new();
    for item in noted {
        let Some(ex) = exemptions.get(&item.file) else {
            continue;
        };
        if ex.module || ex.names.contains(&item.name) {
            if named.contains(&item.name) || ex.generated.contains(&item.name) {
                settled.insert(item.key());
            } else {
                unnamed.insert(item.key());
            }
        }
    }
    (settled, unnamed)
}

fn scan(root: &Path) -> Scan {
    let sources = read_sources(root);
    let test_only: Vec<String> = sources
        .iter()
        .flat_map(|(rel, text)| test_module_paths(rel, text))
        .collect();

    let mut scrubbed: BTreeMap<String, String> = BTreeMap::new();
    let mut imports: BTreeMap<String, Imports> = BTreeMap::new();
    let mut exemptions: BTreeMap<String, Exempt> = BTreeMap::new();
    for (rel, text) in sources {
        if test_only
            .iter()
            .any(|t| rel == *t || (t.ends_with('/') && rel.starts_with(t.as_str())))
        {
            continue;
        }
        let prose_free = strip_comments_and_strings(&strip_cfg_test(&text));
        let s = strip_use_statements(&prose_free);
        imports.insert(rel.clone(), imports_in(&prose_free));
        exemptions.insert(rel.clone(), exemptions_in(&text, &rel, root));
        scrubbed.insert(rel, s);
    }

    // Definitions, keyed by name so ambiguity can be detected.
    let mut by_name: BTreeMap<String, Vec<Item>> = BTreeMap::new();
    let mut total_items = 0usize;
    for (rel, s) in &scrubbed {
        for item in definitions_in(rel, s) {
            total_items += 1;
            by_name.entry(item.name.clone()).or_default().push(item);
        }
    }

    let refs: BTreeMap<&String, BTreeSet<String>> = scrubbed
        .iter()
        .map(|(rel, s)| {
            let mut ids = identifiers_in(s);
            if let Some(imp) = imports.get(rel) {
                imp.reach_originals(&mut ids);
            }
            (rel, ids)
        })
        .collect();

    // A restricted item its own file uses: every mention beyond the
    // declarations of that name in the file is a use.
    let used_at_home = |item: &Item, declared: usize| {
        item.restricted
            && scrubbed
                .get(&item.file)
                .is_some_and(|s| mentions_of(s, &item.name) > declared)
    };

    let mut idle = Vec::new();
    let mut ambiguous = 0usize;
    let mut unreached_ambiguous = Vec::new();
    for (name, items) in &by_name {
        if items.len() > 1 {
            ambiguous += items.len();
            // Ambiguity is only a reason to skip while there is something to
            // be ambiguous *about*. With no outside mention there is nothing
            // to attribute, so every definition under the name is unreached.
            let owners: BTreeSet<&String> = items.iter().map(|i| &i.file).collect();
            let mentioned = refs
                .iter()
                .any(|(rel, ids)| !owners.contains(*rel) && ids.contains(name));
            if !mentioned {
                unreached_ambiguous.extend(items.iter().filter_map(|item| {
                    let declared = items.iter().filter(|i| i.file == item.file).count();
                    (!used_at_home(item, declared)).then(|| item.clone())
                }));
            }
            continue;
        }
        let item = &items[0];
        let reached = refs
            .iter()
            .any(|(rel, ids)| **rel != item.file && ids.contains(name));
        let imported_trait = item.kind == "trait"
            && imports
                .iter()
                .any(|(rel, imp)| *rel != item.file && imp.private_names.contains(name));
        if !reached && !imported_trait && !used_at_home(item, 1) {
            idle.push(item.clone());
        }
    }
    let carried = carried_types(
        &idle
            .iter()
            .chain(unreached_ambiguous.iter())
            .collect::<Vec<_>>(),
        &scrubbed,
    );
    idle.retain(|item| !carried.contains(&item.key()));
    unreached_ambiguous.retain(|item| !carried.contains(&item.key()));
    idle.sort();
    unreached_ambiguous.sort();
    let (exempt_keys, unnamed_keys) = settle_notes(
        root,
        idle.iter().chain(unreached_ambiguous.iter()),
        &exemptions,
    );
    Scan {
        idle,
        total_items,
        ambiguous,
        unreached_ambiguous,
        exempt_keys,
        unnamed_keys,
    }
}

/// Read the baseline, ignoring blank lines and `#` comments.
fn read_baseline(root: &Path) -> BTreeSet<String> {
    let path = root.join(BASELINE_PATH);
    let Ok(text) = fs::read_to_string(path) else {
        return BTreeSet::new();
    };
    text.lines()
        .map(str::trim_end)
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .map(str::to_string)
        .collect()
}

/// # Errors
///
/// Returns a finding when an item that is not on the baseline is idle, or when
/// the scan found fewer than [`VACUITY_FLOOR`] public items and would be
/// vacuous.
pub fn run(root: &Path) -> Result<String, String> {
    let scan_result = scan(root);

    if scan_result.total_items < VACUITY_FLOOR {
        return Err(format!(
            "only {} public items found under {}; the gate would be vacuous",
            scan_result.total_items,
            root.display()
        ));
    }

    let mut shipped = Vec::new();
    testing_outside_tests(root, root, &mut shipped)?;
    if !shipped.is_empty() {
        return Err(format!(
            "the `testing` feature belongs to [dev-dependencies]:\n  {}",
            shipped.join("\n  ")
        ));
    }

    let baseline = read_baseline(root);
    // Unreached ambiguous items are the same finding as an idle item and ride
    // the same baseline. They are folded in here rather than reported
    // separately because a reader does not care why the scan was unsure of the
    // name; they care that nothing calls it.
    let all_idle: Vec<&Item> = scan_result
        .idle
        .iter()
        .chain(scan_result.unreached_ambiguous.iter())
        .collect();
    let current: BTreeSet<String> = all_idle.iter().map(|i| i.key()).collect();

    let new_idle: Vec<&Item> = all_idle
        .iter()
        .copied()
        .filter(|i| !baseline.contains(&i.key()))
        .collect();
    // A documented-unwired item is staged, not lost: the note names the door,
    // the count below keeps the note visible, and the item returns here the
    // moment the note is removed without the caller arriving.
    let documented = new_idle
        .iter()
        .filter(|i| scan_result.exempt_keys.contains(&i.key()))
        .count();
    let new_idle: Vec<&Item> = new_idle
        .into_iter()
        .filter(|i| !scan_result.exempt_keys.contains(&i.key()))
        .collect();

    // A baseline entry that is no longer idle has been wired up or deleted.
    // Reporting it is what keeps the file shrinking instead of rotting.
    let stale: Vec<&String> = baseline.iter().filter(|k| !current.contains(*k)).collect();

    if !new_idle.is_empty() {
        let n = new_idle.len();
        let mut msg = format!("{n} newly idle public item(s):\n");
        for item in new_idle.iter().take(report_limit()) {
            let why = if scan_result.unnamed_keys.contains(&item.key()) {
                " (noted, and no test, tool or crate names it)"
            } else {
                ""
            };
            let _ = writeln!(msg, "  {}: pub {} {}{why}", item.file, item.kind, item.name);
        }
        if n > report_limit() {
            let _ = writeln!(msg, "  ... and {} more", n - report_limit());
        }
        msg.push_str(
            "\n  Nothing outside the defining file names these. Either call them from the\n  \
             path that is supposed to use them, or delete them. A `pub use` re-export is\n  \
             an import, not a use, so re-exporting does not settle it.\n  \
             The baseline only shrinks: do not add a line to ",
        );
        msg.push_str(BASELINE_PATH);
        msg.push('.');
        msg.push_str(
            " If the caller has a name and a plan instead, say so where a reviewer reads \\\n             the item: a `WIRING:` line above it (or in the module header) documents the \\\n             door and keeps this list for the undocumented.",
        );
        return Err(msg);
    }

    if !stale.is_empty() {
        let n = stale.len();
        let mut msg = format!("{n} stale baseline entr(ies) in {BASELINE_PATH}:\n");
        for k in stale.iter().take(report_limit()) {
            let _ = writeln!(msg, "  {k}");
        }
        if n > report_limit() {
            let _ = writeln!(msg, "  ... and {} more", n - report_limit());
        }
        msg.push_str(
            "\n  These are no longer idle, so the baseline is claiming a debt that was\n  \
             already paid. Delete the lines; the baseline only shrinks.",
        );
        return Err(msg);
    }

    Ok(format!(
        "No new idle code: {} public items, {} idle on the baseline ({} of them \
         under a name more than one file defines), {} ambiguous items skipped as \
         genuinely undecidable, {} documented-unwired exempted (the WIRING: \
         notes name the doors).",
        scan_result.total_items,
        current.len(),
        scan_result.unreached_ambiguous.len(),
        scan_result
            .ambiguous
            .saturating_sub(scan_result.unreached_ambiguous.len()),
        documented
    ))
}

/// A fresh scratch directory for a self-test run.
fn scratch_dir() -> Result<PathBuf, String> {
    let dir = crate::gates::rust_literals::exclusive_scratch_dir("budlum-gates-idle")?;
    Ok(dir)
}

/// A fixture tree: `src/` with enough public items to clear the vacuity floor,
/// every one of them reached from `src/driver.rs`.
fn build_clean_tree(root: &Path) -> std::io::Result<()> {
    let src = root.join("src");
    fs::create_dir_all(&src)?;
    let mut driver = String::from("fn drive() {\n");
    // The vacuity floor is 2000 public items; 21 files of 100 reached
    // functions clear it without the self-test having to copy thousands of
    // files for every canary tree it stages.
    for file in 1..=21usize {
        let mut body = String::new();
        for i in 1..=100usize {
            let n = (file - 1) * 100 + i;
            let _ = writeln!(body, "pub fn reached{n}() -> u32 {{ {n} }}");
            let _ = writeln!(driver, "    let _ = crate::m{file}::reached{n}();");
        }
        fs::write(src.join(format!("m{file}.rs")), body)?;
    }
    driver.push_str("}\n");
    fs::write(src.join("driver.rs"), driver)?;
    Ok(())
}

fn copy_tree(src: &Path, dst: &Path) -> std::io::Result<()> {
    let mut files = Vec::new();
    walk_rs(src, &mut files);
    for f in files {
        let rel = f
            .strip_prefix(src)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let target = dst.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(&f, &target)?;
    }
    // The baseline lives outside the .rs walk, so copy it explicitly.
    let bl = src.join(BASELINE_PATH);
    if bl.is_file() {
        let target = dst.join(BASELINE_PATH);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(&bl, &target)?;
    }
    Ok(())
}

/// Stage a copy of the clean tree plus one extra file and report acceptance.
fn accepts_with(
    clean: &Path,
    tmp: &Path,
    tag: &str,
    files: &[(&str, &str)],
) -> Result<bool, String> {
    let dir = tmp.join(tag);
    copy_tree(clean, &dir).map_err(|e| format!("cannot stage {tag}: {e}"))?;
    for (name, body) in files {
        let target = dir.join(name);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("cannot create dir for {tag}: {e}"))?;
        }
        fs::write(&target, body).map_err(|e| format!("cannot write fixture for {tag}: {e}"))?;
    }
    Ok(run(&dir).is_ok())
}

/// Three things that look like use but are not: a re-export, a test-only call,
/// and a mention in a comment or string literal.
///
/// # Errors
///
/// Returns the first canary that misbehaves.
fn not_a_caller_canaries(clean: &Path, tmp: &Path) -> Result<(), String> {
    // A `pub use` re-export must NOT rescue an idle item, or one glob in
    // lib.rs silences the whole gate.
    if accepts_with(
        clean,
        tmp,
        "reexport",
        &[
            ("src/idle.rs", "pub fn only_reexported() -> u32 { 1 }\n"),
            ("src/reexport.rs", "pub use crate::idle::only_reexported;\n"),
        ],
    )? {
        let _ = fs::remove_dir_all(tmp);
        return Err(String::from(
            "canary: a pub use re-export counted as a caller, so one glob would silence the gate",
        ));
    }

    // An item called only by its own tests is idle.
    if accepts_with(
        clean,
        tmp,
        "testonly",
        &[(
            "src/idle.rs",
            "pub fn only_tests_call_this() -> u32 { 2 }\n\
             #[cfg(test)]\nmod tests {\n  use super::*;\n  #[test]\n  fn t() { assert_eq!(only_tests_call_this(), 2); }\n}\n",
        )],
    )? {
        let _ = fs::remove_dir_all(tmp);
        return Err(String::from(
            "canary: an item called only from its own #[cfg(test)] block passed as reached",
        ));
    }

    // A file pulled in by `#[cfg(test)] mod x;` is test code, and so is one
    // that opens with `#![cfg(test)]` and a block under `#[cfg(all(test, ...))]`.
    for (label, files) in [
        (
            "testfile",
            vec![
                ("src/idle.rs", "pub fn only_a_test_file_calls() -> u32 { 2 }\n"),
                ("src/lib.rs", "#[cfg(test)]\nmod idle_tests;\n"),
                (
                    "src/idle_tests.rs",
                    "fn t() -> u32 { crate::idle::only_a_test_file_calls() }\n",
                ),
            ],
        ),
        (
            "innercfg",
            vec![
                ("src/idle.rs", "pub fn only_a_marked_file_calls() -> u32 { 2 }\n"),
                (
                    "src/marked.rs",
                    "//! Tests.\n#![cfg(test)]\nfn t() -> u32 { crate::idle::only_a_marked_file_calls() }\n",
                ),
            ],
        ),
        (
            "cfgall",
            vec![
                ("src/idle.rs", "pub fn only_a_gated_test_calls() -> u32 { 2 }\n"),
                (
                    "src/lib.rs",
                    "#[cfg(all(test, feature = \"x\"))]\nmod t {\n  fn t() -> u32 { crate::idle::only_a_gated_test_calls() }\n}\n",
                ),
            ],
        ),
    ] {
        if accepts_with(clean, tmp, label, &files)? {
            let _ = fs::remove_dir_all(tmp);
            return Err(String::from(
                "canary: an item called only from test-gated code passed as reached",
            ));
        }
    }

    // A note covers the declaration below it, not the next `pub` items too,
    // and a bare token exempts nothing.
    for (label, body) in [
        (
            "note_shared",
            "// WIRING: the door lands with the relay slice\npub fn covered() -> u32 { 1 }\npub fn not_covered() -> u32 { 2 }\n",
        ),
        ("note_bare", "// WIRING:\npub fn bare() -> u32 { 1 }\n"),
    ] {
        if accepts_with(clean, tmp, label, &[("src/idle.rs", body)])? {
            let _ = fs::remove_dir_all(tmp);
            return Err(String::from(
                "canary: an exemption note reached past its own item or had no reason",
            ));
        }
    }

    nested_import_canaries(clean, tmp)
}

/// Imports that sit inside a nested module, behind an item body, under a
/// restricted path, or only in prose.
///
/// # Errors
///
/// Returns the first canary that misbehaves.
fn nested_import_canaries(clean: &Path, tmp: &Path) -> Result<(), String> {
    // An import inside a nested module, or one that follows an item body,
    // is still an import. Found only at the head of a `;` segment, a
    // `use` after `mod m {` or after a `}` stayed in the text and the name
    // it named was taken as reached.
    if accepts_with(
        clean,
        tmp,
        "nested_use",
        &[
            (
                "src/idle.rs",
                "pub fn only_imported_inside() -> u32 { 9 }\n",
            ),
            (
                "src/importer.rs",
                "pub mod inner {\n    use crate::idle::only_imported_inside;\n}\n\
                 fn f() -> u32 { 1 }\n\
                 pub use crate::idle::only_imported_inside as again;\n",
            ),
        ],
    )? {
        let _ = fs::remove_dir_all(tmp);
        return Err(String::from(
            "canary: a use inside a nested module or after an item body counted as a caller",
        ));
    }

    // A `pub(in path) use` is a re-export like any other: matched by neither
    // of the fixed heads, it stayed in the scrubbed text and rescued the item.
    if accepts_with(
        clean,
        tmp,
        "restricted_reexport",
        &[
            (
                "src/idle.rs",
                "pub fn only_reexported_inward() -> u32 { 4 }\n",
            ),
            (
                "src/reexport.rs",
                "pub(in crate::reexport) use crate::idle::only_reexported_inward;\n",
            ),
        ],
    )? {
        let _ = fs::remove_dir_all(tmp);
        return Err(String::from(
            "canary: a pub(in path) use re-export counted as a caller",
        ));
    }

    // A name that appears only in a comment or a string is not a caller.
    if accepts_with(
        clean,
        tmp,
        "prose",
        &[
            ("src/idle.rs", "pub fn mentioned_only_in_prose() -> u32 { 3 }\n"),
            (
                "src/talker.rs",
                "fn t() {\n  // mentioned_only_in_prose explains the design\n  let _ = \"mentioned_only_in_prose\";\n}\n",
            ),
        ],
    )? {
        let _ = fs::remove_dir_all(tmp);
        return Err(String::from(
            "canary: a mention in a comment or string counted as a caller",
        ));
    }

    Ok(())
}

/// The two things a `use` statement can settle: an alias that the file then
/// uses reaches the original, and a private import of a trait is a use of
/// that trait. Each comes with its negative, or the rule would be a hole.
///
/// # Errors
/// Returns the first canary that misbehaves.
fn import_canaries(clean: &Path, tmp: &Path) -> Result<(), String> {
    let cases: [(&str, bool, &str, &str); 4] = [
        (
            "alias_used",
            true,
            "use crate::idle::NOBODY_NAMES_THIS_DIRECTLY as N;\nfn f() -> u32 { N }\n",
            "canary: a constant reached through a used alias was reported idle",
        ),
        (
            "alias_unused",
            false,
            "use crate::idle::NOBODY_NAMES_THIS_DIRECTLY as N;\nfn f() -> u32 { 1 }\n",
            "canary: an alias nobody uses rescued the item it renames",
        ),
        (
            "alias_reexported",
            false,
            "pub use crate::idle::NOBODY_NAMES_THIS_DIRECTLY as N;\n",
            "canary: a pub use with a rename counted as a caller",
        ),
        (
            "alias_only_in_prose",
            false,
            "use crate::idle::NOBODY_NAMES_THIS_DIRECTLY as N;\nfn f() -> u32 { /* N */ 1 }\n",
            "canary: an alias mentioned only in a comment reached its original",
        ),
    ];
    expect_each(
        clean,
        tmp,
        "pub const NOBODY_NAMES_THIS_DIRECTLY: u32 = 5;\n",
        &cases,
    )?;
    trait_import_canaries(clean, tmp)
}

/// Stage `idle_body` as `src/idle.rs` beside each importer and check that
/// the gate's verdict is the one the case expects.
///
/// # Errors
/// Returns the complaint of the first case whose verdict is wrong.
fn expect_each(
    clean: &Path,
    tmp: &Path,
    idle_body: &str,
    cases: &[(&str, bool, &str, &str)],
) -> Result<(), String> {
    for (tag, must_pass, importer, complaint) in cases {
        let passed = accepts_with(
            clean,
            tmp,
            tag,
            &[("src/idle.rs", idle_body), ("src/importer.rs", importer)],
        )?;
        if passed != *must_pass {
            let _ = fs::remove_dir_all(tmp);
            return Err(String::from(*complaint));
        }
    }
    Ok(())
}

/// A trait's methods are called without its name, so a private import of a
/// `pub trait` is a use; a re-export or a test-only import is not.
///
/// # Errors
/// Returns the first canary that misbehaves.
fn trait_import_canaries(clean: &Path, tmp: &Path) -> Result<(), String> {
    let trait_cases: [(&str, bool, &str, &str); 3] = [
        (
            "trait_imported",
            true,
            "use crate::idle::NobodyNamesThis;\nfn f(x: &dyn std::any::Any) -> u32 { x.go() }\n",
            "canary: a trait reached only through a private import was reported \
             idle; its methods are called without its name",
        ),
        (
            "trait_reexported",
            false,
            "pub use crate::idle::NobodyNamesThis;\n",
            "canary: a pub use of a trait counted as a use",
        ),
        (
            "trait_imported_in_tests",
            false,
            "#[cfg(test)]\nmod tests {\n    use crate::idle::NobodyNamesThis;\n}\n",
            "canary: a trait imported only by a test module passed as reached",
        ),
    ];
    expect_each(
        clean,
        tmp,
        "pub trait NobodyNamesThis {\n    fn go(&self) -> u32;\n}\n",
        &trait_cases,
    )
}

/// The ratchet canaries: a recorded item must be exempt, and a recorded item
/// that is no longer idle must fail so the list cannot rot into an excuse.
///
/// # Errors
///
/// Returns the first canary that misbehaves.
fn baseline_canaries(clean: &Path, tmp: &Path) -> Result<(), String> {
    // The baseline must actually exempt, or the ratchet cannot be adopted.
    if !accepts_with(
        clean,
        tmp,
        "baselined",
        &[
            ("src/idle.rs", "pub fn known_idle() -> u32 { 5 }\n"),
            (BASELINE_PATH, "# known debt\nsrc/idle.rs\tfn\tknown_idle\n"),
        ],
    )? {
        let _ = fs::remove_dir_all(tmp);
        return Err(String::from(
            "canary: a baselined item still failed, so the ratchet cannot be adopted",
        ));
    }

    // A stale baseline entry must fail, or the file rots into a permanent
    // excuse.
    if accepts_with(
        clean,
        tmp,
        "stale",
        &[(
            BASELINE_PATH,
            "# paid off long ago\nsrc/gone.rs\tfn\tdeleted_item\n",
        )],
    )? {
        let _ = fs::remove_dir_all(tmp);
        return Err(String::from(
            "canary: a stale baseline entry passed, so the baseline can rot",
        ));
    }

    Ok(())
}

/// # Errors
///
/// Returns the first canary that misbehaves.
/// `#[cfg(test)]` scrubbing must drop exactly the decorated thing, or callers
/// after it vanish and their callees are reported idle.
fn cfg_test_canaries(clean: &Path, tmp: &Path) -> Result<(), String> {
    // The attribute decorates a statement, not a block, and the statement
    // carries a `{` inside a string: the first `{` after the attribute is a
    // format placeholder. The scrubber used to take it for the block, keep
    // the tail `");` of the literal, and from that stray quote on read the
    // rest of the file as one string, so a caller placed after it was never
    // seen and its callee was reported idle.
    if !accepts_with(
        clean,
        tmp,
        "cfg_test_statement",
        &[
            (
                "src/idle.rs",
                "pub fn called_after_the_attribute() -> u32 { 6 }\n",
            ),
            (
                "src/caller.rs",
                "fn c(e: u32) -> u32 {\n    #[cfg(test)]\n    panic!(\"unreadable: {e}\");\n    \
                 crate::idle::called_after_the_attribute()\n}\n",
            ),
        ],
    )? {
        let _ = fs::remove_dir_all(tmp);
        return Err(String::from(
            "canary: a cfg(test) statement with a braced string hid the caller after it",
        ));
    }

    // The block form still has to go in full: a caller that lives only
    // inside a `#[cfg(test)]` module is not a caller, and a test module
    // whose strings carry `;` or `}` must not end early and leak its calls.
    if accepts_with(
        clean,
        tmp,
        "cfg_test_module",
        &[
            (
                "src/idle.rs",
                "pub fn only_tests_call_this() -> u32 { 8 }\n",
            ),
            (
                "src/caller.rs",
                "#[cfg(test)]\nmod tests {\n    const S: &str = \"a; b } c\";\n    \
                 fn c() -> u32 { crate::idle::only_tests_call_this() }\n}\n",
            ),
        ],
    )? {
        let _ = fs::remove_dir_all(tmp);
        return Err(String::from(
            "canary: a call made only from a cfg(test) module with a braced string was taken as wiring",
        ));
    }

    // A raw string in the decorated item is one literal. Read as a plain
    // string, `r#"a " b { "#` closed at its inner quote, the `{` after it
    // opened a block, and the scan ran on past the caller that followed,
    // so the callee was reported idle on valid code.
    if !accepts_with(
        clean,
        tmp,
        "cfg_test_raw_string",
        &[
            (
                "src/idle.rs",
                "pub fn called_after_a_raw_string() -> u32 { 5 }\n",
            ),
            (
                "src/caller.rs",
                "#[cfg(test)]\nconst S: &str = r#\"a \" b { \"#;\n\
                 fn c() -> u32 { crate::idle::called_after_a_raw_string() }\n",
            ),
        ],
    )? {
        let _ = fs::remove_dir_all(tmp);
        return Err(String::from(
            "canary: a cfg(test) raw string with an unpaired quote hid the caller after it",
        ));
    }
    Ok(())
}

/// The vacuity floor must fire on a near-empty tree.
///
/// # Errors
/// Returns the canary complaint if the near-empty tree passes.
fn vacuity_canary(tmp: &Path) -> Result<(), String> {
    let empty = tmp.join("empty");
    fs::create_dir_all(empty.join("src")).map_err(|e| format!("cannot create empty tree: {e}"))?;
    fs::write(empty.join("src/only.rs"), "pub fn a() {}\n")
        .map_err(|e| format!("cannot write vacuity fixture: {e}"))?;
    if run(&empty).is_ok() {
        let _ = fs::remove_dir_all(tmp);
        return Err(String::from(
            "canary: a near-empty tree passed, so the gate can be vacuous",
        ));
    }
    Ok(())
}

/// A char literal holding a quote is a literal, not the start of a string.
///
/// # Errors
///
/// Returns the first canary that misbehaves.
fn char_literal_canaries(clean: &Path, tmp: &Path) -> Result<(), String> {
    // A char literal holding a double quote is a literal, not the start of
    // a string. Copied through as if it were a lifetime, `'"'` opened a
    // string that swallowed the code up to the next real quote, and the
    // definitions and calls behind it vanished from the scan. The file
    // below defines and calls an item after such a literal; both must be
    // seen, so the idle item stays a finding and the called one does not.
    if accepts_with(
        clean,
        tmp,
        "char_quote",
        &[(
            "src/quoted.rs",
            "fn q(c: char) -> bool { c == '\"' }\n\
             pub fn behind_a_quote() -> u32 { 5 }\n\
             fn r(s: &str) -> bool { s.starts_with(\"x\") }\n",
        )],
    )? {
        let _ = fs::remove_dir_all(tmp);
        return Err(String::from(
            "canary: an idle item defined after a '\"' char literal was not seen",
        ));
    }
    if !accepts_with(
        clean,
        tmp,
        "char_quote_wired",
        &[
            (
                "src/quoted.rs",
                "fn q(c: char) -> bool { c == '\"' }\n\
                 pub fn behind_a_quote() -> u32 { 5 }\n",
            ),
            (
                "src/quoted_caller.rs",
                "fn q(c: char) -> bool { c == '\\'' }\n\
                 fn c() -> u32 { crate::quoted::behind_a_quote() }\n\
                 fn r(s: &str) -> bool { s.starts_with(\"x\") }\n",
            ),
        ],
    )? {
        let _ = fs::remove_dir_all(tmp);
        return Err(String::from(
            "canary: a call made after a '\"' char literal was not counted",
        ));
    }

    Ok(())
}

/// The documented-unwired exemption, both ways: a note next to the item or in
/// the module header settles it; an expired or foreign note does not.
///
/// # Errors
/// Returns the first canary that misbehaves.
fn wiring_exemption_canaries(clean: &Path, tmp: &Path) -> Result<(), String> {
    for case in WIRING_CANARIES {
        if accepts_with(clean, tmp, case.tag, case.files)? != case.accepted {
            let _ = fs::remove_dir_all(tmp);
            return Err(format!("canary: {}", case.failure));
        }
    }
    Ok(())
}

/// One exemption canary: a tree, whether the audit must accept it, and what
/// it means when it does not.
struct WiringCanary {
    tag: &'static str,
    files: &'static [(&'static str, &'static str)],
    accepted: bool,
    failure: &'static str,
}

/// The documented-unwired exemption canaries, in the order they run.
const WIRING_CANARIES: &[WiringCanary] = &[
    // An item-level WIRING: note above the declaration is a named door.
    WiringCanary {
        tag: "wiring_item",
        files: &[(
            "src/staged.rs",
            "/// WIRING: driven by the health layer when that slice lands.\npub fn staged_helper() -> u32 { 8 }\n#[cfg(test)]\nmod tests {\n    fn t() { super::staged_helper(); }\n}\n",
        )],
        accepted: true,
        failure: "an item with a WIRING: note above it was reported idle",
    },
    // The same note settles a crate-visible item: the scan reports
    // `pub(crate)` declarations, so the exemption reader has to see them
    // too - matching only the `pub ` spelling left such an item with no
    // way to carry its note.
    WiringCanary {
        tag: "wiring_crate_item",
        files: &[(
            "src/staged_crate.rs",
            "/// WIRING: called from the policy refresh beside it today.\npub(crate) fn staged_crate_helper() -> u32 { 10 }\n#[cfg(test)]\nmod tests {\n    fn t() { super::staged_crate_helper(); }\n}\n",
        )],
        accepted: true,
        failure: "a pub(crate) item with a WIRING: note above it was reported idle",
    },
    // A note over an item nothing names, not even a test, is a promise about
    // code that has never run.
    WiringCanary {
        tag: "wiring_unnamed",
        files: &[(
            "src/unnamed.rs",
            "/// WIRING: driven by the health layer when that slice lands.\npub fn never_run_helper() -> u32 { 8 }\n",
        )],
        accepted: false,
        failure: "a WIRING: note settled an item no code names",
    },
    // A page that calls the item is a caller like a test.
    WiringCanary {
        tag: "wiring_named_by_a_page",
        files: &[
            (
                "src/for_a_page.rs",
                "/// WIRING: called by the wallet page.\npub fn page_helper() -> u32 { 8 }\n",
            ),
            ("crates/web/index.html", "<script>page_helper()</script>\n"),
        ],
        accepted: true,
        failure: "a noted item a web page calls was reported idle",
    },
    // The outside calls the name a macro makes, so the note is enough.
    WiringCanary {
        tag: "wiring_generated",
        files: &[(
            "src/generated_name.rs",
            "/// WIRING: called from JavaScript as `other`.\n#[wasm_bindgen(js_name = other)]\npub fn exported_helper() -> u32 { 8 }\n",
        )],
        accepted: true,
        failure: "a noted item exported by a macro was reported idle",
    },
    // A type a public signature of its own file names is used through it.
    WiringCanary {
        tag: "type_in_a_signature",
        files: &[
            (
                "src/carried.rs",
                "pub struct CarriedRow { pub inner: CarriedInner }\npub enum CarriedInner { One }\npub fn carried_first() -> Option<CarriedRow> { None }\n",
            ),
            ("src/carrier.rs", "fn c() -> bool { crate::carried::carried_first().is_some() }\n"),
        ],
        accepted: true,
        failure: "a type that stands in a public signature was reported idle",
    },
    // Types that only carry one another are used by nobody.
    WiringCanary {
        tag: "types_carrying_each_other",
        files: &[(
            "src/ring.rs",
            "pub struct RingRow { pub inner: Vec<RingInner> }\npub enum RingInner { One(Box<RingRow>) }\n",
        )],
        accepted: false,
        failure: "two types that only name each other passed",
    },
    // A name in a body or in a private field is no signature.
    WiringCanary {
        tag: "type_in_a_body",
        files: &[(
            "src/body.rs",
            "pub struct BodyOnly;\nstruct Holder { inner: BodyOnly }\nfn body_only() { let _ = Holder { inner: BodyOnly }; }\n",
        )],
        accepted: false,
        failure: "a pub type only private code of its file names passed",
    },
    // A crate-visible item its own file calls is live: rustc proves it, and
    // the wider visibility serves the tests of another module.
    WiringCanary {
        tag: "restricted_used_at_home",
        files: &[(
            "src/at_home.rs",
            "pub(crate) fn at_home_helper() -> u32 { 11 }\nfn at_home_caller() -> u32 { at_home_helper() }\n",
        )],
        accepted: true,
        failure: "a pub(crate) item its own file calls was reported idle",
    },
    // The same item with nothing but a test naming it does no work.
    WiringCanary {
        tag: "restricted_used_by_tests",
        files: &[(
            "src/tested.rs",
            "pub(crate) fn only_tested() -> u32 { 12 }\n#[cfg(test)]\nmod tests {\n    fn t() { super::only_tested(); }\n}\n",
        )],
        accepted: false,
        failure: "a pub(crate) item only its tests name passed",
    },
    // A plain pub item gets no credit for a use in its own file.
    WiringCanary {
        tag: "public_used_at_home",
        files: &[(
            "src/public_home.rs",
            "pub fn public_home_helper() -> u32 { 13 }\nfn public_home_caller() -> u32 { public_home_helper() }\n",
        )],
        accepted: false,
        failure: "a pub item only its own file uses passed",
    },
    // A module-header WIRING: note settles the whole staged file.
    WiringCanary {
        tag: "wiring_module",
        files: &[(
            "src/staged_mod.rs",
            "//! A staged slice, waiting on its door.\n//!\n//! WIRING: the intake quorum slice is the production caller.\n\npub fn staged_whole_module() -> u32 { 9 }\n#[cfg(test)]\nmod tests {\n    fn t() { super::staged_whole_module(); }\n}\n",
        )],
        accepted: true,
        failure: "a module-header WIRING: note did not settle the module",
    },
    // A note too far above the item has expired: the audit's window is
    // fourteen lines, not wherever the word last occurred.
    WiringCanary {
        tag: "wiring_expired",
        files: &[(
            "src/expired_note.rs",
            "/// WIRING: this note is more than fourteen lines away.\n//\n//\n//\n//\n//\n//\n//\n//\n//\n//\n//\n//\n//\n//\n//\npub fn note_expired() -> u32 { 1 }\n",
        )],
        accepted: false,
        failure: "a WIRING: note older than the lookback window exempted its item",
    },
    // A header note in one file does not settle an item in another.
    WiringCanary {
        tag: "wiring_foreign",
        files: &[
            (
                "src/has_note.rs",
                "//! WIRING: this file names its own staged items.\npub fn noted_here() -> u32 { 2 }\n",
            ),
            ("src/no_note.rs", "pub fn not_covered_elsewhere() -> u32 { 3 }\n"),
        ],
        accepted: false,
        failure: "a module header in one file exempted an item in another",
    },
    // Under the storage layer a module header settles nothing.
    WiringCanary {
        tag: "strict_header",
        files: &[(
            "src/bud/blanket_note.rs",
            "//! Convenience: exposed for every caller there is.\n\npub fn blanket_item() -> u32 { 4 }\n",
        )],
        accepted: false,
        failure: "a module header note settled an item under src/bud",
    },
    // There an item note has to name a file the tree holds.
    WiringCanary {
        tag: "strict_missing_file",
        files: &[(
            "src/bud/ghost_note.rs",
            "/// Convenience: called from `src/bud/no_such_door.rs`.\npub fn ghost_door() -> u32 { 5 }\n",
        )],
        accepted: false,
        failure: "an item note naming a missing file settled an item under src/bud",
    },
    WiringCanary {
        tag: "strict_no_file",
        files: &[(
            "src/bud/vague_note.rs",
            "/// Convenience: exposed for RPC and wallet callers.\npub fn vague_door() -> u32 { 6 }\n",
        )],
        accepted: false,
        failure: "an item note naming no file settled an item under src/bud",
    },
    WiringCanary {
        tag: "strict_real_file",
        files: &[
            (
                "src/bud/real_note.rs",
                "/// Convenience: called from `src/bud/real_caller.rs`.\npub fn real_door() -> u32 { 7 }\n#[cfg(test)]\nmod tests {\n    fn t() { super::real_door(); }\n}\n",
            ),
            ("src/bud/real_caller.rs", "fn calls_nothing_public() -> u32 { 8 }\n"),
        ],
        accepted: true,
        failure: "an item note naming a file the tree holds was refused under src/bud",
    },
    // A note wrapped over two doc lines names its file on the second one;
    // a file named only after an empty doc line is another paragraph.
    WiringCanary {
        tag: "strict_wrapped_note",
        files: &[
            (
                "src/bud/wrapped_note.rs",
                "/// Convenience: what the door returns, which\n/// `src/bud/wrapped_caller.rs` reads.\npub fn wrapped_door() -> u32 { 9 }\n#[cfg(test)]\nmod tests {\n    fn t() { super::wrapped_door(); }\n}\n",
            ),
            ("src/bud/wrapped_caller.rs", "fn reads_nothing_public() -> u32 { 10 }\n"),
        ],
        accepted: true,
        failure: "an item note wrapped onto a second doc line was refused under src/bud",
    },
    WiringCanary {
        tag: "strict_detached_file",
        files: &[
            (
                "src/bud/detached_note.rs",
                "/// Convenience: exposed for callers.\n///\n/// See `src/bud/detached_caller.rs`.\npub fn detached_door() -> u32 { 11 }\n",
            ),
            ("src/bud/detached_caller.rs", "fn names_nothing_public() -> u32 { 12 }\n"),
        ],
        accepted: false,
        failure: "a file named in a later paragraph settled an item note under src/bud",
    },
];

/// The control group.
fn called_canary(clean: &Path, tmp: &Path) -> Result<(), String> {
    // The control group: a real caller must clear the finding, or the gate is
    // simply always red and teaches nothing.
    if !accepts_with(
        clean,
        tmp,
        "wired",
        &[
            ("src/idle.rs", "pub fn genuinely_called() -> u32 { 4 }\n"),
            (
                "src/caller.rs",
                "fn c() -> u32 { crate::idle::genuinely_called() }\n",
            ),
        ],
    )? {
        let _ = fs::remove_dir_all(tmp);
        return Err(String::from(
            "canary: a genuinely called item was reported idle; the gate is too wide",
        ));
    }
    Ok(())
}

pub fn self_test() -> Result<String, String> {
    let tmp = scratch_dir()?;
    let clean = tmp.join("clean");
    build_clean_tree(&clean).map_err(|e| format!("cannot build clean tree: {e}"))?;

    // A tree where everything is reached passes, or every canary below is
    // meaningless.
    if let Err(msg) = run(&clean) {
        let _ = fs::remove_dir_all(&tmp);
        return Err(format!("canary: a fully wired tree was rejected: {msg}"));
    }

    // An idle function is the whole point.
    if accepts_with(
        &clean,
        &tmp,
        "idle_fn",
        &[("src/idle.rs", "pub fn nobody_calls_this() -> u32 { 7 }\n")],
    )? {
        let _ = fs::remove_dir_all(&tmp);
        return Err(String::from("canary: an idle pub fn was not detected"));
    }

    // The `testing` feature hides an item from this gate, so a shipped build
    // may not have it.
    if accepts_with(
        &clean,
        &tmp,
        "testing_shipped",
        &[(
            "crates/one/Cargo.toml",
            "[dependencies]\ntwo = { path = \"../two\", features = [\"testing\"] }\n",
        )],
    )? {
        let _ = fs::remove_dir_all(&tmp);
        return Err(String::from("canary: a shipped `testing` feature passed"));
    }

    // Idle types and constants count too, or a dead struct hides behind the
    // function rule.
    for (tag, body) in [
        (
            "idle_struct",
            "pub struct NobodyBuildsThis { pub a: u32 }\n",
        ),
        ("idle_enum", "pub enum NobodyMatchesThis { A, B }\n"),
        ("idle_const", "pub const NOBODY_READS_THIS: u32 = 5;\n"),
    ] {
        if accepts_with(&clean, &tmp, tag, &[("src/idle.rs", body)])? {
            let _ = fs::remove_dir_all(&tmp);
            return Err(format!("canary: an idle item was not detected: {tag}"));
        }
    }

    not_a_caller_canaries(&clean, &tmp)?;
    import_canaries(&clean, &tmp)?;
    wiring_exemption_canaries(&clean, &tmp)?;

    called_canary(&clean, &tmp)?;

    cfg_test_canaries(&clean, &tmp)?;

    char_literal_canaries(&clean, &tmp)?;

    baseline_canaries(&clean, &tmp)?;

    // Two files defining the same name, and nothing mentioning it: this used
    // to be skipped as ambiguous, which left over a quarter of the public
    // surface checked by nothing.
    if accepts_with(
        &clean,
        &tmp,
        "amb_unreached",
        &[
            ("src/amb_a.rs", "pub fn shared_name() -> u32 { 1 }\n"),
            ("src/amb_b.rs", "pub fn shared_name() -> u32 { 2 }\n"),
        ],
    )? {
        let _ = fs::remove_dir_all(&tmp);
        return Err(String::from(
            "canary: two definitions of one name, mentioned by no other file, \
             were accepted. Ambiguity is a reason to skip only while there is \
             something to be ambiguous about; with zero outside mentions, no \
             definition under the name was reached whichever one a mention \
             would have meant.",
        ));
    }

    // The same pair, with one outside mention, must pass: now the scan really
    // cannot say which definition was meant, and guessing would be worse than
    // skipping.
    if !accepts_with(
        &clean,
        &tmp,
        "amb_reached",
        &[
            ("src/amb_a.rs", "pub fn shared_name() -> u32 { 1 }\n"),
            ("src/amb_b.rs", "pub fn shared_name() -> u32 { 2 }\n"),
            ("src/amb_use.rs", "fn c() { let _ = shared_name(); }\n"),
        ],
    )? {
        let _ = fs::remove_dir_all(&tmp);
        return Err(String::from(
            "canary: an ambiguous name with a real outside mention was reported \
             as idle. That attribution is a guess, and the gate must not make it.",
        ));
    }

    vacuity_canary(&tmp)?;

    let _ = fs::remove_dir_all(&tmp);
    Ok(String::from(
        "no-idle-code canary OK (wired PASSes, idle fn/struct/enum/const FAIL, re-export and \
         test-only and prose FAIL, a real caller PASSes, a used alias PASSes and an unused, \
         re-exported or commented one FAILs, a privately imported trait PASSes and a re-exported \
         or test-imported one FAILs, baseline exempts, stale baseline FAILs, an unmentioned \
         ambiguous name FAILs, a mentioned one PASSes, empty tree FAILs, a WIRING: note \
         PASSes at item and module level, an expired or foreign note and one over an item no \
         code names FAIL, a type in a public signature PASSes and a ring of types FAILs).",
    ))
}

#[cfg(test)]
mod test_attr_tests {
    use super::*;

    /// `#[cfg(all(test))]` is a test-only item like `#[cfg(test)]`; it
    /// has no comma, so the `#[cfg(all(test,` opener missed it and a helper
    /// called only from such a block counted as production use.
    #[test]
    fn cfg_all_test_without_a_second_condition_is_stripped() {
        let src = "pub fn live() {}\n#[cfg(all(test))]\nmod only_tests { pub fn helper() {} }\npub fn after() {}\n";
        let stripped = strip_cfg_test(src);
        assert!(!stripped.contains("helper"), "stripped: {stripped}");
        assert!(stripped.contains("live") && stripped.contains("after"));
    }
}
