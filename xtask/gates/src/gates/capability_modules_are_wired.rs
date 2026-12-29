//! Every capability module is called by something, or says it is not.
//!
//! Ported from `scripts/check-capability-modules-are-wired.sh`, 706 lines of
//! shell wrapping Python, the largest gate in the tree. The shell was a
//! here-doc launcher and the Python did the work, so the port replaces two
//! languages with one.
//!
//! # What it measures
//!
//! A module under `src/`, `budzero/` or `crates/wallet-core/` exporting three or
//! more public functions is a capability surface. For each, this asks whether
//! any other production module names one of the things it exports. If nothing
//! does, the module either declares `//! WIRING: unwired - <reason>` or the
//! gate fails.
//!
//! The point is not tidiness. A refusal nothing calls protects nothing, and
//! this tree has found several: `validate_inference_grant` was documented as
//! running and was called from nowhere, and a second proof market sat beside
//! the real one disagreeing about deadlines with no caller to notice.
//!
//! # Why the measurement is careful
//!
//! Name matching is crude, so the shell version accumulated corrections and
//! every one of them is a bug it let through once. They are kept:
//!
//! * Test modules are stripped before anything is read. A module called only
//!   by its own tests is unwired, and counting those would report the whole
//!   tree as reached.
//! * String literals and doc links are stripped. A module named in prose or
//!   in a rustdoc intra-doc link has been mentioned, not called;
//!   `generated.rs` was reported wired because `derived.rs` explained its
//!   design by referring to it.
//! * `use` statements are stripped. An import is a declaration of intent, and
//!   the intent is checked by looking for the call.
//! * Enum bodies are stripped. A variant sharing a name with a function
//!   elsewhere is not that function.
//! * A name defined by two modules identifies neither, so ambiguous names are
//!   dropped. A module left with none is skipped and reported as skipped,
//!   rather than counted either way.
//! * Function names must be followed by a call. `complete` and `assign`
//!   appearing in comments carried `settlement/proof_market.rs` as wired while
//!   nothing reached it. Types and constants still match bare, because a
//!   `dyn` dispatch leaves no parenthesis at the call site.
//! * `Other::name` does not count, but `this_module::name` does.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// Roots holding shipped library code.
///
/// Benches, fuzz targets, kani harnesses and examples are drivers: they call
/// into the tree and are not called by it, so measuring them for inbound
/// calls would flag every one.
const SCAN_ROOTS: &[&str] = &["src", "budzero", "crates/bud-core", "crates/wallet-core"];

/// Below this a module is a helper, not a capability surface, and name
/// matching is too noisy to act on.
const MIN_PUB_FNS: usize = 3;

/// Implemented almost everywhere; counting them would drown the signal.
const UBIQUITOUS: &[&str] = &["new", "default", "fmt", "from", "into", "validate"];

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Remove `#[cfg(test)] mod tests { ... }` blocks, braces balanced.
pub(crate) fn strip_test_mods(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let bytes: Vec<char> = src.chars().collect();
    let mut i = 0;
    while i < bytes.len() {
        // A cfg(test) attribute removes the whole item it attaches to. The
        // item is usually a `mod`, but the attribute also lands on a `fn`, an
        // `impl`, a `const`, a `use`, or a `panic!` statement. The previous
        // scan grabbed the first `{` after the attribute and swallowed that
        // balanced block, which is right for a `mod` and wrong for everything
        // else: a `#[cfg(test)] panic!` whose message carries no braces made
        // it skip the panic's own `;` and eat the next braced block. In
        // `src/chain/blockchain.rs` that block was the domain-commitment arm
        // that calls `registry/quarantine_ledger.rs`, so a wired module read
        // as unwired. `test_item_end` skips strings and comments and stops at
        // the item's own terminator instead.
        if bytes[i] == '#' && is_test_cfg(&src[byte_index(&bytes, i)..]) {
            i = test_item_end(&bytes, i);
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// Does the text start with a `cfg` attribute that is true only under test?
///
/// `all(test, ..)` is test-only as well. `any(test, ..)` is not, but a call
/// inside it is not production evidence either, so both are treated as test.
fn is_test_cfg(text: &str) -> bool {
    ["#[cfg(test)]", "#[cfg(all(test", "#[cfg(any(test"]
        .iter()
        .any(|p| text.starts_with(p))
}

/// End of a char literal such as `'{'` or `'\n'` that starts at `j`.
///
/// Returns `None` for a lifetime or a label.
fn char_literal_end(chars: &[char], j: usize) -> Option<usize> {
    if chars.get(j) != Some(&'\'') {
        return None;
    }
    if chars.get(j + 1) == Some(&'\\') {
        let close = (j + 3..(j + 12).min(chars.len())).find(|&k| chars[k] == '\'')?;
        return Some(close + 1);
    }
    if chars.get(j + 2) == Some(&'\'') {
        return Some(j + 3);
    }
    None
}

/// Index just past the item a `#[cfg(test)]` attribute at `start` attaches to.
///
/// Scans from the attribute, skipping whitespace, further attributes, comments
/// and string literals, until the item's own terminator: a `;` when the item
/// opens no brace (a `const`, `use`, `static`, or a `panic!` statement), or
/// the balanced closing brace of the first body it opens. Skipping strings is
/// what stops a `panic!("{}")` format string from ending the scan inside
/// itself and letting the next braced block be swallowed.
fn test_item_end(chars: &[char], start: usize) -> usize {
    let n = chars.len();
    let mut j = start;
    let mut nested = 0i32;
    while j < n {
        if chars[j].is_whitespace() {
            j += 1;
            continue;
        }
        if chars[j] == '/' && j + 1 < n && chars[j + 1] == '/' {
            while j < n && chars[j] != '\n' {
                j += 1;
            }
            continue;
        }
        if chars[j] == '/' && j + 1 < n && chars[j + 1] == '*' {
            j += 2;
            while j + 1 < n && !(chars[j] == '*' && chars[j + 1] == '/') {
                j += 1;
            }
            j = (j + 2).min(n);
            continue;
        }
        // A further attribute: `#[derive(..)]` and the like.
        if chars[j] == '#' {
            while j < n && chars[j] != ']' {
                j += 1;
            }
            j = (j + 1).min(n);
            continue;
        }
        // A string literal, raw or ordinary, is skipped whole.
        if chars[j] == '"'
            || (chars[j] == 'r' && j + 1 < n && (chars[j + 1] == '"' || chars[j + 1] == '#'))
        {
            j = string_end(chars, j);
            continue;
        }
        if let Some(e) = char_literal_end(chars, j) {
            j = e;
            continue;
        }
        // A `;` before any brace ends the item: a const, use or statement. The
        // one of an array type (`&[u8; 32]`) sits inside a bracket and ends
        // nothing.
        match chars[j] {
            '(' | '[' => nested += 1,
            ')' | ']' => nested -= 1,
            ';' if nested <= 0 => return j + 1,
            _ => {}
        }
        // The first braced body is the item's; consume it balanced, skipping
        // strings and comments so a `{` inside either cannot close it early.
        if chars[j] == '{' {
            let mut depth = 0i32;
            while j < n {
                if chars[j] == '"'
                    || (chars[j] == 'r'
                        && j + 1 < n
                        && (chars[j + 1] == '"' || chars[j + 1] == '#'))
                {
                    j = string_end(chars, j);
                    continue;
                }
                if chars[j] == '/' && j + 1 < n && chars[j + 1] == '/' {
                    while j < n && chars[j] != '\n' {
                        j += 1;
                    }
                    continue;
                }
                if chars[j] == '/' && j + 1 < n && chars[j + 1] == '*' {
                    j += 2;
                    while j + 1 < n && !(chars[j] == '*' && chars[j + 1] == '/') {
                        j += 1;
                    }
                    j = (j + 2).min(n);
                    continue;
                }
                if let Some(e) = char_literal_end(chars, j) {
                    j = e;
                    continue;
                }
                if chars[j] == '{' {
                    depth += 1;
                } else if chars[j] == '}' {
                    depth -= 1;
                    if depth == 0 {
                        return j + 1;
                    }
                }
                j += 1;
            }
            return j;
        }
        j += 1;
    }
    n
}

/// Index just past a string literal starting at `i`.
///
/// Handles ordinary strings (escapes included) and raw strings `r"..."` /
/// `r#"..."#`. A raw identifier `r#name` is not a string: it returns the
/// index of `name`, so the caller keeps scanning the identifier rather than
/// running to the end of the file looking for a quote that is not there.
fn string_end(chars: &[char], i: usize) -> usize {
    let n = chars.len();
    if chars[i] == 'r' {
        let mut hashes = 0;
        let mut j = i + 1;
        while j < n && chars[j] == '#' {
            hashes += 1;
            j += 1;
        }
        if j < n && chars[j] == '"' {
            j += 1;
            loop {
                if j >= n {
                    break;
                }
                if chars[j] == '"' {
                    let mut k = j + 1;
                    let mut seen = 0;
                    while k < n && chars[k] == '#' && seen < hashes {
                        seen += 1;
                        k += 1;
                    }
                    if seen == hashes {
                        return k;
                    }
                }
                j += 1;
            }
            return n;
        }
        return j;
    }
    let mut j = i + 1;
    while j < n {
        if chars[j] == '\\' {
            j = (j + 2).min(n);
            continue;
        }
        if chars[j] == '"' {
            return j + 1;
        }
        j += 1;
    }
    n
}

/// Char index to byte index, for the one place a substring check is needed.
fn byte_index(chars: &[char], idx: usize) -> usize {
    chars[..idx].iter().map(|c| c.len_utf8()).sum()
}

/// Is `name` a live test in `src`: a `#[test] fn` that is not ignored, is not
/// in a comment and asserts something?
///
/// Comments and string literals are blanked first. The attributes are read
/// from the text between the previous item and the `fn`, in either order, so
/// `#[ignore]` before or after `#[test]` is seen. An empty body enforces
/// nothing and is not live.
pub(crate) fn test_is_live(src: &str, name: &str) -> bool {
    let code = strip_noise(src);
    let needle = format!("fn {name}");
    let mut from = 0usize;
    while let Some(rel) = code[from..].find(&needle) {
        let at = from + rel;
        from = at + needle.len();
        let after = &code[from..];
        if !after.trim_start().starts_with('(') || after.starts_with(is_ident_char) {
            continue;
        }
        let head = &code[..at];
        let attrs = &head[head.rfind(['}', ';', '{']).map_or(0, |i| i + 1)..];
        if !attrs.contains("#[test]") || attrs.contains("#[ignore") || attrs.contains("#[cfg(") {
            continue;
        }
        let Some(open) = after.find('{') else {
            continue;
        };
        let mut depth = 0i32;
        let mut body_end = None;
        for (i, c) in after[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        body_end = Some(open + i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(end) = body_end else {
            continue;
        };
        let body = &after[open + 1..end];
        if ["assert", "panic!", "unwrap", "expect", "unreachable!"]
            .iter()
            .any(|m| body.contains(m))
        {
            return true;
        }
    }
    false
}

/// Source with test items, comments and string literals removed: code only.
pub(crate) fn code_only(src: &str) -> String {
    strip_noise(&strip_test_mods(src))
}

/// Blank out string literals, including raw strings, and line comments that
/// carry doc links. What remains is code.
fn strip_noise(src: &str) -> String {
    let chars: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < chars.len() {
        // Line comment: drop to end of line. Doc comments included, which is
        // what removes `[`crate::path::Thing`]` cross-references.
        if chars[i] == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        // Block comment.
        if chars[i] == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(chars.len());
            continue;
        }
        // Raw string: r"..." or r#"..."#.
        if chars[i] == 'r' && i + 1 < chars.len() && (chars[i + 1] == '"' || chars[i + 1] == '#') {
            let mut hashes = 0;
            let mut j = i + 1;
            while j < chars.len() && chars[j] == '#' {
                hashes += 1;
                j += 1;
            }
            if j < chars.len() && chars[j] == '"' {
                j += 1;
                loop {
                    if j >= chars.len() {
                        break;
                    }
                    if chars[j] == '"' {
                        let mut k = j + 1;
                        let mut seen = 0;
                        while k < chars.len() && chars[k] == '#' && seen < hashes {
                            seen += 1;
                            k += 1;
                        }
                        if seen == hashes {
                            j = k;
                            break;
                        }
                    }
                    j += 1;
                }
                i = j;
                out.push(' ');
                continue;
            }
        }
        // Char literal. This has to be recognised before the string
        // branch below: a quote character written as a char literal would
        // otherwise open a string that runs until the next quote in the
        // file, and everything between vanishes from the scan. That is
        // measured, not hypothetical: a `c == '"'` comparison in the
        // redaction code swallowed six hundred lines this way, and a
        // function defined in the swallowed region read as deleted.
        // `char_literal_end` already tells a literal from a lifetime.
        if chars[i] == '\'' {
            if let Some(end) = char_literal_end(&chars, i) {
                out.push(' ');
                i = end;
                continue;
            }
        }
        // Ordinary string.
        if chars[i] == '"' {
            i += 1;
            while i < chars.len() {
                if chars[i] == '\\' {
                    i += 2;
                    continue;
                }
                if chars[i] == '"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push(' ');
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Drop `use ...;` items, to the semicolon rather than to the newline.
///
/// A re-export names every symbol it forwards, so `pub use capability::{a, b}`
/// reads exactly like code invoking them. Line-based filtering is not enough:
/// the ones that matter here span several lines, and dropping only the first
/// leaves the names behind. That mistake reported eight modules as wired by
/// their own `mod.rs` re-export.
fn strip_use_statements(src: &str) -> String {
    let chars: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < chars.len() {
        let at_line_start = i == 0 || chars[i - 1] == '\n';
        if at_line_start {
            // Skip indentation, then look for `use` or `pub use`.
            let mut j = i;
            while j < chars.len() && (chars[j] == ' ' || chars[j] == '\t') {
                j += 1;
            }
            let rest: String = chars[j..(j + 8).min(chars.len())].iter().collect();
            let is_use = rest.starts_with("use ") || rest.starts_with("pub use ");
            if is_use {
                while j < chars.len() && chars[j] != ';' {
                    j += 1;
                }
                i = (j + 1).min(chars.len());
                out.push('\n');
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Remove the inside of `enum ... { ... }` declarations.
///
/// A variant sharing a name with a function elsewhere is not that function,
/// and enum bodies are full of short capitalised words that collide with
/// exported type names.
fn strip_enum_bodies(src: &str) -> String {
    let chars: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < chars.len() {
        let starts_enum = chars[i] == 'e'
            && chars[i..].starts_with(&['e', 'n', 'u', 'm', ' '])
            && (i == 0 || !is_ident_char(chars[i - 1]));
        if starts_enum {
            // Find the opening brace, then skip a balanced body.
            let mut j = i;
            while j < chars.len() && chars[j] != '{' && chars[j] != ';' {
                j += 1;
            }
            if j < chars.len() && chars[j] == '{' {
                let mut depth = 0i32;
                while j < chars.len() {
                    if chars[j] == '{' {
                        depth += 1;
                    } else if chars[j] == '}' {
                        depth -= 1;
                        if depth == 0 {
                            j += 1;
                            break;
                        }
                    }
                    j += 1;
                }
                out.push_str("enum ");
                i = j;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Names following a keyword, e.g. every `pub fn <name>`.
fn names_after(src: &str, keyword: &str, lowercase_only: bool) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let chars: Vec<char> = src.chars().collect();
    let kw: Vec<char> = keyword.chars().collect();
    let mut i = 0;
    while i + kw.len() < chars.len() {
        let matches = chars[i..].starts_with(&kw) && (i == 0 || !is_ident_char(chars[i - 1]));
        if !matches {
            i += 1;
            continue;
        }
        let mut j = i + kw.len();
        while j < chars.len() && chars[j].is_whitespace() {
            j += 1;
        }
        // Optional `async `.
        if chars[j..].starts_with(&['a', 's', 'y', 'n', 'c']) {
            j += 5;
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
        }
        let start = j;
        while j < chars.len() && is_ident_char(chars[j]) {
            j += 1;
        }
        if j > start {
            let name: String = chars[start..j].iter().collect();
            let first_ok = name.chars().next().is_some_and(|c| {
                if lowercase_only {
                    c.is_ascii_lowercase() || c == '_'
                } else {
                    true
                }
            });
            if first_ok {
                found.insert(name);
            }
        }
        i = j.max(i + 1);
    }
    found
}

/// Public function names in a body.
fn pub_fns(src: &str) -> BTreeSet<String> {
    let mut found = names_after(src, "pub fn", true);
    found.extend(names_after(src, "pub async fn", true));
    found.extend(names_after(src, "pub const fn", true));
    found
}

/// Public type, constant and static names in a body.
fn pub_types(src: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for kw in [
        "pub struct",
        "pub enum",
        "pub trait",
        "pub const",
        "pub static",
        "pub type",
    ] {
        out.extend(names_after(src, kw, false));
    }
    // `pub const fn` starts with `pub const`; exclude the `fn` keyword token.
    out.remove("fn");
    out
}

/// The constants and statics a body defines, whatever their visibility. A
/// file that defines `const X` and names `X` reads its own value: that
/// mention is no evidence of a read from another module that also defines
/// `X`, which is how a private copy of a length once read as a call into a
/// closed adapter. Functions are left out on purpose: a method that shares a
/// name with another module's function often calls it.
fn defined_names(src: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for kw in ["const ", "static "] {
        out.extend(names_after(src, kw, false));
    }
    out.remove("fn");
    out.remove("mut");
    out
}

/// `needles` without the names `defined` holds, borrowed as is when no name
/// is shared (the common case, so the pair loop does not copy every map).
fn without_defined<'m, 'a>(
    needles: &'m BTreeMap<&'a str, bool>,
    defined: &BTreeSet<String>,
) -> std::borrow::Cow<'m, BTreeMap<&'a str, bool>> {
    if needles.keys().any(|n| defined.contains(*n)) {
        std::borrow::Cow::Owned(
            needles
                .iter()
                .filter(|(n, _)| !defined.contains(**n))
                .map(|(n, c)| (*n, *c))
                .collect(),
        )
    } else {
        std::borrow::Cow::Borrowed(needles)
    }
}

/// The manifest directory of the crate `file` belongs to: the nearest
/// ancestor below `root` holding a `Cargo.toml`.
fn crate_dir(root: &Path, file: &Path) -> Option<PathBuf> {
    let mut dir = file.parent()?;
    while dir.starts_with(root) {
        if dir.join("Cargo.toml").is_file() {
            return Some(dir.to_path_buf());
        }
        dir = dir.parent()?;
    }
    None
}

/// The `[package] name` of a manifest's text.
fn package_name(manifest: &str) -> Option<String> {
    let mut in_package = false;
    for line in manifest.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_package = t == "[package]";
            continue;
        }
        if in_package {
            if let Some(rest) = t.strip_prefix("name") {
                let value = rest.trim_start().strip_prefix('=')?.trim();
                return Some(value.trim_matches('"').to_string());
            }
        }
    }
    None
}

/// Whether code in the crate whose manifest is `caller_manifest` can call
/// into the crate named `callee`: the same crate, or one that names it. A
/// crate that does not depend on another cannot call it, so a mention there
/// is a name collision and not evidence.
fn may_reach(same_crate: bool, caller_manifest: &str, callee: Option<&str>) -> bool {
    same_crate || callee.is_none_or(|name| caller_manifest.contains(name))
}

/// Whether `hay` contains an unqualified `<mod_name>::<fn>(` call for a unique
/// module stem (`mod_name` not preceded by an identifier character or `:`).
fn mentions_unique_module_call(hay: &[char], mod_name: &str, mod_fns: &BTreeSet<String>) -> bool {
    if mod_name.is_empty() || matches!(mod_name, "mod" | "lib" | "main") || mod_fns.is_empty() {
        return false;
    }
    let prefix: Vec<char> = format!("{mod_name}::").chars().collect();
    let plen = prefix.len();
    if hay.len() <= plen {
        return false;
    }
    let mut i = 0;
    while i + plen < hay.len() {
        if hay[i..i + plen] == prefix[..]
            && (i == 0 || (!is_ident_char(hay[i - 1]) && hay[i - 1] != ':'))
        {
            let start = i + plen;
            let mut end = start;
            while end < hay.len() && is_ident_char(hay[end]) {
                end += 1;
            }
            if end > start {
                let mut k = end;
                while k < hay.len() && hay[k].is_whitespace() {
                    k += 1;
                }
                if k < hay.len() && hay[k] == '(' {
                    let fn_name: String = hay[start..end].iter().collect();
                    if mod_fns.contains(&fn_name) {
                        return true;
                    }
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }
    false
}

/// Does `haystack` name `needle` as a call, or as a bare mention?
///
/// `require_call` is true for function names: a comment saying `complete` is
/// not evidence that a function called `complete` ran. Types and constants
/// match bare, because a `dyn` dispatch leaves no parenthesis behind.
///
/// `Other::needle` does not count. `own_module::needle` does, and so does
/// `Type::needle` where `Type` is one of the module's own exports: an
/// associated function is reached through its type, so `ContentId::of(...)`
/// is a call into the module defining `ContentId`. Rejecting it lost
/// `of_subrange_for_deal`, which `provider.rs` calls at line 183, well above
/// its `mod tests`, and reported `content_id.rs` as unreached.
fn mentions(
    haystack: &str,
    needle: &str,
    own_module: &str,
    require_call: bool,
    own_types: &BTreeSet<String>,
) -> bool {
    let chars: Vec<char> = haystack.chars().collect();
    let pat: Vec<char> = needle.chars().collect();
    let mut i = 0;
    while i + pat.len() <= chars.len() {
        if chars[i..].starts_with(&pat)
            && occurrence_qualifies(
                &chars,
                i,
                i + pat.len(),
                own_module,
                require_call,
                own_types,
            )
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Whether the identifier occurrence at `start..end` of `chars` is a use of
/// another module's name under the rules this gate keeps.
///
/// Split out of [`mentions`] so that the pair loop can scan one body once and
/// ask the same question of every identifier in it: the loop used to call
/// `mentions` once per exported name per module pair, and each call collected
/// the whole body into a `Vec<char>` again. On the current tree that is
/// millions of full-body copies, and the gate took longer than every other
/// gate in the repository put together.
fn occurrence_qualifies(
    chars: &[char],
    i: usize,
    after: usize,
    own_module: &str,
    require_call: bool,
    own_types: &BTreeSet<String>,
) -> bool {
    let own: Vec<char> = format!("{own_module}::").chars().collect();
    {
        // Must not run into a longer identifier.
        if after < chars.len() && is_ident_char(chars[after]) {
            return false;
        }
        // Preceded by `::` means it is a member of something else, unless
        // that something else is this module.
        let mut qualified_elsewhere = false;
        if i >= 2 && chars[i - 1] == ':' && chars[i - 2] == ':' {
            let by_module = i >= own.len() && chars[i - own.len()..i] == own[..];
            // Read the qualifier back and see whether it is a type this
            // module exports.
            let mut k = i - 2;
            while k > 0 && is_ident_char(chars[k - 1]) {
                k -= 1;
            }
            let qualifier: String = chars[k..i - 2].iter().collect();
            let by_own_type = own_types.contains(&qualifier);
            // A type is commonly addressed through the module that re-exports
            // it rather than the one that defines it:
            // `crate::storage::StorageLifecycleState` reaches
            // `storage/lifecycle.rs`, and the qualifier is `storage`. The name
            // itself is what identifies the module here, and it only reached
            // this loop because it is unique to it, so a path qualifier that
            // is neither the module nor one of its own types is still a use of
            // this module's name and not somebody else's member.
            //
            // What must stay rejected is `Other::name` where `Other` is a
            // type: that names a member of `Other`. Distinguished by case,
            // which is the convention Rust enforces everywhere it matters.
            let looks_like_a_type = qualifier.chars().next().is_some_and(char::is_uppercase);
            qualified_elsewhere = !(by_module || by_own_type) && looks_like_a_type;
        } else if i > 0 && is_ident_char(chars[i - 1]) {
            return false;
        }
        if qualified_elsewhere {
            return false;
        }
        if require_call {
            // Skip whitespace, an optional turbofish, then require `(`.
            let mut j = after;
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
            if j + 1 < chars.len() && chars[j] == ':' && chars[j + 1] == ':' {
                j += 2;
                while j < chars.len() && chars[j].is_whitespace() {
                    j += 1;
                }
                if j < chars.len() && chars[j] == '<' {
                    while j < chars.len() && chars[j] != '>' {
                        j += 1;
                    }
                    j = (j + 1).min(chars.len());
                    while j < chars.len() && chars[j].is_whitespace() {
                        j += 1;
                    }
                }
            }
            return j < chars.len() && chars[j] == '(';
        }
        true
    }
}

/// Whether `hay` uses any of `needles` under the rules [`mentions`] applies.
///
/// `needles` maps an exported name to whether it must be followed by a call
/// (`true` for functions, `false` for types). The body is scanned once and
/// each identifier occurrence is looked up, so the pair loop no longer copies
/// and re-walks the whole body once per exported name.
fn mentions_any(
    hay: &[char],
    needles: &BTreeMap<&str, bool>,
    own_module: &str,
    own_types: &BTreeSet<String>,
) -> bool {
    let mut i = 0;
    while i < hay.len() {
        if !is_ident_char(hay[i]) {
            i += 1;
            continue;
        }
        let mut end = i;
        while end < hay.len() && is_ident_char(hay[end]) {
            end += 1;
        }
        // The needle set only holds identifier-shaped names, so an occurrence
        // inside a longer identifier (`alphabet` for `alpha`) is one
        // identifier here and simply misses the map - the same verdict
        // `mentions` reaches by rejecting the trailing identifier character.
        let ident: String = hay[i..end].iter().collect();
        if let Some(&require_call) = needles.get(ident.as_str()) {
            if occurrence_qualifies(hay, i, end, own_module, require_call, own_types) {
                return true;
            }
        }
        i = end;
    }
    false
}

fn is_test_path(p: &Path) -> bool {
    let s = p.to_string_lossy();
    s.contains("/tests/")
        || s.ends_with("_tests.rs")
        || s.ends_with("/tests.rs")
        || s.contains("/benches/")
}

fn collect_rs(root: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for e in entries.flatten() {
        let Ok(p_kind) = e.file_type() else {
            continue;
        };
        let p = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        if p_kind.is_dir() {
            if matches!(name.as_str(), ".git" | "target" | "node_modules") {
                continue;
            }
            collect_rs(&p, out);
        } else if p.extension().is_some_and(|e| e.eq_ignore_ascii_case("rs")) {
            out.push(p);
        }
    }
}

/// The classes a module unreached by production may declare: `unwired`
/// (a caller is still to come), `closed` (it refuses by design until a named
/// precondition holds) and `library` (a building block kept for a named
/// consumer).
const DECLARED_CLASSES: &[&str] = &["WIRING: unwired", "WIRING: closed", "WIRING: library"];

/// Does the module declare itself unreached (unwired, closed or library)?
fn declares_unwired(src: &str, fns: &std::collections::BTreeSet<String>) -> bool {
    src.lines().any(|l| {
        let t = l.trim_start();
        // A header line that names one of this module's own functions is a
        // function-scoped claim ("X is unwired"), not a claim that the whole
        // module is unreached; a module-wide claim must stand on its own.
        t.starts_with("//!")
            && DECLARED_CLASSES.iter().any(|class| t.contains(class))
            && !fns.iter().any(|f| t.contains(f.as_str()))
    })
}

struct Outcome {
    checked: usize,
    skipped: usize,
    problems: Vec<String>,
}

/// Read every scanned file with its test modules removed.
fn read_bodies(root: &Path) -> Result<(Vec<PathBuf>, BTreeMap<PathBuf, String>), String> {
    let mut files = Vec::new();
    for r in SCAN_ROOTS {
        collect_rs(&root.join(r), &mut files);
    }
    if files.is_empty() {
        return Err(format!("no .rs files found under {}", root.display()));
    }
    files.sort();

    let mut bodies: BTreeMap<PathBuf, String> = BTreeMap::new();
    for p in &files {
        let raw = std::fs::read_to_string(p)
            .map_err(|e| format!("{} could not be read: {e}", p.display()))?;
        bodies.insert(p.clone(), strip_test_mods(&raw));
    }
    Ok((files, bodies))
}

/// Names defined by more than one production module, which identify neither.
fn ambiguous_names(production: &[PathBuf], bodies: &BTreeMap<PathBuf, String>) -> BTreeSet<String> {
    let mut definers: BTreeMap<String, BTreeSet<PathBuf>> = BTreeMap::new();
    for p in production {
        let body = &bodies[p];
        for n in pub_fns(body).union(&pub_types(body)) {
            definers.entry(n.clone()).or_default().insert(p.clone());
        }
    }
    definers
        .into_iter()
        .filter(|(_, owners)| owners.len() > 1)
        .map(|(n, _)| n)
        .collect()
}

fn stem_counts_of(production: &[PathBuf]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for p in production {
        if let Some(stem) = p.file_stem().map(|s| s.to_string_lossy().into_owned()) {
            *counts.entry(stem).or_insert(0) += 1;
        }
    }
    counts
}

/// The `Cargo.toml` text of every crate a production file belongs to.
fn crate_manifests(crate_of: &BTreeMap<&PathBuf, Option<PathBuf>>) -> BTreeMap<PathBuf, String> {
    crate_of
        .values()
        .flatten()
        .map(|d| {
            (
                d.clone(),
                std::fs::read_to_string(d.join("Cargo.toml")).unwrap_or_default(),
            )
        })
        .collect()
}

/// The crate-visible functions of `body` that no other production file
/// defines under the same name: only those can stand as evidence of a call.
fn crate_visible_fns(
    body: &str,
    path: &PathBuf,
    production: &[PathBuf],
    bodies: &BTreeMap<PathBuf, String>,
) -> Vec<String> {
    names_after(body, "pub(crate) fn", true)
        .into_iter()
        .filter(|n| {
            let definition = format!("fn {n}(");
            !production
                .iter()
                .any(|other| other != path && bodies[other].contains(&definition))
        })
        .collect()
}

/// The finding for one module: unwired and undeclared, or declared and
/// wired after all.
fn report_wiring(
    rel: &str,
    exported: usize,
    wired: bool,
    declared: bool,
    problems: &mut Vec<String>,
) {
    if !wired && !declared {
        problems.push(format!(
            "{rel} exports {exported} public functions and no production module calls any of \
             them. Either wire it up, delete it, or declare its class in the module doc: \
             `//! WIRING: closed - <reason>` (off in the feature matrix, refusal tested) or \
             `//! WIRING: library - <reason>` (a tool, a benchmark or another crate calls it)."
        ));
    }
    if wired && declared {
        problems.push(format!(
            "{rel} declares a WIRING class and something calls it. The marker is \
             stale, and a stale marker is worse than none: it tells the next reader \
             not to look."
        ));
    }
}

/// Evidence of a call: each body with imports, strings, comments and enum
/// bodies gone, as `char` slices built once. The pair loop asks the same
/// question of every identifier in each body, and re-collecting per call was
/// the gate's whole cost.
fn call_evidence(bodies: &BTreeMap<PathBuf, String>) -> BTreeMap<PathBuf, Vec<char>> {
    bodies
        .iter()
        .map(|(p, b)| {
            let evidence = strip_enum_bodies(&strip_use_statements(&strip_noise(b)));
            (p.clone(), evidence.chars().collect())
        })
        .collect()
}

fn measure(root: &Path) -> Result<Outcome, String> {
    let (files, bodies) = read_bodies(root)?;

    let production: Vec<PathBuf> = files.iter().filter(|p| !is_test_path(p)).cloned().collect();

    let evidence_chars = call_evidence(&bodies);

    let ambiguous = ambiguous_names(&production, &bodies);
    let stem_counts = stem_counts_of(&production);
    let crate_of: BTreeMap<&PathBuf, Option<PathBuf>> =
        production.iter().map(|p| (p, crate_dir(root, p))).collect();
    let manifests = crate_manifests(&crate_of);
    let self_defined: BTreeMap<&PathBuf, BTreeSet<String>> = production
        .iter()
        .map(|p| (p, defined_names(&code_only(&bodies[p]))))
        .collect();

    let ubiquitous: BTreeSet<String> = UBIQUITOUS.iter().map(|s| (*s).to_string()).collect();

    let mut checked = 0usize;
    let mut skipped = 0usize;
    let mut problems = Vec::new();

    for path in &production {
        let body = &bodies[path];
        let all_pub_fns = pub_fns(body);
        let fns: BTreeSet<String> = all_pub_fns.difference(&ubiquitous).cloned().collect();
        if fns.len() < MIN_PUB_FNS {
            continue;
        }
        let own_types = pub_types(body);
        let mut exported = fns.clone();
        exported.extend(own_types.iter().cloned());

        let identifying: Vec<String> = exported
            .iter()
            .filter(|n| !ambiguous.contains(*n))
            .cloned()
            .collect();
        if identifying.is_empty() {
            skipped += 1;
            continue;
        }
        checked += 1;

        let mod_name = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();

        // A crate-visible function called from another module is a call into
        // this module too. It does not make the module a capability surface,
        // so it is read here and not in the export count. Only a name no
        // other production file defines can stand as evidence.
        let crate_fns = crate_visible_fns(body, path, &production, &bodies);

        // One needle map per module, one scan per candidate body: the same
        // predicate as before, without a full-body copy per exported name.
        let mut needles: BTreeMap<&str, bool> = BTreeMap::new();
        for n in &identifying {
            needles.insert(n.as_str(), fns.contains(n));
        }
        for n in &crate_fns {
            needles.insert(n.as_str(), true);
        }
        let unique_stem = stem_counts.get(&mod_name).copied() == Some(1);
        let own_crate = crate_of[path].as_ref();
        let own_package = own_crate
            .and_then(|d| manifests.get(d))
            .and_then(|m| package_name(m));
        let wired = production.iter().any(|other| {
            let other_crate = crate_of[other].as_ref();
            let caller_manifest = other_crate
                .and_then(|d| manifests.get(d))
                .map_or("", String::as_str);
            other != path
                && may_reach(
                    other_crate == own_crate,
                    caller_manifest,
                    own_package.as_deref(),
                )
                && (mentions_any(
                    &evidence_chars[other],
                    &without_defined(&needles, &self_defined[other]),
                    &mod_name,
                    &own_types,
                ) || (unique_stem
                    && mentions_unique_module_call(
                        &evidence_chars[other],
                        &mod_name,
                        &all_pub_fns,
                    )))
        });

        let declared = declares_unwired(body, &fns);
        let rel = path
            .strip_prefix(root)
            .unwrap_or(path)
            .display()
            .to_string();

        report_wiring(&rel, fns.len(), wired, declared, &mut problems);
    }

    Ok(Outcome {
        checked,
        skipped,
        problems,
    })
}

/// Findings the shell version does not report, pending review.
///
/// # Why this list exists rather than a straight failure
///
/// The port is stricter than the script in one specific way, and the
/// difference is real rather than a bug in either.
///
/// The script keeps comments in the evidence pool on purpose, with a
/// documented reason: stripping them was tried and hid four modules that
/// "really are wired", because a comment usually sits beside the call it
/// describes. Measured against this tree, that reasoning does not hold for
/// at least one of the four: a module counted as wired because a word in
/// its name appeared inside a doc comment of a different crate, about a
/// different subject, with no call anywhere.
///
/// So the port strips comments and finds twelve modules the script does not.
/// Some are probably genuinely unreached: a module whose public functions
/// nothing calls, reached only by a re-export of one name.
///
/// Twelve modules is more than one commit should decide. Until each has been
/// read, they are listed and not failed on: the gate reports them, keeps the
/// script's verdict as the one that blocks, and this list only shrinks. An
/// entry removed means somebody looked and either wired the module or added
/// the marker.
///
/// Three entries came off it in the same commit that added it. Counting a
/// call made through the module's own type, `ContentId::of_subrange_for_deal`
/// and the like, resolved `content_id.rs`, `pruning.rs` and
/// `discovery.rs` outright: two are genuinely called that way, and the
/// dead-entry check below is what said so rather than a person rechecking.
///
/// Counting own-type calls also surfaced two the earlier pass had masked:
/// `src/registry/evidence.rs` and `budzero/bud-node/src/sharding.rs` both
/// declare `WIRING: unwired` while something reaches them.
/// `permissionless.rs` calls `SlashingReport::consensus_invalid_relay_griefing`
/// at line 1085, so at least the first marker is simply stale.
///
/// Three more came off after being read. `sdk/devnet.rs` and `sdk/runner.rs`
/// are developer tooling: a person runs them, the tree does not, so measuring
/// them for inbound calls asks the wrong question of the right heuristic.
/// `cross_domain/bridge_relayer.rs` sequences three steps that are each
/// reached individually; what is absent is the loop that orders them, which
/// is a node-lifecycle decision nobody has made. All three now carry the
/// marker.
///
/// Three more resolved by a third matcher correction. A type is usually
/// addressed through the module that re-exports it rather than the one that
/// defines it, so a path whose qualifier names the parent module still
/// reaches the child file that defines the type. Those were being read as
/// somebody else's member.
///
/// `sharding.rs` came off after being read: `network/node.rs` builds a
/// `ShardManager` at line 446 and `main.rs` supplies a mobile config, so its
/// marker was simply stale.
///
/// The list is measured, not typed. A first draft carried twenty-one entries
/// against twelve findings, because nine of them named modules whose only
/// problem was a stale `WIRING` marker, and that class stopped firing once
/// the comment handling changed. Nine entries suppressing nothing is the same
/// defect found three times elsewhere in this tree: a number written down
/// rather than counted. `no_pending_entry_is_dead` keeps them equal.
/// `src/registry/evidence.rs` came off this list by being answered rather
/// than reclassified. Its marker said a production submitter was missing; the
/// submitter existed, `bud_submitSlashingReport`, and it could not produce a
/// slash because every report reaching it was `Unverified` by construction.
/// Reading the module is what surfaced that, which is what the list is for.
///
/// The list is now empty, and the last two came off the same way. Each was
/// read, what it was waiting for was measured, and the answer was written
/// into the module rather than into this list:
///
/// - `bud-state/src/note.rs` was the zkVM-side twin of the spent-nullifier
///   set, and is gone. The chain's set, `L1NoteRegistry`, is the one in production and
///   mixes into the state root. What is missing is not a call but an opcode:
///   `NullifierCheck` derives a nullifier and compares it to the claimed one,
///   and asks no set whether it was already spent.
/// - `registry/poa_onboarding.rs` is unwired, and so is the
///   `PoaMembershipRegistry` beneath it. `PoAEngine` filters against a plain
///   `Vec<Address>` populated only by `with_authorities`, which no production
///   path calls, so the authority filter is empty and the compliant admission
///   model is the one switched off.
///
/// Both are consensus-surface decisions, which is the one thing this
/// gate cannot resolve by reading harder. An empty list is the correct
/// resting state: a finding is either fixed or declared, and `no_pending_
/// entry_is_dead` means nothing can be parked here quietly.
const PENDING_REVIEW: &[&str] = &[];

/// # Errors
///
/// Returns the modules that are neither called nor honest about it, excluding
/// the ones on [`PENDING_REVIEW`].
pub fn run(root: &Path) -> Result<String, String> {
    let o = measure(root)?;

    let (pending, blocking): (Vec<&String>, Vec<&String>) = o
        .problems
        .iter()
        .partition(|p| PENDING_REVIEW.iter().any(|m| p.starts_with(m)));

    // An entry suppressing nothing is a claim nobody checked.
    //
    // The list exists to hold findings back while they are read. One that
    // matches no finding is either a module somebody fixed without shortening
    // the list, or a name that was never right. Either way the list has
    // stopped describing the tree, and a list that has stopped describing the
    // tree is how a suppression outlives the thing it suppressed.
    let dead: Vec<&&str> = PENDING_REVIEW
        .iter()
        .filter(|m| !o.problems.iter().any(|p| p.starts_with(**m)))
        .collect();
    if !dead.is_empty() {
        let mut msg = format!(
            "{} PENDING_REVIEW entr(ies) match no finding:\n",
            dead.len()
        );
        for d in &dead {
            let _ = writeln!(msg, "  {d}");
        }
        let _ = write!(
            msg,
            "\nEach either got fixed without the list being shortened, or was never a \
             finding. Remove them: an entry that suppresses nothing is a suppression \
             nobody can audit, and the count in the summary stops meaning anything."
        );
        return Err(msg);
    }

    if blocking.is_empty() {
        let mut msg = format!(
            "capability wiring gate OK: {} capability modules measured, each either called \
             or declaring that it is not ({} skipped as untraceable by name)",
            o.checked, o.skipped
        );
        if !pending.is_empty() {
            let _ = write!(
                msg,
                "\n  {} finding(s) held for review, see PENDING_REVIEW: this port strips \
                 comments and the script does not, and at least one module the script calls \
                 wired is reached only by the same word appearing in an unrelated doc comment.",
                pending.len()
            );
        }
        return Ok(msg);
    }

    let mut msg = String::new();
    let _ = writeln!(msg, "{} module(s):\n", blocking.len());
    for p in &blocking {
        let _ = writeln!(msg, "  {p}\n");
    }
    Err(msg)
}

/// Canaries for the name readers and the unwired marker.
fn self_test_extraction(problems: &mut Vec<String>) {
    // Name extraction.
    let src = "pub fn one() {}\npub async fn two() {}\nfn private() {}\npub struct Three;\n";
    let fns = pub_fns(src);
    if !fns.contains("one") || !fns.contains("two") || fns.contains("private") {
        problems.push(format!("BROKEN: pub_fns read {fns:?}"));
    }
    if !pub_types(src).contains("Three") {
        problems.push(String::from("BROKEN: pub_types missed a struct"));
    }

    let const_src = "pub const fn provenance(&self) -> u8 { 0 }\n";
    if !pub_fns(const_src).contains("provenance") {
        problems.push(String::from("BROKEN: pub_fns missed pub const fn"));
    }
    if pub_types(const_src).contains("fn") {
        problems.push(String::from(
            "BROKEN: pub_types treated `fn` as a const name",
        ));
    }

    let mod_fns: BTreeSet<String> = ["read", "write"].into_iter().map(String::from).collect();
    let ok_call: Vec<char> = "let _ = varint::read(buf, 9);".chars().collect();
    let foreign_call: Vec<char> = "let _ = other::varint::read(buf, 9);".chars().collect();
    if !mentions_unique_module_call(&ok_call, "varint", &mod_fns) {
        problems.push(String::from(
            "BROKEN: unique module call varint::read missed",
        ));
    }
    if mentions_unique_module_call(&foreign_call, "varint", &mod_fns) {
        problems.push(String::from(
            "VACUOUS: path-prefixed other::varint::read accepted as local module call",
        ));
    }

    // The marker.
    if !declares_unwired(
        "//! WIRING: unwired - measured: nothing calls this\n",
        &std::collections::BTreeSet::new(),
    ) {
        problems.push(String::from("BROKEN: an unwired marker was not recognised"));
    }
    if declares_unwired(
        "//! this module is wired\n",
        &std::collections::BTreeSet::new(),
    ) {
        problems.push(String::from(
            "VACUOUS: a module without a marker declared one",
        ));
    }
}

/// Canaries for `strip_test_mods`: a call from inside a test module must
/// vanish, and a `#[cfg(test)]` item that opens no brace must not swallow
/// the block after it.
fn self_test_strip_canaries(problems: &mut Vec<String>) {
    // Test modules are stripped, so a call from one is not a call.
    let with_test = "pub fn alpha() {}\n#[cfg(test)]\nmod tests {\n  fn t() { alpha(); }\n}\n";
    if strip_test_mods(with_test).contains("alpha();") {
        problems.push(String::from(
            "VACUOUS: a call from inside #[cfg(test)] survived stripping",
        ));
    }

    // A #[cfg(test)] on a statement that opens no brace must not swallow the
    // block after it. A panic! with no braces in its message is the shape
    // that made the scanner skip the panic's `;`, eat the next braced block,
    // and read `registry/quarantine_ledger.rs` as unwired while it was called.
    let bare_panic = "fn outer() {\n    #[cfg(test)]\n    panic!(\"boom\");\n    if true {\n        quarantine_entity();\n    }\n}\n";
    if !strip_test_mods(bare_panic).contains("quarantine_entity();") {
        problems.push(String::from(
            "VACUOUS: a #[cfg(test)] panic! with no braces swallowed the block after it",
        ));
    }

    // The same for a #[cfg(test)] const: it ends at its `;`, and what follows
    // it survives.
    let const_item = "fn outer() {\n    #[cfg(test)]\n    const X: u64 = 10;\n    if true {\n        quarantine_entity();\n    }\n}\n";
    if !strip_test_mods(const_item).contains("quarantine_entity();") {
        problems.push(String::from(
            "VACUOUS: a #[cfg(test)] const swallowed the block after it",
        ));
    }

    // Braces inside a panic message are part of the format string, not a
    // braced body: the panic is still dropped to its `;`.
    let brace_msg =
        "fn outer() {\n    #[cfg(test)]\n    panic!(\"{}\");\n    quarantine_entity();\n}\n";
    if strip_test_mods(brace_msg).contains("panic!") {
        problems.push(String::from(
            "VACUOUS: a #[cfg(test)] panic! with braces in its message survived stripping",
        ));
    }
}

/// Canaries for `mentions`: doc links, strings, bare mentions and another
/// module's members are not calls; plain, turbofish, own-module and
/// own-type paths are.
fn self_test_mentions_canaries(problems: &mut Vec<String>) {
    // A crate that does not depend on another cannot call it.
    if may_reach(
        false,
        "[dependencies]\nserde = \"1\"\n",
        Some("budlum-wallet-core"),
    ) {
        problems.push(String::from(
            "VACUOUS: a mention from a crate that does not depend on the module's crate counted as a call",
        ));
    }
    if !may_reach(
        false,
        "[dependencies]\nbudlum-wallet-core = { path = \"crates/wallet-core\" }\n",
        Some("budlum-wallet-core"),
    ) || !may_reach(true, "", Some("budlum-wallet-core"))
    {
        problems.push(String::from(
            "VACUOUS: a dependent crate or the same crate stopped counting as a caller",
        ));
    }
    if package_name("[package]\nname = \"budlum-wallet-core\"\n[dependencies]\nname = \"x\"\n")
        .as_deref()
        != Some("budlum-wallet-core")
    {
        problems.push(String::from(
            "VACUOUS: the package name was not read from [package]",
        ));
    }

    // A file that defines its own `ED25519_LEN` and reads it does not call
    // another module's `ED25519_LEN`: the needle is dropped for that file.
    let other = "const ED25519_LEN: usize = 32;\nfn f() -> usize { ED25519_LEN }\n";
    let mut needles: BTreeMap<&str, bool> = BTreeMap::new();
    needles.insert("ED25519_LEN", false);
    let hay: Vec<char> = strip_noise(other).chars().collect();
    if mentions_any(
        &hay,
        &without_defined(&needles, &defined_names(&code_only(other))),
        "adapter",
        &BTreeSet::new(),
    ) {
        problems.push(String::from(
            "VACUOUS: a file's own private constant counted as a call into another module",
        ));
    }
    // The filter must not drop a name the file does not define.
    let caller = "fn f() -> usize { ED25519_LEN }\n";
    let hay: Vec<char> = strip_noise(caller).chars().collect();
    if !mentions_any(
        &hay,
        &without_defined(&needles, &defined_names(&code_only(caller))),
        "adapter",
        &BTreeSet::new(),
    ) {
        problems.push(String::from(
            "VACUOUS: a plain use of another module's constant stopped counting",
        ));
    }

    self_test_call_canaries(problems);
}

/// Canaries for what `mentions` counts as a call and what it does not.
fn self_test_call_canaries(problems: &mut Vec<String>) {
    // A mention in a doc comment is not a call.
    if mentions(
        &strip_noise("//! see [`crate::x::alpha`]\n"),
        "alpha",
        "x",
        true,
        &BTreeSet::new(),
    ) {
        problems.push(String::from("VACUOUS: a doc link counted as a call"));
    }

    // A quote written as a char literal does not open a string: the code
    // after it has to survive stripping, or a definition below a
    // `c == '"'` comparison reads as deleted.
    if !code_only("fn k(c: char) -> bool { c == '\"' }\nfn alpha() {}\n").contains("fn alpha") {
        problems.push(String::from(
            "VACUOUS: a quote char literal opened a string and swallowed the code after it",
        ));
    }

    // A mention in a string is not a call.
    if mentions(
        &strip_noise("let s = \"alpha()\";\n"),
        "alpha",
        "x",
        true,
        &BTreeSet::new(),
    ) {
        problems.push(String::from("VACUOUS: a string literal counted as a call"));
    }

    // A bare mention of a function name is not a call.
    if mentions(
        "// complete the thing\nlet complete = 1;",
        "complete",
        "x",
        true,
        &BTreeSet::new(),
    ) {
        problems.push(String::from(
            "VACUOUS: a bare mention counted as a function call",
        ));
    }

    // A real call is a call.
    if !mentions("let v = alpha();", "alpha", "x", true, &BTreeSet::new()) {
        problems.push(String::from("BROKEN: a plain call was not seen"));
    }
    // Turbofish included.
    if !mentions(
        "let v = alpha::<u8>();",
        "alpha",
        "x",
        true,
        &BTreeSet::new(),
    ) {
        problems.push(String::from("BROKEN: a turbofish call was not seen"));
    }
    // Another module's member is not this module's function.
    if mentions("Other::alpha();", "alpha", "x", true, &BTreeSet::new()) {
        problems.push(String::from(
            "VACUOUS: Other::alpha counted as this module's alpha",
        ));
    }
    // This module named explicitly does count.
    if !mentions("x::alpha();", "alpha", "x", true, &BTreeSet::new()) {
        problems.push(String::from(
            "BROKEN: own_module::alpha was not counted as a call",
        ));
    }
    // An associated function reached through this module's own type is a call
    // into this module. Rejecting it reported content_id.rs as unreached while
    // provider.rs was calling ContentId::of_subrange_for_deal in production.
    let own: BTreeSet<String> = ["ContentId".to_string()].into_iter().collect();
    if !mentions(
        "ContentId::of_subrange_for_deal(b, 0, 8);",
        "of_subrange_for_deal",
        "content_id",
        true,
        &own,
    ) {
        problems.push(String::from(
            "BROKEN: a call through the module's own type was not counted",
        ));
    }
    // A type this module does not export still qualifies elsewhere.
    if mentions("Other::alpha();", "alpha", "x", true, &own) {
        problems.push(String::from(
            "VACUOUS: Other::alpha counted despite Other not being an export",
        ));
    }

    // Types match bare, because dyn dispatch leaves no parenthesis.
    if !mentions(
        "let t: Alpha = read();",
        "Alpha",
        "x",
        false,
        &BTreeSet::new(),
    ) {
        problems.push(String::from("BROKEN: a bare type mention was not seen"));
    }
    // A longer identifier is not a match.
    if mentions("alphabet();", "alpha", "x", true, &BTreeSet::new()) {
        problems.push(String::from("VACUOUS: alphabet matched alpha"));
    }
}

/// # Errors
///
/// The canaries that did not behave.
pub fn self_test() -> Result<String, String> {
    let mut problems: Vec<String> = Vec::new();

    self_test_strip_canaries(&mut problems);
    self_test_mentions_canaries(&mut problems);
    self_test_extraction(&mut problems);

    if !problems.is_empty() {
        return Err(problems.join("\n  "));
    }
    Ok(String::from(
        "capability wiring gate self-test OK: calls from test modules, doc links, string \
         literals, bare mentions and another module's members are all refused as evidence; \
         plain calls, turbofish calls, own-module paths and bare type mentions are accepted; \
         name extraction and the unwired marker behave.",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `;` of an array type in the signature does not end the item.
    #[test]
    fn a_test_function_over_arrays_is_stripped_whole() {
        let src = "#[cfg(test)]\nfn t(k: &[u8; 32]) -> [u8; 4] { only_test() }\nfn prod() {}\n";
        let out = strip_test_mods(src);
        assert!(!out.contains("only_test"), "{out}");
        assert!(out.contains("fn prod"));
        let array = "#[cfg(test)]\nconst K: [u8; 2] = [0; 2];\nfn prod() { real() }\n";
        assert!(strip_test_mods(array).contains("real()"));
    }

    #[test]
    fn all_test_cfg_is_stripped() {
        let src = "#[cfg(all(test, feature = \"x\"))]\nmod t { fn only_test() {} }\nfn prod() {}\n";
        let out = strip_test_mods(src);
        assert!(!out.contains("only_test"));
        assert!(out.contains("fn prod"));
    }

    #[test]
    fn char_brace_in_test_module_does_not_end_it_early() {
        let src = "#[cfg(test)]\nmod t { fn a() { let c = '}'; leaked_call(); } }\nfn prod() {}\n";
        let out = strip_test_mods(src);
        assert!(!out.contains("leaked_call"));
        assert!(out.contains("fn prod"));
    }

    #[test]
    fn live_test_needs_attr_assertion_and_no_ignore() {
        let ok = "#[test]\nfn a() { assert!(true); }\n";
        assert!(test_is_live(ok, "a"));
        assert!(!test_is_live("#[test]\nfn a() {}\n", "a"));
        assert!(!test_is_live(
            "#[ignore]\n#[test]\nfn a() { assert!(true); }\n",
            "a"
        ));
        assert!(!test_is_live(
            "#[test]\n#[ignore]\nfn a() { assert!(true); }\n",
            "a"
        ));
        assert!(!test_is_live(
            "// #[test]\nfn a() { assert!(true); }\n",
            "a"
        ));
        assert!(test_is_live(
            "#[test]\n#[should_panic]\nfn a() { assert!(true); }\n",
            "a"
        ));
    }
}
