//! A collection hashed into a commitment must be ordered.
//!
//! Ported from `scripts/check-consensus-maps-are-ordered.sh`. A hashing
//! function (`root`, `calculate_state_root`, `leaf_hash`, `compute_hash`,
//! `state_root`, `digest`) that iterates a `HashMap`/`HashSet` folds in a
//! per-process random order: two honest nodes with identical state produce
//! different digests. Iteration of `BTreeMap`/`BTreeSet`/`Vec` is fine.
//!
//! The CWE-184 hardening is kept:
//!   * field declarations and `type` aliases are resolved per module scope,
//!     so an inner `mod` cannot be masked by a safe outer alias of the same
//!     name (lexical shadowing);
//!   * aliases resolve through chains, including lowercase, generic
//!     (`type Entries<K, V> = HashMap<K, V>`), nested generic applications
//!     and path-qualified uses (`rows: super::entries`);
//!   * the module-scope brace walk runs on a literal- and comment-scrubbed
//!     view, so a `}` inside a comment, string or char literal cannot pop a
//!     module early.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::Path;

use super::rust_literals;

const HASHING_FNS: &[&str] = &[
    "root",
    "calculate_state_root",
    "leaf_hash",
    "compute_hash",
    "state_root",
    "digest",
    "merkle_root",
    "commitment",
];

const UNORDERED: &[&str] = &[
    "HashMap",
    "HashSet",
    "FxHashMap",
    "FxHashSet",
    "AHashMap",
    "AHashSet",
];

/// Iteration adaptors that walk a collection in its stored order.
const ITER_METHODS: &[&str] = &[
    "values_mut()",
    "values()",
    "keys()",
    "iter_mut()",
    "iter()",
    "into_iter()",
    "drain()",
];

struct Finding {
    path: String,
    line: usize,
    fname: String,
    field: String,
    kind: String,
}

fn is_hashing_fn(line: &str) -> Option<String> {
    let t = line.trim_start();
    // optional `pub(...) ` then `fn <name>(`
    let t = if let Some(rest) = t.strip_prefix("pub") {
        let rest = rest.trim_start();
        if let Some(rest) = rest.strip_prefix('(') {
            rest.find(')')
                .map_or(rest, |end| rest[end + 1..].trim_start())
        } else {
            rest
        }
    } else {
        t
    };
    let rest = t.strip_prefix("fn ")?;
    let name_end = rest.find(|c: char| !c.is_ascii_alphanumeric() && c != '_')?;
    let name = &rest[..name_end];
    if HASHING_FNS.contains(&name) {
        Some(name.to_string())
    } else {
        None
    }
}

/// Strip an optional `pub` / `pub(...)` visibility prefix and the following
/// whitespace, mirroring `(?:pub(?:\([^)]*\))?\s+)?`.
fn strip_pub_vis(t: &str) -> &str {
    let Some(rest) = t.strip_prefix("pub") else {
        return t;
    };
    let rest = rest.trim_start();
    if let Some(rest) = rest.strip_prefix('(') {
        // a visibility group: pub(crate), pub(in crate::m), ...
        if let Some(end) = rest.find(')') {
            return rest[end + 1..].trim_start();
        }
        return rest;
    }
    rest
}

/// The first identifier on the line, or `None` when there is none.
fn ident_start(t: &str) -> Option<(&str, &str)> {
    if t.is_empty() {
        return None;
    }
    let end = t
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .unwrap_or(t.len());
    if end == 0 {
        return None;
    }
    let name = &t[..end];
    let first = name.as_bytes()[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return None;
    }
    Some((name, &t[end..]))
}

/// The first type name on the line: `[A-Za-z_][A-Za-z0-9_:]*`, so a
/// path-qualified type like `super::entries` is read as one token.
fn type_ident(t: &str) -> Option<(&str, &str)> {
    if t.is_empty() {
        return None;
    }
    let end = t
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != ':')
        .unwrap_or(t.len());
    if end == 0 {
        return None;
    }
    let name = &t[..end];
    let first = name.as_bytes()[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return None;
    }
    Some((name, &t[end..]))
}

/// `mod <name> {` (optionally `pub(...)`-qualified), for the scope walk.
fn module_name(sline: &str) -> Option<String> {
    let t = strip_pub_vis(sline.trim_start());
    let t = t.strip_prefix("mod ")?;
    let (name, rest) = ident_start(t)?;
    rest.trim_start().starts_with('{').then(|| name.to_string())
}

/// `type <name> = <type>` (optionally `pub(...)`-qualified, generic name
/// allowed). Returns (alias name, last path segment of the resolved type).
fn alias_decl(sline: &str) -> Option<(String, String)> {
    let t = strip_pub_vis(sline.trim_start());
    let t = t.strip_prefix("type ")?;
    let (name, rest) = ident_start(t)?;
    let rest = rest.trim_start();
    // optional single-level generic args on the alias name
    let rest = if let Some(r) = rest.strip_prefix('<') {
        let end = r.find('>')?;
        &r[end + 1..]
    } else {
        rest
    };
    let rest = rest.trim_start();
    let rest = rest.strip_prefix('=')?.trim_start();
    let (type_name, _) = type_ident(rest)?;
    let last = type_name.rsplit("::").next().unwrap_or(type_name);
    Some((name.to_string(), last.to_string()))
}

/// `name: BTreeMap|BTreeSet|HashMap|HashSet|Vec <` - a direct collection field.
fn field_kind_collection(sline: &str) -> Option<(String, String)> {
    let t = strip_pub_vis(sline.trim_start());
    let (name, rest) = ident_start(t)?;
    let rest = rest.trim_start().strip_prefix(':')?.trim_start();
    for kind in ["BTreeMap", "BTreeSet", "HashMap", "HashSet", "Vec"] {
        if let Some(after) = rest.strip_prefix(kind) {
            if after.trim_start().starts_with('<') {
                return Some((name.to_string(), kind.to_string()));
            }
        }
    }
    None
}

/// `name: <type>` where the type may be an alias (lowercase or not), generic
/// (nested angle brackets allowed) or path-qualified.
fn field_kind_any(sline: &str) -> Option<(String, String)> {
    let t = strip_pub_vis(sline.trim_start());
    let (name, rest) = ident_start(t)?;
    let rest = rest.trim_start().strip_prefix(':')?.trim_start();
    let (type_name, after) = type_ident(rest)?;
    // optional generic arguments: `<.*>` greedy to the last `>`
    let after = after.trim_start();
    let after = if let Some(r) = after.strip_prefix('<') {
        let end = r.rfind('>')?;
        &r[end + 1..]
    } else {
        after
    };
    let after = after.trim_start();
    if !(after.is_empty() || after == ",") {
        return None;
    }
    let last = type_name.rsplit("::").next().unwrap_or(type_name);
    Some((name.to_string(), last.to_string()))
}

/// The shell gate's `ITER` regex on one candidate: `for <binding> in
/// (optional &) self . <field> (.values()|.keys()|.iter())?` followed by `{`
/// or `&`. The candidate may be a whitespace-normalised multi-line window.
fn iter_field(candidate: &str) -> Option<String> {
    let pos = candidate.find("for ")?;
    let rest = &candidate[pos + 4..];
    let in_pos = rest.find(" in ")?;
    let binding = &rest[..in_pos];
    if binding.trim().is_empty() {
        return None;
    }
    let after = rest[in_pos + 4..].trim_start();
    let after = after.strip_prefix('&').unwrap_or(after).trim_start();
    let after = after.strip_prefix("self")?.trim_start();
    let after = after.strip_prefix('.')?.trim_start();
    let (field, after_field) = ident_start(after)?;
    let after_field = after_field.trim_start();
    // optional `.values()` / `.keys()` / `.iter()`
    let after_method = if let Some(r) = after_field.strip_prefix('.') {
        let r = r.trim_start();
        let matched = ITER_METHODS.iter().find(|m| r.starts_with(**m))?;
        &r[matched.len()..]
    } else {
        after_field
    };
    // The iteration must be followed by `{` or `&`, or by a further adaptor
    // (`.filter(..)`, `.map(..)`) after an iteration method.
    let tail = after_method.trim_start();
    let chained = after_field.starts_with('.') && tail.starts_with('.');
    if tail.starts_with('{') || tail.starts_with('&') || chained {
        Some(field.to_string())
    } else {
        None
    }
}

/// Strip leading `&`, optional lifetime `'a`, and optional `mut` from a type
/// expression so `&'a mut HashMap<K, V>` becomes `HashMap<K, V>`.
fn strip_ref_type(mut ty: &str) -> &str {
    ty = ty.trim_start();
    while let Some(rest) = ty.strip_prefix('&') {
        let mut r = rest.trim_start();
        if let Some(after_quote) = r.strip_prefix('\'') {
            let len = after_quote
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(after_quote.len());
            r = after_quote[len..].trim_start();
        }
        if let Some(after_mut) = r.strip_prefix("mut") {
            if after_mut.bytes().next().is_some_and(|b| !is_word_byte(b)) {
                r = after_mut.trim_start();
            }
        }
        ty = r;
    }
    ty
}

/// The text between the parentheses of the first `fn` signature in `header`.
fn fn_param_list(header: &str) -> Option<&str> {
    let fn_pos = header.find("fn ")?;
    let after_fn = &header[fn_pos + 3..];
    let (_name, rest) = ident_start(after_fn.trim_start())?;
    let mut rest = rest.trim_start();
    if let Some(after_lt) = rest.strip_prefix('<') {
        let mut depth = 1i64;
        let mut end = None;
        for (i, c) in after_lt.char_indices() {
            match c {
                '<' => depth += 1,
                '>' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(i + 1);
                        break;
                    }
                }
                _ => {}
            }
        }
        let end_idx = end?;
        rest = after_lt[end_idx..].trim_start();
    }
    let in_parens = rest.strip_prefix('(')?;
    let mut paren_depth = 1i64;
    let mut close_idx = None;
    for (i, c) in in_parens.char_indices() {
        match c {
            '(' => paren_depth += 1,
            ')' => {
                paren_depth -= 1;
                if paren_depth == 0 {
                    close_idx = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let close = close_idx?;
    Some(&in_parens[..close])
}

/// Split a parameter list at its top-level commas (ignoring commas inside
/// `<..>` or `(..)`).
fn split_top_level_params(params_str: &str) -> Vec<&str> {
    let mut parts: Vec<&str> = Vec::new();
    let mut angle = 0i64;
    let mut paren = 0i64;
    let mut seg_start = 0usize;
    for (i, c) in params_str.char_indices() {
        match c {
            '<' => angle += 1,
            '>' => angle = (angle - 1).max(0),
            '(' => paren += 1,
            ')' => paren = (paren - 1).max(0),
            ',' if angle == 0 && paren == 0 => {
                parts.push(&params_str[seg_start..i]);
                seg_start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&params_str[seg_start..]);
    parts
}

/// Extract `(param_name, last_type_segment)` bindings from a function header
/// spanning `lines[start..]` up to the opening `{` of the body.
fn parse_fn_params(lines: &[&str], start: usize) -> HashMap<String, String> {
    let mut header = String::new();
    for line in lines.iter().skip(start).take(12) {
        let code = line.split("//").next().unwrap_or(line);
        header.push(' ');
        if let Some(brace) = code.find('{') {
            header.push_str(&code[..brace]);
            break;
        }
        header.push_str(code);
    }
    let Some(params_str) = fn_param_list(&header) else {
        return HashMap::new();
    };
    let parts = split_top_level_params(params_str);

    let mut out = HashMap::new();
    for raw in parts {
        let p = raw.trim();
        if p.is_empty() || p.ends_with("self") {
            continue;
        }
        let Some((lhs, rhs)) = p.split_once(':') else {
            continue;
        };
        let lhs = lhs.trim();
        let lhs = lhs
            .strip_prefix("mut")
            .filter(|s| s.bytes().next().is_some_and(|b| b.is_ascii_whitespace()))
            .map_or(lhs, str::trim_start);
        let Some((param_name, rem)) = ident_start(lhs) else {
            continue;
        };
        if !rem.trim().is_empty() || param_name == "self" {
            continue;
        }
        let ty = strip_ref_type(rhs);
        if let Some((type_name, _)) = type_ident(ty) {
            let last = type_name.rsplit("::").next().unwrap_or(type_name);
            out.insert(param_name.to_string(), last.to_string());
        }
    }
    out
}

/// Detect `for <binding> in (&|&mut)? <ident> (.iter()|.values()|.keys()|...)?`
/// or `let <local> = (&|&mut)? <ident>` parameter/local iteration inside a
/// hashing function body.
fn iter_binding(candidate: &str) -> Option<String> {
    let pos = candidate.find("for ")?;
    let rest = &candidate[pos + 4..];
    let in_pos = rest.find(" in ")?;
    let binding = &rest[..in_pos];
    if binding.trim().is_empty() {
        return None;
    }
    let mut after = rest[in_pos + 4..].trim_start();
    if let Some(r) = after.strip_prefix('&') {
        after = r.trim_start();
        if let Some(r_mut) = after.strip_prefix("mut") {
            if r_mut.bytes().next().is_some_and(|b| !is_word_byte(b)) {
                after = r_mut.trim_start();
            }
        }
    }
    let (ident, after_ident) = ident_start(after)?;
    if ident == "self" {
        return None;
    }
    let after_ident = after_ident.trim_start();
    let after_method = if let Some(r) = after_ident.strip_prefix('.') {
        let r = r.trim_start();
        let matched = ITER_METHODS.iter().find(|m| r.starts_with(**m))?;
        &r[matched.len()..]
    } else {
        after_ident
    };
    let tail = after_method.trim_start();
    let chained = after_ident.starts_with('.') && tail.starts_with('.');
    if tail.starts_with('{') || tail.starts_with('&') || chained {
        Some(ident.to_string())
    } else {
        None
    }
}

/// Detect local variable declarations `let (mut)? <var> (: <Type>)? = <rhs>;`
/// inside a hashing function body that construct or alias an unordered map/set
/// (`HashMap::new`, `HashMap::from`, `FxHashMap::default`, explicit type
/// annotation `: HashMap<..>`, or rebinding an unordered parameter/local).
fn local_unordered_decl(sline: &str, locals: &HashMap<String, String>) -> Option<(String, String)> {
    let t = sline.trim_start().strip_prefix("let ")?.trim_start();
    let t = t
        .strip_prefix("mut")
        .filter(|s| s.bytes().next().is_some_and(|b| b.is_ascii_whitespace()))
        .map_or(t, str::trim_start);
    let (var_name, rest) = ident_start(t)?;
    let rest = rest.trim_start();
    // Explicit type annotation: `let m: HashMap<K, V> = ...` or `let m: &Entries = ...`
    if let Some(after_colon) = rest.strip_prefix(':') {
        let ty = strip_ref_type(after_colon);
        if let Some((type_name, _)) = type_ident(ty) {
            let last = type_name.rsplit("::").next().unwrap_or(type_name);
            return Some((var_name.to_string(), last.to_string()));
        }
    }
    // Inferred constructor or rebinding: `let m = HashMap::from(...)` or `let m = &param;`
    let rhs = rest.strip_prefix('=')?.trim_start();
    let rhs = strip_ref_type(rhs);
    let (rhs_head, after_head) = type_ident(rhs)?;
    if let Some((prefix, _method)) = rhs_head.rsplit_once("::") {
        let ty_seg = prefix.rsplit("::").next().unwrap_or(prefix);
        return Some((var_name.to_string(), ty_seg.to_string()));
    }
    let after_head = after_head.trim_start();
    if (after_head.starts_with(';') || after_head.starts_with(".clone()"))
        && locals.contains_key(rhs_head)
    {
        return locals
            .get(rhs_head)
            .cloned()
            .map(|k| (var_name.to_string(), k));
    }
    None
}

/// Look up `name` under `scope`, walking from the deepest module to the
/// crate root (lexical shadowing).
fn scoped_get<'a>(
    table: &'a HashMap<(Vec<String>, String), String>,
    scope: &[String],
    name: &str,
) -> Option<&'a String> {
    for len in (0..=scope.len()).rev() {
        let key = (scope[..len].to_vec(), name.to_string());
        if let Some(value) = table.get(&key) {
            return Some(value);
        }
    }
    None
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Scan forward from `from` past a run of word bytes, returning the end.
fn word_run_end(bytes: &[u8], from: usize) -> usize {
    let mut end = from;
    while end < bytes.len() && is_word_byte(bytes[end]) {
        end += 1;
    }
    end
}

/// Scan forward from `from` past a run of ASCII whitespace.
fn ws_end(bytes: &[u8], from: usize) -> usize {
    let mut end = from;
    while end < bytes.len() && bytes[end].is_ascii_whitespace() {
        end += 1;
    }
    end
}

/// `\w+ \s* a \s* b` anywhere in the text.
fn word_then(text: &str, a: &str, b: &str) -> bool {
    let bytes = text.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        if is_word_byte(bytes[pos]) {
            let word_end = word_run_end(bytes, pos);
            let after_word = ws_end(bytes, word_end);
            if text[after_word..].starts_with(a) {
                let after_a = ws_end(bytes, after_word + a.len());
                if text[after_a..].starts_with(b) {
                    return true;
                }
            }
            pos = word_end;
        } else {
            pos += 1;
        }
    }
    false
}

/// `\w+ \s* [op] =` (fold like `x += 1`).
fn word_op_assign(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        if is_word_byte(bytes[pos]) {
            let word_end = word_run_end(bytes, pos);
            let after_word = ws_end(bytes, word_end);
            if after_word < bytes.len()
                && matches!(bytes[after_word], b'+' | b'-' | b'^' | b'|')
                && text[after_word + 1..].trim_start().starts_with('=')
            {
                return true;
            }
            pos = word_end;
        } else {
            pos += 1;
        }
    }
    false
}

/// `\w+ \s* = \s* \w+ \s* [op]` (fold like `sum = sum + x`).
fn word_assign_word_op(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        if is_word_byte(bytes[pos]) {
            let word_end = word_run_end(bytes, pos);
            let after_word = ws_end(bytes, word_end);
            if text[after_word..].starts_with('=') {
                let after_eq = ws_end(bytes, after_word + 1);
                if after_eq < bytes.len() && is_word_byte(bytes[after_eq]) {
                    let rhs_end = word_run_end(bytes, after_eq);
                    let after_rhs = ws_end(bytes, rhs_end);
                    if after_rhs < bytes.len()
                        && matches!(bytes[after_rhs], b'+' | b'-' | b'^' | b'|')
                    {
                        return true;
                    }
                }
            }
            pos = word_end;
        } else {
            pos += 1;
        }
    }
    false
}

fn has_fold(body: &str) -> bool {
    word_then(body, ".", "update(")
        || word_then(body, ".", "push(")
        || word_then(body, ".", "extend(")
        || word_then(body, ".", "write(")
        || word_then(body, ".", "absorb(")
        || word_op_assign(body)
        || word_assign_word_op(body)
}

/// `\w+ [ \w+ ] =` - a write to an indexed slot, order-independent.
fn has_own_slot_write(body: &str) -> bool {
    let bytes = body.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        if is_word_byte(bytes[pos]) {
            let word_end = word_run_end(bytes, pos);
            let after_word = ws_end(bytes, word_end);
            if after_word < bytes.len() && bytes[after_word] == b'[' {
                let after_bracket = ws_end(bytes, after_word + 1);
                if after_bracket < bytes.len() && is_word_byte(bytes[after_bracket]) {
                    let index_end = word_run_end(bytes, after_bracket);
                    let after_index = ws_end(bytes, index_end);
                    if after_index < bytes.len()
                        && bytes[after_index] == b']'
                        && body[after_index + 1..].trim_start().starts_with('=')
                    {
                        return true;
                    }
                }
            }
            pos = word_end;
        } else {
            pos += 1;
        }
    }
    false
}

/// Signed brace balance of one line.
fn brace_delta(line: &str) -> i64 {
    i64::try_from(line.matches('{').count()).unwrap_or(i64::MAX)
        - i64::try_from(line.matches('}').count()).unwrap_or(i64::MAX)
}

/// Walk every `.rs` file under `root`, flagging hashing functions that
/// iterate unordered collections.
///
/// Returns the findings and the number of files scanned.
///
/// # Errors
///
/// An unreadable directory or file. A scan that could not look is not clean.
fn collect_findings(root: &Path) -> Result<(Vec<Finding>, usize), String> {
    let mut findings: Vec<Finding> = Vec::new();
    let mut scanned = 0usize;
    let mut stack: Vec<std::path::PathBuf> = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let rd =
            std::fs::read_dir(&dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
        for entry in rd.filter_map(Result::ok) {
            let Ok(path_kind) = entry.file_type() else {
                continue;
            };
            let path = entry.path();
            if path_kind.is_dir() {
                // The directory's own name, not a substring of the whole path:
                // a checkout under `/work/target/..` must still be scanned.
                let name = entry.file_name();
                if name != "target" && name != ".git" {
                    stack.push(path);
                }
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                findings.extend(scan_file(&path, &rel)?);
                scanned += 1;
            }
        }
    }
    Ok((findings, scanned))
}

/// Scope-keyed declaration tables of one file.
type ScopedTable = HashMap<(Vec<String>, String), String>;

/// The module-scoped declared types and aliases of one file, and the module
/// scope of every line.
struct ModuleTables {
    declared: ScopedTable,
    aliases: ScopedTable,
    line_scopes: Vec<Vec<String>>,
}

/// Build [`ModuleTables`] from the scrubbed view, so braces inside
/// comments or strings cannot move scope.
fn module_tables(scrubbed_lines: &[&str]) -> ModuleTables {
    let mut declared: ScopedTable = HashMap::new();
    let mut aliases: ScopedTable = HashMap::new();
    let mut module_stack: Vec<(String, i64)> = Vec::new();
    let mut block_depth = 0i64;
    let mut line_scopes: Vec<Vec<String>> = Vec::with_capacity(scrubbed_lines.len());
    for sline in scrubbed_lines {
        if let Some(name) = module_name(sline) {
            module_stack.push((
                name,
                block_depth + i64::try_from(sline.matches('{').count()).unwrap_or(0),
            ));
        }
        let scope: Vec<String> = module_stack.iter().map(|(n, _)| n.clone()).collect();
        line_scopes.push(scope.clone());
        block_depth += brace_delta(sline);
        if let Some((name, ty_name)) = alias_decl(sline) {
            aliases.insert((scope.clone(), name), ty_name);
        }
        if let Some((name, kind)) = field_kind_collection(sline) {
            declared.insert((scope, name), kind);
        } else if let Some((name, ty_name)) = field_kind_any(sline) {
            declared.insert((scope, name), ty_name);
        }
        while module_stack
            .last()
            .is_some_and(|(_, open)| block_depth < *open)
        {
            module_stack.pop();
        }
    }
    ModuleTables {
        declared,
        aliases,
        line_scopes,
    }
}

/// A trait method declaration ending in `;` before any `{` has no body.
fn is_signature_only(scrubbed_lines: &[&str], idx: usize) -> bool {
    for ahead in scrubbed_lines.iter().skip(idx).take(12) {
        if ahead.contains('{') {
            return false;
        }
        if ahead.trim_end().ends_with(';') {
            return true;
        }
    }
    false
}

/// Analyse one `.rs` file: build the module-scoped declaration and alias
/// tables from the scrubbed view, then walk hashing function bodies on the
/// raw lines looking for unordered iteration.
fn scan_file(path: &std::path::Path, rel: &str) -> Result<Vec<Finding>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let lines: Vec<&str> = text.lines().collect();
    let mut findings: Vec<Finding> = Vec::new();

    // Module-scoped declared types and aliases, from the scrubbed view so
    // braces inside comments/strings cannot move scope.
    let scrubbed = rust_literals::scrub(&text);
    let scrubbed_lines: Vec<&str> = scrubbed.lines().collect();
    let ModuleTables {
        declared,
        aliases,
        line_scopes,
    } = module_tables(&scrubbed_lines);

    // Walk function bodies on the raw lines, like the shell gate, plus
    // parameter and local-binding tracking so passing `&HashMap<K, V>` or
    // building a local `HashMap` inside a hashing fn cannot slip past `self.<field>`.
    let mut inside = false;
    let mut opened_body = false;
    let mut depth = 0i64;
    let mut fname = String::new();
    let mut start = 0usize;
    let mut fn_locals: HashMap<String, String> = HashMap::new();
    for (idx, line) in lines.iter().enumerate() {
        let sline = scrubbed_lines.get(idx).copied().unwrap_or(line);
        if let Some(name) = is_hashing_fn(sline) {
            if !inside && !is_signature_only(&scrubbed_lines, idx) {
                inside = true;
                opened_body = false;
                depth = 0;
                fname = name;
                start = idx;
                fn_locals = parse_fn_params(&scrubbed_lines, idx);
            }
        }
        if !inside {
            continue;
        }
        if sline.contains('{') {
            opened_body = true;
        }
        depth += brace_delta(sline);
        if opened_body {
            if let Some((var_name, ty_seg)) = local_unordered_decl(sline, &fn_locals) {
                fn_locals.insert(var_name, ty_seg);
            }
        }
        // rustfmt splits a long `for` header across lines; join the next
        // three lines before searching (four total).
        let window = lines[idx..(idx + 4).min(lines.len())]
            .iter()
            .map(|l| l.trim())
            .collect::<Vec<_>>()
            .join(" ");
        let scope = line_scopes.get(idx).cloned().unwrap_or_default();
        let resolve_aliases = |initial: Option<String>| -> Option<String> {
            let mut kind = initial;
            let mut seen: HashSet<String> = HashSet::new();
            while let Some(current) = kind.clone() {
                if !seen.insert(current.clone()) {
                    break;
                }
                match scoped_get(&aliases, &scope, &current) {
                    Some(next) => kind = Some(next.clone()),
                    None => break,
                }
            }
            kind
        };

        let iter_target: Option<(String, Option<String>)> = iter_field(line)
            .or_else(|| iter_field(&window))
            .map(|f| {
                let raw_kind = scoped_get(&declared, &scope, &f).cloned();
                (format!("self.{f}"), resolve_aliases(raw_kind))
            })
            .or_else(|| {
                let b = iter_binding(line).or_else(|| iter_binding(&window))?;
                let raw_kind = fn_locals.get(&b).cloned();
                Some((b, resolve_aliases(raw_kind)))
            });

        if let Some((target_label, kind)) = iter_target {
            if kind.as_deref().is_some_and(|k| UNORDERED.contains(&k)) {
                let body = lines[idx..(idx + 40).min(lines.len())].join("\n");
                let body = body
                    .find("\n        }")
                    .map(|e| body[..e].to_string())
                    .unwrap_or(body);
                if has_fold(&body) && !has_own_slot_write(&body) {
                    findings.push(Finding {
                        path: rel.to_string(),
                        line: idx + 1,
                        fname: fname.clone(),
                        field: target_label,
                        kind: kind.unwrap_or_default(),
                    });
                }
            }
        }
        // A body that closed, or a signature that never opened one in time.
        if (opened_body && depth <= 0) || (!opened_body && idx > start + 12) {
            inside = false;
            fn_locals.clear();
        }
    }
    Ok(findings)
}

/// # Errors
///
/// Returns a finding per hashing function iterating an unordered collection.
pub fn run(root: &Path) -> Result<String, String> {
    let (findings, scanned) = collect_findings(root)?;
    if scanned == 0 {
        return Err(String::from(
            "FAIL: no .rs file was scanned - wrong root, the gate would be vacuous",
        ));
    }

    if findings.is_empty() {
        return Ok(format!(
            "Consensus-map ordering OK: every collection hashed into a commitment is ordered ({scanned} files scanned)."
        ));
    }
    let mut msg = String::from("FAIL: a hashing function iterates an unordered collection:\n");
    for f in &findings {
        writeln!(
            msg,
            "  {}:{}  fn {}() iterates {}: {}<..>",
            f.path, f.line, f.fname, f.field, f.kind
        )
        .expect("writing to a String cannot fail");
    }
    msg.push_str(
        "\nHashMap/HashSet iteration order comes from a per-process random seed, so\n\
         two honest nodes with identical state produce different digests. Use\n\
         BTreeMap/BTreeSet, or collect and sort before hashing.",
    );
    Err(msg)
}

fn scratch_dir() -> Result<std::path::PathBuf, String> {
    let dir = crate::gates::rust_literals::exclusive_scratch_dir("budlum-gates-consensus-map")?;
    Ok(dir)
}

/// Run the gate on a single-fixture tree and return whether it passed.
fn fixture_passes(dir: &std::path::Path, src: &str) -> Result<bool, String> {
    std::fs::write(dir.join("src/ok.rs"), src).map_err(|e| e.to_string())?;
    Ok(run(dir).is_ok())
}

/// Canaries for aliases and module scope: every alias shape, shadowing and
/// stray braces in comments, strings and char literals.
fn alias_and_scope_canaries(dir: &Path, failures: &mut Vec<String>) -> Result<(), String> {
    // Lowercase alias.
    let lower_alias = "type entries = HashMap<u64, u64>;\npub struct Registry {\n    rows: entries,\n}\nimpl Registry {\n    pub fn root(&self) -> [u8; 32] {\n        let mut hasher = Sha256::new();\n        for (k, v) in &self.rows {\n            hasher.update(k.to_le_bytes());\n            hasher.update(v.to_le_bytes());\n        }\n        hasher.finalize().into()\n    }\n}\n";
    if fixture_passes(dir, lower_alias)? {
        failures.push(String::from(
            "a lowercase alias hiding a hashed HashMap was accepted",
        ));
    }

    // Generic alias.
    let generic_alias = "type Entries<K, V> = HashMap<K, V>;\npub struct Registry {\n    rows: Entries<u64, u64>,\n}\nimpl Registry {\n    pub fn root(&self) -> [u8; 32] {\n        let mut hasher = Sha256::new();\n        for (k, v) in &self.rows {\n            hasher.update(k.to_le_bytes());\n            hasher.update(v.to_le_bytes());\n        }\n        hasher.finalize().into()\n    }\n}\n";
    if fixture_passes(dir, generic_alias)? {
        failures.push(String::from(
            "a generic alias hiding a hashed HashMap was accepted",
        ));
    }

    // Nested generic application.
    let nested_generic = "type Entries<K, V> = HashMap<K, V>;\npub struct Registry {\n    rows: Entries<HashMap<u64, u64>, u64>,\n}\nimpl Registry {\n    pub fn root(&self) -> [u8; 32] {\n        let mut hasher = Sha256::new();\n        for (k, v) in &self.rows {\n            hasher.update(k.to_le_bytes());\n            hasher.update(v.to_le_bytes());\n        }\n        hasher.finalize().into()\n    }\n}\n";
    if fixture_passes(dir, nested_generic)? {
        failures.push(String::from(
            "a nested generic alias hiding a hashed HashMap was accepted",
        ));
    }

    // Path-qualified alias use.
    let path_qualified = "type entries = HashMap<u64, u64>;\npub struct Registry {\n    rows: super::entries,\n}\nimpl Registry {\n    pub fn root(&self) -> [u8; 32] {\n        let mut hasher = Sha256::new();\n        for (k, v) in &self.rows {\n            hasher.update(k.to_le_bytes());\n            hasher.update(v.to_le_bytes());\n        }\n        hasher.finalize().into()\n    }\n}\n";
    if fixture_passes(dir, path_qualified)? {
        failures.push(String::from(
            "a path-qualified alias hiding a hashed HashMap was accepted",
        ));
    }

    // Path-qualified visibility.
    let vis_qualified = "pub(in crate::m) type entries = HashMap<u64, u64>;\npub struct Registry {\n    rows: entries,\n}\nimpl Registry {\n    pub fn root(&self) -> [u8; 32] {\n        let mut hasher = Sha256::new();\n        for (k, v) in &self.rows {\n            hasher.update(k.to_le_bytes());\n            hasher.update(v.to_le_bytes());\n        }\n        hasher.finalize().into()\n    }\n}\n";
    if fixture_passes(dir, vis_qualified)? {
        failures.push(String::from(
            "a visibility-qualified alias hiding a hashed HashMap was accepted",
        ));
    }

    // Shadowed alias inside a module must not be masked by a safe outer one.
    let shadowed = "use std::collections::{BTreeMap, HashMap};\nuse sha2::{Digest, Sha256};\n\ntype Entries = BTreeMap<u64, u64>;\n\npub(crate) mod attacker {\n    use super::*;\n    type Entries = HashMap<u64, u64>;\n    pub struct Registry {\n        rows: Entries,\n    }\n    impl Registry {\n        pub fn root(&self) -> [u8; 32] {\n            let mut hasher = Sha256::new();\n            for (k, v) in &self.rows {\n                hasher.update(k.to_le_bytes());\n                hasher.update(v.to_le_bytes());\n            }\n            hasher.finalize().into()\n        }\n    }\n}\n";
    if fixture_passes(dir, shadowed)? {
        failures.push(String::from(
            "an inner module shadowing an outer alias was accepted",
        ));
    }

    // A stray `}` in a comment or string must not pop the module scope.
    let comment_brace = "use std::collections::{BTreeMap, HashMap};\nuse sha2::{Digest, Sha256};\n\ntype Entries = BTreeMap<u64, u64>;\n\npub(crate) mod attacker {\n    use super::*;\n    type Entries = HashMap<u64, u64>;\n    pub struct Registry {\n        rows: Entries,\n        // }  this brace is inside a comment\n    }\n    impl Registry {\n        pub fn root(&self) -> [u8; 32] {\n            let marker = \"}\";  // and this one inside a string\n            let mut hasher = Sha256::new();\n            for (k, v) in &self.rows {\n                hasher.update(k.to_le_bytes());\n                hasher.update(v.to_le_bytes());\n            }\n            hasher.finalize().into()\n        }\n    }\n}\n";
    if fixture_passes(dir, comment_brace)? {
        failures.push(String::from(
            "comment/string braces popping module scope early was accepted",
        ));
    }

    // A `}` inside a char literal must not pop the module scope.
    let char_brace = "use std::collections::{BTreeMap, HashMap};\nuse sha2::{Digest, Sha256};\n\ntype Entries = BTreeMap<u64, u64>;\n\npub(crate) mod attacker {\n    use super::*;\n    const CLOSER: char = '}';\n    type Entries = HashMap<u64, u64>;\n    pub struct Registry {\n        rows: Entries,\n    }\n    impl Registry {\n        pub fn root(&self) -> [u8; 32] {\n            let mut hasher = Sha256::new();\n            for (k, v) in &self.rows {\n                hasher.update(k.to_le_bytes());\n                hasher.update(v.to_le_bytes());\n            }\n            hasher.finalize().into()\n        }\n    }\n}\n";
    if fixture_passes(dir, char_brace)? {
        failures.push(String::from(
            "a char literal brace popping module scope early was accepted",
        ));
    }
    Ok(())
}

/// # Errors
///
/// Returns a finding when a `HashMap` hashed into a root passes, or when an
/// ordered or order-independent loop fails.
pub fn self_test() -> Result<String, String> {
    let dir = scratch_dir()?;
    std::fs::create_dir_all(dir.join("src")).map_err(|e| e.to_string())?;
    let mut failures: Vec<String> = Vec::new();

    let ordered = "pub struct Registry {\n    entries: BTreeMap<u64, u64>,\n}\nimpl Registry {\n    pub fn root(&self) -> [u8; 32] {\n        let mut hasher = Sha256::new();\n        for entry in self.entries.values() {\n            hasher.update(entry.to_le_bytes());\n        }\n        hasher.finalize().into()\n    }\n}\n";
    if !fixture_passes(&dir, ordered)? {
        failures.push(String::from("ordered tree rejected"));
    }

    let hashed = ordered.replace("BTreeMap<u64, u64>", "HashMap<u64, u64>");
    if fixture_passes(&dir, &hashed)? {
        failures.push(String::from("a HashMap hashed into a root was accepted"));
    }

    // The same HashMap outside a hashing function is fine.
    let non_hashing = "pub struct Registry {\n    entries: HashMap<u64, u64>,\n}\nimpl Registry {\n    pub fn total(&self) -> u64 {\n        let mut sum = 0;\n        for entry in self.entries.values() {\n            sum += entry;\n        }\n        sum\n    }\n}\n";
    if !fixture_passes(&dir, non_hashing)? {
        failures.push(String::from(
            "a HashMap that never reaches a digest was flagged",
        ));
    }

    // Tuple destructuring, the shape almost every map walk uses.
    let tuple_walk = "pub struct Registry {\n    entries: HashMap<u64, u64>,\n}\nimpl Registry {\n    pub fn root(&self) -> [u8; 32] {\n        let mut hasher = Sha256::new();\n        for (k, v) in &self.entries {\n            hasher.update(k.to_le_bytes());\n            hasher.update(v.to_le_bytes());\n        }\n        hasher.finalize().into()\n    }\n}\n";
    if fixture_passes(&dir, tuple_walk)? {
        failures.push(String::from(
            "a HashMap walked as (key, value) pairs was accepted",
        ));
    }

    alias_and_scope_canaries(&dir, &mut failures)?;

    // The same shape wrapped across lines by the formatter.
    let wrapped = "pub struct Registry {\n    entries: HashMap<u64, u64>,\n}\nimpl Registry {\n    pub fn root(&self) -> [u8; 32] {\n        let mut hasher = Sha256::new();\n        for (k, v) in self\n            .entries\n            .iter()\n        {\n            hasher.update(k.to_le_bytes());\n            hasher.update(v.to_le_bytes());\n        }\n        hasher.finalize().into()\n    }\n}\n";
    if fixture_passes(&dir, wrapped)? {
        failures.push(String::from("a wrapped HashMap iterator was accepted"));
    }

    // A loop that writes each entry to its own slot is order-independent.
    let own_slot = "pub struct Registry {\n    dirty: HashSet<u64>,\n    leaves: Vec<[u8; 32]>,\n}\nimpl Registry {\n    pub fn calculate_state_root(&mut self) -> [u8; 32] {\n        for key in &self.dirty {\n            let pos = *key as usize;\n            let mut h = Sha256::new();\n            h.update(key.to_le_bytes());\n            self.leaves[pos] = h.finalize().into();\n        }\n        self.leaves[0]\n    }\n}\n";
    if !fixture_passes(&dir, own_slot)? {
        failures.push(String::from(
            "a loop that writes each entry to its own slot was flagged",
        ));
    }

    // Parameter bypass: passing `&HashMap<K, V>` (or an aliased map) as an
    // argument to a hashing function instead of reading `self.<field>` must fail.
    let param_hashmap = "use std::collections::HashMap;\npub fn compute_hash(entries: &HashMap<u64, u64>) -> [u8; 32] {\n    let mut hasher = Sha256::new();\n    for (k, v) in entries {\n        hasher.update(k.to_le_bytes());\n        hasher.update(v.to_le_bytes());\n    }\n    hasher.finalize().into()\n}\n";
    if fixture_passes(&dir, param_hashmap)? {
        failures.push(String::from(
            "a &HashMap parameter iterated inside compute_hash was accepted",
        ));
    }

    // Aliased parameter bypass wrapped across lines.
    let param_alias = "type Entries<K, V> = FxHashMap<K, V>;\npub fn digest<'a>(\n    rows: &'a Entries<u64, u64>,\n) -> [u8; 32] {\n    let mut hasher = Sha256::new();\n    for v in rows.values() {\n        hasher.update(v.to_le_bytes());\n    }\n    hasher.finalize().into()\n}\n";
    if fixture_passes(&dir, param_alias)? {
        failures.push(String::from(
            "an aliased FxHashMap parameter iterated inside digest was accepted",
        ));
    }

    // Local HashMap constructed inside a hashing function and folded into digest.
    let local_hashmap = "pub fn state_root(items: &[(u64, u64)]) -> [u8; 32] {\n    let mut m = HashMap::new();\n    for (k, v) in items { m.insert(*k, *v); }\n    let mut hasher = Sha256::new();\n    for (k, v) in &m {\n        hasher.update(k.to_le_bytes());\n        hasher.update(v.to_le_bytes());\n    }\n    hasher.finalize().into()\n}\n";
    if fixture_passes(&dir, local_hashmap)? {
        failures.push(String::from(
            "a local HashMap iterated inside state_root was accepted",
        ));
    }

    // Ordered `&BTreeMap` parameter must pass cleanly.
    let param_btreemap = "use std::collections::BTreeMap;\npub fn compute_hash(entries: &BTreeMap<u64, u64>) -> [u8; 32] {\n    let mut hasher = Sha256::new();\n    for (k, v) in entries {\n        hasher.update(k.to_le_bytes());\n        hasher.update(v.to_le_bytes());\n    }\n    hasher.finalize().into()\n}\n";
    if !fixture_passes(&dir, param_btreemap)? {
        failures.push(String::from("an ordered &BTreeMap parameter was flagged"));
    }

    let _ = std::fs::remove_dir_all(&dir);
    if failures.is_empty() {
        Ok(String::from(
            "Consensus-map ordering self-test OK: a hashed HashMap, one walked as \
             (key, value) pairs, one wrapped across lines, one hidden behind a \
             lowercase alias, one behind a generic alias, one behind a nested \
             generic application, one behind a path-qualified alias use, one \
             behind a visibility-qualified alias, one behind a path-qualified \
             visibility, one shadowed inside a module, one whose scope is \
             protected from comment/string braces, one protected from a \
             char-literal brace, a &HashMap parameter, an aliased FxHashMap \
             parameter and a local HashMap are all rejected; an ordered map, an \
             ordered &BTreeMap parameter, a non-hashing HashMap and a \
             write-to-own-slot loop all pass.",
        ))
    } else {
        Err(failures.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashing_fn_names_are_recognised() {
        assert_eq!(
            is_hashing_fn("    pub fn root(&self) -> [u8; 32] {"),
            Some("root".into())
        );
        assert_eq!(
            is_hashing_fn("    pub(crate) fn calculate_state_root(&mut self)"),
            Some("calculate_state_root".into())
        );
        assert_eq!(is_hashing_fn("    fn rooted(&self) {}"), None);
        assert_eq!(is_hashing_fn("    fn total(&self) {}"), None);
    }

    #[test]
    fn iter_field_matches_the_shell_shapes() {
        assert_eq!(
            iter_field("for (k, v) in &self.rows {"),
            Some("rows".into())
        );
        assert_eq!(
            iter_field("for entry in self.entries.values() {"),
            Some("entries".into())
        );
        assert_eq!(
            iter_field("for (k, v) in self .entries .iter() {"),
            Some("entries".into())
        );
        assert_eq!(iter_field("for x in self.rows"), None);
        assert_eq!(iter_field("for x in self.rows &&"), Some("rows".into()));
    }

    #[test]
    fn alias_chain_resolves_to_collection() {
        let mut aliases: HashMap<(Vec<String>, String), String> = HashMap::new();
        aliases.insert((vec![], "Entries".into()), "HashMap".into());
        let scope: Vec<String> = Vec::new();
        let kind = scoped_get(&aliases, &scope, "Entries").cloned();
        assert_eq!(kind.as_deref(), Some("HashMap"));
        // scope lookup falls back to the crate root
        let scope = vec!["attacker".to_string()];
        assert_eq!(
            scoped_get(&aliases, &scope, "Entries").cloned().as_deref(),
            Some("HashMap")
        );
    }

    #[test]
    fn fold_detection_matches_the_shell_regexes() {
        assert!(has_fold("    hasher.update(x);"));
        assert!(has_fold("    self.leaves.push(x);"));
        assert!(has_fold("    sum += entry;"));
        assert!(has_fold("    sum = sum + entry;"));
        assert!(!has_fold("    let x = 1;"));
        assert!(has_own_slot_write("    self.leaves[pos] = h.finalize();"));
        assert!(!has_own_slot_write("    let x = y;"));
    }
}

#[cfg(test)]
mod iteration_tests {
    use super::*;

    #[test]
    fn chained_adaptors_and_into_iter_are_iteration() {
        assert_eq!(
            iter_field("for x in self.entries.iter().filter(|e| e.ok()) {").as_deref(),
            Some("entries")
        );
        assert_eq!(
            iter_field("for x in self.entries.into_iter() {").as_deref(),
            Some("entries")
        );
        assert_eq!(
            iter_field("for x in self.entries.values_mut() {").as_deref(),
            Some("entries")
        );
    }

    #[test]
    fn more_hashing_names_and_folds_are_seen() {
        assert!(is_hashing_fn("pub fn merkle_root(&self) -> H {").is_some());
        assert!(is_hashing_fn("pub fn commitment(&self) -> H {").is_some());
        assert!(has_fold("h.absorb(x);"));
        assert!(has_fold("h.extend(x);"));
        assert!(has_fold("w.write(x);"));
    }

    #[test]
    fn empty_root_and_target_named_parent_are_handled() {
        let base =
            std::env::temp_dir().join(format!("maps-target-{}/target/x", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        assert!(run(&base).is_err());
        std::fs::write(base.join("a.rs"), "fn a() {}\n").unwrap();
        let out = run(&base);
        std::fs::remove_dir_all(base.parent().unwrap().parent().unwrap()).unwrap();
        assert!(out.is_ok());
    }
}
