//! Bounded state tables must carry an owner share or a deposit.
//!
//! A `MAX_*` ceiling on a table that transactions grow is a global pool: the
//! first account that fills it locks everyone else out until the rows expire,
//! and a dust-priced row makes that filling free. The rule in this tree is
//! that every such table also bounds what one owner may hold (`*_PER_*`,
//! `per_owner`, `sender_rows`, ...) or prices the row with a deposit, an
//! escrow or a bond, so that saturating the pool costs the attacker capital
//! and never shuts a stranger out. The global ceiling stays as the last line
//! of defence, not the budget.
//!
//! The scan is syntactic and deliberately coarse. A production file is a table
//! file when it declares a `const MAX_*: usize` of at least [`MIN_CEILING`],
//! whatever its visibility, that does not end in a unit of size, when one of
//! its types holds a map or a set, and when it inserts into one. It passes when
//! it names an owner share or a deposit, or when it evicts: a table that drops
//! its oldest row turns nobody away. Tables that are not transaction-grown state
//! (node-local buffers, per-proof size bounds, protocol-written rows) are
//! listed in `.github/bounded-state-tables-baseline.txt`, each with a reason.
//! The baseline is a ratchet: a file outside it fails, a listed file that no
//! longer looks like an unshared table fails until its line is removed, and a
//! line without a reason fails. The list only shrinks.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

/// Baseline of table files that are not owner-shared on purpose.
pub const BASELINE: &str = ".github/bounded-state-tables-baseline.txt";

/// Ceilings below this are per-message size bounds, not pools.
const MIN_CEILING: u64 = 1_000;

/// The unit at the end of a ceiling on how large one thing may be. Such a
/// ceiling counts no rows.
const SIZE_UNITS: &[&str] = &["_BYTES", "_WORDS", "_LEN", "_SIDE", "_PAGES"];

/// A scan that saw fewer production files than this is vacuous.
const VACUITY_FLOOR: usize = 100;

/// Tokens that show the file bounds what one owner may hold.
const OWNER_SHARE_TOKENS: &[&str] = &[
    "per_owner",
    "per_sender",
    "per_account",
    "per_seller",
    "per_subject",
    "per_issuer",
    "per_operator",
    "per_peer",
    "per_domain",
    "per_address",
    "per_controller",
    "per_opener",
    "owner_rows",
    "sender_rows",
    "account_rows",
    "seller_rows",
    "owner_live",
    "sender_live",
    "seller_live",
    "owner_count",
    "sender_count",
    "account_count",
    "for_owner",
    "by_owner",
    "for_sender",
];

/// Who a `*_PER_*` ceiling may bound to count as an owner share. A ceiling per
/// folder or per vertex bounds the row, not who opens rows: `MAX_FOLDERS` once
/// passed this gate on the strength of `MAX_MEMBERS_PER_FOLDER`.
const OWNER_WORDS: &[&str] = &[
    "OWNER",
    "SENDER",
    "SELLER",
    "ACCOUNT",
    "SUBJECT",
    "ISSUER",
    "OPERATOR",
    "PEER",
    "DOMAIN",
    "ADDRESS",
    "CONTROLLER",
    "OPENER",
    "DEVELOPER",
    "CREATOR",
    "PROVER",
    "CLAIMER",
    "MIGRATOR",
    "SOURCE",
    "VALIDATOR",
];

/// A constant named `*_PER_<owner word>`.
fn has_owner_ceiling(body: &str) -> bool {
    body.split("_PER_").skip(1).any(|rest| {
        let word: String = rest.chars().take_while(char::is_ascii_uppercase).collect();
        OWNER_WORDS.contains(&word.as_str())
    })
}

/// Tokens that show the row is priced.
const DEPOSIT_TOKENS: &[&str] = &[
    "SharedPool",
    "deposit",
    "escrow",
    "bond_atoms",
    "prover_bond",
];

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() {
            // Integration-style unit test trees are not production state, and
            // no program under `bin` holds any.
            if name != "tests" && name != "bin" {
                walk(&path, out);
            }
        } else if kind.is_file() && name != "tests.rs" && is_rust_source(&path) {
            out.push(path);
        }
    }
}

fn is_rust_source(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
}

/// The production half of a file: everything before its first test module.
///
/// A test-only item in the middle of a file is not the end of it: cut there,
/// every table declared below such an item would go unread.
fn production_body(text: &str) -> &str {
    ["#[cfg(test)]\nmod ", "#[cfg(test)]\npub(crate) mod "]
        .iter()
        .filter_map(|opening| text.find(opening))
        .min()
        .map_or(text, |at| &text[..at])
}

/// `const MAX_X: usize = 65_536;` on one line with any visibility, with the
/// literal parsed. How far a constant is visible says nothing about the table
/// it bounds.
fn declared_ceilings(body: &str) -> Vec<u64> {
    let mut out = Vec::new();
    for line in body.lines() {
        let line = line.trim_start();
        let item = match line.strip_prefix("pub") {
            Some(rest) => match rest.strip_prefix('(').and_then(|r| r.split_once(')')) {
                Some((_, rest)) => rest.trim_start(),
                None => rest.trim_start(),
            },
            None => line,
        };
        let Some(rest) = item.strip_prefix("const MAX_") else {
            continue;
        };
        let Some(colon) = rest.find(':') else {
            continue;
        };
        if SIZE_UNITS.iter().any(|unit| rest[..colon].ends_with(unit)) {
            continue;
        }
        let after = rest[colon + 1..].trim_start();
        let Some(after) = after.strip_prefix("usize") else {
            continue;
        };
        let after = after.trim_start();
        let Some(after) = after.strip_prefix('=') else {
            continue;
        };
        let literal: String = after
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '_')
            .filter(|c| *c != '_')
            .collect();
        if let Ok(value) = literal.parse::<u64>() {
            out.push(value);
        }
    }
    out
}

/// `bond` as a word, not `bonded_anchor` or `unbonding`.
fn has_word_bond(body: &str) -> bool {
    let bytes = body.as_bytes();
    let mut from = 0usize;
    while let Some(offset) = body[from..].find("bond") {
        let start = from + offset;
        let end = start + 4;
        let before_ok =
            start == 0 || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        let after_ok =
            end >= bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if before_ok && after_ok {
            return true;
        }
        from = start + 1;
    }
    false
}

/// Whether a type of the file holds a map or a set. A collection that only
/// lives inside a function is gone when the function returns.
fn holds_a_table(body: &str) -> bool {
    const TABLES: &[&str] = &["BTreeMap<", "BTreeSet<", "HashMap<", "HashSet<"];
    let mut in_type = false;
    for line in body.lines() {
        if line.starts_with('}') {
            in_type = false;
        } else if line.contains("struct ") && line.ends_with('{') {
            in_type = true;
        } else if in_type
            && !line.trim_start().starts_with("//")
            && TABLES.iter().any(|table| line.contains(table))
        {
            return true;
        }
    }
    false
}

/// Whether the file takes the oldest row out of a collection.
fn evicts(body: &str) -> bool {
    ["pop_front()", "pop_first()", "remove(0)", "evict"]
        .iter()
        .any(|token| {
            body.lines()
                .any(|line| !line.trim_start().starts_with("//") && line.contains(token))
        })
}

fn is_unshared_table(body: &str) -> bool {
    let is_pool = declared_ceilings(body).iter().any(|v| *v >= MIN_CEILING);
    if !is_pool || !body.contains(".insert(") || !holds_a_table(body) || evicts(body) {
        return false;
    }
    let shared = has_owner_ceiling(body) || OWNER_SHARE_TOKENS.iter().any(|t| body.contains(t));
    let priced = DEPOSIT_TOKENS.iter().any(|t| body.contains(t)) || has_word_bond(body);
    !(shared || priced)
}

/// Files under `src/` that look like unshared, unpriced pools, as repo-relative
/// paths, plus the number of production files scanned.
fn offenders(root: &Path) -> (Vec<String>, usize) {
    let mut files = Vec::new();
    walk(&root.join("src"), &mut files);
    let mut out = Vec::new();
    let mut scanned = 0usize;
    for path in files {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        scanned += 1;
        if is_unshared_table(production_body(&text)) {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push(rel);
        }
    }
    (out, scanned)
}

/// `path reason...` per line; a path without a reason is an error.
fn baseline(root: &Path) -> Result<BTreeMap<String, String>, String> {
    let text = fs::read_to_string(root.join(BASELINE)).unwrap_or_default();
    let mut out = BTreeMap::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (path, reason) = match line.split_once(char::is_whitespace) {
            Some((p, r)) => (p.trim(), r.trim()),
            None => (line, ""),
        };
        if reason.is_empty() {
            return Err(format!(
                "FAIL: {BASELINE}:{}: `{path}` carries no reason; every baseline line says why the table needs no owner share",
                idx + 1
            ));
        }
        out.insert(path.to_string(), reason.to_string());
    }
    Ok(out)
}

/// Run the gate.
///
/// # Errors
///
/// A finding: a new unshared table, a stale baseline line, a baseline line
/// without a reason, or a vacuous scan.
pub fn run(root: &Path) -> Result<String, String> {
    let (found, scanned) = offenders(root);
    if scanned < VACUITY_FLOOR {
        return Err(format!(
            "only {scanned} production files scanned under {}; the gate would be vacuous",
            root.join("src").display()
        ));
    }
    let allowed = baseline(root)?;
    let mut new = String::new();
    for file in &found {
        if !allowed.contains_key(file) {
            let _ = writeln!(new, "  {file}");
        }
    }
    let mut stale = String::new();
    for file in allowed.keys() {
        if !found.contains(file) {
            let _ = writeln!(stale, "  {file}");
        }
    }
    if !new.is_empty() {
        return Err(format!(
            "FAIL: bounded state tables with no owner share and no deposit, outside the baseline:\n{new}\n  \
             A global MAX_* ceiling is the last line of defence, not the budget: bound what one owner may hold \
             (a *_PER_* ceiling counted after the expiry sweep) or price the row (deposit, escrow, bond). \
             If the table is not transaction-grown state, list it in {BASELINE} with the reason."
        ));
    }
    if !stale.is_empty() {
        return Err(format!(
            "FAIL: these baseline files no longer look like unshared tables; remove their lines from {BASELINE}:\n{stale}"
        ));
    }
    Ok(format!(
        "bounded state tables OK: {scanned} production files scanned, {} table file(s) on the shrinking baseline with a reason, none elsewhere",
        allowed.len()
    ))
}

/// A file whose one table stands under the ceilings of `head`.
fn pool(head: &str) -> String {
    format!(
        "{head}\nstruct Table {{\n    rows: BTreeMap<u8, u8>,\n}}\nfn add(t: &mut Table) {{ t.rows.insert(1, 1); }}\n"
    )
}

/// Files the gate has nothing against: a shared table, a priced one, one below
/// the ceiling the gate starts at, a byte bound, and a test's own table.
const CLEAN: &[(&str, &str)] = &[
    (
        "src/shared.rs",
        "pub const MAX_ROWS: usize = 10_000;\npub const MAX_ROWS_PER_OWNER: usize = 16;",
    ),
    (
        "src/priced.rs",
        "pub const MAX_ROWS: usize = 10_000;\n// escrow locks max_fee",
    ),
    ("src/small.rs", "pub const MAX_BYTES: usize = 512;"),
    ("src/page.rs", "pub const MAX_PAGE_BYTES: usize = 10_000;"),
    ("src/tests/pool.rs", "pub const MAX_ROWS: usize = 10_000;"),
];

/// The canary.
///
/// # Errors
///
/// When the gate does not behave on its fixtures.
pub fn self_test() -> Result<String, String> {
    let dir = crate::gates::rust_literals::exclusive_scratch_dir("budlum-gates-bounded-tables")?;
    let result = (|| {
        let put = |rel: &str, body: &str| -> Result<(), String> {
            let p = dir.join(rel);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            fs::write(&p, body).map_err(|e| e.to_string())
        };
        for i in 0..VACUITY_FLOOR {
            put(&format!("src/filler_{i}.rs"), "pub fn f() {}\n")?;
        }
        for (name, head) in CLEAN {
            put(name, &pool(head))?;
        }
        put(
            "src/ring.rs",
            &pool("const MAX_ROWS: usize = 10_000;")
                .replace("t.rows.insert", "t.rows.pop_first(); t.rows.insert"),
        )?;
        put(
            "src/local.rs",
            "const MAX_ROWS: usize = 10_000;\nfn distinct() { let mut m = BTreeSet::new(); m.insert(1); }\n",
        )?;
        put(BASELINE, "# none\n")?;
        run(&dir).map_err(|e| format!("canary: a clean tree failed: {e}"))?;
        put(
            "src/pool.rs",
            &(pool("pub const MAX_ROWS: usize = 10_000;")
                + "#[cfg(test)]\nmod tests { const MAX_ROWS_PER_OWNER: usize = 1; }\n"),
        )?;
        if run(&dir).is_ok() {
            return Err(String::from("canary: an unshared pool passed"));
        }
        for visibility in ["", "pub(crate) ", "pub(super) "] {
            put(
                "src/pool.rs",
                &pool(&format!("{visibility}const MAX_ROWS: usize = 10_000;")),
            )?;
            if run(&dir).is_ok() {
                return Err(format!(
                    "canary: a pool behind a `{visibility}const` ceiling passed"
                ));
            }
        }
        put(
            "src/pool.rs",
            &pool(
                "pub const MAX_ROWS: usize = 10_000;\npub const MAX_MEMBERS_PER_ROW: usize = 16;",
            ),
        )?;
        if run(&dir).is_ok() {
            return Err(String::from(
                "canary: a ceiling on what one row holds passed as an owner share",
            ));
        }
        put(BASELINE, "src/pool.rs\n")?;
        if run(&dir).is_ok() {
            return Err(String::from(
                "canary: a baseline line without a reason passed",
            ));
        }
        put(
            BASELINE,
            "src/pool.rs  node-local buffer, not transaction-grown state\n",
        )?;
        run(&dir).map_err(|e| format!("canary: a baselined pool failed: {e}"))?;
        put(
            "src/pool.rs",
            &pool("pub const MAX_ROWS: usize = 10_000;\npub const MAX_ROWS_PER_OWNER: usize = 16;"),
        )?;
        if run(&dir).is_ok() {
            return Err(String::from("canary: a stale baseline line passed"));
        }
        let tiny = dir.join("tiny");
        fs::create_dir_all(tiny.join("src")).map_err(|e| e.to_string())?;
        fs::write(tiny.join("src/one.rs"), "pub fn f() {}\n").map_err(|e| e.to_string())?;
        if run(&tiny).is_ok() {
            return Err(String::from(
                "canary: a near-empty tree passed; the vacuity floor is not working",
            ));
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&dir);
    result?;
    Ok(String::from(
        "bounded-state-tables canary OK: an unshared pool failed whatever the visibility of its ceiling, a shared one, a priced one and an evicting one passed, a reasonless and a stale baseline line failed, the vacuity floor fired.",
    ))
}
