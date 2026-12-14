//! The module contract: every leaf of the Module Root Tree answers the same
//! six questions, and every answer is checked against the tree.
//!
//! `.quality/module-contract.toml` holds one row per leaf. For each row the
//! gate checks that:
//!
//! 1. the state is a public field of `AccountState`, and the Module Root
//!    Tree reads it (`self.<field>` in `fn module_tree`);
//! 2. the tag is a leaf the tree inserts, and no leaf goes without a row;
//! 3. every door is a `TransactionType` variant matched in the executor, and
//!    a module without a door names what writes it (`written_by`);
//! 4. the finality answer is one the protocol knows;
//! 5. the large data answer is B.U.D. or none (`no-private-blob-store`
//!    refuses a store of its own);
//! 6. the phase is the chain itself (`base`) or a row of the launch matrix.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

const CONTRACT: &str = ".quality/module-contract.toml";
const ACCOUNT: &str = "src/core/account.rs";
const TRANSACTION: &str = "src/core/transaction.rs";
const EXECUTOR: &str = "src/execution/executor.rs";
const MATRIX: &str = ".quality/testnet-feature-matrix.toml";

const FINALITY: &[&str] = &["in_block", "final", "final_dual_family"];
const DATA: &[&str] = &["bud", "none"];

struct Row {
    tag: String,
    state: String,
    doors: Vec<String>,
    written_by: Option<String>,
    finality: String,
    data: String,
    phase: String,
}

fn read(root: &Path, rel: &str) -> Result<String, String> {
    std::fs::read_to_string(root.join(rel)).map_err(|e| format!("FAIL: cannot read {rel}: {e}"))
}

fn text_field(row: &toml::Table, key: &str, at: usize) -> Result<String, String> {
    row.get(key)
        .and_then(toml::Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| format!("FAIL: {CONTRACT}: module row {at} has no `{key}` string"))
}

fn load_contract(text: &str) -> Result<Vec<Row>, String> {
    let table: toml::Table =
        toml::from_str(text).map_err(|e| format!("FAIL: {CONTRACT} does not parse: {e}"))?;
    let modules = table
        .get("module")
        .and_then(toml::Value::as_array)
        .ok_or_else(|| format!("FAIL: {CONTRACT} has no [[module]] rows"))?;
    let mut rows = Vec::new();
    for (at, value) in modules.iter().enumerate() {
        let row = value
            .as_table()
            .ok_or_else(|| format!("FAIL: {CONTRACT}: module row {at} is not a table"))?;
        let doors = row
            .get("doors")
            .and_then(toml::Value::as_array)
            .ok_or_else(|| format!("FAIL: {CONTRACT}: module row {at} has no `doors` list"))?
            .iter()
            .map(|d| {
                d.as_str().map(str::to_string).ok_or_else(|| {
                    format!("FAIL: {CONTRACT}: module row {at} has a door that is not a string")
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        rows.push(Row {
            tag: text_field(row, "tag", at)?,
            state: text_field(row, "state", at)?,
            doors,
            written_by: row
                .get("written_by")
                .and_then(toml::Value::as_str)
                .map(str::to_string),
            finality: text_field(row, "finality", at)?,
            data: text_field(row, "data", at)?,
            phase: text_field(row, "phase", at)?,
        });
    }
    Ok(rows)
}

/// The body of `pub fn module_tree(&self)`: from its signature to the first
/// line that closes it at the method's indentation.
fn module_tree_body(account: &str) -> Option<String> {
    let start = account.find("pub fn module_tree(&self)")?;
    let rest = account.get(start..)?;
    let end = rest.find("\n    }\n").map_or(rest.len(), |e| e + 7);
    rest.get(..end).map(str::to_string)
}

/// The tags `tree.insert(` names: a string literal, or a constant whose
/// `pub const NAME: &str = "..."` the tree's crate holds.
fn leaf_tags(root: &Path, body: &str) -> BTreeSet<String> {
    let mut tags = BTreeSet::new();
    for piece in body.split("tree.insert(").skip(1) {
        let arg = piece.trim_start();
        if let Some(lit) = arg.strip_prefix('"') {
            if let Some(end) = lit.find('"') {
                if let Some(tag) = lit.get(..end) {
                    tags.insert(tag.to_string());
                }
            }
            continue;
        }
        let path: String = arg
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == ':')
            .collect();
        if let Some(tag) = resolve_const(root, &path) {
            tags.insert(tag);
        }
    }
    tags
}

/// `crate::a::b::NAME` -> the string value of `pub const NAME: &str` in
/// `src/a/b.rs` or `src/a/b/mod.rs`.
fn resolve_const(root: &Path, path: &str) -> Option<String> {
    let mut parts: Vec<&str> = path.split("::").collect();
    let name = parts.pop()?;
    if parts.first() != Some(&"crate") {
        return None;
    }
    let module = parts.get(1..)?.join("/");
    let file = [format!("src/{module}.rs"), format!("src/{module}/mod.rs")]
        .into_iter()
        .find_map(|f| std::fs::read_to_string(root.join(f)).ok())?;
    let marker = format!("pub const {name}: &str = \"");
    let at = file.find(&marker)?;
    let value = file.get(at + marker.len()..)?;
    value
        .find('"')
        .and_then(|end| value.get(..end))
        .map(str::to_string)
}

/// The public fields of `pub struct AccountState`.
fn account_fields(account: &str) -> BTreeSet<String> {
    let Some(start) = account.find("pub struct AccountState {") else {
        return BTreeSet::new();
    };
    let body = account.get(start..).unwrap_or_default();
    let end = body.find("\n}\n").unwrap_or(body.len());
    body.get(..end)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.trim().strip_prefix("pub "))
        .filter_map(|l| l.split_once(':'))
        .map(|(name, _)| name.trim().to_string())
        .filter(|name| name.chars().all(|c| c.is_ascii_lowercase() || c == '_'))
        .collect()
}

/// The variants of `pub enum TransactionType`.
fn transaction_variants(transaction: &str) -> BTreeSet<String> {
    let Some(start) = transaction.find("pub enum TransactionType {") else {
        return BTreeSet::new();
    };
    let body = transaction.get(start..).unwrap_or_default();
    let end = body.find("\n}\n").unwrap_or(body.len());
    body.get(..end)
        .unwrap_or_default()
        .lines()
        .filter(|l| l.starts_with("    ") && !l.starts_with("     "))
        .filter_map(|l| {
            let name: String = l
                .trim()
                .chars()
                .take_while(char::is_ascii_alphanumeric)
                .collect();
            name.chars()
                .next()
                .is_some_and(|c| c.is_ascii_uppercase())
                .then_some(name)
        })
        .collect()
}

/// The feature ids of the launch matrix.
fn matrix_ids(matrix: &str) -> BTreeSet<String> {
    matrix
        .lines()
        .filter_map(|l| l.trim().strip_prefix("id = \""))
        .filter_map(|l| l.strip_suffix('"'))
        .map(str::to_string)
        .collect()
}

fn check(root: &Path) -> Result<(usize, String), String> {
    let rows = load_contract(&read(root, CONTRACT)?)?;
    let account = read(root, ACCOUNT)?;
    let body = module_tree_body(&account)
        .ok_or_else(|| format!("FAIL: {ACCOUNT} has no `pub fn module_tree(&self)`"))?;
    let leaves = leaf_tags(root, &body);
    let fields = account_fields(&account);
    let variants = transaction_variants(&read(root, TRANSACTION)?);
    let executor = read(root, EXECUTOR)?;
    let matrix = matrix_ids(&read(root, MATRIX)?);

    let mut findings = String::new();
    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    for row in &rows {
        let tag = row.tag.as_str();
        *seen.entry(tag).or_default() += 1;
        if !leaves.contains(tag) {
            let _ = writeln!(
                findings,
                "  `{tag}`: no leaf of that tag in the Module Root Tree"
            );
        }
        if !fields.contains(&row.state) {
            let _ = writeln!(
                findings,
                "  `{tag}`: state `{}` is not a public field of AccountState",
                row.state
            );
        } else if !body.contains(&format!("self.{}", row.state)) {
            let _ = writeln!(
                findings,
                "  `{tag}`: the Module Root Tree never reads `self.{}`",
                row.state
            );
        }
        for door in &row.doors {
            if !variants.contains(door) {
                let _ = writeln!(
                    findings,
                    "  `{tag}`: door `{door}` is not a TransactionType variant"
                );
            } else if !executor.contains(&format!("TransactionType::{door}")) {
                let _ = writeln!(
                    findings,
                    "  `{tag}`: door `{door}` has no arm in {EXECUTOR}"
                );
            }
        }
        if row.doors.is_empty() && row.written_by.as_deref().is_none_or(str::is_empty) {
            let _ = writeln!(
                findings,
                "  `{tag}`: no door and no `written_by`: say what writes it"
            );
        }
        if !FINALITY.contains(&row.finality.as_str()) {
            let _ = writeln!(
                findings,
                "  `{tag}`: finality `{}` is none of {FINALITY:?}",
                row.finality
            );
        }
        if !DATA.contains(&row.data.as_str()) {
            let _ = writeln!(
                findings,
                "  `{tag}`: data `{}` is none of {DATA:?}",
                row.data
            );
        }
        if row.phase != "base" && !matrix.contains(&row.phase) {
            let _ = writeln!(
                findings,
                "  `{tag}`: phase `{}` is neither `base` nor a row of {MATRIX}",
                row.phase
            );
        }
    }
    for (tag, count) in &seen {
        if *count > 1 {
            let _ = writeln!(findings, "  `{tag}`: {count} rows; a leaf has one");
        }
    }
    for leaf in &leaves {
        if !seen.contains_key(leaf.as_str()) {
            let _ = writeln!(
                findings,
                "  `{leaf}`: a Module Root Tree leaf with no row in {CONTRACT}"
            );
        }
    }
    Ok((rows.len(), findings))
}

/// Run the gate.
///
/// # Errors
///
/// A finding, as a sentence.
pub fn run(root: &Path) -> Result<String, String> {
    let (count, findings) = check(root)?;
    if !findings.is_empty() {
        return Err(format!(
            "FAIL: the module contract does not hold:\n{findings}\n  \
             Every Module Root Tree leaf answers the six questions in {CONTRACT}."
        ));
    }
    Ok(format!(
        "module contract OK: {count} module(s), each with its state, root, door, finality, data and phase"
    ))
}

/// The canary: a clean tree passes; a leaf without a row, a door without an
/// executor arm and an unknown phase each fail.
///
/// # Errors
///
/// When the gate does not behave.
pub fn self_test() -> Result<String, String> {
    let dir = crate::gates::rust_literals::exclusive_scratch_dir("budlum-gates-module-contract")?;
    let result = (|| {
        let put = |rel: &str, body: &str| -> Result<(), String> {
            let p = dir.join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(&p, body).map_err(|e| e.to_string())
        };
        put(
            ACCOUNT,
            "pub struct AccountState {\n    pub widgets: Widgets,\n    pub notes: Notes,\n}\n\nimpl AccountState {\n    pub fn module_tree(&self) -> Tree {\n        tree.insert(\"widget_v1\", self.widgets.root());\n        tree.insert(crate::notes::TAG, self.notes.root());\n        tree\n    }\n}\n",
        )?;
        put("src/notes.rs", "pub const TAG: &str = \"note_v1\";\n")?;
        put(
            TRANSACTION,
            "pub enum TransactionType {\n    Widget {\n        id: u8,\n    },\n    Note(u8),\n}\n",
        )?;
        put(
            EXECUTOR,
            "match tx { TransactionType::Widget { .. } => {} TransactionType::Note(_) => {} }\n",
        )?;
        put(MATRIX, "[[feature]]\nid = \"widgets\"\n")?;
        let row = |tag: &str, state: &str, door: &str, phase: &str| {
            format!(
                "[[module]]\ntag = \"{tag}\"\nstate = \"{state}\"\ndoors = [\"{door}\"]\nfinality = \"final\"\ndata = \"bud\"\nphase = \"{phase}\"\n\n"
            )
        };
        let clean = row("widget_v1", "widgets", "Widget", "widgets")
            + &row("note_v1", "notes", "Note", "base");
        put(CONTRACT, &clean)?;
        run(&dir).map_err(|e| format!("canary: a clean tree failed: {e}"))?;
        put(CONTRACT, &row("widget_v1", "widgets", "Widget", "widgets"))?;
        if run(&dir).is_ok() {
            return Err(String::from("canary: a leaf without a row passed"));
        }
        put(
            CONTRACT,
            &(row("widget_v1", "widgets", "Gadget", "widgets")
                + &row("note_v1", "notes", "Note", "base")),
        )?;
        if run(&dir).is_ok() {
            return Err(String::from("canary: an unknown door passed"));
        }
        put(
            CONTRACT,
            &(row("widget_v1", "widgets", "Widget", "someday")
                + &row("note_v1", "notes", "Note", "base")),
        )?;
        if run(&dir).is_ok() {
            return Err(String::from("canary: an unknown phase passed"));
        }
        put(
            CONTRACT,
            "[[module]]\ntag = \"widget_v1\"\nstate = \"widgets\"\ndoors = []\nfinality = \"final\"\ndata = \"bud\"\nphase = \"base\"\n\n[[module]]\ntag = \"note_v1\"\nstate = \"notes\"\ndoors = [\"Note\"]\nfinality = \"final\"\ndata = \"bud\"\nphase = \"base\"\n",
        )?;
        if run(&dir).is_ok() {
            return Err(String::from(
                "canary: a module with no door and no writer passed",
            ));
        }
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result?;
    Ok(String::from(
        "module-contract canary OK: a leaf without a row, an unknown door, an unknown phase and an unwritten module each failed.",
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn module_contract_gate_catches_a_leaf_without_a_row() {
        assert!(super::self_test().is_ok(), "{:?}", super::self_test());
    }
}
