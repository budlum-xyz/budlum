//! Every launch-matrix test the tree cites is a test that exists.
//!
//! The launch matrix states, per feature, whether the testnet chain id admits
//! it. Each verdict is proved by one test, named `<feature>_is_open_on_testnet`
//! or `<feature>_is_closed_on_testnet`, and the documents and module headers
//! cite that name as the evidence. A cited name with no test behind it is a
//! claim nothing checks: the feature was opened and the test renamed, or the
//! test was never written, and the document went on pointing at it.
//!
//! The gate collects every such name from the text of the tree and requires a
//! `#[test]` function of exactly that name in a Rust source file. It also
//! refuses a feature that carries both verdicts at once.
//!
//! The matrix is complete over transaction types: one `[[transaction]]` row
//! per `TransactionType` variant, in declaration order, with the id
//! `tx_<variant in snake case>`. The gate reads the variants from the source,
//! requires the payload-free `TransactionKind` to list the same variants, each
//! `TransactionType::kind` arm to map a variant to its own kind and each
//! `TransactionKind::launch_row` arm to name the variant's own row. A type
//! added without a row, a row for a type that does not exist and a kind that
//! points at another type's row all fail.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

/// The roots the gate reads, relative to the repository root.
const SCAN_ROOTS: &[&str] = &[
    "src",
    "crates",
    "budzero",
    "execution",
    "mobile",
    "docs",
    "config",
    "ops",
    "README.md",
    "README.tr.md",
];

/// Directories that are never source.
const SKIP_DIRS: &[&str] = &["target", ".git", "node_modules"];

/// Files above this size are not source text.
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

const OPEN_SUFFIX: &str = "_is_open_on_testnet";
const CLOSED_SUFFIX: &str = "_is_closed_on_testnet";
const MATRIX_PATH: &str = ".quality/testnet-feature-matrix.toml";

/// The source that declares `TransactionType`.
const TRANSACTION_SOURCE: &str = "src/core/transaction.rs";
/// The source that declares `TransactionKind`, `TransactionType::kind` and
/// `TransactionKind::launch_row`.
const KIND_SOURCE: &str = "src/core/transaction_kind.rs";
/// The prefix that keeps transaction rows apart from feature rows.
const TRANSACTION_ROW_PREFIX: &str = "tx_";

#[derive(Debug, Clone, PartialEq, Eq)]
struct MatrixFeature {
    id: String,
    state: String,
    evidence: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MatrixTransaction {
    variant: String,
    id: String,
    evidence: String,
}

#[derive(Debug, Default)]
struct Matrix {
    features: Vec<MatrixFeature>,
    transactions: Vec<MatrixTransaction>,
}

/// `tx_` and the variant name in snake case: an underscore before every
/// capital that follows a lower-case letter or a digit.
fn transaction_row_id(variant: &str) -> String {
    let mut id = String::from(TRANSACTION_ROW_PREFIX);
    let mut previous: Option<char> = None;
    for ch in variant.chars() {
        if ch.is_ascii_uppercase()
            && previous.is_some_and(|p| p.is_ascii_lowercase() || p.is_ascii_digit())
        {
            id.push('_');
        }
        id.push(ch.to_ascii_lowercase());
        previous = Some(ch);
    }
    id
}

fn matrix_string<'a>(
    table: &'a toml::map::Map<String, toml::Value>,
    kind: &str,
    field: &str,
    index: usize,
) -> Result<&'a str, String> {
    table
        .get(field)
        .and_then(toml::Value::as_str)
        .ok_or_else(|| format!("{MATRIX_PATH}: {kind} row {index} needs string `{field}`"))
}

/// The `id`, `state` and `evidence` of one row, each checked for shape.
fn row_verdict<'a>(
    row: &'a toml::map::Map<String, toml::Value>,
    kind: &str,
    index: usize,
) -> Result<(&'a str, &'a str, &'a str), String> {
    let id = matrix_string(row, kind, "id", index)?;
    let state = matrix_string(row, kind, "state", index)?;
    let evidence = matrix_string(row, kind, "evidence", index)?;
    if id.is_empty()
        || !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(format!(
            "{MATRIX_PATH}: {kind} row {index} has invalid id `{id}`"
        ));
    }
    if !matches!(state, "open" | "closed") {
        return Err(format!(
            "{MATRIX_PATH}: {kind} `{id}` state must be `open` or `closed`, got `{state}`"
        ));
    }
    let expected = format!("{id}_is_{state}_on_testnet");
    if evidence != expected {
        return Err(format!(
            "{MATRIX_PATH}: {kind} `{id}` says `{state}` but evidence is `{evidence}`; expected `{expected}`"
        ));
    }
    Ok((id, state, evidence))
}

fn matrix_rows<'a>(
    table: &'a toml::map::Map<String, toml::Value>,
    kind: &str,
) -> Result<Vec<&'a toml::map::Map<String, toml::Value>>, String> {
    let rows = table
        .get(kind)
        .and_then(toml::Value::as_array)
        .ok_or_else(|| format!("{MATRIX_PATH}: at least one `[[{kind}]]` row is required"))?;
    if rows.is_empty() {
        return Err(format!("{MATRIX_PATH}: {kind} list cannot be empty"));
    }
    rows.iter()
        .enumerate()
        .map(|(index, row)| {
            row.as_table()
                .ok_or_else(|| format!("{MATRIX_PATH}: {kind} row {index} must be a table"))
        })
        .collect()
}

fn load_matrix(root: &Path) -> Result<Matrix, String> {
    let path = root.join(MATRIX_PATH);
    let text =
        fs::read_to_string(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let parsed: toml::Value =
        toml::from_str(&text).map_err(|e| format!("cannot parse {}: {e}", path.display()))?;
    let table = parsed
        .as_table()
        .ok_or_else(|| format!("{MATRIX_PATH}: root must be a table"))?;
    if table.get("version").and_then(toml::Value::as_integer) != Some(1) {
        return Err(format!("{MATRIX_PATH}: `version` must be 1"));
    }
    let mut ids = BTreeSet::new();
    let mut evidence_names = BTreeSet::new();
    let mut matrix = Matrix::default();
    for (index, row) in matrix_rows(table, "feature")?.into_iter().enumerate() {
        let (id, state, evidence) = row_verdict(row, "feature", index)?;
        if id.starts_with(TRANSACTION_ROW_PREFIX) {
            return Err(format!(
                "{MATRIX_PATH}: feature `{id}` uses the `{TRANSACTION_ROW_PREFIX}` prefix reserved for transaction rows"
            ));
        }
        if !ids.insert(id.to_string()) {
            return Err(format!("{MATRIX_PATH}: duplicate row id `{id}`"));
        }
        if !evidence_names.insert(evidence.to_string()) {
            return Err(format!(
                "{MATRIX_PATH}: duplicate evidence test `{evidence}`"
            ));
        }
        matrix.features.push(MatrixFeature {
            id: id.to_string(),
            state: state.to_string(),
            evidence: evidence.to_string(),
        });
    }
    for (index, row) in matrix_rows(table, "transaction")?.into_iter().enumerate() {
        let (id, _, evidence) = row_verdict(row, "transaction", index)?;
        let variant = matrix_string(row, "transaction", "variant", index)?;
        let expected = transaction_row_id(variant);
        if id != expected {
            return Err(format!(
                "{MATRIX_PATH}: transaction row for `{variant}` has id `{id}`; expected `{expected}`"
            ));
        }
        if !ids.insert(id.to_string()) {
            return Err(format!("{MATRIX_PATH}: duplicate row id `{id}`"));
        }
        if !evidence_names.insert(evidence.to_string()) {
            return Err(format!(
                "{MATRIX_PATH}: duplicate evidence test `{evidence}`"
            ));
        }
        matrix.transactions.push(MatrixTransaction {
            variant: variant.to_string(),
            id: id.to_string(),
            evidence: evidence.to_string(),
        });
    }
    Ok(matrix)
}

/// The variant names of `pub enum <name>` in `text`, in declaration order.
///
/// A variant is an identifier that starts with a capital at the first nesting
/// level of the enum body; comments are dropped first, so a doc comment that
/// names a type is not read as a variant.
fn enum_variants(text: &str, name: &str, source: &str) -> Result<Vec<String>, String> {
    let header = format!("pub enum {name} {{");
    let start = text
        .find(&header)
        .map(|at| at.saturating_add(header.len()))
        .ok_or_else(|| format!("{source}: `{header}` not found"))?;
    let body = text.get(start..).unwrap_or_default();
    let mut depth = 1usize;
    let mut variants = Vec::new();
    for line in body.lines() {
        let code = line.split("//").next().unwrap_or_default();
        let trimmed = code.trim();
        if depth == 1
            && trimmed
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_uppercase())
        {
            let end = trimmed
                .bytes()
                .position(|b| !is_ident_byte(b))
                .unwrap_or(trimmed.len());
            if let Some(variant) = trimmed.get(..end) {
                variants.push(variant.to_string());
            }
        }
        for byte in code.bytes() {
            match byte {
                b'{' | b'(' => depth = depth.saturating_add(1),
                b'}' | b')' => {
                    depth = depth
                        .checked_sub(1)
                        .ok_or_else(|| format!("{source}: unbalanced `{name}` body"))?;
                }
                _ => {}
            }
        }
        if depth == 0 {
            return Ok(variants);
        }
    }
    Err(format!("{source}: `{name}` body is not closed"))
}

/// Every `Self::<A>... => <rhs>` arm in `text` whose right-hand side starts
/// with `rhs_prefix`, as (A, the rest of the right-hand side up to `,`).
fn match_arms(text: &str, rhs_prefix: &str) -> Vec<(String, String)> {
    let mut arms = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("Self::") else {
            continue;
        };
        let Some((pattern, rhs)) = rest.split_once("=>") else {
            continue;
        };
        let Some(rhs) = rhs.trim().strip_prefix(rhs_prefix) else {
            continue;
        };
        let end = pattern
            .bytes()
            .position(|b| !is_ident_byte(b))
            .unwrap_or(pattern.len());
        let variant = pattern.get(..end).unwrap_or_default().to_string();
        let value = rhs.trim_end_matches(',').trim().to_string();
        arms.push((variant, value));
    }
    arms
}

fn read_source(root: &Path, rel: &str) -> Result<String, String> {
    fs::read_to_string(root.join(rel)).map_err(|e| format!("cannot read {rel}: {e}"))
}

/// The findings of the transaction-type half of the matrix.
fn transaction_coverage(root: &Path, rows: &[MatrixTransaction]) -> Result<Vec<String>, String> {
    let types = enum_variants(
        &read_source(root, TRANSACTION_SOURCE)?,
        "TransactionType",
        TRANSACTION_SOURCE,
    )?;
    let kind_text = read_source(root, KIND_SOURCE)?;
    let kinds = enum_variants(&kind_text, "TransactionKind", KIND_SOURCE)?;
    let mut problems = Vec::new();
    if types.is_empty() {
        problems.push(format!(
            "{TRANSACTION_SOURCE}: `TransactionType` has no variant, so the gate would check nothing"
        ));
    }
    if kinds != types {
        problems.push(format!(
            "{KIND_SOURCE}: `TransactionKind` must list the `TransactionType` variants in order; \
             it lists {} against {}",
            kinds.len(),
            types.len()
        ));
    }
    let type_set: BTreeSet<&str> = types.iter().map(String::as_str).collect();
    let row_set: BTreeSet<&str> = rows.iter().map(|row| row.variant.as_str()).collect();
    for variant in type_set.difference(&row_set) {
        problems.push(format!(
            "transaction type `{variant}` has no `[[transaction]]` row in `{MATRIX_PATH}`"
        ));
    }
    for variant in row_set.difference(&type_set) {
        problems.push(format!(
            "`{MATRIX_PATH}` has a `[[transaction]]` row for `{variant}`, which is not a `TransactionType` variant"
        ));
    }
    let row_order: Vec<&str> = rows.iter().map(|row| row.variant.as_str()).collect();
    let type_order: Vec<&str> = types.iter().map(String::as_str).collect();
    if type_set == row_set && row_order != type_order {
        problems.push(format!(
            "`{MATRIX_PATH}`: `[[transaction]]` rows are not in `TransactionType` declaration order"
        ));
    }
    let kind_arms: BTreeMap<String, String> = match_arms(&kind_text, "TransactionKind::")
        .into_iter()
        .collect();
    let row_arms: BTreeMap<String, String> = match_arms(&kind_text, "\"").into_iter().collect();
    for variant in &types {
        match kind_arms.get(variant) {
            Some(kind) if kind == variant => {}
            Some(kind) => problems.push(format!(
                "{KIND_SOURCE}: `TransactionType::{variant}` maps to `TransactionKind::{kind}`"
            )),
            None => problems.push(format!(
                "{KIND_SOURCE}: `TransactionType::kind` has no arm for `{variant}`"
            )),
        }
        let expected = format!("{}\"", transaction_row_id(variant));
        match row_arms.get(variant) {
            Some(row) if *row == expected => {}
            Some(row) => problems.push(format!(
                "{KIND_SOURCE}: `TransactionKind::{variant}` names row \"{row} instead of \"{expected}"
            )),
            None => problems.push(format!(
                "{KIND_SOURCE}: `TransactionKind::launch_row` has no arm for `{variant}`"
            )),
        }
    }
    Ok(problems)
}

/// Production predicates that share the naming pattern. They are code, not
/// evidence, so a mention of one is not a citation of a test. Sorted.
const PREDICATES: &[&str] = &["codec_is_open_on_testnet"];

fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Every `<feature>_is_{open,closed}_on_testnet` identifier in `text`.
fn cited_names(text: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for suffix in [OPEN_SUFFIX, CLOSED_SUFFIX] {
        for (at, _) in text.match_indices(suffix) {
            let end = at.saturating_add(suffix.len());
            if text.as_bytes().get(end).copied().is_some_and(is_ident_byte) {
                continue;
            }
            let head = text.get(..at).unwrap_or_default();
            let start = head
                .bytes()
                .rposition(|byte| !is_ident_byte(byte))
                .map_or(0, |pos| pos.saturating_add(1));
            if start == at {
                continue;
            }
            if let Some(name) = text.get(start..end) {
                names.insert(name.to_string());
            }
        }
    }
    names
}

/// The name of the function a line declares, when it declares one.
fn declared_fn(line: &str) -> Option<&str> {
    let mut rest = line.trim_start();
    for qualifier in ["pub(crate) ", "pub ", "async ", "const "] {
        rest = rest.strip_prefix(qualifier).unwrap_or(rest);
    }
    let rest = rest.strip_prefix("fn ")?;
    let end = rest.bytes().position(|byte| !is_ident_byte(byte))?;
    rest.get(..end).filter(|name| !name.is_empty())
}

/// Every launch-matrix name a Rust file defines as a `#[test]` function.
fn defined_tests(text: &str) -> BTreeSet<String> {
    let mut tests = BTreeSet::new();
    let mut is_test = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("#[test]") || trimmed.starts_with("#[tokio::test") {
            is_test = true;
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with("#[") || trimmed.starts_with("//") {
            continue;
        }
        if is_test {
            if let Some(name) = declared_fn(trimmed) {
                if name.ends_with(OPEN_SUFFIX) || name.ends_with(CLOSED_SUFFIX) {
                    tests.insert(name.to_string());
                }
            }
        }
        is_test = false;
    }
    tests
}

#[derive(Default)]
struct Survey {
    /// Cited name to the first file that cites it.
    cited: BTreeMap<String, String>,
    defined: BTreeSet<String>,
}

fn survey_file(root: &Path, path: &Path, survey: &mut Survey) {
    let Ok(meta) = fs::metadata(path) else {
        return;
    };
    if meta.len() > MAX_FILE_BYTES {
        return;
    }
    let Ok(text) = fs::read_to_string(path) else {
        return;
    };
    let rel = path
        .strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");
    for name in cited_names(&text) {
        survey.cited.entry(name).or_insert_with(|| rel.clone());
    }
    if path.extension().is_some_and(|ext| ext == "rs") {
        survey.defined.extend(defined_tests(&text));
    }
}

fn survey_dir(root: &Path, dir: &Path, survey: &mut Survey) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("cannot list {}: {e}", dir.display()))?;
    let mut paths: Vec<_> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if path.is_dir() {
            if !SKIP_DIRS.contains(&name.as_str()) {
                survey_dir(root, &path, survey)?;
            }
        } else {
            survey_file(root, &path, survey);
        }
    }
    Ok(())
}

fn feature_of(name: &str) -> Option<&str> {
    name.strip_suffix(OPEN_SUFFIX)
        .or_else(|| name.strip_suffix(CLOSED_SUFFIX))
}

/// Stale predicates, citations with no test and features with both verdicts.
fn citation_findings(survey: &Survey) -> Vec<String> {
    let mut problems = Vec::new();
    for predicate in PREDICATES {
        if !survey.cited.contains_key(*predicate) {
            problems.push(format!(
                "`{predicate}` is listed as a production predicate and the tree no longer names it"
            ));
        }
        if survey.defined.contains(*predicate) {
            problems.push(format!(
                "`{predicate}` is listed as a production predicate and is a `#[test]` function"
            ));
        }
    }
    for (name, file) in &survey.cited {
        if PREDICATES.contains(&name.as_str()) {
            continue;
        }
        if !survey.defined.contains(name) {
            problems.push(format!(
                "`{name}` is cited in `{file}` and no `#[test] fn {name}` exists"
            ));
        }
    }
    for name in &survey.defined {
        let Some(feature) = name.strip_suffix(OPEN_SUFFIX) else {
            continue;
        };
        if survey
            .defined
            .contains(&format!("{feature}{CLOSED_SUFFIX}"))
        {
            problems.push(format!(
                "feature `{feature}` has both an open and a closed launch-matrix test"
            ));
        }
    }
    problems
}

/// # Errors
///
/// Returns a finding when a cited launch-matrix test has no `#[test]`
/// function, when one feature carries both verdicts, or when the tree holds
/// no launch-matrix test at all.
pub fn run(root: &Path) -> Result<String, String> {
    let mut survey = Survey::default();
    for scan_root in SCAN_ROOTS {
        let path = root.join(scan_root);
        if path.is_dir() {
            survey_dir(root, &path, &mut survey)?;
        } else if path.is_file() {
            survey_file(root, &path, &mut survey);
        }
    }
    if survey.defined.is_empty() {
        return Err(String::from(
            "launch-matrix-tests-exist: no `_is_open_on_testnet` or `_is_closed_on_testnet` \
             test was found, so the gate would check nothing",
        ));
    }

    let matrix = load_matrix(root)?;
    let matrix_evidence: BTreeSet<&str> = matrix
        .features
        .iter()
        .map(|feature| feature.evidence.as_str())
        .chain(matrix.transactions.iter().map(|row| row.evidence.as_str()))
        .collect();

    let mut problems = transaction_coverage(root, &matrix.transactions)?;
    for feature in &matrix.features {
        if !survey.defined.contains(&feature.evidence) {
            problems.push(format!(
                "{MATRIX_PATH}: feature `{}` names `{}` but no such launch-verdict test exists",
                feature.id, feature.evidence
            ));
        }
    }
    for row in &matrix.transactions {
        if !survey.defined.contains(&row.evidence) {
            problems.push(format!(
                "{MATRIX_PATH}: transaction `{}` names `{}` but no such launch-verdict test exists",
                row.id, row.evidence
            ));
        }
    }
    for name in &survey.defined {
        if !matrix_evidence.contains(name.as_str()) {
            problems.push(format!(
                "launch-verdict test `{name}` has no row in `{MATRIX_PATH}`"
            ));
        }
    }
    problems.extend(citation_findings(&survey));
    if !problems.is_empty() {
        let mut msg = String::from("launch-matrix-tests-exist failed:\n");
        for problem in &problems {
            let _ = writeln!(msg, "  - {problem}");
        }
        return Err(msg);
    }

    let features: BTreeSet<&str> = survey
        .defined
        .iter()
        .filter_map(|name| feature_of(name))
        .collect();
    Ok(format!(
        "launch-matrix-tests-exist OK: {} feature row(s), {} transaction row(s) covering every \
         transaction type, {} cited name(s), {} test(s), {} verdict(s).",
        matrix.features.len(),
        matrix.transactions.len(),
        survey.cited.len(),
        survey.defined.len(),
        features.len()
    ))
}

fn put_file(dir: &Path, rel: &str, body: &str) -> Result<(), String> {
    let path = dir.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(&path, body).map_err(|e| e.to_string())
}

const FIXTURE_FEATURE_ROW: &str = "version = 1\n\n[[feature]]\nid = \"widget\"\nstate = \"open\"\nevidence = \"widget_is_open_on_testnet\"\n";
const FIXTURE_TRANSFER_ROW: &str = "\n[[transaction]]\nvariant = \"Transfer\"\nid = \"tx_transfer\"\nstate = \"open\"\nevidence = \"tx_transfer_is_open_on_testnet\"\n";
const FIXTURE_BOND_ROW: &str = "\n[[transaction]]\nvariant = \"RoleBond\"\nid = \"tx_role_bond\"\nstate = \"closed\"\nevidence = \"tx_role_bond_is_closed_on_testnet\"\n";
const FIXTURE_TYPES: &str = "pub enum TransactionType {\n    Transfer,\n    /// Bond into `RoleId`.\n    RoleBond {\n        role: u32,\n    },\n}\n";
const FIXTURE_KIND_ENUM: &str = "pub enum TransactionKind {\n    Transfer,\n    RoleBond,\n}\n";
const FIXTURE_ROW_FN: &str = "impl TransactionKind {\n    pub const fn launch_row(self) -> &'static str {\n        match self {\n            Self::Transfer => \"tx_transfer\",\n            Self::RoleBond => \"tx_role_bond\",\n        }\n    }\n}\n";
const FIXTURE_KIND_FN: &str = "impl TransactionType {\n    pub const fn kind(&self) -> TransactionKind {\n        match self {\n            Self::Transfer => TransactionKind::Transfer,\n            Self::RoleBond { .. } => TransactionKind::RoleBond,\n        }\n    }\n}\n";
const FIXTURE_TESTS: &str = "#[test]\nfn tx_transfer_is_open_on_testnet() {}\n#[test]\nfn tx_role_bond_is_closed_on_testnet() {}\n";

fn fixture_matrix() -> String {
    format!("{FIXTURE_FEATURE_ROW}{FIXTURE_TRANSFER_ROW}{FIXTURE_BOND_ROW}")
}

fn fixture_kinds() -> String {
    format!("{FIXTURE_KIND_ENUM}{FIXTURE_ROW_FN}{FIXTURE_KIND_FN}")
}

/// The transaction-row canaries: a clean two-type tree passes, and each way
/// the rows, the kind enum and its two matches can drift apart fails.
fn transaction_canaries(dir: &Path) -> Result<(), String> {
    put_file(dir, MATRIX_PATH, &fixture_matrix())?;
    put_file(dir, TRANSACTION_SOURCE, FIXTURE_TYPES)?;
    put_file(dir, KIND_SOURCE, &fixture_kinds())?;
    put_file(dir, "src/tx.rs", FIXTURE_TESTS)?;
    run(dir).map_err(|e| format!("canary: clean tree failed: {e}"))?;
    source_canaries(dir)?;
    row_canaries(dir)?;
    run(dir).map_err(|e| format!("canary: restored tree failed: {e}"))?;
    Ok(())
}

/// Canaries over the two sources: a type with no row, a row for a missing
/// type, a kind enum missing a type, and either match pointing elsewhere.
fn source_canaries(dir: &Path) -> Result<(), String> {
    let clean_matrix = fixture_matrix();
    let clean_kinds = fixture_kinds();
    let types = FIXTURE_TYPES;
    // Canary T1: a transaction type with no row.
    put_file(
        dir,
        TRANSACTION_SOURCE,
        &types.replace("    Transfer,\n", "    Transfer,\n    Burn(u64),\n"),
    )?;
    put_file(
        dir,
        KIND_SOURCE,
        &clean_kinds
            .replace("    Transfer,\n", "    Transfer,\n    Burn,\n")
            .replace(
                "            Self::RoleBond => \"tx_role_bond\",\n",
                "            Self::RoleBond => \"tx_role_bond\",\n            Self::Burn => \"tx_burn\",\n",
            )
            .replace(
                "            Self::RoleBond { .. } => TransactionKind::RoleBond,\n",
                "            Self::RoleBond { .. } => TransactionKind::RoleBond,\n            Self::Burn(_) => TransactionKind::Burn,\n",
            ),
    )?;
    if run(dir).is_ok() {
        return Err(String::from(
            "canary: a transaction type with no row passed",
        ));
    }
    put_file(dir, TRANSACTION_SOURCE, types)?;
    put_file(dir, KIND_SOURCE, &clean_kinds)?;

    // Canary T2: a row for a type that does not exist.
    put_file(
        dir,
        MATRIX_PATH,
        &format!(
            "{clean_matrix}\n[[transaction]]\nvariant = \"Ghost\"\nid = \"tx_ghost\"\nstate = \"open\"\nevidence = \"tx_ghost_is_open_on_testnet\"\n"
        ),
    )?;
    put_file(
        dir,
        "src/ghost.rs",
        "#[test]\nfn tx_ghost_is_open_on_testnet() {}\n",
    )?;
    if run(dir).is_ok() {
        return Err(String::from("canary: a row for a missing type passed"));
    }
    fs::remove_file(dir.join("src/ghost.rs")).map_err(|e| e.to_string())?;
    put_file(dir, MATRIX_PATH, &clean_matrix)?;

    // Canary T3: the kind enum misses a type.
    put_file(
        dir,
        KIND_SOURCE,
        &clean_kinds.replace("    RoleBond,\n}", "}"),
    )?;
    if run(dir).is_ok() {
        return Err(String::from("canary: a kind enum missing a type passed"));
    }

    // Canary T4: a type mapped to another type's kind.
    put_file(
        dir,
        KIND_SOURCE,
        &clean_kinds.replace(
            "Self::RoleBond { .. } => TransactionKind::RoleBond",
            "Self::RoleBond { .. } => TransactionKind::Transfer",
        ),
    )?;
    if run(dir).is_ok() {
        return Err(String::from("canary: a type mapped to another kind passed"));
    }

    // Canary T5: a kind that names another type's row.
    put_file(
        dir,
        KIND_SOURCE,
        &clean_kinds.replace(
            "Self::RoleBond => \"tx_role_bond\"",
            "Self::RoleBond => \"tx_transfer\"",
        ),
    )?;
    if run(dir).is_ok() {
        return Err(String::from("canary: a kind naming another row passed"));
    }
    put_file(dir, KIND_SOURCE, &clean_kinds)?;

    Ok(())
}

/// Canaries over the rows: out of order, an id that is not the variant's,
/// a row with no test and a matrix with no transaction rows.
fn row_canaries(dir: &Path) -> Result<(), String> {
    let clean_matrix = fixture_matrix();
    let (feature_row, transfer_row, bond_row) =
        (FIXTURE_FEATURE_ROW, FIXTURE_TRANSFER_ROW, FIXTURE_BOND_ROW);
    // Canary T6: rows out of declaration order.
    put_file(
        dir,
        MATRIX_PATH,
        &format!("{feature_row}{bond_row}{transfer_row}"),
    )?;
    if run(dir).is_ok() {
        return Err(String::from("canary: rows out of declaration order passed"));
    }

    // Canary T7: an id that is not the variant's own.
    put_file(
        dir,
        MATRIX_PATH,
        &clean_matrix.replace("tx_role_bond", "tx_bond"),
    )?;
    put_file(
        dir,
        "src/tx.rs",
        "#[test]\nfn tx_transfer_is_open_on_testnet() {}\n#[test]\nfn tx_bond_is_closed_on_testnet() {}\n",
    )?;
    if run(dir).is_ok() {
        return Err(String::from(
            "canary: a row id not derived from its variant passed",
        ));
    }
    put_file(
        dir,
        "src/tx.rs",
        "#[test]\nfn tx_transfer_is_open_on_testnet() {}\n#[test]\nfn tx_role_bond_is_closed_on_testnet() {}\n",
    )?;

    // Canary T8: a transaction row with no test behind it.
    put_file(
        dir,
        "src/tx.rs",
        "#[test]\nfn tx_transfer_is_open_on_testnet() {}\n",
    )?;
    if run(dir).is_ok() {
        return Err(String::from(
            "canary: a transaction row with no test passed",
        ));
    }
    put_file(
        dir,
        "src/tx.rs",
        "#[test]\nfn tx_transfer_is_open_on_testnet() {}\n#[test]\nfn tx_role_bond_is_closed_on_testnet() {}\n",
    )?;

    // Canary T9: a matrix with no transaction rows.
    put_file(dir, MATRIX_PATH, feature_row)?;
    if run(dir).is_ok() {
        return Err(String::from(
            "canary: a matrix with no transaction rows passed",
        ));
    }
    put_file(dir, MATRIX_PATH, &clean_matrix)?;
    Ok(())
}

/// Self-test with positive and negative synthetic trees.
///
/// # Errors
///
/// Returns an error if a clean tree fails or a canary passes.
pub fn self_test() -> Result<String, String> {
    let dir =
        crate::gates::rust_literals::exclusive_scratch_dir("budlum-gates-launch-matrix-tests")?;
    let result = (|| {
        let put = |rel: &str, body: &str| put_file(&dir, rel, body);
        let open_test = "#[test]\nfn widget_is_open_on_testnet() {}\n";
        let clean_doc = "The widget is open (`widget_is_open_on_testnet`).\n";

        put("src/widget.rs", open_test)?;
        put("docs/WIDGET.md", clean_doc)?;
        put(
            "src/codec.rs",
            "pub const fn codec_is_open_on_testnet(id: u8) -> bool {\n    id != 9\n}\n",
        )?;
        transaction_canaries(&dir)?;

        // Canary 1: a document cites a test nobody wrote.
        put(
            "docs/WIDGET.md",
            "The widget is closed (`widget_is_closed_on_testnet`).\n",
        )?;
        if run(&dir).is_ok() {
            return Err(String::from("canary: a cited test with no function passed"));
        }
        put("docs/WIDGET.md", clean_doc)?;

        // Canary 2: the name exists but is not a test.
        put("src/widget.rs", "fn widget_is_open_on_testnet() {}\n")?;
        put(
            "src/other.rs",
            "#[test]\nfn gadget_is_open_on_testnet() {}\n",
        )?;
        if run(&dir).is_ok() {
            return Err(String::from("canary: a plain function counted as a test"));
        }
        put("src/widget.rs", open_test)?;
        fs::remove_file(dir.join("src/other.rs")).map_err(|e| e.to_string())?;

        // Canary 3: a longer name does not stand in for the cited one.
        put(
            "docs/WIDGET.md",
            "See `gadget_is_open_on_testnet` and `get_is_open_on_testnet`.\n",
        )?;
        if run(&dir).is_ok() {
            return Err(String::from("canary: a name suffix matched another test"));
        }
        put("docs/WIDGET.md", clean_doc)?;

        // Canary 4: one feature cannot be open and closed at once.
        put(
            "src/other.rs",
            "#[test]\nfn widget_is_closed_on_testnet() {}\n",
        )?;
        if run(&dir).is_ok() {
            return Err(String::from("canary: a feature with both verdicts passed"));
        }
        fs::remove_file(dir.join("src/other.rs")).map_err(|e| e.to_string())?;

        // Canary 5: a listed predicate the tree no longer names is stale.
        fs::remove_file(dir.join("src/codec.rs")).map_err(|e| e.to_string())?;
        if run(&dir).is_ok() {
            return Err(String::from("canary: a stale predicate entry passed"));
        }
        put(
            "src/codec.rs",
            "pub const fn codec_is_open_on_testnet(id: u8) -> bool {\n    id != 9\n}\n",
        )?;

        // Canary 6: a tree with no launch-matrix test checks nothing.
        put("src/widget.rs", "fn unrelated() {}\n")?;
        put("src/tx.rs", "fn unrelated_too() {}\n")?;
        put("docs/WIDGET.md", "No claim.\n")?;
        if run(&dir).is_ok() {
            return Err(String::from("canary: an empty survey passed"));
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&dir);
    result?;
    Ok(String::from(
        "launch-matrix-tests-exist canary OK: a clean tree passed; a missing test, a plain \
         function, a suffix match, a double verdict, a stale predicate, an empty survey, a \
         transaction type with no row, a row for a missing type, a kind enum missing a type, a \
         type mapped to another kind, a kind naming another row, rows out of order, a row id not \
         derived from its variant, a transaction row with no test and a matrix with no \
         transaction rows failed.",
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn launch_matrix_tests_exist_canary() {
        assert_eq!(super::self_test().err(), None);
    }

    #[test]
    fn transaction_row_ids_are_snake_case() {
        assert_eq!(super::transaction_row_id("Transfer"), "tx_transfer");
        assert_eq!(super::transaction_row_id("StorageV3"), "tx_storage_v3");
        assert_eq!(
            super::transaction_row_id("AppRegistryRegisterApp"),
            "tx_app_registry_register_app"
        );
        assert_eq!(
            super::transaction_row_id("AiOperatorBond"),
            "tx_ai_operator_bond"
        );
    }

    #[test]
    fn cited_names_stop_at_identifier_boundaries() {
        let names = super::cited_names(
            "`a_is_open_on_testnet`, b_is_closed_on_testnet_v2, _is_open_on_testnet, \
             x::c_is_closed_on_testnet()",
        );
        let expected: Vec<&str> = vec!["a_is_open_on_testnet", "c_is_closed_on_testnet"];
        assert_eq!(
            names.iter().map(String::as_str).collect::<Vec<_>>(),
            expected
        );
    }

    #[test]
    fn machine_matrix_refuses_a_state_that_disagrees_with_its_test() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::create_dir_all(dir.path().join(".quality")).unwrap();
        std::fs::write(
            dir.path().join("src/widget.rs"),
            "#[test]\nfn widget_is_closed_on_testnet() {}\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/codec.rs"),
            "pub const fn codec_is_open_on_testnet(id: u8) -> bool { id != 9 }\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join(".quality/testnet-feature-matrix.toml"),
            "version = 1\n\n[[feature]]\nid = \"widget\"\nstate = \"open\"\nevidence = \"widget_is_closed_on_testnet\"\n",
        )
        .unwrap();

        assert!(super::run(dir.path()).is_err());
    }
}
