//! The workflows describe the repository that exists.
//!
//! # What this gate decides
//!
//! Four statements about `.github/workflows`, each of which fails quietly
//! when it stops being true:
//!
//! 1. **No dead branch.** Every branch a workflow names - in an `on:` trigger
//!    list or in a job-level `fromJSON('[...]')` base-ref allowlist - is listed
//!    in `.github/ci-trigger-branches.txt`. That file is the single source of
//!    the branches CI serves; a name outside it is a branch that no longer
//!    exists or one nobody decided to gate.
//! 2. **No unrun test target.** Every integration test target of the root
//!    package (`tests/*.rs`, `tests/<dir>/main.rs` and every `[[test]]` in the
//!    root manifest) is run by some job, either by name (`--test <name>`) or,
//!    for the files directly under `tests/`, by a step that loops over
//!    `tests/*.rs`. A test file nothing runs reports nothing when it breaks.
//! 3. **No call to a missing script.** Every script a step invokes
//!    (`python3 x.py`, `bash x.sh`, `./x.sh`, or a path under `scripts/` or
//!    `.github/scripts/`) exists, resolved against the step's working
//!    directory and the checkout paths the workflow declares.
//! 4. **One required context.** `ci.yml` carries the job `ci-required`, named
//!    `CI required`, that runs after a failure (`!cancelled()`) and needs every
//!    other job in that workflow; `.github/required-status-contexts.txt` names
//!    it for the default branch. Branch protection binds to that one context,
//!    so a job left out of its `needs` is a job a merge does not wait for.
//!
//! The reader is line based, like its neighbours in this crate.

use std::collections::BTreeSet;
use std::path::Path;

/// The single source of the branches CI serves.
pub const BRANCHES_PATH: &str = ".github/ci-trigger-branches.txt";
/// The workflow that carries the required aggregator.
const REQUIRED_WORKFLOW: &str = "ci.yml";
/// The aggregator's job id.
const REQUIRED_JOB: &str = "ci-required";
/// The aggregator's check-run name, which branch protection requires.
const REQUIRED_NAME: &str = "CI required";
/// The claim file that lists the contexts branch protection requires.
const CONTEXTS_PATH: &str = ".github/required-status-contexts.txt";

/// Everything the checks read, so the self-test can build it in memory.
struct Tree {
    branches: Vec<String>,
    /// `(file name, contents)` for every workflow.
    workflows: Vec<(String, String)>,
    /// Integration test targets that are single files directly under `tests/`.
    top_level_targets: Vec<String>,
    /// Every other integration test target of the root package.
    other_targets: Vec<String>,
    required_contexts: String,
}

fn indent_of(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

fn is_comment_or_blank(line: &str) -> bool {
    let t = line.trim_start();
    t.is_empty() || t.starts_with('#')
}

fn listed_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

/// The items of an inline YAML list `[a, "b", 'c']`.
fn inline_items(value: &str) -> Vec<String> {
    value
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .split(',')
        .map(|p| p.trim().trim_matches(['"', '\''].as_ref()).to_string())
        .filter(|p| !p.is_empty())
        .collect()
}

/// The value of a `key:` line, without a trailing comment.
fn value_after<'a>(trimmed: &'a str, key: &str) -> Option<&'a str> {
    let rest = trimmed.strip_prefix(key)?.strip_prefix(':')?;
    let rest = match rest.find(" #") {
        Some(i) => rest.get(..i).unwrap_or(rest),
        None => rest,
    };
    Some(rest.trim())
}

/// Branch names a workflow's `on:` block lists under `branches:`.
fn trigger_branches(src: &str) -> Vec<String> {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines.get(i).copied().unwrap_or_default();
        if indent_of(line) == 0 && line.trim_start().starts_with("jobs:") {
            break;
        }
        if is_comment_or_blank(line) {
            i += 1;
            continue;
        }
        let t = line.trim();
        if let Some(rest) = value_after(t, "branches") {
            if rest.is_empty() {
                let own = indent_of(line);
                let mut j = i + 1;
                while let Some(next) = lines.get(j) {
                    if is_comment_or_blank(next) {
                        j += 1;
                        continue;
                    }
                    if indent_of(next) <= own && !next.trim_start().starts_with("- ") {
                        break;
                    }
                    match next.trim().strip_prefix("- ") {
                        Some(item) => out.push(
                            item.trim()
                                .trim_matches(['"', '\''].as_ref())
                                .to_string(),
                        ),
                        None => break,
                    }
                    j += 1;
                }
            } else {
                out.extend(inline_items(rest));
            }
        }
        i += 1;
    }
    out
}

/// Branch names a job-level base-ref allowlist admits.
fn allowlist_branches(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in src.lines() {
        if is_comment_or_blank(line) {
            continue;
        }
        if !(line.contains("pull_request.base.ref") || line.contains("github.base_ref")) {
            continue;
        }
        for chunk in line.split("fromJSON('").skip(1) {
            if let Some(list) = chunk.split("')").next() {
                out.extend(inline_items(list));
            }
        }
    }
    out
}

fn dead_branch_findings(tree: &Tree) -> Vec<String> {
    let live: BTreeSet<&str> = tree.branches.iter().map(String::as_str).collect();
    let mut out = Vec::new();
    for (file, src) in &tree.workflows {
        for b in trigger_branches(src)
            .into_iter()
            .chain(allowlist_branches(src))
        {
            if !live.contains(b.as_str()) {
                out.push(format!(
                    "{file}: names branch `{b}`, which {BRANCHES_PATH} does not list"
                ));
            }
        }
    }
    out
}

/// True when `text` runs the test target `name` by name.
fn names_test_target(text: &str, name: &str) -> bool {
    let needle = format!("--test {name}");
    text.match_indices(&needle).any(|(at, _)| {
        let after = text.get(at + needle.len()..).unwrap_or_default();
        after
            .chars()
            .next()
            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
    })
}

/// True when some non-comment line loops over the files directly under
/// `tests/` and passes each to `--test`.
fn loops_over_top_level_tests(src: &str) -> bool {
    let code: Vec<&str> = src.lines().filter(|l| !is_comment_or_blank(l)).collect();
    code.iter().enumerate().any(|(i, l)| {
        l.contains("in tests/*.rs")
            && code
                .iter()
                .skip(i)
                .take(4)
                .any(|n| n.contains("--test"))
    })
}

fn unrun_target_findings(tree: &Tree) -> Vec<String> {
    let loop_covers = tree
        .workflows
        .iter()
        .any(|(_, src)| loops_over_top_level_tests(src));
    let mut out = Vec::new();
    let named = |name: &str| {
        tree.workflows.iter().any(|(_, src)| {
            src.lines()
                .filter(|l| !is_comment_or_blank(l))
                .any(|l| names_test_target(l, name))
        })
    };
    for t in &tree.top_level_targets {
        if !loop_covers && !named(t) {
            out.push(format!("test target `{t}` (tests/{t}.rs) is run by no job"));
        }
    }
    for t in &tree.other_targets {
        if !named(t) {
            out.push(format!("test target `{t}` is run by no job"));
        }
    }
    out
}

/// Interpreters whose next argument is a script path.
const INTERPRETERS: &[&str] = &["python3", "python", "bash", "sh", "node"];

/// Script paths a run line invokes.
fn script_refs(line: &str) -> Vec<String> {
    let tokens: Vec<String> = line
        .split_whitespace()
        .map(|t| {
            t.trim_matches(['"', '\'', ';', '(', ')', '`'].as_ref())
                .to_string()
        })
        .collect();
    let mut out = Vec::new();
    for (i, tok) in tokens.iter().enumerate() {
        let is_script = [".py", ".sh"].iter().any(|ext| tok.ends_with(ext));
        if !is_script
            || tok.starts_with('/')
            || tok.starts_with('-')
            || tok.starts_with('~')
            || tok.contains(['$', '*', '{', '=', ':'])
        {
            continue;
        }
        let after_interpreter = i
            .checked_sub(1)
            .and_then(|p| tokens.get(p))
            .is_some_and(|prev| INTERPRETERS.contains(&prev.as_str()));
        let looks_like_path = tok.starts_with("./")
            || tok.starts_with("scripts/")
            || tok.starts_with(".github/")
            || tok.contains("/scripts/");
        if after_interpreter || looks_like_path {
            out.push(tok.trim_start_matches("./").to_string());
        }
    }
    out
}

/// `path:` values of the checkout steps in a workflow.
fn checkout_paths(src: &str) -> Vec<String> {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if !line.contains("actions/checkout@") {
            continue;
        }
        let own = indent_of(line);
        for next in lines.iter().skip(i + 1) {
            if is_comment_or_blank(next) {
                continue;
            }
            let t = next.trim();
            if t.starts_with("- ") || indent_of(next) < own {
                break;
            }
            if let Some(v) = value_after(t, "path") {
                out.push(v.trim_matches(['"', '\''].as_ref()).to_string());
            }
        }
    }
    out
}

/// `(working directory, script path)` for every script a workflow invokes.
fn workflow_script_calls(src: &str) -> Vec<(Option<String>, String)> {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Vec::new();
    let mut job_default: Option<String> = None;
    let mut step_indent: Option<usize> = None;
    let mut step: Vec<&str> = Vec::new();
    let flush = |step: &mut Vec<&str>, job_default: &Option<String>, out: &mut Vec<_>| {
        let wd = step
            .iter()
            .find_map(|l| value_after(l.trim(), "working-directory"))
            .map(|v| v.trim_matches(['"', '\''].as_ref()).to_string())
            .or_else(|| job_default.clone());
        for l in step.iter() {
            for r in script_refs(l) {
                out.push((wd.clone(), r));
            }
        }
        step.clear();
    };
    let mut in_defaults = false;
    for line in &lines {
        if is_comment_or_blank(line) {
            continue;
        }
        let ind = indent_of(line);
        let t = line.trim();
        if ind == 2 && t.ends_with(':') {
            // A new job.
            flush(&mut step, &job_default, &mut out);
            job_default = None;
            step_indent = None;
            in_defaults = false;
            continue;
        }
        if ind == 4 && !t.starts_with("- ") {
            flush(&mut step, &job_default, &mut out);
            step_indent = None;
            in_defaults = t == "defaults:";
            if t == "steps:" {
                step_indent = Some(usize::MAX);
            }
            continue;
        }
        if in_defaults {
            if let Some(v) = value_after(t, "working-directory") {
                job_default = Some(v.trim_matches(['"', '\''].as_ref()).to_string());
            }
            continue;
        }
        let Some(si) = step_indent else { continue };
        if t.starts_with("- ") && (si == usize::MAX || ind == si) {
            flush(&mut step, &job_default, &mut out);
            step_indent = Some(ind);
        }
        step.push(line);
    }
    flush(&mut step, &job_default, &mut out);
    out
}

fn missing_script_findings(tree: &Tree, exists: &dyn Fn(&str) -> bool) -> Vec<String> {
    let mut out = Vec::new();
    for (file, src) in &tree.workflows {
        let prefixes = checkout_paths(src);
        for (wd, script) in workflow_script_calls(src) {
            let mut candidates = vec![match &wd {
                Some(d) => format!("{}/{script}", d.trim_end_matches('/')),
                None => script.clone(),
            }];
            for p in &prefixes {
                if let Some(rest) = script.strip_prefix(&format!("{p}/")) {
                    candidates.push(rest.to_string());
                }
            }
            if !candidates.iter().any(|c| exists(c)) {
                out.push(format!("{file}: calls `{script}`, which does not exist"));
            }
        }
    }
    out
}

/// The job ids of a workflow, in order.
fn job_ids(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_jobs = false;
    for line in src.lines() {
        if is_comment_or_blank(line) {
            continue;
        }
        let ind = indent_of(line);
        let t = line.trim();
        if ind == 0 {
            in_jobs = t == "jobs:";
            continue;
        }
        if in_jobs && ind == 2 {
            if let Some(id) = t.strip_suffix(':') {
                out.push(id.to_string());
            }
        }
    }
    out
}

/// The lines of one job's body.
fn job_body<'a>(src: &'a str, id: &str) -> Vec<&'a str> {
    let header = format!("{id}:");
    let mut out = Vec::new();
    let mut inside = false;
    for line in src.lines() {
        if is_comment_or_blank(line) {
            continue;
        }
        let ind = indent_of(line);
        if ind <= 2 {
            if inside {
                break;
            }
            inside = ind == 2 && line.trim() == header;
            continue;
        }
        if inside {
            out.push(line);
        }
    }
    out
}

fn job_needs(body: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for (i, line) in body.iter().enumerate() {
        if indent_of(line) != 4 {
            continue;
        }
        let Some(rest) = value_after(line.trim(), "needs") else {
            continue;
        };
        if !rest.is_empty() {
            if rest.starts_with('[') {
                out.extend(inline_items(rest));
            } else {
                out.push(rest.to_string());
            }
            continue;
        }
        for next in body.iter().skip(i + 1) {
            match next.trim().strip_prefix("- ") {
                Some(item) if indent_of(next) > 4 => out.push(item.trim().to_string()),
                _ => break,
            }
        }
    }
    out
}

fn required_context_findings(tree: &Tree) -> Vec<String> {
    let mut out = Vec::new();
    let claimed = tree.required_contexts.lines().any(|l| {
        let mut parts = l.split('\t');
        parts.next() == Some(REQUIRED_NAME) && parts.next().is_some_and(|b| b.trim() == "main")
    });
    if !claimed {
        out.push(format!(
            "{CONTEXTS_PATH} does not name `{REQUIRED_NAME}` for `main`; branch protection has \
             no single context to bind to"
        ));
    }
    let Some((_, src)) = tree.workflows.iter().find(|(f, _)| f == REQUIRED_WORKFLOW) else {
        out.push(format!("{REQUIRED_WORKFLOW} is missing"));
        return out;
    };
    let ids = job_ids(src);
    if !ids.iter().any(|j| j == REQUIRED_JOB) {
        out.push(format!("{REQUIRED_WORKFLOW} has no `{REQUIRED_JOB}` job"));
        return out;
    }
    let body = job_body(src, REQUIRED_JOB);
    if !body
        .iter()
        .any(|l| value_after(l.trim(), "name") == Some(REQUIRED_NAME))
    {
        out.push(format!(
            "{REQUIRED_WORKFLOW}: `{REQUIRED_JOB}` is not named `{REQUIRED_NAME}`"
        ));
    }
    if !body
        .iter()
        .any(|l| indent_of(l) == 4 && l.contains("if:") && l.contains("!cancelled()"))
    {
        out.push(format!(
            "{REQUIRED_WORKFLOW}: `{REQUIRED_JOB}` does not run after a failure (`!cancelled()`)"
        ));
    }
    let needs: BTreeSet<String> = job_needs(&body).into_iter().collect();
    for id in ids.iter().filter(|j| *j != REQUIRED_JOB) {
        if !needs.contains(id) {
            out.push(format!(
                "{REQUIRED_WORKFLOW}: job `{id}` is not in `{REQUIRED_JOB}`'s needs, so a merge \
                 does not wait for it"
            ));
        }
    }
    out
}

fn findings(tree: &Tree, exists: &dyn Fn(&str) -> bool) -> Vec<String> {
    let mut out = Vec::new();
    if tree.branches.is_empty() {
        out.push(format!(
            "{BRANCHES_PATH} lists no branch; an empty list cannot be violated and so measures \
             nothing"
        ));
    }
    if tree.workflows.is_empty() {
        out.push(String::from("no workflow was found"));
    }
    if tree.top_level_targets.is_empty() && tree.other_targets.is_empty() {
        out.push(String::from("no integration test target was found"));
    }
    out.extend(dead_branch_findings(tree));
    out.extend(unrun_target_findings(tree));
    out.extend(missing_script_findings(tree, exists));
    out.extend(required_context_findings(tree));
    out
}

fn read(root: &Path, rel: &str) -> Result<String, String> {
    std::fs::read_to_string(root.join(rel)).map_err(|e| format!("cannot read `{rel}`: {e}"))
}

/// `[[test]]` names in a Cargo manifest.
fn manifest_test_names(manifest: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_test = false;
    for line in manifest.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_test = t == "[[test]]";
            continue;
        }
        if in_test {
            if let Some(v) = value_after(t, "name") {
                out.push(v.trim_matches('"').to_string());
            }
        }
    }
    out
}

fn load(root: &Path) -> Result<Tree, String> {
    let branches = listed_lines(&read(root, BRANCHES_PATH)?);
    let mut workflows = Vec::new();
    let dir = root.join(".github/workflows");
    let entries = std::fs::read_dir(&dir).map_err(|e| format!("cannot read workflows: {e}"))?;
    for entry in entries {
        let path = entry.map_err(|e| e.to_string())?.path();
        if !path
            .extension()
            .is_some_and(|e| e == "yml" || e == "yaml")
        {
            continue;
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let src = std::fs::read_to_string(&path).map_err(|e| format!("cannot read {name}: {e}"))?;
        workflows.push((name, src));
    }
    workflows.sort();

    let mut top_level_targets = Vec::new();
    let mut other_targets = Vec::new();
    let tests = root.join("tests");
    let entries = std::fs::read_dir(&tests).map_err(|e| format!("cannot read tests/: {e}"))?;
    for entry in entries {
        let path = entry.map_err(|e| e.to_string())?.path();
        let stem = path
            .file_stem()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if path.is_file() && path.extension().is_some_and(|e| e == "rs") {
            top_level_targets.push(stem);
        } else if path.is_dir() && path.join("main.rs").is_file() {
            other_targets.push(stem);
        }
    }
    for name in manifest_test_names(&read(root, "Cargo.toml")?) {
        if !other_targets.contains(&name) && !top_level_targets.contains(&name) {
            other_targets.push(name);
        }
    }
    top_level_targets.sort();
    other_targets.sort();
    let required_contexts = read(root, CONTEXTS_PATH)?;
    Ok(Tree {
        branches,
        workflows,
        top_level_targets,
        other_targets,
        required_contexts,
    })
}

/// Run the gate against `root`.
///
/// # Errors
///
/// Returns every finding, one per line, when any of the four statements fails.
pub fn run(root: &Path) -> Result<String, String> {
    let tree = load(root)?;
    let exists = |rel: &str| root.join(rel).is_file();
    let found = findings(&tree, &exists);
    if found.is_empty() {
        Ok(format!(
            "workflow-integrity OK: {} workflows name only listed branches, {} test targets are \
             run, every called script exists, and `{REQUIRED_NAME}` needs every job in \
             {REQUIRED_WORKFLOW}",
            tree.workflows.len(),
            tree.top_level_targets.len() + tree.other_targets.len()
        ))
    } else {
        Err(format!(
            "workflow-integrity: {} finding(s)\n  {}",
            found.len(),
            found.join("\n  ")
        ))
    }
}

const FIXTURE_CI: &str = "name: CI\non:\n  pull_request:\n    branches: [main]\n  push:\n    \
branches:\n      - main\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - name: \
protoc\n        run: python3 .github/scripts/install_protoc.py\n      - name: root tests\n        \
run: |\n          for f in tests/*.rs; do\n            args+=(--test \"$(basename \"$f\" .rs)\")\n          \
done\n          cargo test --test churn\n  ci-required:\n    name: CI required\n    if: ${{ \
!cancelled() }}\n    needs:\n      - test\n    steps:\n      - run: true\n";

const FIXTURE_IOS: &str = "name: Mobile\non:\n  pull_request:\n    branches: [main]\njobs:\n  ios:\n    \
steps:\n      - name: parity\n        working-directory: mobile/ios\n        run: python3 \
Scripts/check.py --repo ../..\n  budzero:\n    defaults:\n      run:\n        working-directory: \
budzero\n    steps:\n      - run: bash scripts/build.sh\n  flat:\n    steps:\n    - name: flat list\n      \
run: ./scripts/flat.sh\n";

fn fixture() -> Tree {
    Tree {
        branches: vec![String::from("main")],
        workflows: vec![
            (String::from("ci.yml"), String::from(FIXTURE_CI)),
            (String::from("mobile.yml"), String::from(FIXTURE_IOS)),
        ],
        top_level_targets: vec![String::from("notary"), String::from("event_bus")],
        other_targets: vec![String::from("churn")],
        required_contexts: String::from("CI required\tmain\n"),
    }
}

fn fixture_exists(rel: &str) -> bool {
    matches!(
        rel,
        ".github/scripts/install_protoc.py"
            | "mobile/ios/Scripts/check.py"
            | "budzero/scripts/build.sh"
            | "scripts/flat.sh"
    )
}

/// Run positive and negative synthetic canary checks.
///
/// # Errors
///
/// Returns an error string if the clean fixture fails or any tampered fixture
/// passes.
pub fn self_test() -> Result<String, String> {
    let clean = findings(&fixture(), &fixture_exists);
    if !clean.is_empty() {
        return Err(format!("clean fixture refused: {clean:?}"));
    }
    type Tamper = fn(&mut Tree);
    let tampers: [(&str, Tamper); 10] = [
        ("a dead trigger branch", |t| {
            if let Some(w) = t.workflows.get_mut(0) {
                w.1 = w.1.replacen("branches: [main]", "branches: [main, testnet]", 1);
            }
        }),
        ("a dead block-list branch", |t| {
            if let Some(w) = t.workflows.get_mut(0) {
                w.1 = w.1.replacen("      - main\n", "      - main\n      - garden\n", 1);
            }
        }),
        ("a dead base-ref allowlist entry", |t| {
            if let Some(w) = t.workflows.get_mut(1) {
                w.1 = w.1.replacen(
                    "  ios:\n",
                    "  ios:\n    if: contains(fromJSON('[\"main\",\"slice\"]'), github.event.pull_request.base.ref)\n",
                    1,
                );
            }
        }),
        ("a top-level test target with no loop", |t| {
            if let Some(w) = t.workflows.get_mut(0) {
                w.1 = w.1.replacen("for f in tests/*.rs; do", "for f in fixtures/*.rs; do", 1);
            }
        }),
        ("a directory test target nothing runs", |t| {
            t.other_targets.push(String::from("rehearsal"));
        }),
        ("a missing script", |t| {
            if let Some(w) = t.workflows.get_mut(0) {
                w.1 = w.1.replacen("install_protoc.py", "install_protocol.py", 1);
            }
        }),
        ("a script resolved against the wrong working directory", |t| {
            if let Some(w) = t.workflows.get_mut(1) {
                w.1 = w.1.replacen("working-directory: mobile/ios\n", "", 1);
            }
        }),
        ("a job missing from the aggregator", |t| {
            if let Some(w) = t.workflows.get_mut(0) {
                w.1 = w.1.replacen(
                    "  ci-required:\n",
                    "  lint:\n    steps:\n      - run: true\n  ci-required:\n",
                    1,
                );
            }
        }),
        ("a missing script in a flat step list", |t| {
            if let Some(w) = t.workflows.get_mut(1) {
                w.1 = w.1.replacen("./scripts/flat.sh", "./scripts/gone.sh", 1);
            }
        }),
        ("an unclaimed required context", |t| {
            t.required_contexts = String::from("merge-block-default-branch\tmain\n");
        }),
    ];
    for (label, tamper) in tampers {
        let mut tree = fixture();
        tamper(&mut tree);
        if findings(&tree, &fixture_exists).is_empty() {
            return Err(format!("VACUOUS: {label} was not refused"));
        }
    }
    let mut empty = fixture();
    empty.branches.clear();
    if findings(&empty, &fixture_exists).is_empty() {
        return Err(String::from("VACUOUS: an empty branch list was not refused"));
    }
    Ok(String::from(
        "workflow-integrity canary OK: clean fixture passed; 11 tampered fixtures refused",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workflow_integrity_self_test_passes() {
        assert!(self_test().is_ok(), "{:?}", self_test());
    }

    #[test]
    fn a_test_name_is_matched_whole() {
        assert!(names_test_target("cargo test --test churn -- x", "churn"));
        assert!(!names_test_target("cargo test --test churn_extra", "churn"));
    }

    #[test]
    fn checkout_paths_are_read() {
        let src = "jobs:\n  a:\n    steps:\n      - uses: actions/checkout@abc\n        with:\n          path: current\n      - run: true\n";
        assert_eq!(checkout_paths(src), vec![String::from("current")]);
    }
}
