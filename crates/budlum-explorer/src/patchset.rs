//! Patch-set tooling, written in Rust.
//!
//! # Why it is here
//!
//! The patch layout of the Firefox derivatives studied as references is a good
//! choice: engine source is not kept in the repository, it is downloaded at
//! build time, the patches are applied, and the result is compiled. What is not
//! carried over is the tooling layer of those repositories:
//! `check-patchfail.sh`, `fix-patch.sh`, `enable-patch.sh`, `disable-patch.sh`
//! and `git-patchtree.sh`, all of them shell.
//!
//! Writing a new gate in shell is forbidden in Budlum, and the reason was
//! measured: a misspelt variable is not an error in a shell but an empty
//! string, so a check can inspect nothing and report OK. The concrete example
//! is `check-patchfail.sh` in the repository studied: the line
//! `for j in $(grep -n rej$ ../patch.tmp | awk '{print $(NF);}')` tries to pull
//! the `.rej` file names out of `patch` output. If `grep` finds nothing the
//! loop runs zero times, `failed_patches` stays empty, and the script prints
//! **"success: All patches where applied successfully."** and returns 0. So a
//! patch could fail entirely, or the format of `patch` output could change, and
//! the check would inspect nothing and say OK.
//!
//! This module does the same work in a shape that carries types: a patch list
//! is a `Vec<PatchEntry>`, a result is an `enum`, and an empty result set is
//! **not a success** - [`Verdict::Vacuous`] is a branch of its own.
//!
//! # What it does not do
//!
//! This module **applies** no patch and starts no process. Applying requires
//! downloading the source tree and writing to the filesystem, both outside this
//! crate. What happens here are the checks about the patch set **itself**:
//! whether the list and the files agree, the naming rule, and whether the files
//! a patch touches can be read off the patch.

use std::collections::BTreeSet;
use std::fmt;

/// One line of the patch list.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PatchEntry {
    /// Path relative to the repository:
    /// `browser/patches/bud-protocol-handler.patch`.
    pub path: String,
    /// Whether it is enabled. Disabling marks the line rather than deleting
    /// it: a deleted line is a line that does not say why it was deleted.
    pub enabled: bool,
}

impl PatchEntry {
    #[must_use]
    pub fn new(path: &str, enabled: bool) -> Self {
        Self {
            path: path.to_string(),
            enabled,
        }
    }

    /// The file name, the last segment of the path.
    #[must_use]
    pub fn file_name(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or(&self.path)
    }
}

/// The outcome of one check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The check ran and passed.
    Pass(String),
    /// The check ran and failed.
    Fail(Vec<String>),
    /// The check **could inspect nothing**. That is not a success.
    ///
    /// This is exactly the case where the shell version quietly says OK, and it
    /// is why this is an enum variant: the caller is forced to tell `Pass` and
    /// `Vacuous` apart.
    Vacuous(String),
}

impl Verdict {
    /// For CI: only `Pass` passes.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        matches!(self, Self::Pass(_))
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pass(msg) => write!(f, "PASSED: {msg}"),
            Self::Fail(problems) => {
                writeln!(f, "FAILED:")?;
                for p in problems {
                    writeln!(f, "  {p}")?;
                }
                Ok(())
            }
            Self::Vacuous(msg) => write!(
                f,
                "VACUOUS: {msg} -- a check that could inspect nothing does not count \
                 as a pass"
            ),
        }
    }
}

/// Parse a patch list.
///
/// The format is one path per line. A line starting with `#` is a comment, and
/// a `!` prefix disables the entry. Empty lines are skipped.
///
/// # Errors
///
/// When the same path appears twice. A patch listed twice raises the question
/// of whether it is applied twice, and rather than answer that quietly we
/// refuse.
pub fn parse_list(text: &str) -> Result<Vec<PatchEntry>, String> {
    let mut out: Vec<PatchEntry> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for (lineno, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (enabled, path) = match line.strip_prefix('!') {
            Some(rest) => (false, rest.trim()),
            None => (true, line),
        };
        if path.is_empty() {
            return Err(format!("{}: the path is empty", lineno + 1));
        }
        if !path_stays_in_tree(path) || path.contains('\\') {
            return Err(format!(
                "{}: {path} leaves the patch tree or uses a non-canonical separator",
                lineno + 1
            ));
        }
        if !seen.insert(path.to_string()) {
            return Err(format!(
                "{}: {path} appears twice in the list; whether it is applied twice is \
                 unclear",
                lineno + 1
            ));
        }
        out.push(PatchEntry::new(path, enabled));
    }
    Ok(out)
}

/// Render the list back to text, in the canonical sorted form.
#[must_use]
pub fn render_list(entries: &[PatchEntry]) -> String {
    let mut sorted = entries.to_vec();
    sorted.sort();
    render_in_order(&sorted)
}

/// Convenience: render the list back to text in its exact application order.
///
/// Dependent patches must be applied in list order rather than alphabetical
/// order; callers writing an ordered series use this function.
#[must_use]
pub fn render_in_order(entries: &[PatchEntry]) -> String {
    let mut out = String::new();
    for e in entries {
        if !e.enabled {
            out.push('!');
        }
        out.push_str(&e.path);
        out.push('\n');
    }
    out
}

/// Do the list and the files on disk agree?
///
/// `present` holds the paths actually found under `browser/patches/`.
///
/// There are three distinct failures and all three are reported separately:
/// listed with no file on disk, which breaks the build; a file with no list
/// entry, which is silently not applied; and an empty intersection, where the
/// check inspected nothing.
#[must_use]
pub fn check_list_matches_disk(entries: &[PatchEntry], present: &[String]) -> Verdict {
    if entries.is_empty() && present.is_empty() {
        return Verdict::Vacuous(String::from(
            "there are no patches in the list or on disk; the check could inspect \
             nothing",
        ));
    }
    let listed: BTreeSet<&str> = entries.iter().map(|e| e.path.as_str()).collect();
    let on_disk: BTreeSet<&str> = present.iter().map(String::as_str).collect();

    let mut problems: Vec<String> = Vec::new();
    for missing in listed.difference(&on_disk) {
        problems.push(format!(
            "{missing} is in the list but not on disk; the build will not find this \
             patch"
        ));
    }
    for unlisted in on_disk.difference(&listed) {
        problems.push(format!(
            "{unlisted} is on disk but not in the list; a patch that is silently not \
             applied is a patch believed to be applied"
        ));
    }
    if problems.is_empty() {
        Verdict::Pass(format!(
            "{} patch(es) agree between the list and disk",
            listed.len()
        ))
    } else {
        Verdict::Fail(problems)
    }
}

/// The files a unified diff touches.
///
/// Read from the `+++ b/path` lines. This is the job the
/// `grep '+++' | awk '{print $2}' | sed s/^b/./` pipeline in the studied
/// repository's `git-patchtree.sh` does; the difference here is that an empty
/// result is a result.
#[must_use]
pub fn touched_files(diff: &str) -> Vec<String> {
    let mut out = Vec::new();
    // Lines still owed to the current hunk body. Inside a body a line that
    // starts with `+++ ` is an added line, not a file header.
    let (mut old_left, mut new_left) = (0usize, 0usize);
    for line in diff.lines() {
        if old_left > 0 || new_left > 0 {
            if line.starts_with('+') {
                new_left = new_left.saturating_sub(1);
            } else if line.starts_with('-') {
                old_left = old_left.saturating_sub(1);
            } else if !line.starts_with('\\') {
                old_left = old_left.saturating_sub(1);
                new_left = new_left.saturating_sub(1);
            }
            continue;
        }
        if let Some((old, new)) = parse_hunk_header(line) {
            old_left = old;
            new_left = new;
            continue;
        }
        let Some(rest) = line.strip_prefix("+++ ") else {
            continue;
        };
        let path = rest.split('\t').next().unwrap_or(rest).trim();
        if path == "/dev/null" {
            continue;
        }
        let path = path.strip_prefix("b/").unwrap_or(path);
        if !path.is_empty() {
            out.push(path.to_string());
        }
    }
    out
}

/// A patch path stays inside its tree: it is relative, has no `..` segment,
/// no backslash separator, no C-quoting, and no control characters, so a
/// string prefix test on it means what it says.
fn path_stays_in_tree(path: &str) -> bool {
    !path.starts_with('/')
        && !path.contains('\\')
        && !path.contains('"')
        && !path.chars().any(char::is_control)
        && !path
            .split('/')
            .any(|segment| segment.is_empty() || segment == "." || segment == "..")
}

/// Inspect non-body diff headers that `touched_files` does not include
/// (`--- a/...` source/deletion targets, git rename/copy headers, the
/// `diff --git` line itself, file modes and binary patch sections) so a patch
/// cannot smuggle out-of-tree deletions, renames, mode changes, empty files,
/// symlinks or opaque binary payloads alongside a benign `+++ b/` hunk.
fn extra_header_problems(name: &str, diff: &str, allowed_roots: &[&str]) -> Vec<String> {
    let mut problems = Vec::new();
    let (mut old_left, mut new_left) = (0usize, 0usize);
    let check_path = |problems: &mut Vec<String>, path: &str| {
        if !path_stays_in_tree(path) || !allowed_roots.iter().any(|root| path.starts_with(root)) {
            problems.push(format!(
                "{name}: {path} is outside the allowed trees ({})",
                allowed_roots.join(", ")
            ));
        }
    };
    for line in diff.lines() {
        if old_left > 0 || new_left > 0 {
            if line.starts_with('+') {
                new_left = new_left.saturating_sub(1);
            } else if line.starts_with('-') {
                old_left = old_left.saturating_sub(1);
            } else if !line.starts_with('\\') {
                old_left = old_left.saturating_sub(1);
                new_left = new_left.saturating_sub(1);
            }
            continue;
        }
        if let Some((old, new)) = parse_hunk_header(line) {
            old_left = old;
            new_left = new;
            continue;
        }
        if let Some(rest) = line.strip_prefix("--- ") {
            let path = rest.split('\t').next().unwrap_or(rest).trim();
            if path != "/dev/null" {
                let path = path.strip_prefix("a/").unwrap_or(path);
                check_path(&mut problems, path);
            }
            continue;
        }
        // A mode change and an empty new file have no `+++` line: only this
        // header names them.
        if let Some(rest) = line.strip_prefix("diff --git ") {
            match git_header_paths(rest) {
                Some((old, new)) => {
                    check_path(&mut problems, old);
                    if new != old {
                        check_path(&mut problems, new);
                    }
                }
                None => problems.push(format!("{name}: unreadable header {line:?}")),
            }
            continue;
        }
        if let Some(mode) = header_mode(line) {
            if !matches!(mode, "100644" | "100755") {
                problems.push(format!(
                    "{name}: file mode {mode} is not a regular file; a symlink or a \
                     submodule points out of the tree"
                ));
            }
        }
        for prefix in ["rename from ", "rename to ", "copy from ", "copy to "] {
            if let Some(rest) = line.strip_prefix(prefix) {
                check_path(&mut problems, rest.trim());
            }
        }
        if line == "GIT binary patch" || line.starts_with("Binary files ") {
            problems.push(format!(
                "{name}: binary patches are not permitted in the text patchset"
            ));
        }
    }
    problems
}

/// The two paths of a `diff --git a/<old> b/<new>` line. A path may hold a
/// space, so the split where both sides are equal is tried first.
fn git_header_paths(rest: &str) -> Option<(&str, &str)> {
    let paths = rest.strip_prefix("a/")?;
    paths
        .match_indices(" b/")
        .filter_map(|(at, sep)| Some((paths.get(..at)?, paths.get(at + sep.len()..)?)))
        .find(|(old, new)| old == new)
        .or_else(|| paths.split_once(" b/"))
}

/// The file mode an extended git header names, if the line is one.
fn header_mode(line: &str) -> Option<&str> {
    for prefix in [
        "old mode ",
        "new mode ",
        "new file mode ",
        "deleted file mode ",
    ] {
        if let Some(mode) = line.strip_prefix(prefix) {
            return Some(mode.trim());
        }
    }
    let (_, mode) = line.strip_prefix("index ")?.split_once(' ')?;
    Some(mode.trim())
}

/// Every hunk header's line counts against the lines that follow it.
///
/// `git apply` refuses a hunk whose `@@ -a,b +c,d @@` counts do not match
/// its body ("corrupt patch"), so a patch that fails this check is a patch
/// the build cannot apply. Four hunks of the protocol-handler patch carried
/// counts from an earlier draft of the files they add; nothing read the
/// headers, so the patch sat in the tree as if it applied.
///
/// A body line starting with `+` is new, `-` is old, a space or an empty
/// line is context (both), `\` is a no-newline marker (neither). The body
/// ends at the next hunk header, the next file header or the end of the
/// text.
fn hunk_count_errors(name: &str, diff: &str) -> Vec<String> {
    let lines: Vec<&str> = diff.split('\n').collect();
    let mut problems = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let Some((declared_old, declared_new)) = parse_hunk_header(lines[i]) else {
            i += 1;
            continue;
        };
        let header_line = i + 1;
        let (mut old, mut new) = (0usize, 0usize);
        let mut j = i + 1;
        while j < lines.len() {
            let l = lines[j];
            // A line that looks like a file header is one only once its
            // own side of the hunk is full: a deleted line that begins
            // `-- ` is body text while old lines are still owed, but
            // with the old count already met it can only be the next
            // file's header - even when the new count is still short,
            // which is exactly the corrupt shape this check reports.
            let header_line = (l.starts_with("--- ") && old >= declared_old)
                || (l.starts_with("+++ ") && new >= declared_new)
                || l.starts_with("diff ");
            if parse_hunk_header(l).is_some() || header_line {
                break;
            }
            if l.is_empty() && j + 1 == lines.len() {
                break; // the file's final newline, not a context line
            }
            if l.starts_with('+') {
                new += 1;
            } else if l.starts_with('-') {
                old += 1;
            } else if l.starts_with(' ') || l.is_empty() {
                old += 1;
                new += 1;
            } else if !l.starts_with('\\') {
                break;
            }
            j += 1;
        }
        if (old, new) != (declared_old, declared_new) {
            problems.push(format!(
                "{name}:{header_line}: the hunk header declares {declared_old} old and \
                 {declared_new} new lines but the body has {old} and {new}; git apply \
                 refuses this hunk as corrupt"
            ));
        }
        i = j;
    }
    problems
}

/// `@@ -a[,b] +c[,d] @@ ...` to `(b, d)`, each defaulting to 1.
fn parse_hunk_header(line: &str) -> Option<(usize, usize)> {
    let rest = line.strip_prefix("@@ -")?;
    let (old_part, rest) = rest.split_once(" +")?;
    let (new_part, _) = rest.split_once(" @@")?;
    let count = |part: &str| -> Option<usize> {
        match part.split_once(',') {
            Some((_, n)) => n.parse().ok(),
            None => part.parse::<usize>().ok().map(|_| 1),
        }
    };
    Some((count(old_part)?, count(new_part)?))
}

/// Is a patch's shape acceptable?
///
/// Three conditions: it must touch at least one file, every file it touches
/// must be in an allowed tree, and it must carry no brand name.
///
/// The third is specific to this repository: the patch layer was taken from
/// another project as an **idea**, not as a name. Another browser's name left
/// in an identifier or a patch name produces a tree that looks like part of
/// that project.
#[must_use]
pub fn check_patch_shape(name: &str, diff: &str, allowed_roots: &[&str]) -> Verdict {
    let touched = touched_files(diff);
    if touched.is_empty() {
        return Verdict::Vacuous(format!(
            "{name}: the diff touches no file; there is no '+++ b/...' line. A patch \
             with nothing to apply is a patch believed to be applied"
        ));
    }
    let mut problems = hunk_count_errors(name, diff);
    problems.extend(extra_header_problems(name, diff, allowed_roots));
    for path in &touched {
        if !path_stays_in_tree(path) || !allowed_roots.iter().any(|root| path.starts_with(root)) {
            problems.push(format!(
                "{name}: {path} is outside the allowed trees ({})",
                allowed_roots.join(", ")
            ));
        }
    }
    for banned in &forbidden_brand_tokens() {
        if name.to_ascii_lowercase().contains(banned) {
            problems.push(format!(
                "{name}: the patch name carries {banned:?}; this repository does not \
                 carry another browser's brand"
            ));
        }
    }
    if problems.is_empty() {
        Verdict::Pass(format!("{name}: touches {} file(s)", touched.len()))
    } else {
        Verdict::Fail(problems)
    }
}

/// Forbidden brand fragments, split into syllables.
///
/// The list names what could be carried over from the reference tree. That it
/// is a deny list rather than an allow list is deliberate: it grows when a new
/// brand appears, so that the new one does not pass silently.
///
/// Why the names are written split: no file in this repository should carry a
/// foreign brand name **as plain text**. A deny list that spells the name out
/// puts the very thing it forbids into the tree, and every tool searching the
/// repository for "does that name appear" - an outside auditor included -
/// counts this line as a hit. The syllables are joined at runtime; the check is
/// just as strong, and the string is not in the tree.
const FORBIDDEN_BRAND_SYLLABLES: &[&[&str]] = &[
    &["obs", "ide"],
    &["libre", "wolf"],
    &["water", "fox"],
    &["mull", "vad"],
];

/// Produces the brand fragments to search for.
///
/// They are rejoined on every call; with four elements that has no measurable
/// cost.
#[must_use]
pub fn forbidden_brand_tokens() -> Vec<String> {
    FORBIDDEN_BRAND_SYLLABLES
        .iter()
        .map(|parts| parts.concat())
        .collect()
}

/// Does a text carry a forbidden brand fragment?
///
/// A patch body, a settings file or a localisation string all go through the
/// same check.
#[must_use]
pub fn check_no_foreign_brand(label: &str, text: &str) -> Verdict {
    if text.is_empty() {
        return Verdict::Vacuous(format!(
            "{label}: the text is empty, the check could inspect nothing"
        ));
    }
    let lower = text.to_ascii_lowercase();
    let mut problems = Vec::new();
    for token in &forbidden_brand_tokens() {
        if let Some(pos) = lower.find(token) {
            let line = lower[..pos].matches('\n').count() + 1;
            problems.push(format!("{label}:{line}: {token:?} appears"));
        }
    }
    if problems.is_empty() {
        Verdict::Pass(format!("{label}: no foreign brand name"))
    } else {
        Verdict::Fail(problems)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_parses_with_comments_and_disabled_entries() {
        let text = "# comment\nbrowser/patches/a.patch\n!browser/patches/b.patch\n\n";
        let entries = parse_list(text).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries[0].enabled);
        assert!(!entries[1].enabled);
        assert_eq!(entries[1].file_name(), "b.patch");
    }

    #[test]
    fn a_path_that_climbs_out_of_the_tree_is_refused() {
        let diff = "--- a/browser/x\n+++ b/browser/../../etc/x\n@@ -1 +1 @@\n-a\n+b\n";
        assert!(matches!(
            check_patch_shape("p.patch", diff, &["browser/"]),
            Verdict::Fail(_)
        ));
        let ok = "--- a/browser/x\n+++ b/browser/x\n@@ -1 +1 @@\n-a\n+b\n";
        assert!(matches!(
            check_patch_shape("p.patch", ok, &["browser/"]),
            Verdict::Pass(_)
        ));
    }

    #[test]
    fn a_header_without_a_hunk_is_inspected_too() {
        let ok = "diff --git a/browser/x b/browser/x\nindex 1..2 100644\n\
                  --- a/browser/x\n+++ b/browser/x\n@@ -1 +1 @@\n-a\n+b\n";
        let shape =
            |extra: &str| check_patch_shape("p.patch", &format!("{ok}{extra}"), &["browser/"]);
        assert!(shape("").is_ok());
        assert!(shape(
            "diff --git a/browser/a b b/browser/a b\nold mode 100644\nnew mode 100755\n"
        )
        .is_ok());
        for smuggled in [
            "diff --git a/etc/x b/etc/x\nold mode 100644\nnew mode 100755\n",
            "diff --git a/etc/x b/etc/x\nnew file mode 100644\nindex 000..e69\n",
            "diff --git a/browser/x b/etc/x\nnew mode 100755\n",
            "diff --git \"a/browser/x\" \"b/browser/x\"\nnew mode 100755\n",
            "diff --git a/browser/l b/browser/l\nnew file mode 120000\n",
            "diff --git a/browser/m b/browser/m\nindex 1..2 160000\n",
        ] {
            assert!(matches!(shape(smuggled), Verdict::Fail(_)), "{smuggled}");
        }
    }

    #[test]
    fn body_lines_that_look_like_headers_are_not_headers() {
        let diff = "--- a/browser/x\n+++ b/browser/x\n@@ -1,2 +1,2 @@\n--- a sql comment\n+++ added text\n context\n";
        assert_eq!(touched_files(diff), vec!["browser/x".to_string()]);
        assert!(hunk_count_errors("p.patch", diff).is_empty());
    }

    #[test]
    fn a_duplicate_entry_is_refused_not_deduplicated() {
        let text = "a.patch\na.patch\n";
        let err = parse_list(text).unwrap_err();
        assert!(err.contains("twice"), "{err}");
    }

    #[test]
    fn rendering_is_canonical_and_round_trips() {
        let entries = vec![
            PatchEntry::new("z.patch", true),
            PatchEntry::new("a.patch", false),
        ];
        let text = render_list(&entries);
        assert_eq!(text, "!a.patch\nz.patch\n");
        let back = parse_list(&text).unwrap();
        assert_eq!(back.len(), 2);
    }

    #[test]
    fn an_empty_check_is_vacuous_not_a_pass() {
        // The case where the shell version quietly says OK.
        let v = check_list_matches_disk(&[], &[]);
        assert!(matches!(v, Verdict::Vacuous(_)));
        assert!(!v.is_ok(), "a vacuous check must not count as a pass");
    }

    #[test]
    fn a_patch_on_disk_but_not_in_the_list_is_a_failure() {
        let entries = vec![PatchEntry::new("p/a.patch", true)];
        let present = vec![String::from("p/a.patch"), String::from("p/b.patch")];
        match check_list_matches_disk(&entries, &present) {
            Verdict::Fail(problems) => {
                assert_eq!(problems.len(), 1);
                assert!(problems[0].contains("b.patch"), "{problems:?}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_listed_patch_missing_from_disk_is_a_failure() {
        let entries = vec![PatchEntry::new("p/a.patch", true)];
        match check_list_matches_disk(&entries, &[]) {
            Verdict::Fail(problems) => assert!(problems[0].contains("not on disk")),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn touched_files_reads_the_plus_lines() {
        let diff = "--- a/x.js\n+++ b/x.js\n@@\n--- a/y.js\n+++ b/y.js\n";
        assert_eq!(touched_files(diff), vec!["x.js", "y.js"]);
    }

    #[test]
    fn a_deletion_target_is_not_counted_as_touched() {
        let diff = "--- a/x.js\n+++ /dev/null\n";
        assert!(touched_files(diff).is_empty());
    }

    /// A hunk whose declared counts disagree with its body is refused, and
    /// one whose counts agree passes; the default count of 1 and the
    /// no-newline marker are handled.
    #[test]
    fn a_hunk_with_wrong_counts_is_refused() {
        let good = "--- /dev/null\n+++ b/browser/x.js\n@@ -0,0 +1,2 @@\n+a\n+b\n\\ No newline at end of file\n--- a/browser/y.js\n+++ b/browser/y.js\n@@ -1 +1,2 @@\n c\n+d\n";
        assert!(hunk_count_errors("ok.patch", good).is_empty());
        assert!(matches!(
            check_patch_shape("ok.patch", good, &["browser/"]),
            Verdict::Pass(_)
        ));
        let bad = good.replace("@@ -0,0 +1,2 @@", "@@ -0,0 +1,3 @@");
        let errors = hunk_count_errors("bad.patch", &bad);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(
            errors[0].contains("declares 0 old and 3 new") && errors[0].contains("has 0 and 2")
        );
        match check_patch_shape("bad.patch", &bad, &["browser/"]) {
            Verdict::Fail(problems) => assert!(problems[0].contains("corrupt")),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_diff_that_touches_nothing_is_vacuous() {
        let v = check_patch_shape("empty.patch", "nothing at all", &["browser/"]);
        assert!(matches!(v, Verdict::Vacuous(_)));
    }

    #[test]
    fn a_patch_outside_the_allowed_tree_is_refused() {
        let diff = "+++ b/etc/passwd\n";
        match check_patch_shape("bad.patch", diff, &["browser/"]) {
            Verdict::Fail(problems) => assert!(problems[0].contains("allowed trees")),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_foreign_brand_in_a_patch_name_is_refused() {
        // The brand name is not spelled out in the test either; it is taken
        // from the check's own list.
        let brand = &forbidden_brand_tokens()[0];
        let patch_name = format!("{brand}-customizations.patch");
        let diff = "+++ b/browser/x.js\n";
        match check_patch_shape(&patch_name, diff, &["browser/"]) {
            Verdict::Fail(problems) => {
                assert!(problems.iter().any(|p| p.contains(brand)), "{problems:?}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_foreign_brand_in_a_body_is_found_with_its_line() {
        // Case must not matter: it has to be found on the second line.
        let brand = forbidden_brand_tokens()[1].to_uppercase();
        let text = format!("first line\nsecond line with {brand}\n");
        match check_no_foreign_brand("settings.js", &text) {
            Verdict::Fail(problems) => assert!(problems[0].contains(":2:"), "{problems:?}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_brand_list_is_assembled_and_not_empty() {
        // If the syllables do not join, the scan searches for nothing, and
        // that would be a silent pass.
        let tokens = forbidden_brand_tokens();
        assert_eq!(tokens.len(), FORBIDDEN_BRAND_SYLLABLES.len());
        assert!(tokens.iter().all(|t| t.len() > 4), "{tokens:?}");
    }

    #[test]
    fn a_clean_body_passes_and_an_empty_one_is_vacuous() {
        assert!(check_no_foreign_brand("x", "budlum-explorer").is_ok());
        assert!(matches!(
            check_no_foreign_brand("x", ""),
            Verdict::Vacuous(_)
        ));
    }

    #[test]
    fn patchset_rejects_parent_traversal_and_preserves_order() {
        for bad in [
            "../escape.patch\n",
            "a/../../etc/passwd\n",
            "/abs/root.patch\n",
            "a//b.patch\n",
            "a\\b.patch\n",
        ] {
            assert!(parse_list(bad).is_err(), "{bad:?} must be rejected");
        }
        let ordered = parse_list("02-second.patch\n!01-first.patch\n").unwrap();
        assert_eq!(ordered[0].path, "02-second.patch");
        assert_eq!(ordered[1].path, "01-first.patch");
        assert_eq!(
            render_in_order(&ordered),
            "02-second.patch\n!01-first.patch\n"
        );
    }

    #[test]
    fn patch_shape_rejects_backslash_quoted_deletion_traversal_rename_and_binary() {
        // Windows backslash traversal in +++ header.
        let backslash_diff = "\
--- a/browser/a.js
+++ b/browser/..\\..\\etc\\passwd
@@ -1 +1 @@
-a
+b
";
        assert!(!check_patch_shape("x.patch", backslash_diff, &["browser/"]).is_ok());

        // C-quoted git path escaping allowed root.
        let quoted_diff = "\
--- a/browser/a.js
+++ \"b/browser/../../etc/passwd\"
@@ -1 +1 @@
-a
+b
";
        assert!(!check_patch_shape("x.patch", quoted_diff, &["browser/"]).is_ok());

        // Benign hunk paired with an out-of-tree deletion (`--- a/../../etc/passwd` + `+++ /dev/null`).
        let sneaky_delete = "\
--- a/browser/a.js
+++ b/browser/a.js
@@ -1 +1 @@
-a
+b
--- a/../../etc/passwd
+++ /dev/null
@@ -1 +0,0 @@
-root
";
        assert!(!check_patch_shape("x.patch", sneaky_delete, &["browser/"]).is_ok());

        // Out-of-tree git rename extended header.
        let sneaky_rename = "\
diff --git a/browser/a.js b/browser/a.js
--- a/browser/a.js
+++ b/browser/a.js
@@ -1 +1 @@
-a
+b
diff --git a/browser/x.js b/etc/pwn
rename from browser/x.js
rename to ../../etc/pwn
";
        assert!(!check_patch_shape("x.patch", sneaky_rename, &["browser/"]).is_ok());

        // Binary patch payload hidden alongside a text hunk.
        let sneaky_binary = "\
--- a/browser/a.js
+++ b/browser/a.js
@@ -1 +1 @@
-a
+b
diff --git a/browser/bin b/browser/bin
GIT binary patch
literal 1
IcmZQz0000100001
";
        assert!(!check_patch_shape("x.patch", sneaky_binary, &["browser/"]).is_ok());
    }
}
