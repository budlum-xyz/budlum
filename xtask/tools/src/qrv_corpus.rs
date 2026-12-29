//! `qrv-corpus`: measure the QR video machine on the corpus of
//! `benches/qrv_corpus.toml` and on this repository's own history.
//!
//! * `measure [DIR] [CLASS...]` runs the machine's `corpus` example in a
//!   release build: every file is held to its digest, stored, rebuilt from its
//!   symbols alone and compared, and the table is printed.
//! * `history [COUNT]` takes the last COUNT (1 000) changes of files in the
//!   git log, stores each new version beside the one before it, and prints
//!   what they came to.

use std::path::Path;
use std::process::Command;

const MACHINE: &str = "crates/bud-qrv/Cargo.toml";
/// Longer versions are left out: a generated file is no change by hand.
const MOST_BYTES: usize = 4 << 20;

fn example(root: &Path, name: &str, args: &[&str]) -> Result<(), String> {
    let status = Command::new("cargo")
        .args(["run", "--release", "--locked", "--quiet"])
        .args(["--manifest-path", MACHINE, "--example", name, "--"])
        .args(args)
        .current_dir(root)
        .status()
        .map_err(|e| format!("cargo: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("the `{name}` measurement stopped: {status}"))
    }
}

fn git(root: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let out = Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .map_err(|e| format!("git: {e}"))?;
    if out.status.success() {
        Ok(out.stdout)
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_owned())
    }
}

/// The two blobs of every changed file in `git log --raw`.
fn changes(log: &str) -> Vec<(&str, &str)> {
    log.lines()
        .filter_map(|line| {
            // :100644 100644 <old> <new> M\t<path>
            let mut words = line.strip_prefix(':')?.split_whitespace().skip(2);
            let (old, new) = (words.next()?, words.next()?);
            words.next()?.starts_with('M').then_some((old, new))
        })
        .collect()
}

fn history(root: &Path, count: usize) -> Result<String, String> {
    let log = git(
        root,
        &["log", "--raw", "--no-abbrev", "--no-renames", "--format="],
    )?;
    let log = String::from_utf8_lossy(&log);
    let dir = crate::support::make_temp_dir("bud-versions")?;
    let mut kept = 0usize;
    let mut result = Ok(());
    for (old, new) in changes(&log) {
        if kept == count {
            break;
        }
        // A shallow clone does not hold every blob.
        let (Ok(a), Ok(b)) = (
            git(root, &["cat-file", "blob", old]),
            git(root, &["cat-file", "blob", new]),
        ) else {
            continue;
        };
        if a.is_empty() || b.is_empty() || a.len().max(b.len()) > MOST_BYTES {
            continue;
        }
        result = std::fs::write(dir.join(format!("{kept:04}.a")), a)
            .and_then(|()| std::fs::write(dir.join(format!("{kept:04}.b")), b))
            .map_err(|e| format!("{}: {e}", dir.display()));
        if result.is_err() {
            break;
        }
        kept += 1;
    }
    let ran = result.and_then(|()| {
        if kept == 0 {
            return Err("the git log holds no change to measure".to_owned());
        }
        let at = dir.to_string_lossy();
        example(root, "versions", &[&at, &kept.to_string()])
    });
    let _ = std::fs::remove_dir_all(&dir);
    ran.map(|()| format!("qrv-corpus OK: {kept} changes of the history came back"))
}

/// Run the tool.
///
/// # Errors
///
/// When a file does not come back, or the words are not the tool's.
pub fn run(root: &Path, args: &[&str]) -> Result<String, String> {
    match args {
        ["measure", rest @ ..] => {
            // A relative folder is the caller's, not the repository's.
            let dir = rest
                .first()
                .map(|d| std::path::absolute(d).map_err(|e| format!("{d}: {e}")))
                .transpose()?;
            let dir = dir.map(|d| d.to_string_lossy().into_owned());
            let words: Vec<&str> = dir
                .as_deref()
                .into_iter()
                .chain(rest.iter().skip(1).copied())
                .collect();
            example(root, "corpus", &words)?;
            Ok("qrv-corpus OK: every file here came back bit for bit".to_owned())
        }
        ["history"] => history(root, 1_000),
        ["history", count] => {
            let count = count
                .parse()
                .map_err(|_| format!("`{count}` is no count"))?;
            history(root, count)
        }
        _ => Err("qrv-corpus measure [DIR] [CLASS...] | history [COUNT]".to_owned()),
    }
}

/// Self-test: the log is read for changed files alone.
///
/// # Errors
///
/// When an added file passes for a change.
pub fn self_test() -> Result<String, String> {
    let log = ":100644 100644 aa bb M\tsrc/a.rs\n:000000 100644 00 cc A\tsrc/b.rs\n\n";
    if changes(log) != [("aa", "bb")] {
        return Err("the git log was read wrong".to_owned());
    }
    Ok("qrv-corpus self-test OK".to_owned())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_canary_holds() {
        assert!(super::self_test().is_ok());
    }

    #[test]
    fn other_words_are_refused() {
        assert!(super::run(std::path::Path::new("."), &["weigh"]).is_err());
    }
}
