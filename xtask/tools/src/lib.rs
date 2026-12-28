// Unsafe lock: this crate currently has 0 unsafe. The moment an `unsafe` block
// enters, the build FAILs (a regression gate). The same policy as the main crate.
#![forbid(unsafe_code)]
//! Repository tools, in Rust.
//!
//! # Why this crate exists
//!
//! `xtask/gates` moved the gates from shell to Rust and states its reasoning in
//! its own header. The same reasoning holds for scripts that are **not gates**,
//! and at one point it holds more strongly: when a gate falls CI turns red and
//! somebody looks; a tool silently doing the wrong thing is visible to nobody.
//!
//! Three shell failures measured in this tree:
//!
//!   * `set -u` catches an **unassigned** variable, it does not catch an
//!     **empty** one. With `VAR=""`, `rm -rf "$VAR/"` runs. `ShellCheck`
//!     carries an open feature request for this class and it was not closed.
//!   * `grep -q` asks "does this text occur"; the right question is usually
//!     "what is this value". In this tree a wrongly scaled ratio and a stale
//!     factor passed two separate gates for exactly this reason.
//!   * There is no type between a path, a number and a label; a script that
//!     compares the wrong two things compiles and runs.
//!
//! # Shape
//!
//! Every tool is a module, every module has a `run` function returning
//! `Result<String, String>`. The `Ok` side is the successful output itself,
//! the `Err` side is the finding. No tool calls `process::exit` from inside,
//! so each of them can be called from a test.
//!
//! # Migration order
//!
//! The scripts are moved one by one, not in a single step. In the first round
//! the four that **no workflow calls** go over: `run_nodes.sh`,
//! `pre-push-check.sh`, `generate_zkvm_seed_corpus.sh` and
//! `backup_restore_drill.sh`. Converting these cannot break CI, because CI
//! does not call them anyway.
//!
//! Moved in the second round: the five scripts called from workflows
//! (`audit-deps`, `generate-sbom`, `smoke_rpc`, `docker-smoke-mainnet`,
//! `devnet-multinode-smoke`), each together with its own workflow change. Their
//! modules are `audit_deps`, `sbom`, `smoke_rpc`, `docker_smoke` and
//! `multinode_smoke`; `rpc` and `json` are the std-only HTTP and JSON helpers
//! they share.
//! `coverage-report.sh` was not called and parsed `cargo llvm-cov` output; its
//! counterpart is the `module-coverage` gate in `xtask/gates`, and the script
//! is gone.

use std::path::{Path, PathBuf};
use std::process::Command;

pub mod ai_test_verifier;
pub mod audit_deps;
pub mod audit_guard;
pub mod backup_drill;
pub mod class_rule;
pub mod class_table;
pub mod clippy_extra_report;
pub mod contracts;
pub mod dep_snapshot;
pub mod devnet;
pub mod docker_smoke;
pub mod fsf_fit;
pub mod json;
pub mod merge_gate;
pub mod multinode_smoke;
pub mod placement_table;
pub mod pq_measure;
pub mod prepush;
pub mod propagation;
pub mod qrv_corpus;
pub mod report;
pub mod resource_sample;
pub mod rpc;
pub mod sarif;
pub mod sbom;
pub mod seed_corpus;
pub mod smoke_rpc;
pub mod stark_soundness;
pub mod step_reachability;
pub mod support;
pub mod testnet_genesis;
pub mod testnet_rehearsal;
pub mod web_client;

/// Find the repository root.
///
/// The working directory decides: the tools walk up from it to the first
/// directory holding a `Cargo.toml`, a `src/` tree and the `xtask/gates`
/// crate. Only when that walk finds nothing does the path compiled into the
/// binary count, and it is checked the same way before it is trusted.
///
/// The third marker is what tells the checkout root from a member crate.
/// `bud/`, `budzero/bud-proof/`, `xtask/gates/` and `xtask/tools/` each
/// carry a manifest and a `src/` tree too, so a tool started inside one of
/// them used to take that crate for the root and run `.git`, `data`,
/// `target` and `fuzz/corpus` work there. The root manifest is a package,
/// not a workspace, so `[workspace]` cannot be the marker.
///
/// The order matters. `option_env!("CARGO_MANIFEST_DIR")` is the checkout the
/// binary was *built* in, and it used to be consulted first. A tool built in
/// one checkout and run in another then pointed `prepush`, `devnet` and
/// `backup_drill` at the stale tree for as long as it still had a manifest,
/// and ran commands or wrote files there rather than where the operator
/// stood.
///
/// # Panics
///
/// Panics if the working directory cannot be read. A tool that cannot read its
/// working directory has no work to do anyway.
#[must_use]
pub fn repo_root() -> PathBuf {
    let cwd = std::env::current_dir().expect("the working directory could not be read");
    root_above(&cwd).unwrap_or_else(|| {
        option_env!("CARGO_MANIFEST_DIR")
            .and_then(|dir| Path::new(dir).parent().and_then(Path::parent))
            .filter(|root| is_repo_root(root))
            .map_or(cwd, Path::to_path_buf)
    })
}

/// [`repo_root`], refused when the result is not a Budlum checkout. A tool
/// that started outside the repository must fail rather than act in the
/// working directory.
///
/// # Errors
///
/// When neither the working directory nor the build path is a checkout.
pub fn checked_repo_root() -> Result<PathBuf, String> {
    let root = repo_root();
    if is_repo_root(&root) {
        Ok(root)
    } else {
        Err(format!(
            "{} is not a Budlum checkout; run the tool inside the repository",
            root.display()
        ))
    }
}

/// The nearest repository root at or above `start`, if there is one.
fn root_above(start: &Path) -> Option<PathBuf> {
    start
        .ancestors()
        .find(|dir| is_repo_root(dir))
        .map(Path::to_path_buf)
}

/// A repository root carries the manifest, the source tree and the gates
/// crate; a member crate carries the first two only.
fn is_repo_root(dir: &Path) -> bool {
    dir.join("Cargo.toml").is_file()
        && dir.join("src").is_dir()
        && dir.join("xtask/gates/Cargo.toml").is_file()
}

/// Run a command and return **without losing** the exit code.
///
/// The shell equivalent was `cmd || true` or `cmd; RC=$?`, and both are easily
/// written wrongly: the first swallows the error, and the second loses `$?` the
/// moment another command slips in between. Here the exit code is a return
/// value, not an effect.
///
/// # Errors
///
/// Returns an error if the process cannot be started (including `ENOENT`). If
/// the process runs and returns non-zero that is **not an error**: the exit
/// code is returned inside `Ok` and the caller makes the decision.
pub fn run_capturing_status(program: &str, args: &[&str], cwd: &Path) -> Result<i32, String> {
    let status = Command::new(program)
        .args(args)
        .current_dir(cwd)
        .status()
        .map_err(|e| format!("`{program}` could not be run: {e}"))?;
    // 128+signal is the shell's convention for a process killed by a signal.
    // If there is no code, a signal killed the process, and counting that as 0
    // would be wrong.
    Ok(status.code().unwrap_or(-1))
}

/// Run a command; a non-zero exit is an error.
///
/// # Errors
///
/// If the process cannot be started or returns non-zero.
pub fn run_checked(program: &str, args: &[&str], cwd: &Path) -> Result<(), String> {
    let code = run_capturing_status(program, args, cwd)?;
    if code == 0 {
        Ok(())
    } else {
        Err(format!(
            "`{program} {}` exited with code {code}",
            args.join(" ")
        ))
    }
}

/// Say whether a program is on `PATH`.
///
/// The equivalent of the shell's `command -v X >/dev/null 2>&1`.
#[must_use]
pub fn has_program(program: &str) -> bool {
    let Ok(path) = std::env::var("PATH") else {
        return false;
    };
    std::env::split_paths(&path).any(|dir| {
        let candidate = dir.join(program);
        candidate.is_file() || candidate.with_extension("exe").is_file()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_directory_outside_the_repository_is_not_a_root() {
        assert!(!is_repo_root(&std::env::temp_dir()));
        assert!(checked_repo_root().is_ok());
    }

    #[test]
    fn repo_root_has_a_manifest_and_a_source_tree() {
        let root = repo_root();
        assert!(
            root.join("Cargo.toml").is_file(),
            "the root has to carry a manifest: {}",
            root.display()
        );
        assert!(
            root.join("src").is_dir(),
            "the root has to carry the source tree: {}",
            root.display()
        );
    }

    /// The directory the tool is run from wins over the path compiled into
    /// the binary: a checkout with a manifest and a source tree above the
    /// working directory is the root, whatever `CARGO_MANIFEST_DIR` said at
    /// build time.
    #[test]
    fn repo_root_follows_the_working_directory() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .subsec_nanos();
        let fake =
            std::env::temp_dir().join(format!("budlum-tools-root-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(fake.join("src/deeper")).expect("scratch tree");
        std::fs::create_dir_all(fake.join("xtask/gates/src")).expect("scratch gates crate");
        std::fs::create_dir_all(fake.join("bud/src")).expect("scratch member crate");
        std::fs::write(fake.join("Cargo.toml"), "[package]\n").expect("scratch manifest");
        std::fs::write(fake.join("xtask/gates/Cargo.toml"), "[package]\n")
            .expect("scratch gates manifest");
        std::fs::write(fake.join("bud/Cargo.toml"), "[package]\n")
            .expect("scratch member manifest");
        let found = root_above(&fake.join("src/deeper"));
        // From inside a member crate the walk has to continue up to the
        // checkout root; the crate has a manifest and a `src/` of its own.
        let from_member = root_above(&fake.join("bud/src"));
        let from_gates = root_above(&fake.join("xtask/gates/src"));
        let _ = std::fs::remove_dir_all(&fake);
        assert_eq!(
            found.as_deref(),
            Some(fake.as_path()),
            "the tools must act on the checkout the operator stands in"
        );
        assert_eq!(
            from_member.as_deref(),
            Some(fake.as_path()),
            "a member crate is not the repository root"
        );
        assert_eq!(
            from_gates.as_deref(),
            Some(fake.as_path()),
            "the gates crate is not the repository root"
        );
        assert!(
            root_above(Path::new("/")).is_none(),
            "no root above `/` is an honest None, so the fallback runs only then"
        );
    }

    #[test]
    fn a_missing_program_is_an_error_not_a_silent_zero() {
        let err = run_capturing_status("budlum-no-such-program", &[], Path::new("."))
            .expect_err("a missing program has to return an error");
        assert!(
            err.contains("could not be run"),
            "it has to say the reason for the error: {err}"
        );
    }

    #[test]
    fn a_nonzero_exit_is_returned_not_swallowed() {
        // `false` returns 1 on every POSIX system. Writing `false || true` in
        // shell used to lose that information.
        let code =
            run_capturing_status("false", &[], Path::new(".")).expect("`false` has to be runnable");
        assert_eq!(code, 1, "the exit code has to be preserved");
    }

    #[test]
    fn run_checked_refuses_a_nonzero_exit() {
        let err = run_checked("false", &[], Path::new(".")).expect_err("1 must not be accepted");
        assert!(
            err.contains("exited with code 1"),
            "it has to say the code: {err}"
        );
    }

    #[test]
    fn has_program_finds_a_shell_builtin_binary() {
        assert!(has_program("sh"), "`sh` is on PATH on every POSIX system");
        assert!(!has_program("budlum-no-such-program"));
    }
}
