//! Builds the modules a page runs: the storage client and the QR video
//! machine beside it.
//!
//! `web-client [dir]` writes both into `dir`, by default
//! `crates/bud-client/pkg`: `bud_client_bg.wasm` with the glue `wasm-bindgen`
//! writes for it, and `bud_web.wasm`, which every worker of the machine runs.
//! `web-client --machine [dir]` writes the machine alone.
//! `crates/bud-client/js/index.js` is the entry a page imports.
//!
//! `wasm-bindgen` has to have the version the client links; the build says so
//! itself when it has not.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{has_program, run_checked};

const TARGET: &str = "wasm32-unknown-unknown";
/// The machine computes with vectors, may take 2 GiB and has a stack of 4 MiB.
const MACHINE_FLAGS: &str =
    "-C target-feature=+simd128 -C link-arg=--max-memory=2147483648 -C link-arg=-zstack-size=4194304";

/// What the arguments ask for: the machine alone or not, and where to.
fn order(root: &Path, args: &[&str]) -> Result<(bool, PathBuf), String> {
    let (machine, rest) = match args.split_first() {
        Some((&"--machine", rest)) => (true, rest),
        _ => (false, args),
    };
    let dir = match rest {
        [] => root.join("crates/bud-client/pkg"),
        [dir] if !dir.starts_with('-') => root.join(dir),
        _ => return Err("usage: web-client [--machine] [dir]".to_string()),
    };
    Ok((machine, dir))
}

/// Build what `args` ask for.
///
/// # Errors
///
/// An unknown argument, a missing `wasm-bindgen`, a build that fails or a
/// directory that cannot be written.
pub fn run(root: &Path, args: &[&str]) -> Result<String, String> {
    let (machine_only, out) = order(root, args)?;
    std::fs::create_dir_all(&out)
        .map_err(|e| format!("{} could not be created: {e}", out.display()))?;
    if !machine_only {
        client(&root.join("crates/bud-client"), &out)?;
    }
    machine(&root.join("crates/bud-web"), &out)?;
    Ok(format!("[web-client] written to {}", out.display()))
}

fn client(dir: &Path, out: &Path) -> Result<(), String> {
    if !has_program("wasm-bindgen") {
        return Err("wasm-bindgen is missing: cargo install --locked wasm-bindgen-cli".to_string());
    }
    let build = [
        "build",
        "--release",
        "--locked",
        "--target",
        TARGET,
        "--features",
        "wasm",
    ];
    run_checked("cargo", &build, dir)?;
    let out = out.to_str().ok_or("the directory's name is not UTF-8")?;
    let module = format!("target/{TARGET}/release/bud_client.wasm");
    let glue = ["--target", "web", "--out-dir", out, module.as_str()];
    run_checked("wasm-bindgen", &glue, dir)
}

fn machine(dir: &Path, out: &Path) -> Result<(), String> {
    let status = Command::new("cargo")
        .args(["build", "--release", "--locked", "--target", TARGET])
        .env("RUSTFLAGS", MACHINE_FLAGS)
        .current_dir(dir)
        .status()
        .map_err(|e| format!("cargo could not be run: {e}"))?;
    if !status.success() {
        return Err(format!("the machine was not built: {status}"));
    }
    let from = dir.join(format!("target/{TARGET}/release/bud_web.wasm"));
    std::fs::copy(&from, out.join("bud_web.wasm"))
        .map(|_| ())
        .map_err(|e| format!("{} could not be copied: {e}", from.display()))
}

/// The canary: every order is read as it is meant, and a wrong one is refused.
///
/// # Errors
///
/// When one is not.
pub fn self_test() -> Result<String, String> {
    let root = Path::new("/r");
    let own = root.join("crates/bud-client/pkg");
    let good = [
        (&[][..], (false, own.clone())),
        (&["--machine"][..], (true, own)),
        (&["out"][..], (false, root.join("out"))),
        (&["--machine", "/x"][..], (true, PathBuf::from("/x"))),
    ];
    for (args, want) in good {
        if order(root, args)? != want {
            return Err(format!("VACUOUS: {args:?} was read as something else"));
        }
    }
    for args in [&["--machin"][..], &["a", "b"][..]] {
        if order(root, args).is_ok() {
            return Err(format!("VACUOUS: {args:?} was accepted"));
        }
    }
    Ok("web-client canary OK: four orders read, two wrong ones refused.".to_string())
}
