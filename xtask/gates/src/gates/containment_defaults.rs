//! Containment defaults check for `budzero`.
//!
//! `MainnetActivation::default()` in `bud-isa` keeps `VerifyMerkle` and
//! `VerifyInference` closed. A caller that wants them names an explicit
//! schedule. `bud-vm` decodes against `MainnetActivation::default()` and
//! `src/execution/zkvm.rs` keeps mainnet execution mode enabled.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

fn strip_line_comments(s: &str) -> String {
    s.lines()
        .map(|l| match l.find("//") {
            Some(at) => &l[..at],
            None => l,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Check `isa_code`, `vm_code`, `zkvm_code` for active containment defaults.
pub fn check(isa_code: &str, vm_code: &str, zkvm_code: &str) -> Result<String, String> {
    let default_start = isa_code.find("impl Default for MainnetActivation");
    let Some(start) = default_start else {
        return Err(String::from(
            "MainnetActivation no longer has a Default impl - the canonical activation defaults are the containment boundary",
        ));
    };
    let tail = &isa_code[start..];
    let body_end = tail.find("\nimpl ").unwrap_or(tail.len());
    let default_body = &tail[..body_end];

    let mut missing = Vec::new();
    for flag in ["verify_merkle_enabled", "verify_inference_enabled"] {
        let on = format!("{flag}: true");
        let off = format!("{flag}: false");
        if !default_body.contains(&off) {
            missing.push(format!(
                "MainnetActivation::default() must keep {flag} closed."
            ));
        }
        if default_body.contains(&on) {
            missing.push(format!(
                "MainnetActivation::default() opens {flag} somewhere in the impl."
            ));
        }
    }

    if !vm_code.contains("MainnetActivation::default()") {
        missing.push(String::from(
            "bud-vm no longer decodes against MainnetActivation::default().",
        ));
    }
    if vm_code.contains("MainnetActivation::full()") {
        missing.push(String::from(
            "bud-vm decodes against MainnetActivation::full() instead of MainnetActivation::default().",
        ));
    }
    // The door every transaction takes to the machine. Read its body only: the
    // neighbouring test helper builds a machine without the gates on purpose.
    match zkvm_code.find("pub fn execute_for_block") {
        None => missing.push(String::from(
            "execute_for_block, the door every transaction takes to the machine, is gone.",
        )),
        Some(exec_idx) => {
            let rest = &zkvm_code[exec_idx..];
            let fn_slice = &rest[..rest.find("\n    }\n").unwrap_or(rest.len())];
            // The door passes `true` to the one function that builds the
            // machine from that flag.
            let gated = fn_slice.contains("run_contract(")
                && fn_slice.contains(", true,")
                && !fn_slice.contains("false")
                && zkvm_code.contains("gas_limit, mainnet)");
            if !gated {
                missing.push(String::from(
                    "execute_for_block does not run under Vm::with_mainnet_mode(..., true).",
                ));
            }
            if fn_slice.contains("prove(") {
                missing.push(String::from(
                    "execute_for_block proves inside a block: one cheap call costs every validator a proof.",
                ));
            }
        }
    }

    if !missing.is_empty() {
        let mut msg = String::new();
        for m in &missing {
            let _ = writeln!(msg, "  - {m}");
        }
        return Err(format!("Containment default check failed:\n{msg}"));
    }

    Ok(String::from(
        "OK: MainnetActivation::default() keeps VerifyMerkle & VerifyInference closed, and bud-vm reads default().",
    ))
}

/// # Errors
///
/// Missing source files or a regression in `MainnetActivation` / `bud-vm` decode defaults.
pub fn run(root: &Path) -> Result<String, String> {
    let isa_path = root.join("budzero/bud-isa/src/lib.rs");
    let vm_path = root.join("budzero/bud-vm/src/lib.rs");
    let zkvm_path = root.join("src/execution/zkvm.rs");

    let isa_code = strip_line_comments(
        &fs::read_to_string(&isa_path).map_err(|e| format!("{}: {e}", isa_path.display()))?,
    );
    let vm_code = strip_line_comments(
        &fs::read_to_string(&vm_path).map_err(|e| format!("{}: {e}", vm_path.display()))?,
    );
    let zkvm_code = strip_line_comments(
        &fs::read_to_string(&zkvm_path).map_err(|e| format!("{}: {e}", zkvm_path.display()))?,
    );

    check(&isa_code, &vm_code, &zkvm_code)
}

/// In-memory self-test verifying pass and fail-closed rejection cases.
///
/// # Errors
///
/// Returns an error if the canary check stops distinguishing valid defaults from opened/mismatched ones.
pub fn self_test() -> Result<String, String> {
    let good_isa = "pub struct MainnetActivation {}\nimpl Default for MainnetActivation {\n    fn default() -> Self {\n        Self {\n            verify_merkle_enabled: false,\n            verify_inference_enabled: false,\n        }\n    }\n}\n";
    let good_vm = "fn decode() { MainnetActivation::default(); }\n";
    let good_zkvm = "    pub fn execute_for_block(b: &[u8]) -> R {\n        run_contract(b, gas_limit, true, ctx)\n    }\nfn m() { Vm::with_mainnet_mode(1024, gas_limit, mainnet) }\n";
    if check(good_isa, good_vm, good_zkvm).is_err() {
        return Err(String::from("canary: closed default fixture failed"));
    }

    let opened_isa = "pub struct MainnetActivation {}\nimpl Default for MainnetActivation {\n    fn default() -> Self {\n        Self {\n            verify_merkle_enabled: true,\n            verify_inference_enabled: false,\n        }\n    }\n}\n";
    if check(opened_isa, good_vm, good_zkvm).is_ok() {
        return Err(String::from("canary: opened VerifyMerkle flag passed"));
    }

    let full_vm = "fn decode() { MainnetActivation::full(); }\n";
    if check(good_isa, full_vm, good_zkvm).is_ok() {
        return Err(String::from(
            "canary: MainnetActivation::full() call passed",
        ));
    }

    for (bad, what) in [
        (good_zkvm.replace("true", "false"), "an ungated block run"),
        (
            good_zkvm.replace("run_contract(b", "Prover::prove(&t); run_contract(b"),
            "a block run that proves",
        ),
        (
            good_zkvm.replace("execute_for_block", "other"),
            "a missing block run",
        ),
    ] {
        if check(good_isa, good_vm, &bad).is_ok() {
            return Err(format!("canary: {what} passed"));
        }
    }

    Ok(String::from(
        "canary OK: closed defaults -> PASS; opened/full override, an ungated, a proving or a missing block run -> FAIL.",
    ))
}
