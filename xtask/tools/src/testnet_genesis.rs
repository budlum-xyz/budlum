//! `testnet-genesis`: the testnet genesis ceremony.
//!
//! The ceremony logic lives in the node crate
//! (`budlum_core::chain::genesis_ceremony`), the one place that builds and
//! checks a genesis. This tool runs it through the `bud` CLI, so the
//! coordinator has one command:
//!
//! ```text
//! cargo run --manifest-path xtask/tools/Cargo.toml -- testnet-genesis \
//!     --operators <dir of operator records> \
//!     --community <faucet account> --liquidity <addr> --ecosystem <addr> \
//!     --team <addr> --burn-reserve <addr> \
//!     --work-members <dir of work-member records> \
//!     --echo-domain-record <PoA record> --echo-domain-record <BFT record> \
//!     --heir-ledger <the heir's anchor log address on Sepolia> \
//!     --heir-period <sync-committee period> \
//!     --heir-committee <that period's committee, from a trusted beacon node> \
//!     --out config/testnet-genesis.json
//! ```
//!
//! Each operator writes its record with `bud validator init`, each
//! work-lane member with `bud work init`, and the signers of the echo domains
//! theirs with `bud domain quorum-init`; the records hold public keys only. The genesis seats both lanes of dual-lane finality (at least eight
//! members each) and the `PoW`, BFT and `PoA` echo domains. The tool prints
//! the genesis hash every operator compares before starting its node.

use std::path::Path;
use std::process::Command;

/// The arguments the tool fixes itself and refuses from the caller.
pub(crate) fn check_args(args: &[&str]) -> Result<(), String> {
    if args.contains(&"--network") {
        return Err("testnet-genesis fixes --network testnet; drop the flag".into());
    }
    if !args.contains(&"--operators")
        || !args.contains(&"--work-members")
        || !args.contains(&"--echo-domain-record")
        || !args.contains(&"--heir-ledger")
        || !args.contains(&"--heir-period")
        || !args.contains(&"--heir-committee")
        || !args.contains(&"--out")
    {
        return Err(
            "usage: testnet-genesis --operators <dir> --work-members <dir> --community <faucet> \
             --liquidity <addr> --ecosystem <addr> --team <addr> --burn-reserve <addr> \
             --echo-domain-record <PoA record> --echo-domain-record <BFT record> \
             --heir-ledger <anchor log address> --heir-period <period> \
             --heir-committee <root or file> --out <file>"
                .into(),
        );
    }
    Ok(())
}

/// Assemble and check the testnet genesis.
///
/// # Errors
///
/// A refused argument list, a `cargo` that cannot start, or the ceremony's
/// own refusal (printed by `bud`).
pub fn run(root: &Path, args: &[&str]) -> Result<String, String> {
    check_args(args)?;
    let status = Command::new("cargo")
        .current_dir(root)
        .args([
            "run",
            "--quiet",
            "--release",
            "--bin",
            "bud",
            "--",
            "genesis",
            "assemble",
            "--network",
            "testnet",
        ])
        .args(args)
        .status()
        .map_err(|e| format!("cargo could not start: {e}"))?;
    if status.success() {
        Ok(String::from(
            "testnet genesis assembled and checked; publish the file and the hash above",
        ))
    } else {
        Err(format!("bud genesis assemble exited with {status}"))
    }
}

/// The argument check refuses what it must and passes a full list.
///
/// # Errors
///
/// When a refused or a complete argument list is judged wrongly.
pub fn self_test() -> Result<String, String> {
    if check_args(&[
        "--operators",
        "d",
        "--work-members",
        "w",
        "--out",
        "f",
        "--network",
        "mainnet",
    ])
    .is_ok()
    {
        return Err("a caller-chosen network passed".into());
    }
    if check_args(&["--operators", "d"]).is_ok() {
        return Err("a list without --out passed".into());
    }
    if check_args(&["--operators", "d", "--out", "f"]).is_ok() {
        return Err("a list without --work-members passed".into());
    }
    if check_args(&["--operators", "d", "--work-members", "w", "--out", "f"]).is_ok() {
        return Err("a list without --echo-domain-record passed".into());
    }
    if check_args(&[
        "--operators",
        "d",
        "--work-members",
        "w",
        "--echo-domain-record",
        "e",
        "--out",
        "f",
    ])
    .is_ok()
    {
        return Err("a list without --heir-ledger passed".into());
    }
    let named = [
        "--operators",
        "d",
        "--work-members",
        "w",
        "--echo-domain-record",
        "e",
        "--heir-ledger",
        "h",
        "--out",
        "f",
    ];
    if check_args(&named).is_ok() {
        return Err("a list without the heir's light client start passed".into());
    }
    let mut complete = named.to_vec();
    complete.extend(["--heir-period", "1", "--heir-committee", "c"]);
    check_args(&complete)?;
    Ok(String::from(
        "testnet-genesis canary OK: the network is fixed and the required flags are checked.",
    ))
}
