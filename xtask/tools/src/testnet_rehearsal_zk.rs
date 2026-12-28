//! A chain the hub has no adapter for, as a step of
//! `testnet_rehearsal_doors.rs`.
//!
//! Its rule is a `BudZKVM` program, and its domain advances by proofs of runs
//! of that program. The files are those of `budzero/work_chain`, the example
//! `docs/DOMAIN_ADAPTER_GUIDE.md` walks through.

use std::time::Instant;

use super::doors::{note, Signer, World};
use super::network::field;
use super::{call, line_value, quantity, wallet};
use crate::json::Value;

const DOMAIN: &str = "4711";
/// Runs the domain: a bond of 50 BUD and the fees.
const OPERATOR: Signer = Signer::Wallet("zk-operator");
/// Proves the second block; it has no part in the domain.
const STRANGER: Signer = Signer::Wallet("zk-stranger");

/// The hub's view of the domain: its height, its root, and the last value of
/// its published state, which is the program's own count of its blocks.
fn standing() -> Option<(u64, String, Option<u64>)> {
    let info = call("bud_getDomainInfo", &format!("[{DOMAIN}]"))?;
    let count = info
        .get("zkState")
        .and_then(Value::as_array)
        .and_then(|writes| writes.last()?.as_array()?.get(1))
        .and_then(quantity);
    Some((
        info.get("lastCommittedHeight").and_then(quantity)?,
        field(&info, "lastCommittedHash")?,
        count,
    ))
}

/// Prove block `height` with `args`, signed by `signer`, and see the domain
/// stand on it. Returns the seconds it took.
fn prove(world: &World<'_, '_>, signer: Signer, args: &[&str], height: u64) -> Result<u64, String> {
    let started = Instant::now();
    let said = world.door(signer, args)?;
    let root = line_value(&said, &format!("domain {DOMAIN} height {height}: root "))
        .ok_or_else(|| format!("zk-proof named no root: {said}"))?;
    match standing() {
        Some((at, tip, Some(count))) if (at, count) == (height, height) && tip == root => {
            Ok(started.elapsed().as_secs())
        }
        seen => Err(format!(
            "proved {root} at height {height}, the hub holds {seen:?}"
        )),
    }
}

/// Register a domain by the state it starts from, allow its program, and
/// advance it by two proofs, the second one from an account that knows only
/// what the hub shows. Before the program is allowed, and after it is taken
/// off the list, no proof of it counts.
pub(super) fn proves_its_rule(world: &mut World<'_, '_>) -> Result<String, String> {
    for (name, bud) in [("zk-operator", 80), ("zk-stranger", 20)] {
        let file = world.backend.wallet_path(name);
        let address = wallet(world.backend, &file)?;
        world.pay(&[(address, bud)])?;
    }
    let (root, _) = world.stack()?;
    let sample = root.join("budzero/work_chain");
    let [program, genesis, first, second] = [
        "work_chain.budc",
        "genesis.json",
        "block-1.json",
        "block-2.json",
    ]
    .map(|name| sample.join(name).display().to_string());
    let on_domain = |command: &'static str, rest: &[&'static str]| -> Vec<&str> {
        let mut args = vec!["domain", command, "--domain", DOMAIN];
        args.extend(rest);
        args.extend(["--bytecode", &program]);
        args
    };

    let register = [
        "domain",
        "register-zk",
        "--id",
        DOMAIN,
        "--chain-id",
        DOMAIN,
        "--genesis-state-file",
        &genesis,
    ];
    world.door(OPERATOR, &register)?;
    let mut opening = on_domain("zk-proof", &["--opens-state"]);
    opening.extend(["--witness-file", &first, "--state-file", &genesis]);
    let mut next = on_domain("zk-proof", &["--opens-state"]);
    next.extend(["--witness-file", &second]);

    world.refused(STRANGER, &opening, "does not allow program")?;
    let allow = on_domain("zk-program", &[]);
    world.refused(STRANGER, &allow, "operator")?;
    world.door(OPERATOR, &allow)?;
    let own = prove(world, OPERATOR, &opening, 1)?;
    note("the first block is proven");
    let foreign = prove(world, STRANGER, &next, 2)?;

    let revoke = on_domain("zk-program", &["--revoke"]);
    world.door(OPERATOR, &revoke)?;
    world.refused(STRANGER, &next, "does not allow program")?;
    Ok(format!(
        "two blocks proven and settled in {own} s and {foreign} s, the second by an account \
         with no part in the domain; a proof counts only while the operator allows its program"
    ))
}
