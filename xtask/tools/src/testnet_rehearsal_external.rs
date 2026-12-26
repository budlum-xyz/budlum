//! Networks the hub reads by their own finality rules, as steps of
//! `testnet_rehearsal_doors.rs`.
//!
//! Bitcoin's first blocks, and a Tendermint chain of four made-up validators
//! three of which sign two blocks of one height. The evidence is that of
//! `tests/vectors/external`, which a test of the node writes and walks through
//! the same life first.

use std::fs;
use std::path::Path;

use super::ballots::{self, BITCOIN_ANCHOR, TENDERMINT_ANCHOR};
use super::doors::{note, Signer, World, BUD};
use super::network::{field, tries};
use super::{balance, call, line_value, quantity, tip, wait_for, wallet};
use crate::json::{self, Value};

/// Registers both networks.
const REGISTRAR: Signer = Signer::Wallet("ext-registrar");
/// A second prover, with no part in the registration.
const PARTNER: Signer = Signer::Wallet("ext-partner");
/// Proves a claim false, and takes the slashed prover's place.
const WATCHER: Signer = Signer::Wallet("ext-watcher");

/// The most value one attestation may route, in BUD, and the bond that
/// follows: a tenth of it.
const CEILING: &str = "20";
const BOND: u64 = 2 * BUD;
/// The share of a slashed bond its challenger gets: a twentieth.
const REWARD: u64 = BOND / 20;
/// Blocks a refuted domain stays closed after its first fault, and the seconds
/// they take at most.
const CLOSED_BLOCKS: u64 = 360;
const CLOSED_SECS: u64 = CLOSED_BLOCKS * 5;

/// The path of a file under `tests/vectors/external`.
pub(super) fn vector(root: &Path, name: &str) -> String {
    root.join("tests/vectors/external")
        .join(name)
        .display()
        .to_string()
}

fn evidence(world: &mut World<'_, '_>, name: &str) -> Result<String, String> {
    Ok(vector(world.stack()?.0, name))
}

/// The registration of `key` as the hub shows it.
fn status(key: &str) -> Option<Value> {
    call("bud_getExternalDomainStatus", &format!("[\"{key}\"]"))
}

fn state(key: &str) -> Option<String> {
    field(status(key)?.get("profile")?, "state")
}

/// The newest height the hub accepted of `key`.
fn read_to(key: &str) -> Option<u64> {
    status(key)?
        .get("latestAttestation")?
        .get("height")
        .and_then(quantity)
}

/// `signer` carries the evidence file `name`; the hub then stands at `height`.
fn carried(
    world: &mut World<'_, '_>,
    signer: Signer,
    name: &str,
    key: &str,
    height: Option<u64>,
) -> Result<(), String> {
    let file = evidence(world, name)?;
    world.door(signer, &["domain", "external", "evidence", "--file", &file])?;
    let seen = read_to(key);
    if seen == height {
        Ok(())
    } else {
        Err(format!(
            "{signer:?} carried {name}, and the hub reads the network to {seen:?}, not {height:?}"
        ))
    }
}

/// Register the network of `<name>-spec.json` with its golden sample and
/// return its key.
fn register(world: &mut World<'_, '_>, name: &str, golden: &str) -> Result<String, String> {
    let spec = evidence(world, &format!("{name}-spec.json"))?;
    let golden = evidence(world, golden)?;
    let said = world.door(
        REGISTRAR,
        &[
            "domain",
            "external",
            "register",
            "--spec-file",
            &spec,
            "--golden",
            &golden,
            "--ceiling-bud",
            CEILING,
        ],
    )?;
    let key = line_value(&said, "domain key: ")
        .ok_or_else(|| format!("register printed no domain key: {said}"))?;
    match state(&key).as_deref() {
        Some("Admitted") => Ok(key),
        seen => Err(format!("{name} is registered and {seen:?}")),
    }
}

/// `bud domain external <command> --domain <key> <rest>`.
fn of<'a>(command: &'a str, key: &'a str, rest: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec!["domain", "external", command, "--domain", key];
    args.extend(rest);
    args
}

/// Once governance pinned their anchors, two networks register; a second
/// prover bonds, and from then on two have to agree. A family that proves
/// with the `BudZKVM` is closed.
pub(super) fn registered(world: &mut World<'_, '_>) -> Result<String, String> {
    let mut to = Vec::new();
    for signer in ["ext-registrar", "ext-partner", "ext-watcher"] {
        let file = world.backend.wallet_path(signer);
        to.push((wallet(world.backend, &file)?, 20));
    }
    world.pay(&to)?;
    ballots::in_force(world, BITCOIN_ANCHOR)?;
    ballots::in_force(world, TENDERMINT_ANCHOR)?;

    let bitcoin = register(world, "bitcoin", "bitcoin-7.json")?;
    carried(world, REGISTRAR, "bitcoin-8.json", &bitcoin, Some(8))?;
    note("Bitcoin is read to its block 8");

    let chain = register(world, "tendermint", "tendermint-100.json")?;
    carried(world, REGISTRAR, "tendermint-101.json", &chain, Some(101))?;
    let bond = BOND.to_string();
    world.door(PARTNER, &of("bond", &chain, &["--bond-atoms", &bond]))?;
    let two = ["--agree", "2", "--max-provers", "3"];
    let policy = of("quorum-policy", &chain, &two);
    world.refused(PARTNER, &policy, "only the registrant")?;
    world.door(REGISTRAR, &policy)?;
    // What one prover decided before the rule is withdrawn with it.
    carried(world, REGISTRAR, "tendermint-102.json", &chain, None)?;
    carried(world, PARTNER, "tendermint-102.json", &chain, Some(102))?;
    closed_family(world)?;
    world.outside = Some(chain);
    Ok(
        "Bitcoin is read to block 8 and a Tendermint chain to block 102, where one answer of two \
         decided nothing; a BudZKVM network is refused by name"
            .into(),
    )
}

/// The chain itself refuses the closed family, whatever a client checks.
fn closed_family(world: &mut World<'_, '_>) -> Result<(), String> {
    let file = evidence(world, "zkvm-register.json")?;
    let text = fs::read_to_string(&file).map_err(|e| format!("cannot read {file}: {e}"))?;
    let mut raw = json::parse(&text)?;
    let poster = raw
        .get_mut("ExternalDomain")
        .and_then(|write| write.get_mut("Register"))
        .and_then(|request| request.get_mut("poster"))
        .ok_or_else(|| format!("{file} registers nothing"))?;
    *poster = Value::String(world.address(REGISTRAR)?);
    let mine = world.paper("zkvm-register.json")?;
    fs::write(&mine, raw.to_string()).map_err(|e| format!("cannot write {mine}: {e}"))?;
    world.refused(
        REGISTRAR,
        &["tx", "submit", "--tx-type-file", &mine],
        "does not bind the chain",
    )
}

/// The key of the Tendermint chain, from the step that registered it.
fn chain(world: &World<'_, '_>) -> Result<String, String> {
    let key = world.outside.clone();
    key.ok_or_else(|| "no step registered the Tendermint chain".into())
}

/// Three of the chain's validators signed a second block 102. Whoever shows it
/// takes a share of the bond that stood behind the first, and the domain
/// stops: no evidence, no exit, no way back before its time.
pub(super) fn refuted(world: &mut World<'_, '_>) -> Result<String, String> {
    let chain = chain(world)?;
    let other = evidence(world, "tendermint-102-other.json")?;
    let challenge = ["domain", "external", "challenge", "--file", &other];
    world.refused(REGISTRAR, &challenge, "cannot challenge its own")?;
    let watcher = world.address(WATCHER)?;
    let before = balance(&watcher);
    world.door(WATCHER, &challenge)?;
    let after = balance(&watcher);
    // The reward less the fee of the challenge.
    if after + BUD / 100 < before + REWARD || after > before + REWARD {
        return Err(format!(
            "the challenger held {before} and holds {after}: a reward of {REWARD} is not there"
        ));
    }
    let seen = state(&chain);
    if seen.as_deref() != Some("Faulted") {
        return Err(format!("a refuted domain is {seen:?}"));
    }
    let next = evidence(world, "tendermint-103.json")?;
    let evidence = ["domain", "external", "evidence", "--file", &next];
    world.refused(PARTNER, &evidence, "cooldown")?;
    world.refused(PARTNER, &of("unbond", &chain, &[]), "while the domain is")?;
    let back = of("readmit", &chain, &["--reason", "a rehearsal"]);
    world.refused(REGISTRAR, &back, "readmission opens at block")?;
    world.refuted_at = Some(tip());
    Ok(format!(
        "a second block 102 cost its prover {BOND} base units, {REWARD} of them the \
         challenger's; the domain takes no evidence, lets no bond go and does not come back early"
    ))
}

/// The refuted domain comes back when its period is over, answers with another
/// prover, lets a bond begin its exit, and ends when its registrant says so.
pub(super) fn retired(world: &mut World<'_, '_>) -> Result<String, String> {
    let chain = chain(world)?;
    let since = world.refuted_at.ok_or("no step refuted the domain")?;
    wait_for(tries(CLOSED_SECS), || {
        (tip() > since + CLOSED_BLOCKS).then_some(())
    })
    .ok_or_else(|| format!("block {} did not come", since + CLOSED_BLOCKS))?;
    let back = of("readmit", &chain, &["--reason", "a rehearsal"]);
    world.refused(PARTNER, &back, "only the registrant")?;
    world.door(REGISTRAR, &back)?;
    note("the refuted domain serves again");

    let bond = BOND.to_string();
    world.door(WATCHER, &of("bond", &chain, &["--bond-atoms", &bond]))?;
    let stood = read_to(&chain);
    carried(world, PARTNER, "tendermint-103.json", &chain, stood)?;
    carried(world, WATCHER, "tendermint-103.json", &chain, Some(103))?;

    world.door(PARTNER, &of("unbond", &chain, &[]))?;
    let withdraw = of("withdraw", &chain, &[]);
    world.refused(PARTNER, &withdraw, "stays slashable until epoch")?;
    let retire = of("retire", &chain, &["--reason", "the rehearsal is over"]);
    world.refused(PARTNER, &retire, "only the registrant")?;
    world.door(REGISTRAR, &retire)?;
    let seen = state(&chain);
    if seen.as_deref() != Some("Retired") {
        return Err(format!("a retired domain is {seen:?}"));
    }
    world.refused(WATCHER, &withdraw, "stays slashable until epoch")?;
    Ok(
        "after 360 blocks it answered again with another prover; a leaving bond stays slashable \
         for the chain's own window, and the domain is retired"
            .into(),
    )
}
