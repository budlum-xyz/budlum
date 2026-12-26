//! A bank's domain, as steps of `testnet_rehearsal_doors.rs`.
//!
//! An institution runs a `PoA` domain with its own three authorities, takes
//! in members through its own admin, and moves value to a partner's domain.
//! The steps go through what `docs/DOMAIN_ADAPTER_GUIDE.md` describes with the
//! programs an institution has, and read every outcome back from the chain.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use super::ballots::{self, ADMIN, BANK_CEILING, PARTNER_CEILING, UNFREEZE};
use super::doors::{note, Signer, World, BUD};
use super::network::{tries, Produced};
use super::{
    balance, call, line_value, log_tail, network, quantity, wait_for, BANK_DOMAIN, BANK_RECORD,
    CHAIN_ID, PARTNER_DOMAIN, PARTNER_RECORD, RPC_PORT,
};
use crate::json::{self, Value};

/// The institution, its partner, and the admin who takes in its members.
const BANK: Signer = Signer::Wallet("bank");
const PARTNER: Signer = Signer::Wallet("partner");
const BANK_ADMIN: Signer = Signer::Wallet("bank-admin");
/// Who sends value over the bridge, who receives it, and who carries the
/// proofs for the fee.
const CUSTOMER: Signer = Signer::Wallet("customer");
const PAYEE: Signer = Signer::Wallet("payee");
const RELAYER: Signer = Signer::Wallet("relayer");
/// The wallets these steps sign with, and the whole BUD each one is paid.
pub(super) const ACCOUNTS: [(&str, u64); 6] = [
    ("bank", 1_000),
    ("partner", 1_000),
    ("bank-admin", 10),
    ("customer", 100),
    ("payee", 10),
    ("relayer", 10),
];

/// The authorities of each of the two domains.
pub(super) const AUTHORITIES: usize = 3;
/// The bond of a domain's operator.
const OPERATOR_BOND: u64 = 50 * BUD;

pub(super) const BANK_PRODUCED: Produced = Produced {
    id: 4242,
    records: &[BANK_RECORD],
};
pub(super) const PARTNER_PRODUCED: Produced = Produced {
    id: 4243,
    records: &[PARTNER_RECORD],
};

/// A field of `bud_getDomainInfo`.
fn info(domain: &str, name: &str) -> Option<Value> {
    call("bud_getDomainInfo", &format!("[{domain}]"))?
        .get(name)
        .cloned()
}

/// The last height of `domain` the hub holds.
pub(super) fn domain_tip(domain: &str) -> Option<u64> {
    info(domain, "lastCommittedHeight")
        .as_ref()
        .and_then(quantity)
}

pub(super) fn domain_status(domain: &str) -> Option<String> {
    info(domain, "status")?.as_str().map(str::to_string)
}

/// The authorities whose signatures count on `domain` now; `None` when the
/// domain has no admin and every key of its set counts.
fn admitted(domain: &str) -> Option<BTreeSet<String>> {
    Some(
        info(domain, "admittedAuthorities")?
            .as_array()?
            .iter()
            .filter_map(Value::as_str)
            .map(|address| address.trim_start_matches("0x").to_string())
            .collect(),
    )
}

/// The bank and its partner register their domains, each with a bond.
pub(super) fn registered(world: &mut World<'_, '_>) -> Result<String, String> {
    for (operator, domain, record) in [
        (BANK, BANK_DOMAIN, BANK_RECORD),
        (PARTNER, PARTNER_DOMAIN, PARTNER_RECORD),
    ] {
        let account = world.address(operator)?;
        let before = balance(&account);
        world.register_poa(operator, domain, record)?;
        wait_for(tries(60), || {
            (info(domain, "registered")? == Value::Bool(true)).then_some(())
        })
        .ok_or_else(|| format!("domain {domain} is not registered 60 s after its transaction"))?;
        let bond = info(domain, "operatorBond").as_ref().and_then(quantity);
        if bond != Some(OPERATOR_BOND) || before.saturating_sub(balance(&account)) < OPERATOR_BOND {
            return Err(format!(
                "the operator bond of domain {domain} reads {bond:?} and its operator went from \
                 {before} to {}",
                balance(&account)
            ));
        }
        if admitted(domain).is_some() {
            return Err(format!("domain {domain} has admitted authorities at birth"));
        }
    }
    // A domain id belongs to who took it first.
    let again = world.register_poa(PARTNER, BANK_DOMAIN, BANK_RECORD);
    match again {
        Err(said) if said.contains("already") => {}
        other => {
            return Err(format!(
                "a second registration of domain {BANK_DOMAIN}: {other:?}"
            ))
        }
    }
    world.refused(
        Signer::Authority(BANK_RECORD, 0),
        &[
            "domain",
            "poa",
            "apply",
            "--domain",
            BANK_DOMAIN,
            "--kyc-commitment",
            &dossier(0),
        ],
        "runs no admission control",
    )?;
    Ok(format!(
        "domains {BANK_DOMAIN} and {PARTNER_DOMAIN} are registered with a bond of 50 BUD each; the \
         id is not given out twice, and nobody applies to a domain without an admin"
    ))
}

/// The commitment to the dossier of authority `place`.
fn dossier(place: usize) -> String {
    format!("{:02x}", 0xd0 + place).repeat(32)
}

/// The admin governance named takes in the bank's authorities, and only then
/// the domain produces.
pub(super) fn admits(world: &mut World<'_, '_>) -> Result<String, String> {
    ballots::in_force(world, ADMIN)?;
    if admitted(BANK_DOMAIN) != Some(BTreeSet::new()) {
        return Err(format!(
            "domain {BANK_DOMAIN} has an admin and admitted authorities: {:?}",
            admitted(BANK_DOMAIN)
        ));
    }
    let (root, stack) = world.stack()?;
    stack.start_producer(root, BANK_PRODUCED)?;
    // Three checkpoints pass, which is three blocks of a domain that runs.
    std::thread::sleep(std::time::Duration::from_secs(45));
    if domain_tip(BANK_DOMAIN) != Some(0) {
        return Err(format!(
            "domain {BANK_DOMAIN} stands at {:?} and nobody is admitted",
            domain_tip(BANK_DOMAIN)
        ));
    }
    let members: Vec<String> = (0..AUTHORITIES)
        .map(|place| world.address(Signer::Authority(BANK_RECORD, place)))
        .collect::<Result<_, _>>()?;
    for place in 0..AUTHORITIES {
        world.door(
            Signer::Authority(BANK_RECORD, place),
            &[
                "domain",
                "poa",
                "apply",
                "--domain",
                BANK_DOMAIN,
                "--kyc-commitment",
                &dossier(place),
            ],
        )?;
    }
    if admitted(BANK_DOMAIN) != Some(BTreeSet::new()) {
        return Err("an application alone admitted an authority".into());
    }
    world.refused(
        BANK,
        &approval(&members[0], HORIZON),
        "is not an admin of PoA domain",
    )?;
    for member in &members {
        world.door(BANK_ADMIN, &approval(member, HORIZON))?;
    }
    let expected: BTreeSet<String> = members.into_iter().collect();
    if admitted(BANK_DOMAIN).as_ref() != Some(&expected) {
        return Err(format!(
            "the admin approved {expected:?} and domain {BANK_DOMAIN} admits {:?}",
            admitted(BANK_DOMAIN)
        ));
    }
    // The bank states what its domain is, and nobody states it in its name.
    world.refused(PARTNER, &statement("enterprise-poa"), "operator")?;
    world.door(BANK, &statement("enterprise-poa"))?;
    let height = grows(world, BANK_PRODUCED, 3)?;
    Ok(format!(
        "no block in 45 s with nobody admitted; {AUTHORITIES} applications approved by the admin \
         governance named, and by nobody else; the bank's template stands; block {height} is on \
         the hub"
    ))
}

/// The hashes the bank's template commits to: its policy, the law it answers
/// to and its audit evidence. The papers stay with the bank.
const PAPERS: [&str; 3] = [
    "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
    "a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2",
    "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3",
];

/// The command that registers the template of the bank's domain.
const fn statement(class: &str) -> [&str; 14] {
    [
        "domain",
        "template",
        "register",
        "--domain",
        BANK_DOMAIN,
        "--class",
        class,
        "--requires-kyc",
        "--policy-hash",
        PAPERS[0],
        "--jurisdiction-hash",
        PAPERS[1],
        "--audit-commitment",
        PAPERS[2],
    ]
}

/// Hub blocks a membership holds: a day.
const HORIZON: &str = "28800";

fn approval<'a>(member: &'a str, horizon: &'a str) -> [&'a str; 9] {
    [
        "domain",
        "poa",
        "approve",
        "--domain",
        BANK_DOMAIN,
        "--member",
        member,
        "--valid-for",
        horizon,
    ]
}

/// Wait until the hub took `blocks` more blocks of the domain.
pub(super) fn grows(
    world: &mut World<'_, '_>,
    domain: Produced,
    blocks: u64,
) -> Result<u64, String> {
    let id = domain.id.to_string();
    let from = domain_tip(&id).unwrap_or(0);
    let (_, stack) = world.stack()?;
    wait_for(tries(60 + 60 * blocks), || {
        domain_tip(&id).filter(|tip| *tip >= from + blocks)
    })
    .ok_or_else(|| {
        format!(
            "domain {id} went from block {from} to {:?} in {} s; its producer's log ends:\n{}",
            domain_tip(&id),
            60 + 60 * blocks,
            log_tail(&stack.work_dir.join(format!("logs/producer{id}.log")), 12)
        )
    })
}

/// What the two provers put behind their domains, in whole BUD. A ceiling of
/// authorities moves at most this, less the haircut.
const PROVER_BOND: &str = "200";
/// The keys the two provers pin: the public keys of the first two test
/// vectors of RFC 8032. Nothing here signs with them.
const PROVER_KEYS: [&str; 2] = [
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
];
/// What one round moves, and what reaches its recipient: the relayer takes
/// one per cent.
const ROUND: u64 = 5 * BUD;
const ROUND_NET: u64 = ROUND - ROUND / 100;

/// Where the chain says a transfer stands.
fn transfer(id: &str) -> Option<String> {
    match call("bud_getBridgeTransfer", &format!("[\"{id}\"]"))?.get("status")? {
        Value::Object(status) => status.first().map(|(name, _)| name.clone()),
        other => other.as_str().map(str::to_string),
    }
}

fn expect_transfer(id: &str, status: &str) -> Result<(), String> {
    let now = transfer(id);
    if now.as_deref() == Some(status) {
        Ok(())
    } else {
        Err(format!("transfer {id} is {now:?} and not {status}"))
    }
}

/// Lock `amount` of the customer for the payee and return the message id.
fn lock(world: &World<'_, '_>, asset: &str, amount: u64, more: &[&str]) -> Result<String, String> {
    let payee = world.address(PAYEE)?;
    let amount = amount.to_string();
    let mut args = vec![
        "bridge",
        "lock",
        "--from-domain",
        BANK_DOMAIN,
        "--to-domain",
        PARTNER_DOMAIN,
        "--asset",
        asset,
        "--recipient",
        &payee,
        "--amount",
        &amount,
    ];
    args.extend_from_slice(more);
    line_value(&world.door(CUSTOMER, &args)?, "message id: ")
        .ok_or_else(|| "a lock printed no message id".into())
}

/// Send `bud bridge <door> --message <id>` as the relayer, once the domain's
/// block with the event is on the hub and final.
fn carry(world: &World<'_, '_>, door: &str, id: &str) -> Result<(), String> {
    let mut last = String::new();
    wait_for(tries(240), || {
        match world.door(RELAYER, &["bridge", door, "--message", id]) {
            Ok(_) => Some(()),
            Err(said) => {
                last = said;
                None
            }
        }
    })
    .ok_or_else(|| format!("`bridge {door}` did not go through in 240 s: {last}"))
}

/// One round of value: locked at home, minted at the partner's, burned there
/// and released at home, with every unit accounted for.
pub(super) fn round(world: &mut World<'_, '_>) -> Result<String, String> {
    for ceiling in [BANK_CEILING, PARTNER_CEILING] {
        ballots::in_force(world, ceiling)?;
    }
    let (root, stack) = world.stack()?;
    stack.start_producer(root, PARTNER_PRODUCED)?;
    grows(world, PARTNER_PRODUCED, 2)?;
    let said = world.door(
        BANK,
        &[
            "bridge",
            "register-asset",
            "--domain",
            BANK_DOMAIN,
            "--local-asset",
            LOCAL_ASSET,
        ],
    )?;
    let asset = line_value(&said, "bridge asset id: ").ok_or("register-asset printed no id")?;
    world.asset = Some(asset.clone());
    let (customer, payee) = (world.address(CUSTOMER)?, world.address(PAYEE)?);
    let early = lock(world, &asset, ROUND, &[])?;
    // Nobody mints the second one.
    let forgotten = lock(world, &asset, ROUND, &["--expires-in", "20"])?;
    let locked = balance(&customer);
    note("two transfers are locked");
    // Without a bond behind it a ceiling of authorities lets nothing out.
    let refusal = wait_for(tries(240), || {
        match world.door(RELAYER, &["bridge", "mint", "--message", &early]) {
            Ok(_) => Some(Err("a mint went through with no prover bond".to_string())),
            Err(said) if said.contains("holds no block") || said.contains("not on the applied") => {
                None
            }
            Err(said) => Some(Ok(said)),
        }
    })
    .ok_or("the block with the first lock never came to the hub")??;
    note("a mint without a prover bond is refused");
    // A lock nobody minted goes back whole.
    wait_for(tries(180), || {
        (transfer(&forgotten).as_deref() == Some("Active")).then_some(())
    })
    .ok_or_else(|| {
        format!(
            "a lock of 20 blocks is still {:?} after 180 s",
            transfer(&forgotten)
        )
    })?;
    let returned = balance(&customer).saturating_sub(locked);
    if returned != ROUND {
        return Err(format!("an expired lock of {ROUND} returned {returned}"));
    }
    note("the expired lock is back");
    for (operator, domain, key) in [
        (BANK, BANK_DOMAIN, PROVER_KEYS[0]),
        (PARTNER, PARTNER_DOMAIN, PROVER_KEYS[1]),
    ] {
        for (door, flag, value) in [
            ("post-bond", "--bond-bud", PROVER_BOND),
            ("pin-prover", "--prover-ed25519-pubkey", key),
        ] {
            world.door(operator, &["bridge", door, "--domain", domain, flag, value])?;
        }
    }

    let of_payee = balance(&payee);
    carry(world, "mint", &early)?;
    expect_transfer(&early, "Minted")?;
    let minted = balance(&payee).saturating_sub(of_payee);
    if minted != ROUND_NET {
        return Err(format!(
            "a lock of {ROUND} minted {minted} and not {ROUND_NET}"
        ));
    }
    world.refused(RELAYER, &["bridge", "mint", "--message", &early], "")?;
    note("the transfer is minted");
    let said = world.door(PAYEE, &["bridge", "burn", "--transfer", &early])?;
    let burn = line_value(&said, "message id: ").ok_or("a burn printed no message id")?;
    expect_transfer(&early, "Burned")?;
    note("the units are burned");
    let of_customer = balance(&customer);
    carry(world, "unlock", &burn)?;
    expect_transfer(&early, "Unlocked")?;
    let released = balance(&customer).saturating_sub(of_customer);
    if released != ROUND_NET {
        return Err(format!(
            "a burn of {ROUND_NET} released {released} to who locked it"
        ));
    }

    Ok(format!(
        "{ROUND} locked in {BANK_DOMAIN}, {ROUND_NET} minted for {PARTNER_DOMAIN}, burned and \
         released again, one per cent with the relayer; no mint before the prover's bond \
         ({}); a lock nobody minted returned whole",
        refusal.lines().last().unwrap_or("").trim()
    ))
}

/// What the drill about a double signature signs with: copies of the
/// authorities' key file. A copy has no record of the blocks the original
/// signed, which is the operator's mistake the chain has to answer.
fn copied_keys(world: &mut World<'_, '_>, name: &str) -> Result<String, String> {
    let to = world.paper(name)?;
    let from = world.file(&format!("{BANK_RECORD}.keys"));
    // The mode goes along: the producer refuses a key file others can read.
    fs::copy(&from, &to).map_err(|e| format!("cannot copy {from} to {to}: {e}"))?;
    Ok(to)
}

/// The newest block the bank's producer proposed that the hub holds.
fn newest_block(work_dir: &Path) -> Result<(u64, Value), String> {
    let tip = domain_tip(BANK_DOMAIN).ok_or("the hub names no tip of the bank's domain")?;
    let dir = work_dir.join(format!("domain{BANK_DOMAIN}"));
    (1..=tip)
        .rev()
        .take(8)
        .find_map(|height| {
            let text = fs::read_to_string(dir.join(format!("block-{height}.json"))).ok()?;
            Some((height, json::parse(&text).ok()?))
        })
        .ok_or_else(|| {
            format!(
                "{} holds none of the last blocks up to {tip}",
                dir.display()
            )
        })
}

/// Sign a block of the bank's domain other than the one it finalized, at
/// `height`, with every authority of a copied key file, and send it. With
/// `admitted` only those sign. The answer is what the producer printed.
fn sign_another(
    world: &mut World<'_, '_>,
    height: u64,
    mut block: Value,
    admitted: Option<&BTreeSet<String>>,
) -> Result<String, String> {
    let set = |block: &mut Value, name: &str, value: Value| {
        block
            .get_mut(name)
            .map(|field| *field = value)
            .ok_or_else(|| format!("a proposed block has no {name}"))
    };
    let other: Vec<Value> = std::iter::repeat_n(Value::Number("222".into()), 32).collect();
    set(&mut block, "block_hash", Value::Array(other))?;
    set(&mut block, "height", Value::Number(height.to_string()))?;
    set(&mut block, "sequence", Value::Number(height.to_string()))?;
    // The echo opens from the header the finalized block hashes to.
    set(&mut block, "hub_echo", Value::Null)?;
    set(&mut block, "echo_header", Value::Null)?;
    let record = world.file(&format!("{BANK_RECORD}.json"));
    let text = fs::read_to_string(&record).map_err(|e| format!("cannot read {record}: {e}"))?;
    let record = json::parse(&text)?;
    let authorities: Vec<Value> = record
        .get("poa_authority_keys")
        .and_then(Value::as_array)
        .ok_or("the bank's record names no authorities")?
        .iter()
        .filter_map(Value::as_str)
        .map(authority_entry)
        .collect::<Result<_, _>>()?;
    let mut job = vec![
        ("block".to_string(), block),
        ("authorities".to_string(), Value::Array(authorities)),
    ];
    if let Some(admitted) = admitted {
        let names = admitted.iter().cloned().map(Value::String).collect();
        job.push(("admitted".to_string(), Value::Array(names)));
    }
    let spec = world.paper(&format!("block-{height}.json"))?;
    fs::write(&spec, Value::Object(job).to_string())
        .map_err(|e| format!("cannot write {spec}: {e}"))?;
    let keys = copied_keys(world, &format!("copy-{height}.keys"))?;
    let wallet = world.backend.wallet_path("relayer");
    let (root, stack) = world.stack()?;
    stack.run_bin(
        root,
        "budlum-domain-producer",
        &[
            "--rpc-url",
            &format!("http://127.0.0.1:{RPC_PORT}"),
            "--signing-chain-id",
            &CHAIN_ID.to_string(),
            "--poa-spec",
            &spec,
            "--quorum-keys",
            &keys,
            "--key-file",
            &wallet,
        ],
    )
}

/// An authority as a producer's job names it, from its key in hex.
fn authority_entry(key: &str) -> Result<Value, String> {
    let bytes = (0..key.len() / 2)
        .map(|at| {
            let digits = key.get(2 * at..2 * at + 2);
            digits
                .and_then(|digits| u8::from_str_radix(digits, 16).ok())
                .map(|byte| Value::Number(byte.to_string()))
        })
        .collect::<Option<Vec<Value>>>()
        .filter(|bytes| bytes.len() > 32)
        .ok_or("a key of the bank's record is not hex")?;
    Ok(Value::Object(vec![
        ("authority".into(), Value::String(key[..64].to_string())),
        ("public_key".into(), Value::Array(bytes)),
    ]))
}

/// The signature of an authority the admin revoked counts no more, and a
/// second block at a finalized height freezes the domain in the block that
/// carries it: nothing leaves it, and what was on its way comes back.
pub(super) fn freezes(world: &mut World<'_, '_>) -> Result<String, String> {
    let gone = world.address(Signer::Authority(BANK_RECORD, 2))?;
    world.door(
        BANK_ADMIN,
        &[
            "domain",
            "poa",
            "revoke",
            "--domain",
            BANK_DOMAIN,
            "--member",
            &gone,
            "--reason",
            "the operator left the bank",
        ],
    )?;
    let left = admitted(BANK_DOMAIN).ok_or("the domain lost its admission")?;
    if left.len() != AUTHORITIES - 1 || left.contains(&gone) {
        return Err(format!("{gone} is revoked and the domain admits {left:?}"));
    }
    grows(world, BANK_PRODUCED, 2)?;
    note("the domain goes on with the two authorities that stay");
    let work_dir = world.stack()?.1.work_dir.clone();
    let (height, block) = newest_block(&work_dir)?;
    match sign_another(world, height + 50, block, None) {
        Err(said) if said.contains("is not admitted") => {}
        other => {
            return Err(format!(
                "a block with the signature of a revoked authority: {other:?}"
            ))
        }
    }

    let asset = world.asset.clone().ok_or("the bank has no asset")?;
    let customer = world.address(CUSTOMER)?;
    let before = balance(&customer);
    let caught = lock(world, &asset, ROUND, &["--expires-in", "100"])?;
    let locked = balance(&customer);
    // Its block is on the hub before the domain is frozen, so the freeze is
    // what stops the mint.
    grows(world, BANK_PRODUCED, 5)?;
    let (height, block) = newest_block(&work_dir)?;
    let said = sign_another(world, height, block, Some(&left))?;
    let hash = line_value(&said, "submitted domain commitment transaction ")
        .ok_or_else(|| format!("the producer printed no transaction: {said}"))?;
    wait_for(tries(60), || network::standing(&hash))
        .ok_or("the second block at a finalized height is in no block after 60 s")?;
    let status = domain_status(BANK_DOMAIN);
    if status.as_deref() != Some("Frozen") {
        return Err(format!(
            "domain {BANK_DOMAIN} signed two blocks at height {height} and is {status:?}"
        ));
    }
    note("the double signature froze the domain");
    let frozen_at = domain_tip(BANK_DOMAIN);
    world.refused(
        RELAYER,
        &["bridge", "mint", "--message", &caught],
        "domain 4242 is refuted",
    )?;
    if lock(world, &asset, ROUND, &[]).is_ok() {
        return Err("a transfer out of the frozen domain was locked".into());
    }
    wait_for(tries(420), || {
        (transfer(&caught).as_deref() == Some("Active")).then_some(())
    })
    .ok_or_else(|| {
        format!(
            "the transfer the freeze caught is still {:?} after its life",
            transfer(&caught)
        )
    })?;
    let returned = balance(&customer).saturating_sub(locked);
    if returned != ROUND {
        return Err(format!(
            "the transfer the freeze caught returned {returned} of {ROUND}; its owner had \
             {before} before it"
        ));
    }
    if domain_tip(BANK_DOMAIN) != frozen_at {
        return Err(format!(
            "the frozen domain went from {frozen_at:?} to {:?}",
            domain_tip(BANK_DOMAIN)
        ));
    }
    Ok(format!(
        "the domain went on without its revoked authority and refuses a block that one signed; \
         a second block at height {height} froze it in the block that carried it; no mint and no \
         lock after that, and the transfer that was on its way returned whole at its end"
    ))
}

/// An auditor holds the bank's statement and a stretch of its blocks against
/// the chain, which still says that the domain is frozen.
pub(super) fn audited(world: &mut World<'_, '_>) -> Result<String, String> {
    world.refused(BANK, &statement("cbdc"), "only an active domain")?;
    let shown = world
        .backend
        .bud(&["domain", "template", "show", "--domain", BANK_DOMAIN])?;
    let known = json::parse(&shown)?;
    let says = |field: &str| {
        known
            .get(field)
            .map(ToString::to_string)
            .unwrap_or_default()
    };
    if [says("lifecycle"), says("domain_status")] != ["\"Active\"", "\"Frozen\""]
        || [says("admission_enforced"), says("authority_set_current")] != ["true", "true"]
    {
        return Err(format!("the template of a frozen domain reads: {shown}"));
    }
    let tip = domain_tip(BANK_DOMAIN).ok_or("the hub names no tip of the bank's domain")?;
    let out = world.paper("audit.json")?;
    let last = tip.to_string();
    let export = |to: &str| {
        let args = [
            "domain",
            "template",
            "export-audit",
            "--domain",
            BANK_DOMAIN,
            "--from-height",
            "1",
            "--to-height",
            to,
            "--out",
            &out,
        ];
        world.backend.bud(&args)
    };
    // The block that came last may stand before the next checkpoint only.
    wait_for(tries(60), || export(&last).ok())
        .ok_or_else(|| format!("no audit export of blocks 1 to {tip} after 60 s"))?;
    if export(&(tip + 1_000).to_string()).is_ok() {
        return Err("an export of blocks the chain does not hold was written".into());
    }
    let check = |file: &str| {
        world
            .backend
            .bud(&["domain", "template", "check-audit", "--file", file])
    };
    let said = check(&out)?;
    if !said.contains("matches the template and the blocks") {
        return Err(format!("check-audit answered: {said}"));
    }
    let text = fs::read_to_string(&out).map_err(|e| format!("cannot read {out}: {e}"))?;
    let mut claimed = json::parse(&text)?;
    let from = claimed.get_mut("from_height");
    *from.ok_or("an audit export has no from_height")? = Value::Number("2".into());
    let false_claim = format!("{out}.changed");
    fs::write(&false_claim, claimed.to_string())
        .map_err(|e| format!("cannot write {false_claim}: {e}"))?;
    match check(&false_claim) {
        Err(said) if said.contains("commitment root") => {}
        other => return Err(format!("an export of other blocks: {other:?}")),
    }
    Ok(format!(
        "beside the bank's template stands that its domain is frozen; the export of blocks 1 to \
         {tip} matches the chain, and one that claims other blocks does not"
    ))
}

/// Governance answers the freeze and the domain goes on where it stood. An
/// authority taken in again for a minute falls out by itself when its dossier
/// lapses, and comes back when the admin renews it.
pub(super) fn goes_on(world: &mut World<'_, '_>) -> Result<String, String> {
    let stood = domain_tip(BANK_DOMAIN);
    ballots::in_force(world, UNFREEZE)?;
    let status = domain_status(BANK_DOMAIN);
    if status.as_deref() != Some("Active") {
        return Err(format!(
            "the decision is in force and domain {BANK_DOMAIN} is {status:?}"
        ));
    }
    grows(world, BANK_PRODUCED, 2)?;
    note("the bank's domain goes on");
    let member = world.address(Signer::Authority(BANK_RECORD, 2))?;
    let papers = "e2".repeat(32);
    world.door(
        Signer::Authority(BANK_RECORD, 2),
        &[
            "domain",
            "poa",
            "apply",
            "--domain",
            BANK_DOMAIN,
            "--kyc-commitment",
            &papers,
        ],
    )?;
    world.door(BANK_ADMIN, &approval(&member, "20"))?;
    let holds = || admitted(BANK_DOMAIN).is_some_and(|set| set.contains(&member));
    if !holds() {
        return Err(format!("{member} is approved and not admitted"));
    }
    wait_for(tries(150), || (!holds()).then_some(()))
        .ok_or("a dossier of 20 blocks still admits its authority after 150 s")?;
    note("a dossier lapsed");
    grows(world, BANK_PRODUCED, 2)?;
    world.door(
        BANK_ADMIN,
        &[
            "domain",
            "poa",
            "renew-kyc",
            "--domain",
            BANK_DOMAIN,
            "--member",
            &member,
            "--kyc-commitment",
            &papers,
            "--valid-for",
            HORIZON,
        ],
    )?;
    if !holds() {
        return Err(format!(
            "the dossier of {member} is renewed and does not count"
        ));
    }
    let tip = grows(world, BANK_PRODUCED, 2)?;
    Ok(format!(
        "the domain went from block {} to {tip}; an authority admitted for 20 blocks fell out by \
         itself, the domain went on without it, and it counts again since its renewal",
        stood.unwrap_or(0)
    ))
}

/// The bank's asset on its own domain.
const LOCAL_ASSET: &str = "0xb0d1a55e7000000000000000000000000000b0d1";
