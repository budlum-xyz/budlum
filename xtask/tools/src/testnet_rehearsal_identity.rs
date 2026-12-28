//! Identities, as steps of `testnet_rehearsal_doors.rs`.
//!
//! The hub holds no DID records: identity writes belong to a chain with `PoA`
//! consensus, the kind an institution runs for itself. One such chain is
//! started here, with one authority, and its people do what the hub's people
//! cannot. What the hub does hold, accounts of other chains and `.bud` names
//! bound to a hub account, goes through the hub.

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use super::doors::{note, Signer, World};
use super::network::{field, tries};
use super::{call, call_at, line_value, log_tail, wait_for, LOCAL_P2P_BASE, WALLET_PASSWORD};
use crate::json::{self, Value};

/// The institution's own chain runs the devnet profile: the testnet's chain id
/// takes no other engine than the hub's.
const OFFICE_CHAIN: &str = "45262";
const OFFICE: &str = "office";
const OFFICE_RPC: u16 = 28551;
const OFFICE_OPERATOR: u16 = 28552;
const OFFICE_METRICS: u16 = 29093;
const OFFICE_PLACE: u16 = 21;
/// Seconds of one epoch of the devnet profile: ten slots of one second.
const OFFICE_EPOCH_SECS: u64 = 10;
/// The accounts of the institution's chain.
const PEOPLE: [&str; 6] = [
    "registrar",
    "citizen",
    "reader",
    "guardian-a",
    "guardian-b",
    "new-phone",
];

/// The institution's chain and the files of its people.
struct Office<'w, 'b, 'r> {
    world: &'w mut World<'b, 'r>,
    home: PathBuf,
}

impl Office<'_, '_, '_> {
    fn path(&self, name: &str) -> String {
        self.home.join(name).display().to_string()
    }

    /// `bud` against the institution's chain.
    fn bud(&mut self, args: &[&str]) -> Result<String, String> {
        let url = format!("http://127.0.0.1:{OFFICE_RPC}");
        let mut full = vec!["--rpc-url", &url, "--signing-chain-id", OFFICE_CHAIN];
        full.extend_from_slice(args);
        let (root, stack) = self.world.stack()?;
        stack.run_bin(root, "bud", &full)
    }

    /// `bud identity <args>` signed by `who`.
    fn says(&mut self, who: &str, args: &[&str]) -> Result<String, String> {
        let key = self.path(&format!("{who}.key"));
        let mut full = vec!["identity"];
        full.extend_from_slice(args);
        full.extend(["--key-file", &key]);
        self.bud(&full)
    }

    /// [`Self::says`], and the transaction is in a block.
    fn writes(&mut self, who: &str, args: &[&str]) -> Result<String, String> {
        let mut full = args.to_vec();
        full.push("--wait");
        self.says(who, &full)
    }

    fn address(&mut self, who: &str) -> Result<String, String> {
        let key = self.path(&format!("{who}.key"));
        let said = self.bud(&["wallet", "address", "--key-file", &key])?;
        line_value(&said, "0x")
            .map(|address| format!("0x{address}"))
            .ok_or_else(|| format!("bud wallet address named none for {who}"))
    }

    /// The epoch the chain is in, read from the document of `did`.
    fn epoch(did: &str) -> Option<u64> {
        let params = format!("[\"did:bud:{}\"]", did.trim_start_matches("0x"));
        call_at(OFFICE_RPC, "bud_identityResolve", &params)?
            .get("epoch")?
            .as_u64()
    }

    /// The registrar issues `citizen` a credential of `fields`, with the
    /// citizen's consent, and the files `<name>*.json` hold it.
    fn issue(&mut self, name: &str, epochs: &str) -> Result<(), String> {
        let (registrar, citizen) = (self.address("registrar")?, self.address("citizen")?);
        let [credential, openings, consent, fields] = [
            format!("{name}.json"),
            format!("{name}-openings.json"),
            format!("{name}-consent.json"),
            "fields.json".into(),
        ]
        .map(|file| self.path(&file));
        self.bud(&[
            "identity",
            "prepare",
            "--issuer",
            &registrar,
            "--subject",
            &citizen,
            "--schema",
            "civil-registry/v1",
            "--fields",
            &fields,
            "--valid-epochs",
            epochs,
            "--out",
            &credential,
            "--openings-out",
            &openings,
        ])?;
        let issue = ["issue", "--credential", &credential];
        if self.writes("registrar", &issue).is_ok() {
            return Err("a credential was issued without its subject's consent".into());
        }
        self.says(
            "citizen",
            &["consent", "--credential", &credential, "--out", &consent],
        )?;
        let agreed = ["issue", "--credential", &credential, "--consent", &consent];
        self.writes("registrar", &agreed).map(|_| ())
    }

    /// The citizen shows `reader` one field of credential `name`, signed by
    /// `who`; the document and its receipt are `<shown>.txt` and `.json`.
    fn present(&mut self, who: &str, name: &str, shown: &str) -> Result<(), String> {
        let (reader, citizen) = (self.address("reader")?, self.address("citizen")?);
        let [template, openings, document, receipt] = [
            "template.txt".into(),
            format!("{name}-openings.json"),
            format!("{shown}.txt"),
            format!("{shown}.json"),
        ]
        .map(|file| self.path(&file));
        self.says(
            who,
            &[
                "present",
                "--template",
                &template,
                "--openings",
                &openings,
                "--requester",
                &reader,
                "--subject",
                &citizen,
                "--document-out",
                &document,
                "--receipt-out",
                &receipt,
            ],
        )
        .map(|_| ())
    }

    /// What the chain says of the document `shown` when `reader` asks.
    fn check(&mut self, shown: &str, reader: &str) -> Result<String, String> {
        let reader = self.address(reader)?;
        let (document, receipt) = (
            self.path(&format!("{shown}.txt")),
            self.path(&format!("{shown}.json")),
        );
        self.bud(&[
            "identity",
            "check-presentation",
            "--document",
            &document,
            "--receipt",
            &receipt,
            "--requester",
            &reader,
        ])
    }

    /// [`Self::check`] has to refuse, with a reason that contains `why`.
    fn refuses(&mut self, shown: &str, reader: &str, why: &str) -> Result<(), String> {
        match self.check(shown, reader) {
            Err(said) if said.contains(why) => Ok(()),
            other => Err(format!(
                "`{shown}` shown to {reader} should fail with `{why}`: {other:?}"
            )),
        }
    }

    /// Both guardians hand the citizen's DID to a new key; one of them sends
    /// it and approves it by that alone.
    fn recover(&mut self) -> Result<(), String> {
        let (citizen, new_key) = (self.address("citizen")?, self.address("new-phone")?);
        let approval = self.path("approval.json");
        let coming = Self::epoch(&citizen).ok_or("the citizen's DID is not on the chain")? + 2;
        let whom = ["--subject", &citizen, "--new-account", &new_key];
        let for_epoch = coming.to_string();
        let mut approve = vec!["approve-recovery"];
        approve.extend(whom);
        approve.extend(["--for-epoch", &for_epoch, "--out", &approval]);
        self.says("guardian-b", &approve)?;
        wait_for(tries(5 * OFFICE_EPOCH_SECS), || {
            Self::epoch(&citizen).filter(|now| *now >= coming)
        })
        .ok_or_else(|| format!("epoch {coming} of the institution's chain did not come"))?;
        let mut recover = vec!["recover"];
        recover.extend(whom);
        match self.writes("guardian-a", &recover) {
            Err(said) if said.contains("needs 2 approvals, got 1") => {}
            other => return Err(format!("one of two guardians alone: {other:?}")),
        }
        recover.extend(["--approval", &approval]);
        self.writes("guardian-a", &recover).map(|_| ())
    }
}

/// The institution's genesis: the published devnet file with one authority
/// and an allocation for each of its people.
fn office_genesis(text: &str, authority: &str, people: &[String]) -> Result<String, String> {
    let mut genesis = json::parse(text)?;
    let hex = |address: &str| Value::String(address.trim_start_matches("0x").to_string());
    let fund =
        |address: &String| Value::Array(vec![hex(address), Value::Number("1000000000".into())]);
    let allocations = Value::Array(people.iter().map(fund).collect());
    let authorities = Value::Array(vec![hex(authority)]);
    for (key, value) in [
        ("allocations", allocations),
        ("validators", Value::Array(Vec::new())),
    ] {
        *genesis
            .get_mut(key)
            .ok_or_else(|| format!("the devnet genesis names no {key}"))? = value;
    }
    let Value::Object(members) = &mut genesis else {
        return Err("the devnet genesis is no object".into());
    };
    members.push(("poa_authorities".into(), authorities));
    Ok(genesis.to_string())
}

/// Make the keys of the institution and its people, and start its chain.
fn open<'w, 'b, 'r>(world: &'w mut World<'b, 'r>) -> Result<Office<'w, 'b, 'r>, String> {
    let (root, stack) = world.stack()?;
    let root = root.to_path_buf();
    let home = stack.work_dir.join(OFFICE);
    fs::create_dir_all(&home).map_err(|e| format!("cannot create {}: {e}", home.display()))?;
    let write = |name: &str, text: &str| {
        let path = home.join(name);
        fs::write(&path, text).map_err(|e| format!("cannot write {}: {e}", path.display()))
    };
    let at = |name: &str| home.join(name).display().to_string();
    let key = at("authority.key");
    let said = stack.run_bin(&root, "budlum-core", &["--gen-key", &key])?;
    let authority = line_value(&said, "Address: ").ok_or("--gen-key printed no address")?;
    let mut people = Vec::new();
    for name in PEOPLE {
        let file = at(&format!("{name}.key"));
        let said = stack.run_bin(&root, "bud", &["wallet", "create", "--key-file", &file])?;
        people.push(line_value(&said, "address: ").ok_or("wallet create printed no address")?);
    }
    let devnet = root.join("config/devnet-genesis.json");
    let devnet = fs::read_to_string(&devnet)
        .map_err(|e| format!("cannot read {}: {e}", devnet.display()))?;
    write(
        "genesis.json",
        &office_genesis(&devnet, &authority, &people)?,
    )?;
    let authority = authority.trim_start_matches("0x");
    write(
        "validators.json",
        &format!("{{\"validators\":[\"{authority}\"]}}"),
    )?;
    write(
        "fields.json",
        r#"{"legal_name":"Ada Example","birth_date":"1990-01-02"}"#,
    )?;
    write("template.txt", "I was born on {{birth_date}}.\n")?;
    let log_path = stack.work_dir.join(format!("logs/{OFFICE}.log"));
    let log = fs::File::create(&log_path)
        .map_err(|e| format!("cannot create {}: {e}", log_path.display()))?;
    let err = log
        .try_clone()
        .map_err(|e| format!("cannot clone the {OFFICE} log: {e}"))?;
    let node = Command::new(stack.bin_dir.join("budlum-core"))
        .args(["--network=devnet", "--consensus=poa", "--role=rpc"])
        .arg(format!("--genesis-file={}", at("genesis.json")))
        .arg(format!("--validators-file={}", at("validators.json")))
        .arg(format!("--validator-key-file={key}"))
        .arg(format!("--port={}", LOCAL_P2P_BASE + OFFICE_PLACE))
        .arg(format!("--db-path={}", at("db")))
        .arg(format!("--p2p-identity-file={}", at("node-id.key")))
        .arg(format!("--rpc-public-listener=127.0.0.1:{OFFICE_RPC}"))
        .arg(format!(
            "--rpc-operator-listener=127.0.0.1:{OFFICE_OPERATOR}"
        ))
        .arg(format!("--metrics-listener=127.0.0.1:{OFFICE_METRICS}"))
        .arg("--mdns-enabled=false")
        .env("RUST_LOG", "warn")
        .env("BUDLUM_KEY_PASSWORD", WALLET_PASSWORD)
        .env("BUDLUM_RPC_AUTH_REQUIRED", "0")
        .env("BUDLUM_APTOS_LISTENER", "none")
        .env("BUDLUM_SOLANA_LISTENER", "none")
        .current_dir(&home)
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(err))
        .spawn()
        .map_err(|e| format!("cannot start the institution's node: {e}"))?;
    stack.guests.insert(OFFICE.into(), node);
    let height = || {
        call_at(OFFICE_RPC, "bud_blockNumber", "[]")
            .as_ref()
            .and_then(super::quantity)
            .filter(|height| *height > 0)
    };
    wait_for(tries(60), height).ok_or_else(|| {
        format!(
            "the institution's chain made no block in 60 s; its log ends:\n{}",
            log_tail(&log_path, 20)
        )
    })?;
    Ok(Office { world, home })
}

/// An institution's own chain keeps a citizen's DID and credentials, shows a
/// reader one field and nothing else, and hands the DID to a new key when the
/// guardians say so.
pub(super) fn citizens(world: &mut World<'_, '_>) -> Result<String, String> {
    let mut office = open(world)?;
    let result = register_to_recovery(&mut office);
    office.world.stack()?.1.dismiss(OFFICE);
    result
}

fn register_to_recovery(office: &mut Office<'_, '_, '_>) -> Result<String, String> {
    office.writes("registrar", &["register"])?;
    let guardians = [office.address("guardian-a")?, office.address("guardian-b")?];
    let mut register = vec!["register", "--threshold", "2"];
    for guardian in &guardians {
        register.extend(["--guardian", guardian]);
    }
    office.writes("citizen", &register)?;
    office.issue("birth", "500")?;
    office.issue("permit", "4")?;
    note("the institution's chain holds two credentials");

    office.present("citizen", "birth", "shown")?;
    let said = office.check("shown", "reader")?;
    if !said.contains("presents birth_date") || said.contains("legal_name") {
        return Err(format!("the reader was told: {said}"));
    }
    office.refuses("shown", "registrar", "a different requester")?;
    let receipt = fs::read_to_string(office.path("shown.json"))
        .map_err(|e| format!("cannot read the receipt: {e}"))?;
    if receipt.contains("legal_name") || receipt.contains("1990") {
        return Err("the receipt names what was not shown".into());
    }

    // A credential ends by itself.
    office.present("citizen", "permit", "ended")?;
    office.check("ended", "reader")?;
    wait_for(tries(8 * OFFICE_EPOCH_SECS), || {
        office.refuses("ended", "reader", "not live at").ok()
    })
    .ok_or("a credential of four epochs is still valid after eight")?;
    note("a credential ended by itself");

    // The guardians take the lost key's word away, and the new key's counts.
    office.recover()?;
    office.refuses("shown", "reader", "does not speak for the subject")?;
    office.present("new-phone", "birth", "again")?;
    office.check("again", "reader")?;
    let revoke = ["revoke", "--credential", &office.path("birth.json")];
    office.writes("registrar", &revoke)?;
    office.refuses("again", "reader", "revo")?;
    Ok(
        "on a PoA chain of its own: no credential without consent, one field shown to one reader, \
         an end after four epochs, a DID handed over by two guardians and the old key's document \
         worthless since, and a revocation that ends what was shown before"
            .into(),
    )
}

/// The Solana mainnet's CAIP-2 id.
const SOLANA: &str = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
const CUSTOMER: Signer = Signer::Wallet("customer");
const NAME: &str = "rehearsal-customer.bud";
/// The price of [`NAME`], in atoms: what the offer asks and the buyer agrees to.
const PRICE_ATOMS: &str = "1000";
const WEB: &str = "customer.example";

/// `openssl <args>`: the holder of an account on another chain has tools of
/// their own.
fn openssl(args: &[&str]) -> Result<Vec<u8>, String> {
    let out = Command::new("openssl")
        .args(args)
        .output()
        .map_err(|e| format!("cannot run openssl: {e}"))?;
    if out.status.success() {
        return Ok(out.stdout);
    }
    Err(format!(
        "openssl {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    ))
}

/// Bytes in the alphabet Solana writes its accounts in.
fn base58(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut digits: Vec<u32> = Vec::new();
    for byte in bytes {
        let mut carry = u32::from(*byte);
        for digit in &mut digits {
            carry += *digit << 8;
            *digit = carry % 58;
            carry /= 58;
        }
        while carry > 0 {
            digits.push(carry % 58);
            carry /= 58;
        }
    }
    let zeros = bytes.iter().take_while(|byte| **byte == 0).map(|_| 0);
    zeros
        .chain(digits.into_iter().rev())
        .filter_map(|digit| ALPHABET.get(usize::try_from(digit).ok()?))
        .map(|byte| char::from(*byte))
        .collect()
}

/// A hub account proves an account on another chain, takes the proof back, and
/// holds a `.bud` name that points at a web domain.
pub(super) fn bindings(world: &mut World<'_, '_>) -> Result<String, String> {
    let customer = format!("0x{}", world.address(CUSTOMER)?);
    let pem = world.paper("solana.pem")?;
    let text = world.paper("statement.txt")?;
    openssl(&["genpkey", "-algorithm", "ed25519", "-out", &pem])?;
    let public = openssl(&["pkey", "-in", &pem, "-pubout", "-outform", "DER"])?;
    let public = public
        .get(public.len().saturating_sub(32)..)
        .ok_or("openssl named no public key")?;
    let account = format!("{SOLANA}:{}", base58(public));
    let statement = ["identity", "binding-statement", "--address", &customer];
    let mut ask = statement.to_vec();
    ask.extend(["--account", &account]);
    let said = world.backend.bud(&ask)?;
    // The statement is signed without the line end `println` adds.
    fs::write(&text, said.strip_suffix('\n').unwrap_or(&said))
        .map_err(|e| format!("cannot write {text}: {e}"))?;
    let signed = openssl(&["pkeyutl", "-sign", "-rawin", "-inkey", &pem, "-in", &text])?;
    let signature: String = signed.iter().fold(String::new(), |mut hex, byte| {
        let _ = write!(hex, "{byte:02x}");
        hex
    });
    let bind = |signature: &str| {
        [
            "bind-account",
            "--account",
            &account,
            "--signature",
            signature,
        ]
        .map(str::to_string)
        .to_vec()
    };
    let send = |world: &World<'_, '_>, args: Vec<String>| {
        let mut full = vec!["identity"];
        full.extend(args.iter().map(String::as_str));
        world.door(CUSTOMER, &full)
    };
    let forged = format!("{}{}", &signature[2..], &signature[..2]);
    if send(world, bind(&forged)).is_ok() {
        return Err("an account was bound with a signature it did not make".into());
    }
    send(world, bind(&signature))?;
    let bound = || {
        call("bud_identityAccounts", &format!("[\"{customer}\"]"))
            .is_some_and(|answer| answer.to_string().contains(&account))
    };
    if !bound() {
        return Err(format!("{customer} does not list {account}"));
    }
    send(
        world,
        ["unbind-account", "--account", &account]
            .map(str::to_string)
            .to_vec(),
    )?;
    if bound() {
        return Err(format!("{customer} still lists {account}"));
    }
    let named = name(world, &customer)?;
    Ok(format!(
        "{customer} proved a Solana account and took it back, a forged proof was refused; {named}"
    ))
}

/// The customer buys a `.bud` name and lists a web domain in it.
fn name(world: &mut World<'_, '_>, customer: &str) -> Result<String, String> {
    let (seller, buyer) = (
        world.wallets.alice_file.clone(),
        world.backend.wallet_path("customer"),
    );
    world.backend.bud(&[
        "bns",
        "create-offer",
        "--key-file",
        &seller,
        "--name",
        NAME,
        "--price-atoms",
        PRICE_ATOMS,
        "--duration",
        "1000",
        "--kind",
        "Primary",
        "--expires-at-epoch",
        "100000",
    ])?;
    let offer = wait_for(tries(60), || {
        let offers = call("bud_bnsListOffers", "[]")?;
        offers
            .as_array()?
            .iter()
            .find(|row| field(row, "name").as_deref() == Some(NAME))?
            .get("id")?
            .as_u64()
    })
    .ok_or("the offer did not appear within 60 s")?
    .to_string();
    world.backend.bud(&[
        "bns",
        "buy",
        "--key-file",
        &buyer,
        "--offer-id",
        &offer,
        "--price-atoms",
        PRICE_ATOMS,
    ])?;
    let resolves = || {
        let owner = call("bud_bnsResolve", &format!("[\"{NAME}\"]"))?;
        (owner.as_str()?.trim_start_matches("0x") == customer.trim_start_matches("0x"))
            .then_some(())
    };
    wait_for(tries(60), resolves)
        .ok_or_else(|| format!("{NAME} does not lead to its buyer after 60 s"))?;
    let said = world.backend.bud(&[
        "bns",
        "dns-bind",
        "--key-file",
        &buyer,
        "--name",
        NAME,
        "--domain",
        WEB,
    ])?;
    if !said.contains("TXT") {
        return Err(format!("dns-bind printed no TXT record: {said}"));
    }
    let listed = || {
        call("bud_bnsGetRecords", &format!("[\"{NAME}\"]"))?
            .to_string()
            .contains(WEB)
            .then_some(())
    };
    wait_for(tries(60), listed).ok_or_else(|| format!("{NAME} does not list {WEB} after 60 s"))?;
    Ok(format!("{NAME} leads to it and names {WEB}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base58_writes_what_solana_writes() {
        assert_eq!(base58(&[0; 32]), "1".repeat(32), "the system program");
        assert_eq!(base58(b"Hello World!"), "2NEpo7TZRRrLZSi2U");
    }

    #[test]
    fn the_institution_has_one_authority_and_funded_people() {
        let devnet = include_str!("../../../config/devnet-genesis.json");
        let genesis = office_genesis(devnet, "0xab", &["0x01".into(), "0x02".into()])
            .and_then(|text| json::parse(&text))
            .expect("a genesis");
        let rows = |key: &str| genesis.get(key).and_then(Value::as_array).map(<[_]>::len);
        assert_eq!(rows("allocations"), Some(2));
        assert_eq!(rows("validators"), Some(0));
        assert_eq!(rows("poa_authorities"), Some(1));
        assert_eq!(
            genesis.get("chain_id").and_then(Value::as_u64),
            OFFICE_CHAIN.parse().ok()
        );
    }
}
