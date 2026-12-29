//! The local testnet rehearsal (`--compose` or `--local` native processes).
//!
//! Without `--compose` or `--local` the tool is a dependency-free preflight:
//! it checks the ceremony, the `PoS` validator topology, the public services,
//! the monitoring files and the documented endpoints. CI runs it on every pull
//! request.
//!
//! With `--compose` it builds the images, starts `ops/testnet-local.yml`
//! (validators, an RPC node, the faucet, the explorer API, Prometheus,
//! Grafana) and runs the module scenarios against it.
//!
//! With `--local` it spawns native `budlum-core`, `budlum-faucet`, and
//! `budlum-indexer` processes on loopback using pre-built binaries in
//! `target/release` (or `--bin-dir`), assembles a fresh testnet ceremony on
//! chain `45261` whose seats dial a 3-regular chordal ring first and every
//! other seat after it (see `seat_bootnodes`), and runs the same live
//! `AppBinding`, domain, delegation, BNS, faucet, and finality scenarios plus
//! public/operator RPC split and multi-VM/storage checks.
//!
//! `--local --network` runs the chain steps up to the faucet and then the
//! network steps of `testnet_rehearsal_network.rs`: echo domains with their
//! own producers, a lane below its quorum, crashes, a restored database, a
//! split network and load on the public listener.
//!
//! `--local --doors` runs the chain steps and then the door steps of
//! `testnet_rehearsal_doors.rs`: ballots of both lanes, a bank domain from its
//! registration to a bridge round and a frozen signer set, identities,
//! external domains, zk domains and the life of a validator. Two ballots of
//! 75 minutes each set its length: about three hours. `--local --soak` lets
//! the chain run for a thousand checkpoints (`testnet_rehearsal_soak.rs`).
//!
//! The network, door and long runs are watched by a real Prometheus with the
//! rules of `ops/monitoring/alerts.yml` (`testnet_rehearsal_alarms.rs`).
//!
//! `--prepare <dir>` makes the keys of a ceremony, which takes about two hours
//! of a four-core machine, and `--local --ceremony <dir>` starts from a copy
//! of them (`testnet_rehearsal_keys.rs`).
//!
//! Each scenario's verdict and measurements go to the report file (default
//! `target/testnet-rehearsal.md`). The first failure stops the run; the
//! report still records what passed before it.

use crate::{checked_repo_root, has_program, rpc, run_checked};

#[path = "testnet_rehearsal_alarms.rs"]
mod alarms;
#[path = "testnet_rehearsal_ballots.rs"]
mod ballots;
#[path = "testnet_rehearsal_bank.rs"]
mod bank;
#[path = "testnet_rehearsal_doors.rs"]
mod doors;
#[path = "testnet_rehearsal_external.rs"]
mod external;
#[path = "testnet_rehearsal_identity.rs"]
mod identity;
#[path = "testnet_rehearsal_keys.rs"]
mod keys;
#[path = "testnet_rehearsal_life.rs"]
mod life;
#[path = "testnet_rehearsal_links.rs"]
mod links;
#[path = "testnet_rehearsal_load.rs"]
mod load;
#[path = "testnet_rehearsal_machine.rs"]
mod machine;
#[path = "testnet_rehearsal_network.rs"]
mod network;
#[path = "testnet_rehearsal_soak.rs"]
mod soak;
#[path = "testnet_rehearsal_storage.rs"]
mod storage;
#[path = "testnet_rehearsal_zk.rs"]
mod zk;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const COMPOSE_FILE: &str = "ops/testnet-local.yml";
/// Loopback ports `ops/testnet-local.yml` and `--local` publish.
const RPC_PORT: u16 = 28545;
/// Keep the native node's bounded per-IP budget in sync with config/testnet.toml.
const TESTNET_RPC_RATE_LIMIT_PER_MINUTE: u64 = 600;
const RPC_OPERATOR_PORT: u16 = 28546;
const FAUCET_PORT: u16 = 28600;
const INDEXER_PORT: u16 = 28700;
/// The `--local` name gateway: plain HTTP on loopback, the suffix it
/// answers for, and the checkpoint file the light client keeps for it.
const GATEWAY_PORT: u16 = 28900;
const GATEWAY_SUFFIX: &str = "budlum.test";
const GATEWAY_CHECKPOINTS: &str = "gateway-checkpoints.toml";
/// Base P2P port for `--local` validators (`25001..=25008`, RPC on `25009`).
const LOCAL_P2P_BASE: u16 = 25000;
/// Base validator RPC/metrics ports for `--local` seats (`28800+`, `29100+`).
const LOCAL_VAL_RPC_BASE: u16 = 28800;
const LOCAL_VAL_OP_BASE: u16 = 28820;
const LOCAL_VAL_METRICS_BASE: u16 = 29100;
/// The chain id and domain id of the rehearsal's bank domain, a `PoA` domain
/// registered after genesis, and the name of its authority record.
const BANK_DOMAIN: &str = "4242";
const BANK_RECORD: &str = "bank-poa";
/// The domain the bank trades with (`--doors`), and its signer record.
const PARTNER_DOMAIN: &str = "4243";
const PARTNER_RECORD: &str = "partner-poa";
/// The ceremony wallet that holds the liquidity share of a `--local` genesis:
/// it pays for what the faucet's grants do not cover.
const TREASURY: &str = "treasury";
/// The anchor log of the heir a rehearsal genesis names. No contract is behind
/// it: no step of a rehearsal reads the heir's chain.
const HEIR_LEDGER: &str = "0x00000000000000000000000000000000000b0d1e";
/// The start of the heir's light client a rehearsal genesis names: a period and
/// the root of a committee nobody holds. No rehearsal step relays a header.
const HEIR_PERIOD: &str = "1300";
const HEIR_COMMITTEE: &str = "0xcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
/// A throwaway password for the rehearsal's throwaway wallets.
const WALLET_PASSWORD: &str = "rehearsal-only-password";
const PAUSE: Duration = Duration::from_secs(2);
/// Rounds of [`PAUSE`] a validator has to open its database and its metrics
/// listener. It signs from the leaf rows beside its key files; one that hashes
/// its trees again takes longer than this, which is a finding.
const VALIDATOR_READY_TRIES: u32 = 150;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Preflight,
    Compose,
    Local,
    /// Make the keys of a ceremony and run nothing.
    Prepare,
}

/// Which steps a `--local` run goes through after the chain steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// The module and storage steps.
    Modules,
    /// Those and the large round trips (`--large`).
    Large,
    /// The network steps (`--network`).
    Network,
    /// The door steps (`--doors`).
    Doors,
    /// The long run (`--soak`).
    Soak,
}

impl Scope {
    /// The scope `flag` names.
    fn of(flag: &str) -> Option<Self> {
        match flag {
            "--large" => Some(Self::Large),
            "--network" => Some(Self::Network),
            "--doors" => Some(Self::Doors),
            "--soak" => Some(Self::Soak),
            _ => None,
        }
    }

    /// Whether the run has echo domains with their own producers, and a
    /// Prometheus that watches the nodes.
    const fn has_echoes(self) -> bool {
        matches!(self, Self::Network | Self::Doors | Self::Soak)
    }

    /// How many steps a run of this scope lands.
    fn steps(self) -> usize {
        match self {
            Self::Modules => SCENARIOS + storage::STORAGE_SCENARIOS,
            Self::Large => SCENARIOS + storage::STORAGE_SCENARIOS + storage::LARGE_STEPS.len(),
            Self::Network => CHAIN_STEPS + network::STEPS.len(),
            Self::Doors => CHAIN_STEPS + doors::STEPS.len(),
            Self::Soak => CHAIN_STEPS + soak::STEPS.len(),
        }
    }
}

#[derive(Debug, Clone)]
struct Options {
    mode: Mode,
    keep_running: bool,
    scope: Scope,
    bin_dir: Option<PathBuf>,
    /// The `prometheus` program that watches the nodes (`--prometheus`);
    /// else the one in the binary folder.
    prometheus: Option<PathBuf>,
    /// The network or door steps to run alone, by number (`--steps`); all
    /// when empty.
    steps: Vec<usize>,
    /// The prepared keys to make (`--prepare`) or to start from
    /// (`--ceremony`).
    keys: Option<PathBuf>,
    report: Option<PathBuf>,
}

impl Options {
    fn parse(args: &[&str]) -> Result<Self, String> {
        let mut options = Self {
            mode: Mode::Preflight,
            keep_running: false,
            scope: Scope::Modules,
            bin_dir: None,
            prometheus: None,
            steps: Vec::new(),
            keys: None,
            report: None,
        };
        let mut index = 0;
        while let Some(arg) = args.get(index) {
            match *arg {
                "--compose" | "--local" | "--prepare" => {
                    if options.mode != Mode::Preflight {
                        return Err("--compose, --local and --prepare are mutually exclusive".into());
                    }
                    options.mode = match *arg {
                        "--compose" => Mode::Compose,
                        "--local" => Mode::Local,
                        _ => {
                            index += 1;
                            let path = args.get(index).ok_or("--prepare needs a path")?;
                            options.keys = Some(PathBuf::from(path));
                            Mode::Prepare
                        }
                    };
                }
                "--ceremony" => {
                    index += 1;
                    let path = args.get(index).ok_or("--ceremony needs a path")?;
                    options.keys = Some(PathBuf::from(path));
                }
                "--keep" => options.keep_running = true,
                "--prometheus" => {
                    index += 1;
                    let path = args.get(index).ok_or("--prometheus needs a path")?;
                    options.prometheus = Some(PathBuf::from(path));
                }
                "--steps" => {
                    index += 1;
                    let list = args.get(index).ok_or("--steps needs step numbers")?;
                    options.steps = list
                        .split(',')
                        .map(|number| number.parse().map_err(|_| format!("no step `{number}`")))
                        .collect::<Result<_, String>>()?;
                }
                "--bin-dir" => {
                    index += 1;
                    let path = args.get(index).ok_or("--bin-dir needs a path")?;
                    options.bin_dir = Some(PathBuf::from(path));
                }
                "--report" => {
                    index += 1;
                    let path = args.get(index).ok_or("--report needs a path")?;
                    options.report = Some(PathBuf::from(path));
                }
                "--help" | "-h" => {
                    return Err(
                        "usage: testnet-rehearsal [--prepare <dir> [--bin-dir <dir>] | --compose | --local [--bin-dir <dir>] [--ceremony <dir>] [--large | [[--network | --doors] [--steps <numbers>] | --soak] [--prometheus <program>]]] [--keep] [--report <path>]"
                            .into(),
                    )
                }
                flag => {
                    let scope = Scope::of(flag)
                        .ok_or_else(|| format!("unknown testnet-rehearsal option `{flag}`"))?;
                    if options.scope != Scope::Modules {
                        return Err(
                            "--large, --network, --doors and --soak are runs of their own".into(),
                        );
                    }
                    options.scope = scope;
                }
            }
            index += 1;
        }
        options.checked()
    }

    /// Refuse options that do not belong together.
    fn checked(self) -> Result<Self, String> {
        let options = self;
        let live = matches!(options.mode, Mode::Compose | Mode::Local);
        if options.report.is_some() && !live {
            return Err("--report needs --compose or --local: nothing else runs a scenario".into());
        }
        let native = matches!(options.mode, Mode::Prepare | Mode::Local);
        if options.bin_dir.is_some() && !native {
            return Err("--bin-dir is only valid with --local and --prepare".into());
        }
        if options.keys.is_some() && !native {
            return Err("--ceremony is only valid with --local".into());
        }
        if options.scope != Scope::Modules && options.mode != Mode::Local {
            return Err(
                "--large, --network, --doors and --soak are only valid with --local".into(),
            );
        }
        if !options.steps.is_empty() && !matches!(options.scope, Scope::Network | Scope::Doors) {
            return Err("--steps is only valid with --network and --doors".into());
        }
        if options.prometheus.is_some() && !options.scope.has_echoes() {
            return Err(
                "--prometheus is only valid with --network, --doors and --soak: no other run \
                 reads the alarms"
                    .into(),
            );
        }
        Ok(options)
    }
}

fn required_file(root: &Path, relative: &str, checks: &mut Vec<String>) -> Result<String, String> {
    let path = root.join(relative);
    let contents = fs::read_to_string(&path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    checks.push(format!("present: {relative}"));
    Ok(contents)
}

fn require_text(contents: &str, needle: &str, label: &str) -> Result<(), String> {
    if contents.contains(needle) {
        Ok(())
    } else {
        Err(format!("{label} is missing `{needle}`"))
    }
}

fn count_text(contents: &str, needle: &str) -> usize {
    contents.matches(needle).count()
}

fn is_eight_seat_repo(root: &Path) -> bool {
    root.join("ops/testnet-local-validator.py").is_file()
}

/// Four paired-seat launchers also represent eight validator identities, even
/// though Compose has no separate `validator8` service.
fn is_eight_seat_compose(compose: &str) -> bool {
    compose.contains("\n  validator8:\n")
        || count_text(
            compose,
            "entrypoint: [\"python3\", \"/home/budlum/testnet-local-validator.py\"]",
        ) >= 4
}

/// Check the actual [rpc] key, not a substring of `operator_auth_required` or
/// a comment. This dependency-free preflight only needs literal bools/integers.
fn require_rpc_setting(profile: &str, key: &str, expected: &str) -> Result<(), String> {
    let mut in_rpc = false;
    let mut found = None;
    for raw_line in profile.lines() {
        let line = raw_line
            .split_once('#')
            .map_or(raw_line, |(before, _)| before)
            .trim();
        if line.starts_with('[') {
            in_rpc = line == "[rpc]";
            continue;
        }
        if !in_rpc {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        if name.trim() != key {
            continue;
        }
        if found.replace(value.trim()).is_some() {
            return Err(format!("testnet profile has duplicate [rpc] {key}"));
        }
    }
    if found == Some(expected) {
        Ok(())
    } else {
        Err(format!(
            "testnet profile [rpc] {key}: expected {expected}, got {}",
            found.unwrap_or("<missing>")
        ))
    }
}

fn preflight(root: &Path) -> Result<Vec<String>, String> {
    let mut checks = Vec::new();
    let genesis = required_file(root, "config/testnet-genesis.json", &mut checks)?;
    require_text(&genesis, "\"chain_id\": 45261", "testnet genesis")?;
    require_text(&genesis, "\"block_reward\": 0", "testnet genesis")?;
    require_text(&genesis, "\"bud_tokenomics\"", "testnet genesis")?;

    let compose = required_file(root, COMPOSE_FILE, &mut checks)?;
    let profile = required_file(root, "config/testnet.toml", &mut checks)?;
    require_text(&profile, "chain_id = 45261", "testnet profile")?;
    require_rpc_setting(
        &profile,
        "rate_limit_per_minute",
        &TESTNET_RPC_RATE_LIMIT_PER_MINUTE.to_string(),
    )?;
    if is_eight_seat_compose(&compose) {
        require_rpc_setting(&profile, "auth_required", "false")?;
        require_rpc_setting(&profile, "operator_auth_required", "true")?;
    } else {
        require_rpc_setting(&profile, "auth_required", "true")?;
    }
    for service in [
        "validator1:",
        "validator2:",
        "validator3:",
        "validator4:",
        "rpc:",
        "faucet:",
        "indexer:",
        "prometheus:",
        "grafana:",
    ] {
        require_text(&compose, service, "local testnet compose")?;
    }
    let validator_launcher = if compose.contains("testnet-local-validator.py") {
        Some(required_file(
            root,
            "ops/testnet-local-validator.py",
            &mut checks,
        )?)
    } else {
        None
    };
    let pos_via_launcher = validator_launcher
        .as_deref()
        .is_some_and(|script| script.contains("\"--consensus=pos\""))
        && count_text(&compose, "testnet-local-validator.py") >= 4
        && count_text(&compose, "--consensus=pos") >= 1;
    if count_text(&compose, "--consensus=pos") < 5 && !pos_via_launcher {
        return Err(
            "local testnet compose must start four validators and one RPC node with PoS".into(),
        );
    }
    if compose.contains("--consensus=pow")
        || validator_launcher
            .as_deref()
            .is_some_and(|script| script.contains("--consensus=pow"))
    {
        return Err("local testnet compose must not silently fall back to PoW".into());
    }
    require_text(
        &compose,
        "BUDLUM_RPC_AUTH_REQUIRED=0",
        "local testnet compose",
    )?;
    for port in [RPC_PORT, FAUCET_PORT, INDEXER_PORT] {
        require_text(
            &compose,
            &format!("127.0.0.1:{port}:"),
            "local testnet compose",
        )?;
    }

    let testnet_doc = required_file(root, "docs/TESTNET.md", &mut checks)?;
    for endpoint in ["budlum-faucet", "budlum-indexer", "bud_sendRawTransaction"] {
        require_text(&testnet_doc, endpoint, "testnet guide")?;
    }
    required_file(
        root,
        "ops/monitoring/testnet-local-prometheus.yml",
        &mut checks,
    )?;
    required_file(root, "ops/monitoring/alerts.yml", &mut checks)?;
    required_file(
        root,
        "ops/monitoring/grafana/budlum-testnet.json",
        &mut checks,
    )?;
    required_file(root, "docs/explorer-api.openapi.yaml", &mut checks)?;
    checks.push("four-validator PoS topology: present".into());
    checks.push("faucet and finalized-chain indexer: present".into());
    checks.push("Prometheus, Grafana, and explorer contract: present".into());
    Ok(checks)
}

// ---------------------------------------------------------------- scenarios

/// One scenario's verdict for the report.
struct Verdict {
    name: &'static str,
    result: Result<String, String>,
}

/// When this rehearsal began, for the progress lines.
static BEGAN: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

/// Seconds since the rehearsal began.
fn elapsed_secs() -> u64 {
    BEGAN
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_secs()
}

/// The line a step prints as it lands.
fn progress_line(name: &str, ok: bool, secs: u64) -> String {
    format!(
        "rehearsal: {name}: {} after {secs}s",
        if ok { "pass" } else { "FAIL" }
    )
}

impl Verdict {
    /// The verdict of `name`, said on stdout as it lands with the time since
    /// the rehearsal began. The report is written at the end; a run its job
    /// cuts off at the time limit still shows how far it got and what each
    /// step took.
    fn landed(name: &'static str, result: Result<String, String>) -> Self {
        println!("{}", progress_line(name, result.is_ok(), elapsed_secs()));
        Self { name, result }
    }
}

/// How many scenarios a full rehearsal runs.
const SCENARIOS: usize = 11;
/// The first of them, which every run needs: the chain, its finality and two
/// funded wallets.
const CHAIN_STEPS: usize = 5;

/// The chain the rehearsal runs against, and the replay domain every `bud`
/// invocation must name: the testnet profile pins `chain_id = 45261` and
/// `bud` refuses to sign without being told the domain by hand, because the
/// node's `bud_chainId` answer is untrusted input.
const CHAIN_ID: u64 = 45261;

fn compose(root: &Path, extra: &[&str]) -> Result<String, String> {
    let out = Command::new("docker")
        .arg("compose")
        .args(["-f", COMPOSE_FILE])
        .args(extra)
        .current_dir(root)
        .output()
        .map_err(|e| format!("docker could not be run: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    if out.status.success() {
        Ok(stdout)
    } else {
        Err(format!(
            "`docker compose {}` failed: {}{}",
            extra.join(" "),
            stdout,
            String::from_utf8_lossy(&out.stderr)
        ))
    }
}

/// The `docker compose exec` arguments of one `bud` run inside the RPC
/// container: the chain the rehearsal signs for is named here, once, so no
/// scenario can sign for whatever chain the node happens to answer with.
#[must_use]
fn bud_args(args: &[&str]) -> Vec<String> {
    let mut full: Vec<String> = [
        "exec",
        "-T",
        "-e",
        "BUD_WALLET_PASSWORD",
        "rpc",
        "bud",
        "--rpc-url",
        "http://127.0.0.1:8545",
        "--signing-chain-id",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();
    full.push(CHAIN_ID.to_string());
    full.extend(args.iter().map(|s| (*s).to_string()));
    full
}

/// Where a failed `--local` run keeps its node logs: the teardown deletes
/// the stack's work directory, and with it the only record of why a step
/// failed.
const KEPT_LOGS_DIR: &str = "target/testnet-rehearsal-logs";

/// Copy every `*.log` file of `logs` into `dest`. Returns how many.
fn keep_logs(logs: &Path, dest: &Path) -> Result<usize, String> {
    fs::create_dir_all(dest).map_err(|e| format!("cannot create {}: {e}", dest.display()))?;
    let entries = fs::read_dir(logs).map_err(|e| format!("cannot list {}: {e}", logs.display()))?;
    let mut kept = 0;
    for entry in entries {
        let entry = entry.map_err(|e| format!("cannot list {}: {e}", logs.display()))?;
        let path = entry.path();
        if path.is_file() && path.extension().is_some_and(|ext| ext == "log") {
            fs::copy(&path, dest.join(entry.file_name()))
                .map_err(|e| format!("cannot copy {}: {e}", path.display()))?;
            kept += 1;
        }
    }
    Ok(kept)
}

/// Local `--local` process stack with RAII teardown.
struct LocalStack {
    work_dir: PathBuf,
    ceremony_dir: PathBuf,
    /// Ceremony keys made beforehand (`--ceremony`).
    prepared: Option<PathBuf>,
    bin_dir: PathBuf,
    seats: usize,
    eight_seat: bool,
    keep_running: bool,
    bootnodes: Vec<String>,
    /// The peer ids of the full nodes, made before the seats start so each
    /// seat names them as unconditional peers.
    doors: Vec<String>,
    validators: Vec<Option<Child>>,
    services: Vec<Child>,
    /// The `bud genesis assemble` call that made the genesis, without its
    /// output file.
    genesis_args: Vec<String>,
    /// The producers of the domains, by domain id: the carrier first, then
    /// the signers with a process of their own.
    producers: BTreeMap<u32, Vec<Child>>,
    /// The processes a step started beside the seats, by name.
    guests: BTreeMap<String, Child>,
    /// The second full node (`--network`): it starts from an empty database
    /// while the chain runs.
    follower: Option<Child>,
    /// The links between the nodes, when the run cuts them (`--network`).
    links: Option<links::Links>,
    /// Writes `machine.log` beside the node logs while the stack runs, so a
    /// kept log set says whether the machine itself ran short.
    _machine: Box<machine::MachineWatch>,
}

impl Drop for LocalStack {
    fn drop(&mut self) {
        if self.keep_running {
            return;
        }
        for child in self
            .producers
            .values_mut()
            .flatten()
            .chain(self.guests.values_mut())
            .chain(self.follower.as_mut())
            .chain(self.services.iter_mut())
        {
            let _ = child.kill();
            let _ = child.wait();
        }
        for slot in &mut self.validators {
            if let Some(mut child) = slot.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        let _ = fs::remove_dir_all(&self.work_dir);
    }
}

/// The RPC node's `[p2p]` table: every seat as a bootnode and as an
/// unconditional peer. Uploads enter there and it relays each holder's share
/// to that holder's node, so a seat it is not connected to never receives its
/// share. On one machine every seat is a loopback peer, and loopback peers
/// share one bucket of the testnet eclipse bound (four peers): naming the
/// seats as unconditional peers is the operator setting that exempts them.
#[must_use]
fn storage_door_p2p(all_bootnodes: &[String], vote_history: &str, banned: &str) -> String {
    let seats = all_bootnodes
        .iter()
        .map(|b| format!("\"{b}\""))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "[p2p]\nbootnodes = [{seats}]\nunconditional_peers = [{seats}]\n\
         vote_history_db = \"{vote_history}\"\nbanned_peer_db = \"{banned}\"\n"
    )
}

/// A seat's bootnodes: its chordal-ring neighbours first, then every other
/// seat, and the same list is its unconditional peers. Custody runs between
/// validators directly: a repairer fetches symbols from the surviving holders
/// and pushes the rebuilt share to the new one. On one machine a node learns
/// no peer address beyond the ones it is given (the testnet profile refuses
/// loopback advertisements) and counts every loopback peer in one bucket of
/// four, so each seat is given every other seat and exempts them.
#[must_use]
fn seat_bootnodes(seat_zero_idx: usize, all_bootnodes: &[String]) -> Vec<String> {
    let mut out = chordal_bootnodes(seat_zero_idx, all_bootnodes);
    for (idx, boot) in all_bootnodes.iter().enumerate() {
        if idx != seat_zero_idx && !out.contains(boot) {
            out.push(boot.clone());
        }
    }
    out
}

/// A seat's `[p2p]` table: `peers` (from [`seat_bootnodes`]) as bootnodes,
/// and as unconditional peers together with the full nodes `doors`. Every
/// seat it is given counts in the one loopback bucket of four, so without the
/// doors on the list a seat refuses the RPC node, and uploads entering there
/// never reach its shares.
#[must_use]
fn seat_p2p(peers: &[String], doors: &[String], vote_history: &str, banned: &str) -> String {
    let quote = |items: &mut dyn Iterator<Item = &str>| {
        items
            .map(|b| format!("\"{b}\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let boots = quote(&mut peers.iter().map(String::as_str));
    let exempt = quote(&mut peers.iter().chain(doors).map(String::as_str));
    format!(
        "[p2p]\nbootnodes = [{boots}]\nunconditional_peers = [{exempt}]\n\
         vote_history_db = \"{vote_history}\"\nbanned_peer_db = \"{banned}\"\n"
    )
}

/// Chordal-ring bootnodes (`(i+1)%n`, `(i+n-1)%n`, `(i+n/2)%n`) so every seat
/// connects to at most 3 validator peers (`<= max_peers_per_subnet = 4`).
#[must_use]
fn chordal_bootnodes(seat_zero_idx: usize, all_bootnodes: &[String]) -> Vec<String> {
    let n = all_bootnodes.len();
    if n <= 1 {
        return all_bootnodes.to_vec();
    }
    let mut out = Vec::new();
    for peer_idx in [
        (seat_zero_idx + 1) % n,
        (seat_zero_idx + n - 1) % n,
        (seat_zero_idx + n / 2) % n,
    ] {
        if peer_idx != seat_zero_idx {
            if let Some(addr) = all_bootnodes.get(peer_idx) {
                if !out.contains(addr) {
                    out.push(addr.clone());
                }
            }
        }
    }
    out
}

/// The `bud genesis assemble` call of a `--local` ceremony whose public files
/// are in `ceremony`, without the output file. `community` is the faucet's
/// account, `treasury` holds the liquidity share, which nothing locks, and
/// `seller` opens the `.bud` offers.
fn genesis_args(
    ceremony: &Path,
    now_ms: u128,
    community: &str,
    treasury: &str,
    seller: &str,
) -> Vec<String> {
    let file = |name: &str| ceremony.join(name).display().to_string();
    let mut args: Vec<String> = [
        "genesis",
        "assemble",
        "--network",
        "testnet",
        "--operators",
        &file("operators"),
        "--timestamp-ms",
        &now_ms.to_string(),
        "--community",
        community,
        "--liquidity",
        treasury,
        "--ecosystem",
        "5252525252525252525252525252525252525252525252525252525252525252",
        "--team",
        "5353535353535353535353535353535353535353535353535353535353535353",
        "--burn-reserve",
        "5454545454545454545454545454545454545454545454545454545454545454",
        "--bns-primary-seller",
        seller,
        "--work-members",
        &file("work"),
        "--echo-domain-record",
        &file("echo-poa.json"),
        "--heir-ledger",
        HEIR_LEDGER,
        "--heir-period",
        HEIR_PERIOD,
        "--heir-committee",
        HEIR_COMMITTEE,
    ]
    .map(str::to_string)
    .to_vec();
    for signer in keys::ECHO_BFT {
        args.extend([
            "--echo-domain-record".to_string(),
            file(&format!("{signer}.json")),
        ]);
    }
    for param in storage::GENESIS_BUD_PARAMS {
        args.extend(["--bud-param".to_string(), param.to_string()]);
    }
    args
}

/// The programs a `--local` run starts. A run with echo domains starts
/// `budlum-domain-producer` too.
const BINARIES: [&str; 6] = [
    "budlum-core",
    "bud",
    "budlum-faucet",
    "budlum-indexer",
    "budlum-gateway",
    "budlum-light",
];

/// The lanes a seat's process signs for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lanes {
    Both,
    /// Lane A alone: the process holds no work-lane key.
    Stake,
    /// Lane B alone: the process holds no validator key.
    Work,
}

/// A validator process: a seat of the genesis, or one a step starts beside
/// them.
struct ValidatorNode {
    /// Names its work folder and its log.
    name: String,
    /// Its place in the port ranges: the seats come first.
    place: u16,
    /// Its key files. The work-lane key has a file of its own.
    stake_key: PathBuf,
    work_key: PathBuf,
    identity: PathBuf,
    lanes: Lanes,
    /// The nodes it dials, the first one as its bootstrap node.
    peers: Vec<String>,
}

/// A node with a public RPC listener.
struct FullNode {
    name: &'static str,
    /// Its place after the seats: P2P port and link table row.
    index: u16,
    public: u16,
    operator: u16,
    metrics: u16,
    /// Requests per minute and client its public listener serves.
    budget: u64,
    /// Its genesis file, under the work directory, when it is not a node of
    /// the rehearsal's chain. Such a node knows no seat.
    genesis: Option<&'static str>,
}

/// The node every client of the rehearsal talks to, and the storage door.
const RPC_NODE: FullNode = FullNode {
    name: "rpc",
    index: 9,
    public: RPC_PORT,
    operator: RPC_OPERATOR_PORT,
    metrics: 29090,
    // Native CLI, faucet and indexer all use loopback, so they share one
    // per-IP budget. Use the actual testnet profile's 600/minute, not the
    // server's fallback 120; retain a bounded limiter.
    budget: TESTNET_RPC_RATE_LIMIT_PER_MINUTE,
    genesis: None,
};

/// Run the program `bin` of `bin_dir` to its end and return what it printed.
fn run_bin(bin_dir: &Path, root: &Path, bin: &str, args: &[&str]) -> Result<String, String> {
    let exe = bin_dir.join(bin);
    let out = Command::new(&exe)
        .args(args)
        .env("BUD_WALLET_PASSWORD", WALLET_PASSWORD)
        // The validator and work-lane key files are sealed with the node
        // key password; the testnet node refuses an unsealed one.
        .env("BUDLUM_KEY_PASSWORD", WALLET_PASSWORD)
        .current_dir(root)
        .output()
        .map_err(|e| format!("cannot run {}: {e}", exe.display()))?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    if out.status.success() {
        Ok(stdout)
    } else {
        Err(format!(
            "`{bin} {}` failed: {}{}",
            args.join(" "),
            stdout,
            String::from_utf8_lossy(&out.stderr)
        ))
    }
}

/// Every program the run of `scope` starts is there.
fn programs_present(bin_dir: &Path, prometheus: &Path, scope: Scope) -> Result<(), String> {
    let more: &[&str] = if scope.has_echoes() {
        &["budlum-domain-producer"]
    } else {
        &[]
    };
    for bin in BINARIES.iter().chain(more) {
        let path = bin_dir.join(bin);
        if !path.is_file() {
            return Err(format!(
                "missing binary {}: build release binaries before running `--local`",
                path.display()
            ));
        }
    }
    if scope.has_echoes() && !prometheus.is_file() {
        return Err(format!(
            "missing program {}: name the Prometheus that watches the nodes with --prometheus \
             (ops/testnet-local.yml pins the version)",
            prometheus.display()
        ));
    }
    Ok(())
}

impl LocalStack {
    fn start(
        root: &Path,
        bin_dir: PathBuf,
        prepared: Option<PathBuf>,
        keep_running: bool,
        scope: Scope,
        prometheus: Option<PathBuf>,
    ) -> Result<Self, String> {
        let prometheus = prometheus.unwrap_or_else(|| bin_dir.join("prometheus"));
        programs_present(&bin_dir, &prometheus, scope)?;

        let eight_seat = is_eight_seat_repo(root);
        let seats = if eight_seat { 8 } else { 4 };
        let stamp_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let work_dir = std::env::temp_dir().join(format!(
            "budlum-rehearsal-{}-{stamp_ns}",
            std::process::id()
        ));
        let ceremony_dir = work_dir.join("ceremony");
        let operators_dir = ceremony_dir.join("operators");
        let logs_dir = work_dir.join("logs");
        fs::create_dir_all(&operators_dir)
            .map_err(|e| format!("cannot create {}: {e}", operators_dir.display()))?;
        fs::create_dir_all(&logs_dir)
            .map_err(|e| format!("cannot create {}: {e}", logs_dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(&work_dir, fs::Permissions::from_mode(0o700));
            let _ = fs::set_permissions(&ceremony_dir, fs::Permissions::from_mode(0o700));
        }

        let watch = Box::new(machine::MachineWatch::start(
            logs_dir.join("machine.log"),
            work_dir.clone(),
        ));
        let mut stack = Self {
            work_dir,
            ceremony_dir,
            prepared,
            bin_dir,
            seats,
            eight_seat,
            keep_running,
            bootnodes: Vec::with_capacity(seats),
            doors: Vec::new(),
            validators: (0..seats).map(|_| None).collect(),
            services: Vec::new(),
            genesis_args: Vec::new(),
            producers: BTreeMap::new(),
            guests: BTreeMap::new(),
            follower: None,
            links: None,
            _machine: watch,
        };
        stack.assemble_ceremony(root, scope)?;
        if scope == Scope::Network {
            stack.links = Some(links::Links::open(
                usize::from(network::FOLLOWER.index),
                seats,
            )?);
        }
        stack.doors = vec![stack.full_node_identity(root, &RPC_NODE)?];
        if scope == Scope::Network {
            stack
                .doors
                .push(stack.full_node_identity(root, &network::FOLLOWER)?);
        }
        if scope == Scope::Doors {
            // A seat takes no more than four loopback peers it does not know,
            // so it is told who is going to call.
            for (guest, place) in life::GUESTS {
                let peer = stack.make_identity(root, guest, LOCAL_P2P_BASE + place)?;
                stack.doors.push(peer);
            }
        }
        for seat in 1..=seats {
            stack.spawn_validator(root, seat)?;
        }
        // The chain cannot be live before its seats are, so the liveness
        // clock starts once every seat serves its metrics.
        let all: Vec<usize> = (1..=seats).collect();
        stack.wait_until_ready(&all)?;
        // The door steps have dozens of clients at once behind one address,
        // the long run three producers that ask every second. Neither measures
        // a limiter: the network steps do that.
        let rpc_node = FullNode {
            budget: if matches!(scope, Scope::Doors | Scope::Soak) {
                10 * RPC_NODE.budget
            } else {
                RPC_NODE.budget
            },
            ..RPC_NODE
        };
        let rpc_node = stack.spawn_full_node(root, &rpc_node)?;
        stack.services.push(rpc_node);
        stack.spawn_faucet_and_indexer(root)?;
        stack.spawn_light_client(root)?;
        stack.spawn_gateway(root)?;
        if scope.has_echoes() {
            let watch = alarms::spawn(root, &stack, &prometheus)?;
            stack.services.push(watch);
        }
        Ok(stack)
    }

    fn run_bin(&self, root: &Path, bin: &str, args: &[&str]) -> Result<String, String> {
        run_bin(&self.bin_dir, root, bin, args)
    }

    /// [`Self::run_bin`], reading the process's resident high-water mark
    /// (`VmHWM`) while it runs. Output goes to files so a long run cannot
    /// fill a pipe.
    fn run_bin_peak(&self, root: &Path, bin: &str, args: &[&str]) -> Result<(String, u64), String> {
        let exe = self.bin_dir.join(bin);
        let out_path = self.work_dir.join("logs/peak.out");
        let err_path = self.work_dir.join("logs/peak.err");
        let out =
            fs::File::create(&out_path).map_err(|e| format!("cannot create peak.out: {e}"))?;
        let err =
            fs::File::create(&err_path).map_err(|e| format!("cannot create peak.err: {e}"))?;
        let mut child = Command::new(&exe)
            .args(args)
            .env("BUD_WALLET_PASSWORD", WALLET_PASSWORD)
            .current_dir(root)
            .stdout(Stdio::from(out))
            .stderr(Stdio::from(err))
            .spawn()
            .map_err(|e| format!("cannot run {}: {e}", exe.display()))?;
        let status_path = format!("/proc/{}/status", child.id());
        let mut peak_kib = 0u64;
        let status = loop {
            if let Some(kib) = fs::read_to_string(&status_path)
                .ok()
                .as_deref()
                .and_then(high_water_kib)
            {
                peak_kib = peak_kib.max(kib);
            }
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                Err(e) => return Err(format!("cannot wait for {bin}: {e}")),
            }
        };
        let stdout = fs::read_to_string(&out_path).unwrap_or_default();
        if status.success() {
            Ok((stdout, peak_kib))
        } else {
            Err(format!(
                "`{bin} {}` failed: {}{}",
                args.join(" "),
                stdout,
                fs::read_to_string(&err_path).unwrap_or_default()
            ))
        }
    }

    /// The address other nodes dial `seat` at.
    fn seat_bootnode(&self, root: &Path, seat: usize) -> Result<String, String> {
        let id_file = self.ceremony_dir.join(format!("validator{seat}.p2p"));
        let port = LOCAL_P2P_BASE
            .checked_add(u16::try_from(seat).map_err(|_| "seat index overflow")?)
            .ok_or("port overflow")?;
        let id_out = self.run_bin(
            root,
            "bud",
            &[
                "node",
                "identity",
                "--identity-file",
                &id_file.to_string_lossy(),
                "--host",
                "127.0.0.1",
                "--port",
                &port.to_string(),
            ],
        )?;
        line_value(&id_out, "bootnode (config [p2p] bootnodes): ")
            .map(|raw| raw.trim_matches('"').to_string())
            .ok_or_else(|| format!("node identity printed no bootnode for validator{seat}"))
    }

    /// Create the ceremony wallet `<name>.key` and return its address.
    fn ceremony_wallet(&self, root: &Path, name: &str) -> Result<String, String> {
        let key = self.ceremony_dir.join(format!("{name}.key"));
        let out = self.run_bin(
            root,
            "bud",
            &["wallet", "create", "--key-file", &key.to_string_lossy()],
        )?;
        line_value(&out, "address: 0x")
            .ok_or_else(|| format!("bud wallet create printed no address for {name}"))
    }

    /// Put every key of `keys` into the ceremony: from the prepared set where
    /// it holds the key, made here where it does not.
    fn gather_keys(&self, root: &Path, keys: &[keys::Key]) -> Result<(), String> {
        let mut missing = Vec::new();
        for key in keys {
            let taken = match &self.prepared {
                Some(from) => key.take(from, &self.ceremony_dir)?,
                None => false,
            };
            if !taken {
                missing.push(key);
            }
        }
        if !missing.is_empty() {
            println!(
                "rehearsal: making {} ceremony keys; a set made with --prepare saves this",
                missing.len()
            );
        }
        missing
            .into_iter()
            .try_for_each(|key| key.make(root, &self.bin_dir, &self.ceremony_dir))
    }

    fn assemble_ceremony(&mut self, root: &Path, scope: Scope) -> Result<(), String> {
        let mut wanted: Vec<keys::Key> = (1..=self.seats)
            .flat_map(|seat| [keys::validator(seat), keys::work(seat)])
            .collect();
        wanted.extend(keys::quorums());
        if scope == Scope::Doors {
            wanted.extend(keys::joiners());
        }
        self.gather_keys(root, &wanted)?;
        // Bootnodes keep seat order: the chordal ring is drawn over it.
        for seat in 1..=self.seats {
            let boot = self.seat_bootnode(root, seat)?;
            self.bootnodes.push(boot);
        }

        let faucet_key = self.ceremony_dir.join("faucet.key");
        let faucet_out = self.run_bin(
            root,
            "budlum-faucet",
            &["keygen", "--out", &faucet_key.to_string_lossy()],
        )?;
        let faucet_addr = line_value(&faucet_out, "faucet address: 0x")
            .ok_or("budlum-faucet keygen printed no address")?;
        // The rehearsal wallets are ceremony output for the reason
        // `Backend::wallet_path` gives: alice is a `.bud` primary seller, and
        // that list is a genesis field.
        let alice_addr = self.ceremony_wallet(root, "alice")?;
        self.ceremony_wallet(root, "bob")?;
        let treasury_addr = self.ceremony_wallet(root, TREASURY)?;
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        let genesis_out = self.ceremony_dir.join("genesis.json").display().to_string();
        let mut args = genesis_args(
            &self.ceremony_dir,
            now_ms,
            &faucet_addr,
            &treasury_addr,
            &alice_addr,
        );
        self.genesis_args.clone_from(&args);
        args.extend(["--out".to_string(), genesis_out]);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        self.run_bin(root, "bud", &args)?;
        Ok(())
    }

    /// Every seat's bootnode as the node at place `dialer` reaches it.
    fn seats_seen_by(&self, dialer: usize) -> Vec<String> {
        self.links.as_ref().map_or_else(
            || self.bootnodes.clone(),
            |_| links::Links::bootnodes(dialer, &self.bootnodes),
        )
    }

    fn spawn_validator(&mut self, root: &Path, seat: usize) -> Result<(), String> {
        self.spawn_seat(root, seat, Lanes::Both)
    }

    /// Start the process of `seat` with the keys of `lanes`.
    fn spawn_seat(&mut self, root: &Path, seat: usize, lanes: Lanes) -> Result<(), String> {
        let child = self.spawn_validator_node(
            root,
            &ValidatorNode {
                name: format!("validator{seat}"),
                place: u16::try_from(seat).map_err(|_| "seat overflow")?,
                stake_key: self.ceremony_dir.join(format!("validator{seat}.key")),
                work_key: self.ceremony_dir.join(format!("work{seat}.key")),
                identity: self.ceremony_dir.join(format!("validator{seat}.p2p")),
                lanes,
                peers: seat_bootnodes(seat - 1, &self.seats_seen_by(seat)),
            },
        )?;
        if let Some(slot) = self.validators.get_mut(seat - 1) {
            *slot = Some(child);
        }
        Ok(())
    }

    /// Start `node`; its log goes on where an earlier process of the name
    /// left it.
    fn spawn_validator_node(&self, root: &Path, node: &ValidatorNode) -> Result<Child, String> {
        let name = &node.name;
        let home = self.work_dir.join(name);
        fs::create_dir_all(&home).map_err(|e| format!("cannot create {}: {e}", home.display()))?;
        let first_boot = node
            .peers
            .first()
            .ok_or_else(|| format!("{name} has no bootnode"))?;
        let toml_path = home.join("node.toml");
        let toml_body = format!(
            "{}\n[custody]\nenabled = true\n",
            seat_p2p(
                &node.peers,
                &self.doors,
                &home.join("vote-history.json").display().to_string(),
                &home.join("banned-peers.json").display().to_string(),
            )
        );
        fs::write(&toml_path, toml_body)
            .map_err(|e| format!("cannot write {}: {e}", toml_path.display()))?;

        let log_file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.work_dir.join("logs").join(format!("{name}.log")))
            .map_err(|e| format!("cannot open {name}.log: {e}"))?;
        let err_file = log_file
            .try_clone()
            .map_err(|e| format!("cannot clone log fd: {e}"))?;

        let mut command = Command::new(self.bin_dir.join("budlum-core"));
        if node.lanes != Lanes::Work {
            command.arg(format!("--validator-key-file={}", node.stake_key.display()));
        }
        if node.lanes != Lanes::Stake {
            command.env("BUDLUM_WORK_LANE_KEY_FILE", &node.work_key);
        }
        command
            .arg(format!("--config={}", toml_path.display()))
            .arg("--network=testnet")
            .arg(format!(
                "--genesis-file={}",
                self.ceremony_dir.join("genesis.json").display()
            ))
            .arg("--consensus=pos")
            .arg("--role=validator")
            .arg(format!("--p2p-identity-file={}", node.identity.display()))
            .arg(format!("--port={}", LOCAL_P2P_BASE + node.place))
            .arg(format!("--db-path={}", home.join("db").display()))
            .arg(format!(
                "--rpc-public-listener=127.0.0.1:{}",
                LOCAL_VAL_RPC_BASE + node.place
            ))
            .arg(format!(
                "--rpc-operator-listener=127.0.0.1:{}",
                LOCAL_VAL_OP_BASE + node.place
            ))
            .arg(format!(
                "--metrics-listener=127.0.0.1:{}",
                LOCAL_VAL_METRICS_BASE + node.place
            ))
            .arg(format!("--bootstrap={first_boot}"))
            .env("RUST_LOG", "info")
            .env("BUDLUM_KEY_PASSWORD", WALLET_PASSWORD)
            .current_dir(root)
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(err_file))
            .spawn()
            .map_err(|e| format!("cannot spawn {name}: {e}"))
    }

    fn validator_log(&self, seat: usize) -> PathBuf {
        self.work_dir
            .join("logs")
            .join(format!("validator{seat}.log"))
    }

    /// Wait until every seat in `seats` serves its metrics listener, which a
    /// validator opens only once its signers are ready. A seat whose process
    /// ended is reported at once; either failure carries the end of the
    /// seat's log, since a timeout alone does not say why.
    fn wait_until_ready(&mut self, seats: &[usize]) -> Result<(), String> {
        let validators = &mut self.validators;
        let waited = wait_for_seats(
            seats,
            VALIDATOR_READY_TRIES,
            |seat| match validators.get_mut(seat - 1) {
                Some(Some(child)) => match child.try_wait() {
                    Ok(Some(exit)) => Some(exit.to_string()),
                    Ok(None) | Err(_) => None,
                },
                _ => Some(String::from("not running")),
            },
            |seat| {
                u16::try_from(seat).is_ok_and(|seat| {
                    rpc::request(
                        "GET",
                        LOCAL_VAL_METRICS_BASE + seat,
                        "/metrics",
                        None,
                        Duration::from_secs(2),
                    )
                    .is_ok_and(|reply| reply.is_success())
                })
            },
        );
        match waited {
            Ok(()) => Ok(()),
            Err(SeatWait::Exited { seat, how }) => Err(format!(
                "validator{seat} ended ({how}) before it served its metrics; its log ends:\n{}",
                log_tail(&self.validator_log(seat), 20)
            )),
            Err(SeatWait::NotReady(pending)) => {
                let tails: Vec<String> = pending
                    .iter()
                    .map(|&seat| {
                        format!(
                            "validator{seat}.log ends:\n{}",
                            log_tail(&self.validator_log(seat), 10)
                        )
                    })
                    .collect();
                Err(format!(
                    "validators {pending:?} did not serve their metrics within {} s;\n{}",
                    u64::from(VALIDATOR_READY_TRIES) * PAUSE.as_secs(),
                    tails.join("\n")
                ))
            }
        }
    }

    /// Make (or read) the P2P identity of `node` and return its peer id.
    fn full_node_identity(&self, root: &Path, node: &FullNode) -> Result<String, String> {
        self.make_identity(root, node.name, LOCAL_P2P_BASE + node.index)
    }

    /// Make (or read) `node-id.key` in the work folder `name`, for a node
    /// that listens on `port`, and return its peer id.
    fn make_identity(&self, root: &Path, name: &str, port: u16) -> Result<String, String> {
        let dir = self.work_dir.join(name);
        fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        let out = self.run_bin(
            root,
            "bud",
            &[
                "node",
                "identity",
                "--identity-file",
                &dir.join("node-id.key").to_string_lossy(),
                "--host",
                "127.0.0.1",
                "--port",
                &port.to_string(),
            ],
        )?;
        line_value(&out, "peer id: ")
            .ok_or_else(|| format!("node identity printed no peer id for the {name} node"))
    }

    /// Start `node` and wait until it answers.
    fn spawn_full_node(&self, root: &Path, node: &FullNode) -> Result<Child, String> {
        let rpc_dir = self.work_dir.join(node.name);
        fs::create_dir_all(&rpc_dir)
            .map_err(|e| format!("cannot create {}: {e}", rpc_dir.display()))?;
        let rpc_toml = rpc_dir.join("node.toml");
        let rpc_section = if self.eight_seat {
            "\n[rpc]\nauth_required = false\noperator_auth_required = true\napi_key_env = \"BUDLUM_RPC_API_KEY\"\ntrusted_proxies = [\"127.0.0.1\"]\n"
        } else {
            ""
        };
        // A node of another chain is given an address nobody listens at: a
        // public node does not start without one.
        let (genesis, seats) = match node.genesis {
            Some(own) => (
                self.work_dir.join(own),
                self.bootnodes
                    .first()
                    .and_then(|seat| seat.rsplit_once("/p2p/"))
                    .map(|(_, peer)| vec![format!("/ip4/127.0.0.1/tcp/1/p2p/{peer}")])
                    .unwrap_or_default(),
            ),
            None => (
                self.ceremony_dir.join("genesis.json"),
                self.seats_seen_by(usize::from(node.index)),
            ),
        };
        fs::write(
            &rpc_toml,
            format!(
                "{}{rpc_section}",
                storage_door_p2p(
                    &seats,
                    &rpc_dir.join("vote-history.json").display().to_string(),
                    &rpc_dir.join("banned-peers.json").display().to_string(),
                )
            ),
        )
        .map_err(|e| format!("cannot write {}: {e}", rpc_toml.display()))?;
        let boot0 = seats
            .first()
            .cloned()
            .ok_or("missing validator1 bootnode")?;

        let rpc_log = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.work_dir.join(format!("logs/{}.log", node.name)))
            .map_err(|e| format!("cannot open {}.log: {e}", node.name))?;
        let rpc_err = rpc_log
            .try_clone()
            .map_err(|e| format!("cannot clone {}.log: {e}", node.name))?;
        let rpc_child = Command::new(self.bin_dir.join("budlum-core"))
            .arg(format!("--config={}", rpc_toml.display()))
            .arg("--network=testnet")
            .arg(format!("--genesis-file={}", genesis.display()))
            .arg("--consensus=pos")
            .arg("--role=rpc")
            .arg(format!("--port={}", LOCAL_P2P_BASE + node.index))
            .arg(format!("--db-path={}", rpc_dir.join("db").display()))
            .arg(format!(
                "--p2p-identity-file={}",
                rpc_dir.join("node-id.key").display()
            ))
            .arg(format!("--rpc-public-listener=127.0.0.1:{}", node.public))
            .arg(format!(
                "--rpc-operator-listener=127.0.0.1:{}",
                node.operator
            ))
            .arg(format!("--metrics-listener=127.0.0.1:{}", node.metrics))
            .arg(format!("--bootstrap={boot0}"))
            .env("RUST_LOG", "info")
            .env("BUDLUM_RPC_AUTH_REQUIRED", "0")
            .env("BUDLUM_RPC_ALLOWED_IPS", "")
            .env("BUDLUM_RPC_RATE_LIMIT_PER_MINUTE", node.budget.to_string())
            // The compatibility listeners have one address a machine, and a
            // rehearsal runs more than one full node here.
            .env("BUDLUM_APTOS_LISTENER", "none")
            .env("BUDLUM_SOLANA_LISTENER", "none")
            .env(
                "BUDLUM_RPC_API_KEY",
                "rehearsal-operator-key-0123456789abcdef",
            )
            .current_dir(root)
            .stdout(Stdio::from(rpc_log))
            .stderr(Stdio::from(rpc_err))
            .spawn()
            .map_err(|e| format!("cannot spawn the {} node: {e}", node.name))?;
        wait_for(30, || call_at(node.public, "bud_chainId", "[]")).ok_or_else(|| {
            format!(
                "the {} node did not answer bud_chainId within 60 s; its log ends:\n{}",
                node.name,
                log_tail(&self.work_dir.join(format!("logs/{}.log", node.name)), 20)
            )
        })?;
        Ok(rpc_child)
    }

    fn spawn_faucet_and_indexer(&mut self, root: &Path) -> Result<(), String> {
        let faucet_log = fs::File::create(self.work_dir.join("logs/faucet.log"))
            .map_err(|e| format!("cannot create faucet.log: {e}"))?;
        let faucet_err = faucet_log
            .try_clone()
            .map_err(|e| format!("cannot clone faucet.log: {e}"))?;
        let mut faucet_cmd = faucet_command(&self.bin_dir, &self.ceremony_dir, &self.work_dir);
        let faucet_child = faucet_cmd
            .current_dir(root)
            .stdout(Stdio::from(faucet_log))
            .stderr(Stdio::from(faucet_err))
            .spawn()
            .map_err(|e| format!("cannot spawn budlum-faucet: {e}"))?;
        self.services.push(faucet_child);

        let idx_log = fs::File::create(self.work_dir.join("logs/indexer.log"))
            .map_err(|e| format!("cannot create indexer.log: {e}"))?;
        let idx_err = idx_log
            .try_clone()
            .map_err(|e| format!("cannot clone indexer.log: {e}"))?;
        let idx_child = Command::new(self.bin_dir.join("budlum-indexer"))
            .arg(format!("--rpc-url=http://127.0.0.1:{RPC_PORT}"))
            .arg(format!("--db={}", self.work_dir.join("indexer").display()))
            .arg(format!("--listen=127.0.0.1:{INDEXER_PORT}"))
            .arg("--allow-direct")
            .current_dir(root)
            .stdout(Stdio::from(idx_log))
            .stderr(Stdio::from(idx_err))
            .spawn()
            .map_err(|e| format!("cannot spawn budlum-indexer: {e}"))?;
        self.services.push(idx_child);

        wait_for(20, || {
            rpc::request("GET", FAUCET_PORT, "/health", None, Duration::from_secs(3))
                .ok()
                .filter(rpc::Reply::is_success)
        })
        .ok_or_else(|| {
            format!(
                "local budlum-faucet /health did not come up within 40 s; faucet.log ends:\n{}",
                log_tail(&self.work_dir.join("logs/faucet.log"), 20)
            )
        })?;
        wait_for(20, || {
            rpc::request("GET", INDEXER_PORT, "/health", None, Duration::from_secs(3))
                .ok()
                .filter(rpc::Reply::is_success)
        })
        .ok_or_else(|| {
            format!(
                "local budlum-indexer /health did not come up within 40 s; indexer.log ends:\n{}",
                log_tail(&self.work_dir.join("logs/indexer.log"), 20)
            )
        })?;
        Ok(())
    }

    /// The light client that verifies the headers the gateway reads names
    /// from. It starts from the ceremony's genesis file and takes proofs from
    /// the RPC node, as an operator's `budlum-light.service` does.
    fn spawn_light_client(&mut self, root: &Path) -> Result<(), String> {
        let log = fs::File::create(self.work_dir.join("logs/light.log"))
            .map_err(|e| format!("cannot create light.log: {e}"))?;
        let err = log
            .try_clone()
            .map_err(|e| format!("cannot clone light.log: {e}"))?;
        let child = Command::new(self.bin_dir.join("budlum-light"))
            .args(["follow", "--poll-secs", "2", "--rpc"])
            .arg(format!("http://127.0.0.1:{RPC_PORT}"))
            .arg("--genesis")
            .arg(self.ceremony_dir.join("genesis.json"))
            .arg("--trust")
            .arg(self.work_dir.join("light-trust.json"))
            .arg("--checkpoints")
            .arg(self.work_dir.join(GATEWAY_CHECKPOINTS))
            .current_dir(root)
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(err))
            .spawn()
            .map_err(|e| format!("cannot spawn budlum-light: {e}"))?;
        self.services.push(child);
        Ok(())
    }

    /// The name gateway, reading sites through the RPC node in `symbols`
    /// mode. It checks names against the headers of the checkpoint file, and
    /// only the light client writes that file.
    fn spawn_gateway(&mut self, root: &Path) -> Result<(), String> {
        let config = self.work_dir.join("gateway.toml");
        let checkpoints = self.work_dir.join(GATEWAY_CHECKPOINTS);
        let cache = self.work_dir.join("gateway-cache");
        fs::create_dir_all(&cache)
            .map_err(|e| format!("cannot create {}: {e}", cache.display()))?;
        let zero = "00".repeat(32);
        let text = format!(
            "suffix = \"{GATEWAY_SUFFIX}\"\n\
             listen = \"127.0.0.1:{GATEWAY_PORT}\"\n\
             rpc = [\"http://127.0.0.1:{RPC_PORT}\"]\n\
             cache_dir = \"{}\"\n\
             allow_direct = true\n\
             resolve_ttl_secs = 1\n\
             checkpoints_file = \"{}\"\n\
             \n\
             [bud]\n\
             mode = \"symbols\"\n\
             payer = \"{zero}\"\n\
             receipt_id = \"{zero}\"\n\
             fee_paid_atoms = 1000\n",
            cache.display(),
            checkpoints.display()
        );
        fs::write(&config, text).map_err(|e| format!("cannot write {}: {e}", config.display()))?;
        let log = fs::File::create(self.work_dir.join("logs/gateway.log"))
            .map_err(|e| format!("cannot create gateway.log: {e}"))?;
        let err = log
            .try_clone()
            .map_err(|e| format!("cannot clone gateway.log: {e}"))?;
        let child = Command::new(self.bin_dir.join("budlum-gateway"))
            .arg(&config)
            .current_dir(root)
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(err))
            .spawn()
            .map_err(|e| format!("cannot spawn budlum-gateway: {e}"))?;
        self.services.push(child);
        // Any answer means the listener is up: no site is published yet.
        wait_for(20, || {
            rpc::get_with_host(GATEWAY_PORT, GATEWAY_SUFFIX, "/", Duration::from_secs(3)).ok()
        })
        .ok_or_else(|| {
            format!(
                "local budlum-gateway did not answer within 40 s; gateway.log ends:\n{}",
                log_tail(&self.work_dir.join("logs/gateway.log"), 20)
            )
        })?;
        Ok(())
    }

    fn stop_last_validator(&mut self) -> Result<usize, String> {
        let seat = self.seats;
        self.stop_seat(seat)?;
        Ok(seat)
    }

    /// Stop the validator of `seat` (from 1); its data stays for a restart.
    fn stop_seat(&mut self, seat: usize) -> Result<(), String> {
        let slot = seat
            .checked_sub(1)
            .and_then(|index| self.validators.get_mut(index))
            .ok_or_else(|| format!("no validator seat {seat}"))?;
        if let Some(mut child) = slot.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        Ok(())
    }
}

enum Backend<'a> {
    Compose {
        root: &'a Path,
        eight_seat: bool,
    },
    Local {
        root: &'a Path,
        stack: Box<LocalStack>,
    },
}

impl Backend<'_> {
    /// Where the rehearsal's `alice` / `bob` key file lives.
    ///
    /// The ceremony creates these, not the scenario: a `.bud` name is created
    /// by an authorized primary seller opening a `Primary` offer, and the
    /// seller list is public genesis input that is hashed, so the address has
    /// to exist before `bud genesis assemble` runs. A key created later could
    /// never be a seller of the chain it signs for.
    ///
    /// In the compose stack they live on the RPC container's own volume, not
    /// the read-only ceremony mount: every send advances the leaf counter in
    /// the key file before it signs.
    fn wallet_path(&self, name: &str) -> String {
        match self {
            Self::Compose { .. } => format!("/home/budlum/data/wallets/{name}.key"),
            Self::Local { stack, .. } => stack
                .ceremony_dir
                .join(format!("{name}.key"))
                .display()
                .to_string(),
        }
    }

    /// Where the ceremony left the public file `name`, as `bud` reads it.
    fn ceremony_file(&self, name: &str) -> String {
        match self {
            Self::Compose { .. } => format!("/home/budlum/ceremony/{name}"),
            Self::Local { stack, .. } => stack.ceremony_dir.join(name).display().to_string(),
        }
    }

    fn bud(&self, args: &[&str]) -> Result<String, String> {
        match self {
            Self::Compose { root, .. } => {
                let full = bud_args(args);
                let out = Command::new("docker")
                    .arg("compose")
                    .args(["-f", COMPOSE_FILE])
                    .args(&full)
                    .env("BUD_WALLET_PASSWORD", WALLET_PASSWORD)
                    .current_dir(root)
                    .output()
                    .map_err(|e| format!("docker could not be run: {e}"))?;
                let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
                if out.status.success() {
                    Ok(stdout)
                } else {
                    Err(format!(
                        "`bud {}` failed: {}{}",
                        args.join(" "),
                        stdout,
                        String::from_utf8_lossy(&out.stderr)
                    ))
                }
            }
            Self::Local { root, stack } => {
                let rpc_url = format!("http://127.0.0.1:{RPC_PORT}");
                let chain = CHAIN_ID.to_string();
                let mut full = vec!["--rpc-url", &rpc_url, "--signing-chain-id", &chain];
                full.extend_from_slice(args);
                stack.run_bin(root, "bud", &full)
            }
        }
    }

    /// `bud args` on the local stack, with the peak resident memory the
    /// process reached, in KiB.
    fn bud_peak(&self, args: &[&str]) -> Result<(String, u64), String> {
        let Self::Local { root, stack } = self else {
            return Err("peak memory is measured on the --local stack".into());
        };
        let rpc_url = format!("http://127.0.0.1:{RPC_PORT}");
        let chain = CHAIN_ID.to_string();
        let mut full = vec!["--rpc-url", &rpc_url, "--signing-chain-id", &chain];
        full.extend_from_slice(args);
        stack.run_bin_peak(root, "bud", &full)
    }

    fn request_faucet(&self, address_no_0x: &str) -> Result<(), String> {
        let addr = format!("0x{address_no_0x}");
        match self {
            Self::Compose { root, eight_seat } => {
                if *eight_seat {
                    compose(
                        root,
                        &[
                            "exec",
                            "-T",
                            "faucet",
                            "budlum-faucet",
                            "request",
                            "--url",
                            "http://127.0.0.1:18600",
                            "--address",
                            &addr,
                        ],
                    )?;
                    Ok(())
                } else {
                    let body = format!("{{\"address\":\"{addr}\"}}");
                    let reply = rpc::request(
                        "POST",
                        FAUCET_PORT,
                        "/request",
                        Some(&body),
                        Duration::from_secs(30),
                    )?;
                    if reply.is_success() {
                        Ok(())
                    } else {
                        Err(format!(
                            "faucet answered HTTP {}: {}",
                            reply.status, reply.body
                        ))
                    }
                }
            }
            Self::Local { root, stack } => {
                if stack.eight_seat {
                    let url = format!("http://127.0.0.1:{FAUCET_PORT}");
                    stack.run_bin(
                        root,
                        "budlum-faucet",
                        &["request", "--url", &url, "--address", &addr],
                    )?;
                    Ok(())
                } else {
                    let body = format!("{{\"address\":\"{addr}\"}}");
                    let reply = rpc::request(
                        "POST",
                        FAUCET_PORT,
                        "/request",
                        Some(&body),
                        Duration::from_secs(30),
                    )?;
                    if reply.is_success() {
                        Ok(())
                    } else {
                        Err(format!(
                            "faucet answered HTTP {}: {}",
                            reply.status, reply.body
                        ))
                    }
                }
            }
        }
    }

    fn validator_address(&self, seat: usize) -> Result<String, String> {
        let record = match self {
            Self::Compose { root, .. } => compose(
                root,
                &[
                    "exec",
                    "-T",
                    "rpc",
                    "cat",
                    &format!("/home/budlum/ceremony/operators/validator{seat}.json"),
                ],
            )?,
            Self::Local { stack, .. } => fs::read_to_string(
                stack
                    .ceremony_dir
                    .join("operators")
                    .join(format!("validator{seat}.json")),
            )
            .map_err(|e| format!("cannot read validator{seat}.json: {e}"))?,
        };
        crate::json::parse(&record)?
            .get("validator")
            .and_then(crate::json::Value::as_str)
            .map(|address| address.trim_start_matches("0x").to_string())
            .ok_or_else(|| format!("validator{seat}.json names no validator"))
    }
}

fn call(method: &str, params: &str) -> Option<crate::json::Value> {
    call_at(RPC_PORT, method, params)
}

/// The result of one JSON-RPC call to the node on `port`.
fn call_at(port: u16, method: &str, params: &str) -> Option<crate::json::Value> {
    let body = rpc::call(port, method, params, Duration::from_secs(5)).ok()?;
    let value = crate::json::parse(&body).ok()?;
    value.get("result").cloned()
}

fn quantity(value: &crate::json::Value) -> Option<u64> {
    match value {
        crate::json::Value::String(text) => {
            rpc::parse_hex_quantity(text).or_else(|| text.parse().ok())
        }
        crate::json::Value::Number(text) => text.parse().ok(),
        _ => None,
    }
}

fn tip() -> u64 {
    call("bud_blockNumber", "[]")
        .as_ref()
        .and_then(quantity)
        .unwrap_or(0)
}

fn balance(address: &str) -> u64 {
    call("bud_getBalance", &format!("[\"{address}\"]"))
        .as_ref()
        .and_then(quantity)
        .unwrap_or(0)
}

/// The `VmHWM` line of a `/proc/<pid>/status` text, in KiB.
fn high_water_kib(status: &str) -> Option<u64> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .and_then(|rest| rest.trim().trim_end_matches("kB").trim().parse().ok())
}

/// Poll `check` every two seconds for up to `tries` rounds.
fn wait_for<T>(tries: u32, mut check: impl FnMut() -> Option<T>) -> Option<T> {
    for _ in 0..tries {
        if let Some(found) = check() {
            return Some(found);
        }
        std::thread::sleep(PAUSE);
    }
    None
}

/// Why [`wait_for_seats`] gave up.
#[derive(Debug, PartialEq, Eq)]
enum SeatWait {
    /// The seat's process ended before it was ready.
    Exited { seat: usize, how: String },
    /// These seats were still not ready after the last round.
    NotReady(Vec<usize>),
}

/// Poll every seat in `seats` until `ready` holds for all of them, every
/// [`PAUSE`] for up to `tries` rounds. `exited` names a seat whose process
/// has ended, which no amount of waiting brings up, so it ends the wait at
/// once.
fn wait_for_seats(
    seats: &[usize],
    tries: u32,
    mut exited: impl FnMut(usize) -> Option<String>,
    mut ready: impl FnMut(usize) -> bool,
) -> Result<(), SeatWait> {
    let mut pending = seats.to_vec();
    for round in 0..tries {
        let mut still = Vec::with_capacity(pending.len());
        for &seat in &pending {
            if let Some(how) = exited(seat) {
                return Err(SeatWait::Exited { seat, how });
            }
            if !ready(seat) {
                still.push(seat);
            }
        }
        pending = still;
        if pending.is_empty() {
            return Ok(());
        }
        if round + 1 < tries {
            std::thread::sleep(PAUSE);
        }
    }
    Err(SeatWait::NotReady(pending))
}

/// The state and health of compose service `service`, as
/// `docker compose ps` prints them: `running healthy`, `running starting`,
/// `exited`, or empty when the service has no container.
fn compose_service_state(root: &Path, service: &str) -> String {
    compose(
        root,
        &["ps", "-a", "--format", "{{.State}} {{.Health}}", service],
    )
    .map(|out| out.trim().to_string())
    .unwrap_or_default()
}

/// Whether a `docker compose ps` state line names a container that ended.
fn compose_state_ended(state: &str) -> bool {
    matches!(state.split_whitespace().next(), Some("exited" | "dead"))
}

/// Whether a `docker compose ps` state line names a healthy container.
fn compose_state_healthy(state: &str) -> bool {
    state.split_whitespace().nth(1) == Some("healthy")
}

/// Wait until the validator containers `validator{n}` for every `n` in
/// `containers` are healthy: a validator container passes its health check
/// only once both of its seats listen. A container
/// that ended, or one still unhealthy when the budget runs out, is reported
/// with the end of its log.
fn compose_wait_until_ready(root: &Path, containers: &[usize]) -> Result<(), String> {
    let logs = |n: usize| {
        compose(
            root,
            &["logs", "--no-color", "--tail=20", &format!("validator{n}")],
        )
        .unwrap_or_else(|e| format!("(no log: {e})"))
    };
    match wait_for_seats(
        containers,
        VALIDATOR_READY_TRIES,
        |n| {
            let state = compose_service_state(root, &format!("validator{n}"));
            compose_state_ended(&state).then_some(state)
        },
        |n| compose_state_healthy(&compose_service_state(root, &format!("validator{n}"))),
    ) {
        Ok(()) => Ok(()),
        Err(SeatWait::Exited { seat, how }) => Err(format!(
            "container validator{seat} ended ({how}) before it was healthy; its log ends:\n{}",
            logs(seat)
        )),
        Err(SeatWait::NotReady(pending)) => Err(format!(
            "validator containers {pending:?} were not healthy within {} s;\n{}",
            u64::from(VALIDATOR_READY_TRIES) * PAUSE.as_secs(),
            pending
                .iter()
                .map(|&n| format!("validator{n} log ends:\n{}", logs(n)))
                .collect::<Vec<_>>()
                .join("\n")
        )),
    }
}

/// The native faucet's command line: the ceremony's sealed faucet key, its
/// allowance ledger in the work directory, and the wallet password the key
/// was sealed with.
fn faucet_command(bin_dir: &Path, ceremony_dir: &Path, work_dir: &Path) -> Command {
    let mut cmd = Command::new(bin_dir.join("budlum-faucet"));
    cmd.arg("serve")
        .arg(format!("--rpc-url=http://127.0.0.1:{RPC_PORT}"))
        .arg(format!(
            "--key-file={}",
            ceremony_dir.join("faucet.key").display()
        ))
        .arg(format!("--listen=127.0.0.1:{FAUCET_PORT}"))
        // The faucet refuses to start without its allowance ledger: a
        // restart must not forget who was already paid.
        .arg(format!(
            "--state-file={}",
            work_dir.join("faucet-state.json").display()
        ))
        .arg("--allow-direct")
        // The faucet key file is a password-sealed policy key, sealed in
        // the ceremony with the rehearsal wallet password (the compose
        // stack passes the same variable).
        .env("BUD_WALLET_PASSWORD", WALLET_PASSWORD);
    cmd
}

/// The last `lines` lines of the log at `path`, for a service that did not
/// come up: its own words say why, where a timeout alone does not.
fn log_tail(path: &Path, lines: usize) -> String {
    match fs::read_to_string(path) {
        Ok(text) => {
            let all: Vec<&str> = text.lines().collect();
            let from = all.len().saturating_sub(lines);
            if all.is_empty() {
                "(empty)".to_string()
            } else {
                all[from..].join("\n")
            }
        }
        Err(e) => format!("(cannot read {}: {e})", path.display()),
    }
}

/// The text after `prefix` on the first line that starts with it.
#[must_use]
pub fn line_value(output: &str, prefix: &str) -> Option<String> {
    output
        .lines()
        .find_map(|line| line.trim().strip_prefix(prefix))
        .map(|rest| rest.trim().to_string())
}

/// The hash `bud tx send` printed for the transaction it signed, from its
/// `tx hash (signed, version N): <hash>` line.
fn signed_tx_hash(output: &str) -> Option<String> {
    line_value(output, "tx hash (signed, version ")
        .and_then(|rest| {
            rest.split_once("): ")
                .map(|(_, hash)| hash.trim().to_string())
        })
        .filter(|hash| !hash.is_empty())
}

/// The address a rehearsal key file holds, without its `0x`.
///
/// The ceremony creates `alice` and `bob` before the genesis is assembled, so
/// the normal path is the read-only `wallet address`. `wallet create` runs
/// only when the file is absent (a rehearsal against a stack whose ceremony
/// predates this rule), because creating over an existing key would replace
/// the address the genesis named.
fn wallet(backend: &Backend<'_>, file: &str) -> Result<String, String> {
    if let Ok(output) = backend.bud(&["wallet", "address", "--key-file", file]) {
        if let Some(address) = line_value(&output, "0x") {
            return Ok(address);
        }
    }
    let output = backend.bud(&["wallet", "create", "--key-file", file])?;
    line_value(&output, "address: 0x").ok_or_else(|| "wallet create printed no address".into())
}

fn scenario_live(backend: &Backend<'_>) -> Result<String, String> {
    let start = wait_for(90, || {
        let height = tip();
        (height > 0).then_some(height)
    })
    .ok_or("the RPC node reported no block within 180 s")?;
    let later = wait_for(30, || {
        let height = tip();
        (height > start).then_some(height)
    })
    .ok_or_else(|| format!("the tip stayed at {start} for 60 s"))?;

    if let Backend::Local { stack, .. } = backend {
        // Verify the public listener refuses operator-only methods (-32004).
        let admin_body = rpc::call(
            RPC_PORT,
            "bud_adminBanPeer",
            "[\"12D3KooWanything\"]",
            Duration::from_secs(5),
        )?;
        if !admin_body.contains("\"error\"") {
            return Err("public RPC accepted operator-only bud_adminBanPeer".into());
        }
        if stack.eight_seat {
            // Verify operator_auth_required = true refuses unauthenticated HTTP calls.
            let op_reply = rpc::request(
                "POST",
                RPC_OPERATOR_PORT,
                "/",
                Some("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"bud_getStatus\",\"params\":[]}"),
                Duration::from_secs(5),
            )?;
            if op_reply.is_success() {
                return Err("operator RPC accepted an unauthenticated request".into());
            }
            let _ = call("eth_blockNumber", "[]").ok_or("public RPC failed eth_blockNumber")?;
            let zero_obj = format!("0x{}", "00".repeat(32));
            let storage_body = rpc::call(
                RPC_PORT,
                "bud_storageGetObject",
                &format!("[{{\"object\":\"{zero_obj}\"}}]"),
                Duration::from_secs(5),
            )?;
            if storage_body.contains("-32601") {
                return Err("public RPC does not serve bud_storageGetObject".into());
            }
        }
    }
    Ok(format!("tip {start} -> {later}"))
}

fn scenario_producers() -> Result<String, String> {
    let mut seen = BTreeSet::new();
    let mut scanned = 0u64;
    let found = wait_for(120, || {
        let height = tip();
        while scanned < height {
            scanned += 1;
            if let Some(producer) = call("bud_getBlockByNumber", &format!("[{scanned}]"))
                .as_ref()
                .and_then(|block| block.get("producer"))
                .and_then(crate::json::Value::as_str)
            {
                seen.insert(producer.to_string());
            }
        }
        (seen.len() >= 4).then_some(())
    });
    match found {
        Some(()) => Ok(format!("{} producers in blocks 1..={scanned}", seen.len())),
        None => Err(format!(
            "only {} producers in blocks 1..={scanned}",
            seen.len()
        )),
    }
}

fn finalized() -> u64 {
    call("bud_getStatus", "[]")
        .as_ref()
        .and_then(|status| status.get("finalizedHeight"))
        .and_then(quantity)
        .unwrap_or(0)
}

fn scenario_finality() -> Result<String, String> {
    let first = wait_for(120, || {
        let height = finalized();
        (height > 0).then_some(height)
    })
    .ok_or("nothing finalized within 240 s")?;
    let later = wait_for(60, || {
        let height = finalized();
        (height > first).then_some(height)
    })
    .ok_or_else(|| format!("finality stayed at {first}"))?;
    Ok(format!("finalized {first} -> {later}"))
}

fn scenario_global_header() -> Result<String, String> {
    let header = wait_for(60, || {
        call("bud_getGlobalHeader", "[0]").filter(|value| *value != crate::json::Value::Null)
    })
    .ok_or("no committed global header at global height 0")?;
    let hash = header
        .get("hash")
        .and_then(crate::json::Value::as_str)
        .unwrap_or("?")
        .to_string();
    Ok(format!("global header 0: {hash}"))
}

struct Wallets {
    alice: String,
    alice_file: String,
    bob: String,
    bob_file: String,
}

fn scenario_faucet(backend: &Backend<'_>) -> Result<(Wallets, String), String> {
    let alice_file = backend.wallet_path("alice");
    let bob_file = backend.wallet_path("bob");
    let alice = wallet(backend, &alice_file)?;
    let bob = wallet(backend, &bob_file)?;
    backend.request_faucet(&alice)?;
    let funded = wait_for(60, || {
        let amount = balance(&alice);
        (amount > 0).then_some(amount)
    })
    .ok_or("the faucet grant did not land within 120 s")?;
    let detail = format!("alice 0x{alice} holds {funded}");
    Ok((
        Wallets {
            alice,
            alice_file,
            bob,
            bob_file,
        },
        detail,
    ))
}

fn scenario_transfer(backend: &Backend<'_>, wallets: &Wallets) -> Result<String, String> {
    const AMOUNT: u64 = 1_000_000;
    let output = backend.bud(&[
        "tx",
        "send",
        "--key-file",
        &wallets.alice_file,
        "--to",
        &wallets.bob,
        "--amount",
        &AMOUNT.to_string(),
        "--fee",
        "1000",
    ])?;
    let hash = signed_tx_hash(&output).ok_or("tx send printed no hash")?;
    wait_for(60, || (balance(&wallets.bob) >= AMOUNT).then_some(()))
        .ok_or("the transfer did not land within 120 s")?;
    let path = format!("/v1/txs/{}", hash.trim_start_matches("0x"));
    wait_for(90, || {
        rpc::request("GET", INDEXER_PORT, &path, None, Duration::from_secs(5))
            .ok()
            .filter(rpc::Reply::is_success)
    })
    .ok_or_else(|| format!("the explorer API did not serve {path} within 180 s"))?;
    Ok(format!("transfer {hash} landed and the explorer serves it"))
}

fn scenario_delegation(backend: &Backend<'_>, wallets: &Wallets) -> Result<String, String> {
    let validator = backend.validator_address(1)?;
    backend.bud(&[
        "delegate",
        "--key-file",
        &wallets.alice_file,
        "--validator",
        &validator,
        "--amount-bud",
        "10",
    ])?;
    let delegated = wait_for(60, || {
        call("bud_getValidatorDelegations", &format!("[\"{validator}\"]"))
            .as_ref()
            .and_then(|value| value.get("activeDelegatedStake"))
            .and_then(quantity)
            .filter(|stake| *stake > 0)
    })
    .ok_or("the delegation did not appear within 120 s")?;
    Ok(format!(
        "validator {validator} carries {delegated} delegated"
    ))
}

/// The `.bud` name the BNS step buys for bob and the site step publishes.
const BNS_NAME: &str = "rehearsal.bud";

fn scenario_bns(backend: &Backend<'_>, wallets: &Wallets) -> Result<String, String> {
    const NAME: &str = BNS_NAME;
    const PRICE_ATOMS: &str = "1000";
    const DURATION: &str = "1000";
    // The offer has to outlive the whole scenario; the epoch ladder here is
    // linear in blocks, so a four-digit epoch is a few minutes of chain time.
    // The value stays inside the listing TTL ceiling the market enforces.
    const EXPIRES_AT_EPOCH: &str = "100000";
    // There is no direct registration door: the BNS design removed
    // `BnsRegister`, so a name exists only after a `Primary` offer from an
    // authorized seller is settled by a buyer. The ceremony names alice as the
    // seller, so this is the same two transactions a user makes.
    backend.bud(&[
        "bns",
        "create-offer",
        "--key-file",
        &wallets.alice_file,
        "--name",
        NAME,
        "--price-atoms",
        PRICE_ATOMS,
        "--duration",
        DURATION,
        "--kind",
        "Primary",
        "--expires-at-epoch",
        EXPIRES_AT_EPOCH,
    ])?;
    let offer_id = wait_for(60, || {
        call("bud_bnsListOffers", "[]").as_ref().and_then(|offers| {
            offers.as_array().and_then(|rows| {
                rows.iter()
                    .find(|row| row.get("name").and_then(crate::json::Value::as_str) == Some(NAME))
                    .and_then(|row| row.get("id"))
                    .and_then(crate::json::Value::as_u64)
            })
        })
    })
    .ok_or("the Primary offer did not appear within 120 s")?;
    backend.bud(&[
        "bns",
        "buy",
        "--key-file",
        &wallets.bob_file,
        "--offer-id",
        &offer_id.to_string(),
        "--price-atoms",
        PRICE_ATOMS,
    ])?;
    let owner = wait_for(60, || {
        call("bud_bnsResolve", &format!("[\"{NAME}\"]"))
            .as_ref()
            .and_then(crate::json::Value::as_str)
            .map(str::to_string)
    })
    .ok_or("the name did not resolve within 120 s")?;
    if owner.trim_start_matches("0x") != wallets.bob {
        return Err(format!(
            "{NAME} resolves to {owner}, not to the buyer who settled the offer"
        ));
    }
    Ok(format!("{NAME} -> {owner} (offer {offer_id} settled)"))
}

fn scenario_app_binding(backend: &Backend<'_>, wallets: &Wallets) -> Result<String, String> {
    const DOMAIN: &str = BANK_DOMAIN;
    const ORIGIN: &str = "00000000000000000000000000000000000000aa";
    // AppBinding deliberately refuses an arbitrary PoW domain as a trust
    // anchor: its operator chooses the difficulty floor and could self-mine a
    // root that authorizes a claim. The old rehearsal registered exactly that
    // unsafe shape, so the Register transaction was correctly refused in block
    // execution and both native and Compose jobs waited 120 s for a row that
    // could never exist. Register an explicit PoA authority set instead: the
    // ceremony made the bank's three authorities, and the CLI commits their
    // keys into the domain's validator_set_hash.
    let record = backend.ceremony_file(&format!("{BANK_RECORD}.json"));
    backend.bud(&[
        "domain",
        "register-poa",
        "--key-file",
        &wallets.alice_file,
        "--id",
        DOMAIN,
        "--chain-id",
        BANK_DOMAIN,
        "--record",
        &record,
    ])?;
    wait_for(60, || {
        call("bud_getDomainInfo", &format!("[{DOMAIN}]"))
            .as_ref()
            .and_then(|info| info.get("registered"))
            .filter(|registered| **registered == crate::json::Value::Bool(true))
            .map(|_| ())
    })
    .ok_or("the PoA domain did not register within 120 s")?;
    let ids = backend.bud(&[
        "app-binding",
        "id",
        "--domain",
        DOMAIN,
        "--origin-app",
        ORIGIN,
    ])?;
    let app_binding_id =
        line_value(&ids, "app_binding id: ").ok_or("app_binding id printed nothing")?;
    let mirror =
        line_value(&ids, "mirror account: 0x").ok_or("app_binding id printed no mirror")?;
    let query_params = format!("[\"{app_binding_id}\"]");
    let before_tip = tip();
    // Remote app binding (`app_binding`) is closed on public testnet (45261)
    // and mainnet (45260); only devnet (45262) keeps the door open. Verify the
    // live fail-closed boundary: registration must either be refused at
    // submission or dropped in execution without creating a binding row or
    // crediting the mirror account.
    let register_result = backend.bud(&[
        "app-binding",
        "register",
        "--key-file",
        &wallets.alice_file,
        "--domain",
        DOMAIN,
        "--origin-app",
        ORIGIN,
        "--manifest",
        "1111111111111111111111111111111111111111111111111111111111111111",
    ]);
    let refusal_stage = if let Err(err) = register_result {
        format!("refused at submission ({err})")
    } else {
        wait_for(30, || {
            let now = tip();
            (now >= before_tip.saturating_add(2)).then_some(now)
        })
        .ok_or("chain did not advance 2 blocks after AppBinding closed-feature probe")?;
        String::from("refused in execution")
    };
    let registered = call("bud_getAppBindingApplication", &query_params);
    if registered
        .as_ref()
        .is_some_and(|v| *v != crate::json::Value::Null)
    {
        return Err(format!(
            "AppBinding {app_binding_id} unexpectedly registered on closed testnet {CHAIN_ID}"
        ));
    }
    let held = balance(&mirror);
    if held != 0 {
        return Err(format!(
            "AppBinding mirror 0x{mirror} unexpectedly holds {held} on closed testnet {CHAIN_ID}"
        ));
    }
    Ok(format!(
        "PoA domain {DOMAIN} registered; AppBinding {app_binding_id} stayed closed ({refusal_stage})"
    ))
}

fn nonce(address: &str) -> u64 {
    call("bud_getNonce", &format!("[\"{address}\"]"))
        .as_ref()
        .and_then(quantity)
        .unwrap_or(0)
}

fn scenario_load(backend: &Backend<'_>, wallets: &Wallets) -> Result<String, String> {
    const LOAD_TXS: u64 = 40;
    const AMOUNT: u64 = 1_000;
    let first = nonce(&wallets.alice);
    let before = balance(&wallets.bob);
    let started = std::time::Instant::now();
    for offset in 0..LOAD_TXS {
        backend.bud(&[
            "tx",
            "send",
            "--key-file",
            &wallets.alice_file,
            "--to",
            &wallets.bob,
            "--amount",
            &AMOUNT.to_string(),
            "--fee",
            "1000",
            "--nonce",
            &(first + offset).to_string(),
        ])?;
    }
    let submitted = started.elapsed();
    let target = before.saturating_add(LOAD_TXS * AMOUNT);
    wait_for(150, || (balance(&wallets.bob) >= target).then_some(()))
        .ok_or("the load did not land within 300 s")?;
    let included = started.elapsed();
    let rate = f64::from(u32::try_from(LOAD_TXS).unwrap_or(u32::MAX)) / included.as_secs_f64();
    Ok(format!(
        "{LOAD_TXS} transfers submitted in {:.1} s, all included after {:.1} s: {rate:.2} tx/s end to end",
        submitted.as_secs_f64(),
        included.as_secs_f64()
    ))
}

fn offline_progress(stopped_finality: u64, finality: u64, stopped_tip: u64, tip: u64) -> bool {
    finality > stopped_finality && tip >= stopped_tip.saturating_add(16)
}

/// Extract a canonical block producer, refusing JSON-RPC errors or missing
/// data instead of silently treating them as blocks by another validator.
fn block_producer_result(height: u64, body: &str) -> Result<String, String> {
    let value = crate::json::parse(body)
        .map_err(|error| format!("block {height} returned invalid JSON: {error}"))?;
    if value.get("error").is_some() {
        return Err(format!("block {height} returned a JSON-RPC error"));
    }
    value
        .get("result")
        .and_then(|block| block.get("producer"))
        .and_then(crate::json::Value::as_str)
        .filter(|producer| !producer.is_empty())
        .map(str::to_string)
        .ok_or_else(|| format!("block {height} has no canonical producer"))
}

fn read_block_producer(height: u64) -> Result<String, String> {
    let body = rpc::call(
        RPC_PORT,
        "bud_getBlockByNumber",
        &format!("[{height}]"),
        Duration::from_secs(5),
    )
    .map_err(|error| format!("block {height}: {error}"))?;
    block_producer_result(height, &body)
}

/// Scan a bounded, monotonic slice of the canonical RPC chain. Retrying the
/// whole range on every poll can exhaust the public listener's per-IP quota;
/// treating a rate-limited or not-yet-available block as scanned can instead
/// silently miss the returning validator. Neither failure is a rehearsal pass.
fn scan_rejoined_producer(
    scanned: &mut u64,
    tip: u64,
    watched: &[String],
    mut lookup: impl FnMut(u64) -> Result<String, String>,
) -> Result<Option<u64>, String> {
    const MAX_BLOCKS_PER_POLL: u64 = 5;
    let end = tip.min(scanned.saturating_add(MAX_BLOCKS_PER_POLL));
    while *scanned < end {
        let next = scanned.saturating_add(1);
        let producer = lookup(next)?; // Do not skip a failed RPC read.
        *scanned = next;
        let clean = producer.trim_start_matches("0x");
        if watched
            .iter()
            .any(|address| clean.eq_ignore_ascii_case(address.trim_start_matches("0x")))
        {
            return Ok(Some(next));
        }
    }
    Ok(None)
}

/// Native validator roles disable JSON-RPC, but keep loopback Prometheus
/// listeners. Read only numeric, non-sensitive gauges so a stopped-seat
/// failure can distinguish an RPC observer lag from a partition or missing
/// finality votes. Never attach raw node logs or key-bearing process output.
fn metric_u64(body: &str, name: &str) -> Option<u64> {
    body.lines().find_map(|line| {
        line.strip_prefix(name)
            .and_then(|tail| tail.strip_prefix(' '))
            .and_then(|value| value.trim().parse().ok())
    })
}

fn local_metric_pair(body: &str) -> Option<String> {
    let height = metric_u64(body, "budlum_chain_height")?;
    let finality = metric_u64(body, "budlum_finalized_height")?;
    let peers = metric_u64(body, "budlum_p2p_peers_connected")?;
    let active = metric_u64(body, "budlum_active_validators")?;
    Some(format!(
        "tip={height},finalized={finality},peers={peers},active={active}"
    ))
}

/// Do not put raw HTTP errors, responses, or node logs in CI. Distinguish
/// absent gauges from an unreachable listener using only fixed labels and
/// numeric values; the original 'metrics unavailable' hid both causes.
fn metric_probe_summary(reply: Result<rpc::Reply, String>) -> String {
    match reply {
        Ok(reply) if reply.is_success() => local_metric_pair(&reply.body).unwrap_or_else(|| {
            let missing: Vec<&str> = [
                ("tip", "budlum_chain_height"),
                ("finalized", "budlum_finalized_height"),
                ("peers", "budlum_p2p_peers_connected"),
                ("active", "budlum_active_validators"),
            ]
            .into_iter()
            .filter_map(|(label, metric)| {
                metric_u64(&reply.body, metric).is_none().then_some(label)
            })
            .collect();
            format!("metrics-missing-or-invalid={}", missing.join(","))
        }),
        Ok(reply) => format!("metrics-http={}", reply.status),
        Err(error) if error.starts_with("connect to ") => String::from("metrics-connect-failed"),
        Err(error) if error.contains("did not finish the reply in time") => {
            String::from("metrics-timeout")
        }
        Err(_) => String::from("metrics-read-failed"),
    }
}

fn local_metrics_snapshot(stack: &mut LocalStack) -> String {
    let probe = |port| {
        metric_probe_summary(rpc::request(
            "GET",
            port,
            "/metrics",
            None,
            Duration::from_secs(2),
        ))
    };
    let mut parts = vec![format!("rpc({})", probe(RPC_NODE.metrics))];
    for seat in 1..=stack.seats {
        let Some(Some(child)) = stack.validators.get_mut(seat - 1) else {
            parts.push(format!("v{seat}(stopped)"));
            continue;
        };
        let state = match child.try_wait() {
            Ok(None) => String::from("running"),
            Ok(Some(exit)) => exit
                .code()
                .map_or_else(|| String::from("signaled"), |code| format!("exited={code}")),
            Err(_) => String::from("state-unavailable"),
        };
        let Ok(seat_port) = u16::try_from(seat) else {
            parts.push(format!("v{seat}(invalid port)"));
            continue;
        };
        parts.push(format!(
            "v{seat}({state},{})",
            probe(LOCAL_VAL_METRICS_BASE + seat_port)
        ));
    }
    parts.join("; ")
}

fn scenario_chaos(backend: &mut Backend<'_>) -> Result<String, String> {
    let watched: Vec<String> = match &*backend {
        Backend::Compose { eight_seat, .. } => {
            let mut list = vec![backend.validator_address(4)?];
            if *eight_seat {
                if let Ok(v8) = backend.validator_address(8) {
                    list.push(v8);
                }
            }
            list
        }
        Backend::Local { stack, .. } => vec![backend.validator_address(stack.seats)?],
    };

    match backend {
        Backend::Compose { root, .. } => {
            compose(root, &["stop", "validator4"])?;
        }
        Backend::Local { stack, .. } => {
            stack.stop_last_validator()?;
        }
    }
    let stopped_at = finalized();
    let stopped_tip = tip();
    let mut observed_finality = stopped_at;
    let mut observed_tip = stopped_tip;
    let advanced = wait_for(90, || {
        observed_finality = finalized();
        observed_tip = tip();
        // Ensure >16 blocks elapse while the seat is offline so restarting
        // exercises multi-chunk `/sync` catch-up as well as >2/3 finality.
        offline_progress(stopped_at, observed_finality, stopped_tip, observed_tip)
            .then_some(observed_finality)
    });
    let offline_diagnostics = match (&mut *backend, advanced) {
        (Backend::Local { stack, .. }, None) => {
            format!(
                "; native metrics and process states before restart: {}",
                local_metrics_snapshot(stack)
            )
        }
        _ => String::new(),
    };
    let restart = match backend {
        Backend::Compose { root, .. } => compose(root, &["start", "validator4"]).map(|_| ()),
        Backend::Local { root, stack } => stack.spawn_validator(root, stack.seats),
    };
    let advanced = advanced.ok_or_else(|| {
        format!(
            "validator offline: finalized {stopped_at}->{observed_finality}, tip \
             {stopped_tip}->{observed_tip}; require finalized > {stopped_at} AND tip >= {}{offline_diagnostics}",
            stopped_tip.saturating_add(16)
        )
    })?;
    // Use the last tip recorded while the seat was *still stopped*. A block
    // produced as soon as the restart command returns must not be skipped.
    let rejoined_from = observed_tip;
    restart?;
    // The restarted seat opens its database before it can produce; the
    // rejoin window opens once it serves its metrics.
    match backend {
        Backend::Local { stack, .. } => {
            let seat = stack.seats;
            stack.wait_until_ready(&[seat])?;
        }
        Backend::Compose { root, .. } => compose_wait_until_ready(root, &[4])?,
    }
    let mut scanned = rejoined_from;
    let mut last_probe_error = None;
    let mut observed_tip = rejoined_from;
    let rejoined = wait_for(150, || {
        observed_tip = tip();
        match scan_rejoined_producer(&mut scanned, observed_tip, &watched, read_block_producer) {
            Ok(found) => found,
            Err(error) => {
                last_probe_error = Some(error);
                None
            }
        }
    });
    match rejoined {
        Some(height) => Ok(format!(
            "finality {stopped_at} -> {advanced} with seat offline (tip {stopped_tip} -> {rejoined_from}); caught up and produced block {height}"
        )),
        None => Err(format!(
            "restarted validator was not seen producing on the canonical RPC chain within 300 s: tip {rejoined_from}->{observed_tip}, scanned through {scanned}, last block-read error: {}; check seat logs, address mapping and RPC responses",
            last_probe_error.unwrap_or_else(|| String::from("none observed"))
        )),
    }
}

fn run_scenarios(backend: &mut Backend<'_>, scope: Scope, steps: &[usize]) -> Vec<Verdict> {
    let mut verdicts = Vec::new();
    let mut push = |name: &'static str, result: Result<String, String>| -> bool {
        let ok = result.is_ok();
        verdicts.push(Verdict::landed(name, result));
        ok
    };
    if !push("1. chain is live", scenario_live(backend))
        || !push("2. four PoS producers", scenario_producers())
        || !push("3. finality advances", scenario_finality())
        || !push("4. global header committed", scenario_global_header())
    {
        return verdicts;
    }
    let wallets = match scenario_faucet(backend) {
        Ok((wallets, detail)) => {
            push("5. faucet grant", Ok(detail));
            wallets
        }
        Err(error) => {
            push("5. faucet grant", Err(error));
            return verdicts;
        }
    };
    match scope {
        Scope::Modules | Scope::Large => {}
        Scope::Network => {
            network::run(backend, &wallets, steps, &mut verdicts);
            return verdicts;
        }
        Scope::Doors => {
            doors::run(backend, &wallets, steps, &mut verdicts);
            return verdicts;
        }
        Scope::Soak => {
            soak::run(backend, &wallets, &mut verdicts);
            return verdicts;
        }
    }
    let _ = push(
        "6. transfer and explorer",
        scenario_transfer(backend, &wallets),
    ) && push("7. delegation", scenario_delegation(backend, &wallets))
        && push("8. BNS name", scenario_bns(backend, &wallets))
        && push(
            "9. AppBinding register and pay",
            scenario_app_binding(backend, &wallets),
        )
        && push("10. load", scenario_load(backend, &wallets))
        && push("11. validator loss and rejoin", scenario_chaos(backend));
    if matches!(backend, Backend::Local { .. }) && verdicts.iter().all(|v| v.result.is_ok()) {
        run_storage(backend, &wallets, &mut verdicts);
        if scope == Scope::Large && verdicts.iter().all(|v| v.result.is_ok()) {
            run_large(backend, &wallets, &mut verdicts);
        }
    }
    verdicts
}

/// The large round trips of a `--large` run, in order.
fn run_large(backend: &Backend<'_>, wallets: &Wallets, verdicts: &mut Vec<Verdict>) {
    println!(
        "rehearsal: {}: started after {}s",
        storage::LARGE_STEPS[0],
        elapsed_secs()
    );
    let public = storage::scenario_large(backend, wallets, &storage::LARGE_PUBLIC);
    let ok = public.is_ok();
    verdicts.push(Verdict::landed(storage::LARGE_STEPS[0], public));
    if ok {
        println!(
            "rehearsal: {}: started after {}s",
            storage::LARGE_STEPS[1],
            elapsed_secs()
        );
        verdicts.push(Verdict::landed(
            storage::LARGE_STEPS[1],
            storage::scenario_large(backend, wallets, &storage::LARGE_SEALED),
        ));
    }
}

/// The B.U.D. storage steps, in order; each stops the run when it fails.
fn run_storage(backend: &mut Backend<'_>, wallets: &Wallets, verdicts: &mut Vec<Verdict>) {
    let mut push = |name: &'static str, result: Result<String, String>| -> bool {
        let ok = result.is_ok();
        verdicts.push(Verdict::landed(name, result));
        ok
    };
    let uploads = match storage::scenario_put(backend, wallets) {
        Ok((uploads, detail)) => {
            push(storage::STORAGE_STEPS[0], Ok(detail));
            uploads
        }
        Err(error) => {
            push(storage::STORAGE_STEPS[0], Err(error));
            return;
        }
    };
    let _ = push(
        storage::STORAGE_STEPS[1],
        storage::scenario_read(backend, wallets, &uploads),
    ) && push(storage::STORAGE_STEPS[2], storage::scenario_audit(backend))
        && push(
            storage::STORAGE_STEPS[3],
            storage::scenario_repair(backend, wallets, &uploads),
        )
        && push(
            storage::STORAGE_STEPS[4],
            storage::scenario_delete(backend, wallets, &uploads),
        )
        && push(
            storage::STORAGE_STEPS[5],
            storage::scenario_handover(backend, wallets, &uploads),
        )
        && push(
            storage::STORAGE_STEPS[6],
            storage::scenario_site(backend, wallets),
        );
}

fn report_text(verdicts: &[Verdict]) -> String {
    let mut text = String::from(
        "# Testnet rehearsal report\n\n| Scenario | Result | Detail |\n|---|---|---|\n",
    );
    for verdict in verdicts {
        let (result, detail) = match &verdict.result {
            Ok(detail) => ("pass", detail.as_str()),
            Err(error) => ("FAIL", error.as_str()),
        };
        let detail = detail.replace('|', "\\|").replace('\n', " ");
        let _ = writeln!(text, "| {} | {result} | {detail} |", verdict.name);
    }
    text
}

/// The compose run: build and start the stack, wait for every validator
/// container, run the scenarios, and take the stack down unless asked to
/// keep it.
fn run_compose(root: &Path, options: &Options) -> Result<Vec<Verdict>, String> {
    if !has_program("docker") {
        return Err("--compose requires docker on PATH".into());
    }
    run_checked(
        "docker",
        &["compose", "-f", COMPOSE_FILE, "config", "--quiet"],
        root,
    )?;
    let (code, tail) = run_tee(
        "docker",
        &["compose", "-f", COMPOSE_FILE, "up", "-d", "--build"],
        root,
        IMAGE_PHASE_TAIL_LINES,
    )?;
    if code != 0 {
        if !options.keep_running {
            let _ = run_checked(
                "docker",
                &["compose", "-f", COMPOSE_FILE, "down", "-v"],
                root,
            );
        }
        let phase = classify_image_phase(&tail);
        return Err(match &phase {
            ImagePhase::Upstream { detail } => format!(
                "[{}] the image phase failed upstream, not in this tree: {detail} \
                     (`docker compose up -d --build` exited {code}; the rehearsal \
                      never ran and any partially started services were torn down)",
                phase.label()
            ),
            ImagePhase::Repository => format!(
                "[{}] `docker compose -f {COMPOSE_FILE} up -d --build` exited {code} \
                     and no upstream outage was proven; read it as this tree's defect \
                     until the build output says otherwise",
                phase.label()
            ),
        });
    }
    // `up` returns once validator1 is healthy; the other validator
    // containers are still starting. The chain cannot be live before its
    // seats are, so the scenarios start once every validator container is
    // healthy.
    if let Err(e) = compose_wait_until_ready(root, &[1, 2, 3, 4]) {
        if !options.keep_running {
            let _ = run_checked(
                "docker",
                &["compose", "-f", COMPOSE_FILE, "down", "-v"],
                root,
            );
        }
        return Err(e);
    }
    let mut backend = Backend::Compose {
        root,
        eight_seat: is_eight_seat_repo(root),
    };
    let out = run_scenarios(&mut backend, Scope::Modules, &[]);
    if !options.keep_running {
        let _ = run_checked(
            "docker",
            &["compose", "-f", COMPOSE_FILE, "down", "-v"],
            root,
        );
    }
    Ok(out)
}

/// Run the preflight, or with `--compose` / `--local` the live rehearsal.
///
/// # Errors
///
/// A preflight refusal, a process/docker failure, or any failed scenario
/// (after the report is written).
pub fn run(root: &Path, args: &[&str]) -> Result<String, String> {
    let _ = elapsed_secs();
    let options = Options::parse(args)?;
    let checks = preflight(root)?;
    if options.mode == Mode::Preflight {
        return Ok(format!(
            "testnet rehearsal preflight passed ({} checks); run with --compose or --local for the scenarios",
            checks.len()
        ));
    }

    let bin_dir = options
        .bin_dir
        .clone()
        .unwrap_or_else(|| root.join("target/release"));
    if options.mode == Mode::Prepare {
        let dir = options.keys.ok_or("--prepare needs a path")?;
        let seats = if is_eight_seat_repo(root) { 8 } else { 4 };
        return keys::prepare(root, &bin_dir, &root.join(dir), seats);
    }

    let expected = match options.mode {
        Mode::Local if !options.steps.is_empty() => CHAIN_STEPS + options.steps.len(),
        Mode::Local => options.scope.steps(),
        Mode::Preflight | Mode::Prepare | Mode::Compose => SCENARIOS,
    };
    let verdicts = match options.mode {
        Mode::Preflight | Mode::Prepare => Vec::new(),
        Mode::Compose => run_compose(root, &options)?,
        Mode::Local => {
            let stack = LocalStack::start(
                root,
                bin_dir,
                options.keys.clone(),
                options.keep_running,
                options.scope,
                options.prometheus.clone(),
            )?;
            let mut backend = Backend::Local {
                root,
                stack: Box::new(stack),
            };
            let verdicts = run_scenarios(&mut backend, options.scope, &options.steps);
            if verdicts.iter().any(|verdict| verdict.result.is_err()) {
                if let Backend::Local { stack, .. } = &backend {
                    let dest = root.join(KEPT_LOGS_DIR);
                    match keep_logs(&stack.work_dir.join("logs"), &dest) {
                        Ok(kept) => println!("kept {kept} node logs in {}", dest.display()),
                        Err(e) => eprintln!("the node logs were not kept: {e}"),
                    }
                }
            }
            verdicts
        }
    };

    let mut report = report_text(&verdicts);
    if !options.steps.is_empty() {
        let _ = writeln!(
            report,
            "\nA partial run of steps {:?}: no evidence for the whole rehearsal.",
            options.steps
        );
    }
    let path = options
        .report
        .unwrap_or_else(|| root.join("target/testnet-rehearsal.md"));
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    fs::write(&path, &report).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    print!("{report}");
    let failed: Vec<&str> = verdicts
        .iter()
        .filter(|verdict| verdict.result.is_err())
        .map(|verdict| verdict.name)
        .collect();
    if failed.is_empty() && verdicts.len() == expected {
        Ok(format!(
            "testnet rehearsal passed: {expected} of {expected} scenarios; report at {}",
            path.display()
        ))
    } else {
        Err(format!(
            "testnet rehearsal failed at {:?}; report at {}",
            failed,
            path.display()
        ))
    }
}

/// The tool canary used by `budlum-tools --self-test`.
///
/// # Errors
///
/// Returns the checked-repository or preflight failure unchanged.
pub fn self_test() -> Result<String, String> {
    let root = checked_repo_root()?;
    let checks = preflight(&root)?;
    let ring: Vec<String> = (1..=8).map(|i| format!("boot{i}")).collect();
    for seat in 0..8 {
        let peers = chordal_bootnodes(seat, &ring);
        if peers.len() != 3 {
            return Err(format!(
                "chordal_bootnodes({seat}) returned {} peers, expected 3",
                peers.len()
            ));
        }
    }
    Ok(format!(
        "testnet-rehearsal: {} preflight checks passed",
        checks.len()
    ))
}

/// Which side a failed image phase belongs to.
///
/// Measured 2026-11-23 on `testnet@ec9dd141` (run 45238770001, job
/// 137917443400): `cgr.dev` answered the HEAD request for the pinned
/// `wolfi-base` digest with `500 Internal Server Error`, so
/// `docker compose up -d --build` exited 1 before a single container existed.
/// The step then printed an empty `docker compose ps` table and "no finality
/// or fork choice line in the container logs" - six hundred lines of rehearsal
/// diagnostics for a failure that never reached the rehearsal. The verdict was
/// right and unreadable, which is the same class of defect the live acceptance
/// gate already closes by replaying an offline fixture in the same run.
///
/// Labelling does not soften anything: both classes still fail the job.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ImagePhase {
    /// A registry, a proxy or the network refused; this tree is not implicated.
    Upstream { detail: String },
    /// The build context, the Dockerfile or the compose file is at fault.
    Repository,
}

impl ImagePhase {
    /// The one word that goes in front of the failure.
    fn label(&self) -> &'static str {
        match self {
            Self::Upstream { .. } => "ARIZA",
            Self::Repository => "DRIFT",
        }
    }
}

/// Phrases only an upstream registry, a proxy or the network produces.
const UPSTREAM_MARKERS: &[&str] = &[
    "toomanyrequests",
    "pull rate limit",
    "tls handshake timeout",
    "no such host",
    "connection reset by peer",
    "i/o timeout",
    "500 internal server error",
    "502 bad gateway",
    "503 service unavailable",
    "504 gateway timeout",
    // The Docker client gave up waiting for the registry or its token
    // service to answer: a network timeout, never a statement about the
    // image a compose file names.
    "client.timeout exceeded while awaiting headers",
    // Deliberately absent: generic HEAD/status failures, a bare 404 or
    // `manifest unknown`, and generic pull-access denial. A registry outage,
    // a private image and a misspelled or nonexistent image can produce the
    // same wording. Without a rate, network or explicit 5xx marker, ambiguity
    // resolves to `Repository` per the fail-closed rule below.
    "too many connections",
];

/// Phrases that put the fault inside this repository.
///
/// These win over an upstream marker on purpose. Calling a real defect
/// "upstream" sends the reader away from the tree that broke; the reverse
/// mistake only costs a second look.
const REPOSITORY_MARKERS: &[&str] = &[
    "copy failed",
    "add failed",
    "failed to compute cache key",
    "not found in build context",
    "dockerfile parse error",
    "unknown instruction",
    "error: could not compile",
    // Docker BuildKit wraps every image-resolution failure - including this
    // tree's own broken `FROM` pins - in the same "failed to resolve source
    // metadata" preamble. These phrases name a defect inside this repository
    // and win over any distinguishing outage marker in the same output. A
    // generic 404, status failure or access denial falls through to the
    // fail-closed `Repository` default below.
    "manifest unknown",
    "manifest invalid",
    ": not found",
    "invalid reference format",
];

/// How many trailing output lines are kept to classify a failed image phase.
const IMAGE_PHASE_TAIL_LINES: usize = 400;

/// Decide whether a failed image build or pull is upstream's or ours.
///
/// Fail-closed: output with no proof of an outage is `Repository`. An outage
/// is a claim, and an unproven claim is not a defence.
fn classify_image_phase(output: &str) -> ImagePhase {
    let haystack = output.to_ascii_lowercase();
    if REPOSITORY_MARKERS.iter().any(|m| haystack.contains(m)) {
        return ImagePhase::Repository;
    }
    let Some(at) = UPSTREAM_MARKERS
        .iter()
        .filter_map(|m| haystack.find(m))
        .min()
    else {
        return ImagePhase::Repository;
    };
    ImagePhase::Upstream {
        detail: decisive_line(output, at).chars().take(400).collect(),
    }
}

/// The whole line that carries the byte offset `at`.
fn decisive_line(output: &str, at: usize) -> &str {
    let start = output[..at].rfind('\n').map_or(0, |i| i + 1);
    let end = output[at..]
        .find('\n')
        .map_or(output.len(), |i| at.saturating_add(i));
    output[start..end].trim()
}

/// Lines from a byte stream, decoded lossily one line at a time.
///
/// `std::io::BufRead::read_until` keeps reading past bytes that do not decode,
/// so a stream of mostly-text output survives the one place in it that is not
/// text. That is the difference between a tail that carries the diagnosis and
/// a tail that stops at the first mangled byte.
struct ByteLines<R: std::io::Read> {
    reader: std::io::BufReader<R>,
}

impl<R: std::io::Read> ByteLines<R> {
    fn new(inner: R) -> Self {
        Self {
            reader: std::io::BufReader::new(inner),
        }
    }
}

impl<R: std::io::Read> Iterator for ByteLines<R> {
    type Item = String;

    fn next(&mut self) -> Option<String> {
        let mut buf = Vec::new();
        // `Ok(0)` is end of stream and `Err` ends it too: the child's exit
        // code still carries the verdict, so neither can turn a failure into
        // a pass. Only the byte count says whether a line arrived.
        if !matches!(
            std::io::BufRead::read_until(&mut self.reader, b'\n', &mut buf),
            Ok(n) if n > 0
        ) {
            return None;
        }
        while buf.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
            buf.pop();
        }
        Some(String::from_utf8_lossy(&buf).into_owned())
    }
}

/// Run a command, stream its output as it arrives, and keep the last
/// `keep_lines` lines.
///
/// `run_checked` inherits the child's stdio, so the output reaches the log but
/// never the caller, and a failure cannot be classified without running the
/// command again. Capturing everything instead would hold a ninety-minute
/// image build silent until it ended. This does both: the log is live and the
/// tail is in memory.
fn run_tee(
    program: &str,
    args: &[&str],
    cwd: &Path,
    keep_lines: usize,
) -> Result<(i32, String), String> {
    use std::collections::VecDeque;
    use std::sync::mpsc;

    let mut child = Command::new(program)
        .args(args)
        .current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("`{program}` could not be run: {e}"))?;
    let out = child
        .stdout
        .take()
        .ok_or_else(|| format!("`{program}` has no stdout pipe"))?;
    let err = child
        .stderr
        .take()
        .ok_or_else(|| format!("`{program}` has no stderr pipe"))?;

    let (tx, rx) = mpsc::channel::<(bool, String)>();
    let tx_err = tx.clone();
    // Read bytes, not `lines()`: `BufReader::lines()` yields `Err` for a line
    // carrying a byte that is not UTF-8 and `map_while(Result::ok)` then ends
    // the reader there, so one mangled byte in a registry answer would drop
    // every line after it - including the line that says why the build failed.
    // A tail that lost its diagnosis reads as "no proof of an outage", which
    // is exactly the input that mislabels a drift as upstream. The lossy
    // conversion happens once, per line, at this boundary on purpose.
    let pump_out = std::thread::spawn(move || {
        for line in ByteLines::new(out) {
            println!("{line}");
            if tx.send((false, line)).is_err() {
                break;
            }
        }
    });
    let pump_err = std::thread::spawn(move || {
        for line in ByteLines::new(err) {
            eprintln!("{line}");
            if tx_err.send((true, line)).is_err() {
                break;
            }
        }
    });

    let mut tail: VecDeque<String> = VecDeque::with_capacity(keep_lines);
    for (_, line) in rx {
        if keep_lines == 0 {
            continue;
        }
        if tail.len() >= keep_lines {
            tail.pop_front();
        }
        tail.push_back(line);
    }
    pump_out.join().map_err(|_| "stdout reader panicked")?;
    pump_err.join().map_err(|_| "stderr reader panicked")?;

    let status = child
        .wait()
        .map_err(|e| format!("`{program}` could not be waited for: {e}"))?;
    let joined: Vec<&str> = tail.iter().map(String::as_str).collect();
    // 128+signal is the shell's convention; a signal kill is not a zero.
    Ok((status.code().unwrap_or(-1), joined.join("\n")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_runs_node_logs_are_kept_and_nothing_else() {
        let root = std::env::temp_dir().join(format!("keep-logs-{}", std::process::id()));
        let logs = root.join("logs");
        fs::create_dir_all(&logs).unwrap();
        fs::write(logs.join("validator1.log"), "custody duty: started\n").unwrap();
        fs::write(logs.join("peak.out"), "1").unwrap();
        let dest = root.join("kept");
        assert_eq!(keep_logs(&logs, &dest).unwrap(), 1);
        assert_eq!(
            fs::read_to_string(dest.join("validator1.log")).unwrap(),
            "custody duty: started\n"
        );
        assert!(!dest.join("peak.out").exists());
        assert!(keep_logs(&root.join("missing"), &dest).is_err());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn each_step_says_how_it_landed_and_when() {
        assert_eq!(
            progress_line("20. a step", true, 7260),
            "rehearsal: 20. a step: pass after 7260s"
        );
        assert_eq!(
            progress_line("3. finality advances", false, 61),
            "rehearsal: 3. finality advances: FAIL after 61s"
        );
        let landed = Verdict::landed("1. chain is live", Ok(String::from("height 4")));
        assert_eq!(landed.name, "1. chain is live");
        assert_eq!(landed.result, Ok(String::from("height 4")));
    }

    #[test]
    fn the_resident_peak_is_read_from_the_status_text() {
        let status = "Name:\tbud\nVmPeak:\t  900 kB\nVmHWM:\t   12345 kB\nVmRSS:\t 100 kB\n";
        assert_eq!(high_water_kib(status), Some(12_345));
        assert_eq!(high_water_kib("Name:\tbud\n"), None);
    }

    /// The network refuses a testnet genesis that leaves one of these out, so
    /// a `--local` run without it ends before its first node starts.
    #[test]
    fn the_native_ceremony_names_all_a_testnet_genesis_needs() {
        let args = genesis_args(Path::new("/c"), 1, "11", "22", "33");
        let mut ceremony: Vec<&str> = args.iter().map(String::as_str).skip(2).collect();
        assert_eq!(ceremony.get(..2), Some(&["--network", "testnet"][..]));
        ceremony.drain(..2);
        ceremony.extend(["--out", "/c/genesis.json"]);
        assert_eq!(crate::testnet_genesis::check_args(&ceremony), Ok(()));
        for flag in ["--echo-domain-record", "--bud-param"] {
            let named = ceremony.iter().filter(|arg| **arg == flag).count();
            assert!(named >= 2, "{flag} is named {named} times");
        }
        let compose = include_str!("../../../ops/testnet-local.yml");
        assert!(compose.contains(&format!("--heir-ledger {HEIR_LEDGER}")));
        assert!(compose.contains(&format!("--heir-committee {HEIR_COMMITTEE}")));
    }

    #[test]
    fn large_runs_only_on_the_local_stack() {
        for (flag, scope) in [
            ("--large", Scope::Large),
            ("--network", Scope::Network),
            ("--doors", Scope::Doors),
            ("--soak", Scope::Soak),
        ] {
            assert_eq!(Options::parse(&["--local", flag]).unwrap().scope, scope);
            assert!(Options::parse(&["--compose", flag]).is_err());
            assert!(Options::parse(&[flag]).is_err());
            assert!(Options::parse(&["--local", flag, "--large"]).is_err());
        }
        let parse = |args: &str| Options::parse(&args.split(' ').collect::<Vec<_>>());
        assert!(parse("--local --prometheus p").is_err());
        assert!(parse("--local --large --prometheus p").is_err());
        assert!(parse("--local --soak --prometheus p").is_ok());
        assert_eq!(parse("--local --doors --steps 6,9").unwrap().steps, [6, 9]);
        assert!(parse("--local --doors --steps six").is_err());
        assert_eq!(parse("--local --network --steps 12").unwrap().steps, [12]);
        assert!(parse("--local --soak --steps 6").is_err());
        assert!(parse("--local --steps 6").is_err());
    }

    #[test]
    fn preflight_requires_four_pos_validators() {
        let compose = "validator1: validator2: validator3: validator4: --consensus=pos";
        assert_eq!(count_text(compose, "--consensus=pos"), 1);
        assert!(require_text(compose, "validator4:", "compose").is_ok());
    }

    #[test]
    fn native_rpc_budget_matches_the_bounded_testnet_profile() {
        let profile = include_str!("../../../config/testnet.toml");
        let expected = TESTNET_RPC_RATE_LIMIT_PER_MINUTE.to_string();
        assert!(require_rpc_setting(profile, "rate_limit_per_minute", &expected).is_ok());
        let drifted = profile.replace("rate_limit_per_minute = 600", "rate_limit_per_minute = 120");
        assert!(require_rpc_setting(&drifted, "rate_limit_per_minute", &expected).is_err());
    }

    #[test]
    fn paired_seats_require_exact_public_and_operator_rpc_policy() {
        let compose = include_str!("../../../ops/testnet-local.yml");
        assert!(is_eight_seat_compose(compose), "four paired-seat launchers");
        assert!(!compose.contains("\n  validator8:\n"));
        assert!(!is_eight_seat_compose("\n  validator4:\n"));

        let profile = include_str!("../../../config/testnet.toml");
        assert!(require_rpc_setting(profile, "auth_required", "false").is_ok());
        assert!(require_rpc_setting(profile, "operator_auth_required", "true").is_ok());
        let no_public_auth_key = profile.replacen("auth_required = false\n", "", 1);
        assert!(require_rpc_setting(&no_public_auth_key, "auth_required", "true").is_err());
        let closed_public_auth = profile.replace("auth_required = false", "auth_required = true");
        assert!(require_rpc_setting(&closed_public_auth, "auth_required", "false").is_err());
        assert!(require_rpc_setting(
            "[rpc]\n# auth_required = false\noperator_auth_required = true\n",
            "auth_required",
            "true"
        )
        .is_err());
    }

    #[test]
    fn compose_dialers_wait_for_a_listening_bootnode() {
        // A previous rehearsal had producing validators but RPC remained at
        // genesis: it dialed validator1 before port 5001 was open, got two
        // connection refusals, and never joined the mesh (run 43106806155).
        let compose = include_str!("../../../ops/testnet-local.yml");
        if compose.contains("\n  validator8:\n") {
            // The eight-seat topology uses a different bootstrap launcher.
            return;
        }
        let bootnode = compose
            .split_once("\n  validator1:\n")
            .expect("validator1 service")
            .1
            .split_once("\n  validator2:\n")
            .expect("validator2 service")
            .0;
        assert!(bootnode.contains("bash -c 'exec 3<>/dev/tcp/127.0.0.1/5001"));
        if is_eight_seat_compose(compose) {
            assert!(
                bootnode.contains("&& exec 4<>/dev/tcp/127.0.0.1/5002'"),
                "the second validator seat must listen before other containers dial it"
            );
        }
        for (service, next) in [
            ("validator2", "validator3"),
            ("validator3", "validator4"),
            ("validator4", "rpc"),
            ("rpc", "faucet"),
        ] {
            let block = compose
                .split_once(&format!("\n  {service}:\n"))
                .unwrap_or_else(|| panic!("missing {service} service"))
                .1
                .split_once(&format!("\n  {next}:\n"))
                .unwrap_or_else(|| panic!("missing {next} service"))
                .0;
            assert!(
                block.contains("      validator1:\n        condition: service_healthy"),
                "{service} must not dial a bootnode before its P2P listener is ready"
            );
        }
    }

    #[test]
    fn options_parse_the_report_path_only_with_live_modes() {
        let options = Options::parse(&[]).expect("default options");
        assert_eq!(options.mode, Mode::Preflight);
        assert!(!options.keep_running);
        assert!(Options::parse(&["--report", "out.md"]).is_err());
        let options = Options::parse(&["--compose", "--report", "out.md"]).expect("compose");
        assert_eq!(options.mode, Mode::Compose);
        assert_eq!(options.report, Some(PathBuf::from("out.md")));
        let local = Options::parse(&["--local", "--bin-dir", "target/debug", "--report", "r.md"])
            .expect("local");
        assert_eq!(local.mode, Mode::Local);
        assert_eq!(local.bin_dir, Some(PathBuf::from("target/debug")));
        assert!(Options::parse(&["--compose", "--local"]).is_err());
        assert!(Options::parse(&["--local", "--prepare", "k"]).is_err());
        assert!(Options::parse(&["--compose", "--ceremony", "k"]).is_err());
        assert!(Options::parse(&["--ceremony", "k"]).is_err());
        assert!(Options::parse(&["--prepare"]).is_err());
        let prepare = Options::parse(&["--prepare", "k", "--bin-dir", "b"]).expect("prepare");
        assert_eq!(prepare.mode, Mode::Prepare);
        assert_eq!(prepare.keys, Some(PathBuf::from("k")));
        let started = Options::parse(&["--local", "--ceremony", "k"]).expect("ceremony");
        assert_eq!(started.keys, Some(PathBuf::from("k")));
        assert!(Options::parse(&["--compose", "--report"]).is_err());
    }

    #[test]
    fn the_storage_door_reaches_every_seat_past_the_loopback_bound() {
        let eight: Vec<String> = (1..=8)
            .map(|i| format!("/ip4/127.0.0.1/tcp/{}/p2p/peer{i}", 30_000 + i))
            .collect();
        let table = storage_door_p2p(&eight, "v.json", "b.json");
        let seats = eight
            .iter()
            .map(|b| format!("\"{b}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(lines.first(), Some(&"[p2p]"));
        assert!(
            lines.contains(&format!("bootnodes = [{seats}]").as_str()),
            "a seat the door does not dial gets no share"
        );
        assert!(
            lines.contains(&format!("unconditional_peers = [{seats}]").as_str()),
            "loopback peers share one bucket of four, so the seats are exempt"
        );
        assert!(lines.contains(&"vote_history_db = \"v.json\""));
        assert!(lines.contains(&"banned_peer_db = \"b.json\""));
    }

    #[test]
    fn a_seat_admits_the_storage_door_past_the_loopback_bound() {
        let peers: Vec<String> = (2..=8).map(|i| format!("b{i}")).collect();
        let doors = ["rpc".to_string(), "follower".to_string()];
        let table = seat_p2p(&peers, &doors, "v.json", "b.json");
        let lines: Vec<&str> = table.lines().collect();
        let listed = peers
            .iter()
            .map(|b| format!("\"{b}\""))
            .collect::<Vec<_>>()
            .join(", ");
        assert!(lines.contains(&format!("bootnodes = [{listed}]").as_str()));
        assert!(
            lines.contains(
                &format!("unconditional_peers = [{listed}, \"rpc\", \"follower\"]").as_str()
            ),
            "a seat whose bucket is full of seats refuses the RPC node"
        );
        let without = seat_p2p(&peers, &[], "v.json", "b.json");
        assert!(without.contains(&format!("unconditional_peers = [{listed}]")));
    }

    #[test]
    fn a_seat_reaches_every_other_seat_ring_first() {
        let eight: Vec<String> = (1..=8).map(|i| format!("b{i}")).collect();
        for idx in 0..8 {
            let peers = seat_bootnodes(idx, &eight);
            assert_eq!(peers.len(), 7, "a repairer pushes to any seat");
            assert!(!peers.contains(&eight[idx]));
            assert_eq!(peers[..3], chordal_bootnodes(idx, &eight)[..]);
            let unique: std::collections::BTreeSet<&String> = peers.iter().collect();
            assert_eq!(unique.len(), 7);
        }
    }

    #[test]
    fn chordal_ring_bounds_degree_to_three_peers() {
        let eight: Vec<String> = (1..=8).map(|i| format!("b{i}")).collect();
        for idx in 0..8 {
            let peers = chordal_bootnodes(idx, &eight);
            assert_eq!(peers.len(), 3);
            assert!(!peers.contains(&eight[idx]));
        }
        let four: Vec<String> = (1..=4).map(|i| format!("b{i}")).collect();
        for idx in 0..4 {
            let peers = chordal_bootnodes(idx, &four);
            assert_eq!(peers.len(), 3);
            assert!(!peers.contains(&four[idx]));
        }
    }

    #[test]
    fn validator_offline_needs_both_finality_and_sixteen_new_blocks() {
        assert!(!offline_progress(30, 30, 31, 47), "no new finality");
        assert!(!offline_progress(30, 35, 31, 46), "only 15 new blocks");
        assert!(offline_progress(30, 35, 31, 47), "both conditions met");
    }

    #[test]
    fn native_failure_snapshot_only_reports_exact_numeric_metrics() {
        let sample = "# HELP budlum_chain_height validator tip\n\
                      budlum_chain_height_extra 900\n\
                      budlum_chain_height 63\n\
                      budlum_finalized_height 55\n\
                      budlum_p2p_peers_connected 2\n\
                      budlum_active_validators 4\n";
        assert_eq!(
            local_metric_pair(sample),
            Some(String::from("tip=63,finalized=55,peers=2,active=4"))
        );
        assert_eq!(metric_u64(sample, "budlum_chain_height_extra"), Some(900));
        assert!(local_metric_pair("budlum_chain_height 900\n").is_none());
        assert!(local_metric_pair(&sample.replace(
            "budlum_finalized_height 55",
            "budlum_finalized_height secret"
        ))
        .is_none());
        assert_eq!(
            metric_probe_summary(Ok(rpc::Reply {
                status: 200,
                body: sample.into(),
            })),
            "tip=63,finalized=55,peers=2,active=4"
        );
        assert_eq!(
            metric_probe_summary(Ok(rpc::Reply {
                status: 200,
                body: "budlum_chain_height 33\n".into(),
            })),
            "metrics-missing-or-invalid=finalized,peers,active"
        );
        assert_eq!(
            metric_probe_summary(Ok(rpc::Reply {
                status: 403,
                body: "untrusted body".into(),
            })),
            "metrics-http=403"
        );
        assert_eq!(
            metric_probe_summary(Err("connect to untrusted error text".into())),
            "metrics-connect-failed"
        );
        assert_eq!(
            metric_probe_summary(Err("read from untrusted error text".into())),
            "metrics-read-failed"
        );
    }

    #[test]
    fn rejoin_scan_is_bounded_and_does_not_repeat_the_entire_chain() {
        let watched = vec!["0xA4".to_string()];
        let mut scanned = 60;
        let mut requests = Vec::new();
        let result = scan_rejoined_producer(&mut scanned, 90, &watched, |h| {
            requests.push(h);
            Ok(if h == 68 { "a4" } else { "bb" }.into())
        });
        assert_eq!(result, Ok(None));
        assert_eq!(scanned, 65);
        assert_eq!(requests, vec![61, 62, 63, 64, 65]);
        let result = scan_rejoined_producer(&mut scanned, 90, &watched, |h| {
            requests.push(h);
            Ok(if h == 68 { "0xA4" } else { "bb" }.into())
        });
        assert_eq!(result, Ok(Some(68)));
        assert_eq!(scanned, 68);
        assert_eq!(requests, vec![61, 62, 63, 64, 65, 66, 67, 68]);
    }

    #[test]
    fn rejoin_scan_retries_a_missing_or_rate_limited_block() {
        let mut scanned = 70;
        let watched = vec!["af".to_string()];
        assert_eq!(
            scan_rejoined_producer(&mut scanned, 78, &watched, |h| {
                if h == 72 {
                    Err(format!("block {h} answered HTTP 429"))
                } else {
                    Ok("bb".into())
                }
            }),
            Err(String::from("block 72 answered HTTP 429"))
        );
        assert_eq!(scanned, 71, "unread block must not be skipped");
        assert_eq!(
            scan_rejoined_producer(&mut scanned, 78, &watched, |h| {
                Ok(if h == 72 { "0xAF" } else { "bb" }.into())
            }),
            Ok(Some(72))
        );
    }

    #[test]
    fn rejoin_probe_refuses_missing_producer_or_rpc_error() {
        assert_eq!(
            block_producer_result(12, r#"{"result":{"producer":"0xAb"}}"#),
            Ok(String::from("0xAb"))
        );
        for bad in [
            r#"{"error":{"code":-32000,"message":"rate limit"}}"#,
            r#"{"result":null}"#,
            r#"{"result":{"producer":null}}"#,
            r#"{"result":{"producer":""}}"#,
            "not JSON",
        ] {
            assert!(
                block_producer_result(12, bad).is_err(),
                "malformed or missing block must not be treated as another producer"
            );
        }
    }

    #[test]
    fn the_native_faucet_opens_its_sealed_key_with_the_wallet_password() {
        let dir = Path::new("/rehearsal");
        let cmd = faucet_command(dir, &dir.join("ceremony"), dir);
        let password = cmd
            .get_envs()
            .find(|(k, _)| *k == "BUD_WALLET_PASSWORD")
            .and_then(|(_, v)| v);
        assert_eq!(
            password,
            Some(std::ffi::OsStr::new(WALLET_PASSWORD)),
            "the faucet key is sealed in the ceremony with the wallet password"
        );
        assert!(cmd
            .get_args()
            .any(|a| a == "--key-file=/rehearsal/ceremony/faucet.key"));
    }

    #[test]
    fn the_seats_are_waited_for_until_each_is_ready() {
        let mut polls = [0u32; 3];
        let waited = wait_for_seats(
            &[1, 2],
            3,
            |_| None,
            |seat| {
                polls[seat] += 1;
                seat == 1 || polls[seat] == 2
            },
        );
        assert_eq!(waited, Ok(()));
        assert_eq!(polls, [0, 1, 2], "a ready seat is not asked again");
    }

    #[test]
    fn compose_states_read_as_docker_prints_them() {
        assert!(compose_state_healthy("running healthy"));
        assert!(!compose_state_healthy("running starting"));
        assert!(!compose_state_healthy("running unhealthy"));
        assert!(!compose_state_healthy(""));
        assert!(compose_state_ended("exited"));
        assert!(compose_state_ended("dead"));
        assert!(!compose_state_ended("running starting"));
        assert!(!compose_state_ended(""));
    }

    #[test]
    fn a_seat_that_never_comes_up_is_named() {
        let waited = wait_for_seats(&[1, 2, 3], 1, |_| None, |seat| seat == 2);
        assert_eq!(waited, Err(SeatWait::NotReady(vec![1, 3])));
    }

    #[test]
    fn a_seat_whose_process_ended_stops_the_wait_at_once() {
        let mut rounds = 0;
        let waited = wait_for_seats(
            &[1, 2],
            VALIDATOR_READY_TRIES,
            |seat| {
                rounds += 1;
                (seat == 2).then(|| String::from("exit status: 1"))
            },
            |_| false,
        );
        assert_eq!(
            waited,
            Err(SeatWait::Exited {
                seat: 2,
                how: String::from("exit status: 1")
            })
        );
        assert_eq!(rounds, 2, "the ended seat is reported in the first round");
    }

    #[test]
    fn a_service_that_did_not_come_up_reports_the_end_of_its_log() {
        let dir = std::env::temp_dir().join(format!("rehearsal-tail-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("faucet.log");
        let text: Vec<String> = (1..=30).map(|n| format!("line {n}")).collect();
        fs::write(&log, text.join("\n")).unwrap();
        let tail = log_tail(&log, 20);
        assert!(tail.starts_with("line 11\n"));
        assert!(tail.ends_with("line 30"));
        fs::write(&log, "").unwrap();
        assert_eq!(log_tail(&log, 20), "(empty)");
        fs::remove_dir_all(&dir).unwrap();
        assert!(log_tail(&log, 20).starts_with("(cannot read"));
    }

    #[test]
    fn every_bud_call_names_the_chain_it_signs_for() {
        let args = bud_args(&["tx", "send", "--to", "0xab", "--amount", "1"]);
        let flag = args
            .iter()
            .position(|a| a == "--signing-chain-id")
            .expect("the rehearsal must pass --signing-chain-id");
        assert_eq!(
            args[flag + 1],
            CHAIN_ID.to_string(),
            "the flag carries the chain id"
        );
        let subcommand = args
            .iter()
            .position(|a| a == "tx")
            .expect("the subcommand is present");
        assert!(
            flag < subcommand,
            "--signing-chain-id is global: it precedes the subcommand"
        );
        assert_eq!(CHAIN_ID, 45261, "the rehearsal's profile is chain 45261");
    }

    #[test]
    fn reads_cli_output_lines() {
        let output = "address: 0xabc\nkey file: /tmp/x\n";
        assert_eq!(line_value(output, "address: 0x"), Some("abc".into()));
        assert_eq!(line_value(output, "missing"), None);
    }

    #[test]
    fn reads_the_signed_hash_bud_tx_send_prints() {
        let output = "tx hash (signed, version 7): 0xab12\nsent - node tx hash: 0xab12\n";
        assert_eq!(signed_tx_hash(output), Some("0xab12".into()));
        assert_eq!(signed_tx_hash("tx hash (signed, V7): 0xab12\n"), None);
        assert_eq!(signed_tx_hash("tx hash (signed, version 7): \n"), None);
    }

    #[test]
    fn the_report_marks_failures() {
        let verdicts = vec![
            Verdict {
                name: "1. chain is live",
                result: Ok("tip 1 -> 2".into()),
            },
            Verdict {
                name: "2. four PoS producers",
                result: Err("only 3 | producers".into()),
            },
        ];
        let text = report_text(&verdicts);
        assert!(text.contains("| 1. chain is live | pass | tip 1 -> 2 |"));
        assert!(text.contains("| 2. four PoS producers | FAIL | only 3 \\| producers |"));
    }

    #[test]
    fn compose_rehearsal_gives_each_p2p_service_a_distinct_slash24_and_healthcheck() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("xtask/tools lives two levels below repo root");
        let compose =
            fs::read_to_string(root.join(COMPOSE_FILE)).expect("read ops/testnet-local.yml");

        let mut subnets = BTreeSet::new();
        for service in [
            "validator1",
            "validator2",
            "validator3",
            "validator4",
            "rpc",
        ] {
            let header = format!("  {service}:\n");
            let start = compose
                .find(&header)
                .unwrap_or_else(|| panic!("missing service {service} in {COMPOSE_FILE}"));
            let rest = &compose[start + header.len()..];
            let end = rest
                .lines()
                .scan(0usize, |offset, line| {
                    let pos = *offset;
                    *offset += line.len() + 1;
                    Some((pos, line))
                })
                .find(|(_, line)| {
                    (!line.starts_with(' ') && !line.is_empty() && !line.starts_with('#'))
                        || (line.starts_with("  ")
                            && !line.starts_with("   ")
                            && line.trim_end().ends_with(':'))
                })
                .map_or(rest.len(), |(pos, _)| pos);
            let block = &rest[..end];

            let ip = block
                .lines()
                .find_map(|line| line.trim().strip_prefix("ipv4_address:"))
                .map_or_else(
                    || panic!("{service} must pin a static ipv4_address"),
                    str::trim,
                );
            let octets: Vec<&str> = ip.split('.').collect();
            assert_eq!(octets.len(), 4, "{service} invalid IPv4 address: {ip}");
            let slash24 = format!("{}.{}.{}", octets[0], octets[1], octets[2]);
            assert!(
                subnets.insert(slash24.clone()),
                "{service} shares /24 subnet {slash24} with another P2P container, \
                 which collides with Network::Testnet max_peers_per_subnet = 4"
            );

            if service.starts_with("validator") {
                assert!(
                    block.contains("/dev/tcp/127.0.0.1/5001")
                        && block.contains("/dev/tcp/127.0.0.1/5002"),
                    "{service} must probe both seat P2P sockets in its healthcheck"
                );
            }
        }
        assert_eq!(subnets.len(), 5);
        assert!(compose.contains("subnet: 172.28.0.0/16"));
    }

    /// The verbatim tail of run 45238770001, job 137917443400, step 4.
    const REGISTRY_500: &str = "\
 => ERROR [indexer internal] load metadata for cgr.dev/chainguard/wolfi-base\n\
Dockerfile:97\n\
  97 | >>> FROM cgr.dev/chainguard/wolfi-base@sha256:580c9ae79c0229cc38147\n\
target indexer: failed to solve: cgr.dev/chainguard/wolfi-base@sha256:580c9ae7: \
failed to resolve source metadata for cgr.dev/chainguard/wolfi-base@sha256:580c9ae7: \
unexpected status from HEAD request to \
https://cgr.dev/v2/chainguard/wolfi-base/manifests/sha256:580c9ae7: \
500 Internal Server Error\n";

    #[test]
    fn a_registry_500_is_upstream_not_a_rehearsal_drift() {
        // Measured 2026-11-23 on testnet@ec9dd141: the pinned base image
        // digest could not be resolved, so `up -d --build` exited 1 before a
        // single container existed. The job then printed an empty
        // `docker compose ps` table and "no finality or fork choice line in
        // the container logs" - six hundred lines of rehearsal diagnostics
        // for a failure that never reached the rehearsal.
        let phase = classify_image_phase(REGISTRY_500);
        assert_eq!(phase.label(), "ARIZA");
        let ImagePhase::Upstream { detail } = phase else {
            panic!("a 500 from the registry is not this repository's drift");
        };
        assert!(detail.contains("500"), "{detail}");
        assert!(detail.contains("cgr.dev"), "{detail}");
    }

    /// The verbatim tail of the re-run, job 137935061276, step 4. Same cause,
    /// different wording: "unexpected status code" instead of "unexpected
    /// status from HEAD request", and the registry names its own backend
    /// fault. Kept because a marker set that only matches one phrasing of one
    /// outage is a marker set that will call the next outage a drift.
    const REGISTRY_500_SECOND_WORDING: &str = "\
 => ERROR [indexer internal] load metadata for cgr.dev/chainguard/wolfi-base\n\
target indexer: failed to solve: cgr.dev/chainguard/wolfi-base@sha256:580c9ae7: \
failed to resolve source metadata for cgr.dev/chainguard/wolfi-base@sha256:580c9ae7: \
failed to copy: httpReadSeeker: failed open: unexpected status code \
https://cgr.dev/v2/chainguard/wolfi-base/manifests/sha256:580c9ae7: \
500 Internal Server Error - Server message: unknown: rpc error: code = Unknown \
desc = Error 1040: Too many connections\n\
#5 ERROR: failed to copy: httpReadSeeker: failed open: unexpected status code\n\
FAIL: `docker compose -f ops/testnet-local.yml up -d --build` exited with code 1\n";

    #[test]
    fn the_same_outage_in_different_words_is_still_upstream() {
        let phase = classify_image_phase(REGISTRY_500_SECOND_WORDING);
        assert_eq!(phase.label(), "ARIZA");
        let ImagePhase::Upstream { detail } = phase else {
            panic!("the registry naming its own backend fault is not our drift");
        };
        assert!(detail.contains("Error 1040"), "{detail}");
    }

    #[test]
    fn a_pull_rate_limit_is_upstream() {
        let out = "toomanyrequests: You have reached your pull rate limit.";
        assert!(matches!(
            classify_image_phase(out),
            ImagePhase::Upstream { .. }
        ));
    }

    #[test]
    fn a_dns_or_transport_failure_is_upstream() {
        for out in [
            "dial tcp: lookup cgr.dev on 127.0.0.53:53: no such host",
            "net/http: TLS handshake timeout",
            "read tcp 10.1.0.4:50318->104.18.0.1:443: connection reset by peer",
            "received unexpected HTTP status: 503 Service Unavailable",
        ] {
            assert!(
                matches!(classify_image_phase(out), ImagePhase::Upstream { .. }),
                "{out}"
            );
        }
    }

    #[test]
    fn a_broken_dockerfile_is_this_repository() {
        let out = "failed to solve: failed to compute cache key: \
                   \"/ops/testnet-local-validator.py\": not found";
        assert_eq!(classify_image_phase(out), ImagePhase::Repository);
        assert_eq!(ImagePhase::Repository.label(), "DRIFT");
    }

    #[test]
    fn a_repository_fault_wins_over_an_upstream_marker() {
        // Precedence has a direction: calling a real defect "upstream" sends
        // the reader away from the tree that broke. The reverse mistake only
        // costs a second look.
        let mixed = format!("{REGISTRY_500}\nCOPY failed: file not found in build context\n");
        assert_eq!(classify_image_phase(&mixed), ImagePhase::Repository);
    }

    #[test]
    fn run_tee_bounds_the_tail_it_keeps() {
        let root = checked_repo_root().expect("repo root");
        let (code, tail) = run_tee(
            "sh",
            &[
                "-c",
                "i=1; while [ $i -le 20 ]; do echo line$i; i=$((i+1)); done",
            ],
            &root,
            5,
        )
        .expect("sh runs");
        assert_eq!(code, 0);
        assert_eq!(tail.lines().count(), 5, "{tail}");
        assert_eq!(tail.lines().next(), Some("line16"), "{tail}");
        assert_eq!(tail.lines().last(), Some("line20"), "{tail}");
    }

    #[test]
    fn run_tee_keeps_the_exit_code_and_reads_stderr() {
        // The classifier is only as good as what reaches it, and a registry
        // refusal arrives on stderr.
        let root = checked_repo_root().expect("repo root");
        let (code, tail) =
            run_tee("sh", &["-c", "echo to-err 1>&2; exit 7"], &root, 50).expect("sh runs");
        assert_eq!(code, 7);
        assert!(tail.contains("to-err"), "{tail}");
    }

    /// A measured 404 shape is still ambiguous: a registry may have dropped the
    /// digest, or this repository may have written a nonexistent digest.
    const AMBIGUOUS_STATUS_404: &str = "\
#4 [auth] library/rust:pull token for registry-1.docker.io
\
#5 ERROR: failed to copy: httpReadSeeker: failed open: unexpected status code \
https://registry-1.docker.io/v2/library/rust/manifests/sha256:0e2bcaef: \
404 Not Found: failed to resolve source metadata for docker.io/library/rust:1.97.1
";

    /// Docker uses this same denial for a private image and a misspelled or
    /// nonexistent image. The wording does not distinguish outage from drift.
    const AMBIGUOUS_PULL_DENIAL: &str = "\
Error response from daemon: pull access denied for budlum/validatr, \
repository does not exist or may require 'docker login': denied: requested \
access to the resource is denied
";

    #[test]
    fn a_registry_token_timeout_is_upstream() {
        // Measured on a hosted runner: the pull of a pinned digest timed out
        // at the registry's token service.
        let output = " grafana Error Get \"https://registry-1.docker.io/v2/grafana/grafana/\
manifests/sha256:408afb97\": Get \"https://auth.docker.io/token?scope=repository\
%3Agrafana%2Fgrafana%3Apull&service=registry.docker.io\": context deadline exceeded \
(Client.Timeout exceeded while awaiting headers)
";
        assert!(matches!(
            classify_image_phase(output),
            ImagePhase::Upstream { .. }
        ));
        // The same timeout next to a broken pin in this tree is still drift.
        let both = format!("{output}ERROR: manifest unknown\n");
        assert_eq!(classify_image_phase(&both), ImagePhase::Repository);
    }

    #[test]
    fn generic_unexpected_status_code_is_ambiguous_and_drift() {
        assert_eq!(
            classify_image_phase(AMBIGUOUS_STATUS_404),
            ImagePhase::Repository
        );
        let only_404 = "ERROR: x manifests/sha256:00: 404 Not Found
";
        assert_eq!(classify_image_phase(only_404), ImagePhase::Repository);
    }

    #[test]
    fn generic_head_request_status_is_ambiguous_and_drift() {
        let ambiguous = "failed to resolve: unexpected status from HEAD request: 404 Not Found
";
        assert_eq!(classify_image_phase(ambiguous), ImagePhase::Repository);
    }

    #[test]
    fn generic_pull_access_denial_is_ambiguous_and_drift() {
        let denied = "Error response from daemon: pull access denied for budlum/validatr
";
        let denied_again = "denied: requested access to the resource is denied
";
        for output in [AMBIGUOUS_PULL_DENIAL, denied, denied_again] {
            assert_eq!(
                classify_image_phase(output),
                ImagePhase::Repository,
                "generic denial is not distinguishing outage evidence: {output}"
            );
        }
    }

    #[test]
    fn an_explicit_500_remains_an_upstream_failure() {
        let outage = "unexpected status code: 500 Internal Server Error
";
        let ImagePhase::Upstream { detail } = classify_image_phase(outage) else {
            panic!("an explicit registry 500 is distinguishing outage evidence");
        };
        assert!(detail.contains("500"), "{detail}");
    }

    #[test]
    fn a_404_does_not_hide_a_repository_fault_in_the_same_output() {
        // The precedence rule is unchanged by the new markers: a build-context
        // defect in the same log still wins.
        let mixed =
            format!("{AMBIGUOUS_STATUS_404}\nCOPY failed: file not found in build context\n");
        assert_eq!(classify_image_phase(&mixed), ImagePhase::Repository);
    }

    #[test]
    fn run_tee_does_not_lose_the_tail_after_a_non_utf8_byte() {
        // Measured 2026-11-23: `BufReader::lines()` yields `Err(InvalidData)`
        // for a line carrying a lone 0xff and `map_while(Result::ok)` ends the
        // reader there, so every line after it disappears from the tail the
        // classifier reads. A registry answering with a mangled byte in one
        // line would hide the diagnosis that follows - the tail would look
        // like "no proof of an outage" and the failure would be called drift.
        let root = checked_repo_root().expect("repo root");
        let script =
            "printf 'before\\377mid\\n'; printf 'DIAGNOSIS: failed to resolve source metadata\\n'";
        let (code, tail) = run_tee("sh", &["-c", script], &root, 50).expect("sh runs");
        assert_eq!(code, 0);
        assert!(
            tail.contains("DIAGNOSIS"),
            "the line after a non-UTF-8 byte must still reach the classifier: {tail:?}"
        );
        assert!(
            tail.contains("mid"),
            "the mangled line itself is kept: {tail:?}"
        );
    }

    #[test]
    fn run_tee_keeps_every_byte_it_keeps_readable() {
        // The tail becomes a `&str` and is lowercased by the classifier, so a
        // lossy conversion has to happen exactly once, at the boundary: the
        // replacement character is the evidence that the byte was there.
        let root = checked_repo_root().expect("repo root");
        let (_code, tail) =
            run_tee("sh", &["-c", "printf 'a\\377b\\n'"], &root, 10).expect("sh runs");
        assert!(
            tail.contains('\u{FFFD}'),
            "lossy conversion at the boundary: {tail:?}"
        );
        assert!(!tail.contains('\\'), "no escape sequences: {tail:?}");
    }

    #[test]
    fn a_broken_from_pin_is_not_blamed_on_the_registry() {
        // Docker BuildKit wraps every image-resolution failure in "failed to
        // resolve source metadata", including the ones this repository
        // causes: a pinned digest that does not exist. A resolution failure
        // that names the pin it cannot find is this tree naming a defect in
        // the tree, not the registry failing.
        let broken_digest =
            "target indexer: failed to solve: cgr.dev/chainguard/wolfi-base@sha256:0000: \
failed to resolve source metadata for cgr.dev/chainguard/wolfi-base@sha256:0000: \
cgr.dev/chainguard/wolfi-base@sha256:0000: not found\n";
        assert_eq!(classify_image_phase(broken_digest), ImagePhase::Repository);
        let unknown_manifest =
            "failed to resolve source metadata for ghcr.io/x/y@sha256:aa: manifest unknown\n";
        assert_eq!(
            classify_image_phase(unknown_manifest),
            ImagePhase::Repository
        );
    }

    #[test]
    fn the_bare_resolution_preamble_is_not_proof_of_an_outage() {
        // "failed to resolve source metadata" is how BuildKit opens every
        // image-resolution failure - outage, bad pin and missing tag alike.
        // With no outage-naming phrase in the same output, an unproven claim
        // is not a defence: this reads as the tree's defect.
        let out =
            "failed to resolve source metadata for ghcr.io/x/y:v1: unexpected thing happened\n";
        assert_eq!(classify_image_phase(out), ImagePhase::Repository);
    }

    #[test]
    fn a_denied_pull_without_outage_evidence_is_drift() {
        // The same daemon wording covers a private image and a misspelled or
        // nonexistent image. Neither possibility proves an upstream outage,
        // so the fail-closed default keeps the reader on this repository.
        let denied = "Error response from daemon: pull access denied for budlum/validator\n";
        assert_eq!(classify_image_phase(denied), ImagePhase::Repository);
    }

    #[test]
    fn run_tee_reads_past_invalid_utf8_bytes() {
        // A single non-UTF-8 byte must not cut the pipe short: everything
        // after it, including the line that names the defect, still has to
        // reach the caller.
        let root = checked_repo_root().expect("repo root");
        let (code, tail) = run_tee(
            "sh",
            &["-c", "printf '503 Service Unavailable\nbad\\377byte\nerror: could not compile `budlum_core`\n' 1>&2; exit 1"],
            &root,
            50,
        )
        .expect("sh runs");
        assert_eq!(code, 1);
        assert!(tail.contains("error: could not compile"), "{tail}");
    }

    #[test]
    fn run_tee_with_a_zero_line_tail_keeps_nothing() {
        let root = checked_repo_root().expect("repo root");
        let (_, tail) = run_tee("echo", &["hello"], &root, 0).expect("echo runs");
        assert_eq!(tail, "", "{tail}");
    }

    #[test]
    fn an_unrecognised_failure_is_not_blamed_on_upstream() {
        // Fail-closed: no evidence of an outage means no outage was proven.
        for out in ["", "exit status 1", "something nobody has seen before"] {
            assert_eq!(classify_image_phase(out), ImagePhase::Repository, "{out}");
        }
    }
}
