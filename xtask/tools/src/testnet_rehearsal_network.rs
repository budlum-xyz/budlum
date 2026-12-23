//! The network steps of the local rehearsal (`--local --network`).
//!
//! They drive the real programs of a native stack through what a public
//! network does to them, and measure each outcome from outside, over
//! JSON-RPC, metrics and the command line:
//!
//! 6. a node syncs from an empty database, killed in the middle of it;
//! 7. three echo domains run their producers and one transfer rises from
//!    `dual` to `triple_family`, never falling back;
//! 8. one echo domain stops: finality goes on at a lower grade, the domain
//!    leaves the echo gauge, and both return with it;
//! 9. the synced node is killed three times and then restored from a backup;
//! 10. two seats are cut off: the others finalize, the two catch up later;
//! 11. the network splits evenly: neither side finalizes, and finality
//!     returns once the link does;
//! 12. three seats lose their work-lane key: blocks stay locked, nothing is
//!     final until the keys are back, and the alarms for it ring;
//! 13. three seats lose their validator key: the same;
//! 14. every seat loses its work-lane key: blocks are provisional until the
//!     lane is back;
//! 15. every seat loses its validator key: the lock leaders propose, a minute
//!     after the last block;
//! 16. the public listener is asked for more than its budget: it answers 429,
//!     never a server error, and the chain does not notice;
//! 17. a proof exported from the node is verified without one, and a file
//!     with one changed byte is refused;
//! 18. the genesis assembles again to the same bytes, and its hash is that
//!     of block 0.
//!
//! After every step each running node has to hold one history: the same
//! finalized block at one height, no state root mismatch, and between the two
//! full nodes the same block, state root, global header and external intake
//! digest.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use super::{
    alarms, balance, call, call_at, finalized, line_value, local_metrics_snapshot, log_tail,
    metric_u64, nonce, quantity, rpc, signed_tx_hash, tip, wait_for, wallet, Backend, FullNode,
    Lanes, LocalStack, Verdict, Wallets, CHAIN_ID, FAUCET_PORT, INDEXER_PORT,
    LOCAL_VAL_METRICS_BASE, PAUSE, RPC_NODE, RPC_PORT, TESTNET_RPC_RATE_LIMIT_PER_MINUTE,
    WALLET_PASSWORD,
};
use crate::backup_drill;
use crate::json::Value;

/// The operators' own node: it starts from an empty database while the chain
/// runs, and the echo domains read the hub through it.
pub(super) const FOLLOWER: FullNode = FullNode {
    name: "follower",
    index: 10,
    public: 28547,
    operator: 28548,
    metrics: 29091,
    // Three producers ask it several times a second.
    budget: 6_000,
    genesis: None,
};

/// A node that starts from the genesis the ceremony wrapper published. It is
/// no node of the rehearsal's chain: the wrapper names its own destinations.
const CEREMONY_NODE: FullNode = FullNode {
    name: "ceremony-wrapper",
    index: 20,
    public: 28549,
    operator: 28550,
    metrics: 29092,
    budget: TESTNET_RPC_RATE_LIMIT_PER_MINUTE,
    genesis: Some("ceremony-wrapper/published/rehearsal-genesis.json"),
};
/// The published script around `bud genesis assemble`.
const CEREMONY_WRAPPER: &str = "ops/rehearsal/genesis_rehearsal.py";

pub(super) type Step = fn(&mut Backend<'_>, &Wallets) -> Result<String, String>;

/// The network steps, in order.
pub(super) const STEPS: [(&str, Step); 13] = [
    ("6. a node syncs from nothing", fresh_sync),
    ("7. echo domains raise the grade", echoes),
    ("8. an echo domain stops and returns", echo_loss),
    ("9. crashes and a restored backup", crashes),
    ("10. two seats cut off", minority_split),
    ("11. an even split", even_split),
    ("12. lane B below its quorum", lane_b_loss),
    ("13. lane A below its quorum", lane_a_loss),
    ("14. lane B away as a whole", lane_b_gone),
    ("15. lane A away as a whole", lane_a_gone),
    ("16. load on the public listener", listener_load),
    ("17. a proof checked without a node", exported_proof),
    ("18. the genesis assembles again", same_genesis),
];

/// Blocks between two checkpoints of the testnet profile.
const CHECKPOINT_BLOCKS: u64 = 5;
/// The full grade: stake, work and authority all stand behind a checkpoint.
const FULL_GRADE: &str = "triple_family";
/// A settlement domain and the signer records of its set, one for each
/// process that signs. A work domain has none.
#[derive(Debug, Clone, Copy)]
pub(super) struct Produced {
    pub(super) id: u32,
    pub(super) records: &'static [&'static str],
}

/// The echo domains the rehearsal genesis seeds: work, BFT and authority.
pub(super) const ECHO_DOMAINS: [Produced; 3] = [
    Produced {
        id: 1,
        records: &[],
    },
    Produced {
        id: 3,
        records: &super::keys::ECHO_BFT,
    },
    ECHO_POA,
];
const ECHO_POA: Produced = Produced {
    id: 4,
    records: &["echo-poa"],
};
/// The seats a drill takes away: more than a third of the eight, so the rest
/// is no quorum.
const LOST_SEATS: [usize; 3] = [6, 7, 8];
const ALL_SEATS: [usize; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

/// Alert conditions that hold on one node at one moment
/// (`ops/monitoring/alerts.yml`): the metric and the value it stays below on
/// a network that is well.
const QUIET: [(&str, u64); 7] = [
    ("budlum_finality_stalled", 1),
    ("budlum_finality_lag_checkpoints", 4),
    ("budlum_lock_lag_blocks", 21),
    ("budlum_checkpoints_without_quorum", 3),
    ("budlum_provisional_blocks_recent", 11),
    ("budlum_fallback_blocks_recent", 3),
    ("budlum_state_root_mismatch_total", 1),
];

/// The alarms these steps cause.
#[cfg(test)]
pub(super) const ALARMS: &[&str] = &[STALLED, NO_QUORUM, PROVISIONAL, FALLBACK];
const STALLED: &str = "BudlumFinalityRecoveryThreshold";
const NO_QUORUM: &str = "BudlumCheckpointsWithoutQuorum";
const PROVISIONAL: &str = "BudlumProvisionalBlocks";
const FALLBACK: &str = "BudlumFallbackBlocks";

/// The network steps. Alone, step 7 needs no other, step 8 needs step 7 and
/// step 9 step 6.
pub(super) fn run(
    backend: &mut Backend<'_>,
    wallets: &Wallets,
    only: &[usize],
    verdicts: &mut Vec<Verdict>,
) {
    run_steps(&STEPS, backend, wallets, only, verdicts);
}

/// Run the steps `only` names, or all of them, each followed by the check
/// that every node holds one history. The first failure ends the run.
pub(super) fn run_steps(
    steps: &[(&'static str, Step)],
    backend: &mut Backend<'_>,
    wallets: &Wallets,
    only: &[usize],
    verdicts: &mut Vec<Verdict>,
) {
    for (&(name, step), number) in steps.iter().zip(super::CHAIN_STEPS + 1..) {
        if !only.is_empty() && !only.contains(&number) {
            continue;
        }
        println!(
            "rehearsal: {name}: started after {}s",
            super::elapsed_secs()
        );
        let result = step(backend, wallets)
            .and_then(|detail| one_history(backend).map(|seen| format!("{detail}; {seen}")))
            .map_err(|error| match local(backend) {
                Ok((_, stack)) => format!("{error}; {}", local_metrics_snapshot(stack)),
                Err(_) => error,
            });
        let ok = result.is_ok();
        verdicts.push(Verdict::landed(name, result));
        if !ok {
            return;
        }
    }
}

pub(super) fn local<'b>(
    backend: &'b mut Backend<'_>,
) -> Result<(&'b Path, &'b mut LocalStack), String> {
    match backend {
        Backend::Local { root, stack } => Ok((root, stack)),
        Backend::Compose { .. } => Err("the network steps run on the --local stack".into()),
    }
}

/// `count` in the type the poll helper takes, for a wait of `secs` seconds.
pub(super) fn tries(secs: u64) -> u32 {
    u32::try_from(secs / PAUSE.as_secs()).unwrap_or(u32::MAX)
}

/// The metrics page of the node behind `port`.
pub(super) fn metrics(port: u16) -> Option<String> {
    rpc::request("GET", port, "/metrics", None, Duration::from_secs(5))
        .ok()
        .filter(rpc::Reply::is_success)
        .map(|reply| reply.body)
}

pub(super) fn gauge(port: u16, name: &str) -> Option<u64> {
    metric_u64(&metrics(port)?, name)
}

/// The metrics port of `seat`.
pub(super) fn seat_port(seat: usize) -> Result<u16, String> {
    u16::try_from(seat)
        .map(|seat| LOCAL_VAL_METRICS_BASE + seat)
        .map_err(|_| "seat overflow".into())
}

/// Every running node by name, with its metrics port.
fn running(stack: &LocalStack) -> Result<Vec<(String, u16)>, String> {
    let mut nodes = vec![(RPC_NODE.name.to_string(), RPC_NODE.metrics)];
    if stack.follower.is_some() {
        nodes.push((FOLLOWER.name.to_string(), FOLLOWER.metrics));
    }
    for (slot, seat) in stack.validators.iter().zip(1..) {
        if slot.is_some() {
            nodes.push((format!("validator{seat}"), seat_port(seat)?));
        }
    }
    Ok(nodes)
}

/// The finalized height a node exports and the leading bits of that block's
/// hash.
pub(super) fn finalized_mark(port: u16) -> Option<(u64, u64)> {
    let page = metrics(port)?;
    Some((
        metric_u64(&page, "budlum_finalized_height")?,
        metric_u64(&page, "budlum_finalized_hash_prefix")?,
    ))
}

/// The text of one field of a block or header.
pub(super) fn field(value: &Value, name: &str) -> Option<String> {
    value.get(name).and_then(Value::as_str).map(str::to_string)
}

/// Block `height` as the node on `port` holds it: its hash and state root.
pub(super) fn block_at(port: u16, height: u64) -> Option<(String, String)> {
    let block = call_at(port, "bud_getBlockByNumber", &format!("[{height}]"))?;
    Some((field(&block, "hash")?, field(&block, "stateRoot")?))
}

pub(super) fn finalized_at(port: u16) -> Option<u64> {
    call_at(port, "bud_getStatus", "[]")?
        .get("finalizedHeight")
        .and_then(quantity)
}

pub(super) fn tip_at(port: u16) -> Option<u64> {
    call_at(port, "bud_blockNumber", "[]")
        .as_ref()
        .and_then(quantity)
}

fn intake_digest(port: u16) -> Option<String> {
    field(
        &call_at(port, "bud_getExternalIntakeDigest", "[]")?,
        "digest",
    )
}

/// Every running node finalized the same block, and the two full nodes agree
/// on the state behind it.
pub(super) fn one_history(backend: &mut Backend<'_>) -> Result<String, String> {
    let (_, stack) = local(backend)?;
    let nodes = running(stack)?;
    let mut marks = Vec::new();
    // The nodes are read one after another while the chain moves, so a round
    // in which all of them stand at one checkpoint may take a few looks.
    let agreed = wait_for(tries(300), || {
        marks = nodes
            .iter()
            .map(|(name, port)| (name.clone(), finalized_mark(*port)))
            .collect();
        let first = marks.first().and_then(|(_, mark)| *mark)?;
        marks
            .iter()
            .all(|(_, mark)| *mark == Some(first))
            .then_some(first)
    })
    .ok_or_else(|| {
        format!("the nodes did not finalize one block together within 300 s: {marks:?}")
    })?;
    for (name, port) in &nodes {
        let mismatches = gauge(*port, "budlum_state_root_mismatch_total");
        if mismatches != Some(0) {
            return Err(format!(
                "{name} counts {mismatches:?} state root mismatches"
            ));
        }
    }
    let height = agreed.0;
    let mut detail = format!(
        "{} nodes finalized block {height} as one history",
        nodes.len()
    );
    if stack.follower.is_some() {
        same_state(height)?;
        detail.push_str(", two full nodes agree on its state");
    }
    Ok(detail)
}

/// The two full nodes hold the same block and state root at `height`, the
/// same global header for its checkpoint, and at one tip the same external
/// intake digest.
fn same_state(height: u64) -> Result<(), String> {
    let ours = wait_for(tries(120), || block_at(RPC_PORT, height))
        .ok_or("the RPC node lost its finalized block")?;
    let theirs = wait_for(tries(120), || block_at(FOLLOWER.public, height))
        .ok_or("the follower lost its finalized block")?;
    if ours != theirs {
        return Err(format!(
            "two full nodes hold two blocks at finalized height {height}: {ours:?} and {theirs:?}"
        ));
    }
    let global = |port| {
        let header = call_at(
            port,
            "bud_getGlobalHeader",
            &format!("[{}]", newest_global_header(port, height)?),
        )?;
        Some((
            field(&header, "globalHeight")?,
            field(&header, "hash")?,
            field(&header, "settlementFinalityRoot")?,
        ))
    };
    // A listener whose budget of the minute is spent refuses the question. That
    // is no answer about the header, so it is asked again.
    let answered = |port| {
        wait_for(tries(120), || global(port)).ok_or_else(|| {
            format!("port {port} named no global header below block {height} for 120 s")
        })
    };
    let (ours, theirs) = (answered(RPC_PORT)?, answered(FOLLOWER.public)?);
    if ours != theirs {
        return Err(format!(
            "two full nodes hold two global headers below block {height}: {ours:?} and {theirs:?}"
        ));
    }
    wait_for(60, || {
        let before = (tip_at(RPC_PORT)?, tip_at(FOLLOWER.public)?);
        let digests = (intake_digest(RPC_PORT)?, intake_digest(FOLLOWER.public)?);
        let after = (tip_at(RPC_PORT)?, tip_at(FOLLOWER.public)?);
        (before == after && before.0 == before.1).then_some(digests)
    })
    .ok_or_else(|| "the two full nodes never stood at one tip within 120 s".to_string())
    .and_then(|(ours, theirs)| {
        if ours == theirs {
            Ok(())
        } else {
            Err(format!(
                "two full nodes at one tip hold two intake digests: {ours} and {theirs}"
            ))
        }
    })
}

/// The newest global header whose checkpoint is at or below block `height`,
/// by bisection: global heights are dense from 0. `None` as well when one
/// question went unanswered, since a refusal says nothing about the header.
pub(super) fn newest_global_header(port: u16, height: u64) -> Option<u64> {
    let covered = |at: u64| {
        call_at(port, "bud_getGlobalHeader", &format!("[{at}]")).map(|header| {
            header
                .get("checkpointHeight")
                .and_then(quantity)
                .is_some_and(|checkpoint| checkpoint <= height)
        })
    };
    let (mut low, mut high) = (0u64, height.checked_add(1)?);
    if !covered(low)? {
        return None;
    }
    while high.checked_sub(low)? > 1 {
        let middle = low + (high - low) / 2;
        if covered(middle)? {
            low = middle;
        } else {
            high = middle;
        }
    }
    Some(low)
}

/// Wait until no single-node alert condition of [`QUIET`] holds on any node.
pub(super) fn quiet_again(backend: &mut Backend<'_>, secs: u64) -> Result<(), String> {
    let (_, stack) = local(backend)?;
    let nodes = running(stack)?;
    let mut loud = Vec::new();
    wait_for(tries(secs), || {
        loud.clear();
        for (name, port) in &nodes {
            let page = metrics(*port).unwrap_or_default();
            for (metric, limit) in QUIET {
                let value = metric_u64(&page, metric);
                if value.is_none_or(|value| value >= limit) {
                    loud.push(format!("{name}:{metric}={value:?}"));
                }
            }
        }
        loud.is_empty().then_some(())
    })
    .ok_or_else(|| {
        format!(
            "alert conditions still hold {secs} s later: {}",
            loud.join(", ")
        )
    })
}

/// Where the chain says a transaction stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Standing {
    pub(super) block: u64,
    is_final: bool,
    provisional: bool,
    grade: Option<String>,
}

pub(super) fn standing(hash: &str) -> Option<Standing> {
    let receipt = call("bud_getTransactionReceipt", &format!("[\"{hash}\"]"))?;
    Some(Standing {
        block: receipt.get("blockNumber").and_then(quantity)?,
        is_final: receipt.get("finality").and_then(Value::as_str) == Some("final"),
        provisional: receipt.get("provisional") == Some(&Value::Bool(true)),
        grade: field(&receipt, "grade"),
    })
}

/// The place of a grade in its order; no grade is the lowest.
fn rank(grade: Option<&str>) -> Option<u8> {
    match grade {
        None => Some(0),
        Some("dual") => Some(1),
        Some("dual_family") => Some(2),
        Some("triple") => Some(3),
        Some(FULL_GRADE) => Some(4),
        Some(_) => None,
    }
}

/// Send `amount` from alice to `to`, one transaction after the last one
/// landed, and return its hash.
pub(super) fn send(
    backend: &Backend<'_>,
    wallets: &Wallets,
    to: &str,
    amount: u64,
) -> Result<String, String> {
    let next = nonce(&wallets.alice);
    let output = backend.bud(&[
        "tx",
        "send",
        "--key-file",
        &wallets.alice_file,
        "--to",
        to,
        "--amount",
        &amount.to_string(),
        "--fee",
        &fee_for(amount).to_string(),
        "--nonce",
        &next.to_string(),
    ])?;
    let hash = signed_tx_hash(&output).ok_or("tx send printed no hash")?;
    wait_for(60, || (nonce(&wallets.alice) > next).then_some(()))
        .ok_or("a transfer did not land within 120 s")?;
    Ok(hash)
}

/// A fee every transfer of `amount` pays with: the chain asks for a share of
/// the amount (`transfer_fee_ppm`, 200 at genesis) and one base fee.
pub(super) const fn fee_for(amount: u64) -> u64 {
    amount / 1_000 + 1_000
}

/// A transfer whose finality a step watches.
pub(super) fn probe(backend: &Backend<'_>, wallets: &Wallets) -> Result<String, String> {
    send(backend, wallets, &wallets.bob, 1_000)
}

impl LocalStack {
    pub(super) fn start_follower(&mut self, root: &Path) -> Result<(), String> {
        let child = self.spawn_full_node(root, &FOLLOWER)?;
        self.follower = Some(child);
        Ok(())
    }

    /// Kill the second full node, as a power cut would.
    pub(super) fn kill_follower(&mut self) {
        if let Some(mut child) = self.follower.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// Stop the process a step started under `name`.
    pub(super) fn dismiss(&mut self, name: &str) {
        if let Some(mut child) = self.guests.remove(name) {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// Start what runs `domain`: one process carries its blocks and signs
    /// with the first key file, and every other key file has a process of its
    /// own.
    pub(super) fn start_producer(&mut self, root: &Path, domain: Produced) -> Result<(), String> {
        let mut children = Vec::new();
        for place in 0..domain.records.len().max(1) {
            children.push(self.spawn_producer(root, domain, place)?);
        }
        self.producers.insert(domain.id, children);
        Ok(())
    }

    /// Process `place` of `domain`; the first one carries.
    fn spawn_producer(&self, root: &Path, domain: Produced, place: usize) -> Result<Child, String> {
        let id = domain.id;
        let path = self.work_dir.join(format!("logs/producer{id}.log"));
        let log = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        let err = log
            .try_clone()
            .map_err(|e| format!("cannot clone {}: {e}", path.display()))?;
        let hub = if self.follower.is_some() {
            FOLLOWER.public
        } else {
            RPC_PORT
        };
        let mut command = Command::new(self.bin_dir.join("budlum-domain-producer"));
        command
            .arg(format!("--follow={id}"))
            .arg(format!("--signing-chain-id={CHAIN_ID}"))
            .arg(format!("--rpc-url=http://127.0.0.1:{hub}"));
        if place == 0 {
            command
                .arg("--key-file")
                .arg(self.ceremony_dir.join(format!("{}.key", carrier(id))));
        }
        if let Some(record) = domain.records.get(place) {
            let shares = self.work_dir.join(format!("domain{id}"));
            fs::create_dir_all(&shares)
                .map_err(|e| format!("cannot create {}: {e}", shares.display()))?;
            for record in domain.records {
                command
                    .arg("--quorum-record")
                    .arg(self.ceremony_dir.join(format!("{record}.json")));
            }
            command
                .arg("--quorum-keys")
                .arg(self.ceremony_dir.join(format!("{record}.keys")))
                .arg("--work-dir")
                .arg(shares);
        }
        command
            .env("BUD_WALLET_PASSWORD", WALLET_PASSWORD)
            .env("BUDLUM_KEY_PASSWORD", WALLET_PASSWORD)
            .current_dir(root)
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(err))
            .spawn()
            .map_err(|e| format!("cannot spawn the producer of domain {id}: {e}"))
    }

    pub(super) fn stop_producer(&mut self, domain: u32) {
        for mut child in self.producers.remove(&domain).unwrap_or_default() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// Restart `seats` with the keys of `lanes`.
    fn relane(&mut self, root: &Path, seats: &[usize], lanes: Lanes) -> Result<(), String> {
        for seat in seats {
            self.stop_seat(*seat)?;
        }
        for seat in seats {
            self.spawn_seat(root, *seat, lanes)?;
        }
        self.wait_until_ready(seats)
    }
}

/// The wallet that carries the blocks of `domain`.
pub(super) fn carrier(domain: u32) -> String {
    format!("echo{domain}")
}

/// The follower reached the tip the RPC node had when this was called.
pub(super) fn follower_caught_up(secs: u64) -> Result<u64, String> {
    let target = tip();
    let mut seen = 0;
    wait_for(tries(secs), || {
        seen = tip_at(FOLLOWER.public).unwrap_or(0);
        (seen >= target).then_some(seen)
    })
    .ok_or_else(|| format!("the follower stood at {seen} of {target} blocks after {secs} s"))
}

fn fresh_sync(backend: &mut Backend<'_>, _: &Wallets) -> Result<String, String> {
    let (root, stack) = local(backend)?;
    stack.start_follower(root)?;
    // The first run is cut as soon as it holds a part of the chain: what is
    // left on disk has to be a state the next run goes on from.
    let cut = wait_for(tries(120), || {
        tip_at(FOLLOWER.public).filter(|height| *height > 0)
    })
    .ok_or("the new node took no block within 120 s")?;
    stack.kill_follower();
    let started = Instant::now();
    stack.start_follower(root)?;
    let height = follower_caught_up(600)?;
    let secs = started.elapsed().as_secs();
    let finality = wait_for(60, || {
        finalized_at(FOLLOWER.public).filter(|height| *height > 0)
    })
    .ok_or("the new node finalized nothing within 120 s of its last block")?;
    Ok(format!(
        "killed at block {cut}, then at block {height} (finalized {finality}) after {secs} s"
    ))
}

pub(super) fn echoes(backend: &mut Backend<'_>, wallets: &Wallets) -> Result<String, String> {
    // Each domain's carrier pays for its blocks out of its own account.
    let share = balance(&wallets.alice) / 10;
    for domain in ECHO_DOMAINS {
        let file = backend.wallet_path(&carrier(domain.id));
        let address = wallet(backend, &file)?;
        send(backend, wallets, &address, share)?;
    }
    let (root, stack) = local(backend)?;
    for domain in ECHO_DOMAINS {
        stack.start_producer(root, domain)?;
    }
    let hash = probe(backend, wallets)?;
    let started = Instant::now();
    let mut path: Vec<(String, u64)> = Vec::new();
    let mut fell = None;
    let risen = wait_for(tries(600), || {
        let now = standing(&hash)?.grade;
        let last = path.last().map(|(grade, _)| grade.clone());
        if now != last {
            let (Some(new), Some(old)) = (rank(now.as_deref()), rank(last.as_deref())) else {
                fell = Some(format!("the receipt names an unknown grade {now:?}"));
                return Some(());
            };
            if new < old {
                fell = Some(format!("the grade fell from {last:?} to {now:?}"));
                return Some(());
            }
            path.push((now.clone().unwrap_or_default(), started.elapsed().as_secs()));
        }
        (now.as_deref() == Some(FULL_GRADE)).then_some(())
    });
    if let Some(fell) = fell {
        return Err(fell);
    }
    let path: Vec<String> = path
        .iter()
        .map(|(grade, secs)| format!("{grade} at {secs} s"))
        .collect();
    risen.ok_or_else(|| {
        format!(
            "the transfer did not reach {FULL_GRADE} within 600 s ({}); {}",
            path.join(", "),
            producer_words(backend)
        )
    })?;
    let mut heights = BTreeMap::new();
    let grown = wait_for(tries(300), || {
        for Produced { id: domain, .. } in ECHO_DOMAINS {
            let height = call("bud_getDomainInfo", &format!("[{domain}]"))
                .as_ref()
                .and_then(|info| info.get("lastCommittedHeight"))
                .and_then(quantity)?;
            heights.insert(domain, height);
        }
        heights.values().all(|height| *height >= 2).then_some(())
    });
    if grown.is_none() {
        return Err(format!(
            "an echo domain stood still, heights {heights:?}; {}",
            producer_words(backend)
        ));
    }
    let counted = gauge(RPC_NODE.metrics, "budlum_echo_domains_in_window");
    if counted != Some(3) {
        return Err(format!(
            "three domains echo and the gauge counts {counted:?}"
        ));
    }
    // Nothing went wrong up to here, so no operator was called.
    let heard = alarms::heard()?;
    if !heard.is_empty() {
        return Err(format!("a network that is well rang {heard:?}"));
    }
    Ok(format!(
        "a transfer went {}; domain heights {heights:?}; no alarm rang",
        path.join(", ")
    ))
}

/// The end of every producer's log.
fn producer_words(backend: &mut Backend<'_>) -> String {
    let Ok((_, stack)) = local(backend) else {
        return String::new();
    };
    ECHO_DOMAINS
        .iter()
        .map(|Produced { id: domain, .. }| {
            let path = stack.work_dir.join(format!("logs/producer{domain}.log"));
            format!("producer {domain} ends:\n{}", log_tail(&path, 5))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Wait for a probe transfer to reach a checkpoint and read its grade once
/// `settled` accepts it.
pub(super) fn graded(
    backend: &Backend<'_>,
    wallets: &Wallets,
    secs: u64,
    settled: impl Fn(&str) -> bool,
) -> Result<String, String> {
    let hash = probe(backend, wallets)?;
    let mut last = None;
    wait_for(tries(secs), || {
        last = standing(&hash)?.grade;
        last.clone().filter(|grade| settled(grade))
    })
    .ok_or_else(|| format!("a transfer stood at grade {last:?} after {secs} s"))
}

fn echo_loss(backend: &mut Backend<'_>, wallets: &Wallets) -> Result<String, String> {
    let (_, stack) = local(backend)?;
    stack.stop_producer(ECHO_POA.id);
    let before = finalized();
    // Eight checkpoints after its last echo the domain no longer counts.
    let started = Instant::now();
    wait_for(tries(300), || {
        gauge(RPC_NODE.metrics, "budlum_echo_domains_in_window").filter(|domains| *domains == 2)
    })
    .ok_or("the stopped domain still counts as echoing after 300 s")?;
    let left_after = started.elapsed().as_secs();
    let after = finalized();
    if after < before.saturating_add(8 * CHECKPOINT_BLOCKS) {
        return Err(format!(
            "finality went only from {before} to {after} without the domain"
        ));
    }
    let lower = graded(backend, wallets, 300, |grade| grade == "triple")?;
    let (root, stack) = local(backend)?;
    stack.start_producer(root, ECHO_POA)?;
    let full = graded(backend, wallets, 600, |grade| grade == FULL_GRADE)?;
    wait_for(tries(120), || {
        gauge(RPC_NODE.metrics, "budlum_echo_domains_in_window").filter(|domains| *domains == 3)
    })
    .ok_or("the returned domain does not count as echoing")?;
    Ok(format!(
        "finalized {before} -> {after} without domain {}, which left the gauge after \
         {left_after} s; new blocks reached {lower}, and {full} once it was back",
        ECHO_POA.id
    ))
}

fn crashes(backend: &mut Backend<'_>, _: &Wallets) -> Result<String, String> {
    let (root, stack) = local(backend)?;
    let mut kills = Vec::new();
    for pause in [1, 3, 7] {
        let height = finalized_at(FOLLOWER.public).ok_or("the follower names no finality")?;
        let held = block_at(FOLLOWER.public, height).ok_or("the follower lost its block")?;
        // Each cut falls at another point of a block's work.
        std::thread::sleep(Duration::from_secs(pause));
        stack.kill_follower();
        stack.start_follower(root)?;
        follower_caught_up(300)?;
        let again = wait_for(tries(120), || {
            finalized_at(FOLLOWER.public).filter(|now| *now >= height)
        })
        .ok_or_else(|| format!("after a kill the follower does not reach finality {height}"))?;
        if block_at(FOLLOWER.public, height).as_ref() != Some(&held) {
            return Err(format!(
                "after a kill the follower holds another block at finalized height {height}"
            ));
        }
        kills.push(format!("{height} -> {again}"));
    }
    let restored = restore_follower(root, stack)?;
    Ok(format!(
        "three kills, finality {}; {restored}",
        kills.join(", ")
    ))
}

/// Back up the follower's database, restore it into a new one, and go on
/// from there.
fn restore_follower(root: &Path, stack: &mut LocalStack) -> Result<String, String> {
    stack.kill_follower();
    let home = stack.work_dir.join(FOLLOWER.name);
    let backup = back_up(root, stack, &home)?;
    restore(root, stack, &home, &backup)?;
    stack.start_follower(root)?;
    let height = follower_caught_up(300)?;
    Ok(format!(
        "a restored backup passed its audit and caught up at block {height}"
    ))
}

/// Back up the database of the stopped node in `home`.
pub(super) fn back_up(root: &Path, stack: &LocalStack, home: &Path) -> Result<PathBuf, String> {
    let db = home.join("db").display().to_string();
    let backups = home.join("backups");
    let from = std::time::SystemTime::now();
    stack.run_bin(
        root,
        "budlum-core",
        &[
            "--db-path",
            &db,
            "--backup-dir",
            &backups.display().to_string(),
            "--backup-now",
        ],
    )?;
    let backup = backup_drill::newest_backup(&backups)?;
    backup_drill::ensure_fresh(&backup, from)?;
    Ok(backup)
}

/// Put `backup` in the place of the database of the stopped node in `home`,
/// and check it.
pub(super) fn restore(
    root: &Path,
    stack: &LocalStack,
    home: &Path,
    backup: &Path,
) -> Result<(), String> {
    let db = home.join("db").display().to_string();
    let before = home.join("db-before");
    fs::rename(home.join("db"), &before)
        .map_err(|e| format!("cannot set the old database aside: {e}"))?;
    stack.run_bin(
        root,
        "budlum-core",
        &[
            "--db-path",
            &db,
            "--restore-backup",
            &backup.display().to_string(),
        ],
    )?;
    let audit = stack.run_bin(root, "budlum-core", &["--db-path", &db, "--check-db"])?;
    backup_drill::integrity_line(&audit).map(|_| ())
}

/// The finalized height of every seat in `seats`.
fn seat_finality(seats: &[usize]) -> Result<Vec<u64>, String> {
    seats
        .iter()
        .map(|&seat| {
            gauge(seat_port(seat)?, "budlum_finalized_height")
                .ok_or_else(|| format!("validator{seat} exports no finalized height"))
        })
        .collect()
}

/// Every seat in `seats` finalized at least `height`; the seconds it took.
fn seats_reach(seats: &[usize], height: u64, secs: u64) -> Result<u64, String> {
    let started = Instant::now();
    let mut seen = Vec::new();
    wait_for(tries(secs), || {
        seen = seat_finality(seats).unwrap_or_default();
        (seen.len() == seats.len() && seen.iter().all(|now| *now >= height)).then_some(())
    })
    .ok_or_else(|| format!("seats {seats:?} finalized {seen:?}, not {height}, within {secs} s"))?;
    Ok(started.elapsed().as_secs())
}

fn links(stack: &LocalStack) -> Result<&super::links::Links, String> {
    stack
        .links
        .as_ref()
        .ok_or_else(|| "this stack has no links to cut".into())
}

fn minority_split(backend: &mut Backend<'_>, _: &Wallets) -> Result<String, String> {
    const APART: [usize; 2] = [7, 8];
    let (_, stack) = local(backend)?;
    let cut_at = finalized();
    links(stack)?.split(&APART);
    let target = cut_at.saturating_add(6 * CHECKPOINT_BLOCKS);
    let mut moved = cut_at;
    let went_on = wait_for(tries(400), || {
        moved = finalized();
        (moved >= target).then_some(moved)
    });
    let left = seat_finality(&APART);
    // The link comes back whatever was seen: a later step needs the network.
    links(stack)?.heal();
    let went_on = went_on.ok_or_else(|| {
        format!("six of eight seats finalized {cut_at} -> {moved}, not {target}, within 400 s")
    })?;
    let left = left?;
    // One checkpoint may have been on its way when the link was cut.
    if let Some(ahead) = left
        .iter()
        .find(|height| **height > cut_at.saturating_add(2 * CHECKPOINT_BLOCKS))
    {
        return Err(format!(
            "two seats of eight finalized {ahead} by themselves, cut off at {cut_at}"
        ));
    }
    let secs = seats_reach(&APART, went_on, 400)?;
    quiet_again(backend, 600)?;
    Ok(format!(
        "six seats finalized {cut_at} -> {went_on}, the two apart stood at {left:?} and caught up \
         {secs} s after the link was back"
    ))
}

fn even_split(backend: &mut Backend<'_>, _: &Wallets) -> Result<String, String> {
    let (_, stack) = local(backend)?;
    let all: Vec<usize> = (1..=stack.seats).collect();
    let half: Vec<usize> = (1..=stack.seats / 2).collect();
    links(stack)?.split(&half);
    // What was on its way at the cut may still land.
    std::thread::sleep(Duration::from_secs(30));
    let stood = seat_finality(&all);
    std::thread::sleep(Duration::from_secs(90));
    let still = seat_finality(&all);
    links(stack)?.heal();
    let (stood, still) = (stood?, still?);
    if stood != still {
        return Err(format!(
            "half of the seats finalized alone: {stood:?} -> {still:?}"
        ));
    }
    let highest = still.iter().copied().max().unwrap_or(0);
    let secs = seats_reach(&all, highest.saturating_add(4 * CHECKPOINT_BLOCKS), 600)?;
    quiet_again(backend, 600)?;
    Ok(format!(
        "no seat finalized for 90 s of the split ({still:?}); all of them were four checkpoints \
         further {secs} s after the link was back"
    ))
}

/// A lane that loses signers in a drill.
struct LaneLoss {
    /// The seats that lose their key of the lane.
    seats: &'static [usize],
    /// What those seats still sign for.
    left: Lanes,
    /// What an operator has to hear before the keys come back.
    alarms: &'static [&'static str],
}

/// Take a lane's keys from the seats of `loss`, watch the chain, and give
/// them back. `sign` says once the chain shows what the drill waits for, and
/// `watch` what the blocks of that time look like.
fn lane_loss(
    backend: &mut Backend<'_>,
    wallets: &Wallets,
    loss: &LaneLoss,
    sign: impl Fn(u64) -> Option<String>,
    watch: impl Fn(&Standing) -> Result<String, String>,
) -> Result<String, String> {
    // What an earlier drill rang has to be over, or this one proves nothing.
    // The alarm of a split that healed looks back 15 minutes.
    alarms::silent(&[], 1_200)?;
    let (root, stack) = local(backend)?;
    stack.relane(root, loss.seats, loss.left)?;
    let sent = probe(backend, wallets);
    let before = finalized();
    let from = tip();
    let started = Instant::now();
    let shown = wait_for(tries(900), || sign(from));
    let heard = alarms::ringing_all(loss.alarms, 900);
    let after = finalized();
    let to = tip();
    let seen = sent.as_ref().ok().and_then(|hash| standing(hash));
    let secs = started.elapsed().as_secs();
    let looked = seen.as_ref().map(&watch);
    // The keys come back whatever was seen: a later step needs the lane.
    let back = Instant::now();
    let (root, stack) = local(backend)?;
    stack.relane(root, loss.seats, Lanes::Both)?;
    let hash = sent?;
    let shown = shown.ok_or_else(|| {
        format!("the chain does not show the loss after {secs} s; tip {from} -> {to}")
    })?;
    let heard = heard?;
    if after != before {
        return Err(format!(
            "without the quorum the chain finalized {before} -> {after}"
        ));
    }
    if to <= from {
        return Err(format!("without the quorum the tip stood at {from}"));
    }
    let seen = seen.ok_or("the transfer sent without the quorum has no receipt")?;
    if seen.is_final {
        return Err(format!(
            "a transfer without the quorum reads final: {seen:?}"
        ));
    }
    let blocks = looked.ok_or("nothing was looked at")??;
    wait_for(tries(600), || {
        standing(&hash).filter(|now| now.is_final && now.block == seen.block)
    })
    .ok_or("the transfer is not final 600 s after the keys were back")?;
    // The restart of the seats is part of it: finality may return with the
    // last but one of them.
    let back = back.elapsed().as_secs();
    quiet_again(backend, 900)?;
    Ok(format!(
        "tip {from} -> {to} in {secs} s with finality at {before}; {shown}; {blocks}; {heard}; the \
         same transfer was final {back} s after the seats were restarted with their keys"
    ))
}

/// Three checkpoints in a row closed without a certificate.
fn no_quorum(_: u64) -> Option<String> {
    gauge(RPC_NODE.metrics, "budlum_checkpoints_without_quorum")
        .filter(|missed| *missed >= 3)
        .map(|missed| format!("{missed} checkpoints without a certificate"))
}

/// The members left of either lane still lock the blocks. A block goes
/// without a lock when its three lock leaders are all among the lost seats:
/// one in 56 of them.
fn blocks_are_locked(_: &Standing) -> Result<String, String> {
    let recent = gauge(RPC_NODE.metrics, "budlum_provisional_blocks_recent")
        .ok_or("the RPC node exports no provisional blocks")?;
    if recent > 10 {
        return Err(format!(
            "{recent} of the last 100 blocks have no lane B lock, with five of eight members there"
        ));
    }
    Ok(format!("{recent} of the last 100 blocks without a lock"))
}

fn lane_b_loss(backend: &mut Backend<'_>, wallets: &Wallets) -> Result<String, String> {
    let loss = LaneLoss {
        seats: &LOST_SEATS,
        left: Lanes::Stake,
        alarms: &[NO_QUORUM, STALLED],
    };
    lane_loss(backend, wallets, &loss, no_quorum, blocks_are_locked)
}

fn lane_a_loss(backend: &mut Backend<'_>, wallets: &Wallets) -> Result<String, String> {
    let loss = LaneLoss {
        seats: &LOST_SEATS,
        left: Lanes::Work,
        alarms: &[NO_QUORUM, STALLED],
    };
    lane_loss(backend, wallets, &loss, no_quorum, blocks_are_locked)
}

/// Nobody is left to lock a block: every block is provisional.
fn lane_b_gone(backend: &mut Backend<'_>, wallets: &Wallets) -> Result<String, String> {
    let loss = LaneLoss {
        seats: &ALL_SEATS,
        left: Lanes::Stake,
        alarms: &[PROVISIONAL],
    };
    let sign = |_| {
        gauge(RPC_NODE.metrics, "budlum_provisional_blocks_recent")
            .filter(|recent| *recent > 10)
            .map(|recent| format!("{recent} of the last 100 blocks provisional"))
    };
    lane_loss(backend, wallets, &loss, sign, |seen| {
        if seen.provisional {
            Ok("the transfer reads provisional".into())
        } else {
            Err(format!("a block nobody could lock is not marked: {seen:?}"))
        }
    })
}

/// Nobody is left to propose: the lock leaders do, a minute after the last
/// block.
fn lane_a_gone(backend: &mut Backend<'_>, wallets: &Wallets) -> Result<String, String> {
    let loss = LaneLoss {
        seats: &ALL_SEATS,
        left: Lanes::Work,
        alarms: &[FALLBACK],
    };
    let sign = |_| {
        gauge(RPC_NODE.metrics, "budlum_fallback_blocks_recent")
            .filter(|recent| *recent >= 3)
            .map(|recent| format!("{recent} blocks proposed by lock leaders"))
    };
    lane_loss(backend, wallets, &loss, sign, |seen| {
        if seen.provisional {
            Err(format!(
                "lane B is whole and the block of a lock leader is provisional: {seen:?}"
            ))
        } else {
            Ok("the transfer went into a block of a lock leader".into())
        }
    })
}

fn listener_load(_: &mut Backend<'_>, _: &Wallets) -> Result<String, String> {
    const CALLERS: u64 = 16;
    let each = TESTNET_RPC_RATE_LIMIT_PER_MINUTE * 3 / CALLERS;
    // The budget of the minute may be partly spent by the other clients.
    let from = gauge(RPC_NODE.metrics, "budlum_chain_height").unwrap_or(0);
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"bud_getStatus","params":[]}"#;
    let started = Instant::now();
    let answers: Vec<Result<u16, String>> = std::thread::scope(|scope| {
        let callers: Vec<_> = (0..CALLERS)
            .map(|_| {
                scope.spawn(move || {
                    (0..each)
                        .map(|_| {
                            rpc::request("POST", RPC_PORT, "/", Some(body), Duration::from_secs(10))
                                .map(|reply| reply.status)
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        callers
            .into_iter()
            .flat_map(|caller| caller.join().unwrap_or_default())
            .collect()
    });
    let secs = started.elapsed().as_secs_f64();
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    for answer in &answers {
        let key = match answer {
            Ok(status) => status.to_string(),
            Err(_) => "no answer".to_string(),
        };
        *counts.entry(key).or_default() += 1;
    }
    let expected = CALLERS * each;
    let known = counts.get("200").copied().unwrap_or(0) + counts.get("429").copied().unwrap_or(0);
    if known != expected || !counts.contains_key("429") {
        return Err(format!(
            "{expected} requests over a budget of {TESTNET_RPC_RATE_LIMIT_PER_MINUTE} per minute \
             were answered {counts:?}"
        ));
    }
    // The budget is per minute; the listener has to serve again after it.
    wait_for(tries(120), || call("bud_getStatus", "[]"))
        .ok_or("the public listener does not serve 120 s after the load")?;
    let to = wait_for(tries(60), || {
        gauge(RPC_NODE.metrics, "budlum_chain_height").filter(|height| *height > from)
    })
    .ok_or("the chain stood still under the load")?;
    for (name, port) in [("faucet", FAUCET_PORT), ("indexer", INDEXER_PORT)] {
        wait_for(tries(60), || {
            rpc::request("GET", port, "/health", None, Duration::from_secs(5))
                .ok()
                .filter(rpc::Reply::is_success)
        })
        .ok_or_else(|| format!("the {name} did not survive the load"))?;
    }
    Ok(format!(
        "{expected} requests in {secs:.1} s were answered {counts:?}; tip {from} -> {to}"
    ))
}

pub(super) fn exported_proof(backend: &mut Backend<'_>, _: &Wallets) -> Result<String, String> {
    let (root, stack) = local(backend)?;
    let genesis = stack
        .ceremony_dir
        .join("genesis.json")
        .display()
        .to_string();
    let file = stack.work_dir.join("proof.json");
    let path = file.display().to_string();
    let rpc_url = format!("http://127.0.0.1:{RPC_PORT}");
    let said = stack.run_bin(
        root,
        "budlum-light",
        &[
            "export",
            "--rpc",
            &rpc_url,
            "--genesis",
            &genesis,
            "--out",
            &path,
        ],
    )?;
    let exported = line_value(&said, "EXPORTED ").ok_or("budlum-light export named no height")?;
    let verify = |file: &str| {
        stack.run_bin(
            root,
            "budlum-light",
            &["verify", "--export", file, "--genesis", &genesis],
        )
    };
    let verified = line_value(&verify(&path)?, "EXPORT VERIFIED ")
        .ok_or("budlum-light verify named no height")?;
    if verified != exported {
        return Err(format!("exported `{exported}` and verified `{verified}`"));
    }
    let bytes = fs::read(&file).map_err(|e| format!("cannot read {path}: {e}"))?;
    let changed = stack.work_dir.join("proof-changed.json");
    let changed_path = changed.display().to_string();
    for part in 1..=8 {
        let at = bytes.len() / 9 * part;
        let mut copy = bytes.clone();
        let Some(byte) = copy.get_mut(at) else {
            return Err("the export is empty".into());
        };
        *byte ^= 1;
        fs::write(&changed, &copy).map_err(|e| format!("cannot write {changed_path}: {e}"))?;
        if verify(&changed_path).is_ok() {
            return Err(format!(
                "an export with byte {at} of {} changed still verifies",
                bytes.len()
            ));
        }
    }
    Ok(format!(
        "{} bytes verify as `{verified}`, and none of eight files with one changed byte does",
        bytes.len()
    ))
}

fn same_genesis(backend: &mut Backend<'_>, _: &Wallets) -> Result<String, String> {
    let (root, stack) = local(backend)?;
    let first = stack.ceremony_dir.join("genesis.json");
    let again = stack.work_dir.join("genesis-again.json");
    let again_path = again.display().to_string();
    let mut args: Vec<&str> = stack.genesis_args.iter().map(String::as_str).collect();
    args.extend(["--out", &again_path]);
    let said = stack.run_bin(root, "bud", &args)?;
    let hash = line_value(&said, "genesis hash: ").ok_or("genesis assemble printed no hash")?;
    let read =
        |path: &Path| fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()));
    if read(&first)? != read(&again)? {
        return Err("one ceremony assembled two genesis files".into());
    }
    let (block, _) = block_at(RPC_PORT, 0).ok_or("the chain serves no block 0")?;
    if block.trim_start_matches("0x") != hash.trim_start_matches("0x") {
        return Err(format!(
            "the ceremony named genesis {hash} and block 0 of the chain is {block}"
        ));
    }
    let published = published_ceremony(root, stack)?;
    Ok(format!(
        "the same bytes, and block 0 is {hash}; {CEREMONY_WRAPPER} published genesis \
         {published} from the same records, a node starts from it, and a second call left it alone"
    ))
}

/// Run the ceremony wrapper over the public records of this rehearsal, start
/// a node from what it published, and run it again. Returns the genesis hash.
fn published_ceremony(root: &Path, stack: &mut LocalStack) -> Result<String, String> {
    let home = stack.work_dir.join(CEREMONY_NODE.name);
    fs::create_dir_all(&home).map_err(|e| format!("cannot create {}: {e}", home.display()))?;
    let args = wrapper_args(&stack.genesis_args, &home.join("published"));
    let bud = stack.bin_dir.join("bud");
    let run = || {
        let out = Command::new("python3")
            .arg(CEREMONY_WRAPPER)
            .args(&args)
            .env("BUD_BIN", &bud)
            .current_dir(root)
            .output()
            .map_err(|e| format!("cannot run {CEREMONY_WRAPPER}: {e}"))?;
        let said = String::from_utf8_lossy(&out.stdout).into_owned();
        if out.status.success() {
            Ok(said)
        } else {
            Err(format!(
                "{CEREMONY_WRAPPER} failed: {said}{}",
                String::from_utf8_lossy(&out.stderr)
            ))
        }
    };
    let said = run()?;
    let hash = line_value(&said, "genesis hash: ").ok_or("the wrapper named no genesis hash")?;
    let node = stack.spawn_full_node(root, &CEREMONY_NODE)?;
    let block = block_at(CEREMONY_NODE.public, 0);
    stack.guests.insert(CEREMONY_NODE.name.into(), node);
    stack.dismiss(CEREMONY_NODE.name);
    let (block, _) = block.ok_or("the node of the published genesis serves no block 0")?;
    if block.trim_start_matches("0x") != hash.trim_start_matches("0x") {
        return Err(format!(
            "the wrapper named genesis {hash} and a node of its file has block 0 {block}"
        ));
    }
    let again = run()?;
    if !again.contains("existing rehearsal genesis verified") {
        return Err(format!(
            "a second call of the wrapper did not keep the ceremony: {again}"
        ));
    }
    Ok(hash)
}

/// The wrapper's arguments for the records an `assemble` call names.
fn wrapper_args(assemble: &[String], published: &Path) -> Vec<String> {
    let mut operators = String::new();
    let mut rest = Vec::new();
    for pair in assemble.windows(2) {
        match pair[0].as_str() {
            "--operators" => operators.clone_from(&pair[1]),
            "--work-members"
            | "--echo-domain-record"
            | "--heir-ledger"
            | "--heir-period"
            | "--heir-committee" => rest.extend_from_slice(pair),
            _ => {}
        }
    }
    let mut args = vec![operators, published.display().to_string()];
    args.append(&mut rest);
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grades_rank_in_the_order_the_chain_gives_them() {
        let order = [
            None,
            Some("dual"),
            Some("dual_family"),
            Some("triple"),
            Some("triple_family"),
        ];
        let ranks: Vec<Option<u8>> = order.iter().map(|grade| rank(*grade)).collect();
        assert!(ranks.iter().all(Option::is_some));
        assert!(ranks.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(rank(Some("best")), None);
    }

    #[test]
    fn every_quiet_condition_is_an_alert_the_operators_have() {
        let alerts = include_str!("../../../ops/monitoring/alerts.yml");
        for (metric, limit) in QUIET {
            let last_quiet = limit - 1;
            let at_least = format!("expr: {metric} >= {limit}");
            let above = format!("expr: {metric} > {last_quiet}");
            let grown = format!("expr: increase({metric}[5m]) > {last_quiet}");
            assert!(
                [at_least, above, grown]
                    .iter()
                    .any(|expr| alerts.contains(expr.as_str())),
                "{metric} below {limit} is not what an alert reads"
            );
        }
    }

    #[test]
    fn the_wrapper_is_given_every_record_and_the_heir_of_an_assemble_call() {
        let call = super::super::genesis_args(Path::new("c"), 1, "aa", "bb", "cc");
        let args = wrapper_args(&call, Path::new("out"));
        assert_eq!(args[..2], ["c/operators".to_string(), "out".into()]);
        let count = |flag: &str| args.iter().filter(|arg| *arg == flag).count();
        assert_eq!(count("--work-members"), 1);
        assert_eq!(
            count("--echo-domain-record"),
            call.iter().filter(|a| *a == "--echo-domain-record").count()
        );
        assert!(count("--echo-domain-record") > 1);
        for flag in ["--heir-ledger", "--heir-period", "--heir-committee"] {
            assert_eq!(count(flag), 1, "{flag}");
        }
        assert_eq!(count("--timestamp-ms") + count("--community"), 0);
    }

    #[test]
    fn the_steps_are_numbered_after_the_chain_steps() {
        for ((name, _), number) in STEPS.iter().zip(super::super::CHAIN_STEPS + 1..) {
            assert!(name.starts_with(&format!("{number}. ")), "{name}");
        }
    }
}
