//! The long run of the local rehearsal (`--local --soak`).
//!
//! The echo domains run, a payment goes out every five minutes, and a
//! thousand checkpoints in a row have to be final: about four and a half
//! hours. Nothing is broken on purpose, so no alarm may ring. The run
//! measures what a short one cannot: how often a leader round passes without
//! a block, how far the locks stay behind, how fast the one-time keys are
//! used up, whether the memory and the databases of the nodes grow evenly,
//! and the deep locks with their bridges. Last, a client that trusts the
//! genesis alone follows the whole run.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use super::doors::work_member;
use super::machine::node_memory;
use super::network::{
    echoes, exported_proof, field, gauge, local, newest_global_header, probe, run_steps, seat_port,
    Step,
};
use super::{alarms, call, quantity, Backend, Verdict, Wallets, PAUSE, RPC_NODE};
use crate::json::Value;

pub(super) const STEPS: [(&str, Step); 3] = [
    ("6. echo domains raise the grade", echoes),
    ("7. a thousand checkpoints in a row", long_run),
    ("8. a proof from the genesis on", exported_proof),
];

/// The checkpoints in a row that have to be final.
const CHECKPOINTS: u64 = 1_000;
/// Blocks between two checkpoints of the testnet profile.
const CHECKPOINT_BLOCKS: u64 = 5;
/// Blocks between two deep locks of the testnet profile.
const DEEP_LOCK_BLOCKS: u64 = 1_200;
/// Blocks after its height within which a deep lock has to be on the chain.
const DEEP_LOCK_WAIT: u64 = 100;
/// How long the chain may take to its next final checkpoint.
const PATIENCE: Duration = Duration::from_mins(5);
/// Between two looks at the gauges, and between two payments.
const SAMPLE: Duration = Duration::from_mins(1);
const PAYMENT: Duration = Duration::from_mins(5);
/// The shares of the run after which the nodes are measured, in percent. The
/// caches of a node are full before the first one.
const MARKS: [u64; 3] = [40, 70, 100];
/// What a node may grow by from one mark to the next without a question: one
/// flush of its database, or an allocator that keeps a freed page.
const SLACK_KIB: u64 = 64 * 1024;

/// The long run, and the check after every step that all nodes hold one
/// history.
pub(super) fn run(backend: &mut Backend<'_>, wallets: &Wallets, verdicts: &mut Vec<Verdict>) {
    run_steps(&STEPS, backend, wallets, &[], verdicts);
}

/// The memory and the database of every node, in KiB.
type Sizes = BTreeMap<String, (u64, u64)>;

/// What the gauges said over the run.
#[derive(Debug, Default)]
struct Gauges {
    samples: u64,
    /// Leader rounds that passed without a block, in 100 blocks.
    skipped: u64,
    lock_lag: u64,
    lock_lag_max: u64,
}

/// A deep lock as the chain holds it, and the committee that has to sign the
/// bridge to the next one.
#[derive(Debug)]
struct DeepLock {
    height: u64,
    digest: String,
    committee: BTreeMap<String, u128>,
}

/// Hex without its prefix.
fn bare(text: &str) -> &str {
    text.trim_start_matches("0x")
}

fn global_header(number: u64) -> Option<Value> {
    call("bud_getGlobalHeader", &format!("[{number}]"))
        .filter(|header| header.get("checkpointHeight").is_some())
}

fn checkpoint_of(header: &Value) -> Result<u64, String> {
    header
        .get("checkpointHeight")
        .and_then(quantity)
        .ok_or_else(|| format!("a global header names no checkpoint: {header}"))
}

/// Whether a block of the chain carries the certificate of both lanes for
/// `checkpoint`. The chain commits a global header once the validators' own
/// certificate is there, and that one alone survives no broken signature
/// family.
fn certified(checkpoint: u64) -> Result<(), String> {
    let carried = |height: u64| {
        let block = call("bud_getBlockByNumber", &format!("[{height}]"))?;
        block.get("ldfCertificate")?.get("checkpoint")?.as_u64()
    };
    let window = checkpoint + 1..=checkpoint + 2 * CHECKPOINT_BLOCKS;
    super::wait_for(super::network::tries(120), || {
        window
            .clone()
            .any(|height| carried(height) == Some(checkpoint))
            .then_some(())
    })
    .ok_or_else(|| {
        format!("no block carries the certificate of both lanes for checkpoint {checkpoint}")
    })
}

/// The bytes of the files below `dir`, in KiB.
fn size_of(dir: &Path) -> u64 {
    fn bytes(dir: &Path) -> u64 {
        let Ok(entries) = fs::read_dir(dir) else {
            return 0;
        };
        entries
            .filter_map(Result::ok)
            .map(|entry| match entry.metadata() {
                Ok(meta) if meta.is_dir() => bytes(&entry.path()),
                Ok(meta) => meta.len(),
                Err(_) => 0,
            })
            .sum()
    }
    bytes(dir) / 1024
}

fn sizes(work_dir: &Path) -> Sizes {
    node_memory()
        .into_iter()
        .map(|(node, resident, _)| {
            let database = size_of(&work_dir.join(&node).join("db"));
            (node, (resident, database))
        })
        .collect()
}

/// Whether every node grew evenly over the three marks, and what the largest
/// ones hold. Memory stays within a quarter of what it was in the middle of
/// the run. A database takes in every block, so it may add as much from the
/// second mark to the third as from the first to the second, and half more.
fn grew_evenly(marks: &[Sizes]) -> Result<String, String> {
    let [first, middle, last] = marks else {
        return Err(format!("the nodes were measured {} times", marks.len()));
    };
    let (mut memory, mut database) = ((0, 0), (0, 0));
    for (node, &(resident, disk)) in last {
        let (Some(&(_, disk_first)), Some(&(resident_middle, disk_middle))) =
            (first.get(node), middle.get(node))
        else {
            return Err(format!("{node} was not measured at every mark"));
        };
        if resident > resident_middle + resident_middle / 4 + SLACK_KIB {
            return Err(format!(
                "the memory of {node} grew from {resident_middle} KiB to {resident} KiB"
            ));
        }
        let usual = disk_middle.saturating_sub(disk_first);
        let added = disk.saturating_sub(disk_middle);
        if added > usual + usual / 2 + SLACK_KIB {
            return Err(format!(
                "the database of {node} added {usual} KiB and then {added} KiB"
            ));
        }
        memory = memory.max((resident, resident_middle));
        database = database.max((disk, disk_middle));
    }
    Ok(format!(
        "the largest node takes {} MiB of memory ({} MiB at 70 percent of the run) and {} MiB of \
         disk ({} MiB)",
        memory.0 / 1024,
        memory.1 / 1024,
        database.0 / 1024,
        database.1 / 1024
    ))
}

/// The members of a lane set with their weights.
fn weights(set: Option<&Value>) -> Option<BTreeMap<String, u128>> {
    set?.as_array()?
        .iter()
        .map(|member| {
            let weight = field(member, "weight")?.parse().ok()?;
            Some((field(member, "id")?, weight))
        })
        .collect()
}

/// The deep lock at `height` out of the checkpoint proof a node serves. The
/// first one stands alone. Every later one names the one before it, and more
/// than a third of the committee that locked that one signed the bridge.
fn deep_lock(
    proof: &Value,
    height: u64,
    digest: &str,
    before: Option<&DeepLock>,
) -> Result<DeepLock, String> {
    let lock = proof
        .get("deepLock")
        .filter(|lock| **lock != Value::Null)
        .ok_or_else(|| format!("the proof of block {height} opens no deep lock"))?;
    let named = field(lock, "previous");
    let bridge = lock.get("bridge").and_then(Value::as_array).unwrap_or(&[]);
    match (before, named) {
        (None, None) if bridge.is_empty() => {}
        (Some(before), Some(named)) if bare(&named) == bare(&before.digest) => {
            let signed: u128 = bridge
                .iter()
                .filter_map(|part| before.committee.get(&field(part, "member")?))
                .sum();
            let all: u128 = before.committee.values().sum();
            if signed.saturating_mul(3) <= all {
                return Err(format!(
                    "{signed} of {all} of the committee of block {} signed the bridge to block \
                     {height}",
                    before.height
                ));
            }
        }
        (before, named) => {
            return Err(format!(
                "the deep lock of block {height} names {named:?} with {} bridge signatures; the \
                 one before it is {:?}",
                bridge.len(),
                before.map(|lock| &lock.digest)
            ));
        }
    }
    Ok(DeepLock {
        height,
        digest: digest.to_string(),
        committee: weights(proof.get("laneBSet"))
            .ok_or_else(|| format!("the proof of block {height} names no committee"))?,
    })
}

/// Take in the deep lock a global header commits, when it is a new one.
fn note_deep_lock(
    header: &Value,
    checkpoint: u64,
    locks: &mut Vec<DeepLock>,
) -> Result<(), String> {
    let digest = field(header, "deepLockDigest").ok_or("a global header has no deep lock field")?;
    let known = locks.last().map(|lock| lock.digest.as_str());
    let none = bare(&digest).bytes().all(|digit| digit == b'0');
    if !none && known != Some(digest.as_str()) {
        let height = checkpoint / DEEP_LOCK_BLOCKS * DEEP_LOCK_BLOCKS;
        let proof = call("bud_getLdfCheckpointProof", &format!("[{height}]"))
            .ok_or_else(|| format!("no proof of the deep lock of block {height}"))?;
        locks.push(deep_lock(&proof, height, &digest, locks.last())?);
    }
    let due = checkpoint.saturating_sub(DEEP_LOCK_WAIT) / DEEP_LOCK_BLOCKS * DEEP_LOCK_BLOCKS;
    if due > 0 && locks.last().is_none_or(|lock| lock.height < due) {
        return Err(format!(
            "the deep lock of block {due} is not on the chain at block {checkpoint}"
        ));
    }
    Ok(())
}

impl Gauges {
    /// Read the gauges of one node; one that does not answer in time is read
    /// again at the next sample.
    fn sample(&mut self) {
        let read = |name| gauge(RPC_NODE.metrics, name);
        let (Some(skipped), Some(lag)) = (
            read("budlum_skipped_leader_rounds_recent"),
            read("budlum_lock_lag_blocks"),
        ) else {
            return;
        };
        self.samples += 1;
        self.skipped += skipped;
        self.lock_lag += lag;
        self.lock_lag_max = self.lock_lag_max.max(lag);
    }

    fn said(&self) -> String {
        let samples = self.samples.max(1);
        format!(
            "{} leader rounds in 100 blocks passed without one, the locks stay {} blocks behind \
             and {} at most",
            self.skipped / samples,
            self.lock_lag.div_ceil(samples),
            self.lock_lag_max
        )
    }
}

/// The unused leaves of every seat's work key.
fn leaves_left() -> Result<Vec<u64>, String> {
    (1..=8)
        .map(|seat| {
            gauge(seat_port(seat)?, "budlum_lane_b_leaves_left")
                .ok_or_else(|| format!("validator{seat} exports no leaf count"))
        })
        .collect()
}

/// Every block takes two leaves of every work key, used or not, and every
/// member of the committee signed one lately.
fn leaves_went(before: &[u64], blocks: u64, files: &Path) -> Result<String, String> {
    for (seat, (before, after)) in (1..).zip(before.iter().zip(leaves_left()?)) {
        let went = before.saturating_sub(after);
        // The two readings are not taken in the block they are counted from.
        if went.abs_diff(2 * blocks) > 40 {
            return Err(format!(
                "the work key of validator{seat} lost {went} leaves in {blocks} blocks"
            ));
        }
    }
    let tip = super::tip();
    for seat in 1..=8 {
        let member = work_member(
            &files
                .join(format!("work/work{seat}.json"))
                .display()
                .to_string(),
        )?;
        let last = call("bud_workMemberProfile", &format!("[\"0x{member}\"]"))
            .and_then(|profile| profile.get("lastLeaf").and_then(Value::as_u64))
            .ok_or_else(|| format!("the work member of seat {seat} signed nothing"))?;
        if last / 2 + 50 < tip || last / 2 > tip + CHECKPOINT_BLOCKS {
            return Err(format!(
                "the last leaf of the work member of seat {seat} is {last} at block {tip}"
            ));
        }
    }
    Ok("every work key uses two leaves a block".into())
}

fn long_run(backend: &mut Backend<'_>, wallets: &Wallets) -> Result<String, String> {
    let (work_dir, files) = {
        let (_, stack) = local(backend)?;
        (stack.work_dir.clone(), stack.ceremony_dir.clone())
    };
    let mut number = newest_global_header(super::RPC_PORT, super::finalized())
        .ok_or("the chain has no global header")?;
    let first = global_header(number)
        .ok_or_else(|| format!("global header {number} is gone"))
        .and_then(|header| checkpoint_of(&header))?;
    let (leaves, leaves_at) = (leaves_left()?, super::tip());
    let begun = Instant::now();
    let (mut moved, mut sampled, mut paid) = (begun, begun, begun);
    let (mut last, mut locks, mut marks) = (first, Vec::new(), Vec::new());
    let mut gauges = Gauges::default();
    let mut payments = 0u32;
    while marks.len() < MARKS.len() {
        if sampled.elapsed() >= SAMPLE {
            sampled = Instant::now();
            gauges.sample();
        }
        if paid.elapsed() >= PAYMENT {
            paid = Instant::now();
            probe(backend, wallets)?;
            payments += 1;
        }
        if let Some(header) = global_header(number + 1) {
            let checkpoint = checkpoint_of(&header)?;
            if checkpoint != last + CHECKPOINT_BLOCKS {
                return Err(format!(
                    "after {} checkpoints in a row, block {checkpoint} is the next final one \
                     after {last}",
                    (last - first) / CHECKPOINT_BLOCKS
                ));
            }
            certified(checkpoint)?;
            note_deep_lock(&header, checkpoint, &mut locks)?;
            (number, last, moved) = (number + 1, checkpoint, Instant::now());
            let done = (last - first) / CHECKPOINT_BLOCKS;
            if MARKS
                .get(marks.len())
                .is_some_and(|share| done * 100 >= CHECKPOINTS * share)
            {
                marks.push(sizes(&work_dir));
                println!(
                    "rehearsal:    {done} checkpoints in a row are final, {}s after the start; {}",
                    super::elapsed_secs(),
                    gauges.said()
                );
            }
            continue;
        }
        if moved.elapsed() > PATIENCE {
            return Err(format!(
                "no checkpoint after block {last} became final in {} s",
                PATIENCE.as_secs()
            ));
        }
        std::thread::sleep(PAUSE);
    }
    if gauges.samples == 0 {
        return Err("no gauge was read over the run".into());
    }
    let heard = alarms::heard()?;
    if !heard.is_empty() {
        return Err(format!("a network that is well rang {heard:?}"));
    }
    let used = leaves_went(&leaves, super::tip().saturating_sub(leaves_at), &files)?;
    let grown = grew_evenly(&marks)?;
    if locks.len() < 2 {
        return Err(format!("the run saw {} deep locks", locks.len()));
    }
    let at: Vec<String> = locks.iter().map(|lock| lock.height.to_string()).collect();
    let (secs, blocks) = (begun.elapsed().as_secs(), last - first);
    Ok(format!(
        "blocks {first} to {last} in {secs} s, every fifth one final, one block in {}.{:02} s; \
         {}; deep locks at blocks {}, each signed by more than a third of the committee before \
         it; {used}; {grown}; {payments} payments; no alarm rang",
        secs / blocks,
        secs % blocks * 100 / blocks,
        gauges.said(),
        at.join(", ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;

    fn committee(weights: &[(&str, u128)]) -> BTreeMap<String, u128> {
        weights
            .iter()
            .map(|(id, weight)| ((*id).to_string(), *weight))
            .collect()
    }

    #[test]
    fn a_deep_lock_needs_its_predecessor_and_more_than_a_third_of_its_committee() {
        let proof = |lock: &str| {
            parse(&format!(
                r#"{{"laneBSet":[{{"id":"aa","weight":"5"}},{{"id":"bb","weight":"7"}}],"deepLock":{lock}}}"#
            ))
            .expect("a proof")
        };
        let alone = proof(r#"{"previous":null,"bridge":[]}"#);
        let first = deep_lock(&alone, 1_200, "0x01", None).expect("the first one stands alone");
        assert_eq!(first.committee, committee(&[("aa", 5), ("bb", 7)]));
        let bridged =
            |members: &str| proof(&format!(r#"{{"previous":"01","bridge":[{members}]}}"#));
        let (a, stranger) = (r#"{"member":"aa"}"#, r#"{"member":"cc"}"#);
        assert!(deep_lock(&bridged(a), 2_400, "0x02", Some(&first)).is_ok());
        assert!(deep_lock(&bridged(stranger), 2_400, "0x02", Some(&first)).is_err());
        assert!(deep_lock(&bridged(""), 2_400, "0x02", Some(&first)).is_err());
        // One that names nothing after the first, or something else.
        assert!(deep_lock(&alone, 2_400, "0x02", Some(&first)).is_err());
        let other = DeepLock {
            digest: "0x09".into(),
            ..first
        };
        assert!(deep_lock(&bridged(a), 2_400, "0x02", Some(&other)).is_err());
        assert!(deep_lock(&bridged(a), 1_200, "0x01", None).is_err());
        assert!(deep_lock(&proof("null"), 1_200, "0x01", None).is_err());
    }

    #[test]
    fn a_node_that_grows_faster_and_faster_is_found() {
        let mib = |memory: u64, disk: u64| -> Sizes {
            BTreeMap::from([("rpc".to_string(), (memory * 1024, disk * 1024))])
        };
        let even = [mib(300, 400), mib(320, 800), mib(330, 1_200)];
        assert!(grew_evenly(&even).is_ok());
        let leaks = [mib(300, 400), mib(600, 800), mib(900, 1_200)];
        assert!(grew_evenly(&leaks).is_err_and(|e| e.contains("memory of rpc")));
        let swells = [mib(300, 400), mib(320, 800), mib(330, 1_600)];
        assert!(grew_evenly(&swells).is_err_and(|e| e.contains("database of rpc")));
        assert!(grew_evenly(&even[..2]).is_err());
        assert!(grew_evenly(&[mib(1, 1), BTreeMap::new(), mib(1, 1)]).is_err());
    }
}
