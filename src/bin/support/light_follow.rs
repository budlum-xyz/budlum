//! `budlum-light trust` and `budlum-light follow`: a light client of a
//! running chain.
//!
//! The first trust comes from the published genesis file, never from the node
//! that is then asked. From there every step is checked by the lanes the
//! client already trusts (`budlum_types::follow::LdfFollower`): the node only
//! carries proofs. For each checkpoint it reaches, `follow` reads the root of
//! the `.bud` registry out of the certified state root and writes it to a
//! checkpoint file, which `budlum-gateway` re-reads (`checkpoints_file`).
//!
//! `export` writes the proofs of such a walk to a file, and `verify` walks
//! them again from a trust the reader has, without a node: what an auditor is
//! handed, or an operator keeps.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use budlum_core::chain::genesis::GenesisConfig;
use budlum_types::follow::{LdfFollower, LdfRequest, LdfTaken};
use budlum_types::ldf::{LdfCheckpointProof, LdfTrust};
use budlum_types::module_proof::ModuleProof;
use serde_json::{json, Value};

/// The state module that holds the `.bud` names.
const BNS_MODULE: &str = "bns_v1";
/// The largest genesis, trust or RPC answer that is read. A checkpoint proof
/// carries the signatures of both lanes.
const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
/// Proofs one walk may ask for: one per epoch the client was away, or one per
/// deep lock. A node that keeps it busy for longer is left; the trust reached
/// so far is kept.
const MAX_STEPS: usize = 100_000;

#[derive(clap::Subcommand)]
pub enum Command {
    /// Print the trust a light client starts from, read from the published
    /// genesis file.
    Trust {
        /// The genesis file the network published.
        #[arg(long)]
        genesis: PathBuf,
    },
    /// Follow a chain from a stored trust and write the `.bud` registry root
    /// of every checkpoint verified.
    Follow(FollowArgs),
    /// Write the proofs that lead from a trust to the newest certified
    /// checkpoint of a running chain, each verified as it is fetched.
    Export {
        /// A node's JSON-RPC endpoint.
        #[arg(long)]
        rpc: String,
        #[command(flatten)]
        start: Start,
        /// The state module whose root is proven at the checkpoint.
        #[arg(long, default_value = BNS_MODULE)]
        module: String,
        /// The file to write.
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify an exported file from a trust, without a node.
    Verify {
        /// The file `budlum-light export` wrote.
        #[arg(long)]
        export: PathBuf,
        #[command(flatten)]
        start: Start,
    },
}

/// Where a walk starts: the published genesis file, or a trust stored by an
/// earlier walk.
#[derive(clap::Args)]
#[group(required = true, multiple = false)]
pub struct Start {
    /// The genesis file the network published.
    #[arg(long)]
    genesis: Option<PathBuf>,
    /// A trust file `budlum-light follow` keeps.
    #[arg(long)]
    trust: Option<PathBuf>,
}

impl Start {
    fn trust(&self) -> Result<LdfTrust, String> {
        match (&self.genesis, &self.trust) {
            (Some(genesis), _) => trust_of_genesis(genesis).map(|(trust, _)| trust),
            (None, Some(path)) => read_trust(path),
            (None, None) => Err("name a --genesis or a --trust file".into()),
        }
    }
}

#[derive(clap::Args)]
pub struct FollowArgs {
    /// A node's JSON-RPC endpoint; repeatable. The next one is asked when one
    /// does not lead to a certified checkpoint.
    #[arg(long = "rpc", required = true)]
    rpc: Vec<String>,
    /// The trust file. It is replaced as the client moves on.
    #[arg(long)]
    trust: PathBuf,
    /// The published genesis file: where the trust comes from when the trust
    /// file does not exist yet.
    #[arg(long)]
    genesis: Option<PathBuf>,
    /// The checkpoint file to write: `[[checkpoints]]` with `height`, `root`
    /// and `epoch`, as `budlum-gateway` reads it.
    #[arg(long)]
    checkpoints: PathBuf,
    /// Checkpoints the file keeps. A node proves names at its newest 32.
    #[arg(long, default_value_t = 32, value_parser = clap::value_parser!(u32).range(1..=1024))]
    keep: u32,
    /// Seconds between two looks at the nodes.
    #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u64).range(1..=3600))]
    poll_secs: u64,
    /// Stop after the first checkpoint, or the first failure.
    #[arg(long)]
    once: bool,
}

/// A registry root this client verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VerifiedRoot {
    height: u64,
    state_root: [u8; 32],
    root: [u8; 32],
    epoch: u64,
}

impl VerifiedRoot {
    /// The line a verified walk prints.
    fn line(&self, said: &str, module: &str) -> String {
        format!(
            "{said} height={} epoch={} state_root=0x{} {module}=0x{}",
            self.height,
            self.epoch,
            hex::encode(self.state_root),
            hex::encode(self.root)
        )
    }
}

/// One answer of a walk, in the order it was asked for.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportStep {
    method: String,
    height: u64,
    proof: Option<LdfCheckpointProof>,
}

/// An exported walk: the module root wanted and the proofs that lead to the
/// checkpoint it stands under.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Export {
    module: String,
    proof: ModuleProof,
    steps: Vec<ExportStep>,
}

/// Where the proofs of a walk come from.
enum Source<'a> {
    /// A node, asked as the walk goes.
    Node(&'a reqwest::Client, &'a str),
    /// The answers another walk recorded.
    File(std::vec::IntoIter<ExportStep>),
}

impl Source<'_> {
    async fn answer(&mut self, request: LdfRequest) -> Result<Option<LdfCheckpointProof>, String> {
        match self {
            Self::Node(client, url) => {
                match ask(client, url, request.method, json!([request.height])).await? {
                    None => Ok(None),
                    Some(answer) => serde_json::from_value(answer)
                        .map(Some)
                        .map_err(|e| format!("{}: {e}", request.method)),
                }
            }
            Self::File(steps) => {
                let step = steps.next().ok_or("the export ends before the walk")?;
                if step.method != request.method || step.height != request.height {
                    return Err(format!(
                        "the walk needs {} {}, the export holds {} {}",
                        request.method, request.height, step.method, step.height
                    ));
                }
                Ok(step.proof)
            }
        }
    }
}

/// Run a subcommand.
///
/// # Errors
///
/// The reason the trust could not be read or, with `--once`, the checkpoint
/// not reached.
pub fn run(command: Command) -> Result<(), String> {
    match command {
        Command::Trust { genesis } => {
            let (trust, hash) = trust_of_genesis(&genesis)?;
            eprintln!(
                "genesis {hash}, chain {}: compare the hash with the published one",
                trust.chain_id
            );
            println!(
                "{}",
                serde_json::to_string_pretty(&trust).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::Follow(args) => runtime()?.block_on(follow(&args)),
        Command::Export {
            rpc,
            start,
            module,
            out,
        } => {
            let (text, root) = runtime()?.block_on(export(&rpc, start.trust()?, &module))?;
            replace(&out, &text)?;
            println!("{}", root.line("EXPORTED", &module));
            Ok(())
        }
        Command::Verify { export, start } => {
            let raw = super::read_bounded(&export, MAX_INPUT_BYTES)
                .map_err(|e| format!("export {}: {e}", export.display()))?;
            let trust = start.trust()?;
            let (root, module) = runtime()?.block_on(verify_export(&raw, trust))?;
            println!("{}", root.line("EXPORT VERIFIED", &module));
            Ok(())
        }
    }
}

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime: {e}"))
}

fn http_client() -> Result<reqwest::Client, String> {
    budlum_core::crypto::tls::install_default_provider();
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("HTTP client: {e}"))
}

/// The trust of the chain `path` starts and the hash of its genesis block.
fn trust_of_genesis(path: &Path) -> Result<(LdfTrust, String), String> {
    let raw = super::read_bounded(path, MAX_INPUT_BYTES)
        .map_err(|e| format!("genesis {}: {e}", path.display()))?;
    let genesis: GenesisConfig =
        serde_json::from_slice(&raw).map_err(|e| format!("genesis {}: {e}", path.display()))?;
    let trust = budlum_core::light_client::ldf_proof::trust_from_genesis(&genesis)?;
    Ok((
        trust,
        budlum_core::chain::genesis_ceremony::genesis_hash(&genesis),
    ))
}

/// The trust stored at `path`.
fn read_trust(path: &Path) -> Result<LdfTrust, String> {
    let raw = super::read_bounded(path, MAX_INPUT_BYTES)
        .map_err(|e| format!("trust {}: {e}", path.display()))?;
    serde_json::from_slice(&raw).map_err(|e| format!("trust {}: {e}", path.display()))
}

/// The stored trust, or the genesis one when nothing is stored yet.
fn load_trust(args: &FollowArgs) -> Result<LdfTrust, String> {
    if args.trust.exists() {
        let trust = read_trust(&args.trust)?;
        if let Some(genesis) = &args.genesis {
            let (start, _) = trust_of_genesis(genesis)?;
            if start.chain_id != trust.chain_id {
                return Err(format!(
                    "{} is for chain {}, {} for chain {}",
                    args.trust.display(),
                    trust.chain_id,
                    genesis.display(),
                    start.chain_id
                ));
            }
        }
        return Ok(trust);
    }
    let genesis = args.genesis.as_ref().ok_or_else(|| {
        format!(
            "{} does not exist and no --genesis names where to start",
            args.trust.display()
        )
    })?;
    let (trust, hash) = trust_of_genesis(genesis)?;
    println!("starting from genesis {hash}, chain {}", trust.chain_id);
    Ok(trust)
}

/// Replace `path` with `text` in one step: a reader sees the old file or the
/// new one.
fn replace(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write;
    let mut part = path.as_os_str().to_owned();
    part.push(".part");
    let part = PathBuf::from(part);
    std::fs::File::create(&part)
        .and_then(|mut file| {
            file.write_all(text.as_bytes())?;
            file.sync_all()
        })
        .and_then(|()| std::fs::rename(&part, path))
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// The checkpoint file, as `budlum-gateway` reads it.
#[derive(serde::Serialize)]
struct CheckpointFile {
    checkpoints: Vec<CheckpointRow>,
}

#[derive(serde::Serialize)]
struct CheckpointRow {
    height: u64,
    root: String,
    epoch: u64,
}

/// The checkpoint file of `roots`, newest last.
fn checkpoint_file(roots: &BTreeMap<u64, VerifiedRoot>) -> Result<String, String> {
    let checkpoints = roots
        .values()
        .map(|root| CheckpointRow {
            height: root.height,
            root: hex::encode(root.root),
            epoch: root.epoch,
        })
        .collect();
    let rows = toml::to_string(&CheckpointFile { checkpoints }).map_err(|e| e.to_string())?;
    Ok(format!(
        "# Written by `budlum-light follow`: registry roots it verified.\n{rows}"
    ))
}

/// One JSON-RPC call: its result, or `None` for an error or `null` answer.
/// A node that has no proof answers one of the two.
async fn ask(
    client: &reqwest::Client,
    url: &str,
    method: &str,
    params: Value,
) -> Result<Option<Value>, String> {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let mut response = client
        .post(url)
        .json(&body)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|e| format!("{method}: {e}"))?;
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("{method}: {e}"))?
    {
        if (bytes.len() as u64).saturating_add(chunk.len() as u64) > MAX_INPUT_BYTES {
            return Err(format!(
                "{method}: the answer is over {MAX_INPUT_BYTES} bytes"
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    let mut answer: Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("{method}: not JSON: {e}"))?;
    Ok(answer
        .get_mut("result")
        .map(Value::take)
        .filter(|result| !result.is_null()))
}

/// The newest certified checkpoint `url` proves state modules at, unless the
/// client verified it before.
async fn newest_module(
    client: &reqwest::Client,
    url: &str,
    tag: &str,
    known: Option<u64>,
) -> Result<Option<ModuleProof>, String> {
    let answer = ask(client, url, "bud_getModuleProof", json!([tag]))
        .await?
        .ok_or("the node has no certified checkpoint to prove names at")?;
    let module: ModuleProof =
        serde_json::from_value(answer).map_err(|e| format!("bud_getModuleProof: {e}"))?;
    // A node behind the one asked last has nothing new.
    Ok((known.is_none_or(|height| module.height > height)).then_some(module))
}

/// Walk from `trust` to the checkpoint of `module`, the root of state module
/// `tag`, with the proofs of `source`. `trust` keeps every step that verified,
/// whatever comes after it.
///
/// `walked` is given every answer with what the walk took from it, for an
/// export. Such a walk ends with the checkpoint: the anchor a client looks for
/// after it is of no use to a reader.
async fn verified_root(
    source: &mut Source<'_>,
    trust: &mut LdfTrust,
    (tag, module): (&str, &ModuleProof),
    mut walked: Option<&mut Vec<(LdfTaken, ExportStep)>>,
) -> Result<VerifiedRoot, String> {
    let mut walk = LdfFollower::new(trust.clone(), module.height);
    let mut steps = 0usize;
    let outcome = loop {
        let over = walked.is_some() && walk.verified().is_some();
        let Some(request) = walk.request().filter(|_| !over) else {
            break Ok(());
        };
        steps = steps.saturating_add(1);
        if steps > MAX_STEPS {
            break Err(format!("the walk did not end after {MAX_STEPS} proofs"));
        }
        let proof = match source.answer(request).await {
            Ok(proof) => proof,
            Err(e) => break Err(e),
        };
        if let Err(refused) = walk.answer(proof.as_ref()) {
            break Err(format!("{} {}: {refused}", request.method, request.height));
        }
        if let Some(walked) = &mut walked {
            walked.push((
                walk.taken(),
                ExportStep {
                    method: request.method.to_string(),
                    height: request.height,
                    proof,
                },
            ));
        }
    };
    trust.clone_from(walk.trust());
    outcome?;
    let checkpoint = walk
        .verified()
        .ok_or("the walk ended before the checkpoint verified")?;
    let root = module
        .verified_root(tag, checkpoint.height, &checkpoint.state_root)
        .ok_or_else(|| format!("the root of {tag} does not open the certified state root"))?;
    let epoch = trust
        .epoch_of(checkpoint.height)
        .ok_or("the trust names no epoch length")?;
    Ok(VerifiedRoot {
        height: checkpoint.height,
        state_root: checkpoint.state_root,
        root,
        epoch,
    })
}

/// The steps of an export: what the walk rests on and nothing else, or its
/// reader would be told that a proof verifies which nobody checked. An anchor
/// no deep lock was bridged from led nowhere: its walk goes on as if the node
/// had not served it, without the deep locks asked for in vain after it.
fn rested_on(walked: Vec<(LdfTaken, ExportStep)>) -> Vec<ExportStep> {
    let mut steps: Vec<ExportStep> = Vec::with_capacity(walked.len());
    let mut unused = None;
    for (taken, step) in walked {
        match taken {
            LdfTaken::Nothing => {}
            LdfTaken::Anchor => unused = Some(steps.len()),
            LdfTaken::DeepLock => unused = None,
            LdfTaken::Checkpoint => {
                if let Some(anchor) = unused.take() {
                    steps.truncate(anchor + 1);
                    if let Some(anchor) = steps.last_mut() {
                        anchor.proof = None;
                    }
                }
            }
        }
        steps.push(ExportStep {
            proof: step.proof.and_then(|proof| taken.of(proof)),
            ..step
        });
    }
    steps
}

/// The export of the walk from `trust` to the newest checkpoint `url` proves
/// module `tag` at.
async fn export(
    url: &str,
    mut trust: LdfTrust,
    tag: &str,
) -> Result<(String, VerifiedRoot), String> {
    let client = http_client()?;
    let proof = newest_module(&client, url, tag, None)
        .await?
        .ok_or("the node has no certified checkpoint")?;
    let mut walked = Vec::new();
    let root = verified_root(
        &mut Source::Node(&client, url),
        &mut trust,
        (tag, &proof),
        Some(&mut walked),
    )
    .await?;
    let text = serde_json::to_string(&Export {
        module: tag.to_string(),
        proof,
        steps: rested_on(walked),
    })
    .map_err(|e| e.to_string())?;
    Ok((text, root))
}

/// Walk an export again from `trust`: the root it leads to and its module.
///
/// The file is taken only in the bytes `export` writes. A field this program
/// does not know, or a second spelling of a value, would otherwise be passed
/// over in silence, and the reader would be told a changed file verifies. For
/// the same reason the walk writes the file again: a proof it did not check is
/// one `export` does not write.
async fn verify_export(raw: &[u8], mut trust: LdfTrust) -> Result<(VerifiedRoot, String), String> {
    let export: Export = serde_json::from_slice(raw).map_err(|e| format!("export: {e}"))?;
    if serde_json::to_vec(&export).map_err(|e| e.to_string())? != raw {
        return Err("the export is not in the form `budlum-light export` writes".into());
    }
    let mut source = Source::File(export.steps.into_iter());
    let wanted = (export.module.as_str(), &export.proof);
    let mut walked = Vec::new();
    let root = verified_root(&mut source, &mut trust, wanted, Some(&mut walked)).await?;
    let again = Export {
        steps: rested_on(walked),
        module: export.module,
        proof: export.proof,
    };
    if serde_json::to_vec(&again).map_err(|e| e.to_string())? != raw {
        return Err("the export holds a proof its walk does not rest on".into());
    }
    Ok((root, again.module))
}

/// Ask the nodes in order until one leads to a checkpoint that is new.
async fn step(
    client: &reqwest::Client,
    args: &FollowArgs,
    trust: &mut LdfTrust,
    known: Option<u64>,
) -> Result<Option<VerifiedRoot>, String> {
    let mut refused = Vec::new();
    let mut idle = false;
    for url in &args.rpc {
        match newest_module(client, url, BNS_MODULE, known).await {
            Ok(None) => idle = true,
            Ok(Some(module)) => {
                let mut source = Source::Node(client, url);
                match verified_root(&mut source, trust, (BNS_MODULE, &module), None).await {
                    Ok(root) => return Ok(Some(root)),
                    Err(e) => refused.push(format!("{url}: {e}")),
                }
            }
            Err(e) => refused.push(format!("{url}: {e}")),
        }
    }
    if idle {
        Ok(None)
    } else {
        Err(refused.join("; "))
    }
}

async fn follow(args: &FollowArgs) -> Result<(), String> {
    let client = http_client()?;
    let mut trust = load_trust(args)?;
    let mut roots: BTreeMap<u64, VerifiedRoot> = BTreeMap::new();
    let mut said: Option<String> = None;
    loop {
        let before = trust.clone();
        let known = roots.keys().next_back().copied();
        let outcome = step(&client, args, &mut trust, known).await;
        if trust != before || !args.trust.exists() {
            let text = serde_json::to_string_pretty(&trust).map_err(|e| e.to_string())?;
            replace(&args.trust, &text)?;
        }
        match outcome {
            Ok(Some(root)) => {
                roots.insert(root.height, root);
                while roots.len() > args.keep as usize {
                    roots.pop_first();
                }
                replace(&args.checkpoints, &checkpoint_file(&roots)?)?;
                println!(
                    "CHECKPOINT VERIFIED height={} epoch={} bns_root=0x{}",
                    root.height,
                    root.epoch,
                    hex::encode(root.root)
                );
                said = None;
                if args.once {
                    return Ok(());
                }
            }
            Ok(None) => {}
            Err(e) if args.once => return Err(e),
            Err(e) => {
                // The same trouble is said once, not every poll.
                if said.as_ref() != Some(&e) {
                    eprintln!("{e}");
                    said = Some(e);
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(args.poll_secs)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_checkpoint_file_is_what_the_gateway_reads() {
        #[derive(serde::Deserialize)]
        struct Row {
            height: u64,
            root: String,
            epoch: u64,
        }
        #[derive(serde::Deserialize)]
        struct File {
            checkpoints: Vec<Row>,
        }
        let mut roots = BTreeMap::new();
        for height in [45u64, 50] {
            roots.insert(
                height,
                VerifiedRoot {
                    height,
                    state_root: [0; 32],
                    root: [height as u8; 32],
                    epoch: height / 50,
                },
            );
        }
        let read: File = toml::from_str(&checkpoint_file(&roots).unwrap()).unwrap();
        assert_eq!(read.checkpoints.len(), 2);
        assert_eq!(read.checkpoints[1].height, 50);
        assert_eq!(read.checkpoints[1].epoch, 1);
        assert_eq!(read.checkpoints[0].root, hex::encode([45u8; 32]));
        // No root is no checkpoint, and still a file that reads.
        let empty: File = toml::from_str(&checkpoint_file(&BTreeMap::new()).unwrap()).unwrap();
        assert!(empty.checkpoints.is_empty());
    }

    /// The walk itself is tested where the follower is; here the file: what
    /// `export` did not write is refused before any proof is looked at.
    #[test]
    fn an_export_is_read_only_in_the_bytes_it_was_written_in() {
        let trust: LdfTrust = serde_json::from_value(json!({
            "chainId": 45_261,
            "policyId": 1,
            "deepLockInterval": 1200,
            "height": 0,
            "laneARoot": "11".repeat(32),
            "laneBRoot": "22".repeat(32),
            "deepLock": null,
            "committee": [],
        }))
        .unwrap();
        let module: ModuleProof = serde_json::from_value(json!({
            "height": 5,
            "tag": BNS_MODULE,
            "moduleRoot": "44".repeat(32),
            "index": 0,
            "leafCount": 1,
            "siblings": [],
            "accountsRoot": "55".repeat(32),
            "globalHeaderSummary": "66".repeat(32),
        }))
        .unwrap();
        let export = |steps| Export {
            module: BNS_MODULE.into(),
            proof: module.clone(),
            steps,
        };
        let refusal = |raw: &str| {
            runtime()
                .unwrap()
                .block_on(verify_export(raw.as_bytes(), trust.clone()))
                .unwrap_err()
        };
        let empty = serde_json::to_string(&export(Vec::new())).unwrap();
        assert!(refusal(&empty).contains("ends before the walk"));
        assert!(refusal(&format!("{empty} ")).contains("not in the form"));
        let named = empty.replacen("{", "{\"note\":\"checked\",", 1);
        assert!(refusal(&named).contains("unknown field"));
        let other = serde_json::to_string(&export(vec![ExportStep {
            method: "bud_getLdfRotationProof".into(),
            height: 5,
            proof: None,
        }]))
        .unwrap();
        assert!(refusal(&other).contains("the walk needs bud_getLdfCheckpointProof 5"));
        let without = serde_json::to_string(&export(vec![ExportStep {
            method: "bud_getLdfCheckpointProof".into(),
            height: 5,
            proof: None,
        }]))
        .unwrap();
        assert!(refusal(&without).contains("bud_getLdfCheckpointProof 5"));
    }

    /// An export holds what its walk checked: no bridge of an anchor, no deep
    /// lock of a plain checkpoint, and no anchor that led nowhere.
    #[test]
    fn an_export_holds_only_what_its_walk_rests_on() {
        let proof: LdfCheckpointProof = serde_json::from_value(json!({
            "certificate": {
                "subject": {
                    "chainId": 45_261,
                    "height": 5,
                    "blockHash": "11".repeat(32),
                    "stateRoot": "22".repeat(32),
                    "lockHash": "33".repeat(32),
                    "laneARoot": "44".repeat(32),
                    "laneBRoot": "55".repeat(32),
                    "policyId": 1,
                    "prevCertificate": "66".repeat(32),
                },
                "laneA": [],
                "laneB": [],
            },
            "laneASet": [],
            "laneBSet": [],
            "deepLock": {
                "previous": "77".repeat(32),
                "bridge": [{ "member": "88".repeat(32), "signature": "99" }],
            },
        }))
        .unwrap();
        let walked = |taken: &[LdfTaken]| {
            let steps = (0u64..).zip(taken).map(|(height, taken)| {
                let step = ExportStep {
                    method: "bud_getLdfCheckpointProof".into(),
                    height,
                    proof: Some(proof.clone()),
                };
                (*taken, step)
            });
            rested_on(steps.collect())
        };
        let held = |steps: &[ExportStep]| -> Vec<(u64, Option<Option<usize>>)> {
            let bridge =
                |proof: &LdfCheckpointProof| proof.deep_lock.as_ref().map(|deep| deep.bridge.len());
            steps
                .iter()
                .map(|step| (step.height, step.proof.as_ref().map(bridge)))
                .collect()
        };
        use LdfTaken::{Anchor, Checkpoint, DeepLock, Nothing};
        assert_eq!(
            held(&walked(&[Checkpoint, Anchor, Nothing, DeepLock, Nothing])),
            [
                (0, Some(None)),
                (1, Some(Some(0))),
                (2, None),
                (3, Some(Some(1))),
                (4, None)
            ]
        );
        assert_eq!(
            held(&walked(&[Checkpoint, Anchor, Nothing, Nothing, Checkpoint])),
            [(0, Some(None)), (1, None), (4, Some(None))]
        );
    }

    #[test]
    fn a_file_is_replaced_whole() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trust.json");
        replace(&path, "one").unwrap();
        replace(&path, "two").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "two");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
