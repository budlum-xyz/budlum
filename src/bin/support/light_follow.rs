//! `budlum-light trust` and `budlum-light follow`: a light client of a
//! running chain.
//!
//! The first trust comes from the published genesis file, never from the node
//! that is then asked. From there every step is checked by the lanes the
//! client already trusts (`budlum_types::follow::LdfFollower`): the node only
//! carries proofs. For each checkpoint it reaches, `follow` reads the root of
//! the `.bud` registry out of the certified state root and writes it to a
//! checkpoint file, which `budlum-gateway` re-reads (`checkpoints_file`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use budlum_core::chain::genesis::GenesisConfig;
use budlum_types::follow::LdfFollower;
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
    root: [u8; 32],
    epoch: u64,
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
        Command::Follow(args) => tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("runtime: {e}"))?
            .block_on(follow(&args)),
    }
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

/// The stored trust, or the genesis one when nothing is stored yet.
fn load_trust(args: &FollowArgs) -> Result<LdfTrust, String> {
    if args.trust.exists() {
        let raw = super::read_bounded(&args.trust, MAX_INPUT_BYTES)
            .map_err(|e| format!("trust {}: {e}", args.trust.display()))?;
        let trust: LdfTrust = serde_json::from_slice(&raw)
            .map_err(|e| format!("trust {}: {e}", args.trust.display()))?;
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
    known: Option<u64>,
) -> Result<Option<ModuleProof>, String> {
    let answer = ask(client, url, "bud_getModuleProof", json!([BNS_MODULE]))
        .await?
        .ok_or("the node has no certified checkpoint to prove names at")?;
    let module: ModuleProof =
        serde_json::from_value(answer).map_err(|e| format!("bud_getModuleProof: {e}"))?;
    // A node behind the one asked last has nothing new.
    Ok((known.is_none_or(|height| module.height > height)).then_some(module))
}

/// Walk from `trust` to the checkpoint of `module` with the proofs `url`
/// serves. `trust` keeps every step that verified, whatever comes after it.
async fn verified_root(
    client: &reqwest::Client,
    url: &str,
    trust: &mut LdfTrust,
    module: &ModuleProof,
) -> Result<VerifiedRoot, String> {
    let mut walk = LdfFollower::new(trust.clone(), module.height);
    let mut steps = 0usize;
    let outcome = loop {
        let Some(request) = walk.request() else {
            break Ok(());
        };
        steps = steps.saturating_add(1);
        if steps > MAX_STEPS {
            break Err(format!("the walk did not end after {MAX_STEPS} proofs"));
        }
        let proof = match ask(client, url, request.method, json!([request.height])).await {
            Ok(None) => None,
            Ok(Some(answer)) => match serde_json::from_value::<LdfCheckpointProof>(answer) {
                Ok(proof) => Some(proof),
                Err(e) => break Err(format!("{}: {e}", request.method)),
            },
            Err(e) => break Err(e),
        };
        if let Err(refused) = walk.answer(proof.as_ref()) {
            break Err(format!("{} {}: {refused}", request.method, request.height));
        }
    };
    trust.clone_from(walk.trust());
    outcome?;
    let checkpoint = walk
        .verified()
        .ok_or("the walk ended before the checkpoint verified")?;
    let root = module
        .verified_root(BNS_MODULE, checkpoint.height, &checkpoint.state_root)
        .ok_or("the registry root does not open the certified state root")?;
    let epoch = trust
        .epoch_of(checkpoint.height)
        .ok_or("the trust names no epoch length")?;
    Ok(VerifiedRoot {
        height: checkpoint.height,
        root,
        epoch,
    })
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
        match newest_module(client, url, known).await {
            Ok(None) => idle = true,
            Ok(Some(module)) => match verified_root(client, url, trust, &module).await {
                Ok(root) => return Ok(Some(root)),
                Err(e) => refused.push(format!("{url}: {e}")),
            },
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
    budlum_core::crypto::tls::install_default_provider();
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("HTTP client: {e}"))?;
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
