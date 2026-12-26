//! Build and submit a signed domain-commitment transaction.
//!
//! A domain producer supplies a `VerifiedDomainCommitment` produced by the
//! domain adapter, signs the settlement transaction with a V5 wallet key, and
//! sends it through the public transaction RPC. The node verifies the finality
//! proof again in the block; this tool never writes consensus state locally.
//!
//! The payload file is JSON so an adapter can be implemented in another
//! process without linking node internals. For a `PoW` domain the tool can
//! build the payload itself: `--pow-spec` takes the domain, the parent and
//! the block contents, mines the header chain and binds the commitment to it
//! (`domain::producer`). For a BFT domain `--bft-spec` signs the checkpoint
//! with the validators' BLS keys and their lane A keys, and for a `PoA`
//! domain `--poa-spec` signs with the authorities' keys. The keys come from a
//! separate mode-0600 file (`--quorum-keys`, from `bud domain quorum-init`),
//! sealed or plain. A lane A key signs one block per leaf, so the tool keeps
//! the spent leaves in `<keys>.spent` and refuses to sign a second block at a
//! height; the file must move with the keys.
//!
//! The signers of a BFT or `PoA` domain need not share a machine. Each one runs
//! the tool over the same job with its own key file and `--write-share`; the
//! shares are public, and whoever collects them builds the payload with
//! `--share`, with or without keys of its own.
//!
//! `--follow <domain>` runs an echo domain: it writes the echo of every
//! checkpoint the hub finalizes into the domain's next block and carries it,
//! until it is stopped (`support/domain_follow.rs`).
//!
//! `--write-payload` stores the result without submitting it. The signer is a V5 wallet key
//! file sealed with a password (`bud wallet create`); neither the key nor the
//! password is ever taken on the command line.

use budlum_core::core::address::Address;
use budlum_core::core::transaction::{Transaction, TransactionType};
use budlum_core::crypto::scheme::SchemeStatusRegistry;
use budlum_core::domain::quorum_keys::QuorumKeys;
use budlum_core::settlement::domains::SettlementTx;
use budlum_core::wallet::bind_signing_chain_id;
use clap::Parser;
use serde_json::Value;
use std::path::PathBuf;

#[path = "support/domain_follow.rs"]
mod domain_follow;
#[path = "support/outbox_dir.rs"]
mod outbox_dir;

#[cfg(test)]
#[path = "test_support/domain_clients.rs"]
mod domain_client_test_support;
#[cfg(test)]
#[path = "test_support/echo_hub.rs"]
mod echo_hub_test_support;

#[derive(Debug, Parser)]
#[command(
    name = "budlum-domain-producer",
    about = "Submit a verified domain commitment"
)]
struct Cli {
    /// Public node JSON-RPC endpoint.
    #[arg(long, default_value = "http://127.0.0.1:8545")]
    rpc_url: String,
    /// JSON file containing a `VerifiedDomainCommitment`.
    #[arg(
        long,
        required_unless_present_any = [
            "pow_spec",
            "bitcoin_spec",
            "bft_spec",
            "poa_spec",
            "dag_spec",
            "poh_spec",
            "pospace_spec",
            "follow"
        ],
        conflicts_with_all = [
            "pow_spec",
            "bitcoin_spec",
            "bft_spec",
            "poa_spec",
            "dag_spec",
            "poh_spec",
            "pospace_spec"
        ]
    )]
    payload: Option<PathBuf>,
    /// JSON `PowChainSpec`: mine the header chain and build the payload.
    #[arg(
        long,
        conflicts_with_all = ["bitcoin_spec", "bft_spec", "poa_spec", "dag_spec", "poh_spec", "pospace_spec"]
    )]
    pow_spec: Option<PathBuf>,
    /// JSON `BitcoinSpvChainSpec`: mine the Bitcoin header window and build the payload.
    #[arg(
        long,
        conflicts_with_all = ["bft_spec", "poa_spec", "dag_spec", "poh_spec", "pospace_spec"]
    )]
    bitcoin_spec: Option<PathBuf>,
    /// JSON `BftJob`: sign the checkpoint with the BFT validators' keys, or
    /// combine their shares.
    #[arg(
        long,
        requires = "signatures",
        conflicts_with_all = ["poa_spec", "dag_spec", "poh_spec", "pospace_spec"]
    )]
    bft_spec: Option<PathBuf>,
    /// JSON `PoaJob`: sign the block with the `PoA` authorities' keys, or
    /// combine their shares.
    #[arg(
        long,
        requires = "signatures",
        conflicts_with_all = ["dag_spec", "poh_spec", "pospace_spec"]
    )]
    poa_spec: Option<PathBuf>,
    /// JSON `DagJob`: derive the causal anchor and sign with DAG authorities' keys.
    #[arg(
        long,
        requires = "quorum_keys",
        conflicts_with_all = ["poh_spec", "pospace_spec"]
    )]
    dag_spec: Option<PathBuf>,
    /// JSON `PohJob`: compute the sequential `PoH` hash ladder and sign with authorities' keys.
    #[arg(long, requires = "quorum_keys", conflicts_with = "pospace_spec")]
    poh_spec: Option<PathBuf>,
    /// JSON `PospaceJob`: prove plot quality and sign with prover and authorities' keys.
    #[arg(long, requires = "quorum_keys")]
    pospace_spec: Option<PathBuf>,
    /// A mode-0600 JSON file with the signing seeds (`bud domain
    /// quorum-init`); a sealed one opens with the node key password.
    #[arg(long, group = "signatures")]
    quorum_keys: Option<PathBuf>,
    /// A share another signer wrote with `--write-share` for the same job;
    /// repeatable.
    #[arg(long = "share", group = "signatures")]
    shares: Vec<PathBuf>,
    /// Sign the job with the keys of `--quorum-keys`, write the signatures to
    /// this file and exit. `--bft-spec` and `--poa-spec` only.
    #[arg(
        long,
        requires = "quorum_keys",
        conflicts_with_all = [
            "shares", "write_payload", "payload", "pow_spec", "bitcoin_spec", "dag_spec",
            "poh_spec", "pospace_spec"
        ]
    )]
    write_share: Option<PathBuf>,
    /// A signature scheme the hub disabled (`0x0001`), as `disabledSchemes` of
    /// `bud_getDomainInfo` lists it; repeatable. An authority leaves the half
    /// of such a scheme zero. `--follow` reads them from the hub itself.
    #[arg(long, value_parser = parse_scheme_id, conflicts_with = "follow")]
    disabled_scheme: Vec<u16>,
    /// Write the payload to this file and exit without submitting it.
    #[arg(long)]
    write_payload: Option<PathBuf>,
    /// The V5 wallet key file (`bud wallet create`), sealed with a password.
    #[arg(long, required_unless_present_any = ["write_payload", "write_share", "follow"])]
    key_file: Option<PathBuf>,
    /// A mode-0600 file holding the wallet password; else
    /// `BUD_WALLET_PASSWORD`.
    #[arg(long)]
    password_file: Option<PathBuf>,
    /// The Budlum chain this invocation signs for: `45260` mainnet, `45261`
    /// testnet, `45262` devnet.
    ///
    /// Required for submission and never defaulted. The RPC node's answer is
    /// checked against this operator-named replay domain before signing.
    #[arg(long, required_unless_present_any = ["write_payload", "write_share"])]
    signing_chain_id: Option<u64>,
    /// Transaction fee in atoms.
    #[arg(long, default_value_t = 1_000)]
    fee: u64,
    #[command(flatten)]
    follow: domain_follow::FollowArgs,
}

fn quantity(value: &Value, field: &str) -> Result<u64, String> {
    let text = value
        .as_str()
        .ok_or_else(|| format!("{field} did not return a quantity string"))?;
    text.strip_prefix("0x").map_or_else(
        || text.parse::<u64>().map_err(|e| format!("{field}: {e}")),
        |hex| u64::from_str_radix(hex, 16).map_err(|e| format!("{field}: {e}")),
    )
}

const MAX_RPC_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

async fn read_json_bounded(mut response: reqwest::Response, method: &str) -> Result<Value, String> {
    if response
        .content_length()
        .is_some_and(|len| len > MAX_RPC_RESPONSE_BYTES as u64)
    {
        return Err(format!(
            "{method}: response exceeds {MAX_RPC_RESPONSE_BYTES}-byte limit"
        ));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("{method}: failed reading response body: {e}"))?
    {
        if body.len().saturating_add(chunk.len()) > MAX_RPC_RESPONSE_BYTES {
            return Err(format!(
                "{method}: response exceeds {MAX_RPC_RESPONSE_BYTES}-byte limit"
            ));
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|e| format!("{method}: response was not JSON: {e}"))
}

async fn rpc_call(
    client: &reqwest::Client,
    url: &str,
    method: &str,
    params: Value,
) -> Result<Value, String> {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    let response = client
        .post(url)
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("{method}: request failed: {e}"))?;
    let answer = read_json_bounded(response, method).await?;
    if let Some(error) = answer.get("error") {
        return Err(format!("{method}: {error}"));
    }
    answer
        .get("result")
        .cloned()
        .ok_or_else(|| format!("{method}: response has no result"))
}

/// A BFT checkpoint to sign. `signers` are the positions in `members` that
/// sign it; left out, every member whose keys a signing machine holds signs.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct BftJob {
    block: budlum_core::domain::producer::QuorumBlockSpec,
    chain_id: u64,
    epoch: u64,
    round: u64,
    members: Vec<budlum_core::chain::finality::ValidatorEntry>,
    #[serde(default)]
    signers: Vec<usize>,
}

/// The signatures one machine made for a job (`--write-share`).
#[derive(Debug, serde::Serialize, serde::Deserialize)]
enum BlockShare {
    Bft(Vec<budlum_core::domain::producer::BftShare>),
    Poa(Vec<budlum_core::domain::finality_adapter::PoAAuthoritySignature>),
}

/// A `PoA` block to sign.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct PoaJob {
    block: budlum_core::domain::producer::QuorumBlockSpec,
    authorities: Vec<budlum_core::domain::finality_adapter::PoAAuthorityKey>,
    /// A domain with admins: the authorities the hub admits now
    /// (`admittedAuthorities` of `bud_getDomainInfo`). Only they sign.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    admitted: Option<std::collections::BTreeSet<Address>>,
}

/// A DAG commitment job: causal round plus the authority set.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct DagJob {
    block: budlum_core::domain::producer::QuorumBlockSpec,
    round: u64,
    authorities: Vec<budlum_core::domain::finality_adapter::PoAAuthorityKey>,
}

/// A `PoH` commitment job: seed tick (used for heights 0/1), ladder tick count,
/// and the authority set.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct PohJob {
    block: budlum_core::domain::producer::QuorumBlockSpec,
    #[serde(default)]
    seed_tick: budlum_core::domain::Hash32,
    tick_count: usize,
    authorities: Vec<budlum_core::domain::finality_adapter::PoAAuthorityKey>,
}

/// A `PoSpace` commitment job: index into `QuorumKeys::authorities` identifying
/// the plot prover, optional deterministic challenge mining, and the authority
/// set.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct PospaceJob {
    block: budlum_core::domain::producer::QuorumBlockSpec,
    #[serde(default)]
    prover_index: usize,
    #[serde(default)]
    mine_block_hash: bool,
    authorities: Vec<budlum_core::domain::finality_adapter::PoAAuthorityKey>,
}

fn read_json<T: serde::de::DeserializeOwned>(path: &PathBuf, what: &str) -> Result<T, String> {
    serde_json::from_slice(
        &std::fs::read(path).map_err(|e| format!("cannot read {what} {}: {e}", path.display()))?,
    )
    .map_err(|e| format!("{} is not a {what}: {e}", path.display()))
}

fn parse_scheme_id(text: &str) -> Result<u16, String> {
    text.strip_prefix("0x")
        .filter(|digits| digits.len() == 4)
        .and_then(|digits| u16::from_str_radix(digits, 16).ok())
        .ok_or_else(|| format!("`{text}` is not a scheme id like 0x0001"))
}

/// The scheme statuses a job is signed and checked under.
fn job_schemes(cli: &Cli) -> Result<SchemeStatusRegistry, String> {
    SchemeStatusRegistry::with_disabled(&cli.disabled_scheme)
}

fn quorum_key_file(cli: &Cli) -> Result<&std::path::Path, String> {
    cli.quorum_keys
        .as_deref()
        .ok_or_else(|| "--quorum-keys is required".to_string())
}

/// The shares of the validators whose keys `key_file` holds.
fn sign_bft(
    key_file: &std::path::Path,
    job: &BftJob,
) -> Result<Vec<budlum_core::domain::producer::BftShare>, String> {
    let lane_message = budlum_core::domain::finality_adapter::domain_checkpoint_lane_message(
        job.chain_id,
        job.epoch,
        job.block.height,
        &hex::encode(job.block.block_hash),
    );
    let all: Vec<usize>;
    let signers = if job.signers.is_empty() {
        all = (0..job.members.len()).collect();
        &all
    } else {
        &job.signers
    };
    // The journal keeps the key file locked until the block is signed.
    let (mut members, _journal) = budlum_core::domain::quorum_keys::bft_members(
        key_file,
        &job.members,
        signers,
        job.block.height,
        &lane_message,
    )?;
    members
        .iter_mut()
        .map(|member| {
            budlum_core::domain::producer::sign_bft_share(
                &job.block,
                job.chain_id,
                job.epoch,
                member,
            )
        })
        .collect()
}

fn sign_poa(
    cli: &Cli,
    job: &PoaJob,
) -> Result<Vec<budlum_core::domain::finality_adapter::PoAAuthoritySignature>, String> {
    // The journal keeps the key file locked until the block is signed.
    let (signers, _journal) = budlum_core::domain::quorum_keys::authority_signers(
        quorum_key_file(cli)?,
        &job.block,
        job.admitted.as_ref(),
    )?;
    budlum_core::domain::producer::sign_poa_shares(
        &job_schemes(cli)?,
        &job.block,
        &job.authorities,
        &signers,
    )
}

fn build_bft(
    cli: &Cli,
    path: &PathBuf,
) -> Result<budlum_core::domain::VerifiedDomainCommitment, String> {
    let job: BftJob = read_json(path, "BftJob")?;
    let mut shares = Vec::new();
    for path in &cli.shares {
        match read_json(path, "BlockShare")? {
            BlockShare::Bft(more) => shares.extend(more),
            BlockShare::Poa(_) => {
                return Err(format!("{} holds PoA signatures", path.display()));
            }
        }
    }
    if let Some(key_file) = &cli.quorum_keys {
        shares.extend(sign_bft(key_file, &job)?);
    }
    let built = budlum_core::domain::producer::combine_bft_commitment(
        &job.block,
        job.chain_id,
        job.epoch,
        job.round,
        &job.members,
        &shares,
    )?;
    budlum_core::domain::producer::finalized(&job_schemes(cli)?, &job.block.domain, built, None)
}

/// `--write-share`: the signatures of this machine's keys over the job.
fn write_share(cli: &Cli, out: &std::path::Path) -> Result<(), String> {
    let (block, share) = if let Some(path) = &cli.bft_spec {
        let job: BftJob = read_json(path, "BftJob")?;
        let share = BlockShare::Bft(sign_bft(quorum_key_file(cli)?, &job)?);
        (job.block, share)
    } else if let Some(path) = &cli.poa_spec {
        let job: PoaJob = read_json(path, "PoaJob")?;
        let share = BlockShare::Poa(sign_poa(cli, &job)?);
        (job.block, share)
    } else {
        return Err("--write-share signs a --bft-spec or a --poa-spec".into());
    };
    let text = serde_json::to_string_pretty(&share).map_err(|e| format!("share: {e}"))?;
    std::fs::write(out, text).map_err(|e| format!("cannot write {}: {e}", out.display()))?;
    println!(
        "signed block {} of domain {} (hash {}): {}",
        block.height,
        block.domain.id,
        hex::encode(block.block_hash),
        out.display()
    );
    Ok(())
}

/// The address of authority `index` in the key file: the `PoSpace` prover. Its
/// address decides the plot, so the block is mined before anything signs it.
fn prover_address(cli: &Cli, index: usize) -> Result<Address, String> {
    let keys = QuorumKeys::load(quorum_key_file(cli)?)?.authority_keypairs()?;
    keys.get(index)
        .map(|prover| Address::from(prover.public_key().ed))
        .ok_or_else(|| {
            format!(
                "PoSpace prover_index {index} is out of range for {} signers",
                keys.len()
            )
        })
}

fn build_poa(
    cli: &Cli,
    path: &PathBuf,
) -> Result<budlum_core::domain::VerifiedDomainCommitment, String> {
    let job: PoaJob = read_json(path, "PoaJob")?;
    let mut signatures = Vec::new();
    for path in &cli.shares {
        match read_json(path, "BlockShare")? {
            BlockShare::Poa(more) => signatures.extend(more),
            BlockShare::Bft(_) => {
                return Err(format!("{} holds BFT signatures", path.display()));
            }
        }
    }
    if cli.quorum_keys.is_some() {
        signatures.extend(sign_poa(cli, &job)?);
    }
    let schemes = job_schemes(cli)?;
    let built = budlum_core::domain::producer::combine_poa_commitment(
        &schemes,
        &job.block,
        &job.authorities,
        &signatures,
    )?;
    budlum_core::domain::producer::finalized(
        &schemes,
        &job.block.domain,
        built,
        job.admitted.as_ref(),
    )
}

fn build_dag(
    cli: &Cli,
    path: &PathBuf,
) -> Result<budlum_core::domain::VerifiedDomainCommitment, String> {
    let job: DagJob = read_json(path, "DagJob")?;
    // The journal keeps the key file locked until the block is signed.
    let (signers, _journal) = budlum_core::domain::quorum_keys::authority_signers(
        quorum_key_file(cli)?,
        &job.block,
        None,
    )?;
    budlum_core::domain::producer::build_dag_commitment(
        &job_schemes(cli)?,
        &job.block,
        job.round,
        &job.authorities,
        &signers,
    )
}

fn build_poh(
    cli: &Cli,
    path: &PathBuf,
) -> Result<budlum_core::domain::VerifiedDomainCommitment, String> {
    let job: PohJob = read_json(path, "PohJob")?;
    // The journal keeps the key file locked until the block is signed.
    let (signers, _journal) = budlum_core::domain::quorum_keys::authority_signers(
        quorum_key_file(cli)?,
        &job.block,
        None,
    )?;
    budlum_core::domain::producer::build_poh_commitment(
        &job_schemes(cli)?,
        &job.block,
        job.seed_tick,
        job.tick_count,
        &job.authorities,
        &signers,
    )
}

fn build_pospace(
    cli: &Cli,
    path: &PathBuf,
) -> Result<budlum_core::domain::VerifiedDomainCommitment, String> {
    let mut job: PospaceJob = read_json(path, "PospaceJob")?;
    let prover = prover_address(cli, job.prover_index)?;
    if job.mine_block_hash {
        budlum_core::domain::producer::mine_pospace_block_hash(&mut job.block, &prover)?;
    }
    // The journal keeps the key file locked until the block is signed.
    let (signers, _journal) = budlum_core::domain::quorum_keys::authority_signers(
        quorum_key_file(cli)?,
        &job.block,
        None,
    )?;
    budlum_core::domain::producer::build_pospace_commitment(
        &job_schemes(cli)?,
        &job.block,
        job.prover_index,
        &job.authorities,
        &signers,
    )
}

fn load_payload(cli: &Cli) -> Result<budlum_core::domain::VerifiedDomainCommitment, String> {
    if let Some(path) = &cli.bft_spec {
        return build_bft(cli, path);
    }
    if let Some(path) = &cli.poa_spec {
        return build_poa(cli, path);
    }
    if let Some(path) = &cli.dag_spec {
        return build_dag(cli, path);
    }
    if let Some(path) = &cli.poh_spec {
        return build_poh(cli, path);
    }
    if let Some(path) = &cli.pospace_spec {
        return build_pospace(cli, path);
    }
    if let Some(path) = &cli.pow_spec {
        let spec: budlum_core::domain::producer::PowChainSpec = serde_json::from_slice(
            &std::fs::read(path)
                .map_err(|e| format!("cannot read PoW spec {}: {e}", path.display()))?,
        )
        .map_err(|e| format!("{} is not a PowChainSpec: {e}", path.display()))?;
        return budlum_core::domain::producer::build_pow_commitment(&spec);
    }
    if let Some(path) = &cli.bitcoin_spec {
        let spec: budlum_core::domain::producer::BitcoinSpvChainSpec = serde_json::from_slice(
            &std::fs::read(path)
                .map_err(|e| format!("cannot read Bitcoin spec {}: {e}", path.display()))?,
        )
        .map_err(|e| format!("{} is not a BitcoinSpvChainSpec: {e}", path.display()))?;
        if spec
            .blocks
            .iter()
            .any(|block: &budlum_core::domain::producer::BitcoinBlockContent| block.bits == 0)
        {
            return Err(format!(
                "{} contains a BitcoinBlockContent with zero compact bits",
                path.display()
            ));
        }
        return budlum_core::domain::producer::build_bitcoin_spv_commitment(&spec);
    }
    let path = cli
        .payload
        .as_ref()
        .ok_or_else(|| "--payload, --pow-spec, or --bitcoin-spec is required".to_string())?;
    serde_json::from_slice(
        &std::fs::read(path).map_err(|e| format!("cannot read payload {}: {e}", path.display()))?,
    )
    .map_err(|e| format!("payload is not a VerifiedDomainCommitment: {e}"))
}

/// A client whose TLS stack is ready to use.
///
/// reqwest is built against `rustls-tls-webpki-roots-no-provider`, so
/// `Client::new()` panics unless a process-wide provider is installed first.
/// The install is idempotent and keeps an existing default, and doing it here
/// rather than only in `main` covers every entry point - including a test that
/// calls `run` directly, which is the path a `main`-only install leaves open.
fn http_client() -> Result<reqwest::Client, String> {
    budlum_core::crypto::tls::install_default_provider();
    reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(5))
        .timeout(std::time::Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("HTTP client: {e}"))
}

use budlum_core::wallet::handover::{ListedDevices, ServiceKey};

/// The account that carries domain blocks and pays for them.
struct Wallet {
    key: tokio::sync::Mutex<ServiceKey>,
    chain_id: u64,
    fee: u64,
    /// The transaction signed last. The same block goes out in it again: a
    /// second one of the same nonce would be an underpriced rival of it, and
    /// each signature spends a one-time leaf of the key.
    last: tokio::sync::Mutex<Option<Transaction>>,
}

/// The chain id of the node at `url`, which has to be the one the operator
/// named.
async fn hub_chain_id(client: &reqwest::Client, url: &str, requested: u64) -> Result<u64, String> {
    bind_signing_chain_id(
        quantity(
            &rpc_call(client, url, "bud_chainId", serde_json::json!([])).await?,
            "bud_chainId",
        )?,
        requested,
    )
}

impl Wallet {
    /// The wallet `--key-file` names, or `None` without one.
    fn open(cli: &Cli) -> Result<Option<Self>, String> {
        let Some(key_file) = &cli.key_file else {
            return Ok(None);
        };
        let chain_id = cli.signing_chain_id.ok_or_else(|| {
            "--signing-chain-id is required to submit a domain commitment".to_string()
        })?;
        Ok(Some(Self {
            key: tokio::sync::Mutex::new(ServiceKey::open(key_file, cli.password_file.as_deref())?),
            chain_id,
            fee: cli.fee,
            last: tokio::sync::Mutex::default(),
        }))
    }

    /// The devices the chain lists for `account`.
    async fn listed(
        client: &reqwest::Client,
        url: &str,
        account: &Address,
    ) -> Result<ListedDevices, String> {
        let account = serde_json::json!([format!("0x{}", account.to_hex())]);
        ListedDevices::from_json(&rpc_call(client, url, "bud_getAuthPolicy", account).await?)
    }

    /// Bring a restored key file up to the chain before its first signature.
    async fn catch_up(&self, client: &reqwest::Client, url: &str) -> Result<(), String> {
        let key = self.key.lock().await;
        key.catch_up(&Self::listed(client, url, &key.address()).await?)
    }

    /// Sign `payload` into a transaction and send it to the node at `url`.
    /// The caller has checked that the node answers for this wallet's chain.
    async fn submit(
        &self,
        client: &reqwest::Client,
        url: &str,
        payload: budlum_core::domain::VerifiedDomainCommitment,
    ) -> Result<(), String> {
        let mut key = self.key.lock().await;
        let nonce = quantity(
            &rpc_call(
                client,
                url,
                "bud_getNonce",
                serde_json::json!([key.address().to_hex()]),
            )
            .await?,
            "bud_getNonce",
        )?;
        // A handover step that fails is taken again with the next block.
        let nonce = match self.hand_over(client, url, &mut key, nonce).await {
            Ok(nonce) => nonce,
            Err(why) => {
                eprintln!("the wallet's device handover waits: {why}");
                nonce
            }
        };
        let hash = self
            .send(
                client,
                url,
                &key,
                nonce,
                TransactionType::Settlement(SettlementTx::SubmitCommitment(Box::new(payload))),
            )
            .await?;
        println!("submitted domain commitment transaction {hash}");
        Ok(())
    }

    /// Send the policy change the device's handover needs next, if any, and
    /// return the account's next nonce.
    async fn hand_over(
        &self,
        client: &reqwest::Client,
        url: &str,
        key: &mut ServiceKey,
        nonce: u64,
    ) -> Result<u64, String> {
        if !key.handover_due()? {
            return Ok(nonce);
        }
        let listed = Self::listed(client, url, &key.address()).await?;
        let Some(change) = key.handover(&listed, self.chain_id)? else {
            return Ok(nonce);
        };
        let hash = self.send(client, url, key, nonce, change).await?;
        println!("the wallet's device key is nearly spent; its handover goes on with {hash}");
        nonce.checked_add(1).ok_or_else(|| "nonce overflow".into())
    }

    async fn send(
        &self,
        client: &reqwest::Client,
        url: &str,
        key: &ServiceKey,
        nonce: u64,
        tx_type: TransactionType,
    ) -> Result<String, String> {
        let mut last = self.last.lock().await;
        let transaction = match last.take() {
            Some(sent) if sent.nonce == nonce && sent.tx_type == tx_type => sent,
            _ => {
                let mut transaction = Transaction::new_with_chain_id(
                    key.address(),
                    Address::zero(),
                    0,
                    self.fee,
                    nonce,
                    Vec::new(),
                    self.chain_id,
                    tx_type,
                );
                key.sign(&mut transaction)?;
                transaction
            }
        };
        let transaction = last.insert(transaction);
        let raw = serde_json::to_value(&*transaction).map_err(|e| format!("transaction: {e}"))?;
        let hash = transaction.hash.clone();
        // The pool takes a block the chain will refuse and says nothing. A
        // node that gives no verdict does not stop the send.
        let verdict = rpc_call(client, url, "bud_txPrecheck", serde_json::json!([raw])).await;
        if let Some(why) = verdict
            .as_ref()
            .ok()
            .and_then(budlum_core::wallet::execution_refusal)
        {
            return Err(format!("the hub refuses this transaction: {why}"));
        }
        match rpc_call(
            client,
            url,
            "bud_sendRawTransaction",
            serde_json::json!([raw]),
        )
        .await
        {
            // The node's pool holds it already and keeps offering it.
            Err(why) if why.contains("DuplicateTransaction") => Ok(hash),
            Err(why) => {
                if why.contains("TransactionExpired") {
                    *last = None;
                }
                Err(why)
            }
            Ok(_) => Ok(hash),
        }
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    if let Some(domain) = cli.follow.follow {
        return domain_follow::run(&cli, domain).await;
    }
    if let Some(path) = &cli.write_share {
        return write_share(&cli, path);
    }
    let payload = load_payload(&cli)?;
    if let Some(path) = &cli.write_payload {
        let text = serde_json::to_string_pretty(&payload)
            .map_err(|e| format!("payload serialization: {e}"))?;
        std::fs::write(path, text)
            .map_err(|e| format!("cannot write payload {}: {e}", path.display()))?;
        println!("wrote domain commitment payload to {}", path.display());
        return Ok(());
    }
    let wallet =
        Wallet::open(&cli)?.ok_or_else(|| "--key-file is required to submit".to_string())?;
    let client = http_client()?;
    hub_chain_id(&client, &cli.rpc_url, wallet.chain_id).await?;
    wallet.catch_up(&client, &cli.rpc_url).await?;
    wallet.submit(&client, &cli.rpc_url, payload).await
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    match run(Cli::parse()).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("budlum-domain-producer: {error}");
            std::process::ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gap_04_quantity_parser_enforces_canonical_bounds() {
        assert_eq!(quantity(&serde_json::json!("0x2a"), "nonce").unwrap(), 42);
        assert_eq!(quantity(&serde_json::json!("100"), "nonce").unwrap(), 100);
        assert!(quantity(&serde_json::json!(42), "nonce").is_err());
        assert!(quantity(&serde_json::json!("0xzz"), "nonce").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn test_gap_04_the_key_file_door_refuses_group_or_world_accessible_file() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!(
            "budlum_domain_producer_keys_{}.json",
            std::process::id()
        ));
        std::fs::write(&path, "{}").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let cli = Cli {
            rpc_url: "http://127.0.0.1:8545".into(),
            payload: None,
            pow_spec: None,
            bitcoin_spec: None,
            bft_spec: None,
            poa_spec: None,
            dag_spec: None,
            poh_spec: None,
            pospace_spec: None,
            quorum_keys: Some(path.clone()),
            shares: Vec::new(),
            write_share: None,
            write_payload: Some(path.clone()),
            key_file: None,
            password_file: None,
            fee: 1_000,
            disabled_scheme: Vec::new(),
            follow: domain_follow::FollowArgs::default(),
            signing_chain_id: None,
        };
        let err = prover_address(&cli, 0).expect_err("0644 quorum keys file must be refused");
        let _ = std::fs::remove_file(&path);
        assert!(err.contains("chmod 600"), "unexpected error: {err}");
    }

    #[test]
    fn a_node_cannot_choose_the_producers_signing_network() {
        assert_eq!(
            bind_signing_chain_id(45_261, 45_261).expect("named network agrees"),
            45_261
        );
        let error = bind_signing_chain_id(45_260, 45_261)
            .expect_err("another network's RPC answer must be refused");
        assert!(error.contains("refusing to sign"), "{error}");
    }

    #[tokio::test]
    async fn submission_checks_the_network_before_signing_or_sending() {
        use super::domain_client_test_support::{rpc, Files};
        use budlum_core::core::transaction::TransactionType;
        use budlum_core::settlement::domains::SettlementTx;

        let files = Files::new();
        let cli = |url| Cli {
            rpc_url: url,
            payload: Some(files.payload.clone()),
            pow_spec: None,
            bitcoin_spec: None,
            bft_spec: None,
            poa_spec: None,
            dag_spec: None,
            poh_spec: None,
            pospace_spec: None,
            quorum_keys: None,
            shares: Vec::new(),
            write_share: None,
            write_payload: None,
            key_file: Some(files.key.clone()),
            password_file: Some(files.password.clone()),
            signing_chain_id: Some(45262),
            fee: 1_000,
            disabled_scheme: Vec::new(),
            follow: domain_follow::FollowArgs::default(),
        };
        let (url, calls, server) = rpc(45260).await;
        let error = super::run(cli(url))
            .await
            .expect_err("a node on another network must not sign");
        assert!(error.contains("refusing to sign"), "{error}");
        assert_eq!(*calls.methods.lock().unwrap(), ["bud_chainId"]);
        assert!(calls.transactions.lock().unwrap().is_empty());
        server.stop().unwrap();

        let (url, calls, server) = rpc(45262).await;
        super::run(cli(url))
            .await
            .expect("the named network submits");
        assert_eq!(
            *calls.methods.lock().unwrap(),
            ["bud_chainId", "bud_getNonce", "bud_sendRawTransaction"]
        );
        let transactions = calls.transactions.lock().unwrap();
        assert_eq!(transactions.len(), 1);
        let tx = &transactions[0];
        assert_eq!(tx.chain_id, 45262);
        assert!(matches!(
            tx.tx_type,
            TransactionType::Settlement(SettlementTx::SubmitCommitment(_))
        ));
        assert!(
            tx.verify_in(&budlum_core::crypto::scheme::SchemeStatusRegistry::genesis()),
            "the submitted transaction is signed"
        );
        server.stop().unwrap();
    }

    /// The pool takes a block the chain will refuse, so the producer used to
    /// print `submitted` for it and nobody learned the reason.
    #[tokio::test]
    async fn a_block_the_hub_refuses_is_not_sent() {
        use super::domain_client_test_support::{rpc, Files};
        let files = Files::new();
        let path = |path: &std::path::Path| path.display().to_string();
        let (url, calls, server) = rpc(45262).await;
        *calls.verdict.lock().unwrap() = Some("Commitment not finalized: no quorum");
        let cli = Cli::parse_from([
            "budlum-domain-producer",
            "--rpc-url",
            &url,
            "--payload",
            &path(&files.payload),
            "--key-file",
            &path(&files.key),
            "--password-file",
            &path(&files.password),
            "--signing-chain-id",
            "45262",
        ]);
        let error = super::run(cli).await.expect_err("the hub refuses it");
        assert!(error.contains("no quorum"), "{error}");
        assert!(calls.transactions.lock().unwrap().is_empty());
        server.stop().unwrap();
    }

    #[test]
    fn bitcoin_spec_builds_a_verified_commitment() {
        use budlum_core::domain::producer::{
            build_bitcoin_spv_commitment, BitcoinBlockContent, BitcoinSpvChainSpec,
        };
        use budlum_core::domain::{
            default_domain, ConsensusKind, FinalityProof, PoWDomainParameters, BITCOIN_SPV_ADAPTER,
        };

        let mut domain = default_domain(3, ConsensusKind::PoW, 0, BITCOIN_SPV_ADAPTER, 1);
        domain.pow_parameters = Some(PoWDomainParameters {
            min_difficulty_bits: 1,
            max_difficulty_bits: 16,
            min_cumulative_work: 2,
            max_headers: 8,
        });
        let spec = BitcoinSpvChainSpec {
            domain,
            parent_hash: [0u8; 32],
            height: 1,
            sequence: 0,
            producer: None,
            blocks: vec![BitcoinBlockContent {
                version: 1,
                merkle_root: [0x55; 32],
                timestamp: 1_700_000_000,
                bits: 0x207f_ffff,
            }],
        };
        let dir = tempfile::tempdir().unwrap();
        let spec_path = dir.path().join("btc.json");
        std::fs::write(&spec_path, serde_json::to_vec(&spec).unwrap()).unwrap();
        let cli = Cli {
            rpc_url: "http://127.0.0.1:8545".into(),
            payload: None,
            pow_spec: None,
            bitcoin_spec: Some(spec_path),
            bft_spec: None,
            poa_spec: None,
            dag_spec: None,
            poh_spec: None,
            pospace_spec: None,
            quorum_keys: None,
            shares: Vec::new(),
            write_share: None,
            write_payload: None,
            key_file: None,
            password_file: None,
            signing_chain_id: None,
            fee: 1_000,
            disabled_scheme: Vec::new(),
            follow: domain_follow::FollowArgs::default(),
        };
        let loaded = load_payload(&cli).unwrap();
        let direct = build_bitcoin_spv_commitment(&spec).unwrap();
        assert_eq!(loaded.commitment, direct.commitment);
        assert!(matches!(loaded.proof, FinalityProof::BitcoinSpv { .. }));
    }

    #[test]
    fn cli_rejects_conflicting_spec_flags_and_missing_quorum_keys() {
        for flag in ["--dag-spec", "--poh-spec", "--pospace-spec"] {
            assert!(Cli::try_parse_from([
                "budlum-domain-producer",
                flag,
                "spec.json",
                "--quorum-keys",
                "keys.json",
                "--write-payload",
                "out.json",
            ])
            .is_ok());
            assert!(Cli::try_parse_from([
                "budlum-domain-producer",
                flag,
                "spec.json",
                "--write-payload",
                "out.json",
            ])
            .is_err());
        }
        let conflicting = Cli::try_parse_from([
            "budlum-domain-producer",
            "--dag-spec",
            "dag.json",
            "--poh-spec",
            "poh.json",
            "--quorum-keys",
            "keys.json",
            "--write-payload",
            "out.json",
        ]);
        assert!(
            conflicting.is_err(),
            "two spec flags in one invocation must fail closed rather than silently dropping one"
        );
    }

    #[test]
    fn a_share_needs_keys_and_a_job_needs_keys_or_shares() {
        let parse = |args: &[&str]| {
            Cli::try_parse_from(
                std::iter::once("budlum-domain-producer").chain(args.iter().copied()),
            )
        };
        let out = ["--write-payload", "out.json"];
        for flag in ["--bft-spec", "--poa-spec"] {
            assert!(
                parse(&[flag, "job.json", "--share", "a", "--share", "b", out[0], out[1]]).is_ok()
            );
            assert!(parse(&[flag, "job.json", "--quorum-keys", "k", out[0], out[1]]).is_ok());
            assert!(parse(&[flag, "job.json", out[0], out[1]]).is_err());
            assert!(parse(&[flag, "job.json", "--quorum-keys", "k", "--write-share", "s"]).is_ok());
            assert!(parse(&[flag, "job.json", "--share", "a", "--write-share", "s"]).is_err());
        }
        // A share of any other job would be written over the wrong bytes.
        assert!(parse(&[
            "--dag-spec",
            "job.json",
            "--quorum-keys",
            "k",
            "--write-share",
            "s"
        ])
        .is_err());
    }

    /// Four signers on four machines: each signs the job with its own key
    /// file, and a fifth machine without a key builds the payload.
    #[cfg(unix)]
    #[tokio::test]
    async fn signers_on_their_own_machines_make_one_payload() {
        use budlum_core::consensus::ldf::sig::BudlRow;
        use budlum_core::domain::producer::QuorumBlockSpec;
        use budlum_core::domain::quorum_keys::{
            bft_validator_set_hash, generate_bft, generate_poa, poa_authority_keys,
            DomainQuorumRecord,
        };
        use budlum_core::domain::{default_domain, ConsensusKind, VerifiedDomainCommitment};

        const CHAIN: u64 = 45_262;
        let dir = tempfile::tempdir().unwrap();
        let at = |name: String| dir.path().join(name).to_str().unwrap().to_owned();
        let run = |args: Vec<String>| {
            super::run(
                Cli::try_parse_from(
                    std::iter::once("budlum-domain-producer".to_owned()).chain(args),
                )
                .unwrap(),
            )
        };
        let block = |domain: budlum_core::domain::ConsensusDomain| QuorumBlockSpec {
            domain,
            parent_hash: [0; 32],
            block_hash: [0x22; 32],
            height: 1,
            sequence: 1,
            timestamp_ms: 1_700_000_000_000,
            producer: None,
            state_root: [0x33; 32],
            tx_root: [0x44; 32],
            event_root: [0x55; 32],
            hub_echo: None,
            echo_header: None,
            delivered: Vec::new(),
            sent: Vec::new(),
        };

        let (mut poa, mut bft) = (DomainQuorumRecord::default(), DomainQuorumRecord::default());
        for machine in 0..4 {
            let (keys, record) = generate_poa(1, CHAIN).unwrap();
            keys.write_new(at(format!("poa{machine}.keys")).as_ref(), None)
                .unwrap();
            poa.poa_authority_keys.extend(record.poa_authority_keys);
            let set = generate_bft(1, CHAIN, BudlRow::TestFast, 0).unwrap();
            set.keys
                .write_new(at(format!("bft{machine}.keys")).as_ref(), None)
                .unwrap();
            bft.bft_validators.extend(set.record.bft_validators);
        }
        let authorities = poa_authority_keys(&poa.poa_authority_keys).unwrap();
        let members: Vec<_> = bft
            .bft_validators
            .iter()
            .map(|record| record.entry().unwrap())
            .collect();
        let mut poa_domain =
            default_domain(7, ConsensusKind::PoA, CHAIN, "poa-authority-quorum", 1);
        poa_domain.validator_set_hash =
            budlum_core::domain::finality_adapter::poa_pq_authority_set_hash(
                &poa_domain,
                &authorities,
            )
            .unwrap();
        std::fs::write(
            at("poa.job".into()),
            serde_json::to_vec(&PoaJob {
                block: block(poa_domain),
                authorities,
                admitted: None,
            })
            .unwrap(),
        )
        .unwrap();

        // The same signers finalize a BFT domain and a PoS domain.
        for (kind, adapter) in [
            (ConsensusKind::Bft, "bft-quorum-commit"),
            (ConsensusKind::PoS, "pos-qc-finality"),
        ] {
            let mut domain = default_domain(8, kind.clone(), CHAIN, adapter, 1);
            domain.validator_set_hash = bft_validator_set_hash(&members).unwrap();
            std::fs::write(
                at(format!("{kind:?}.job")),
                serde_json::to_vec(&BftJob {
                    block: block(domain),
                    chain_id: CHAIN,
                    epoch: 0,
                    round: 0,
                    members: members.clone(),
                    signers: Vec::new(),
                })
                .unwrap(),
            )
            .unwrap();
        }

        for (flag, job, keys) in [
            ("--poa-spec", "poa.job", "poa"),
            ("--bft-spec", "Bft.job", "bft"),
            ("--bft-spec", "PoS.job", "bft"),
        ] {
            let share = |machine: usize| at(format!("{job}.share{machine}"));
            for machine in 0..3 {
                run(vec![
                    flag.into(),
                    at(job.into()),
                    "--quorum-keys".into(),
                    at(format!("{keys}{machine}.keys")),
                    "--write-share".into(),
                    share(machine),
                ])
                .await
                .unwrap();
            }
            let combine = |machines: usize| {
                let mut args = vec![flag.to_owned(), at(job.into())];
                for machine in 0..machines {
                    args.extend(["--share".to_owned(), share(machine)]);
                }
                args.extend(["--write-payload".to_owned(), at(format!("{job}.payload"))]);
                run(args)
            };
            let short = combine(2).await.expect_err("two of four are no quorum");
            assert!(!std::path::Path::new(&at(format!("{job}.payload"))).exists());
            assert!(!short.is_empty());
            combine(3).await.unwrap();
            let written: VerifiedDomainCommitment =
                serde_json::from_slice(&std::fs::read(at(format!("{job}.payload"))).unwrap())
                    .unwrap();
            assert_eq!(written.commitment.domain_height, 1);
        }

        // Shares of the other kind of set do not count.
        let mixed = run(vec![
            "--poa-spec".into(),
            at("poa.job".into()),
            "--share".into(),
            at("Bft.job.share0".into()),
            "--write-payload".into(),
            at("mixed.payload".into()),
        ])
        .await
        .expect_err("BFT signatures over a PoA job");
        assert!(mixed.contains("holds BFT signatures"), "{mixed}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dag_poh_and_pospace_specs_write_finalizable_payloads() {
        use budlum_core::domain::finality_adapter::{
            poa_pq_authority_set_hash, DagFinalityAdapter, DomainFinalityAdapter, FinalityProof,
            FinalityStatus, PoAAuthorityKey, PohFinalityAdapter, PospaceFinalityAdapter,
        };
        use budlum_core::domain::producer::QuorumBlockSpec;
        use budlum_core::domain::{default_domain, ConsensusKind, VerifiedDomainCommitment};
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let keys_path = dir.path().join("quorum_keys.json");

        let mut authorities = Vec::new();
        let mut authority_seeds = Vec::new();
        for idx in 0..3u8 {
            let pq_seed = [idx + 0x21; 32];
            let ed_seed = [idx + 0x61; 32];
            let kp =
                budlum_core::crypto::authority::AuthorityKeypair::from_seeds(&pq_seed, &ed_seed)
                    .unwrap();
            let pubkey = kp.public_key();
            authorities.push(PoAAuthorityKey {
                authority: Address::from(pubkey.ed),
                public_key: pubkey.encode(),
            });
            if idx < 2 {
                authority_seeds.push([hex::encode(pq_seed), hex::encode(ed_seed)]);
            }
        }
        let mut keys = QuorumKeys::default();
        keys.authorities = authority_seeds;
        std::fs::write(&keys_path, serde_json::to_vec(&keys).unwrap()).unwrap();
        std::fs::set_permissions(&keys_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let make_block = |id: u32, kind: ConsensusKind, adapter: &str| {
            let mut domain = default_domain(id, kind, 0, adapter, 1);
            domain.domain_chain_id = 45_262 + u64::from(id);
            domain.config_hash = [id as u8; 32];
            domain.validator_set_hash = poa_pq_authority_set_hash(&domain, &authorities).unwrap();
            QuorumBlockSpec {
                domain,
                parent_hash: [0x11; 32],
                block_hash: [0x22; 32],
                height: 2,
                sequence: 1,
                timestamp_ms: 1_700_000_000_000,
                producer: Some(authorities[0].authority),
                state_root: [0x33; 32],
                tx_root: [0x44; 32],
                event_root: [0x55; 32],
                hub_echo: None,
                echo_header: None,
                delivered: Vec::new(),
                sent: Vec::new(),
            }
        };

        // 1. --dag-spec
        let dag_block = make_block(11, ConsensusKind::Dag, "dag-tip-vote-v1");
        let dag_domain = dag_block.domain.clone();
        let dag_job = DagJob {
            block: dag_block,
            round: 5,
            authorities: authorities.clone(),
        };
        let dag_spec_path = dir.path().join("dag_job.json");
        let dag_out_path = dir.path().join("dag_out.json");
        std::fs::write(&dag_spec_path, serde_json::to_vec(&dag_job).unwrap()).unwrap();
        super::run(
            Cli::try_parse_from([
                "budlum-domain-producer",
                "--dag-spec",
                dag_spec_path.to_str().unwrap(),
                "--quorum-keys",
                keys_path.to_str().unwrap(),
                "--write-payload",
                dag_out_path.to_str().unwrap(),
            ])
            .unwrap(),
        )
        .await
        .unwrap();
        let dag_written: VerifiedDomainCommitment =
            serde_json::from_slice(&std::fs::read(&dag_out_path).unwrap()).unwrap();
        assert!(matches!(dag_written.proof, FinalityProof::DagPq { .. }));
        assert_eq!(
            DagFinalityAdapter
                .verify_finality_in(
                    &budlum_core::crypto::scheme::SchemeStatusRegistry::genesis(),
                    &dag_domain,
                    &dag_written.commitment,
                    &dag_written.proof,
                )
                .unwrap(),
            FinalityStatus::Finalized
        );

        // 2. --poh-spec
        let poh_block = make_block(12, ConsensusKind::Poh, "poh-hash-chain-v1");
        let poh_domain = poh_block.domain.clone();
        let poh_job = PohJob {
            seed_tick: poh_block.parent_hash,
            tick_count: 8,
            block: poh_block,
            authorities: authorities.clone(),
        };
        let poh_spec_path = dir.path().join("poh_job.json");
        let poh_out_path = dir.path().join("poh_out.json");
        std::fs::write(&poh_spec_path, serde_json::to_vec(&poh_job).unwrap()).unwrap();
        super::run(
            Cli::try_parse_from([
                "budlum-domain-producer",
                "--poh-spec",
                poh_spec_path.to_str().unwrap(),
                "--quorum-keys",
                keys_path.to_str().unwrap(),
                "--write-payload",
                poh_out_path.to_str().unwrap(),
            ])
            .unwrap(),
        )
        .await
        .unwrap();
        let poh_written: VerifiedDomainCommitment =
            serde_json::from_slice(&std::fs::read(&poh_out_path).unwrap()).unwrap();
        assert!(matches!(poh_written.proof, FinalityProof::PohPq { .. }));
        assert_eq!(
            PohFinalityAdapter
                .verify_finality_in(
                    &budlum_core::crypto::scheme::SchemeStatusRegistry::genesis(),
                    &poh_domain,
                    &poh_written.commitment,
                    &poh_written.proof,
                )
                .unwrap(),
            FinalityStatus::Finalized
        );

        // 3. --pospace-spec with deterministic challenge mining
        let pos_block = make_block(13, ConsensusKind::Pospace, "pospace-plot-v1");
        let pos_domain = pos_block.domain.clone();
        let pos_job = PospaceJob {
            block: pos_block,
            prover_index: 0,
            mine_block_hash: true,
            authorities: authorities.clone(),
        };
        let pos_spec_path = dir.path().join("pos_job.json");
        let pos_out_path = dir.path().join("pos_out.json");
        std::fs::write(&pos_spec_path, serde_json::to_vec(&pos_job).unwrap()).unwrap();
        super::run(
            Cli::try_parse_from([
                "budlum-domain-producer",
                "--pospace-spec",
                pos_spec_path.to_str().unwrap(),
                "--quorum-keys",
                keys_path.to_str().unwrap(),
                "--write-payload",
                pos_out_path.to_str().unwrap(),
            ])
            .unwrap(),
        )
        .await
        .unwrap();
        let pos_written: VerifiedDomainCommitment =
            serde_json::from_slice(&std::fs::read(&pos_out_path).unwrap()).unwrap();
        assert!(matches!(pos_written.proof, FinalityProof::PospacePq { .. }));
        assert_eq!(
            PospaceFinalityAdapter
                .verify_finality_in(
                    &budlum_core::crypto::scheme::SchemeStatusRegistry::genesis(),
                    &pos_domain,
                    &pos_written.commitment,
                    &pos_written.proof,
                )
                .unwrap(),
            FinalityStatus::Finalized
        );

        // One block per height: the key file signs no second one.
        let mut second_dag = dag_job;
        second_dag.block.block_hash = [0x23; 32];
        let mut second_poh = poh_job;
        second_poh.block.block_hash = [0x23; 32];
        let mut second_pos: PospaceJob =
            serde_json::from_slice(&std::fs::read(&pos_spec_path).unwrap()).unwrap();
        second_pos.block.block_hash = [0x23; 32];
        for (flag, job) in [
            ("--dag-spec", serde_json::to_vec(&second_dag).unwrap()),
            ("--poh-spec", serde_json::to_vec(&second_poh).unwrap()),
            ("--pospace-spec", serde_json::to_vec(&second_pos).unwrap()),
        ] {
            let path = dir.path().join("second_job.json");
            std::fs::write(&path, job).unwrap();
            let refused = super::run(
                Cli::try_parse_from([
                    "budlum-domain-producer",
                    flag,
                    path.to_str().unwrap(),
                    "--quorum-keys",
                    keys_path.to_str().unwrap(),
                    "--write-payload",
                    dir.path().join("second.json").to_str().unwrap(),
                ])
                .unwrap(),
            )
            .await
            .expect_err("a second block at one height");
            assert!(
                refused.contains("already signed another block"),
                "{flag}: {refused}"
            );
        }

        // 4. Out-of-bounds prover_index fails closed
        let mut bad_pos_job = pos_job;
        bad_pos_job.prover_index = 99;
        let bad_pos_path = dir.path().join("bad_pos_job.json");
        std::fs::write(&bad_pos_path, serde_json::to_vec(&bad_pos_job).unwrap()).unwrap();
        let err = super::run(
            Cli::try_parse_from([
                "budlum-domain-producer",
                "--pospace-spec",
                bad_pos_path.to_str().unwrap(),
                "--quorum-keys",
                keys_path.to_str().unwrap(),
                "--write-payload",
                pos_out_path.to_str().unwrap(),
            ])
            .unwrap(),
        )
        .await
        .expect_err("out-of-bounds prover_index must fail closed");
        assert!(err.contains("prover_index"), "{err}");
    }

    /// The follow mode against a hub that verifies what it is given.
    #[cfg(unix)]
    /// A block the hub was slow to commit goes out in the transaction already
    /// signed. A new one of the same nonce is an underpriced rival the pool
    /// refuses, and each try spent a one-time leaf of the wallet's key.
    #[tokio::test]
    async fn a_block_carried_again_spends_no_second_signature() {
        use super::domain_client_test_support::{rpc, Files};
        let files = Files::new();
        let args = [
            "budlum-domain-producer",
            "--signing-chain-id",
            "45262",
            "--key-file",
            files.key.to_str().unwrap(),
            "--password-file",
            files.password.to_str().unwrap(),
            "--payload",
            files.payload.to_str().unwrap(),
        ];
        let cli = Cli::parse_from(args);
        let wallet = Wallet::open(&cli).unwrap().unwrap();
        let payload = load_payload(&cli).unwrap();
        let (url, calls, server) = rpc(45262).await;
        let client = http_client().unwrap();
        let hashes = || {
            let sent = calls.transactions.lock().unwrap();
            sent.iter().map(|tx| tx.hash.clone()).collect::<Vec<_>>()
        };
        let refuse = |why| calls.refusals.lock().unwrap().push_back(why);

        wallet.submit(&client, &url, payload.clone()).await.unwrap();
        refuse("Mempool error: DuplicateTransaction");
        wallet.submit(&client, &url, payload.clone()).await.unwrap();
        refuse("Mempool error: RbfFeeTooLow");
        let why = wallet.submit(&client, &url, payload.clone()).await;
        assert!(why.unwrap_err().contains("RbfFeeTooLow"));
        refuse("Mempool error: TransactionExpired");
        let why = wallet.submit(&client, &url, payload.clone()).await;
        assert!(why.unwrap_err().contains("TransactionExpired"));
        let sent = hashes();
        assert!(sent.iter().all(|hash| *hash == sent[0]), "{sent:?}");

        // An expired one is signed anew, and so is another block.
        wallet.submit(&client, &url, payload.clone()).await.unwrap();
        let mut other = payload;
        other.commitment.domain_height = 2;
        wallet.submit(&client, &url, other).await.unwrap();
        let sent = hashes();
        assert_eq!(sent.len(), 6);
        assert!(sent[4] != sent[0] && sent[5] != sent[4]);
        server.stop().unwrap();
    }

    mod follow {
        use super::super::domain_client_test_support::Files;
        use super::super::echo_hub_test_support::{EchoHub, CHAIN};
        use super::super::Cli;
        use budlum_core::consensus::ldf::params::LdfParams;
        use budlum_core::consensus::ldf::sig::BudlRow;
        use budlum_core::consensus::universal_finality::FinalityGrade;
        use budlum_core::domain::finality_adapter::poa_pq_authority_set_hash;
        use budlum_core::domain::quorum_keys::{
            bft_validator_set_hash, generate_bft, generate_poa, poa_authority_keys,
            DomainQuorumRecord, QuorumKeys,
        };
        use budlum_core::domain::{
            default_domain, ConsensusDomain, ConsensusKind, PoWDomainParameters,
            POW_HEADER_CHAIN_ADAPTER,
        };
        use clap::Parser as _;
        use std::path::{Path, PathBuf};

        fn interval() -> u64 {
            LdfParams::for_chain(CHAIN).checkpoint_blocks
        }

        async fn follow(url: &str, args: &[&str]) -> Result<(), String> {
            let chain = CHAIN.to_string();
            let fixed = [
                "budlum-domain-producer",
                "--rpc-url",
                url,
                "--signing-chain-id",
                &chain,
            ];
            let cli = Cli::try_parse_from(fixed.iter().chain(args)).map_err(|e| e.to_string())?;
            super::super::run(cli).await
        }

        /// Give the hub a checkpoint every one and a half seconds while `work`
        /// runs.
        async fn while_the_hub_runs<T>(
            hub: &EchoHub,
            work: impl std::future::Future<Output = T>,
        ) -> T {
            let ticking = hub.clone();
            let ticker = tokio::spawn(async move {
                for _ in 0..14 {
                    tokio::time::sleep(std::time::Duration::from_millis(1_500)).await;
                    ticking.finalize_checkpoint();
                }
            });
            let done = tokio::time::timeout(std::time::Duration::from_secs(45), work)
                .await
                .expect("the producer finishes in time");
            ticker.abort();
            done
        }

        struct Quorum {
            dir: tempfile::TempDir,
            domain: ConsensusDomain,
            /// One key file per operator.
            key_files: Vec<PathBuf>,
        }

        impl Quorum {
            fn record(&self) -> PathBuf {
                self.dir.path().join("record.json")
            }

            /// The record as two operators publish it, each its own signers.
            fn split_record(&self) -> [PathBuf; 2] {
                let whole = DomainQuorumRecord::load(&self.record()).unwrap();
                [0, 2].map(|first| {
                    let half = DomainQuorumRecord {
                        chain_id: whole.chain_id,
                        poa_authority_keys: whole
                            .poa_authority_keys
                            .iter()
                            .skip(first)
                            .take(2)
                            .cloned()
                            .collect(),
                        bft_validators: whole
                            .bft_validators
                            .iter()
                            .skip(first)
                            .take(2)
                            .cloned()
                            .collect(),
                    };
                    let path = self.dir.path().join(format!("record{first}.json"));
                    std::fs::write(&path, serde_json::to_vec(&half).unwrap()).unwrap();
                    path
                })
            }

            fn work_dir(&self) -> PathBuf {
                self.dir.path().join("work")
            }
        }

        /// A quorum domain of four signers whose keys two operators hold, two
        /// each.
        fn quorum(kind: ConsensusKind) -> Quorum {
            let dir = tempfile::tempdir().unwrap();
            std::fs::create_dir(dir.path().join("work")).unwrap();
            let split = |keys: QuorumKeys| {
                [0..2, 2..4].map(|half: std::ops::Range<usize>| QuorumKeys {
                    bls_seeds: keys
                        .bls_seeds
                        .get(half.clone())
                        .map(<[_]>::to_vec)
                        .unwrap_or_default(),
                    lane_seeds: keys
                        .lane_seeds
                        .get(half.clone())
                        .map(<[_]>::to_vec)
                        .unwrap_or_default(),
                    authorities: keys
                        .authorities
                        .get(half)
                        .map(<[_]>::to_vec)
                        .unwrap_or_default(),
                })
            };
            let (keys, record, domain): (_, DomainQuorumRecord, _) = if kind == ConsensusKind::PoA {
                let (keys, record) = generate_poa(4, CHAIN).unwrap();
                let mut domain = default_domain(4, kind, CHAIN, "poa-authority-quorum", 1);
                let set = poa_authority_keys(&record.poa_authority_keys).unwrap();
                domain.validator_set_hash = poa_pq_authority_set_hash(&domain, &set).unwrap();
                (keys, record, domain)
            } else {
                let set = generate_bft(4, CHAIN, BudlRow::TestFast, 0).unwrap();
                let mut domain = default_domain(3, kind, CHAIN, "bft-quorum-commit", 1);
                let entries: Vec<_> = set
                    .record
                    .bft_validators
                    .iter()
                    .map(|record| record.entry().unwrap())
                    .collect();
                domain.validator_set_hash = bft_validator_set_hash(&entries).unwrap();
                (set.keys, set.record, domain)
            };
            let mut key_files = Vec::new();
            for (i, half) in split(keys).into_iter().enumerate() {
                let file = dir.path().join(format!("operator{i}.keys"));
                half.write_new(&file, None).unwrap();
                key_files.push(file);
            }
            let made = Quorum {
                dir,
                domain,
                key_files,
            };
            std::fs::write(made.record(), serde_json::to_vec(&record).unwrap()).unwrap();
            made
        }

        fn text(path: &Path) -> &str {
            path.to_str().unwrap()
        }

        /// The work domain's echo counts once six of its own blocks stand on
        /// it, and the producer goes on by itself.
        #[tokio::test]
        async fn a_work_domain_echoes_checkpoint_after_checkpoint() {
            let mut domain =
                default_domain(1, ConsensusKind::PoW, CHAIN, POW_HEADER_CHAIN_ADAPTER, 6);
            domain.bridge_enabled = false;
            domain.pow_parameters = Some(PoWDomainParameters {
                min_difficulty_bits: 4,
                max_difficulty_bits: 8,
                min_cumulative_work: 6 * (1 << 4),
                max_headers: 64,
            });
            let hub = EchoHub::new(domain);
            let (url, server) = hub.serve().await;
            let files = Files::new();
            let wallet = [
                "--key-file",
                text(&files.key),
                "--password-file",
                text(&files.password),
            ];
            let run: Vec<&str> = ["--follow", "1", "--blocks", "4"]
                .into_iter()
                .chain(wallet)
                .collect();
            while_the_hub_runs(&hub, follow(&url, &run)).await.unwrap();
            assert_eq!(hub.domain().last_committed_height, 4);
            assert_eq!(hub.grade(interval()), FinalityGrade::DualFamily);
            assert_eq!(hub.refused(), Vec::<String>::new());

            let error = follow(&url, &["--follow", "1"]).await.unwrap_err();
            assert!(error.contains("--key-file"), "{error}");
            server.stop().unwrap();
        }

        /// Two operators hold two keys each and a third one only carries. No
        /// one of them can finish a block alone.
        #[tokio::test]
        async fn a_quorum_domain_echoes_with_its_keys_on_two_machines() {
            for kind in [ConsensusKind::Bft, ConsensusKind::PoA] {
                let set = quorum(kind.clone());
                let id = set.domain.id.to_string();
                let hub = EchoHub::new(set.domain.clone());
                let (url, server) = hub.serve().await;
                let files = Files::new();
                let (records, work) = (set.split_record(), set.work_dir());
                let common = [
                    "--follow",
                    &id,
                    "--blocks",
                    "2",
                    "--quorum-record",
                    text(&records[0]),
                    "--quorum-record",
                    text(&records[1]),
                    "--work-dir",
                    text(&work),
                ];
                let with = |more: &[&'static str], path: &str| -> Vec<String> {
                    common
                        .iter()
                        .chain(more)
                        .map(ToString::to_string)
                        .chain([path.to_owned()])
                        .collect()
                };
                // A block nobody of the set proposed: it names another state
                // root than the hub gives. Nobody signs it, and the carrier
                // replaces it.
                let mut forged = budlum_core::domain::follow::quorum_block(
                    &set.domain,
                    &budlum_core::domain::follow::FinalCheckpoint {
                        hub_chain_id: CHAIN,
                        height: interval(),
                        block_hash: [9; 32],
                        certificate_digest: [9; 32],
                    },
                    &[],
                    &budlum_core::domain::outbox::BlockEvents::default(),
                    1,
                )
                .unwrap();
                forged.state_root = [9; 32];
                std::fs::write(
                    work.join("block-1.json"),
                    serde_json::to_vec(&forged).unwrap(),
                )
                .unwrap();

                let one = with(&["--quorum-keys"], text(&set.key_files[0]));
                let two = with(&["--quorum-keys"], text(&set.key_files[1]));
                let mut carrier = with(&["--key-file"], text(&files.key));
                carrier.extend(["--password-file".into(), text(&files.password).to_owned()]);
                let run = |args: Vec<String>| {
                    let url = url.clone();
                    async move {
                        follow(&url, &args.iter().map(String::as_str).collect::<Vec<_>>()).await
                    }
                };
                let (one, two, carried) = while_the_hub_runs(&hub, async {
                    tokio::join!(run(one), run(two), run(carrier))
                })
                .await;
                one.unwrap();
                two.unwrap();
                carried.unwrap();
                assert_eq!(hub.domain().last_committed_height, 2, "{kind:?}");
                assert!(hub.is_active());
                assert_eq!(hub.refused(), Vec::<String>::new());
                assert_eq!(hub.echoed_by(interval()), [set.domain.id]);
                // A BFT set is a stake quorum like the hub's own lanes: its
                // echo alone adds no family.
                let grade = match kind {
                    ConsensusKind::PoA => FinalityGrade::DualFamily,
                    _ => FinalityGrade::Dual,
                };
                assert_eq!(hub.grade(interval()), grade);
                server.stop().unwrap();
            }
        }

        /// Two operators hold the same outbox and a third one only carries.
        /// The first block may not send yet, the second one carries a lock
        /// the hub recorded for it, and the third sends the message, which
        /// the hub then takes for its target.
        #[tokio::test]
        async fn a_poa_domain_carries_a_lock_and_then_sends_its_message() {
            use budlum_core::core::address::Address;
            use budlum_core::cross_domain::event_tree::{DomainEvent, DomainEventKind};
            use budlum_core::cross_domain::hub_events::EventList;
            use budlum_core::cross_domain::message::{
                CrossDomainMessage, CrossDomainMessageParams, MessageKind,
            };
            use budlum_core::domain::outbox::OutboxMessage;
            use budlum_core::settlement::domains::{
                execute_settlement_tx, DeliverMessage, SettlementTx, SettlementTxContext,
            };

            let set = quorum(ConsensusKind::PoA);
            let hub = EchoHub::new(set.domain.clone());
            let lock = CrossDomainMessage::new(CrossDomainMessageParams {
                source_domain: 4,
                target_domain: 1,
                source_height: 2,
                event_index: 0,
                nonce: 0,
                sender: Address::from([3; 32]),
                recipient: Address::from([4; 32]),
                payload_hash: [5; 32],
                kind: MessageKind::BridgeLock,
                expiry_height: 900,
            });
            hub.with_state(|state| {
                let target =
                    default_domain(1, ConsensusKind::PoW, CHAIN, POW_HEADER_CHAIN_ADAPTER, 6);
                state.settlement.domains.register(target).unwrap();
                let event = DomainEvent {
                    domain_id: 4,
                    domain_height: 2,
                    event_index: 0,
                    kind: DomainEventKind::BridgeLocked,
                    emitter: lock.sender,
                    message: Some(lock.clone()),
                    payload_hash: lock.payload_hash,
                };
                let relayer = &mut state.settlement.relayer;
                relayer.enqueue_relay(event, &lock, 1).unwrap();
            });
            let message = OutboxMessage {
                target_domain: 1,
                sender: Address::from([6; 32]),
                recipient: Address::from([7; 32]),
                topic: "statement/v1".into(),
                payload_hash: [8; 32],
                nonce: 0,
                expiry_height: 900,
            };
            let outboxes = ["one", "two", "carrier"].map(|name| {
                let dir = set.dir.path().join(name);
                std::fs::create_dir(&dir).unwrap();
                let text = serde_json::to_vec(&message).unwrap();
                std::fs::write(dir.join("statement.json"), text).unwrap();
                dir
            });

            let (url, server) = hub.serve().await;
            let files = Files::new();
            let (record, work) = (set.record(), set.work_dir());
            let run = |more: Vec<&str>, outbox: &Path| {
                let fixed = [
                    "--follow",
                    "4",
                    "--blocks",
                    "4",
                    "--quorum-record",
                    text(&record),
                    "--work-dir",
                    text(&work),
                    "--outbox",
                    text(outbox),
                ];
                let args: Vec<String> = fixed.into_iter().chain(more).map(str::to_owned).collect();
                let url = url.clone();
                async move { follow(&url, &args.iter().map(String::as_str).collect::<Vec<_>>()).await }
            };
            let carrier = vec![
                "--key-file",
                text(&files.key),
                "--password-file",
                text(&files.password),
            ];
            let (one, two, carried) = while_the_hub_runs(&hub, async {
                tokio::join!(
                    run(vec!["--quorum-keys", text(&set.key_files[0])], &outboxes[0]),
                    run(vec!["--quorum-keys", text(&set.key_files[1])], &outboxes[1]),
                    run(carrier, &outboxes[2])
                )
            })
            .await;
            one.unwrap();
            two.unwrap();
            carried.unwrap();
            assert_eq!(hub.refused(), Vec::<String>::new());
            assert_eq!(hub.domain().last_committed_height, 4);

            hub.with_state(|state| {
                let root = |height| {
                    let held = state.settlement.commitments.get(4, height, 0).unwrap();
                    held.event_root
                };
                EventList::read(state, 4, 2)
                    .prove(&lock.message_id, &root(2))
                    .expect("block 2 carries the lock");
            });
            let written = outboxes[0].join("sent/statement-3-0.deliver.json");
            let delivery: DeliverMessage =
                serde_json::from_slice(&std::fs::read(written).unwrap()).unwrap();
            assert!(!outboxes[0].join("statement.json").exists());
            let id = delivery.event.message.as_ref().unwrap().message_id;
            hub.with_state(|state| {
                let context = SettlementTxContext {
                    sender: Address::from([9; 32]),
                    chain_id: CHAIN,
                    fee: 0,
                    bls: budlum_core::cross_domain::external::IntakeState::production_bls,
                };
                let deliver = SettlementTx::DeliverMessage(Box::new(delivery));
                execute_settlement_tx(state, &context, &deliver).unwrap();
                let waiting =
                    budlum_core::settlement::delivery::pending_deliveries_json(state, CHAIN, 1);
                assert!(waiting.to_string().contains(&hex::encode(id)), "{waiting}");
            });
            server.stop().unwrap();
        }

        /// A bank revokes one authority. Its signature would make the hub
        /// refuse the whole block, so it stays out, and the authorities that
        /// remain finalize the domain's blocks. While the domain admits
        /// nobody, nobody signs.
        #[tokio::test]
        async fn a_revoked_authority_does_not_stop_its_domain() {
            use budlum_core::core::address::Address;
            let set = quorum(ConsensusKind::PoA);
            let record = DomainQuorumRecord::load(&set.record()).unwrap();
            let authorities: Vec<Address> = poa_authority_keys(&record.poa_authority_keys)
                .unwrap()
                .iter()
                .map(|key| key.authority)
                .collect();
            let held = QuorumKeys::load(&set.key_files[0]).unwrap();
            let revoked = Address::from(held.authority_keypairs().unwrap()[0].public_key().ed);
            let admin = Address::from([7; 32]);
            let hub = EchoHub::new(set.domain.clone());
            hub.with_state(|state| state.poa_onboarding.add_admin(4, admin));
            let (url, server) = hub.serve().await;
            let files = Files::new();
            let (record, work) = (set.record(), set.work_dir());
            let run = |more: Vec<&str>| {
                let fixed = [
                    "--follow",
                    "4",
                    "--blocks",
                    "2",
                    "--quorum-record",
                    text(&record),
                    "--work-dir",
                    text(&work),
                ];
                let args: Vec<String> = fixed.into_iter().chain(more).map(str::to_owned).collect();
                let url = url.clone();
                async move { follow(&url, &args.iter().map(String::as_str).collect::<Vec<_>>()).await }
            };
            let two = || vec!["--quorum-keys", text(&set.key_files[1])];
            // One machine signs and carries: the hub counts one of its two
            // authorities.
            let one = || {
                vec![
                    "--quorum-keys",
                    text(&set.key_files[0]),
                    "--key-file",
                    text(&files.key),
                    "--password-file",
                    text(&files.password),
                ]
            };
            let nobody = tokio::time::timeout(std::time::Duration::from_secs(4), async {
                tokio::join!(run(one()), run(two()))
            })
            .await;
            assert!(nobody.is_err(), "both go on waiting");
            assert_eq!(hub.domain().last_committed_height, 0);
            assert!(!std::fs::read_dir(&work).unwrap().any(|entry| entry
                .unwrap()
                .file_name()
                .into_string()
                .unwrap()
                .starts_with("share-")));

            hub.with_state(|state| {
                let onboarding = &mut state.poa_onboarding;
                for authority in &authorities {
                    onboarding
                        .submit_application(4, *authority, [1; 32], 1)
                        .unwrap();
                    onboarding.approve(4, admin, *authority, 1, 1_000).unwrap();
                }
                onboarding
                    .revoke(4, admin, revoked, 1, "left the bank")
                    .unwrap();
            });
            let (one, two) =
                while_the_hub_runs(&hub, async { tokio::join!(run(one()), run(two())) }).await;
            one.unwrap();
            two.unwrap();
            assert_eq!(hub.refused(), Vec::<String>::new());
            assert_eq!(hub.domain().last_committed_height, 2);
            server.stop().unwrap();
        }

        /// A bank admits its authorities one after the other while their
        /// machines run. Each machine signed the block with the key that
        /// counted then, and never again with the one admitted next: the
        /// quorum of the larger set was never met and the domain stood still.
        #[tokio::test]
        async fn a_block_is_signed_again_with_a_key_admitted_later() {
            use budlum_core::core::address::Address;
            let set = quorum(ConsensusKind::PoA);
            let of_file = |file: usize| -> Vec<Address> {
                let keys = QuorumKeys::load(&set.key_files[file]).unwrap();
                let pairs = keys.authority_keypairs().unwrap();
                pairs
                    .iter()
                    .map(|pair| Address::from(pair.public_key().ed))
                    .collect()
            };
            let held = [of_file(0), of_file(1)];
            let admin = Address::from([7; 32]);
            let hub = EchoHub::new(set.domain.clone());
            hub.with_state(|state| state.poa_onboarding.add_admin(4, admin));
            let admit = |place: usize| {
                hub.with_state(|state| {
                    for authority in held.iter().map(|keys| keys[place]) {
                        let onboarding = &mut state.poa_onboarding;
                        onboarding
                            .submit_application(4, authority, [1; 32], 1)
                            .unwrap();
                        onboarding.approve(4, admin, authority, 1, 1_000).unwrap();
                    }
                });
            };
            let (url, server) = hub.serve().await;
            let files = Files::new();
            let (record, work) = (set.record(), set.work_dir());
            let run = |more: Vec<&str>| {
                let fixed = [
                    "--follow",
                    "4",
                    "--quorum-record",
                    text(&record),
                    "--work-dir",
                    text(&work),
                ];
                let args: Vec<String> = fixed.into_iter().chain(more).map(str::to_owned).collect();
                let url = url.clone();
                async move { follow(&url, &args.iter().map(String::as_str).collect::<Vec<_>>()).await }
            };
            let carrier = || {
                vec![
                    "--blocks",
                    "1",
                    "--key-file",
                    text(&files.key),
                    "--password-file",
                    text(&files.password),
                ]
            };
            let files_of = |what: &'static str, many: usize| {
                let work = &work;
                async move {
                    let named = |entry: std::io::Result<std::fs::DirEntry>| {
                        let name = entry.unwrap().file_name();
                        name.to_str().unwrap().starts_with(what)
                    };
                    while std::fs::read_dir(work)
                        .unwrap()
                        .filter_map(|e| named(e).then_some(()))
                        .count()
                        < many
                    {
                        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                    }
                }
            };
            // The carrier proposes a block and is away until both signed it.
            tokio::select! {
                ended = run(carrier()) => panic!("nobody signs yet: {ended:?}"),
                () = files_of("block-", 1) => {}
            }
            admit(0);
            let late = async {
                files_of("share-", 2).await;
                admit(1);
                run(carrier()).await
            };
            while_the_hub_runs(&hub, async {
                tokio::select! {
                    carried = late => carried.unwrap(),
                    ended = run(vec!["--quorum-keys", text(&set.key_files[0])]) => ended.unwrap(),
                    ended = run(vec!["--quorum-keys", text(&set.key_files[1])]) => ended.unwrap(),
                }
            })
            .await;
            assert_eq!(hub.refused(), Vec::<String>::new());
            assert_eq!(hub.domain().last_committed_height, 1);
            server.stop().unwrap();
        }

        /// A signer whose co-signers are away spends no key on a block that
        /// may have to be replaced before they are back.
        #[tokio::test]
        async fn a_signer_waits_for_its_co_signers_before_it_signs() {
            let set = quorum(ConsensusKind::Bft);
            let hub = EchoHub::new(set.domain.clone());
            let (url, server) = hub.serve().await;
            let files = Files::new();
            let (record, work) = (set.record(), set.work_dir());
            let args = [
                "--follow",
                "3",
                "--quorum-record",
                text(&record),
                "--work-dir",
                text(&work),
                "--quorum-keys",
                text(&set.key_files[0]),
                "--key-file",
                text(&files.key),
                "--password-file",
                text(&files.password),
            ];
            let names = || -> Vec<String> {
                std::fs::read_dir(&work)
                    .unwrap()
                    .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                    .collect()
            };
            let ready = || names().iter().any(|name| name.starts_with("ready-1-"));
            // It says that it is ready, and three seconds later it still waits.
            let waits_on = async {
                while !ready() {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            };
            let alone = tokio::time::timeout(std::time::Duration::from_secs(60), async {
                tokio::select! {
                    ended = follow(&url, &args) => Some(ended),
                    () = waits_on => None,
                }
            })
            .await
            .expect("it says that it is ready");
            assert!(alone.is_none(), "it goes on waiting: {alone:?}");
            assert_eq!(hub.domain().last_committed_height, 0);
            let names = names();
            assert!(ready());
            assert!(!names.iter().any(|name| name.starts_with("share-")));
            assert!(
                !set.key_files[0].with_extension("keys.spent").exists(),
                "no leaf is spent"
            );
            // The records of another set and a missing work directory end the
            // run before the loop starts.
            let other = quorum(ConsensusKind::Bft);
            let record = other.record();
            let args = [
                "--follow",
                "3",
                "--quorum-keys",
                text(&other.key_files[0]),
                "--quorum-record",
                text(&record),
                "--work-dir",
                text(&work),
            ];
            let error = follow(&url, &args).await.unwrap_err();
            assert!(error.contains("do not hold the set"), "{error}");
            let error = follow(&url, &args[..4]).await.unwrap_err();
            assert!(error.contains("--work-dir"), "{error}");
            server.stop().unwrap();
        }
    }
}
