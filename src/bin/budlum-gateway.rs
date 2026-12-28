//! The `budlum.xyz` network gateway process (B14, `A7`).
//!
//! This binary mounts the rules in [`budlum_core::web_gateway`] on a socket. It
//! holds no rules of its own: every decision about what a host means, what a
//! path resolves to, what headers a response carries and whether a proof
//! verifies is made in the module, where it has a test. This file is the part
//! that has to be right about bytes, sockets and JSON.
//!
//! # What it answers
//!
//! `GET` and `HEAD` only. A gateway that accepted `POST` would have to decide
//! what a body meant, and a site served from an immutable content id has
//! nothing to accept.
//!
//! # How a request is answered
//!
//! ```text
//! Host header     -> web_gateway::object_views::route_host (pure)
//! block list      -> web_gateway::policy::BlockList     (pure)
//! rate limit      -> web_gateway::policy::RateLimiter   (pure)
//! RPC proof       -> web_gateway::resolve::resolve_verified
//! path -> route   -> web_gateway::manifest::SiteManifest::resolve
//! content         -> ContentSource
//! headers         -> web_gateway::policy::content_headers_with_csp
//! app bundle      -> bud_bnsGetAppBundle, verified like the proof
//! ```
//!
//! A site answer carries `x-bud-app-bundle`, the digest of the name's app
//! bundle, when a node answered one that verifies against the same
//! checkpoints as the name proof and binds the content being served. A
//! browser extension that verifies the bundle itself compares the two.
//!
//! # Configuration
//!
//! A single TOML file, read once. The fields are the ones `A7` names:
//! `suffix`, `listen`, `rpc`, `cache_dir`, `cache_max_bytes`, `rate_per_minute`,
//! `blocklist_file`. TLS is the caller's: the process listens on plain HTTP and
//! a terminator (the systemd unit in `ops/gateway`) puts TLS in front, so the
//! binary never needs a private key.
//!
//! # Content sources
//!
//! The process supports two mutually exclusive content sources:
//! - `[bud]`: the network. Every configured RPC endpoint must agree on the
//!   object's record (`bud_storageGetObject`). In `mode = "symbols"`, the
//!   default, the gateway collects the object's symbols from its holders,
//!   checks each against that record and decodes here; the paid decode
//!   (`bud_storageGetContent`) is the fallback, and `mode = "paid"` asks for
//!   it alone. Every body is checked against the proved public `ContentId`
//!   and cached under `cache_dir`.
//! - `content_dir`: local directory source for offline rehearsals.
//!
//! If neither is configured (or both are set), the process refuses to start.

use std::io::Read as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use budlum_core::bud::pipeline::{ObjectRecord, PipelineError};
use budlum_core::bud::public_read::{PublicContent, PublicObjects};
use budlum_core::bud::qr::container::{frame_stream_len, FrameStreamHeader, FrameStreamWriter};
use budlum_core::bud::registry::ObjectKey;
use budlum_core::bud::stream::{SegmentFetch, VerifiedObjectReader};
use budlum_core::web_gateway::content_path::{
    accepts_gzip, etag as content_etag, gzip_body, gzip_etag, not_modified, open_redirect,
    parse_bud_path, parse_range, range_headers, range_status, ByteRange, OPEN_PATH,
};
use budlum_core::web_gateway::derived;
use budlum_core::web_gateway::host::DEFAULT_GATEWAY_SUFFIX;
use budlum_core::web_gateway::manifest::{RouteError as RouteErrorKind, SiteManifest};
use budlum_core::web_gateway::object_views::{
    link_page, machine_file, parse_link_path, parse_object_view, qr_page, qr_script, route_host,
    HostRoute, ObjectView, CLIENT_MODULE_PATH, CLIENT_SCRIPT_PATH, CONTENT_LENGTH_HEADER,
    FILM_PAGE_CSP, FRAMES_REPAIR, MACHINE_MODULE_PATH, QR_PAGE_CSP, QR_SCRIPT_PATH, SOURCES_HEADER,
};
use budlum_core::web_gateway::policy::{
    content_headers_with_csp, own_page_headers, BlockList, LimitDecision, RateLimiter,
    BLOCKED_STATUS, IMMUTABLE_CACHE, RESOLUTION_CACHE,
};
use budlum_core::web_gateway::resolve::{
    resolve_verified, route_of, served_content_of, CacheMiss, ContentCache, ContentSource,
    GatewayError, NameProof, NameProver, StateRoots,
};
use budlum_core::web_gateway::view_cache::ViewCache;
use hyper::body::Bytes;
use hyper::header::{HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

#[path = "support/http.rs"]
mod http_support;

/// The file an operator passes as the only argument.
#[derive(Debug, Clone, Deserialize)]
struct GatewayConfig {
    /// The suffix the gateway answers for. Defaults to `budlum.xyz`.
    #[serde(default = "default_suffix")]
    suffix: String,
    /// The address to bind. Plain HTTP; a terminator puts TLS in front.
    #[serde(default = "default_listen")]
    listen: String,
    /// RPC endpoints. The gateway asks every one and requires them to agree.
    rpc: Vec<String>,
    /// Where the durable content cache lives.
    cache_dir: PathBuf,
    /// The budget of `cache_dir` in bytes. The bodies kept in memory take at
    /// most [`MAX_MEMORY_CACHE_BYTES`] of it.
    #[serde(default = "default_cache_bytes")]
    cache_max_bytes: usize,
    /// The budget of verified segments kept for content read by range.
    #[serde(default = "default_view_cache_bytes")]
    view_cache_bytes: u64,
    /// Requests per minute per client address.
    #[serde(default = "default_rate")]
    rate_per_minute: u32,
    /// An optional block list file, one name per line. A block affects this
    /// gateway only and never touches a chain record.
    #[serde(default)]
    blocklist_file: Option<PathBuf>,
    /// A directory of objects for the rehearsal content source.
    #[serde(default)]
    content_dir: Option<PathBuf>,
    /// Production B.U.D. RPC content source configuration.
    #[serde(default)]
    bud: Option<BudSourceConfig>,
    /// `bud_web.wasm`, the machine a page plays QR videos with
    /// (`budlum-tools web-client`). Without it `/o/<object>/qr` draws the
    /// frame stream of every object. With the client's
    /// files of the same build beside it, `/c/<tag>` opens links.
    #[serde(default)]
    machine_module: Option<PathBuf>,
    /// How long a cached name resolution is trusted, in seconds.
    #[serde(default = "default_resolve_ttl")]
    resolve_ttl_secs: u64,
    /// Serve clients that connect directly. Forwarded headers are ignored and
    /// the socket peer is the client. Set this or `trusted_proxies`, not both,
    /// and not neither: a gateway that does not know who its clients are
    /// refuses to start.
    #[serde(default)]
    allow_direct: bool,
    /// The immediate peers allowed to connect, normally the TLS terminator in
    /// front of this process. Each must send one valid `X-Forwarded-For`, and
    /// the client is its rightmost address that is not itself a trusted proxy.
    #[serde(default)]
    trusted_proxies: Vec<std::net::IpAddr>,
    /// Content fetches that miss the cache, per minute per client address.
    /// A miss costs a read of the content source, so it has its own budget
    /// below the request budget.
    #[serde(default = "default_fill_rate")]
    fill_per_minute: u32,
    /// Headers the operator verified: the registry root and the epoch at a
    /// height. A proof is checked against these and against nothing a node
    /// answers.
    #[serde(default)]
    checkpoints: Vec<Checkpoint>,
    /// A file of further checkpoints in the same form, re-read whenever it
    /// changes. The process that follows headers writes it; the gateway
    /// only reads it.
    #[serde(default)]
    checkpoints_file: Option<PathBuf>,
}

/// How the B.U.D. content source reads a body.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum SourceMode {
    /// Collect the object's symbols from its holders and decode here; the
    /// paid decode is the fallback when the holders cannot be read.
    #[default]
    Symbols,
    /// Ask a node for a paid decode (`bud_storageGetContent`) only.
    Paid,
}

/// Configuration for the production B.U.D. RPC-backed content source.
#[derive(Debug, Clone, Deserialize)]
struct BudSourceConfig {
    /// `symbols` (the default) or `paid`.
    #[serde(default)]
    mode: SourceMode,
    /// Payer account (32-byte hex) that funded the gateway's fallback-view receipts.
    payer: String,
    /// Paid fallback-view receipt identifier (32-byte hex, `BudTx::PayFallbackView`).
    receipt_id: String,
    /// Paid fee in BUD atoms (must be at least `MIN_PAID_VIEW_FEE_ATOMS`).
    fee_paid_atoms: u64,
}

/// One verified header, as the configuration and the checkpoint file carry it.
#[derive(Debug, Clone, Deserialize)]
struct Checkpoint {
    height: u64,
    /// The registry root at `height`, 32 bytes of hex.
    root: String,
    epoch: u64,
}

/// The checkpoint file: a `checkpoints` list and nothing else.
#[derive(Debug, Deserialize)]
struct CheckpointFile {
    #[serde(default)]
    checkpoints: Vec<Checkpoint>,
}

type RootTable = std::collections::BTreeMap<u64, ([u8; 32], u64)>;

/// Read a checkpoint list into a table. A malformed root or a height listed
/// twice refuses the whole list: half a table is a table nobody checked.
fn checkpoint_table(list: &[Checkpoint]) -> Result<RootTable, String> {
    let mut table = RootTable::new();
    for checkpoint in list {
        let root = hex32(&checkpoint.root)
            .map_err(|e| format!("checkpoint {}: {e}", checkpoint.height))?;
        if table
            .insert(checkpoint.height, (root, checkpoint.epoch))
            .is_some()
        {
            return Err(format!("checkpoint {} is listed twice", checkpoint.height));
        }
    }
    Ok(table)
}

fn default_suffix() -> String {
    DEFAULT_GATEWAY_SUFFIX.to_string()
}

fn default_listen() -> String {
    "0.0.0.0:8080".to_string()
}

/// What the process keeps in memory of the bodies it served.
/// `cache_max_bytes` is the budget of the disk: taken as the memory budget
/// too, its default let the clients of a public gateway fill 10 GB of memory
/// with the objects they asked for.
const MAX_MEMORY_CACHE_BYTES: usize = 256 * 1024 * 1024;

const fn default_view_cache_bytes() -> u64 {
    budlum_core::web_gateway::view_cache::DEFAULT_VIEW_CACHE_BYTES
}

const fn default_cache_bytes() -> usize {
    10_000_000_000
}

const fn default_rate() -> u32 {
    120
}

const fn default_resolve_ttl() -> u64 {
    10
}

const fn default_fill_rate() -> u32 {
    30
}

/// What the process counts, for the line it logs once a minute.
#[derive(Default)]
struct Counters {
    requests: AtomicU64,
    served: AtomicU64,
    not_found: AtomicU64,
    rate_limited: AtomicU64,
    /// Answers refused because a proof, a header or a content check failed.
    refused_upstream: AtomicU64,
    cache_hits: AtomicU64,
    cache_fills: AtomicU64,
}

impl Counters {
    fn count_status(&self, status: StatusCode) {
        self.requests.fetch_add(1, Ordering::Relaxed);
        let bucket = match status {
            StatusCode::OK => &self.served,
            StatusCode::NOT_FOUND => &self.not_found,
            StatusCode::TOO_MANY_REQUESTS => &self.rate_limited,
            StatusCode::BAD_GATEWAY => &self.refused_upstream,
            _ => return,
        };
        bucket.fetch_add(1, Ordering::Relaxed);
    }

    fn log(&self) {
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        tracing::info!(
            requests = read(&self.requests),
            served = read(&self.served),
            not_found = read(&self.not_found),
            rate_limited = read(&self.rate_limited),
            refused_upstream = read(&self.refused_upstream),
            cache_hits = read(&self.cache_hits),
            cache_fills = read(&self.cache_fills),
            "gateway counters"
        );
    }
}

/// Everything a request handler needs, built once at startup.
type ResolvedCache = std::collections::BTreeMap<String, (u64, CachedResolution)>;
type ManifestCache = std::collections::BTreeMap<[u8; 32], (usize, Arc<SiteManifest>)>;

struct GatewayState {
    config: GatewayConfig,
    suffix: String,
    provers: Vec<RpcProver>,
    roots: Arc<dyn StateRoots + Send + Sync>,
    content: Arc<dyn ContentSource + Send + Sync>,
    /// The network source again, for the object host's views; `None` on a
    /// rehearsal gateway serving a directory.
    objects: Option<Arc<BudRpcSource>>,
    /// The machine's module, for the page of a QR video.
    machine: Option<Bytes>,
    /// The client's module and its script, for the page of a link.
    client: Option<(Bytes, Bytes)>,
    streams: Arc<Semaphore>,
    /// Thumbnails being made.
    pictures: Semaphore,
    blocklist: BlockList,
    identity: http_support::ClientIdentity,
    limiter: std::sync::Mutex<RateLimiter>,
    fill_limiter: std::sync::Mutex<RateLimiter>,
    cache: std::sync::Mutex<ContentCache>,
    resolved: std::sync::Mutex<ResolvedCache>,
    manifests: std::sync::Mutex<ManifestCache>,
    counters: Counters,
}

/// A resolved name, as the request handler holds it between the proof and the
/// content fetch.
#[derive(Clone)]
struct CachedResolution {
    content: budlum_core::bud::content_ref::ContentRef,
    height: u64,
    /// The digest of the name's app bundle, when a node answered one that
    /// verified against a checkpoint and binds `content`. A subdomain has
    /// none: the bundle is the name's.
    bundle: Option<[u8; 32]>,
}

/// One RPC endpoint.
struct RpcProver {
    url: String,
    client: reqwest::Client,
}

impl RpcProver {
    fn new(url: String) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(5))
            .timeout(std::time::Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("rpc client for {url}: {e}"))?;
        Ok(Self { url, client })
    }
}

/// Cap on BNS proof JSON responses read by `RpcProver` (2 MiB).
const MAX_BNS_PROOF_RPC_BYTES: usize = 2 * 1024 * 1024;

/// Cap on B.U.D. RPC JSON responses read by `BudRpcSource` (32 MiB).
const MAX_BUD_RPC_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

async fn read_bounded_rpc_json(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<serde_json::Value, String> {
    if let Some(len) = response.content_length() {
        if len > max_bytes as u64 {
            return Err(format!(
                "rpc response content-length {len} exceeds {max_bytes}-byte cap"
            ));
        }
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("rpc body read: {e}"))?
    {
        if bytes.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!("rpc response body exceeds {max_bytes}-byte cap"));
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|e| format!("rpc json decode: {e}"))
}

impl RpcProver {
    /// One JSON-RPC call: its `result`, or the error the node answered.
    fn call(&self, method: &str, params: serde_json::Value) -> Result<serde_json::Value, String> {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        // `block_in_place` tells the runtime this worker is busy, so the
        // other connections move to another one.
        let request = async {
            let resp = self
                .client
                .post(&self.url)
                .json(&body)
                .send()
                .await
                .map_err(|e| e.to_string())?
                .error_for_status()
                .map_err(|e| e.to_string())?;
            read_bounded_rpc_json(resp, MAX_BNS_PROOF_RPC_BYTES).await
        };
        let json =
            tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(request))
                .map_err(|e| format!("{}: {e}", self.url))?;
        if let Some(error) = json.get("error") {
            return Err(format!("{}: rpc error {error}", self.url));
        }
        json.get("result")
            .cloned()
            .ok_or_else(|| String::from("rpc answer has no result"))
    }
}

/// The digest of the app bundle in `answer`, when it names `name`, binds
/// `content` and verifies against the checkpoint of its own height. A bundle
/// is checked like a name proof: against a root this process verified, never
/// against one the answer carries.
fn verified_bundle_digest(
    answer: &serde_json::Value,
    name: &str,
    content: &budlum_core::bud::content_ref::ContentRef,
    roots: &dyn StateRoots,
) -> Option<[u8; 32]> {
    let bundle: budlum_core::bud::app_bundle::AppBundle =
        serde_json::from_value(answer.clone()).ok()?;
    if bundle.name != name || bundle.content != *content {
        return None;
    }
    let root = roots.verified_state_root(bundle.height)?;
    let epoch = roots.verified_epoch(bundle.height)?;
    bundle.verify(&root, epoch).ok()?;
    Some(bundle.digest())
}

/// The response header that carries a site's verified app bundle digest.
const APP_BUNDLE_HEADER: &str = "x-bud-app-bundle";

impl NameProver for RpcProver {
    fn proof_for(&self, name: &str, height: u64) -> Result<NameProof, String> {
        // The verifier is synchronous and the client is not: `call` drives
        // the request to completion on this worker.
        let answer = self.call("bud_bnsGetProof", serde_json::json!([name, height]))?;
        let parsed = decode_proof_result(&answer)?;
        if parsed.proof.name != name {
            return Err(format!(
                "{}: proof name `{}` does not match requested name `{name}`",
                self.url, parsed.proof.name
            ));
        }
        Ok(parsed)
    }
}

/// Read a `bud_bnsGetProof` answer into the proof type the module checks.
///
/// `extras` and `absence` are read as the node writes them. A branch without
/// its extras proves only the fields outside the digest, and a non-inclusion
/// answer without an absence path is refused by the module's verifier.
fn decode_proof_result(result: &serde_json::Value) -> Result<NameProof, String> {
    use budlum_core::bns::types::{BnsMerkleBranch, BnsStateProof};
    let branch = |value: &serde_json::Value| -> Result<BnsMerkleBranch, String> {
        Ok(BnsMerkleBranch {
            name: value
                .get("name")
                .and_then(serde_json::Value::as_str)
                .ok_or("branch.name")?
                .to_string(),
            owner: address_field(value, "owner")?,
            address: optional_address(value, "address")?,
            expires_at: value
                .get("expires_at")
                .and_then(serde_json::Value::as_u64)
                .ok_or("branch.expires_at")?,
            content: match value.get("content") {
                Some(v) if !v.is_null() => Some(
                    budlum_core::bns::types::content_ref_from_json(v)
                        .map_err(|e| format!("branch.content: {e}"))?,
                ),
                _ => None,
            },
            storage_root: optional_hex32(value, "storage_root")?,
            extras_digest: hex32_field(value, "extras_digest")?,
            leaf: hex32_field(value, "leaf")?,
            siblings: value
                .get("siblings")
                .and_then(serde_json::Value::as_array)
                .ok_or("branch.siblings")?
                .iter()
                .map(|v| hex32(v.as_str().ok_or("branch.siblings[]")?))
                .collect::<Result<Vec<_>, _>>()?,
            extras: match value.get("extras") {
                Some(v) if !v.is_null() => Some(decode_extras(v)?),
                _ => None,
            },
        })
    };
    let proof = BnsStateProof {
        name: result
            .get("name")
            .and_then(serde_json::Value::as_str)
            .ok_or("proof.name")?
            .to_string(),
        included: result
            .get("included")
            .and_then(serde_json::Value::as_bool)
            .ok_or("proof.included")?,
        bns_root: hex32_field(result, "bns_root")?,
        meta_digest: hex32_field(result, "meta_digest")?,
        names_count: result
            .get("names_count")
            .and_then(serde_json::Value::as_u64)
            .ok_or("proof.names_count")?,
        epoch: result
            .get("epoch")
            .and_then(serde_json::Value::as_u64)
            .ok_or("proof.epoch")?,
        entry: match result.get("entry") {
            Some(v) if !v.is_null() => Some(branch(v)?),
            _ => None,
        },
        absence: match result.get("absence") {
            Some(v) if !v.is_null() => Some(budlum_core::bns::types::absence_from_json(v)?),
            _ => None,
        },
    };
    // The height is what binds the proof to a header. An answer without one
    // cannot be checked against a verified root, so it is not an answer.
    let height = result
        .get("height")
        .and_then(serde_json::Value::as_u64)
        .ok_or(
            "proof.height (the gateway needs the height whose header root the proof folds to)",
        )?;
    Ok(NameProof {
        height,
        epoch: proof.epoch,
        proof,
    })
}

fn decode_extras(
    value: &serde_json::Value,
) -> Result<budlum_core::bns::types::BnsBranchExtras, String> {
    let mut subdomains = std::collections::BTreeMap::new();
    if let Some(map) = value
        .get("subdomains")
        .and_then(serde_json::Value::as_object)
    {
        for (label, sub) in map {
            subdomains.insert(
                label.clone(),
                budlum_core::bns::types::SubdomainRecord::from_json(sub)
                    .map_err(|e| format!("extras.subdomains.{label}: {e}"))?,
            );
        }
    }
    let mut records = std::collections::BTreeMap::new();
    if let Some(map) = value.get("records").and_then(serde_json::Value::as_object) {
        for (key, entry) in map {
            records.insert(
                key.clone(),
                entry
                    .as_str()
                    .ok_or_else(|| format!("extras.records.{key} is not a string"))?
                    .to_string(),
            );
        }
    }
    Ok(budlum_core::bns::types::BnsBranchExtras {
        address: optional_address(value, "address")?,
        consensus_domain_id: value
            .get("consensus_domain_id")
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u32::try_from(v).ok()),
        storage_domain_id: value
            .get("storage_domain_id")
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u32::try_from(v).ok()),
        storage_root_height: value
            .get("storage_root_height")
            .and_then(serde_json::Value::as_u64),
        subdomains,
        records,
    })
}

fn hex32(raw: &str) -> Result<[u8; 32], String> {
    let clean = raw.strip_prefix("0x").unwrap_or(raw);
    let bytes = hex::decode(clean).map_err(|e| format!("hex: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!("expected 32 bytes, got {}", bytes.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn hex32_field(value: &serde_json::Value, field: &str) -> Result<[u8; 32], String> {
    hex32(
        value
            .get(field)
            .and_then(serde_json::Value::as_str)
            .ok_or(field)?,
    )
}

fn optional_hex32(value: &serde_json::Value, field: &str) -> Result<Option<[u8; 32]>, String> {
    match value.get(field) {
        Some(v) if !v.is_null() => hex32(v.as_str().ok_or(field)?).map(Some),
        _ => Ok(None),
    }
}

fn address_json(
    value: &serde_json::Value,
    field: &str,
) -> Result<budlum_core::core::address::Address, String> {
    let raw = value.as_str().ok_or(field)?;
    Ok(budlum_core::core::address::Address::from(hex32(raw)?))
}

fn address_field(
    value: &serde_json::Value,
    field: &str,
) -> Result<budlum_core::core::address::Address, String> {
    let raw = value
        .get(field)
        .and_then(serde_json::Value::as_str)
        .ok_or(field)?;
    Ok(budlum_core::core::address::Address::from(hex32(raw)?))
}

fn optional_address(
    value: &serde_json::Value,
    field: &str,
) -> Result<Option<budlum_core::core::address::Address>, String> {
    match value.get(field) {
        Some(v) if !v.is_null() => Ok(Some(address_json(v, field)?)),
        _ => Ok(None),
    }
}

/// A verified-root source for the gateway process.
///
/// The gateway will not take a root from the answer it is checking. The roots
/// come from checkpoints the operator pins in the configuration and from an
/// optional checkpoint file that a header-following process keeps current.
/// With neither, the process has no root for any height and every request
/// answers 502: a gateway with no verified header is a gateway with nothing
/// to say.
struct PinnedHeaderRoots {
    /// Height to the root and the epoch, both pinned by the operator from a
    /// header they checked. The epoch is pinned next to the root because expiry
    /// can only be judged against a header, never against the answering node.
    pinned: RootTable,
    /// The followed checkpoint file, if one is configured.
    followed: Option<FollowedCheckpoints>,
}

/// A checkpoint file and the table last read from it.
struct FollowedCheckpoints {
    path: PathBuf,
    seen: std::sync::Mutex<(Option<std::time::SystemTime>, RootTable)>,
}

impl FollowedCheckpoints {
    const fn new(path: PathBuf) -> Self {
        Self {
            path,
            seen: std::sync::Mutex::new((None, RootTable::new())),
        }
    }

    /// The checkpoint at `height`, after re-reading the file if it changed.
    ///
    /// A file that is missing or does not parse leaves an empty table: the
    /// heights it used to name are unknown again, which is a 502 and never a
    /// stale root.
    fn at(&self, height: u64) -> Option<([u8; 32], u64)> {
        self.table().get(&height).copied()
    }

    /// The newest height of the file, re-read the same way.
    fn latest(&self) -> Option<u64> {
        self.table().keys().next_back().copied()
    }

    fn table(&self) -> RootTable {
        let modified = std::fs::metadata(&self.path)
            .and_then(|meta| meta.modified())
            .ok();
        let mut seen = match self.seen.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if modified.is_none() {
            // No file: nothing is followed, and nothing read earlier is kept.
            *seen = (None, RootTable::new());
            return RootTable::new();
        }
        if seen.0 != modified {
            let table = std::fs::read_to_string(&self.path)
                .map_err(|e| e.to_string())
                .and_then(|raw| toml::from_str::<CheckpointFile>(&raw).map_err(|e| e.to_string()))
                .and_then(|file| checkpoint_table(&file.checkpoints));
            *seen = match table {
                Ok(table) => (modified, table),
                Err(reason) => {
                    tracing::warn!(
                        path = %self.path.display(),
                        %reason,
                        "the checkpoint file was refused; its heights are unknown"
                    );
                    (modified, RootTable::new())
                }
            };
        }
        seen.1.clone()
    }
}

impl PinnedHeaderRoots {
    fn at(&self, height: u64) -> Option<([u8; 32], u64)> {
        // A pinned height is never overridden by the file.
        if let Some(pinned) = self.pinned.get(&height) {
            return Some(*pinned);
        }
        self.followed.as_ref().and_then(|file| file.at(height))
    }
}

impl StateRoots for PinnedHeaderRoots {
    fn verified_state_root(&self, height: u64) -> Option<[u8; 32]> {
        self.at(height).map(|(root, _)| root)
    }

    fn verified_epoch(&self, height: u64) -> Option<u64> {
        self.at(height).map(|(_, epoch)| epoch)
    }

    fn latest_height(&self) -> Option<u64> {
        let pinned = self.pinned.keys().next_back().copied();
        let followed = self.followed.as_ref().and_then(FollowedCheckpoints::latest);
        pinned.max(followed)
    }
}

/// A content source that serves a local directory.
///
/// The rehearsal source: an operator points it at a directory of published
/// objects and the manifest fetches from there. It is not the production
/// source. The production source is B.U.D., and it needs a node and a
/// paid-view receipt the gateway pays for its own cache fills.
struct DirectorySource {
    root: PathBuf,
}

impl ContentSource for DirectorySource {
    fn fetch(
        &self,
        content: &budlum_core::bud::content_ref::ContentRef,
    ) -> Result<Vec<u8>, String> {
        let ceiling = budlum_core::bud::content_gateway::MAX_GATEWAY_CONTENT_BYTES as u64;
        if content.content_id.len > ceiling {
            return Err(format!(
                "content length {} exceeds the gateway ceiling {ceiling}",
                content.content_id.len
            ));
        }
        let path = self.root.join(hex::encode(content.content_id.digest));
        // The rehearsal source serves the same objects the production source
        // does, so it applies the same ceiling, refuses symlinks, and refuses
        // an object above the ceiling before the bytes are read.
        let meta =
            std::fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if !meta.file_type().is_file() {
            return Err(format!("{} is not a regular file", path.display()));
        }
        if meta.len() > ceiling {
            return Err(format!("{} exceeds the gateway ceiling", path.display()));
        }
        let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        // This read also backs fetch_manifest: parse no unverified site rules
        // and serve no body unless both digest and length match the public
        // identifier proved by BNS. A sealed object has no public site route.
        if !content.content_id.matches_public(&bytes) {
            return Err("content bytes do not match the proved public ContentId".into());
        }
        Ok(bytes)
    }

    fn fetch_manifest(
        &self,
        content: &budlum_core::bud::content_ref::ContentRef,
    ) -> Result<SiteManifest, String> {
        let bytes = self.fetch(content)?;
        SiteManifest::from_json_bytes(&bytes)
    }
}

/// Production B.U.D. content source backed by `bud_storageGetObject`
/// consensus agreement and `bud_storageGetContent` paid public fallback decode.
///
/// Sealed objects are refused unconditionally before any network call. Every
/// fetched body (and every cached body read back from `cache_dir`) is verified
/// against the proved public `ContentId` (both SHA-3 digest and exact length).
struct BudRpcSource {
    endpoints: Vec<String>,
    mode: SourceMode,
    client: reqwest::Client,
    payer_hex: String,
    receipt_id_hex: String,
    fee_paid_atoms: u64,
    cache_dir: PathBuf,
    /// The bytes `cache_dir` may hold, matching the in-memory cache budget.
    cache_max_bytes: u64,
    /// Bytes currently held inside `cache_dir` so bounded writes never walk
    /// the whole directory on each fill.
    cache_bytes: std::sync::Mutex<u64>,
    /// Verified segments of content read by range.
    views: std::sync::Mutex<ViewCache>,
}

impl BudRpcSource {
    fn new(
        endpoints: Vec<String>,
        cfg: &BudSourceConfig,
        cache_dir: PathBuf,
        cache_max_bytes: usize,
        view_cache_bytes: u64,
    ) -> Result<Self, String> {
        if endpoints.is_empty() {
            return Err("bud content source requires at least one rpc endpoint".into());
        }
        let payer = hex32(&cfg.payer).map_err(|e| format!("bud.payer: {e}"))?;
        let receipt_id = hex32(&cfg.receipt_id).map_err(|e| format!("bud.receipt_id: {e}"))?;
        let min_fee = budlum_core::bud::view::MIN_PAID_VIEW_FEE_ATOMS;
        if cfg.fee_paid_atoms < min_fee {
            return Err(format!(
                "bud.fee_paid_atoms ({}) is below MIN_PAID_VIEW_FEE_ATOMS ({min_fee})",
                cfg.fee_paid_atoms
            ));
        }
        let client = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(5))
            .timeout(std::time::Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("bud rpc client: {e}"))?;
        let held = Self::sweep_orphan_tmp_and_measure(&cache_dir);
        let views = ViewCache::open(cache_dir.join("view"), view_cache_bytes);
        Ok(Self {
            endpoints,
            mode: cfg.mode,
            client,
            payer_hex: hex::encode(payer),
            receipt_id_hex: hex::encode(receipt_id),
            fee_paid_atoms: cfg.fee_paid_atoms,
            cache_dir,
            cache_max_bytes: cache_max_bytes as u64,
            cache_bytes: std::sync::Mutex::new(held),
            views: std::sync::Mutex::new(views),
        })
    }

    /// Time-to-live after which stale cached objects may be reclaimed when the
    /// on-disk verified cache hits `cache_max_bytes`.
    const DISK_CACHE_ENTRY_TTL: std::time::Duration = std::time::Duration::from_hours(24);

    fn is_tmp_cache_entry(path: &std::path::Path) -> bool {
        path.extension().and_then(|ext| ext.to_str()) == Some("tmp")
    }

    fn sweep_orphan_tmp_and_measure(cache_dir: &std::path::Path) -> u64 {
        let Ok(entries) = std::fs::read_dir(cache_dir) else {
            return 0;
        };
        let mut total = 0u64;
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            if Self::is_tmp_cache_entry(&path) {
                let _ = std::fs::remove_file(&path);
                continue;
            }
            if let Ok(meta) = entry.metadata() {
                if meta.is_file() {
                    total = total.saturating_add(meta.len());
                }
            }
        }
        total
    }

    fn reap_stale_entries(&self, preserve: &std::path::Path) -> u64 {
        let Ok(entries) = std::fs::read_dir(&self.cache_dir) else {
            return 0;
        };
        let now = std::time::SystemTime::now();
        let mut remaining = 0u64;
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            if path != preserve && Self::is_tmp_cache_entry(&path) {
                let _ = std::fs::remove_file(&path);
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let expired = path != preserve
                && meta
                    .modified()
                    .ok()
                    .and_then(|mtime| now.duration_since(mtime).ok())
                    .is_some_and(|age| age >= Self::DISK_CACHE_ENTRY_TTL);
            if expired && std::fs::remove_file(&path).is_ok() {
                continue;
            }
            remaining = remaining.saturating_add(meta.len());
        }
        remaining
    }

    fn call_rpc(
        &self,
        url: &str,
        method: &str,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let request = async {
            let resp = self
                .client
                .post(url)
                .json(&body)
                .send()
                .await
                .map_err(|e| e.to_string())?
                .error_for_status()
                .map_err(|e| e.to_string())?;
            read_bounded_rpc_json(resp, MAX_BUD_RPC_RESPONSE_BYTES).await
        };
        let json = if let Ok(handle) = tokio::runtime::Handle::try_current() {
            tokio::task::block_in_place(|| handle.block_on(request))
        } else {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("bud rpc runtime: {e}"))?;
            rt.block_on(request)
        }
        .map_err(|e| format!("{url}: {e}"))?;
        if let Some(error) = json.get("error") {
            return Err(format!("{url}: rpc error {error}"));
        }
        json.get("result")
            .cloned()
            .ok_or_else(|| format!("{url}: rpc answer has no result"))
    }

    /// The body of `content` decoded here from its holders' symbols, each
    /// checked against the record every configured node agreed on, and the
    /// whole against the proved content id. No node is paid and none is
    /// trusted for a byte.
    fn fetch_from_symbols(
        &self,
        content: &budlum_core::bud::content_ref::ContentRef,
    ) -> Result<Vec<u8>, String> {
        use budlum_core::bud::client;
        use budlum_core::bud::fountain::FountainError;
        use budlum_core::bud::pipeline::PipelineError;
        let max = budlum_core::bud::content_gateway::MAX_GATEWAY_CONTENT_BYTES;
        let commitment_hex = hex::encode(content.object_commitment);
        let mut last = String::from("no rpc endpoint is configured");
        for url in &self.endpoints {
            let call = |method: &str, request: serde_json::Value| {
                self.call_rpc(url, method, &serde_json::json!([request]))
            };
            let answer = match call(
                "bud_storageGetObject",
                serde_json::json!({ "object": commitment_hex }),
            ) {
                Ok(a) => a,
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            let record = client::record_from_answer(&answer).map_err(|e| format!("{url}: {e}"))?;
            // The record must name the very object and content the proof
            // named; a derivative or a map reads other objects, which this
            // door does not follow.
            if record.commitment != content.object_commitment
                || record.content_id != content.content_id
            {
                return Err(format!("{url}: the record names another object"));
            }
            // The machine never runs behind this door: whoever asked plays
            // the video.
            if record.codec == bud_codec::QRV {
                return Err("a QR video is played by its reader, from its symbols".into());
            }
            if record.reference.base.is_some() || record.reference.map.is_some() {
                return Err("a derivative or a map is read through the paid decode".into());
            }
            let seg =
                budlum_core::bud::segment::Segmentation::new(record.object_len, &record.profile)
                    .ok_or("the record names no segmentation")?;
            let mut out = CappedBody::new(max);
            let viewed = client::open_view_stream(&record, None, &mut out, |segment| {
                client::fetch_segment_via(&call, &record.commitment, &seg, segment)
                    .map_err(|e| PipelineError::Fountain(FountainError::Io(e)))
            });
            match viewed {
                Ok(_) if content.content_id.matches_public(&out.bytes) => return Ok(out.bytes),
                Ok(_) => return Err("the decoded body does not match the content id".into()),
                Err(e) => last = format!("{url}: {e}"),
            }
        }
        Err(last)
    }

    /// The record every configured node answers for `commitment`; a node
    /// that answers another, or one that is not live, refuses the view.
    fn agreed_record(&self, commitment: &ObjectKey) -> Result<ObjectRecord, String> {
        Ok(self.agreed_object(commitment)?.0)
    }

    /// [`Self::agreed_record`] with the bases of a map, in the chain's
    /// order, agreed on the same way.
    fn agreed_object(
        &self,
        commitment: &ObjectKey,
    ) -> Result<(ObjectRecord, Vec<ObjectKey>), String> {
        let commitment_hex = hex::encode(commitment);
        let mut agreed: Option<(ObjectRecord, Vec<ObjectKey>)> = None;
        for url in &self.endpoints {
            let answer = self.call_rpc(
                url,
                "bud_storageGetObject",
                &serde_json::json!([{ "object": commitment_hex }]),
            )?;
            if answer.get("status").and_then(serde_json::Value::as_str) != Some("live") {
                return Err(format!("{url}: object {commitment_hex} is not live"));
            }
            let record = budlum_core::bud::client::record_from_answer(&answer)
                .map_err(|e| format!("{url}: {e}"))?;
            if record.commitment != *commitment {
                return Err(format!("{url}: the record names another object"));
            }
            let bases = answer
                .get("bases")
                .and_then(serde_json::Value::as_array)
                .map_or([].as_slice(), Vec::as_slice)
                .iter()
                .map(|b| hex32(b.as_str().unwrap_or_default()))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("{url}: a map base: {e}"))?;
            let answered = (record, bases);
            match &agreed {
                Some(seen) if *seen != answered => {
                    return Err("the configured nodes disagree on the record".into());
                }
                Some(_) => {}
                None => agreed = Some(answered),
            }
        }
        agreed.ok_or_else(|| "no rpc endpoint is configured".into())
    }

    /// The candidates of each segment of `record`, from the first node whose
    /// holders answer symbols; the reader proves every one.
    fn segment_fetch(
        source: Arc<Self>,
        record: &ObjectRecord,
    ) -> Result<impl FnMut(u64) -> Result<SegmentFetch, PipelineError> + Send + 'static, String>
    {
        let seg = budlum_core::bud::segment::Segmentation::new(record.object_len, &record.profile)
            .ok_or("the record names no segmentation")?;
        let commitment = record.commitment;
        Ok(move |segment| {
            let mut last = String::from("no rpc endpoint is configured");
            for url in &source.endpoints {
                let call = |method: &str, request: serde_json::Value| {
                    source.call_rpc(url, method, &serde_json::json!([request]))
                };
                match budlum_core::bud::client::fetch_segment_via(&call, &commitment, &seg, segment)
                {
                    Ok(fetched) if !fetched.is_empty() => return Ok(fetched),
                    Ok(_) => last = format!("{url}: no holder answered a symbol"),
                    Err(e) => last = format!("{url}: {e}"),
                }
            }
            Err(PipelineError::Fountain(
                budlum_core::bud::fountain::FountainError::Io(last),
            ))
        })
    }

    /// The text or frame stream of `commitment`, built from its source
    /// symbols, each proven against the record every node agreed on: the
    /// length, known before the first byte, and the writer. A sealed object
    /// is served too: its bytes are ciphertext and its symbols are public.
    fn object_view(
        source: &Arc<Self>,
        commitment: &ObjectKey,
        view: ObjectView,
    ) -> Result<ViewBody, String> {
        let record = source.agreed_record(commitment)?;
        if record.object_len > budlum_core::bud::limits::BudLimits::default().max_object_bytes {
            return Err("the record is longer than an object may be".into());
        }
        let fetch = Self::segment_fetch(Arc::clone(source), &record)?;
        let mut reader =
            VerifiedObjectReader::new(record.clone(), fetch).map_err(|e| format!("{e:?}"))?;
        let object_len = record.object_len;
        let commitment = *commitment;
        match view {
            ObjectView::Text => {
                let header = reader.header().map_err(|e| format!("{e:?}"))?;
                let len = budlum_core::bud::text::text_len(&header, object_len)
                    .ok_or("the header names no text")?;
                Ok(ViewBody {
                    len,
                    write: Box::new(move |out| {
                        let made =
                            budlum_core::bud::text::write_text_stream(&mut reader, object_len, out)
                                .map_err(|e| format!("{e:?}"))?;
                        if made == commitment {
                            Ok(())
                        } else {
                            Err("the text makes another commitment".into())
                        }
                    }),
                })
            }
            ObjectView::Frames => {
                let profile = record.profile;
                let seg = budlum_core::bud::segment::Segmentation::new(object_len, &profile)
                    .ok_or("the record names no segmentation")?;
                let mut frames = 0u64;
                for index in 0..seg.count() {
                    let len = seg.len(index).ok_or("segmentation")?;
                    let k = len.div_ceil(u64::from(profile.symbol_size)).max(1);
                    frames = frames.saturating_add(k + u64::from(FRAMES_REPAIR));
                }
                let header = FrameStreamHeader {
                    profile_id: u16::from(profile != budlum_core::bud::limits::Profile::P0),
                    symbol_size: profile.symbol_size,
                    frame_count: frames,
                    commitment,
                };
                Ok(ViewBody {
                    len: frame_stream_len(frames, profile.symbol_size),
                    write: Box::new(move |out| {
                        let mut w =
                            FrameStreamWriter::new(out, header).map_err(|e| e.to_string())?;
                        let mut failure: Option<String> = None;
                        let made = budlum_core::bud::frame::stream_object_frames(
                            &mut reader,
                            object_len,
                            &profile,
                            FRAMES_REPAIR,
                            |frame| {
                                w.push(&frame).map_err(|e| {
                                    failure = Some(e.to_string());
                                    budlum_core::bud::frame::FrameWireError::BadGeometry
                                })
                            },
                        )
                        .map_err(|e| failure.take().unwrap_or_else(|| format!("{e:?}")))?;
                        w.finish().map_err(|e| e.to_string())?;
                        if made == commitment {
                            Ok(())
                        } else {
                            Err("the frames make another commitment".into())
                        }
                    }),
                })
            }
            ObjectView::Content => Err("content is answered by range".into()),
            ObjectView::Film => Err("a film is answered with its sources".into()),
            ObjectView::Derived => Err("a thumbnail is no view of the bytes".into()),
            ObjectView::Qr => Err("the canvas page is static".into()),
        }
    }

    /// The sealed volume every configured node names under `tag`; `None` when
    /// the tag is free, its object is no volume, or it stands no more.
    fn link_volume(source: &Arc<Self>, tag: &[u8; 32]) -> Result<Option<ViewBody>, String> {
        let mut agreed: Option<ObjectKey> = None;
        for url in &source.endpoints {
            let answer = source.call_rpc(
                url,
                "bud_storageGetCatalog",
                &serde_json::json!([{ "tag": hex::encode(tag) }]),
            )?;
            let Some(object) = answer.get("object").and_then(serde_json::Value::as_str) else {
                return Ok(None);
            };
            let object = hex32(object).map_err(|e| format!("{url}: {e}"))?;
            if agreed.is_some_and(|seen| seen != object) {
                return Err("the configured nodes disagree on the link".into());
            }
            agreed = Some(object);
        }
        let object = agreed.ok_or("no rpc endpoint is configured")?;
        let Ok(record) = source.agreed_record(&object) else {
            return Ok(None);
        };
        let len = record.object_len;
        if usize::try_from(len)
            .ok()
            .and_then(budlum_core::bud::sealed_volume::Class::of_object)
            .is_none()
        {
            return Ok(None);
        }
        let fetch = Self::segment_fetch(Arc::clone(source), &record)?;
        let mut reader = VerifiedObjectReader::new(record, fetch).map_err(|e| format!("{e:?}"))?;
        if !reader.header().map_err(|e| format!("{e:?}"))?.is_sealed() {
            return Ok(None);
        }
        Ok(Some(ViewBody {
            len,
            write: Box::new(move |out| {
                let wrote = std::io::copy(&mut reader, out).map_err(|e| e.to_string())?;
                if wrote == len {
                    Ok(())
                } else {
                    Err("the volume ended early".into())
                }
            }),
        }))
    }

    /// The QR video `commitment` stores, from its proven source symbols, and
    /// the objects it leans on in the chain's order. `None` for any other
    /// object, a sealed one included.
    fn film_view(
        source: &Arc<Self>,
        commitment: &ObjectKey,
    ) -> Result<Option<(FilmBody, Vec<ObjectKey>)>, String> {
        let (record, sources) = source.agreed_object(commitment)?;
        if record.codec != bud_codec::QRV {
            return Ok(None);
        }
        if record.object_len > budlum_core::bud::limits::BudLimits::default().max_object_bytes {
            return Err("the record is longer than an object may be".into());
        }
        let content = record.content_id.len;
        let object_len = record.object_len;
        let fetch = Self::segment_fetch(Arc::clone(source), &record)?;
        let mut reader = VerifiedObjectReader::new(record, fetch).map_err(|e| format!("{e:?}"))?;
        let header = reader.header().map_err(|e| format!("{e:?}"))?;
        if header.is_sealed() || header.codec != bud_codec::QRV {
            return Ok(None);
        }
        let head = header.encode_prefix().len() as u64;
        if head.checked_add(header.payload_len) != Some(object_len) {
            return Err("the object's header does not fit its record".into());
        }
        let len = header.payload_len;
        let body = ViewBody {
            len,
            write: Box::new(move |out| {
                let read = |e: std::io::Error| e.to_string();
                std::io::copy(&mut (&mut reader).take(head), &mut std::io::sink()).map_err(read)?;
                let wrote = std::io::copy(&mut reader, out).map_err(read)?;
                if wrote == len {
                    Ok(())
                } else {
                    Err("the film ended early".into())
                }
            }),
        };
        Ok(Some((FilmBody { content, body }, sources)))
    }

    fn verify_object_record(
        &self,
        content: &budlum_core::bud::content_ref::ContentRef,
        commitment_hex: &str,
    ) -> Result<(), String> {
        let expected_digest = hex::encode(content.content_id.digest);
        for url in &self.endpoints {
            let result = self.call_rpc(
                url,
                "bud_storageGetObject",
                &serde_json::json!([{ "object": commitment_hex }]),
            )?;
            let status = result
                .get("status")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if status != "live" {
                return Err(format!(
                    "{url}: object {commitment_hex} is not live (status={status})"
                ));
            }
            if result
                .get("sealed")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true)
            {
                return Err(format!(
                    "{url}: object {commitment_hex} is sealed and refused by public gateway"
                ));
            }
            let digest = result
                .get("content_digest")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let len = result
                .get("content_len")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(u64::MAX);
            if !digest.eq_ignore_ascii_case(&expected_digest) || len != content.content_id.len {
                return Err(format!(
                    "{url}: object metadata disagrees with proved ContentId"
                ));
            }
        }
        Ok(())
    }

    fn cache_path(&self, digest: &[u8; 32]) -> PathBuf {
        self.cache_dir.join(hex::encode(digest))
    }

    fn read_verified_cache(
        &self,
        content: &budlum_core::bud::content_ref::ContentRef,
    ) -> Option<Vec<u8>> {
        let path = self.cache_path(&content.content_id.digest);
        let ceiling = budlum_core::bud::content_gateway::MAX_GATEWAY_CONTENT_BYTES as u64;
        let meta = std::fs::symlink_metadata(&path).ok()?;
        if !meta.file_type().is_file() || meta.len() > ceiling {
            return None;
        }
        let bytes = std::fs::read(&path).ok()?;
        if bytes.len() <= budlum_core::bud::content_gateway::MAX_GATEWAY_CONTENT_BYTES
            && content.content_id.matches_public(&bytes)
        {
            Some(bytes)
        } else {
            None
        }
    }

    /// Persist verified bytes, within the byte budget the operator configured.
    ///
    /// An object that does not fit within `cache_max_bytes` is still served to
    /// the caller, just not persisted to disk.
    fn write_verified_cache(&self, digest: &[u8; 32], bytes: &[u8]) {
        static DISK_CACHE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

        if std::fs::create_dir_all(&self.cache_dir).is_err() {
            return;
        }
        let target = self.cache_path(digest);
        let replaced = match std::fs::symlink_metadata(&target) {
            Ok(meta) if !meta.file_type().is_file() => return,
            Ok(meta) => meta.len(),
            Err(_) => 0,
        };
        let len = bytes.len() as u64;
        if len > self.cache_max_bytes {
            return;
        }
        let mut held = match self.cache_bytes.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut projected = held.saturating_sub(replaced).saturating_add(len);
        if projected > self.cache_max_bytes {
            *held = self.reap_stale_entries(&target);
            projected = held.saturating_sub(replaced).saturating_add(len);
            if projected > self.cache_max_bytes {
                return;
            }
        }
        let seq = DISK_CACHE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = self.cache_dir.join(format!(
            "{}.{}.{seq}.tmp",
            hex::encode(digest),
            std::process::id(),
        ));
        if std::fs::write(&tmp, bytes).is_ok() {
            if std::fs::rename(&tmp, &target).is_ok() {
                *held = projected;
            } else {
                let _ = std::fs::remove_file(&tmp);
            }
        }
    }
}

/// A body buffer that refuses to grow past the gateway's ceiling.
struct CappedBody {
    bytes: Vec<u8>,
    cap: usize,
}

impl CappedBody {
    const fn new(cap: usize) -> Self {
        Self {
            bytes: Vec::new(),
            cap,
        }
    }
}

impl std::io::Write for CappedBody {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.bytes.len().saturating_add(buf.len()) > self.cap {
            return Err(std::io::Error::other("body exceeds the gateway ceiling"));
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The nodes as a source of public content: records every node agrees on,
/// and segments decoded here from proven symbols.
struct NodeObjects(Arc<BudRpcSource>);

impl PublicObjects for NodeObjects {
    fn record(&mut self, key: &ObjectKey) -> Result<(ObjectRecord, Vec<ObjectKey>), String> {
        self.0.agreed_object(key)
    }

    fn segment(&mut self, record: &ObjectRecord, index: u64) -> Result<Vec<u8>, String> {
        let seg = budlum_core::bud::segment::Segmentation::new(record.object_len, &record.profile)
            .ok_or("the record names no segmentation")?;
        let views = || match self.0.views.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(bytes) = views().get(&record.commitment, index) {
            return Ok(bytes);
        }
        let mut last = String::from("no rpc endpoint is configured");
        // A node that answers symbols which do not prove is passed over for
        // the next one.
        for url in &self.0.endpoints {
            let call = |method: &str, request: serde_json::Value| {
                self.0.call_rpc(url, method, &serde_json::json!([request]))
            };
            let mut fetch = |segment| {
                budlum_core::bud::client::fetch_segment_via(
                    &call,
                    &record.commitment,
                    &seg,
                    segment,
                )
                .map_err(|e| {
                    PipelineError::Fountain(budlum_core::bud::fountain::FountainError::Io(e))
                })
            };
            match budlum_core::bud::stream::fetch_verified_segment(record, &seg, index, &mut fetch)
            {
                Ok(bytes) => {
                    views().put(&record.commitment, index, &bytes);
                    return Ok(bytes);
                }
                Err(e) => last = format!("{url}: {e:?}"),
            }
        }
        Err(last)
    }
}

impl ContentSource for BudRpcSource {
    fn fetch(
        &self,
        content: &budlum_core::bud::content_ref::ContentRef,
    ) -> Result<Vec<u8>, String> {
        if content.content_id.kind != budlum_core::bud::content_id::ContentIdKind::Public {
            return Err("sealed B.U.D. objects have no public web gateway route".into());
        }
        let max_bytes = budlum_core::bud::content_gateway::MAX_GATEWAY_CONTENT_BYTES;
        if content.content_id.len > max_bytes as u64 {
            return Err(format!(
                "content length {} exceeds gateway ceiling {max_bytes}",
                content.content_id.len
            ));
        }
        if let Some(cached) = self.read_verified_cache(content) {
            return Ok(cached);
        }
        let commitment_hex = hex::encode(content.object_commitment);
        self.verify_object_record(content, &commitment_hex)?;
        if self.mode == SourceMode::Symbols {
            match self.fetch_from_symbols(content) {
                Ok(bytes) => {
                    self.write_verified_cache(&content.content_id.digest, &bytes);
                    return Ok(bytes);
                }
                Err(e) => {
                    tracing::debug!("symbols read failed, paid decode: {e}");
                }
            }
        }

        // Every `bud_storage*` method takes one JSON object as its single
        // positional parameter.
        let params = serde_json::json!([{
            "payer": self.payer_hex,
            "object": commitment_hex,
            "receipt_id": self.receipt_id_hex,
            "fee_paid_atoms": self.fee_paid_atoms,
        }]);
        let mut last_err = String::from("no rpc endpoint returned B.U.D. content");
        for url in &self.endpoints {
            match self.call_rpc(url, "bud_storageGetContent", &params) {
                Ok(result) => {
                    let Some(raw_hex) = result
                        .get("content_hex")
                        .and_then(serde_json::Value::as_str)
                    else {
                        last_err = format!("{url}: bud_storageGetContent missing content_hex");
                        continue;
                    };
                    let clean_hex = raw_hex.strip_prefix("0x").unwrap_or(raw_hex);
                    if clean_hex.len() > max_bytes.saturating_mul(2) {
                        last_err = format!("{url}: bud_storageGetContent exceeds gateway ceiling");
                        continue;
                    }
                    let bytes = match hex::decode(clean_hex) {
                        Ok(b) => b,
                        Err(e) => {
                            last_err = format!("{url}: invalid content_hex: {e}");
                            continue;
                        }
                    };
                    if !content.content_id.matches_public(&bytes) {
                        return Err(format!(
                            "{url}: content bytes do not match the proved public ContentId"
                        ));
                    }
                    self.write_verified_cache(&content.content_id.digest, &bytes);
                    return Ok(bytes);
                }
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    fn fetch_manifest(
        &self,
        content: &budlum_core::bud::content_ref::ContentRef,
    ) -> Result<SiteManifest, String> {
        let bytes = self.fetch(content)?;
        SiteManifest::from_json_bytes(&bytes)
    }

    /// Every configured node must report the object live, public, and with
    /// the same content id; the bytes are then checked against that id like
    /// every other body.
    fn resolve_commitment(
        &self,
        commitment: &budlum_core::bud::registry::ObjectKey,
    ) -> Result<budlum_core::bud::content_ref::ContentRef, String> {
        let commitment_hex = hex::encode(commitment);
        let mut agreed: Option<([u8; 32], u64)> = None;
        for url in &self.endpoints {
            let result = self.call_rpc(
                url,
                "bud_storageGetObject",
                &serde_json::json!([{ "object": commitment_hex }]),
            )?;
            let live = result.get("status").and_then(serde_json::Value::as_str) == Some("live");
            let sealed = result
                .get("sealed")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true);
            if !live || sealed {
                return Err(format!(
                    "{url}: object {commitment_hex} is not live public content"
                ));
            }
            let mut digest = [0u8; 32];
            let digest_hex = result
                .get("content_digest")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            hex::decode_to_slice(
                digest_hex.strip_prefix("0x").unwrap_or(digest_hex),
                &mut digest,
            )
            .map_err(|e| format!("{url}: invalid content_digest: {e}"))?;
            let len = result
                .get("content_len")
                .and_then(serde_json::Value::as_u64)
                .ok_or_else(|| format!("{url}: missing content_len"))?;
            match agreed {
                None => agreed = Some((digest, len)),
                Some(first) if first == (digest, len) => {}
                Some(_) => return Err("the nodes disagree on the object's content id".into()),
            }
        }
        let (digest, len) = agreed.ok_or("no rpc endpoint is configured")?;
        let content_id = budlum_core::bud::content_id::ContentId {
            kind: budlum_core::bud::content_id::ContentIdKind::Public,
            digest,
            len,
        };
        budlum_core::bud::content_ref::ContentRef::new(content_id, *commitment, None)
            .map_err(|e| format!("{e:?}"))
    }
}

/// A response body: whole bytes, or bytes a blocking writer streams in
/// with their length named up front.
#[derive(Debug)]
enum BoxBody {
    Whole(Option<Bytes>),
    Stream {
        rx: tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>,
        len: u64,
        /// Frames the client has taken so far.
        taken: Arc<AtomicU64>,
    },
}

impl From<Bytes> for BoxBody {
    fn from(bytes: Bytes) -> Self {
        Self::Whole(Some(bytes))
    }
}

impl hyper::body::Body for BoxBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, std::io::Error>>> {
        match &mut *self {
            Self::Whole(bytes) => {
                std::task::Poll::Ready(bytes.take().map(|b| Ok(hyper::body::Frame::data(b))))
            }
            Self::Stream { rx, taken, .. } => rx.poll_recv(cx).map(|next| {
                taken.fetch_add(1, Ordering::Relaxed);
                next.map(|r| r.map(hyper::body::Frame::data))
            }),
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self, Self::Whole(None))
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        match self {
            Self::Whole(Some(bytes)) => hyper::body::SizeHint::with_exact(bytes.len() as u64),
            Self::Whole(None) => hyper::body::SizeHint::with_exact(0),
            Self::Stream { len, .. } => hyper::body::SizeHint::with_exact(*len),
        }
    }
}

/// The slowest a client may read a streamed answer, in bytes a second.
const MIN_STREAM_RATE: u64 = 64 * 1024;

/// A stream the client takes nothing of for this long is over. It also covers
/// the time the gateway needs to gather one segment from slow holders.
const STREAM_STALL: std::time::Duration = std::time::Duration::from_mins(2);

impl BoxBody {
    /// The seconds a streamed answer gets on top of the lifetime of every
    /// connection. An object view can be far longer than what a client reads
    /// in that lifetime; a client slower than [`MIN_STREAM_RATE`] is cut.
    const fn stream_seconds(&self) -> u64 {
        match self {
            Self::Whole(_) => 0,
            Self::Stream { len, .. } => len.div_ceil(MIN_STREAM_RATE),
        }
    }

    /// The count of taken frames, for the watch on a stream that stalls.
    fn progress(&self) -> Option<Arc<AtomicU64>> {
        match self {
            Self::Whole(_) => None,
            Self::Stream { taken, .. } => Some(Arc::clone(taken)),
        }
    }
}

/// The writer a streamed answer is written to from a blocking thread: each
/// write goes to the response body, and a client that left ends it.
struct ChannelWriter {
    tx: tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>,
    runtime: tokio::runtime::Handle,
}

/// How long a streamed answer waits for its client to take more.
const STALLED_CLIENT: std::time::Duration = std::time::Duration::from_secs(60);

/// Streamed answers written at once: each holds a thread and a few segments.
const MAX_STREAMS: usize = 64;

impl std::io::Write for ChannelWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let piece = Ok(Bytes::copy_from_slice(buf));
        self.runtime
            .block_on(self.tx.send_timeout(piece, STALLED_CLIENT))
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "client gone"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The writer that streams an object view into a response.
type ViewWriter = Box<dyn FnOnce(&mut dyn std::io::Write) -> Result<(), String> + Send>;

/// A stored QR video on its way out, and the length of its content.
struct FilmBody {
    content: u64,
    body: ViewBody,
}

/// What an object view answers: its length, and the writer that streams it.
struct ViewBody {
    len: u64,
    write: ViewWriter,
}

fn plain(status: StatusCode, message: &str) -> Response<BoxBody> {
    let headers = content_headers_with_csp("text/plain; charset=utf-8", RESOLUTION_CACHE, None);
    let mut response = Response::new(BoxBody::from(Bytes::from(format!("{message}\n"))));
    *response.status_mut() = status;
    apply_headers(&mut response, headers);
    response
}

fn apply_headers(response: &mut Response<BoxBody>, headers: Vec<(String, String)>) {
    for (name, value) in headers {
        let Ok(name) = HeaderName::from_bytes(name.as_bytes()) else {
            continue;
        };
        let is_csp = name == hyper::header::CONTENT_SECURITY_POLICY;
        let value = if is_csp
            && !value
                .bytes()
                .all(|b| b == b'\t' || (0x20..=0x7E).contains(&b))
        {
            // Defense-in-depth: never omit CSP or emit non-ASCII/control bytes
            // if a caller passes an unencodable policy string; emit the baseline floor.
            HeaderValue::from_static("default-src 'self'; frame-ancestors 'none'")
        } else {
            match HeaderValue::from_str(&value) {
                Ok(v) => v,
                Err(_) if is_csp => {
                    HeaderValue::from_static("default-src 'self'; frame-ancestors 'none'")
                }
                Err(_) => continue,
            }
        };
        response.headers_mut().append(name, value);
    }
}

fn error_response(error: &GatewayError) -> Response<BoxBody> {
    let status = StatusCode::from_u16(error.status()).unwrap_or(StatusCode::BAD_GATEWAY);
    // The message is the status, never the reason: a gateway that explains a
    // verification failure tells the client which check to attack next.
    let message = match error {
        GatewayError::NotFound => "no such name",
        GatewayError::Expired => "the name's term has ended",
        GatewayError::NoContent => "the name carries no content",
        GatewayError::NoSuchSubdomain(_) => "no such subdomain",
        GatewayError::ProofFailed(_) => "the proof did not verify",
        GatewayError::UnknownHeight(_) => "no verified header at that height",
        GatewayError::NoVerifiedHeight => "no verified header yet",
        GatewayError::NoProverAnswered => "no proof source answered",
        GatewayError::ProversDisagree => "the proof sources disagree",
        GatewayError::Site(RouteErrorKind::Malformed) => "malformed path",
        GatewayError::Site(RouteErrorKind::DisallowedMime) => "content type not served",
        GatewayError::Site(RouteErrorKind::NotFound)
        | GatewayError::Site(RouteErrorKind::MissingIndex) => "no such path",
        GatewayError::ContentUnavailable(_) => "content unavailable",
    };
    if status
        == StatusCode::from_u16(BLOCKED_STATUS).unwrap_or(StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS)
    {
        return plain(status, "blocked on this gateway");
    }
    plain(status, message)
}

async fn handle(
    request: Request<hyper::body::Incoming>,
    state: Arc<GatewayState>,
    peer: SocketAddr,
) -> Result<Response<BoxBody>, std::convert::Infallible> {
    let response = answer(request, &state, peer);
    state.counters.count_status(response.status());
    Ok(response)
}

fn answer(
    request: Request<hyper::body::Incoming>,
    state: &GatewayState,
    peer: SocketAddr,
) -> Response<BoxBody> {
    let method = request.method().clone();
    if method != hyper::Method::GET && method != hyper::Method::HEAD {
        let response = plain(StatusCode::METHOD_NOT_ALLOWED, "only GET and HEAD");
        return response;
    }
    if request.uri().path() == OPEN_PATH {
        // A `bud://` link with no native app to take it: redirect to its HTTP
        // form on this gateway.
        return match open_redirect(request.uri().query(), &state.suffix) {
            Some(location) => {
                let mut response = plain(StatusCode::PERMANENT_REDIRECT, &location);
                if let Ok(value) = hyper::header::HeaderValue::from_str(&location) {
                    response
                        .headers_mut()
                        .insert(hyper::header::LOCATION, value);
                }
                response
            }
            None => plain(
                StatusCode::BAD_REQUEST,
                "/open takes ?uri=bud://<commitment> or ?uri=bud://<name>.bud/<path>",
            ),
        };
    }
    if let Some(commitment) = parse_bud_path(request.uri().path()) {
        return answer_bud_path(&request, state, peer, &commitment);
    }
    let host = request
        .headers()
        .get(hyper::header::HOST)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string();
    // The object host is answered before any name is looked at: `bud` is a
    // reserved label, so no site can stand there.
    let target = match route_host(&host, &state.suffix) {
        Some(HostRoute::Objects) => return answer_object_view(&request, state, peer),
        Some(HostRoute::Site(target)) => target,
        None => return plain(StatusCode::NOT_FOUND, "unknown name"),
    };
    if state.blocklist.is_blocked(&target.name) {
        let response = plain(
            StatusCode::from_u16(BLOCKED_STATUS)
                .unwrap_or(StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS),
            "blocked on this gateway",
        );
        return response;
    }
    // The client is the socket peer, or the address a configured proxy vouches
    // for. A header the client wrote itself is never a source of identity.
    let client = match state.identity.client_ip(peer.ip(), request.headers()) {
        Ok(ip) => ip,
        Err(reason) => return plain(StatusCode::BAD_REQUEST, reason),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    {
        let mut limiter = match state.limiter.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if limiter.check(client, now) == LimitDecision::Refused {
            let response = plain(StatusCode::TOO_MANY_REQUESTS, "too many requests");
            return response;
        }
    }

    let name = target.name.clone();
    let resolution = match resolve_name(state, &name, &target) {
        Ok(resolved) => resolved,
        Err(error) => {
            let response = error_response(&error);
            return response;
        }
    };

    let manifest = match cached_manifest(state, &resolution.content, client, now) {
        Ok(manifest) => manifest,
        Err(response) => return *response,
    };
    let path = request.uri().path();
    let route = match route_of(&manifest, path) {
        Ok(route) => route.clone(),
        Err(error) => {
            let response = error_response(&error);
            return response;
        }
    };

    // Cache first, then fetch, then re-check. Every byte is checked against the
    // content id on the way in and on the way out.
    let cached = {
        let mut cache = match state.cache.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        cache.get(&route.content).map(<[u8]>::to_vec)
    };
    if cached.is_none() {
        // A miss reads the content source. It has its own budget, so a client
        // cannot spend its whole request budget on fills.
        let mut fills = match state.fill_limiter.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if fills.check(client, now) == LimitDecision::Refused {
            return plain(StatusCode::TOO_MANY_REQUESTS, "too many requests");
        }
    }
    let bytes = match cached {
        Some(bytes) => {
            state.counters.cache_hits.fetch_add(1, Ordering::Relaxed);
            bytes
        }
        None => {
            if is_long(route.content.content_id.len) {
                let mut headers = content_headers_with_csp(
                    &route.mime,
                    RESOLUTION_CACHE,
                    manifest.csp.as_deref(),
                );
                if let Some(digest) = resolution.bundle {
                    headers.push((APP_BUNDLE_HEADER.to_owned(), hex::encode(digest)));
                }
                let content = &route.content;
                return answer_long(
                    &request,
                    state,
                    &content.object_commitment,
                    Some(&content.content_id),
                    headers,
                );
            }
            if let Ok(bytes) = state.content.fetch(&route.content) {
                state.counters.cache_fills.fetch_add(1, Ordering::Relaxed);
                let mut cache = match state.cache.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                match cache.insert(&route.content, bytes.clone()) {
                    Ok(()) | Err(CacheMiss::TooLarge) => bytes,
                    Err(CacheMiss::DigestMismatch) => {
                        // A source cannot bypass the cache's integrity check
                        // on a miss by supplying mismatched bytes.
                        return plain(StatusCode::BAD_GATEWAY, "content unavailable");
                    }
                }
            } else {
                let response = plain(StatusCode::BAD_GATEWAY, "content unavailable");
                return response;
            }
        }
    };

    // The bytes are immutable for their content id, but this answer is
    // reached through a name that can move to other content, so it is cached
    // as briefly as a resolution. Only the commitment door is immutable.
    let mut headers =
        content_headers_with_csp(&route.mime, RESOLUTION_CACHE, manifest.csp.as_deref());
    if let Some(digest) = resolution.bundle {
        headers.push((APP_BUNDLE_HEADER.to_owned(), hex::encode(digest)));
    }
    // A player seeks in a site's film the way it does in a long one.
    let len = bytes.len() as u64;
    let wanted = request
        .headers()
        .get(hyper::header::RANGE)
        .and_then(|value| value.to_str().ok());
    let range = parse_range(wanted, len);
    headers.extend(range_headers(&route.content.object_commitment, range, len));
    let body = match range {
        ByteRange::Full => bytes,
        ByteRange::Partial { .. } => range.slice(&bytes).to_vec(),
        ByteRange::Unsatisfiable => Vec::new(),
    };
    let mut response = Response::new(BoxBody::from(Bytes::from(body)));
    *response.status_mut() = StatusCode::from_u16(range_status(range)).unwrap_or(StatusCode::OK);
    apply_headers(&mut response, headers);
    if method == hyper::Method::HEAD {
        *response.body_mut() = BoxBody::from(Bytes::new());
    }
    response
}

/// A whole answer of `body` as `mime` under `csp`, briefly cached.
fn static_answer(
    method: &hyper::Method,
    body: impl Into<Bytes>,
    mime: &str,
    csp: &'static str,
) -> Response<BoxBody> {
    let mut response = Response::new(BoxBody::from(body.into()));
    apply_headers(&mut response, own_page_headers(mime, RESOLUTION_CACHE, csp));
    if method == hyper::Method::HEAD {
        *response.body_mut() = BoxBody::from(Bytes::new());
    }
    response
}

/// `bud.<suffix>`: `GET /o/<commitment>/text`, `/frames` or `/qr`, and the
/// canvas page's script. The text and the frames are written as their
/// symbols are proven, under the same rate and fill budgets as any answer,
/// with their length named first.
fn answer_object_view(
    request: &Request<hyper::body::Incoming>,
    state: &GatewayState,
    peer: SocketAddr,
) -> Response<BoxBody> {
    let method = request.method().clone();
    let client = match state.identity.client_ip(peer.ip(), request.headers()) {
        Ok(ip) => ip,
        Err(reason) => return plain(StatusCode::BAD_REQUEST, reason),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    {
        let mut limiter = match state.limiter.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if limiter.check(client, now) == LimitDecision::Refused {
            return plain(StatusCode::TOO_MANY_REQUESTS, "too many requests");
        }
    }
    let path = request.uri().path();
    if path == QR_SCRIPT_PATH {
        return static_answer(
            &method,
            qr_script(),
            "text/javascript; charset=utf-8",
            QR_PAGE_CSP,
        );
    }
    if let Some(module) = &state.machine {
        if path == MACHINE_MODULE_PATH {
            return static_answer(&method, module.clone(), "application/wasm", FILM_PAGE_CSP);
        }
        if let Some(script) = machine_file(path) {
            let mime = "text/javascript; charset=utf-8";
            return static_answer(&method, script, mime, FILM_PAGE_CSP);
        }
    }
    if let Some((module, script)) = &state.client {
        if path == CLIENT_MODULE_PATH {
            return static_answer(&method, module.clone(), "application/wasm", FILM_PAGE_CSP);
        }
        if path == CLIENT_SCRIPT_PATH {
            let mime = "text/javascript; charset=utf-8";
            return static_answer(&method, script.clone(), mime, FILM_PAGE_CSP);
        }
        if let Some((tag, volume)) = parse_link_path(path) {
            if volume {
                return answer_link_volume(&method, state, client, now, &tag);
            }
            let mime = "text/html; charset=utf-8";
            return static_answer(&method, link_page(), mime, FILM_PAGE_CSP);
        }
    }
    let Some((commitment, view)) = parse_object_view(path) else {
        return plain(StatusCode::NOT_FOUND, "no such object view");
    };
    if view == ObjectView::Qr {
        let machine = state.machine.is_some();
        let csp = if machine { FILM_PAGE_CSP } else { QR_PAGE_CSP };
        return static_answer(&method, qr_page(machine), view.mime(), csp);
    }
    let Some(objects) = state.objects.as_ref() else {
        return plain(StatusCode::NOT_FOUND, "this gateway serves no object");
    };
    {
        let mut fills = match state.fill_limiter.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if fills.check(client, now) == LimitDecision::Refused {
            return plain(StatusCode::TOO_MANY_REQUESTS, "too many requests");
        }
    }
    if view == ObjectView::Content {
        let headers = content_headers_with_csp(view.mime(), IMMUTABLE_CACHE, None);
        return answer_long(request, state, &commitment, None, headers);
    }
    if view == ObjectView::Derived {
        return answer_derived(request, state, objects, &commitment);
    }
    let mut leans = Vec::new();
    let seen = if view == ObjectView::Film {
        match BudRpcSource::film_view(objects, &commitment) {
            Ok(Some((film, sources))) => {
                let sources: Vec<String> = sources.iter().map(hex::encode).collect();
                leans.push((SOURCES_HEADER.to_owned(), sources.join(",")));
                leans.push((CONTENT_LENGTH_HEADER.to_owned(), film.content.to_string()));
                Ok(film.body)
            }
            Ok(None) => return plain(StatusCode::NOT_FOUND, "the object is no public QR video"),
            Err(e) => Err(e),
        }
    } else {
        BudRpcSource::object_view(objects, &commitment, view)
    };
    let body = match seen {
        Ok(body) => body,
        Err(e) => {
            tracing::debug!("object view refused: {e}");
            return plain(StatusCode::BAD_GATEWAY, "content unavailable");
        }
    };
    let mut headers = content_headers_with_csp(view.mime(), IMMUTABLE_CACHE, None);
    let tag = match view {
        ObjectView::Text => "text",
        ObjectView::Film => "film",
        _ => "frames",
    };
    headers.push((
        "etag".to_owned(),
        format!("\"{}-{tag}\"", hex::encode(commitment)),
    ));
    headers.extend(leans);
    headers.push(("content-length".to_owned(), body.len.to_string()));
    if method == hyper::Method::HEAD {
        let mut response = Response::new(BoxBody::from(Bytes::new()));
        apply_headers(&mut response, headers);
        return response;
    }
    stream_answer(state, StatusCode::OK, headers, body)
}

/// `GET /c/<tag>/volume`: the sealed volume that stands under a tag, as its
/// symbols are proven. The gateway cannot open it.
fn answer_link_volume(
    method: &hyper::Method,
    state: &GatewayState,
    client: std::net::IpAddr,
    now: u64,
    tag: &[u8; 32],
) -> Response<BoxBody> {
    let Some(objects) = state.objects.as_ref() else {
        return plain(StatusCode::NOT_FOUND, "this gateway serves no object");
    };
    {
        let mut fills = match state.fill_limiter.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if fills.check(client, now) == LimitDecision::Refused {
            return plain(StatusCode::TOO_MANY_REQUESTS, "too many requests");
        }
    }
    let body = match BudRpcSource::link_volume(objects, tag) {
        Ok(Some(body)) => body,
        Ok(None) => return plain(StatusCode::NOT_FOUND, "no volume stands under this link"),
        Err(e) => {
            tracing::debug!("a link's volume was refused: {e}");
            return plain(StatusCode::BAD_GATEWAY, "content unavailable");
        }
    };
    let mut headers = content_headers_with_csp("application/octet-stream", "no-store", None);
    headers.push(("content-length".to_owned(), body.len.to_string()));
    if method == hyper::Method::HEAD {
        let mut response = Response::new(BoxBody::from(Bytes::new()));
        apply_headers(&mut response, headers);
        return response;
    }
    stream_answer(state, StatusCode::OK, headers, body)
}

/// How long making a thumbnail may take, its content's collection included.
const DERIVED_WITHIN: std::time::Duration = std::time::Duration::from_secs(20);

/// `GET /o/<commitment>/view?w=<width>`: a JPEG made from a public picture
/// and kept in this gateway's view cache alone.
fn answer_derived(
    request: &Request<hyper::body::Incoming>,
    state: &GatewayState,
    objects: &Arc<BudRpcSource>,
    commitment: &ObjectKey,
) -> Response<BoxBody> {
    let Some(width) = derived::width_of(request.uri().query()) else {
        return plain(
            StatusCode::BAD_REQUEST,
            "w is one of 64, 128, 256, 512, 1024",
        );
    };
    let tag = format!("\"{}-view-{width}\"", hex::encode(commitment));
    let mut headers = content_headers_with_csp(ObjectView::Derived.mime(), IMMUTABLE_CACHE, None);
    headers.push((derived::DERIVED_HEADER.to_owned(), "1".to_owned()));
    headers.push(("etag".to_owned(), tag.clone()));
    let held = request
        .headers()
        .get(hyper::header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok());
    if not_modified(held, &tag) {
        let mut response = Response::new(BoxBody::from(Bytes::new()));
        *response.status_mut() = StatusCode::NOT_MODIFIED;
        apply_headers(&mut response, headers);
        return response;
    }
    // A picture being made holds up to half a gigabyte.
    let Ok(_permit) = state.pictures.try_acquire() else {
        return plain(StatusCode::SERVICE_UNAVAILABLE, "busy, try again");
    };
    let jpeg = match tokio::task::block_in_place(|| derived_view(objects, commitment, width)) {
        Ok(jpeg) => jpeg,
        Err((status, e)) => {
            tracing::debug!("no thumbnail: {e}");
            return plain(status, "no thumbnail of this object");
        }
    };
    headers.push(("content-length".to_owned(), jpeg.len().to_string()));
    let body = if request.method() == hyper::Method::HEAD {
        Bytes::new()
    } else {
        Bytes::from(jpeg)
    };
    let mut response = Response::new(BoxBody::from(body));
    apply_headers(&mut response, headers);
    response
}

/// The thumbnail of `commitment` at `width`: the one kept, or a new one.
fn derived_view(
    objects: &Arc<BudRpcSource>,
    commitment: &ObjectKey,
    width: u32,
) -> Result<Vec<u8>, (StatusCode, String)> {
    let away = |e: String| (StatusCode::BAD_GATEWAY, e);
    let record = objects.agreed_record(commitment).map_err(away)?;
    let id = record.content_id;
    if id.kind != budlum_core::bud::content_id::ContentIdKind::Public {
        return Err((StatusCode::NOT_FOUND, "the object is sealed".to_owned()));
    }
    if id.len > derived::MAX_SOURCE_BYTES {
        return Err((StatusCode::NOT_FOUND, "the content is too long".to_owned()));
    }
    let views = || match objects.views.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let key = derived::cache_key(&id.digest, width);
    if let Some(kept) = views().get(&key, 0) {
        return Ok(kept);
    }
    let deadline = std::time::Instant::now() + DERIVED_WITHIN;
    let (_, _, body) = content_view(objects, commitment, Some(&id), None).map_err(away)?;
    let mut content = derived::Gathered::until(deadline);
    (body.write)(&mut content).map_err(away)?;
    let jpeg = derived::thumbnail(content.bytes(), width, deadline)
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
    views().put(&key, 0, &jpeg);
    Ok(jpeg)
}

/// Answer `headers` and stream `body` behind them from a blocking thread.
fn stream_answer(
    state: &GatewayState,
    status: StatusCode,
    headers: Vec<(String, String)>,
    body: ViewBody,
) -> Response<BoxBody> {
    let Ok(permit) = Arc::clone(&state.streams).try_acquire_owned() else {
        return plain(StatusCode::SERVICE_UNAVAILABLE, "busy, try again");
    };
    let (tx, rx) = tokio::sync::mpsc::channel(16);
    let failed = tx.clone();
    let write = body.write;
    let runtime = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let writer = ChannelWriter { tx, runtime };
        let mut out = std::io::BufWriter::with_capacity(64 * 1024, writer);
        let done = write(&mut out)
            .and_then(|()| std::io::Write::flush(&mut out).map_err(|e| e.to_string()));
        if let Err(e) = done {
            // The body ends short of its length, so the client sees the
            // answer cut, never an unproven byte.
            tracing::debug!("object view stopped: {e}");
            let _ = failed.try_send(Err(std::io::Error::other(e)));
        }
    });
    let mut response = Response::new(BoxBody::Stream {
        rx,
        len: body.len,
        taken: Arc::default(),
    });
    *response.status_mut() = status;
    apply_headers(&mut response, headers);
    response
}

/// Answer the content of `commitment`, or the range `range` names, read
/// from the segments that hold it. `expected` is the content id a proof
/// named, when one did.
fn answer_long(
    request: &Request<hyper::body::Incoming>,
    state: &GatewayState,
    commitment: &ObjectKey,
    expected: Option<&budlum_core::bud::content_id::ContentId>,
    mut headers: Vec<(String, String)>,
) -> Response<BoxBody> {
    let Some(objects) = state.objects.as_ref() else {
        return plain(StatusCode::BAD_GATEWAY, "content unavailable");
    };
    let wanted = request
        .headers()
        .get(hyper::header::RANGE)
        .and_then(|value| value.to_str().ok());
    let (range, len, body) = match content_view(objects, commitment, expected, wanted) {
        Ok(view) => view,
        Err(e) => {
            tracing::debug!("content refused: {e}");
            return plain(StatusCode::BAD_GATEWAY, "content unavailable");
        }
    };
    headers.extend(range_headers(commitment, range, len));
    headers.push(("Content-Length".to_owned(), body.len.to_string()));
    let status = StatusCode::from_u16(range_status(range)).unwrap_or(StatusCode::OK);
    if request.method() == hyper::Method::HEAD || body.len == 0 {
        let mut response = Response::new(BoxBody::from(Bytes::new()));
        *response.status_mut() = status;
        apply_headers(&mut response, headers);
        return response;
    }
    stream_answer(state, status, headers, body)
}

/// The part of `commitment`'s content that `wanted` names, the content's
/// length and the body that writes that part from proven segments.
fn content_view(
    objects: &Arc<BudRpcSource>,
    commitment: &ObjectKey,
    expected: Option<&budlum_core::bud::content_id::ContentId>,
    wanted: Option<&str>,
) -> Result<(ByteRange, u64, ViewBody), String> {
    let mut content = PublicContent::new(NodeObjects(Arc::clone(objects)));
    let id = content.content_id(commitment)?;
    if expected.is_some_and(|e| *e != id) {
        return Err("the object holds another content than the one proved".into());
    }
    let range = parse_range(wanted, id.len);
    let span = match range {
        ByteRange::Full => (0, id.len),
        ByteRange::Partial { start, end } => (start, end.saturating_add(1)),
        ByteRange::Unsatisfiable => (0, 0),
    };
    // What only the machine writes is refused before the answer starts.
    content.answers(commitment, span)?;
    let key = *commitment;
    let body = ViewBody {
        len: span.1.saturating_sub(span.0),
        write: Box::new(move |out| content.copy_to(&key, span, out)),
    };
    Ok((range, id.len, body))
}

/// Content the gateway reads by range instead of holding it whole.
const fn is_long(len: u64) -> bool {
    len > budlum_core::bud::content_gateway::MAX_GATEWAY_CONTENT_BYTES as u64
}

/// `GET /bud/<commitment>`: the object's bytes under an immutable cache
/// header, its commitment as the `ETag`, and a single byte range on request.
fn answer_bud_path(
    request: &Request<hyper::body::Incoming>,
    state: &GatewayState,
    peer: SocketAddr,
    commitment: &budlum_core::bud::registry::ObjectKey,
) -> Response<BoxBody> {
    let client = match state.identity.client_ip(peer.ip(), request.headers()) {
        Ok(ip) => ip,
        Err(reason) => return plain(StatusCode::BAD_REQUEST, reason),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    {
        let mut limiter = match state.limiter.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if limiter.check(client, now) == LimitDecision::Refused {
            return plain(StatusCode::TOO_MANY_REQUESTS, "too many requests");
        }
    }
    let header = |name: hyper::header::HeaderName| {
        request
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
    };
    let tag = content_etag(commitment);
    let gzip = accepts_gzip(header(hyper::header::ACCEPT_ENCODING).as_deref());
    let held = header(hyper::header::IF_NONE_MATCH);
    let held_tag = [tag, gzip_etag(commitment)]
        .into_iter()
        .find(|t| not_modified(held.as_deref(), t));
    if let Some(tag) = held_tag {
        let mut response = Response::new(BoxBody::from(Bytes::new()));
        *response.status_mut() = StatusCode::NOT_MODIFIED;
        apply_headers(
            &mut response,
            vec![
                ("ETag".to_string(), tag),
                ("Cache-Control".to_string(), IMMUTABLE_CACHE.to_string()),
            ],
        );
        return response;
    }
    let Ok(content) = state.content.resolve_commitment(commitment) else {
        return plain(StatusCode::NOT_FOUND, "unknown object");
    };
    let cached = {
        let mut cache = match state.cache.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        cache.get(&content).map(<[u8]>::to_vec)
    };
    let bytes = if let Some(bytes) = cached {
        state.counters.cache_hits.fetch_add(1, Ordering::Relaxed);
        bytes
    } else {
        {
            let mut fills = match state.fill_limiter.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            if fills.check(client, now) == LimitDecision::Refused {
                return plain(StatusCode::TOO_MANY_REQUESTS, "too many requests");
            }
        }
        if is_long(content.content_id.len) {
            let headers =
                content_headers_with_csp("application/octet-stream", IMMUTABLE_CACHE, None);
            let id = &content.content_id;
            return answer_long(request, state, commitment, Some(id), headers);
        }
        let Ok(bytes) = state.content.fetch(&content) else {
            return plain(StatusCode::BAD_GATEWAY, "content unavailable");
        };
        state.counters.cache_fills.fetch_add(1, Ordering::Relaxed);
        let mut cache = match state.cache.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        match cache.insert(&content, bytes.clone()) {
            Ok(()) | Err(CacheMiss::TooLarge) => bytes,
            Err(CacheMiss::DigestMismatch) => {
                return plain(StatusCode::BAD_GATEWAY, "content unavailable");
            }
        }
    };
    let len = bytes.len() as u64;
    let range = parse_range(header(hyper::header::RANGE).as_deref(), len);
    let mut body = match range {
        ByteRange::Unsatisfiable => Vec::new(),
        _ => range.slice(&bytes).to_vec(),
    };
    let mut headers = content_headers_with_csp("application/octet-stream", IMMUTABLE_CACHE, None);
    headers.extend(range_headers(commitment, range, len));
    // A whole answer goes gzip-coded to a client that takes it, when that
    // is smaller: text recovers most of what its alphabet costs. A range
    // names identity bytes and is never coded.
    if range == ByteRange::Full {
        headers.push(("Vary".to_string(), "Accept-Encoding".to_string()));
        if let Some(coded) = gzip.then(|| gzip_body(&body)).flatten() {
            body = coded;
            let coded_tag = gzip_etag(commitment);
            for (name, value) in &mut headers {
                if name == "ETag" {
                    value.clone_from(&coded_tag);
                }
            }
            headers.push(("Content-Encoding".to_string(), "gzip".to_string()));
        }
    }
    let mut response = Response::new(BoxBody::from(Bytes::from(body)));
    *response.status_mut() = StatusCode::from_u16(range_status(range)).unwrap_or(StatusCode::OK);
    apply_headers(&mut response, headers);
    if request.method() == hyper::Method::HEAD {
        *response.body_mut() = BoxBody::from(Bytes::new());
    }
    response
}

/// Bytes of parsed site manifests the gateway retains in memory at once.
const MAX_MANIFEST_CACHE_BYTES: usize = 256 * 1024 * 1024;
/// Maximum number of parsed site manifests retained in memory at once.
const MAX_MANIFEST_CACHE_ENTRIES: usize = 1024;

fn manifest_footprint(manifest: &SiteManifest) -> usize {
    std::mem::size_of::<SiteManifest>()
        + 96
        + manifest.index.len()
        + manifest.csp.as_deref().map_or(0, str::len)
        + manifest
            .routes
            .iter()
            .map(|(path, route)| 96 + path.len() + route.mime.len())
            .sum::<usize>()
}

/// The parsed manifest for `content`, kept between requests.
///
/// A site has one manifest and every request for that site needs it, so a read
/// and a parse per request would let a few header bytes buy the whole object,
/// outside the content cache and the fill budget that bound every other read of
/// the content source. The parse is kept in memory, and a miss is charged to
/// the fill budget.
fn cached_manifest(
    state: &GatewayState,
    content: &budlum_core::bud::content_ref::ContentRef,
    client: std::net::IpAddr,
    now: u64,
) -> Result<Arc<SiteManifest>, Box<Response<BoxBody>>> {
    let key = content.content_id.digest;
    {
        let cache = match state.manifests.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some((_, manifest)) = cache.get(&key) {
            return Ok(Arc::clone(manifest));
        }
    }
    {
        let mut fills = match state.fill_limiter.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if fills.check(client, now) == LimitDecision::Refused {
            return Err(Box::new(plain(
                StatusCode::TOO_MANY_REQUESTS,
                "too many requests",
            )));
        }
    }
    let Ok(manifest) = state.content.fetch_manifest(content) else {
        return Err(Box::new(plain(
            StatusCode::BAD_GATEWAY,
            "content unavailable",
        )));
    };
    let footprint = manifest_footprint(&manifest);
    let manifest = Arc::new(manifest);
    if footprint > MAX_MANIFEST_CACHE_BYTES {
        return Ok(manifest);
    }
    let mut cache = match state.manifests.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let mut held: usize = cache.values().map(|(bytes, _)| *bytes).sum();
    while !cache.is_empty()
        && (cache.len() >= MAX_MANIFEST_CACHE_ENTRIES
            || held.saturating_add(footprint) > MAX_MANIFEST_CACHE_BYTES)
    {
        let Some(victim) = cache.keys().next().copied() else {
            break;
        };
        if let Some((bytes, _)) = cache.remove(&victim) {
            held = held.saturating_sub(bytes);
        }
    }
    cache.insert(key, (footprint, Arc::clone(&manifest)));
    Ok(manifest)
}

/// Resolve a name, or return the reason it did not resolve.
///
/// The resolution cache is keyed by name and bounded by a short TTL, because a
/// record can move. A cached resolution is the `ContentRef` the verified branch
/// named, not the branch: the proof is re-checked when the entry expires.
fn resolve_name(
    state: &GatewayState,
    name: &str,
    target: &budlum_core::web_gateway::host::Target,
) -> Result<CachedResolution, GatewayError> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let key = format!("{name}|{:?}", target.sub);
    {
        let cache = match state.resolved.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some((expires, cached)) = cache.get(&key) {
            if *expires > now {
                return Ok(cached.clone());
            }
        }
    }
    let proved = resolve_verified(&state.provers, state.roots.as_ref(), target)?;
    let content =
        served_content_of(&proved.branch, target.sub.as_deref()).ok_or(GatewayError::NoContent)?;
    let bundle = if target.sub.is_none() {
        state.provers.iter().find_map(|prover| {
            let answer = prover
                .call(
                    "bud_bnsGetAppBundle",
                    serde_json::json!([name, proved.height]),
                )
                .ok()?;
            verified_bundle_digest(&answer, name, &content, state.roots.as_ref())
        })
    } else {
        None
    };
    let resolved = CachedResolution {
        content,
        height: proved.height,
        bundle,
    };
    tracing::debug!(
        name,
        height = resolved.height,
        "name resolved against a verified root"
    );
    {
        let mut cache = match state.resolved.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if cache.len() >= 4096 {
            cache.clear();
        }
        cache.insert(
            key,
            (
                now.saturating_add(state.config.resolve_ttl_secs),
                resolved.clone(),
            ),
        );
    }
    Ok(resolved)
}

fn load_config(path: &std::path::Path) -> Result<GatewayConfig, String> {
    let raw =
        std::fs::read_to_string(path).map_err(|e| format!("config {}: {e}", path.display()))?;
    toml::from_str(&raw).map_err(|e| format!("config {}: {e}", path.display()))
}

fn build_state(config: GatewayConfig) -> Result<GatewayState, String> {
    // reqwest uses the process-wide rustls provider. With its provider-less
    // feature set, it must inherit Budlum's TLS 1.3 hybrid-only provider
    // before the first client is constructed (including standalone tests).
    budlum_core::crypto::tls::install_default_provider();
    if config.rpc.is_empty() {
        return Err("config names no rpc endpoint, so no proof can be checked".into());
    }
    let identity =
        http_support::ClientIdentity::new(config.allow_direct, config.trusted_proxies.clone())
            .map_err(|_| {
                "set exactly one of `allow_direct = true` or a non-empty `trusted_proxies` list: \
                 a gateway that does not know who its clients are cannot rate limit them"
                    .to_string()
            })?;
    let mut provers = Vec::with_capacity(config.rpc.len());
    for url in &config.rpc {
        provers.push(RpcProver::new(url.clone())?);
    }
    let blocklist = match &config.blocklist_file {
        Some(path) => {
            let raw = std::fs::read_to_string(path)
                .map_err(|e| format!("blocklist {}: {e}", path.display()))?;
            BlockList::from_names(raw.lines().map(str::to_string))
        }
        None => BlockList::default(),
    };
    let mut objects: Option<Arc<BudRpcSource>> = None;
    let content: Arc<dyn ContentSource + Send + Sync> =
        match (config.content_dir.clone(), config.bud.clone()) {
            (Some(_), Some(_)) => {
                return Err(
                "set either `content_dir` or `[bud]`, not both: content source must be unambiguous"
                    .into(),
            );
            }
            (None, None) => {
                return Err(
                    "config names neither `content_dir` nor `[bud]`; configure a B.U.D. source \
                 or a rehearsal content_dir before starting"
                        .into(),
                );
            }
            (Some(content_dir), None) => {
                if !content_dir.is_dir() {
                    return Err(format!(
                        "content_dir {} is not a directory",
                        content_dir.display()
                    ));
                }
                Arc::new(DirectorySource { root: content_dir })
            }
            (None, Some(bud_cfg)) => {
                let source = Arc::new(BudRpcSource::new(
                    config.rpc.clone(),
                    &bud_cfg,
                    config.cache_dir.clone(),
                    config.cache_max_bytes,
                    config.view_cache_bytes,
                )?);
                objects = Some(Arc::clone(&source));
                source
            }
        };
    let machine = config
        .machine_module
        .as_ref()
        .map(|path| {
            let module = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
            if module.starts_with(b"\0asm") {
                Ok(Bytes::from(module))
            } else {
                Err(format!("{}: not a WebAssembly module", path.display()))
            }
        })
        .transpose()?;
    let client = config.machine_module.as_ref().and_then(|path| {
        let read = |name: &str| std::fs::read(path.with_file_name(name)).ok();
        let module = read("bud_client_bg.wasm").filter(|m| m.starts_with(b"\0asm"))?;
        Some((Bytes::from(module), Bytes::from(read("bud_client.js")?)))
    });
    if client.is_none() {
        tracing::info!("no client module beside the machine's: links are not opened here");
    }
    let pinned = checkpoint_table(&config.checkpoints)?;
    let followed = config
        .checkpoints_file
        .clone()
        .map(FollowedCheckpoints::new);
    if pinned.is_empty() && followed.is_none() {
        tracing::warn!(
            "no checkpoint is configured: every name answers 502 until a verified header is given"
        );
    }
    let suffix = config.suffix.clone();
    let rate = config.rate_per_minute;
    let fill_rate = config.fill_per_minute;
    let cache_max = config.cache_max_bytes.min(MAX_MEMORY_CACHE_BYTES);
    Ok(GatewayState {
        config,
        suffix,
        provers,
        roots: Arc::new(PinnedHeaderRoots { pinned, followed }),
        content,
        objects,
        machine,
        client,
        streams: Arc::new(Semaphore::new(MAX_STREAMS)),
        pictures: Semaphore::new(2),
        blocklist,
        identity,
        limiter: std::sync::Mutex::new(RateLimiter::new(rate, 60)),
        fill_limiter: std::sync::Mutex::new(RateLimiter::new(fill_rate, 60)),
        cache: std::sync::Mutex::new(ContentCache::new(cache_max)),
        resolved: std::sync::Mutex::new(std::collections::BTreeMap::new()),
        manifests: std::sync::Mutex::new(std::collections::BTreeMap::new()),
        counters: Counters::default(),
    })
}

/// Drive a long answer for as long as the client takes some of it. Its whole
/// time is days for the longest object, and a client that stopped reading kept
/// a connection and a blocking thread for all of it.
async fn while_it_moves<F: std::future::Future + Unpin>(
    mut connection: F,
    taken: &AtomicU64,
) -> Result<F::Output, tokio::time::error::Elapsed> {
    let mut seen = taken.load(Ordering::Relaxed);
    loop {
        let ended = tokio::time::timeout(STREAM_STALL, &mut connection).await;
        let now = taken.load(Ordering::Relaxed);
        if ended.is_ok() || now == seen {
            return ended;
        }
        seen = now;
    }
}

#[tokio::main]
async fn main() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let Some(config_path) = args.next() else {
        return Err("usage: budlum-gateway <gateway.toml>".into());
    };
    let config = load_config(std::path::Path::new(&config_path))?;
    let state = Arc::new(build_state(config)?);
    let listen: SocketAddr = state
        .config
        .listen
        .parse()
        .map_err(|e| format!("listen {}: {e}", state.config.listen))?;
    let listener = TcpListener::bind(listen)
        .await
        .map_err(|e| format!("bind {listen}: {e}"))?;
    tracing::info!(%listen, suffix = %state.suffix, "budlum gateway listening on plain HTTP; a terminator puts TLS in front");
    tracing::info!(
        cache_dir = %state.config.cache_dir.display(),
        "bodies read from the network are kept under cache_dir"
    );
    if state.roots.latest_height().is_none() {
        tracing::warn!(
            "no verified header yet: every name answers 502 until the checkpoint file has one \
             (`budlum-light follow` writes it)"
        );
    }
    let counted = Arc::clone(&state);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_mins(1));
        loop {
            tick.tick().await;
            counted.counters.log();
        }
    });
    let connections = state.identity.connections();
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) => {
                tracing::warn!(error = %e, "accept failed");
                // Out of descriptors, accept fails at once: wait for one.
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(permit) = connections.try_acquire(peer.ip()) else {
            // Over the connection budget: drop the socket instead of queueing it.
            continue;
        };
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let _permit = permit;
            let io = TokioIo::new(stream);
            // Keep-alive is off, so one connection carries one answer.
            let extra = Arc::new(std::sync::Mutex::new((0u64, None)));
            let granted = Arc::clone(&extra);
            let service = service_fn(move |request| {
                let state = Arc::clone(&state);
                let granted = Arc::clone(&granted);
                async move {
                    let answered = handle(request, state, peer).await;
                    if let Ok(response) = &answered {
                        let body = response.body();
                        *granted
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) =
                            (body.stream_seconds(), body.progress());
                    }
                    answered
                }
            });
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(http_support::HEADER_TIMEOUT)
                .max_buf_size(http_support::MAX_HEADER_BYTES)
                .keep_alive(false);
            let mut connection = std::pin::pin!(builder.serve_connection(io, service));
            let lifetime = http_support::CONNECTION_LIFETIME;
            let mut ended = tokio::time::timeout(lifetime, connection.as_mut()).await;
            let (extra, progress) = std::mem::take(
                &mut *extra
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
            if let (true, Some(taken)) = (ended.is_err(), progress) {
                let extra = std::time::Duration::from_secs(extra);
                let watched = while_it_moves(connection, &taken);
                ended = tokio::time::timeout(extra, watched)
                    .await
                    .unwrap_or_else(Err);
            }
            match ended {
                Ok(Err(e)) => tracing::debug!(error = %e, "connection ended"),
                Err(_) => tracing::debug!(%peer, "connection timed out"),
                Ok(Ok(())) => {}
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_proof_decoder_refuses_an_answer_without_a_height() {
        // The height is what ties the proof to a header the light client
        // verified. Without it there is no root to check against, and treating
        // the answer as valid would be the bug the proof fixes closed.
        let answer = serde_json::json!({
            "name": "ayaz.bud",
            "included": false,
            "bns_root": format!("0x{}", "11".repeat(32)),
            "meta_digest": format!("0x{}", "22".repeat(32)),
            "names_count": 2,
            "epoch": 100,
            "entry": null,
            "absence": {"siblings": [], "occupant": null},
        });
        let error = decode_proof_result(&answer).unwrap_err();
        assert!(error.contains("height"), "got {error}");
    }

    #[test]
    fn the_proof_decoder_reads_the_path_and_extras_fields() {
        let answer = serde_json::json!({
            "name": "ayaz.bud",
            "included": true,
            "bns_root": format!("0x{}", "11".repeat(32)),
            "meta_digest": format!("0x{}", "22".repeat(32)),
            "names_count": 1,
            "epoch": 100,
            "height": 42,
            "entry": {
                "name": "ayaz.bud",
                "owner": format!("0x{}", "33".repeat(32)),
                "address": format!("0x{}", "44".repeat(32)),
                "expires_at": 200,
                "content": {
                    "kind": "public",
                    "digest": format!("0x{}", "88".repeat(32)),
                    "len": 42,
                    "object_commitment": format!("0x{}", "99".repeat(32)),
                    "nft_id": format!("0x{}", "aa".repeat(32))
                },
                "storage_root": null,
                "extras_digest": format!("0x{}", "55".repeat(32)),
                "leaf": format!("0x{}", "66".repeat(32)),
                "siblings": [format!("0x{}", "ab".repeat(32))],
                "extras": {
                    "address": format!("0x{}", "44".repeat(32)),
                    "consensus_domain_id": null,
                    "storage_domain_id": null,
                    "storage_root_height": null,
                    "subdomains": {"shop": {
                        "owner": format!("0x{}", "77".repeat(32)),
                        "address": format!("0x{}", "77".repeat(32)),
                        "content": null,
                    }},
                    "records": {"addr.eth": "0xabc"}
                }
            },
            "absence": null,
        });
        let proof = decode_proof_result(&answer).unwrap();
        assert_eq!(proof.height, 42);
        let entry = proof.proof.entry.expect("entry");
        assert_eq!(entry.siblings, vec![[0xab; 32]]);
        let extras = entry.extras.expect("extras");
        assert_eq!(extras.subdomains.len(), 1);
        assert_eq!(
            extras.records.get("addr.eth").map(String::as_str),
            Some("0xabc")
        );
        let bud = entry.content.expect("RPC content reference");
        assert_eq!(
            bud.content_id.kind,
            budlum_core::bud::content_id::ContentIdKind::Public
        );
        assert_eq!(bud.content_id.digest, [0x88; 32]);
        assert_eq!(bud.content_id.len, 42);
        assert_eq!(bud.object_commitment, [0x99; 32]);
        assert_eq!(bud.nft_id, Some([0xAA; 32]));
    }

    #[test]
    fn malformed_bud_reference_cannot_be_silently_dropped_by_decoder() {
        let mut ref_json = serde_json::json!({
            "kind": "public",
            "digest": format!("0x{}", "88".repeat(32)),
            "len": 42,
            "object_commitment": format!("0x{}", "99".repeat(32)),
            "nft_id": null
        });
        ref_json["len"] = serde_json::json!("42");
        assert!(budlum_core::bns::types::content_ref_from_json(&ref_json).is_err());
        ref_json["len"] = serde_json::json!(42);
        ref_json["object_commitment"] = serde_json::json!(format!("0x{}", "00".repeat(32)));
        assert!(budlum_core::bns::types::content_ref_from_json(&ref_json).is_err());
        ref_json["object_commitment"] = serde_json::json!(format!("0x{}", "99".repeat(32)));
        ref_json["kind"] = serde_json::json!("unknown");
        assert!(budlum_core::bns::types::content_ref_from_json(&ref_json).is_err());
    }

    #[test]
    fn the_directory_source_checks_manifest_and_body_bytes_against_the_proved_id() {
        use budlum_core::bud::content_id::ContentId;
        use budlum_core::bud::content_ref::ContentRef;
        let dir = tempfile::tempdir().unwrap();
        let source = DirectorySource {
            root: dir.path().to_path_buf(),
        };
        let manifest = SiteManifest {
            index: "/index.html".into(),
            routes: std::collections::BTreeMap::new(),
            csp: None,
        };
        let bytes = serde_json::to_vec(&manifest).unwrap();
        let content = ContentRef::new(ContentId::public(&bytes), [0x42; 32], None).unwrap();
        let path = dir.path().join(hex::encode(content.content_id.digest));
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(source.fetch(&content).unwrap(), bytes);
        assert_eq!(source.fetch_manifest(&content).unwrap(), manifest);

        // Neither a different body nor a forged length with the same digest
        // can be interpreted as an authenticated manifest or served as bytes.
        std::fs::write(&path, b"{\"index\":\"/attacker.html\",\"routes\":{}}").unwrap();
        assert!(source
            .fetch_manifest(&content)
            .unwrap_err()
            .contains("ContentId"));
        assert!(source.fetch(&content).is_err());
        std::fs::write(&path, &bytes).unwrap();
        let forged_len = ContentRef::new(
            ContentId {
                len: content.content_id.len + 1,
                ..content.content_id
            },
            content.object_commitment,
            None,
        )
        .unwrap();
        assert!(source.fetch_manifest(&forged_len).is_err());
    }

    #[test]
    fn a_gateway_without_a_pinned_checkpoint_has_no_root_for_any_height() {
        // An empty pinned set is the honest starting state: no header has been
        // verified, so no proof can be checked, so every request is a 502
        // rather than a page.
        let roots = PinnedHeaderRoots {
            pinned: std::collections::BTreeMap::new(),
            followed: None,
        };
        assert_eq!(roots.verified_state_root(0), None);
        assert_eq!(roots.verified_state_root(1_000_000), None);
        assert_eq!(roots.verified_epoch(0), None);
        assert_eq!(roots.verified_epoch(1_000_000), None);
        assert_eq!(roots.latest_height(), None);
    }

    #[test]
    fn a_pinned_checkpoint_gives_the_epoch_next_to_the_root() {
        let roots = PinnedHeaderRoots {
            pinned: std::collections::BTreeMap::from([(7u64, ([0xab; 32], 100u64))]),
            followed: None,
        };
        assert_eq!(roots.verified_state_root(7), Some([0xab; 32]));
        assert_eq!(roots.verified_epoch(7), Some(100));
        // A height that was not pinned has neither.
        assert_eq!(roots.verified_state_root(8), None);
        assert_eq!(roots.verified_epoch(8), None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rpc_bridge_uses_the_async_client_without_panicking_on_a_transport_failure() {
        budlum_core::crypto::tls::install_default_provider();
        let prover = RpcProver::new("http://127.0.0.1:1".into()).unwrap();
        assert!(
            prover.proof_for("ayaz.bud", 5).is_err(),
            "a failed RPC is an ordinary refused proof, not a runtime panic"
        );
    }

    #[test]
    fn a_configuration_without_a_content_source_is_refused() {
        let config = GatewayConfig {
            suffix: "budlum.xyz".into(),
            listen: "0.0.0.0:0".into(),
            rpc: vec!["http://127.0.0.1:8545".into()],
            cache_dir: std::env::temp_dir(),
            cache_max_bytes: 1024,
            view_cache_bytes: 0,
            rate_per_minute: 10,
            blocklist_file: None,
            content_dir: None,
            bud: None,
            machine_module: None,
            resolve_ttl_secs: 10,
            allow_direct: true,
            trusted_proxies: Vec::new(),
            fill_per_minute: 5,
            checkpoints: Vec::new(),
            checkpoints_file: None,
        };
        let refused = build_state(config);
        assert!(refused.is_err(), "the state must be refused");
        let error = refused.err().unwrap_or_default();
        assert!(error.contains("content_dir"), "got {error}");
    }

    #[test]
    fn a_configuration_without_an_rpc_endpoint_is_refused() {
        let config = GatewayConfig {
            suffix: "budlum.xyz".into(),
            listen: "0.0.0.0:0".into(),
            rpc: Vec::new(),
            cache_dir: std::env::temp_dir(),
            cache_max_bytes: 1024,
            view_cache_bytes: 0,
            rate_per_minute: 10,
            blocklist_file: None,
            content_dir: Some(std::env::temp_dir()),
            bud: None,
            machine_module: None,
            resolve_ttl_secs: 10,
            allow_direct: true,
            trusted_proxies: Vec::new(),
            fill_per_minute: 5,
            checkpoints: Vec::new(),
            checkpoints_file: None,
        };
        let refused = build_state(config);
        assert!(refused.is_err(), "the state must be refused");
        let error = refused.err().unwrap_or_default();
        assert!(error.contains("rpc"), "got {error}");
    }

    fn serving_config(allow_direct: bool, trusted_proxies: Vec<std::net::IpAddr>) -> GatewayConfig {
        GatewayConfig {
            suffix: "budlum.xyz".into(),
            listen: "127.0.0.1:0".into(),
            rpc: vec!["http://127.0.0.1:8545".into()],
            cache_dir: std::env::temp_dir(),
            cache_max_bytes: 1024,
            view_cache_bytes: 0,
            rate_per_minute: 10,
            blocklist_file: None,
            content_dir: Some(std::env::temp_dir()),
            bud: None,
            machine_module: None,
            resolve_ttl_secs: 10,
            allow_direct,
            trusted_proxies,
            fill_per_minute: 5,
            checkpoints: Vec::new(),
            checkpoints_file: None,
        }
    }

    #[test]
    fn a_configuration_that_does_not_say_who_its_clients_are_is_refused() {
        for config in [
            serving_config(false, Vec::new()),
            serving_config(true, vec!["127.0.0.1".parse().expect("literal address")]),
        ] {
            let refused = build_state(config);
            assert!(refused.is_err(), "exactly one identity mode must be set");
            let error = refused.err().unwrap_or_default();
            assert!(error.contains("allow_direct"), "got {error}");
        }
    }

    #[test]
    fn a_direct_gateway_charges_the_socket_peer_and_ignores_forwarded_for() {
        let state = build_state(serving_config(true, Vec::new()))
            .unwrap_or_else(|e| panic!("a direct gateway starts: {e}"));
        let peer: std::net::IpAddr = "203.0.113.9".parse().expect("literal address");
        let mut headers = hyper::HeaderMap::new();
        // The header a client wrote itself: one address, then another.
        headers.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.1"));
        assert_eq!(state.identity.client_ip(peer, &headers), Ok(peer));
        headers.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.2"));
        assert_eq!(
            state.identity.client_ip(peer, &headers),
            Ok(peer),
            "rotating the header does not rotate the identity"
        );
    }

    #[test]
    fn a_proxied_gateway_takes_the_client_from_its_proxy_and_refuses_everyone_else() {
        let proxy: std::net::IpAddr = "127.0.0.1".parse().expect("literal address");
        let client: std::net::IpAddr = "203.0.113.50".parse().expect("literal address");
        let state = build_state(serving_config(false, vec![proxy]))
            .unwrap_or_else(|e| panic!("a proxied gateway starts: {e}"));
        let mut headers = hyper::HeaderMap::new();
        // A client behind the proxy writes its own first hop; the proxy appends
        // the address it actually saw.
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.1, 203.0.113.50"),
        );
        assert_eq!(state.identity.client_ip(proxy, &headers), Ok(client));
        assert!(
            state.identity.client_ip(client, &headers).is_err(),
            "a peer that is not a configured proxy is refused"
        );
    }

    #[test]
    fn an_error_response_never_repeats_the_reason() {
        // The status is public; the reason is not. A gateway that explains a
        // verification failure tells the client which check to attack next.
        let response = error_response(&GatewayError::ProofFailed(
            "branch extras do not match the extras digest".into(),
        ));
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        let response = error_response(&GatewayError::NoSuchSubdomain("shop".into()));
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn configured_checkpoints_become_the_roots_the_process_checks_against() {
        let mut config = serving_config(true, Vec::new());
        config.checkpoints = vec![Checkpoint {
            height: 7,
            root: format!("0x{}", "ab".repeat(32)),
            epoch: 100,
        }];
        let state = build_state(config).unwrap();
        assert_eq!(state.roots.verified_state_root(7), Some([0xab; 32]));
        assert_eq!(state.roots.verified_epoch(7), Some(100));
        assert_eq!(state.roots.verified_state_root(8), None);

        // A root that is not 32 bytes, and one height listed twice, stop the
        // process at startup.
        let mut short = serving_config(true, Vec::new());
        short.checkpoints = vec![Checkpoint {
            height: 7,
            root: "abcd".into(),
            epoch: 100,
        }];
        assert!(build_state(short).is_err());
        let mut twice = serving_config(true, Vec::new());
        let one = Checkpoint {
            height: 7,
            root: "ab".repeat(32),
            epoch: 100,
        };
        twice.checkpoints = vec![one.clone(), one];
        assert!(build_state(twice).is_err());
    }

    #[test]
    fn a_followed_checkpoint_file_is_re_read_and_a_bad_file_leaves_no_root() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("checkpoints.toml");
        let write = |body: &str, age_secs: u64| {
            std::fs::write(&path, body).unwrap();
            // Distinct modification times, whatever the clock resolution is.
            let stamp = std::time::SystemTime::UNIX_EPOCH
                + std::time::Duration::from_secs(1_000_000 + age_secs);
            let file = std::fs::File::options().write(true).open(&path).unwrap();
            file.set_modified(stamp).unwrap();
        };
        let roots = PinnedHeaderRoots {
            pinned: std::collections::BTreeMap::from([(7u64, ([0xab; 32], 100u64))]),
            followed: Some(FollowedCheckpoints::new(path.clone())),
        };
        // No file yet: only the pinned height is known.
        assert_eq!(roots.verified_epoch(7), Some(100));
        assert_eq!(roots.verified_state_root(9), None);
        assert_eq!(roots.latest_height(), Some(7));

        let entry = |height: u64, byte: &str, epoch: u64| {
            format!(
                "[[checkpoints]]\nheight = {height}\nroot = \"{}\"\nepoch = {epoch}\n",
                byte.repeat(32)
            )
        };
        write(&entry(9, "cd", 120), 1);
        assert_eq!(roots.verified_state_root(9), Some([0xcd; 32]));
        assert_eq!(roots.verified_epoch(9), Some(120));
        assert_eq!(roots.latest_height(), Some(9));

        // The file cannot move a height the operator pinned.
        write(&(entry(7, "ee", 1) + &entry(11, "ef", 130)), 2);
        assert_eq!(roots.verified_state_root(7), Some([0xab; 32]));
        assert_eq!(roots.verified_state_root(11), Some([0xef; 32]));
        // Height 9 left the file, so it is unknown again.
        assert_eq!(roots.verified_state_root(9), None);

        write("this is not a checkpoint file", 3);
        assert_eq!(roots.verified_state_root(11), None);
        assert_eq!(roots.verified_state_root(7), Some([0xab; 32]));
    }

    /// A streamed object view longer than the connection lifetime gets the time
    /// its length needs; every other answer keeps the common lifetime.
    #[test]
    fn a_streamed_answer_gets_the_time_its_length_needs() {
        let stream = |len| {
            let (_, rx) = tokio::sync::mpsc::channel(1);
            BoxBody::Stream {
                rx,
                len,
                taken: Arc::default(),
            }
        };
        assert_eq!(BoxBody::from(Bytes::from("page")).stream_seconds(), 0);
        assert_eq!(stream(0).stream_seconds(), 0);
        assert_eq!(stream(1).stream_seconds(), 1);
        assert_eq!(stream(1 << 30).stream_seconds(), 16_384);
    }

    #[test]
    fn the_counters_sort_answers_by_what_happened() {
        let counters = Counters::default();
        for status in [
            StatusCode::OK,
            StatusCode::OK,
            StatusCode::NOT_FOUND,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::BAD_GATEWAY,
            StatusCode::METHOD_NOT_ALLOWED,
        ] {
            counters.count_status(status);
        }
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        assert_eq!(read(&counters.requests), 6);
        assert_eq!(read(&counters.served), 2);
        assert_eq!(read(&counters.not_found), 1);
        assert_eq!(read(&counters.rate_limited), 1);
        assert_eq!(read(&counters.refused_upstream), 1);
    }

    #[test]
    fn bud_source_config_validates_fee_floor_and_rejects_dual_sources() {
        let mut dual = serving_config(true, Vec::new());
        dual.bud = Some(BudSourceConfig {
            payer: "11".repeat(32),
            receipt_id: "22".repeat(32),
            fee_paid_atoms: budlum_core::bud::view::MIN_PAID_VIEW_FEE_ATOMS,
            mode: SourceMode::Paid,
        });
        assert!(
            build_state(dual).is_err(),
            "configuring both content_dir and bud must be refused"
        );

        let mut underpaid = serving_config(true, Vec::new());
        underpaid.content_dir = None;
        underpaid.bud = Some(BudSourceConfig {
            payer: "11".repeat(32),
            receipt_id: "22".repeat(32),
            fee_paid_atoms: budlum_core::bud::view::MIN_PAID_VIEW_FEE_ATOMS - 1,
            mode: SourceMode::Paid,
        });
        assert!(
            build_state(underpaid).is_err(),
            "fee below MIN_PAID_VIEW_FEE_ATOMS must be refused"
        );

        let mut valid = serving_config(true, Vec::new());
        valid.content_dir = None;
        valid.bud = Some(BudSourceConfig {
            payer: "11".repeat(32),
            receipt_id: "22".repeat(32),
            fee_paid_atoms: budlum_core::bud::view::MIN_PAID_VIEW_FEE_ATOMS,
            mode: SourceMode::Paid,
        });
        assert!(
            build_state(valid).is_ok(),
            "valid [bud] configuration must start without content_dir"
        );
    }

    /// What a test node answers to one method and its parameters.
    type RpcAnswer = Arc<dyn Fn(&str, &serde_json::Value) -> serde_json::Value + Send + Sync>;

    /// A JSON-RPC server on a local port whose answers `answer` computes.
    async fn spawn_rpc(answer: RpcAnswer) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        use http_body_util::BodyExt as _;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let answer = Arc::clone(&answer);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                        let answer = Arc::clone(&answer);
                        async move {
                            let body = req.collect().await.unwrap().to_bytes();
                            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                            let method = v["method"].as_str().unwrap_or("").to_owned();
                            let param = v["params"][0].clone();
                            let result = answer(&method, &param);
                            let resp = if result.is_null() {
                                serde_json::json!({"jsonrpc": "2.0", "id": 1,
                                    "error": {"code": -32601, "message": "unknown"}})
                            } else {
                                serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": result})
                            };
                            Ok::<_, std::convert::Infallible>(Response::new(BoxBody::from(
                                Bytes::from(serde_json::to_vec(&resp).unwrap()),
                            )))
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        (addr, server)
    }

    /// A public upload of `content` through the gateway's session path
    /// (`bud_storageUploadOpen`, `Chunk`, `Finish`), as holders receive it.
    fn session_upload(
        content: &[u8],
        profile: &budlum_core::bud::limits::Profile,
        registry: &budlum_core::bud::registry::BudRegistry,
    ) -> budlum_core::bud::pipeline::PreparedUpload {
        let params = *registry.params();
        let mut sessions = budlum_core::bud::upload::UploadSessionManager::new(params.limits);
        let sid = sessions
            .open_session_for_days(
                ([0x5A; 32], [0; 16]),
                content.len() as u64,
                0,
                30,
                false,
                (1, &params),
            )
            .unwrap();
        sessions.append_chunk(sid, content, 1).unwrap();
        let done = sessions.finish_session(sid, profile, registry, 1).unwrap();
        budlum_core::bud::pipeline::PreparedUpload {
            record: done.record,
            segments: done.segments,
            segment_roots: done.segment_roots,
        }
    }

    /// The registry of a testnet chain.
    fn testnet_registry() -> budlum_core::bud::registry::BudRegistry {
        let mut registry = budlum_core::bud::registry::BudRegistry::default();
        registry.set_params(budlum_core::bud::params::BudParams::TESTNET);
        registry
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_gateway_decodes_a_site_from_symbols_without_a_paid_decode() {
        use budlum_core::bud::client::{cut_share, Share};
        use budlum_core::bud::content_ref::ContentRef;
        use budlum_core::bud::pipeline::PreparedUpload;
        use budlum_core::web_gateway::manifest::Route;

        budlum_core::crypto::tls::install_default_provider();
        let profile = budlum_core::bud::limits::Profile::P0;
        let page = b"<!doctype html><h1>served from symbols</h1>".repeat(40);
        let page_up = session_upload(&page, &profile, &testnet_registry());
        let page_ref =
            ContentRef::new(page_up.record.content_id, page_up.record.commitment, None).unwrap();
        let mut routes = std::collections::BTreeMap::new();
        routes.insert(
            "/index.html".to_owned(),
            Route {
                content: page_ref,
                mime: "text/html".to_owned(),
            },
        );
        let manifest = SiteManifest {
            index: "/index.html".to_owned(),
            routes,
            csp: None,
        };
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let manifest_up = session_upload(&manifest_bytes, &profile, &testnet_registry());
        let manifest_ref = ContentRef::new(
            manifest_up.record.content_id,
            manifest_up.record.commitment,
            None,
        )
        .unwrap();

        // One Full holder holds every symbol of both objects.
        let holder = [9u8; 32];
        let objects: Arc<std::collections::BTreeMap<String, PreparedUpload>> = Arc::new(
            [page_up, manifest_up]
                .into_iter()
                .map(|up| (hex::encode(up.record.commitment), up))
                .collect(),
        );
        let paid = Arc::new(AtomicU64::new(0));
        let paid_seen = Arc::clone(&paid);
        let (addr, server) = spawn_rpc(Arc::new(move |method, p| {
            let key = p["object"].as_str().unwrap_or("").to_owned();
            let Some(up) = objects.get(&key) else {
                return serde_json::Value::Null;
            };
            let segment = p["segment"].as_u64().unwrap_or(0);
            let count = up
                .segments
                .get(usize::try_from(segment).unwrap())
                .map_or(0, Vec::len);
            match method {
                "bud_storageGetObject" => serde_json::json!({
                    "status": "live",
                    "sealed": false,
                    "content_digest": hex::encode(up.record.content_id.digest),
                    "content_len": up.record.content_id.len,
                    "record": up.record,
                }),
                "bud_storageGetPlacement" => serde_json::json!({
                    "shares": [{
                        "validator": hex::encode(holder),
                        "class": "Full",
                        "first_esi": 0,
                        "symbols": count,
                    }],
                }),
                "bud_storageGetSymbols" => {
                    let first = u32::try_from(p["first_esi"].as_u64().unwrap()).unwrap();
                    let want = u32::try_from(p["count"].as_u64().unwrap()).unwrap();
                    let share = Share {
                        mobile: false,
                        segment,
                        first_esi: first,
                        symbols: want.min(u32::try_from(count).unwrap() - first),
                        holder,
                    };
                    let symbols = &up.segments[usize::try_from(segment).unwrap()];
                    let path = up.segment_path(segment).unwrap();
                    let items: Vec<_> = cut_share(symbols, &path, None, &share)
                        .unwrap()
                        .into_iter()
                        .flatten()
                        .collect();
                    serde_json::json!({
                        "symbols": items.iter().map(|i| serde_json::json!({
                            "segment": i.symbol.segment,
                            "esi": i.symbol.esi,
                            "data_hex": hex::encode(&i.symbol.data),
                        })).collect::<Vec<_>>(),
                        "items": items.iter().map(|i| serde_json::json!({
                            "symbol": i.symbol,
                            "proof": i.proof,
                        })).collect::<Vec<_>>(),
                    })
                }
                "bud_storageGetContent" => {
                    paid_seen.fetch_add(1, Ordering::Relaxed);
                    serde_json::Value::Null
                }
                _ => serde_json::Value::Null,
            }
        }))
        .await;

        let cache = tempfile::tempdir().unwrap();
        let cfg: BudSourceConfig = toml::from_str(&format!(
            "payer = \"{}\"\nreceipt_id = \"{}\"\nfee_paid_atoms = {}\nmode = \"symbols\"\n",
            "11".repeat(32),
            "22".repeat(32),
            budlum_core::bud::view::MIN_PAID_VIEW_FEE_ATOMS
        ))
        .unwrap();
        assert_eq!(cfg.mode, SourceMode::Symbols);
        let source = BudRpcSource::new(
            vec![format!("http://{addr}")],
            &cfg,
            cache.path().to_path_buf(),
            1024 * 1024,
            1 << 30,
        )
        .unwrap();
        // The manifest and the page it routes `/` to are decoded here from
        // the holder's symbols, each checked against the proved id.
        let served = source.fetch_manifest(&manifest_ref).unwrap();
        assert_eq!(served, manifest);
        let route = route_of(&served, "/").unwrap();
        assert_eq!(source.fetch(&route.content).unwrap(), page);
        assert_eq!(paid.load(Ordering::Relaxed), 0, "no paid decode was asked");
        server.abort();
    }

    /// A node whose one Full holder answers every symbol of `ups`; with
    /// `tamper` set, every symbol it hands out has its first byte flipped.
    async fn holder_node(
        ups: Vec<budlum_core::bud::pipeline::PreparedUpload>,
        tamper: Arc<std::sync::atomic::AtomicBool>,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let asked = Arc::default();
        holder_node_of(ups, std::collections::BTreeMap::new(), tamper, asked).await
    }

    /// [`holder_node`] with the bases of its maps by commitment; `asked`
    /// collects the object of every symbol request.
    async fn holder_node_of(
        ups: Vec<budlum_core::bud::pipeline::PreparedUpload>,
        bases: std::collections::BTreeMap<String, Vec<String>>,
        tamper: Arc<std::sync::atomic::AtomicBool>,
        asked: Arc<std::sync::Mutex<Vec<String>>>,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        use budlum_core::bud::client::{cut_share, Share};
        let holder = [9u8; 32];
        let objects: Arc<std::collections::BTreeMap<String, _>> = Arc::new(
            ups.into_iter()
                .map(|up| (hex::encode(up.record.commitment), up))
                .collect(),
        );
        spawn_rpc(Arc::new(move |method, p| {
            let key = p["object"].as_str().unwrap_or("").to_owned();
            let Some(up) = objects.get(&key) else {
                return serde_json::Value::Null;
            };
            let up: &budlum_core::bud::pipeline::PreparedUpload = up;
            let segment = p["segment"].as_u64().unwrap_or(0);
            let count = up
                .segments
                .get(usize::try_from(segment).unwrap())
                .map_or(0, Vec::len);
            match method {
                "bud_storageGetObject" => serde_json::json!({
                    "status": "live",
                    "sealed": false,
                    "content_digest": hex::encode(up.record.content_id.digest),
                    "content_len": up.record.content_id.len,
                    "record": up.record,
                    "bases": bases.get(&key),
                }),
                "bud_storageGetPlacement" => serde_json::json!({
                    "shares": [{
                        "validator": hex::encode(holder),
                        "class": "Full",
                        "first_esi": 0,
                        "symbols": count,
                    }],
                }),
                "bud_storageGetSymbols" => {
                    asked.lock().unwrap().push(key.clone());
                    let first = u32::try_from(p["first_esi"].as_u64().unwrap()).unwrap();
                    let want = u32::try_from(p["count"].as_u64().unwrap()).unwrap();
                    let share = Share {
                        mobile: false,
                        segment,
                        first_esi: first,
                        symbols: want.min(u32::try_from(count).unwrap() - first),
                        holder,
                    };
                    let symbols = &up.segments[usize::try_from(segment).unwrap()];
                    let path = up.segment_path(segment).unwrap();
                    let mut items: Vec<_> = cut_share(symbols, &path, None, &share)
                        .unwrap()
                        .into_iter()
                        .flatten()
                        .collect();
                    if tamper.load(Ordering::Relaxed) {
                        for item in &mut items {
                            item.symbol.data[0] ^= 1;
                        }
                    }
                    serde_json::json!({
                        "symbols": items.iter().map(|i| serde_json::json!({
                            "segment": i.symbol.segment,
                            "esi": i.symbol.esi,
                            "data_hex": hex::encode(&i.symbol.data),
                        })).collect::<Vec<_>>(),
                        "items": items.iter().map(|i| serde_json::json!({
                            "symbol": i.symbol,
                            "proof": i.proof,
                        })).collect::<Vec<_>>(),
                    })
                }
                _ => serde_json::Value::Null,
            }
        }))
        .await
    }

    /// The network source of a gateway that asks `addr`.
    fn symbols_source(addr: SocketAddr, cache: &std::path::Path) -> Arc<BudRpcSource> {
        let cfg: BudSourceConfig = toml::from_str(&format!(
            "payer = \"{}\"\nreceipt_id = \"{}\"\nfee_paid_atoms = {}\nmode = \"symbols\"\n",
            "11".repeat(32),
            "22".repeat(32),
            budlum_core::bud::view::MIN_PAID_VIEW_FEE_ATOMS
        ))
        .unwrap();
        Arc::new(
            BudRpcSource::new(
                vec![format!("http://{addr}")],
                &cfg,
                cache.to_path_buf(),
                1024 * 1024,
                1 << 30,
            )
            .unwrap(),
        )
    }

    /// An upload of `len` bytes no codec shrinks: the object is the
    /// content behind its header.
    fn noise_upload(len: usize, seed: u8) -> budlum_core::bud::pipeline::PreparedUpload {
        let profile = budlum_core::bud::limits::Profile::P0;
        let mut x = u32::from(seed).wrapping_mul(2_654_435_761).wrapping_add(7);
        let content: Vec<u8> = (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x.to_le_bytes()[0]
            })
            .collect();
        session_upload(&content, &profile, &testnet_registry())
    }

    /// Run a view's writer as the blocking thread of a served answer does.
    async fn served(body: ViewBody) -> (u64, Result<(), String>, Vec<u8>) {
        tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            let len = body.len;
            let r = (body.write)(&mut out);
            (len, r, out)
        })
        .await
        .unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_thumbnail_is_derived_and_never_stored() {
        budlum_core::crypto::tls::install_default_provider();
        let mut picture = std::io::Cursor::new(Vec::new());
        image::DynamicImage::ImageRgb8(image::RgbImage::from_fn(300, 200, |x, y| {
            image::Rgb([x as u8, y as u8, (x ^ y) as u8])
        }))
        .write_to(&mut picture, image::ImageFormat::Png)
        .unwrap();
        let profile = budlum_core::bud::limits::Profile::P0;
        let registry = testnet_registry();
        let up = session_upload(&picture.into_inner(), &profile, &registry);
        let text = session_upload(b"no picture at all", &profile, &registry);
        let tamper = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let uploads = vec![up.clone(), text.clone()];
        let (addr, server) = holder_node(uploads, Arc::clone(&tamper)).await;
        let cache = tempfile::tempdir().unwrap();
        let source = symbols_source(addr, cache.path());
        let key = up.record.commitment;
        let view = |key: ObjectKey, w: u32| {
            let source = Arc::clone(&source);
            tokio::task::spawn_blocking(move || derived_view(&source, &key, w))
        };
        let jpeg = view(key, 128).await.unwrap().unwrap();
        let small = image::load_from_memory(&jpeg).unwrap();
        assert_eq!((small.width(), small.height()), (128, 85));
        // The holders' symbols are not asked for again: this gateway keeps
        // what it made, and nobody else has an object of it.
        tamper.store(true, Ordering::Relaxed);
        assert_eq!(view(key, 128).await.unwrap().unwrap(), jpeg);
        let id = up.record.content_id;
        let kept = derived::cache_key(&id.digest, 128);
        assert!(source.agreed_record(&kept).is_err());
        tamper.store(false, Ordering::Relaxed);
        let (status, _) = view(text.record.commitment, 128)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(status, StatusCode::NOT_FOUND);
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_sealed_object_has_no_derived_view() {
        budlum_core::crypto::tls::install_default_provider();
        let sealed = budlum_core::bud::seal::seal_object(
            b"\x89PNG\r\n\x1a\n",
            &budlum_core::bud::content_id::ContentKey([4; 32]),
            [5; 32],
        )
        .unwrap();
        let plan = budlum_core::bud::pipeline::SpacePlan::from(&noise_upload(9, 1).record);
        let up = budlum_core::bud::client::prepare_sealed(&sealed, plan).unwrap();
        let key = up.record.commitment;
        let tamper = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (addr, server) = holder_node(vec![up], tamper).await;
        let cache = tempfile::tempdir().unwrap();
        let source = symbols_source(addr, cache.path());
        let answer = tokio::task::spawn_blocking(move || derived_view(&source, &key, 64));
        let (status, why) = answer.await.unwrap().unwrap_err();
        assert_eq!(
            (status, why.as_str()),
            (StatusCode::NOT_FOUND, "the object is sealed")
        );
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_gateway_serves_an_objects_text_from_proven_symbols() {
        budlum_core::crypto::tls::install_default_provider();
        let up = noise_upload(9_000, 1);
        let commitment = up.record.commitment;
        let tamper = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (addr, server) = holder_node(vec![up.clone()], Arc::clone(&tamper)).await;
        let cache = tempfile::tempdir().unwrap();
        let source = symbols_source(addr, cache.path());

        let body = BudRpcSource::object_view(&source, &commitment, ObjectView::Text).unwrap();
        let (len, written, text) = served(body).await;
        written.unwrap();
        // The length was named before a byte was written, and the text is
        // the canonical text: the stream reader takes it and the writer gives it back
        // byte for byte.
        assert_eq!(len, text.len() as u64);
        let mut object_bytes = Vec::new();
        budlum_core::bud::text::read_text_stream(
            text.as_slice(),
            &mut object_bytes,
            &mut budlum_core::bud::meter::Meter::for_object(1 << 24),
        )
        .unwrap();
        let mut rewritten = Vec::new();
        budlum_core::bud::text::write_text_stream(
            &mut object_bytes.as_slice(),
            object_bytes.len() as u64,
            &mut rewritten,
        )
        .unwrap();
        assert_eq!(rewritten, text);

        // The frame stream is its header and four bytes of length a frame.
        let body = BudRpcSource::object_view(&source, &commitment, ObjectView::Frames).unwrap();
        let (len, written, frames) = served(body).await;
        written.unwrap();
        assert_eq!(len, frames.len() as u64);
        let mut reader =
            budlum_core::bud::qr::container::FrameStreamReader::new(frames.as_slice()).unwrap();
        assert_eq!(reader.header().commitment, commitment);
        let count = reader.header().frame_count;
        assert_eq!(len, frame_stream_len(count, up.record.profile.symbol_size));
        let mut meter = budlum_core::bud::meter::Meter::for_object(1 << 24);
        let mut read = 0u64;
        while reader.next_frame(&mut meter).unwrap().is_some() {
            read += 1;
        }
        assert_eq!(read, count);

        // A holder whose symbols do not prove gets no byte served: the view
        // is refused before its answer starts.
        tamper.store(true, Ordering::Relaxed);
        assert!(BudRpcSource::object_view(&source, &commitment, ObjectView::Text).is_err());
        assert!(BudRpcSource::object_view(&source, &[0x5a; 32], ObjectView::Text).is_err());
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_range_of_a_public_object_is_served_from_the_symbols_that_cover_it() {
        budlum_core::crypto::tls::install_default_provider();
        let up = noise_upload(50_000, 3);
        let commitment = up.record.commitment;
        let tamper = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (addr, server) = holder_node(vec![up.clone()], Arc::clone(&tamper)).await;
        let cache = tempfile::tempdir().unwrap();
        let source = symbols_source(addr, cache.path());
        let (range, len, body) = content_view(&source, &commitment, None, None).expect("the whole");
        assert_eq!((range, len), (ByteRange::Full, 50_000));
        let (_, written, whole) = served(body).await;
        written.unwrap();
        assert!(up.record.content_id.matches_public(&whole));
        let (range, len, body) =
            content_view(&source, &commitment, None, Some("bytes=40000-40099")).expect("a range");
        assert_eq!((range_status(range), len, body.len), (206, 50_000, 100));
        let (_, written, part) = served(body).await;
        written.unwrap();
        assert_eq!(part, whole[40_000..40_100]);
        let (range, _, body) =
            content_view(&source, &commitment, None, Some("bytes=50000-")).expect("past the end");
        assert_eq!((range_status(range), body.len), (416, 0));
        // Another content than the proved one is not served.
        let other = budlum_core::bud::content_id::ContentId::public(b"other");
        assert!(content_view(&source, &commitment, Some(&other), None).is_err());
        // A holder whose symbols do not prove gets nothing served.
        tamper.store(true, Ordering::Relaxed);
        let empty = tempfile::tempdir().unwrap();
        let fresh = symbols_source(addr, empty.path());
        assert!(content_view(&fresh, &commitment, None, None).is_err());
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_gateway_serves_a_composite_site_file_by_range() {
        use budlum_core::bud::composite::{map_over, MapChild};
        use budlum_core::bud::content_id::ContentId;
        budlum_core::crypto::tls::install_default_provider();
        let parts: Vec<_> = (1..=3u8).map(|i| noise_upload(30_000, i)).collect();
        // Each part's content, read back through its own object.
        let children: Vec<MapChild> = parts
            .iter()
            .map(|p| MapChild {
                key: p.record.commitment,
                digest: p.record.content_id.digest,
                len: p.record.content_id.len,
                own: true,
            })
            .collect();
        let plan = map_over(&children).unwrap();
        let tamper = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cache = tempfile::tempdir().unwrap();
        let mut film = Vec::new();
        {
            let (addr, server) = holder_node(parts.clone(), Arc::clone(&tamper)).await;
            let source = symbols_source(addr, cache.path());
            for p in &parts {
                let (_, _, body) = content_view(&source, &p.record.commitment, None, None).unwrap();
                let (_, written, bytes) = served(body).await;
                written.unwrap();
                film.extend(bytes);
            }
            server.abort();
        }
        let map = budlum_core::bud::pipeline::prepare_public_map(
            plan.payload.clone(),
            ContentId::public(&film),
            &plan.bases,
            &budlum_core::bud::limits::Profile::P0,
            parts[0].record.symbols_per_segment,
        )
        .unwrap();
        let key = map.record.commitment;
        let id = map.record.content_id;
        let bases = std::collections::BTreeMap::from([(
            hex::encode(key),
            plan.bases.iter().map(hex::encode).collect::<Vec<_>>(),
        )]);
        let mut ups = parts.clone();
        ups.push(map);
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (addr, server) = holder_node_of(ups, bases, tamper, Arc::clone(&asked)).await;
        let empty = tempfile::tempdir().unwrap();
        let source = symbols_source(addr, empty.path());
        // A seek into the last part collects the map and that part alone.
        let (range, len, body) =
            content_view(&source, &key, Some(&id), Some("bytes=70000-70999")).unwrap();
        assert_eq!((range_status(range), len, body.len), (206, 90_000, 1_000));
        let (_, written, part) = served(body).await;
        written.unwrap();
        assert_eq!(part, film[70_000..71_000]);
        let read: std::collections::BTreeSet<String> = asked.lock().unwrap().drain(..).collect();
        assert_eq!(
            read,
            [hex::encode(key), hex::encode(parts[2].record.commitment)].into(),
        );
        // The same seek again is answered from the gateway's own cache.
        let (_, _, body) =
            content_view(&source, &key, Some(&id), Some("bytes=70000-70999")).unwrap();
        assert_eq!(served(body).await.2, part);
        assert!(asked.lock().unwrap().is_empty());
        // Whole, across every part, to the digest the manifest names.
        let (_, _, body) = content_view(&source, &key, Some(&id), None).unwrap();
        let (_, written, whole) = served(body).await;
        written.unwrap();
        assert_eq!(whole, film);
        assert!(is_long(11 << 20), "a long file takes this path");
        server.abort();
    }

    /// A photo and the QR video the machine writes of it.
    const PHOTO: &[u8] = include_bytes!("../../crates/bud-qrv/tests/data/larger.jpg");
    const VIDEO: &[u8] = include_bytes!("../../crates/bud-qrv/tests/data/larger.bqv3");

    /// The upload of [`PHOTO`] as its video, coded in `dir`.
    fn film_upload(dir: &std::path::Path) -> budlum_core::bud::pipeline::PreparedUpload {
        use budlum_core::bud::pipeline::{PreparedUpload, SpacePlan};
        use budlum_core::bud::stream::{held, MadeFilm, StreamUpload};
        let film = dir.join("larger.bqv3");
        std::fs::write(&film, VIDEO).unwrap();
        let up = StreamUpload::film(
            &PHOTO,
            None,
            MadeFilm {
                file: held(film),
                len: VIDEO.len() as u64,
                sources: &[],
            },
            &budlum_core::bud::limits::Profile::P0,
            &budlum_core::bud::limits::BudLimits::default(),
            SpacePlan {
                named: true,
                ..SpacePlan::from(4_900)
            },
        )
        .unwrap();
        let (record, segment_roots) = up.record().unwrap();
        let mut segments = Vec::new();
        up.for_each_segment(|_, symbols, _| {
            segments.push(symbols.to_vec());
            Ok(())
        })
        .unwrap();
        PreparedUpload {
            record,
            segments,
            segment_roots,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_gateway_serves_a_film_with_what_it_leans_on() {
        budlum_core::crypto::tls::install_default_provider();
        let cache = tempfile::tempdir().unwrap();
        let up = film_upload(cache.path());
        let commitment = up.record.commitment;
        let leans = "5a".repeat(32);
        let bases = [(hex::encode(commitment), vec![leans.clone()])].into();
        let plain = noise_upload(9_000, 3);
        let plain_key = plain.record.commitment;
        let tamper = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (addr, server) =
            holder_node_of(vec![up, plain], bases, Arc::clone(&tamper), Arc::default()).await;
        let source = symbols_source(addr, cache.path());
        let (film, sources) = BudRpcSource::film_view(&source, &commitment)
            .unwrap()
            .unwrap();
        assert_eq!(film.content, PHOTO.len() as u64);
        assert_eq!(sources, [[0x5a; 32]]);
        let (len, written, bytes) = served(film.body).await;
        written.unwrap();
        assert_eq!(len, VIDEO.len() as u64);
        assert_eq!(bytes, VIDEO, "the page plays what the holders store");
        // Its content is the player's to make: no answer starts.
        assert!(content_view(&source, &commitment, None, None).is_err());
        // Another object is no film, and an unproven one is refused.
        assert!(BudRpcSource::film_view(&source, &plain_key)
            .unwrap()
            .is_none());
        tamper.store(true, Ordering::Relaxed);
        assert!(BudRpcSource::film_view(&source, &commitment).is_err());
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_served_text_decodes_to_the_registered_commitment() {
        budlum_core::crypto::tls::install_default_provider();
        let up = noise_upload(20_000, 2);
        let commitment = up.record.commitment;
        let (addr, server) = holder_node(
            vec![up.clone()],
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
        )
        .await;
        let cache = tempfile::tempdir().unwrap();
        let source = symbols_source(addr, cache.path());
        let body = BudRpcSource::object_view(&source, &commitment, ObjectView::Text).unwrap();
        let (_, written, text) = served(body).await;
        written.unwrap();
        // The streaming reader rebuilds the object from the served text and
        // it is the registered object, under the registered content id.
        let mut object = Vec::new();
        let read = budlum_core::bud::text::read_text_stream(
            text.as_slice(),
            &mut object,
            &mut budlum_core::bud::meter::Meter::for_object(1 << 24),
        )
        .unwrap();
        assert_eq!(read.commitment, commitment);
        assert_eq!(read.object_len, up.record.object_len);
        assert_eq!(
            budlum_core::bud::segment::commit_object(&object, &up.record.profile),
            Some(commitment)
        );
        let parsed = budlum_core::bud::bof1::Object::decode(
            &object,
            &mut budlum_core::bud::meter::Meter::for_object(1 << 24),
        )
        .unwrap();
        assert!(up
            .record
            .content_id
            .matches_public(parsed.raw_public_content().unwrap()));
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bud_source_verifies_object_metadata_and_serves_verified_public_content() {
        use budlum_core::bud::content_id::{ContentId, ContentIdKind};
        use budlum_core::bud::content_ref::ContentRef;
        use http_body_util::BodyExt as _;

        budlum_core::crypto::tls::install_default_provider();
        let manifest = SiteManifest {
            index: "/index.html".into(),
            routes: std::collections::BTreeMap::new(),
            csp: None,
        };
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let content_id = ContentId::public(&manifest_bytes);
        let commitment = [0x7Au8; 32];
        let content_ref = ContentRef::new(content_id, commitment, None).unwrap();

        let tampered_bytes = b"{\"index\":\"/evil.html\",\"routes\":{}}".to_vec();
        let tamper_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let tamper_server = Arc::clone(&tamper_flag);
        let expected_digest = hex::encode(content_id.digest);
        let expected_len = content_id.len;
        let good_hex = hex::encode(&manifest_bytes);
        let bad_hex = hex::encode(&tampered_bytes);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let tamper_flag = Arc::clone(&tamper_server);
                let expected_digest = expected_digest.clone();
                let good_hex = good_hex.clone();
                let bad_hex = bad_hex.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                        let tamper_flag = Arc::clone(&tamper_flag);
                        let expected_digest = expected_digest.clone();
                        let good_hex = good_hex.clone();
                        let bad_hex = bad_hex.clone();
                        async move {
                            let body = req.collect().await.unwrap().to_bytes();
                            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                            let method = v.get("method").and_then(serde_json::Value::as_str);
                            let resp = match method {
                                Some("bud_storageGetObject") => serde_json::json!({
                                    "jsonrpc": "2.0",
                                    "id": 1,
                                    "result": {
                                        "status": "live",
                                        "sealed": false,
                                        "content_digest": expected_digest,
                                        "content_len": expected_len,
                                    }
                                }),
                                Some("bud_storageGetContent") => {
                                    let payload_hex = if tamper_flag.load(Ordering::Relaxed) {
                                        bad_hex
                                    } else {
                                        good_hex
                                    };
                                    serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "id": 1,
                                        "result": { "content_hex": payload_hex }
                                    })
                                }
                                _ => serde_json::json!({
                                    "jsonrpc": "2.0",
                                    "id": 1,
                                    "error": { "code": -32601, "message": "unknown" }
                                }),
                            };
                            Ok::<_, std::convert::Infallible>(Response::new(BoxBody::from(
                                Bytes::from(serde_json::to_vec(&resp).unwrap()),
                            )))
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let cache = tempfile::tempdir().unwrap();
        let cfg = BudSourceConfig {
            payer: "11".repeat(32),
            receipt_id: "22".repeat(32),
            fee_paid_atoms: budlum_core::bud::view::MIN_PAID_VIEW_FEE_ATOMS,
            mode: SourceMode::Paid,
        };
        let source = BudRpcSource::new(
            vec![format!("http://{addr}")],
            &cfg,
            cache.path().to_path_buf(),
            1024 * 1024,
            1 << 30,
        )
        .unwrap();

        // Sealed content is refused before touching the network.
        let sealed_ref = ContentRef::new(
            ContentId {
                kind: ContentIdKind::Sealed,
                digest: [0x99; 32],
                len: 0,
            },
            [0x88; 32],
            None,
        )
        .unwrap();
        assert!(source.fetch(&sealed_ref).is_err());

        // Tampered content bytes from RPC are refused and never cached.
        tamper_flag.store(true, Ordering::Relaxed);
        assert!(source
            .fetch(&content_ref)
            .unwrap_err()
            .contains("ContentId"));
        assert!(!cache.path().join(hex::encode(content_id.digest)).exists());

        // Verified public bytes succeed, parse as SiteManifest, and populate disk cache.
        tamper_flag.store(false, Ordering::Relaxed);
        let fetched_manifest = source.fetch_manifest(&content_ref).unwrap();
        assert_eq!(fetched_manifest, manifest);
        assert!(cache.path().join(hex::encode(content_id.digest)).exists());

        server.abort();
    }

    #[test]
    fn directory_source_refuses_object_above_gateway_ceiling_before_reading() {
        use budlum_core::bud::content_id::{ContentId, ContentIdKind};
        use budlum_core::bud::content_ref::ContentRef;

        let dir = tempfile::tempdir().unwrap();
        let ceiling = budlum_core::bud::content_gateway::MAX_GATEWAY_CONTENT_BYTES;
        let digest = [0xAB; 32];
        let oversized_path = dir.path().join(hex::encode(digest));
        let file = std::fs::File::create(&oversized_path).unwrap();
        // Sparse file above the ceiling so the test allocates no huge buffer.
        file.set_len((ceiling as u64) + 1).unwrap();
        drop(file);

        let source = DirectorySource {
            root: dir.path().to_path_buf(),
        };
        // Even if the ContentRef claims a small length, metadata check refuses
        // the oversized file on disk before reading it.
        let claimed_small = ContentRef::new(
            ContentId {
                kind: ContentIdKind::Public,
                digest,
                len: 16,
            },
            [0x11; 32],
            None,
        )
        .unwrap();
        let err = source.fetch(&claimed_small).unwrap_err();
        assert!(err.contains("exceeds the gateway ceiling"), "got: {err}");
    }

    #[test]
    fn cached_manifest_reads_source_once_and_charges_fill_budget() {
        use budlum_core::bud::content_id::ContentId;
        use budlum_core::bud::content_ref::ContentRef;
        use budlum_core::web_gateway::manifest::Route;
        use std::sync::atomic::AtomicUsize;

        struct CountingManifestSource {
            manifest: SiteManifest,
            manifest_reads: Arc<AtomicUsize>,
        }

        impl ContentSource for CountingManifestSource {
            fn fetch(&self, _content: &ContentRef) -> Result<Vec<u8>, String> {
                Ok(b"ok".to_vec())
            }

            fn fetch_manifest(&self, _content: &ContentRef) -> Result<SiteManifest, String> {
                self.manifest_reads.fetch_add(1, Ordering::Relaxed);
                Ok(self.manifest.clone())
            }
        }

        let body = b"<h1>hello</h1>";
        let body_id = ContentId::public(body);
        let body_ref = ContentRef::new(body_id, [0x22; 32], None).unwrap();
        let mut routes = std::collections::BTreeMap::new();
        routes.insert(
            "/index.html".to_string(),
            Route {
                content: body_ref,
                mime: "text/html".to_string(),
            },
        );
        let manifest = SiteManifest {
            index: "/index.html".to_string(),
            routes,
            csp: None,
        };
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let manifest_ref_a =
            ContentRef::new(ContentId::public(&manifest_bytes), [0x33; 32], None).unwrap();
        let mut digest_b = manifest_ref_a.content_id.digest;
        digest_b[0] ^= 0xFF;
        let manifest_ref_b = ContentRef::new(
            budlum_core::bud::content_id::ContentId {
                kind: budlum_core::bud::content_id::ContentIdKind::Public,
                digest: digest_b,
                len: manifest_bytes.len() as u64,
            },
            [0x44; 32],
            None,
        )
        .unwrap();

        let reads = Arc::new(AtomicUsize::new(0));
        let mut cfg = serving_config(true, Vec::new());
        cfg.fill_per_minute = 1;
        let mut state = build_state(cfg).expect("gateway state");
        state.content = Arc::new(CountingManifestSource {
            manifest: manifest.clone(),
            manifest_reads: Arc::clone(&reads),
        });

        let first = cached_manifest(
            &state,
            &manifest_ref_a,
            std::net::Ipv4Addr::new(198, 51, 100, 1).into(),
            1000,
        )
        .expect("first manifest fetch succeeds");
        let second = cached_manifest(
            &state,
            &manifest_ref_a,
            std::net::Ipv4Addr::new(198, 51, 100, 1).into(),
            1000,
        )
        .expect("second manifest fetch hits cache");
        assert_eq!(*first, manifest);
        assert_eq!(*second, manifest);
        assert_eq!(
            reads.load(Ordering::Relaxed),
            1,
            "consecutive requests for the same site must fetch the manifest only once"
        );

        // A miss for a distinct manifest is charged against fill_limiter (limit=1).
        let refused = cached_manifest(
            &state,
            &manifest_ref_b,
            std::net::Ipv4Addr::new(198, 51, 100, 1).into(),
            1000,
        )
        .expect_err("second miss in same window must be rate-limited");
        assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(reads.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn apply_headers_never_drops_content_security_policy() {
        for bad_csp in [
            "default-src 'self'; frame-ancestors 'none'; base-uri \u{00e9}",
            "default-src 'self'; frame-ancestors 'none'\r\nx-injected: 1",
            "default-src 'self'; frame-ancestors 'none'; img-src \u{007f}",
        ] {
            let mut response = Response::new(BoxBody::from(Bytes::new()));
            apply_headers(
                &mut response,
                vec![("content-security-policy".to_string(), bad_csp.to_string())],
            );
            assert_eq!(
                response
                    .headers()
                    .get(hyper::header::CONTENT_SECURITY_POLICY)
                    .and_then(|v| v.to_str().ok()),
                Some("default-src 'self'; frame-ancestors 'none'"),
                "malformed CSP must fall back to strict baseline: {bad_csp:?}"
            );
        }
    }

    #[test]
    fn manifest_cache_evicts_before_exceeding_entry_ceiling() {
        use budlum_core::bud::content_id::{ContentId, ContentIdKind};
        use budlum_core::bud::content_ref::ContentRef;

        struct StubManifestSource(SiteManifest);
        impl ContentSource for StubManifestSource {
            fn fetch(&self, _content: &ContentRef) -> Result<Vec<u8>, String> {
                Ok(Vec::new())
            }
            fn fetch_manifest(&self, _content: &ContentRef) -> Result<SiteManifest, String> {
                Ok(self.0.clone())
            }
        }

        let mut cfg = serving_config(true, Vec::new());
        cfg.fill_per_minute = 5000;
        let mut state = build_state(cfg).expect("gateway state");
        state.content = Arc::new(StubManifestSource(SiteManifest {
            index: "/index.html".to_string(),
            routes: std::collections::BTreeMap::new(),
            csp: None,
        }));

        for idx in 0..(MAX_MANIFEST_CACHE_ENTRIES + 5) {
            let mut digest = [0u8; 32];
            digest[..8].copy_from_slice(&((idx + 1) as u64).to_le_bytes());
            let cref = ContentRef::new(
                ContentId {
                    kind: ContentIdKind::Public,
                    digest,
                    len: 64,
                },
                [0x11; 32],
                None,
            )
            .unwrap();
            let _ = cached_manifest(
                &state,
                &cref,
                std::net::Ipv4Addr::new(198, 51, 100, 9).into(),
                1000,
            )
            .expect("cached");
        }
        let held = state.manifests.lock().unwrap();
        assert!(held.len() <= MAX_MANIFEST_CACHE_ENTRIES);
        let total_bytes: usize = held.values().map(|(bytes, _)| *bytes).sum();
        assert!(total_bytes <= MAX_MANIFEST_CACHE_BYTES);
    }

    #[test]
    fn rpc_disk_cache_refuses_writes_above_cache_max_bytes() {
        budlum_core::crypto::tls::install_default_provider();
        let dir = tempfile::tempdir().unwrap();
        let cfg = BudSourceConfig {
            payer: hex::encode([0x11; 32]),
            receipt_id: hex::encode([0x22; 32]),
            fee_paid_atoms: budlum_core::bud::view::MIN_PAID_VIEW_FEE_ATOMS,
            mode: SourceMode::Paid,
        };
        let source = BudRpcSource::new(
            vec!["http://127.0.0.1:9".to_string()],
            &cfg,
            dir.path().to_path_buf(),
            64,
            1 << 30,
        )
        .unwrap();

        source.write_verified_cache(&[0x01; 32], &[1u8; 40]);
        assert!(dir.path().join(hex::encode([0x01; 32])).exists());

        // Second write pushes total over the 64-byte budget and is skipped on disk.
        source.write_verified_cache(&[0x02; 32], &[2u8; 40]);
        assert!(!dir.path().join(hex::encode([0x02; 32])).exists());

        // Overwriting the existing 40-byte entry with 50 bytes stays under 64.
        source.write_verified_cache(&[0x01; 32], &[3u8; 50]);
        assert_eq!(
            std::fs::read(dir.path().join(hex::encode([0x01; 32]))).unwrap(),
            vec![3u8; 50]
        );
    }

    #[test]
    fn rpc_disk_cache_purges_orphan_tmp_files_on_startup() {
        budlum_core::crypto::tls::install_default_provider();
        let dir = tempfile::tempdir().unwrap();
        // Simulate a crashed write that left a 60-byte `.tmp` file consuming quota.
        let orphan = dir.path().join(format!("{}.tmp", hex::encode([0xAA; 32])));
        std::fs::write(&orphan, [0xEE_u8; 60]).unwrap();

        let cfg = BudSourceConfig {
            payer: hex::encode([0x11; 32]),
            receipt_id: hex::encode([0x22; 32]),
            fee_paid_atoms: budlum_core::bud::view::MIN_PAID_VIEW_FEE_ATOMS,
            mode: SourceMode::Paid,
        };
        let source = BudRpcSource::new(
            vec!["http://127.0.0.1:9".to_string()],
            &cfg,
            dir.path().to_path_buf(),
            64,
            1 << 30,
        )
        .unwrap();

        assert!(!orphan.exists(), "startup must purge orphan .tmp files");
        let first_path = dir.path().join(hex::encode([0x01; 32]));
        source.write_verified_cache(&[0x01; 32], &[7u8; 40]);
        assert!(
            first_path.exists(),
            "orphan .tmp bytes must not block verified cache writes"
        );

        // Age the first entry beyond DISK_CACHE_ENTRY_TTL (25h); a subsequent
        // 40-byte entry must reclaim the stale entry instead of freezing cache.
        let expired_mtime = std::time::SystemTime::now() - std::time::Duration::from_hours(25);
        std::fs::File::options()
            .write(true)
            .open(&first_path)
            .unwrap()
            .set_modified(expired_mtime)
            .unwrap();
        source.write_verified_cache(&[0x02; 32], &[9u8; 40]);
        assert!(!first_path.exists(), "expired cache entry must be reaped");
        assert!(
            dir.path().join(hex::encode([0x02; 32])).exists(),
            "fresh entry must fit after reaping expired entry"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn name_addressed_gateway_responses_use_short_resolution_cache_not_one_year_immutable() {
        use budlum_core::bud::content_id::ContentId;
        use budlum_core::bud::content_ref::ContentRef;
        use budlum_core::web_gateway::manifest::Route;

        budlum_core::crypto::tls::install_default_provider();
        let dir = tempfile::tempdir().unwrap();
        let body = b"<h1>mutable bud site v1</h1>";
        let body_ref = ContentRef::new(ContentId::public(body), [0x11; 32], None).unwrap();
        std::fs::write(
            dir.path().join(hex::encode(body_ref.content_id.digest)),
            body,
        )
        .unwrap();

        let mut routes = std::collections::BTreeMap::new();
        routes.insert(
            "/index.html".to_string(),
            Route {
                content: body_ref,
                mime: "text/html".to_string(),
            },
        );
        let manifest = SiteManifest {
            index: "/index.html".to_string(),
            routes,
            csp: None,
        };
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let manifest_ref =
            ContentRef::new(ContentId::public(&manifest_bytes), [0x22; 32], None).unwrap();
        std::fs::write(
            dir.path().join(hex::encode(manifest_ref.content_id.digest)),
            &manifest_bytes,
        )
        .unwrap();

        let mut cfg = serving_config(true, Vec::new());
        cfg.content_dir = Some(dir.path().to_path_buf());
        let state = Arc::new(build_state(cfg).unwrap());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        state.resolved.lock().unwrap().insert(
            "alice.bud|None".to_string(),
            (
                now.saturating_add(60),
                CachedResolution {
                    content: manifest_ref,
                    height: 1,
                    bundle: Some([0xB0; 32]),
                },
            ),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_state = Arc::clone(&state);
        let server = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            let svc = service_fn(move |req| {
                let st = Arc::clone(&server_state);
                async move { handle(req, st, peer).await }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), svc)
                .await;
        });

        let resp = reqwest::Client::new()
            .get(format!("http://{addr}/"))
            .header("host", "alice.budlum.xyz")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let cc = resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        // The resolution carried a verified bundle: the answer names it.
        let bundle = resp
            .headers()
            .get(APP_BUNDLE_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        server.abort();
        assert_eq!(
            cc, RESOLUTION_CACHE,
            "mutable name resolution must not be pinned as 1-year immutable; got {cc:?}"
        );
        assert_eq!(bundle, hex::encode([0xB0; 32]));
    }

    #[test]
    fn a_site_answer_carries_the_bundle_digest_only_when_it_verifies() {
        use budlum_core::bud::app_bundle::{
            AppBundle, AppIsolationPolicy, APP_BUNDLE_VERSION, POLICY_RECORD,
        };
        use budlum_core::bud::content_ref::ContentRef;
        use budlum_core::bud::tx::BudTx;
        use budlum_core::core::account::AccountState;
        use budlum_core::core::address::Address;
        use budlum_core::core::transaction::{Transaction, TransactionType};
        use budlum_core::crypto::primitives::KeyPair;
        use budlum_core::execution::executor::Executor;

        struct Pinned([u8; 32], u64);
        impl StateRoots for Pinned {
            fn verified_state_root(&self, height: u64) -> Option<[u8; 32]> {
                (height == 7).then_some(self.0)
            }
            fn verified_epoch(&self, height: u64) -> Option<u64> {
                (height == 7).then_some(self.1)
            }
            fn latest_height(&self) -> Option<u64> {
                Some(7)
            }
        }

        let profile = budlum_core::bud::limits::Profile::P0;
        let manifest = br#"{"index":"/index.html","routes":{}}"#;
        let record = session_upload(manifest, &profile, &testnet_registry()).record;
        let content = ContentRef::new(record.content_id, record.commitment, None).unwrap();
        // The name is bought, the manifest registered and bound, the policy
        // set, each through the executor as a block applies them.
        let seller_kp = KeyPair::generate().unwrap();
        let seller = Address::from(seller_kp.public_key_bytes());
        let kp = KeyPair::generate().unwrap();
        let owner = Address::from(kp.public_key_bytes());
        let mut state = AccountState::new();
        state.epoch_index = 5;
        state.add_balance(&seller, 50_000_000_000);
        state.add_balance(&owner, 50_000_000_000);
        for _ in 0..4 {
            let custodian = Address::from(KeyPair::generate().unwrap().public_key_bytes());
            state.add_validator(custodian, 1_000);
        }
        let directory = state.bud_custody_directory();
        state.bud.set_directory(directory);
        state.bns_registry.set_primary_sellers([seller]).unwrap();
        let mut apply = |from: &KeyPair, nonce: u64, amount: u64, data: Vec<u8>, kind| {
            let mut tx = Transaction::new_with_chain_id(
                Address::from(from.public_key_bytes()),
                Address::zero(),
                amount,
                1_000,
                nonce,
                data,
                45261,
                kind,
            );
            tx.max_fee = 1_000;
            tx.sign(from);
            Executor::apply_transaction_checked(&mut state, &tx).unwrap();
        };
        let offer = budlum_core::bns::CreateNameOffer {
            name: "alice.bud".to_owned(),
            price_atoms: 10_000,
            duration: 1_000,
            kind: budlum_core::bns::OfferKind::Primary,
            expires_at_epoch: 50,
        };
        apply(
            &seller_kp,
            0,
            0,
            bincode::serialize(&offer).unwrap(),
            TransactionType::BnsCreateOffer,
        );
        apply(
            &kp,
            0,
            10_000,
            bincode::serialize(&0u64).unwrap(),
            TransactionType::BnsBuyName,
        );
        apply(
            &kp,
            1,
            0,
            Vec::new(),
            TransactionType::Bud(Box::new(BudTx::RegisterObject {
                record: record.clone(),
                lifetime_epochs: 100,
                gateway: None,
                max_fee: None,
                ticket: None,
            })),
        );
        apply(
            &kp,
            2,
            0,
            bincode::serialize(&("alice.bud".to_owned(), Some(content))).unwrap(),
            TransactionType::BnsSetContent,
        );
        let policy = AppIsolationPolicy::site_default();
        let mut records = std::collections::BTreeMap::new();
        records.insert(
            POLICY_RECORD.to_owned(),
            Some(serde_json::to_string(&policy).unwrap()),
        );
        apply(
            &kp,
            3,
            0,
            bincode::serialize(&("alice.bud".to_owned(), records)).unwrap(),
            TransactionType::BnsSetRecords,
        );
        let bns = &state.bns_registry;
        let bundle = AppBundle {
            version: APP_BUNDLE_VERSION,
            name: "alice.bud".to_owned(),
            owner,
            content,
            manifest_record: record,
            policy,
            name_proof: bns.prove_name("alice.bud", 10),
            height: 7,
            issued_epoch: 10,
            expires_epoch: 100,
        };
        assert!(bundle.name_proof.included);
        let mut answer = serde_json::to_value(&bundle).unwrap();
        answer["digest"] = serde_json::json!(hex::encode(bundle.digest()));
        let roots = Pinned(bns.root(), 10);
        assert_eq!(
            verified_bundle_digest(&answer, "alice.bud", &content, &roots),
            Some(bundle.digest())
        );
        // Another name, another content, an unknown height or a root the
        // bundle does not fold to: no header.
        assert_eq!(
            verified_bundle_digest(&answer, "bob.bud", &content, &roots),
            None
        );
        let mut other = content;
        other.object_commitment = [0x55; 32];
        assert_eq!(
            verified_bundle_digest(&answer, "alice.bud", &other, &roots),
            None
        );
        let mut moved = answer.clone();
        moved["height"] = serde_json::json!(8);
        assert_eq!(
            verified_bundle_digest(&moved, "alice.bud", &content, &roots),
            None
        );
        assert_eq!(
            verified_bundle_digest(&answer, "alice.bud", &content, &Pinned([0xEE; 32], 10)),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn disk_cache_and_directory_source_refuse_symlinks() {
        use budlum_core::bud::content_id::ContentId;
        use budlum_core::bud::content_ref::ContentRef;

        budlum_core::crypto::tls::install_default_provider();
        let outside = tempfile::tempdir().unwrap();
        let secret = b"outside-target-bytes";
        let cid = ContentId::public(secret);
        let outside_file = outside.path().join("outside");
        std::fs::write(&outside_file, secret).unwrap();

        let content_dir = tempfile::tempdir().unwrap();
        let dir_link = content_dir.path().join(hex::encode(cid.digest));
        std::os::unix::fs::symlink(&outside_file, &dir_link).unwrap();
        let dsrc = DirectorySource {
            root: content_dir.path().to_path_buf(),
        };
        let cref = ContentRef::new(cid, [0x44; 32], None).unwrap();
        assert!(
            dsrc.fetch(&cref).is_err(),
            "DirectorySource must refuse symlinks inside content_dir"
        );

        let cache_dir = tempfile::tempdir().unwrap();
        let cache_link = cache_dir.path().join(hex::encode(cid.digest));
        std::os::unix::fs::symlink(&outside_file, &cache_link).unwrap();
        let cfg = BudSourceConfig {
            payer: hex::encode([0x11; 32]),
            receipt_id: hex::encode([0x22; 32]),
            fee_paid_atoms: budlum_core::bud::view::MIN_PAID_VIEW_FEE_ATOMS,
            mode: SourceMode::Paid,
        };
        let rsrc = BudRpcSource::new(
            vec!["http://127.0.0.1:9".to_string()],
            &cfg,
            cache_dir.path().to_path_buf(),
            1024,
            1 << 30,
        )
        .unwrap();
        assert!(
            rsrc.read_verified_cache(&cref).is_none(),
            "BudRpcSource::read_verified_cache must refuse symlink targets"
        );
        rsrc.write_verified_cache(&cid.digest, b"replacement");
        assert_eq!(
            std::fs::read(&outside_file).unwrap(),
            secret,
            "write_verified_cache must never clobber outside file via symlink"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_nobody_takes_ends_and_a_slow_one_goes_on() {
        let taken = AtomicU64::new(0);
        let never = std::pin::pin!(std::future::pending::<()>());
        let began = tokio::time::Instant::now();
        assert!(while_it_moves(never, &taken).await.is_err());
        assert_eq!(began.elapsed(), STREAM_STALL);

        let slow = std::pin::pin!(async {
            for _ in 0..10 {
                tokio::time::sleep(STREAM_STALL / 2).await;
                taken.fetch_add(1, Ordering::Relaxed);
            }
        });
        assert!(while_it_moves(slow, &taken).await.is_ok());
    }
}
