//! `budlum-indexer`: the read-only explorer API.
//!
//! The indexer follows a node's finalized chain through the node's public
//! JSON-RPC, stores every finalized block and its transactions in a local
//! `sled` database, and serves them as read-only JSON over HTTP. It indexes
//! only finalized blocks, so nothing it has served is ever taken back by a
//! reorg, and it writes nothing to the chain.
//!
//! What the index holds (history the node does not keep in a queryable
//! form): blocks by height and hash, transactions by hash, every address's
//! transactions, and each block producer's record (blocks produced, first and
//! last height). Current-state reads (domains, global headers and BNS names)
//! are answered from the node, so they are never stale copies. The legacy
//! manifest route is retired until the explorer moves to B.U.D. objects.
//! The contract is `docs/explorer-api.openapi.yaml`.
//!
//! # Usage
//!
//! ```text
//! budlum-indexer --rpc-url http://127.0.0.1:18545 \
//!     --db ./data/testnet/indexer --listen 127.0.0.1:18700 --allow-direct
//! curl http://127.0.0.1:18700/v1/status
//! ```

use clap::Parser;
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::{Method, Request, Response, StatusCode};
use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

#[path = "support/http.rs"]
mod http_support;

/// Blocks fetched per follow step.
const BLOCKS_PER_STEP: u64 = 100;
/// How often the follower asks for the finalized height.
const FOLLOW_INTERVAL: Duration = Duration::from_secs(2);
/// The largest page a list endpoint returns.
const MAX_PAGE: usize = 100;
/// The bytes after which a list endpoint ends its page. A block can hold a
/// megabyte, so a page counted in entries alone would let one cheap request
/// build an answer of a hundred.
const MAX_PAGE_BYTES: usize = 4 * 1024 * 1024;
/// Leave capacity on a 600/minute node for the index follower and other local services.
const PUBLIC_NODE_CALLS_PER_MINUTE: usize = 120;
const PUBLIC_NODE_CONCURRENCY: usize = 8;
const CLIENT_REQUESTS_PER_MINUTE: usize = 60;
/// A single client may spend at most this share of the shared node budget.
///
/// The shared budget alone bounded total node work without bounding any one
/// caller's part of it: two client addresses at the documented ceiling of 60
/// requests per minute each spent the whole 120-call budget, and every other
/// caller got `429 public node budget exhausted` for as long as the two kept
/// going - at the sanctioned rate, with no account, no privilege and no
/// oversized request, against a service published on the open internet. An
/// eighth of the budget per client leaves room for eight callers at their own
/// ceiling, and the sum of their ceilings (8 x 15) is exactly the shared one.
const CLIENT_NODE_CALLS_PER_MINUTE: usize = PUBLIC_NODE_CALLS_PER_MINUTE / 8;
/// How many times one client's requests an IPv6 site (a `/48`, 65,536 client
/// prefixes) may make in a minute. It also bounds the rows it can take.
const SITE_REQUEST_FACTOR: usize = 16;
/// How many times one client's node calls an IPv6 site may spend: half the
/// shared budget.
const SITE_NODE_FACTOR: usize = 4;
const MAX_CLIENTS: usize = 10_000;
const RATE_WINDOW_SECS: u64 = 60;
/// At most 300 follower RPCs/minute, independently of the public budget.
const FOLLOW_RPC_SPACING: Duration = Duration::from_millis(200);

#[derive(Parser, Debug)]
#[command(
    name = "budlum-indexer",
    about = "Read-only explorer API over a node's finalized chain"
)]
struct Cli {
    /// The node's public JSON-RPC endpoint.
    #[arg(long, default_value = "http://127.0.0.1:18545")]
    rpc_url: String,
    /// The index database directory.
    #[arg(long, default_value = "./data/indexer")]
    db: String,
    /// The HTTP listener of the API.
    #[arg(long, default_value = "127.0.0.1:18700")]
    listen: String,
    /// Serve only these reverse proxies and trust their X-Forwarded-For. Repeatable.
    #[arg(long = "trusted-proxy")]
    trusted_proxies: Vec<IpAddr>,
    /// Serve direct clients, ignoring forwarded headers.
    #[arg(long)]
    allow_direct: bool,
}

#[derive(Default)]
struct RateWindow {
    requests: VecDeque<u64>,
}

impl RateWindow {
    fn expire(&mut self, now: u64) {
        while self
            .requests
            .front()
            .is_some_and(|old| now.saturating_sub(*old) >= RATE_WINDOW_SECS)
        {
            self.requests.pop_front();
        }
    }

    fn take(&mut self, now: u64, limit: usize) -> bool {
        self.expire(now);
        if self.requests.len() >= limit {
            return false;
        }
        self.requests.push_back(now);
        true
    }
}

#[derive(Default)]
struct ClientRates {
    clients: BTreeMap<IpAddr, RateWindow>,
    /// One client's own share of the shared node budget.
    node_calls: BTreeMap<IpAddr, RateWindow>,
}

impl ClientRates {
    fn take(&mut self, ip: IpAddr, now: u64) -> bool {
        Self::charge(
            &mut self.clients,
            ip,
            now,
            CLIENT_REQUESTS_PER_MINUTE,
            SITE_REQUEST_FACTOR,
        )
    }

    /// Charge the site of `ip`, then `ip` itself. A site at its limit is
    /// refused before it takes another row of the table.
    fn charge(
        rows: &mut BTreeMap<IpAddr, RateWindow>,
        ip: IpAddr,
        now: u64,
        limit: usize,
        site_factor: usize,
    ) -> bool {
        let client = budlum_core::rpc::rate_limit_bucket_key(ip);
        let site = budlum_core::rpc::site_bucket_key(ip);
        let site_limit = (site != client).then_some((site, limit.saturating_mul(site_factor)));
        for (key, limit) in site_limit.into_iter().chain([(client, limit)]) {
            if !rows.contains_key(&key) && rows.len() >= MAX_CLIENTS {
                rows.retain(|_, window| {
                    window.expire(now);
                    !window.requests.is_empty()
                });
                if rows.len() >= MAX_CLIENTS {
                    return false;
                }
            }
            if !rows.entry(key).or_default().take(now, limit) {
                return false;
            }
        }
        true
    }

    /// Charge one node-backed request to the caller's own share of the node
    /// budget.
    ///
    /// The share is what keeps a caller inside the *shared* budget from being
    /// able to spend all of it: the per-client request limit alone permitted
    /// exactly two callers to consume every node call the service makes.
    fn take_node(&mut self, ip: IpAddr, now: u64) -> bool {
        Self::charge(
            &mut self.node_calls,
            ip,
            now,
            CLIENT_NODE_CALLS_PER_MINUTE,
            SITE_NODE_FACTOR,
        )
    }
}

struct PublicClients {
    identity: http_support::ClientIdentity,
    started: Instant,
    rates: Mutex<ClientRates>,
}

#[derive(Debug)]
enum PublicCallError {
    Limited,
    Busy,
    Node(String),
}

struct Node {
    url: String,
    http: reqwest::Client,
    started: Instant,
    public_rate: Mutex<RateWindow>,
    public_slots: Semaphore,
}

impl Node {
    async fn call_public(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, PublicCallError> {
        let _slot = self
            .public_slots
            .try_acquire()
            .map_err(|_| PublicCallError::Busy)?;
        let allowed = self.public_rate.lock().is_ok_and(|mut window| {
            window.take(
                self.started.elapsed().as_secs(),
                PUBLIC_NODE_CALLS_PER_MINUTE,
            )
        });
        if !allowed {
            return Err(PublicCallError::Limited);
        }
        self.call(method, params)
            .await
            .map_err(PublicCallError::Node)
    }

    async fn call(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        const MAX_INDEXER_RPC_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
        let body =
            serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let mut response = self
            .http
            .post(&self.url)
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("{method}: node unreachable: {e}"))?;
        if response
            .content_length()
            .is_some_and(|len| len > MAX_INDEXER_RPC_RESPONSE_BYTES as u64)
        {
            return Err(format!(
                "{method}: node response exceeds {MAX_INDEXER_RPC_RESPONSE_BYTES}-byte limit"
            ));
        }
        let mut raw = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| format!("{method}: failed reading node response: {e}"))?
        {
            if raw.len().saturating_add(chunk.len()) > MAX_INDEXER_RPC_RESPONSE_BYTES {
                return Err(format!(
                    "{method}: node response exceeds {MAX_INDEXER_RPC_RESPONSE_BYTES}-byte limit"
                ));
            }
            raw.extend_from_slice(&chunk);
        }
        let value: serde_json::Value = serde_json::from_slice(&raw)
            .map_err(|e| format!("{method}: answer is not JSON: {e}"))?;
        if let Some(error) = value.get("error") {
            return Err(format!("{method}: {error}"));
        }
        value
            .get("result")
            .cloned()
            .ok_or_else(|| format!("{method}: answer has no result"))
    }
}

/// The entries of `raws` up to `limit`, ending early once the page holds
/// [`MAX_PAGE_BYTES`]. The first entry is always in it, whatever its size.
fn page(raws: impl Iterator<Item = sled::IVec>, limit: usize) -> Vec<serde_json::Value> {
    let mut held = 0usize;
    raws.take(limit)
        .take_while(|raw| {
            let first = held == 0;
            held = held.saturating_add(raw.len());
            first || held <= MAX_PAGE_BYTES
        })
        .filter_map(|raw| serde_json::from_slice(&raw).ok())
        .collect()
}

/// An address as the index keys it, or `None` for anything else: a shorter
/// key would read the histories of every address it is a prefix of.
fn address_key(address: &str) -> Option<String> {
    let key = normalize(address);
    (key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit())).then_some(key)
}

/// A hex id without a `0x` prefix, lower case.
fn normalize(id: &str) -> String {
    id.strip_prefix("0x").unwrap_or(id).to_ascii_lowercase()
}

/// A `0x` quantity or a decimal number.
fn quantity(value: &serde_json::Value) -> Option<u64> {
    if let Some(n) = value.as_u64() {
        return Some(n);
    }
    let text = value.as_str()?;
    match text.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

/// The index: four trees in one sled database.
struct Index {
    db: sled::Db,
    /// height (8 bytes, big endian) -> block JSON
    blocks: sled::Tree,
    /// block hash -> height
    block_hashes: sled::Tree,
    /// transaction hash -> `{"blockNumber", "index", "transaction"}`
    txs: sled::Tree,
    /// address ‖ height ‖ index (big endian) -> transaction hash
    address_txs: sled::Tree,
    /// producer -> `{"blocks", "first", "last"}`
    producers: sled::Tree,
}

const NEXT_HEIGHT: &[u8] = b"next_height";

impl Index {
    fn open(path: &str) -> Result<Self, String> {
        let db = sled::open(path).map_err(|e| format!("cannot open {path}: {e}"))?;
        let tree = |name: &str| db.open_tree(name).map_err(|e| format!("tree {name}: {e}"));
        Ok(Self {
            blocks: tree("blocks")?,
            block_hashes: tree("block_hashes")?,
            txs: tree("txs")?,
            address_txs: tree("address_txs")?,
            producers: tree("producers")?,
            db,
        })
    }

    fn next_height(&self) -> u64 {
        self.db
            .get(NEXT_HEIGHT)
            .ok()
            .flatten()
            .and_then(|v| <[u8; 8]>::try_from(v.as_ref()).ok())
            .map_or(0, u64::from_be_bytes)
    }

    /// Store one finalized block and everything derived from it, then move
    /// the cursor past it.
    ///
    /// A block without a transaction list is refused: the node pruned its
    /// body, and an index that passed over it would answer "no such
    /// transaction" for good. So is a block that does not follow the indexed
    /// one: the node is on another chain than the one this index holds, and
    /// one index over two chains would answer for neither.
    fn add_block(&self, height: u64, block: &serde_json::Value) -> Result<(), String> {
        let parent = height.checked_sub(1).and_then(|below| self.block(below));
        if let Some(indexed) = parent.as_ref().and_then(|b| b.get("hash")?.as_str()) {
            let named = block.get("parentHash").and_then(|h| h.as_str());
            if named.map(normalize) != Some(normalize(indexed)) {
                return Err(format!(
                    "block {height} of the node does not follow the indexed block {indexed}: \
                     the node is on another chain; index it into an empty --db"
                ));
            }
        }
        let txs = block
            .get("transactions")
            .and_then(|t| t.as_array())
            .ok_or_else(|| {
                format!(
                    "the node holds no transactions for block {height}: \
                     index from a node that did not prune it"
                )
            })?;
        let store = |e: sled::Error| format!("index write: {e}");
        let key = height.to_be_bytes();
        if let Some(hash) = block.get("hash").and_then(|h| h.as_str()) {
            self.block_hashes
                .insert(normalize(hash).as_bytes(), &key)
                .map_err(store)?;
        }
        for (index, tx) in txs.iter().enumerate() {
            let Some(hash) = tx.get("hash").and_then(|h| h.as_str()).map(normalize) else {
                continue;
            };
            let record = serde_json::json!({
                "blockNumber": height,
                "index": index,
                "transaction": tx,
            });
            self.txs
                .insert(hash.as_bytes(), record.to_string().as_bytes())
                .map_err(store)?;
            let position = u32::try_from(index).unwrap_or(u32::MAX).to_be_bytes();
            for side in ["from", "to"] {
                if let Some(address) = tx.get(side).and_then(|a| a.as_str()).map(normalize) {
                    let mut k = address.into_bytes();
                    k.extend_from_slice(&key);
                    k.extend_from_slice(&position);
                    self.address_txs.insert(k, hash.as_bytes()).map_err(store)?;
                }
            }
        }
        if let Some(producer) = block
            .get("producer")
            .and_then(|p| p.as_str())
            .map(normalize)
        {
            let previous: serde_json::Value = self
                .producers
                .get(producer.as_bytes())
                .ok()
                .flatten()
                .and_then(|v| serde_json::from_slice(&v).ok())
                .unwrap_or_else(|| serde_json::json!({"blocks": 0, "first": height}));
            let blocks = previous
                .get("blocks")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let first = previous
                .get("first")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(height);
            // A crash before the cursor moved indexes this block again. Its
            // producer was counted then.
            let counted = previous
                .get("last")
                .and_then(serde_json::Value::as_u64)
                .is_some_and(|last| last >= height);
            if !counted {
                let record = serde_json::json!({
                    "blocks": blocks.saturating_add(1),
                    "first": first,
                    "last": height,
                });
                self.producers
                    .insert(producer.as_bytes(), record.to_string().as_bytes())
                    .map_err(store)?;
            }
        }
        self.blocks
            .insert(key, block.to_string().as_bytes())
            .map_err(store)?;
        self.db
            .insert(NEXT_HEIGHT, &height.saturating_add(1).to_be_bytes())
            .map_err(store)?;
        self.db.flush().map_err(store)?;
        Ok(())
    }

    fn block(&self, height: u64) -> Option<serde_json::Value> {
        let raw = self.blocks.get(height.to_be_bytes()).ok()??;
        serde_json::from_slice(&raw).ok()
    }

    fn block_by_hash(&self, hash: &str) -> Option<serde_json::Value> {
        let raw = self.block_hashes.get(normalize(hash).as_bytes()).ok()??;
        let height = u64::from_be_bytes(<[u8; 8]>::try_from(raw.as_ref()).ok()?);
        self.block(height)
    }

    fn latest_blocks(&self, limit: usize) -> Vec<serde_json::Value> {
        let newest = self.blocks.iter().rev().filter_map(Result::ok);
        page(newest.map(|(_, raw)| raw), limit)
    }

    fn tx(&self, hash: &str) -> Option<serde_json::Value> {
        let raw = self.txs.get(normalize(hash).as_bytes()).ok()??;
        serde_json::from_slice(&raw).ok()
    }

    /// The transactions of the address `key`, newest first, below the block
    /// height and the position in it `before` names. The position lets a page
    /// end inside a block without losing the rest of it.
    fn address_history(
        &self,
        key: &str,
        before: Option<(u64, u32)>,
        limit: usize,
    ) -> Vec<serde_json::Value> {
        let prefix = key.as_bytes().to_vec();
        let (height, position) = before.unwrap_or((u64::MAX, 0));
        let mut upper = prefix.clone();
        upper.extend_from_slice(&height.to_be_bytes());
        upper.extend_from_slice(&position.to_be_bytes());
        let newest = self
            .address_txs
            .range(prefix..upper)
            .rev()
            .filter_map(Result::ok);
        page(
            newest.filter_map(|(_, hash)| self.txs.get(&hash).ok().flatten()),
            limit,
        )
    }

    fn producers(&self) -> Vec<serde_json::Value> {
        self.producers
            .iter()
            .filter_map(std::result::Result::ok)
            .filter_map(|(address, raw)| {
                let mut record: serde_json::Value = serde_json::from_slice(&raw).ok()?;
                record["address"] =
                    serde_json::Value::String(format!("0x{}", String::from_utf8_lossy(&address)));
                Some(record)
            })
            .collect()
    }
}

/// Fetch every finalized block the index does not hold yet, in height order.
async fn follow_step(node: &Node, index: &Index) -> Result<u64, String> {
    tokio::time::sleep(FOLLOW_RPC_SPACING).await;
    let status = node.call("bud_getStatus", serde_json::json!([])).await?;
    let finalized = status
        .get("finalizedHeight")
        .and_then(quantity)
        .ok_or("bud_getStatus has no finalizedHeight")?;
    let mut next = index.next_height();
    let last = finalized.min(next.saturating_add(BLOCKS_PER_STEP - 1));
    while next <= last {
        tokio::time::sleep(FOLLOW_RPC_SPACING).await;
        let block = node
            .call("bud_getBlockByNumber", serde_json::json!([next]))
            .await?;
        if block.is_null() {
            return Err(format!("the node has no block {next}"));
        }
        index.add_block(next, &block)?;
        next = next.saturating_add(1);
    }
    Ok(finalized)
}

async fn follow(node: Arc<Node>, index: Arc<Index>) {
    loop {
        if let Err(e) = follow_step(&node, &index).await {
            eprintln!("budlum-indexer: follow: {e}");
        }
        tokio::time::sleep(FOLLOW_INTERVAL).await;
    }
}

fn json_response(status: StatusCode, body: &serde_json::Value) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body.to_string())));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    for (name, value) in [
        (hyper::header::CONTENT_TYPE, "application/json"),
        // A public read-only API: any origin may read it.
        (hyper::header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
    ] {
        if let Ok(value) = hyper::header::HeaderValue::from_str(value) {
            headers.insert(name, value);
        }
    }
    response
}

fn found(value: Option<serde_json::Value>) -> Response<Full<Bytes>> {
    value.map_or_else(
        || {
            json_response(
                StatusCode::NOT_FOUND,
                &serde_json::json!({"error": "not found"}),
            )
        },
        |v| json_response(StatusCode::OK, &v),
    )
}

/// One query parameter of `query`.
fn param<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find_map(|(k, v)| (k == name).then_some(v))
}

fn limit(query: &str) -> usize {
    param(query, "limit")
        .and_then(|v| v.parse::<usize>().ok())
        .map_or(20, |n| n.clamp(1, MAX_PAGE))
}

fn public_error(error: PublicCallError) -> Response<Full<Bytes>> {
    let (status, message) = match error {
        PublicCallError::Limited => (
            StatusCode::TOO_MANY_REQUESTS,
            "public node budget exhausted".to_string(),
        ),
        PublicCallError::Busy => (
            StatusCode::SERVICE_UNAVAILABLE,
            "public node requests are busy".to_string(),
        ),
        PublicCallError::Node(message) => {
            // The upstream text carries the node's URL, host, port and its own
            // diagnostics, and this body is served to anonymous callers under
            // `Access-Control-Allow-Origin: *`. It goes to the service log; the
            // caller gets the generic object the API document describes.
            eprintln!("budlum-indexer: public node call failed: {message}");
            (
                StatusCode::BAD_GATEWAY,
                "the node could not answer this request".to_string(),
            )
        }
    };
    json_response(status, &serde_json::json!({"error": message}))
}

/// Answer a current-state read from the node under the public RPC budget.
async fn from_node(node: &Node, method: &str, params: serde_json::Value) -> Response<Full<Bytes>> {
    match node.call_public(method, params).await {
        Ok(serde_json::Value::Null) => found(None),
        Ok(value) => json_response(StatusCode::OK, &value),
        Err(e) => public_error(e),
    }
}

/// Whether this path answers from the node rather than from the index, and so
/// spends the shared node budget.
fn node_backed(parts: &[&str]) -> bool {
    matches!(
        parts,
        ["v1", "status"]
            | ["v1", "domains"]
            | ["v1", "domains", _]
            | ["v1", "external-domains"]
            | ["v1", "global-headers", _]
            | ["v1", "bns", _]
    )
}

async fn route(
    node: &Node,
    index: &Index,
    clients: &PublicClients,
    client: Option<IpAddr>,
    path: &str,
    query: &str,
) -> Response<Full<Bytes>> {
    let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    // Charged before the node is touched: a caller at its own share gets the
    // same 429 the shared budget used to hand every other caller, and the
    // index-backed routes (which cost the node nothing) keep answering.
    if node_backed(parts.as_slice()) {
        let allowed = match client {
            Some(ip) => clients
                .rates
                .lock()
                .is_ok_and(|mut rates| rates.take_node(ip, clients.started.elapsed().as_secs())),
            None => false,
        };
        if !allowed {
            return public_error(PublicCallError::Limited);
        }
    }
    match parts.as_slice() {
        ["health"] => json_response(StatusCode::OK, &serde_json::json!({"ok": true})),
        ["v1", "status"] => {
            let node_status = match node
                .call_public("bud_getStatus", serde_json::json!([]))
                .await
            {
                Ok(status) => Some(status),
                Err(PublicCallError::Node(_)) => None,
                Err(error) => return public_error(error),
            };
            json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "indexedHeight": index.next_height().checked_sub(1),
                    "node": node_status,
                }),
            )
        }
        ["v1", "blocks"] => json_response(
            StatusCode::OK,
            &serde_json::Value::Array(index.latest_blocks(limit(query))),
        ),
        ["v1", "blocks", "hash", hash] => found(index.block_by_hash(hash)),
        ["v1", "blocks", height] => found(height.parse().ok().and_then(|h| index.block(h))),
        ["v1", "txs", hash] => found(index.tx(hash)),
        ["v1", "addresses", address, "txs"] => {
            let Some(key) = address_key(address) else {
                return found(None);
            };
            let before = param(query, "before")
                .and_then(|b| b.parse().ok())
                .map(|height| {
                    let position = param(query, "beforeIndex").and_then(|p| p.parse().ok());
                    (height, position.unwrap_or(0))
                });
            json_response(
                StatusCode::OK,
                &serde_json::Value::Array(index.address_history(&key, before, limit(query))),
            )
        }
        ["v1", "producers"] => {
            json_response(StatusCode::OK, &serde_json::Value::Array(index.producers()))
        }
        ["v1", "domains"] => {
            from_node(node, "bud_getConsensusDomains", serde_json::json!([])).await
        }
        ["v1", "domains", id] => match id.parse::<u32>() {
            Ok(id) => from_node(node, "bud_getDomainInfo", serde_json::json!([id])).await,
            Err(_) => found(None),
        },
        ["v1", "external-domains"] => {
            from_node(node, "bud_getExternalDomains", serde_json::json!([])).await
        }
        ["v1", "global-headers", height] => match height.parse::<u64>() {
            Ok(h) => from_node(node, "bud_getGlobalHeader", serde_json::json!([h])).await,
            Err(_) => found(None),
        },
        ["v1", "bns", name] => {
            from_node(node, "bud_bnsResolveFull", serde_json::json!([name])).await
        }
        ["v1", "manifests", _] => json_response(
            StatusCode::GONE,
            &serde_json::json!({
                "error": "legacy manifests are retired; no B.U.D. explorer object route is exposed yet"
            }),
        ),
        _ => json_response(
            StatusCode::NOT_FOUND,
            &serde_json::json!({"error": "unknown path; see docs/explorer-api.openapi.yaml"}),
        ),
    }
}

async fn handle(
    node: Arc<Node>,
    index: Arc<Index>,
    clients: Arc<PublicClients>,
    peer: SocketAddr,
    request: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, std::convert::Infallible> {
    if request.method() != Method::GET {
        return Ok(json_response(
            StatusCode::METHOD_NOT_ALLOWED,
            &serde_json::json!({"error": "the explorer API is read-only (GET)"}),
        ));
    }
    let path = request.uri().path().to_string();
    let query = request.uri().query().unwrap_or("").to_string();
    // `/health` stays exempt from both limits: it is the liveness probe, and a
    // probe that a busy caller can rate-limit is not a probe.
    let client = if path == "/health" {
        None
    } else {
        let ip = match clients.identity.client_ip(peer.ip(), request.headers()) {
            Ok(ip) => ip,
            Err(message) => {
                return Ok(json_response(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({"error": message}),
                ))
            }
        };
        let allowed = clients
            .rates
            .lock()
            .is_ok_and(|mut rates| rates.take(ip, clients.started.elapsed().as_secs()));
        if !allowed {
            return Ok(json_response(
                StatusCode::TOO_MANY_REQUESTS,
                &serde_json::json!({"error": "client rate limit reached"}),
            ));
        }
        Some(ip)
    };
    Ok(route(&node, &index, &clients, client, &path, &query).await)
}

async fn serve(cli: Cli) -> Result<(), String> {
    let identity = http_support::ClientIdentity::new(cli.allow_direct, cli.trusted_proxies)?;
    let clients = Arc::new(PublicClients {
        identity,
        started: Instant::now(),
        rates: Mutex::new(ClientRates::default()),
    });
    let http = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("HTTP client: {e}"))?;
    let node = Arc::new(Node {
        url: cli.rpc_url,
        http,
        started: Instant::now(),
        public_rate: Mutex::new(RateWindow::default()),
        public_slots: Semaphore::new(PUBLIC_NODE_CONCURRENCY),
    });
    let index = Arc::new(Index::open(&cli.db)?);
    tokio::spawn(follow(node.clone(), index.clone()));
    let listener = tokio::net::TcpListener::bind(&cli.listen)
        .await
        .map_err(|e| format!("cannot bind {}: {e}", cli.listen))?;
    eprintln!(
        "budlum-indexer: index at height {}, listening on {}",
        index.next_height(),
        cli.listen
    );
    let connections = clients.identity.connections();
    loop {
        let (stream, peer): (_, SocketAddr) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                eprintln!("budlum-indexer: accept failed: {e}");
                // Out of descriptors, accept fails at once: wait for one.
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(permit) = connections.try_acquire(peer.ip()) else {
            continue;
        };
        let (node, index, clients) = (node.clone(), index.clone(), clients.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let service = hyper::service::service_fn(move |request| {
                handle(node.clone(), index.clone(), clients.clone(), peer, request)
            });
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(http_support::HEADER_TIMEOUT)
                .max_buf_size(http_support::MAX_HEADER_BYTES)
                .keep_alive(false);
            let connection =
                builder.serve_connection(hyper_util::rt::TokioIo::new(stream), service);
            match tokio::time::timeout(http_support::CONNECTION_LIFETIME, connection).await {
                Ok(Err(e)) => eprintln!("budlum-indexer: connection from {peer} ended: {e}"),
                Err(_) => eprintln!("budlum-indexer: connection from {peer} timed out"),
                Ok(Ok(())) => {}
            }
        });
    }
}

fn main() -> ExitCode {
    budlum_core::crypto::tls::install_default_provider();
    let cli = Cli::parse();
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("budlum-indexer: runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(serve(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("budlum-indexer: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(height: u64, producer: &str, txs: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "number": format!("0x{height:x}"),
            "hash": format!("0x{:064x}", height + 1),
            "parentHash": format!("0x{height:064x}"),
            "producer": producer,
            "transactions": txs,
        })
    }

    /// One caller cannot spend the whole shared node budget.
    ///
    /// Two client addresses at their own request ceiling used to consume every
    /// node call the service makes, and every other caller got a 429 for as
    /// long as they kept going - at the sanctioned rate, anonymously, on a
    /// service published to the internet.
    #[test]
    fn a_caller_cannot_spend_the_whole_shared_node_budget() {
        assert_eq!(
            CLIENT_NODE_CALLS_PER_MINUTE * 8,
            PUBLIC_NODE_CALLS_PER_MINUTE,
            "eight callers at their own ceiling fill the shared budget exactly"
        );
        let mut rates = ClientRates::default();
        let first: IpAddr = "203.0.113.7".parse().expect("ip");
        let second: IpAddr = "203.0.113.8".parse().expect("ip");
        // Two callers at their request ceiling, all of it node-backed.
        for _ in 0..CLIENT_REQUESTS_PER_MINUTE {
            let _ = rates.take(first, 0);
            let _ = rates.take(second, 0);
        }
        let spent: usize = (0..CLIENT_REQUESTS_PER_MINUTE)
            .filter(|_| rates.take_node(first, 0))
            .count()
            + (0..CLIENT_REQUESTS_PER_MINUTE)
                .filter(|_| rates.take_node(second, 0))
                .count();
        assert_eq!(spent, 2 * CLIENT_NODE_CALLS_PER_MINUTE);
        assert!(
            spent < PUBLIC_NODE_CALLS_PER_MINUTE,
            "two callers cannot exhaust the shared budget"
        );
        // A third caller still reaches the node.
        let third: IpAddr = "203.0.113.9".parse().expect("ip");
        assert!(
            rates.take_node(third, 0),
            "the third caller's own share is intact"
        );
        // The window slides.
        assert!(rates.take_node(first, RATE_WINDOW_SECS));
    }

    /// Only the paths that answer from the node spend the node budget.
    #[test]
    fn the_node_budget_is_charged_only_to_node_backed_paths() {
        for parts in [
            vec!["v1", "status"],
            vec!["v1", "domains"],
            vec!["v1", "domains", "7"],
            vec!["v1", "external-domains"],
            vec!["v1", "global-headers", "12"],
            vec!["v1", "bns", "alice"],
        ] {
            assert!(node_backed(&parts), "{parts:?} answers from the node");
        }
        for parts in [
            vec!["health"],
            vec!["v1", "blocks"],
            vec!["v1", "blocks", "12"],
            vec!["v1", "txs", "abc"],
            vec!["v1", "addresses", "aa", "txs"],
            vec!["v1", "producers"],
            vec!["v1", "manifests", "abc"],
        ] {
            assert!(!node_backed(&parts), "{parts:?} must not call the node");
        }
    }

    #[test]
    fn a_block_is_indexed_by_height_hash_transaction_address_and_producer() {
        let dir = tempfile::tempdir().expect("temp dir");
        let index = Index::open(dir.path().to_str().expect("utf-8")).expect("opens");
        let alice = "aa".repeat(32);
        let bob = "bb".repeat(32);
        let tx = serde_json::json!({"hash": "0xT1", "from": alice, "to": bob});
        index
            .add_block(0, &block(0, "p1", serde_json::json!([])))
            .expect("indexes");
        index
            .add_block(1, &block(1, "p1", serde_json::json!([tx])))
            .expect("indexes");
        assert_eq!(index.next_height(), 2);
        assert!(index.block(1).is_some());
        assert!(index.block_by_hash(&format!("{:064x}", 2)).is_some());
        assert_eq!(index.tx("0xt1").expect("indexed")["blockNumber"], 1);
        let key = address_key(&format!("0x{bob}")).expect("an address");
        assert_eq!(index.address_history(&key, None, 10).len(), 1);
        assert_eq!(index.address_history(&alice, Some((1, 0)), 10).len(), 0);
        assert_eq!(index.address_history(&alice, Some((1, 1)), 10).len(), 1);
        let producers = index.producers();
        assert_eq!(producers.len(), 1);
        assert_eq!(producers[0]["blocks"], 2);
        assert_eq!(index.latest_blocks(1)[0]["number"], "0x1");
    }

    /// An address with more transactions in one block than a page holds sees
    /// each of them once, and part of an address is not an address.
    #[test]
    fn a_history_pages_through_a_block_without_losing_a_transaction() {
        let dir = tempfile::tempdir().expect("temp dir");
        let index = Index::open(dir.path().to_str().expect("utf-8")).expect("opens");
        let alice = "aa".repeat(32);
        let txs: Vec<serde_json::Value> = (0..5)
            .map(|i| serde_json::json!({"hash": format!("0x{i}"), "from": alice, "to": alice}))
            .collect();
        index
            .add_block(0, &block(0, "p1", serde_json::json!(txs)))
            .expect("indexes");
        let mut seen = Vec::new();
        let mut before = None;
        loop {
            let page = index.address_history(&alice, before, 2);
            let Some(last) = page.last() else { break };
            before = Some((
                last["blockNumber"].as_u64().expect("a height"),
                u32::try_from(last["index"].as_u64().expect("a position")).expect("fits"),
            ));
            seen.extend(page.iter().map(|tx| tx["index"].as_u64()));
        }
        assert_eq!(seen, [4u64, 3, 2, 1, 0].map(Some));
        assert_eq!(address_key("aa"), None);
        assert_eq!(address_key(&"zz".repeat(32)), None);
    }

    /// A page ends at its byte budget, and a block larger than the budget is
    /// still served.
    #[test]
    fn a_page_of_large_blocks_ends_at_its_byte_budget() {
        let dir = tempfile::tempdir().expect("temp dir");
        let index = Index::open(dir.path().to_str().expect("utf-8")).expect("opens");
        for height in 0..4 {
            let tx = serde_json::json!({
                "hash": format!("0xt{height}"),
                "signature": "ab".repeat(MAX_PAGE_BYTES / 5),
            });
            index
                .add_block(height, &block(height, "p1", serde_json::json!([tx])))
                .expect("indexes");
        }
        assert_eq!(index.latest_blocks(MAX_PAGE).len(), 2);
        let huge = serde_json::json!([{"hash": "0xt4", "signature": "ab".repeat(MAX_PAGE_BYTES)}]);
        index.add_block(4, &block(4, "p1", huge)).expect("indexes");
        assert_eq!(index.latest_blocks(MAX_PAGE).len(), 1);
    }

    /// An index kept over a network reset must not put two chains in one
    /// history.
    #[test]
    fn a_block_of_another_chain_is_not_indexed_over_this_one() {
        let dir = tempfile::tempdir().expect("temp dir");
        let index = Index::open(dir.path().to_str().expect("utf-8")).expect("opens");
        index
            .add_block(0, &block(0, "p1", serde_json::json!([])))
            .expect("indexes");
        let mut other = block(1, "p1", serde_json::json!([]));
        other["parentHash"] = serde_json::json!(format!("0x{}", "ee".repeat(32)));
        let refused = index.add_block(1, &other).expect_err("another chain");
        assert!(refused.contains("another chain"), "{refused}");
        assert_eq!(index.next_height(), 1);
        assert!(index
            .add_block(1, &block(1, "p1", serde_json::json!([])))
            .is_ok());
    }

    /// The cursor is the last write of a block. A crash before it indexes the
    /// block a second time, which must change nothing.
    #[test]
    fn a_block_indexed_twice_counts_once() {
        let dir = tempfile::tempdir().expect("temp dir");
        let index = Index::open(dir.path().to_str().expect("utf-8")).expect("opens");
        for height in [0, 1, 1] {
            index
                .add_block(height, &block(height, "p1", serde_json::json!([])))
                .expect("indexes");
        }
        assert_eq!(index.producers()[0]["blocks"], 2);
    }

    /// A pruned body is not an empty block: indexed as one, its transactions
    /// would be missing for good.
    #[test]
    fn a_block_without_a_transaction_list_is_refused() {
        let dir = tempfile::tempdir().expect("temp dir");
        let index = Index::open(dir.path().to_str().expect("utf-8")).expect("opens");
        let refused = index
            .add_block(0, &block(0, "p1", serde_json::Value::Null))
            .expect_err("no list");
        assert!(refused.contains("block 0"), "{refused}");
        assert_eq!(index.next_height(), 0, "the cursor waits");
        assert!(index.block(0).is_none());
    }

    #[tokio::test]
    async fn incomplete_headers_expire_and_release_a_connection_slot() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let slots = Arc::new(Semaphore::new(1));
        let permit = slots.clone().try_acquire_owned().unwrap();
        let server = tokio::spawn(async move {
            let _permit = permit;
            let (stream, _) = listener.accept().await.unwrap();
            let service = hyper::service::service_fn(|_: Request<Incoming>| async {
                Ok::<_, std::convert::Infallible>(json_response(
                    StatusCode::OK,
                    &serde_json::json!({"ok": true}),
                ))
            });
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(Duration::from_millis(30));
            let connection =
                builder.serve_connection(hyper_util::rt::TokioIo::new(stream), service);
            assert!(tokio::time::timeout(Duration::from_secs(2), connection)
                .await
                .unwrap()
                .is_err());
        });
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost")
            .await
            .unwrap();
        assert_eq!(slots.available_permits(), 0);
        server.await.unwrap();
        assert_eq!(slots.available_permits(), 1);
    }

    #[test]
    fn quantities_and_pages_are_read_defensively() {
        assert_eq!(quantity(&serde_json::json!("0x10")), Some(16));
        assert_eq!(quantity(&serde_json::json!(7)), Some(7));
        assert_eq!(quantity(&serde_json::json!("x")), None);
        assert_eq!(limit("limit=5000"), MAX_PAGE);
        assert_eq!(limit(""), 20);
        assert_eq!(param("a=1&before=9", "before"), Some("9"));
        let mut window = RateWindow::default();
        for _ in 0..PUBLIC_NODE_CALLS_PER_MINUTE {
            assert!(window.take(0, PUBLIC_NODE_CALLS_PER_MINUTE));
        }
        assert!(!window.take(59, PUBLIC_NODE_CALLS_PER_MINUTE));
        assert!(window.take(60, PUBLIC_NODE_CALLS_PER_MINUTE));
        let mut clients = ClientRates::default();
        let one: IpAddr = "203.0.113.1".parse().unwrap();
        let two: IpAddr = "203.0.113.2".parse().unwrap();
        for _ in 0..CLIENT_REQUESTS_PER_MINUTE {
            assert!(clients.take(one, 0));
        }
        assert!(!clients.take(one, 59));
        assert!(clients.take(two, 59));
        assert!(clients.take(one, 60));
    }

    #[test]
    fn ipv6_64_subnet_rotation_shares_client_and_node_budgets() {
        let mut clients = ClientRates::default();
        let v6_a: IpAddr = "2001:db8:cafe:42::1".parse().expect("v6 a");
        let v6_b: IpAddr = "2001:db8:cafe:42::9999".parse().expect("v6 b");
        for _ in 0..CLIENT_NODE_CALLS_PER_MINUTE {
            assert!(clients.take_node(v6_a, 10));
        }
        assert!(
            !clients.take_node(v6_b, 10),
            "rotating interface bits inside the same IPv6 /64 prefix must not bypass CLIENT_NODE_CALLS_PER_MINUTE"
        );
    }

    /// One site holds prefixes enough for the whole node budget and for every
    /// row of the table.
    #[test]
    fn one_ipv6_site_cannot_spend_the_services_budget() {
        let mut clients = ClientRates::default();
        let of = |site: u16, subnet: u16| {
            IpAddr::V6(std::net::Ipv6Addr::new(
                0x2001, 0xdb8, site, subnet, 0, 0, 0, 1,
            ))
        };
        let node = (0..1_000)
            .filter(|n| clients.take_node(of(0xcafe, *n), 10))
            .count();
        assert_eq!(node, PUBLIC_NODE_CALLS_PER_MINUTE / 2);
        let served = (0..20_000)
            .filter(|n| clients.take(of(0xcafe, *n), 10))
            .count();
        assert_eq!(served, CLIENT_REQUESTS_PER_MINUTE * SITE_REQUEST_FACTOR);
        assert!(clients.clients.len() < MAX_CLIENTS / 2);
        assert!(clients.take(of(0xbeef, 0), 10));
        assert!(clients.take_node(of(0xbeef, 0), 10));
    }
}
