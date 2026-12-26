//! `budlum-faucet`: testnet BUD for people who have none.
//!
//! The faucet holds one funded account (allocated in the testnet genesis)
//! and answers a request by sending an ordinary transfer from it, signed
//! under the account's policy (version 9: Ed25519, ML-DSA-87 and the
//! device's hash key together) and submitted through the node's public RPC. It
//! writes no state of its own into the chain: the transfer is a transaction
//! like any other, so every node applies it inside a block. That is the
//! difference from the development credit paths on `Blockchain`, which
//! credit outside consensus and refuse every chain id except devnet.
//!
//! # Limits
//!
//! Each request is checked against three limits before anything is signed
//!
//!
//! * one grant per recipient address per cooldown window,
//! * one grant per client IP per cooldown window,
//! * a daily cap on the total sent.
//!
//! The limits are persisted before submission. An unreadable or unwritable
//! state file stops the faucet rather than silently resetting its allowances.
//!
//! # Chains
//!
//! The faucet asks the node for its chain id at startup and refuses to run
//! unless it is the testnet or the devnet id. A faucet pointed at a mainnet
//! node by mistake stops before it signs anything.
//!
//! # Usage
//!
//! ```text
//! budlum-faucet keygen --out ./secrets/faucet.key
//! budlum-faucet serve --rpc-url http://127.0.0.1:18545 \
//!     --key-file ./secrets/faucet.key --state-file ./data/faucet-state.json \
//!     --listen 127.0.0.1:18600 --allow-direct
//! budlum-faucet request --url http://127.0.0.1:18600 --address 0x<64 hex digits>
//! ```
//!
//! The key file is a wallet key file sealed with a password, which comes
//! from `--password-file` or `BUD_WALLET_PASSWORD`, never from the command
//! line. `keygen` creates it owner-only. The file also holds the device's
//! leaf counter: every grant records its leaf there before it is signed, so
//! a restart never signs twice with one leaf. A device signs 1024 grants;
//! before its hash key is spent the faucet lists the next device of the
//! account and moves the key file to it (`wallet::handover`). Back the key
//! file up after `keygen` for its entropy, never to put an older copy back.
//!
//! A signed grant stays in the state file until the chain counted its nonce,
//! and is sent again meanwhile: a lost answer or a node that restarted costs
//! no grant and does not stop the faucet.

use budlum_core::core::address::Address;
use budlum_core::core::chain_config::Network;
use budlum_core::core::transaction::{Transaction, TransactionType};
use budlum_core::wallet::handover::{ListedDevices, ServiceKey};
use clap::{Parser, Subcommand};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::{Method, Request, Response, StatusCode};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, Semaphore};

#[path = "support/faucet_client.rs"]
mod faucet_client;
#[path = "support/http.rs"]
mod http_support;
use faucet_client::{meets_difficulty, parse_address, pow_hash, request_funds, DEFAULT_AMOUNT_BUD};

/// TESTNET-DEFAULT: one grant per address and per IP every 24 hours.
const DEFAULT_COOLDOWN_SECS: u64 = 24 * 60 * 60;
/// TESTNET-DEFAULT: at most 100000 BUD per UTC day.
const DEFAULT_DAILY_CAP_BUD: u64 = 100_000;
/// Largest request body read. A request carries one address.
const MAX_REQUEST_BYTES: usize = 1024;
/// A body that stops arriving cannot occupy a connection indefinitely.
const BODY_TIMEOUT: Duration = Duration::from_secs(10);
/// Most rows each cooldown table keeps. Rows older than the cooldown are
/// dropped first; at the ceiling new requests are refused rather than
/// letting the table grow without bound.
/// One caller may make this many requests per window whether or not they are
/// granted: the address and IP cooldowns alone let a client with fresh
/// addresses and a source range spend the whole daily allowance in one burst.
const CLIENT_REQUESTS_PER_WINDOW: u32 = 10;
const REQUEST_WINDOW_SECS: u64 = 60;
const MAX_TRACKED_KEYS: usize = 200_000;
const SECONDS_PER_DAY: u64 = 24 * 60 * 60;
const CHALLENGE_LIFETIME_SECS: u64 = 120;
/// Signed transactions that may wait for the chain at once. New requests are
/// refused above it: the node or the faucet's balance needs the operator.
const MAX_WAITING: usize = 16;
/// How often the faucet looks at its waiting transactions and its device.
const UPKEEP_EVERY: Duration = Duration::from_secs(15);
/// How long a transaction may wait before it is sent again.
const SEND_AGAIN_AFTER_SECS: u64 = 60;

#[derive(Parser, Debug)]
#[command(name = "budlum-faucet", about = "Testnet BUD faucet")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Create a new faucet key file and print its address.
    Keygen {
        /// Where to write the key file. An existing file is never overwritten.
        #[arg(long)]
        out: String,
        /// A file holding the key file's password; else `BUD_WALLET_PASSWORD`.
        #[arg(long)]
        password_file: Option<PathBuf>,
    },
    /// Request testnet funds after solving the faucet's work challenge.
    Request {
        /// Faucet base URL (HTTPS except loopback development hosts).
        #[arg(long)]
        url: String,
        /// Externally owned 32-byte recipient address.
        #[arg(long)]
        address: String,
    },
    /// Serve faucet requests.
    Serve {
        /// The node's public JSON-RPC endpoint.
        #[arg(long, default_value = "http://127.0.0.1:18545")]
        rpc_url: String,
        /// The faucet key file written by `keygen`.
        #[arg(long)]
        key_file: String,
        /// A file holding the key file's password; else `BUD_WALLET_PASSWORD`.
        #[arg(long)]
        password_file: Option<PathBuf>,
        /// Persistent allowances; keep on durable storage, never delete on restart.
        #[arg(long)]
        state_file: PathBuf,
        /// Go on with a state file that is lost or older than the chain. What
        /// it forgot counts as today's whole daily cap, so grants start again
        /// after 00:00 UTC.
        #[arg(long)]
        after_restore: bool,
        /// Address the faucet's HTTP endpoint binds.
        #[arg(long, default_value = "127.0.0.1:18600")]
        listen: String,
        /// BUD sent per request (whole BUD).
        #[arg(long, default_value_t = DEFAULT_AMOUNT_BUD)]
        amount_bud: u64,
        /// Seconds between two grants to one address or one IP.
        #[arg(long, default_value_t = DEFAULT_COOLDOWN_SECS)]
        cooldown_secs: u64,
        /// Total BUD sent per UTC day.
        #[arg(long, default_value_t = DEFAULT_DAILY_CAP_BUD)]
        daily_cap_bud: u64,
        /// Serve only these reverse proxies and trust their X-Forwarded-For. Repeatable.
        #[arg(long = "trusted-proxy")]
        trusted_proxies: Vec<IpAddr>,
        /// Serve direct clients; ignore every X-Forwarded-For header.
        #[arg(long)]
        allow_direct: bool,
    },
}

/// The limits one faucet enforces, in atoms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Policy {
    amount: u64,
    cooldown_secs: u64,
    daily_cap: u64,
}

impl Policy {
    fn from_bud(amount_bud: u64, cooldown_secs: u64, daily_cap_bud: u64) -> Result<Self, String> {
        let amount = amount_bud
            .checked_mul(budlum_core::tokenomics::BUD_UNIT)
            .ok_or("--amount-bud overflows")?;
        let daily_cap = daily_cap_bud
            .checked_mul(budlum_core::tokenomics::BUD_UNIT)
            .ok_or("--daily-cap-bud overflows")?;
        if amount == 0 {
            return Err("--amount-bud must be at least 1".into());
        }
        if daily_cap < amount {
            return Err("--daily-cap-bud is below one grant".into());
        }
        Ok(Self {
            amount,
            cooldown_secs,
            daily_cap,
        })
    }
}

/// Why a request was refused before anything was signed.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Refusal {
    AddressCooldown { retry_after: u64 },
    IpCooldown { retry_after: u64 },
    DailyCap,
    Busy,
}

impl Refusal {
    fn message(&self) -> String {
        match self {
            Self::AddressCooldown { retry_after } => {
                format!("this address was funded recently; retry in {retry_after} s")
            }
            Self::IpCooldown { retry_after } => {
                format!("a request from this IP was funded recently; retry in {retry_after} s")
            }
            Self::DailyCap => "the faucet's daily cap is reached; retry after 00:00 UTC".into(),
            Self::Busy => "the faucet is tracking too many requests; retry later".into(),
        }
    }
}

/// The cooldown and cap bookkeeping, separate from I/O so it can be tested.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
struct Ledger {
    by_address: BTreeMap<Address, u64>,
    #[serde(with = "budlum_core::core::map_keys")]
    by_ip: BTreeMap<IpAddr, u64>,
    day: u64,
    sent_today: u64,
    #[serde(default)]
    grants_total: u64,
}

impl Ledger {
    /// Refuse the request if a limit stands in the way; change nothing.
    ///
    /// The IP cooldown is per site ([`budlum_core::rpc::site_bucket_key`]): a
    /// free IPv6 tunnel holds 65,536 `/64`s, enough for the whole daily cap.
    fn check(
        &mut self,
        policy: &Policy,
        to: &Address,
        ip: IpAddr,
        now: u64,
    ) -> Result<(), Refusal> {
        let quota_ip = budlum_core::rpc::site_bucket_key(ip);
        self.roll_day(now);
        self.forget_expired(policy, now);
        if let Some(last) = self.by_address.get(to) {
            let open_at = last.saturating_add(policy.cooldown_secs);
            if now < open_at {
                return Err(Refusal::AddressCooldown {
                    retry_after: open_at - now,
                });
            }
        }
        if let Some(last) = self.by_ip.get(&quota_ip) {
            let open_at = last.saturating_add(policy.cooldown_secs);
            if now < open_at {
                return Err(Refusal::IpCooldown {
                    retry_after: open_at - now,
                });
            }
        }
        if self.sent_today.saturating_add(policy.amount) > policy.daily_cap {
            return Err(Refusal::DailyCap);
        }
        if self.by_address.len() >= MAX_TRACKED_KEYS || self.by_ip.len() >= MAX_TRACKED_KEYS {
            return Err(Refusal::Busy);
        }
        Ok(())
    }

    /// Reserve an allowance before submission, even if the RPC response is lost.
    fn record(&mut self, policy: &Policy, to: Address, ip: IpAddr, now: u64) {
        let quota_ip = budlum_core::rpc::site_bucket_key(ip);
        self.roll_day(now);
        self.by_address.insert(to, now);
        self.by_ip.insert(quota_ip, now);
        self.sent_today = self.sent_today.saturating_add(policy.amount);
    }

    fn roll_day(&mut self, now: u64) {
        let day = now / SECONDS_PER_DAY;
        if day > self.day {
            self.day = day;
            self.sent_today = 0;
        }
    }

    fn forget_expired(&mut self, policy: &Policy, now: u64) {
        let live = |last: &u64| last.saturating_add(policy.cooldown_secs) > now;
        self.by_address.retain(|_, last| live(last));
        self.by_ip.retain(|_, last| live(last));
    }
}

/// Each reservation is durable before the node sees a signed transaction.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct StoredState {
    version: u8,
    chain_id: u64,
    faucet_address: Address,
    ledger: Ledger,
    next_nonce: u64,
    /// The signed transactions the chain has not counted yet, by nonce.
    #[serde(default)]
    waiting: BTreeMap<u64, Waiting>,
}

/// A signed transaction and when it was last sent.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct Waiting {
    tx: Transaction,
    sent_at: u64,
}

impl StoredState {
    fn lock(path: &Path) -> Result<std::fs::File, String> {
        let lock_path = path.with_extension("lock");
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let lock = options
            .open(&lock_path)
            .map_err(|e| format!("cannot open faucet lock {}: {e}", lock_path.display()))?;
        lock.try_lock().map_err(|e| {
            format!(
                "faucet state is already in use ({}): {e}",
                lock_path.display()
            )
        })?;
        Ok(lock)
    }

    fn new(chain_id: u64, faucet_address: Address) -> Self {
        Self {
            version: 1,
            chain_id,
            faucet_address,
            ledger: Ledger::default(),
            next_nonce: 0,
            waiting: BTreeMap::new(),
        }
    }

    /// Go on from `chain_nonce` with a state that does not know every
    /// transaction the chain counted. Today's cap counts as spent.
    fn after_restore(&mut self, policy: &Policy, chain_nonce: u64, now: u64) {
        self.next_nonce = chain_nonce;
        self.waiting.clear();
        self.ledger.day = now / SECONDS_PER_DAY;
        self.ledger.sent_today = policy.daily_cap;
    }

    fn load(
        path: &Path,
        chain_id: u64,
        faucet_address: Address,
        chain_nonce: u64,
    ) -> Result<Self, String> {
        match std::fs::read(path) {
            Ok(bytes) => {
                let state: Self = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("invalid faucet state {}: {e}", path.display()))?;
                if state.version != 1
                    || state.chain_id != chain_id
                    || state.faucet_address != faucet_address
                {
                    return Err("faucet state belongs to another version, chain or key".into());
                }
                Ok(state)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if chain_nonce != 0 {
                    return Err("faucet state is missing for an account with previous transactions; restore the original state, or pass --after-restore to go on tomorrow with fresh limits".into());
                }
                let state = Self::new(chain_id, faucet_address);
                state.save(path)?;
                Ok(state)
            }
            Err(e) => Err(format!("cannot read faucet state {}: {e}", path.display())),
        }
    }

    /// Forget the transactions the chain counted up to `chain_nonce`.
    ///
    /// # Errors
    ///
    /// A nonce this state does not explain: a transaction the faucet did not
    /// sign, or one that is missing from the state file.
    fn confirm(&mut self, chain_nonce: u64) -> Result<(), String> {
        self.waiting.retain(|nonce, _| *nonce >= chain_nonce);
        let known = u64::try_from(self.waiting.len()).unwrap_or(u64::MAX);
        if self.next_nonce.checked_sub(chain_nonce) != Some(known) {
            return Err(format!(
                "the chain counts {chain_nonce} transactions of the faucet account, the faucet signed {} and holds {known} of them unconfirmed; use the newest state file and no other program with the funding key, or pass --after-restore",
                self.next_nonce
            ));
        }
        Ok(())
    }

    /// The transactions to send again at `now`.
    fn overdue(&self, now: u64) -> Vec<u64> {
        self.waiting
            .iter()
            .filter(|(_, waiting)| now.saturating_sub(waiting.sent_at) >= SEND_AGAIN_AFTER_SECS)
            .map(|(nonce, _)| *nonce)
            .collect()
    }

    fn save(&self, path: &Path) -> Result<(), String> {
        use std::io::Write as _;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let bytes = serde_json::to_vec(self).map_err(|e| format!("encode faucet state: {e}"))?;
        // A fresh name per write avoids following an attacker-supplied symlink.
        let mut suffix = [0u8; 8];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut suffix);
        let temporary = parent.join(format!(".faucet-{}.tmp", hex::encode(suffix)));
        let write = (|| -> Result<(), std::io::Error> {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600);
            }
            let mut file = options.open(&temporary)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            std::fs::rename(&temporary, path)?;
            std::fs::File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if write.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        write.map_err(|e| format!("cannot persist faucet state {}: {e}", path.display()))
    }
}

/// The two chains a faucet may serve.
fn faucet_allowed_on(chain_id: u64) -> bool {
    chain_id == Network::Testnet.chain_id().value()
        || chain_id == Network::Devnet.chain_id().value()
}

/// The `address` field of a request body.
fn parse_request(body: &[u8]) -> Result<Address, String> {
    let value: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| format!("request is not JSON: {e}"))?;
    let raw = value
        .get("address")
        .and_then(serde_json::Value::as_str)
        .ok_or("request needs an \"address\" string")?;
    parse_address(raw)
}

#[derive(Clone)]
struct Challenge {
    address: Address,
    token: [u8; 16],
    expires_at: u64,
    difficulty_bits: u8,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Read a node RPC answer that is a decimal or `0x` hex number.
fn rpc_u64(value: &serde_json::Value, field: &str) -> Result<u64, String> {
    let text = value
        .as_str()
        .ok_or_else(|| format!("{field} did not return a string"))?;
    match text.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).map_err(|e| format!("{field}: {e}")),
        None => text.parse().map_err(|e| format!("{field}: {e}")),
    }
}

struct Node {
    url: String,
    http: reqwest::Client,
    /// The operator key, when the node this faucet funds from runs with the RPC
    /// gate on - which is its default. Read once from the file named by
    /// `BUDLUM_RPC_API_KEY_FILE`; the environment carries a path, never the
    /// secret (RT-002: without this header every call to an `auth_required`
    /// node answered `401 Unauthorized`).
    api_key: Option<String>,
}

impl Node {
    async fn call(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let body =
            serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let mut request = self.http.post(&self.url).json(&body);
        if let Some(key) = self.api_key.as_deref() {
            request = request.header("x-api-key", key);
        }
        let response = request
            .send()
            .await
            .map_err(|e| format!("{method}: node unreachable: {e}"))?;
        // An unauthorised answer carries no JSON-RPC error object, so name the
        // cause here instead of reporting "answer is not JSON".
        let status = response.status();
        if matches!(status.as_u16(), 401 | 403) {
            return Err(format!(
                "{method}: node refused the call with HTTP {status}: it requires the operator \
                 key; point {} at a 0600 file holding it",
                budlum_core::rpc::client_auth::API_KEY_FILE_ENV
            ));
        }
        const MAX_NODE_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
        if response
            .content_length()
            .is_some_and(|len| len > MAX_NODE_RESPONSE_BYTES as u64)
        {
            return Err(format!(
                "{method}: node response exceeds {MAX_NODE_RESPONSE_BYTES}-byte limit"
            ));
        }
        let mut response = response;
        let mut raw = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| format!("{method}: failed reading node response: {e}"))?
        {
            if raw.len().saturating_add(chunk.len()) > MAX_NODE_RESPONSE_BYTES {
                return Err(format!(
                    "{method}: node response exceeds {MAX_NODE_RESPONSE_BYTES}-byte limit"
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

struct Faucet {
    node: Node,
    /// Locked after `state`, never before it.
    key: Mutex<ServiceKey>,
    address: Address,
    chain_id: u64,
    policy: Policy,
    identity: http_support::ClientIdentity,
    /// Do not queue an unbounded number of grants behind the nonce lock.
    grant_slots: Arc<Semaphore>,
    /// Per-client request arrivals, charged before a request may queue for a
    /// grant so one caller cannot hold the permit or spend the daily cap.
    request_window: Mutex<BTreeMap<IpAddr, (u64, u32)>>,
    /// At most one expiring challenge per peer; never persisted or reused.
    challenges: Mutex<BTreeMap<IpAddr, Challenge>>,
    /// The ledger and nonce are locked together to serialize grants.
    state: Mutex<StoredState>,
    state_file: PathBuf,
    /// Hold an exclusive process lock across the entire serving lifetime.
    _state_lock: std::fs::File,
}

impl Faucet {
    async fn limit_requests(&self, ip: IpAddr, now: u64) -> Result<(), String> {
        let ip = budlum_core::rpc::site_bucket_key(ip);
        let mut window = self.request_window.lock().await;
        if window.len() >= MAX_TRACKED_KEYS {
            window.retain(|_, (start, _)| now.saturating_sub(*start) < REQUEST_WINDOW_SECS);
        }
        if window.len() >= MAX_TRACKED_KEYS && !window.contains_key(&ip) {
            return Err("faucet rate-limit table full; retry in a minute".into());
        }
        let entry = window.entry(ip).or_insert((now, 0));
        if now.saturating_sub(entry.0) >= REQUEST_WINDOW_SECS {
            *entry = (now, 0);
        }
        if entry.1 >= CLIENT_REQUESTS_PER_WINDOW {
            return Err("too many faucet requests from this client; retry in a minute".into());
        }
        entry.1 += 1;
        Ok(())
    }

    async fn issue_challenge(
        &self,
        ip: IpAddr,
        address: Address,
        now: u64,
    ) -> Result<serde_json::Value, String> {
        let state = self.state.lock().await;
        let grants = if state.ledger.day == now / SECONDS_PER_DAY {
            state.ledger.sent_today / self.policy.amount
        } else {
            0
        };
        let difficulty_bits = (12 + (grants / 100).min(8)) as u8;
        drop(state);
        let mut token = [0u8; 16];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut token);
        let expires_at = now.saturating_add(CHALLENGE_LIFETIME_SECS);
        let mut challenges = self.challenges.lock().await;
        if challenges.len() >= MAX_TRACKED_KEYS {
            challenges.retain(|_, challenge| challenge.expires_at > now);
        }
        if challenges.len() >= MAX_TRACKED_KEYS && !challenges.contains_key(&ip) {
            return Err("challenge capacity reached; retry later".into());
        }
        challenges.insert(
            ip,
            Challenge {
                address,
                token,
                expires_at,
                difficulty_bits,
            },
        );
        Ok(serde_json::json!({
            "challenge": hex::encode(token),
            "difficulty_bits": difficulty_bits,
            "expires_at": expires_at,
            "chain_id": self.chain_id,
        }))
    }

    async fn verify_challenge(
        &self,
        ip: IpAddr,
        to: Address,
        value: &serde_json::Value,
        now: u64,
    ) -> Result<(), String> {
        let challenge = value
            .get("challenge")
            .and_then(|v| v.as_str())
            .ok_or("request needs a challenge string")?;
        let nonce = value
            .get("nonce")
            .and_then(serde_json::Value::as_u64)
            .ok_or("request needs an unsigned nonce")?;
        let mut challenges = self.challenges.lock().await;
        // Take before checking: one challenge yields at most one submission,
        // including when a client retries after an ambiguous node response.
        let issued = challenges
            .remove(&ip)
            .ok_or("request a fresh work challenge")?;
        if now >= issued.expires_at
            || issued.address != to
            || challenge != hex::encode(issued.token)
            || !meets_difficulty(
                &pow_hash(self.chain_id, &issued.token, &to, nonce),
                issued.difficulty_bits,
            )
        {
            return Err("invalid or expired work challenge".into());
        }
        Ok(())
    }

    async fn grant(
        &self,
        to: Address,
        ip: IpAddr,
    ) -> Result<serde_json::Value, (StatusCode, String)> {
        let now = unix_now();
        let mut state = self.state.lock().await;
        let chain_nonce = self
            .chain_nonce()
            .await
            .map_err(|e| upstream_failure("bud_getNonce", &e))?;
        state.confirm(chain_nonce).map_err(|e| {
            eprintln!("budlum-faucet: {e}");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "the faucet's record does not match the chain".to_string(),
            )
        })?;
        if state.waiting.len() >= MAX_WAITING {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                "earlier grants still wait for the chain; retry later".into(),
            ));
        }
        state
            .ledger
            .check(&self.policy, &to, ip, now)
            .map_err(|refusal| (StatusCode::TOO_MANY_REQUESTS, refusal.message()))?;
        let mut tx = Transaction::new_with_chain_id(
            self.address,
            to,
            self.policy.amount,
            0,
            state.next_nonce,
            Vec::new(),
            self.chain_id,
            TransactionType::Transfer,
        );
        let fee = self
            .fee_of(&tx)
            .await
            .map_err(|e| upstream_failure("bud_estimateGas", &e))?;
        tx.fee = fee;
        tx.max_fee = fee;
        // The key file records the leaf before the signature exists, so a
        // refusal here (an unwritable key file) sends nothing and charges
        // nothing.
        self.key.lock().await.sign(&mut tx).map_err(|e| {
            eprintln!("budlum-faucet: signing refused: {e}");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "the faucet cannot sign: its key file is not writable or its device key is spent"
                    .to_string(),
            )
        })?;
        let nonce = tx.nonce;
        let hash = tx.hash.clone();
        // The allowance, the nonce and the signed transfer are on disk before
        // the node sees it. Whatever happens to the answer, this recipient's
        // transfer is the only one that ever carries the nonce.
        let before = state.ledger.clone();
        state.ledger.record(&self.policy, to, ip, now);
        if let Err(e) = self.note(&mut state, tx.clone(), now) {
            state.ledger = before;
            eprintln!("budlum-faucet: {e}");
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                "faucet state is not writable".into(),
            ));
        }
        self.send(&tx).await.map_err(|e| {
            // The upstream text can carry the node's URL and diagnostics, and
            // this body is served to anonymous callers.
            eprintln!("budlum-faucet: grant {hash} waits: {e}");
            (
                StatusCode::BAD_GATEWAY,
                format!("the node has not acknowledged the grant yet; the faucet sends {hash} again until the chain has it"),
            )
        })?;
        state.ledger.grants_total = state.ledger.grants_total.saturating_add(1);
        // What the last write holds already keeps every limit; only the
        // counter of acknowledged grants would be behind.
        if let Err(e) = state.save(&self.state_file) {
            eprintln!("budlum-faucet: {e}");
        }
        Ok(serde_json::json!({
            "to": format!("0x{}", to.to_hex()),
            "amount_atoms": self.policy.amount,
            "fee_atoms": fee,
            "nonce": nonce,
            "tx_hash": format!("0x{hash}"),
        }))
    }

    async fn chain_nonce(&self) -> Result<u64, String> {
        let answer = self
            .node
            .call("bud_getNonce", serde_json::json!([self.address.to_hex()]))
            .await?;
        rpc_u64(&answer, "bud_getNonce")
    }

    async fn fee_of(&self, tx: &Transaction) -> Result<u64, String> {
        let answer = self
            .node
            .call("bud_estimateGas", serde_json::json!([tx]))
            .await?;
        rpc_u64(&answer, "bud_estimateGas")
    }

    async fn send(&self, tx: &Transaction) -> Result<(), String> {
        self.node
            .call("bud_sendRawTransaction", serde_json::json!([tx]))
            .await
            .map(|_| ())
    }

    /// Write the signed `tx` into the state file as the account's next
    /// transaction. On a failed write the state is as it was.
    fn note(&self, state: &mut StoredState, tx: Transaction, now: u64) -> Result<(), String> {
        let nonce = tx.nonce;
        let next = nonce.checked_add(1).ok_or("nonce overflow")?;
        state.waiting.insert(nonce, Waiting { tx, sent_at: now });
        state.next_nonce = next;
        state.save(&self.state_file).inspect_err(|_| {
            state.waiting.remove(&nonce);
            state.next_nonce = nonce;
        })
    }

    /// Send what still waits again and take the device's handover on.
    async fn upkeep(&self, now: u64) -> Result<(), String> {
        let mut state = self.state.lock().await;
        state.confirm(self.chain_nonce().await?)?;
        self.send_again(&mut state, now).await?;
        self.hand_over(&mut state, now).await
    }

    /// Send every overdue transaction again, unchanged as long as its fee
    /// pays. Once the fee rose, that transaction and the ones after it are
    /// signed again: the chain takes a device's leaves in rising order only.
    async fn send_again(&self, state: &mut StoredState, now: u64) -> Result<(), String> {
        let mut dearer = false;
        for nonce in state.overdue(now) {
            let Some(waiting) = state.waiting.get(&nonce) else {
                continue;
            };
            let mut tx = waiting.tx.clone();
            let fee = self.fee_of(&tx).await?;
            dearer |= fee > tx.fee;
            if dearer {
                tx.fee = fee.max(tx.fee.saturating_add(1));
                tx.max_fee = tx.fee;
                self.key.lock().await.sign(&mut tx)?;
            }
            state.waiting.insert(
                nonce,
                Waiting {
                    tx: tx.clone(),
                    sent_at: now,
                },
            );
            state.save(&self.state_file)?;
            // The node refuses a transaction it still holds. Any other
            // refusal comes back at the next round.
            if let Err(e) = self.send(&tx).await {
                eprintln!("budlum-faucet: {} (nonce {nonce}) waits: {e}", tx.hash);
            }
        }
        Ok(())
    }

    /// Send the policy change the device's handover needs next, if any.
    async fn hand_over(&self, state: &mut StoredState, now: u64) -> Result<(), String> {
        let mut key = self.key.lock().await;
        if !key.handover_due()? || state.waiting.len() >= MAX_WAITING {
            return Ok(());
        }
        let policy = self
            .node
            .call(
                "bud_getAuthPolicy",
                serde_json::json!([format!("0x{}", self.address.to_hex())]),
            )
            .await?;
        let Some(change) = key.handover(&ListedDevices::from_json(&policy)?, self.chain_id)? else {
            return Ok(());
        };
        let mut tx = Transaction::new_with_chain_id(
            self.address,
            Address::zero(),
            0,
            0,
            state.next_nonce,
            Vec::new(),
            self.chain_id,
            change,
        );
        tx.fee = self.fee_of(&tx).await?;
        tx.max_fee = tx.fee;
        key.sign(&mut tx)?;
        drop(key);
        self.note(state, tx.clone(), now)?;
        eprintln!(
            "budlum-faucet: the device key is nearly spent; its handover goes on with {}",
            tx.hash
        );
        self.send(&tx).await
    }

    async fn health(&self) -> serde_json::Value {
        let state = self.state.lock().await;
        serde_json::json!({
            "chain_id": self.chain_id,
            "faucet_address": format!("0x{}", self.address.to_hex()),
            "amount_atoms": self.policy.amount,
            "cooldown_secs": self.policy.cooldown_secs,
            "daily_cap_atoms": self.policy.daily_cap,
            "sent_today_atoms": state.ledger.sent_today,
            "waiting_transactions": state.waiting.len(),
            "accepting_requests": state.waiting.len() < MAX_WAITING,
        })
    }

    async fn metrics(&self) -> String {
        let state = self.state.lock().await;
        format_faucet_metrics(state.ledger.grants_total)
    }
}

fn format_faucet_metrics(total: u64) -> String {
    format!(
        "# HELP budlum_faucet_grants_total Acknowledged signed transfers.\n\
         # TYPE budlum_faucet_grants_total counter\n\
         budlum_faucet_grants_total {total}\n"
    )
}

fn json_response(status: StatusCode, body: &serde_json::Value) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body.to_string())));
    *response.status_mut() = status;
    if let Ok(value) = hyper::header::HeaderValue::from_str("application/json") {
        response
            .headers_mut()
            .insert(hyper::header::CONTENT_TYPE, value);
    }
    response
}

/// A caller-facing refusal for a failed node call: the detail is logged, the
/// body is the generic one the faucet's contract documents.
///
/// The upstream text is not a public interface. It carries the node's URL,
/// host and port and its own diagnostics, and anyone can read the response.
fn upstream_failure(method: &str, error: &str) -> (StatusCode, String) {
    eprintln!("budlum-faucet: {method} failed: {error}");
    (
        StatusCode::BAD_GATEWAY,
        "the node could not answer this request".to_string(),
    )
}

fn error_response(status: StatusCode, message: &str) -> Response<Full<Bytes>> {
    json_response(status, &serde_json::json!({ "error": message }))
}

async fn read_request_body(body: Incoming, deadline: Duration) -> Result<Bytes, StatusCode> {
    match tokio::time::timeout(deadline, Limited::new(body, MAX_REQUEST_BYTES).collect()).await {
        Ok(Ok(collected)) => Ok(collected.to_bytes()),
        Ok(Err(_)) => Err(StatusCode::PAYLOAD_TOO_LARGE),
        Err(_) => Err(StatusCode::REQUEST_TIMEOUT),
    }
}

async fn handle(
    faucet: Arc<Faucet>,
    peer: SocketAddr,
    request: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, std::convert::Infallible> {
    let path = request.uri().path().to_string();
    let method = request.method().clone();
    if method == Method::GET && path == "/health" {
        return Ok(json_response(StatusCode::OK, &faucet.health().await));
    }
    if method == Method::GET && path == "/metrics" {
        let mut response = Response::new(Full::new(Bytes::from(faucet.metrics().await)));
        response.headers_mut().insert(
            hyper::header::CONTENT_TYPE,
            hyper::header::HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        );
        return Ok(response);
    }
    if (method != Method::POST || path != "/request")
        && (method != Method::GET || path != "/challenge")
    {
        return Ok(error_response(
            StatusCode::NOT_FOUND,
            "GET /challenge or POST /request",
        ));
    }
    let ip = match faucet.identity.client_ip(peer.ip(), request.headers()) {
        Ok(ip) => ip,
        Err(message) => return Ok(error_response(StatusCode::BAD_REQUEST, message)),
    };
    let now = unix_now();
    if let Err(message) = faucet.limit_requests(ip, now).await {
        return Ok(error_response(StatusCode::TOO_MANY_REQUESTS, &message));
    }
    if method == Method::GET {
        let raw = request
            .uri()
            .query()
            .and_then(|query| query.strip_prefix("address="))
            .filter(|address| !address.contains('&'));
        let to = match raw
            .ok_or_else(|| "challenge needs an address".to_string())
            .and_then(parse_address)
        {
            Ok(to) => to,
            Err(e) => return Ok(error_response(StatusCode::BAD_REQUEST, &e)),
        };
        return Ok(match faucet.issue_challenge(ip, to, now).await {
            Ok(challenge) => json_response(StatusCode::OK, &challenge),
            Err(e) => error_response(StatusCode::TOO_MANY_REQUESTS, &e),
        });
    }
    let body = match read_request_body(request.into_body(), BODY_TIMEOUT).await {
        Ok(body) => body,
        Err(status) => {
            return Ok(error_response(
                status,
                "request body is too large or timed out",
            ))
        }
    };
    let to = match parse_request(&body) {
        Ok(to) => to,
        Err(e) => return Ok(error_response(StatusCode::BAD_REQUEST, &e)),
    };
    let value: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return Ok(error_response(
                StatusCode::BAD_REQUEST,
                "invalid request JSON",
            ))
        }
    };
    if let Err(e) = faucet.verify_challenge(ip, to, &value, now).await {
        return Ok(error_response(StatusCode::BAD_REQUEST, &e));
    }
    let Ok(permit) = faucet.grant_slots.clone().try_acquire_owned() else {
        return Ok(error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "faucet busy; retry later",
        ));
    };
    // A client can disappear after the node accepted its transfer. Detach the
    // bounded grant from the HTTP connection so cancellation or timeout cannot
    // discard the nonce/cooldown update after an accepted transaction.
    let grant = tokio::spawn(async move {
        let _permit = permit;
        faucet.grant(to, ip).await
    });
    Ok(match grant.await {
        Ok(Ok(receipt)) => json_response(StatusCode::OK, &receipt),
        Ok(Err((status, message))) => error_response(status, &message),
        Err(_) => error_response(StatusCode::INTERNAL_SERVER_ERROR, "faucet worker failed"),
    })
}

/// Refuse a key file that others can read or that is not a regular file,
/// before it is opened.
fn check_key_file(path: &str) -> Result<(), String> {
    let metadata = std::fs::metadata(path).map_err(|e| format!("cannot stat {path}: {e}"))?;
    if !metadata.is_file() {
        return Err(format!("{path} is not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err("the faucet key file must be owner-only (mode 0600)".into());
        }
    }
    Ok(())
}

/// The password a new key file is sealed with: the first line of
/// `password_file`, which must be owner-only, else `BUD_WALLET_PASSWORD`.
fn keygen_password(password_file: Option<&Path>) -> Result<zeroize::Zeroizing<String>, String> {
    let password = zeroize::Zeroizing::new(match password_file {
        Some(path) => {
            budlum_core::crypto::key_file::require_owner_only(path).map_err(|e| e.to_string())?;
            std::fs::read_to_string(path)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?
                .lines()
                .next()
                .unwrap_or_default()
                .to_string()
        }
        None => std::env::var("BUD_WALLET_PASSWORD").map_err(|_| {
            String::from(
                "no key file password: pass --password-file <path> or set BUD_WALLET_PASSWORD",
            )
        })?,
    });
    if password.chars().count() < 8 {
        return Err("the key file password must have at least 8 characters".into());
    }
    Ok(password)
}

fn keygen(out: &str, password_file: Option<&Path>) -> Result<(), String> {
    use std::io::Write as _;
    let password = keygen_password(password_file)?;
    let entropy = zeroize::Zeroizing::new(budlum_core::wallet::generate_entropy());
    let file = budlum_core::wallet::KeyFile::seal(
        &entropy,
        &password,
        budlum_core::wallet::DEFAULT_KDF_ITERATIONS,
    )
    .map_err(|e| e.to_string())?;
    let json = serde_json::to_string_pretty(&file).map_err(|e| e.to_string())?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut handle = options
        .open(out)
        .map_err(|e| format!("cannot create {out} (it is never overwritten): {e}"))?;
    handle
        .write_all(json.as_bytes())
        .and_then(|()| handle.write_all(b"\n"))
        .and_then(|()| handle.sync_all())
        .map_err(|e| format!("cannot write {out}: {e}"))?;
    println!("faucet address: 0x{}", file.address);
    println!("allocate this address in the testnet genesis; keep {out} off every repository");
    Ok(())
}

/// Open the faucet's key file: owner-only, sealed with a password.
fn open_key(key_file: &str, password_file: Option<&Path>) -> Result<ServiceKey, String> {
    check_key_file(key_file)?;
    ServiceKey::open(Path::new(key_file), password_file)
}

async fn serve(
    rpc_url: String,
    key: ServiceKey,
    state_file: PathBuf,
    after_restore: bool,
    listen: &str,
    policy: Policy,
    identity: http_support::ClientIdentity,
) -> Result<(), String> {
    budlum_core::crypto::tls::install_default_provider();
    let address = key.address();
    let http = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("HTTP client: {e}"))?;
    let api_key = budlum_core::rpc::client_auth::api_key_from_env()
        .map_err(|e| format!("RPC operator key: {e}"))?;
    let node = Node {
        url: rpc_url,
        http,
        api_key,
    };
    let chain_id = node
        .call("bud_chainId", serde_json::json!([]))
        .await
        .and_then(|v| rpc_u64(&v, "bud_chainId"))?;
    if !faucet_allowed_on(chain_id) {
        return Err(format!(
            "the node serves chain id {chain_id}; a faucet runs on the testnet ({}) or devnet ({}) only",
            Network::Testnet.chain_id().value(),
            Network::Devnet.chain_id().value()
        ));
    }
    if chain_id == Network::Testnet.chain_id().value()
        && policy
            != Policy::from_bud(
                DEFAULT_AMOUNT_BUD,
                DEFAULT_COOLDOWN_SECS,
                DEFAULT_DAILY_CAP_BUD,
            )?
    {
        return Err("testnet faucet limits are fixed at 100 BUD per address and IP per 24h and 100000 BUD per day".into());
    }
    let state_lock = StoredState::lock(&state_file)?;
    let chain_nonce = node
        .call("bud_getNonce", serde_json::json!([address.to_hex()]))
        .await
        .and_then(|v| rpc_u64(&v, "bud_getNonce"))?;
    let listed = node
        .call(
            "bud_getAuthPolicy",
            serde_json::json!([format!("0x{}", address.to_hex())]),
        )
        .await?;
    key.catch_up(&ListedDevices::from_json(&listed)?)?;
    // With --after-restore a missing file starts like one that knows nothing.
    let loaded_at = if after_restore && !state_file.exists() {
        0
    } else {
        chain_nonce
    };
    let mut stored = StoredState::load(&state_file, chain_id, address, loaded_at)?;
    if let Err(e) = stored.confirm(chain_nonce) {
        if !after_restore {
            return Err(e);
        }
        stored.after_restore(&policy, chain_nonce, unix_now());
        stored.save(&state_file)?;
        eprintln!("budlum-faucet: {e}; grants start again after 00:00 UTC");
    }
    let faucet = Arc::new(Faucet {
        node,
        key: Mutex::new(key),
        address,
        chain_id,
        policy,
        identity,
        grant_slots: Arc::new(Semaphore::new(1)),
        request_window: Mutex::new(BTreeMap::new()),
        challenges: Mutex::new(BTreeMap::new()),
        state: Mutex::new(stored),
        state_file,
        _state_lock: state_lock,
    });
    tokio::spawn({
        let faucet = faucet.clone();
        async move {
            loop {
                tokio::time::sleep(UPKEEP_EVERY).await;
                if let Err(e) = faucet.upkeep(unix_now()).await {
                    eprintln!("budlum-faucet: {e}");
                }
            }
        }
    });
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(|e| format!("cannot bind {listen}: {e}"))?;
    eprintln!(
        "budlum-faucet: chain {chain_id}, address 0x{}, {} atoms per request, listening on {listen}",
        address.to_hex(),
        policy.amount
    );
    let connections = faucet.identity.connections();
    /// The peer address as one log token. The address is the one part of a
    /// connection a remote host chooses the shape of, so the line breaks that
    /// would forge a second log entry - and any other control character - are
    /// removed before it reaches a log sink.
    fn loggable_peer(peer: SocketAddr) -> String {
        // `is_control` covers the line break and the carriage return as well
        // as every other character that could move the cursor or start a new
        // entry, in one pass.
        peer.to_string()
            .chars()
            .filter(|c| !c.is_control())
            .collect()
    }
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                eprintln!("budlum-faucet: accept failed: {e}");
                // Out of descriptors, accept fails at once: wait for one.
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(permit) = connections.try_acquire(peer.ip()) else {
            // Drop excess sockets without spawning another task.
            continue;
        };
        let faucet = faucet.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let service =
                hyper::service::service_fn(move |request| handle(faucet.clone(), peer, request));
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(http_support::HEADER_TIMEOUT)
                .max_buf_size(http_support::MAX_HEADER_BYTES)
                .keep_alive(false);
            let connection =
                builder.serve_connection(hyper_util::rt::TokioIo::new(stream), service);
            match tokio::time::timeout(http_support::CONNECTION_LIFETIME, connection).await {
                Ok(Err(e)) => eprintln!(
                    "budlum-faucet: connection from {} ended: {e}",
                    loggable_peer(peer)
                ),
                Err(_) => eprintln!(
                    "budlum-faucet: connection from {} timed out",
                    loggable_peer(peer)
                ),
                Ok(Ok(())) => {}
            }
        });
    }
}

fn main() -> ExitCode {
    budlum_core::crypto::tls::install_default_provider();
    let cli = Cli::parse();
    let outcome = match cli.command {
        Command::Keygen { out, password_file } => keygen(&out, password_file.as_deref()),
        Command::Request { url, address } => tokio::runtime::Runtime::new()
            .map_err(|e| format!("tokio runtime: {e}"))
            .and_then(|runtime| runtime.block_on(request_funds(&url, &address))),
        Command::Serve {
            rpc_url,
            key_file,
            password_file,
            state_file,
            after_restore,
            listen,
            amount_bud,
            cooldown_secs,
            daily_cap_bud,
            trusted_proxies,
            allow_direct,
        } => Policy::from_bud(amount_bud, cooldown_secs, daily_cap_bud).and_then(|policy| {
            let key = open_key(&key_file, password_file.as_deref())?;
            let identity = http_support::ClientIdentity::new(allow_direct, trusted_proxies)?;
            tokio::runtime::Runtime::new()
                .map_err(|e| format!("tokio runtime: {e}"))
                .and_then(|runtime| {
                    runtime.block_on(serve(
                        rpc_url,
                        key,
                        state_file,
                        after_restore,
                        &listen,
                        policy,
                        identity,
                    ))
                })
        }),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("budlum-faucet: {e}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        faucet_allowed_on, format_faucet_metrics, meets_difficulty, parse_request, pow_hash,
        rpc_u64, Faucet, Ledger, Node, Policy, Refusal, StoredState, DEFAULT_AMOUNT_BUD,
        DEFAULT_COOLDOWN_SECS, DEFAULT_DAILY_CAP_BUD,
    };
    use budlum_core::core::address::Address;
    use budlum_core::core::chain_config::Network;
    use std::net::IpAddr;

    /// The faucet must not be a cheap way to fill the domain table: one grant
    /// covers one registration's bond, but the whole table costs more than
    /// two days of everything the faucet hands out.
    #[test]
    fn filling_the_domain_table_takes_more_than_two_days_of_the_faucet() {
        use budlum_core::domain::registry::{MAX_REGISTERED_DOMAINS, MIN_DOMAIN_OPERATOR_BOND};
        use budlum_core::tokenomics::bud;
        let grant = bud(DEFAULT_AMOUNT_BUD);
        assert!(MIN_DOMAIN_OPERATOR_BOND < grant, "one grant pays one bond");
        let table = u128::from(MIN_DOMAIN_OPERATOR_BOND)
            * u128::try_from(MAX_REGISTERED_DOMAINS).expect("fits");
        let two_days = 2 * u128::from(bud(DEFAULT_DAILY_CAP_BUD));
        assert!(
            table > two_days,
            "table {table} vs two faucet days {two_days}"
        );
    }

    fn policy() -> Policy {
        Policy::from_bud(
            DEFAULT_AMOUNT_BUD,
            DEFAULT_COOLDOWN_SECS,
            DEFAULT_DAILY_CAP_BUD,
        )
        .unwrap()
    }

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([203, 0, 113, last])
    }

    /// A faucet with a sealed key file in `dir` that funds from the node at
    /// `url`.
    #[cfg(unix)]
    fn faucet_on(dir: &std::path::Path, url: String) -> Faucet {
        budlum_core::crypto::tls::install_default_provider();
        let (key_file, password) = sealed_key(dir);
        let key = super::open_key(&key_file, Some(&password)).unwrap();
        let chain_id = Network::Testnet.chain_id().value();
        let address = key.address();
        let state_file = dir.join("faucet-state.json");
        Faucet {
            node: Node {
                url,
                api_key: None,
                http: reqwest::Client::new(),
            },
            address,
            key: tokio::sync::Mutex::new(key),
            chain_id,
            policy: policy(),
            identity: super::http_support::ClientIdentity::new(true, vec![]).unwrap(),
            grant_slots: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
            request_window: tokio::sync::Mutex::new(Default::default()),
            challenges: tokio::sync::Mutex::new(Default::default()),
            state: tokio::sync::Mutex::new(StoredState::new(chain_id, address)),
            _state_lock: StoredState::lock(&state_file).unwrap(),
            state_file,
        }
    }

    /// What the test node saw and how it answers.
    #[derive(Default)]
    struct NodeState {
        nonce: u64,
        fee: u64,
        /// Answer a sent transaction with an error although it arrived.
        lose_answers: bool,
        sent: Vec<budlum_core::core::transaction::Transaction>,
    }

    type SharedNode = std::sync::Arc<std::sync::Mutex<NodeState>>;

    async fn node() -> (String, SharedNode, jsonrpsee::server::ServerHandle) {
        use jsonrpsee::types::ErrorObjectOwned;
        let server = jsonrpsee::server::ServerBuilder::default()
            .build("127.0.0.1:0")
            .await
            .unwrap();
        let url = format!("http://{}", server.local_addr().unwrap());
        let state = SharedNode::default();
        state.lock().unwrap().fee = 10;
        let mut module = jsonrpsee::RpcModule::new(state.clone());
        module
            .register_method("bud_getNonce", |_, node, _| {
                format!("0x{:x}", node.lock().unwrap().nonce)
            })
            .unwrap();
        module
            .register_method("bud_estimateGas", |_, node, _| {
                format!("0x{:x}", node.lock().unwrap().fee)
            })
            .unwrap();
        module
            .register_method("bud_getAuthPolicy", |_, _, _| serde_json::Value::Null)
            .unwrap();
        module
            .register_method("bud_sendRawTransaction", |params, node, _| {
                let mut node = node.lock().unwrap();
                node.sent.push(params.one()?);
                if node.lose_answers {
                    return Err(ErrorObjectOwned::owned(-32_000, "lost", None::<()>));
                }
                Ok::<_, ErrorObjectOwned>("0xaccepted")
            })
            .unwrap();
        (url, state, server.start(module))
    }

    /// One lost answer must neither stop the faucet nor lose the grant, and
    /// a restart in the meantime goes on with it.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_grant_whose_answer_was_lost_is_sent_again() {
        let dir = tempfile::tempdir().unwrap();
        let (url, node, server) = node().await;
        let faucet = faucet_on(dir.path(), url);
        let to = |n: u8| Address::from([n; 32]);
        node.lock().unwrap().lose_answers = true;
        let (status, message) = faucet.grant(to(1), ip(1)).await.unwrap_err();
        assert_eq!(status, hyper::StatusCode::BAD_GATEWAY);
        assert!(message.contains("sends"), "{message}");
        node.lock().unwrap().lose_answers = false;
        // The next recipient gets the next nonce, not the unanswered one.
        let receipt = faucet.grant(to(2), ip(2)).await.unwrap();
        assert_eq!(receipt["nonce"], 1);
        super::faucet_client::check_receipt(&receipt, &to(2))
            .expect("the client takes what the faucet answers");
        assert!(super::faucet_client::check_receipt(&receipt, &to(1)).is_err());

        let now = super::unix_now();
        faucet.upkeep(now).await.unwrap();
        assert_eq!(node.lock().unwrap().sent.len(), 2, "nothing is overdue yet");
        let later = now + 2 * super::SEND_AGAIN_AFTER_SECS;
        faucet.upkeep(later).await.unwrap();
        {
            let node = node.lock().unwrap();
            let hashes: Vec<&String> = node.sent.iter().map(|tx| &tx.hash).collect();
            assert_eq!(node.sent.len(), 4);
            assert_eq!(hashes[0], hashes[2], "the same bytes, no second leaf");
            assert_eq!(hashes[1], hashes[3]);
        }

        // A restart with both unconfirmed is explained by the state file; a
        // chain that counts more than the faucet signed is not.
        let mut restored =
            StoredState::load(&faucet.state_file, faucet.chain_id, faucet.address, 0).unwrap();
        assert!(restored.confirm(0).is_ok());
        assert_eq!(restored.waiting.len(), 2);
        assert!(restored.confirm(3).is_err());

        // The fee rose: both are signed again, in the order of their nonces,
        // so the first does not spend a leaf above the second one's.
        node.lock().unwrap().fee = 25;
        faucet
            .upkeep(later + super::SEND_AGAIN_AFTER_SECS)
            .await
            .unwrap();
        {
            let node = node.lock().unwrap();
            let again: Vec<(u64, u64, Address, u32)> = node.sent[4..]
                .iter()
                .map(|tx| {
                    // The BUDL signature ends the witness and names its leaf
                    // first, little endian.
                    let w = tx.signature.as_deref().unwrap();
                    let sig =
                        &w[w.len() - budlum_core::wallet::WALLET_DEVICE_ROW.signature_len()..];
                    let leaf = u32::from_le_bytes(sig[..4].try_into().unwrap());
                    (tx.nonce, tx.fee, tx.to, leaf)
                })
                .collect();
            assert_eq!(again, [(0, 25, to(1), 2), (1, 25, to(2), 3)]);
        }

        node.lock().unwrap().nonce = 2;
        faucet.upkeep(later * 2).await.unwrap();
        assert_eq!(node.lock().unwrap().sent.len(), 6);
        assert!(faucet.state.lock().await.waiting.is_empty());
        server.stop().unwrap();
    }

    /// 1024 grants spend a device. The faucet lists the next one before that.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_faucet_lists_its_next_device_before_the_last_leaf() {
        use budlum_core::core::transaction::TransactionType;
        let dir = tempfile::tempdir().unwrap();
        let (url, node, server) = node().await;
        let faucet = faucet_on(dir.path(), url);
        let now = super::unix_now();
        faucet.upkeep(now).await.unwrap();
        assert!(node.lock().unwrap().sent.is_empty());
        let key_file = dir.path().join("faucet.key");
        let mut file = budlum_core::wallet::KeyFile::read(&key_file).unwrap();
        file.next_leaf = 1_000;
        file.replace(&key_file).unwrap();
        faucet.upkeep(now).await.unwrap();
        faucet.upkeep(now).await.unwrap();
        {
            let node = node.lock().unwrap();
            assert_eq!(node.sent.len(), 1, "one change at a time");
            assert!(matches!(
                node.sent[0].tx_type,
                TransactionType::AuthPolicy(_)
            ));
        }
        // A grant made while it lands takes the nonce after it.
        let receipt = faucet.grant(Address::from([3; 32]), ip(3)).await.unwrap();
        assert_eq!(receipt["nonce"], 1);
        server.stop().unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn faucet_pow_difficulty_adjusts_and_replay_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut faucet = faucet_on(dir.path(), String::new());
        let state = faucet.state.get_mut();
        state.ledger.day = 1;
        state.ledger.sent_today = policy().amount * 100;
        let to = Address::from([9u8; 32]);
        let now = super::SECONDS_PER_DAY + 1;
        let challenge = faucet.issue_challenge(ip(1), to, now).await.unwrap();
        assert_eq!(challenge["difficulty_bits"], 13);
        let token = hex::decode(challenge["challenge"].as_str().unwrap()).unwrap();
        let token: [u8; 16] = token.try_into().unwrap();
        let nonce = (0u64..8_000_000)
            .find(|n| meets_difficulty(&pow_hash(faucet.chain_id, &token, &to, *n), 13))
            .unwrap();
        let solution = serde_json::json!({
            "challenge": challenge["challenge"], "nonce": nonce,
        });
        assert!(faucet
            .verify_challenge(ip(1), to, &solution, now)
            .await
            .is_ok());
        assert!(
            faucet
                .verify_challenge(ip(1), to, &solution, now)
                .await
                .is_err(),
            "proofs cannot be replayed"
        );
        let challenge = faucet.issue_challenge(ip(1), to, now).await.unwrap();
        let wrong = serde_json::json!({"challenge": challenge["challenge"], "nonce": nonce});
        assert!(faucet
            .verify_challenge(ip(1), Address::from([8u8; 32]), &wrong, now)
            .await
            .is_err());
        let expired = faucet.issue_challenge(ip(1), to, now).await.unwrap();
        let expired_solution =
            serde_json::json!({"challenge": expired["challenge"], "nonce": nonce});
        assert!(faucet
            .verify_challenge(
                ip(1),
                to,
                &expired_solution,
                now + super::CHALLENGE_LIFETIME_SECS
            )
            .await
            .is_err());
    }

    #[test]
    fn faucet_limits_hold_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("faucet-state.json");
        let chain = Network::Testnet.chain_id().value();
        let address = Address::from([7u8; 32]);
        let recipient = Address::from([8u8; 32]);
        let lock = StoredState::lock(&path).unwrap();
        assert!(
            StoredState::lock(&path).is_err(),
            "two faucet instances must not share a ledger"
        );
        drop(lock);
        assert!(
            StoredState::load(&path, chain, address, 1).is_err(),
            "a lost ledger must not reset a spent account"
        );
        let mut state = StoredState::load(&path, chain, address, 0).unwrap();
        state.ledger.record(&policy(), recipient, ip(1), 1_000);
        state.next_nonce = 4;
        state.ledger.grants_total = 1;
        state.save(&path).unwrap();
        let mut restored = StoredState::load(&path, chain, address, 4).unwrap();
        assert_eq!(restored.next_nonce, 4);
        assert!(restored.confirm(4).is_ok());
        assert!(restored.confirm(3).is_err());
        assert!(restored.confirm(5).is_err());
        // An operator who restored an older file goes on, a day later.
        let now = 3 * super::SECONDS_PER_DAY + 5;
        let mut late = StoredState::load(&path, chain, address, 9).unwrap();
        late.after_restore(&policy(), 9, now);
        assert!(late.confirm(9).is_ok());
        let fresh = Address::from([6u8; 32]);
        assert_eq!(
            late.ledger.check(&policy(), &fresh, ip(6), now),
            Err(Refusal::DailyCap)
        );
        assert!(late
            .ledger
            .check(&policy(), &fresh, ip(6), now + super::SECONDS_PER_DAY)
            .is_ok());
        assert_eq!(restored.ledger.grants_total, 1);
        assert_eq!(restored.ledger.sent_today, policy().amount);
        assert!(matches!(
            restored.ledger.check(&policy(), &recipient, ip(2), 1_001),
            Err(Refusal::AddressCooldown { .. })
        ));
        assert!(matches!(
            restored
                .ledger
                .check(&policy(), &Address::from([9u8; 32]), ip(1), 1_001),
            Err(Refusal::IpCooldown { .. })
        ));
        assert!(StoredState::load(&path, chain + 1, address, 4).is_err());
        assert!(StoredState::load(&path, chain, recipient, 4).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn faucet_metrics_export_acknowledged_submissions() {
        let metrics = format_faucet_metrics(42);
        assert!(metrics.contains("# TYPE budlum_faucet_grants_total counter\n"));
        assert!(metrics.ends_with("budlum_faucet_grants_total 42\n"));
    }

    #[test]
    fn faucet_refuses_corrupt_or_unwritable_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        std::fs::write(&path, b"{broken").unwrap();
        assert!(StoredState::load(&path, 45261, Address::from([1; 32]), 0).is_err());
        assert!(StoredState::load(
            &dir.path().join("missing/state.json"),
            45261,
            Address::from([1; 32]),
            0,
        )
        .is_err());
    }

    /// A key file written by `keygen`, sealed with a fixed password, with
    /// the password file that opens it.
    #[cfg(unix)]
    fn sealed_key(dir: &std::path::Path) -> (String, std::path::PathBuf) {
        use std::os::unix::fs::PermissionsExt as _;
        let password = dir.join("faucet.password");
        std::fs::write(&password, "faucet-test-password\n").unwrap();
        std::fs::set_permissions(&password, std::fs::Permissions::from_mode(0o600)).unwrap();
        let key = dir.join("faucet.key");
        super::keygen(key.to_str().unwrap(), Some(&password)).unwrap();
        (key.to_str().unwrap().to_string(), password)
    }

    #[cfg(unix)]
    #[test]
    fn faucet_key_file_must_be_owner_only_and_is_never_overwritten() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let (key, password) = sealed_key(dir.path());
        assert!(super::open_key(&key, Some(&password)).is_ok());
        assert!(
            super::keygen(&key, Some(&password)).is_err(),
            "keygen never replaces a key file"
        );
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            super::open_key(&key, Some(&password)).is_err(),
            "a key file others can read is refused before it is opened"
        );
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        let wrong = dir.path().join("wrong.password");
        std::fs::write(&wrong, "another-password\n").unwrap();
        std::fs::set_permissions(&wrong, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(super::open_key(&key, Some(&wrong)).is_err());
    }

    #[test]
    fn the_defaults_are_the_published_values_in_atoms() {
        let p = policy();
        assert_eq!(p.amount, budlum_core::tokenomics::bud(100));
        assert_eq!(p.cooldown_secs, 86_400);
        assert_eq!(p.daily_cap, budlum_core::tokenomics::bud(100_000));
        assert!(Policy::from_bud(0, 1, 1).is_err());
        assert!(
            Policy::from_bud(10, 1, 5).is_err(),
            "a cap below one grant is refused"
        );
    }

    #[test]
    fn only_testnet_and_devnet_are_served() {
        assert!(faucet_allowed_on(Network::Testnet.chain_id().value()));
        assert!(faucet_allowed_on(Network::Devnet.chain_id().value()));
        assert!(!faucet_allowed_on(Network::Mainnet.chain_id().value()));
        assert!(!faucet_allowed_on(1));
    }

    #[test]
    fn an_address_is_funded_once_per_cooldown() {
        let p = policy();
        let mut ledger = Ledger::default();
        let to = Address::from([7u8; 32]);
        ledger.check(&p, &to, ip(1), 1_000).unwrap();
        ledger.record(&p, to, ip(1), 1_000);
        let refusal = ledger.check(&p, &to, ip(2), 1_010).unwrap_err();
        assert_eq!(
            refusal,
            Refusal::AddressCooldown {
                retry_after: p.cooldown_secs - 10
            }
        );
        ledger
            .check(&p, &to, ip(2), 1_000 + p.cooldown_secs)
            .unwrap();
    }

    #[test]
    fn an_ip_is_funded_once_per_cooldown_whatever_the_address() {
        let p = policy();
        let mut ledger = Ledger::default();
        ledger.record(&p, Address::from([1u8; 32]), ip(9), 5_000);
        let refusal = ledger
            .check(&p, &Address::from([2u8; 32]), ip(9), 5_001)
            .unwrap_err();
        assert!(matches!(refusal, Refusal::IpCooldown { .. }));
    }

    #[test]
    fn the_daily_cap_stops_grants_and_resets_the_next_day() {
        let p = Policy::from_bud(100, 1, 250).unwrap();
        let mut ledger = Ledger::default();
        let day = 10 * super::SECONDS_PER_DAY;
        for i in 0..2u8 {
            let to = Address::from([i + 1; 32]);
            ledger.check(&p, &to, ip(i), day).unwrap();
            ledger.record(&p, to, ip(i), day);
        }
        assert_eq!(
            ledger
                .check(&p, &Address::from([9u8; 32]), ip(9), day + 5)
                .unwrap_err(),
            Refusal::DailyCap
        );
        ledger
            .check(
                &p,
                &Address::from([9u8; 32]),
                ip(9),
                day + super::SECONDS_PER_DAY,
            )
            .unwrap();
    }

    #[test]
    fn a_refused_check_records_nothing() {
        let p = policy();
        let mut ledger = Ledger::default();
        let to = Address::from([3u8; 32]);
        ledger.record(&p, to, ip(3), 100);
        let sent = ledger.sent_today;
        assert!(ledger.check(&p, &to, ip(4), 101).is_err());
        assert_eq!(ledger.sent_today, sent);
        assert!(!ledger.by_ip.contains_key(&ip(4)));
    }

    #[tokio::test]
    async fn a_partial_request_body_times_out() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let service = hyper::service::service_fn(
                |request: hyper::Request<hyper::body::Incoming>| async move {
                    let status = super::read_request_body(
                        request.into_body(),
                        std::time::Duration::from_millis(30),
                    )
                    .await
                    .unwrap_err();
                    Ok::<_, std::convert::Infallible>(super::error_response(
                        status,
                        "body timed out",
                    ))
                },
            );
            hyper::server::conn::http1::Builder::new()
                .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                .await
                .unwrap();
        });
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        client.write_all(b"POST /request HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{").await.unwrap();
        let mut response = String::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.read_to_string(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        // The status line, not the body: the response text is built from the
        // half-sent request, and putting it in a panic message makes the test
        // log depend on remote bytes (the CodeQL log-injection rule reads a
        // panic message as a log sink). The length is a number and carries
        // no user text.
        assert!(
            response.starts_with("HTTP/1.1 408"),
            "the half-sent body was not refused with 408 ({} bytes received)",
            response.len()
        );
        server.await.unwrap();
    }

    #[test]
    fn a_request_names_one_valid_non_zero_address() {
        let hex = "ab".repeat(32);
        let ok = format!("{{\"address\":\"0x{hex}\"}}");
        assert_eq!(
            parse_request(ok.as_bytes()).unwrap(),
            Address::from_hex(&hex).unwrap()
        );
        assert!(parse_request(b"{}").is_err());
        assert!(parse_request(b"not json").is_err());
        assert!(parse_request(b"{\"address\":\"0x1234\"}").is_err());
        let zero = format!("{{\"address\":\"{}\"}}", "00".repeat(32));
        assert!(parse_request(zero.as_bytes()).is_err());
    }

    #[test]
    fn node_numbers_parse_as_hex_or_decimal() {
        assert_eq!(rpc_u64(&serde_json::json!("0x2a"), "x").unwrap(), 42);
        assert_eq!(rpc_u64(&serde_json::json!("42"), "x").unwrap(), 42);
        assert!(rpc_u64(&serde_json::json!(42), "x").is_err());
    }

    /// The faucet signs a policy (`TxV10`) transfer the node's own verifier
    /// accepts, from the address its key file names, and records the spent
    /// leaf in the key file before the signature exists.
    #[cfg(unix)]
    #[test]
    fn a_grant_is_a_policy_transfer_the_node_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let (key_path, password) = sealed_key(dir.path());
        let file = budlum_core::wallet::KeyFile::read(std::path::Path::new(&key_path)).unwrap();
        let key = super::open_key(&key_path, Some(&password)).unwrap();
        assert_eq!(key.address().to_hex(), file.address);
        let mut tx = budlum_core::core::transaction::Transaction::new_with_chain_id(
            key.address(),
            Address::from([8u8; 32]),
            policy().amount,
            1,
            0,
            Vec::new(),
            Network::Testnet.chain_id().value(),
            budlum_core::core::transaction::TransactionType::Transfer,
        );
        key.sign(&mut tx).unwrap();
        assert_eq!(
            tx.signature_version,
            budlum_core::core::transaction::SIGNATURE_VERSION_V10
        );
        assert_eq!(tx.from, key.address());
        assert!(tx.verify_in(&budlum_core::crypto::scheme::SchemeStatusRegistry::genesis()));
        let after = budlum_core::wallet::KeyFile::read(std::path::Path::new(&key_path)).unwrap();
        assert_eq!(after.next_leaf, 1, "the leaf is recorded spent");
        let reopened = super::open_key(&key_path, Some(&password)).unwrap();
        let mut second = tx.clone();
        second.nonce = 1;
        reopened.sign(&mut second).unwrap();
        // The device signature ends the witness; its first four bytes are
        // the leaf, little endian.
        let leaf_of = |t: &budlum_core::core::transaction::Transaction| {
            let w = t.signature.as_deref().unwrap();
            let sig = &w[w.len() - budlum_core::wallet::WALLET_DEVICE_ROW.signature_len()..];
            u32::from_le_bytes(sig[..4].try_into().unwrap())
        };
        let (first_leaf, second_leaf) = (leaf_of(&tx), leaf_of(&second));
        assert_ne!(first_leaf, second_leaf, "a restart never reuses a leaf");
    }

    #[test]
    fn ipv6_64_subnet_rotation_ipv4_mapped_and_backward_clock_do_not_bypass_limits() {
        let p = Policy {
            amount: 10 * budlum_core::tokenomics::BUD_UNIT,
            cooldown_secs: 3600,
            daily_cap: 20 * budlum_core::tokenomics::BUD_UNIT,
        };
        let mut ledger = Ledger::default();
        let a1 = Address::from([0x11; 32]);
        let a2 = Address::from([0x22; 32]);
        let a3 = Address::from([0x33; 32]);

        // Two distinct /128 addresses inside the same 2001:db8:abcd:0012::/64 subnet:
        let v6_one: IpAddr = "2001:db8:abcd:12::1".parse().expect("ipv6 1");
        let v6_two: IpAddr = "2001:db8:abcd:12::dead:beef".parse().expect("ipv6 2");
        let day1 = 10 * super::SECONDS_PER_DAY + 500;
        ledger
            .check(&p, &a1, v6_one, day1)
            .expect("first /64 grant allowed");
        ledger.record(&p, a1, v6_one, day1);
        assert!(
            matches!(
                ledger.check(&p, &a2, v6_two, day1 + 1),
                Err(Refusal::IpCooldown { .. })
            ),
            "rotating lower 64 interface bits inside the same IPv6 /64 subnet must hit IpCooldown"
        );

        // Another /64 of the same site, which one customer is handed whole:
        let v6_three: IpAddr = "2001:db8:abcd:13::1".parse().expect("ipv6 3");
        assert!(matches!(
            ledger.check(&p, &a2, v6_three, day1 + 1),
            Err(Refusal::IpCooldown { .. })
        ));

        // IPv4 198.51.100.9 and IPv4-mapped IPv6 ::ffff:198.51.100.9 must share one quota slot:
        let v4: IpAddr = "198.51.100.9".parse().expect("v4");
        let v4_mapped: IpAddr = "::ffff:198.51.100.9".parse().expect("v4-mapped");
        ledger
            .check(&p, &a2, v4, day1 + 2)
            .expect("second daily grant");
        ledger.record(&p, a2, v4, day1 + 2);
        assert!(
            matches!(
                ledger.check(&p, &a3, v4_mapped, day1 + 3),
                Err(Refusal::IpCooldown { .. })
            ),
            "IPv4-mapped IPv6 address must share cooldown with its canonical IPv4 address"
        );

        // Daily cap is now reached (20 BUD == 20 BUD). A backward NTP clock jump to day 9
        // must NOT reset sent_today back to 0!
        let earlier_day = 9 * super::SECONDS_PER_DAY + 500;
        let other_ip: IpAddr = "203.0.113.44".parse().expect("other v4");
        assert_eq!(
            ledger.check(&p, &a3, other_ip, earlier_day),
            Err(Refusal::DailyCap),
            "backward clock jump must not reset daily faucet cap"
        );
    }
}
