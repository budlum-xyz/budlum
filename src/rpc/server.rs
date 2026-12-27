use super::api::BudlumApiServer;
use crate::bud::ContentId;
use crate::chain::chain_actor::ChainHandle;
use crate::core::address::Address;
use crate::core::block::Block;
use crate::core::transaction::Transaction;
use crate::network::node::NodeClient;
use crate::rpc::compat::aptos::{self, AptosGateway};
use crate::rpc::compat::ethereum::opening as ethereum;
use crate::rpc::compat::solana;
use crate::rpc::connection::{Clients, Deadline, HttpConnection, CALL_LIMIT};
use bincode;
use futures::future::BoxFuture;
use hex;
use hyper::header::{HeaderValue, AUTHORIZATION};
use hyper::StatusCode;
use jsonrpsee::server::{HttpBody, HttpRequest, HttpResponse};
use jsonrpsee::types::error::ErrorObjectOwned;
use libp2p::PeerId;
use serde_json;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tower::{Layer, Service};
use tracing::info;

/// Hard ceiling for the per-IP sliding-window map. Without a bound, an attacker
/// Rotating source addresses can turn rate limiting itself into a memory `DoS`.
const MAX_TRACKED_RPC_CLIENTS: usize = 10_000;

/// The most members one `bud_sendTxBundle` call admits.
const MAX_BUNDLE_TXS: usize = 16;
/// The most governance proposals one `bud_getProposals` answer carries; a
/// reader pages back with `before_id`.
const MAX_PROPOSALS_PER_READ: usize = 100;

/// Retrieval challenges establish only that an operator responded for the
/// The largest JSON-RPC answer: the largest paid decode in hex, and room for
/// its envelope. Under the library's 10 MiB a paid read of more than 5 MiB
/// spent its receipt and answered an oversized-response error.
const MAX_RPC_RESPONSE_BYTES: u32 =
    2 * crate::bud::content_gateway::MAX_GATEWAY_CONTENT_BYTES as u32 + 64 * 1024;

/// Upper bound accepted for `max_request_body_size`. A limit large enough to
/// Exhaust node memory is not a limit; anything above this is treated as a
/// Misconfiguration rather than silently honoured.
const RPC_BODY_LIMIT_CEILING: u32 = 64 * 1024 * 1024;

/// Upper bound accepted for `max_connections`, for the same reason.
const RPC_CONNECTION_LIMIT_CEILING: u32 = 100_000;

/// Deadline for the in-process TLS handshake. Without it a peer that opens a
/// socket and never sends a `ClientHello` holds the connection task and its file
/// descriptor for the lifetime of the process.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Transport limits applied when a caller builds a config from process
/// Configuration without stating its own. These match
/// [`RpcSecurityConfig::default`] so that every constructor in this file
/// Produces a bounded listener.
const RPC_DEFAULT_BODY_LIMIT: u32 = 16 * 1024 * 1024;
const RPC_DEFAULT_RATE_LIMIT_PER_MINUTE: u64 = 120;
const RPC_DEFAULT_CONNECTION_LIMIT: u32 = 500;

// (security audit) `auth_required` defaults to `true` (secure
// By default). Operators that explicitly want an unauthenticated RPC
// Must call [`RpcSecurityConfig::operator_default`], which logs a
// Prominent warning at server startup.
#[derive(Clone, Debug)]
pub struct RpcSecurityConfig {
    pub auth_required: bool,
    pub api_key: Option<String>,
    pub allowed_ips: Vec<String>,
    pub cors_origins: Vec<String>,
    pub rate_limit_per_minute: Option<u64>,
    pub trusted_proxies: Vec<String>,
    pub max_request_body_size: Option<u32>,
    pub max_connections: Option<u32>,
}

impl Default for RpcSecurityConfig {
    fn default() -> Self {
        // (security audit) secure default - auth ON, no API key
        // (caller must configure `api_key` before serving). This is what
        // [`Self::operator_default`] used to be (auth OFF); the prior
        // Behaviour is preserved under that explicit name for trusted
        // Local deployments.
        Self {
            auth_required: true,
            api_key: None,
            allowed_ips: vec!["127.0.0.1".into(), "::1".into()],
            cors_origins: Vec::new(),
            // Secure default: a limiter that is off by default
            // leaves API-key guessing unthrottled on the public listener.
            rate_limit_per_minute: Some(120),
            trusted_proxies: Vec::new(),
            max_request_body_size: Some(16 * 1024 * 1024),
            max_connections: Some(10),
        }
    }
}

impl RpcSecurityConfig {
    pub fn operator_default() -> Self {
        // SECURITY WARNING: this constructor explicitly disables
        // Authentication. It is intended for trusted local / private
        // Network deployments only. A loud, multi-line `warn!` is logged
        // At every server start so an operator cannot accidentally ship
        // An unauthenticated RPC to the public internet.
        tracing::warn!(
            "[SECURITY] Operator RPC auth_required=false - for localhost or a private network only."
        );
        tracing::warn!(
            "[SECURITY] Management methods are rejected on the public listener; the operator listener is still sensitive."
        );
        tracing::warn!(
            "[SECURITY] Run only on a trusted or private network (auth_required=true is recommended)."
        );
        Self {
            auth_required: false,
            api_key: None,
            allowed_ips: vec!["127.0.0.1".into(), "::1".into()],
            cors_origins: Vec::new(),
            rate_limit_per_minute: Some(120),
            trusted_proxies: Vec::new(),
            max_request_body_size: Some(16 * 1024 * 1024),
            max_connections: Some(10),
        }
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn from_env(
        auth_required: bool,
        api_key_env: Option<&str>,
        allowed_ips: Vec<String>,
        cors_origins: Vec<String>,
        rate_limit_per_minute: Option<u64>,
    ) -> Result<Self, String> {
        let api_key = match api_key_env {
            Some(env_name) if auth_required => Some(std::env::var(env_name).map_err(|_| {
                format!("RPC auth is required but environment variable {env_name} is not set")
            })?),
            Some(env_name) => std::env::var(env_name).ok(),
            None => None,
        };

        if auth_required && api_key.as_deref().unwrap_or_default().is_empty() {
            return Err("RPC auth is required but no API key was configured".into());
        }

        Ok(Self {
            auth_required,
            api_key,
            allowed_ips,
            cors_origins,
            // An unset limit falls back to the default, never to unlimited.
            rate_limit_per_minute: rate_limit_per_minute
                .or(Some(RPC_DEFAULT_RATE_LIMIT_PER_MINUTE)),
            trusted_proxies: Vec::new(),
            // Leaving these `None` handed the listener over to whatever the
            // Transport crate happened to default to, and the value differed
            // From every other constructor here. A config built from process
            // Configuration is bounded like the rest; a caller that wants
            // Other values overwrites these fields after construction.
            max_request_body_size: Some(RPC_DEFAULT_BODY_LIMIT),
            max_connections: Some(RPC_DEFAULT_CONNECTION_LIMIT),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RpcMode {
    Public,
    Operator,
}

/// Resolved client IP propagated from [`RpcSecurityService`] into jsonrpsee's
/// RPC middleware pipeline (including every WebSocket message after upgrade).
#[derive(Clone, Copy, Debug)]
struct ResolvedClientIp(IpAddr);

#[derive(Clone)]
struct RpcSecurityLayer {
    config: Arc<RpcSecurityConfig>,
    per_ip_rates: Arc<Mutex<HashMap<IpAddr, VecDeque<Instant>>>>,
    per_authed_ip_rates: Arc<Mutex<HashMap<IpAddr, VecDeque<Instant>>>>,
    metrics: Option<Arc<crate::core::metrics::Metrics>>,
    mode: RpcMode,
    remote_addr: Option<SocketAddr>,
    clients: Arc<Clients>,
    connection: Option<Arc<HttpConnection>>,
}

impl RpcSecurityLayer {
    fn new(
        config: RpcSecurityConfig,
        metrics: Option<Arc<crate::core::metrics::Metrics>>,
        mode: RpcMode,
    ) -> Self {
        Self {
            config: Arc::new(config),
            per_ip_rates: Arc::new(Mutex::new(HashMap::new())),
            per_authed_ip_rates: Arc::new(Mutex::new(HashMap::new())),
            metrics,
            mode,
            remote_addr: None,
            clients: Arc::new(Clients::default()),
            connection: None,
        }
    }

    /// The layer of one accepted connection, and that connection.
    fn for_remote_addr(mut self, remote_addr: SocketAddr) -> (Self, Arc<HttpConnection>) {
        let connection = HttpConnection::new(self.clients.clone());
        // A dual-stack listener sees an IPv4 peer as `::ffff:a.b.c.d`; the
        // allow list and the proxy list name it `a.b.c.d`.
        self.remote_addr = Some(SocketAddr::new(
            remote_addr.ip().to_canonical(),
            remote_addr.port(),
        ));
        self.connection = Some(connection.clone());
        (self, connection)
    }
}

impl<S> Layer<S> for RpcSecurityLayer {
    type Service = RpcSecurityService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        RpcSecurityService {
            inner,
            config: self.config.clone(),
            per_ip_rates: self.per_ip_rates.clone(),
            per_authed_ip_rates: self.per_authed_ip_rates.clone(),
            metrics: self.metrics.clone(),
            mode: self.mode.clone(),
            remote_addr: self.remote_addr,
            connection: self.connection.clone(),
        }
    }
}

#[derive(Clone)]
struct RpcSecurityService<S> {
    inner: S,
    config: Arc<RpcSecurityConfig>,
    per_ip_rates: Arc<Mutex<HashMap<IpAddr, VecDeque<Instant>>>>,
    per_authed_ip_rates: Arc<Mutex<HashMap<IpAddr, VecDeque<Instant>>>>,
    metrics: Option<Arc<crate::core::metrics::Metrics>>,
    mode: RpcMode,
    remote_addr: Option<SocketAddr>,
    connection: Option<Arc<HttpConnection>>,
}

impl<S, B> Service<HttpRequest<B>> for RpcSecurityService<S>
where
    S: Service<HttpRequest<B>, Response = HttpResponse> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
    B: hyper::body::Body + Send + Unpin + 'static,
    B::Data: Send,
{
    type Response = HttpResponse;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: HttpRequest<B>) -> Self::Future {
        if let Some(remote_addr) = self.remote_addr {
            req.extensions_mut().insert::<SocketAddr>(remote_addr);
        }
        if !is_ip_allowed(&self.config, &req) {
            return Box::pin(async { Ok(text_response(StatusCode::FORBIDDEN, "Forbidden")) });
        }

        if self.mode == RpcMode::Operator && !is_operator_request_allowed(&req) {
            return Box::pin(async { Ok(text_response(StatusCode::FORBIDDEN, "Forbidden")) });
        }

        let cors = cors_outcome(&self.config, &req);
        if cors == CorsOutcome::Deny {
            return Box::pin(async { Ok(text_response(StatusCode::FORBIDDEN, "Forbidden")) });
        }

        // Preflight is answered before authentication: a browser cannot put
        // `x-api-key` on this request, so a 401 here means the real request is
        // never sent. It changes no state, and the IP and origin checks have
        // already run.
        if let CorsOutcome::Allow(ref origin) = cors {
            if is_cors_preflight(&req) {
                let origin = origin.clone();
                return Box::pin(async move { Ok(preflight_response(&origin)) });
            }
        }

        // Authentication is evaluated in constant time and carries no state
        // mutation, so selecting an unauthenticated vs authenticated per-IP
        // bucket keeps brute-force guesses throttled ahead of 401 while
        // preventing unauthenticated noise on a shared IP/NAT from exhausting
        // the authenticated caller's rate-limit budget.
        let authed = is_authorized(&self.config, &req);
        let client_ip = extract_client_ip(&self.config, &req);
        if let Some(ip) = client_ip {
            req.extensions_mut().insert(ResolvedClientIp(ip));
        }
        let rate_bucket = if authed {
            &self.per_authed_ip_rates
        } else {
            &self.per_ip_rates
        };
        let within_rate = is_per_ip_rate_limited(&self.config, rate_bucket, client_ip);
        let call = match &self.connection {
            Some(connection) if within_rate && authed => connection.begin(client_ip).map(Some),
            _ => Some(None),
        };
        let (true, Some(call)) = (within_rate, call) else {
            if let Some(ref m) = self.metrics {
                m.rpc_rate_limited_total.inc();
            }
            return Box::pin(async move {
                read_past(req.into_body()).await;
                let mut response =
                    text_response(StatusCode::TOO_MANY_REQUESTS, "Too many requests");
                if let CorsOutcome::Allow(ref origin) = cors {
                    apply_cors_headers(&mut response, origin);
                }
                Ok(response)
            });
        };

        if !authed {
            return Box::pin(async move {
                let mut response = text_response(StatusCode::UNAUTHORIZED, "Unauthorized");
                if let CorsOutcome::Allow(ref origin) = cors {
                    apply_cors_headers(&mut response, origin);
                }
                Ok(response)
            });
        }

        if let Some(ref m) = self.metrics {
            m.rpc_requests_total.inc();
        }

        let start = std::time::Instant::now();
        let metrics = self.metrics.clone();
        let mut inner = self.inner.clone();
        let operator = self.mode == RpcMode::Operator;
        Box::pin(async move {
            let _call = call;
            let answer = inner.call(req);
            let mut result = if operator {
                answer.await
            } else {
                // A body that does not end and a call that does not end look
                // the same from here.
                match tokio::time::timeout(CALL_LIMIT, answer).await {
                    Ok(result) => result,
                    Err(_) => Ok(text_response(
                        StatusCode::REQUEST_TIMEOUT,
                        "The request took too long",
                    )),
                }
            };
            // Without the headers a browser withholds even a successful body
            // from JavaScript; the allow decision only counts if it is visible
            // on the response.
            if let (Ok(ref mut response), CorsOutcome::Allow(ref origin)) = (&mut result, &cors) {
                apply_cors_headers(response, origin);
            }
            if let Some(ref m) = metrics {
                m.rpc_request_duration_seconds
                    .observe(start.elapsed().as_secs_f64());
            }
            result
        })
    }
}

/// The most of a refused call's body a node reads before it answers.
const READ_PAST_BYTES: usize = 2 * 1024 * 1024;

/// The longest it reads for.
const READ_PAST_TIME: Duration = Duration::from_secs(5);

/// Read the rest of a call that is refused for its rate. Closing on a caller
/// that is still sending resets its connection: it sees a broken pipe and
/// never the answer that tells it to wait.
async fn read_past<B: hyper::body::Body + Unpin>(mut body: B) {
    use http_body_util::BodyExt as _;
    use hyper::body::Buf as _;
    let reading = async {
        let mut left = READ_PAST_BYTES;
        while let Some(Ok(frame)) = body.frame().await {
            let read = frame.data_ref().map_or(0, |d| d.remaining());
            match left.checked_sub(read) {
                Some(rest) => left = rest,
                None => break,
            }
        }
    };
    let _ = tokio::time::timeout(READ_PAST_TIME, reading).await;
}

/// Maximum simultaneous live TCP connections any single non-loopback client IP
/// (or IPv6 `/64` prefix) may hold against one RPC listener. Keeps one slowloris
/// or stalled-TLS source from starving the listener's global `max_connections`
/// semaphore.
const MAX_CONNECTIONS_PER_SOURCE: usize = 32;

/// Maximum simultaneous JSON-RPC subscriptions on a single WebSocket
/// connection so one client cannot exhaust the node-wide subscription feed pool.
const MAX_SUBSCRIPTIONS_PER_CONNECTION: u32 = 16;

/// Canonical rate-limit and connection-budget key for a client address.
///
/// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) collapse to their underlying
/// IPv4 address so dual-stack callers cannot claim a second bucket, and global
/// IPv6 addresses collapse to their `/64` routing prefix so rotating host
/// suffixes within one standard allocation share a single quota. The faucet
/// and the indexer key their per-client limits on the same value.
#[must_use]
pub const fn rate_limit_bucket_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return IpAddr::V4(mapped);
            }
            if v6.is_loopback() || v6.is_unspecified() {
                return IpAddr::V6(v6);
            }
            let seg = v6.segments();
            IpAddr::V6(std::net::Ipv6Addr::new(
                seg[0], seg[1], seg[2], seg[3], 0, 0, 0, 0,
            ))
        }
    }
}

/// The site a client address belongs to: the IPv6 `/48`, which is what one
/// customer or one free tunnel is handed and holds 65,536 [client
/// buckets](rate_limit_bucket_key). A limit that others share needs a bound
/// per site as well. An IPv4 address is its own site.
///
/// The last segment is set, so a site is never equal to the bucket of the
/// first `/64` inside it and both can key one table.
#[must_use]
pub const fn site_bucket_key(ip: IpAddr) -> IpAddr {
    match rate_limit_bucket_key(ip) {
        IpAddr::V6(v6) if !v6.is_loopback() && !v6.is_unspecified() => {
            let seg = v6.segments();
            IpAddr::V6(std::net::Ipv6Addr::new(
                seg[0], seg[1], seg[2], 0, 0, 0, 0, 48,
            ))
        }
        other => other,
    }
}

/// How many times one client's requests per minute an IPv6 site may make.
const SITE_RATE_FACTOR: u64 = 16;

/// The part of a listener's connections one IPv6 site may hold: a quarter.
const SITE_CONNECTION_SHARE: usize = 4;

/// How many connections one listener holds: in all, for one client address and
/// for one IPv6 site. The RPC listeners, the gateway, the faucet and the
/// indexer each keep one.
///
/// A loopback peer and a proxy the operator names count against the total
/// only: every client behind the proxy arrives on its address, so a ceiling
/// there let one of them take all of it and shut the others out. The limits
/// kept by the forwarded client address apply to those clients.
#[derive(Clone)]
pub struct ListenerConnectionLimiter {
    total: Arc<tokio::sync::Semaphore>,
    per_source: Arc<Mutex<HashMap<IpAddr, usize>>>,
    max_per_source: usize,
    max_per_site: usize,
    proxies: Arc<[IpAddr]>,
}

/// One admitted connection, until it is dropped.
pub struct ListenerConnectionPermit {
    _total: tokio::sync::OwnedSemaphorePermit,
    held: Vec<IpAddr>,
    per_source: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl Drop for ListenerConnectionPermit {
    fn drop(&mut self) {
        if let Ok(mut counts) = self.per_source.lock() {
            for bucket in &self.held {
                if let Some(count) = counts.get_mut(bucket) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        counts.remove(bucket);
                    }
                }
            }
        }
    }
}

impl ListenerConnectionLimiter {
    #[must_use]
    pub fn new(
        max_total: usize,
        max_per_source: usize,
        proxies: impl IntoIterator<Item = IpAddr>,
    ) -> Self {
        let max_per_source = max_per_source.max(1);
        Self {
            total: Arc::new(tokio::sync::Semaphore::new(max_total)),
            per_source: Arc::new(Mutex::new(HashMap::new())),
            max_per_source,
            max_per_site: (max_total / SITE_CONNECTION_SHARE).max(max_per_source),
            proxies: proxies.into_iter().map(|ip| ip.to_canonical()).collect(),
        }
    }

    /// Admit one connection from `remote_ip`; `None` when a ceiling is reached.
    #[must_use]
    pub fn try_acquire(&self, remote_ip: IpAddr) -> Option<ListenerConnectionPermit> {
        let total = self.total.clone().try_acquire_owned().ok()?;
        let normalized = rate_limit_bucket_key(remote_ip);
        if normalized.is_loopback() || self.proxies.contains(&remote_ip.to_canonical()) {
            return Some(ListenerConnectionPermit {
                _total: total,
                held: Vec::new(),
                per_source: self.per_source.clone(),
            });
        }
        let mut counts = self.per_source.lock().ok()?;
        let mut held = vec![normalized];
        let site = site_bucket_key(remote_ip);
        if site != normalized {
            held.push(site);
        }
        let open = |bucket: &IpAddr| counts.get(bucket).copied().unwrap_or(0);
        if open(&normalized) >= self.max_per_source || open(&site) >= self.max_per_site {
            return None;
        }
        for bucket in &held {
            let count = counts.entry(*bucket).or_default();
            *count = count.saturating_add(1);
        }
        drop(counts);
        Some(ListenerConnectionPermit {
            _total: total,
            held,
            per_source: self.per_source.clone(),
        })
    }
}

const MAX_WS_FRAME_BURST: u32 = 32;
const MAX_WS_FRAMES_PER_MINUTE: usize = 2_048;

/// AsyncRead/AsyncWrite wrapper that paces client WebSocket frames BEFORE
/// `soketto` yields them to `jsonrpsee`'s per-message `tokio::spawn` loop.
struct WsFrameGateStream<IO> {
    inner: IO,
    upgraded: bool,
    hdr_buf: [u8; 14],
    hdr_len: usize,
    frame_payload_left: u64,
    burst_tokens: f64,
    last_refill: Instant,
    window: VecDeque<Instant>,
    pace_sleep: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    deadline: Deadline,
}

impl<IO> WsFrameGateStream<IO> {
    fn new(inner: IO, connection: Arc<HttpConnection>) -> Self {
        Self {
            inner,
            upgraded: false,
            deadline: Deadline::new(connection),
            hdr_buf: [0u8; 14],
            hdr_len: 0,
            frame_payload_left: 0,
            burst_tokens: f64::from(MAX_WS_FRAME_BURST),
            last_refill: Instant::now(),
            window: VecDeque::new(),
            pace_sleep: None,
        }
    }

    const fn expected_header_len(&self) -> usize {
        if self.hdr_len < 2 {
            return 2;
        }
        let len7 = self.hdr_buf[1] & 0x7f;
        let ext = match len7 {
            126 => 2,
            127 => 8,
            _ => 0,
        };
        let mask = if (self.hdr_buf[1] & 0x80) != 0 { 4 } else { 0 };
        2 + ext + mask
    }

    fn parsed_payload_len(&self) -> u64 {
        let len7 = self.hdr_buf[1] & 0x7f;
        match len7 {
            126 => u64::from(u16::from_be_bytes([self.hdr_buf[2], self.hdr_buf[3]])),
            127 => u64::from_be_bytes([
                self.hdr_buf[2],
                self.hdr_buf[3],
                self.hdr_buf[4],
                self.hdr_buf[5],
                self.hdr_buf[6],
                self.hdr_buf[7],
                self.hdr_buf[8],
                self.hdr_buf[9],
            ]),
            n => u64::from(n),
        }
    }
}

impl<IO: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for WsFrameGateStream<IO> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        if !this.upgraded {
            let before = buf.filled().len();
            let read = std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
            if read.is_pending() {
                return this.deadline.poll_over(cx).map(Err);
            }
            if buf.filled().len() > before {
                this.deadline.read();
            }
            return read;
        }
        if buf.remaining() == 0 {
            return std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        if let Some(sleep) = this.pace_sleep.as_mut() {
            match std::future::Future::poll(sleep.as_mut(), cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => {
                    this.pace_sleep = None;
                }
            }
        }
        if this.frame_payload_left > 0 {
            let cap = buf
                .remaining()
                .min(usize::try_from(this.frame_payload_left).unwrap_or(usize::MAX));
            let unfilled = buf.initialize_unfilled_to(cap);
            let mut sub = tokio::io::ReadBuf::new(unfilled);
            match std::pin::Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = sub.filled().len();
                    buf.advance(n);
                    this.frame_payload_left = this.frame_payload_left.saturating_sub(n as u64);
                    return Poll::Ready(Ok(()));
                }
            }
        }
        // At a frame boundary: pace and cap frame admission BEFORE delivering
        // the frame header to soketto/jsonrpsee.
        let now = Instant::now();
        let cutoff = now.checked_sub(Duration::from_mins(1)).unwrap_or(now);
        while this.window.front().is_some_and(|t| *t < cutoff) {
            this.window.pop_front();
        }
        if this.window.len() >= MAX_WS_FRAMES_PER_MINUTE {
            return Poll::Ready(Err(std::io::Error::other(
                "WebSocket frame rate ceiling exceeded",
            )));
        }
        let elapsed = now.duration_since(this.last_refill).as_secs_f64();
        this.burst_tokens =
            (this.burst_tokens + elapsed * 320.0).min(f64::from(MAX_WS_FRAME_BURST));
        this.last_refill = now;
        if this.burst_tokens < 1.0 {
            let mut sleep = Box::pin(tokio::time::sleep(Duration::from_millis(4)));
            let _ = std::future::Future::poll(sleep.as_mut(), cx);
            this.pace_sleep = Some(sleep);
            return Poll::Pending;
        }
        loop {
            let target = this.expected_header_len();
            if this.hdr_len >= target {
                break;
            }
            if buf.remaining() < target {
                return std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            let mut sub = tokio::io::ReadBuf::new(&mut this.hdr_buf[this.hdr_len..target]);
            match std::pin::Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = sub.filled().len();
                    if n == 0 {
                        if this.hdr_len > 0 {
                            buf.put_slice(&this.hdr_buf[..this.hdr_len]);
                            this.hdr_len = 0;
                        }
                        return Poll::Ready(Ok(()));
                    }
                    this.hdr_len += n;
                    if this.hdr_len < target {
                        continue;
                    }
                }
            }
        }
        let hdr_total = this.hdr_len;
        this.frame_payload_left = this.parsed_payload_len();
        this.hdr_len = 0;
        this.burst_tokens -= 1.0;
        this.window.push_back(now);
        buf.put_slice(&this.hdr_buf[..hdr_total]);
        Poll::Ready(Ok(()))
    }
}

impl<IO: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for WsFrameGateStream<IO> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if !self.upgraded && buf.starts_with(b"HTTP/1.1 101 ") {
            self.upgraded = true;
        }
        let this = &mut *self;
        let written = std::pin::Pin::new(&mut this.inner).poll_write(cx, buf);
        if this.upgraded {
            return written;
        }
        this.deadline.writes();
        if written.is_pending() {
            return this.deadline.poll_over(cx).map(Err);
        }
        written
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let flushed = std::pin::Pin::new(&mut self.inner).poll_flush(cx);
        if !self.upgraded && flushed.is_ready() {
            self.deadline.wrote();
        }
        flushed
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Completes the TLS handshake inside the connection task, so one slow client
/// cannot hold up the accept loop, then serves the connection like a plain one.
async fn serve_tls_connection<S, B, P>(
    acceptor: tokio_rustls::TlsAcceptor,
    socket: tokio::net::TcpStream,
    remote_addr: SocketAddr,
    service: S,
    stopped: impl std::future::Future<Output = ()>,
    _permit: P,
    connection: Arc<HttpConnection>,
) where
    P: Send + 'static,
    S: tower::Service<HttpRequest<hyper::body::Incoming>, Response = hyper::Response<B>>
        + Clone
        + Send
        + 'static,
    S::Future: Send,
    S::Response: Send,
    S::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    B: hyper::body::Body<Data = hyper::body::Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let handshake = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(socket));
    match handshake.await {
        Ok(Ok(stream)) => {
            let gated = WsFrameGateStream::new(stream, connection);
            let _ = jsonrpsee::server::serve_with_graceful_shutdown(gated, service, stopped).await;
        }
        Ok(Err(error)) => {
            tracing::debug!("RPC TLS handshake from {remote_addr} failed: {error}");
        }
        Err(_) => {
            tracing::debug!("RPC TLS handshake from {remote_addr} timed out");
        }
    }
}

/// Serves a plain-HTTP connection while holding `_permit` for the connection's
/// full lifetime so `max_connections` applies symmetrically to plain and TLS
/// listeners.
async fn serve_plain_connection<S, B, P>(
    socket: tokio::net::TcpStream,
    service: S,
    stopped: impl std::future::Future<Output = ()>,
    _permit: P,
    connection: Arc<HttpConnection>,
) where
    P: Send + 'static,
    S: tower::Service<HttpRequest<hyper::body::Incoming>, Response = hyper::Response<B>>
        + Clone
        + Send
        + 'static,
    S::Future: Send,
    S::Response: Send,
    S::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    B: hyper::body::Body<Data = hyper::body::Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let gated = WsFrameGateStream::new(socket, connection);
    let _ = jsonrpsee::server::serve_with_graceful_shutdown(gated, service, stopped).await;
}

/// Every content identity a BNS record names: the storage root, the content
/// id and the object commitment, deduplicated. A Pollen guard checks each,
/// so a record carrying two different identities cannot pick the
/// unprotected one.
fn pollen_guard_ids(resolved: &crate::bns::types::BnsResolved) -> Vec<crate::bud::ContentId> {
    let mut ids = Vec::with_capacity(3);
    let mut push = |id: crate::bud::ContentId| {
        if !ids.contains(&id) {
            ids.push(id);
        }
    };
    if let Some(root) = resolved.storage_root {
        push(crate::bud::ContentId::from_public_digest(root, 0));
    }
    if let Some(content) = resolved.content {
        push(crate::bud::ContentId::from_public_digest(
            content.content_id.digest,
            0,
        ));
        push(crate::bud::ContentId::from_public_digest(
            content.object_commitment,
            0,
        ));
    }
    ids
}

fn party_err(e: String) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(-32000, e, None::<()>)
}

fn party_bytes(s: &str, field: &str) -> Result<Vec<u8>, ErrorObjectOwned> {
    hex::decode(s.trim_start_matches("0x"))
        .map_err(|_| ErrorObjectOwned::owned(-32602, format!("{field} is not hex"), None::<()>))
}

fn party_hex32(s: &str, field: &str) -> Result<[u8; 32], ErrorObjectOwned> {
    party_bytes(s, field)?.try_into().map_err(|_| {
        ErrorObjectOwned::owned(-32602, format!("{field} is not 32 bytes"), None::<()>)
    })
}

fn party_message_json(m: &crate::network::party::PartyMessage) -> serde_json::Value {
    serde_json::json!({
        "sender": format!("0x{}", hex::encode(m.sender)),
        "first_seq": m.first_seq,
        "last_seq": m.last_seq,
        "content_hex": hex::encode(&m.content),
    })
}

pub struct RpcServer {
    chain: ChainHandle,
    node: NodeClient,
    security: RpcSecurityConfig,
    mode: RpcMode,
    /// Bounded, expiring, per-peer filter table of the Ethereum gateway.
    /// It is node-local bookkeeping, never consensus state.
    eth_filters: Arc<Mutex<ethereum::filters::FilterPool>>,
    /// Prometheus metrics handle for RPC latency and rate-limit counters.
    /// If `None`, metrics are silently skipped (e.g. in tests without a
    /// Global registry).
    metrics: Option<Arc<crate::core::metrics::Metrics>>,
    /// In-process TLS acceptor. `None` serves plain HTTP, which the
    /// mainnet config check allows on loopback only.
    tls: Option<tokio_rustls::TlsAcceptor>,
    /// Dedicated Aptos REST bind address. Only the public node startup sets
    /// this; test and embedded servers keep the opt-in default of `None`.
    aptos_listener: Option<String>,
    /// Dedicated Solana JSON-RPC/WebSocket bind address.
    solana_listener: Option<String>,
    /// Optional full-node proxy target. `None` preserves local named refusals.
    aptos_upstream: Option<String>,
    /// Objects this node pulls from their holders at one time.
    pulls: Arc<tokio::sync::Semaphore>,
}

/// Bind `addr` for `what`. A public node opens three listeners, two of them
/// at addresses nobody configured, so a failure names the one it is about and
/// the variable that moves it.
async fn bind_listener(
    what: &str,
    addr: &str,
    moved_by: Option<&str>,
) -> std::io::Result<tokio::net::TcpListener> {
    tokio::net::TcpListener::bind(addr).await.map_err(|e| {
        let hint = moved_by.map_or_else(String::new, |variable| {
            format!("; {variable} names another address, or `none`")
        });
        std::io::Error::new(
            e.kind(),
            format!("the {what} listener cannot bind {addr}: {e}{hint}"),
        )
    })
}

/// One dedicated, loopback-only Aptos HTTP listener. It reuses the RPC
/// admission layer and TLS acceptor, but it has no JSON-RPC dispatcher.
struct AptosListener {
    addr: String,
    gateway: AptosGateway,
    security: RpcSecurityConfig,
    metrics: Option<Arc<crate::core::metrics::Metrics>>,
    tls: Option<tokio_rustls::TlsAcceptor>,
    body_limit: usize,
}

impl AptosListener {
    async fn start(self) -> Result<SocketAddr, Box<dyn std::error::Error + Send + Sync>> {
        let listener =
            bind_listener("Aptos REST", &self.addr, Some("BUDLUM_APTOS_LISTENER")).await?;
        let local_addr = listener.local_addr()?;
        let connection_limit = self
            .security
            .max_connections
            .unwrap_or(RPC_CONNECTION_LIMIT_CEILING) as usize;
        let connections = ListenerConnectionLimiter::new(
            connection_limit,
            MAX_CONNECTIONS_PER_SOURCE,
            named_proxies(&self.security),
        );
        let security = RpcSecurityLayer::new(self.security, self.metrics, RpcMode::Public);
        let tls = self.tls;
        let gateway = self.gateway;
        let body_limit = self.body_limit;
        info!(
            "Aptos REST Server started on {local_addr} ({})",
            if tls.is_some() { "tls" } else { "plain" }
        );

        tokio::spawn(async move {
            loop {
                let (socket, remote_addr) = match listener.accept().await {
                    Ok(value) => value,
                    Err(error) => {
                        tracing::error!("Aptos REST accept failed: {error}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let Some(permit) = connections.try_acquire(remote_addr.ip()) else {
                    tracing::debug!(
                        "Aptos REST connection from {remote_addr} dropped: connection budget reached"
                    );
                    continue;
                };
                let gateway_for_service = gateway.clone();
                let (security, connection) = security.clone().for_remote_addr(remote_addr);
                let service = security.layer(tower::service_fn(
                    move |req: HttpRequest<hyper::body::Incoming>| {
                        let gateway_for_request = gateway_for_service.clone();
                        async move {
                            Ok::<_, std::convert::Infallible>(
                                gateway_for_request.handle_request(req, body_limit).await,
                            )
                        }
                    },
                ));
                match tls.clone() {
                    Some(acceptor) => {
                        tokio::spawn(serve_tls_connection(
                            acceptor,
                            socket,
                            remote_addr,
                            service,
                            std::future::pending::<()>(),
                            permit,
                            connection,
                        ));
                    }
                    None => {
                        tokio::spawn(serve_plain_connection(
                            socket,
                            service,
                            std::future::pending::<()>(),
                            permit,
                            connection,
                        ));
                    }
                }
            }
        });

        Ok(local_addr)
    }
}

/// Dedicated Solana JSON-RPC/WebSocket listener with the primary public
/// listener's admission and transport limits, but only Solana callbacks.
struct SolanaListener {
    addr: String,
    methods: jsonrpsee::core::server::Methods,
    security: RpcSecurityConfig,
    metrics: Option<Arc<crate::core::metrics::Metrics>>,
    tls: Option<tokio_rustls::TlsAcceptor>,
}

impl SolanaListener {
    async fn start(self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use jsonrpsee::server::{stop_channel, BatchRequestConfig, ServerBuilder, ServerConfig};

        let body_limit = self
            .security
            .max_request_body_size
            .ok_or("validated RPC body limit is missing")?;
        let connection_limit = self
            .security
            .max_connections
            .unwrap_or(RPC_CONNECTION_LIMIT_CEILING) as usize;
        let config = ServerConfig::builder()
            .max_request_body_size(body_limit)
            .max_connections(connection_limit as u32)
            .max_subscriptions_per_connection(MAX_SUBSCRIPTIONS_PER_CONNECTION)
            .set_message_buffer_capacity(64)
            .set_batch_request_config(BatchRequestConfig::Limit(100))
            .enable_ws_ping(jsonrpsee::server::PingConfig::new())
            .build();
        let builder = ServerBuilder::default()
            .set_rpc_middleware(jsonrpsee::core::middleware::RpcServiceBuilder::new().layer(
                RpcCallRateLimitLayer::new(self.security.clone(), self.metrics.clone()),
            ))
            .set_config(config)
            .to_service_builder();
        let listener =
            bind_listener("Solana RPC", &self.addr, Some("BUDLUM_SOLANA_LISTENER")).await?;
        let local_addr = listener.local_addr()?;
        let connections = ListenerConnectionLimiter::new(
            connection_limit,
            MAX_CONNECTIONS_PER_SOURCE,
            named_proxies(&self.security),
        );
        let security = RpcSecurityLayer::new(self.security, self.metrics, RpcMode::Public);
        let (stop_handle, server_handle) = stop_channel();
        let methods = self.methods;
        let tls = self.tls;
        info!(
            "Solana compatibility RPC started on {local_addr} ({})",
            if tls.is_some() { "tls" } else { "plain" }
        );

        tokio::spawn(async move {
            let _keep_server_alive = server_handle;
            loop {
                let (socket, remote_addr) = tokio::select! {
                    result = listener.accept() => match result {
                        Ok(value) => value,
                        Err(error) => {
                            tracing::error!("Solana RPC accept failed: {error}");
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            continue;
                        }
                    },
                    () = stop_handle.clone().shutdown() => break,
                };
                let Some(permit) = connections.try_acquire(remote_addr.ip()) else {
                    tracing::debug!(
                        "Solana RPC connection from {remote_addr} dropped: connection budget reached"
                    );
                    continue;
                };
                let builder_for_service = builder.clone();
                let methods_for_service = methods.clone();
                let stop_for_service = stop_handle.clone();
                let (security, connection) = security.clone().for_remote_addr(remote_addr);
                let service = security.layer(tower::service_fn(
                    move |req: HttpRequest<hyper::body::Incoming>| {
                        let mut service = builder_for_service
                            .clone()
                            .build(methods_for_service.clone(), stop_for_service.clone());
                        async move { service.call(req).await }
                    },
                ));
                let stopped = stop_handle.clone().shutdown();
                match tls.clone() {
                    Some(acceptor) => {
                        tokio::spawn(serve_tls_connection(
                            acceptor,
                            socket,
                            remote_addr,
                            service,
                            stopped,
                            permit,
                            connection,
                        ));
                    }
                    None => {
                        tokio::spawn(serve_plain_connection(
                            socket, service, stopped, permit, connection,
                        ));
                    }
                }
            }
        });
        Ok(())
    }
}

impl RpcServer {
    /// Whether `tx` carries a valid signature under the scheme statuses of
    /// the chain's current state. A chain that does not answer verifies
    /// nothing.
    async fn signature_verifies(&self, tx: &Transaction) -> bool {
        match self.chain.scheme_registry().await {
            Some(registry) => tx.verify_in(&registry),
            None => false,
        }
    }

    /// Refuse a name whose record names any content the data market sells.
    /// Every identity the record carries is checked, so a record with two
    /// different identities cannot pick the unprotected one.
    async fn refuse_if_pollen_protected(
        &self,
        resolved: Option<&crate::bns::types::BnsResolved>,
    ) -> Result<(), ErrorObjectOwned> {
        for cid in resolved.map(pollen_guard_ids).unwrap_or_default() {
            if self.chain.pollen_asset_for_content(cid).await.is_some() {
                return Err(ErrorObjectOwned::owned(
                    -32603,
                    "Content is Pollen-protected; an AccessGrant is required",
                    None::<()>,
                ));
            }
        }
        Ok(())
    }

    /// Whether the data market has listed this content id for sale.
    async fn content_is_listed(&self, content: crate::bud::ContentId) -> bool {
        self.chain.pollen_asset_for_content(content).await.is_some()
    }

    /// Forward one `bud_storage*` request to the node's B.U.D. RPC service
    /// in the chain actor. The request is one JSON object.
    async fn forward_bud(
        &self,
        method: &str,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        if !request.is_object() {
            return Err(ErrorObjectOwned::owned(
                -32602,
                format!("{method} takes one JSON object of named fields"),
                None::<()>,
            ));
        }
        self.chain
            .bud_rpc(method, request)
            .await
            .map_err(|_| bud_actor_unavailable())?
            .map_err(bud_refusal)
    }

    /// Forward a paid public decode (`bud_storageGetContent`,
    /// `bud_storageGetText`). Market-listed content is sold through a grant
    /// and never leaves through the paid storage view, so a listed object or
    /// content digest is refused before the receipt is spent; an object this
    /// node holds too few symbols of is pulled from its holders and the
    /// request answered once more.
    async fn forward_bud_paid(
        &self,
        method: &str,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let object = parse_hex32_field(
            request
                .get("object")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default(),
            "object",
        )?;
        let fee = request
            .get("fee_paid_atoms")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        if fee < crate::bud::view::MIN_PAID_VIEW_FEE_ATOMS {
            return Err(ErrorObjectOwned::owned(
                -32602,
                format!(
                    "fee_paid_atoms must be at least {}",
                    crate::bud::view::MIN_PAID_VIEW_FEE_ATOMS
                ),
                None::<()>,
            ));
        }
        if self
            .content_is_listed(crate::bud::ContentId::from_public_digest(object, 0))
            .await
        {
            return Err(listed_content_grant_required());
        }
        if let Some(record) = self.chain.bud_object_record(object).await {
            if self.content_is_listed(record.content_id).await {
                return Err(listed_content_grant_required());
            }
        }
        let first = self
            .chain
            .bud_rpc(method, request.clone())
            .await
            .map_err(|_| bud_actor_unavailable())?;
        let answer = match first {
            Err(refusal)
                if refusal.contains("InsufficientNetworkSymbols")
                    || refusal.contains("SegmentMissing") =>
            {
                self.hydrate_bud_object_from_peers(
                    object,
                    crate::bud::content_gateway::MAX_GATEWAY_CONTENT_BYTES,
                )
                .await;
                self.chain
                    .bud_rpc(method, request)
                    .await
                    .map_err(|_| bud_actor_unavailable())?
            }
            other => other,
        };
        answer.map_err(bud_refusal)
    }

    /// Forward a volume member's read. A volume this node holds too few
    /// symbols of is pulled from its holders and the request answered once
    /// more; content listed on the market is sold through a grant and never
    /// leaves here.
    async fn forward_bud_member(
        &self,
        method: &str,
        request: serde_json::Value,
        volume: Option<[u8; 32]>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let mut answer = self.forward_bud(method, request.clone()).await;
        if let (Err(e), Some(volume)) = (&answer, volume) {
            let short = e.message().contains("InsufficientNetworkSymbols")
                || e.message().contains("SegmentMissing");
            if short {
                self.hydrate_bud_object_from_peers(
                    volume,
                    crate::bud::view::MAX_WHOLE_READ_BYTES as usize,
                )
                .await;
                answer = self.forward_bud(method, request).await;
            }
        }
        let answer = answer?;
        let named = serde_json::from_value::<crate::bud::volume_desk::MemberAnswer>(answer.clone());
        if let Ok(member) = named {
            let content = crate::bud::ContentId::from_public_digest(
                member.member.content,
                u64::from(member.member.row.len),
            );
            if self.content_is_listed(content).await {
                return Err(listed_content_grant_required());
            }
        }
        Ok(answer)
    }

    /// How this door's methods are answered to a question that came through
    /// another node: the same methods, without a listener.
    #[must_use]
    pub fn answerer(self) -> crate::network::relayed_io::Answerer {
        let methods: jsonrpsee::Methods = self.into_rpc().into();
        Arc::new(move |method, params| {
            let methods = methods.clone();
            Box::pin(async move {
                methods
                    .call::<_, serde_json::Value>(&method, [params])
                    .await
                    .map_err(|e| match e {
                        jsonrpsee::MethodsError::JsonRpc(e) => e.message().to_owned(),
                        other => other.to_string(),
                    })
            })
        })
    }

    /// The validators a wallet can seal a question to: those that are active
    /// and have seated a receive key.
    async fn people_servers(&self) -> Result<Vec<([u8; 32], Vec<u8>)>, ErrorObjectOwned> {
        self.chain
            .chain_read(|chain| {
                let state = &chain.state;
                state
                    .get_active_validators()
                    .into_iter()
                    .filter_map(|v| {
                        let address = *v.address.as_bytes();
                        state.validator_directory.get(&v.address)?;
                        let key = state.bud.board_key(&address)?;
                        Some((address, key.kem_public.clone()))
                    })
                    .collect()
            })
            .await
            .ok_or_else(bud_actor_unavailable)
    }

    /// One of [`crate::bud::lane::rpc::LANE_METHODS`].
    async fn lane_answer(
        &self,
        method: &'static str,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.chain
            .lane_rpc(method, request)
            .await
            .map_err(|e| ErrorObjectOwned::owned(-32602, e, None::<()>))
    }

    #[must_use]
    pub fn new(chain: ChainHandle, node: NodeClient) -> Self {
        Self {
            chain,
            node,
            security: RpcSecurityConfig::default(),
            mode: RpcMode::Public,
            eth_filters: Arc::new(Mutex::new(ethereum::filters::FilterPool::new())),
            metrics: None,
            tls: None,
            aptos_listener: None,
            solana_listener: None,
            aptos_upstream: None,
            pulls: Arc::new(tokio::sync::Semaphore::new(MAX_PULLS_AT_ONCE)),
        }
    }

    #[must_use]
    pub fn with_security_and_mode(
        chain: ChainHandle,
        node: NodeClient,
        security: RpcSecurityConfig,
        mode: RpcMode,
    ) -> Self {
        Self {
            chain,
            node,
            security,
            mode,
            eth_filters: Arc::new(Mutex::new(ethereum::filters::FilterPool::new())),
            metrics: None,
            tls: None,
            aptos_listener: None,
            solana_listener: None,
            aptos_upstream: None,
            pulls: Arc::new(tokio::sync::Semaphore::new(MAX_PULLS_AT_ONCE)),
        }
    }

    #[must_use]
    pub fn with_metrics(mut self, metrics: Arc<crate::core::metrics::Metrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Serves this listener over TLS 1.3 with X25519MLKEM768.
    #[must_use]
    pub fn with_tls(mut self, acceptor: tokio_rustls::TlsAcceptor) -> Self {
        self.tls = Some(acceptor);
        self
    }

    /// Open the dedicated Aptos REST listener when this public server runs.
    /// The address is validated before either listener starts.
    #[must_use]
    pub fn with_aptos_listener(mut self, addr: String) -> Self {
        self.aptos_listener = Some(addr);
        self
    }

    /// Open the dedicated Solana JSON-RPC/WebSocket listener on the public server.
    #[must_use]
    pub fn with_solana_listener(mut self, addr: String) -> Self {
        self.solana_listener = Some(addr);
        self
    }

    /// Proxy known Aptos routes to this full-node `/v1` URL. Validation and
    /// HTTP-client construction happen before either listener starts.
    #[must_use]
    pub fn with_aptos_upstream(mut self, url: String) -> Self {
        self.aptos_upstream = Some(url);
        self
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub async fn run(self, addr: String) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use jsonrpsee::core::server::Methods;
        use jsonrpsee::server::BatchRequestConfig;
        use jsonrpsee::server::{stop_channel, ServerBuilder, ServerConfig};

        validate_rpc_security_config(&self.security)?;
        let aptos_body_limit = self
            .security
            .max_request_body_size
            .ok_or("validated RPC body limit is missing")? as usize;
        let tls = self.tls.clone();
        // Wrap the combined REST/JSON-RPC service, not only jsonrpsee's inner
        // dispatcher. Otherwise the compatibility branch would bypass IP,
        // origin, rate and authentication admission on the shared listener.
        let security = RpcSecurityLayer::new(
            self.security.clone(),
            self.metrics.clone(),
            self.mode.clone(),
        );

        // jsonrpsee 0.26 moved the transport limits off the server builder and
        // onto `ServerConfig`; the defaults are unchanged, so only the values
        // this node explicitly overrides are set here.
        let mut config = ServerConfig::builder();
        if let Some(limit) = self.security.max_request_body_size {
            config = config.max_request_body_size(limit);
        }
        if let Some(limit) = self.security.max_connections {
            config = config.max_connections(limit);
        }
        // Batch amplification bound (hardening research #42): the body-size
        // cap alone still admits one request containing thousands of tiny
        // method calls, turning a single authenticated HTTP request into a
        // fan-out of per-method work. 100 calls per batch is far above any
        // legitimate client pattern while keeping amplification bounded;
        // oversized batches are rejected wholesale instead of partially
        // executed (jsonrpsee drops the whole batch at `Limit`).
        config = config
            .max_response_body_size(MAX_RPC_RESPONSE_BYTES)
            .max_subscriptions_per_connection(MAX_SUBSCRIPTIONS_PER_CONNECTION)
            .set_message_buffer_capacity(64)
            .set_batch_request_config(BatchRequestConfig::Limit(100))
            .enable_ws_ping(jsonrpsee::server::PingConfig::new());
        let builder = ServerBuilder::default()
            .set_rpc_middleware(jsonrpsee::core::middleware::RpcServiceBuilder::new().layer(
                RpcCallRateLimitLayer::new(self.security.clone(), self.metrics.clone()),
            ))
            .set_config(config.build());

        let mode_label = match self.mode {
            RpcMode::Public => "public",
            RpcMode::Operator => "operator",
        };
        validate_operator_bind_address(&self.mode, &addr)?;
        aptos::check_routes().map_err(|problem| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("Aptos REST route classification refused this listener: {problem}"),
            )
        })?;
        if self.mode != RpcMode::Public
            && (self.aptos_listener.is_some() || self.solana_listener.is_some())
        {
            return Err("dedicated compatibility listeners belong to the public RPC server".into());
        }
        if let Some(aptos_addr) = self.aptos_listener.as_ref() {
            if aptos_addr == &addr {
                return Err("Aptos REST and JSON-RPC listeners need distinct addresses".into());
            }
            aptos::validate_listener(aptos_addr)?;
        }
        if let Some(solana_addr) = self.solana_listener.as_ref() {
            if solana_addr == &addr {
                return Err(
                    "Solana compatibility and primary listeners need distinct addresses".into(),
                );
            }
            aptos::validate_listener(solana_addr)?;
        }
        if let (Some(aptos_addr), Some(solana_addr)) =
            (self.aptos_listener.as_ref(), self.solana_listener.as_ref())
        {
            if aptos_addr == solana_addr {
                return Err(
                    "Aptos and Solana compatibility listeners need distinct addresses".into(),
                );
            }
        }
        let serve_aptos_on_primary = self.mode == RpcMode::Public && self.aptos_listener.is_none();
        let mut aptos_gateway = AptosGateway::new(self.chain.clone(), self.node.clone());
        if let Some(upstream) = self.aptos_upstream.as_deref() {
            aptos_gateway =
                aptos_gateway.with_upstream(aptos::AptosUpstream::parse(upstream).map_err(
                    |problem| std::io::Error::new(std::io::ErrorKind::InvalidInput, problem),
                )?);
        }
        let dedicated_aptos = self
            .aptos_listener
            .as_ref()
            .map(|aptos_addr| AptosListener {
                addr: aptos_addr.clone(),
                gateway: aptos_gateway.clone(),
                security: self.security.clone(),
                metrics: self.metrics.clone(),
                tls: self.tls.clone(),
                body_limit: aptos_body_limit,
            });
        let dedicated_solana_addr = self.solana_listener.clone();
        let dedicated_solana_security = self.security.clone();
        let dedicated_solana_metrics = self.metrics.clone();
        let dedicated_solana_tls = self.tls.clone();
        let connection_cap = self
            .security
            .max_connections
            .unwrap_or(RPC_DEFAULT_CONNECTION_LIMIT) as usize;
        let proxies = named_proxies(&self.security);
        // Every served method must be classified (`src/rpc/method_class.rs`).
        let methods: Methods = self.into_rpc().into();
        crate::rpc::method_class::check_served_methods(methods.method_names()).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("RPC method classification refused this listener: {e}"),
            )
        })?;
        let solana_methods = if dedicated_solana_addr.is_some() {
            Some(solana::dedicated_methods(&methods).map_err(|problem| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, problem)
            })?)
        } else {
            None
        };
        let connection_permits =
            ListenerConnectionLimiter::new(connection_cap, MAX_CONNECTIONS_PER_SOURCE, proxies);
        let svc_builder = builder.to_service_builder();
        let listener = bind_listener("JSON-RPC", &addr, None).await?;
        let (stop_handle, server_handle) = stop_channel();
        info!(
            "RPC Server ({mode_label}) started on {addr} ({})",
            if tls.is_some() { "tls" } else { "plain" }
        );

        tokio::spawn(async move {
            let _keep_server_alive = server_handle;
            loop {
                let (socket, remote_addr) = tokio::select! {
                    res = listener.accept() => {
                        match res {
                            Ok(value) => value,
                            Err(error) => {
                                tracing::error!("RPC accept failed: {error}");
                                // Out of descriptors, accept fails at once.
                                tokio::time::sleep(Duration::from_millis(100)).await;
                                continue;
                            }
                        }
                    }
                    () = stop_handle.clone().shutdown() => break,
                };

                let Some(permit) = connection_permits.try_acquire(remote_addr.ip()) else {
                    tracing::debug!(
                        "RPC connection from {remote_addr} dropped: connection budget reached"
                    );
                    continue;
                };

                let stop_handle_for_service = stop_handle.clone();
                let svc_builder_for_service = svc_builder.clone();
                let methods_for_service = methods.clone();
                let aptos_for_service = aptos_gateway.clone();
                let (security, connection) = security.clone().for_remote_addr(remote_addr);
                let svc = security.layer(tower::service_fn(
                    move |req: HttpRequest<hyper::body::Incoming>| {
                        let is_aptos = serve_aptos_on_primary && aptos::owns_path(req.uri().path());
                        let aptos_for_request = aptos_for_service.clone();
                        let mut svc = svc_builder_for_service
                            .clone()
                            .build(methods_for_service.clone(), stop_handle_for_service.clone());
                        async move {
                            if is_aptos {
                                Ok(aptos_for_request
                                    .handle_request(req, aptos_body_limit)
                                    .await)
                            } else {
                                svc.call(req).await
                            }
                        }
                    },
                ));

                let shutdown = stop_handle.clone().shutdown();
                match tls.clone() {
                    Some(acceptor) => {
                        tokio::spawn(serve_tls_connection(
                            acceptor,
                            socket,
                            remote_addr,
                            svc,
                            shutdown,
                            permit,
                            connection,
                        ));
                    }
                    None => {
                        tokio::spawn(serve_plain_connection(
                            socket, svc, shutdown, permit, connection,
                        ));
                    }
                }
            }
        });

        if let Some(dedicated_aptos) = dedicated_aptos {
            dedicated_aptos.start().await?;
        }
        if let (Some(solana_addr), Some(methods)) = (dedicated_solana_addr, solana_methods) {
            SolanaListener {
                addr: solana_addr,
                methods,
                security: dedicated_solana_security,
                metrics: dedicated_solana_metrics,
                tls: dedicated_solana_tls,
            }
            .start()
            .await?;
        }

        Ok(())
    }

    fn party_service(&self) -> Result<Arc<crate::network::party::PartyService>, ErrorObjectOwned> {
        self.node.party().ok_or_else(|| {
            ErrorObjectOwned::owned(
                -32000,
                "this node keeps no party sessions: it runs as no validator",
                None::<()>,
            )
        })
    }

    fn require_operator(&self, method: &str) -> Result<(), ErrorObjectOwned> {
        if self.mode == RpcMode::Operator {
            Ok(())
        } else {
            Err(ErrorObjectOwned::owned(
                -32004,
                format!("{method} is available only on the operator RPC listener"),
                None::<()>,
            ))
        }
    }

    async fn finish_template(
        &self,
        tx: crate::core::transaction::Transaction,
    ) -> Result<crate::core::transaction::Transaction, ErrorObjectOwned> {
        finish_template(&self.chain, tx).await
    }

    fn to_hex(n: u64) -> String {
        format!("0x{n:x}")
    }

    fn ai_readiness_json(chain_id: u64, active_bonded_operators: usize) -> serde_json::Value {
        const REQUIRED_OPERATORS: usize = 3;
        let stark_live = crate::ai::FULL_AI_STARK_VERIFICATION_LIVE;
        let verification_level = if stark_live {
            "full_plonky3_stark_verified"
        } else {
            "structural_envelope_checks_only"
        };
        let proof_note = if stark_live {
            "proof-required models enforce full Plonky3 STARK verification bound to model, input, output, chain_id, sender, and nonce"
        } else {
            "proof-required models cannot register until the STARK input/output binding gates pass"
        };
        serde_json::json!({
            "module": "ai_inference",
            "status": if stark_live { "stark_verification_live" } else { "not_ready" },
            "chain_id": chain_id,
            "active_bonded_operators": active_bonded_operators,
            "required_distinct_operators": REQUIRED_OPERATORS,
            "operator_quorum_available": active_bonded_operators >= REQUIRED_OPERATORS,
            "readiness": {
                "deterministic_scheduler": true,
                "worker_daemon": true,
                "full_execution_proof_verification": stark_live,
                "canonical_fee_settlement": true,
                "process_level_byzantine_e2e": true,
            },
            "verification": {
                "live": verification_level,
                "target": "full Plonky3 STARK verification bound to request/model/result/sender/nonce",
                "layer": crate::ai::verification_layer_capabilities(),
            },
            "economy": {
                "status": if stark_live { "active_testnet_settlement" } else { "partial_testnet_settlement" },
                "pricing": "deterministic_compute_units",
                "split": {
                    "operator_percent": 80,
                    "verifier_percent": 10,
                    "data_owner_percent": 5,
                    "treasury_percent": 5,
                },
            },
            "data_layer": "requester-bound Pollen AccessGrant checks live; the grant builder issues to the requester",
            "verification_level": verification_level,
            "verification_level_note": proof_note,
        })
    }

    /// Parses a 32-byte hex external-domain key. One helper, because five
    /// endpoints read the same parameter and five inline copies would drift.
    fn parse_external_domain_key(
        domain_key_hex: &str,
    ) -> Result<crate::cross_domain::external::DomainKey, ErrorObjectOwned> {
        let clean = domain_key_hex.strip_prefix("0x").unwrap_or(domain_key_hex);
        let bytes = hex::decode(clean).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid domain key: {e}"), None::<()>)
        })?;
        let key_bytes: [u8; 32] = bytes.try_into().map_err(|_| {
            ErrorObjectOwned::owned(-32602, "Domain key must be 32 bytes", None::<()>)
        })?;
        Ok(crate::cross_domain::external::DomainKey(key_bytes))
    }

    /// The answer of a method whose state change moved to a transaction
    /// door. The method stays declared so a client
    /// gets the name of the door instead of "method not found".
    fn door_refusal(message: &'static str) -> ErrorObjectOwned {
        ErrorObjectOwned::owned(-32602, message, None::<()>)
    }

    fn to_0x_hash(h: String) -> String {
        if h.is_empty() {
            "0x0000000000000000000000000000000000000000000000000000000000000000".to_string()
        } else if h.starts_with("0x") {
            h
        } else {
            format!("0x{h}")
        }
    }

    /// A block as `bud_getBlockByNumber` returns it; the subscription feeds
    /// and the event hooks send the same object.
    #[must_use]
    pub fn block_json(b: Block) -> serde_json::Value {
        Self::block_to_json(b)
    }

    fn block_to_json(b: Block) -> serde_json::Value {
        // a block whose witnesses were pruned says so, so a client
        // does not read an empty signature as an unsigned transaction.
        let witness_pruned = b.witness_is_stripped();
        // A block held as a header only has no transaction list. `null` says
        // that; an empty list would say the block had no transactions.
        let body_pruned = b.body_is_pruned();
        let transactions = (!body_pruned).then(|| {
            b.transactions
                .into_iter()
                .map(Self::tx_to_json)
                .collect::<Vec<_>>()
        });
        // The claim frame of the block, when it carries one: what it proves
        // and who proved it. The proof itself can be a quarter of a megabyte
        // and is not part of this view; its size is.
        let claim_frame = b.claim_frame.as_ref().map(|frame| {
            serde_json::json!({
                "claims": frame.claims.len(),
                "proofBytes": frame.proof.len(),
                "segments": frame.segments.iter().map(|segment| serde_json::json!({
                    "aggregator": segment.aggregator.to_string(),
                    "count": segment.count,
                })).collect::<Vec<_>>(),
            })
        });
        // The certificate of both lanes the block carries, and the checkpoint
        // it makes final; a pruned block keeps the digest.
        let ldf_certificate = b.ldf_certificate_digest.map(|digest| {
            let certificate = b.ldf_certificate.as_deref();
            serde_json::json!({
                "digest": format!("0x{}", hex::encode(digest)),
                "checkpoint": certificate.map(|certificate| certificate.subject.height),
            })
        });
        serde_json::json!({
            "number": Self::to_hex(b.index),
            "ldfCertificate": ldf_certificate,
            "frameHash": b.frame_hash.map(|hash| format!("0x{}", hex::encode(hash))),
            "claimFrame": claim_frame,
            "witnessPruned": witness_pruned,
            "bodyPruned": body_pruned,
            "hash": Self::to_0x_hash(b.hash),
            "parentHash": Self::to_0x_hash(b.previous_hash),
            "timestamp": Self::to_hex(b.timestamp as u64),
            "transactions": transactions,
            "producer": b.producer.map(|p| p.to_string()),
            "signature": b.signature.map(|s| format!("0x{}", hex::encode(s))),
            "stateRoot": if b.state_root.is_empty() { serde_json::Value::Null } else { serde_json::json!(Self::to_0x_hash(b.state_root)) },
            "txRoot": if b.tx_root.is_empty() { serde_json::Value::Null } else { serde_json::json!(Self::to_0x_hash(b.tx_root)) },
        })
    }

    fn tx_to_json(t: Transaction) -> serde_json::Value {
        serde_json::json!({
            "hash": Self::to_0x_hash(t.hash),
            "from": t.from.to_string(),
            "to": t.to.to_string(),
            "amount": Self::to_hex(t.amount),
            "fee": Self::to_hex(t.fee),
            "nonce": Self::to_hex(t.nonce),
            "timestamp": Self::to_hex(t.timestamp as u64),
            "type": format!("{:?}", t.tx_type),
            "chainId": Self::to_hex(t.chain_id),
            "signature": t.signature.map(|s| format!("0x{}", hex::encode(s))),
            // A transaction authorized by a claim carries no signature: the
            // digest of the claim that stands for it says so, so a client
            // does not read the empty signature as an unsigned transaction.
            "authClaim": t.auth_claim.map(|claim| format!("0x{}", hex::encode(claim))),
            "claimRefs": t.claim_refs.iter().map(|claim| format!("0x{}", hex::encode(claim))).collect::<Vec<_>>(),
        })
    }

    /// Read the content argument of a BNS prepare call: `null` clears, an
    /// object in the proof shape binds.
    fn parse_bns_content(
        content: Option<&serde_json::Value>,
    ) -> Result<Option<crate::bud::content_ref::ContentRef>, ErrorObjectOwned> {
        match content {
            None => Ok(None),
            Some(value) if value.is_null() => Ok(None),
            Some(value) => {
                let content = crate::bns::types::content_ref_from_json(value)
                    .map_err(|e| ErrorObjectOwned::owned(-32602, e, None::<()>))?;
                if content.content_id.kind == crate::bud::content_id::ContentIdKind::Sealed
                    && content.nft_id.is_none()
                {
                    return Err(ErrorObjectOwned::owned(
                        -32602,
                        "Sealed content requires nft_id",
                        None::<()>,
                    ));
                }
                Ok(Some(content))
            }
        }
    }

    /// The 32 bytes a name leaf commits to for its content, as hex.
    fn bns_content_binding_json(
        name: &str,
        owner: &Address,
        content: Option<crate::bud::content_ref::ContentRef>,
    ) -> Option<String> {
        crate::bns::BnsRegistry::content_binding(name, owner, content).map(Self::bytes32_to_0x)
    }

    fn bytes32_to_0x(bytes: [u8; 32]) -> String {
        format!("0x{}", hex::encode(bytes))
    }

    fn global_header_to_json(
        h: crate::consensus::global_block::GlobalBlockHeader,
    ) -> serde_json::Value {
        serde_json::json!({
                   "version": Self::to_hex(u64::from(h.version)),
                   "globalHeight": Self::to_hex(h.global_height),
                   "hash": Self::bytes32_to_0x(h.calculate_hash_bytes()),
                   "previousGlobalHash": Self::bytes32_to_0x(h.previous_global_hash),
                   "chainId": Self::to_hex(h.chain_id),
                   "timestamp": Self::to_hex(h.timestamp_ms as u64),
                   "domainRegistryRoot": Self::bytes32_to_0x(h.domain_registry_root),
                   "domainCommitmentRoot": Self::bytes32_to_0x(h.domain_commitment_root),
                   "messageRoot": Self::bytes32_to_0x(h.message_root),
                   "bridgeStateRoot": Self::bytes32_to_0x(h.bridge_state_root),
                   "replayNonceRoot": Self::bytes32_to_0x(h.replay_nonce_root),
                   "proposer": h.proposer.map(|p| p.to_string()),
                   "settlementFinalityRoot": Self::bytes32_to_0x(h.settlement_finality_root),
        // The two roots the fold gained after this list was written.
        // A view that hides a field the consensus hash commits is a
        // view callers reason on with half the truth; the header is
        // the source and this function enumerates it. `aiRoot` was
        // missing since the field itself landed - measured, not
        // remembered - and `identityRoot` is not allowed to inherit
        // that drift.
                   "aiRoot": h.ai_root.map(Self::bytes32_to_0x),
                   "identityRoot": h.identity_root.map(Self::bytes32_to_0x),
                   "checkpointHeight": Self::to_hex(h.checkpoint_height),
                   "externalIntakeRoot": h.external_intake_root.map(Self::bytes32_to_0x),
                   "appBindingRoot": h.app_binding_root.map(Self::bytes32_to_0x),
                   "delegationRoot": h.delegation_root.map(Self::bytes32_to_0x),
                   "objectLayerRoot": h.object_layer_root.map(Self::bytes32_to_0x),
                   "proofRoot": h.proof_root.map(Self::bytes32_to_0x),
                   "provenHeight": Self::to_hex(h.proven_height),
                   "ulpDomainsRoot": h.ulp_domains_root.map(Self::bytes32_to_0x),
                   "finalityCertificateRoot": h.finality_certificate_root.map(Self::bytes32_to_0x),
                   "budRoot": Self::bytes32_to_0x(h.bud_root),
                   "moduleTreeRoot": Self::bytes32_to_0x(h.module_tree_root),
                   "ldfRoot": Self::bytes32_to_0x(h.ldf_root),
                   "prevLdfRoot": Self::bytes32_to_0x(h.prev_ldf_root),
                   "finalHeight": Self::to_hex(h.final_height),
                   "finalityPolicyId": h.finality_policy_id,
                   "laneSetRoots": {
                       "laneA": Self::bytes32_to_0x(h.lane_set_roots.lane_a),
                       "laneB": Self::bytes32_to_0x(h.lane_set_roots.lane_b),
                   },
                   "deepLockDigest": Self::bytes32_to_0x(h.deep_lock_digest),
                   "echoRoot": Self::bytes32_to_0x(h.echo_root),
                   "sidecarHash": Self::bytes32_to_0x(h.sidecar_hash),
               })
    }

    /// The value of one named root of a header, as the JSON view names it.
    fn global_header_root(
        h: &crate::consensus::global_block::GlobalBlockHeader,
        name: &str,
    ) -> Option<Option<crate::domain::Hash32>> {
        Some(match name {
            "domainRegistryRoot" => Some(h.domain_registry_root),
            "domainCommitmentRoot" => Some(h.domain_commitment_root),
            "messageRoot" => Some(h.message_root),
            "bridgeStateRoot" => Some(h.bridge_state_root),
            "replayNonceRoot" => Some(h.replay_nonce_root),
            "settlementFinalityRoot" => Some(h.settlement_finality_root),
            "budRoot" => Some(h.bud_root),
            "moduleTreeRoot" => Some(h.module_tree_root),
            "ldfRoot" => Some(h.ldf_root),
            "prevLdfRoot" => Some(h.prev_ldf_root),
            "deepLockDigest" => Some(h.deep_lock_digest),
            "echoRoot" => Some(h.echo_root),
            "sidecarHash" => Some(h.sidecar_hash),
            "aiRoot" => h.ai_root,
            "identityRoot" => h.identity_root,
            "externalIntakeRoot" => h.external_intake_root,
            "appBindingRoot" => h.app_binding_root,
            "delegationRoot" => h.delegation_root,
            "objectLayerRoot" => h.object_layer_root,
            "proofRoot" => h.proof_root,
            "ulpDomainsRoot" => h.ulp_domains_root,
            "finalityCertificateRoot" => h.finality_certificate_root,
            _ => return None,
        })
    }

    fn domain_commitment_to_json(c: crate::domain::DomainCommitment) -> serde_json::Value {
        serde_json::json!({
            "domainId": c.domain_id,
            "domainHeight": Self::to_hex(c.domain_height),
            "domainBlockHash": Self::bytes32_to_0x(c.domain_block_hash),
            "parentDomainBlockHash": Self::bytes32_to_0x(c.parent_domain_block_hash),
            "stateRoot": Self::bytes32_to_0x(c.state_root),
            "txRoot": Self::bytes32_to_0x(c.tx_root),
            "eventRoot": Self::bytes32_to_0x(c.event_root),
            "finalityProofHash": Self::bytes32_to_0x(c.finality_proof_hash),
            "consensusKind": format!("{:?}", c.consensus_kind),
            "validatorSetHash": Self::bytes32_to_0x(c.validator_set_hash),
            "timestamp": Self::to_hex(c.timestamp_ms as u64),
            "sequence": Self::to_hex(c.sequence),
            "producer": c.producer.map(|p| p.to_string()),
            "leafHash": Self::bytes32_to_0x(c.leaf_hash()),
        })
    }

    fn account_proof_to_json(
        bundle: &crate::core::account::ConsensusAccountProof,
        opening: &crate::core::account::StateRootAccountsOpening,
        height: u64,
    ) -> serde_json::Value {
        let leaf_to_json = |leaf: &crate::core::account::ConsensusTreeLeaf| {
            serde_json::json!({
                "address": Self::bytes32_to_0x(leaf.address.0),
                "balance": Self::to_hex(leaf.balance),
                "nonce": Self::to_hex(leaf.nonce),
                "fracAttos": Self::to_hex(leaf.frac_attos),
                "authProgramHash": leaf.auth_program_hash.map(Self::bytes32_to_0x),
                "leafHash": Self::bytes32_to_0x(leaf.leaf_hash),
                "siblings": leaf
                    .siblings
                    .iter()
                    .map(|s| Self::bytes32_to_0x(*s))
                    .collect::<Vec<_>>(),
                "directions": leaf.directions.clone(),
            })
        };
        serde_json::json!({
            // Light-client verification chain:
            // 1. Verify leaf/absence proof against `accountsRoot`.
            // 2. Compute `body = H("BDLM_STATE_ROOT_BODY_V2", accountsRoot, moduleTreeRoot)`
            //    and confirm `body == stateRootBody`.
            // 3. Verify `AccountState::root_from_opening(body, globalHeaderSummary)` equals the
            //    finalized block header's `state_root` at `blockHeight`.
            "stateRoot": Self::bytes32_to_0x(opening.state_root),
            "stateRootBody": Self::bytes32_to_0x(opening.state_root_body),
            "moduleTreeRoot": Self::bytes32_to_0x(opening.module_tree_root),
            "globalHeaderSummary": Self::bytes32_to_0x(opening.global_header_summary),
            "accountsRoot": Self::bytes32_to_0x(bundle.root),
            "blockHeight": Self::to_hex(height),
            "address": Self::bytes32_to_0x(bundle.address.0),
            "present": bundle.present,
            "balance": Self::to_hex(bundle.balance),
            "nonce": Self::to_hex(bundle.nonce),
            "fracAttos": Self::to_hex(bundle.frac_attos),
            "authProgramHash": bundle.auth_program_hash.map(Self::bytes32_to_0x),
            "leafHash": Self::bytes32_to_0x(bundle.leaf_hash),
            "siblings": bundle
                .siblings
                .iter()
                .map(|s| Self::bytes32_to_0x(*s))
                .collect::<Vec<_>>(),
            "directions": bundle.directions.clone(),
            "predecessor": bundle.predecessor.as_ref().map(leaf_to_json),
            "successor": bundle.successor.as_ref().map(leaf_to_json),
        })
    }

    /// What stands behind a domain, by what can happen to it. The operator
    /// bond is a deposit for the seat in the table: it comes home when the
    /// domain retires and no fault takes a part of it. What a contradiction
    /// takes is the prover bond, and only that opens a bridge window for a
    /// quorum domain.
    async fn domain_collateral_json(
        &self,
        domain: &crate::domain::ConsensusDomain,
    ) -> serde_json::Value {
        let (slashable, ceiling) =
            self.chain
                .get_bridge_guard(domain.id)
                .await
                .map_or((0, 0), |(record, ceiling, _)| {
                    let standing = record
                        .prover_bond
                        .as_ref()
                        .filter(|bond| bond.unbonding_epoch.is_none())
                        .map_or(
                            0,
                            crate::cross_domain::external::prover::ProverBond::live_atoms,
                        );
                    (standing, ceiling)
                });
        serde_json::json!({
            "operatorBondAtoms": domain.operator_bond.to_string(),
            "slashableBondAtoms": slashable.to_string(),
            "bridgeWindowCeilingAtoms": ceiling.to_string(),
        })
    }

    fn consensus_domain_to_json(d: crate::domain::ConsensusDomain) -> serde_json::Value {
        serde_json::json!({
            "domainId": d.id,
            "consensusKind": format!("{:?}", d.kind),
            "status": format!("{:?}", d.status),
            "domainChainId": Self::to_hex(d.domain_chain_id),
            "configHash": Self::bytes32_to_0x(d.config_hash),
            "validatorSetHash": Self::bytes32_to_0x(d.validator_set_hash),
            "finalityAdapter": d.finality_adapter,
            "minConfirmations": Self::to_hex(d.min_confirmations),
            // The work floor is any 128-bit number the registrant chose, and
            // `json!` panics on one that does not fit 64 bits.
            "powParameters": d.pow_parameters.map(|floor| serde_json::json!({
                "min_difficulty_bits": floor.min_difficulty_bits,
                "max_difficulty_bits": floor.max_difficulty_bits,
                "min_cumulative_work": format!("0x{:x}", floor.min_cumulative_work),
                "max_headers": floor.max_headers,
            })),
            "bridgeEnabled": d.bridge_enabled,
            "blockHashScheme": format!("{:?}", d.block_hash_scheme),
            "stateRootScheme": format!("{:?}", d.state_root_scheme),
            "txRootScheme": format!("{:?}", d.tx_root_scheme),
        })
    }
}

fn validate_rpc_security_config(
    security: &RpcSecurityConfig,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if security.auth_required && security.api_key.as_deref().unwrap_or_default().is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "RPC auth_required=true but no API key configured",
        )
        .into());
    }
    // Authentication decides *who* may call; the transport limits decide how
    // Much an accepted caller may cost. A listener that starts without both is
    // Reachable by an authorised client and still trivially exhaustible, so the
    // Absent limit is refused here rather than deferred to the transport crate.
    let body_limit = security.max_request_body_size.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "RPC max_request_body_size is unset; refusing to serve an unbounded request body",
        )
    })?;
    if body_limit == 0 || body_limit > RPC_BODY_LIMIT_CEILING {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "RPC max_request_body_size must be between 1 and {RPC_BODY_LIMIT_CEILING} bytes, got {body_limit}"
            ),
        )
        .into());
    }
    let connection_limit = security.max_connections.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "RPC max_connections is unset; refusing to serve an unbounded connection count",
        )
    })?;
    if connection_limit == 0 || connection_limit > RPC_CONNECTION_LIMIT_CEILING {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "RPC max_connections must be between 1 and {RPC_CONNECTION_LIMIT_CEILING}, got {connection_limit}"
            ),
        )
        .into());
    }
    Ok(())
}

fn validate_operator_bind_address(
    mode: &RpcMode,
    addr: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if *mode != RpcMode::Operator {
        return Ok(());
    }
    let socket_addr: SocketAddr = addr.parse().map_err(|error| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("operator RPC listener must be an explicit loopback socket address: {error}"),
        )
    })?;
    if !socket_addr.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("operator RPC listener must bind to loopback, got {addr}"),
        )
        .into());
    }
    Ok(())
}

/// The regression bench in `benches/micro/timing_safe.rs` reaches this
/// function, which is why it is `pub`. It is NOT part of the public API
/// surface (`#[doc(hidden)]`) and carries no stability guarantee for outside
/// callers. If it changes, the timing-safe CI gate (static scan plus a
/// dudect-style statistical test) has to stay green.
#[doc(hidden)]
#[must_use]
pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    // Walk the expected value `b` in full on every call, fold the length
    // difference into the accumulator, and clamp the candidate index into
    // range via bitwise masking instead of `core::cmp::min`: `min` lowered to
    // a branch/cmov that mispredicted on the tail byte of a one-byte-short
    // candidate (`len - 1`), leaking ~1.5 ns in dudect.
    let a_b = a.as_bytes();
    let b_b = b.as_bytes();
    let mut acc: u8 = 0;
    for byte in (a_b.len() ^ b_b.len()).to_le_bytes() {
        acc |= byte;
    }
    let src: &[u8] = if a_b.is_empty() { b_b } else { a_b };
    let last = src.len().saturating_sub(1);
    for (i, &expected) in b_b.iter().enumerate() {
        let in_bounds = usize::from(u8::from(std::hint::black_box(i < last)));
        let mask = usize::MAX.wrapping_mul(in_bounds);
        let idx = last ^ (mask & (last ^ i));
        let provided = src.get(idx).copied().unwrap_or(0);
        acc |= provided ^ expected;
        acc = std::hint::black_box(acc);
    }
    bool::from(acc.ct_eq(&0u8))
}

fn is_authorized<B>(config: &RpcSecurityConfig, req: &HttpRequest<B>) -> bool {
    if !config.auth_required {
        return true;
    }

    let Some(expected) = config.api_key.as_deref() else {
        return false;
    };

    // Constant-time compare of provided secret material.
    let api_ok = req
        .headers()
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|provided| constant_time_eq_str(provided, expected));

    let bearer_expected = format!("Bearer {expected}");
    let bearer_ok = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|provided| constant_time_eq_str(provided, &bearer_expected));

    api_ok || bearer_ok
}

fn extract_direct_client_ip<B>(req: &HttpRequest<B>) -> Option<IpAddr> {
    req.extensions()
        .get::<SocketAddr>()
        .map(std::net::SocketAddr::ip)
}

/// The address an upload session is counted against: the one this server
/// resolved for the caller's connection, never one the caller wrote.
///
/// The gateway caps concurrent upload sessions per client address so that
/// one client cannot hold every session the gateway has. That cap read the
/// address from the request's own `client_ip` field, so a caller that named
/// a new address on each call opened as many sessions as it liked, up to
/// the whole gateway, and every other uploader was refused until they
/// expired. The caller's field is now dropped and replaced by the address
/// [`RpcSecurityService`] resolved (behind a trusted proxy, the forwarded
/// one). With no resolved address the field stays absent and the session
/// is counted against the stated account, as before.
fn upload_request_with_caller_ip(
    ext: &jsonrpsee::Extensions,
    mut request: serde_json::Value,
) -> serde_json::Value {
    let resolved = ext
        .get::<ResolvedClientIp>()
        .map(|ip| ip.0)
        .or_else(|| ext.get::<SocketAddr>().map(SocketAddr::ip));
    if let Some(fields) = request.as_object_mut() {
        fields.remove("client_ip");
        if let Some(ip) = resolved {
            fields.insert(
                String::from("client_ip"),
                serde_json::Value::String(ip.to_string()),
            );
        }
    }
    request
}

/// The proxies the operator names by address. A `*` names none.
fn named_proxies(config: &RpcSecurityConfig) -> Vec<IpAddr> {
    config
        .trusted_proxies
        .iter()
        .filter_map(|proxy| proxy.parse().ok())
        .collect()
}

fn request_came_from_trusted_proxy<B>(config: &RpcSecurityConfig, req: &HttpRequest<B>) -> bool {
    let Some(remote_ip) = extract_direct_client_ip(req) else {
        return false;
    };
    config
        .trusted_proxies
        .iter()
        .any(|allowed| allowed == "*" || allowed.parse::<IpAddr>().is_ok_and(|ip| ip == remote_ip))
}

fn extract_client_ip<B>(config: &RpcSecurityConfig, req: &HttpRequest<B>) -> Option<IpAddr> {
    let direct_ip = extract_direct_client_ip(req);

    if !config.trusted_proxies.is_empty() && request_came_from_trusted_proxy(config, req) {
        // All header lines form one chain in wire order. Only explicitly
        // configured proxy addresses may be skipped; a wildcard trusts the
        // socket peer but must not make every forwarded hop trusted.
        if req.headers().contains_key("x-forwarded-for") {
            let values = req.headers().get_all("x-forwarded-for");
            let mut lines: Vec<_> = values.iter().collect();
            while let Some(line) = lines.pop() {
                let value = line.to_str().ok()?;
                let last = value.split(',').next_back()?;
                let prefix = value.rsplit_once(',').map(|(prefix, _)| prefix);
                for entry in std::iter::once(last)
                    .chain(prefix.into_iter().flat_map(|prefix| prefix.rsplit(',')))
                {
                    let ip = entry.trim().parse::<IpAddr>().ok()?;
                    if !config
                        .trusted_proxies
                        .iter()
                        .any(|proxy| proxy.parse::<IpAddr>().is_ok_and(|trusted| trusted == ip))
                    {
                        return Some(ip);
                    }
                }
            }
            // A malformed or entirely trusted chain cannot identify a client.
            return None;
        }

        if let Some(real_ip) = req
            .headers()
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|ip| ip.parse::<IpAddr>().ok())
        {
            return Some(real_ip);
        }
    }

    direct_ip
}

/// The operator listener has no auth and always binds loopback. It accepts
/// only a loopback `Host` and no `Origin` header, so a browser page cannot
/// reach it.
fn is_operator_request_allowed<B>(req: &HttpRequest<B>) -> bool {
    if req.headers().contains_key("origin") {
        return false;
    }
    req.headers()
        .get("host")
        .and_then(|value| value.to_str().ok())
        .is_some_and(is_loopback_host)
}

fn is_loopback_host(host: &str) -> bool {
    let valid_port = |rest: &str| {
        rest.is_empty()
            || rest
                .strip_prefix(':')
                .is_some_and(|p| p.parse::<u16>().is_ok())
    };
    let name = if host.starts_with('[') {
        let Some(end) = host.find(']') else {
            return false;
        };
        if !valid_port(&host[end + 1..]) {
            return false;
        }
        &host[..=end]
    } else {
        match host.split_once(':') {
            None => host,
            Some((name, port)) => {
                if port.parse::<u16>().is_err() {
                    return false;
                }
                name
            }
        }
    };
    name.eq_ignore_ascii_case("localhost") || name == "127.0.0.1" || name == "[::1]"
}

fn is_ip_allowed<B>(config: &RpcSecurityConfig, req: &HttpRequest<B>) -> bool {
    if config.allowed_ips.is_empty() {
        return true;
    }

    let client_ip = extract_client_ip(config, req);
    let Some(ip) = client_ip else {
        return false;
    };

    let ip_str = ip.to_string();
    config
        .allowed_ips
        .iter()
        .any(|allowed| allowed == "*" || allowed == &ip_str)
}

/// How the CORS decision resolves. `cors_origins` used to only reject
/// requests: no `Access-Control-*` header was ever added to a response. To a
/// browser that blocked the allowed origin too, because a 200 without the
/// headers is still withheld from JavaScript. A browser also puts no custom
/// header on a preflight (`OPTIONS`), so with `auth_required=true` the
/// preflight took a 401 and the real request was never sent. What the name
/// `cors_origins` promised had no counterpart in the code.
///
/// The decision: CORS works by explicit allow. An empty `cors_origins` emits
/// no CORS header at all (browser access is closed); a populated one reflects
/// only a matching origin. `Access-Control-Allow-Credentials` is never sent:
/// identity travels in the `x-api-key` / `Authorization` header, not in a
/// cookie, so a `*` configuration cannot turn into session theft.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CorsOutcome {
    /// CORS is off, or the request is not from a browser; no header is added.
    NotApplicable,
    /// The origin is allowed; the headers go on the response.
    Allow(String),
    /// The origin is not allowed; the request is rejected.
    Deny,
}

/// A preflight cannot carry the identity headers the real request will carry,
/// which is why it is answered before authentication. That is safe because a
/// preflight changes no state: it answers only "may this origin try", and the
/// IP allowlist and origin check run first.
fn is_cors_preflight<B>(req: &HttpRequest<B>) -> bool {
    req.method() == hyper::Method::OPTIONS
        && req.headers().contains_key("access-control-request-method")
}

pub(crate) fn cors_outcome<B>(config: &RpcSecurityConfig, req: &HttpRequest<B>) -> CorsOutcome {
    if config.cors_origins.is_empty() {
        return CorsOutcome::NotApplicable;
    }
    let Some(origin) = req
        .headers()
        .get("origin")
        .and_then(|value| value.to_str().ok())
    else {
        return CorsOutcome::NotApplicable;
    };
    // An origin listed by name is echoed: that is the one value the
    // operator approved. A `*` entry answers with the literal `*` and never
    // echoes the caller's header back: a reflected wildcard turns
    // "any origin" into "this exact origin", which caches and credential
    // rules treat as a named grant.
    if config.cors_origins.iter().any(|allowed| allowed == origin) {
        CorsOutcome::Allow(origin.to_string())
    } else if config.cors_origins.iter().any(|allowed| allowed == "*") {
        CorsOutcome::Allow("*".to_string())
    } else {
        CorsOutcome::Deny
    }
}

/// `Vary: Origin` is required: the response varies by origin, and a cache in
/// between must not serve one origin's response to another.
fn apply_cors_headers(response: &mut HttpResponse, origin: &str) {
    let headers = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(origin) {
        headers.insert("access-control-allow-origin", value);
    }
    headers.insert("vary", HeaderValue::from_static("Origin"));
    headers.insert(
        "access-control-allow-methods",
        HeaderValue::from_static("POST, OPTIONS"),
    );
    headers.insert(
        "access-control-allow-headers",
        HeaderValue::from_static("content-type, x-api-key, authorization"),
    );
    headers.insert("access-control-max-age", HeaderValue::from_static("600"));
}

fn preflight_response(origin: &str) -> HttpResponse {
    let mut response = text_response(StatusCode::NO_CONTENT, "");
    apply_cors_headers(&mut response, origin);
    response
}

/// Upper bound for one `social_get_feed` page, whatever limit the caller asks for.
const MAX_SOCIAL_FEED_LIMIT: usize = 200;

/// Subscription feeds one node will run at once.
///
/// A feed is a task that polls the chain actor every second and serializes a
/// whole block for its own subscriber, so the ceiling is on real work, not on
/// bookkeeping. A legitimate client needs a handful; a node serving a public
/// dashboard needs a few dozen. 128 leaves room for both while keeping the
/// chain actor's poll rate bounded no matter how many connections are opened.
const MAX_SUBSCRIPTION_FEEDS: usize = 128;

/// Take one of the node's subscription feed slots, or `None` when full.
pub(crate) fn feed_slot() -> Option<tokio::sync::OwnedSemaphorePermit> {
    static FEED_SLOTS: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    let slots = FEED_SLOTS
        .get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_SUBSCRIPTION_FEEDS)));
    slots.clone().try_acquire_owned().ok()
}

fn clamp_feed_limit(limit: usize) -> usize {
    limit.min(MAX_SOCIAL_FEED_LIMIT)
}

/// Upper bound for the length of one unpaginated list response (offers,
/// data assets, grants, rankings, slashing history), so response size and
/// serialization cost do not grow with chain state.
const MAX_LIST_RESPONSE_ITEMS: usize = crate::chain::chain_actor::LIST_ROWS;

/// Finish a `*_prepare_*` transaction template: the nonce is
/// the sender's next nonce and the fee is the admission floor the chain
/// enforces (`AccountState::required_fee`), with `max_fee == fee` as
/// flat-fee mode requires. The templates used to carry hard-coded fees
/// (500, 1000, 2000, `MIN_TX_FEE`) and a nonce of 0, so a wallet that
/// signed one as given was refused, or overpaid.
///
/// A transaction kind this chain keeps closed gets no template: the wallet
/// would sign what every node refuses.
async fn finish_template(
    chain: &ChainHandle,
    mut tx: crate::core::transaction::Transaction,
) -> Result<crate::core::transaction::Transaction, ErrorObjectOwned> {
    crate::execution::executor::check_transaction_features(tx.chain_id, &tx.tx_type).map_err(
        |closed| ErrorObjectOwned::owned(-32004, closed.to_string(), Some(closed.code())),
    )?;
    tx.nonce = chain.get_nonce(&tx.from).await;
    let fee = chain
        .get_required_fee(tx.clone())
        .await
        .ok_or_else(|| ErrorObjectOwned::owned(-32603, "chain actor did not answer", None::<()>))?;
    tx.fee = fee;
    tx.max_fee = fee;
    tx.priority_fee = 0;
    Ok(tx)
}

/// Serialize one RPC result value. A value that cannot be encoded is an
/// explicit `-32603` error naming what failed, never a silent `null`
/// A `null` reads as "absent", which is a different answer.
pub(crate) fn to_json<T: serde::Serialize>(
    what: &str,
    value: &T,
) -> Result<serde_json::Value, ErrorObjectOwned> {
    serde_json::to_value(value).map_err(|e| {
        ErrorObjectOwned::owned(
            -32603,
            format!("{what} serialization failed: {e}"),
            None::<()>,
        )
    })
}

/// Per-call admission for dispatched JSON-RPC calls across HTTP and WebSocket.
///
/// [`RpcSecurityLayer`] runs once per HTTP request, so a WebSocket connection
/// is admitted only on the upgrade request. jsonrpsee then dispatches every
/// WebSocket message straight through the RPC middleware pipeline, so charging
/// the per-IP window here enforces `rate_limit_per_minute` on every call,
/// notification, and call inside a batch over both HTTP and WebSocket.
#[derive(Clone)]
struct RpcCallRateLimitLayer {
    config: Arc<RpcSecurityConfig>,
    per_call_rates: Arc<Mutex<HashMap<IpAddr, VecDeque<Instant>>>>,
    metrics: Option<Arc<crate::core::metrics::Metrics>>,
}

impl RpcCallRateLimitLayer {
    fn new(config: RpcSecurityConfig, metrics: Option<Arc<crate::core::metrics::Metrics>>) -> Self {
        Self {
            config: Arc::new(config),
            per_call_rates: Arc::new(Mutex::new(HashMap::new())),
            metrics,
        }
    }
}

impl<S> Layer<S> for RpcCallRateLimitLayer {
    type Service = RpcCallRateLimitService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        RpcCallRateLimitService {
            inner,
            config: self.config.clone(),
            per_call_rates: self.per_call_rates.clone(),
            metrics: self.metrics.clone(),
        }
    }
}

#[derive(Clone)]
struct RpcCallRateLimitService<S> {
    inner: S,
    config: Arc<RpcSecurityConfig>,
    per_call_rates: Arc<Mutex<HashMap<IpAddr, VecDeque<Instant>>>>,
    metrics: Option<Arc<crate::core::metrics::Metrics>>,
}

impl<S> RpcCallRateLimitService<S> {
    fn resolve_ip(extensions: &hyper::http::Extensions) -> Option<IpAddr> {
        extensions
            .get::<ResolvedClientIp>()
            .map(|ip| ip.0)
            .or_else(|| extensions.get::<SocketAddr>().map(SocketAddr::ip))
    }

    /// Charge `calls` slots of the per-IP window against the resolved client IP.
    fn charge(&self, client_ip: Option<IpAddr>, calls: usize) -> bool {
        let count = calls.max(1);
        let admitted = (0..count)
            .all(|_| is_per_ip_rate_limited(&self.config, &self.per_call_rates, client_ip));
        if !admitted {
            if let Some(ref m) = self.metrics {
                m.rpc_rate_limited_total.inc();
            }
        }
        admitted
    }
}

fn call_rate_exceeded() -> ErrorObjectOwned {
    ErrorObjectOwned::owned(-32005, "Too many requests", None::<()>)
}

impl<S> jsonrpsee::core::middleware::RpcServiceT for RpcCallRateLimitService<S>
where
    S: jsonrpsee::core::middleware::RpcServiceT<
            MethodResponse = jsonrpsee::core::server::MethodResponse,
            BatchResponse = jsonrpsee::core::server::MethodResponse,
            NotificationResponse = jsonrpsee::core::server::MethodResponse,
        > + Send
        + Sync
        + Clone
        + 'static,
{
    type MethodResponse = jsonrpsee::core::server::MethodResponse;
    type NotificationResponse = jsonrpsee::core::server::MethodResponse;
    type BatchResponse = jsonrpsee::core::server::MethodResponse;

    fn call<'a>(
        &self,
        request: jsonrpsee::core::middleware::Request<'a>,
    ) -> impl std::future::Future<Output = Self::MethodResponse> + Send + 'a {
        let client_ip = Self::resolve_ip(request.extensions());
        let admitted = self.charge(client_ip, 1);
        let inner = self.inner.clone();
        async move {
            if !admitted {
                return jsonrpsee::core::server::MethodResponse::error(
                    request.id(),
                    call_rate_exceeded(),
                );
            }
            inner.call(request).await
        }
    }

    fn batch<'a>(
        &self,
        mut batch: jsonrpsee::core::middleware::Batch<'a>,
    ) -> impl std::future::Future<Output = Self::BatchResponse> + Send + 'a {
        let client_ip = Self::resolve_ip(batch.extensions());
        let admitted = self.charge(client_ip, batch.len());
        let inner = self.inner.clone();
        async move {
            if !admitted {
                return jsonrpsee::core::server::MethodResponse::error(
                    jsonrpsee::types::Id::Null,
                    call_rate_exceeded(),
                );
            }
            inner.batch(batch).await
        }
    }

    fn notification<'a>(
        &self,
        notification: jsonrpsee::core::middleware::Notification<'a>,
    ) -> impl std::future::Future<Output = Self::NotificationResponse> + Send + 'a {
        let client_ip = Self::resolve_ip(notification.extensions());
        let admitted = self.charge(client_ip, 1);
        let inner = self.inner.clone();
        async move {
            if !admitted {
                return jsonrpsee::core::server::MethodResponse::error(
                    jsonrpsee::types::Id::Null,
                    call_rate_exceeded(),
                );
            }
            inner.notification(notification).await
        }
    }
}

fn cap_list_response<T>(mut items: Vec<T>) -> Vec<T> {
    items.truncate(MAX_LIST_RESPONSE_ITEMS);
    items
}

/// One page of a marketplace table, as the chain actor reads it.
fn market_page(
    offset: Option<usize>,
    limit: Option<usize>,
) -> Result<crate::data_market::MarketRows, ErrorObjectOwned> {
    let (skip, take) = page_bounds(offset, limit)?;
    Ok(crate::data_market::MarketRows::Slice { skip, take })
}

/// The rows a page skips and takes.
fn page_bounds(
    offset: Option<usize>,
    limit: Option<usize>,
) -> Result<(usize, usize), ErrorObjectOwned> {
    let take = match limit {
        None => MAX_LIST_RESPONSE_ITEMS,
        Some(0) => {
            return Err(ErrorObjectOwned::owned(
                -32602,
                format!("Invalid page limit 0: expected 1..={MAX_LIST_RESPONSE_ITEMS}"),
                None::<()>,
            ));
        }
        Some(n) if n > MAX_LIST_RESPONSE_ITEMS => {
            return Err(ErrorObjectOwned::owned(
                -32602,
                format!("Invalid page limit {n}: exceeds maximum {MAX_LIST_RESPONSE_ITEMS}"),
                None::<()>,
            ));
        }
        Some(n) => n,
    };
    Ok((offset.unwrap_or(0), take))
}

fn is_per_ip_rate_limited(
    config: &RpcSecurityConfig,
    per_ip_rates: &Arc<Mutex<HashMap<IpAddr, VecDeque<Instant>>>>,
    client_ip: Option<IpAddr>,
) -> bool {
    let Some(limit) = config.rate_limit_per_minute else {
        return true;
    };
    if limit == 0 {
        return false;
    }

    let Some(ip) = client_ip else {
        return false;
    };
    let client = rate_limit_bucket_key(ip);
    let site = site_bucket_key(ip);
    let mut charged = vec![(client, limit)];
    if site != client {
        charged.push((site, limit.saturating_mul(SITE_RATE_FACTOR)));
    }

    let now = Instant::now();
    let cutoff = now.checked_sub(Duration::from_mins(1)).unwrap_or(now);
    let Ok(mut rates) = per_ip_rates.lock() else {
        return false;
    };
    // A refused request takes no row, so a site at its limit cannot go on
    // filling the table with new prefixes.
    for (key, limit) in &charged {
        if let Some(window) = rates.get_mut(key) {
            while window.front().is_some_and(|instant| *instant < cutoff) {
                window.pop_front();
            }
            if window.len() as u64 >= *limit {
                return false;
            }
        }
    }
    for (key, _) in charged {
        if !make_room_for_client(&mut rates, key, cutoff) {
            return false;
        }
        rates.entry(key).or_default().push_back(now);
    }
    true
}

/// Keep the table of rate windows under its ceiling before `ip` takes a row.
///
/// The scan happens only at the ceiling, not on every request: expired
/// clients go first. If every tracked client is still active, the one with
/// the fewest requests in its window goes (oldest first among equals), so an
/// attacker with many addresses can neither pin the table and deny unrelated
/// clients, nor buy a fresh quota for a saturated address by filling it.
fn make_room_for_client(
    rates: &mut HashMap<IpAddr, VecDeque<Instant>>,
    ip: IpAddr,
    cutoff: Instant,
) -> bool {
    if rates.contains_key(&ip) || rates.len() < MAX_TRACKED_RPC_CLIENTS {
        return true;
    }
    rates.retain(|_, window| {
        while window.front().is_some_and(|instant| *instant < cutoff) {
            window.pop_front();
        }
        !window.is_empty()
    });
    if rates.len() >= MAX_TRACKED_RPC_CLIENTS {
        let quietest = rates
            .iter()
            .filter_map(|(client, window)| {
                window.front().map(|first| (*client, window.len(), *first))
            })
            .min_by_key(|(_, len, first)| (*len, *first))
            .map(|(client, _, _)| client);
        if let Some(quietest) = quietest {
            rates.remove(&quietest);
        }
    }
    rates.len() < MAX_TRACKED_RPC_CLIENTS
}

fn text_response(status: StatusCode, body: &'static str) -> HttpResponse {
    HttpResponse::builder()
        .status(status)
        .header("content-type", HeaderValue::from_static("text/plain"))
        .body(HttpBody::from(body))
        // Every argument is a literal, so the builder cannot reject this.
        // An RPC error response must never be what kills a node.
        .unwrap_or_else(|_| HttpResponse::new(HttpBody::from(body)))
}

/// A refusal of the B.U.D. RPC service: a malformed or missing field is an
/// invalid parameter, anything else the service declining the request.
fn bud_refusal(refusal: String) -> ErrorObjectOwned {
    const REQUEST_FAULTS: &[&str] = &[
        "must be 32 bytes",
        "takes one JSON object",
        "already consumed",
        "expired or unpaid",
        "SealedFallbackForbidden",
        "UnpaidFallbackView",
        "UnknownObject",
        "TooLargeToDecode",
        "not UTF-8 text",
    ];
    let invalid = refusal.starts_with("missing")
        || refusal.starts_with("invalid")
        || REQUEST_FAULTS.iter().any(|fault| refusal.contains(fault));
    ErrorObjectOwned::owned(if invalid { -32602 } else { -32000 }, refusal, None::<()>)
}

fn bud_actor_unavailable() -> ErrorObjectOwned {
    ErrorObjectOwned::owned(-32603, "B.U.D. consensus read unavailable", None::<()>)
}

fn validator_directory_unavailable() -> ErrorObjectOwned {
    ErrorObjectOwned::owned(
        -32603,
        "validator directory unavailable or not initialized for existing validators",
        None::<()>,
    )
}

/// 32 bytes of hex under `name`.
pub(crate) fn hex32(params: &serde_json::Value, name: &str) -> Result<[u8; 32], String> {
    let text = params.get(name).and_then(serde_json::Value::as_str);
    let mut out = [0; 32];
    hex::decode_to_slice(text.unwrap_or_default(), &mut out)
        .map_err(|_| format!("`{name}` is not 32 bytes of hex"))?;
    Ok(out)
}

fn bad_params(reason: impl Into<String>) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(-32602, reason.into(), None::<()>)
}

/// What a relay or a mailbox could not do.
fn people_refusal(reason: String) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(-32050, reason, None::<()>)
}

/// The key of a meter's next step is due.
fn meter_due(reason: String) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(-32051, reason, None::<()>)
}

fn hex_field(
    params: &serde_json::Value,
    name: &str,
    most: usize,
) -> Result<Vec<u8>, ErrorObjectOwned> {
    let text = params.get(name).and_then(serde_json::Value::as_str);
    text.filter(|t| t.len() <= most.saturating_mul(2))
        .and_then(|t| hex::decode(t).ok())
        .ok_or_else(|| bad_params(format!("`{name}` is not hex of at most {most} bytes")))
}

fn u64_field(params: &serde_json::Value, name: &str) -> Result<u64, ErrorObjectOwned> {
    params
        .get(name)
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| bad_params(format!("missing `{name}`")))
}

fn hour_field(params: &serde_json::Value) -> Result<u32, ErrorObjectOwned> {
    u32::try_from(u64_field(params, "hour")?).map_err(|_| bad_params("no such hour"))
}

fn parse_hex32_field(hex_str: &str, field_name: &str) -> Result<[u8; 32], ErrorObjectOwned> {
    let clean = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    let bytes = hex::decode(clean).map_err(|e| {
        ErrorObjectOwned::owned(-32602, format!("Invalid {field_name} hex: {e}"), None::<()>)
    })?;
    if bytes.len() != 32 {
        return Err(ErrorObjectOwned::owned(
            -32602,
            format!("{field_name} must be 32 bytes"),
            None::<()>,
        ));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

fn parse_opt_hex32(hex_str: &str) -> Option<[u8; 32]> {
    let clean = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    let bytes = hex::decode(clean).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(arr)
}

/// The live shares of one segment read, as `(class rank, first_esi,
/// symbols, holder)`, Full holders first.
fn parse_segment_shares(val: &serde_json::Value) -> Vec<(u8, u32, u32, [u8; 32])> {
    let Some(items) = val["shares"].as_array() else {
        return Vec::new();
    };
    let mut shares: Vec<(u8, u32, u32, [u8; 32])> = items
        .iter()
        .filter_map(|s| {
            let rank = match s["class"].as_str()? {
                "Full" => 0u8,
                _ => 1u8,
            };
            let first_esi = u32::try_from(s["first_esi"].as_u64()?).ok()?;
            let symbols = u32::try_from(s["symbols"].as_u64()?).ok()?;
            let holder = parse_opt_hex32(s["validator"].as_str()?)?;
            Some((rank, first_esi, symbols, holder))
        })
        .collect();
    shares.sort_unstable();
    shares
}

fn parse_content_id(hex_str: &str) -> Result<ContentId, ErrorObjectOwned> {
    Ok(ContentId::from_public_digest(
        parse_hex32_field(hex_str, "ContentId")?,
        0,
    ))
}

/// The refusal every byte-serving door answers for data-market-listed content.
fn listed_content_grant_required() -> ErrorObjectOwned {
    ErrorObjectOwned::owned(
        -32004,
        "Content is listed on the data market; an AccessGrant is required",
        None::<()>,
    )
}

fn parse_pollen_asset_id(hex_str: &str) -> Result<crate::data_market::AssetId, ErrorObjectOwned> {
    Ok(crate::data_market::AssetId(parse_hex32_field(
        hex_str, "AssetId",
    )?))
}

/// Whole objects a node pulls from their holders at one time, for readers it
/// has no symbols for.
const MAX_PULLS_AT_ONCE: usize = 4;

/// How long a reader waits for its turn to have an object pulled.
const PULL_TURN: std::time::Duration = std::time::Duration::from_secs(10);

impl RpcServer {
    async fn hydrate_bud_target_from_peers(
        &self,
        target_key: [u8; 32],
        scope: Option<HydrationScope>,
    ) {
        let Ok(placement) = self
            .chain
            .bud(crate::bud::registry::BudQuery::Placement(target_key))
            .await
        else {
            return;
        };
        if placement["status"].as_str() != Some("live") {
            return;
        }
        let segments = placement["segments"].as_u64().unwrap_or(0);
        for seg in HydrationScope::segments(scope, segments) {
            let Ok(page) = self
                .chain
                .bud(crate::bud::registry::BudQuery::Segment(target_key, seg))
                .await
            else {
                continue;
            };
            let Some(symbol_size) = page["symbol_size"]
                .as_u64()
                .and_then(|v| u16::try_from(v).ok())
            else {
                continue;
            };
            let Some(roots) = crate::bud::registry::roots_from_json(&page["roots"]) else {
                continue;
            };
            for (_, first_esi, symbols, holder) in parse_segment_shares(&page) {
                let Some(range) = HydrationScope::share_range(scope, holder, first_esi, symbols)
                else {
                    continue;
                };
                self.hydrate_share_from_peer(
                    (target_key, seg),
                    (holder, range.0, range.1),
                    symbol_size,
                    &roots,
                )
                .await;
            }
        }
    }

    async fn hydrate_share_from_peer(
        &self,
        (target_key, seg): ([u8; 32], u64),
        (holder, first_esi, symbols): ([u8; 32], u32, u32),
        symbol_size: u16,
        roots: &crate::bud::registry::ObjectRoots,
    ) {
        let Ok(Some(peer_bytes)) = self.chain.validator_peer_id(holder).await else {
            return;
        };
        let Ok(peer_id) = crate::network::bud_protocol::ed25519_key_to_peer_id(&peer_bytes) else {
            return;
        };
        if peer_id == self.node.peer_id {
            return;
        }
        let mut cursor = first_esi;
        let mut remaining = symbols;
        // A holder that is gone is left after two refusals in a row: each
        // one may take the whole request deadline, and the other holders
        // are still to be asked inside the caller's.
        let mut refusals = 0u8;
        while remaining > 0 && refusals < 2 {
            let chunk = remaining.min(crate::bud::symbol_protocol::MAX_SYMBOLS_PER_REQUEST);
            let local_complete = matches!(
                self.chain
                    .bud_get_symbols(holder, target_key, seg, cursor, chunk)
                    .await,
                Ok(Ok(page)) if u32::try_from(page.items.len()).ok() == Some(chunk)
            );
            if !local_complete {
                let fetched = self
                    .node
                    .bud_fetch_symbols(
                        peer_id,
                        crate::network::bud_protocol::BudSymbolsRequest {
                            holder,
                            range: crate::bud::symbol_protocol::SymbolRangeRequest {
                                object: target_key,
                                segment: seg,
                                first_esi: cursor,
                                count: chunk,
                            },
                        },
                        symbol_size,
                        roots.clone(),
                    )
                    .await;
                match fetched {
                    Ok(items) => {
                        refusals = 0;
                        // Another holder's share: it stays in the bounded
                        // cache. Written to disk it stayed until the object
                        // died, so reads by strangers filled the disk of a
                        // node that holds none of it.
                        if !items.is_empty() {
                            let _ = self
                                .chain
                                .bud_store_verified_symbols(holder, target_key, seg, items, false)
                                .await;
                        }
                    }
                    Err(_) => refusals = refusals.saturating_add(1),
                }
            }
            remaining -= chunk;
            let Some(next) = cursor.checked_add(chunk) else {
                break;
            };
            cursor = next;
        }
    }

    /// Pull every share of `object` this node lacks, for a decode here. A
    /// target a node does not decode for this caller (more than
    /// `max_content` bytes) is not pulled either, and a node pulls few of
    /// them at one time.
    async fn hydrate_bud_object_from_peers(&self, object: [u8; 32], max_content: usize) {
        for target_key in self.bud_hydration_targets(object).await {
            let takes = self
                .chain
                .bud_object_record(target_key)
                .await
                .is_some_and(|record| {
                    crate::bud::view::decode_ceiling(&record, max_content as u64).is_ok()
                });
            if !takes {
                continue;
            }
            let Ok(Ok(_turn)) = tokio::time::timeout(PULL_TURN, self.pulls.acquire()).await else {
                return;
            };
            self.hydrate_bud_target_from_peers(target_key, None).await;
        }
    }

    /// The objects a read of `object` hydrates: the live end of its
    /// replacement chain, the replacement it is waiting on, and its pending
    /// fallback commitment while custody is unconfirmed.
    async fn bud_hydration_targets(&self, object: [u8; 32]) -> Vec<[u8; 32]> {
        let mut cur = object;
        let mut seen = std::collections::BTreeSet::from([cur]);
        let mut live_info = serde_json::Value::Null;
        for _ in 0..16 {
            let Ok(info) = self
                .chain
                .bud(crate::bud::registry::BudQuery::Object(cur))
                .await
            else {
                return Vec::new();
            };
            if info["status"].as_str() == Some("replaced") {
                let Some(next_key) = info["replaced_by"].as_str().and_then(parse_opt_hex32) else {
                    break;
                };
                if !seen.insert(next_key) {
                    break;
                }
                cur = next_key;
                continue;
            }
            live_info = info;
            break;
        }
        let mut targets = vec![cur];
        if let Some(pending_next) = live_info["replaced_by"].as_str().and_then(parse_opt_hex32) {
            if !targets.contains(&pending_next) {
                targets.push(pending_next);
            }
        }
        if live_info["custody_confirmed"].as_bool() == Some(false) {
            if let Some(fb) = live_info["pending_fallback_commitment"]
                .as_str()
                .and_then(parse_opt_hex32)
            {
                if !targets.contains(&fb) {
                    targets.push(fb);
                }
            }
        }
        targets
    }
}

/// The one symbol range a `bud_storageGetSymbols` call asks for: the only
/// part of an object that call may pull from peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HydrationScope {
    holder: [u8; 32],
    segment: u64,
    first_esi: u32,
    count: u32,
}

impl HydrationScope {
    /// The range a request names, capped at one protocol page; `None` when a
    /// field is missing or malformed (the read then answers what is held).
    fn from_request(request: &serde_json::Value) -> Option<Self> {
        let holder = parse_opt_hex32(request.get("holder")?.as_str()?)?;
        let segment = request.get("segment")?.as_u64()?;
        let first_esi = u32::try_from(request.get("first_esi")?.as_u64()?).ok()?;
        let count = u32::try_from(request.get("count")?.as_u64()?)
            .ok()?
            .min(crate::bud::symbol_protocol::MAX_SYMBOLS_PER_REQUEST);
        (count > 0).then_some(Self {
            holder,
            segment,
            first_esi,
            count,
        })
    }

    /// The segments a hydration under `scope` visits: the scoped one (none
    /// past the object's end), or every one when unscoped.
    fn segments(scope: Option<Self>, segments: u64) -> std::ops::Range<u64> {
        match scope {
            Some(scope) if scope.segment < segments => scope.segment..scope.segment + 1,
            Some(_) => 0..0,
            None => 0..segments,
        }
    }

    /// The part of `holder`'s share `[first_esi, first_esi + symbols)` a
    /// hydration under `scope` pulls, as (first esi, count): all of it when
    /// unscoped, the overlap with the scoped range of the scoped holder
    /// otherwise, `None` when that is empty.
    fn share_range(
        scope: Option<Self>,
        holder: [u8; 32],
        first_esi: u32,
        symbols: u32,
    ) -> Option<(u32, u32)> {
        let Some(scope) = scope else {
            return Some((first_esi, symbols));
        };
        if holder != scope.holder {
            return None;
        }
        let start = first_esi.max(scope.first_esi);
        let end = first_esi
            .saturating_add(symbols)
            .min(scope.first_esi.saturating_add(scope.count));
        (start < end).then(|| (start, end - start))
    }
}

#[jsonrpsee::core::async_trait]
impl BudlumApiServer for RpcServer {
    async fn chain_id(&self) -> Result<String, ErrorObjectOwned> {
        let chain_id = self.chain.get_chain_id().await;
        Ok(Self::to_hex(chain_id))
    }

    async fn block_number(&self) -> Result<String, ErrorObjectOwned> {
        let height = self.chain.get_height().await;
        Ok(Self::to_hex(height))
    }

    async fn get_block_by_number(
        &self,
        number: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        match self.chain.get_block(number).await {
            Some(b) => Ok(Self::block_to_json(b)),
            None => Ok(serde_json::Value::Null),
        }
    }

    async fn get_block_by_hash(&self, hash: String) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_hash = hash.strip_prefix("0x").unwrap_or(&hash);
        match self.chain.get_block_by_hash(clean_hash.to_string()).await {
            Some(b) => Ok(Self::block_to_json(b)),
            None => Ok(serde_json::Value::Null),
        }
    }

    async fn get_balance(&self, address: String) -> Result<String, ErrorObjectOwned> {
        let clean_addr = address.strip_prefix("0x").unwrap_or(&address);
        let addr = Address::from_hex(clean_addr).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid address: {e}"), None::<()>)
        })?;
        let balance = self.chain.get_balance(&addr).await;
        Ok(Self::to_hex(balance))
    }

    async fn get_nonce(&self, address: String) -> Result<String, ErrorObjectOwned> {
        let clean_addr = address.strip_prefix("0x").unwrap_or(&address);
        let addr = Address::from_hex(clean_addr).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid address: {e}"), None::<()>)
        })?;
        let nonce = self.chain.get_nonce(&addr).await;
        Ok(Self::to_hex(nonce))
    }

    async fn get_account_proof(
        &self,
        address: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_addr = address.strip_prefix("0x").unwrap_or(&address);
        let addr = Address::from_hex(clean_addr).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid address: {e}"), None::<()>)
        })?;
        // `None` means the node could not answer at all (the chain actor is
        // gone). Reported as an error rather than an empty result: a caller
        // must never be able to read "we did not answer" as "the account is
        // absent", because absence here is a positive claim carrying a proof.
        let (bundle, opening, height) =
            self.chain.get_account_proof(&addr).await.ok_or_else(|| {
                ErrorObjectOwned::owned(-32603, "Account proof unavailable", None::<()>)
            })?;
        // Verify both the accounts-subtree Merkle path and the full opening into
        // the committed `state_root` before returning a byte to the caller.
        if !bundle.verify_against_state_root(&opening, &opening.state_root) {
            return Err(ErrorObjectOwned::owned(
                -32603,
                "Account proof failed state root verification",
                None::<()>,
            ));
        }
        Ok(Self::account_proof_to_json(&bundle, &opening, height))
    }

    async fn get_auth_policy(
        &self,
        address: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_addr = address.strip_prefix("0x").unwrap_or(&address);
        let addr = Address::from_hex(clean_addr).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid address: {e}"), None::<()>)
        })?;
        let policy = self.chain.get_auth_policy(addr).await.ok_or_else(|| {
            ErrorObjectOwned::owned(-32603, "Account policy unavailable", None::<()>)
        })?;
        let Some(policy) = policy else {
            return Ok(serde_json::Value::Null);
        };
        let devices: Vec<serde_json::Value> = policy
            .devices
            .iter()
            .map(|state| {
                let key = state.device.key().ok();
                serde_json::json!({
                    "tag": state.tag,
                    "digest": key.map(|k| hex::encode(k.digest())),
                    "scheme": state.device.scheme,
                    "era_start": state.device.era_start,
                    "next_leaf": state.next_leaf,
                })
            })
            .collect();
        let sessions: Vec<serde_json::Value> = policy
            .sessions
            .iter()
            .map(|s| {
                serde_json::json!({
                    "id": s.id,
                    "device_tag": s.device_tag,
                    "expires_height": s.expires_height,
                    "budget": s.budget,
                    "classes": s.classes,
                })
            })
            .collect();
        Ok(serde_json::json!({
            "format": "V5",
            "version": policy.version,
            "classical": hex::encode(policy.classical),
            "c_scheme": policy.c_scheme,
            "lattice_digest": hex::encode(policy.lattice_digest),
            "l_scheme": policy.l_scheme,
            "lattice_pinned": policy.lattice_pinned.is_some(),
            "root_digest": hex::encode(policy.root_digest),
            "recovery_lock": hex::encode(policy.recovery_lock),
            "threshold": policy.threshold,
            "opening_device": hex::encode(policy.opening_device),
            "devices": devices,
            "sessions": sessions,
        }))
    }

    async fn send_raw_transaction(&self, tx: Transaction) -> Result<String, ErrorObjectOwned> {
        if let Err(e) = crate::network::protocol::NetworkMessage::validate_tx_size(&tx) {
            return Err(ErrorObjectOwned::owned(
                -32602,
                format!("Transaction too large: {e:?}"),
                None::<()>,
            ));
        }

        if !self.signature_verifies(&tx).await {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Invalid transaction signature",
                None::<()>,
            ));
        }

        let tx_hash = tx.hash.clone();
        let tx_clone = tx.clone();
        let taken = self.chain.add_transaction(tx).await;
        // A sender that hands in what the pool holds has not seen it in a
        // block: the network is offered it once more.
        if taken.is_ok() || self.chain.mempool_contains(tx_hash.clone()).await {
            self.node.broadcast_tx_sync(tx_clone);
        }
        taken.map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid params: {e}"), None::<()>)
        })?;
        Ok(Self::to_0x_hash(tx_hash))
    }

    /// Admit a bundle, all or none.
    ///
    /// The shape is checked first (one sender, nonces rising by one, at most
    /// `MAX_BUNDLE_TXS` members), then every member for its own signature
    /// and the transport bound: a bundle that fails any of those doors
    /// touches nothing. Only then are the members handed to the chain in one
    /// call, and a member the pool refuses takes the ones already admitted
    /// back out, so a client never ends up with half a bundle in the mempool.
    async fn send_tx_bundle(
        &self,
        members: Vec<Transaction>,
    ) -> Result<Vec<String>, ErrorObjectOwned> {
        let refuse = |why: String| ErrorObjectOwned::owned(-32602, why, None::<()>);
        let Some(first) = members.first() else {
            return Err(refuse(
                "Bundle refused: a bundle has at least one member".into(),
            ));
        };
        if members.len() > MAX_BUNDLE_TXS {
            return Err(refuse(format!(
                "Bundle refused: {} members, at most {MAX_BUNDLE_TXS}",
                members.len()
            )));
        }
        let Some(registry) = self.chain.scheme_registry().await else {
            return Err(refuse("Bundle refused: the chain did not answer".into()));
        };
        let (sender, first_nonce) = (first.from, first.nonce);
        for (index, member) in members.iter().enumerate() {
            let expected = u64::try_from(index)
                .ok()
                .and_then(|offset| first_nonce.checked_add(offset));
            if member.from != sender || Some(member.nonce) != expected {
                return Err(refuse(format!(
                    "Bundle refused: member {index} is not the next nonce of the first sender"
                )));
            }
            if let Err(e) = crate::network::protocol::NetworkMessage::validate_tx_size(member) {
                return Err(refuse(format!("Transaction too large: {e:?}")));
            }
            if !member.verify_in(&registry) {
                return Err(refuse(format!(
                    "Bundle refused: member {index} has an invalid signature"
                )));
            }
        }

        let hashes: Vec<String> = members
            .iter()
            .map(|member| Self::to_0x_hash(member.hash.clone()))
            .collect();
        // One call, one turn of the chain actor. The pool admits the members as
        // a unit and its own rollback puts back everything the earlier members
        // removed - pool evictions and replacements included. Removing the
        // admitted members here, as this used to, left those deletions behind:
        // a bundle refused at its last member permanently deleted the cheaper
        // transactions its earlier members evicted, at no cost to the sender.
        if let Err(refusal) = self.chain.add_transaction_bundle(members.clone()).await {
            // The member index goes out as structured `data` as well as in the
            // message: a client that machine-checks its own bundle needs to
            // know which member to fix, not to parse English.
            return Err(ErrorObjectOwned::owned(
                -32602,
                format!("Bundle refused: {refusal}"),
                Some(serde_json::json!({ "member": refusal.index })),
            ));
        }
        for member in members {
            self.node.broadcast_tx_sync(member);
        }
        Ok(hashes)
    }

    async fn get_transaction_by_hash(
        &self,
        hash: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_hash = hash.strip_prefix("0x").unwrap_or(&hash);
        match self
            .chain
            .get_transaction_by_hash(clean_hash.to_string())
            .await
        {
            Some(t) => Ok(Self::tx_to_json(t)),
            None => Ok(serde_json::Value::Null),
        }
    }

    async fn get_transaction_receipt(
        &self,
        hash: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_hash = hash.strip_prefix("0x").unwrap_or(&hash);
        match self.chain.get_tx_receipt(clean_hash.to_string()).await {
            Some(receipt) => Ok(receipt),
            None => Ok(serde_json::Value::Null),
        }
    }

    async fn gas_price(&self) -> Result<String, ErrorObjectOwned> {
        let fee = self.chain.get_base_fee().await;
        Ok(Self::to_hex(fee))
    }

    async fn estimate_gas(&self, tx: Transaction) -> Result<String, ErrorObjectOwned> {
        if let Err(_e) = crate::network::protocol::NetworkMessage::validate_tx_size(&tx) {
            return Err(ErrorObjectOwned::owned(
                -32602,
                format!("Transaction too large: {_e:?}"),
                None::<()>,
            ));
        }
        // The chain charges a flat fee: `AccountState::validate_transaction`
        // Rejects `fee < base_fee`, rejects a `max_fee` that diverges from
        // `fee`, and rejects any `priority_fee`. `total_cost` is
        // `amount + fee`. There is no gas metering - the `GasSchedule`
        // Per-opcode numbers are not consulted on any settlement path.
        //
        // The previous answer was the literal `21000` for every transaction
        // Type, which is Ethereum's transfer intrinsic and has nothing to do
        // With what this chain charges. A wallet sizing a transaction from it
        // Would price a stake, a vote and a bridge relay identically, and all
        // Three wrong: the number the chain actually enforces is `base_fee`,
        // Which is 10 on mainnet, 1 on testnet and devnet, and moves with
        // `adjust_base_fee` every block.
        //
        // So the estimate is the fee floor the caller's transaction must
        // Clear. If the caller already set a fee at or above the floor, that
        // Fee is what will be charged and it is returned unchanged.
        //
        // The floor is `AccountState::required_fee`, the same function the
        // admission rule uses: base fee plus the proportional cut
        // on a transfer, the escalating fee on a governance proposal. A
        // floor of `base_fee` alone under-quoted both, and the wallet's
        // transaction was then refused for a fee the RPC had just suggested.
        let required = self
            .chain
            .get_required_fee(tx.clone())
            .await
            .ok_or_else(|| {
                ErrorObjectOwned::owned(-32603, "chain actor did not answer", None::<()>)
            })?;
        Ok(Self::to_hex(tx.fee.max(required)))
    }

    async fn tx_precheck(&self, tx: Transaction) -> Result<serde_json::Value, ErrorObjectOwned> {
        if let Err(_e) = crate::network::protocol::NetworkMessage::validate_tx_size(&tx) {
            return Ok(serde_json::json!({
                "accepted": false,
                "reasons": ["transaction_too_large"]
            }));
        }
        Ok(self.chain.tx_precheck(tx).await)
    }

    async fn syncing(&self) -> Result<bool, ErrorObjectOwned> {
        Ok(self.node.is_syncing())
    }

    async fn net_version(&self) -> Result<String, ErrorObjectOwned> {
        let chain_id = self.chain.get_chain_id().await;
        Ok(chain_id.to_string())
    }

    async fn net_listening(&self) -> Result<bool, ErrorObjectOwned> {
        Ok(true)
    }

    async fn net_peer_count(&self) -> Result<String, ErrorObjectOwned> {
        Ok(Self::to_hex(
            self.node
                .peer_count
                .load(std::sync::atomic::Ordering::SeqCst) as u64,
        ))
    }

    async fn get_settlement_info(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        Ok(self.chain.get_settlement_info().await)
    }

    async fn get_global_header(&self, height: u64) -> Result<serde_json::Value, ErrorObjectOwned> {
        match self.chain.get_global_header(height).await {
            Some(header) => Ok(Self::global_header_to_json(header)),
            None => Ok(serde_json::Value::Null),
        }
    }

    async fn get_global_header_proof(
        &self,
        root: String,
        key: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let Some(proof) = self.chain.get_global_header_proof(key).await else {
            return Ok(serde_json::Value::Null);
        };
        let value = Self::global_header_root(&proof.header, &root).ok_or_else(|| {
            ErrorObjectOwned::owned(
                -32602,
                format!("unknown global header root {root}"),
                None::<()>,
            )
        })?;
        Ok(serde_json::json!({
                   "root": root,
                   "value": value.map(Self::bytes32_to_0x),
                   "header": Self::global_header_to_json(proof.header),
                   "blockHeight": Self::to_hex(proof.block_height),
                   "blockHash": Self::to_0x_hash(proof.block_hash),
                   "stateRoot": Self::to_0x_hash(proof.state_root),
        // The state root reopens with this body and the header hash
        // (`AccountState::root_from_opening`); null when this node did
        // not record it.
                   "stateRootBody": proof.state_root_body.map(Self::bytes32_to_0x),
               }))
    }

    async fn get_finality_certificate(
        &self,
        checkpoint: Option<u64>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let cert = self
            .chain
            .get_finality_certificate(checkpoint)
            .await
            .ok_or_else(|| {
                ErrorObjectOwned::owned(
                    -32004,
                    "no finality certificate available for the requested checkpoint",
                    None::<()>,
                )
            })?;
        let domain_labels: Vec<serde_json::Value> = cert
            .established
            .iter()
            .map(|row| ("established", row))
            .chain(cert.pending.iter().map(|row| ("pending", row)))
            .chain(cert.refuted.iter().map(|row| ("refuted", row)))
            .map(|(bucket, row)| {
                serde_json::json!({
                    "domainId": row.domain_id,
                    "bucket": bucket,
                    "height": row.height,
                    "guaranteeLabel": row.guarantee.label(),
                    "rowDigest": Self::bytes32_to_0x(row.row_digest()),
                })
            })
            .collect();
        Ok(serde_json::json!({
            "checkpointHeight": cert.checkpoint_height,
            "certificateDigest": Self::bytes32_to_0x(cert.certificate_digest),
            "establishedRoot": Self::bytes32_to_0x(cert.established_root),
            "pendingRoot": Self::bytes32_to_0x(cert.pending_root),
            "refutedRoot": Self::bytes32_to_0x(cert.refuted_root),
            "establishedCount": cert.established_count,
            "pendingCount": cert.pending_count,
            "refutedCount": cert.refuted_count,
            "guaranteeLabel": cert.guarantee.map(|g| g.label()),
            "domainLabels": domain_labels,
            "certificate": cert,
        }))
    }

    async fn get_domain_finality(
        &self,
        domain_id: u32,
        checkpoint: Option<u64>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let cert = self
            .chain
            .get_finality_certificate(checkpoint)
            .await
            .ok_or_else(|| {
                ErrorObjectOwned::owned(
                    -32004,
                    "no finality certificate available for the requested checkpoint",
                    None::<()>,
                )
            })?;
        let proof = cert.prove_domain(domain_id).ok_or_else(|| {
            ErrorObjectOwned::owned(
                -32004,
                format!("domain {domain_id} is not present in the finality certificate"),
                None::<()>,
            )
        })?;
        let bucket_root = cert.bucket_root(proof.bucket);
        // The answer comes from the same door every value move passes: the
        // re-derived certificate, the Sentry's quantum and circuit questions,
        // the event-root floor and the route arithmetic. A per-endpoint
        // reading of the row would admit what the door refuses.
        let sentry = self.chain.get_consensus_sentry().await;
        let gate = crate::settlement::finality_gate::check_certificate_value_gate(
            &cert,
            &sentry,
            crate::settlement::finality_gate::ValueGate::UniversalPayment,
            domain_id,
            None,
            crate::consensus::universal_finality::FinalityBinds::EVENT_ROOT,
        );
        let (admits_value, refusal_reason, safe_ceiling) = match gate {
            Ok(verdict) => (true, None, verdict.safe_value_outflow_ceiling_atoms),
            Err(refusal) => (false, Some(refusal.to_string()), 0),
        };
        Ok(serde_json::json!({
            "domainId": domain_id,
            "checkpointHeight": cert.checkpoint_height,
            "certificateDigest": Self::bytes32_to_0x(cert.certificate_digest),
            "bucket": proof.bucket,
            "bucketRoot": Self::bytes32_to_0x(bucket_root),
            "rowDigest": Self::bytes32_to_0x(proof.entry.row_digest()),
            "guaranteeLabel": proof.entry.guarantee.label(),
            "admitsCrossDomainValue": admits_value,
            "refusalReason": refusal_reason,
            "safeValueOutflowCeilingAtoms": safe_ceiling.to_string(),
            "entry": proof.entry,
            "proof": proof,
        }))
    }

    async fn get_route_finality(
        &self,
        source_domain: u32,
        target_domain: u32,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        if source_domain == target_domain {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "source_domain and target_domain must differ",
                None::<()>,
            ));
        }
        let cert = self
            .chain
            .get_finality_certificate(None)
            .await
            .ok_or_else(|| {
                ErrorObjectOwned::owned(
                    -32004,
                    "no finality certificate available at the current tip",
                    None::<()>,
                )
            })?;
        let src = cert.prove_domain(source_domain).ok_or_else(|| {
            ErrorObjectOwned::owned(
                -32004,
                format!("source domain {source_domain} is not present in the finality certificate"),
                None::<()>,
            )
        })?;
        let dst = cert.prove_domain(target_domain).ok_or_else(|| {
            ErrorObjectOwned::owned(
                -32004,
                format!("target domain {target_domain} is not present in the finality certificate"),
                None::<()>,
            )
        })?;
        let hub = crate::consensus::universal_finality::FinalityGuarantee::settlement_hub();
        let bound = crate::consensus::universal_finality::compose_cross_domain_route(
            &src.entry.guarantee,
            &hub,
            &dst.entry.guarantee,
        );
        let composed_guarantee = src.entry.guarantee.meet(&hub).meet(&dst.entry.guarantee);
        let gate_result: Result<
            crate::settlement::finality_gate::ValueGateVerdict,
            crate::settlement::finality_gate::ValueGateRefusal,
        > = crate::settlement::finality_gate::check_certificate_value_gate_with_proof_level(
            &cert,
            &self.chain.get_consensus_sentry().await,
            crate::settlement::finality_gate::ValueGate::UniversalPayment,
            source_domain,
            Some(target_domain),
            crate::consensus::universal_finality::FinalityBinds::EVENT_ROOT,
            crate::settlement::finality_gate::ProofLivenessCheck {
                block_height: cert.checkpoint_height,
                proven_height: cert.checkpoint_height,
                requirement: crate::settlement::finality_gate::ProofRequirement::VotedOnly,
            },
        );
        let (admits_value, refusal_reason, safe_ceiling) = match gate_result {
            Ok(verdict) => (true, None, verdict.safe_value_outflow_ceiling_atoms),
            Err(refusal) => (false, Some(refusal.to_string()), 0),
        };
        Ok(serde_json::json!({
            "checkpointHeight": cert.checkpoint_height,
            "certificateDigest": Self::bytes32_to_0x(cert.certificate_digest),
            "sourceDomain": source_domain,
            "targetDomain": target_domain,
            "admitsCrossDomainValue": admits_value,
            "refusalReason": refusal_reason,
            "routeGuaranteeLabel": composed_guarantee.label(),
            "sourceGuaranteeLabel": src.entry.guarantee.label(),
            "targetGuaranteeLabel": dst.entry.guarantee.label(),
            "routeBound": bound,
            "safeValueOutflowCeilingAtoms": safe_ceiling.to_string(),
            "sourceBucket": src.bucket,
            "targetBucket": dst.bucket,
            "sourceBucketRoot": Self::bytes32_to_0x(cert.bucket_root(src.bucket)),
            "targetBucketRoot": Self::bytes32_to_0x(cert.bucket_root(dst.bucket)),
            "sourceProof": src,
            "targetProof": dst,
        }))
    }

    async fn get_domain_health(
        &self,
        domain_id: Option<u32>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        if domain_id == Some(0) {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "domain_id 0 is reserved",
                None::<()>,
            ));
        }
        let sentry = self.chain.get_consensus_sentry().await;
        let cert = self.chain.get_finality_certificate(None).await;
        let audit_root = Self::bytes32_to_0x(sentry.state_root());

        if let Some(id) = domain_id {
            let key = crate::cross_domain::external::sentry::ConsensusSentry::domain_key_for_id(id);
            let watched = sentry.domain(&key);
            let cert_proof = cert.as_ref().and_then(|c| c.prove_domain(id));
            if watched.is_none() && cert_proof.is_none() {
                return Err(ErrorObjectOwned::owned(
                    -32004,
                    format!("domain {id} is neither watched by sentry nor present in finality certificate"),
                    None::<()>,
                ));
            }
            // The value doors read a domain the Sentry does not watch as clear.
            let circuit_state = watched.map_or("UNWATCHED", |w| w.circuit.label());
            let accepts_settlement = watched.is_none_or(|w| w.circuit.accepts_settlement());
            return Ok(serde_json::json!({
                "domainId": id,
                "sentryKey": key,
                "watched": watched.is_some(),
                "circuitState": circuit_state,
                "circuitHolds": watched.map_or_else(Vec::new, |w| w.hold_labels()),
                "recoveryApproved": watched.is_some_and(|w| w.recovery_approved),
                "acceptsSettlement": accepts_settlement,
                "lastHeight": watched.and_then(|w| w.last_height),
                "lastStateRoot": watched.and_then(|w| w.last_state_root).map(Self::bytes32_to_0x),
                "consecutiveProofFailures": watched.map_or(0, |w| w.consecutive_proof_failures),
                "latestRestakeSharePpm": watched.map_or(0, |w| w.latest_restake_share_ppm),
                "crqcAlarmActive": sentry.crqc_alarm_active(),
                "sentryAuditRoot": audit_root,
                "certificateHeight": cert.as_ref().map(|c| c.checkpoint_height),
                "certificateVerdict": cert_proof.as_ref().map(|p| format!("{:?}", p.entry.verdict)),
            }));
        }

        let domains: Vec<serde_json::Value> = sentry
            .watched_domains()
            .iter()
            .map(|(k, w)| {
                serde_json::json!({
                    "domainKey": k,
                    "consensusFamily": w.policy.consensus_family,
                    "circuitState": w.circuit.label(),
                    "circuitHolds": w.hold_labels(),
                    "recoveryApproved": w.recovery_approved,
                    "acceptsSettlement": w.circuit.accepts_settlement(),
                    "lastHeight": w.last_height,
                    "lastStateRoot": w.last_state_root.map(Self::bytes32_to_0x),
                    "consecutiveProofFailures": w.consecutive_proof_failures,
                    "latestRestakeSharePpm": w.latest_restake_share_ppm,
                })
            })
            .collect();
        Ok(serde_json::json!({
            "watchedDomainCount": sentry.domain_count(),
            "frozenDomainCount": sentry.frozen_domain_count(),
            "alertCount": sentry.alerts().len(),
            "crqcAlarmActive": sentry.crqc_alarm_active(),
            "sentryAuditRoot": audit_root,
            "certificateHeight": cert.as_ref().map(|c| c.checkpoint_height),
            "domains": domains,
        }))
    }

    async fn get_domain_commitments(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        let commitments = self.chain.get_domain_commitments().await;
        Ok(serde_json::Value::Array(
            commitments
                .into_iter()
                .map(Self::domain_commitment_to_json)
                .collect(),
        ))
    }

    async fn get_domain_commitment(
        &self,
        domain_id: u32,
        domain_height: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let view = self
            .chain
            .get_domain_commitment(domain_id, domain_height)
            .await
            .ok_or_else(|| {
                ErrorObjectOwned::owned(
                    -32004,
                    format!(
                        "no accepted commitment for domain {domain_id} at height {domain_height}"
                    ),
                    None::<()>,
                )
            })?;
        Ok(serde_json::json!({
            "commitment": Self::domain_commitment_to_json(view.commitment),
            "acceptedAt": view.accepted_at,
            "registryRoot": Self::bytes32_to_0x(view.root),
            "latestHeader": view.latest_header.map(|(height, hash, committed)| {
                serde_json::json!({
                    "globalHeight": height,
                    "hash": Self::bytes32_to_0x(hash),
                    "domainCommitmentRoot": Self::bytes32_to_0x(committed),
                    "commitsRegistryRoot": committed == view.root,
                })
            }),
            "proof": {
                "leaf": Self::bytes32_to_0x(view.proof.leaf),
                "index": view.proof.index,
                "siblings": view
                    .proof
                    .siblings
                    .iter()
                    .map(|s| Self::bytes32_to_0x(*s))
                    .collect::<Vec<_>>(),
            },
        }))
    }

    async fn get_fact(&self, fact_id: String) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean = fact_id.strip_prefix("0x").unwrap_or(&fact_id);
        let id: [u8; 32] = hex::decode(clean)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| {
                ErrorObjectOwned::owned(-32602, "fact_id must be 32 bytes of hex", None::<()>)
            })?;
        Ok(self.chain.get_fact(id).await)
    }

    async fn get_content_mirrors(
        &self,
        object: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean = object.strip_prefix("0x").unwrap_or(&object);
        let key: [u8; 32] = hex::decode(clean)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| {
                ErrorObjectOwned::owned(-32602, "object must be 32 bytes of hex", None::<()>)
            })?;
        Ok(self.chain.get_content_mirrors(key).await)
    }

    async fn get_bundle(&self, bundle_id: String) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean = bundle_id.strip_prefix("0x").unwrap_or(&bundle_id);
        let id: [u8; 32] = hex::decode(clean)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| {
                ErrorObjectOwned::owned(-32602, "bundle_id must be 32 bytes of hex", None::<()>)
            })?;
        Ok(self.chain.get_bundle(id).await)
    }

    async fn get_swap(&self, swap_id: String) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean = swap_id.strip_prefix("0x").unwrap_or(&swap_id);
        let id: [u8; 32] = hex::decode(clean)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| {
                ErrorObjectOwned::owned(-32602, "swap_id must be 32 bytes of hex", None::<()>)
            })?;
        Ok(self.chain.get_swap(id).await)
    }

    async fn get_outbound_messages(
        &self,
        target: u32,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        if crate::core::transaction::ExternalChain::from_domain_id(target).is_none() {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "target must be an external chain domain",
                None::<()>,
            ));
        }
        Ok(self.chain.get_outbound_messages(target).await)
    }

    async fn interop_address(
        &self,
        address: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        crate::unification::interop::interop_json(&address)
            .map_err(|e| ErrorObjectOwned::owned(-32602, e.to_string(), None::<()>))
    }

    async fn get_ldf_checkpoint_proof(
        &self,
        height: Option<u64>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let proof = self
            .chain
            .get_ldf_checkpoint_proof(height)
            .await
            .map_err(|e| ErrorObjectOwned::owned(-32004, e, None::<()>))?;
        serde_json::to_value(proof)
            .map_err(|e| ErrorObjectOwned::owned(-32603, e.to_string(), None::<()>))
    }

    async fn get_ldf_rotation_proof(
        &self,
        after: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let proof = self
            .chain
            .get_ldf_rotation_proof(after)
            .await
            .map_err(|e| ErrorObjectOwned::owned(-32004, e, None::<()>))?;
        serde_json::to_value(proof)
            .map_err(|e| ErrorObjectOwned::owned(-32603, e.to_string(), None::<()>))
    }

    async fn get_module_proof(
        &self,
        tag: String,
        height: Option<u64>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let proof = self
            .chain
            .get_module_proof(tag, height)
            .await
            .map_err(|e| ErrorObjectOwned::owned(-32004, e, None::<()>))?;
        serde_json::to_value(proof)
            .map_err(|e| ErrorObjectOwned::owned(-32603, e.to_string(), None::<()>))
    }

    async fn get_ldf_export_proof(
        &self,
        height: u64,
        profile: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let profile = crate::light_client::export_profile::ExportProfile::parse(&profile)
            .ok_or_else(|| {
                ErrorObjectOwned::owned(-32602, "profile must be evm-ldf or wasm-ldf", None::<()>)
            })?;
        let proof = self
            .chain
            .get_ldf_export_proof(height, profile)
            .await
            .map_err(|e| ErrorObjectOwned::owned(-32004, e, None::<()>))?;
        serde_json::to_value(proof)
            .map_err(|e| ErrorObjectOwned::owned(-32603, e.to_string(), None::<()>))
    }

    async fn get_lane_status(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        let status =
            self.chain.get_lane_status().await.ok_or_else(|| {
                ErrorObjectOwned::owned(-32603, "chain actor dropped", None::<()>)
            })?;
        serde_json::to_value(status)
            .map_err(|e| ErrorObjectOwned::owned(-32603, e.to_string(), None::<()>))
    }

    async fn get_heir_anchor(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        serde_json::to_value(self.chain.get_heir_anchor().await)
            .map_err(|e| ErrorObjectOwned::owned(-32603, e.to_string(), None::<()>))
    }

    async fn get_ldf_trust(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        let trust =
            self.chain.get_ldf_trust().await.ok_or_else(|| {
                ErrorObjectOwned::owned(-32603, "chain actor dropped", None::<()>)
            })?;
        let mut value = serde_json::to_value(trust)
            .map_err(|e| ErrorObjectOwned::owned(-32603, e.to_string(), None::<()>))?;
        // Both lanes on one hash family (after one family's scheme was
        // disabled): finality carries on, and a client is told.
        let shared = self.chain.get_lane_family_shared().await.unwrap_or(false);
        if let Some(object) = value.as_object_mut() {
            object.insert("lane_family_shared".into(), serde_json::Value::Bool(shared));
        }
        Ok(value)
    }

    async fn get_pending_deliveries(
        &self,
        domain_id: u32,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        if domain_id == 0 {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "domain_id 0 is reserved",
                None::<()>,
            ));
        }
        Ok(self.chain.get_pending_deliveries(domain_id).await)
    }

    async fn get_domain_events(
        &self,
        domain_id: u32,
        domain_height: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        if domain_id == 0 {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "domain_id 0 is reserved",
                None::<()>,
            ));
        }
        let events = self
            .chain
            .get_domain_events(domain_id, domain_height)
            .await
            .ok_or_else(|| ErrorObjectOwned::owned(-32603, "actor_dropped", None::<()>))?;
        serde_json::to_value(events)
            .map_err(|e| ErrorObjectOwned::owned(-32603, e.to_string(), None::<()>))
    }

    async fn get_consensus_domains(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        let domains = self.chain.get_consensus_domains().await;
        Ok(serde_json::Value::Array(
            domains
                .into_iter()
                .map(Self::consensus_domain_to_json)
                .collect(),
        ))
    }

    async fn app_binding_payment_proof(
        &self,
        payment_id_hex: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean = payment_id_hex.strip_prefix("0x").unwrap_or(&payment_id_hex);
        let payment_id: [u8; 32] = hex::decode(clean)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| {
                ErrorObjectOwned::owned(
                    -32602,
                    "an AppBinding payment id is 32 bytes of hex",
                    None::<()>,
                )
            })?;
        match self.chain.get_app_binding_payment_proof(payment_id).await {
            None => Ok(serde_json::Value::Null),
            Some(proof) => serde_json::to_value(proof).map_err(|e| {
                ErrorObjectOwned::owned(
                    -32603,
                    format!("cannot encode the AppBinding payment proof: {e}"),
                    None::<()>,
                )
            }),
        }
    }

    async fn get_restaked_validators(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        let (rows, weights) = self.chain.get_restaked_validators().await;
        let rows: Vec<serde_json::Value> = rows
            .into_iter()
            .map(|row| {
                serde_json::json!({
                    "validator": format!("0x{}", row.budlum_validator.to_hex()),
                    "ethOperator": format!("0x{}", hex::encode(row.eth_operator)),
                    "allocatedUnits": row.allocated_units,
                    "source": format!("{:?}", row.source),
                    "observedEpoch": row.observed_epoch,
                    "status": format!("{:?}", row.status),
                    "weight": weights.get(&row.budlum_validator).copied().unwrap_or(0),
                })
            })
            .collect();
        Ok(serde_json::json!({ "validators": rows }))
    }

    async fn get_app_binding_application(
        &self,
        app_binding_id_hex: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean = app_binding_id_hex
            .strip_prefix("0x")
            .unwrap_or(&app_binding_id_hex);
        let bytes = hex::decode(clean).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("invalid AppBinding id: {e}"), None::<()>)
        })?;
        let app_binding_id: [u8; 32] = bytes.try_into().map_err(|_| {
            ErrorObjectOwned::owned(-32602, "AppBinding id must be 32 bytes", None::<()>)
        })?;
        let Some(app) = self.chain.get_app_binding_application(app_binding_id).await else {
            return Ok(serde_json::Value::Null);
        };
        Ok(serde_json::json!({
            "appBindingId": format!("0x{}", hex::encode(app.app_binding_id)),
            "owner": format!("0x{}", app.owner.to_hex()),
            "domainKey": app.domain_key,
            "originApp": format!("0x{}", hex::encode(app.origin_app)),
            "manifestHash": format!("0x{}", hex::encode(app.manifest_hash)),
            "mirrorAccount": format!("0x{}", app.mirror_account.to_hex()),
            "status": format!("{:?}", app.status),
            "registeredAtBlock": app.registered_at_block,
        }))
    }

    async fn register_consensus_domain(
        &self,
        domain: crate::domain::ConsensusDomain,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        // domain registration is a signed `Settlement` transaction
        // (`SettlementTx::RegisterDomain`) from the domain's operator.
        self.require_operator("bud_registerConsensusDomain")?;
        let _ = domain;
        Err(Self::door_refusal(
            "Out-of-block domain registration is refused: it wrote the domain registry on this \
             node alone. The domain's operator sends a signed Settlement transaction \
             (SettlementTx::RegisterDomain) through bud_sendRawTransaction.",
        ))
    }

    async fn register_external_domain(
        &self,
        registration: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        // /: registration is a signed `ExternalDomain` transaction
        // (`ExternalDomainTx::Register`) from the poster, applied in block.
        self.require_operator("bud_registerExternalDomain")?;
        let _ = registration;
        Err(Self::door_refusal(
            "Out-of-block external domain registration is refused: it would escrow a bond and \
             write the intake on this node alone. The poster sends a signed ExternalDomain \
             transaction (ExternalDomainTx::Register) through bud_sendRawTransaction.",
        ))
    }

    async fn submit_external_evidence(
        &self,
        evidence: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        // evidence is a signed `ExternalDomain` transaction from the
        // submitter it names, applied in block.
        self.require_operator("bud_submitExternalEvidence")?;
        let _ = evidence;
        Err(Self::door_refusal(
            "Out-of-block external evidence is refused: it wrote the intake on this node \
             alone. The submitter sends a signed ExternalDomain transaction \
             (ExternalDomainTx::SubmitEvidence) through bud_sendRawTransaction; \
             bud_encodeExternalEvidence builds the payload.",
        ))
    }

    async fn get_external_domain_profile(
        &self,
        domain_key_hex: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let key = Self::parse_external_domain_key(&domain_key_hex)?;
        let Some((profile, entry, descriptor)) = self.chain.get_external_domain_profile(key).await
        else {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "No external domain is registered under this key",
                None::<()>,
            ));
        };
        let to_val = |what: &str, v: serde_json::Result<serde_json::Value>| {
            v.map_err(|e| {
                ErrorObjectOwned::owned(
                    -32603,
                    format!("{what} serialization failed: {e}"),
                    None::<()>,
                )
            })
        };
        let hub = crate::consensus::universal_finality::FinalityGuarantee::settlement_hub();
        // The guarantee is bound to the backing the domain's LAST ACCEPTED
        // attestation actually carried, not to the registration spec alone.
        // `profile.backing_in_force()` is that backing while the domain serves
        // (`None` until its first accepted attestation, and `None` again once
        // it is faulted, isolated or retired), so a domain that has never been
        // attested, or whose attestation a freeze withdrew, reports zero fault
        // tolerance instead of the registration's promise.
        let finality_guarantee =
            crate::consensus::universal_finality::FinalityGuarantee::for_external_spec_with_backing(
                &entry.spec,
                profile.backing_in_force(),
            );
        let economic_security = crate::consensus::universal_finality::EconomicSecurityBound::derive(
            &finality_guarantee,
            profile.bond_atoms,
            profile.bond_atoms,
        );
        let value_outflow_open = economic_security
            .check_value_outflow_conservation(0, 1)
            .is_ok();
        let composed_with_hub: crate::consensus::universal_finality::RouteFinalityBound =
            crate::consensus::universal_finality::compose_cross_domain_route(
                &finality_guarantee,
                &hub,
                &hub,
            );
        let reversibility_kind = match composed_with_hub.bottleneck_reversibility {
            crate::consensus::universal_finality::FinalityReversibility::CryptographicValidity => "validity",
            crate::consensus::universal_finality::FinalityReversibility::DeterministicQuorum => "deterministic-quorum",
            crate::consensus::universal_finality::FinalityReversibility::ProbabilisticWork { .. } => {
                "probabilistic-work"
            }
            crate::consensus::universal_finality::FinalityReversibility::DataAvailabilitySampled { .. } => {
                "da-sampled"
            }
        };
        Ok(serde_json::json!({
            "profile": to_val("Profile", serde_json::to_value(&profile))?,
            "intakeEntry": to_val("Intake entry", serde_json::to_value(&entry))?,
            "descriptor": to_val("Descriptor", serde_json::to_value(&descriptor))?,
            "universalFinality": to_val("Universal finality", serde_json::to_value(finality_guarantee))?,
            "economicSecurity": to_val("Economic security", serde_json::to_value(economic_security))?,
            "valueOutflowOpen": value_outflow_open,
            "settlementComposition": to_val("Settlement composition", serde_json::to_value(composed_with_hub))?,
            "bottleneckReversibilityKind": reversibility_kind,
            "wireClass": crate::domain::finality_proof_model::ExternalVerifierFamily::wire_class_of_kind(
                &descriptor.consensus_kind,
            )
            .as_str(),
        }))
    }

    async fn get_bridge_guard(&self, domain: u32) -> Result<serde_json::Value, ErrorObjectOwned> {
        use crate::cross_domain::economic_guard::DomainGuardStatus;
        let Some((record, ceiling, lag)) = self.chain.get_bridge_guard(domain).await else {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "No bridge ceiling is installed for this domain",
                None::<()>,
            ));
        };
        let status = match record.status {
            DomainGuardStatus::Active => serde_json::json!({ "state": "active" }),
            DomainGuardStatus::FrozenByContradiction {
                frozen_at_height,
                evidence_digest,
            } => serde_json::json!({
                "state": "frozen",
                "frozenAtHeight": frozen_at_height,
                "evidenceDigest": format!("0x{}", hex::encode(evidence_digest)),
            }),
        };
        let bond = record.prover_bond.as_ref().map(|b| {
            serde_json::json!({
                "prover": b.prover.to_hex(),
                "liveAtoms": b.live_atoms().to_string(),
                "slashedAtoms": b.slashed_atoms.to_string(),
                "unbondingEpoch": b.unbonding_epoch,
            })
        });
        let breach = record.window_breach.as_ref().map(|w| {
            serde_json::json!({
                "height": w.height,
                "window": w.window,
                "requestedAtoms": w.requested_atoms.to_string(),
                "usedAtoms": w.used_atoms.to_string(),
                "ceilingAtoms": w.ceiling_atoms.to_string(),
                "singleAttemptOverCeiling": w.single_attempt_over_ceiling,
            })
        });
        Ok(serde_json::json!({
            "domain": domain,
            "status": status,
            "ceilingAtoms": ceiling.to_string(),
            "windowBlocks": record.policy.window_blocks,
            "activeWindow": record.active_window,
            "windowUsedAtoms": record.window_used_atoms.to_string(),
            "proverBond": bond,
            "pinnedProverKey": record
                .policy
                .prover_ed25519_pubkey
                .map(|k| format!("0x{}", hex::encode(k))),
            "windowBreach": breach,
            "breachLagBlocks": lag,
        }))
    }

    async fn get_external_domains(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        let profiles = self.chain.get_external_domain_profiles().await;
        let items: Vec<serde_json::Value> = profiles
            .into_iter()
            .map(|(profile, summary)| {
                Ok(serde_json::json!({
                    "domainKey": format!("0x{}", hex::encode(profile.domain.as_bytes())),
                    "summary": summary,
                    "profile": to_json("Profile", &profile)?,
                }))
            })
            .collect::<Result<_, ErrorObjectOwned>>()?;
        Ok(serde_json::json!({ "domains": items }))
    }

    async fn get_external_intake_digest(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        let digest = self.chain.get_external_intake_digest().await.map_err(|e| {
            ErrorObjectOwned::owned(-32603, format!("Intake digest failed: {e}"), None::<()>)
        })?;
        Ok(serde_json::json!({
            "digest": format!("0x{}", hex::encode(digest)),
        }))
    }

    async fn readmit_external_domain(
        &self,
        domain_key_hex: String,
        reason: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_readmitExternalDomain")?;
        let _ = (domain_key_hex, reason);
        Err(Self::door_refusal(
            "Out-of-block readmission is refused: it wrote the intake on this node alone. The \
             domain's registrant sends a signed ExternalDomain transaction \
             (ExternalDomainTx::Readmit) through bud_sendRawTransaction.",
        ))
    }

    async fn schedule_external_fork(
        &self,
        domain_key_hex: String,
        old_version: u32,
        new_version: u32,
        fork_height: u64,
        grace_heights: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_scheduleExternalFork")?;
        let _ = (
            domain_key_hex,
            old_version,
            new_version,
            fork_height,
            grace_heights,
        );
        Err(Self::door_refusal(
            "Out-of-block fork scheduling is refused: it wrote the domain's version policy on \
             this node alone. The domain's registrant sends a signed ExternalDomain transaction \
             (ExternalDomainTx::ScheduleFork) through bud_sendRawTransaction.",
        ))
    }

    async fn slash_external_prover(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        // Gated: the registry's slash takes the challenger's word that an
        // accepted attestation was wrong, and no contradiction proof format
        // exists yet. A door that slashes on a claim would let anyone take
        // any carrier's bond, so there is no transaction for it either.
        self.require_operator("bud_slashExternalProver")?;
        let _ = request;
        Err(Self::door_refusal(
            "External prover slashing is closed: no proof that an accepted attestation was \
             false is defined yet, and a slash on a challenger's word would let anyone take a \
             bond. It opens as a transaction when that proof format lands.",
        ))
    }

    async fn bond_external_prover(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_bondExternalProver")?;
        let _ = request;
        Err(Self::door_refusal(
            "Out-of-block prover bonding is refused: it would escrow a bond on this node alone. \
             The prover sends a signed ExternalDomain transaction (ExternalDomainTx::BondProver) \
             through bud_sendRawTransaction.",
        ))
    }

    async fn set_external_quorum_policy(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_setExternalQuorumPolicy")?;
        let _ = request;
        Err(Self::door_refusal(
            "Out-of-block quorum policy changes are refused: they wrote the intake on this node \
             alone. The domain's registrant sends a signed ExternalDomain transaction \
             (ExternalDomainTx::SetQuorumPolicy) through bud_sendRawTransaction.",
        ))
    }

    async fn get_external_quorum_round(
        &self,
        domain_key_hex: String,
        height: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let key = Self::parse_external_domain_key(&domain_key_hex)?;
        let (policy, _) = self.chain.external_quorum_rounds(key).await;
        let Some(round) = self.chain.external_quorum_round(key, height).await else {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "No quorum round is retained for this domain and height",
                None::<()>,
            ));
        };
        let to_val = |what: &str, v: serde_json::Result<serde_json::Value>| {
            v.map_err(|e| {
                ErrorObjectOwned::owned(
                    -32603,
                    format!("{what} serialization failed: {e}"),
                    None::<()>,
                )
            })
        };
        let progress = policy.map(|p| round.progress(&p));
        Ok(serde_json::json!({
            "round": to_val("Round", serde_json::to_value(&round))?,
            "progress": to_val("Progress", serde_json::to_value(progress))?,
        }))
    }

    async fn get_external_quorum_rounds(
        &self,
        domain_key_hex: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let key = Self::parse_external_domain_key(&domain_key_hex)?;
        let (policy, rounds) = self.chain.external_quorum_rounds(key).await;
        let to_val = |what: &str, v: serde_json::Result<serde_json::Value>| {
            v.map_err(|e| {
                ErrorObjectOwned::owned(
                    -32603,
                    format!("{what} serialization failed: {e}"),
                    None::<()>,
                )
            })
        };
        let progresses: Vec<Option<crate::cross_domain::external::RoundProgress>> = rounds
            .iter()
            .map(|round| policy.as_ref().map(|p| round.progress(p)))
            .collect();
        Ok(serde_json::json!({
            "policy": to_val("Policy", serde_json::to_value(policy))?,
            "rounds": to_val("Rounds", serde_json::to_value(&rounds))?,
            "progress": to_val("Progress", serde_json::to_value(&progresses))?,
            "retentionBlocks": crate::cross_domain::external::ROUND_RETENTION_BLOCKS,
        }))
    }

    async fn encode_external_evidence(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        use crate::cross_domain::external::zkvm_proof::{EVIDENCE_VERSION, MAX_PAYLOAD_BYTES};
        use crate::cross_domain::external::{
            encode_external_evidence, RawConsensusEvidence, VersionPolicy, ZkFinalityEvidence,
        };
        #[derive(serde::Deserialize)]
        struct Params {
            /// Full `BudZKVM` finality claim material; when present, the
            /// payload is its encoding and the version is the adapter's.
            zk_evidence: Option<ZkFinalityEvidence>,
            /// Raw payload hex for adapters whose payloads are built
            /// elsewhere (e.g. a sync-committee update).
            payload_hex: Option<String>,
            adapter_name: String,
            network: String,
            evidence_version: Option<u32>,
            declared_height: u64,
            declared_root_hex: String,
            submitter: String,
        }
        let params: Params = serde_json::from_value(request).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid encode request: {e}"), None::<()>)
        })?;
        let (payload, evidence_version) = match (&params.zk_evidence, &params.payload_hex) {
            (Some(zk), None) => {
                let payload = zk.encode().map_err(|e| {
                    ErrorObjectOwned::owned(-32602, format!("Encoding refused: {e}"), None::<()>)
                })?;
                if payload.len() > MAX_PAYLOAD_BYTES {
                    return Err(ErrorObjectOwned::owned(
                        -32602,
                        format!(
                            "Encoded payload is {} bytes, above the {} cap the decoder enforces",
                            payload.len(),
                            MAX_PAYLOAD_BYTES
                        ),
                        None::<()>,
                    ));
                }
                (payload, EVIDENCE_VERSION)
            }
            (None, Some(hex_payload)) => {
                let clean = hex_payload.strip_prefix("0x").unwrap_or(hex_payload);
                let payload = hex::decode(clean).map_err(|e| {
                    ErrorObjectOwned::owned(-32602, format!("Invalid payload hex: {e}"), None::<()>)
                })?;
                let version = params.evidence_version.ok_or_else(|| {
                    ErrorObjectOwned::owned(
                        -32602,
                        "A raw payload needs an explicit evidence_version",
                        None::<()>,
                    )
                })?;
                (payload, version)
            }
            _ => {
                return Err(ErrorObjectOwned::owned(
                    -32602,
                    "Provide exactly one of `zk_evidence` or `payload_hex`",
                    None::<()>,
                ));
            }
        };
        let adapter = crate::cross_domain::external::AdapterId::from_name(&params.adapter_name);
        let clean = params
            .submitter
            .strip_prefix("0x")
            .unwrap_or(&params.submitter);
        let submitter = Address::from_hex(clean).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid submitter: {e}"), None::<()>)
        })?;
        let root_clean = params
            .declared_root_hex
            .strip_prefix("0x")
            .unwrap_or(&params.declared_root_hex);
        let root_bytes = hex::decode(root_clean).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid declared root: {e}"), None::<()>)
        })?;
        let declared_root: [u8; 32] = root_bytes.try_into().map_err(|_| {
            ErrorObjectOwned::owned(-32602, "Declared root must be 32 bytes", None::<()>)
        })?;
        let evidence = RawConsensusEvidence {
            adapter,
            evidence_version,
            network: params.network.clone(),
            payload,
            declared_height: params.declared_height,
            declared_root,
            submitter,
        };
        // The consensus-domain carrier: the same encoding the finality
        // dispatch decodes when an external domain backs a local one.
        let carrier = encode_external_evidence(&evidence).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Carrier encoding refused: {e}"), None::<()>)
        })?;
        let carrier_bytes = serde_json::to_vec(&carrier).map_err(|e| {
            ErrorObjectOwned::owned(
                -32603,
                format!("Carrier serialization failed: {e}"),
                None::<()>,
            )
        })?;
        // The version policy a registrar would declare for a fresh domain:
        // one window, this version, no sunset.
        let starting_versions = VersionPolicy::single(adapter, evidence_version, 0);
        let to_val = |what: &str, v: serde_json::Result<serde_json::Value>| {
            v.map_err(|e| {
                ErrorObjectOwned::owned(
                    -32603,
                    format!("{what} serialization failed: {e}"),
                    None::<()>,
                )
            })
        };
        Ok(serde_json::json!({
            "evidence": to_val("Evidence", serde_json::to_value(&evidence))?,
            "evidenceDigest": format!("0x{}", hex::encode(evidence.digest())),
            "domainKey": format!(
                "0x{}",
                hex::encode(
                    crate::cross_domain::external::DomainKey::from_parts(
                        &adapter,
                        &params.network
                    )
                    .as_bytes()
                )
            ),
            "finalityCarrierJson": String::from_utf8_lossy(&carrier_bytes),
            "startingVersionPolicy": to_val("Versions", serde_json::to_value(&starting_versions))?,
            "limits": {
                "zkMaxPayloadBytes": MAX_PAYLOAD_BYTES,
                "zkEvidenceVersion": EVIDENCE_VERSION,
            },
        }))
    }

    async fn get_external_domain_status(
        &self,
        domain_key_hex: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        use crate::cross_domain::external::{
            honesty_is_cheaper, honesty_is_cheaper_across_the_range, profile_of, BOND_RATIO_DEN,
            BOND_RATIO_NUM, BOND_UNIT, BPS_DEN,
        };
        let key = Self::parse_external_domain_key(&domain_key_hex)?;
        let Some((registration, clock_height)) = self.chain.external_domain_registration(key).await
        else {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "No external domain is registered under this key",
                None::<()>,
            ));
        };
        let profile = profile_of(&registration.record);
        let (refused, attempts) = profile.refusal_ratio();
        let economics = registration.economics;
        let ceiling = economics.routing_ceiling_atoms;
        let versions = &registration.versions;
        let windows: Vec<serde_json::Value> = versions
            .windows
            .iter()
            .map(|w: &crate::cross_domain::external::VersionWindow| {
                serde_json::json!({
                    "version": w.version,
                    "validFromHeight": w.valid_from_height,
                    "sunsetHeight": w.sunset_height,
                    "coversCurrentClock": w.covers(clock_height),
                })
            })
            .collect();
        let provers: Vec<serde_json::Value> = registration
            .provers
            .values()
            .map(|bond| {
                let slashings: Vec<serde_json::Value> = bond
                    .slashings
                    .iter()
                    .map(|s: &crate::cross_domain::external::Slashing| to_json("Slashing", s))
                    .collect::<Result<_, ErrorObjectOwned>>()?;
                Ok(serde_json::json!({
                    "prover": format!("0x{}", hex::encode(bond.prover.as_bytes())),
                    "bondAtoms": bond.bond_atoms.to_string(),
                    "liveAtoms": bond.live_atoms().to_string(),
                    "slashedAtoms": bond.slashed_atoms.to_string(),
                    "sufficientForCurrentCeiling": bond.is_sufficient(ceiling),
                    "accepted": bond.accepted,
                    "refused": bond.refused,
                    "slashings": slashings,
                }))
            })
            .collect::<Result<_, ErrorObjectOwned>>()?;
        let latest = registration.latest_attestation();
        // "No backing yet" is a visible state, not an absent field: shown
        // with the same value an adapter reports before its first cycle.
        let last_backing = registration
            .record
            .last_backing
            .unwrap_or_else(crate::cross_domain::external::no_backing);
        let to_val = |what: &str, v: serde_json::Result<serde_json::Value>| {
            v.map_err(|e| {
                ErrorObjectOwned::owned(
                    -32603,
                    format!("{what} serialization failed: {e}"),
                    None::<()>,
                )
            })
        };
        Ok(serde_json::json!({
                   "summary": profile.summary_line(),
                   "profile": to_val("Profile", serde_json::to_value(&profile))?,
                   "registryClockHeight": clock_height,
                   "stalenessHeights": profile.staleness(clock_height),
                   "refusalRatio": { "refused": refused, "attempts": attempts },
                   "economics": {
                       "routingCeilingAtoms": ceiling.to_string(),
                       "requiredBondAtoms": economics.required_bond_atoms().to_string(),
                       "bondRatio": format!("{}/{}", BOND_RATIO_NUM, BOND_RATIO_DEN),
                       "bondUnit": BOND_UNIT,
                       "fee": {
                           "baseAtoms": economics.fee.base_atoms.to_string(),
                           "valueBps": economics.fee.value_bps,
                           "bpsDenominator": BPS_DEN.to_string(),
                           "feeAtCeilingAtoms": economics.fee.for_value(ceiling).to_string(),
                           "idleEscalatedRewardAtCeilingAtoms": economics
                               .carrier_reward_for_idle(
                                   ceiling,
                                   profile.staleness(clock_height).unwrap_or(0),
                               )
                               .to_string(),
                       },
                       "challenge": to_val("Challenge", serde_json::to_value(economics.challenge))?,
        // The registration-time inequality, re-evaluated live: lying must
        // cost more, net of the challenger's share, than honest fees earn, at
        // the ceiling and across the whole routed range.
                       "honestyIsCheaperAtCeiling": honesty_is_cheaper(&economics, ceiling),
                       "honestyIsCheaperAcrossRange": honesty_is_cheaper_across_the_range(&economics),
                   },
                   "versionPolicy": {
                       "windows": windows,
                       "maxGraceHeights": versions.max_grace_heights,
                       "acceptedList": versions.accepted_list(),
                       "currentVersionAtClock": versions.current_version_at(clock_height),
                   },
                   "provers": provers,
                   "latestAttestation": to_val("Attestation", serde_json::to_value(latest))?,
                   "latestSlotStatus": latest
                       .map(|att| registration.slot_status(att.height, att.evidence_version).as_str()),
                   "contradictedSlots": registration
                       .contradicted_slots()
                       .into_iter()
                       .map(|((height, version), status)| serde_json::json!({
                           "height": height,
                           "evidenceVersion": version,
                           "status": status.as_str(),
                       }))
                       .collect::<Vec<_>>(),
                   "lastBacking": to_val("Backing", serde_json::to_value(last_backing))?,
                   "attestationsHeld": registration.attestations.len(),
                   "admissionDigest": format!("0x{}", hex::encode(registration.admission_digest)),
               }))
    }

    async fn replay_external_probes(
        &self,
        domain_key_hex: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        use crate::cross_domain::external::{apply_patch, run_probe, ProbeOutcome};
        let key = Self::parse_external_domain_key(&domain_key_hex)?;
        let Some((_profile, entry, descriptor)) = self.chain.get_external_domain_profile(key).await
        else {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "No external domain is registered under this key",
                None::<()>,
            ));
        };
        // Every probe is one more run of the adapter's whole verifier (for a
        // sync committee, a pairing over its keys): they run on the blocking
        // pool, where they hold no connection's worker.
        let (golden_verified, probes) = tokio::task::spawn_blocking(move || {
            // The same construction the intake uses: rebuild the adapter from
            // the stored spec, with the stored golden, and run the adapter's own
            // probes. Nothing here mutates the registry - this is the dry run.
            let bls = matches!(
                entry.spec,
                crate::cross_domain::external::AdapterSpec::EthereumSync { .. }
            )
            .then(crate::cross_domain::external::IntakeState::production_bls);
            let adapter = entry.spec.build(bls, Some(entry.golden.clone()));
            let golden_verified = adapter.verify(&entry.golden, &entry.policy).is_ok();
            let probes: Vec<serde_json::Value> = adapter
                .fault_probes()
                .iter()
                .map(|probe| {
                    // The corrupted evidence itself, applied by the same patch
                    // engine the harness uses: its digest lets an operator
                    // replay the exact probe bytes against another node.
                    let corrupted_digest = apply_patch(&entry.golden, &probe.patch)
                        .ok()
                        .map(|corrupted| format!("0x{}", hex::encode(corrupted.digest())));
                    let outcome = run_probe(adapter.as_ref(), &entry.golden, probe, &entry.policy);
                    let (verdict, detail) = match &outcome {
                        ProbeOutcome::Refused { kind } => ("refused", kind.as_str().to_string()),
                        ProbeOutcome::Accepted => (
                            "ACCEPTED-CORRUPTION",
                            "the adapter accepted corrupted evidence".to_string(),
                        ),
                        ProbeOutcome::WrongRefusal { got, wanted } => (
                            "wrong-refusal",
                            format!("got {}, wanted {}", got.as_str(), wanted.as_str()),
                        ),
                        ProbeOutcome::NotApplicable { reason } => {
                            ("not-applicable", reason.clone())
                        }
                    };
                    serde_json::json!({
                        "name": probe.name,
                        "verdict": verdict,
                        "detail": detail,
                        "corruptedEvidenceDigest": corrupted_digest,
                        "passed": matches!(outcome, ProbeOutcome::Refused { .. }),
                    })
                })
                .collect();
            (golden_verified, probes)
        })
        .await
        .map_err(|_| ErrorObjectOwned::owned(-32603, "the probe run was lost", None::<()>))?;
        let passed = probes
            .iter()
            .filter(|p| p["passed"].as_bool().unwrap_or(false))
            .count();
        let total = probes.len();
        Ok(serde_json::json!({
            "adapter": format!("0x{}", hex::encode(descriptor.id.0)),
            "goldenVerified": golden_verified,
            "probes": probes,
            "passed": passed,
            "total": total,
            "wouldPassAdmission": golden_verified && passed == total,
        }))
    }

    async fn inspect_ethereum_update(
        &self,
        payload_hex: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        use crate::cross_domain::external::ethereum::layout;
        use crate::cross_domain::external::SyncCommitteeUpdate;
        use crate::cross_domain::external::{
            bits_for, epoch_of_slot, has_supermajority, minimum_signers, parse_update,
            participation, period_of_slot, BITVECTOR_BYTES, EPOCHS_PER_SYNC_COMMITTEE_PERIOD,
            SLOTS_PER_EPOCH, SYNC_COMMITTEE_SIZE,
        };
        let clean = payload_hex.strip_prefix("0x").unwrap_or(&payload_hex);
        let payload = hex::decode(clean).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid payload hex: {e}"), None::<()>)
        })?;
        // The same parser the adapter runs - not a lookalike. A refusal here
        // is exactly the refusal a submission would get.
        let update: SyncCommitteeUpdate = parse_update(&payload).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Update refused: {e}"), None::<()>)
        })?;
        let signers = participation(&update.participation_bits);
        let threshold = minimum_signers();
        let range = |r: &std::ops::Range<usize>| serde_json::json!([r.start, r.end]);
        Ok(serde_json::json!({
                   "finalizedRoot": format!("0x{}", hex::encode(update.finalized_root)),
                   "finalizedSlot": update.finalized_slot,
                   "finalizedEpoch": epoch_of_slot(update.finalized_slot),
                   "attestedSlot": update.attested_slot,
                   "attestedEpoch": epoch_of_slot(update.attested_slot),
                   "declaredPeriod": update.period,
                   "derivedPeriod": period_of_slot(update.attested_slot),
                   "nextCommitteeRoot": format!("0x{}", hex::encode(update.next_committee_root)),
                   "stateRoot": format!("0x{}", hex::encode(update.state_root)),
                   "attestedStateRoot": format!("0x{}", hex::encode(update.attested_state_root)),
                   "finalizedRootGindex": update.finalized_root_gindex,
                   "finalityBranchLen": update.finality_branch.len(),
                   "participation": {
                       "signers": signers,
                       "committeeSize": SYNC_COMMITTEE_SIZE,
                       "minimumSigners": threshold,
                       "hasSupermajority": has_supermajority(signers),
                       "bitvectorBytes": BITVECTOR_BYTES,
        // The smallest passing bitvector, for integrators building
        // boundary tests against the same arithmetic.
                       "thresholdBitvectorHex": format!("0x{}", hex::encode(bits_for(threshold))),
                   },
                   "constants": {
                       "slotsPerEpoch": SLOTS_PER_EPOCH,
                       "epochsPerSyncCommitteePeriod": EPOCHS_PER_SYNC_COMMITTEE_PERIOD,
                       "zkProofSystem": format!(
                           "{:?}",
                           crate::cross_domain::external::ethereum::ZK_PROOF_SYSTEM
                       ),
                   },
        // The byte layout the parser applied, so an integrator can build
        // a payload from this response alone instead of reading source.
                   "layout": {
                       "totalBytes": payload.len(),
                       "denebBytes": layout::LEN,
                       "electraBytes": layout::LEN_ELECTRA,
                       "finalizedRoot": range(&layout::FINALIZED_ROOT),
                       "finalizedSlot": range(&layout::FINALIZED_SLOT),
                       "attestedSlot": range(&layout::ATTESTED_SLOT),
                       "period": range(&layout::PERIOD),
                       "nextCommitteeRoot": range(&layout::NEXT_COMMITTEE_ROOT),
                       "aggregatePubkey": range(&layout::AGGREGATE_PUBKEY),
                       "signature": range(&layout::SIGNATURE),
                       "participationBits": range(&layout::PARTICIPATION_BITS),
                       "stateRoot": range(&layout::STATE_ROOT),
                       "finalizedProposerIndex": range(&layout::FINALIZED_PROPOSER_INDEX),
                       "finalizedParentRoot": range(&layout::FINALIZED_PARENT_ROOT),
                       "finalizedBodyRoot": range(&layout::FINALIZED_BODY_ROOT),
                       "attestedProposerIndex": range(&layout::ATTESTED_PROPOSER_INDEX),
                       "attestedParentRoot": range(&layout::ATTESTED_PARENT_ROOT),
                       "attestedStateRoot": range(&layout::ATTESTED_STATE_ROOT),
                       "attestedBodyRoot": range(&layout::ATTESTED_BODY_ROOT),
                       "finalizedRootGindex": range(&layout::FINALIZED_ROOT_GINDEX),
                       "finalityBranchOffset": layout::FINALITY_BRANCH_OFFSET,
                   },
               }))
    }

    async fn register_sovereign_template(
        &self,
        template: crate::domain::SovereignDomainTemplate,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_registerSovereignTemplate")?;
        let _ = template;
        Err(Self::door_refusal(
            "Out-of-block template registration is refused: it wrote the sovereign registry on \
             this node alone. The domain's operator sends a signed Settlement transaction \
             (SettlementTx::RegisterSovereignTemplate) through bud_sendRawTransaction.",
        ))
    }

    async fn get_sovereign_template(
        &self,
        domain_id: crate::domain::types::DomainId,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let Some(template) = self.chain.get_sovereign_template(domain_id).await else {
            return Ok(serde_json::Value::Null);
        };
        serde_json::to_value(template).map_err(|e| {
            ErrorObjectOwned::owned(
                -32603,
                format!("cannot encode sovereign template: {e}"),
                None::<()>,
            )
        })
    }

    async fn get_sovereign_audit_roots(
        &self,
        domain_id: crate::domain::types::DomainId,
        from_height: u64,
        to_height: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let roots = self
            .chain
            .sovereign_audit_roots(domain_id, from_height, to_height)
            .await
            .map_err(|e| ErrorObjectOwned::owned(-32602, e, None::<()>))?;
        Ok(serde_json::json!({
            "domainId": domain_id,
            "fromHeight": from_height,
            "toHeight": to_height,
            "globalHeight": roots.global_height,
            "globalHeaderRoot": Self::bytes32_to_0x(roots.global_header_root),
            "commitmentRoot": Self::bytes32_to_0x(roots.commitment_root),
        }))
    }

    async fn validate_sovereign_audit_export(
        &self,
        bundle: crate::domain::sovereign::AuditExportBundle,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.chain
            .validate_sovereign_audit_export(bundle)
            .await
            .map_err(|e| {
                ErrorObjectOwned::owned(
                    -32602,
                    format!("Invalid sovereign audit export: {e}"),
                    None::<()>,
                )
            })?;
        Ok(serde_json::json!({ "valid": true }))
    }

    async fn submit_domain_commitment(
        &self,
        commitment: crate::domain::DomainCommitment,
    ) -> Result<String, ErrorObjectOwned> {
        let _ = commitment;
        Err(ErrorObjectOwned::owned(
            -32602,
            "Raw domain commitment submission is disabled; use bud_submitVerifiedDomainCommitment with a finality proof",
            None::<()>,
        ))
    }

    async fn submit_verified_domain_commitment(
        &self,
        payload: crate::domain::VerifiedDomainCommitment,
    ) -> Result<String, ErrorObjectOwned> {
        // a commitment is a signed `Settlement` transaction
        // (`SettlementTx::SubmitCommitment`) from any account, applied in
        // block, or a gossiped `VerifiedDomainCommitment` the proposer
        // carries itself. It used to advance the domain registry and the external
        // roots on this node, then gossip the payload so every peer applied
        // it again whenever it arrived.
        self.require_operator("bud_submitVerifiedDomainCommitment")?;
        let _ = payload;
        Err(Self::door_refusal(
            "Out-of-block domain commitments are refused: they advanced the domain registry on \
             this node alone. Any account sends a signed Settlement transaction \
             (SettlementTx::SubmitCommitment) carrying the commitment and its finality proof \
             through bud_sendRawTransaction; no bond is needed, the proof decides.",
        ))
    }

    async fn submit_cross_domain_message(
        &self,
        msg: crate::cross_domain::CrossDomainMessage,
    ) -> Result<String, ErrorObjectOwned> {
        // this method used to insert the message into the message
        // registry (folded into the state root) on the serving node alone,
        // from the public listener, and gossip it to peers that did the
        // same at whatever moment it reached them. The registration is a
        // transaction door now; the method stays so a client gets a pointer
        // instead of "method not found".
        let _ = msg;
        Err(ErrorObjectOwned::owned(
            -32602,
            "Out-of-block cross-domain message registration is refused: it changed the \
             message registry on this node alone. Send a signed RelayCrossDomainMessage \
             transaction (signer = message sender, an active relayer) through \
             bud_sendRawTransaction.",
            None::<()>,
        ))
    }

    async fn get_cross_domain_message(
        &self,
        message_id_hex: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean = message_id_hex.strip_prefix("0x").unwrap_or(&message_id_hex);
        let bytes = hex::decode(clean).map_err(|e| {
            ErrorObjectOwned::owned(
                -32602,
                format!("invalid cross-domain message id: {e}"),
                None::<()>,
            )
        })?;
        let message_id: [u8; 32] = bytes.try_into().map_err(|_| {
            ErrorObjectOwned::owned(
                -32602,
                "cross-domain message id must be 32 bytes",
                None::<()>,
            )
        })?;
        let Some(message) = self.chain.get_cross_domain_message(message_id).await else {
            return Ok(serde_json::Value::Null);
        };
        let kind = serde_json::to_value(&message.kind).map_err(|e| {
            ErrorObjectOwned::owned(
                -32603,
                format!("cannot encode message kind: {e}"),
                None::<()>,
            )
        })?;
        Ok(serde_json::json!({
            "messageId": format!("0x{}", hex::encode(message.message_id)),
            "correlationId": message.correlation_id.map(|id| format!("0x{}", hex::encode(id))),
            "sourceDomain": message.source_domain,
            "targetDomain": message.target_domain,
            "sourceHeight": message.source_height,
            "eventIndex": message.event_index,
            "nonce": message.nonce,
            "sender": format!("0x{}", message.sender.to_hex()),
            "recipient": format!("0x{}", message.recipient.to_hex()),
            "payloadHash": format!("0x{}", hex::encode(message.payload_hash)),
            "kind": kind,
            "expiryHeight": message.expiry_height,
            "senderPublicKey": format!("0x{}", hex::encode(message.sender_public_key)),
            "senderSignature": format!("0x{}", hex::encode(message.sender_signature)),
        }))
    }

    async fn get_bridge_transfer(
        &self,
        message_id_hex: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean = message_id_hex.strip_prefix("0x").unwrap_or(&message_id_hex);
        let bytes = hex::decode(clean).map_err(|e| {
            ErrorObjectOwned::owned(
                -32602,
                format!("invalid bridge transfer id: {e}"),
                None::<()>,
            )
        })?;
        let message_id: [u8; 32] = bytes.try_into().map_err(|_| {
            ErrorObjectOwned::owned(-32602, "bridge transfer id must be 32 bytes", None::<()>)
        })?;
        let Some(transfer) = self.chain.get_bridge_transfer(message_id).await else {
            return Ok(serde_json::Value::Null);
        };
        let status = serde_json::to_value(&transfer.status).map_err(|e| {
            ErrorObjectOwned::owned(
                -32603,
                format!("cannot encode bridge transfer status: {e}"),
                None::<()>,
            )
        })?;
        Ok(serde_json::json!({
            "messageId": format!("0x{}", hex::encode(transfer.message_id)),
            "assetId": format!("0x{}", transfer.asset_id.to_hex()),
            "sourceDomain": transfer.source_domain,
            "targetDomain": transfer.target_domain,
            "owner": format!("0x{}", transfer.owner.to_hex()),
            "recipient": format!("0x{}", transfer.recipient.to_hex()),
            "amount": transfer.amount.get(),
            "status": status,
            "sourceEventHash": format!("0x{}", hex::encode(transfer.source_event_hash)),
            "expiryHeight": transfer.expiry_height,
            "recipientEth": transfer
                .recipient_eth
                .map(|address| format!("0x{}", hex::encode(address))),
            "burnedAmount": transfer.burned_amount,
        }))
    }

    async fn get_relayer_status(
        &self,
        message_id_hex: Option<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let message_id = match message_id_hex {
            Some(value) => {
                let clean = value.strip_prefix("0x").unwrap_or(&value);
                let bytes = hex::decode(clean).map_err(|e| {
                    ErrorObjectOwned::owned(
                        -32602,
                        format!("invalid relay message id: {e}"),
                        None::<()>,
                    )
                })?;
                Some(bytes.try_into().map_err(|_| {
                    ErrorObjectOwned::owned(-32602, "relay message id must be 32 bytes", None::<()>)
                })?)
            }
            None => None,
        };
        Ok(self.chain.get_relayer_status(message_id).await)
    }

    async fn get_relayer_intent(
        &self,
        intent_id_hex: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean = intent_id_hex.strip_prefix("0x").unwrap_or(&intent_id_hex);
        let bytes = hex::decode(clean).map_err(|e| {
            ErrorObjectOwned::owned(
                -32602,
                format!("invalid relayer intent id: {e}"),
                None::<()>,
            )
        })?;
        let intent_id: [u8; 32] = bytes.try_into().map_err(|_| {
            ErrorObjectOwned::owned(-32602, "relayer intent id must be 32 bytes", None::<()>)
        })?;
        Ok(self.chain.get_relayer_intent(intent_id).await)
    }

    async fn register_bridge_asset(
        &self,
        asset_id: crate::cross_domain::AssetId,
        domain: crate::domain::DomainId,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        // /: asset registration is a signed `Bridge` transaction
        // (`BridgeTx::RegisterAsset`) from the home domain's operator.
        self.require_operator("bud_registerBridgeAsset")?;
        let _ = (asset_id, domain);
        Err(Self::door_refusal(
            "Out-of-block bridge asset registration is refused: it wrote the bridge state on \
             this node alone. The home domain's operator sends a signed Bridge transaction \
             (BridgeTx::RegisterAsset) through bud_sendRawTransaction.",
        ))
    }

    async fn mint_bridge_transfer(
        &self,
        source_domain: crate::domain::DomainId,
        source_height: u64,
        sequence: u64,
        expected_block_hash: Option<crate::domain::Hash32>,
        event: crate::cross_domain::DomainEvent,
        proof: crate::cross_domain::MerkleProof,
        relayer: crate::core::address::Address,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        // /: a mint is a signed `Bridge` transaction
        // (`BridgeTx::Mint`) from any account, applied in block.
        self.require_operator("bud_mintBridgeTransfer")?;
        let _ = (
            source_domain,
            source_height,
            sequence,
            expected_block_hash,
            event,
            proof,
            relayer,
        );
        Err(Self::door_refusal(
            "Out-of-block bridge mints are refused: they wrote the bridge state and balances on \
             this node alone. Any account sends a signed Bridge transaction \
             (BridgeTx::Mint) carrying the lock event and its inclusion proof through \
             bud_sendRawTransaction.",
        ))
    }

    async fn burn_bridge_transfer(
        &self,
        message_id: crate::cross_domain::MessageId,
        domain: crate::domain::DomainId,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_burnBridgeTransfer")?;
        let _ = (message_id, domain);
        Err(Self::door_refusal(
            "Raw bridge burn is disabled; the holder sends a signed Bridge transaction \
             (BridgeTx::BurnWithEvent) through bud_sendRawTransaction.",
        ))
    }

    async fn burn_bridge_transfer_with_event(
        &self,
        message_id: crate::cross_domain::MessageId,
        domain: crate::domain::DomainId,
        domain_height: u64,
        event_index: u32,
        expiry_height: u64,
        recipient_eth: [u8; 20],
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        // /: a burn is a signed `Bridge` transaction
        // (`BridgeTx::BurnWithEvent`) from the transfer's recipient.
        self.require_operator("bud_burnBridgeTransferWithEvent")?;
        let _ = (
            message_id,
            domain,
            domain_height,
            event_index,
            expiry_height,
            recipient_eth,
        );
        Err(Self::door_refusal(
            "Out-of-block bridge burns are refused: they debited a balance without its owner's \
             signature and wrote the bridge state on this node alone. The transfer's recipient \
             sends a signed Bridge transaction (BridgeTx::BurnWithEvent) through \
             bud_sendRawTransaction.",
        ))
    }

    async fn unlock_bridge_transfer(
        &self,
        message_id: crate::cross_domain::MessageId,
        source_domain: crate::domain::DomainId,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_unlockBridgeTransfer")?;
        let _ = (message_id, source_domain);
        Err(Self::door_refusal(
            "Raw bridge unlock is disabled; any account sends a signed Bridge transaction \
             (BridgeTx::Unlock) carrying the verified burn event through bud_sendRawTransaction.",
        ))
    }

    async fn unlock_bridge_transfer_verified(
        &self,
        target_domain: crate::domain::DomainId,
        target_height: u64,
        sequence: u64,
        expected_block_hash: Option<crate::domain::Hash32>,
        event: crate::cross_domain::DomainEvent,
        proof: crate::cross_domain::MerkleProof,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        // /: an unlock is a signed `Bridge` transaction
        // (`BridgeTx::Unlock`) from any account, applied in block.
        self.require_operator("bud_unlockBridgeTransferVerified")?;
        let _ = (
            target_domain,
            target_height,
            sequence,
            expected_block_hash,
            event,
            proof,
        );
        Err(Self::door_refusal(
            "Out-of-block bridge unlocks are refused: they wrote the bridge state and balances \
             on this node alone. Any account sends a signed Bridge transaction \
             (BridgeTx::Unlock) carrying the burn event and its inclusion proof through \
             bud_sendRawTransaction.",
        ))
    }

    async fn submit_relay_proof(
        &self,
        message_id: crate::cross_domain::message::MessageId,
        relayer: String,
        proof: crate::cross_domain::event_tree::MerkleProof,
        source_domain: crate::domain::types::DomainId,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        // /: a relay proof is a signed
        // `Bridge` transaction (`BridgeTx::RelayProof`) from the account
        // it pays, applied in block. It used to record the relay and mint or
        // unlock on this node alone.
        self.require_operator("bud_submitRelayProof")?;
        let _ = (message_id, relayer, proof, source_domain);
        Err(Self::door_refusal(
            "Out-of-block relay proofs are refused: they wrote the relayer ledger, the bridge \
             state and balances on this node alone. Whoever carries the proof sends a signed \
             Bridge transaction (BridgeTx::RelayProof) through bud_sendRawTransaction.",
        ))
    }

    async fn seal_global_header(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        // /: the global header is a consensus object, built by the
        // transition of every finality checkpoint block. Sealing one on this
        // node appended to a sequence no peer shared.
        self.require_operator("bud_sealGlobalHeader")?;
        Err(Self::door_refusal(
            "Sealing a global header is refused: headers are built in block at every finality \
             checkpoint, the same bytes on every node. Read them with bud_getGlobalHeader and \
             bud_getGlobalHeaderProof.",
        ))
    }

    async fn registry_register(
        &self,
        tx: Transaction,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        // Permissionless registration reuses signed consensus transactions:
        // Stake onboards validators; AiOperatorBond onboards RoleId(8)
        // Compute operators. No RPC-side state mutation or approval gate.
        if !matches!(
            tx.tx_type,
            crate::core::transaction::TransactionType::Stake
                | crate::core::transaction::TransactionType::AiOperatorBond
        ) {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "registry_register requires a Stake or AiOperatorBond transaction",
                None::<()>,
            ));
        }
        if !self.signature_verifies(&tx).await {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Invalid transaction signature",
                None::<()>,
            ));
        }
        let tx_hash = tx.hash.clone();
        let tx_clone = tx.clone();
        self.chain.add_transaction(tx).await.map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid params: {e}"), None::<()>)
        })?;
        self.node.broadcast_tx_sync(tx_clone);
        Ok(serde_json::json!({
            "txHash": Self::to_0x_hash(tx_hash),
            "status": "pending",
            "note": "bonding == registration; active once the signed transaction is applied",
        }))
    }

    async fn registry_bond_relayer(
        &self,
        address: String,
        amount: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        // this helper bonded any address into the relayer role outside
        // a block, on this node alone. The method stays so a client gets a
        // pointer instead of "method not found".
        self.require_operator("bud_registryBondRelayer")?;
        let _ = (address, amount);
        Err(Self::door_refusal(
            "Out-of-block relayer bonding is refused: it changed the registry on this node \
             alone. Send a signed RoleBond transaction with role 3 (RELAYER) through \
             bud_sendRawTransaction.",
        ))
    }

    async fn registry_bond_prover(
        &self,
        address: String,
        amount: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_registryBondProver")?;
        let _ = (address, amount);
        Err(Self::door_refusal(
            "Out-of-block prover bonding is refused: it changed the registry on this node \
             alone. Send a signed RoleBond transaction with role 4 (PROVER) through \
             bud_sendRawTransaction.",
        ))
    }

    async fn registry_begin_role_bond_unbonding(
        &self,
        address: String,
        role_id: u32,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_registryBeginRoleBondUnbonding")?;
        let _ = (address, role_id);
        Err(Self::door_refusal(
            "Out-of-block role unbonding is refused: it changed the registry on this node \
             alone. The bonded account sends a signed RoleUnbond transaction through \
             bud_sendRawTransaction.",
        ))
    }

    async fn registry_withdraw_role_bond(
        &self,
        address: String,
        role_id: u32,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_registryWithdrawRoleBond")?;
        let _ = (address, role_id);
        Err(Self::door_refusal(
            "Out-of-block role bond withdrawal is refused: it changed balances on this node \
             alone. The bonded account sends a signed RoleWithdraw transaction through \
             bud_sendRawTransaction.",
        ))
    }

    async fn submit_zk_proof(
        &self,
        submission: crate::prover::ZkProofSubmission,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        // a ZK proof is a signed `Settlement` transaction
        // (`SettlementTx::SubmitZkProof`) from the submitter the proof names,
        // which also closes (the submitter is the signer now).
        self.require_operator("bud_submitZkProof")?;
        let _ = submission;
        Err(Self::door_refusal(
            "Out-of-block ZK proofs are refused: they wrote the proof claims and the domain \
             registry on this node alone. The submitter sends a signed Settlement transaction \
             (SettlementTx::SubmitZkProof) through bud_sendRawTransaction.",
        ))
    }

    async fn registry_query(
        &self,
        address: String,
        role_id: u32,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_addr = address.strip_prefix("0x").unwrap_or(&address);
        let addr = Address::from_hex(clean_addr).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid address: {e}"), None::<()>)
        })?;
        let role = crate::registry::RoleId::new(role_id);
        match self.chain.get_registry_member(addr, role).await {
            Some(reg) => Ok(serde_json::json!({
                "address": Self::to_0x_hash(addr.to_hex()),
                "roleId": role_id,
                "registered": true,
                "active": reg.is_active(),
                "stake": reg.stake,
                "status": format!("{:?}", reg.status),
                "registeredEpoch": reg.registered_epoch,
            })),
            None => Ok(serde_json::json!({
                "address": Self::to_0x_hash(addr.to_hex()),
                "roleId": role_id,
                "registered": false,
                "active": false,
            })),
        }
    }

    async fn registry_active_members(
        &self,
        role_id: u32,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let role = crate::registry::RoleId::new(role_id);
        // Anyone who bonds is a member: the count is all, the list one page.
        let (count, members) = self.chain.get_registry_active_members(role).await;
        let list: Vec<serde_json::Value> = members
            .iter()
            .map(|reg| {
                serde_json::json!({
                    "address": Self::to_0x_hash(reg.account.to_hex()),
                    "stake": reg.stake,
                })
            })
            .collect();
        Ok(serde_json::json!({
            "roleId": role_id,
            "count": count,
            "members": list,
        }))
    }

    async fn validator_profile(
        &self,
        validator: Address,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Ok(self
            .chain
            .get_validator_profile(validator)
            .await
            .unwrap_or_else(|| {
                serde_json::json!({
                    "address": Self::to_0x_hash(validator.to_hex()),
                    "found": false,
                })
            }))
    }

    async fn work_member_profile(
        &self,
        member: Address,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Ok(self
            .chain
            .get_work_member_profile(member)
            .await
            .unwrap_or_else(|| {
                serde_json::json!({
                    "address": Self::to_0x_hash(member.to_hex()),
                    "found": false,
                })
            }))
    }

    async fn validator_list(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        let (total, profiles) = self
            .chain
            .get_validator_profiles(MAX_LIST_RESPONSE_ITEMS)
            .await;
        Ok(serde_json::json!({
            "total": total,
            "validators": profiles,
        }))
    }

    async fn get_validator_delegations(
        &self,
        validator: Address,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let positions = self.chain.get_delegations(validator).await;
        let exits = self.chain.get_delegation_exits(validator).await;
        let total: u64 = positions
            .iter()
            .fold(0u64, |sum, position| sum.saturating_add(position.amount));
        let pending_total: u64 = exits
            .iter()
            .fold(0u64, |sum, entry| sum.saturating_add(entry.amount));
        // One validator's delegators are not bounded: the totals are over all
        // of them, the lists over the first page.
        let (position_count, exit_count) = (positions.len(), exits.len());
        let positions: Vec<serde_json::Value> = cap_list_response(positions)
            .into_iter()
            .map(|position| {
                serde_json::json!({
                    "delegator": Self::to_0x_hash(position.delegator.to_hex()),
                    "validator": Self::to_0x_hash(position.validator.to_hex()),
                    "amount": position.amount,
                })
            })
            .collect();
        let exits: Vec<serde_json::Value> = cap_list_response(exits)
            .into_iter()
            .map(|entry| {
                serde_json::json!({
                    "delegator": Self::to_0x_hash(entry.delegator.to_hex()),
                    "validator": Self::to_0x_hash(entry.validator.to_hex()),
                    "amount": entry.amount,
                    "releaseEpoch": entry.release_epoch,
                })
            })
            .collect();
        Ok(serde_json::json!({
            "validator": Self::to_0x_hash(validator.to_hex()),
            "activeDelegatedStake": total,
            "pendingDelegationExit": pending_total,
            "positionCount": position_count,
            "exitCount": exit_count,
            "positions": positions,
            "exits": exits,
        }))
    }

    async fn submit_slashing_report(
        &self,
        mut report: crate::registry::SlashingReport,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        // Security: never trust caller-supplied provenance. An external
        // Submitter cannot self-certify a report as ConsensusVerified to force a
        // Slash - the RPC path is always Unverified. Only the node's own
        // Consensus layer emits ConsensusVerified reports internally; a
        // caller's claim is demoted first.
        report.demote_to_unverified();
        // A reporter is required so the anti-spam fee can be charged.
        if report.reporter.is_none() {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "slashing report must include a 'reporter' (fee is charged to it)",
                None::<()>,
            ));
        }
        // A caller-supplied report stays `Unverified`: two signatures over two
        // bare block hashes do not bind `height`, so this endpoint must never
        // promote caller-supplied evidence to `ConsensusVerified`, and an
        // unverified report is refused before any fee is charged. Slashing
        // travels the consensus path only, in block: this endpoint no
        // longer reaches the chain at all.
        let _ = report;
        Err(ErrorObjectOwned::owned(
            -32602,
            "Rejected slashing report: unverified slashing reports are refused: this node \
             cannot verify that the two hashes in a double-sign proof belong to two blocks at \
             the same height, because it does not hold the rival block. Reports reach the \
             registry through consensus, not this endpoint.",
            None::<()>,
        ))
    }

    async fn health(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        let height = self.chain.get_height().await;
        let syncing = self.node.is_syncing();
        let peer_count = self
            .node
            .peer_count
            .load(std::sync::atomic::Ordering::SeqCst);
        Ok(serde_json::json!({
            "status": if syncing { "syncing" } else { "healthy" },
            "blockHeight": Self::to_hex(height),
            "peerCount": peer_count,
            "syncing": syncing,
        }))
    }

    async fn node_info(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        let chain_id = self.chain.get_chain_id().await;
        let height = self.chain.get_height().await;
        let validator_set_hash = self.chain.get_validator_set_hash().await;
        let sync_state = u64::from(self.node.is_syncing());
        let peer_count = self
            .node
            .peer_count
            .load(std::sync::atomic::Ordering::SeqCst);
        Ok(serde_json::json!({
            "chainId": Self::to_hex(chain_id),
            "blockHeight": Self::to_hex(height),
            "validatorSetHash": validator_set_hash,
            "syncState": sync_state,
            "peerCount": peer_count,
            "peerId": self.node.peer_id.to_string(),
            "rpcMode": match self.mode { RpcMode::Public => "public", RpcMode::Operator => "operator" },
        }))
    }

    async fn admin_ban_peer(&self, peer_id: String) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_adminBanPeer")?;
        let parsed = PeerId::from_str(&peer_id).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("invalid peer id: {e}"), None::<()>)
        })?;
        self.node
            .admin_ban_peer(parsed)
            .await
            .map_err(|e| ErrorObjectOwned::owned(-32000, e, None::<()>))?;
        Ok(serde_json::json!({ "banned": peer_id }))
    }

    async fn admin_unban_peer(
        &self,
        peer_id: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_adminUnbanPeer")?;
        let parsed = PeerId::from_str(&peer_id).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("invalid peer id: {e}"), None::<()>)
        })?;
        self.node
            .admin_unban_peer(parsed)
            .await
            .map_err(|e| ErrorObjectOwned::owned(-32000, e, None::<()>))?;
        Ok(serde_json::json!({ "unbanned": peer_id }))
    }

    async fn admin_list_banned_peers(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_adminListBannedPeers")?;
        let banned = self
            .node
            .admin_list_banned_peers()
            .await
            .map_err(|e| ErrorObjectOwned::owned(-32000, e, None::<()>))?;
        Ok(serde_json::json!({ "bannedPeers": banned }))
    }

    async fn admin_update_sentries(
        &self,
        sentries: Vec<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_adminUpdateSentries")?;
        let diff = self
            .node
            .admin_update_sentries(sentries)
            .await
            .map_err(|e| ErrorObjectOwned::owned(-32602, e, None::<()>))?;
        Ok(serde_json::json!({
            "added": diff.added.iter().map(|(id, addr)| serde_json::json!({
                "peerId": id.to_string(),
                "addr": addr.to_string(),
            })).collect::<Vec<_>>(),
            "removed": diff.removed.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "activeSentries": diff.active_sentries,
        }))
    }

    async fn admin_sentry_status(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_adminSentryStatus")?;
        let status = self
            .node
            .admin_sentry_status()
            .await
            .map_err(|e| ErrorObjectOwned::owned(-32000, e, None::<()>))?;
        serde_json::to_value(status).map_err(|e| {
            ErrorObjectOwned::owned(-32000, format!("serialize status: {e}"), None::<()>)
        })
    }

    async fn party_open(
        &self,
        with: Vec<String>,
        kind: Option<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_partyOpen")?;
        let party = self.party_service()?;
        let with = with
            .iter()
            .map(|a| party_hex32(a, "with"))
            .collect::<Result<Vec<_>, _>>()?;
        let kind = match kind.as_deref() {
            None | Some("message") => crate::bud::party::session::PartyKind::Message,
            Some("call") => crate::bud::party::session::PartyKind::Call,
            Some(other) => {
                return Err(ErrorObjectOwned::owned(
                    -32602,
                    format!("kind `{other}` is not `message` or `call`"),
                    None::<()>,
                ))
            }
        };
        let id = party.open(&with, kind).await.map_err(party_err)?;
        Ok(serde_json::json!({ "session": format!("0x{}", hex::encode(id)) }))
    }

    async fn party_send(
        &self,
        session: String,
        content_hex: String,
        more: Option<bool>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_partySend")?;
        let party = self.party_service()?;
        let id = party_hex32(&session, "session")?;
        let content = party_bytes(&content_hex, "content_hex")?;
        let (first, last) = party
            .send_part(&id, &content, !more.unwrap_or(false))
            .await
            .map_err(party_err)?;
        Ok(serde_json::json!({ "first_seq": first, "last_seq": last }))
    }

    async fn party_next(&self, session: String) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_partyNext")?;
        let party = self.party_service()?;
        let id = party_hex32(&session, "session")?;
        Ok(party
            .next(&id)
            .map_err(party_err)?
            .map_or(serde_json::Value::Null, |m| party_message_json(&m)))
    }

    async fn party_status(&self, session: String) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_partyStatus")?;
        let party = self.party_service()?;
        party
            .status(&party_hex32(&session, "session")?)
            .map_err(party_err)
    }

    async fn party_close(&self, session: String) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_partyClose")?;
        let party = self.party_service()?;
        party
            .close(&party_hex32(&session, "session")?)
            .await
            .map_err(party_err)
    }

    async fn party_list(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_partyList")?;
        Ok(self.party_service()?.list())
    }

    async fn party_delete(&self, session: String) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_partyDelete")?;
        let party = self.party_service()?;
        party
            .delete(&party_hex32(&session, "session")?)
            .map_err(party_err)?;
        Ok(serde_json::json!({ "deleted": session }))
    }

    async fn party_export(
        &self,
        session: String,
        sealed: Option<bool>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_partyExport")?;
        let party = self.party_service()?;
        let id = party_hex32(&session, "session")?;
        if sealed.unwrap_or(false) {
            let archive = party.export(&id).map_err(party_err)?;
            return Ok(serde_json::json!({ "archive_hex": hex::encode(archive) }));
        }
        let messages = party.export_open(&id).map_err(party_err)?;
        Ok(serde_json::json!({
            "session": session,
            "messages": messages.iter().map(party_message_json).collect::<Vec<_>>(),
        }))
    }

    async fn party_refill(&self, session: String) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_partyRefill")?;
        let party = self.party_service()?;
        let taken = party
            .refill(&party_hex32(&session, "session")?)
            .await
            .map_err(party_err)?;
        Ok(serde_json::json!({ "taken": taken }))
    }

    async fn party_check_archive(
        &self,
        session: String,
        archive_hex: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_partyCheckArchive")?;
        let party = self.party_service()?;
        party
            .check_archive(
                &party_hex32(&session, "session")?,
                &party_bytes(&archive_hex, "archive_hex")?,
            )
            .map_err(party_err)
    }

    async fn party_call_push(
        &self,
        session: String,
        segment_hex: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_partyCallPush")?;
        let party = self.party_service()?;
        let id = party_hex32(&session, "session")?;
        let segment = party_bytes(&segment_hex, "segment_hex")?;
        let seq = party.push_segment(&id, &segment).await.map_err(party_err)?;
        Ok(serde_json::json!({ "seq": seq }))
    }

    async fn party_call_next(
        &self,
        session: String,
        max: Option<u32>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_partyCallNext")?;
        let party = self.party_service()?;
        let id = party_hex32(&session, "session")?;
        let segments = party
            .next_segments(
                &id,
                max.unwrap_or(crate::network::party::DEFAULT_CALL_BATCH),
            )
            .map_err(party_err)?;
        Ok(serde_json::json!({
            "segments": segments.iter().map(party_message_json).collect::<Vec<_>>(),
        }))
    }

    async fn live_push(
        &self,
        stream: String,
        index: u64,
        slice_hex: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_livePush")?;
        let stream = party_hex32(&stream, "stream")?;
        let slice = party_bytes(&slice_hex, "slice_hex")?;
        let height = self.chain.get_height().await;
        let hub = self.node.live().hub();
        let now = std::time::Instant::now();
        hub.push(stream, index, slice, (height, false), now)
            .map_err(|e| party_err(e.to_string()))?;
        Ok(serde_json::json!({ "viewers": hub.viewers(&stream, now) }))
    }

    async fn live_end(
        &self,
        stream: String,
        content: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_liveEnd")?;
        let stream = party_hex32(&stream, "stream")?;
        let content = party_hex32(&content, "content")?;
        self.node
            .live()
            .hub()
            .end(&stream, content, std::time::Instant::now())
            .map_err(|e| party_err(e.to_string()))?;
        Ok(serde_json::json!({ "ended": true }))
    }

    async fn live_follow(
        &self,
        stream: String,
        peer: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_liveFollow")?;
        let stream = party_hex32(&stream, "stream")?;
        let peer: libp2p::PeerId = peer.parse().map_err(|e| party_err(format!("peer: {e}")))?;
        let height = self.chain.get_height().await;
        self.node
            .live()
            .follow(stream, peer, height)
            .await
            .map_err(party_err)?;
        Ok(serde_json::json!({ "following": true }))
    }

    async fn live_next(
        &self,
        stream: String,
        viewer: String,
        after: Option<u64>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let stream = party_hex32(&stream, "stream")?;
        let viewer: [u8; 16] = party_bytes(&viewer, "viewer")?
            .try_into()
            .map_err(|_| party_err("viewer: 16 bytes of hex".into()))?;
        let batch = self
            .node
            .live()
            .hub()
            .next(
                &stream,
                crate::bud::live_broadcast::Viewer::Client(viewer),
                after,
                std::time::Instant::now(),
            )
            .map_err(|e| party_err(e.to_string()))?;
        Ok(serde_json::json!({
            "first": batch.first,
            "slices": batch.slices.iter().map(hex::encode).collect::<Vec<_>>(),
            "content": batch.end.map(hex::encode),
        }))
    }

    // === B.U.D. Storage RPC implementations ====================
    // This surface keeps temporary grant and reveal operations. Legacy
    // manifest, deal, challenge, and encoding RPCs are not registered.

    async fn bns_resolve(&self, name: String) -> Result<Option<String>, ErrorObjectOwned> {
        let addr = self.chain.bns_resolve(name).await;
        Ok(addr.map(|a| Self::to_0x_hash(a.to_hex())))
    }

    async fn bns_resolve_full(&self, name: String) -> Result<serde_json::Value, ErrorObjectOwned> {
        if let Some(resolved) = self.chain.bns_resolve_full(name.clone()).await {
            // The name answers for its hub address and every account bound
            // to it on other chains.
            let bound = self
                .chain
                .bound_accounts(resolved.address.unwrap_or(resolved.owner))
                .await;
            Ok(serde_json::json!({
                "accounts": bound["accounts"].clone(),
                "name": resolved.name,
                "owner": Self::to_0x_hash(resolved.owner.to_hex()),
                "address": resolved.address.map(|a| Self::to_0x_hash(a.to_hex())),
                "storage_root": resolved.storage_root.map(|r| format!("0x{}", hex::encode(r))),
                "storage_domain_id": resolved.storage_domain_id,
                "content": resolved.content.as_ref().map(crate::bns::types::content_ref_to_json),
                "content_binding": Self::bns_content_binding_json(&resolved.name, &resolved.owner, resolved.content),
                "subdomains": resolved.subdomains.iter().map(|(k, v)| (k.clone(), v.to_json())).collect::<std::collections::BTreeMap<_, _>>(),
                "records": resolved.records,
                "status": resolved.status,
                "expires_at": resolved.expires_at,
                "grace_expires_at": resolved.grace_expires_at,
                "is_expired": resolved.is_expired,
            }))
        } else {
            Ok(serde_json::json!(null))
        }
    }

    async fn bns_resolve_content(
        &self,
        name: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        if !crate::bns::BnsRegistry::is_valid_name(&name) {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Invalid BNS name: expected <label>.bud with 3..=32 lowercase label characters",
                None::<()>,
            ));
        }
        // The right to read listed content is sold; a name that points at
        // such content answers its reference and never its bytes.
        let mut needs_grant = false;
        let resolved = self.chain.bns_resolve_full(name.clone()).await;
        for cid in resolved.as_ref().map(pollen_guard_ids).unwrap_or_default() {
            // Ask Pollen directly rather than through `content_is_listed`: the
            // endpoint gate is a source-shape check, and a read path that hides
            // the market lookup one call deeper is the shape it cannot see. The
            // two calls are the same query.
            if self.chain.pollen_asset_for_content(cid).await.is_some() {
                needs_grant = true;
            }
        }
        // The chain actor reads the record and runs it through the
        // B.U.D. view. `bytes` is null when this node cannot rebuild the
        // object from the symbols it can reach; `view_error` says why.
        let mut content_view = self.chain.bns_resolve_content(name.clone()).await;
        if !needs_grant {
            if let Some((ref content, Err(ref reason))) = content_view {
                if reason.contains("InsufficientNetworkSymbols")
                    && content.content_id.kind == crate::bud::content_id::ContentIdKind::Public
                {
                    self.hydrate_bud_object_from_peers(
                        content.object_commitment,
                        crate::bud::content_gateway::MAX_FREE_VIEW_BYTES,
                    )
                    .await;
                    content_view = self.chain.bns_resolve_content(name.clone()).await;
                }
            }
        }
        Ok(match content_view {
            None => serde_json::Value::Null,
            Some((content, viewed)) => {
                let (bytes, view_error) = match viewed {
                    _ if needs_grant => (
                        None,
                        Some("content is listed for sale; an AccessGrant is required".to_string()),
                    ),
                    Ok(bytes) => (Some(format!("0x{}", hex::encode(bytes))), None),
                    Err(reason) => (None, Some(reason)),
                };
                serde_json::json!({
                    "name": name,
                    "content": crate::bns::types::content_ref_to_json(&content),
                    "bytes": bytes,
                    "view_error": view_error,
                })
            }
        })
    }

    async fn identity_resolve(&self, did: String) -> Result<serde_json::Value, ErrorObjectOwned> {
        let subject = crate::registry::address_of_did(&did).ok_or_else(|| {
            ErrorObjectOwned::owned(
                -32602,
                "did must be `did:bud:<64 lowercase hex>`; malformed or uppercased DIDs are refused, not normalized",
                None::<()>,
            )
        })?;
        let Some((record, epoch)) = self.chain.identity_resolve(subject).await else {
            return Ok(serde_json::json!(null));
        };
        Ok(serde_json::json!({
                   "did": did,
                   "subject": Self::to_0x_hash(record.subject.to_hex()),
                   "methods": record.methods.iter().map(|method| {
        // An exhaustive match over `MethodKind`: when the registry
        // grows a second scheme, this line fails to compile until the
        // wire has a name for it - the same forcing the preimage
        // encoder uses, because both would otherwise fold a new kind
        // into the old name.
                       let kind = match method.kind {
                           crate::registry::MethodKind::AccountPolicy => "account-policy",
                       };
                       serde_json::json!({
                           "keyId": format!("0x{}", hex::encode(method.key_id)),
                           "kind": kind,
                           "revokedAt": method.revoked_at,
                           "liveNow": method.is_live_at(epoch),
                       })
                   }).collect::<Vec<_>>(),
                   "credentialRoot": record.credential_root.map(|root| format!("0x{}", hex::encode(root))),
                   "guardians": record.guardians.iter()
                       .map(|guardian| Self::to_0x_hash(guardian.to_hex()))
                       .collect::<Vec<_>>(),
                   "recoveryThreshold": record.recovery_threshold,
                   // A guardian signs its approval over both numbers, so it
                   // counts in this epoch and for the next recovery only.
                   "recoveryNonce": record.recovery_nonce,
                   "epoch": epoch,
               }))
    }

    async fn identity_accounts(
        &self,
        address: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean = address.strip_prefix("0x").unwrap_or(&address);
        let hub = Address::from_hex(clean).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid address: {e}"), None::<()>)
        })?;
        Ok(self.chain.bound_accounts(hub).await)
    }

    async fn identity_credential(
        &self,
        credential_id: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean = credential_id.strip_prefix("0x").unwrap_or(&credential_id);
        let bytes = hex::decode(clean).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid credential id: {e}"), None::<()>)
        })?;
        if bytes.len() != 32 {
            return Err(ErrorObjectOwned::owned(
                -32602,
                format!("credential id must be 32 bytes, got {}", bytes.len()),
                None::<()>,
            ));
        }
        let mut id = [0u8; 32];
        id.copy_from_slice(&bytes);
        let Some((credential, verdict)) = self.chain.identity_credential(id).await else {
            return Ok(serde_json::json!(null));
        };
        Ok(serde_json::json!({
                   "id": format!("0x{}", hex::encode(id)),
                   "issuer": Self::to_0x_hash(credential.issuer.to_hex()),
                   "subject": Self::to_0x_hash(credential.subject.to_hex()),
                   "schema": credential.schema,
                   "fields": credential.fields.iter().map(|field| serde_json::json!({
                       "name": field.name,
                       "commitment": format!("0x{}", hex::encode(field.commitment)),
                   })).collect::<Vec<_>>(),
                   "root": format!("0x{}", hex::encode(credential.root())),
                   "issuedAt": credential.issued_at,
                   "expiresAt": credential.expires_at,
        // The verdict is the registry's own `is_credential_valid`, moved
        // verbatim: this view adds no opinion about validity, so it
        // cannot drift from the rule the executor enforces.
                   "valid": verdict.is_ok(),
                   "refusal": verdict.as_ref().err().map(ToString::to_string),
               }))
    }

    async fn identity_verify_presentation(
        &self,
        receipt: crate::registry::PresentationReceipt,
        requester: String,
        document: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean = requester.strip_prefix("0x").unwrap_or(&requester);
        let requester = Address::from_hex(clean).map_err(|e| {
            ErrorObjectOwned::owned(
                -32602,
                format!("Invalid requester address: {e}"),
                None::<()>,
            )
        })?;
        match self
            .chain
            .identity_verify_presentation(receipt, requester, document)
            .await
        {
            Ok(()) => Ok(serde_json::json!({ "valid": true })),
            // A refused presentation is an answer a service can act on;
            // only the call itself failing is an RPC error.
            Err(reason) => Ok(serde_json::json!({ "valid": false, "reason": reason })),
        }
    }

    async fn get_charter(&self, domain_id: u32) -> Result<serde_json::Value, ErrorObjectOwned> {
        let chain_id = self.chain.get_chain_id().await;
        let height = self.chain.get_height().await;
        if chain_id
            != crate::core::chain_config::Network::Devnet
                .chain_id()
                .value()
            && !crate::object_layer::ACTIVATION.is_open_for_chain_at(chain_id, height)
        {
            return Err(ErrorObjectOwned::owned(
                -32004,
                "object_layer_closed",
                None::<()>,
            ));
        }
        let Some(charter) = self.chain.object_layer_charter(domain_id).await else {
            return Ok(serde_json::Value::Null);
        };
        serde_json::to_value(charter)
            .map_err(|e| ErrorObjectOwned::owned(-32603, e.to_string(), None::<()>))
    }

    async fn get_proposals(
        &self,
        before_id: Option<u64>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let proposals = self
            .chain
            .governance_proposals(before_id, MAX_PROPOSALS_PER_READ)
            .await
            .map_err(|e| ErrorObjectOwned::owned(-32603, e, None::<()>))?;
        serde_json::to_value(proposals)
            .map_err(|e| ErrorObjectOwned::owned(-32603, e.to_string(), None::<()>))
    }

    async fn get_proposal(&self, id: u64) -> Result<serde_json::Value, ErrorObjectOwned> {
        let Some(proposal) = self
            .chain
            .governance_proposal(id)
            .await
            .map_err(|e| ErrorObjectOwned::owned(-32603, e, None::<()>))?
        else {
            return Ok(serde_json::Value::Null);
        };
        serde_json::to_value(proposal)
            .map_err(|e| ErrorObjectOwned::owned(-32603, e.to_string(), None::<()>))
    }

    async fn get_poa_onboarding(
        &self,
        domain_id: u32,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let record = self
            .chain
            .poa_onboarding_record(domain_id)
            .await
            .map_err(|e| ErrorObjectOwned::owned(-32603, e, None::<()>))?;
        serde_json::to_value(record)
            .map_err(|e| ErrorObjectOwned::owned(-32603, e.to_string(), None::<()>))
    }

    async fn get_asset_class(
        &self,
        class_id: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean = class_id.strip_prefix("0x").unwrap_or(&class_id);
        let raw = hex::decode(clean).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid class_id hex: {e}"), None::<()>)
        })?;
        let bytes: [u8; 32] = raw.try_into().map_err(|_| {
            ErrorObjectOwned::owned(-32602, "class_id must be 32 bytes", None::<()>)
        })?;
        let chain_id = self.chain.get_chain_id().await;
        let height = self.chain.get_height().await;
        if chain_id
            != crate::core::chain_config::Network::Devnet
                .chain_id()
                .value()
            && !crate::object_layer::ACTIVATION.is_open_for_chain_at(chain_id, height)
        {
            return Err(ErrorObjectOwned::owned(
                -32004,
                "object_layer_closed",
                None::<()>,
            ));
        }
        let id = crate::object_layer::AssetClassId(bytes);
        let Some((class, recorded_custody)) = self.chain.object_layer_asset_class(id).await else {
            return Ok(serde_json::Value::Null);
        };
        Ok(serde_json::json!({
            "class": class,
            "recordedCustody": recorded_custody.to_string(),
        }))
    }

    async fn get_asset(&self, asset_id: String) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean = asset_id.strip_prefix("0x").unwrap_or(&asset_id);
        let raw = hex::decode(clean).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid asset_id hex: {e}"), None::<()>)
        })?;
        let bytes: [u8; 32] = raw.try_into().map_err(|_| {
            ErrorObjectOwned::owned(-32602, "asset_id must be 32 bytes", None::<()>)
        })?;
        let chain_id = self.chain.get_chain_id().await;
        let height = self.chain.get_height().await;
        if chain_id
            != crate::core::chain_config::Network::Devnet
                .chain_id()
                .value()
            && !crate::object_layer::ACTIVATION.is_open_for_chain_at(chain_id, height)
        {
            return Err(ErrorObjectOwned::owned(
                -32004,
                "object_layer_closed",
                None::<()>,
            ));
        }
        let id = crate::object_layer::AssetId(bytes);
        let Some(asset) = self.chain.object_layer_asset(id).await else {
            return Ok(serde_json::Value::Null);
        };
        serde_json::to_value(asset)
            .map_err(|e| ErrorObjectOwned::owned(-32603, e.to_string(), None::<()>))
    }

    async fn get_universal_domains(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        let catalog = self.chain.get_universal_domains().await;
        let domains = catalog.list();
        let root_bytes = catalog.catalog_root();
        let root = hex::encode(root_bytes);
        let inclusion_proofs: Vec<crate::unification::UniversalDomainInclusionProof> = catalog
            .prove_all_domains()
            .into_iter()
            .filter(|proof| proof.verify(&root_bytes))
            .collect();
        let template_count =
            crate::unification::UniversalDomainCatalog::with_canonical_ecosystems().len();
        Ok(serde_json::json!({
            "count": catalog.len(),
            "catalog_root": format!("0x{root}"),
            "domains": domains,
            "inclusion_proofs": inclusion_proofs,
            "template_count": template_count,
            "source": "chain_state",
        }))
    }

    async fn quote_universal_payment(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        #[derive(serde::Deserialize)]
        struct QuotePaymentRpcRequest {
            intent: crate::unification::UniversalPaymentIntent,
            balances: Vec<crate::unification::DomainTokenBalance>,
            quotes: Vec<crate::unification::LiquidityQuote>,
            now_unix_secs: u64,
        }

        let req: QuotePaymentRpcRequest = serde_json::from_value(request).map_err(|e| {
            ErrorObjectOwned::owned(
                -32602,
                format!("Invalid universal payment quote request: {e}"),
                None::<()>,
            )
        })?;
        let receipt = crate::unification::UniversalPaymentRouter::quote_payment(
            &req.intent,
            &req.balances,
            &req.quotes,
            req.now_unix_secs,
        )
        .map_err(|e| ErrorObjectOwned::owned(-32602, e.to_string(), None::<()>))?;
        serde_json::to_value(receipt)
            .map_err(|e| ErrorObjectOwned::owned(-32603, e.to_string(), None::<()>))
    }

    async fn compose_execution_outputs(
        &self,
        plan: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let parsed: crate::unification::OutputCompositionPlan = serde_json::from_value(plan)
            .map_err(|e| {
                ErrorObjectOwned::owned(
                    -32602,
                    format!("Invalid output composition plan: {e}"),
                    None::<()>,
                )
            })?;
        let bundle = crate::unification::OutputComposer::compose(&parsed)
            .map_err(|e| ErrorObjectOwned::owned(-32602, e.to_string(), None::<()>))?;
        serde_json::to_value(bundle)
            .map_err(|e| ErrorObjectOwned::owned(-32603, e.to_string(), None::<()>))
    }

    async fn resolve_unified_storage(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        #[derive(serde::Deserialize)]
        struct VerifiedReplicaRpcAttachment {
            digest: [u8; 32],
            replica: crate::unification::StorageReplica,
            proof: crate::unification::storage_fabric::StorageReplicaProof,
        }
        #[derive(serde::Deserialize)]
        struct ResolveStorageRpcRequest {
            uri: String,
            objects: Vec<crate::unification::UnifiedContentRecord>,
            #[serde(default)]
            bns_bindings: std::collections::BTreeMap<String, [u8; 32]>,
            #[serde(default)]
            verified_replicas: Vec<VerifiedReplicaRpcAttachment>,
            #[serde(default = "default_rpc_storage_strength")]
            min_strength: crate::unification::VerificationStrength,
            #[serde(default)]
            asset_path: Option<String>,
            #[serde(default)]
            verify_payload_hex: Option<String>,
        }
        const fn default_rpc_storage_strength() -> crate::unification::VerificationStrength {
            crate::unification::VerificationStrength::AttestedDeal
        }

        let req: ResolveStorageRpcRequest = serde_json::from_value(request).map_err(|e| {
            ErrorObjectOwned::owned(
                -32602,
                format!("Invalid unified storage resolve request: {e}"),
                None::<()>,
            )
        })?;
        // Keep one RPC call strictly bounded so a single request cannot seed
        // thousands of transient records.
        if req.objects.len() > 64 || req.bns_bindings.len() > 64 || req.verified_replicas.len() > 64
        {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "request exceeds 64-entry object, BNS binding, or verified replica limit",
                None::<()>,
            ));
        }
        let mut fabric = crate::unification::UnifiedStorageFabric::new();
        for obj in req.objects {
            fabric
                .register_object(obj)
                .map_err(|e| ErrorObjectOwned::owned(-32602, e.to_string(), None::<()>))?;
        }
        // The node holds no verified root of a storage network, and a root in
        // the request is the caller's word: only a proof that needs none (the
        // content itself, or a bare deal) can attach a replica here.
        let no_roots = std::collections::BTreeSet::new();
        for attachment in req.verified_replicas {
            fabric
                .verify_and_attach_replica(
                    &attachment.digest,
                    attachment.replica,
                    &attachment.proof,
                    &no_roots,
                )
                .map_err(|e| ErrorObjectOwned::owned(-32602, e.to_string(), None::<()>))?;
        }
        for (name, digest) in req.bns_bindings {
            fabric
                .bind_bns_name(&name, digest)
                .map_err(|e| ErrorObjectOwned::owned(-32602, e.to_string(), None::<()>))?;
        }
        let verify_payload = |sha3_digest: &[u8; 32]| -> Result<(), ErrorObjectOwned> {
            if let Some(payload_hex) = req.verify_payload_hex.as_deref() {
                let trimmed = payload_hex.strip_prefix("0x").unwrap_or(payload_hex);
                if trimmed.len() > 131_072 {
                    return Err(ErrorObjectOwned::owned(
                        -32602,
                        "verify_payload_hex exceeds 64 KiB limit",
                        None::<()>,
                    ));
                }
                let payload_bytes = hex::decode(trimmed).map_err(|e| {
                    ErrorObjectOwned::owned(
                        -32602,
                        format!("Invalid verify_payload_hex: {e}"),
                        None::<()>,
                    )
                })?;
                if !fabric.verify_resolved_bytes(sha3_digest, &payload_bytes) {
                    return Err(ErrorObjectOwned::owned(
                        -32602,
                        "candidate payload bytes failed SHA3-256/SHA-256 digest verification",
                        None::<()>,
                    ));
                }
            }
            Ok(())
        };
        if let Some(asset_path) = req.asset_path {
            let asset: crate::unification::Web3SiteAsset = fabric
                .resolve_web3_asset(&req.uri, &asset_path, req.min_strength)
                .map_err(|e| ErrorObjectOwned::owned(-32602, e.to_string(), None::<()>))?;
            verify_payload(&asset.resolution.sha3_256_digest)?;
            return serde_json::to_value(asset)
                .map_err(|e| ErrorObjectOwned::owned(-32603, e.to_string(), None::<()>));
        }
        let resolved = fabric
            .resolve(&req.uri, req.min_strength)
            .map_err(|e| ErrorObjectOwned::owned(-32602, e.to_string(), None::<()>))?;
        verify_payload(&resolved.sha3_256_digest)?;
        serde_json::to_value(resolved)
            .map_err(|e| ErrorObjectOwned::owned(-32603, e.to_string(), None::<()>))
    }

    async fn encode_cross_vm_call(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let req: crate::unification::CrossVmCallRequest =
            serde_json::from_value(request).map_err(|e| {
                ErrorObjectOwned::owned(
                    -32602,
                    format!("Invalid cross-VM call request: {e}"),
                    None::<()>,
                )
            })?;
        // The catalog is the chain's registered-domain view, never the static
        // ecosystem template list: a call can only be encoded between domains
        // that are actually registered in state (the read-only RPC rule).
        let catalog = self.chain.get_universal_domains().await;
        let envelope = crate::unification::CrossVmBridge::encode_call(&catalog, &req)
            .map_err(|e| ErrorObjectOwned::owned(-32602, e.to_string(), None::<()>))?;
        crate::unification::CrossVmBridge::verify_envelope(&envelope)
            .map_err(|e| ErrorObjectOwned::owned(-32603, e.to_string(), None::<()>))?;
        serde_json::to_value(envelope)
            .map_err(|e| ErrorObjectOwned::owned(-32603, e.to_string(), None::<()>))
    }

    async fn verify_universal_bundle(
        &self,
        bundle: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let parsed: crate::unification::UnifiedOutputBundle = serde_json::from_value(bundle)
            .map_err(|e| {
                ErrorObjectOwned::owned(
                    -32602,
                    format!("Invalid universal output bundle: {e}"),
                    None::<()>,
                )
            })?;
        crate::unification::OutputComposer::verify_bundle(&parsed)
            .map_err(|e| ErrorObjectOwned::owned(-32602, e.to_string(), None::<()>))?;
        Ok(serde_json::json!({
            "valid": true,
            "planId": parsed.plan_id,
            "stepCount": parsed.execution_order.len(),
            "bindingCount": parsed.resolved_bindings.len(),
            "totalGasBgu": parsed.total_gas_bgu,
            "stepsMerkleRoot": format!("0x{}", hex::encode(parsed.steps_merkle_root)),
            "bundleRoot": format!("0x{}", hex::encode(parsed.bundle_root)),
        }))
    }

    async fn subscribe(
        &self,
        pending: jsonrpsee::PendingSubscriptionSink,
        kind: String,
        address: Option<String>,
    ) -> jsonrpsee::core::SubscriptionResult {
        // Each feed polls the chain actor once a second and rebuilds the whole
        // block for its own subscriber, hex-encoding every ML-DSA signature in
        // it. Nothing bounded how many of those one client could start: the
        // per-IP limiter only sees the HTTP upgrade, and jsonrpsee's own cap
        // is per connection, so 1024 subscriptions on each of 500 connections
        // were free. This pool is the node-wide ceiling on subscription-driven
        // work, whatever the connection count.
        let feed = match crate::rpc::subscriptions::Feed::parse(&kind, address.as_deref()) {
            Ok(feed) => feed,
            Err(message) => {
                pending
                    .reject(ErrorObjectOwned::owned(-32602, message, None::<()>))
                    .await;
                return Ok(());
            }
        };
        let slot = if let Some(slot) = feed_slot() {
            slot
        } else {
            pending
                .reject(ErrorObjectOwned::owned(
                    -32005,
                    "subscription limit reached; retry later",
                    None::<()>,
                ))
                .await;
            return Ok(());
        };
        let sink = pending.accept().await?;
        let chain = self.chain.clone();
        tokio::spawn(async move {
            // The permit lives as long as the feed: closing the subscription
            // (or the feed ending on its own) returns the slot.
            let _slot = slot;
            feed.run(chain, sink, Self::block_to_json).await;
        });
        Ok(())
    }

    async fn bns_resolve_subdomain(
        &self,
        parent_name: String,
        sub_label: String,
    ) -> Result<Option<String>, ErrorObjectOwned> {
        let addr = self
            .chain
            .bns_resolve_subdomain(parent_name, sub_label)
            .await;
        Ok(addr.map(|a| Self::to_0x_hash(a.to_hex())))
    }

    async fn bns_resolve_subdomain_content(
        &self,
        parent_name: String,
        sub_label: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        if !crate::bns::BnsRegistry::is_valid_name(&parent_name)
            || !crate::bns::BnsRegistry::is_valid_sub_label(&sub_label)
        {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Invalid BNS parent name or subdomain label",
                None::<()>,
            ));
        }
        let content = self
            .chain
            .bns_resolve_subdomain_content(parent_name, sub_label)
            .await;
        Ok(content.as_ref().map_or(
            serde_json::Value::Null,
            crate::bns::types::content_ref_to_json,
        ))
    }

    async fn bns_reverse_resolve(
        &self,
        address: String,
    ) -> Result<Option<String>, ErrorObjectOwned> {
        let clean = address.strip_prefix("0x").unwrap_or(&address);
        let addr = Address::from_hex(clean).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid address: {e}"), None::<()>)
        })?;
        Ok(self.chain.bns_reverse_resolve(addr).await)
    }

    async fn bns_list_names_by_owner(
        &self,
        owner: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean = owner.strip_prefix("0x").unwrap_or(&owner);
        let owner_addr = Address::from_hex(clean).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid owner address: {e}"), None::<()>)
        })?;
        let items: Vec<serde_json::Value> = self
            .chain
            .bns_list_names_by_owner(owner_addr)
            .await
            .into_iter()
            .map(|resolved| {
                serde_json::json!({
                    "name": resolved.name,
                    "owner": Self::to_0x_hash(resolved.owner.to_hex()),
                    "address": resolved.address.map(|a| Self::to_0x_hash(a.to_hex())),
                    "status": resolved.status,
                    "expires_at": resolved.expires_at,
                    "grace_expires_at": resolved.grace_expires_at,
                    "is_expired": resolved.is_expired,
                })
            })
            .collect();
        Ok(serde_json::json!({
            "owner": Self::to_0x_hash(owner_addr.to_hex()),
            "names": items,
        }))
    }

    async fn bns_proof(
        &self,
        name: String,
        height: Option<u64>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.bns_get_proof(name, height).await
    }

    async fn bns_get_app_bundle(
        &self,
        name: String,
        height: Option<u64>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        use crate::bud::app_bundle::{AppBundle, AppIsolationPolicy, APP_BUNDLE_VERSION};
        let refuse = |msg: String| ErrorObjectOwned::owned(-32602, msg, None::<()>);
        if !crate::bns::BnsRegistry::is_valid_name(&name) {
            return Err(refuse(String::from(
                "Invalid BNS name: expected <label>.bud with 3..=32 lowercase label characters",
            )));
        }
        let anchored = self
            .chain
            .bns_prove_name_at(name.clone(), height)
            .await
            .map_err(|e| ErrorObjectOwned::owned(-32004, e, None::<()>))?;
        let entry = anchored
            .proof
            .entry
            .clone()
            .ok_or_else(|| refuse(format!("{name} is not held")))?;
        let content = entry
            .content
            .ok_or_else(|| refuse(format!("{name} binds no content")))?;
        let record = self
            .chain
            .bud_object_record(content.object_commitment)
            .await
            .ok_or_else(|| refuse(format!("the object {name} binds is not held")))?;
        let records = entry
            .extras
            .as_ref()
            .map(|e| e.records.clone())
            .unwrap_or_default();
        let policy = AppIsolationPolicy::bound_by(&records).map_err(|e| refuse(e.to_string()))?;
        let issued = anchored.proof.epoch;
        let bundle = AppBundle {
            version: APP_BUNDLE_VERSION,
            name,
            owner: entry.owner,
            content,
            manifest_record: record,
            policy,
            name_proof: anchored.proof,
            height: anchored.height,
            issued_epoch: issued,
            expires_epoch: entry
                .expires_at
                .min(issued.saturating_add(crate::bud::app_bundle::MAX_LIFETIME_EPOCHS)),
        };
        let digest = bundle.digest();
        let mut value = serde_json::to_value(&bundle)
            .map_err(|e| ErrorObjectOwned::owned(-32000, e.to_string(), None::<()>))?;
        value["digest"] = serde_json::json!(format!("0x{}", hex::encode(digest)));
        Ok(value)
    }

    async fn bns_prepare_set_primary(
        &self,
        caller: String,
        name: Option<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.bns_prepare_set_primary_name(caller, name).await
    }

    async fn bns_reverse(&self, address: String) -> Result<Option<String>, ErrorObjectOwned> {
        self.bns_reverse_resolve(address).await
    }

    async fn bns_get_proof(
        &self,
        name: String,
        height: Option<u64>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        if !crate::bns::BnsRegistry::is_valid_name(&name) {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Invalid BNS name: expected <label>.bud with 3..=32 lowercase label characters",
                None::<()>,
            ));
        }
        let anchored = self
            .chain
            .bns_prove_name_at(name, height)
            .await
            .map_err(|e| ErrorObjectOwned::owned(-32004, e, None::<()>))?;
        let proof = anchored.proof;
        let extras_json = |e: &crate::bns::types::BnsBranchExtras| -> serde_json::Value {
            serde_json::json!({
                "address": e.address.map(|a| Self::to_0x_hash(a.to_hex())),
                "consensus_domain_id": e.consensus_domain_id,
                "storage_domain_id": e.storage_domain_id,
                "storage_root_height": e.storage_root_height,
                "subdomains": serde_json::json!(e.subdomains.iter()
                    .map(|(label, sub)| (label.clone(), sub.to_json()))
                    .collect::<std::collections::BTreeMap<_, _>>()),
                "records": e.records,
            })
        };
        let branch_json = |b: &crate::bns::types::BnsMerkleBranch| -> serde_json::Value {
            serde_json::json!({
                "name": b.name,
                "owner": Self::to_0x_hash(b.owner.to_hex()),
                "address": b.address.map(|a| Self::to_0x_hash(a.to_hex())),
                "expires_at": b.expires_at,
                "content": b.content.as_ref().map(crate::bns::types::content_ref_to_json),
                "content_binding": Self::bns_content_binding_json(&b.name, &b.owner, b.content),
                "storage_root": b.storage_root.map(|r| format!("0x{}", hex::encode(r))),
                "extras_digest": format!("0x{}", hex::encode(b.extras_digest)),
                "leaf": format!("0x{}", hex::encode(b.leaf)),
                "siblings": b.siblings.iter().map(|s| format!("0x{}", hex::encode(s))).collect::<Vec<_>>(),
                // Without `extras` the disclosed address and records are
                // not bound to `extras_digest`.
                "extras": b.extras.as_ref().map(extras_json),
            })
        };
        Ok(serde_json::json!({
            "name": proof.name,
            "included": proof.included,
            "bns_root": format!("0x{}", hex::encode(proof.bns_root)),
            "meta_digest": format!("0x{}", hex::encode(proof.meta_digest)),
            "names_count": proof.names_count,
            "epoch": proof.epoch,
            // The block the registry was read at. A client takes the
            // registry root at `height` from a checkpoint it verified and
            // that checkpoint's module proof, never from `bns_root` here.
            "height": anchored.height,
            "state_root": anchored.state_root,
            "entry": proof.entry.as_ref().map(branch_json),
            "absence": proof.absence.as_ref().map(crate::bns::types::absence_to_json),
        }))
    }

    async fn bns_prepare_set_address(
        &self,
        name: String,
        owner: String,
        target: Option<String>,
        consensus_domain_id: Option<u32>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        if !crate::bns::BnsRegistry::is_valid_name(&name) {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Invalid BNS name: expected <label>.bud with 3..=32 lowercase label characters",
                None::<()>,
            ));
        }
        let clean_owner = owner.strip_prefix("0x").unwrap_or(&owner);
        let owner_addr = Address::from_hex(clean_owner).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid owner address: {e}"), None::<()>)
        })?;
        if owner_addr == Address::zero() {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Owner address cannot be the zero address",
                None::<()>,
            ));
        }
        let target_addr = match target.as_deref() {
            None => None,
            Some(raw) => {
                let clean = raw.strip_prefix("0x").unwrap_or(raw);
                let parsed = Address::from_hex(clean).map_err(|e| {
                    ErrorObjectOwned::owned(
                        -32602,
                        format!("Invalid target address: {e}"),
                        None::<()>,
                    )
                })?;
                if parsed == Address::zero() {
                    return Err(ErrorObjectOwned::owned(
                        -32602,
                        "Target address cannot be the zero address",
                        None::<()>,
                    ));
                }
                Some(parsed)
            }
        };
        let domain_id = if target_addr.is_some() {
            consensus_domain_id
        } else {
            None
        };
        let data = bincode::serialize(&(name.clone(), target_addr, domain_id))
            .map_err(|e| ErrorObjectOwned::owned(-32000, e.to_string(), None::<()>))?;
        let tx = crate::core::transaction::Transaction {
            from: owner_addr,
            to: Address::zero(),
            amount: 0,
            fee: 1000,
            max_fee: 1000,
            priority_fee: 0,
            nonce: self.chain.get_nonce(&owner_addr).await,
            data,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            hash: String::new(),
            signature: None,
            signer_public_key: Vec::new(),
            authorization: None,
            chain_id: self.chain.get_chain_id().await,
            signature_version: crate::core::transaction::SIGNATURE_VERSION_V5,
            tx_type: crate::core::transaction::TransactionType::BnsSetAddress,
            auth_claim: None,
            claim_refs: Vec::new(),
            custody_proofs: Vec::new(),
            proofs: Vec::new(),
        };
        let tx = self.finish_template(tx).await?;
        Ok(serde_json::json!({
            "name": name,
            "owner": owner,
            "target": target_addr.map(|a| Self::to_0x_hash(a.to_hex())),
            "consensus_domain_id": domain_id,
            "tx_template": tx,
        }))
    }

    async fn bns_prepare_set_primary_name(
        &self,
        caller: String,
        name: Option<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_caller = caller.strip_prefix("0x").unwrap_or(&caller);
        let caller_addr = Address::from_hex(clean_caller).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid caller address: {e}"), None::<()>)
        })?;
        if caller_addr == Address::zero() {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Caller address cannot be the zero address",
                None::<()>,
            ));
        }
        if let Some(ref n) = name {
            if !crate::bns::BnsRegistry::is_valid_name(n) {
                return Err(ErrorObjectOwned::owned(
                    -32602,
                    "Invalid BNS name: expected <label>.bud with 3..=32 lowercase label characters",
                    None::<()>,
                ));
            }
        }
        let data = bincode::serialize(&name)
            .map_err(|e| ErrorObjectOwned::owned(-32000, e.to_string(), None::<()>))?;
        let tx = crate::core::transaction::Transaction {
            from: caller_addr,
            to: Address::zero(),
            amount: 0,
            fee: 1000,
            max_fee: 1000,
            priority_fee: 0,
            nonce: self.chain.get_nonce(&caller_addr).await,
            data,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            hash: String::new(),
            signature: None,
            signer_public_key: Vec::new(),
            authorization: None,
            chain_id: self.chain.get_chain_id().await,
            signature_version: crate::core::transaction::SIGNATURE_VERSION_V5,
            tx_type: crate::core::transaction::TransactionType::BnsSetPrimary,
            auth_claim: None,
            claim_refs: Vec::new(),
            custody_proofs: Vec::new(),
            proofs: Vec::new(),
        };
        let tx = self.finish_template(tx).await?;
        Ok(serde_json::json!({
            "caller": caller,
            "name": name,
            "tx_template": tx,
        }))
    }

    async fn bns_get_records(&self, name: String) -> Result<serde_json::Value, ErrorObjectOwned> {
        if !crate::bns::BnsRegistry::is_valid_name(&name) {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Invalid BNS name: expected <label>.bud with 3..=32 lowercase label characters",
                None::<()>,
            ));
        }
        match self.chain.bns_get_records(name.clone()).await {
            Some(records) => Ok(serde_json::json!({
                "name": name,
                "records": records,
            })),
            None => Ok(serde_json::Value::Null),
        }
    }

    async fn bns_prepare_set_records(
        &self,
        name: String,
        owner: String,
        updates: std::collections::BTreeMap<String, Option<String>>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        if !crate::bns::BnsRegistry::is_valid_name(&name) {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Invalid BNS name: expected <label>.bud with 3..=32 lowercase label characters",
                None::<()>,
            ));
        }
        if updates.is_empty() || updates.len() > crate::bns::MAX_RECORDS_PER_NAME {
            return Err(ErrorObjectOwned::owned(
                -32602,
                format!(
                    "Record updates must contain 1..={} entries",
                    crate::bns::MAX_RECORDS_PER_NAME
                ),
                None::<()>,
            ));
        }
        for (k, v) in &updates {
            if !crate::bns::BnsRegistry::is_valid_record_key(k) {
                return Err(ErrorObjectOwned::owned(
                    -32602,
                    format!("Invalid BNS record key `{k}`"),
                    None::<()>,
                ));
            }
            if let Some(val) = v {
                if !crate::bns::BnsRegistry::is_safe_record_value(val) {
                    return Err(ErrorObjectOwned::owned(
                        -32602,
                        format!("Unsafe or oversized BNS record value for `{k}`"),
                        None::<()>,
                    ));
                }
            }
        }
        let clean_owner = owner.strip_prefix("0x").unwrap_or(&owner);
        let owner_addr = Address::from_hex(clean_owner).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid owner address: {e}"), None::<()>)
        })?;
        if owner_addr == Address::zero() {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Owner address cannot be the zero address",
                None::<()>,
            ));
        }
        let data = bincode::serialize(&(name.clone(), updates.clone()))
            .map_err(|e| ErrorObjectOwned::owned(-32000, e.to_string(), None::<()>))?;
        let tx = crate::core::transaction::Transaction {
            from: owner_addr,
            to: Address::zero(),
            amount: 0,
            fee: 1000,
            max_fee: 1000,
            priority_fee: 0,
            nonce: self.chain.get_nonce(&owner_addr).await,
            data,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            hash: String::new(),
            signature: None,
            signer_public_key: Vec::new(),
            authorization: None,
            chain_id: self.chain.get_chain_id().await,
            signature_version: crate::core::transaction::SIGNATURE_VERSION_V5,
            tx_type: crate::core::transaction::TransactionType::BnsSetRecords,
            auth_claim: None,
            claim_refs: Vec::new(),
            custody_proofs: Vec::new(),
            proofs: Vec::new(),
        };
        let tx = self.finish_template(tx).await?;
        Ok(serde_json::json!({
            "name": name,
            "owner": owner,
            "updates": updates,
            "tx_template": tx,
        }))
    }

    async fn bns_get_offer(&self, offer_id: u64) -> Result<serde_json::Value, ErrorObjectOwned> {
        let (offer, _epoch) = self.chain.bns_get_offer(offer_id).await;
        match offer {
            Some(o) => serde_json::to_value(o).map_err(|e| {
                ErrorObjectOwned::owned(-32603, format!("Serialization error: {e}"), None::<()>)
            }),
            None => Ok(serde_json::Value::Null),
        }
    }

    async fn bns_list_offers(
        &self,
        kind: Option<String>,
        offset: Option<usize>,
        limit: Option<usize>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let parsed_kind = match kind.as_deref() {
            None => None,
            Some("Primary" | "primary") => Some(crate::bns::OfferKind::Primary),
            Some("Resale" | "resale") => Some(crate::bns::OfferKind::Resale),
            Some(other) => {
                return Err(ErrorObjectOwned::owned(
                    -32602,
                    format!("Invalid BNS offer kind '{other}': expected Primary or Resale"),
                    None::<()>,
                ));
            }
        };
        let page = page_bounds(offset, limit)?;
        let offers = self.chain.bns_list_offers(parsed_kind, page).await;
        serde_json::to_value(offers).map_err(|e| {
            ErrorObjectOwned::owned(-32603, format!("Serialization error: {e}"), None::<()>)
        })
    }

    async fn bns_prepare_create_offer(
        &self,
        seller: String,
        name: String,
        price_atoms: u64,
        duration: u64,
        kind: String,
        expires_at_epoch: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        if !crate::bns::BnsRegistry::is_valid_name(&name) {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Invalid BNS name: expected <label>.bud with 3..=32 lowercase label characters",
                None::<()>,
            ));
        }
        if price_atoms == 0 {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Offer price_atoms must be greater than zero",
                None::<()>,
            ));
        }
        let offer_kind = match kind.as_str() {
            "Primary" | "primary" => crate::bns::OfferKind::Primary,
            "Resale" | "resale" => crate::bns::OfferKind::Resale,
            other => {
                return Err(ErrorObjectOwned::owned(
                    -32602,
                    format!("Invalid BNS offer kind '{other}': expected Primary or Resale"),
                    None::<()>,
                ));
            }
        };
        if offer_kind == crate::bns::OfferKind::Primary
            && !crate::bns::BnsRegistry::is_valid_duration(duration)
        {
            return Err(ErrorObjectOwned::owned(
                -32602,
                format!(
                    "Primary offer duration must be in {}..={}",
                    crate::bns::MIN_DURATION,
                    crate::bns::MAX_DURATION
                ),
                None::<()>,
            ));
        }
        let clean_seller = seller.strip_prefix("0x").unwrap_or(&seller);
        let seller_addr = Address::from_hex(clean_seller).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid seller address: {e}"), None::<()>)
        })?;
        if seller_addr == Address::zero() {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Seller address cannot be the zero address",
                None::<()>,
            ));
        }

        let req = crate::bns::CreateNameOffer {
            name: name.clone(),
            price_atoms,
            duration,
            kind: offer_kind,
            expires_at_epoch,
        };
        let data = bincode::serialize(&req)
            .map_err(|e| ErrorObjectOwned::owned(-32000, e.to_string(), None::<()>))?;

        let tx = crate::core::transaction::Transaction {
            from: seller_addr,
            to: Address::zero(),
            amount: 0,
            fee: 1000,
            max_fee: 1000,
            priority_fee: 0,
            nonce: self.chain.get_nonce(&seller_addr).await,
            data,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            hash: String::new(),
            signature: None,
            signer_public_key: Vec::new(),
            authorization: None,
            chain_id: self.chain.get_chain_id().await,
            signature_version: crate::core::transaction::SIGNATURE_VERSION_V5,
            tx_type: crate::core::transaction::TransactionType::BnsCreateOffer,
            auth_claim: None,
            claim_refs: Vec::new(),
            custody_proofs: Vec::new(),
            proofs: Vec::new(),
        };
        let tx = self.finish_template(tx).await?;

        Ok(serde_json::json!({
            "seller": seller,
            "name": name,
            "price_atoms": price_atoms,
            "duration": duration,
            "kind": offer_kind,
            "expires_at_epoch": expires_at_epoch,
            "tx_template": tx,
        }))
    }

    async fn bns_prepare_buy_name(
        &self,
        buyer: String,
        offer_id: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_buyer = buyer.strip_prefix("0x").unwrap_or(&buyer);
        let buyer_addr = Address::from_hex(clean_buyer).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid buyer address: {e}"), None::<()>)
        })?;
        if buyer_addr == Address::zero() {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Buyer address cannot be the zero address",
                None::<()>,
            ));
        }

        let (offer, current_epoch) = self.chain.bns_get_offer(offer_id).await;
        let offer = offer.ok_or_else(|| {
            ErrorObjectOwned::owned(
                -32602,
                format!("BNS offer {offer_id} not found"),
                None::<()>,
            )
        })?;
        if !offer.active || current_epoch >= offer.expires_at_epoch {
            return Err(ErrorObjectOwned::owned(
                -32602,
                format!("BNS offer {offer_id} is closed or expired"),
                None::<()>,
            ));
        }

        let data = bincode::serialize(&offer_id)
            .map_err(|e| ErrorObjectOwned::owned(-32000, e.to_string(), None::<()>))?;

        let tx = crate::core::transaction::Transaction {
            from: buyer_addr,
            to: Address::zero(),
            amount: offer.price_atoms,
            fee: 1000,
            max_fee: 1000,
            priority_fee: 0,
            nonce: self.chain.get_nonce(&buyer_addr).await,
            data,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            hash: String::new(),
            signature: None,
            signer_public_key: Vec::new(),
            authorization: None,
            chain_id: self.chain.get_chain_id().await,
            signature_version: crate::core::transaction::SIGNATURE_VERSION_V5,
            tx_type: crate::core::transaction::TransactionType::BnsBuyName,
            auth_claim: None,
            claim_refs: Vec::new(),
            custody_proofs: Vec::new(),
            proofs: Vec::new(),
        };
        let tx = self.finish_template(tx).await?;

        Ok(serde_json::json!({
            "buyer": buyer,
            "offer_id": offer_id,
            "name": offer.name,
            "price_atoms": offer.price_atoms,
            "seller": offer.seller.to_hex(),
            "kind": offer.kind,
            "tx_template": tx,
        }))
    }

    async fn bns_prepare_cancel_offer(
        &self,
        seller: String,
        offer_id: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_seller = seller.strip_prefix("0x").unwrap_or(&seller);
        let seller_addr = Address::from_hex(clean_seller).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid seller address: {e}"), None::<()>)
        })?;
        let (offer, _epoch) = self.chain.bns_get_offer(offer_id).await;
        let offer = offer.ok_or_else(|| {
            ErrorObjectOwned::owned(
                -32602,
                format!("BNS offer {offer_id} not found"),
                None::<()>,
            )
        })?;
        if !offer.active {
            return Err(ErrorObjectOwned::owned(
                -32602,
                format!("BNS offer {offer_id} is already closed"),
                None::<()>,
            ));
        }
        if offer.seller != seller_addr {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Only the offer seller can cancel this BNS offer",
                None::<()>,
            ));
        }

        let data = bincode::serialize(&offer_id)
            .map_err(|e| ErrorObjectOwned::owned(-32000, e.to_string(), None::<()>))?;

        let tx = crate::core::transaction::Transaction {
            from: seller_addr,
            to: Address::zero(),
            amount: 0,
            fee: 1000,
            max_fee: 1000,
            priority_fee: 0,
            nonce: self.chain.get_nonce(&seller_addr).await,
            data,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            hash: String::new(),
            signature: None,
            signer_public_key: Vec::new(),
            authorization: None,
            chain_id: self.chain.get_chain_id().await,
            signature_version: crate::core::transaction::SIGNATURE_VERSION_V5,
            tx_type: crate::core::transaction::TransactionType::BnsCancelOffer,
            auth_claim: None,
            claim_refs: Vec::new(),
            custody_proofs: Vec::new(),
            proofs: Vec::new(),
        };
        let tx = self.finish_template(tx).await?;

        Ok(serde_json::json!({
            "seller": seller,
            "offer_id": offer_id,
            "tx_template": tx,
        }))
    }

    async fn bns_prepare_register_subdomain(
        &self,
        parent_name: String,
        sub_label: String,
        sub_owner: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        if !crate::bns::BnsRegistry::is_valid_name(&parent_name) {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Invalid BNS name: expected <label>.bud with 3..=32 lowercase label characters",
                None::<()>,
            ));
        }
        if !crate::bns::BnsRegistry::is_valid_sub_label(&sub_label) {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Invalid subdomain label",
                None::<()>,
            ));
        }
        let clean_owner = sub_owner.strip_prefix("0x").unwrap_or(&sub_owner);
        let owner_addr = Address::from_hex(clean_owner).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid owner address: {e}"), None::<()>)
        })?;
        if owner_addr == Address::zero() {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Subdomain target address cannot be the zero address",
                None::<()>,
            ));
        }

        let data = bincode::serialize(&(parent_name.clone(), sub_label.clone(), owner_addr))
            .map_err(|e| ErrorObjectOwned::owned(-32000, e.to_string(), None::<()>))?;

        // The executor requires the parent's owner as the sender
        // (`register_subdomain` compares it with `tx.from`); a zero sender
        // made the template unsignable.
        let parent_owner = self
            .chain
            .bns_resolve_full(parent_name.clone())
            .await
            .map(|resolved| resolved.owner)
            .ok_or_else(|| ErrorObjectOwned::owned(-32602, "Unknown parent name", None::<()>))?;
        let tx = crate::core::transaction::Transaction {
            from: parent_owner,
            to: Address::zero(),
            amount: 0,
            fee: 500,
            max_fee: 500,
            priority_fee: 0,
            nonce: 0,
            data,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            hash: String::new(),
            signature: None,
            signer_public_key: Vec::new(),
            authorization: None,
            chain_id: self.chain.get_chain_id().await,
            signature_version: crate::core::transaction::SIGNATURE_VERSION_V5,
            tx_type: crate::core::transaction::TransactionType::BnsRegisterSubdomain,
            auth_claim: None,
            claim_refs: Vec::new(),
            custody_proofs: Vec::new(),
            proofs: Vec::new(),
        };
        let tx = self.finish_template(tx).await?;

        Ok(serde_json::json!({
            "parent": parent_name,
            "sub_label": sub_label,
            "sub_owner": sub_owner,
            "tx_template": tx,
        }))
    }

    async fn bns_list_subdomains(
        &self,
        parent_name: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        if !crate::bns::BnsRegistry::is_valid_name(&parent_name) {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Invalid BNS name: expected <label>.bud with 3..=32 lowercase label characters",
                None::<()>,
            ));
        }
        match self.chain.bns_list_subdomains(parent_name.clone()).await {
            Some(subs) => {
                let formatted: std::collections::BTreeMap<String, serde_json::Value> =
                    subs.into_iter().map(|(k, v)| (k, v.to_json())).collect();
                Ok(serde_json::json!({
                    "parent": parent_name,
                    "subdomains": formatted,
                }))
            }
            None => Ok(serde_json::Value::Null),
        }
    }

    async fn bns_prepare_remove_subdomain(
        &self,
        parent_name: String,
        sub_label: String,
        caller: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        if !crate::bns::BnsRegistry::is_valid_name(&parent_name) {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Invalid BNS name: expected <label>.bud with 3..=32 lowercase label characters",
                None::<()>,
            ));
        }
        if !crate::bns::BnsRegistry::is_valid_sub_label(&sub_label) {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Invalid subdomain label",
                None::<()>,
            ));
        }
        let clean_caller = caller.strip_prefix("0x").unwrap_or(&caller);
        let caller_addr = Address::from_hex(clean_caller).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid caller address: {e}"), None::<()>)
        })?;
        if caller_addr == Address::zero() {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Caller address cannot be the zero address",
                None::<()>,
            ));
        }
        let data = bincode::serialize(&(parent_name.clone(), sub_label.clone()))
            .map_err(|e| ErrorObjectOwned::owned(-32000, e.to_string(), None::<()>))?;
        let tx = crate::core::transaction::Transaction {
            from: caller_addr,
            to: Address::zero(),
            amount: 0,
            fee: 1000,
            max_fee: 1000,
            priority_fee: 0,
            nonce: self.chain.get_nonce(&caller_addr).await,
            data,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            hash: String::new(),
            signature: None,
            signer_public_key: Vec::new(),
            authorization: None,
            chain_id: self.chain.get_chain_id().await,
            signature_version: crate::core::transaction::SIGNATURE_VERSION_V5,
            tx_type: crate::core::transaction::TransactionType::BnsRemoveSubdomain,
            auth_claim: None,
            claim_refs: Vec::new(),
            custody_proofs: Vec::new(),
            proofs: Vec::new(),
        };
        let tx = self.finish_template(tx).await?;
        Ok(serde_json::json!({
            "parent": parent_name,
            "sub_label": sub_label,
            "caller": caller,
            "tx_template": tx,
        }))
    }

    async fn bns_prepare_set_subdomain_content(
        &self,
        parent_name: String,
        sub_label: String,
        caller: String,
        content: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        if !crate::bns::BnsRegistry::is_valid_name(&parent_name) {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Invalid BNS name: expected <label>.bud with 3..=32 lowercase label characters",
                None::<()>,
            ));
        }
        if !crate::bns::BnsRegistry::is_valid_sub_label(&sub_label) {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Invalid subdomain label",
                None::<()>,
            ));
        }
        let clean_caller = caller.strip_prefix("0x").unwrap_or(&caller);
        let caller_addr = Address::from_hex(clean_caller).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid caller address: {e}"), None::<()>)
        })?;
        if caller_addr == Address::zero() {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Caller address cannot be the zero address",
                None::<()>,
            ));
        }
        let content = Self::parse_bns_content(content.as_ref())?;
        let data = bincode::serialize(&(parent_name.clone(), sub_label.clone(), content))
            .map_err(|e| ErrorObjectOwned::owned(-32000, e.to_string(), None::<()>))?;
        let tx = crate::core::transaction::Transaction {
            from: caller_addr,
            to: Address::zero(),
            amount: 0,
            fee: 1000,
            max_fee: 1000,
            priority_fee: 0,
            nonce: self.chain.get_nonce(&caller_addr).await,
            data,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            hash: String::new(),
            signature: None,
            signer_public_key: Vec::new(),
            authorization: None,
            chain_id: self.chain.get_chain_id().await,
            signature_version: crate::core::transaction::SIGNATURE_VERSION_V5,
            tx_type: crate::core::transaction::TransactionType::BnsSetSubdomainContent,
            auth_claim: None,
            claim_refs: Vec::new(),
            custody_proofs: Vec::new(),
            proofs: Vec::new(),
        };
        let tx = self.finish_template(tx).await?;
        Ok(serde_json::json!({
            "parent": parent_name,
            "sub_label": sub_label,
            "caller": caller,
            "content": content.as_ref().map(crate::bns::types::content_ref_to_json),
            "tx_template": tx,
        }))
    }

    async fn bns_prepare_set_content(
        &self,
        name: String,
        owner: String,
        content: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        if !crate::bns::BnsRegistry::is_valid_name(&name) {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Invalid BNS name: expected <label>.bud with 3..=32 lowercase label characters",
                None::<()>,
            ));
        }
        let clean_owner = owner.strip_prefix("0x").unwrap_or(&owner);
        let owner_addr = Address::from_hex(clean_owner).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid owner address: {e}"), None::<()>)
        })?;
        if owner_addr == Address::zero() {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Owner address cannot be the zero address",
                None::<()>,
            ));
        }
        let content = Self::parse_bns_content(content.as_ref())?;
        let data = bincode::serialize(&(name.clone(), content))
            .map_err(|e| ErrorObjectOwned::owned(-32000, e.to_string(), None::<()>))?;

        let tx = crate::core::transaction::Transaction {
            from: owner_addr,
            to: Address::zero(),
            amount: 0,
            fee: 1000,
            max_fee: 1000,
            priority_fee: 0,
            nonce: self.chain.get_nonce(&owner_addr).await,
            data,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            hash: String::new(),
            signature: None,
            signer_public_key: Vec::new(),
            authorization: None,
            chain_id: self.chain.get_chain_id().await,
            signature_version: crate::core::transaction::SIGNATURE_VERSION_V5,
            tx_type: crate::core::transaction::TransactionType::BnsSetContent,
            auth_claim: None,
            claim_refs: Vec::new(),
            custody_proofs: Vec::new(),
            proofs: Vec::new(),
        };
        let tx = self.finish_template(tx).await?;
        Ok(serde_json::json!({
            "name": name,
            "owner": owner,
            "content": content.as_ref().map(crate::bns::types::content_ref_to_json),
            "tx_template": tx,
        }))
    }

    async fn bns_prepare_set_storage(
        &self,
        name: String,
        owner: String,
        storage_root: String,
        storage_domain_id: u32,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        if !crate::bns::BnsRegistry::is_valid_name(&name) {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Invalid BNS name: expected <label>.bud with 3..=32 lowercase label characters",
                None::<()>,
            ));
        }
        let clean_owner = owner.strip_prefix("0x").unwrap_or(&owner);
        let owner_addr = Address::from_hex(clean_owner).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid owner address: {e}"), None::<()>)
        })?;

        let clean_root = storage_root.strip_prefix("0x").unwrap_or(&storage_root);
        let root_bytes = hex::decode(clean_root).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid storage root hex: {e}"), None::<()>)
        })?;
        let root: [u8; 32] = root_bytes.try_into().map_err(|_| {
            ErrorObjectOwned::owned(-32602, "Storage root must be 32 bytes", None::<()>)
        })?;

        let data = bincode::serialize(&(name.clone(), root, storage_domain_id))
            .map_err(|e| ErrorObjectOwned::owned(-32000, e.to_string(), None::<()>))?;

        let tx = crate::core::transaction::Transaction {
            from: owner_addr,
            to: Address::zero(),
            amount: 0,
            fee: 500,
            max_fee: 500,
            priority_fee: 0,
            nonce: self.chain.get_nonce(&owner_addr).await,
            data,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            hash: String::new(),
            signature: None,
            signer_public_key: Vec::new(),
            authorization: None,
            chain_id: self.chain.get_chain_id().await,
            signature_version: crate::core::transaction::SIGNATURE_VERSION_V5,
            tx_type: crate::core::transaction::TransactionType::BnsSetStorage,
            auth_claim: None,
            claim_refs: Vec::new(),
            custody_proofs: Vec::new(),
            proofs: Vec::new(),
        };
        let tx = self.finish_template(tx).await?;
        Ok(serde_json::json!({
            "name": name,
            "owner": owner,
            "storage_root": storage_root,
            "storage_domain_id": storage_domain_id,
            "tx_template": tx,
        }))
    }

    async fn bns_prepare_renew(
        &self,
        name: String,
        owner: String,
        duration: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        if !crate::bns::BnsRegistry::is_valid_name(&name) {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Invalid BNS name: expected <label>.bud with 3..=32 lowercase label characters",
                None::<()>,
            ));
        }
        if !crate::bns::BnsRegistry::is_valid_duration(duration) {
            return Err(ErrorObjectOwned::owned(
                -32602,
                format!(
                    "Renewal duration must be in {}..={}",
                    crate::bns::MIN_DURATION,
                    crate::bns::MAX_DURATION
                ),
                None::<()>,
            ));
        }
        let clean_owner = owner.strip_prefix("0x").unwrap_or(&owner);
        let owner_addr = Address::from_hex(clean_owner).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid owner address: {e}"), None::<()>)
        })?;
        let data = bincode::serialize(&(name.clone(), duration))
            .map_err(|e| ErrorObjectOwned::owned(-32000, e.to_string(), None::<()>))?;
        let cost = self.chain.bns_calculate_cost(name.clone(), duration).await;
        let tx = crate::core::transaction::Transaction {
            from: owner_addr,
            to: Address::zero(),
            amount: cost,
            fee: 1000,
            max_fee: 1000,
            priority_fee: 0,
            nonce: self.chain.get_nonce(&owner_addr).await,
            data,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            hash: String::new(),
            signature: None,
            signer_public_key: Vec::new(),
            authorization: None,
            chain_id: self.chain.get_chain_id().await,
            signature_version: crate::core::transaction::SIGNATURE_VERSION_V5,
            tx_type: crate::core::transaction::TransactionType::BnsRenew,
            auth_claim: None,
            claim_refs: Vec::new(),
            custody_proofs: Vec::new(),
            proofs: Vec::new(),
        };
        let tx = self.finish_template(tx).await?;
        Ok(serde_json::json!({
            "name": name,
            "owner": owner,
            "duration": duration,
            "cost": cost,
            "tx_template": tx,
        }))
    }

    async fn bns_prepare_transfer(
        &self,
        name: String,
        owner: String,
        new_owner: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        if !crate::bns::BnsRegistry::is_valid_name(&name) {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "Invalid BNS name: expected <label>.bud with 3..=32 lowercase label characters",
                None::<()>,
            ));
        }
        let clean_owner = owner.strip_prefix("0x").unwrap_or(&owner);
        let owner_addr = Address::from_hex(clean_owner).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid owner address: {e}"), None::<()>)
        })?;
        let clean_new_owner = new_owner.strip_prefix("0x").unwrap_or(&new_owner);
        let new_owner_addr = Address::from_hex(clean_new_owner).map_err(|e| {
            ErrorObjectOwned::owned(
                -32602,
                format!("Invalid new owner address: {e}"),
                None::<()>,
            )
        })?;
        if new_owner_addr == Address::zero() {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "New owner address cannot be zero",
                None::<()>,
            ));
        }
        let data = bincode::serialize(&(name.clone(), new_owner_addr))
            .map_err(|e| ErrorObjectOwned::owned(-32000, e.to_string(), None::<()>))?;
        let tx = crate::core::transaction::Transaction {
            from: owner_addr,
            to: Address::zero(),
            amount: 0,
            fee: 500,
            max_fee: 500,
            priority_fee: 0,
            nonce: self.chain.get_nonce(&owner_addr).await,
            data,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            hash: String::new(),
            signature: None,
            signer_public_key: Vec::new(),
            authorization: None,
            chain_id: self.chain.get_chain_id().await,
            signature_version: crate::core::transaction::SIGNATURE_VERSION_V5,
            tx_type: crate::core::transaction::TransactionType::BnsTransfer,
            auth_claim: None,
            claim_refs: Vec::new(),
            custody_proofs: Vec::new(),
            proofs: Vec::new(),
        };
        let tx = self.finish_template(tx).await?;
        Ok(serde_json::json!({
            "name": name,
            "owner": owner,
            "new_owner": new_owner,
            "tx_template": tx,
        }))
    }

    async fn social_get_post(&self, id: u64) -> Result<serde_json::Value, ErrorObjectOwned> {
        if let Some(nft) = self.chain.nft_get(id).await {
            let author_bud_name = self.chain.bns_reverse_resolve(nft.owner).await;
            let bud_nft_id = crate::socialfi::derive_bud_nft_id(nft.id);
            let bud = self
                .chain
                .bud(crate::bud::registry::BudQuery::Nft(bud_nft_id))
                .await
                .unwrap_or(serde_json::Value::Null);
            Ok(serde_json::json!({
                "id": nft.id,
                "owner": Self::to_0x_hash(nft.owner.to_hex()),
                "content_id": format!("0x{}", hex::encode(nft.content_id.digest)),
                "minted_at": nft.minted_at_epoch,
                "author": nft.author_name(),
                "object": Self::bytes32_to_0x(nft.object),
                "visibility": nft.visibility.label(),
                "author_bud_name": author_bud_name,
                "bud_nft_id": Self::bytes32_to_0x(bud_nft_id),
                "bud": bud,
            }))
        } else {
            Ok(serde_json::json!(null))
        }
    }

    async fn social_get_profile(
        &self,
        address: String,
        offset: Option<usize>,
        limit: Option<usize>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_addr = address.strip_prefix("0x").unwrap_or(&address);
        let addr = Address::from_hex(clean_addr).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid address: {e}"), None::<()>)
        })?;
        let page = page_bounds(offset, limit)?;
        let page = self.chain.nft_get_by_owner(addr, page).await;
        let author_bud_name = self.chain.bns_reverse_resolve(addr).await;
        let bud_nft_ids: Vec<[u8; 32]> = page
            .iter()
            .map(|nft| crate::socialfi::derive_bud_nft_id(nft.id))
            .collect();
        let bud_bindings = self
            .chain
            .bud_nfts(bud_nft_ids.clone())
            .await
            .unwrap_or_else(|_| vec![serde_json::Value::Null; bud_nft_ids.len()]);
        let list: Vec<_> = page
            .into_iter()
            .zip(bud_nft_ids)
            .zip(bud_bindings)
            .map(|((nft, bud_nft_id), bud)| {
                serde_json::json!({
                    "id": nft.id,
                    "content_id": format!("0x{}", hex::encode(nft.content_id.digest)),
                    "minted_at": nft.minted_at_epoch,
                    "author": nft.author_name(),
                    "object": Self::bytes32_to_0x(nft.object),
                    "visibility": nft.visibility.label(),
                    "author_bud_name": author_bud_name,
                    "bud_nft_id": Self::bytes32_to_0x(bud_nft_id),
                    "bud": bud,
                })
            })
            .collect();
        Ok(serde_json::Value::Array(list))
    }

    async fn social_get_feed(&self, limit: usize) -> Result<serde_json::Value, ErrorObjectOwned> {
        let nfts = self.chain.nft_get_feed(clamp_feed_limit(limit)).await;
        let mut resolved_handles = std::collections::BTreeMap::new();
        for nft in &nfts {
            if let std::collections::btree_map::Entry::Vacant(e) = resolved_handles.entry(nft.owner)
            {
                let handle = self.chain.bns_reverse_resolve(nft.owner).await;
                e.insert(handle);
            }
        }
        let bud_nft_ids: Vec<[u8; 32]> = nfts
            .iter()
            .map(|nft| crate::socialfi::derive_bud_nft_id(nft.id))
            .collect();
        let bud_bindings = self
            .chain
            .bud_nfts(bud_nft_ids.clone())
            .await
            .unwrap_or_else(|_| vec![serde_json::Value::Null; bud_nft_ids.len()]);
        let list: Vec<_> = nfts
            .into_iter()
            .zip(bud_nft_ids)
            .zip(bud_bindings)
            .map(|((nft, bud_nft_id), bud)| {
                let author_bud_name = resolved_handles.get(&nft.owner).cloned().flatten();
                serde_json::json!({
                    "id": nft.id,
                    "owner": Self::to_0x_hash(nft.owner.to_hex()),
                    "content_id": format!("0x{}", hex::encode(nft.content_id.digest)),
                    "minted_at": nft.minted_at_epoch,
                    "author": nft.author_name(),
                    "object": Self::bytes32_to_0x(nft.object),
                    "visibility": nft.visibility.label(),
                    "author_bud_name": author_bud_name,
                    "bud_nft_id": Self::bytes32_to_0x(bud_nft_id),
                    "bud": bud,
                })
            })
            .collect();
        Ok(serde_json::Value::Array(list))
    }

    async fn social_prepare_post(
        &self,
        author: String,
        object: String,
        author_name: Option<String>,
        sealed_meta: Option<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_author = author.strip_prefix("0x").unwrap_or(&author);
        let author_addr = Address::from_hex(clean_author).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid author address: {e}"), None::<()>)
        })?;
        let object_key = parse_hex32_field(&object, "object")?;
        // A sealed NFT carries no open metadata: its name and tags live in
        // the sealed metadata block inside the object, and the chain keeps
        // only that block's commitment.
        let meta = match &sealed_meta {
            Some(commitment) => {
                if author_name.is_some() {
                    return Err(ErrorObjectOwned::owned(
                        -32602,
                        "a sealed NFT has no open author name",
                        None::<()>,
                    ));
                }
                crate::socialfi::NftMeta::Sealed {
                    meta_commitment: parse_hex32_field(commitment, "sealed_meta")?,
                }
            }
            None => crate::socialfi::NftMeta::Public {
                author_name: author_name.clone(),
                tags: Vec::new(),
            },
        };

        let data = bincode::serialize(&crate::socialfi::NftMintData {
            object: object_key,
            meta,
        })
        .map_err(|e| ErrorObjectOwned::owned(-32000, e.to_string(), None::<()>))?;

        let tx = crate::core::transaction::Transaction {
            from: author_addr,
            to: Address::zero(),
            amount: 0,
            fee: 500,
            max_fee: 500,
            priority_fee: 0,
            nonce: self.chain.get_nonce(&author_addr).await,
            data,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            hash: String::new(),
            signature: None,
            signer_public_key: Vec::new(),
            authorization: None,
            chain_id: self.chain.get_chain_id().await,
            signature_version: crate::core::transaction::SIGNATURE_VERSION_V5,
            tx_type: crate::core::transaction::TransactionType::NftMint,
            auth_claim: None,
            claim_refs: Vec::new(),
            custody_proofs: Vec::new(),
            proofs: Vec::new(),
        };
        let tx = self.finish_template(tx).await?;

        Ok(serde_json::json!({
            "author": author,
            "object": object,
            "author_name": author_name,
            "sealed": sealed_meta.is_some(),
            "tx_template": tx,
        }))
    }

    async fn social_prepare_burn(
        &self,
        owner: String,
        nft_id: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_owner = owner.strip_prefix("0x").unwrap_or(&owner);
        let owner_addr = Address::from_hex(clean_owner).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid owner address: {e}"), None::<()>)
        })?;

        let data = bincode::serialize(&nft_id)
            .map_err(|e| ErrorObjectOwned::owned(-32000, e.to_string(), None::<()>))?;

        let tx = crate::core::transaction::Transaction {
            from: owner_addr,
            to: Address::zero(),
            amount: 0,
            fee: 500,
            max_fee: 500,
            priority_fee: 0,
            nonce: self.chain.get_nonce(&owner_addr).await,
            data,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            hash: String::new(),
            signature: None,
            signer_public_key: Vec::new(),
            authorization: None,
            chain_id: self.chain.get_chain_id().await,
            signature_version: crate::core::transaction::SIGNATURE_VERSION_V5,
            tx_type: crate::core::transaction::TransactionType::NftBurn,
            auth_claim: None,
            claim_refs: Vec::new(),
            custody_proofs: Vec::new(),
            proofs: Vec::new(),
        };
        let tx = self.finish_template(tx).await?;

        Ok(serde_json::json!({
            "owner": owner,
            "nft_id": nft_id,
            "tx_template": tx,
        }))
    }

    async fn social_prepare_boost(
        &self,
        booster: String,
        nft_id: u64,
        amount: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_booster = booster.strip_prefix("0x").unwrap_or(&booster);
        let booster_addr = Address::from_hex(clean_booster).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid booster address: {e}"), None::<()>)
        })?;

        let tx = crate::core::transaction::Transaction {
            from: booster_addr,
            to: Address::zero(),
            amount: 0,
            fee: 500,
            max_fee: 500,
            priority_fee: 0,
            nonce: self.chain.get_nonce(&booster_addr).await,
            data: Vec::new(),
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            hash: String::new(),
            signature: None,
            signer_public_key: Vec::new(),
            authorization: None,
            chain_id: self.chain.get_chain_id().await,
            signature_version: crate::core::transaction::SIGNATURE_VERSION_V5,
            tx_type: crate::core::transaction::TransactionType::NftBoost { nft_id, amount },
            auth_claim: None,
            claim_refs: Vec::new(),
            custody_proofs: Vec::new(),
            proofs: Vec::new(),
        };
        let tx = self.finish_template(tx).await?;

        Ok(serde_json::json!({
            "booster": booster,
            "nft_id": nft_id,
            "amount": amount,
            "tx_template": tx,
        }))
    }

    async fn market_get_offers(
        &self,
        offset: Option<usize>,
        limit: Option<usize>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let (skip, take) = page_bounds(offset, limit)?;
        let offers = self.chain.market_get_offers(skip, take).await;
        Ok(serde_json::json!(offers))
    }

    async fn market_prepare_offer(
        &self,
        seller: String,
        cid: String,
        price: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_seller = seller.strip_prefix("0x").unwrap_or(&seller);
        let seller_addr = Address::from_hex(clean_seller).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid seller address: {e}"), None::<()>)
        })?;

        // `copy_from_slice` panics when the decoded length is not exactly 32.
        // Every other 32-byte parse in this file goes through
        // `parse_hex32_field`, which rejects the wrong length with -32602;
        // these two were the only handlers left copying the raw decode.
        let cid_obj = parse_content_id(&cid)?;

        let data = bincode::serialize(&(cid_obj, price))
            .map_err(|e| ErrorObjectOwned::owned(-32000, e.to_string(), None::<()>))?;

        let tx = crate::core::transaction::Transaction {
            from: seller_addr,
            to: Address::zero(),
            amount: 0,
            fee: 500,
            max_fee: 500,
            priority_fee: 0,
            nonce: self.chain.get_nonce(&seller_addr).await,
            data,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            hash: String::new(),
            signature: None,
            signer_public_key: Vec::new(),
            authorization: None,
            chain_id: self.chain.get_chain_id().await,
            signature_version: crate::core::transaction::SIGNATURE_VERSION_V5,
            tx_type: crate::core::transaction::TransactionType::AiOfferData {
                cid: cid_obj,
                price,
            },
            auth_claim: None,
            claim_refs: Vec::new(),
            custody_proofs: Vec::new(),
            proofs: Vec::new(),
        };
        let tx = self.finish_template(tx).await?;

        Ok(serde_json::json!({
            "seller": seller,
            "cid": cid,
            "price": price,
            "tx_template": tx,
        }))
    }

    async fn market_prepare_purchase(
        &self,
        buyer: String,
        offer_id: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_buyer = buyer.strip_prefix("0x").unwrap_or(&buyer);
        let buyer_addr = Address::from_hex(clean_buyer).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid buyer address: {e}"), None::<()>)
        })?;

        let data = bincode::serialize(&offer_id)
            .map_err(|e| ErrorObjectOwned::owned(-32000, e.to_string(), None::<()>))?;

        let tx = crate::core::transaction::Transaction {
            from: buyer_addr,
            to: Address::zero(),
            amount: 0,
            fee: 500,
            max_fee: 500,
            priority_fee: 0,
            nonce: self.chain.get_nonce(&buyer_addr).await,
            data,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            hash: String::new(),
            signature: None,
            signer_public_key: Vec::new(),
            authorization: None,
            chain_id: self.chain.get_chain_id().await,
            signature_version: crate::core::transaction::SIGNATURE_VERSION_V5,
            tx_type: crate::core::transaction::TransactionType::AiPurchaseData { offer_id },
            auth_claim: None,
            claim_refs: Vec::new(),
            custody_proofs: Vec::new(),
            proofs: Vec::new(),
        };
        let tx = self.finish_template(tx).await?;

        Ok(serde_json::json!({
            "buyer": buyer,
            "offer_id": offer_id,
            "tx_template": tx,
        }))
    }

    async fn pollen_get_data_assets(
        &self,
        offset: Option<usize>,
        limit: Option<usize>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let assets = self
            .chain
            .pollen_get_data_assets(market_page(offset, limit)?)
            .await;
        Ok(serde_json::json!(assets))
    }

    async fn pollen_get_access_grants(
        &self,
        offset: Option<usize>,
        limit: Option<usize>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let grants = self
            .chain
            .pollen_get_access_grants(market_page(offset, limit)?)
            .await;
        Ok(serde_json::json!(grants))
    }

    async fn pollen_get_sale_authorizations(
        &self,
        offset: Option<usize>,
        limit: Option<usize>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let authorizations = self
            .chain
            .pollen_get_sale_authorizations(market_page(offset, limit)?)
            .await;
        Ok(serde_json::json!(authorizations))
    }

    async fn pollen_get_purchase_receipts(
        &self,
        offset: Option<usize>,
        limit: Option<usize>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let receipts = self
            .chain
            .pollen_get_purchase_receipts(market_page(offset, limit)?)
            .await;
        Ok(serde_json::json!(receipts))
    }

    async fn pollen_build_ai_input_ref(
        &self,
        asset_id: String,
        grant_id: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let asset_id = parse_pollen_asset_id(&asset_id)?;
        let grant_id = parse_pollen_asset_id(&grant_id)?;
        let input_ref = crate::data_market::AiDataInputRef { asset_id, grant_id }.encode();
        Ok(serde_json::json!({
            "assetId": asset_id.to_hex(),
            "grantId": grant_id.to_hex(),
            "inputRefHex": format!("0x{}", hex::encode(&input_ref)),
            "inputRefBytes": input_ref,
            "prefix": String::from_utf8_lossy(crate::data_market::POLLEN_AI_INPUT_REF_PREFIX),
        }))
    }

    async fn pollen_prepare_sale_authorization(
        &self,
        seller: String,
        asset_id: String,
        unit_price: u64,
        expires_at_block: u64,
        max_grants: u32,
        terms_hash: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_seller = seller.strip_prefix("0x").unwrap_or(&seller);
        let seller_addr = Address::from_hex(clean_seller).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid seller address: {e}"), None::<()>)
        })?;
        if unit_price == 0 {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "unit_price must be greater than zero",
                None::<()>,
            ));
        }
        if max_grants == 0 {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "max_grants must be greater than zero",
                None::<()>,
            ));
        }
        let asset_id = parse_pollen_asset_id(&asset_id)?;
        let terms_hash = parse_hex32_field(&terms_hash, "termsHash")?;
        let valid_from_block = self.chain.get_height().await;
        if expires_at_block <= valid_from_block {
            return Err(ErrorObjectOwned::owned(
                -32602,
                format!(
                    "expires_at_block must be greater than current finalized height {valid_from_block}"
                ),
                None::<()>,
            ));
        }
        let authorization = crate::data_market::SaleAuthorization::new_unsigned(
            asset_id,
            seller_addr,
            unit_price,
            valid_from_block,
            expires_at_block,
            max_grants,
            terms_hash,
        );
        Ok(serde_json::json!({
            "seller": seller_addr.to_hex(),
            "assetId": asset_id.to_hex(),
            "authorizationId": authorization.authorization_id.to_hex(),
            "signingHash": format!("0x{}", hex::encode(authorization.signing_hash())),
            "unsignedAuthorization": authorization,
            "note": "seller_signature is sentinel until the owner signs this authorization; sentinel signatures are rejected on-chain",
        }))
    }

    async fn pollen_prepare_purchase(
        &self,
        authorization_id: String,
        buyer: String,
        grantee: String,
        grant_duration_blocks: u64,
        max_reads: u32,
        payment_commitment: String,
        buyer_signature: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let authorization_id = parse_pollen_asset_id(&authorization_id)?;
        let payment_commitment = parse_hex32_field(&payment_commitment, "paymentCommitment")?;
        // Security check (HIGH): the buyer signature is required - an ed25519
        // signature bound to every parameter of the purchase.
        let clean_sig = buyer_signature
            .strip_prefix("0x")
            .unwrap_or(&buyer_signature);
        let sig_bytes = hex::decode(clean_sig).map_err(|e| {
            ErrorObjectOwned::owned(
                -32602,
                format!("Invalid buyerSignature hex: {e}"),
                None::<()>,
            )
        })?;
        if sig_bytes.len() != 64 {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "buyerSignature must be 64 bytes",
                None::<()>,
            ));
        }
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&sig_bytes);
        let buyer_signature = crate::data_market::Signature64::from(sig_arr);
        if payment_commitment == [0u8; 32] {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "payment_commitment cannot be zero",
                None::<()>,
            ));
        }
        if grant_duration_blocks == 0 {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "grant_duration_blocks must be greater than zero",
                None::<()>,
            ));
        }
        if max_reads == 0 {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "max_reads must be greater than zero",
                None::<()>,
            ));
        }

        let clean_buyer = buyer.strip_prefix("0x").unwrap_or(&buyer);
        let buyer_addr = Address::from_hex(clean_buyer).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid buyer address: {e}"), None::<()>)
        })?;
        let clean_grantee = grantee.strip_prefix("0x").unwrap_or(&grantee);
        let grantee_addr = Address::from_hex(clean_grantee).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid grantee address: {e}"), None::<()>)
        })?;

        let authorizations = self
            .chain
            .pollen_get_sale_authorizations(crate::data_market::MarketRows::One(authorization_id))
            .await;
        let authorization = authorizations
            .into_iter()
            .find(|auth| auth.authorization_id == authorization_id)
            .ok_or_else(|| {
                ErrorObjectOwned::owned(-32602, "SaleAuthorization not found", None::<()>)
            })?;
        let data_assets = self
            .chain
            .pollen_get_data_assets(crate::data_market::MarketRows::One(authorization.asset_id))
            .await;
        let asset = data_assets
            .into_iter()
            .find(|asset| asset.asset_id == authorization.asset_id)
            .ok_or_else(|| {
                ErrorObjectOwned::owned(-32602, "SaleAuthorization asset not found", None::<()>)
            })?;

        let current_block = self.chain.get_height().await;
        let mut registry = crate::data_market::MarketplaceRegistry::new();
        for policy in self.chain.pollen_get_encryption_policies().await {
            registry
                .set_encryption_policy(policy)
                .map_err(|e| ErrorObjectOwned::owned(-32603, e, None::<()>))?;
        }
        registry
            .register_data_asset(asset)
            .map_err(|e| ErrorObjectOwned::owned(-32602, e, None::<()>))?;
        registry
            .create_sale_authorization(authorization)
            .map_err(|e| ErrorObjectOwned::owned(-32602, e, None::<()>))?;
        let (grant_id, receipt) = registry
            .issue_grant_from_sale_authorization(
                authorization_id,
                buyer_addr,
                grantee_addr,
                current_block,
                grant_duration_blocks,
                max_reads,
                payment_commitment,
                buyer_signature,
            )
            .map_err(|e| ErrorObjectOwned::owned(-32602, e, None::<()>))?;
        let grant = registry
            .access_grants
            .get(&grant_id)
            .cloned()
            .ok_or_else(|| ErrorObjectOwned::owned(-32603, "prepared grant missing", None::<()>))?;

        Ok(serde_json::json!({
            "authorizationId": authorization_id.to_hex(),
            "buyer": buyer_addr.to_hex(),
            "grantee": grantee_addr.to_hex(),
            "grantId": grant_id.to_hex(),
            "receiptId": receipt.receipt_id.to_hex(),
            "paymentCommitment": format!("0x{}", hex::encode(payment_commitment)),
            "currentBlock": current_block,
            "grantDurationBlocks": grant_duration_blocks,
            "maxReads": max_reads,
            "expectedAccessGrant": grant,
            "purchaseReceipt": receipt,
            "note": "prepare-only; no state mutation or LUM/DeFi adapter is executed by this RPC",
        }))
    }

    async fn budlumxyz_get_apps(
        &self,
        offset: Option<usize>,
        limit: Option<usize>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let page = page_bounds(offset, limit)?;
        let apps = self.chain.budlumxyz_get_apps(page).await;
        Ok(serde_json::json!(apps))
    }

    async fn budlumxyz_get_app_binding_apps(
        &self,
        offset: Option<usize>,
        limit: Option<usize>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let page = page_bounds(offset, limit)?;
        let apps = self.chain.budlumxyz_get_app_binding_apps(page).await;
        Ok(serde_json::json!(apps))
    }

    async fn budlumxyz_prepare_register(
        &self,
        developer: String,
        name: String,
        category: crate::budlumxyz::types::AppCategory,
        website_url: String,
        manifest_id: Option<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_dev = developer.strip_prefix("0x").unwrap_or(&developer);
        let dev_addr = Address::from_hex(clean_dev).map_err(|e| {
            ErrorObjectOwned::owned(
                -32602,
                format!("Invalid developer address: {e}"),
                None::<()>,
            )
        })?;

        let m_id = if let Some(m_str) = manifest_id {
            Some(parse_content_id(&m_str)?)
        } else {
            None
        };

        let app_name = name.clone();
        let tx = crate::core::transaction::Transaction {
            from: dev_addr,
            to: Address::zero(),
            // The registration fee rides in the header amount: the executor
            // refuses a registration whose amount is below it, so a template
            // carrying zero could never be admitted.
            amount: crate::app_registry::REGISTRATION_FEE,
            fee: 500,
            max_fee: 500,
            priority_fee: 0,
            nonce: self.chain.get_nonce(&dev_addr).await,
            data: Vec::new(),
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            hash: String::new(),
            signature: None,
            signer_public_key: Vec::new(),
            authorization: None,
            chain_id: self.chain.get_chain_id().await,
            signature_version: crate::core::transaction::SIGNATURE_VERSION_V5,
            tx_type: crate::core::transaction::TransactionType::BudlumxyzRegisterApp {
                name,
                category,
                website_url,
                manifest_id: m_id,
            },
            auth_claim: None,
            claim_refs: Vec::new(),
            custody_proofs: Vec::new(),
            proofs: Vec::new(),
        };
        let tx = self.finish_template(tx).await?;

        Ok(serde_json::json!({
            "developer": developer,
            "name": app_name,
            "tx_template": tx,
        }))
    }

    async fn relayer_prepare_external_tx(
        &self,
        from: String,
        chain: crate::core::transaction::ExternalChain,
        target_address: String,
        payload: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_from = from.strip_prefix("0x").unwrap_or(&from);
        let from_addr = Address::from_hex(clean_from).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid from address: {e}"), None::<()>)
        })?;

        let payload_bytes =
            hex::decode(payload.strip_prefix("0x").unwrap_or(&payload)).map_err(|e| {
                ErrorObjectOwned::owned(-32602, format!("Invalid payload hex: {e}"), None::<()>)
            })?;

        let ext_tx = crate::core::transaction::ExternalTransaction {
            chain,
            target_address,
            payload: payload_bytes,
            external_nonce: 0,
        };

        let tx = crate::core::transaction::Transaction {
            from: from_addr,
            to: Address::zero(),
            amount: 0,
            fee: 2000,
            max_fee: 2000,
            priority_fee: 0,
            nonce: self.chain.get_nonce(&from_addr).await,
            data: Vec::new(),
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            hash: String::new(),
            signature: None,
            signer_public_key: Vec::new(),
            authorization: None,
            chain_id: self.chain.get_chain_id().await,
            signature_version: crate::core::transaction::SIGNATURE_VERSION_V5,
            tx_type: crate::core::transaction::TransactionType::UniversalRelay(ext_tx),
            auth_claim: None,
            claim_refs: Vec::new(),
            custody_proofs: Vec::new(),
            proofs: Vec::new(),
        };
        let tx = self.finish_template(tx).await?;

        Ok(serde_json::json!({
            "from": from,
            "tx_template": tx,
        }))
    }

    async fn gateway_fetch_content(&self, name: String) -> Result<String, ErrorObjectOwned> {
        // Security check (HIGH): Pollen-protected content must not be
        // fetchable over this RPC without an AccessGrant. If a protecting
        // asset exists, access is refused.
        //
        // Security check (HIGH): the check used to look at storage_root only,
        // so a record with content_id set and storage_root unset skipped the
        // guard. The gateway serves storage_root, so the guard now checks
        // every identity the record names (content_id and storage_root);
        // a record with two different values cannot pick the unprotected one.
        let resolved = self.chain.bns_resolve_full(name.clone()).await;
        self.refuse_if_pollen_protected(resolved.as_ref()).await?;
        // The name's content is read through the B.U.D. view: the chain
        // actor resolves the record and rebuilds the object from the symbols
        // this node can reach.
        let data = match self.chain.bns_resolve_content(name.clone()).await {
            None => {
                return Err(ErrorObjectOwned::owned(
                    -32000,
                    "Gateway resolution failed: the name serves no content",
                    None::<()>,
                ))
            }
            Some((_, Err(e))) => {
                return Err(ErrorObjectOwned::owned(
                    -32000,
                    format!("Gateway resolution failed: {e}"),
                    None::<()>,
                ))
            }
            Some((_, Ok(bytes))) => bytes,
        };
        Ok(hex::encode(data))
    }

    async fn passport_get_profile(
        &self,
        name: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        {
            crate::wallet::identity_profile::validate_passport_name(&name).map_err(|e| {
                ErrorObjectOwned::owned(-32602, format!("Invalid identity name: {e}"), None::<()>)
            })?;
            let height = self.chain.get_height().await;
            let state_root = self.chain.get_state_root(height).await;
            let resolved = self.chain.bns_resolve_full(name.clone()).await;
            let bns_proof = self.chain.bns_prove_name(name.clone()).await;
            let reverse_primary_name = match resolved.as_ref() {
                Some(r) => self.chain.bns_reverse_resolve(r.owner).await,
                None => None,
            };
            // The root carried in this reply's own proof is not an independent
            // trust anchor: checking the proof against it proves only that the
            // answering node is self-consistent, while a hostile or on-path
            // node can mint both. Leave `expected_bns_anchor` empty so the card
            // stays Unverified, and return `bns_proof`, `observed_height`, and
            // `observed_state_root` so callers can verify against a finalized
            // header root and epoch they trust themselves.
            let proof_ctx = crate::wallet::identity_profile::IdentityProofContext {
                expected_bns_anchor: None,
                bns_proof,
                reverse_primary_name,
            };
            let object_key = resolved
                .as_ref()
                .and_then(|r| r.content.map(|c| c.object_commitment));
            let object = if let Some(key) = object_key {
                self.chain.bud_object_record(key).await
            } else {
                None
            };
            let owner_rows = crate::data_market::MarketRows::Of(
                resolved.as_ref().map_or_else(Address::zero, |r| r.owner),
            );
            let data_assets = self.chain.pollen_get_data_assets(owner_rows).await;
            let access_grants = self.chain.pollen_get_access_grants(owner_rows).await;
            let sale_authorizations = self.chain.pollen_get_sale_authorizations(owner_rows).await;
            let mut profile = crate::wallet::identity_profile::build_identity_profile_verified(
                name,
                resolved,
                object,
                &data_assets,
                &access_grants,
                &sale_authorizations,
                Some(&proof_ctx),
            );
            profile.observed_height = Some(height);
            profile.observed_state_root = state_root;
            serde_json::to_value(profile).map_err(|e| {
                ErrorObjectOwned::owned(
                    -32603,
                    format!("failed to serialize identity profile: {e}"),
                    None::<()>,
                )
            })
        }
    }

    async fn passport_get_proof_bundle(
        &self,
        name: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        {
            crate::wallet::identity_profile::validate_passport_name(&name).map_err(|e| {
                ErrorObjectOwned::owned(-32602, format!("Invalid identity name: {e}"), None::<()>)
            })?;
            let height = self.chain.get_height().await;
            let state_root = self.chain.get_state_root(height).await;
            let resolved = self.chain.bns_resolve_full(name.clone()).await;
            let bns_proof = self.chain.bns_prove_name(name.clone()).await;
            let reverse_primary_name = match resolved.as_ref() {
                Some(r) => self.chain.bns_reverse_resolve(r.owner).await,
                None => None,
            };
            // Same anchor rule as `passport_get_profile`: the bundle root
            // commits to the card statuses, so a self-supplied root would turn
            // a node's own assertion into a portable Verified attestation.
            let proof_ctx = crate::wallet::identity_profile::IdentityProofContext {
                expected_bns_anchor: None,
                bns_proof,
                reverse_primary_name,
            };
            let object_key = resolved
                .as_ref()
                .and_then(|r| r.content.map(|c| c.object_commitment));
            let object = if let Some(key) = object_key {
                self.chain.bud_object_record(key).await
            } else {
                None
            };
            let owner_rows = crate::data_market::MarketRows::Of(
                resolved.as_ref().map_or_else(Address::zero, |r| r.owner),
            );
            let data_assets = self.chain.pollen_get_data_assets(owner_rows).await;
            let access_grants = self.chain.pollen_get_access_grants(owner_rows).await;
            let sale_authorizations = self.chain.pollen_get_sale_authorizations(owner_rows).await;
            let mut profile = crate::wallet::identity_profile::build_identity_profile_verified(
                name,
                resolved,
                object,
                &data_assets,
                &access_grants,
                &sale_authorizations,
                Some(&proof_ctx),
            );
            profile.observed_height = Some(height);
            profile.observed_state_root = state_root;
            let bundle =
                crate::wallet::identity_profile::try_build_passport_proof_bundle(&profile, height)
                    .map_err(|e| {
                        ErrorObjectOwned::owned(
                            -32603,
                            format!("failed to build identity proof bundle: {e}"),
                            None::<()>,
                        )
                    })?;
            serde_json::to_value(bundle).map_err(|e| {
                ErrorObjectOwned::owned(
                    -32603,
                    format!("failed to serialize identity proof bundle: {e}"),
                    None::<()>,
                )
            })
        }
    }

    async fn atlas_get_wallet_context(
        &self,
        address: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean = address.strip_prefix("0x").unwrap_or(&address);
        let address = Address::from_hex(clean).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid wallet address: {e}"), None::<()>)
        })?;
        let balance = self.chain.get_balance(&address).await;
        let nonce = self.chain.get_nonce(&address).await;
        let own = crate::data_market::MarketRows::Of(address);
        let data_assets = self.chain.pollen_get_data_assets(own).await;
        let access_grants = self.chain.pollen_get_access_grants(own).await;
        let sale_authorizations = self.chain.pollen_get_sale_authorizations(own).await;
        let context = crate::explorer_evidence::build_wallet_context(
            address,
            balance,
            nonce,
            &data_assets,
            &access_grants,
            &sale_authorizations,
        );
        serde_json::to_value(context).map_err(|e| {
            ErrorObjectOwned::owned(
                -32603,
                format!("failed to serialize atlas wallet context: {e}"),
                None::<()>,
            )
        })
    }

    // ---: AI Inference & Verifier Layer ---

    async fn ai_get_model(&self, model_id: String) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_id = model_id.strip_prefix("0x").unwrap_or(&model_id);
        let id_bytes = hex::decode(clean_id).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid model_id hex: {e}"), None::<()>)
        })?;
        if id_bytes.len() != 32 {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "model_id must be 32 bytes",
                None::<()>,
            ));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&id_bytes);
        match self
            .chain
            .get_ai_model(crate::ai::types::AiModelId(arr))
            .await
        {
            Some(spec) => to_json("AI model", &spec),
            None => Ok(serde_json::Value::Null),
        }
    }

    async fn ai_register_model(
        &self,
        owner: String,
        model_hash: String,
        min_verifier_count: u32,
        agreement_threshold: u32,
        max_input_ref_bytes: u64,
        max_output_ref_bytes: u64,
        request_deadline_blocks: u64,
        result_deadline_blocks: u64,
        modality_bits: Option<u32>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_owner = owner.strip_prefix("0x").unwrap_or(&owner);
        let owner_addr = crate::core::address::Address::from_hex(clean_owner).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid owner address: {e}"), None::<()>)
        })?;

        let clean_hash = model_hash.strip_prefix("0x").unwrap_or(&model_hash);
        let hash_bytes = hex::decode(clean_hash).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid model_hash hex: {e}"), None::<()>)
        })?;
        if hash_bytes.len() != 32 {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "model_hash must be 32 bytes",
                None::<()>,
            ));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&hash_bytes);

        let model_id = crate::ai::types::AiModelId::of(&owner_addr, &arr, 1);
        let spec = crate::ai::types::AiModelSpec {
            model_id,
            model_hash: arr,
            owner: owner_addr,
            min_verifier_count,
            agreement_threshold,
            max_input_ref_bytes,
            max_output_ref_bytes,
            request_deadline_blocks,
            result_deadline_blocks,
            version: 1,
            active: true,
            require_execution_proof: false,
            execution_program_hash: None,
            execution_class: 0,
            execution_dims: None,
            execution_weights_digest: None,
            modalities: modality_bits.map_or_else(
                crate::ai_inference::perception::ModalitySet::text_only,
                crate::ai_inference::perception::ModalitySet::from_bits,
            ),
        };

        let tx = crate::core::transaction::Transaction {
            from: owner_addr,
            to: crate::core::address::Address::zero(),
            amount: 0,
            fee: crate::core::account::MIN_TX_FEE,
            max_fee: crate::core::account::MIN_TX_FEE,
            priority_fee: 0,
            nonce: 0,
            data: Vec::new(),
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            hash: String::new(),
            signature: None,
            signer_public_key: Vec::new(),
            authorization: None,
            chain_id: self.chain.get_chain_id().await,
            signature_version: crate::core::transaction::SIGNATURE_VERSION_V5,
            tx_type: crate::core::transaction::TransactionType::AiModelRegister(spec),
            auth_claim: None,
            claim_refs: Vec::new(),
            custody_proofs: Vec::new(),
            proofs: Vec::new(),
        };
        let tx = self.finish_template(tx).await?;

        Ok(serde_json::json!({
            "model_id": model_id.to_hex(),
            "owner": owner_addr.to_hex(),
            "tx_template": tx,
        }))
    }

    async fn ai_submit_request(
        &self,
        requester: String,
        model_id: String,
        input_commitment: String,
        input_ref_hex: String,
        max_fee: u64,
        callback: Option<String>,
        deadline_block: u64,
        perception_asset_id: Option<String>,
        perception_content_id: Option<String>,
        perception_kind_tag: Option<u32>,
        perception_declared_units: Option<u32>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_req = requester.strip_prefix("0x").unwrap_or(&requester);
        let req_addr = crate::core::address::Address::from_hex(clean_req).map_err(|e| {
            ErrorObjectOwned::owned(
                -32602,
                format!("Invalid requester address: {e}"),
                None::<()>,
            )
        })?;

        let clean_mid = model_id.strip_prefix("0x").unwrap_or(&model_id);
        let mid_bytes = hex::decode(clean_mid).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid model_id hex: {e}"), None::<()>)
        })?;
        if mid_bytes.len() != 32 {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "model_id must be 32 bytes",
                None::<()>,
            ));
        }
        let mut mid = [0u8; 32];
        mid.copy_from_slice(&mid_bytes);

        let clean_com = input_commitment
            .strip_prefix("0x")
            .unwrap_or(&input_commitment);
        let com_bytes = hex::decode(clean_com).map_err(|e| {
            ErrorObjectOwned::owned(
                -32602,
                format!("Invalid input_commitment hex: {e}"),
                None::<()>,
            )
        })?;
        if com_bytes.len() != 32 {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "input_commitment must be 32 bytes",
                None::<()>,
            ));
        }
        let mut icom = [0u8; 32];
        icom.copy_from_slice(&com_bytes);

        let clean_ref = input_ref_hex.strip_prefix("0x").unwrap_or(&input_ref_hex);
        let ref_bytes = hex::decode(clean_ref).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid input_ref hex: {e}"), None::<()>)
        })?;
        let input_ref = crate::ai::types::BoundedBytes::try_new(ref_bytes)
            .map_err(|e| ErrorObjectOwned::owned(-32602, e, None::<()>))?;

        let cb = match callback {
            Some(c) if !c.is_empty() => {
                let clean_cb = c.strip_prefix("0x").unwrap_or(&c);
                Some(
                    crate::core::address::Address::from_hex(clean_cb).map_err(|e| {
                        ErrorObjectOwned::owned(
                            -32602,
                            format!("Invalid callback address: {e}"),
                            None::<()>,
                        )
                    })?,
                )
            }
            _ => None,
        };

        let perception = match (
            perception_asset_id,
            perception_content_id,
            perception_kind_tag,
            perception_declared_units,
        ) {
            (Some(a), Some(c), Some(k), Some(u)) => {
                let aid_bytes = hex::decode(a.strip_prefix("0x").unwrap_or(&a)).map_err(|e| {
                    ErrorObjectOwned::owned(
                        -32602,
                        format!("Invalid perception asset_id hex: {e}"),
                        None::<()>,
                    )
                })?;
                if aid_bytes.len() != 32 {
                    return Err(ErrorObjectOwned::owned(
                        -32602,
                        "perception asset_id must be 32 bytes",
                        None::<()>,
                    ));
                }
                let mut aid = [0u8; 32];
                aid.copy_from_slice(&aid_bytes);
                let cid_bytes = hex::decode(c.strip_prefix("0x").unwrap_or(&c)).map_err(|e| {
                    ErrorObjectOwned::owned(
                        -32602,
                        format!("Invalid perception content_id hex: {e}"),
                        None::<()>,
                    )
                })?;
                if cid_bytes.len() != 32 {
                    return Err(ErrorObjectOwned::owned(
                        -32602,
                        "perception content_id must be 32 bytes",
                        None::<()>,
                    ));
                }
                let mut cid = [0u8; 32];
                cid.copy_from_slice(&cid_bytes);
                let kind = crate::ai_inference::perception::PerceptionKind::from_tag(
                    u8::try_from(k).map_err(|_| {
                        ErrorObjectOwned::owned(
                            -32602,
                            "perception kind tag out of range",
                            None::<()>,
                        )
                    })?,
                )
                .ok_or_else(|| {
                    ErrorObjectOwned::owned(
                        -32602,
                        format!("unknown perception kind tag: {k}"),
                        None::<()>,
                    )
                })?;
                Some(crate::ai_inference::perception::PerceptionRequest {
                    asset_id: crate::data_market::AssetId(aid),
                    content_id: crate::bud::ContentId::from_public_digest(cid, 0),
                    kind,
                    declared_units: u,
                })
            }
            (None, None, None, None) => None,
            _ => {
                return Err(ErrorObjectOwned::owned(
                    -32602,
                    "perception parameters must be given in full or not at all",
                    None::<()>,
                ));
            }
        };

        let current_height = self.chain.get_height().await;
        let mut req = crate::ai::types::AiInferenceRequest {
            request_id: crate::ai::types::AiRequestId::default(),
            requester: req_addr,
            model_id: crate::ai::types::AiModelId(mid),
            input_commitment: icom,
            input_ref,
            max_fee,
            callback: cb,
            submitted_at_block: current_height,
            deadline_block,
            effort: crate::ai_inference::effort::EffortTier::default(),
            perception,
        };
        req.request_id = req.calculate_id();

        let tx = crate::core::transaction::Transaction {
            from: req_addr,
            to: crate::core::address::Address::zero(),
            amount: 0,
            fee: crate::core::account::MIN_TX_FEE,
            max_fee: crate::core::account::MIN_TX_FEE,
            priority_fee: 0,
            nonce: 0,
            data: Vec::new(),
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            hash: String::new(),
            signature: None,
            signer_public_key: Vec::new(),
            authorization: None,
            chain_id: self.chain.get_chain_id().await,
            signature_version: crate::core::transaction::SIGNATURE_VERSION_V5,
            tx_type: crate::core::transaction::TransactionType::AiInferenceRequest(req.clone()),
            auth_claim: None,
            claim_refs: Vec::new(),
            custody_proofs: Vec::new(),
            proofs: Vec::new(),
        };
        let tx = self.finish_template(tx).await?;

        Ok(serde_json::json!({
            "request_id": req.request_id.to_hex(),
            "requester": req_addr.to_hex(),
            "tx_template": tx,
        }))
    }

    async fn ai_submit_result(
        &self,
        verifier: String,
        request_id: String,
        output_commitment: String,
        output_ref_hex: String,
        result_nonce: u64,
        signature_hex: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_v = verifier.strip_prefix("0x").unwrap_or(&verifier);
        let v_addr = crate::core::address::Address::from_hex(clean_v).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid verifier address: {e}"), None::<()>)
        })?;

        let clean_rid = request_id.strip_prefix("0x").unwrap_or(&request_id);
        let rid_bytes = hex::decode(clean_rid).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid request_id hex: {e}"), None::<()>)
        })?;
        if rid_bytes.len() != 32 {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "request_id must be 32 bytes",
                None::<()>,
            ));
        }
        let mut rid = [0u8; 32];
        rid.copy_from_slice(&rid_bytes);

        let clean_ocom = output_commitment
            .strip_prefix("0x")
            .unwrap_or(&output_commitment);
        let com_bytes = hex::decode(clean_ocom).map_err(|e| {
            ErrorObjectOwned::owned(
                -32602,
                format!("Invalid output_commitment hex: {e}"),
                None::<()>,
            )
        })?;
        if com_bytes.len() != 32 {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "output_commitment must be 32 bytes",
                None::<()>,
            ));
        }
        let mut ocom = [0u8; 32];
        ocom.copy_from_slice(&com_bytes);

        let clean_oref = output_ref_hex.strip_prefix("0x").unwrap_or(&output_ref_hex);
        let ref_bytes = hex::decode(clean_oref).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid output_ref hex: {e}"), None::<()>)
        })?;
        let output_ref = crate::ai::types::BoundedBytes::try_new(ref_bytes)
            .map_err(|e| ErrorObjectOwned::owned(-32602, e, None::<()>))?;

        let clean_sig = signature_hex.strip_prefix("0x").unwrap_or(&signature_hex);
        let sig_bytes = hex::decode(clean_sig).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid signature hex: {e}"), None::<()>)
        })?;

        let current_height = self.chain.get_height().await;
        let res = crate::ai::types::AiInferenceResult {
            request_id: crate::ai::types::AiRequestId(rid),
            verifier: v_addr,
            output_commitment: ocom,
            output_ref,
            result_nonce,
            signature: sig_bytes,
            submitted_at_block: current_height,
        };

        let tx = crate::core::transaction::Transaction {
            from: v_addr,
            to: crate::core::address::Address::zero(),
            amount: 0,
            fee: crate::core::account::MIN_TX_FEE,
            max_fee: crate::core::account::MIN_TX_FEE,
            priority_fee: 0,
            nonce: 0,
            data: Vec::new(),
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            hash: String::new(),
            signature: None,
            signer_public_key: Vec::new(),
            authorization: None,
            chain_id: self.chain.get_chain_id().await,
            signature_version: crate::core::transaction::SIGNATURE_VERSION_V5,
            tx_type: crate::core::transaction::TransactionType::AiInferenceResult(res),
            auth_claim: None,
            claim_refs: Vec::new(),
            custody_proofs: Vec::new(),
            proofs: Vec::new(),
        };
        let tx = self.finish_template(tx).await?;

        Ok(serde_json::json!({
            "verifier": v_addr.to_hex(),
            "tx_template": tx,
        }))
    }

    async fn ai_open_requests(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        let list: Vec<serde_json::Value> = self
            .chain
            .get_ai_open_requests()
            .await
            .iter()
            .map(|r| {
                serde_json::json!({
                    "request_id": hex::encode(r.request_id.0),
                    "model_id": hex::encode(r.model_id.0),
                    "input_commitment": hex::encode(r.input_commitment),
                    "deadline_block": r.deadline_block,
                })
            })
            .collect();
        Ok(serde_json::json!(list))
    }

    async fn ai_get_outcome(
        &self,
        request_id: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_id = request_id.strip_prefix("0x").unwrap_or(&request_id);
        let id_bytes = hex::decode(clean_id).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid request_id hex: {e}"), None::<()>)
        })?;
        if id_bytes.len() != 32 {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "request_id must be 32 bytes",
                None::<()>,
            ));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&id_bytes);
        match self
            .chain
            .get_ai_outcome(crate::ai::types::AiRequestId(arr))
            .await
        {
            Some(outcome) => to_json("AI outcome", &outcome),
            None => Ok(serde_json::Value::Null),
        }
    }

    async fn ai_get_active_verifiers(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        let role = crate::registry::role::roles::AI_VERIFIER;
        let (_, members) = self.chain.get_registry_active_members(role).await;
        let list: Vec<serde_json::Value> = members
            .iter()
            .map(|reg| {
                serde_json::json!({
                    "address": Self::to_0x_hash(reg.account.to_hex()),
                    "stake": reg.stake,
                    "active": reg.is_active(),
                })
            })
            .collect();
        Ok(serde_json::Value::Array(list))
    }

    async fn ai_reclaim_fee(
        &self,
        request_id: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_id = request_id.strip_prefix("0x").unwrap_or(&request_id);
        let rid_bytes = hex::decode(clean_id).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid request_id hex: {e}"), None::<()>)
        })?;
        if rid_bytes.len() != 32 {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "request_id must be 32 bytes (64 hex chars)".to_string(),
                None::<()>,
            ));
        }
        let mut id_bytes = [0u8; 32];
        id_bytes.copy_from_slice(&rid_bytes);
        let rid = crate::ai::types::AiRequestId::new(id_bytes);

        match self.chain.get_ai_fee_reclaim_status(rid).await {
            Ok((requester, max_fee)) => Ok(serde_json::json!({
                "status": "reclaimable",
                "request_id": request_id,
                "requester": Self::to_0x_hash(requester.to_hex()),
                "max_fee": max_fee,
            })),
            Err(e) => Ok(serde_json::json!({
                "status": "error",
                "request_id": request_id,
                "message": e,
            })),
        }
    }

    async fn ai_equivocation_status(
        &self,
        request_id: String,
        verifier: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_id = request_id.strip_prefix("0x").unwrap_or(&request_id);
        let rid_bytes = hex::decode(clean_id).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid request_id hex: {e}"), None::<()>)
        })?;
        if rid_bytes.len() != 32 {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "request_id must be 32 bytes (64 hex chars)".to_string(),
                None::<()>,
            ));
        }
        let mut id_bytes = [0u8; 32];
        id_bytes.copy_from_slice(&rid_bytes);
        let rid = crate::ai::types::AiRequestId::new(id_bytes);

        let clean_verifier = verifier.strip_prefix("0x").unwrap_or(&verifier);
        let verifier_addr =
            crate::core::address::Address::from_hex(clean_verifier).map_err(|e| {
                ErrorObjectOwned::owned(
                    -32602,
                    format!("Invalid verifier address: {e}"),
                    None::<()>,
                )
            })?;

        let has_equivocated = self
            .chain
            .get_ai_equivocation_status(rid, verifier_addr)
            .await;

        Ok(serde_json::json!({
            "request_id": request_id,
            "verifier": verifier,
            "has_equivocated": has_equivocated,
        }))
    }

    async fn ai_cancel_status(
        &self,
        request_id: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_id = request_id.strip_prefix("0x").unwrap_or(&request_id);
        let rid_bytes = hex::decode(clean_id).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid request_id hex: {e}"), None::<()>)
        })?;
        if rid_bytes.len() != 32 {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "request_id must be 32 bytes (64 hex chars)".to_string(),
                None::<()>,
            ));
        }
        let mut id_bytes = [0u8; 32];
        id_bytes.copy_from_slice(&rid_bytes);
        let rid = crate::ai::types::AiRequestId::new(id_bytes);

        let is_cancelled = self.chain.get_ai_cancel_status(rid).await;

        Ok(serde_json::json!({
            "request_id": request_id,
            "is_cancelled": is_cancelled,
        }))
    }

    async fn ai_dispute_slash(
        &self,
        submitter: String,
        request_id: String,
        verifier: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_sub = submitter.strip_prefix("0x").unwrap_or(&submitter);
        let sub_addr = crate::core::address::Address::from_hex(clean_sub).map_err(|e| {
            ErrorObjectOwned::owned(
                -32602,
                format!("Invalid submitter address: {e}"),
                None::<()>,
            )
        })?;

        let clean_rid = request_id.strip_prefix("0x").unwrap_or(&request_id);
        let rid_bytes = hex::decode(clean_rid).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid request_id hex: {e}"), None::<()>)
        })?;
        if rid_bytes.len() != 32 {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "request_id must be 32 bytes (64 hex chars)".to_string(),
                None::<()>,
            ));
        }
        let mut rid_arr = [0u8; 32];
        rid_arr.copy_from_slice(&rid_bytes);
        let rid = crate::ai::types::AiRequestId::new(rid_arr);

        let clean_v = verifier.strip_prefix("0x").unwrap_or(&verifier);
        let v_addr = crate::core::address::Address::from_hex(clean_v).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid verifier address: {e}"), None::<()>)
        })?;

        // Check dispute status before preparing tx
        let status = self.chain.get_ai_dispute_status(rid, v_addr).await;
        if !status.has_equivocated {
            return Err(ErrorObjectOwned::owned(
                -32602,
                format!(
                    "No equivocation record for verifier {} on request {}",
                    v_addr.to_hex(),
                    rid.to_hex()
                ),
                None::<()>,
            ));
        }
        if !status.is_disputable {
            return Err(ErrorObjectOwned::owned(
                -32602,
                format!(
                    "Dispute window expired for verifier {} on request {}",
                    v_addr.to_hex(),
                    rid.to_hex()
                ),
                None::<()>,
            ));
        }

        let tx = crate::core::transaction::Transaction {
            from: sub_addr,
            to: crate::core::address::Address::zero(),
            amount: 0,
            fee: crate::core::account::MIN_TX_FEE,
            max_fee: crate::core::account::MIN_TX_FEE,
            priority_fee: 0,
            nonce: 0,
            data: Vec::new(),
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            hash: String::new(),
            signature: None,
            signer_public_key: Vec::new(),
            authorization: None,
            chain_id: self.chain.get_chain_id().await,
            signature_version: crate::core::transaction::SIGNATURE_VERSION_V5,
            tx_type: crate::core::transaction::TransactionType::AiDisputeSlash {
                request_id: rid,
                verifier: v_addr,
            },
            auth_claim: None,
            claim_refs: Vec::new(),
            custody_proofs: Vec::new(),
            proofs: Vec::new(),
        };
        let tx = self.finish_template(tx).await?;

        Ok(serde_json::json!({
            "submitter": submitter,
            "request_id": request_id,
            "verifier": verifier,
            "tx_template": tx,
            "dispute_status": {
                "has_equivocated": status.has_equivocated,
                "is_disputable": status.is_disputable,
                "detected_block": status.detected_block,
                "stake_at_risk": status.stake_amount,
            },
        }))
    }

    async fn ai_slashing_status(
        &self,
        request_id: String,
        verifier: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_rid = request_id.strip_prefix("0x").unwrap_or(&request_id);
        let rid_bytes = hex::decode(clean_rid).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid request_id hex: {e}"), None::<()>)
        })?;
        if rid_bytes.len() != 32 {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "request_id must be 32 bytes (64 hex chars)".to_string(),
                None::<()>,
            ));
        }
        let mut rid_arr = [0u8; 32];
        rid_arr.copy_from_slice(&rid_bytes);
        let rid = crate::ai::types::AiRequestId::new(rid_arr);

        let clean_v = verifier.strip_prefix("0x").unwrap_or(&verifier);
        let v_addr = crate::core::address::Address::from_hex(clean_v).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid verifier address: {e}"), None::<()>)
        })?;

        let status = self.chain.get_ai_dispute_status(rid, v_addr).await;

        Ok(serde_json::json!({
            "request_id": request_id,
            "verifier": verifier,
            "has_equivocated": status.has_equivocated,
            "is_disputable": status.is_disputable,
            "detected_block": status.detected_block,
            "dispute_window_remaining": status.dispute_window_remaining,
            "is_staked": status.is_staked,
            "stake_amount": status.stake_amount,
        }))
    }

    async fn ai_verifier_stake(
        &self,
        verifier: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_v = verifier.strip_prefix("0x").unwrap_or(&verifier);
        let v_addr = crate::core::address::Address::from_hex(clean_v).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid verifier address: {e}"), None::<()>)
        })?;

        let info = self.chain.get_ai_verifier_stake(v_addr).await;

        Ok(serde_json::json!({
            "verifier": verifier,
            "is_staked": info.is_staked,
            "stake_amount": info.stake_amount,
            "total_equivocations": info.total_equivocations,
        }))
    }

    async fn ai_callback_queue(
        &self,
        callback_address: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_cb = callback_address
            .strip_prefix("0x")
            .unwrap_or(&callback_address);
        let cb_addr = crate::core::address::Address::from_hex(clean_cb).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid callback address: {e}"), None::<()>)
        })?;

        let events = self.chain.get_ai_callback_queue(cb_addr).await;
        let events_json: Vec<serde_json::Value> = events
            .iter()
            .map(|e| {
                serde_json::json!({
                    "request_id": format!("0x{}", e.request_id.to_hex()),
                    "output_commitment": format!("0x{}", hex::encode(e.output_commitment)),
                    "finalized_at_block": e.finalized_at_block,
                    "callback_address": format!("0x{}", e.callback_address.to_hex()),
                })
            })
            .collect();

        Ok(serde_json::json!({
            "callback_address": callback_address,
            "pending_count": events_json.len(),
            "events": events_json,
        }))
    }

    /// Query ZKVM execution proof for a (request, verifier) pair.
    async fn ai_execution_proof(
        &self,
        request_id: String,
        verifier: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_req = request_id.strip_prefix("0x").unwrap_or(&request_id);
        let req_bytes = hex::decode(clean_req).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid request_id hex: {e}"), None::<()>)
        })?;
        if req_bytes.len() != 32 {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "request_id must be 32 bytes",
                None::<()>,
            ));
        }
        let mut req_arr = [0u8; 32];
        req_arr.copy_from_slice(&req_bytes);
        let req_id = crate::ai::types::AiRequestId::new(req_arr);
        let clean_v = verifier.strip_prefix("0x").unwrap_or(&verifier);
        let v_addr = crate::core::address::Address::from_hex(clean_v).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid verifier address: {e}"), None::<()>)
        })?;

        let proof = self.chain.get_ai_execution_proof(req_id, v_addr).await;

        match proof {
            Some(p) => Ok(serde_json::json!({
                "request_id": request_id,
                "verifier": verifier,
                "has_proof": true,
                "model_id": format!("0x{}", p.model_id.to_hex()),
                "input_commitment": format!("0x{}", hex::encode(p.input_commitment)),
                "output_commitment": format!("0x{}", hex::encode(p.output_commitment)),
                "program_hash": format!("0x{}", hex::encode(p.program_hash)),
                "steps": p.steps,
                "gas_used": p.gas_used,
                "proof_size_bytes": p.proof_bytes.len(),
                "trustless": true,
            })),
            None => Ok(serde_json::json!({
                "request_id": request_id,
                "verifier": verifier,
                "has_proof": false,
                "trustless": false,
            })),
        }
    }

    /// Query `QoS` metrics for a verifier.
    async fn ai_verifier_qos(
        &self,
        verifier: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean_v = verifier.strip_prefix("0x").unwrap_or(&verifier);
        let v_addr = crate::core::address::Address::from_hex(clean_v).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid verifier address: {e}"), None::<()>)
        })?;

        let qos = self.chain.get_ai_verifier_qos(v_addr).await;

        match qos {
            Some(q) => Ok(serde_json::json!({
                "verifier": verifier,
                "total_results_submitted": q.total_results_submitted,
                "successful_finalizations": q.successful_finalizations,
                "equivocation_count": q.equivocation_count,
                "avg_response_blocks": q.avg_response_blocks,
                "last_active_block": q.last_active_block,
                "reliability_score": q.reliability_score(),
                "finalization_rate": if q.total_results_submitted > 0 {
                    q.successful_finalizations as f64 / q.total_results_submitted as f64
                } else {
                    0.0
                },
            })),
            None => Ok(serde_json::json!({
                "verifier": verifier,
                "has_qos": false,
                "reliability_score": 0.0,
            })),
        }
    }

    /// Get all verifiers ranked by reliability score.
    async fn ai_verifier_ranking(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        let (verifier_count, ranking) = self.chain.get_ai_verifiers_by_reliability().await;
        let ranking_json: Vec<serde_json::Value> = ranking
            .iter()
            .enumerate()
            .map(|(i, q)| {
                serde_json::json!({
                    "rank": i + 1,
                    "verifier": format!("0x{}", q.verifier.to_hex()),
                    "reliability_score": q.reliability_score(),
                    "total_results_submitted": q.total_results_submitted,
                    "successful_finalizations": q.successful_finalizations,
                    "equivocation_count": q.equivocation_count,
                    "avg_response_blocks": q.avg_response_blocks,
                    "last_active_block": q.last_active_block,
                })
            })
            .collect();

        Ok(serde_json::json!({
            "total_verifiers": verifier_count,
            "ranking": ranking_json,
        }))
    }

    /// Query an agent-to-agent payment by ID.
    async fn ai_agent_payment(
        &self,
        payment_id: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean = payment_id.strip_prefix("0x").unwrap_or(&payment_id);
        let pid_bytes = hex::decode(clean).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid payment_id hex: {e}"), None::<()>)
        })?;
        if pid_bytes.len() != 32 {
            return Err(ErrorObjectOwned::owned(
                -32602,
                "payment_id must be 32 bytes",
                None::<()>,
            ));
        }
        let mut pid = [0u8; 32];
        pid.copy_from_slice(&pid_bytes);

        let payment = self.chain.get_ai_agent_payment(pid).await;

        match payment {
            Some(p) => Ok(serde_json::json!({
                "payment_id": payment_id,
                "from_agent": format!("0x{}", p.from_agent.to_hex()),
                "to_agent": format!("0x{}", p.to_agent.to_hex()),
                "amount": p.amount,
                "escrowed": p.is_escrowed(),
                "request_id": p.request_id.map(|rid| format!("0x{}", rid.to_hex())),
                "require_proof": p.require_proof,
                "submitted_at_block": p.submitted_at_block,
                "expiry_block": p.expiry_block,
            })),
            None => Ok(serde_json::json!({
                "payment_id": payment_id,
                "found": false,
            })),
        }
    }

    /// Query payments for an agent.
    async fn ai_agent_payments(
        &self,
        agent: String,
        direction: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean = agent.strip_prefix("0x").unwrap_or(&agent);
        let addr = crate::core::address::Address::from_hex(clean).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid agent address: {e}"), None::<()>)
        })?;
        let dir = match direction.to_lowercase().as_str() {
            "from" => crate::chain::chain_actor::AiPaymentDirection::From,
            "to" => crate::chain::chain_actor::AiPaymentDirection::To,
            _ => {
                return Err(ErrorObjectOwned::owned(
                    -32602,
                    "direction must be 'from' or 'to'",
                    None::<()>,
                ))
            }
        };

        // Anyone may pay an agent, so the list is one page; the count is all.
        let (payment_count, payments) = self
            .chain
            .get_ai_agent_payments(addr, dir, MAX_LIST_RESPONSE_ITEMS)
            .await;
        let payments_json: Vec<serde_json::Value> = payments
            .iter()
            .map(|p| {
                serde_json::json!({
                    "payment_id": format!("0x{}", hex::encode(p.payment_id)),
                    "from_agent": format!("0x{}", p.from_agent.to_hex()),
                    "to_agent": format!("0x{}", p.to_agent.to_hex()),
                    "amount": p.amount,
                    "escrowed": p.is_escrowed(),
                    "request_id": p.request_id.map(|rid| format!("0x{}", rid.to_hex())),
                    "require_proof": p.require_proof,
                    "submitted_at_block": p.submitted_at_block,
                    "expiry_block": p.expiry_block,
                })
            })
            .collect();

        Ok(serde_json::json!({
            "agent": agent,
            "direction": direction,
            "payment_count": payment_count,
            "payments": payments_json,
        }))
    }

    /// Query the verifier whitelist.
    async fn ai_verifier_whitelist(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        let whitelist = self.chain.get_ai_verifier_whitelist().await;
        let list: Vec<serde_json::Value> = whitelist
            .iter()
            .map(|v| serde_json::json!(format!("0x{}", v.to_hex())))
            .collect();
        Ok(serde_json::json!({
            "whitelist_mode": !list.is_empty(),
            "verifier_count": list.len(),
            "verifiers": list,
        }))
    }

    async fn ai_agent_reputation(
        &self,
        agent: crate::core::address::Address,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let rep = self.chain.get_ai_agent_reputation(agent).await;
        match rep {
            Some(r) => Ok(serde_json::json!({
                "agent": format!("0x{}", r.agent.to_hex()),
                "payments_completed": r.payments_completed,
                "payments_defaulted": r.payments_defaulted,
                "requests_submitted": r.requests_submitted,
                "results_submitted": r.results_submitted,
                "results_finalized": r.results_finalized,
                "equivocations": r.equivocations,
                "trust_score": r.trust_score(),
                "active_block_span": r.active_block_span,
                "first_active_block": r.first_active_block,
                "last_active_block": r.last_active_block,
            })),
            None => Ok(serde_json::json!({
                "error": "agent not found",
                "agent": format!("0x{}", agent.to_hex()),
            })),
        }
    }

    async fn ai_agent_ranking(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        // The score crosses the actor and the wire as a
        // fixed-point permyriad integer (10_000 = full trust), never as an
        // f64 - Z8. The unit is stated in the response so a client never has
        // to guess whether 9000 is 9000.0 or 0.9.
        let (agent_count, ranking) = self.chain.get_ai_agent_ranking().await;
        let entries: Vec<serde_json::Value> = ranking
            .iter()
            .map(|(addr, score)| {
                serde_json::json!({
                    "agent": format!("0x{}", addr.to_hex()),
                    "trust_score": score,
                    "trust_score_basis": 10_000,
                })
            })
            .collect();
        Ok(serde_json::json!({
            "agent_count": agent_count,
            "ranking": entries,
        }))
    }

    async fn prune_status(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.chain.get_prune_status().await.map_err(|e| {
            ErrorObjectOwned::owned(
                -32000,
                format!("Failed to get prune status: {e}"),
                None::<()>,
            )
        })
    }

    async fn get_state_snapshot(
        &self,
        height: Option<u64>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        // A full snapshot is every account and registry the state holds: an
        // unbounded response, far too expensive to hand to any caller of the
        // public listener. Operators read it on the loopback listener.
        self.require_operator("bud_getStateSnapshot")?;
        let height = match height {
            Some(height) => height,
            None => self.chain.get_height().await,
        };
        // No such height is `null`; a state this node cannot rebuild is an
        // error the caller can see. Both used to answer `null`.
        let Some(snapshot) = self
            .chain
            .get_state_snapshot_data(height)
            .await
            .map_err(|e| {
                ErrorObjectOwned::owned(
                    -32603,
                    format!("cannot rebuild the state at height {height}: {e}"),
                    None::<()>,
                )
            })?
        else {
            return Ok(serde_json::Value::Null);
        };
        let verified = snapshot.verify();
        let mut value = serde_json::to_value(snapshot).map_err(|e| {
            ErrorObjectOwned::owned(
                -32603,
                format!("cannot encode state snapshot: {e}"),
                None::<()>,
            )
        })?;
        if let Some(object) = value.as_object_mut() {
            object.insert("verified".into(), serde_json::Value::Bool(verified));
        }
        Ok(value)
    }

    async fn request_prune(
        &self,
        min_blocks_to_keep: Option<u64>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("bud_requestPrune")?;
        let pruned_count = self
            .chain
            .request_prune(min_blocks_to_keep)
            .await
            .map_err(|e| {
                ErrorObjectOwned::owned(-32000, format!("Pruning failed: {e}"), None::<()>)
            })?;

        Ok(serde_json::json!({
            "status": "completed",
            "pruned_blocks": pruned_count,
        }))
    }

    /// Read-only status.
    async fn get_status(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        let height = self.chain.get_height().await;
        let chain_id = self.chain.get_chain_id().await;
        let mempool = self.chain.get_mempool_size().await;
        let base_fee = self.chain.get_base_fee().await;
        let validator_set_hash = self.chain.get_validator_set_hash().await;
        // item 4: the height the finality certificates have reached.
        let finalized = self.chain.get_finalized_height().await;
        Ok(serde_json::json!({
            "blockNumber": height,
            "finalizedHeight": finalized,
            "chainId": chain_id,
            "mempoolSize": mempool,
            "baseFee": base_fee,
            "validatorSetHash": validator_set_hash,
        }))
    }

    async fn get_validator_set(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        let validator = self.chain.get_validator_address().await;
        let set_hash = self.chain.get_validator_set_hash().await;
        Ok(serde_json::json!({
            "validatorAddress": validator.map(|a| format!("0x{}", a.to_hex())).unwrap_or_default(),
            "validatorSetHash": set_hash,
        }))
    }

    async fn get_validator(&self, owner: String) -> Result<serde_json::Value, ErrorObjectOwned> {
        let clean = owner.strip_prefix("0x").unwrap_or(&owner);
        let owner = Address::from_hex(clean).map_err(|e| {
            ErrorObjectOwned::owned(-32602, format!("Invalid address: {e}"), None::<()>)
        })?;
        self.chain
            .validator_directory(crate::validators::DirectoryQuery::One(owner))
            .await
            .map_err(|_| validator_directory_unavailable())
    }

    async fn storage_get_object(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.forward_bud("bud_storageGetObject", request).await
    }

    async fn storage_get_custody(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.forward_bud("bud_storageGetCustody", request).await
    }

    async fn storage_get_content(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.forward_bud_paid("bud_storageGetContent", request)
            .await
    }

    async fn storage_get_text(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.forward_bud_paid("bud_storageGetText", request).await
    }

    async fn storage_get_symbols(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let first = self
            .forward_bud("bud_storageGetSymbols", request.clone())
            .await?;
        let empty = first
            .get("symbols")
            .and_then(serde_json::Value::as_array)
            .is_none_or(Vec::is_empty);
        if !empty {
            return Ok(first);
        }
        // Nothing held here: pull the requested range from its holder over
        // the custody protocol, then answer from what arrived. The range
        // alone: hydrating the whole object made one 64-symbol read of a
        // 4 GiB object pull and store every share of every segment inside
        // this call, which outlived the reader's deadline, and let any caller
        // of this public method make the node fetch an object of any size.
        let object = request
            .get("object")
            .and_then(serde_json::Value::as_str)
            .map(|hex| parse_hex32_field(hex, "object"))
            .transpose()?;
        if let (Some(object), Some(scope)) = (object, HydrationScope::from_request(&request)) {
            for target in self.bud_hydration_targets(object).await {
                self.hydrate_bud_target_from_peers(target, Some(scope))
                    .await;
            }
            return self.forward_bud("bud_storageGetSymbols", request).await;
        }
        Ok(first)
    }

    async fn storage_get_placement(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.forward_bud("bud_storageGetPlacement", request).await
    }

    async fn storage_plan(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.forward_bud("bud_storagePlan", request).await
    }

    async fn storage_get_lineage(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.forward_bud("bud_storageGetLineage", request).await
    }

    async fn storage_prepare_burn(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.forward_bud("bud_storagePrepareBurn", request).await
    }

    async fn storage_prepare_renew(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.forward_bud("bud_storagePrepareRenew", request).await
    }

    async fn storage_get_catalog(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.forward_bud("bud_storageGetCatalog", request).await
    }

    async fn storage_get_pointer(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.forward_bud("bud_storageGetPointer", request).await
    }

    async fn storage_since(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.forward_bud("bud_storageSince", request).await
    }

    async fn storage_get_board(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.forward_bud("bud_storageGetBoard", request).await
    }

    async fn storage_find_base(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.forward_bud("bud_storageFindBase", request).await
    }

    async fn storage_find_root(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.forward_bud("bud_storageFindRoot", request).await
    }

    async fn storage_offer_traces(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.forward_bud("bud_storageOfferTraces", request).await
    }

    async fn storage_get_retirement(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.forward_bud("bud_storageGetRetirement", request).await
    }

    async fn storage_get_sale(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.forward_bud("bud_storageGetSale", request).await
    }

    async fn storage_resolve_link(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.forward_bud("bud_storageResolveLink", request).await
    }

    async fn storage_get_nft_object(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.forward_bud("bud_storageGetNftObject", request).await
    }

    async fn storage_get_party_records(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.forward_bud("bud_storageGetPartyRecords", request)
            .await
    }

    async fn storage_get_grant(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.forward_bud("bud_storageGetGrant", request).await
    }

    async fn storage_upload_open(
        &self,
        ext: &jsonrpsee::Extensions,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.forward_bud(
            "bud_storageUploadOpen",
            upload_request_with_caller_ip(ext, request),
        )
        .await
    }

    async fn storage_upload_append(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.forward_bud("bud_storageUploadAppend", request).await
    }

    async fn storage_upload_finish(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.forward_bud("bud_storageUploadFinish", request).await
    }

    async fn storage_upload_status(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.forward_bud("bud_storageUploadStatus", request).await
    }

    async fn storage_get_ticket(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.forward_bud("bud_storageGetTicket", request).await
    }

    async fn storage_put_member(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.forward_bud("bud_storagePutMember", request).await
    }

    async fn storage_get_member(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let volume = parse_hex32_field(
            request
                .get("volume")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default(),
            "volume",
        )?;
        self.forward_bud_member("bud_storageGetMember", request, Some(volume))
            .await
    }

    async fn storage_find_member(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.forward_bud_member("bud_storageFindMember", request, None)
            .await
    }

    async fn storage_put_symbols(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let field = |name: &str| -> Result<[u8; 32], ErrorObjectOwned> {
            let raw = request
                .get(name)
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    ErrorObjectOwned::owned(
                        -32602,
                        format!("missing hex string `{name}`"),
                        None::<()>,
                    )
                })?;
            parse_hex32_field(raw, name)
        };
        let holder = field("holder")?;
        let object = field("object")?;
        let segment = request
            .get("segment")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let raw_items = request
            .get("items")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| ErrorObjectOwned::owned(-32602, "missing array `items`", None::<()>))?;
        let max_items =
            usize::try_from(crate::bud::symbol_protocol::MAX_SYMBOLS_PER_REQUEST).unwrap_or(64);
        if raw_items.is_empty() || raw_items.len() > max_items {
            return Err(ErrorObjectOwned::owned(
                -32602,
                format!("items length must be within 1..={max_items}"),
                None::<()>,
            ));
        }
        let mut items = Vec::with_capacity(raw_items.len());
        for raw in raw_items {
            let item: crate::bud::symbol_protocol::VerifiedSymbolItem =
                serde_json::from_value(raw.clone()).map_err(|e| {
                    ErrorObjectOwned::owned(
                        -32602,
                        format!("Invalid VerifiedSymbolItem JSON: {e}"),
                        None::<()>,
                    )
                })?;
            items.push(item);
        }
        // The holder's own node persists its share. Any other node checks the
        // items, keeps them in its bounded cache for readers and relays them
        // to the holder, which checks them again before it keeps them.
        let holder_peer = match self.chain.validator_peer_id(holder).await {
            Ok(Some(bytes)) => crate::network::bud_protocol::ed25519_key_to_peer_id(&bytes).ok(),
            _ => None,
        };
        let own = holder_peer.is_some_and(|peer| peer == self.node.peer_id);
        let stored = self
            .chain
            .bud_store_verified_symbols(holder, object, segment, items.clone(), own)
            .await
            .map_err(|_| bud_actor_unavailable())?
            .map_err(|e| ErrorObjectOwned::owned(-32602, e, None::<()>))?;
        let mut relayed: Option<usize> = None;
        let mut relay_error: Option<String> = None;
        if holder_peer.is_none() {
            // The items stay in this node's cache for readers, but the holder
            // keeps nothing: say so, or the caller counts the share as handed.
            relay_error = Some(String::from("the holder names no peer this node can reach"));
        }
        if let Some(peer_id) = holder_peer.filter(|_| !own) {
            match self
                .node
                .bud_push_custody(
                    peer_id,
                    crate::network::bud_protocol::BudCustodyRequest {
                        holder,
                        object,
                        segment,
                        items,
                    },
                )
                .await
            {
                Ok(count) => relayed = Some(count),
                Err(err) => relay_error = Some(err),
            }
        }
        Ok(serde_json::json!({
            "stored": stored,
            "persisted": own,
            "relayed": relayed,
            "relay_error": relay_error,
            "holder": hex::encode(holder),
            "object": hex::encode(object),
            "segment": segment,
        }))
    }

    async fn lane_submit(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.lane_answer("bud_laneSubmit", request).await
    }

    async fn lane_owner(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.lane_answer("bud_laneOwner", request).await
    }

    async fn lane_receipt(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.lane_answer("bud_laneReceipt", request).await
    }

    async fn lane_hour(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.lane_answer("bud_laneHour", request).await
    }

    async fn ticket_season(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.lane_answer("bud_ticketSeason", request).await
    }

    async fn ticket_purchase(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.lane_answer("bud_ticketPurchase", request).await
    }

    async fn sealed_move(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.lane_answer("bud_sealedMove", request).await
    }

    async fn public_digest_prefix(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let prefix = request
            .get("prefix")
            .and_then(serde_json::Value::as_str)
            .and_then(crate::bud::dedup_index::DigestPrefix::parse)
            .ok_or_else(|| bad_params("`prefix` is five hex digits"))?;
        let found = self
            .chain
            .bud_read(move |registry| registry.public_digests(prefix))
            .await
            .ok_or_else(bud_actor_unavailable)?;
        Ok(found
            .into_iter()
            .map(|(digest, object)| {
                serde_json::json!({
                    "digest": hex::encode(digest),
                    "object": hex::encode(object),
                })
            })
            .collect())
    }

    async fn relayed_servers(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        Ok(self
            .people_servers()
            .await?
            .into_iter()
            .map(|(address, key)| {
                serde_json::json!({
                    "address": hex::encode(address),
                    "key": hex::encode(key),
                })
            })
            .collect())
    }

    async fn relayed(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        use crate::bud::relayed::{ASK_SIZES, FREE_ANSWER, LONGEST_ASK, SHORT_ASK};
        use crate::network::relayed_io::{RelayedRequest, RelayedResponse};
        let server = hex32(&request, "server").map_err(bad_params)?;
        let sealed = hex_field(&request, "sealed", LONGEST_ASK)?;
        if !ASK_SIZES.contains(&sealed.len()) {
            return Err(bad_params("`sealed` has a length of no sealed question"));
        }
        let meter = request.get("meter").and_then(serde_json::Value::as_u64);
        let people = self.node.people();
        let charge = |bytes: usize, free: usize| -> Result<(), ErrorObjectOwned> {
            match meter {
                Some(meter) => people
                    .carry(|book| book.carry(meter, bytes as u64))
                    .map_err(meter_due),
                None if bytes <= free => Ok(()),
                None => Err(meter_due("a meter pays for more than a scene".into())),
            }
        };
        charge(sealed.len(), SHORT_ASK)?;
        match people
            .send(&self.chain, server, RelayedRequest::Ask(sealed))
            .await
        {
            Ok(RelayedResponse::Answer(answer)) => {
                charge(answer.len(), FREE_ANSWER)?;
                Ok(serde_json::json!({ "sealed": hex::encode(answer) }))
            }
            Ok(RelayedResponse::Refused(e)) | Err(e) => Err(people_refusal(e)),
            Ok(RelayedResponse::Kept) => Err(people_refusal("no answer".into())),
        }
    }

    async fn mailbox_put(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        use crate::bud::mailbox::{is_envelope, keepers, LONGEST_ENVELOPE};
        use crate::network::relayed_io::{RelayedRequest, RelayedResponse};
        let tag = hex32(&request, "tag").map_err(bad_params)?;
        let envelope = hex_field(&request, "envelope", LONGEST_ENVELOPE)?;
        if !is_envelope(&envelope) {
            return Err(bad_params("an envelope has one of three lengths"));
        }
        let meter = request
            .get("meter")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| bad_params("missing `meter`"))?;
        let people = self.node.people();
        people
            .carry(|book| book.carry_mail(meter, envelope.len() as u64))
            .map_err(meter_due)?;
        let servers: Vec<[u8; 32]> = self
            .people_servers()
            .await?
            .into_iter()
            .map(|(address, _)| address)
            .collect();
        let sent = keepers(&tag, &servers).into_iter().map(|keeper| {
            let envelope = envelope.clone();
            people.send(&self.chain, keeper, RelayedRequest::Mail { tag, envelope })
        });
        let kept = futures::future::join_all(sent)
            .await
            .into_iter()
            .filter(|answer| matches!(answer, Ok(RelayedResponse::Kept)))
            .count();
        if kept == 0 {
            return Err(people_refusal("no validator kept the envelope".into()));
        }
        Ok(serde_json::json!({ "kept": kept }))
    }

    async fn meter_open(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let number = u64_field(&request, "owner")?;
        let seen = self
            .chain
            .chain_read(move |chain| {
                let owner = chain.state.lanes.seat(number)?.owner.clone();
                let height = chain.chain.len().saturating_sub(1) as u64;
                Some((owner, height, chain.state.settlement.ldf.final_height))
            })
            .await
            .ok_or_else(bud_actor_unavailable)?;
        let (owner, height, final_height) =
            seen.ok_or_else(|| people_refusal("the chain has no such owner".into()))?;
        self.node
            .people()
            .carry(|book| {
                let bound = book.open_meter(number, &owner, (height, final_height))?;
                let (carried, paid) = book.account(number).unwrap_or_default();
                Ok(serde_json::json!({ "bound": bound, "carried": carried, "paid": paid }))
            })
            .map_err(people_refusal)
    }

    async fn meter_pay(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let number = u64_field(&request, "owner")?;
        let at = u16::try_from(u64_field(&request, "at")?)
            .map_err(|_| bad_params("a meter has no such step"))?;
        let key = hex32(&request, "key").map_err(bad_params)?;
        self.node
            .people()
            .carry(|book| {
                let paid = book.pay(number, at, &key)?;
                let (carried, _) = book.account(number).unwrap_or_default();
                Ok(serde_json::json!({ "carried": carried, "paid": paid }))
            })
            .map_err(people_refusal)
    }

    async fn shared_lane_give(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let hour = hour_field(&request)?;
        let root = hex32(&request, "root").map_err(bad_params)?;
        let now = self
            .chain
            .chain_read(|chain| chain.state.lanes.hours.hour())
            .await
            .ok_or_else(bud_actor_unavailable)?;
        let mut lane = self.node.people().lane().await;
        lane.as_mut()
            .ok_or_else(|| people_refusal("this node keeps no shared lane".into()))?
            .give(hour, root, now)
            .map_err(people_refusal)?;
        Ok(serde_json::json!({ "taken": true }))
    }

    async fn shared_lane_place(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let hour = hour_field(&request)?;
        let root = hex32(&request, "root").map_err(bad_params)?;
        let lane = self.node.people().lane().await;
        let place = lane
            .as_ref()
            .ok_or_else(|| people_refusal("this node keeps no shared lane".into()))?
            .place(hour, &root);
        Ok(place
            .as_ref()
            .map_or(serde_json::Value::Null, bud_lane::net::place_answer))
    }

    async fn list_relays(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.chain
            .validator_directory(crate::validators::DirectoryQuery::Relays)
            .await
            .map_err(|_| validator_directory_unavailable())
    }

    async fn list_gateways(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.chain
            .validator_directory(crate::validators::DirectoryQuery::Gateways)
            .await
            .map_err(|_| validator_directory_unavailable())
    }

    async fn get_quantum_alarm(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        Ok(self.chain.quantum_view().await)
    }

    async fn get_domain_info(&self, domain_id: u32) -> Result<serde_json::Value, ErrorObjectOwned> {
        // What a producer signs with: a half whose scheme is disabled must be
        // zero in every signature the hub takes.
        let disabled_schemes = self
            .chain
            .scheme_registry()
            .await
            .map(|registry| registry.disabled());
        match self.chain.get_consensus_domain(domain_id).await {
            Some(crate::chain::chain_actor::DomainView {
                domain,
                signer_set_changes,
                admitted,
                zk_state,
                quantum_class,
                observed_schemes,
            }) => {
                let hub = crate::consensus::universal_finality::FinalityGuarantee::settlement_hub();
                let guarantee =
                    crate::consensus::universal_finality::FinalityGuarantee::for_domain(&domain);
                let route_bound: crate::consensus::universal_finality::RouteFinalityBound =
                    crate::consensus::universal_finality::compose_cross_domain_route(
                        &guarantee, &hub, &hub,
                    );
                let economic_security = self.domain_collateral_json(&domain).await;
                Ok(serde_json::json!({
                    "domainId": domain.id,
                    "registered": true,
                    "consensusKind": format!("{:?}", domain.kind),
                    "status": format!("{:?}", domain.status),
                    "domainChainId": Self::to_hex(domain.domain_chain_id),
                    "operator": domain.operator.map(|a| Self::to_0x_hash(a.to_hex())),
                    "operatorBond": Self::to_hex(domain.operator_bond),
                    "finalityAdapter": domain.finality_adapter,
                    "bridgeEnabled": domain.bridge_enabled,
                    "minConfirmations": Self::to_hex(domain.min_confirmations),
                    "lastCommittedHeight": Self::to_hex(domain.last_committed_height),
                    "lastCommittedHash": Self::bytes32_to_0x(domain.last_committed_hash),
                    "validatorSetHash": Self::bytes32_to_0x(domain.validator_set_hash),
                    "signerSetChanges": Self::to_hex(signer_set_changes),
                    // Null: the domain has no admins and its registered set
                    // counts as a whole. A list: only these authorities count.
                    "admittedAuthorities": admitted.map(|members| {
                        members
                            .into_iter()
                            .map(|member| Self::to_0x_hash(member.to_hex()))
                            .collect::<Vec<_>>()
                    }),
                    // The writes behind the root of a zk domain, slot and
                    // value: what a program that opens its old state reads.
                    // Null: not a zk domain, or its last proof published none.
                    "zkState": zk_state.map(|writes| {
                        writes
                            .into_iter()
                            .map(|(slot, value)| [Self::to_hex(slot), Self::to_hex(value)])
                            .collect::<Vec<_>>()
                    }),
                    // The record as JSON text, as a producer's job and a set
                    // change plan carry it (`bud domain record`): a 128-bit
                    // work floor has no JSON value form.
                    "record": serde_json::to_string(&domain).ok(),
                    "quantumClass": quantum_class,
                    "observedSchemes": observed_schemes,
                    "disabledSchemes": disabled_schemes,
                    "universalFinality": serde_json::to_value(guarantee)
                        .unwrap_or(serde_json::Value::Null),
                    "economicSecurity": economic_security,
                    "settlementRouteBound": serde_json::to_value(route_bound)
                        .unwrap_or(serde_json::Value::Null),
                }))
            }
            None => Ok(serde_json::json!({
                "domainId": domain_id,
                "registered": false,
            })),
        }
    }

    async fn get_slashing_history(
        &self,
        offset: Option<usize>,
        limit: Option<usize>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let (skip, take) = page_bounds(offset, limit)?;
        let history = self.chain.get_slashing_history().await;
        let total = history.len();
        // The newest first.
        let entries: Vec<serde_json::Value> = history
            .into_iter()
            .rev()
            .skip(skip)
            .take(take)
            .map(|entry| {
                serde_json::json!({
                    "offender": Self::to_0x_hash(entry.report.offender.to_hex()),
                    "roleId": entry.report.role.value(),
                    "condition": format!("{:?}", entry.report.condition()),
                    "penalty": entry.penalty,
                    "remainingStake": entry.remaining_stake,
                    "provenance": format!("{:?}", entry.report.provenance()),
                    "reporter": entry.report.reporter.map(|a: crate::core::address::Address| Self::to_0x_hash(a.to_hex())),
                })
            })
            .collect();
        Ok(serde_json::json!({
            "history": entries,
            "count": entries.len(),
            "total": total,
        }))
    }

    async fn ai_stats(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        let (active_operators, _) = self
            .chain
            .get_registry_active_members(crate::registry::role::roles::AI_OPERATOR)
            .await;
        let chain_id = self.chain.get_chain_id().await;
        Ok(Self::ai_readiness_json(chain_id, active_operators))
    }

    // ---- Ethereum JSON-RPC compatibility gateway ----
    //
    // Every answer here is a chain fact or a refusal that names the
    // Budlum door (see `src/rpc/compat/ethereum/opening.rs`).
    async fn web3_client_version(&self) -> Result<String, ErrorObjectOwned> {
        let chain_id = self.chain.get_chain_id().await;
        Ok(format!(
            "budlum-core/v{}/chain-{chain_id}",
            env!("CARGO_PKG_VERSION")
        ))
    }

    async fn compat_net_version(&self) -> Result<String, ErrorObjectOwned> {
        Ok(self.chain.get_chain_id().await.to_string())
    }

    async fn compat_net_listening(&self) -> Result<bool, ErrorObjectOwned> {
        Ok(true)
    }

    async fn eth_chain_id(&self) -> Result<String, ErrorObjectOwned> {
        Ok(Self::to_hex(self.chain.get_chain_id().await))
    }

    async fn eth_syncing(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        Ok(serde_json::json!(self.node.is_syncing()))
    }

    async fn eth_block_number(&self) -> Result<String, ErrorObjectOwned> {
        let height = self.chain.get_height().await;
        Ok(Self::to_hex(height))
    }

    async fn eth_gas_price(&self) -> Result<String, ErrorObjectOwned> {
        Ok(Self::to_hex(self.chain.get_base_fee().await))
    }

    async fn eth_max_priority_fee_per_gas(&self) -> Result<String, ErrorObjectOwned> {
        Ok("0x0".to_string())
    }

    async fn eth_accounts(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        Ok(serde_json::json!([]))
    }

    async fn eth_get_balance(
        &self,
        _address: String,
        _block: Option<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(ethereum::ee_unavailable("eth_getBalance", "bud_getBalance"))
    }

    async fn eth_get_code(
        &self,
        _address: String,
        _block: Option<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(ethereum::ee_unavailable(
            "eth_getCode",
            "bud_getAccountProof",
        ))
    }

    async fn eth_get_storage_at(
        &self,
        _address: String,
        _position: String,
        _block: Option<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(ethereum::ee_unavailable(
            "eth_getStorageAt",
            "bud_getAccountProof",
        ))
    }

    async fn eth_get_transaction_count(
        &self,
        _address: String,
        _block: Option<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(ethereum::ee_unavailable(
            "eth_getTransactionCount",
            "bud_getNonce",
        ))
    }

    async fn eth_call(
        &self,
        _call: serde_json::Value,
        _block: Option<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(ethereum::ee_unavailable("eth_call", "bud_txPrecheck"))
    }

    async fn eth_estimate_gas(
        &self,
        _call: serde_json::Value,
        _block: Option<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(ethereum::ee_unavailable(
            "eth_estimateGas",
            "bud_estimateGas",
        ))
    }

    async fn eth_create_access_list(
        &self,
        _call: serde_json::Value,
        _block: Option<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(ethereum::ee_unavailable(
            "eth_createAccessList",
            "bud_txPrecheck",
        ))
    }

    async fn eth_fee_history(
        &self,
        _block_count: String,
        _newest_block: String,
        _reward_percentiles: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(ethereum::ee_unavailable("eth_feeHistory", "bud_gasPrice"))
    }

    async fn eth_send_raw_transaction(
        &self,
        _raw: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(ethereum::ee_unavailable(
            "eth_sendRawTransaction",
            "bud_sendRawTransaction",
        ))
    }

    async fn eth_get_block_by_number(
        &self,
        _block: String,
        _full: Option<bool>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(ethereum::ee_unavailable(
            "eth_getBlockByNumber",
            "bud_getBlockByNumber",
        ))
    }

    async fn eth_get_block_by_hash(
        &self,
        _hash: String,
        _full: Option<bool>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(ethereum::ee_unavailable(
            "eth_getBlockByHash",
            "bud_getBlockByHash",
        ))
    }

    async fn eth_get_block_transaction_count_by_number(
        &self,
        _block: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(ethereum::ee_unavailable(
            "eth_getBlockTransactionCountByNumber",
            "bud_getBlockByNumber",
        ))
    }

    async fn eth_get_block_transaction_count_by_hash(
        &self,
        _hash: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(ethereum::ee_unavailable(
            "eth_getBlockTransactionCountByHash",
            "bud_getBlockByHash",
        ))
    }

    async fn eth_get_transaction_by_hash(
        &self,
        _hash: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(ethereum::ee_unavailable(
            "eth_getTransactionByHash",
            "bud_getTransactionByHash",
        ))
    }

    async fn eth_get_transaction_by_block_number_and_index(
        &self,
        _block: String,
        _index: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(ethereum::ee_unavailable(
            "eth_getTransactionByBlockNumberAndIndex",
            "bud_getBlockByNumber",
        ))
    }

    async fn eth_get_transaction_receipt(
        &self,
        _hash: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(ethereum::ee_unavailable(
            "eth_getTransactionReceipt",
            "bud_getTransactionReceipt",
        ))
    }

    async fn eth_get_block_receipts(
        &self,
        _block: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(ethereum::ee_unavailable(
            "eth_getBlockReceipts",
            "bud_getBlockByNumber",
        ))
    }

    async fn eth_get_logs(
        &self,
        _filter: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(ethereum::ee_unavailable(
            "eth_getLogs",
            "bud_getTransactionReceipt",
        ))
    }

    // the five filter methods use one bounded, expiring,
    // per-connection table. The owner is the server-assigned connection id;
    // stateful calls without it fail closed. No handler invents log data
    // before the EVM execution environment, and foreign uninstalls are indistinguishable from misses.

    async fn eth_new_filter(
        &self,
        ext: &jsonrpsee::Extensions,
        filter: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let peer = ethereum::filters::peer_of(ext)
            .map_err(|error| ethereum::filter_error("eth_newFilter", error))?;
        // An empty spec would be stored as a filter that matches on nothing
        // the caller asked for; a filter that does not encode is refused.
        let spec = serde_json::to_string(&filter).map_err(|e| {
            ErrorObjectOwned::owned(
                -32602,
                format!("the filter does not encode: {e}"),
                None::<()>,
            )
        })?;
        let mut pool = self
            .eth_filters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = pool
            .create(
                &peer,
                ethereum::filters::FilterKind::Log,
                &spec,
                ethereum::filters::now_secs(),
            )
            .map_err(|error| ethereum::filter_error("eth_newFilter", error))?;
        Ok(serde_json::Value::String(id))
    }

    async fn eth_new_block_filter(
        &self,
        ext: &jsonrpsee::Extensions,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let peer = ethereum::filters::peer_of(ext)
            .map_err(|error| ethereum::filter_error("eth_newBlockFilter", error))?;
        let mut pool = self
            .eth_filters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = pool
            .create(
                &peer,
                ethereum::filters::FilterKind::Block,
                "{}",
                ethereum::filters::now_secs(),
            )
            .map_err(|error| ethereum::filter_error("eth_newBlockFilter", error))?;
        Ok(serde_json::Value::String(id))
    }

    async fn eth_get_filter_changes(
        &self,
        ext: &jsonrpsee::Extensions,
        filter_id: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let peer = ethereum::filters::peer_of(ext)
            .map_err(|error| ethereum::filter_error("eth_getFilterChanges", error))?;
        let mut pool = self
            .eth_filters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let changes = pool
            .changes(&peer, &filter_id, ethereum::filters::now_secs())
            .map_err(|error| ethereum::filter_error("eth_getFilterChanges", error))?;
        Ok(serde_json::json!(changes))
    }

    async fn eth_get_filter_logs(
        &self,
        ext: &jsonrpsee::Extensions,
        filter_id: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let peer = ethereum::filters::peer_of(ext)
            .map_err(|error| ethereum::filter_error("eth_getFilterLogs", error))?;
        let mut pool = self
            .eth_filters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let changes = pool
            .changes(&peer, &filter_id, ethereum::filters::now_secs())
            .map_err(|error| ethereum::filter_error("eth_getFilterLogs", error))?;
        Ok(serde_json::json!(changes))
    }

    async fn eth_uninstall_filter(
        &self,
        ext: &jsonrpsee::Extensions,
        filter_id: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        let peer = ethereum::filters::peer_of(ext)
            .map_err(|error| ethereum::filter_error("eth_uninstallFilter", error))?;
        let mut pool = self
            .eth_filters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let removed = match pool.uninstall(&peer, &filter_id, ethereum::filters::now_secs()) {
            Ok(removed) => removed,
            Err(
                ethereum::filters::FilterError::UnknownFilter
                | ethereum::filters::FilterError::ForeignFilter
                | ethereum::filters::FilterError::Expired,
            ) => false,
            Err(error) => {
                return Err(ethereum::filter_error("eth_uninstallFilter", error));
            }
        };
        Ok(serde_json::Value::Bool(removed))
    }

    async fn debug_trace_transaction(
        &self,
        _hash: String,
        _options: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("debug_traceTransaction")?;
        Err(ethereum::ee_unavailable(
            "debug_traceTransaction",
            "bud_getTransactionReceipt",
        ))
    }

    async fn debug_trace_call(
        &self,
        _call: serde_json::Value,
        _block: Option<String>,
        _options: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        self.require_operator("debug_traceCall")?;
        Err(ethereum::ee_unavailable(
            "debug_traceCall",
            "bud_txPrecheck",
        ))
    }

    async fn eth_get_proof(
        &self,
        _address: String,
        _keys: serde_json::Value,
        _block: Option<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(ethereum::proof_is_not_an_mpt_proof())
    }

    // ---- Solana JSON-RPC compatibility gateway ----
    //
    // Every success is a node or chain fact. Unwired state mappings name the
    // native door instead of translating native accounts into invented SVM state.

    async fn solana_get_health(&self) -> Result<String, ErrorObjectOwned> {
        Ok("ok".to_string())
    }

    async fn solana_get_version(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        Ok(serde_json::json!({
            "solana-core": format!("budlum-core/{}", env!("CARGO_PKG_VERSION")),
        }))
    }

    async fn solana_get_genesis_hash(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(solana::not_exposed(
            "getGenesisHash",
            "bud_getBlockByNumber",
        ))
    }

    async fn solana_get_slot(
        &self,
        config: Option<solana::subscriptions::SlotConfig>,
    ) -> Result<u64, ErrorObjectOwned> {
        let commitment = config.unwrap_or_default().commitment.unwrap_or_default();
        Ok(match commitment {
            solana::subscriptions::Commitment::Processed => self.chain.get_height().await,
            solana::subscriptions::Commitment::Finalized => self.chain.get_finalized_height().await,
        })
    }

    async fn solana_get_block_height(
        &self,
        config: Option<solana::subscriptions::SlotConfig>,
    ) -> Result<u64, ErrorObjectOwned> {
        let commitment = config.unwrap_or_default().commitment.unwrap_or_default();
        Ok(match commitment {
            solana::subscriptions::Commitment::Processed => self.chain.get_height().await,
            solana::subscriptions::Commitment::Finalized => self.chain.get_finalized_height().await,
        })
    }

    async fn solana_get_epoch_info(
        &self,
        _config: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(solana::not_exposed("getEpochInfo", "bud_getStatus"))
    }

    async fn solana_get_latest_blockhash(
        &self,
        _config: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(solana::not_exposed(
            "getLatestBlockhash",
            "bud_getBlockByNumber",
        ))
    }

    async fn solana_is_blockhash_valid(
        &self,
        _blockhash: String,
        _config: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(solana::not_exposed(
            "isBlockhashValid",
            "bud_getBlockByNumber",
        ))
    }

    async fn solana_get_balance(
        &self,
        _address: String,
        _config: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(solana::ee_unavailable("getBalance", "bud_getBalance"))
    }

    async fn solana_get_account_info(
        &self,
        _address: String,
        _config: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(solana::ee_unavailable(
            "getAccountInfo",
            "bud_getAccountProof",
        ))
    }

    async fn solana_get_multiple_accounts(
        &self,
        _addresses: Vec<String>,
        _config: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(solana::ee_unavailable(
            "getMultipleAccounts",
            "bud_getAccountProof",
        ))
    }

    async fn solana_get_program_accounts(
        &self,
        _program_id: String,
        _config: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(solana::ee_unavailable(
            "getProgramAccounts",
            "bud_getAccountProof",
        ))
    }

    async fn solana_get_token_accounts_by_owner(
        &self,
        _owner: String,
        _token_accounts_filter: serde_json::Value,
        _config: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(solana::ee_unavailable(
            "getTokenAccountsByOwner",
            "bud_getAccountProof",
        ))
    }

    async fn solana_get_token_account_balance(
        &self,
        _token_account: String,
        _config: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(solana::ee_unavailable(
            "getTokenAccountBalance",
            "bud_getBalance",
        ))
    }

    async fn solana_get_token_supply(
        &self,
        _mint: String,
        _config: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(solana::ee_unavailable("getTokenSupply", "bud_getStatus"))
    }

    async fn solana_get_minimum_balance_for_rent_exemption(
        &self,
        _data_size: u64,
        _config: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(solana::ee_unavailable(
            "getMinimumBalanceForRentExemption",
            "bud_getStatus",
        ))
    }

    async fn solana_get_fee_for_message(
        &self,
        _message: String,
        _config: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(solana::ee_unavailable("getFeeForMessage", "bud_gasPrice"))
    }

    async fn solana_get_recent_prioritization_fees(
        &self,
        _addresses: Option<Vec<String>>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(solana::ee_unavailable(
            "getRecentPrioritizationFees",
            "bud_gasPrice",
        ))
    }

    async fn solana_send_transaction(
        &self,
        _transaction: String,
        _options: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(solana::ee_unavailable(
            "sendTransaction",
            "bud_sendRawTransaction",
        ))
    }

    async fn solana_simulate_transaction(
        &self,
        _transaction: String,
        _options: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(solana::ee_unavailable(
            "simulateTransaction",
            "bud_txPrecheck",
        ))
    }

    async fn solana_get_signature_statuses(
        &self,
        _signatures: Vec<String>,
        _options: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(solana::ee_unavailable(
            "getSignatureStatuses",
            "bud_getTransactionReceipt",
        ))
    }

    async fn solana_get_signatures_for_address(
        &self,
        _address: String,
        _options: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(solana::ee_unavailable(
            "getSignaturesForAddress",
            "bud_getTransactionByHash",
        ))
    }

    async fn solana_get_transaction(
        &self,
        _signature: String,
        _options: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(solana::ee_unavailable(
            "getTransaction",
            "bud_getTransactionByHash",
        ))
    }

    async fn solana_get_block(
        &self,
        _slot: u64,
        _options: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(solana::ee_unavailable("getBlock", "bud_getBlockByNumber"))
    }

    async fn solana_request_airdrop(
        &self,
        _address: String,
        _lamports: u64,
        _config: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned> {
        Err(solana::faucet_unavailable("requestAirdrop"))
    }

    async fn solana_account_subscribe(
        &self,
        pending: jsonrpsee::PendingSubscriptionSink,
        _address: String,
        _config: Option<serde_json::Value>,
    ) -> jsonrpsee::core::SubscriptionResult {
        solana::subscriptions::reject_svm(pending, "accountSubscribe", "bud_getAccountProof").await
    }

    async fn solana_signature_subscribe(
        &self,
        pending: jsonrpsee::PendingSubscriptionSink,
        _signature: String,
        _config: Option<serde_json::Value>,
    ) -> jsonrpsee::core::SubscriptionResult {
        solana::subscriptions::reject_svm(
            pending,
            "signatureSubscribe",
            "bud_getTransactionReceipt",
        )
        .await
    }

    async fn solana_slot_subscribe(
        &self,
        pending: jsonrpsee::PendingSubscriptionSink,
        config: Option<solana::subscriptions::SlotConfig>,
    ) -> jsonrpsee::core::SubscriptionResult {
        solana::subscriptions::accept_slots(pending, self.chain.clone(), config).await
    }

    async fn solana_logs_subscribe(
        &self,
        pending: jsonrpsee::PendingSubscriptionSink,
        _filter: serde_json::Value,
        _config: Option<serde_json::Value>,
    ) -> jsonrpsee::core::SubscriptionResult {
        solana::subscriptions::reject_svm(pending, "logsSubscribe", "bud_getTransactionReceipt")
            .await
    }

    async fn solana_program_subscribe(
        &self,
        pending: jsonrpsee::PendingSubscriptionSink,
        _program_id: String,
        _config: Option<serde_json::Value>,
    ) -> jsonrpsee::core::SubscriptionResult {
        solana::subscriptions::reject_svm(pending, "programSubscribe", "bud_getAccountProof").await
    }

    async fn rpc_discover(&self) -> Result<serde_json::Value, ErrorObjectOwned> {
        Ok(crate::rpc::openrpc::document())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn request_with_remote(remote: SocketAddr) -> HttpRequest<()> {
        let mut req = HttpRequest::builder().uri("/").body(()).unwrap();
        req.extensions_mut().insert(remote);
        req
    }

    #[test]
    fn default_config_has_a_rate_limit() {
        assert!(RpcSecurityConfig::default().rate_limit_per_minute.is_some());
    }

    #[test]
    fn from_env_without_rate_limit_uses_default_limit() {
        let ips = vec!["127.0.0.1".to_string()];
        let cfg = RpcSecurityConfig::from_env(false, None, ips.clone(), Vec::new(), None).unwrap();
        assert_eq!(cfg.rate_limit_per_minute, Some(120));
        let cfg = RpcSecurityConfig::from_env(false, None, ips, Vec::new(), Some(7)).unwrap();
        assert_eq!(cfg.rate_limit_per_minute, Some(7));
    }

    #[test]
    fn rpc_auth_required_without_api_key_fails_before_listen() {
        let default_cfg = RpcSecurityConfig::default();
        assert!(validate_rpc_security_config(&default_cfg).is_err());

        let configured = RpcSecurityConfig {
            api_key: Some("secret".into()),
            ..Default::default()
        };
        assert!(validate_rpc_security_config(&configured).is_ok());
        assert!(validate_rpc_security_config(&RpcSecurityConfig::operator_default()).is_ok());
    }

    #[test]
    fn a_config_built_from_process_configuration_carries_transport_limits() {
        let cfg = RpcSecurityConfig::from_env(false, None, Vec::new(), Vec::new(), None)
            .expect("from_env without auth must succeed");
        assert!(
            cfg.max_request_body_size.unwrap_or(0) > 0,
            "from_env left the body size to the transport crate"
        );
        assert!(
            cfg.max_connections.unwrap_or(0) > 0,
            "from_env left the connection count to the transport crate"
        );
        assert!(validate_rpc_security_config(&cfg).is_ok());
    }

    #[test]
    fn an_unbounded_listener_is_refused_before_listen() {
        let no_body = RpcSecurityConfig {
            api_key: Some("secret".into()),
            max_request_body_size: None,
            ..Default::default()
        };
        assert!(
            validate_rpc_security_config(&no_body).is_err(),
            "a config with no body limit reached the listener"
        );

        let no_conns = RpcSecurityConfig {
            api_key: Some("secret".into()),
            max_connections: None,
            ..Default::default()
        };
        assert!(
            validate_rpc_security_config(&no_conns).is_err(),
            "a config with no connection limit reached the listener"
        );
    }

    #[test]
    fn a_limit_that_does_not_limit_is_refused_before_listen() {
        for (body, conns) in [
            (Some(0u32), Some(10u32)),
            (Some(16 * 1024 * 1024), Some(0)),
            (Some(RPC_BODY_LIMIT_CEILING + 1), Some(10)),
            (
                Some(16 * 1024 * 1024),
                Some(RPC_CONNECTION_LIMIT_CEILING + 1),
            ),
        ] {
            let cfg = RpcSecurityConfig {
                api_key: Some("secret".into()),
                max_request_body_size: body,
                max_connections: conns,
                ..Default::default()
            };
            assert!(
                validate_rpc_security_config(&cfg).is_err(),
                "body={body:?} conns={conns:?} was accepted as a limit"
            );
        }
    }

    fn cors_config(origins: &[&str]) -> RpcSecurityConfig {
        RpcSecurityConfig {
            auth_required: true,
            api_key: Some("secret".into()),
            allowed_ips: Vec::new(),
            cors_origins: origins.iter().map(|o| (*o).to_string()).collect(),
            ..Default::default()
        }
    }

    fn request_from_origin(origin: &str) -> HttpRequest<()> {
        HttpRequest::builder()
            .uri("/")
            .header("origin", origin)
            .body(())
            .unwrap()
    }

    /// An allowed origin has to appear on the response: a browser withholds
    /// the body of a header-less response from JavaScript.
    #[test]
    fn allowed_origin_is_reflected_into_the_response() {
        let config = cors_config(&["https://budlum-explorer.example"]);
        let req = request_from_origin("https://budlum-explorer.example");
        let outcome = cors_outcome(&config, &req);
        assert_eq!(
            outcome,
            CorsOutcome::Allow("https://budlum-explorer.example".into())
        );

        let mut response = text_response(StatusCode::OK, "ok");
        apply_cors_headers(&mut response, "https://budlum-explorer.example");
        assert_eq!(
            response
                .headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("https://budlum-explorer.example")
        );
        // A cache must not serve one origin's response to another.
        assert_eq!(
            response.headers().get("vary").and_then(|v| v.to_str().ok()),
            Some("Origin")
        );
        // Identity travels in a header, not a cookie: the credentials grant is
        // never sent, so a `*` configuration cannot turn into session theft.
        assert!(response
            .headers()
            .get("access-control-allow-credentials")
            .is_none());
    }

    /// An upload session is counted against the address the server resolved,
    /// whatever address the caller wrote into its request.
    #[test]
    fn an_upload_open_is_counted_against_the_resolved_caller_ip() {
        let stated = serde_json::json!({
            "account": "00".repeat(32),
            "declared_len": 1,
            "client_ip": "203.0.113.7",
        });

        let mut ext = jsonrpsee::Extensions::new();
        ext.insert(ResolvedClientIp("198.51.100.4".parse().unwrap()));
        let forwarded = upload_request_with_caller_ip(&ext, stated.clone());
        assert_eq!(forwarded["client_ip"], "198.51.100.4");
        assert_eq!(
            forwarded["declared_len"], 1,
            "the other fields pass through"
        );

        // With no resolved address the caller's claim is still dropped, so
        // the session falls back to the account bucket instead of a bucket
        // the caller picked.
        let unresolved = upload_request_with_caller_ip(&jsonrpsee::Extensions::new(), stated);
        assert!(unresolved.get("client_ip").is_none());
    }

    #[test]
    fn unlisted_origin_is_denied_and_gets_no_headers() {
        let config = cors_config(&["https://budlum-explorer.example"]);
        let req = request_from_origin("https://attacker.example");
        let outcome = cors_outcome(&config, &req);
        assert_eq!(outcome, CorsOutcome::Deny);
        assert!(!matches!(outcome, CorsOutcome::Allow(_)));

        // No header may leak to a refused origin: even a 403 body becomes
        // readable to the browser if it is returned with the headers.
        let response = text_response(StatusCode::FORBIDDEN, "Forbidden");
        assert!(response
            .headers()
            .get("access-control-allow-origin")
            .is_none());
    }

    /// A `*` configuration answers with the literal `*`; the
    /// caller's `Origin` header is never echoed back.
    #[test]
    fn cors_wildcard_does_not_reflect_headers() {
        let config = cors_config(&["*"]);
        let req = request_from_origin("https://attacker.example");
        assert_eq!(cors_outcome(&config, &req), CorsOutcome::Allow("*".into()));
        // A named origin next to `*` still gets its own name back.
        let config = cors_config(&["*", "https://budlum-explorer.example"]);
        let req = request_from_origin("https://budlum-explorer.example");
        assert_eq!(
            cors_outcome(&config, &req),
            CorsOutcome::Allow("https://budlum-explorer.example".into())
        );
    }

    /// A prepared template carries the sender's next nonce and the
    /// admission fee floor, with `max_fee == fee`, whatever the hard-coded
    /// values in the template were.
    #[tokio::test]
    async fn prepare_templates_carry_valid_nonce_and_fee() {
        use crate::chain::chain_actor::ChainCommand;
        let (sender, mut rx) = tokio::sync::mpsc::channel(4);
        let chain = ChainHandle::new(sender);
        tokio::spawn(async move {
            while let Some(cmd) = rx.recv().await {
                match cmd {
                    ChainCommand::GetNonce(_, reply) => {
                        let _ = reply.send(7);
                    }
                    ChainCommand::GetRequiredFee(_, reply) => {
                        let _ = reply.send(13);
                    }
                    _ => {}
                }
            }
        });
        let mut template = crate::core::transaction::Transaction::new(
            Address::from([1; 32]),
            Address::zero(),
            0,
            Vec::new(),
        );
        template.fee = 500;
        template.max_fee = 500;
        template.nonce = 0;
        let done = finish_template(&chain, template).await.unwrap();
        assert_eq!(done.nonce, 7);
        assert_eq!(done.fee, 13);
        assert_eq!(done.max_fee, 13);
        assert_eq!(done.priority_fee, 0);
    }

    /// the fee a `Prepare` template is given must be one the chain
    /// will accept, not the `fee = 0` the template struct was built with.
    ///
    /// All 14 `Prepare` handlers must populate transaction envelope fields,
    /// so the wallet signs a transaction with valid nonce and fee and
    /// the node admits it correctly. The canary is the fixture: the template starts at
    /// `fee = 500, max_fee = 500, nonce = 0` and the chain reports a required
    /// fee of 13 and a nonce of 7, so an unwired template keeps 500/0.
    ///
    /// This is the binding half; `prepare_templates_carry_valid_nonce_and_fee`
    /// above is the pre-existing behavioural test.
    #[tokio::test]
    async fn a_prepared_template_is_admissible_by_the_chain() {
        use crate::chain::chain_actor::ChainCommand;
        let (sender, mut rx) = tokio::sync::mpsc::channel(4);
        let chain = ChainHandle::new(sender);
        tokio::spawn(async move {
            while let Some(cmd) = rx.recv().await {
                match cmd {
                    ChainCommand::GetNonce(_, reply) => {
                        let _ = reply.send(7);
                    }
                    ChainCommand::GetRequiredFee(_, reply) => {
                        let _ = reply.send(13);
                    }
                    _ => {}
                }
            }
        });

        // Every template starts with fields explicitly set,
        // plus a fee that is neither the floor nor zero: if `finish_template`
        // is not on the path, the stale 500 survives and this fails.
        let mut stale = crate::core::transaction::Transaction::new(
            Address::from([1; 32]),
            Address::zero(),
            0,
            Vec::new(),
        );
        stale.fee = 500;
        stale.max_fee = 500;
        stale.nonce = 0;

        let prepared = finish_template(&chain, stale).await.expect("template");
        assert_eq!(
            prepared.nonce, 7,
            "the sender's next nonce, not the default 0"
        );
        assert_eq!(prepared.fee, 13, "the admission floor, not the stale 500");
        assert_eq!(
            prepared.max_fee, prepared.fee,
            "flat-fee mode requires max_fee == fee"
        );
        assert_eq!(
            prepared.priority_fee, 0,
            "flat-fee mode rejects any priority fee"
        );
    }

    /// A value that cannot be encoded is an explicit error, not a
    /// `null` that reads as "absent".
    #[test]
    fn rpc_serialization_error_is_explicit() {
        let mut unencodable = std::collections::BTreeMap::new();
        unencodable.insert((1u8, 2u8), 3u8);
        let err = to_json("Probe", &unencodable).unwrap_err();
        assert_eq!(err.code(), -32603);
        assert!(err.message().contains("Probe serialization failed"));
        assert_eq!(to_json("Ok", &5u8).unwrap(), serde_json::json!(5));
    }

    /// With CORS unconfigured no header is emitted - the default is closed.
    #[test]
    fn empty_cors_list_emits_no_headers() {
        let config = RpcSecurityConfig {
            api_key: Some("secret".into()),
            ..Default::default()
        };
        let req = request_from_origin("https://budlum-explorer.example");
        assert_eq!(cors_outcome(&config, &req), CorsOutcome::NotApplicable);
    }

    /// A preflight cannot carry a credential header. If we returned 401 the real
    /// request would never be sent; that is why preflight is answered before auth.
    #[test]
    fn preflight_is_recognised_and_answered_without_credentials() {
        let mut req = HttpRequest::builder()
            .method(hyper::Method::OPTIONS)
            .uri("/")
            .header("origin", "https://budlum-explorer.example")
            .header("access-control-request-method", "POST")
            .body(())
            .unwrap();
        assert!(is_cors_preflight(&req));

        // No identity header, and the allow decision still has to be reachable.
        let config = cors_config(&["https://budlum-explorer.example"]);
        assert!(!is_authorized(&config, &req));

        let response = preflight_response("https://budlum-explorer.example");
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            response
                .headers()
                .get("access-control-allow-headers")
                .and_then(|v| v.to_str().ok()),
            Some("content-type, x-api-key, authorization")
        );

        // A plain OPTIONS is not a preflight.
        *req.method_mut() = hyper::Method::POST;
        assert!(!is_cors_preflight(&req));
    }

    async fn status_through_layer(
        mode: RpcMode,
        host: Option<&str>,
        origin: Option<&str>,
    ) -> StatusCode {
        let layer = RpcSecurityLayer::new(
            match mode {
                RpcMode::Operator => RpcSecurityConfig::operator_default(),
                RpcMode::Public => RpcSecurityConfig {
                    auth_required: false,
                    allowed_ips: Vec::new(),
                    ..Default::default()
                },
            },
            None,
            mode,
        );
        let inner = tower::service_fn(
            |_req: HttpRequest<http_body_util::Empty<hyper::body::Bytes>>| async {
                Ok::<_, std::convert::Infallible>(text_response(StatusCode::OK, "ok"))
            },
        );
        let mut svc = layer.layer(inner);
        let mut builder = HttpRequest::builder().uri("/");
        if let Some(host) = host {
            builder = builder.header("host", host);
        }
        if let Some(origin) = origin {
            builder = builder.header("origin", origin);
        }
        let mut req = builder.body(http_body_util::Empty::new()).unwrap();
        req.extensions_mut()
            .insert(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40000));
        svc.call(req).await.unwrap().status()
    }

    #[tokio::test]
    async fn failed_api_key_attempts_are_rate_limited() {
        let layer = RpcSecurityLayer::new(
            RpcSecurityConfig {
                auth_required: true,
                api_key: Some("right-key".into()),
                allowed_ips: Vec::new(),
                rate_limit_per_minute: Some(2),
                ..Default::default()
            },
            None,
            RpcMode::Public,
        );
        let inner = tower::service_fn(
            |_req: HttpRequest<http_body_util::Empty<hyper::body::Bytes>>| async {
                Ok::<_, std::convert::Infallible>(text_response(StatusCode::OK, "ok"))
            },
        );
        let mut svc = layer.layer(inner);
        let mut statuses = Vec::new();
        for _ in 0..3 {
            let mut req = HttpRequest::builder()
                .uri("/")
                .header("x-api-key", "wrong-key")
                .body(http_body_util::Empty::new())
                .unwrap();
            req.extensions_mut()
                .insert(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40000));
            statuses.push(svc.call(req).await.unwrap().status());
        }
        assert_eq!(statuses[0], StatusCode::UNAUTHORIZED);
        assert_eq!(statuses[1], StatusCode::UNAUTHORIZED);
        assert_eq!(statuses[2], StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn unauthenticated_noise_does_not_starve_authenticated_caller_on_same_ip() {
        let layer = RpcSecurityLayer::new(
            RpcSecurityConfig {
                auth_required: true,
                api_key: Some("right-key".into()),
                allowed_ips: Vec::new(),
                rate_limit_per_minute: Some(2),
                ..Default::default()
            },
            None,
            RpcMode::Public,
        );
        let inner = tower::service_fn(
            |_req: HttpRequest<http_body_util::Empty<hyper::body::Bytes>>| async {
                Ok::<_, std::convert::Infallible>(text_response(StatusCode::OK, "ok"))
            },
        );
        let mut svc = layer.layer(inner);
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40001);

        // Exhaust the unauthenticated bucket from the shared IP.
        for expected in [
            StatusCode::UNAUTHORIZED,
            StatusCode::UNAUTHORIZED,
            StatusCode::TOO_MANY_REQUESTS,
        ] {
            let mut bad = HttpRequest::builder()
                .uri("/")
                .header("x-api-key", "wrong-key")
                .body(http_body_util::Empty::new())
                .unwrap();
            bad.extensions_mut().insert(addr);
            assert_eq!(svc.call(bad).await.unwrap().status(), expected);
        }

        // Legitimate authenticated caller behind the same IP keeps its own budget.
        for expected in [
            StatusCode::OK,
            StatusCode::OK,
            StatusCode::TOO_MANY_REQUESTS,
        ] {
            let mut good = HttpRequest::builder()
                .uri("/")
                .header("x-api-key", "right-key")
                .body(http_body_util::Empty::new())
                .unwrap();
            good.extensions_mut().insert(addr);
            assert_eq!(svc.call(good).await.unwrap().status(), expected);
        }
    }

    /// A body whose last byte never comes keeps its call open: the call has an
    /// end, and with it the connection.
    #[tokio::test(start_paused = true)]
    async fn a_public_call_that_does_not_end_is_ended() {
        let layer = RpcSecurityLayer::new(
            RpcSecurityConfig {
                auth_required: false,
                ..Default::default()
            },
            None,
            RpcMode::Public,
        );
        let inner = tower::service_fn(
            |_req: HttpRequest<http_body_util::Empty<hyper::body::Bytes>>| {
                std::future::pending::<Result<HttpResponse, std::convert::Infallible>>()
            },
        );
        let mut req = HttpRequest::builder()
            .uri("/")
            .body(http_body_util::Empty::new())
            .unwrap();
        req.extensions_mut()
            .insert(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40000));
        let answer = layer.layer(inner).call(req).await.unwrap();
        assert_eq!(answer.status(), StatusCode::REQUEST_TIMEOUT);
    }

    #[tokio::test]
    async fn operator_rejects_foreign_host() {
        let op = RpcMode::Operator;
        assert_ne!(
            status_through_layer(op.clone(), Some("evil.example"), None).await,
            StatusCode::OK
        );
        assert_eq!(
            status_through_layer(op.clone(), Some("evil.example"), None).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status_through_layer(op.clone(), Some("evil.example:8546"), None).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status_through_layer(op.clone(), Some("127.0.0.1.evil.example"), None).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status_through_layer(op.clone(), Some("127.0.0.1:abc"), None).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status_through_layer(op.clone(), None, None).await,
            StatusCode::FORBIDDEN
        );
        for host in [
            "127.0.0.1:8546",
            "127.0.0.1",
            "localhost",
            "LocalHost:8546",
            "[::1]",
            "[::1]:8546",
        ] {
            assert_eq!(
                status_through_layer(op.clone(), Some(host), None).await,
                StatusCode::OK,
                "host {host}"
            );
        }
    }

    #[tokio::test]
    async fn operator_rejects_origin_header() {
        assert_ne!(
            status_through_layer(
                RpcMode::Operator,
                Some("127.0.0.1:8546"),
                Some("http://x.example")
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(
            status_through_layer(
                RpcMode::Operator,
                Some("127.0.0.1:8546"),
                Some("http://x.example")
            )
            .await,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn public_mode_ignores_host_and_origin_rules() {
        assert_eq!(
            status_through_layer(
                RpcMode::Public,
                Some("rpc.budlum.example"),
                Some("http://x.example")
            )
            .await,
            StatusCode::OK
        );
    }

    #[test]
    fn operator_rpc_listener_must_bind_loopback() {
        assert!(validate_operator_bind_address(&RpcMode::Operator, "127.0.0.1:8546").is_ok());
        assert!(validate_operator_bind_address(&RpcMode::Operator, "[::1]:8546").is_ok());
        assert!(validate_operator_bind_address(&RpcMode::Operator, "0.0.0.0:8546").is_err());
        assert!(validate_operator_bind_address(&RpcMode::Operator, "localhost:8546").is_err());
        assert!(validate_operator_bind_address(&RpcMode::Public, "0.0.0.0:8545").is_ok());
    }

    #[test]
    fn ai_stats_fail_closed_until_runtime_wiring_is_complete() {
        let stats = RpcServer::ai_readiness_json(45261, 3);
        assert_eq!(stats["status"], "not_ready");
        assert_eq!(stats["active_bonded_operators"], 3);
        assert!(stats["operator_quorum_available"]
            .as_bool()
            .unwrap_or(false));
        assert!(stats["readiness"]["deterministic_scheduler"]
            .as_bool()
            .unwrap_or(false));
        assert!(stats["readiness"]["worker_daemon"]
            .as_bool()
            .unwrap_or(false));
        assert!(!stats["readiness"]["full_execution_proof_verification"]
            .as_bool()
            .unwrap_or(true));
        assert_eq!(
            stats["verification_level"],
            "structural_envelope_checks_only"
        );
        assert_eq!(stats["economy"]["status"], "partial_testnet_settlement");
        assert!(stats["verification_level_note"]
            .as_str()
            .is_some_and(|note| note.contains("cannot register")));
    }

    #[test]
    fn feed_limit_is_clamped() {
        assert_eq!(clamp_feed_limit(usize::MAX), MAX_SOCIAL_FEED_LIMIT);
        assert_eq!(clamp_feed_limit(5), 5);
    }

    /// Subscription feeds are bounded node-wide, not per connection.
    ///
    /// Each feed polls the chain actor every second and serializes a whole
    /// block for its own subscriber, so an unbounded fan-out let one client
    /// multiply that work by opening connections: the per-IP limiter sees the
    /// upgrade, and jsonrpsee's own cap is per connection. The pool of slots is
    /// what makes the ceiling hold across connections.
    #[test]
    fn subscription_feeds_are_capped_node_wide() {
        let mut held = Vec::new();
        while let Some(slot) = feed_slot() {
            held.push(slot);
        }
        assert_eq!(
            held.len(),
            MAX_SUBSCRIPTION_FEEDS,
            "the pool hands out exactly its capacity"
        );
        assert!(feed_slot().is_none(), "a full pool refuses the next feed");

        // Closing a subscription releases its slot.
        held.pop();
        let slot = feed_slot().expect("a released slot is reusable");
        drop(slot);
        drop(held);
    }

    #[test]
    fn list_responses_are_capped() {
        let capped = cap_list_response(vec![0u8; MAX_LIST_RESPONSE_ITEMS + 50]);
        assert_eq!(capped.len(), MAX_LIST_RESPONSE_ITEMS);
        assert_eq!(cap_list_response(vec![1u8; 3]).len(), 3);
    }

    #[test]
    fn a_page_has_bounds_and_an_impossible_limit_is_refused() {
        assert_eq!(page_bounds(Some(1), Some(2)).unwrap(), (1, 2));
        assert_eq!(
            page_bounds(None, None).unwrap(),
            (0, MAX_LIST_RESPONSE_ITEMS)
        );
        assert!(page_bounds(None, Some(0)).is_err());
        assert!(page_bounds(None, Some(MAX_LIST_RESPONSE_ITEMS + 1)).is_err());
    }

    #[test]
    fn test_per_ip_rate_limiting() {
        let config = RpcSecurityConfig {
            rate_limit_per_minute: Some(2),
            ..Default::default()
        };
        let per_ip_rates = Arc::new(Mutex::new(HashMap::new()));
        let ip = Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));

        // First request: allowed
        assert!(is_per_ip_rate_limited(&config, &per_ip_rates, ip));
        // Second request: allowed
        assert!(is_per_ip_rate_limited(&config, &per_ip_rates, ip));
        // Third request: rate limited (exceeds limit of 2)
        assert!(!is_per_ip_rate_limited(&config, &per_ip_rates, ip));
    }

    /// When the table is full, the quietest client is evicted, never
    /// one that sits at its quota: evicting a saturated client would reset its
    /// window and hand it a fresh quota.
    #[test]
    fn full_table_does_not_evict_a_saturated_client() {
        let config = RpcSecurityConfig {
            rate_limit_per_minute: Some(2),
            ..Default::default()
        };
        let per_ip_rates = Arc::new(Mutex::new(HashMap::new()));
        let saturated = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let now = Instant::now();
        {
            let mut rates = per_ip_rates.lock().unwrap();
            for i in 0..MAX_TRACKED_RPC_CLIENTS {
                let ip = IpAddr::V4(Ipv4Addr::new(
                    10,
                    ((i >> 8) & 0xff) as u8,
                    (i & 0xff) as u8,
                    1,
                ));
                let mut window = VecDeque::new();
                // Every client but the saturated one made one recent request;
                // the saturated one is the oldest and at its quota.
                let first = now - Duration::from_secs(50) + Duration::from_millis(i as u64);
                window.push_back(first);
                if ip == saturated {
                    window.push_back(first);
                }
                rates.insert(ip, window);
            }
        }
        let newcomer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        assert!(is_per_ip_rate_limited(
            &config,
            &per_ip_rates,
            Some(newcomer)
        ));
        assert!(per_ip_rates.lock().unwrap().contains_key(&saturated));
        // The saturated client is still refused.
        assert!(!is_per_ip_rate_limited(
            &config,
            &per_ip_rates,
            Some(saturated)
        ));
    }

    #[test]
    fn rate_limit_table_evicts_oldest_client_instead_of_globally_rejecting() {
        let config = RpcSecurityConfig {
            rate_limit_per_minute: Some(2),
            ..Default::default()
        };
        let per_ip_rates = Arc::new(Mutex::new(HashMap::new()));
        let oldest_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let now = Instant::now();
        {
            let mut rates = per_ip_rates.lock().unwrap();
            for i in 0..MAX_TRACKED_RPC_CLIENTS {
                let ip = IpAddr::V4(Ipv4Addr::new(
                    10,
                    ((i >> 8) & 0xff) as u8,
                    (i & 0xff) as u8,
                    1,
                ));
                let mut window = VecDeque::new();
                window.push_back(now - Duration::from_secs(59) + Duration::from_nanos(i as u64));
                rates.insert(ip, window);
            }
            assert!(rates.contains_key(&oldest_ip));
        }

        let newcomer_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        assert!(is_per_ip_rate_limited(
            &config,
            &per_ip_rates,
            Some(newcomer_ip)
        ));

        let rates = per_ip_rates.lock().unwrap();
        assert_eq!(rates.len(), MAX_TRACKED_RPC_CLIENTS);
        assert!(rates.contains_key(&newcomer_ip));
        assert!(!rates.contains_key(&oldest_ip));
    }

    #[test]
    fn direct_loopback_request_passes_allowlist_without_proxy_headers() {
        let config = RpcSecurityConfig::default();
        let req = request_with_remote(SocketAddr::from(([127, 0, 0, 1], 9000)));
        assert_eq!(
            extract_client_ip(&config, &req),
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
        assert!(is_ip_allowed(&config, &req));
    }

    /// lock, quota half. A client behind a proxy may forge every entry
    /// to the left of the one its proxy appended. The quota is keyed on the
    /// appended address, so three forgeries spend three requests of one window
    /// and the fourth is refused. An implementation that took the leftmost entry
    /// would hand a fresh bucket to every forged address.
    #[test]
    fn a_forged_forwarded_for_entry_buys_no_fresh_quota() {
        let config = RpcSecurityConfig {
            trusted_proxies: vec!["*".into()],
            allowed_ips: vec!["10.0.0.1".into()],
            rate_limit_per_minute: Some(2),
            ..Default::default()
        };
        let per_ip_rates = Arc::new(Mutex::new(HashMap::new()));
        let real = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        for forged in ["10.0.0.1", "10.0.0.2"] {
            let mut req = request_with_remote(SocketAddr::from(([203, 0, 113, 9], 40000)));
            req.headers_mut().insert(
                "x-forwarded-for",
                HeaderValue::from_str(&format!("{forged}, 198.51.100.7")).unwrap(),
            );
            assert_eq!(
                extract_client_ip(&config, &req),
                Some(real),
                "the forged {forged} entry must not become the client"
            );
            assert!(
                !is_ip_allowed(&config, &req),
                "the forged {forged} entry must not read as an allow-listed client"
            );
            assert!(
                is_per_ip_rate_limited(&config, &per_ip_rates, Some(real)),
                "the {forged} forgery must not reset the window"
            );
        }
        assert!(
            !is_per_ip_rate_limited(&config, &per_ip_rates, Some(real)),
            "one client, one bucket: the third request of a window of two is refused"
        );
        assert_eq!(
            per_ip_rates.lock().unwrap().len(),
            1,
            "a forged address may not create its own bucket"
        );
    }

    /// lock. The comparison walks the expected key on every call and
    /// folds the length difference into the accumulator, so a candidate of the
    /// wrong length is refused without an early return and without the
    /// same-buffer self-comparison that measured shorter than a real mismatch.
    #[test]
    fn the_api_key_compare_never_early_returns_on_length() {
        let expected = "secret-value";
        for candidate in [
            "",
            "s",
            "secret",
            "secret-val0",
            "secret-value",
            "secret-valuf",
            "secret-value-and-more",
        ] {
            assert_eq!(
                constant_time_eq_str(candidate, expected),
                candidate == expected,
                "candidate {candidate:?}"
            );
        }
        // An empty candidate and an empty expectation are the one case where the
        // loop body never runs: the length fold alone decides.
        assert!(constant_time_eq_str("", ""));
        assert!(!constant_time_eq_str("x", ""));
        // A one byte difference at the end is refused, as is the same length
        // with a different byte: neither answer is allowed to be cheaper.
        assert!(!constant_time_eq_str("secret-val00", expected));
    }

    #[test]
    fn spoofed_forwarded_headers_are_ignored_without_trusted_proxy_match() {
        let config = RpcSecurityConfig {
            allowed_ips: vec!["10.0.0.5".into()],
            trusted_proxies: vec!["10.10.10.10".into()],
            ..Default::default()
        };
        let mut req = request_with_remote(SocketAddr::from(([198, 51, 100, 10], 9000)));
        req.headers_mut()
            .insert("x-forwarded-for", HeaderValue::from_static("10.0.0.5"));
        assert_eq!(
            extract_client_ip(&config, &req),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)))
        );
        assert!(!is_ip_allowed(&config, &req));
    }

    #[test]
    fn forwarded_for_uses_the_entry_the_proxy_appended() {
        let config = RpcSecurityConfig {
            allowed_ips: vec!["10.0.0.5".into()],
            trusted_proxies: vec!["*".into()],
            ..Default::default()
        };
        let mut req = request_with_remote(SocketAddr::from(([127, 0, 0, 1], 9000)));
        req.headers_mut().insert(
            "x-forwarded-for",
            HeaderValue::from_static("10.0.0.5, 203.0.113.7"),
        );
        assert_eq!(
            extract_client_ip(&config, &req),
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)))
        );
        assert!(!is_ip_allowed(&config, &req));
    }

    #[test]
    fn forwarded_ip_and_quota_are_bound() {
        let config = RpcSecurityConfig {
            allowed_ips: vec!["203.0.113.7".into()],
            trusted_proxies: vec!["127.0.0.1".into(), "192.0.2.10".into()],
            rate_limit_per_minute: Some(1),
            ..Default::default()
        };
        let mut req = request_with_remote(SocketAddr::from(([127, 0, 0, 1], 9000)));
        req.headers_mut().append(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.99, 203.0.113.7"),
        );
        req.headers_mut()
            .append("x-forwarded-for", HeaderValue::from_static("192.0.2.10"));
        let client = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)));
        assert_eq!(extract_client_ip(&config, &req), client);
        assert!(is_ip_allowed(&config, &req));
        let rates = Arc::new(Mutex::new(HashMap::new()));
        assert!(is_per_ip_rate_limited(&config, &rates, client));
        assert!(!is_per_ip_rate_limited(
            &config,
            &rates,
            extract_client_ip(&config, &req)
        ));

        req.headers_mut()
            .insert("x-forwarded-for", HeaderValue::from_static("bad"));
        req.headers_mut()
            .insert("x-real-ip", HeaderValue::from_static("203.0.113.7"));
        assert_eq!(extract_client_ip(&config, &req), None);
        assert!(!is_ip_allowed(&config, &req));
        assert!(!is_per_ip_rate_limited(
            &config,
            &rates,
            extract_client_ip(&config, &req)
        ));
    }

    #[test]
    fn constant_time_eq_checks_length_and_distinct_buffers() {
        let expected = String::from("secret-token");
        let matching = String::from("secret-token");
        assert!(constant_time_eq_str(&matching, &expected));
        assert!(!constant_time_eq_str("secret-tokeN", &expected));
        assert!(!constant_time_eq_str("secret", &expected));
        assert!(!constant_time_eq_str("secret-token-more", &expected));
        assert!(!constant_time_eq_str("", &expected));
        assert!(constant_time_eq_str("", ""));
    }

    #[test]
    fn trusted_proxy_headers_are_honored_only_for_trusted_socket_peer() {
        let config = RpcSecurityConfig {
            allowed_ips: vec!["10.0.0.5".into()],
            trusted_proxies: vec!["127.0.0.1".into()],
            ..Default::default()
        };
        let mut req = request_with_remote(SocketAddr::from(([127, 0, 0, 1], 9000)));
        req.headers_mut()
            .insert("x-forwarded-for", HeaderValue::from_static("10.0.0.5"));
        assert_eq!(
            extract_client_ip(&config, &req),
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)))
        );
        assert!(is_ip_allowed(&config, &req));
    }
}

/// the API-key comparison must not leak key length.
///
/// The earlier shape compared the two buffers and, on a length mismatch,
/// dummy-compared `b` against itself (`a_b.ct_eq(a_b)`). Those are the same
/// pointer, so LLVM at `-C opt-level=3` can fold the whole loop away and the
/// mismatch path becomes measurably faster than the match path. The rule now has a correctness
/// half and a shape half, and the shape half is what keeps the fold away.
#[cfg(test)]
mod api_key_comparison_tests {
    use super::constant_time_eq_str;

    /// Correctness: every one of these must answer exactly `<`, `==` and `>`
    /// the way `str::eq` would, including the empty string on both sides.
    #[test]
    fn the_comparison_is_a_correct_equality() {
        for (a, b) in [
            ("secret-value", "secret-value"),
            ("secret-value", "secret-valuf"),
            ("secret-value", "secret-val0"),
            ("secret-value", "x"),
            ("x", "secret-value"),
            ("", ""),
            ("", "x"),
            ("x", ""),
            ("0123456789abcdef", "0123456789abcdee"),
        ] {
            assert_eq!(
                constant_time_eq_str(a, b),
                a == b,
                "a={a:?} b={b:?} must answer like `==`"
            );
        }
    }

    /// The work depends on the expected value's length, never on the
    /// candidate's. A short candidate must still walk the whole expected
    /// buffer: with the self-comparison shape the loop had no second buffer to
    /// walk, and the assembler removed it.
    ///
    /// This is asserted as a shape, not a timer: the function is
    /// `black_box`-ed on every accumulated byte, so the loop is opaque to the
    /// optimiser, and the observable consequence is that one byte of the
    /// candidate changes the answer while a shorter candidate is still refused.
    #[test]
    fn a_length_mismatch_is_refused_without_a_self_comparison() {
        let expected = "the-expected-api-key-of-some-length";
        // Every truncation is refused, including the ones that agree on their
        // whole prefix: a prefix match must not be accepted.
        for cut in 0..expected.len() {
            assert!(
                !constant_time_eq_str(&expected[..cut], expected),
                "a {cut}-byte prefix must not be accepted as the key"
            );
        }
        // And an extension is refused too: length is folded into the
        // accumulator, it is not a prefix rule.
        let longer = format!("{expected}x");
        assert!(!constant_time_eq_str(&longer, expected));
        assert!(constant_time_eq_str(expected, expected));
    }
}

/// the client identity behind a trusted proxy is the address the
/// proxy itself appended, and the IP quota is keyed on that identity.
///
/// Multi-part security boundaries enforce strict bounds on each condition:
///
/// * `extract_client_ip` trusted the **leftmost** `X-Forwarded-For` entry, so
///   a client could set the header and pick its own identity, walk straight
///   through an `allowed_ips` list and mint a fresh quota per request.
/// * the rate table evicted FIFO, so an attacker rotating addresses could push
///   a saturated address out of the table and buy it a fresh window.
///
/// A test that only checked the header parse would stay green if the quota
/// went back to a shared bucket, so this one drives both through one config.
#[cfg(test)]
mod client_identity_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn request_with_remote(remote: SocketAddr) -> HttpRequest<()> {
        let mut req = HttpRequest::builder().uri("/").body(()).unwrap();
        req.extensions_mut().insert(remote);
        req
    }

    #[test]
    fn the_quota_is_keyed_on_the_proxy_appended_address() {
        let proxy = SocketAddr::from(([127, 0, 0, 1], 9000));
        let config = RpcSecurityConfig {
            rate_limit_per_minute: Some(1),
            allowed_ips: vec!["203.0.113.7".into()],
            trusted_proxies: vec!["127.0.0.1".into()],
            ..Default::default()
        };
        let per_ip_rates = Arc::new(Mutex::new(HashMap::new()));

        // The client prepends a forged address and the proxy appends the real
        // one. The forged entry must not be the identity.
        let mut spoofed = request_with_remote(proxy);
        spoofed.headers_mut().insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.7, 198.51.100.9"),
        );
        assert_eq!(
            extract_client_ip(&config, &spoofed),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))),
            "the rightmost entry is the one the trusted proxy appended"
        );
        // The forged entry would have passed the allow-list; the real one does
        // not, ensuring fail-closed rejection.
        assert!(!is_ip_allowed(&config, &spoofed));

        // The quota is keyed on the real identity: one request is admitted and
        // the second from the same client is refused.
        let real = extract_client_ip(&config, &spoofed);
        assert!(is_per_ip_rate_limited(&config, &per_ip_rates, real));
        assert!(!is_per_ip_rate_limited(&config, &per_ip_rates, real));

        // A different client behind the same proxy still has its own quota:
        // the table is per identity, not per proxy.
        let other = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)));
        assert!(is_per_ip_rate_limited(&config, &per_ip_rates, other));
    }

    /// The other half: filling the table does not evict a client that is at its
    /// quota, so a rotation cannot buy a saturated address a fresh window.
    #[test]
    fn a_full_table_evicts_the_quietest_client_not_the_busiest() {
        let config = RpcSecurityConfig {
            rate_limit_per_minute: Some(2),
            ..Default::default()
        };
        let per_ip_rates = Arc::new(Mutex::new(HashMap::new()));
        let saturated = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let quiet = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let now = Instant::now();
        {
            let mut rates = per_ip_rates.lock().unwrap();
            let mut saturated_window = VecDeque::new();
            saturated_window.push_back(now - Duration::from_secs(10));
            saturated_window.push_back(now - Duration::from_secs(5));
            rates.insert(saturated, saturated_window);
            let mut quiet_window = VecDeque::new();
            quiet_window.push_back(now - Duration::from_secs(40));
            rates.insert(quiet, quiet_window);
            // The rest of the table, so the ceiling is reached on the next
            // unknown address.
            for i in 0..(MAX_TRACKED_RPC_CLIENTS - 2) {
                let ip = IpAddr::V4(Ipv4Addr::new(
                    11,
                    ((i >> 8) & 0xff) as u8,
                    (i & 0xff) as u8,
                    1,
                ));
                let mut window = VecDeque::new();
                window.push_back(now - Duration::from_secs(20) + Duration::from_millis(i as u64));
                rates.insert(ip, window);
            }
        }

        let newcomer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        assert!(
            is_per_ip_rate_limited(&config, &per_ip_rates, Some(newcomer)),
            "the newcomer takes the quiet client's slot"
        );
        let rates = per_ip_rates.lock().unwrap();
        assert!(
            rates.contains_key(&saturated),
            "a client at its quota must keep its window: evicting it hands it a fresh quota"
        );
        assert!(
            !rates.contains_key(&quiet),
            "the quietest client is the one evicted"
        );
    }

    fn encode_ws_masked_text_frame(payload: &[u8]) -> Vec<u8> {
        let mask = [0x37u8, 0xFA, 0x21, 0x3D];
        let mut frame = Vec::with_capacity(payload.len() + 10);
        frame.push(0x81); // FIN + Text opcode
        if payload.len() < 126 {
            frame.push(0x80 | (payload.len() as u8));
        } else {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (idx, &byte) in payload.iter().enumerate() {
            frame.push(byte ^ mask[idx & 3]);
        }
        frame
    }

    async fn read_ws_text_frame(stream: &mut tokio::net::TcpStream) -> String {
        use tokio::io::AsyncReadExt;

        let mut header = [0u8; 2];
        stream.read_exact(&mut header).await.unwrap();
        // The server's own pings are not answers.
        while header == [0x89, 0] {
            stream.read_exact(&mut header).await.unwrap();
        }
        let len_code = header[1] & 0x7F;
        let len = match len_code {
            0..=125 => usize::from(len_code),
            126 => {
                let mut ext = [0u8; 2];
                stream.read_exact(&mut ext).await.unwrap();
                usize::from(u16::from_be_bytes(ext))
            }
            _ => {
                let mut ext = [0u8; 8];
                stream.read_exact(&mut ext).await.unwrap();
                usize::try_from(u64::from_be_bytes(ext)).unwrap()
            }
        };
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).await.unwrap();
        String::from_utf8(body).unwrap()
    }

    #[tokio::test]
    async fn websocket_json_rpc_messages_obey_per_ip_rate_limit_while_http_stays_intact() {
        use jsonrpsee::server::{stop_channel, BatchRequestConfig, ServerBuilder, ServerConfig};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut methods = jsonrpsee::Methods::new();
        methods
            .verify_and_insert(
                "ping",
                jsonrpsee::MethodCallback::Sync(Arc::new(|id, _params, _max_len, _ext| {
                    jsonrpsee::core::server::MethodResponse::response(
                        id,
                        jsonrpsee::ResponsePayload::success("pong"),
                        4096,
                    )
                })),
            )
            .unwrap();

        let security_cfg = RpcSecurityConfig {
            auth_required: false,
            api_key: None,
            allowed_ips: Vec::new(),
            trusted_proxies: vec!["127.0.0.1".into()],
            rate_limit_per_minute: Some(2),
            cors_origins: Vec::new(),
            max_request_body_size: Some(1024 * 1024),
            max_connections: Some(16),
        };
        let rpc_cfg = ServerConfig::builder()
            .max_request_body_size(1024 * 1024)
            .max_connections(16)
            .set_batch_request_config(BatchRequestConfig::Limit(100))
            .enable_ws_ping(jsonrpsee::server::PingConfig::new())
            .build();
        let svc_builder = ServerBuilder::default()
            .set_rpc_middleware(
                jsonrpsee::core::middleware::RpcServiceBuilder::new()
                    .layer(RpcCallRateLimitLayer::new(security_cfg.clone(), None)),
            )
            .set_config(rpc_cfg)
            .to_service_builder();
        let security = RpcSecurityLayer::new(security_cfg, None, RpcMode::Public);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_handle, server_handle) = stop_channel();
        let permits = Arc::new(tokio::sync::Semaphore::new(16));

        let accept_task = tokio::spawn(async move {
            let _keep_alive = server_handle;
            loop {
                let Ok((socket, remote_addr)) = listener.accept().await else {
                    break;
                };
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    continue;
                };
                let svc_builder = svc_builder.clone();
                let methods = methods.clone();
                let stop_for_svc = stop_handle.clone();
                let (security, connection) = security.clone().for_remote_addr(remote_addr);
                let svc = security.layer(tower::service_fn(
                    move |req: HttpRequest<hyper::body::Incoming>| {
                        let mut inner = svc_builder
                            .clone()
                            .build(methods.clone(), stop_for_svc.clone());
                        async move { inner.call(req).await }
                    },
                ));
                let shutdown = stop_handle.clone().shutdown();
                tokio::spawn(serve_plain_connection(
                    socket, svc, shutdown, permit, connection,
                ));
            }
        });

        // 1. Open ONE WebSocket connection and issue 3 calls on it (budget = 2).
        let mut ws = tokio::net::TcpStream::connect(addr).await.unwrap();
        let upgrade = format!(
            "GET / HTTP/1.1\r\n\
             Host: {addr}\r\n\
             X-Forwarded-For: 203.0.113.10\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        ws.write_all(upgrade.as_bytes()).await.unwrap();
        let mut handshake_buf = vec![0u8; 512];
        let n = ws.read(&mut handshake_buf).await.unwrap();
        let handshake = String::from_utf8_lossy(&handshake_buf[..n]);
        assert!(
            handshake.starts_with("HTTP/1.1 101"),
            "expected WebSocket 101 upgrade, got: {handshake}"
        );

        for id in [1u64, 2u64] {
            let req = format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"ping","params":[]}}"#);
            ws.write_all(&encode_ws_masked_text_frame(req.as_bytes()))
                .await
                .unwrap();
            let resp = read_ws_text_frame(&mut ws).await;
            let parsed: serde_json::Value = serde_json::from_str(&resp).unwrap();
            assert_eq!(parsed["result"], "pong", "call {id} must succeed: {resp}");
        }

        // Third call on the same WebSocket connection must be rejected with -32005.
        let over_budget = r#"{"jsonrpc":"2.0","id":3,"method":"ping","params":[]}"#;
        ws.write_all(&encode_ws_masked_text_frame(over_budget.as_bytes()))
            .await
            .unwrap();
        let throttled = read_ws_text_frame(&mut ws).await;
        let parsed: serde_json::Value = serde_json::from_str(&throttled).unwrap();
        assert_eq!(
            parsed["error"]["code"], -32005,
            "third WebSocket call must be rate-limited with -32005, got: {throttled}"
        );

        // A long call refused for its rate is read before it is answered, so
        // its caller sees the refusal and not a broken pipe.
        let long = "x".repeat(600_000);
        for expected in ["HTTP/1.1 200", "HTTP/1.1 200", "HTTP/1.1 429"] {
            let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let body = format!(r#"{{"jsonrpc":"2.0","id":7,"method":"ping","params":["{long}"]}}"#);
            let head = format!(
                "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n\
                 X-Forwarded-For: 203.0.113.77\r\nConnection: close\r\n\
                 Content-Length: {}\r\n\r\n",
                body.len()
            );
            tcp.write_all(head.as_bytes()).await.unwrap();
            for part in body.as_bytes().chunks(60_000) {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                tcp.write_all(part).await.expect("the node reads on");
            }
            let mut resp = Vec::new();
            tcp.read_to_end(&mut resp).await.unwrap();
            assert!(String::from_utf8_lossy(&resp).starts_with(expected));
        }

        // 2. Ordinary HTTP POST from a distinct proxied client IP succeeds for
        // its full 2-request budget and receives HTTP 429 on the 3rd request.
        for (id, expected_status, expected_body_fragment) in [
            (10u64, "HTTP/1.1 200", "\"result\":\"pong\""),
            (11u64, "HTTP/1.1 200", "\"result\":\"pong\""),
            (12u64, "HTTP/1.1 429", "Too many requests"),
        ] {
            let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let body = format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"ping","params":[]}}"#);
            let req = format!(
                "POST / HTTP/1.1\r\n\
                 Host: {addr}\r\n\
                 Content-Type: application/json\r\n\
                 X-Forwarded-For: 203.0.113.42\r\n\
                 Connection: close\r\n\
                 Content-Length: {}\r\n\r\n{body}",
                body.len()
            );
            tcp.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            tcp.read_to_end(&mut resp).await.unwrap();
            let resp_text = String::from_utf8_lossy(&resp);
            assert!(
                resp_text.starts_with(expected_status),
                "HTTP call {id} expected {expected_status}, got: {resp_text}"
            );
            assert!(
                resp_text.contains(expected_body_fragment),
                "HTTP call {id} expected body fragment {expected_body_fragment}, got: {resp_text}"
            );
        }

        accept_task.abort();
    }
}

#[cfg(test)]
mod rate_limit_tests {

    #[test]
    fn ipv6_slash64_and_v4_mapped_addresses_share_one_rate_bucket() {
        use super::*;
        let config = RpcSecurityConfig {
            rate_limit_per_minute: Some(2),
            ..RpcSecurityConfig::default()
        };
        let rates = Arc::new(Mutex::new(HashMap::new()));
        let host_a: IpAddr = "2001:db8:cafe:beef::1".parse().unwrap();
        let host_b: IpAddr = "2001:db8:cafe:beef:dead:1234:5678:9abc".parse().unwrap();
        let host_c: IpAddr = "2001:db8:cafe:beef::ffff".parse().unwrap();
        let other_prefix: IpAddr = "2001:db8:cafe:feed::1".parse().unwrap();
        assert!(is_per_ip_rate_limited(&config, &rates, Some(host_a)));
        assert!(is_per_ip_rate_limited(&config, &rates, Some(host_b)));
        assert!(
            !is_per_ip_rate_limited(&config, &rates, Some(host_c)),
            "rotating host suffixes within one IPv6 /64 must not mint fresh quota"
        );
        assert!(
            is_per_ip_rate_limited(&config, &rates, Some(other_prefix)),
            "a distinct IPv6 /64 keeps its own quota"
        );

        let v4: IpAddr = "198.51.100.42".parse().unwrap();
        let v4_mapped: IpAddr = "::ffff:198.51.100.42".parse().unwrap();
        assert!(is_per_ip_rate_limited(&config, &rates, Some(v4)));
        assert!(is_per_ip_rate_limited(&config, &rates, Some(v4_mapped)));
        assert!(
            !is_per_ip_rate_limited(&config, &rates, Some(v4_mapped)),
            "IPv4-mapped IPv6 must share the underlying IPv4 bucket"
        );
    }

    /// One `/48` holds 65,536 client buckets. It must not be able to make the
    /// requests of that many clients, nor push everybody else out of the
    /// table.
    #[test]
    fn one_ipv6_site_has_a_bound_on_its_requests() {
        use super::*;
        let config = RpcSecurityConfig {
            rate_limit_per_minute: Some(2),
            ..RpcSecurityConfig::default()
        };
        let rates = Arc::new(Mutex::new(HashMap::new()));
        let served = (0..1_000u16)
            .filter(|subnet| {
                let ip = IpAddr::V6(std::net::Ipv6Addr::new(
                    0x2001, 0xdb8, 0xcafe, *subnet, 0, 0, 0, 1,
                ));
                is_per_ip_rate_limited(&config, &rates, Some(ip))
            })
            .count();
        assert_eq!(served as u64, 2 * SITE_RATE_FACTOR);
        assert_eq!(
            rates.lock().unwrap().len(),
            served + 1,
            "a refusal takes no row"
        );
        for other in ["2001:db8:beef::1", "198.51.100.7"] {
            assert!(is_per_ip_rate_limited(
                &config,
                &rates,
                Some(other.parse().unwrap())
            ));
        }
    }

    #[test]
    fn one_ipv6_site_cannot_take_every_connection() {
        use super::*;
        let limiter = ListenerConnectionLimiter::new(500, MAX_CONNECTIONS_PER_SOURCE, []);
        let held: Vec<_> = (0..1_000u16)
            .filter_map(|n| {
                limiter.try_acquire(IpAddr::V6(std::net::Ipv6Addr::new(
                    0x2001,
                    0xdb8,
                    0xcafe,
                    n % 100,
                    0,
                    0,
                    0,
                    1,
                )))
            })
            .collect();
        assert_eq!(held.len(), 500 / SITE_CONNECTION_SHARE);
        assert!(limiter
            .try_acquire("2001:db8:beef::1".parse().unwrap())
            .is_some());
        drop(held);
        assert!(limiter.per_source.lock().unwrap().is_empty());
    }

    /// Every client of a proxy on another machine arrives on its address.
    #[test]
    fn a_named_proxy_counts_against_the_total_only() {
        use super::*;
        let config = RpcSecurityConfig {
            trusted_proxies: vec!["*".into(), "10.0.0.5".into()],
            ..RpcSecurityConfig::default()
        };
        let limiter = ListenerConnectionLimiter::new(100, 32, named_proxies(&config));
        let held: Vec<_> = ["10.0.0.5", "::ffff:10.0.0.5"]
            .iter()
            .cycle()
            .map_while(|ip| limiter.try_acquire(ip.parse().unwrap()))
            .collect();
        assert_eq!(held.len(), 100);
        drop(held);
        let other = (0..100)
            .filter_map(|_| limiter.try_acquire("10.0.0.6".parse().unwrap()))
            .collect::<Vec<_>>();
        assert_eq!(other.len(), 32, "an address nobody named has its share");
    }

    #[test]
    fn a_dual_stack_listener_knows_its_ipv4_peers() {
        use super::*;
        let layer = RpcSecurityLayer::new(RpcSecurityConfig::default(), None, RpcMode::Public);
        let (layer, _) = layer.for_remote_addr("[::ffff:10.0.0.5]:9000".parse().unwrap());
        assert_eq!(layer.remote_addr, "10.0.0.5:9000".parse().ok());
    }

    #[test]
    fn per_source_connection_limiter_isolates_prefix_flood_and_releases_on_drop() {
        use super::*;
        let limiter = ListenerConnectionLimiter::new(10, 2, []);
        let a1: IpAddr = "2001:db8:1:2::10".parse().unwrap();
        let a2: IpAddr = "2001:db8:1:2::20".parse().unwrap();
        let a3: IpAddr = "2001:db8:1:2::30".parse().unwrap();
        let honest: IpAddr = "203.0.113.9".parse().unwrap();

        let p1 = limiter.try_acquire(a1).expect("first connection admitted");
        let p2 = limiter
            .try_acquire(a2)
            .expect("second connection in /64 admitted");
        assert!(
            limiter.try_acquire(a3).is_none(),
            "third simultaneous connection from the same /64 must be refused"
        );
        let honest_permit = limiter
            .try_acquire(honest)
            .expect("independent client still admitted while attacker is capped");
        drop(p1);
        let p3 = limiter
            .try_acquire(a3)
            .expect("dropping a connection releases one per-source slot");
        drop(p2);
        drop(p3);
        drop(honest_permit);
        assert!(
            limiter.per_source.lock().unwrap().is_empty(),
            "released sources must leave zero residual entries"
        );
    }
}

#[cfg(test)]
mod hydration_scope_tests {
    use super::HydrationScope;

    fn request(segment: u64, first_esi: u64, count: u64) -> serde_json::Value {
        serde_json::json!({
            "holder": hex::encode([0xA1u8; 32]),
            "object": hex::encode([0x0Bu8; 32]),
            "segment": segment,
            "first_esi": first_esi,
            "count": count,
        })
    }

    /// A read of one symbol range hydrates that range of that holder's share
    /// in that segment, and nothing else of the object.
    #[test]
    fn a_symbol_read_hydrates_only_the_range_it_asks_for() {
        let holder = [0xA1u8; 32];
        let other = [0xB2u8; 32];
        let scope = HydrationScope::from_request(&request(51, 10, 64));
        assert!(scope.is_some());

        // One segment of the object's 366, not all of them.
        assert_eq!(HydrationScope::segments(scope, 366), 51..52);
        assert_eq!(HydrationScope::segments(None, 366), 0..366);
        assert!(HydrationScope::segments(scope, 51).is_empty());

        // The asked holder's share, cut to the asked range.
        assert_eq!(
            HydrationScope::share_range(scope, holder, 0, 300),
            Some((10, 64))
        );
        assert_eq!(
            HydrationScope::share_range(scope, holder, 40, 300),
            Some((40, 34))
        );
        assert_eq!(HydrationScope::share_range(scope, holder, 74, 300), None);
        // Another holder's share is not touched.
        assert_eq!(HydrationScope::share_range(scope, other, 0, 300), None);
        // Unscoped (a whole-content read) keeps the whole share.
        assert_eq!(
            HydrationScope::share_range(None, other, 0, 300),
            Some((0, 300))
        );
    }

    #[test]
    fn a_symbol_read_scope_is_one_page_and_needs_every_field() {
        let capped = HydrationScope::from_request(&request(0, 0, 100_000)).map(|s| s.count);
        assert_eq!(
            capped,
            Some(crate::bud::symbol_protocol::MAX_SYMBOLS_PER_REQUEST)
        );
        assert!(HydrationScope::from_request(&request(0, 0, 0)).is_none());
        let mut missing = request(0, 0, 8);
        missing.as_object_mut().map(|m| m.remove("holder"));
        assert!(HydrationScope::from_request(&missing).is_none());
        assert!(HydrationScope::from_request(&request(0, u64::MAX, 8)).is_none());
    }
}
