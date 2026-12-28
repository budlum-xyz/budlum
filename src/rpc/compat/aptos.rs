//! Aptos REST transport and state compatibility gateway.
//!
//! [`AptosGateway`] is the production HTTP transport: the public RPC server
//! calls it for every `/v1` request on the dedicated or shared listener. It
//! serves node health/information, gives explicit refusals for routes that the
//! transport cannot yet answer from chain state, and can forward the complete
//! table to an explicitly configured Aptos full node.
//!
//! [`AptosCompatGateway`] retains the state/Move execution handlers and their
//! public route classifications. Both gateways use the same 18-route order;
//! the transport tests pin the tables together so adding a route to only one
//! implementation fails a test. Neither layer invents successful responses
//! for an unknown path or wrong method.
//! Convenience: exposed for CLI, RPC, SDK, and multi-VM runtime callers.

use crate::chain::chain_actor::ChainHandle;
use crate::core::account::AccountState;
use crate::core::block::Block;
use crate::execution::coordinator::alias::{derive_foreign_account, ForeignScheme};
use crate::execution::coordinator::foreign::aptos::BUDLUM_APTOS_CHAIN_ID;
use crate::execution::coordinator::foreign::ForeignTx;
use crate::execution::coordinator::move_ee::ATTOS_PER_OCTA;
use crate::network::node::NodeClient;
use crate::rpc::compat::{AptosCompatConfig, CompatEffect, CompatListener, CompatMethodClass};
use http_body_util::BodyExt;
use hyper::header::{HeaderName, ACCEPT, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE};
use hyper::{Method, StatusCode};
use jsonrpsee::server::{HttpBody, HttpRequest, HttpResponse};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::time::Duration;

#[cfg(test)]
mod tests;

/// HTTP verbs in the Aptos REST subset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Verb {
    Get,
    Post,
}

impl Verb {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
        }
    }

    fn matches(self, method: &Method) -> bool {
        match self {
            Self::Get => method == Method::GET,
            Self::Post => method == Method::POST,
        }
    }
}

/// The listener named by the compatibility method table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Listener {
    Public,
}

/// What a successful route does, or what a named refusal would do once its
/// execution environment exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Effect {
    Read,
    TxSubmit,
}

/// The answer this delivery can give without a Move execution environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    ChainRead,
    MoveUnavailable { door: &'static str },
}

/// One route, its listener, its effect, and its current answer.
#[derive(Debug, Clone, Copy)]
struct Endpoint {
    verb: Verb,
    pattern: &'static str,
    listener: Listener,
    effect: Effect,
    answer: Answer,
}

const fn read(verb: Verb, pattern: &'static str) -> Endpoint {
    Endpoint {
        verb,
        pattern,
        listener: Listener::Public,
        effect: Effect::Read,
        answer: Answer::ChainRead,
    }
}

const fn refused(
    verb: Verb,
    pattern: &'static str,
    effect: Effect,
    door: &'static str,
) -> Endpoint {
    Endpoint {
        verb,
        pattern,
        listener: Listener::Public,
        effect,
        answer: Answer::MoveUnavailable { door },
    }
}

/// The Aptos REST subset, in its canonical order.
const ENDPOINTS: &[Endpoint] = &[
    read(Verb::Get, "/v1"),
    read(Verb::Get, "/v1/-/healthy"),
    refused(
        Verb::Get,
        "/v1/accounts/{addr}",
        Effect::Read,
        "bud_getAccountProof",
    ),
    refused(
        Verb::Get,
        "/v1/accounts/{addr}/resources",
        Effect::Read,
        "bud_getAccountProof",
    ),
    refused(
        Verb::Get,
        "/v1/accounts/{addr}/resource/{type}",
        Effect::Read,
        "bud_getAccountProof",
    ),
    refused(
        Verb::Get,
        "/v1/accounts/{addr}/modules",
        Effect::Read,
        "bud_getAccountProof",
    ),
    refused(
        Verb::Get,
        "/v1/accounts/{addr}/module/{name}",
        Effect::Read,
        "bud_getAccountProof",
    ),
    refused(
        Verb::Get,
        "/v1/accounts/{addr}/transactions",
        Effect::Read,
        "bud_getTransactionByHash",
    ),
    refused(
        Verb::Post,
        "/v1/transactions",
        Effect::TxSubmit,
        "bud_sendRawTransaction",
    ),
    refused(
        Verb::Post,
        "/v1/transactions/simulate",
        Effect::Read,
        "bud_txPrecheck",
    ),
    refused(
        Verb::Get,
        "/v1/transactions/by_hash/{h}",
        Effect::Read,
        "bud_getTransactionByHash",
    ),
    refused(
        Verb::Get,
        "/v1/transactions/wait_by_hash/{h}",
        Effect::Read,
        "bud_getTransactionReceipt",
    ),
    refused(
        Verb::Get,
        "/v1/transactions/by_version/{v}",
        Effect::Read,
        "bud_getTransactionByHash",
    ),
    refused(Verb::Post, "/v1/view", Effect::Read, "bud_txPrecheck"),
    refused(
        Verb::Get,
        "/v1/estimate_gas_price",
        Effect::Read,
        "bud_gasPrice",
    ),
    refused(
        Verb::Get,
        "/v1/blocks/by_height/{h}",
        Effect::Read,
        "bud_getBlockByNumber",
    ),
    refused(
        Verb::Post,
        "/v1/tables/{handle}/item",
        Effect::Read,
        "bud_getAccountProof",
    ),
    refused(
        Verb::Get,
        "/v1/accounts/{addr}/events/{creation_number}",
        Effect::Read,
        "bud_getTransactionReceipt",
    ),
];

/// Whether the HTTP request belongs to this gateway, including an unknown
/// path that must receive this gateway's 404 rather than a JSON-RPC error.
#[must_use]
pub fn owns_path(path: &str) -> bool {
    path == "/v1" || path.starts_with("/v1/")
}

/// Validate the dedicated Aptos bind address before any listener starts.
///
/// The public endpoint is exposed by the reverse proxy, never by binding this
/// unauthenticated REST service to a non-loopback interface.
pub fn validate_listener(addr: &str) -> Result<std::net::SocketAddr, String> {
    let socket = addr
        .parse::<std::net::SocketAddr>()
        .map_err(|error| format!("Aptos REST listener must be an IP:port socket: {error}"))?;
    if !socket.ip().is_loopback() {
        return Err(format!(
            "Aptos REST listener must bind a loopback IP, not {socket}"
        ));
    }
    Ok(socket)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RouteMatch {
    Found(usize),
    MethodNotAllowed,
    NotFound,
}

fn segments(path: &str) -> impl Iterator<Item = &str> {
    let trimmed = path.strip_prefix('/').unwrap_or(path);
    let non_empty = !trimmed.is_empty();
    trimmed.split('/').take_while(move |_| non_empty)
}

fn path_matches(pattern: &str, path: &str) -> bool {
    let mut pattern = segments(pattern);
    let mut path = segments(path);
    loop {
        match (pattern.next(), path.next()) {
            (None, None) => return true,
            (Some(expected), Some(actual)) => {
                let placeholder = expected.starts_with('{') && expected.ends_with('}');
                if (!placeholder && expected != actual) || (placeholder && actual.is_empty()) {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

fn classify(method: &Method, path: &str) -> RouteMatch {
    let mut path_found = false;
    for (index, endpoint) in ENDPOINTS.iter().enumerate() {
        if path_matches(endpoint.pattern, path) {
            path_found = true;
            if endpoint.verb.matches(method) {
                return RouteMatch::Found(index);
            }
        }
    }
    if path_found {
        RouteMatch::MethodNotAllowed
    } else {
        RouteMatch::NotFound
    }
}

/// Check the production route table at listener startup.
///
/// # Errors
///
/// Names a duplicate route, a non-public route, or a listener/effect mismatch.
pub fn check_routes() -> Result<(), String> {
    let mut routes = BTreeSet::new();
    let mut problems = Vec::new();
    for endpoint in ENDPOINTS {
        if !routes.insert((endpoint.verb, endpoint.pattern)) {
            problems.push(format!(
                "{} {} has a duplicate route row",
                endpoint.verb.as_str(),
                endpoint.pattern
            ));
        }
        if endpoint.listener != Listener::Public {
            problems.push(format!("{} is not public", endpoint.pattern));
        }
        let consistent = matches!(
            (endpoint.effect, endpoint.answer),
            (Effect::Read, Answer::ChainRead)
                | (Effect::Read, Answer::MoveUnavailable { .. })
                | (Effect::TxSubmit, Answer::MoveUnavailable { .. })
        );
        if !consistent {
            problems.push(format!(
                "{} has inconsistent effect and answer rows",
                endpoint.pattern
            ));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

#[derive(Debug)]
struct RestError {
    status: StatusCode,
    error_code: &'static str,
    message: String,
    door: Option<&'static str>,
}

impl RestError {
    fn body(&self) -> serde_json::Value {
        serde_json::json!({
            "message": self.message,
            "error_code": self.error_code,
            "vm_error_code": null,
            "door": self.door,
            "package": "Aptos REST compatibility",
        })
    }
}

fn move_unavailable(endpoint: &Endpoint, door: &'static str) -> RestError {
    RestError {
        status: StatusCode::SERVICE_UNAVAILABLE,
        error_code: "move_execution_environment_unavailable",
        message: format!(
            "{} {} needs the Move execution environment; use {door}",
            endpoint.verb.as_str(),
            endpoint.pattern
        ),
        door: Some(door),
    }
}

fn chain_unavailable(detail: &str) -> RestError {
    RestError {
        status: StatusCode::SERVICE_UNAVAILABLE,
        error_code: "chain_read_unavailable",
        message: format!("Aptos node information is unavailable: {detail}; use bud_getStatus"),
        door: Some("bud_getStatus"),
    }
}

fn response(status: StatusCode, content_type: &'static str, body: String) -> HttpResponse {
    HttpResponse::builder()
        .status(status)
        .header(hyper::header::CONTENT_TYPE, content_type)
        .header(hyper::header::CACHE_CONTROL, "no-store")
        .body(HttpBody::from(body.clone()))
        .unwrap_or_else(|_| HttpResponse::new(HttpBody::from(body)))
}

fn json_response(status: StatusCode, body: serde_json::Value) -> HttpResponse {
    response(
        status,
        "application/json",
        serde_json::to_string(&body).unwrap_or_else(|_| {
            "{\"message\":\"JSON serialization failed\",\"error_code\":\"internal_error\"}"
                .to_string()
        }),
    )
}

fn error_response(error: RestError) -> HttpResponse {
    json_response(error.status, error.body())
}

fn healthy_response(syncing: bool) -> HttpResponse {
    if syncing {
        response(
            StatusCode::SERVICE_UNAVAILABLE,
            "text/plain; charset=utf-8",
            "aptos-node:syncing".to_string(),
        )
    } else {
        response(
            StatusCode::OK,
            "text/plain; charset=utf-8",
            "aptos-node:ok".to_string(),
        )
    }
}

fn proxy_error(status: StatusCode, code: &'static str, message: &str) -> HttpResponse {
    error_response(RestError {
        status,
        error_code: code,
        message: message.to_string(),
        door: None,
    })
}

/// An explicitly configured Aptos full node. Remote upstreams require HTTPS;
/// plain HTTP is limited to a numeric loopback peer for tests and local
/// deployments. Redirects stay disabled so an upstream cannot change origin.
#[derive(Clone)]
pub struct AptosUpstream {
    base: reqwest::Url,
    client: reqwest::Client,
}

impl AptosUpstream {
    pub fn parse(value: &str) -> Result<Self, String> {
        let mut base = reqwest::Url::parse(value)
            .map_err(|error| format!("Aptos upstream URL is invalid: {error}"))?;
        if base.host_str().is_none()
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
        {
            return Err(
                "Aptos upstream URL needs a host and no credentials, query, or fragment"
                    .to_string(),
            );
        }
        if base.path().trim_end_matches('/') != "/v1" {
            return Err("Aptos upstream URL must end in /v1".to_string());
        }
        let loopback = base
            .host_str()
            .and_then(|host| {
                let host = host
                    .strip_prefix('[')
                    .and_then(|host| host.strip_suffix(']'))
                    .unwrap_or(host);
                host.parse::<std::net::IpAddr>().ok()
            })
            .is_some_and(|host| host.is_loopback());
        if base.scheme() != "https" && !(base.scheme() == "http" && loopback) {
            return Err(
                "Aptos upstream must use HTTPS, or HTTP only with a numeric loopback host"
                    .to_string(),
            );
        }
        base.set_path("/v1");
        // Reqwest inherits the INV-08 hybrid-only TLS provider.
        crate::crypto::tls::install_default_provider();
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| format!("Aptos upstream HTTP client: {error}"))?;
        Ok(Self { base, client })
    }

    fn url_for(&self, uri: &hyper::Uri) -> Result<reqwest::Url, Box<HttpResponse>> {
        let suffix = uri.path_and_query().map_or("/v1", |value| value.as_str());
        let reject = || {
            Box::new(proxy_error(
                StatusCode::BAD_REQUEST,
                "invalid_aptos_path",
                "The Aptos request path is not a valid upstream URL",
            ))
        };
        let path_only = uri.path();
        let lower = suffix.to_ascii_lowercase();
        if !suffix.bytes().all(|b| (0x21..=0x7e).contains(&b))
            || path_only.contains('\\')
            || path_only.contains("//")
            || path_only.contains('@')
            || path_only.contains("..")
            || path_only.contains(';')
            || path_only
                .split('/')
                .any(|seg| seg == "." || seg == ".." || seg.starts_with('.') || seg.contains(';'))
            || lower.contains("%5c")
            || lower.contains("%2f")
            || lower.contains("%2e")
            || lower.contains("%40")
            || lower.contains("%3b")
            || lower.contains("%25")
            || lower.contains("%0d")
            || lower.contains("%0a")
            || lower.contains("%00")
        {
            return Err(reject());
        }
        // `base` already ends in `/v1`; require an exact `/v1` segment boundary
        // so `/v1admin`, `/v1\...`, or host-override paths can never escape `/v1`.
        let Some(relative) = suffix.strip_prefix("/v1") else {
            return Err(reject());
        };
        if !relative.is_empty() && !relative.starts_with('/') && !relative.starts_with('?') {
            return Err(reject());
        }
        let target = format!("{}{relative}", self.base.as_str().trim_end_matches('/'));
        let parsed = reqwest::Url::parse(&target).map_err(|_| reject())?;
        if parsed.scheme() != self.base.scheme()
            || parsed.host_str() != self.base.host_str()
            || parsed.port_or_known_default() != self.base.port_or_known_default()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || (parsed.path() != "/v1" && !parsed.path().starts_with("/v1/"))
        {
            return Err(reject());
        }
        Ok(parsed)
    }

    async fn forward<B>(&self, req: HttpRequest<B>, body_limit: usize) -> HttpResponse
    where
        B: hyper::body::Body<Data = hyper::body::Bytes> + Send + Unpin + 'static,
        B::Error: Send + 'static,
    {
        let (parts, mut incoming) = req.into_parts();
        let url = match self.url_for(&parts.uri) {
            Ok(url) => url,
            Err(response) => return *response,
        };
        if parts
            .headers
            .get(CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
            .is_some_and(|length| length > body_limit as u64)
        {
            return proxy_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "aptos_request_too_large",
                "The Aptos request body exceeds the listener limit",
            );
        }
        let mut body = Vec::new();
        while let Some(frame) = incoming.frame().await {
            let frame = match frame {
                Ok(frame) => frame,
                Err(_) => {
                    return proxy_error(
                        StatusCode::BAD_REQUEST,
                        "aptos_request_body_error",
                        "The Aptos request body could not be read",
                    )
                }
            };
            if let Some(chunk) = frame.data_ref() {
                if body.len().saturating_add(chunk.len()) > body_limit {
                    return proxy_error(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "aptos_request_too_large",
                        "The Aptos request body exceeds the listener limit",
                    );
                }
                body.extend_from_slice(chunk);
            }
        }

        let mut outgoing = self.client.request(parts.method, url);
        for name in [ACCEPT, CONTENT_TYPE] {
            if let Some(value) = parts.headers.get(name.clone()) {
                outgoing = outgoing.header(name, value.clone());
            }
        }
        let mut upstream = match outgoing.body(body).send().await {
            Ok(response) => response,
            Err(error) => {
                tracing::warn!("Aptos upstream request failed: {error}");
                return proxy_error(
                    StatusCode::BAD_GATEWAY,
                    "aptos_upstream_unavailable",
                    "The configured Aptos full node is unavailable",
                );
            }
        };
        if upstream
            .content_length()
            .is_some_and(|length| length > body_limit as u64)
        {
            return proxy_error(
                StatusCode::BAD_GATEWAY,
                "aptos_upstream_response_too_large",
                "The Aptos full node response exceeds the listener limit",
            );
        }
        let status = upstream.status();
        let headers = upstream.headers().clone();
        let mut body = Vec::new();
        while let Some(chunk) = match upstream.chunk().await {
            Ok(chunk) => chunk,
            Err(error) => {
                tracing::warn!("Aptos upstream response failed: {error}");
                return proxy_error(
                    StatusCode::BAD_GATEWAY,
                    "aptos_upstream_response_error",
                    "The Aptos full node response could not be read",
                );
            }
        } {
            if body.len().saturating_add(chunk.len()) > body_limit {
                return proxy_error(
                    StatusCode::BAD_GATEWAY,
                    "aptos_upstream_response_too_large",
                    "The Aptos full node response exceeds the listener limit",
                );
            }
            body.extend_from_slice(&chunk);
        }

        let mut builder = HttpResponse::builder().status(status);
        for (name, value) in &headers {
            if forward_response_header(name) {
                builder = builder.header(name.clone(), value.clone());
            }
        }
        builder.body(HttpBody::from(body)).unwrap_or_else(|_| {
            proxy_error(
                StatusCode::BAD_GATEWAY,
                "aptos_upstream_response_error",
                "The Aptos full node returned invalid response headers",
            )
        })
    }
}

fn forward_response_header(name: &HeaderName) -> bool {
    let blocked = [
        CONNECTION,
        CONTENT_LENGTH,
        hyper::header::TRANSFER_ENCODING,
        hyper::header::UPGRADE,
        hyper::header::SET_COOKIE,
        hyper::header::LOCATION,
    ];
    !blocked.iter().any(|candidate| name == candidate)
        && !name.as_str().starts_with("access-control-")
        && !matches!(
            name.as_str(),
            "keep-alive" | "proxy-authenticate" | "proxy-authorization" | "te" | "trailer"
        )
}

/// The Aptos node-information view of one Budlum head block.
///
/// Aptos ledger versions and Budlum block heights are different consensus
/// concepts. Until the Move worker has a versioned ledger, this delivery uses
/// the head height only as the compatibility progress counter. Every route
/// that would interpret that counter as a Move transaction version refuses.
fn node_info_response(head: Block, has_genesis: bool) -> Result<serde_json::Value, RestError> {
    if !has_genesis {
        return Err(chain_unavailable(
            "the oldest ledger version cannot be established on this pruned node",
        ));
    }
    let ledger_timestamp = head
        .timestamp
        .checked_mul(1_000)
        .ok_or_else(|| chain_unavailable("the head timestamp does not fit Aptos microseconds"))?;
    Ok(serde_json::json!({
        "chain_id": BUDLUM_APTOS_CHAIN_ID,
        "epoch": head.epoch.to_string(),
        "ledger_version": head.index.to_string(),
        "oldest_ledger_version": "0",
        "ledger_timestamp": ledger_timestamp.to_string(),
        "node_role": "full_node",
        "oldest_block_height": "0",
        "block_height": head.index.to_string(),
        "git_hash": option_env!("BUDLUM_GIT_HASH").unwrap_or("unknown"),
    }))
}

/// The chain-backed Aptos REST handler wired into the node HTTP service.
#[derive(Clone)]
pub struct AptosGateway {
    chain: ChainHandle,
    node: NodeClient,
    upstream: Option<AptosUpstream>,
}

impl AptosGateway {
    #[must_use]
    pub fn new(chain: ChainHandle, node: NodeClient) -> Self {
        Self {
            chain,
            node,
            upstream: None,
        }
    }

    #[must_use]
    pub fn with_upstream(mut self, upstream: AptosUpstream) -> Self {
        self.upstream = Some(upstream);
        self
    }

    async fn node_info(&self) -> Result<serde_json::Value, RestError> {
        let height = self.chain.get_height().await;
        let head = self
            .chain
            .get_block(height)
            .await
            .ok_or_else(|| chain_unavailable("the head block is not available"))?;
        let has_genesis = self.chain.get_block(0).await.is_some();
        node_info_response(head, has_genesis)
    }

    /// Forward only known table routes when an upstream is configured. Bad
    /// methods and unknown paths are answered locally and never read a body.
    pub async fn handle_request<B>(&self, req: HttpRequest<B>, body_limit: usize) -> HttpResponse
    where
        B: hyper::body::Body<Data = hyper::body::Bytes> + Send + Unpin + 'static,
        B::Error: Send + 'static,
    {
        let method = req.method().clone();
        let path = req.uri().path().to_string();
        match (&self.upstream, classify(&method, &path)) {
            (Some(upstream), RouteMatch::Found(_)) => upstream.forward(req, body_limit).await,
            _ => self.handle(&method, &path).await,
        }
    }

    /// Answer one classified REST request locally. POST bodies are not read
    /// while the Move worker is absent: a named refusal must not become a body
    /// parser or an allocation door.
    pub async fn handle(&self, method: &Method, path: &str) -> HttpResponse {
        match classify(method, path) {
            RouteMatch::NotFound => error_response(RestError {
                status: StatusCode::NOT_FOUND,
                error_code: "not_found",
                message: format!("No Aptos REST route matches {path}"),
                door: None,
            }),
            RouteMatch::MethodNotAllowed => error_response(RestError {
                status: StatusCode::METHOD_NOT_ALLOWED,
                error_code: "method_not_allowed",
                message: format!("{method} is not allowed for {path}"),
                door: None,
            }),
            RouteMatch::Found(index) => {
                let Some(endpoint) = ENDPOINTS.get(index) else {
                    return error_response(chain_unavailable("route index out of bounds"));
                };
                match endpoint.answer {
                    Answer::ChainRead if endpoint.pattern == "/v1/-/healthy" => {
                        healthy_response(self.node.is_syncing())
                    }
                    Answer::ChainRead if endpoint.pattern == "/v1" => {
                        match self.node_info().await {
                            Ok(info) => json_response(StatusCode::OK, info),
                            Err(error) => error_response(error),
                        }
                    }
                    Answer::MoveUnavailable { door } => {
                        error_response(move_unavailable(endpoint, door))
                    }
                    Answer::ChainRead => error_response(chain_unavailable(
                        "a chain-read route has no production handler",
                    )),
                }
            }
        }
    }
}

const fn route(pattern: &'static str, effect: CompatEffect) -> CompatMethodClass {
    CompatMethodClass::new(pattern, CompatListener::Public, effect)
}

/// Complete Aptos `/v1` REST route table (all 18 routes).
pub const APTOS_REST_ROUTES: &[CompatMethodClass] = &[
    route("GET /v1", CompatEffect::Read),
    route("GET /v1/-/healthy", CompatEffect::Read),
    route("GET /v1/accounts/{addr}", CompatEffect::Read),
    route("GET /v1/accounts/{addr}/resources", CompatEffect::Read),
    route(
        "GET /v1/accounts/{addr}/resource/{type}",
        CompatEffect::Read,
    ),
    route("GET /v1/accounts/{addr}/modules", CompatEffect::Read),
    route("GET /v1/accounts/{addr}/module/{name}", CompatEffect::Read),
    route("GET /v1/accounts/{addr}/transactions", CompatEffect::Read),
    route("POST /v1/transactions", CompatEffect::TxSubmit),
    route("POST /v1/transactions/simulate", CompatEffect::Read),
    route("GET /v1/transactions/by_hash/{h}", CompatEffect::Read),
    route("GET /v1/transactions/wait_by_hash/{h}", CompatEffect::Read),
    route("GET /v1/transactions/by_version/{v}", CompatEffect::Read),
    route("POST /v1/view", CompatEffect::Read),
    route("GET /v1/estimate_gas_price", CompatEffect::Read),
    route("GET /v1/blocks/by_height/{h}", CompatEffect::Read),
    route("POST /v1/tables/{handle}/item", CompatEffect::Read),
    route(
        "GET /v1/accounts/{addr}/events/{creation_number}",
        CompatEffect::Read,
    ),
];

/// Minimal HTTP response model for Aptos `/v1` REST handlers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AptosRestResponse {
    pub status: u16,
    pub body: serde_json::Value,
}

impl AptosRestResponse {
    fn unavailable(door: &'static str) -> Self {
        Self {
            status: 503,
            body: serde_json::json!({
                "message": format!("not served on this REST surface; use {door}"),
                "door": door,
            }),
        }
    }
}

/// Aptos `/v1` REST compatibility gateway (`state` is read-only).
#[derive(Debug, Clone)]
pub struct AptosCompatGateway {
    config: AptosCompatConfig,
    block_height: u64,
    now_secs: u64,
}

impl AptosCompatGateway {
    #[must_use]
    pub fn new(config: AptosCompatConfig, block_height: u64, now_secs: u64) -> Self {
        Self {
            config,
            block_height,
            now_secs,
        }
    }

    pub(crate) fn handle_rest(
        &mut self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        state: &AccountState,
    ) -> AptosRestResponse {
        let _ = &self.config;
        match (method, path) {
            ("GET", "/v1") => AptosRestResponse {
                status: 200,
                body: serde_json::json!({
                    "chain_id": BUDLUM_APTOS_CHAIN_ID,
                    "epoch": "1",
                    "ledger_version": self.block_height.to_string(),
                    "block_height": self.block_height.to_string(),
                    "ledger_timestamp": (self.now_secs * 1_000_000).to_string(),
                    "node_role": "full_node",
                }),
            },
            ("GET", "/v1/-/healthy") => AptosRestResponse {
                status: 200,
                body: serde_json::json!({ "message": "aptos-node:ok" }),
            },
            ("GET", "/v1/estimate_gas_price") => AptosRestResponse::unavailable("bud_gasPrice"),
            ("POST", "/v1/transactions") => {
                let Some(raw) = body else {
                    return AptosRestResponse {
                        status: 400,
                        body: serde_json::json!({ "message": "missing BCS transaction body" }),
                    };
                };
                if raw.len() > crate::rpc::compat::ethereum::MAX_COMPAT_REQUEST_BYTES {
                    return AptosRestResponse {
                        status: 413,
                        body: serde_json::json!({
                            "message": "Aptos transaction body exceeds MAX_COMPAT_REQUEST_BYTES"
                        }),
                    };
                }
                let env = ForeignTx::Aptos {
                    raw_bcs: raw.to_vec(),
                    direct_native_pq_recipient: None,
                };
                match state
                    .execution_state
                    .foreign_lane
                    .validate_envelope_readonly(&state.execution_state, &env, self.now_secs)
                {
                    // The envelope is good, but this gateway hands it to no
                    // mempool: `202` would tell a wallet it was sent.
                    Ok(_) => AptosRestResponse::unavailable("bud_sendRawTransaction"),
                    Err(e) => AptosRestResponse {
                        status: 400,
                        body: serde_json::json!({ "message": e.to_string() }),
                    },
                }
            }
            ("POST", "/v1/transactions/simulate" | "/v1/view") => {
                if body.is_some_and(|raw| {
                    raw.len() > crate::rpc::compat::ethereum::MAX_COMPAT_REQUEST_BYTES
                }) {
                    return AptosRestResponse {
                        status: 413,
                        body: serde_json::json!({
                            "message": "Aptos request body exceeds MAX_COMPAT_REQUEST_BYTES"
                        }),
                    };
                }
                AptosRestResponse::unavailable("bud_txPrecheck")
            }
            ("GET", p) if p.starts_with("/v1/accounts/") => {
                let rest = p.trim_start_matches("/v1/accounts/");
                let mut parts = rest.split('/');
                let addr_seg = parts.next().unwrap_or("");
                let sub_seg = parts.next();
                if parts.next().is_some() || matches!(sub_seg, Some(s) if s != "resources") {
                    return AptosRestResponse {
                        status: 404,
                        body: serde_json::json!({ "message": "route not found" }),
                    };
                }
                let hex_str = addr_seg.strip_prefix("0x").unwrap_or(addr_seg);
                let Ok(bytes) = hex::decode(hex_str) else {
                    return AptosRestResponse {
                        status: 400,
                        body: serde_json::json!({ "message": "bad account hex" }),
                    };
                };
                let Ok(auth32) = <[u8; 32]>::try_from(bytes.as_slice()) else {
                    return AptosRestResponse {
                        status: 400,
                        body: serde_json::json!({ "message": "expected 32-byte auth key" }),
                    };
                };
                let bud_addr = derive_foreign_account(ForeignScheme::Aptos, &auth32);
                let seq = state
                    .execution_state
                    .foreign_lane
                    .accounts
                    .get(&bud_addr)
                    .map_or(0u64, |r| r.next_nonce);
                let octas = state.get_attos_balance(&bud_addr) / ATTOS_PER_OCTA;
                if sub_seg == Some("resources") {
                    return AptosRestResponse {
                        status: 200,
                        body: serde_json::json!([{
                            "type": "0x1::coin::CoinStore<0x1::aptos_coin::AptosCoin>",
                            "data": { "coin": { "value": octas.to_string() } }
                        }]),
                    };
                }
                AptosRestResponse {
                    status: 200,
                    body: serde_json::json!({
                        "sequence_number": seq.to_string(),
                        "authentication_key": format!("0x{}", hex::encode(auth32)),
                    }),
                }
            }
            _ => AptosRestResponse {
                status: 404,
                body: serde_json::json!({ "message": "route not found" }),
            },
        }
    }
}

/// Evaluates an Aptos REST v1 HTTP request against read-only `state` (`18549`).
///
/// exposed for: wire-level Aptos REST handler.
#[must_use]
pub fn handle_aptos_rest(
    state: &AccountState,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> (u16, String) {
    if body.is_some_and(|b| b.len() > crate::rpc::compat::ethereum::MAX_COMPAT_REQUEST_BYTES) {
        return (
            413,
            serde_json::json!({ "message": "payload too large" }).to_string(),
        );
    }
    let mut gw = AptosCompatGateway::new(AptosCompatConfig::default(), 0, 0);
    let resp = gw.handle_rest(method, path, body, state);
    (resp.status, resp.body.to_string())
}

#[cfg(test)]
mod upstream_tests {
    use super::*;

    #[test]
    fn aptos_upstream_url_for_blocks_v1_prefix_escapes() {
        let upstream = AptosUpstream::parse("https://aptos.example.org/v1").unwrap();

        for bad in [
            "/v1\\admin",
            "/v1%5cadmin",
            "/v1/../secret",
            "/v1/..%2fsecret",
            "/v1admin",
            "/v1@evil.com/accounts",
            "/v1//evil.com",
            "/other",
        ] {
            let uri: hyper::Uri = bad.parse().unwrap();
            assert!(
                upstream.url_for(&uri).is_err(),
                "expected url_for to reject escaping path `{bad}`"
            );
        }

        for ok in ["/v1", "/v1/", "/v1/accounts/0x01", "/v1?limit=10"] {
            let uri: hyper::Uri = ok.parse().unwrap();
            let parsed = upstream.url_for(&uri).expect("valid /v1 path");
            assert_eq!(parsed.host_str(), Some("aptos.example.org"));
            assert!(
                parsed.path() == "/v1" || parsed.path().starts_with("/v1/"),
                "unexpected upstream path {}",
                parsed.path()
            );
        }
    }

    #[test]
    fn aptos_upstream_url_for_rejects_encoded_and_matrix_traversals() {
        let upstream = AptosUpstream::parse("https://aptos.example.org/v1").unwrap();
        for bad in [
            "/v1/accounts/..;x/secret",
            "/v1/accounts/.;/secret",
            "/v1/accounts/%2e/..%2fadmin",
            "/v1/accounts/%252e%252e/admin",
            "/v1/accounts/0x01%3badmin=1",
            "/v1/accounts/0x01%0d%0aX-Inj:1",
            "/v1/accounts/./secret",
        ] {
            let uri: hyper::Uri = bad.parse().unwrap();
            assert!(
                upstream.url_for(&uri).is_err(),
                "encoded or matrix traversal {bad} must be refused"
            );
        }
    }

    #[test]
    fn aptos_compat_gateway_rejects_oversized_tx_and_smuggled_account_routes() {
        let state = crate::core::account::AccountState::new();
        let mut gw = super::AptosCompatGateway::new(super::AptosCompatConfig::default(), 1, 100);
        let big = vec![b'a'; crate::rpc::compat::ethereum::MAX_COMPAT_REQUEST_BYTES + 1];
        let over = gw.handle_rest("POST", "/v1/transactions", Some(&big), &state);
        assert_eq!(
            over.status, 413,
            "oversized POST /v1/transactions must return 413"
        );
        let over_sim = gw.handle_rest("POST", "/v1/transactions/simulate", Some(&big), &state);
        assert_eq!(over_sim.status, 413, "oversized simulate must return 413");
        let double_prefix = gw.handle_rest("GET", "/v1/accounts/0x0x01/resources", None, &state);
        assert_eq!(
            double_prefix.status, 400,
            "double 0x prefix must be refused"
        );
        let extra_suffix = gw.handle_rest("GET", "/v1/accounts/0x01/extra", None, &state);
        assert_eq!(
            extra_suffix.status, 404,
            "unknown account suffix must be refused"
        );
    }
}
