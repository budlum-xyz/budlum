//! The B.U.D. JSON-RPC service (`bud_storage*`), served by the node.
//!
//! The chain actor owns one [`BudRpcService`] and answers every
//! `bud_storage*` method the server declares through
//! [`BudRpcService::handle_in`], against the live [`BudRegistry`], the NFT
//! registry and the node's [`NetworkSymbolSource`]. There is no second copy
//! of these reads in the server.
//!
//! * Chain reads: `bud_storageGetObject`, `bud_storageGetPlacement`,
//!   `bud_storageGetCustody`, `bud_storageGetGrant` (the 112-byte row and its
//!   status), `bud_storageGetLineage` (an NFT's lineage chain, checked),
//!   `bud_storageGetNftObject` (the record an NFT names),
//!   `bud_storageGetCatalog` (where a wallet's catalog stands),
//!   `bud_storageGetPartyRecords` (a party record, or every record an
//!   address is a party to).
//! * Planning: `bud_storagePlan` (the canonical layout, fault base,
//!   placement epoch and fee for a length, standalone and as a delta).
//! * Symbols and paid public decode: `bud_storageGetSymbols`,
//!   `bud_storageGetContent`, `bud_storageGetText` (a line range of public
//!   text).
//! * Unsigned transaction bodies: `bud_storagePrepareBurn`,
//!   `bud_storagePrepareRenew`. Every write is an ordinary signed
//!   transaction.
//! * Gateway uploads, for a user who reaches only this node: an upload
//!   session (`bud_storageUploadOpen`, `bud_storageUploadAppend`,
//!   `bud_storageUploadFinish`) codes the content and queues it for
//!   delivery; the owner signs its `RegisterObject` naming this gateway, and
//!   once the registration is on chain the node pushes every share to its
//!   holder (`crate::network::gateway_delivery`). `bud_storageUploadStatus`
//!   counts the shares delivered. Content above `MAX_BUFFERED_UPLOAD_BYTES`
//!   runs on an upload ticket, waits on disk and is coded in the background
//!   ([`super::gateway_spool`]); the status then names its objects.
//! * Node-local doors, not served on the public RPC: `bud_storageFetchBundle`
//!   and `bud_storageAuditRepairSymbol`.
//!
//! Coding and sealing happen on the client. The node never assembles frames
//! of an object for a viewer and never holds a sealed object's plaintext.

use super::access_tiering::AccessTierTracker;
use super::content_gateway::BudContentGateway;
use super::content_ref::ContentRef;
use super::delivery::{DeliveryQueue, Push, UploadKey};
use super::fountain::Symbol;
use super::gateway_spool::{GatewaySettings, SegmentJob, SpoolDone, SpoolJob};
use super::limits::{BudLimits, Profile};
use super::maintenance::BudStorageMetrics;
use super::placement::Durability;
use super::registry::{Address, BudQuery, BudRegistry, NftId, ObjectKey};
use super::repair::verify_repaired_symbol;

use super::symbol_protocol::SymbolPeerLimiter;
use super::tx::BudTx;
use super::upload::UploadSessionManager;
use super::view::{fallback_decode_public, NetworkSymbolSource, PaidViewReceipt, ViewBudError};
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// The `bud_storage*` methods the public RPC serves, every one answered by
/// [`BudRpcService::handle_in`].
pub const BUD_RPC_METHODS: &[&str] = &[
    "bud_storageGetObject",
    "bud_storageGetPlacement",
    "bud_storageGetCustody",
    "bud_storageGetGrant",
    "bud_storageGetLineage",
    "bud_storageGetNftObject",
    "bud_storageGetPartyRecords",
    "bud_storageGetCatalog",
    "bud_storageGetPointer",
    "bud_storageSince",
    "bud_storageGetBoard",
    "bud_storageFindBase",
    "bud_storageFindRoot",
    "bud_storageOfferTraces",
    "bud_storageGetRetirement",
    "bud_storageResolveLink",
    "bud_storageGetSale",
    "bud_storagePlan",
    "bud_storageGetSymbols",
    "bud_storageGetContent",
    "bud_storageGetText",
    "bud_storagePrepareBurn",
    "bud_storagePrepareRenew",
    "bud_storageUploadOpen",
    "bud_storageUploadAppend",
    "bud_storageUploadFinish",
    "bud_storageUploadStatus",
    "bud_storageGetTicket",
    "bud_storagePutMember",
    "bud_storageGetMember",
    "bud_storageFindMember",
];

/// Node-local methods of the same service, for the custody streams; the
/// public RPC does not serve them.
pub const BUD_LOCAL_METHODS: &[&str] = &["bud_storageFetchBundle", "bud_storageAuditRepairSymbol"];

/// The most lines one `bud_storageGetText` answer carries.
/// A client pages through a longer text.
const MAX_TEXT_LINES: u64 = 10_000;

/// What a request is answered against.
#[derive(Clone, Copy)]
pub struct BudRpcView<'a> {
    /// The live B.U.D. registry.
    pub registry: &'a BudRegistry,
    /// The NFT registry, for lineage reads; absent in a store-only context.
    pub nfts: Option<&'a crate::socialfi::NftRegistry>,
    /// The chain's current epoch.
    pub epoch: u64,
    /// The accounts and the chain id, for a ticket's signature; absent in a
    /// store-only context.
    pub accounts: Option<(&'a crate::core::account::AccountState, u64)>,
}

fn parse_hex32(val: Option<&Value>, field: &str) -> Result<[u8; 32], String> {
    let raw = val
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing hex string `{field}`"))?;
    let trimmed = raw.strip_prefix("0x").unwrap_or(raw);
    let bytes = hex::decode(trimmed).map_err(|e| format!("invalid hex `{field}`: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!("`{field}` must be 32 bytes, got {}", bytes.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// `traces` (16 hex digits each) and `looks` (528 hex digits each) of a
/// request, no more than one question may send.
fn parse_traces(params: &Value) -> Result<(Vec<u64>, Vec<bud_codec::jpeg::copy::Look>), String> {
    use super::reference::traces::{ASKED, LOOKS};
    use bud_codec::jpeg::copy::Look;
    let list = |name: &str, most: usize| -> Result<Vec<&str>, String> {
        let Some(items) = params.get(name) else {
            return Ok(Vec::new());
        };
        let items = items
            .as_array()
            .ok_or_else(|| format!("invalid `{name}`: expected a list"))?;
        if items.len() > most {
            return Err(format!("invalid `{name}`: at most {most}"));
        }
        items
            .iter()
            .map(|v| {
                v.as_str()
                    .ok_or_else(|| format!("invalid `{name}`: expected hex strings"))
            })
            .collect()
    };
    let traces = list("traces", ASKED)?
        .into_iter()
        .map(|t| {
            Some(t)
                .filter(|t| t.len() == 16)
                .and_then(|t| u64::from_str_radix(t, 16).ok())
                .ok_or_else(|| "invalid `traces`: expected 16 hex digits each".to_string())
        })
        .collect::<Result<_, _>>()?;
    let looks = list("looks", LOOKS)?
        .into_iter()
        .map(|l| {
            hex::decode(l)
                .ok()
                .and_then(|b| <[u8; Look::BYTES]>::try_from(b).ok())
                .and_then(|b| Look::from_bytes(&b))
                .ok_or_else(|| {
                    format!(
                        "invalid `looks`: expected {} hex digits each",
                        Look::BYTES * 2
                    )
                })
        })
        .collect::<Result<_, _>>()?;
    Ok((traces, looks))
}

fn parse_hex_bytes(val: Option<&Value>, field: &str) -> Result<Vec<u8>, String> {
    let raw = val
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing hex string `{field}`"))?;
    let trimmed = raw.strip_prefix("0x").unwrap_or(raw);
    hex::decode(trimmed).map_err(|e| format!("invalid hex `{field}`: {e}"))
}

/// The per-client bucket [`UploadSessionManager`] caps concurrent sessions on.
///
/// The upload door used to pass `[0u8; 16]` for every caller, so the cap the
/// manager keeps per client was really one global cap: `MAX_CONCURRENT_SESSIONS_PER_IP`
/// uploads, from anybody, and the next honest uploader was refused. A request
/// that carries an address gets that address's bucket; one that does not is
/// bucketed by its own account, which keeps one account from spending another
/// account's allowance and cannot be shared by a crowd.
///
/// The public RPC writes `client_ip` itself, from the address it resolved for
/// the connection, and drops whatever the caller put there
/// (`upload_request_with_caller_ip` in `src/rpc/server.rs`). Read from the
/// caller, the field let one client name a new address on every call and
/// take every session the gateway has.
fn upload_client_bucket(params: &Value, account: &Address) -> Result<[u8; 16], String> {
    if let Some(raw) = params.get("client_ip").and_then(Value::as_str) {
        let text = raw.trim();
        let parsed = text
            .parse::<std::net::IpAddr>()
            .or_else(|_| text.parse::<std::net::SocketAddr>().map(|addr| addr.ip()))
            .map_err(|_| String::from("invalid `client_ip`"))?;
        // An IPv4 caller is bucketed by its IPv4-mapped IPv6 form, so both
        // families land in one 16-byte key without a partial copy. An IPv6
        // caller is bucketed by its /64: one host is handed the whole of it,
        // and a session under each of its addresses would fill the gateway.
        return Ok(match crate::rpc::server::rate_limit_bucket_key(parsed) {
            std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
            std::net::IpAddr::V6(v6) => v6.octets(),
        });
    }
    let mut bucket = [0u8; 16];
    if let Some(head) = account.first_chunk::<16>() {
        bucket.copy_from_slice(head);
    }
    Ok(bucket)
}

/// Stateful node-local B.U.D. RPC endpoint holding upload sessions, the
/// paid-view replay cache and the symbol request limiter.
pub struct BudRpcService {
    uploads: UploadSessionManager,
    delivery: DeliveryQueue,
    desk: super::volume_desk::VolumeDesk,
    tiers: AccessTierTracker,
    limiter: SymbolPeerLimiter,
    /// What public contents left behind, as their uploaders told it.
    traces: super::reference::traces::TraceIndex,
    metrics: BudStorageMetrics,
    consumed_paid_views: BTreeSet<[u8; 32]>,
    /// When the spool was last cleared of files nobody names.
    swept_at: u64,
}

/// How long a caller waits before it asks a full spool again.
const SPOOL_RETRY_SECS: u64 = 60;

/// Seconds between two looks for left-over spool files.
const SWEEP_SECS: u64 = 60;

impl Default for BudRpcService {
    fn default() -> Self {
        Self {
            uploads: UploadSessionManager::new(BudLimits::default()),
            delivery: DeliveryQueue::default(),
            desk: super::volume_desk::VolumeDesk::default(),
            tiers: AccessTierTracker::default(),
            limiter: SymbolPeerLimiter::default(),
            traces: super::reference::traces::TraceIndex::default(),
            metrics: BudStorageMetrics::default(),
            consumed_paid_views: BTreeSet::new(),
            swept_at: 0,
        }
    }
}

/// Whether the content of an object is sealed.
fn is_sealed(entry: &super::registry::ObjectEntry) -> bool {
    entry.record.content_id.kind == super::content_id::ContentIdKind::Sealed
}

impl BudRpcService {
    /// What this node counted of the reads it served.
    #[must_use]
    pub const fn access(&self) -> &AccessTierTracker {
        &self.tiers
    }

    /// Follow the operator's gateway settings, and take up what a former
    /// run left in the spool.
    pub fn set_gateway(&mut self, settings: GatewaySettings) {
        if let Some(dir) = settings.spool_dir.clone() {
            self.delivery.set_spool(dir);
        }
        self.uploads.set_settings(settings);
    }

    /// Whether a session of `declared_len` bytes has to wait for room.
    fn must_wait(&self, declared_len: u64) -> bool {
        if !self.delivery.has_room() {
            return true;
        }
        let settings = self.uploads.settings();
        let held = self
            .uploads
            .reserved_bytes()
            .saturating_add(self.delivery.bytes());
        settings.spool_dir.is_some()
            && declared_len <= settings.spool_max_bytes
            && held.saturating_add(declared_len) > settings.spool_max_bytes
    }

    /// One round of the spool's worker: `done` is what the last round's job
    /// gave. Returns the next session to code while the worker is `free`.
    pub fn spool_work(
        &mut self,
        registry: &BudRegistry,
        epoch: u64,
        (done, free): (Option<SpoolDone>, bool),
        now_sec: u64,
    ) -> Option<SpoolJob> {
        self.uploads.set_params(registry.params());
        self.uploads.purge_expired(now_sec);
        if let Some(done) = done {
            let (objects, account, ticket) = self.uploads.coded(done, registry, now_sec);
            for object in objects {
                let key = object.record.commitment;
                if let Err(e) = self
                    .delivery
                    .enqueue_stored(object, account, ticket, now_sec)
                {
                    // A sealed object's name is written into no log.
                    if registry.object(&key).is_none_or(is_sealed) {
                        tracing::error!("an upload is not queued: {e:?}");
                    } else {
                        tracing::error!("{} is not queued: {e:?}", hex::encode(key));
                    }
                }
            }
        }
        if !free {
            return None;
        }
        // No job is under way, so every file nobody names is left over.
        if let Some(dir) = self.uploads.settings().spool_dir.as_deref() {
            if self.swept_at.saturating_add(SWEEP_SECS) <= now_sec {
                self.swept_at = now_sec;
                super::gateway_spool::sweep(
                    dir,
                    self.uploads.files().chain(self.delivery.files()),
                    self.delivery.stored(),
                );
            }
        }
        self.uploads.next_job(registry.params(), epoch)
    }

    /// Take an object this node coded on its own into the delivery queue, for
    /// `account` to register.
    ///
    /// # Errors
    ///
    /// The node has no spool, the object's file is not whole in it, or the
    /// queue does not take it.
    pub fn keep_object(
        &mut self,
        object: super::gateway_spool::StoredObject,
        account: Address,
        now_sec: u64,
    ) -> Result<(), String> {
        let settings = self.uploads.settings();
        let dir = settings
            .spool_dir
            .as_deref()
            .ok_or("this node has no spool")?;
        if !object.is_whole(dir) {
            return Err("the object's file is not in the spool".into());
        }
        self.delivery
            .enqueue_stored(object, account, None, now_sec)
            .map_err(|e| format!("{e:?}"))
    }

    /// The pushes due now from the delivery queue
    /// ([`DeliveryQueue::due`]), and the stored segments to code and send
    /// ([`DeliveryQueue::due_segments`]), those only when a coder is free
    /// for them.
    pub fn take_deliveries(
        &mut self,
        registry: &BudRegistry,
        coder_free: bool,
        now_sec: u64,
    ) -> (Vec<Push>, Vec<SegmentJob>) {
        (
            self.delivery.due(registry, now_sec),
            if coder_free {
                self.delivery.due_segments(registry, now_sec)
            } else {
                Vec::new()
            },
        )
    }

    /// A stored object that does not code ([`DeliveryQueue::fail`]).
    pub fn fail_delivery(&mut self, upload: &UploadKey, reason: String, now_sec: u64) {
        self.delivery.fail(upload, reason, now_sec);
    }

    /// The outcome of one push ([`DeliveryQueue::report`]).
    pub fn report_delivery(&mut self, push: &Push, outcome: Result<usize, String>, now_sec: u64) {
        self.delivery.report(push, outcome, now_sec);
    }

    /// One round of the volume worker ([`super::volume_desk::VolumeDesk::work`]);
    /// a coded volume enters the delivery queue.
    pub fn volume_work<N: NetworkSymbolSource>(
        &mut self,
        accounts: &crate::core::account::AccountState,
        gateway: Address,
        done: (Option<super::volume_desk::VolumeDone>, bool),
        network: &N,
        now_sec: u64,
    ) -> super::volume_desk::VolumeWork {
        self.desk.hold(
            self.uploads
                .tickets()
                .chain(self.delivery.waiting_tickets(&accounts.bud))
                .collect(),
        );
        let delivery = &mut self.delivery;
        self.desk.work(accounts, gateway, done, network, |upload| {
            let key = upload.record.commitment;
            if delivery
                .enqueue(
                    super::upload::FinishedUploadSession::volume(upload, gateway),
                    now_sec,
                )
                .is_err()
            {
                tracing::error!(
                    "the delivery queue is full: volume {} is not delivered",
                    hex::encode(key)
                );
            }
        })
    }

    /// `bud_storageFindBase` by traces and looks: at most sixteen live
    /// public objects a QR video may lean on, the nearest first.
    fn near_by_traces(&mut self, params: &Value, registry: &BudRegistry) -> Result<Value, String> {
        let (traces, looks) = parse_traces(params)?;
        let mut candidates = Vec::new();
        for key in self.traces.near(traces, &looks) {
            if registry.object(&key).is_none() {
                self.traces.remove(&key);
                continue;
            }
            if let Some(found) = registry.source_candidate(&key) {
                candidates.push(found);
            }
            if candidates.len() == super::film::MAX_SOURCES {
                break;
            }
        }
        Ok(json!({ "candidates": candidates }))
    }

    /// `bud_storageGetTicket`, `bud_storagePutMember`,
    /// `bud_storageGetMember` and `bud_storageFindMember`.
    fn handle_members<N: NetworkSymbolSource>(
        &mut self,
        method: &str,
        params: &Value,
        view: BudRpcView<'_>,
        network: &N,
        now_sec: u64,
    ) -> Result<Value, String> {
        let registry = view.registry;
        let number = |name: &str| params.get(name).and_then(Value::as_u64);
        match method {
            "bud_storageGetTicket" => {
                let id = parse_hex32(params.get("ticket"), "ticket")?;
                let Some(ticket) = registry.ticket(&id) else {
                    return Ok(Value::Null);
                };
                // With `len` and `lifetime_epochs`, the next member's price
                // and the total its uploader has to sign for it.
                let price = match (number("len"), number("lifetime_epochs")) {
                    (Some(len), Some(epochs)) => Some(super::volume_desk::member_price(
                        registry,
                        ticket.terms.class,
                        len,
                        view.epoch,
                        epochs,
                    )?),
                    _ => None,
                };
                let signed = self.desk.signed_total(&id);
                Ok(json!({
                    "ticket": hex::encode(id),
                    "owner": hex::encode(ticket.owner),
                    "gateway": hex::encode(ticket.terms.gateway),
                    "class": ticket.terms.class.name(),
                    "max_bytes": ticket.terms.max_bytes,
                    "lifetime_epochs": ticket.terms.lifetime_epochs,
                    "atoms_left": ticket.left,
                    "bytes_registered": ticket.registered,
                    "ends_epoch": ticket.ends,
                    "signed_total": signed,
                    "price": price,
                    "next_total": price.map(|p| signed.saturating_add(p)),
                }))
            }
            "bud_storagePutMember" => {
                let (accounts, chain_id) = view
                    .accounts
                    .ok_or_else(|| String::from("this node takes no volume members"))?;
                let ticket = parse_hex32(params.get("ticket"), "ticket")?;
                let owner = match params.get("owner") {
                    None | Some(Value::Null) => {
                        registry
                            .ticket(&ticket)
                            .ok_or_else(|| String::from("no such ticket"))?
                            .owner
                    }
                    some => parse_hex32(some, "owner")?,
                };
                let content = parse_hex_bytes(params.get("content_hex"), "content_hex")?;
                let taken = self.desk.put(
                    accounts,
                    chain_id,
                    super::volume_desk::MemberOffer {
                        ticket,
                        owner,
                        content: &content,
                        lifetime_epochs: number("lifetime_epochs")
                            .ok_or_else(|| String::from("missing `lifetime_epochs`"))?,
                        total: number("signed_total")
                            .ok_or_else(|| String::from("missing `signed_total`"))?,
                        keys: parse_hex_bytes(params.get("keys_hex"), "keys_hex")?,
                        signature: parse_hex_bytes(params.get("signature_hex"), "signature_hex")?,
                    },
                )?;
                Ok(json!({
                    "content_digest": hex::encode(taken.content),
                    "price": taken.price,
                    "signed_total": taken.total,
                    "ends_epoch": taken.ends,
                }))
            }
            "bud_storageGetMember" => {
                let volume: ObjectKey = parse_hex32(params.get("volume"), "volume")?;
                let index = number("index")
                    .and_then(|i| u32::try_from(i).ok())
                    .ok_or_else(|| String::from("missing `index`"))?;
                self.member_answer(registry, &volume, index, network, now_sec)
            }
            _ => {
                let content = parse_hex32(params.get("content_id"), "content_id")?;
                // An NFT names its member's place on the chain itself.
                let place = self.desk.find(&content).or_else(|| {
                    registry
                        .bound_members()
                        .find(|(_, b)| b.content == content)
                        .map(|(_, b)| (b.volume, b.index))
                });
                let Some((volume, index)) = place else {
                    return Ok(Value::Null);
                };
                if self.desk.is_waiting(&volume) {
                    return Ok(json!({
                        "volume": hex::encode(volume),
                        "index": index,
                        "status": "registering",
                    }));
                }
                self.member_answer(registry, &volume, index, network, now_sec)
            }
        }
    }

    fn member_answer<N: NetworkSymbolSource>(
        &mut self,
        registry: &BudRegistry,
        volume: &ObjectKey,
        index: u32,
        network: &N,
        now_sec: u64,
    ) -> Result<Value, String> {
        // One bucket a volume, as symbol reads have one a holder.
        self.limiter
            .check_symbol_request(
                volume,
                &super::symbol_protocol::SymbolRangeRequest {
                    object: *volume,
                    segment: 0,
                    first_esi: 0,
                    count: 1,
                },
                now_sec,
            )
            .map_err(|e| format!("symbol request rate limit: {e:?}"))?;
        let answer = self.desk.member(registry, volume, index, network)?;
        serde_json::to_value(answer).map_err(|e| e.to_string())
    }

    /// [`Self::handle_in`] against `registry` alone, at the paid-view epoch
    /// the registry last observed; lineage reads need the NFT registry and
    /// are refused here.
    ///
    /// # Errors
    ///
    /// As [`Self::handle_in`].
    pub fn handle<N: NetworkSymbolSource>(
        &mut self,
        method: &str,
        params: &Value,
        registry: &BudRegistry,
        network: &N,
        now_sec: u64,
    ) -> Result<Value, String> {
        let view = BudRpcView {
            registry,
            nfts: None,
            epoch: registry.observed_paid_view_epoch(),
            accounts: None,
        };
        self.handle_in(method, params, view, network, now_sec)
    }

    /// Answer one `bud_storage*` request.
    ///
    /// # Errors
    ///
    /// Returns an actionable error string if parameters are malformed, session
    /// limits trigger, or the paid-view rules refuse the request.
    pub fn handle_in<N: NetworkSymbolSource>(
        &mut self,
        method: &str,
        params: &Value,
        view: BudRpcView<'_>,
        network: &N,
        now_sec: u64,
    ) -> Result<Value, String> {
        let registry = view.registry;
        match method {
            "bud_storageUploadOpen" => {
                self.uploads.set_params(registry.params());
                self.delivery.purge_expired(registry, now_sec);
                let account: Address = parse_hex32(params.get("account"), "account")?;
                let declared_len = params
                    .get("declared_len")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| String::from("missing `declared_len`"))?;
                if self.must_wait(declared_len) {
                    // Not a refusal: the same call succeeds once objects
                    // ahead of it reached their holders.
                    return Ok(json!({
                        "status": "wait",
                        "retry_after_secs": SPOOL_RETRY_SECS,
                    }));
                }
                let raw_flags =
                    u8::try_from(params.get("flags").and_then(Value::as_u64).unwrap_or(0))
                        .map_err(|_| String::from("invalid `flags`"))?;
                let lifetime_epochs = params
                    .get("lifetime_epochs")
                    .and_then(Value::as_u64)
                    .unwrap_or(100);
                let pre_sealed = params
                    .get("pre_sealed")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let ip_bucket = upload_client_bucket(params, &account)?;
                let mut class = requested_class(params, registry, view.epoch)?;
                let lifetime_epochs = match params.get("lifetime_days").and_then(Value::as_u64) {
                    Some(days) => registry.params().lifetime_epochs(
                        u32::try_from(days).map_err(|_| String::from("invalid `lifetime_days`"))?,
                    ),
                    None => lifetime_epochs,
                };
                let ticket = match params.get("ticket") {
                    None | Some(Value::Null) => None,
                    some => {
                        let id = parse_hex32(some, "ticket")?;
                        let terms = self.desk.session_ticket(
                            registry,
                            &id,
                            view.epoch,
                            (&account, declared_len, lifetime_epochs),
                        )?;
                        if params.get("class").is_some() && terms.class != class {
                            return Err(String::from("the ticket is for another class"));
                        }
                        class = terms.class;
                        Some(id)
                    }
                };
                let sid = self
                    .uploads
                    .open_with_ticket(
                        (account, ip_bucket),
                        declared_len,
                        raw_flags,
                        lifetime_epochs,
                        pre_sealed,
                        (now_sec, ticket),
                    )
                    .map_err(|e| format!("{e:?}"))?;
                self.uploads
                    .set_class(sid, class)
                    .map_err(|e| format!("{e:?}"))?;
                Ok(json!({
                    "status": "open",
                    "session_id": sid,
                    "max_upload_bytes": self.uploads.max_session_bytes(),
                    "free_upload_bytes": super::upload::MAX_BUFFERED_UPLOAD_BYTES,
                    "composite": self.uploads.settings().spool_dir.is_some(),
                }))
            }
            "bud_storageUploadAppend" => {
                let sid = params
                    .get("session_id")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| String::from("missing `session_id`"))?;
                let chunk = parse_hex_bytes(params.get("chunk_hex"), "chunk_hex")?;
                let offset = params.get("offset").and_then(Value::as_u64);
                let (ticket, fresh) = self
                    .uploads
                    .fresh(sid, offset, chunk.len() as u64)
                    .map_err(|e| format!("{e:?}"))?;
                if let Some(ticket) = ticket.filter(|_| fresh > 0) {
                    let (accounts, chain_id) = view
                        .accounts
                        .ok_or_else(|| String::from("this node takes no ticketed sessions"))?;
                    self.desk.sign_bytes(
                        accounts,
                        chain_id,
                        &ticket,
                        fresh,
                        params
                            .get("signed_total")
                            .and_then(Value::as_u64)
                            .ok_or_else(|| String::from("missing `signed_total`"))?,
                        (
                            parse_hex_bytes(params.get("keys_hex"), "keys_hex")?,
                            parse_hex_bytes(params.get("signature_hex"), "signature_hex")?,
                        ),
                    )?;
                }
                let received = self
                    .uploads
                    .append_at(sid, offset, &chunk, now_sec)
                    .map_err(|e| format!("{e:?}"))?;
                Ok(json!({ "session_id": sid, "received_len": received }))
            }
            "bud_storageUploadFinish" => {
                let sid = params
                    .get("session_id")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| String::from("missing `session_id`"))?;
                if self.uploads.is_spooled(sid) {
                    // Coded in the background; the status names the objects
                    // to register once they are ready.
                    self.uploads
                        .close_spooled(sid, now_sec)
                        .map_err(|e| format!("{e:?}"))?;
                    return self
                        .uploads
                        .status(sid)
                        .ok_or_else(|| String::from("no such session"));
                }
                let done = self
                    .uploads
                    .finish_session(sid, &Profile::P0, registry, now_sec)
                    .map_err(|e| format!("{e:?}"))?;
                let base = json!({
                    "object_commitment": hex::encode(done.record.commitment),
                    "content_digest": hex::encode(done.record.content_id.digest),
                    "object_len": done.record.object_len,
                    "record": serde_json::to_value(&done.record).map_err(|e| e.to_string())?,
                    "deduplicated_existing": done.deduplicated_existing.map(hex::encode),
                });
                if done.segments.is_empty() {
                    // The network holds it already: nothing to deliver.
                    return Ok(base);
                }
                // The shares go out once the owner's registration is on
                // chain and its placement is drawn.
                self.delivery.enqueue(done, now_sec).map_err(|e| match e {
                    super::delivery::DeliveryError::Full => {
                        String::from("the delivery queue is full: nothing was kept")
                    }
                    super::delivery::DeliveryError::Disk(why) => {
                        format!("the spool did not take the object: {why}")
                    }
                })?;
                let mut answer = base;
                if let Some(map) = answer.as_object_mut() {
                    map.insert("delivery".to_string(), json!("pending"));
                }
                Ok(answer)
            }
            "bud_storageUploadStatus" => {
                if let Some(sid) = params.get("session_id").and_then(Value::as_u64) {
                    self.uploads.purge_expired(now_sec);
                    return Ok(self.uploads.status(sid).unwrap_or(Value::Null));
                }
                let object: ObjectKey = parse_hex32(params.get("object"), "object")?;
                let account: Option<Address> = match params.get("account") {
                    None | Some(Value::Null) => None,
                    Some(_) => Some(parse_hex32(params.get("account"), "account")?),
                };
                Ok(self.delivery.status(&object, account.as_ref(), registry))
            }
            "bud_storageGetObject" => {
                let key: ObjectKey = parse_hex32(params.get("object"), "object")?;
                let mut answer = registry.query_json(&BudQuery::Object(key));
                // What a volume was recorded with: who is given an NFT born
                // in it checks the proof of that birth against this.
                let meta = registry.object(&key).and_then(|entry| {
                    let nfts = view.nfts?;
                    let ids = nfts.ids_over_object(&entry.owner.into(), &key);
                    nfts.get_nft(*ids.first()?).map(|nft| nft.meta_commitment)
                });
                if let (Some(meta), Some(map)) = (meta, answer.as_object_mut()) {
                    map.insert("meta_commitment".to_owned(), json!(hex::encode(meta)));
                }
                Ok(answer)
            }
            "bud_storageGetPlacement" => {
                // The placement is drawn by rule; the read names its holders,
                // their health and the renewals in flight.
                let key: ObjectKey = parse_hex32(params.get("object"), "object")?;
                let Some((live_key, _)) = registry.resolve_live_object(&key) else {
                    return Ok(registry.query_json(&BudQuery::Object(key)));
                };
                // With `segment`, the shares of that segment: each holder's
                // first ESI and count, and the object's roots, which is what
                // an uploader cuts shares by and a reader fetches by.
                let mut val = if let Some(segment) = params.get("segment").and_then(Value::as_u64) {
                    registry.query_json(&BudQuery::Segment(live_key, segment))
                } else {
                    // The whole placement also names the segments whose
                    // shares are owed a repair: the read a repairer and
                    // an owner both watch.
                    let mut whole = registry.query_json(&BudQuery::Placement(live_key));
                    if let Some(map) = whole.as_object_mut() {
                        map.insert(
                            "repairs_due".to_owned(),
                            json!(registry.repairs_due(&live_key)),
                        );
                    }
                    whole
                };
                // Asked for a replaced commitment, the read says so: the
                // status is the asked commitment's, and the placement shown
                // is the one of the commitment it resolved to.
                if live_key != key {
                    if let Some(map) = val.as_object_mut() {
                        map.insert("status".to_owned(), json!("replaced"));
                        map.insert(
                            "resolved_commitment".to_owned(),
                            json!(hex::encode(live_key)),
                        );
                    }
                }
                Ok(val)
            }
            "bud_storageGetCustody" => {
                // Without a holder, the whole network's: open audits, scores
                // and the holders lost everywhere.
                if params.get("validator").is_none_or(Value::is_null) {
                    return Ok(registry.book_json());
                }
                let validator: Address = parse_hex32(params.get("validator"), "validator")?;
                let cursor = match params.get("cursor") {
                    None | Some(Value::Null) => None,
                    Some(_) => Some(parse_hex32(params.get("cursor"), "cursor")?),
                };
                let limit = params
                    .get("limit")
                    .and_then(Value::as_u64)
                    .map_or(super::registry::MAX_CUSTODY_PAGE, |l| {
                        usize::try_from(l).unwrap_or(usize::MAX)
                    });
                let pending = params
                    .get("pending")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                Ok(registry.custody_page(&validator, cursor, limit, pending))
            }
            "bud_storageGetSymbols" => {
                let holder: Address = parse_hex32(params.get("holder"), "holder")?;
                let object: ObjectKey = parse_hex32(params.get("object"), "object")?;
                let segment = params.get("segment").and_then(Value::as_u64).unwrap_or(0);
                let first_esi =
                    u32::try_from(params.get("first_esi").and_then(Value::as_u64).unwrap_or(0))
                        .map_err(|_| String::from("invalid `first_esi`"))?;
                let count = u32::try_from(params.get("count").and_then(Value::as_u64).unwrap_or(1))
                    .map_err(|_| String::from("invalid `count`"))?;
                if count == 0 || count > super::symbol_protocol::MAX_SYMBOLS_PER_REQUEST {
                    return Err(String::from("invalid `count`: outside 1..=64"));
                }
                let range_req = super::symbol_protocol::SymbolRangeRequest {
                    object,
                    segment,
                    first_esi,
                    count,
                };
                self.limiter
                    .check_symbol_request(&holder, &range_req, now_sec)
                    .map_err(|e| format!("symbol request rate limit: {e:?}"))?;
                // Symbols with their custody proofs when the source keeps
                // them: the reader checks each against the segment root and
                // the root against the record's segments root.
                let proven =
                    network.fetch_proven_symbols(&holder, &object, segment, first_esi, count);
                let syms: Vec<Symbol> = if proven.is_empty() {
                    network.fetch_holder_symbols(&holder, &object, segment, first_esi, count)
                } else {
                    proven.iter().map(|item| item.symbol.clone()).collect()
                };
                let items: Vec<Value> = proven
                    .iter()
                    .map(|item| {
                        json!({
                            "symbol": item.symbol,
                            "proof": item.proof,
                            "hint": item.hint,
                            "symbol_hex": hex::encode(&item.symbol.data),
                        })
                    })
                    .collect();
                let live = registry.resolve_live_object(&object);
                let roots = live
                    .and_then(|(key, _)| registry.object_roots(&key))
                    .map(|r| super::registry::roots_json(&r));
                let symbol_size = live.map(|(_, entry)| entry.record.profile.symbol_size);
                if let Some((_, entry)) = live {
                    if is_sealed(entry) {
                        let bytes = syms.iter().map(|s| s.data.len() as u64).sum();
                        self.tiers.record_sealed(entry.record.object_len, bytes);
                    }
                }
                let encoded: Vec<Value> = syms
                    .into_iter()
                    .map(|s| json!({ "segment": s.segment, "esi": s.esi, "data_hex": hex::encode(s.data) }))
                    .collect();
                // The segment root and its path to the record's segments
                // root, when the holder kept them: the reader checks the
                // symbols against the root and the root against the chain,
                // so the answer needs no trust in this node.
                let path =
                    network
                        .fetch_segment_path(&holder, &object, segment)
                        .map(|(root, steps)| {
                            json!({
                                "segment_root": hex::encode(root),
                                "steps": serde_json::to_value(steps).unwrap_or(Value::Null),
                            })
                        });
                Ok(json!({
                    "holder": hex::encode(holder),
                    "object": hex::encode(object),
                    "segment": segment,
                    "first_esi": first_esi,
                    "count": count,
                    "symbol_size": symbol_size,
                    "roots": roots,
                    "items": items,
                    "symbols": encoded,
                    "segment_path": path,
                }))
            }
            "bud_storageGetContent" => {
                let (object, content) =
                    self.paid_public_content(params, registry, network, now_sec)?;
                Ok(json!({
                    "object": hex::encode(object),
                    "content_hex": hex::encode(&content),
                    "content_len": content.len(),
                }))
            }
            "bud_storageGetText" => {
                let first_line = params
                    .get("first_line")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let line_count = params
                    .get("line_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(MAX_TEXT_LINES)
                    .min(MAX_TEXT_LINES);
                let (object, content) =
                    self.paid_public_content(params, registry, network, now_sec)?;
                let text = core::str::from_utf8(&content)
                    .map_err(|_| String::from("the object is not UTF-8 text"))?;
                let total = text.lines().count() as u64;
                let lines: Vec<&str> = text
                    .lines()
                    .skip(usize::try_from(first_line).unwrap_or(usize::MAX))
                    .take(usize::try_from(line_count).unwrap_or(usize::MAX))
                    .collect();
                Ok(json!({
                    "object": hex::encode(object),
                    "first_line": first_line,
                    "total_lines": total,
                    "lines": lines,
                }))
            }
            "bud_storagePlan" => {
                let object_len = params
                    .get("object_len")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| String::from("missing `object_len`"))?;
                let lifetime_epochs = requested_lifetime_epochs(params, registry.params())?;
                let delta_len = params.get("delta_object_len").and_then(Value::as_u64);
                let class = requested_class(params, registry, view.epoch)?;
                let uneven = registry.plan_uneven(view.epoch, class);
                let mut plan = registry
                    .storage_plan(object_len, lifetime_epochs, view.epoch, delta_len, class)
                    .map_err(|e| format!("{e:?}"))?;
                let sealed = params.get("sealed").and_then(Value::as_bool) == Some(true);
                // Content longer than one object is priced as its parts and
                // maps, each at its worst-case length.
                if let Some(content_len) = params.get("content_len").and_then(Value::as_u64) {
                    let max = registry.params().limits.max_object_bytes;
                    // A client that writes QR videos cuts shorter parts.
                    let part_len = params
                        .get("part_len")
                        .and_then(Value::as_u64)
                        .filter(|n| *n >= 1 << 20)
                        .unwrap_or(u64::MAX);
                    if crate::bud::composite::needs_parts(content_len, max)
                        || content_len > part_len
                    {
                        let span = crate::bud::composite::part_span(max, sealed)
                            .map_err(|e| e.to_string())?
                            .min(part_len);
                        plan.composite = Some(
                            crate::bud::composite::composite_quote(
                                content_len,
                                span,
                                sealed,
                                lifetime_epochs,
                                (&registry.fees_now(), uneven.as_ref()),
                            )
                            .map_err(|e| e.to_string())?,
                        );
                    }
                }
                // A map's storage, its bases' extension and its reference
                // share, each on its own.
                if let Some(bases) = params.get("map_bases").and_then(Value::as_array) {
                    let bases = bases
                        .iter()
                        .map(|b| parse_hex32(Some(b), "map_bases"))
                        .collect::<Result<Vec<ObjectKey>, _>>()?;
                    let owner: Address = parse_hex32(params.get("owner"), "owner")?;
                    let content_len = params
                        .get("map_content_len")
                        .and_then(Value::as_u64)
                        .unwrap_or(object_len);
                    plan.map_fees = Some(
                        registry
                            .map_fee_items(
                                &owner,
                                !sealed,
                                (object_len, content_len),
                                &bases,
                                lifetime_epochs,
                                class,
                            )
                            .map_err(|e| format!("{e:?}"))?,
                    );
                }
                // The same three items of a QR video over its sources.
                if let Some(sources) = params.get("film_sources").and_then(Value::as_array) {
                    if sources.len() > super::film::MAX_SOURCES {
                        return Err("a QR video leans on at most 16 contents".into());
                    }
                    let sources = sources
                        .iter()
                        .map(|b| parse_hex32(Some(b), "film_sources"))
                        .collect::<Result<Vec<ObjectKey>, _>>()?;
                    plan.map_fees = Some(
                        registry
                            .film_fee_items(object_len, &sources, lifetime_epochs, class)
                            .map_err(|e| format!("{e:?}"))?,
                    );
                }
                let mut answer = serde_json::to_value(plan).map_err(|e| e.to_string())?;
                // What the writer of a QR video measured, as scenes and text.
                if let Some(content) = params.get("content_bytes").and_then(Value::as_u64) {
                    let read = |field: &str| params.get(field).and_then(Value::as_u64);
                    let stored = read("stored_bytes").unwrap_or(object_len);
                    let video = params.get("is_video").and_then(Value::as_bool) == Some(true);
                    let scene = super::armor::SCENE_BYTES as u64;
                    let fee = answer
                        .get("map_fees")
                        .filter(|m| !m.is_null())
                        .map(|m| {
                            ["storage", "extensions", "reference_share"]
                                .iter()
                                .filter_map(|f| m.get(*f)?.as_u64())
                                .fold(0u64, u64::saturating_add)
                        })
                        .or_else(|| answer.pointer("/standalone/fee_atoms")?.as_u64());
                    let scenes = json!({
                        "content_bytes": content,
                        "content_scenes": content.div_ceil(scene),
                        "stored_bytes": stored,
                        "stored_scenes": stored.div_ceil(scene),
                        "text_characters": super::armor::Armor::B94.length(stored, video),
                        "held_bytes": read("held_bytes").unwrap_or(0),
                        "fee_atoms": fee,
                    });
                    if let Some(map) = answer.as_object_mut() {
                        map.insert("scenes".to_owned(), scenes);
                    }
                }
                // The same bytes as a volume of `members`.
                if let Some(members) = params.get("members").and_then(Value::as_u64) {
                    let members = u32::try_from(members)
                        .map_err(|_| String::from("invalid `members`: too many"))?;
                    let fee = registry
                        .planned_volume_fee(
                            (object_len, members),
                            class,
                            view.epoch,
                            lifetime_epochs,
                        )
                        .map_err(|e| format!("{e:?}"))?;
                    if let Some(map) = answer.as_object_mut() {
                        map.insert("volume_fee_atoms".to_owned(), json!(fee));
                        let ends = registry
                            .volume_end(view.epoch, lifetime_epochs)
                            .map_err(|e| format!("{e:?}"))?;
                        map.insert("volume_ends_epoch".to_owned(), json!(ends));
                    }
                }
                Ok(answer)
            }
            "bud_storageGetLineage" => {
                let nfts = view
                    .nfts
                    .ok_or_else(|| String::from("lineage reads need the NFT registry"))?;
                let id = params
                    .get("nft")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| String::from("missing `nft` (the NFT id)"))?;
                let Some(nft) = nfts.get_nft(id) else {
                    return Ok(Value::Null);
                };
                let links = nfts.lineage(id).unwrap_or_default();
                let verified = super::lineage::verify_chain(links, &nft.lineage_head)
                    .map_err(|e| e.to_string());
                let encoded: Vec<Value> = links
                    .iter()
                    .map(|t| {
                        json!({
                            "kind": t.kind.label(),
                            "old_object": hex::encode(t.old_object),
                            "new_object": hex::encode(t.new_object),
                            "content_id": hex::encode(t.content_id.canonical_bytes()),
                            "epoch": t.epoch,
                            "generation": t.generation,
                        })
                    })
                    .collect();
                Ok(json!({
                    "nft": id,
                    "object": hex::encode(nft.object),
                    "lineage_head": hex::encode(nft.lineage_head),
                    "generation": nft.generation,
                    "links": encoded,
                    "verified": verified.is_ok(),
                    "error": verified.err(),
                }))
            }
            "bud_storageGetNftObject" => Self::nft_object(params, view),
            "bud_storageGetPartyRecords" => Self::party_records(params, view),
            "bud_storageGetCatalog" => {
                let tag: [u8; 32] = parse_hex32(params.get("tag"), "tag")?;
                Ok(registry.query_json(&BudQuery::Catalog(tag)))
            }
            "bud_storageGetPointer" => {
                let owner: Address = parse_hex32(params.get("owner"), "owner")?;
                let tag: [u8; 32] = parse_hex32(params.get("tag"), "tag")?;
                Ok(registry.pointer(&owner, &tag).map_or(Value::Null, |p| {
                    json!({
                        "object": p.row.last().map(hex::encode),
                        "serial": p.serial,
                        "epoch": p.epoch,
                    })
                }))
            }
            "bud_storageSince" => {
                let owner: Address = parse_hex32(params.get("owner"), "owner")?;
                let tag: [u8; 32] = parse_hex32(params.get("tag"), "tag")?;
                let have = params
                    .get("have")
                    .filter(|v| !v.is_null())
                    .map(|v| parse_hex32(Some(v), "have"))
                    .transpose()?;
                Ok(registry.since(&owner, &tag, have.as_ref()).map_or(
                    Value::Null,
                    |(p, values)| {
                        json!({
                            "object": p.row.last().map(hex::encode),
                            "serial": p.serial,
                            "epoch": p.epoch,
                            // Whether the row starts over from a whole value.
                            "whole": values.len() == p.row.len(),
                            "values": values.iter().map(hex::encode).collect::<Vec<_>>(),
                        })
                    },
                ))
            }
            "bud_storageGetBoard" => {
                // The members a board capsule for this tag must name under
                // the current epoch seed, with the keys a wallet seals the
                // shares to; and, once consumed, what members release to.
                let grant_tag: [u8; 32] = parse_hex32(params.get("grant_tag"), "grant_tag")?;
                let members = match registry.board_selection(&grant_tag) {
                    Ok(members) => members
                        .iter()
                        .filter_map(|m| {
                            registry.board_key(m).map(|k| {
                                json!({
                                    "member": hex::encode(m),
                                    "lane": format!("{:?}", k.lane),
                                    "kem_public": hex::encode(&k.kem_public),
                                })
                            })
                        })
                        .collect::<Vec<_>>(),
                    Err(e) => return Err(e.to_string()),
                };
                let consumption = registry.consumption(&grant_tag).map(|c| {
                    json!({
                        "ephemeral_public": hex::encode(&c.ephemeral_public),
                        "height": c.height,
                        "fee_atoms": c.fee_atoms,
                        "reported": c.reported.iter().map(hex::encode).collect::<Vec<_>>(),
                    })
                });
                Ok(json!({
                    "grant_tag": hex::encode(grant_tag),
                    "epoch": registry.epoch(),
                    "threshold": super::key_release::BOARD_THRESHOLD,
                    "members": members,
                    "consumption": consumption,
                }))
            }
            "bud_storageFindBase" => {
                // Bases for a near copy: public, standalone, live objects
                // sharing a super-feature with the sketch. The index is
                // this node's own, rebuilt from the records.
                if params.get("traces").is_some() || params.get("looks").is_some() {
                    return self.near_by_traces(params, registry);
                }
                let sketch = params
                    .get("sketch")
                    .and_then(Value::as_str)
                    .and_then(super::reference::Sketch::from_hex)
                    .ok_or_else(|| "invalid sketch: expected 48 hex digits".to_string())?;
                let candidates: Vec<Value> = registry
                    .find_base(&sketch)
                    .into_iter()
                    .filter_map(|(key, shared)| {
                        registry.object(&key).map(|e| {
                            json!({
                                "object": hex::encode(key),
                                "shared": shared,
                                "content_len": e.record.content_id.len,
                                "object_len": e.record.object_len,
                                "expires_at": e.expires_at,
                                "dependents": registry.dependents(&key),
                            })
                        })
                    })
                    .collect();
                Ok(json!({ "candidates": candidates }))
            }
            "bud_storageFindRoot" => {
                // The public contents a QR video calls by this name.
                let name = params
                    .get("name")
                    .and_then(Value::as_str)
                    .and_then(|h| hex::decode(h.strip_prefix("0x").unwrap_or(h)).ok())
                    .and_then(|b| super::film::FilmName::try_from(b).ok())
                    .ok_or_else(|| "invalid `name`: expected 16 hex digits".to_string())?;
                let objects: Vec<String> =
                    registry.find_root(&name).iter().map(hex::encode).collect();
                Ok(json!({ "objects": objects }))
            }
            "bud_storageOfferTraces" => {
                let object = parse_hex32(params.get("object"), "object")?;
                let entry = registry
                    .object(&object)
                    .ok_or_else(|| "the object is not live".to_string())?;
                if entry.record.content_id.kind != super::content_id::ContentIdKind::Public
                    || entry.record.reference.name.is_none()
                {
                    return Err("only a public content with a name is found by traces".into());
                }
                let (traces, looks) = parse_traces(params)?;
                Ok(json!({ "taken": self.traces.add(object, traces, looks) }))
            }
            "bud_storageGetSale" => {
                // A Polen listing or sale by id, or the listing and sale
                // lock of an object: what a wallet buys, answers, disputes
                // or closes against.
                use crate::data_market::sale::{SaleMode, Stage};
                let book = registry.sales();
                let listing_json = |id: &[u8; 32], l: &crate::data_market::sale::Listing| {
                    let (mode, receive_key, grant_tag) = match &l.mode {
                        SaleMode::Online { receive_key } => {
                            ("online", Some(hex::encode(receive_key)), None)
                        }
                        SaleMode::Board { grant_tag } => {
                            ("board", None, Some(hex::encode(grant_tag)))
                        }
                    };
                    json!({
                        "listing": hex::encode(id),
                        "seller": hex::encode(l.seller),
                        "object": hex::encode(l.object),
                        "price_atoms": l.price_atoms,
                        "key_digest": hex::encode(l.key_digest),
                        "mode": mode,
                        "receive_key": receive_key,
                        "grant_tag": grant_tag,
                        "bond_atoms": l.bond_atoms,
                        "reserved_atoms": l.reserved_atoms,
                        "preview": l.preview.map(hex::encode),
                        "sales": book
                            .sales_of(id)
                            .into_iter()
                            .map(|(sale, s)| json!({
                                "sale": hex::encode(sale),
                                "buyer": hex::encode(s.buyer),
                            }))
                            .collect::<Vec<_>>(),
                    })
                };
                if let Some(object) = params.get("object") {
                    let object: [u8; 32] = parse_hex32(Some(object), "object")?;
                    return Ok(json!({
                        "object": hex::encode(object),
                        "listing": book.listing_of(&object).map(|(id, l)| listing_json(&id, l)),
                        "sale_lock_until": book.sale_lock_until(&object),
                    }));
                }
                if let Some(id) = params.get("listing") {
                    let id: [u8; 32] = parse_hex32(Some(id), "listing")?;
                    return Ok(book
                        .listing(&id)
                        .map_or(Value::Null, |l| listing_json(&id, l)));
                }
                let id: [u8; 32] = parse_hex32(params.get("sale"), "sale")?;
                let Some(sale) = book.sale(&id) else {
                    return Ok(Value::Null);
                };
                let (stage, deadline, masked_key) = match &sale.stage {
                    Stage::AwaitingKey { answer_by } => ("awaiting_key", Some(*answer_by), None),
                    Stage::KeyPosted {
                        masked_key,
                        dispute_until,
                    } => (
                        "key_posted",
                        Some(*dispute_until),
                        Some(hex::encode(masked_key)),
                    ),
                    Stage::AwaitingBoard => ("awaiting_board", None, None),
                };
                Ok(json!({
                    "sale": hex::encode(id),
                    "listing": hex::encode(sale.listing),
                    "buyer": hex::encode(sale.buyer),
                    "price_atoms": sale.price_atoms,
                    "encapsulated": hex::encode(&sale.encapsulated),
                    "stage": stage,
                    "deadline_epoch": deadline,
                    "masked_key": masked_key,
                }))
            }
            "bud_storageResolveLink" => {
                // An Embedded Link read off a picture or a corner symbol:
                // the commitment prefix is a range of the chain's objects.
                let link = params
                    .get("link")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "link: 32 hex digits or 24 Base45 characters".to_string())
                    .and_then(|t| {
                        super::embed::EmbeddedLink::parse(t).map_err(|e| format!("link: {e}"))
                    })?;
                let Some(key) = registry.resolve_link(&link) else {
                    return Ok(Value::Null);
                };
                Ok(registry.object(&key).map_or(Value::Null, |e| {
                    json!({
                        "object": hex::encode(key),
                        "link": hex::encode(link.to_bytes()),
                        "content_digest": hex::encode(e.record.content_id.digest),
                        "content_len": e.record.content_id.len,
                        "object_len": e.record.object_len,
                        "codec": e.record.codec,
                        "single_frame": super::single_frame::fits_single_frame(e.record.object_len),
                    })
                }))
            }
            "bud_storageGetRetirement" => {
                // A retiring base: its successor, the dependents still to
                // move with the worker each has now, the rebases so far and
                // the moves `CompleteRetire` must prove.
                let object: [u8; 32] = parse_hex32(params.get("object"), "object")?;
                let elapsed = params
                    .get("elapsed_blocks")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let Some(ret) = registry.retirement(&object) else {
                    return Ok(Value::Null);
                };
                let pending: Vec<Value> = registry
                    .dependents_of(&object)
                    .into_iter()
                    .map(|d| {
                        json!({
                            "dependent": hex::encode(d),
                            "worker": registry.retire_worker(&d, elapsed).map(hex::encode),
                        })
                    })
                    .collect();
                let moves: Vec<Value> = registry
                    .retire_moves(&object)
                    .unwrap_or_default()
                    .iter()
                    .map(|m| {
                        json!({
                            "nft": hex::encode(m.nft),
                            "old": hex::encode(m.old),
                            "new": hex::encode(m.new),
                            "kind": m.kind.label(),
                            "epoch": m.epoch,
                        })
                    })
                    .collect();
                Ok(json!({
                    "object": hex::encode(object),
                    "state": "retiring",
                    "kind": format!("{:?}", ret.kind),
                    "mode": format!("{:?}", ret.mode),
                    "began_at": ret.began_at,
                    "draw_at": ret.began_at.saturating_add(registry.params().placement.seed_lag_epochs),
                    "burning": ret.burning.map(|(n, _)| hex::encode(n)),
                    "successor": ret.successor.map(|(s, _)| hex::encode(s)),
                    "drawn_at": ret.successor.map(|(_, at)| at),
                    "overdue": registry.retire_overdue(&object, registry.epoch()),
                    "pending": pending,
                    "rebases": ret.rebases.iter().map(|rb| json!({
                        "old": hex::encode(rb.old),
                        "new": hex::encode(rb.new),
                        "settled_at": rb.settled_at,
                    })).collect::<Vec<_>>(),
                    "moves": moves,
                    "checkpoint_epochs": registry.checkpoint_epochs(),
                }))
            }
            "bud_storagePrepareBurn"
            | "bud_storagePrepareRenew"
            | "bud_storageGetGrant"
            | "bud_storageFetchBundle"
            | "bud_storageAuditRepairSymbol" => {
                self.handle_builders_and_local(method, params, view, network)
            }
            "bud_storageGetTicket"
            | "bud_storagePutMember"
            | "bud_storageGetMember"
            | "bud_storageFindMember" => {
                self.handle_members(method, params, view, network, now_sec)
            }
            other => Err(format!("unknown B.U.D. RPC method `{other}`")),
        }
    }

    /// The paid fallback decode of a public object: the receipt must be paid
    /// on chain and not yet consumed here, and a sealed object is refused.
    fn paid_public_content<N: NetworkSymbolSource>(
        &mut self,
        params: &Value,
        registry: &BudRegistry,
        network: &N,
        now_sec: u64,
    ) -> Result<(ObjectKey, Vec<u8>), String> {
        const MAX_CONSUMED_PAID_VIEWS: usize = 65_536;
        let payer: Address = parse_hex32(params.get("payer"), "payer")?;
        let object: ObjectKey = parse_hex32(params.get("object"), "object")?;
        let receipt_id: [u8; 32] = parse_hex32(params.get("receipt_id"), "receipt_id")?;
        self.consumed_paid_views
            .retain(|id| registry.has_paid_view(id));
        if self.consumed_paid_views.contains(&receipt_id) {
            return Err(String::from("paid view receipt already consumed"));
        }
        if self.consumed_paid_views.len() >= MAX_CONSUMED_PAID_VIEWS {
            return Err(String::from("paid view replay cache full"));
        }
        let fee_paid_atoms = params
            .get("fee_paid_atoms")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let receipt = PaidViewReceipt {
            payer,
            object,
            receipt_id,
            fee_paid_atoms,
        };
        let caller_epoch = params
            .get("current_epoch")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let effective_epoch = caller_epoch.max(registry.observed_paid_view_epoch());
        if !registry.verify_paid_view_at(&receipt, effective_epoch) {
            return Err(String::from("paid view receipt expired or unpaid"));
        }
        let content = match fallback_decode_public(registry, &object, &receipt, network) {
            Ok(content) => content,
            Err(e) => {
                // The node did the whole decode and the object can never
                // open: a receipt that stayed good would buy that work again
                // without end.
                if matches!(e, ViewBudError::InconsistentCoding(_)) {
                    self.consumed_paid_views.insert(receipt_id);
                }
                return Err(format!("{e:?}"));
            }
        };
        self.consumed_paid_views.insert(receipt_id);
        let _ = self.tiers.record_access(object, false, now_sec);
        Ok((object, content))
    }

    /// The record an NFT names. `nft` is the `SocialFi` id (a number, or its
    /// decimal string) or the 32-byte B.U.D. NFT id in hex; for a `SocialFi`
    /// id the answer adds the NFT itself.
    /// `{"record"}`: that party record; `{"address"}`: every record the
    /// address is a party to. Each with its parties, heads, confirmations,
    /// epochs and the NFTs bound to it.
    fn party_records(params: &Value, view: BudRpcView<'_>) -> Result<Value, String> {
        let registry = view.registry;
        let keys: Vec<[u8; 32]> = if let Some(record) = params.get("record") {
            vec![parse_hex32(Some(record), "record")?]
        } else {
            let address: Address = parse_hex32(params.get("address"), "address")?;
            registry.party_records_of(&address)
        };
        let records: Vec<Value> = keys
            .iter()
            .filter_map(|key| {
                registry.party_record(key).map(|r| {
                    let heads: Vec<Value> = r
                        .heads
                        .iter()
                        .map(|h| {
                            json!({
                                "head": hex::encode(h.head),
                                "objects": h.objects,
                                "bytes": h.bytes,
                            })
                        })
                        .collect();
                    let nfts: Vec<Value> = registry
                        .party_nfts_of(key)
                        .into_iter()
                        .map(|(nft, holder)| {
                            json!({ "nft_id": hex::encode(nft), "holder": hex::encode(holder) })
                        })
                        .collect();
                    json!({
                        "record": hex::encode(key),
                        "session": hex::encode(r.session_id),
                        "parties": r.parties.iter().map(hex::encode).collect::<Vec<_>>(),
                        "heads": heads,
                        "registrar": hex::encode(r.registrar),
                        "confirmed": r.confirmed.iter().map(hex::encode).collect::<Vec<_>>(),
                        "fully_confirmed": r.is_confirmed(),
                        "registered_at": r.registered_at,
                        "pending_until": r.pending_until,
                        "expires_at": r.expires_at,
                        "nfts": nfts,
                    })
                })
            })
            .collect();
        Ok(json!({ "epoch": registry.epoch(), "records": records }))
    }

    fn nft_object(params: &Value, view: BudRpcView<'_>) -> Result<Value, String> {
        // With `owner` and `object`, the NFTs that owner holds over the
        // object and whether each is bound to it: what a client reads back
        // after it mints.
        if let (Some(owner), Some(object)) = (params.get("owner"), params.get("object")) {
            let owner: Address = parse_hex32(Some(owner), "owner")?;
            let object: ObjectKey = parse_hex32(Some(object), "object")?;
            let nfts = view
                .nfts
                .ok_or_else(|| String::from("NFT reads need the NFT registry"))?;
            let held: Vec<Value> = nfts
                .ids_over_object(&crate::core::address::Address(owner), &object)
                .into_iter()
                .map(|id| {
                    let bud_nft = crate::socialfi::derive_bud_nft_id(id);
                    json!({
                        "socialfi_id": id,
                        "nft_id": hex::encode(bud_nft),
                        "bound": view.registry.nft_object(&bud_nft) == Some(object),
                        "party_bound": view
                            .registry
                            .party_nft(&bud_nft)
                            .is_some_and(|(record, _)| record == object),
                    })
                })
                .collect();
            return Ok(json!({
                "owner": hex::encode(owner),
                "object": hex::encode(object),
                "nfts": held,
            }));
        }
        let raw = params
            .get("nft")
            .ok_or_else(|| String::from("missing `nft` (a SocialFi id or a 32-byte NFT id)"))?;
        let (bud_nft, social_id) = match raw {
            Value::Number(n) => {
                let id = n
                    .as_u64()
                    .ok_or_else(|| String::from("invalid `nft`: not a u64"))?;
                (crate::socialfi::derive_bud_nft_id(id), Some(id))
            }
            Value::String(text) if text.starts_with("0x") || text.len() == 64 => {
                (parse_hex32(Some(raw), "nft")?, None)
            }
            Value::String(text) => {
                let id = text
                    .parse::<u64>()
                    .map_err(|e| format!("invalid `nft` (a u64 or 32-byte hex): {e}"))?;
                (crate::socialfi::derive_bud_nft_id(id), Some(id))
            }
            _ => return Err(String::from("invalid `nft`: a number or a string")),
        };
        let mut val = view
            .registry
            .query_json(&super::registry::BudQuery::Nft(bud_nft));
        let Some(id) = social_id else {
            return Ok(val);
        };
        let Some(nft) = view.nfts.and_then(|reg| reg.get_nft(id)) else {
            if let Some(map) = val.as_object_mut() {
                map.insert("socialfi_id".to_owned(), json!(id));
            }
            return Ok(val);
        };
        let social = json!({
            "id": nft.id,
            "owner": format!("0x{}", hex::encode(nft.owner.0)),
            "content_id": format!("0x{}", hex::encode(nft.content_id.digest)),
            "minted_at": nft.minted_at_epoch,
            "author": nft.author_name(),
            "object": format!("0x{}", hex::encode(nft.object)),
            "visibility": nft.visibility.label(),
            "lineage_head": hex::encode(nft.lineage_head),
            "generation": nft.generation,
        });
        if let Some(map) = val.as_object_mut() {
            map.insert("socialfi_id".to_owned(), json!(id));
            map.insert("socialfi_nft".to_owned(), social);
            return Ok(val);
        }
        let mut only = social;
        if let Some(map) = only.as_object_mut() {
            map.insert("status".to_owned(), json!("socialfi_only"));
            map.insert("nft_id".to_owned(), json!(hex::encode(bud_nft)));
            map.insert("socialfi_id".to_owned(), json!(id));
        }
        Ok(only)
    }

    fn handle_builders_and_local<N: NetworkSymbolSource>(
        &mut self,
        method: &str,
        params: &Value,
        view: BudRpcView<'_>,
        network: &N,
    ) -> Result<Value, String> {
        let registry = view.registry;
        match method {
            "bud_storagePrepareBurn" => {
                let nft: NftId = parse_hex32(params.get("nft"), "nft")?;
                let tx = BudTx::BurnReference { nft };
                Ok(serde_json::to_value(tx).map_err(|e| e.to_string())?)
            }
            "bud_storagePrepareRenew" => {
                let object: ObjectKey = parse_hex32(params.get("object"), "object")?;
                let extra_epochs = params
                    .get("extra_epochs")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| String::from("missing `extra_epochs`"))?;
                let tx = BudTx::RenewObject {
                    object,
                    extra_epochs,
                    max_fee: registry
                        .renewal_fee(&object, extra_epochs)
                        .ok()
                        .map(super::fees::fee_bound),
                };
                Ok(serde_json::to_value(tx).map_err(|e| e.to_string())?)
            }
            "bud_storageGetGrant" => {
                // The row and its status at the caller's epoch: `active`,
                // `expired` or `revoked`, or null. A grantee checks the
                // capsule it was handed against the row's `capsule`.
                let grant_tag = parse_hex32(params.get("grant_tag"), "grant_tag")?;
                let epoch = params
                    .get("current_epoch")
                    .and_then(Value::as_u64)
                    .unwrap_or(view.epoch);
                Ok(registry.query_json(&BudQuery::GrantAt(grant_tag, epoch)))
            }
            "bud_storageFetchBundle" => {
                let object: ObjectKey = parse_hex32(params.get("object"), "object")?;
                let (_, entry) = registry
                    .resolve_live_object(&object)
                    .ok_or_else(|| String::from("unknown object"))?;
                let cref = ContentRef::new(entry.record.content_id, object, None)
                    .map_err(|e| format!("{e:?}"))?;
                let bundle = BudContentGateway::fetch_symbol_bundle(
                    registry,
                    &cref,
                    network,
                    super::content_gateway::MAX_GATEWAY_CONTENT_BYTES as u64,
                )
                .map_err(|e| format!("{e:?}"))?;
                Ok(json!({
                    "object": hex::encode(bundle.record.commitment),
                    "symbol_count": bundle.symbols.len(),
                }))
            }
            "bud_storageAuditRepairSymbol" => {
                // Every parameter is parsed before the custody stream opens. The
                // stream slot is a bounded per-peer resource the limiter reclaims
                // only through `close_custody_stream`, and a malformed call used
                // to return between the open and the close, so a peer could spend
                // its whole allowance on calls that never reached the verifier
                // and then be refused when it sent a real symbol.
                let peer: Address = parse_hex32(params.get("peer"), "peer")?;
                let segment = params.get("segment").and_then(Value::as_u64).unwrap_or(0);
                let esi = u32::try_from(params.get("esi").and_then(Value::as_u64).unwrap_or(0))
                    .map_err(|_| String::from("invalid `esi`"))?;
                let segment_bytes = parse_hex_bytes(params.get("segment_hex"), "segment_hex")?;
                let symbol_bytes = parse_hex_bytes(params.get("symbol_hex"), "symbol_hex")?;
                self.limiter
                    .open_custody_stream(&peer)
                    .map_err(|e| format!("{e:?}"))?;
                let claimed = Symbol {
                    segment,
                    esi,
                    data: symbol_bytes,
                };
                let res = verify_repaired_symbol(segment, &segment_bytes, &Profile::P0, &claimed);
                self.limiter.close_custody_stream(&peer);
                let valid = res.map_err(|e| format!("{e:?}"))?;
                Ok(json!({
                    "valid": valid,
                    "metrics": self.metrics.render_prometheus(),
                }))
            }
            other => Err(format!("unknown B.U.D. RPC method `{other}`")),
        }
    }
}

/// The durability class a request names, the strongest when it names none.
/// Another class before custody rule 2 opens is refused, not ignored.
fn requested_class(
    params: &Value,
    registry: &BudRegistry,
    epoch: u64,
) -> Result<Durability, String> {
    let Some(name) = params.get("class") else {
        return Ok(Durability::Kale);
    };
    let class = name
        .as_str()
        .and_then(Durability::by_name)
        .ok_or_else(|| String::from("`class` is one of kale, denge, yalin"))?;
    if class != Durability::Kale && !registry.params().custody_rule_2_at(epoch) {
        return Err(String::from("durability classes open with custody rule 2"));
    }
    Ok(class)
}

/// The fields a plan request may name its lifetime in, exactly one of them.
const LIFETIME_FIELDS: [&str; 3] = ["lifetime_epochs", "lifetime_days", "lifetime_secs"];

/// The lifetime a plan request names, in epochs. The request names exactly
/// one of `lifetime_epochs`, `lifetime_days` or `lifetime_secs`; days and
/// seconds are rounded up to whole epochs of this chain.
///
/// # Errors
///
/// No lifetime field, more than one, or one that is not a whole number.
fn requested_lifetime_epochs(
    params: &Value,
    bud: &super::params::BudParams,
) -> Result<u64, String> {
    let named: Vec<&str> = LIFETIME_FIELDS
        .into_iter()
        .filter(|field| params.get(*field).is_some())
        .collect();
    let field = match named.as_slice() {
        [one] => *one,
        [] => {
            return Err(String::from(
                "missing `lifetime_epochs`, `lifetime_days` or `lifetime_secs`",
            ))
        }
        _ => {
            return Err(format!(
                "name one lifetime, not {}",
                named
                    .iter()
                    .map(|f| format!("`{f}`"))
                    .collect::<Vec<_>>()
                    .join(" and ")
            ))
        }
    };
    let value = params
        .get(field)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("`{field}` must be a whole number"))?;
    Ok(match field {
        "lifetime_days" => bud.epochs_for(value.saturating_mul(86_400)),
        "lifetime_secs" => bud.epochs_for(value),
        _ => value,
    })
}

#[cfg(test)]
mod lifetime_tests {
    use super::requested_lifetime_epochs;
    use crate::bud::params::BudParams;
    use serde_json::json;

    #[test]
    fn a_plan_request_names_exactly_one_lifetime() {
        let bud = BudParams::TESTNET;
        assert!(requested_lifetime_epochs(&json!({ "object_len": 1 }), &bud).is_err());
        assert!(requested_lifetime_epochs(
            &json!({ "object_len": 1, "lifetime_days": 1, "lifetime_epochs": 3 }),
            &bud
        )
        .is_err());
        assert_eq!(
            requested_lifetime_epochs(&json!({ "lifetime_secs": 3_601 }), &bud),
            Ok(25)
        );
        assert_eq!(
            requested_lifetime_epochs(&json!({ "lifetime_days": 1 }), &bud),
            Ok(bud.epochs_for(86_400))
        );
    }
}

#[cfg(test)]
mod upload_delivery_tests {
    use super::super::pipeline::prepare_public_upload;
    use super::super::registry::Registered;
    use super::super::view::MemorySymbolNetwork;
    use super::*;

    fn upload_from_rpc(
        service: &mut BudRpcService,
        registry: &BudRegistry,
        content: &[u8],
    ) -> Result<Value, String> {
        let network = MemorySymbolNetwork::default();
        let open = service.handle(
            "bud_storageUploadOpen",
            &json!({ "account": hex::encode([2u8; 32]), "declared_len": content.len() }),
            registry,
            &network,
            100,
        )?;
        let sid = open["session_id"].as_u64().unwrap();
        service.handle(
            "bud_storageUploadAppend",
            &json!({ "session_id": sid, "chunk_hex": hex::encode(content) }),
            registry,
            &network,
            101,
        )?;
        service.handle(
            "bud_storageUploadFinish",
            &json!({ "session_id": sid }),
            registry,
            &network,
            102,
        )
    }

    /// One IPv6 host holds a whole /64: its addresses are one uploader.
    #[test]
    fn an_ipv6_host_is_one_uploader() {
        let bucket = |ip: &str| upload_client_bucket(&json!({ "client_ip": ip }), &[2; 32]);
        assert_eq!(bucket("2001:db8:1:2::1"), bucket("2001:db8:1:2:ffff::9"));
        assert_ne!(bucket("2001:db8:1:2::1"), bucket("2001:db8:1:3::1"));
        assert_eq!(bucket("::ffff:192.0.2.1"), bucket("192.0.2.1"));
        assert_ne!(bucket("192.0.2.1"), bucket("192.0.2.2"));
    }

    #[test]
    fn upload_finish_queues_a_new_object_until_its_registration() {
        let mut service = BudRpcService::default();
        let registry = BudRegistry::default();
        let reply = upload_from_rpc(&mut service, &registry, b"new object needs custody").unwrap();
        assert_eq!(reply["delivery"], "pending");
        let status = service
            .handle(
                "bud_storageUploadStatus",
                &json!({ "object": reply["object_commitment"] }),
                &registry,
                &MemorySymbolNetwork::default(),
                103,
            )
            .unwrap();
        assert_eq!(status["delivery"], "awaiting_registration");
        let (pushes, segments) = service.take_deliveries(&registry, true, 104);
        assert!(pushes.is_empty() && segments.is_empty());
    }

    #[test]
    fn upload_finish_can_reuse_already_custodied_public_object() {
        let content = b"same public bytes";
        let prepared = prepare_public_upload(
            content,
            &Profile::P0,
            &BudLimits::default(),
            crate::bud::pipeline::test_space(&Profile::P0),
        )
        .unwrap();
        let key = prepared.record.commitment;
        let mut registry = BudRegistry::with_full_custodians(4);
        assert_eq!(
            registry.register_placed([1; 32], prepared.record, 0, 20),
            Ok(Registered::New(key))
        );
        let reply = upload_from_rpc(&mut BudRpcService::default(), &registry, content).unwrap();
        assert_eq!(reply["deduplicated_existing"], hex::encode(key));
        assert_eq!(reply["object_commitment"], hex::encode(key));
    }

    /// A receipt pays one decode. For an object no symbols can open the node
    /// decodes and refuses, and the receipt was good again for the next call.
    #[test]
    fn a_receipt_for_an_object_that_never_opens_is_spent_by_the_decode() {
        use super::super::custody::{segments_root, symbol_leaf, symbol_root};
        use super::super::view::MIN_PAID_VIEW_FEE_ATOMS;

        struct Bad(Vec<Symbol>, [u8; 32]);
        impl NetworkSymbolSource for Bad {
            fn proven(&self) -> bool {
                true
            }
            fn fetch_holder_symbols(
                &self,
                _: &Address,
                _: &ObjectKey,
                _: u64,
                first: u32,
                count: u32,
            ) -> Vec<Symbol> {
                let range = first..first.saturating_add(count);
                let kept = self.0.iter().filter(|s| range.contains(&s.esi));
                kept.cloned().collect()
            }
            fn fetch_segment_path(
                &self,
                _: &Address,
                _: &ObjectKey,
                _: u64,
            ) -> Option<([u8; 32], Vec<super::super::custody::PathStep>)> {
                Some((self.1, Vec::new()))
            }
        }
        let mut up = prepare_public_upload(
            &b"content behind a false commitment".repeat(4),
            &Profile::P0,
            &BudLimits::default(),
            crate::bud::pipeline::test_space(&Profile::P0),
        )
        .unwrap();
        up.segments[0].last_mut().unwrap().data[0] ^= 1;
        let leaves: Vec<_> = up.segments[0]
            .iter()
            .map(|s| (s.esi, symbol_leaf(&s.data)))
            .collect();
        let root = symbol_root(&leaves);
        up.record.segments_root = segments_root(&[root]);
        let key = up.record.commitment;
        let mut registry = BudRegistry::with_full_custodians(4);
        registry
            .register_placed([1; 32], up.record, 0, 1_000)
            .unwrap();
        let (payer, receipt_id) = ([2u8; 32], [0xD7; 32]);
        registry
            .record_paid_view(payer, key, receipt_id, MIN_PAID_VIEW_FEE_ATOMS, 1)
            .unwrap();
        let mut rpc = BudRpcService::default();
        let mut call = |net: &Bad| {
            rpc.handle(
                "bud_storageGetContent",
                &json!({
                    "payer": hex::encode(payer),
                    "object": hex::encode(key),
                    "receipt_id": hex::encode(receipt_id),
                    "fee_paid_atoms": MIN_PAID_VIEW_FEE_ATOMS,
                    "current_epoch": 1,
                }),
                &registry,
                net,
                10,
            )
            .unwrap_err()
        };
        // Too few symbols: the reader keeps the receipt.
        let few = Bad(up.segments[0][..1].to_vec(), root);
        for _ in 0..2 {
            assert!(call(&few).contains("InsufficientNetworkSymbols"));
        }
        let all = Bad(up.segments[0].clone(), root);
        assert!(call(&all).contains("InconsistentCoding"));
        assert!(call(&all).contains("already consumed"));
    }

    #[test]
    fn bud_storage_get_content_blocks_paid_view_receipt_replay() {
        use super::super::view::{MemorySymbolNetwork, MIN_PAID_VIEW_FEE_ATOMS};

        let content = b"one time paid view content".repeat(4);
        let prepared = prepare_public_upload(
            &content,
            &Profile::P0,
            &BudLimits::default(),
            crate::bud::pipeline::test_space(&Profile::P0),
        )
        .unwrap();
        let key = prepared.record.commitment;
        let mut registry = BudRegistry::with_full_custodians(4);
        registry
            .register_placed(
                [1; 32],
                prepared.record,
                0,
                crate::bud::params::BudParams::default().paid_view_retention_epochs() * 3,
            )
            .unwrap();

        let mut net = MemorySymbolNetwork::default();
        net.push_object(&registry, &key, &prepared.segments, &prepared.segment_roots);

        let receipt_id = [0xD3; 32];
        let payer = [2u8; 32];
        registry
            .record_paid_view(payer, key, receipt_id, MIN_PAID_VIEW_FEE_ATOMS, 1)
            .unwrap();

        let mut rpc = BudRpcService::default();
        let req = json!({
            "payer": hex::encode(payer),
            "object": hex::encode(key),
            "receipt_id": hex::encode(receipt_id),
            "fee_paid_atoms": MIN_PAID_VIEW_FEE_ATOMS,
            "current_epoch": 1,
        });
        let first = rpc
            .handle("bud_storageGetContent", &req, &registry, &net, 10)
            .unwrap();
        assert_eq!(first["content_hex"], hex::encode(&content));

        let replay = rpc
            .handle("bud_storageGetContent", &req, &registry, &net, 11)
            .unwrap_err();
        assert!(replay.contains("already consumed"), "{replay}");

        // Omitting or backdating `current_epoch` cannot bypass paid-view TTL once
        // the registry has recorded activity past the retention horizon.
        let expired_receipt = [0xD4; 32];
        let fresh_receipt = [0xD5; 32];
        let post_ttl_epoch =
            crate::bud::params::BudParams::default().paid_view_retention_epochs() + 2;
        registry
            .record_paid_view(payer, key, expired_receipt, MIN_PAID_VIEW_FEE_ATOMS, 1)
            .unwrap();
        registry
            .record_paid_view(
                payer,
                key,
                fresh_receipt,
                MIN_PAID_VIEW_FEE_ATOMS,
                post_ttl_epoch,
            )
            .unwrap();
        let omitted_epoch_err = rpc
            .handle(
                "bud_storageGetContent",
                &json!({
                    "payer": hex::encode(payer),
                    "object": hex::encode(key),
                    "receipt_id": hex::encode(expired_receipt),
                    "fee_paid_atoms": MIN_PAID_VIEW_FEE_ATOMS,
                }),
                &registry,
                &net,
                12,
            )
            .unwrap_err();
        assert!(omitted_epoch_err.contains("expired"), "{omitted_epoch_err}");

        // Once paid_views expire out of the registry, the next paid-view lookup
        // prunes stale consumed receipt IDs so node memory stays bounded.
        let sweep_epoch = post_ttl_epoch
            + crate::bud::params::BudParams::default().paid_view_retention_epochs()
            + 2;
        let _ = registry.expire(sweep_epoch);
        let stale_probe = rpc.handle(
            "bud_storageGetContent",
            &json!({
                "payer": hex::encode(payer),
                "object": hex::encode(key),
                "receipt_id": hex::encode([0xEE; 32]),
                "fee_paid_atoms": MIN_PAID_VIEW_FEE_ATOMS,
                "current_epoch": sweep_epoch,
            }),
            &registry,
            &net,
            13,
        );
        assert!(stale_probe.is_err());
        assert!(
            rpc.consumed_paid_views.is_empty(),
            "expired paid-view receipt id leaked in BudRpcService"
        );
    }

    #[test]
    fn rpc_get_symbols_rejects_burst_above_symbol_peer_rate_limit() {
        let registry = BudRegistry::default();
        let net = MemorySymbolNetwork::default();
        let mut rpc = BudRpcService::default();
        let req = json!({
            "holder": hex::encode([0x42; 32]),
            "object": hex::encode([0x24; 32]),
            "segment": 0,
            "first_esi": 0,
            "count": 1,
        });
        for _ in 0..crate::bud::symbol_protocol::MAX_SYMBOL_REQUESTS_PER_SEC {
            rpc.handle("bud_storageGetSymbols", &req, &registry, &net, 77)
                .expect("within per-second symbol budget");
        }
        let burst_err = rpc
            .handle("bud_storageGetSymbols", &req, &registry, &net, 77)
            .expect_err("burst past MAX_SYMBOL_REQUESTS_PER_SEC must be refused");
        assert!(
            burst_err.contains("RateLimited") || burst_err.contains("rate"),
            "{burst_err}"
        );
    }

    #[test]
    fn bud_storage_get_placement_and_fetch_bundle_follow_replace_redirect() {
        use super::super::bof1::Object;
        use super::super::custody::{symbol_leaf, symbol_root};
        use super::super::fountain::SegmentEncoder;
        use super::super::pipeline::ObjectRecord;
        use super::super::replace::sign_replace_attestation;
        use super::super::segment::commit_object;
        use std::collections::BTreeMap;

        let profile = Profile {
            id: 0,
            qr_version: 40,
            symbol_size: 128,
            fps: 10,
            k_max: 16,
        };
        let payload = b"rpc redirect test payload for placement and fetch ".repeat(4);
        let up_old = prepare_public_upload(
            &payload,
            &profile,
            &BudLimits::default(),
            crate::bud::pipeline::test_space(&profile),
        )
        .unwrap();
        let old_key = up_old.record.commitment;

        let raw_obj = Object::raw_public(&payload);
        let raw_bytes = raw_obj.encode().unwrap();
        let new_commit = commit_object(&raw_bytes, &profile).unwrap();
        let enc_raw = SegmentEncoder::new(0, &raw_bytes, &profile).unwrap();
        let k_raw = enc_raw.k();
        let mut syms_new = enc_raw.source_symbols();
        syms_new.extend(
            enc_raw
                .repair_symbols(0, crate::bud::pipeline::test_space(&profile) - k_raw)
                .unwrap(),
        );
        let leaves_new: Vec<(u32, [u8; 32])> = syms_new
            .iter()
            .map(|s| (s.esi, symbol_leaf(&s.data)))
            .collect();
        let new_record = ObjectRecord {
            content_id: up_old.record.content_id,
            object_len: raw_bytes.len() as u64,
            commitment: new_commit,
            profile,
            codec: raw_obj.header.codec,
            symbols_per_segment: crate::bud::pipeline::test_space(&profile),
            segments_root: crate::bud::custody::segments_root(&[symbol_root(&leaves_new)]),
            reference: Default::default(),
            class: Default::default(),
            placement_rule: 1,
            tail_symbols: 0,
        };

        let validators = [[10u8; 32], [11u8; 32], [12u8; 32]];

        let mut registry = BudRegistry::with_full_custodians(4);
        registry
            .register_placed([1; 32], up_old.record, 0, 40)
            .unwrap();
        let validator_keys: BTreeMap<Address, Vec<u8>> = [10u8, 11, 12]
            .into_iter()
            .map(|v| {
                (
                    [v; 32],
                    crate::validators::operator_public_key(&[v; 32]).unwrap(),
                )
            })
            .collect();
        let attestations: Vec<_> = [10u8, 11, 12]
            .into_iter()
            .map(|v| sign_replace_attestation([v; 32], &[v; 32], &old_key, &new_record).unwrap())
            .collect();
        let new_key = registry
            .replace_object(
                (validators[0], 10_000),
                &old_key,
                new_record,
                &attestations,
                (
                    crate::core::transaction::DEFAULT_CHAIN_ID,
                    1,
                    &validator_keys,
                    &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
                ),
            )
            .unwrap();
        registry.ack_all(&new_key);

        let mut net = MemorySymbolNetwork::default();
        let root_new = symbol_root(&leaves_new);
        net.push_object(&registry, &new_key, &[syms_new], &[root_new]);

        let mut rpc = BudRpcService::default();
        let placement_reply = rpc
            .handle(
                "bud_storageGetPlacement",
                &json!({ "object": hex::encode(old_key) }),
                &registry,
                &net,
                20,
            )
            .unwrap();
        assert_eq!(placement_reply["status"], "replaced");
        assert_eq!(placement_reply["resolved_commitment"], hex::encode(new_key));
        assert!(placement_reply["total_physical_bytes"].as_u64().unwrap() > 0);
        // Every holder acked, so no segment is owed a repair.
        assert_eq!(placement_reply["repairs_due"], json!([]));

        let bundle_reply = rpc
            .handle(
                "bud_storageFetchBundle",
                &json!({ "object": hex::encode(old_key) }),
                &registry,
                &net,
                21,
            )
            .unwrap();
        assert_eq!(bundle_reply["object"], hex::encode(new_key));
        assert!(bundle_reply["symbol_count"].as_u64().unwrap() >= u64::from(k_raw));
    }

    #[test]
    fn upload_open_isolates_distinct_accounts_and_audit_repair_closes_stream_on_bad_params() {
        let mut rpc = BudRpcService::default();
        let registry = BudRegistry::default();
        let net = MemorySymbolNetwork::default();

        for acct_byte in [1u8, 2u8, 3u8] {
            let reply = rpc
                .handle(
                    "bud_storageUploadOpen",
                    &json!({ "account": hex::encode([acct_byte; 32]), "declared_len": 128 }),
                    &registry,
                    &net,
                    100,
                )
                .expect("distinct accounts must not share a single [0u8; 16] IP cap");
            assert!(reply["session_id"].as_u64().is_some());
        }

        let peer = hex::encode([0x77u8; 32]);
        for _ in 0..8 {
            let err = rpc
                .handle(
                    "bud_storageAuditRepairSymbol",
                    &json!({
                        "peer": peer,
                        "segment": 0,
                        "esi": 0,
                        "segment_hex": "not-valid-hex",
                        "symbol_hex": "00"
                    }),
                    &registry,
                    &net,
                    101,
                )
                .unwrap_err();
            assert!(err.contains("invalid hex"), "unexpected error: {err}");
        }
        // A well-formed call right after: one real P0 segment and a fresh
        // symbol the encoder itself produced, so the door answers instead of
        // refusing a peer that spent its allowance on malformed calls.
        use super::super::fountain::SegmentEncoder;
        let segment_bytes = vec![0x42u8; 5_822];
        let encoder =
            SegmentEncoder::new(0, &segment_bytes, &Profile::P0).expect("a P0 segment encodes");
        let fresh = encoder
            .repair_symbols(0, 1)
            .expect("one fresh repair symbol")
            .remove(0);
        let valid_reply = rpc
            .handle(
                "bud_storageAuditRepairSymbol",
                &json!({
                    "peer": peer,
                    "segment": 0,
                    "esi": fresh.esi,
                    "segment_hex": hex::encode(&segment_bytes),
                    "symbol_hex": hex::encode(&fresh.data)
                }),
                &registry,
                &net,
                102,
            )
            .expect("malformed calls must not leak custody stream slots");
        assert_eq!(
            valid_reply["valid"], true,
            "the honest repair symbol must be accepted: {valid_reply}"
        );
    }
}
