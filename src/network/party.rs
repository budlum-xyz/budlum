//! The node side of party custody: the party store over the node's
//! database, the answers to `/budlum/bud/party/1` and the delivery of every
//! link this node sends to every other party.
//!
//! A peer is a party only as the validator whose registered transport key
//! is its libp2p identity: every request is checked against the validator
//! directory before the store reads it. A party that is away is retried
//! with a doubling backoff; its links wait in the store until it takes
//! them.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use libp2p::PeerId;
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot};

use crate::bud::party::archive::PartyArchive;
use crate::bud::party::chain::{open_link, LinkCodec};
use crate::bud::party::session::{
    check_parties, session_id, PartyKind, PartySession, SenderKey, SessionSecret,
};
use crate::bud::party::store::{session_of, PartyKv, PartyStore, SessionState};
use crate::bud::party::wire::{DeclineReason, PartyRequest, PartyResponse, RejectReason};
use crate::bud::party::{
    PartyError, PeerDirectory, MAX_FETCH_LINKS, MAX_LINK_BYTES, MAX_PARTIES_CEILING, UNACKED_WINDOW,
};
use crate::bud::registry::Address;
use crate::bud::seal::SEAL_SALT_LEN;
use crate::chain::chain_actor::ChainHandle;
use crate::crypto::hpke::HpkeKeyPair;
use crate::network::node::NodeCommand;

/// The most content one link carries: the rest of [`MAX_LINK_BYTES`] is the
/// object's framing and the seal.
const MAX_LINK_CONTENT: usize = 3 << 20;

/// The first byte of a link's content when a message goes on in the next
/// link.
const PART_MORE: u8 = 0;

/// The first byte of a message's last link.
const PART_LAST: u8 = 1;

/// The hellos one peer may open in a minute.
const HELLOS_PER_MINUTE: u32 = 30;

/// How many peers' rates are remembered at once, and how many of pushes.
const MAX_BUCKETS: usize = 4_096;

/// How long a push bucket takes to fill: it holds two seconds of its rate.
const PUSH_BUCKET_FILLS: Duration = Duration::from_secs(2);

/// The open sessions one opener may hold at this node.
const MAX_SESSIONS_PER_OPENER: usize = 256;

/// The sessions one opener may leave at this node, closed ones included. A
/// session costs its opener nothing to close, so without this bound the
/// records grow for ever, and every delivery round reads them all.
const MAX_KEPT_SESSIONS_PER_OPENER: usize = 4_096;

/// Whether an opener that holds `open` open sessions, `all` with the closed
/// ones, may open another.
const fn may_open((open, all): (usize, usize)) -> bool {
    open < MAX_SESSIONS_PER_OPENER && all < MAX_KEPT_SESSIONS_PER_OPENER
}

/// The longest wait before a party that is away is tried again.
const MAX_BACKOFF: Duration = Duration::from_mins(5);

/// The first wait before a party that is away is tried again.
const FIRST_BACKOFF: Duration = Duration::from_millis(500);

/// The call segments one `bud_partyCallNext` hands out when it names no
/// bound.
pub const DEFAULT_CALL_BATCH: u32 = 64;

/// How often the delivery loop runs.
const DELIVERY_INTERVAL: Duration = Duration::from_millis(500);

/// The `[party]` section of the node's configuration.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PartyConfig {
    /// The most bytes of links the store holds.
    pub store_max_bytes: u64,
    /// The most kilobytes a second a peer pushes into one session; 0 takes
    /// any rate.
    pub max_kbps: u32,
    /// When not empty, the only validators whose sessions this node takes.
    pub allow: Vec<String>,
    /// Validators whose sessions this node never takes.
    pub deny: Vec<String>,
    /// The most parties of a session; the chain's own bound caps it.
    pub max_parties: usize,
}

impl Default for PartyConfig {
    fn default() -> Self {
        Self {
            store_max_bytes: crate::bud::party::store::DEFAULT_STORE_MAX_BYTES,
            max_kbps: 8_000,
            allow: Vec::new(),
            deny: Vec::new(),
            max_parties: MAX_PARTIES_CEILING,
        }
    }
}

fn parse_address(s: &str) -> Option<Address> {
    let raw = hex::decode(s.trim_start_matches("0x")).ok()?;
    raw.try_into().ok()
}

impl PartyConfig {
    fn list(entries: &[String]) -> Result<Vec<Address>, String> {
        entries
            .iter()
            .map(|e| parse_address(e).ok_or_else(|| format!("party: `{e}` is not an address")))
            .collect()
    }

    /// Check the section: every listed address parses.
    ///
    /// # Errors
    ///
    /// The first entry that is not a 32-byte hex address.
    pub fn validate(&self) -> Result<(), String> {
        Self::list(&self.allow)?;
        Self::list(&self.deny)?;
        Ok(())
    }
}

/// A byte bucket refilled at a fixed rate, in integers.
#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: u64,
    at: Instant,
}

impl Bucket {
    /// Take `n` tokens from a bucket that earns `rate` tokens every
    /// `per_ms` milliseconds up to `cap`.
    fn take(&mut self, n: u64, rate: u64, per_ms: u64, cap: u64, now: Instant) -> bool {
        let ms =
            u64::try_from(now.saturating_duration_since(self.at).as_millis()).unwrap_or(u64::MAX);
        let earned = rate.saturating_mul(ms) / per_ms.max(1);
        if earned > 0 {
            self.tokens = self.tokens.saturating_add(earned).min(cap);
            self.at = now;
        }
        if self.tokens < n {
            return false;
        }
        self.tokens -= n;
        true
    }
}

/// The bucket of `key`, full when it is new. The table stays bounded: a peer
/// id costs nothing to make, so buckets that have filled up again are dropped
/// first, and then the one left alone the longest.
fn bucket<K: Ord + Copy>(
    table: &mut BTreeMap<K, Bucket>,
    key: K,
    cap: u64,
    fills: Duration,
    now: Instant,
) -> &mut Bucket {
    if table.len() >= MAX_BUCKETS && !table.contains_key(&key) {
        table.retain(|_, b| now.saturating_duration_since(b.at) < fills);
        if table.len() >= MAX_BUCKETS {
            let oldest = table.iter().min_by_key(|(_, b)| b.at).map(|(k, _)| *k);
            if let Some(oldest) = oldest {
                table.remove(&oldest);
            }
        }
    }
    table.entry(key).or_insert(Bucket {
        tokens: cap,
        at: now,
    })
}

/// A validator directory read once for one decision.
struct DirectoryMap(BTreeMap<Address, [u8; 32]>);

impl PeerDirectory for DirectoryMap {
    fn peer_key(&self, address: &Address) -> Option<[u8; 32]> {
        self.0.get(address).copied()
    }
}

/// What the node keeps under one lock.
struct PartyState {
    store: PartyStore<Box<dyn PartyKv + Send>>,
    receive: HpkeKeyPair,
    allow: Vec<Address>,
    deny: Vec<Address>,
    max_kbps: u32,
    max_parties: usize,
    pushes: BTreeMap<(PeerId, [u8; 32]), Bucket>,
    call_buffer: BTreeMap<[u8; 32], Vec<u8>>,
    hellos: BTreeMap<PeerId, Bucket>,
    backoff: BTreeMap<Address, (Instant, Duration)>,
    refusals: BTreeMap<([u8; 32], Address), RejectReason>,
}

/// How a party's answers to a refill ended.
enum RefillEnd {
    /// It gave what it has.
    Answered,
    /// It gave no links: it is away, or it refused.
    Silent,
    /// It gave a link that does not follow.
    Broken(String),
}

/// The node's party service: the store, the receive key and the way out to
/// the network.
pub struct PartyService {
    state: Mutex<PartyState>,
    chain: ChainHandle,
    net: mpsc::Sender<NodeCommand>,
    /// One delivery at a time to each party.
    delivering: Mutex<BTreeMap<Address, Arc<tokio::sync::Mutex<()>>>>,
    metrics: Option<Arc<crate::core::metrics::Metrics>>,
}

impl std::fmt::Debug for PartyService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PartyService(..)")
    }
}

fn store_err(e: PartyError) -> String {
    e.to_string()
}

fn h(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn salt() -> [u8; SEAL_SALT_LEN] {
    let mut s = [0u8; SEAL_SALT_LEN];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut s);
    s
}

/// One message as a reader takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartyMessage {
    /// Who sent it.
    pub sender: Address,
    /// Its first link.
    pub first_seq: u64,
    /// Its last link.
    pub last_seq: u64,
    /// The content.
    pub content: Vec<u8>,
}

impl PartyService {
    /// The service of the validator `me`, over `kv`, keeping secrets under
    /// the store key of `data_root`.
    ///
    /// # Errors
    ///
    /// A configuration whose lists do not parse.
    pub fn new(
        kv: Box<dyn PartyKv + Send>,
        me: Address,
        data_root: &[u8; 32],
        config: &PartyConfig,
        chain: ChainHandle,
        net: mpsc::Sender<NodeCommand>,
    ) -> Result<Self, String> {
        let store_key = crate::bud::party::store::store_key(data_root);
        let seed = crate::core::hash::hash_fields_bytes(&[
            crate::bud::party::store::PARTY_STORE_KEY_TAG,
            b"receive",
            &store_key,
        ]);
        let receive = HpkeKeyPair::from_seed(&seed).map_err(|e| format!("party: {e:?}"))?;
        Ok(Self {
            state: Mutex::new(PartyState {
                store: PartyStore::new(kv, me, store_key, config.store_max_bytes),
                receive,
                allow: PartyConfig::list(&config.allow)?,
                deny: PartyConfig::list(&config.deny)?,
                max_kbps: config.max_kbps,
                max_parties: config.max_parties.min(MAX_PARTIES_CEILING),
                pushes: BTreeMap::new(),
                call_buffer: BTreeMap::new(),
                hellos: BTreeMap::new(),
                backoff: BTreeMap::new(),
                refusals: BTreeMap::new(),
            }),
            chain,
            net,
            delivering: Mutex::new(BTreeMap::new()),
            metrics: None,
        })
    }

    /// Report push-to-receipt latency to `metrics`.
    #[must_use]
    pub fn with_metrics(mut self, metrics: Option<Arc<crate::core::metrics::Metrics>>) -> Self {
        self.metrics = metrics;
        self
    }

    fn lock(&self) -> MutexGuard<'_, PartyState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// This node's address.
    #[must_use]
    pub fn me(&self) -> Address {
        *self.lock().store.me()
    }

    /// Whether this node holds any byte of session `id`.
    #[must_use]
    pub fn holds(&self, id: &[u8; 32]) -> bool {
        self.lock().store.holds(id)
    }

    async fn peer_key(&self, address: &Address) -> Option<[u8; 32]> {
        self.chain.validator_peer_id(*address).await.ok().flatten()
    }

    async fn peer_of(&self, address: &Address) -> Option<PeerId> {
        crate::network::bud_protocol::ed25519_key_to_peer_id(&self.peer_key(address).await?).ok()
    }

    async fn directory(&self, parties: &[Address]) -> DirectoryMap {
        let mut map = BTreeMap::new();
        for p in parties {
            if let Some(k) = self.peer_key(p).await {
                map.insert(*p, k);
            }
        }
        DirectoryMap(map)
    }

    /// The party among `parties` whose registered transport key is `peer`.
    async fn party_of(&self, parties: &[Address], peer: &PeerId) -> Option<Address> {
        for p in parties {
            if self.peer_of(p).await.as_ref() == Some(peer) {
                return Some(*p);
            }
        }
        None
    }

    async fn request(&self, to: &Address, request: PartyRequest) -> Result<PartyResponse, String> {
        let peer_id = self
            .peer_of(to)
            .await
            .ok_or_else(|| format!("{} is not a validator", h(to)))?;
        let (response, rx) = oneshot::channel();
        self.net
            .send(NodeCommand::PartyRequest {
                peer_id,
                request,
                response,
            })
            .await
            .map_err(|_| String::from("the node is not running"))?;
        rx.await
            .map_err(|_| String::from("the node dropped the request"))?
    }

    /// Open a session of this node with `with`: its id. Every other party
    /// receives the hello and the session secret as soon as it answers.
    ///
    /// # Errors
    ///
    /// Parties out of rule, a party that is not a validator, or the store's
    /// refusal.
    pub async fn open(&self, with: &[Address], kind: PartyKind) -> Result<[u8; 32], String> {
        let me = self.me();
        let mut parties: Vec<Address> = with.to_vec();
        parties.push(me);
        parties.sort_unstable();
        parties.dedup();
        let max = self.lock().max_parties;
        check_parties(&parties, max).map_err(store_err)?;
        let dir = self.directory(&parties).await;
        let mut nonce = [0u8; 32];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut nonce);
        let session = PartySession::new(parties, nonce, kind, max, &dir).map_err(store_err)?;
        let secret = SessionSecret::generate();
        {
            let mut st = self.lock();
            st.store
                .open(&session, &me, Some(&secret))
                .map_err(store_err)?;
            for to in session.others(&me) {
                st.store.queue_hello(session.id(), &to).map_err(store_err)?;
            }
        }
        self.deliver().await;
        Ok(*session.id())
    }

    /// Send `content` in session `id`, cut into links: the first and last
    /// sequence numbers.
    ///
    /// # Errors
    ///
    /// An unknown or closed session, a full store, or a missing secret.
    pub async fn send(&self, id: &[u8; 32], content: &[u8]) -> Result<(u64, u64), String> {
        self.send_part(id, content, true).await
    }

    /// Send `content` in session `id`; with `last` false the message goes on
    /// in the next send.
    ///
    /// # Errors
    ///
    /// As [`Self::send`].
    pub async fn send_part(
        &self,
        id: &[u8; 32],
        content: &[u8],
        last: bool,
    ) -> Result<(u64, u64), String> {
        let (first, end) = self.append(id, content, last)?;
        self.deliver().await;
        Ok((first, end))
    }

    /// Store `content` as this node's next links in `id`, without waiting
    /// for delivery.
    fn append(&self, id: &[u8; 32], content: &[u8], ends: bool) -> Result<(u64, u64), String> {
        let mut st = self.lock();
        let stored = st
            .store
            .session(id)
            .ok_or_else(|| String::from("no such session"))?;
        let codec = match PartyKind::from_byte(stored.kind) {
            Some(PartyKind::Call) => LinkCodec::Raw,
            _ => LinkCodec::Chosen,
        };
        let mut parts: Vec<&[u8]> = content.chunks(MAX_LINK_CONTENT).collect();
        if parts.is_empty() {
            parts.push(&[]);
        }
        let count = parts.len();
        let mut first = None;
        let mut last = 0;
        for (i, part) in parts.into_iter().enumerate() {
            let mut body = Vec::with_capacity(part.len() + 1);
            body.push(if ends && i + 1 == count {
                PART_LAST
            } else {
                PART_MORE
            });
            body.extend_from_slice(part);
            let (seq, _) = st.store.send(id, &body, codec, salt()).map_err(store_err)?;
            first.get_or_insert(seq);
            last = seq;
        }
        Ok((first.unwrap_or(last), last))
    }

    /// Whether a party of `id` has [`UNACKED_WINDOW`] of this node's links
    /// still to take.
    fn window_full(st: &PartyState, id: &[u8; 32]) -> bool {
        let me = *st.store.me();
        st.store.session(id).is_some_and(|s| {
            s.parties.iter().filter(|p| **p != me).any(|p| {
                st.store
                    .pending(p)
                    .iter()
                    .filter(|(sid, _)| sid == id)
                    .count() as u64
                    >= UNACKED_WINDOW
            })
        })
    }

    /// Push one call segment in `id`: the sequence number of the link it
    /// travels in. While a party has a full window of links still to take,
    /// no new link is made: the segment waits and joins the next link, so
    /// nothing is dropped.
    ///
    /// # Errors
    ///
    /// As [`Self::send`].
    pub async fn push_segment(&self, id: &[u8; 32], segment: &[u8]) -> Result<u64, String> {
        let body = {
            let mut st = self.lock();
            let next = st
                .store
                .head(id, st.store.me())
                .ok_or_else(|| String::from("no such session"))?
                .objects;
            let full = Self::window_full(&st, id);
            let buf = st.call_buffer.entry(*id).or_default();
            buf.extend_from_slice(segment);
            if full {
                return Ok(next);
            }
            std::mem::take(buf)
        };
        let (_, seq) = self.append(id, &body, true)?;
        self.deliver().await;
        Ok(seq)
    }

    /// Make a link of every call buffer whose window has room again.
    fn flush_calls(&self) {
        let ready: Vec<([u8; 32], Vec<u8>)> = {
            let mut st = self.lock();
            let ids: Vec<[u8; 32]> = st
                .call_buffer
                .keys()
                .copied()
                .filter(|id| !Self::window_full(&st, id))
                .collect();
            ids.into_iter()
                .filter_map(|id| {
                    let buf = st.call_buffer.remove(&id)?;
                    (!buf.is_empty()).then_some((id, buf))
                })
                .collect()
        };
        for (id, body) in ready {
            // A closed or deleted session drops its unsent buffer.
            let _ = self.append(&id, &body, true);
        }
    }

    /// The next message of session `id` this node has not read, from any
    /// other party, opened.
    ///
    /// # Errors
    ///
    /// An unknown session, a missing secret, or a link that does not open.
    pub fn next(&self, id: &[u8; 32]) -> Result<Option<PartyMessage>, String> {
        let mut st = self.lock();
        let stored = st
            .store
            .session(id)
            .ok_or_else(|| String::from("no such session"))?;
        let Some(secret) = st.store.secret(id) else {
            return Ok(None);
        };
        let me = *st.store.me();
        // A link that does not open stops its own sender's chain, not the
        // others': one party must not silence the rest of the session.
        let mut broken = None;
        for sender in stored.parties.iter().filter(|p| **p != me) {
            match Self::next_of(&mut st, id, sender, &secret.sender_key(id, sender)) {
                Ok(None) => {}
                Ok(found) => return Ok(found),
                Err(e) => broken = Some(e),
            }
        }
        broken.map_or(Ok(None), Err)
    }

    /// The next whole message of `sender` in session `id`, if it is there.
    fn next_of(
        st: &mut PartyState,
        id: &[u8; 32],
        sender: &Address,
        key: &SenderKey,
    ) -> Result<Option<PartyMessage>, String> {
        let Some(head) = st.store.head(id, sender) else {
            return Ok(None);
        };
        let from = st.store.cursor(id, sender);
        let mut content = Vec::new();
        for seq in from..head.objects {
            let link = st
                .store
                .link(id, sender, seq)
                .ok_or_else(|| String::from("a stored link is missing"))?;
            let body = open_link(&link, key, seq).map_err(store_err)?;
            let (flag, data) = body
                .split_first()
                .ok_or_else(|| String::from("an empty link"))?;
            content.extend_from_slice(data);
            if *flag == PART_LAST {
                st.store
                    .set_cursor(id, sender, seq + 1)
                    .map_err(store_err)?;
                return Ok(Some(PartyMessage {
                    sender: *sender,
                    first_seq: from,
                    last_seq: seq,
                    content,
                }));
            }
        }
        Ok(None)
    }

    /// The call segments of session `id` this node has not played, oldest
    /// first, at most `max` of them: when more wait, the oldest are joined
    /// into the first so a slow reader catches up and loses nothing.
    ///
    /// # Errors
    ///
    /// As [`Self::next`].
    pub fn next_segments(&self, id: &[u8; 32], max: u32) -> Result<Vec<PartyMessage>, String> {
        let mut all = Vec::new();
        loop {
            match self.next(id) {
                Ok(Some(m)) => all.push(m),
                Ok(None) => break,
                // What was read is read: it is handed over now, and the
                // error comes back with the next call.
                Err(_) if !all.is_empty() => break,
                Err(e) => return Err(e),
            }
        }
        let max = usize::try_from(max.max(1)).unwrap_or(usize::MAX);
        if all.len() <= max {
            return Ok(all);
        }
        // Coalesce per sender, so a joined record still has one sender.
        let mut out: Vec<PartyMessage> = Vec::new();
        let mut excess = all.len() - max;
        for m in all {
            match out.last_mut() {
                Some(prev) if excess > 0 && prev.sender == m.sender => {
                    prev.content.extend_from_slice(&m.content);
                    prev.last_seq = m.last_seq;
                    excess -= 1;
                }
                _ => out.push(m),
            }
        }
        Ok(out)
    }

    /// Where session `id` stands, as JSON.
    ///
    /// # Errors
    ///
    /// An unknown session.
    pub fn status(&self, id: &[u8; 32]) -> Result<Value, String> {
        let st = self.lock();
        let stored = st
            .store
            .session(id)
            .ok_or_else(|| String::from("no such session"))?;
        let me = *st.store.me();
        let heads = st.store.heads(id).unwrap_or_default();
        let parties: Vec<Value> = stored
            .parties
            .iter()
            .zip(heads.iter())
            .map(|(p, head)| {
                let pending = st.store.pending(p).iter().filter(|(s, _)| s == id).count();
                json!({
                    "address": h(p),
                    "me": *p == me,
                    "head": h(&head.head),
                    "objects": head.objects,
                    "bytes": head.bytes,
                    "read": st.store.cursor(id, p),
                    "pending": pending,
                    "hello_pending": st.store.hello_pending(id, p),
                    "refused": st.refusals.get(&(*id, *p)).map(|r| format!("{r:?}")),
                })
            })
            .collect();
        Ok(json!({
            "session": h(id),
            "kind": if stored.kind == PartyKind::Call.to_byte() { "call" } else { "message" },
            "state": format!("{:?}", stored.state),
            "opener": h(&stored.opener),
            "has_secret": stored.secret.is_some(),
            "parties": parties,
            // Call segments waiting for the unacked window to open: not a
            // link yet, so no party's `pending` counts them.
            "unsent_bytes": st.call_buffer.get(id).map_or(0, Vec::len),
            "used_bytes": st.store.used_bytes(),
        }))
    }

    /// Every session this node is a party to.
    #[must_use]
    pub fn list(&self) -> Value {
        let st = self.lock();
        let rows: Vec<Value> = st
            .store
            .sessions()
            .iter()
            .filter_map(|id| {
                let s = st.store.session(id)?;
                Some(json!({
                    "session": h(id),
                    "state": format!("{:?}", s.state),
                    "parties": s.parties.iter().map(|p| h(p)).collect::<Vec<_>>(),
                }))
            })
            .collect();
        json!({ "sessions": rows, "used_bytes": st.store.used_bytes() })
    }

    /// Remove this node's copy of session `id`.
    ///
    /// # Errors
    ///
    /// A write that fails.
    pub fn delete(&self, id: &[u8; 32]) -> Result<(), String> {
        self.lock().store.delete(id).map_err(store_err)
    }

    /// Forget the links of `id` as a disk that lost them would.
    ///
    /// # Errors
    ///
    /// A write that fails.
    #[cfg(test)]
    pub fn forget_links(&self, id: &[u8; 32]) -> Result<(), String> {
        self.lock().store.forget_links(id).map_err(store_err)
    }

    /// The archive of session `id`: every link of every party.
    ///
    /// # Errors
    ///
    /// An unknown session or a missing link.
    pub fn export(&self, id: &[u8; 32]) -> Result<Vec<u8>, String> {
        let st = self.lock();
        let stored = st
            .store
            .session(id)
            .ok_or_else(|| String::from("no such session"))?;
        let mut links = Vec::with_capacity(stored.parties.len());
        for p in &stored.parties {
            let head = st
                .store
                .head(id, p)
                .ok_or_else(|| String::from("no such chain"))?;
            let chain: Option<Vec<Vec<u8>>> = (0..head.objects)
                .map(|seq| st.store.link(id, p, seq))
                .collect();
            links.push(chain.ok_or_else(|| String::from("a link is missing: refill first"))?);
        }
        let archive = PartyArchive {
            session_id: *id,
            nonce: stored.nonce,
            parties: stored.parties,
            links,
        };
        let mut out = Vec::new();
        archive.write_to(&mut out).map_err(store_err)?;
        Ok(out)
    }

    /// Every message of session `id`, every party's own included, opened:
    /// what the user keeps for themself.
    ///
    /// # Errors
    ///
    /// An unknown session, a missing secret, or a link that does not open.
    pub fn export_open(&self, id: &[u8; 32]) -> Result<Vec<PartyMessage>, String> {
        let st = self.lock();
        let stored = st
            .store
            .session(id)
            .ok_or_else(|| String::from("no such session"))?;
        let secret = st
            .store
            .secret(id)
            .ok_or_else(|| String::from("no session secret"))?;
        let mut out = Vec::new();
        for sender in &stored.parties {
            let head = st
                .store
                .head(id, sender)
                .ok_or_else(|| String::from("no such chain"))?;
            let key = secret.sender_key(id, sender);
            let mut content = Vec::new();
            let mut first = 0;
            for seq in 0..head.objects {
                let link = st
                    .store
                    .link(id, sender, seq)
                    .ok_or_else(|| String::from("a link is missing: refill first"))?;
                let body = open_link(&link, &key, seq).map_err(store_err)?;
                let (flag, data) = body
                    .split_first()
                    .ok_or_else(|| String::from("an empty link"))?;
                content.extend_from_slice(data);
                if *flag == PART_LAST {
                    out.push(PartyMessage {
                        sender: *sender,
                        first_seq: first,
                        last_seq: seq,
                        content: std::mem::take(&mut content),
                    });
                    first = seq + 1;
                }
            }
        }
        Ok(out)
    }

    /// Check an archive read back from the network: it names session `id`,
    /// its links make the heads this node keeps, and every link opens under
    /// the session's sender keys. Returns how many links and bytes it holds.
    ///
    /// # Errors
    ///
    /// An archive that does not parse, names another session, makes other
    /// heads, or holds a link that does not open.
    pub fn check_archive(&self, id: &[u8; 32], bytes: &[u8]) -> Result<Value, String> {
        let mut reader = bytes;
        let archive = PartyArchive::read_from(&mut reader).map_err(store_err)?;
        if archive.session_id != *id {
            return Err(String::from("the archive names another session"));
        }
        let st = self.lock();
        let stored = st
            .store
            .session(id)
            .ok_or_else(|| String::from("no such session"))?;
        if archive.parties != stored.parties {
            return Err(String::from("the archive names other parties"));
        }
        let heads = st
            .store
            .heads(id)
            .ok_or_else(|| String::from("no heads for this session"))?;
        archive.verify(&heads).map_err(store_err)?;
        let secret = st
            .store
            .secret(id)
            .ok_or_else(|| String::from("no session secret"))?;
        let mut links = 0u64;
        let mut opened = 0u64;
        for (sender, chain) in archive.parties.iter().zip(&archive.links) {
            let key = secret.sender_key(id, sender);
            for (seq, link) in (0u64..).zip(chain) {
                let body = open_link(link, &key, seq).map_err(store_err)?;
                links += 1;
                opened += body.len().saturating_sub(1) as u64;
            }
        }
        Ok(json!({
            "session": h(id),
            "matches_heads": true,
            "links": links,
            "content_bytes": opened,
        }))
    }

    /// Fetch back from the other parties every link of `id` this node
    /// lacks: how many links were taken.
    ///
    /// A chain is asked from its own sender first, and its sender's answer
    /// is final: the secret of a session is shared, so any other party could
    /// write links that open in the sender's name. The others are asked for
    /// this node's own chain and when the sender does not answer. A party
    /// whose links do not follow is passed over; it must not keep back what
    /// the rest would give.
    ///
    /// # Errors
    ///
    /// An unknown session, a store that takes no more, or nothing taken and
    /// a party whose links do not follow.
    pub async fn refill(&self, id: &[u8; 32]) -> Result<u64, String> {
        let (parties, me) = {
            let st = self.lock();
            let s = st
                .store
                .session(id)
                .ok_or_else(|| String::from("no such session"))?;
            (s.parties, *st.store.me())
        };
        let mut taken = 0u64;
        let mut broken = None;
        for sender in &parties {
            let mut sources: Vec<&Address> = parties.iter().filter(|p| **p != me).collect();
            sources.sort_by_key(|p| *p != sender);
            for source in sources {
                let (n, end) = self.refill_from(id, sender, source).await?;
                taken = taken.saturating_add(n);
                match end {
                    RefillEnd::Answered if source == sender => break,
                    RefillEnd::Broken(e) => broken = Some(e),
                    RefillEnd::Answered | RefillEnd::Silent => {}
                }
            }
        }
        match broken {
            Some(e) if taken == 0 => Err(e),
            _ => Ok(taken),
        }
    }

    /// Take from `source` what follows this node's copy of `sender`'s chain:
    /// how many links, and how the source's answers ended.
    async fn refill_from(
        &self,
        id: &[u8; 32],
        sender: &Address,
        source: &Address,
    ) -> Result<(u64, RefillEnd), String> {
        let mut taken = 0u64;
        loop {
            let head = self.lock().store.head(id, sender);
            let answer = self
                .request(
                    source,
                    PartyRequest::Fetch {
                        session_id: *id,
                        sender: *sender,
                        from_seq: head.map_or(0, |hd| hd.objects),
                        count: MAX_FETCH_LINKS,
                    },
                )
                .await;
            let Ok(PartyResponse::Objects { from_seq, objects }) = answer else {
                return Ok((taken, RefillEnd::Silent));
            };
            if objects.is_empty() {
                return Ok((taken, RefillEnd::Answered));
            }
            let n = self.lock().store.refill(id, sender, from_seq, &objects);
            match n {
                Ok(0) => return Ok((taken, RefillEnd::Answered)),
                Ok(n) => taken = taken.saturating_add(n),
                Err(e @ PartyError::Store(_)) => return Err(store_err(e)),
                Err(e) => return Ok((taken, RefillEnd::Broken(store_err(e)))),
            }
        }
    }

    /// Close session `id` with every other party: `Closed` when every head
    /// agrees, `Mismatch` when one does not.
    ///
    /// # Errors
    ///
    /// An unknown session or a party that does not answer.
    pub async fn close(&self, id: &[u8; 32]) -> Result<Value, String> {
        let (others, mine) = {
            let st = self.lock();
            let s = st
                .store
                .session(id)
                .ok_or_else(|| String::from("no such session"))?;
            let me = *st.store.me();
            (
                s.parties
                    .into_iter()
                    .filter(|p| *p != me)
                    .collect::<Vec<_>>(),
                st.store.heads(id).ok_or_else(|| String::from("no heads"))?,
            )
        };
        self.deliver().await;
        let mut mismatch = None;
        for to in &others {
            match self
                .request(
                    to,
                    PartyRequest::Close {
                        session_id: *id,
                        heads: mine.clone(),
                    },
                )
                .await?
            {
                PartyResponse::CloseAck { heads } => {
                    if heads != mine && mismatch.is_none() {
                        mismatch = Some(heads);
                    }
                }
                other => return Err(format!("{} answered {other:?}", h(to))),
            }
        }
        let theirs = mismatch.unwrap_or_else(|| mine.clone());
        let (state, _) = self.lock().store.close(id, &theirs).map_err(store_err)?;
        Ok(json!({ "session": h(id), "state": format!("{state:?}") }))
    }

    /// Run one round of delivery: every hello still to be taken, then every
    /// link still to be delivered, to each party not in backoff. The parties
    /// are served side by side: one that answers slowly, or not at all,
    /// holds up its own links alone.
    pub async fn deliver(&self) {
        self.flush_calls();
        let targets: std::collections::BTreeSet<Address> = {
            let st = self.lock();
            let me = *st.store.me();
            let hellos = st.store.hellos().into_iter().map(|(_, to)| to);
            let parties = st.store.sessions().into_iter();
            parties
                .filter_map(|id| st.store.session(&id))
                .flat_map(|s| s.parties)
                .filter(|p| *p != me)
                .chain(hellos)
                .collect()
        };
        futures::future::join_all(targets.iter().map(|to| self.deliver_to(to))).await;
    }

    /// The part of a delivery round that concerns `to`.
    async fn deliver_to(&self, to: &Address) {
        let turn = {
            let mut turns = self
                .delivering
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            Arc::clone(turns.entry(*to).or_default())
        };
        let _one = turn.lock().await;
        let hellos = self.lock().store.hellos();
        for (id, _) in hellos.iter().filter(|(_, party)| party == to) {
            if self.in_backoff(to) {
                return;
            }
            match self.hello(id, to).await {
                Ok(()) => self.succeeded(to),
                Err(_) => self.failed(to),
            }
        }
        if self.in_backoff(to) {
            return;
        }
        match self.push_pending(to).await {
            Ok(()) => self.succeeded(to),
            Err(_) => self.failed(to),
        }
    }

    /// A peer connected: every party in backoff is tried on the next
    /// round.
    pub fn peer_connected(&self) {
        self.lock().backoff.clear();
    }

    fn in_backoff(&self, to: &Address) -> bool {
        self.lock()
            .backoff
            .get(to)
            .is_some_and(|(until, _)| Instant::now() < *until)
    }

    fn succeeded(&self, to: &Address) {
        self.lock().backoff.remove(to);
    }

    fn failed(&self, to: &Address) {
        let mut st = self.lock();
        let wait = st
            .backoff
            .get(to)
            .map_or(FIRST_BACKOFF, |(_, w)| w.saturating_mul(2).min(MAX_BACKOFF));
        st.backoff.insert(*to, (Instant::now() + wait, wait));
    }

    async fn hello(&self, id: &[u8; 32], to: &Address) -> Result<(), String> {
        let (stored, secret) = {
            let st = self.lock();
            let s = st
                .store
                .session(id)
                .ok_or_else(|| String::from("no such session"))?;
            (s, st.store.secret(id))
        };
        let secret = secret.ok_or_else(|| String::from("no session secret"))?;
        let kind = PartyKind::from_byte(stored.kind).unwrap_or(PartyKind::Message);
        let receive_key = self.lock().receive.public_key().to_vec();
        let answer = self
            .request(
                to,
                PartyRequest::Hello {
                    session_id: *id,
                    parties: stored.parties.clone(),
                    nonce: stored.nonce,
                    kind,
                    receive_key,
                },
            )
            .await?;
        let their_key = match answer {
            PartyResponse::HelloAck { receive_key } => receive_key,
            other => return Err(format!("hello answered {other:?}")),
        };
        let capsule = secret.capsule_for(&their_key, id).map_err(store_err)?;
        match self
            .request(
                to,
                PartyRequest::Key {
                    session_id: *id,
                    capsule,
                },
            )
            .await?
        {
            PartyResponse::Ok => self.lock().store.hello_done(id, to).map_err(store_err),
            other => Err(format!("key answered {other:?}")),
        }
    }

    async fn push_pending(&self, to: &Address) -> Result<(), String> {
        let (me, pending) = {
            let st = self.lock();
            let me = *st.store.me();
            let pending: Vec<([u8; 32], u64)> = st
                .store
                .pending(to)
                .into_iter()
                .filter(|(id, _)| !st.store.hello_pending(id, to))
                .collect();
            (me, pending)
        };
        let mut skip: Option<[u8; 32]> = None;
        for (id, seq) in pending {
            if skip == Some(id) {
                continue;
            }
            let link = self
                .lock()
                .store
                .link(&id, &me, seq)
                .ok_or_else(|| String::from("a queued link is missing"))?;
            let started = Instant::now();
            let size = link.len();
            let answer = match self
                .request(
                    to,
                    PartyRequest::Push {
                        session_id: id,
                        sender: me,
                        seq,
                        object: link,
                    },
                )
                .await
            {
                Ok(a) => a,
                Err(e) => {
                    if let Some(m) = &self.metrics {
                        m.bud_party_resends_total.inc();
                    }
                    return Err(e);
                }
            };
            match answer {
                PartyResponse::Receipt { .. } => {
                    if let Some(m) = &self.metrics {
                        let ms = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
                        m.bud_party_latency_ms.observe(f64::from(ms));
                        let kib = u32::try_from(size / 1_024).unwrap_or(u32::MAX);
                        m.bud_party_link_kib.observe(f64::from(kib));
                    }
                    let mut st = self.lock();
                    st.refusals.remove(&(id, *to));
                    st.store.delivered(to, &id, seq).map_err(store_err)?;
                }
                PartyResponse::Nack { expected_seq } if expected_seq > seq => {
                    self.lock()
                        .store
                        .delivered(to, &id, seq)
                        .map_err(store_err)?;
                }
                PartyResponse::Nack { expected_seq } => {
                    // The party lost links: queue them again from where it
                    // stands.
                    let mut st = self.lock();
                    for again in expected_seq..seq {
                        st.store.requeue(to, &id, again).map_err(store_err)?;
                        if let Some(m) = &self.metrics {
                            m.bud_party_resends_total.inc();
                        }
                    }
                    skip = Some(id);
                }
                PartyResponse::Reject { reason } => {
                    self.lock().refusals.insert((id, *to), reason);
                    if reason == RejectReason::StoreFull || reason == RejectReason::RateLimited {
                        return Err(format!("{} refused: {reason:?}", h(to)));
                    }
                    skip = Some(id);
                }
                other => return Err(format!("push answered {other:?}")),
            }
        }
        Ok(())
    }

    /// The answer to `request` from `peer`.
    pub async fn answer(&self, peer: PeerId, request: PartyRequest) -> PartyResponse {
        match request {
            PartyRequest::Hello {
                session_id: id,
                parties,
                nonce,
                kind,
                ..
            } => self.answer_hello(peer, id, parties, nonce, kind).await,
            PartyRequest::Key {
                session_id: id,
                capsule,
            } => self.answer_key(peer, &id, &capsule).await,
            PartyRequest::Push {
                session_id: id,
                sender,
                seq,
                object,
            } => {
                if self.peer_of(&sender).await != Some(peer) {
                    return PartyResponse::Reject {
                        reason: RejectReason::NotParty,
                    };
                }
                let mut st = self.lock();
                let rate = u64::from(st.max_kbps).saturating_mul(1_000);
                if rate > 0 {
                    let cap = rate.saturating_mul(2).max(MAX_LINK_BYTES);
                    let now = Instant::now();
                    let bucket = bucket(&mut st.pushes, (peer, id), cap, PUSH_BUCKET_FILLS, now);
                    if !bucket.take(object.len() as u64, rate, 1_000, cap, now) {
                        return PartyResponse::Reject {
                            reason: RejectReason::RateLimited,
                        };
                    }
                }
                st.store.accept_push(&sender, &id, &sender, seq, &object)
            }
            PartyRequest::Fetch {
                session_id: id,
                sender,
                from_seq,
                count,
            } => {
                let Some(parties) = self.lock().store.session(&id).map(|s| s.parties) else {
                    return PartyResponse::Reject {
                        reason: RejectReason::UnknownSession,
                    };
                };
                let Some(asker) = self.party_of(&parties, &peer).await else {
                    return PartyResponse::Reject {
                        reason: RejectReason::NotParty,
                    };
                };
                self.lock()
                    .store
                    .answer_fetch(&asker, &id, &sender, from_seq, count)
            }
            PartyRequest::Close {
                session_id: id,
                heads,
            } => {
                let Some(parties) = self.lock().store.session(&id).map(|s| s.parties) else {
                    return PartyResponse::Reject {
                        reason: RejectReason::UnknownSession,
                    };
                };
                if self.party_of(&parties, &peer).await.is_none() {
                    return PartyResponse::Reject {
                        reason: RejectReason::NotParty,
                    };
                }
                match self.lock().store.close(&id, &heads) {
                    Ok((_, mine)) => PartyResponse::CloseAck { heads: mine },
                    Err(_) => PartyResponse::Reject {
                        reason: RejectReason::UnknownSession,
                    },
                }
            }
        }
    }

    async fn answer_hello(
        &self,
        peer: PeerId,
        id: [u8; 32],
        parties: Vec<Address>,
        nonce: [u8; 32],
        kind: PartyKind,
    ) -> PartyResponse {
        let decline = |reason| PartyResponse::Decline { reason };
        {
            let mut st = self.lock();
            let now = Instant::now();
            let per_min = u64::from(HELLOS_PER_MINUTE);
            let bucket = bucket(&mut st.hellos, peer, per_min, Duration::from_mins(1), now);
            if !bucket.take(1, per_min, 60_000, per_min, now) {
                return decline(DeclineReason::RateLimited);
            }
        }
        let max = self.lock().max_parties;
        if session_id(&parties, &nonce) != id || check_parties(&parties, max).is_err() {
            return decline(DeclineReason::BadSession);
        }
        let me = self.me();
        if parties.binary_search(&me).is_err() {
            return decline(DeclineReason::NotParty);
        }
        let dir = self.directory(&parties).await;
        let opener = dir.0.iter().find_map(|(a, k)| {
            (crate::network::bud_protocol::ed25519_key_to_peer_id(k).ok() == Some(peer))
                .then_some(*a)
        });
        let Some(opener) = opener else {
            return decline(DeclineReason::NotParty);
        };
        let Ok(session) = PartySession::new(parties, nonce, kind, max, &dir) else {
            return decline(DeclineReason::NotParty);
        };
        let mut st = self.lock();
        if st.deny.contains(&opener) || (!st.allow.is_empty() && !st.allow.contains(&opener)) {
            return decline(DeclineReason::Refused);
        }
        if let Some(stored) = st.store.session(&id) {
            if stored.opener != opener {
                return decline(DeclineReason::NotParty);
            }
        } else if !may_open(st.store.held_by(&opener)) {
            return decline(DeclineReason::RateLimited);
        }
        if st.store.open(&session, &opener, None).is_err() {
            return decline(DeclineReason::NotParty);
        }
        PartyResponse::HelloAck {
            receive_key: st.receive.public_key().to_vec(),
        }
    }

    async fn answer_key(&self, peer: PeerId, id: &[u8; 32], capsule: &[u8]) -> PartyResponse {
        let Some(opener) = self.lock().store.session(id).map(|s| s.opener) else {
            return PartyResponse::Reject {
                reason: RejectReason::UnknownSession,
            };
        };
        if self.peer_of(&opener).await != Some(peer) {
            return PartyResponse::Decline {
                reason: DeclineReason::NotParty,
            };
        }
        let mut st = self.lock();
        let Ok(secret) = SessionSecret::open_capsule(&st.receive, id, capsule) else {
            return PartyResponse::Reject {
                reason: RejectReason::BadLink,
            };
        };
        match st.store.set_secret(id, &secret) {
            Ok(()) => PartyResponse::Ok,
            Err(_) => PartyResponse::Reject {
                reason: RejectReason::UnknownSession,
            },
        }
    }

    /// Deliver forever, one round every `DELIVERY_INTERVAL`.
    pub async fn run_delivery(self: Arc<Self>) {
        let mut tick = tokio::time::interval(DELIVERY_INTERVAL);
        loop {
            tick.tick().await;
            self.deliver().await;
        }
    }

    /// Check a stored session against its own id: the session's kind.
    ///
    /// # Errors
    ///
    /// An unknown session or one stored out of rule.
    pub fn check(&self, id: &[u8; 32]) -> Result<PartyKind, String> {
        let stored = self
            .lock()
            .store
            .session(id)
            .ok_or_else(|| String::from("no such session"))?;
        let (sid, kind) = session_of(&stored).map_err(store_err)?;
        if &sid != id {
            return Err(String::from("the stored session is not its id"));
        }
        Ok(kind)
    }

    /// Whether session `id` is closed with every head agreeing.
    #[must_use]
    pub fn is_closed(&self, id: &[u8; 32]) -> bool {
        self.lock()
            .store
            .session(id)
            .is_some_and(|s| s.state == SessionState::Closed)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::bud::party::store::{MemoryKv, PARTY_PREFIX};
    use crate::chain::blockchain::Blockchain;
    use crate::chain::chain_actor::ChainActor;
    use crate::consensus::pow::PoWEngine;
    use crate::network::node::Node;
    use crate::validators::{ValidatorClass, ValidatorRegistration};

    /// A key-value space a test keeps across a node's restarts.
    #[derive(Clone, Default)]
    pub(crate) struct SharedKv(pub Arc<Mutex<MemoryKv>>);

    impl PartyKv for SharedKv {
        fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
            self.0.lock().unwrap().get(key)
        }
        fn put(&mut self, key: &[u8], value: &[u8]) -> Result<(), PartyError> {
            self.0.lock().unwrap().put(key, value)
        }
        fn delete(&mut self, key: &[u8]) -> Result<(), PartyError> {
            self.0.lock().unwrap().delete(key)
        }
        fn keys(&self, prefix: &[u8]) -> Vec<Vec<u8>> {
            self.0.lock().unwrap().keys(prefix)
        }
    }

    impl SharedKv {
        pub(crate) fn party_keys(&self) -> usize {
            self.keys(PARTY_PREFIX).len()
        }
    }

    fn seed(i: u8) -> [u8; 32] {
        [0x60 + i; 32]
    }

    pub(crate) fn addr(i: u8) -> Address {
        [0xA0 + i; 32]
    }

    fn peer_key(i: u8) -> [u8; 32] {
        ed25519_dalek::SigningKey::from_bytes(&seed(i))
            .verifying_key()
            .to_bytes()
    }

    /// A chain whose validator directory holds validators `ids`, each with
    /// the transport key of its test node.
    pub(crate) fn chain_with(ids: &[u8]) -> ChainHandle {
        let mut bc = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        for &i in ids {
            let owner = crate::core::address::Address(addr(i));
            bc.state.add_validator(owner, 100_000);
            let reg = ValidatorRegistration {
                owner,
                class: ValidatorClass::Full,
                operator_key: vec![i; 64],
                bls_key: vec![i; crate::validators::BLS_KEY_LEN],
                bls_pop: vec![i; crate::validators::BLS_POP_LEN],
                seat: None,
                custody_quota_bytes: 0,
                relay_offer: None,
                gateway_offer: None,
                peer_id: peer_key(i),
            };
            bc.state
                .validator_directory
                .register(&reg, 100_000, 1, 0)
                .unwrap();
        }
        let (actor, handle) = ChainActor::new(bc);
        tokio::spawn(async move { actor.run().await });
        handle
    }

    /// A running test node.
    pub(crate) struct Up {
        pub task: tokio::task::JoinHandle<()>,
        pub party: Arc<PartyService>,
        pub multiaddr: String,
        /// The node's chain, for an RPC server over it.
        pub chain: ChainHandle,
        /// The node's client, which carries its party service.
        pub client: crate::network::node::NodeClient,
    }

    impl Drop for Up {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    /// Start validator `i` of `ids` over `kv`, dialing `dial`.
    pub(crate) fn up(i: u8, ids: &[u8], kv: &SharedKv, config: &PartyConfig, dial: &[&str]) -> Up {
        let chain = chain_with(ids);
        let kp = libp2p::identity::Keypair::ed25519_from_bytes(seed(i)).unwrap();
        let mut node = Node::with_key(chain.clone(), kp, false, false).unwrap();
        node.enable_party(Box::new(kv.clone()), addr(i), &[i; 32], config)
            .unwrap();
        let client = node.get_client();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        node.listen_multiaddr(&format!("/ip4/127.0.0.1/tcp/{port}"))
            .unwrap();
        for d in dial {
            let _ = node.dial(d);
        }
        let party = node.party.clone().unwrap();
        let multiaddr = format!("/ip4/127.0.0.1/tcp/{port}/p2p/{}", node.peer_id);
        let task = tokio::spawn(async move { node.run().await });
        Up {
            task,
            party,
            multiaddr,
            chain,
            client,
        }
    }

    /// Wait up to 30 seconds for `f`.
    pub(crate) async fn eventually(what: &str, f: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !f() {
            assert!(Instant::now() < deadline, "timed out: {what}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Content no codec shrinks.
    pub(crate) fn noise(len: usize, salt: u64) -> Vec<u8> {
        let mut x = 0x9E37_79B9_7F4A_7C15u64 ^ salt;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x.to_le_bytes()[0]
            })
            .collect()
    }

    fn taken_by_all(s: &PartyService, id: &[u8; 32]) -> bool {
        s.status(id).is_ok_and(|v| {
            v["unsent_bytes"] == 0
                && v["parties"].as_array().is_some_and(|ps| {
                    ps.iter()
                        .all(|p| p["hello_pending"] == false && p["pending"] == 0)
                })
        })
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_voice_message_reaches_the_other_party_and_only_it() {
        let ids = [1, 2, 3];
        let (ka, kb, kc) = (
            SharedKv::default(),
            SharedKv::default(),
            SharedKv::default(),
        );
        let cfg = PartyConfig::default();
        let a = up(1, &ids, &ka, &cfg, &[]);
        let b = up(2, &ids, &kb, &cfg, &[&a.multiaddr]);
        let c = up(3, &ids, &kc, &cfg, &[&a.multiaddr, &b.multiaddr]);
        let id = a.party.open(&[addr(2)], PartyKind::Message).await.unwrap();
        // A voice message larger than one link.
        let voice = noise(MAX_LINK_CONTENT + 700_000, 1);
        a.party.send(&id, &voice).await.unwrap();
        eventually("B takes the session and every link", || {
            taken_by_all(&a.party, &id)
        })
        .await;
        let got = b.party.next(&id).unwrap().expect("a message for B");
        assert_eq!(got.sender, addr(1));
        assert_eq!(got.content, voice);
        assert_eq!((got.first_seq, got.last_seq), (0, 1));
        assert_eq!(b.party.next(&id).unwrap(), None);
        // B answers; A reads it.
        b.party.send(&id, b"heard you").await.unwrap();
        eventually("A takes B's answer", || {
            a.party
                .status(&id)
                .is_ok_and(|v| v["parties"][1]["objects"] == 1)
        })
        .await;
        assert_eq!(a.party.next(&id).unwrap().unwrap().content, b"heard you");
        // The third validator, connected to both, stores none of it.
        assert!(!c.party.holds(&id));
        assert_eq!(kc.party_keys(), 0);
    }

    /// Closing a session does not make room for another one for ever.
    #[test]
    fn closed_sessions_count_against_their_opener() {
        assert!(may_open((
            MAX_SESSIONS_PER_OPENER - 1,
            MAX_KEPT_SESSIONS_PER_OPENER - 1
        )));
        assert!(!may_open((
            MAX_SESSIONS_PER_OPENER,
            MAX_SESSIONS_PER_OPENER
        )));
        assert!(!may_open((0, MAX_KEPT_SESSIONS_PER_OPENER)));
    }

    /// Peer ids are free, so a table with one entry each must not grow with
    /// them; a peer that spent its rate just now keeps its entry.
    #[test]
    fn rate_buckets_stay_bounded_and_keep_the_recent_ones() {
        let mut table = BTreeMap::new();
        let (start, fills) = (Instant::now(), Duration::from_mins(1));
        for key in 0..MAX_BUCKETS {
            assert!(bucket(&mut table, key, 1, fills, start).take(1, 1, 60_000, 1, start));
        }
        let later = start + Duration::from_secs(1);
        assert!(bucket(&mut table, MAX_BUCKETS, 1, fills, later).take(1, 1, 60_000, 1, later));
        assert_eq!(table.len(), MAX_BUCKETS);
        let spent = bucket(&mut table, MAX_BUCKETS, 1, fills, later);
        assert!(!spent.take(1, 1, 60_000, 1, later), "still spent");
        let filled = start + fills;
        bucket(&mut table, MAX_BUCKETS + 1, 1, fills, filled);
        assert_eq!(table.len(), 2, "the filled ones are gone");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_push_from_a_peer_that_is_not_the_named_validator_is_refused() {
        let ids = [1, 2, 3];
        let (ka, kb, kc) = (
            SharedKv::default(),
            SharedKv::default(),
            SharedKv::default(),
        );
        let cfg = PartyConfig::default();
        let a = up(1, &ids, &ka, &cfg, &[]);
        let b = up(2, &ids, &kb, &cfg, &[&a.multiaddr]);
        let c = up(3, &ids, &kc, &cfg, &[&a.multiaddr, &b.multiaddr]);
        let id = a.party.open(&[addr(2)], PartyKind::Message).await.unwrap();
        a.party.send(&id, b"first").await.unwrap();
        eventually("B takes A's link", || taken_by_all(&a.party, &id)).await;
        let link =
            ka.0.lock()
                .unwrap()
                .0
                .iter()
                .find(|(k, _)| k.starts_with(b"BUD_PARTY:l"))
                .map(|(_, v)| v.clone())
                .unwrap();
        // C pushes as A: refused before B's store reads it.
        let as_a = c
            .party
            .request(
                &addr(2),
                PartyRequest::Push {
                    session_id: id,
                    sender: addr(1),
                    seq: 1,
                    object: link.clone(),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            as_a,
            PartyResponse::Reject {
                reason: RejectReason::NotParty
            }
        );
        // C pushes as itself: not a party.
        let as_c = c
            .party
            .request(
                &addr(2),
                PartyRequest::Push {
                    session_id: id,
                    sender: addr(3),
                    seq: 0,
                    object: link,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            as_c,
            PartyResponse::Reject {
                reason: RejectReason::NotParty
            }
        );
        // C says hello for a session of A and B: it is not its opener.
        let stored = ka.0.lock().unwrap().clone();
        let s = PartyStore::new(stored, addr(1), [0; 32], 0)
            .session(&id)
            .unwrap();
        let hello = c
            .party
            .request(
                &addr(2),
                PartyRequest::Hello {
                    session_id: id,
                    parties: s.parties,
                    nonce: s.nonce,
                    kind: PartyKind::Message,
                    receive_key: vec![0; 32],
                },
            )
            .await
            .unwrap();
        assert_eq!(
            hello,
            PartyResponse::Decline {
                reason: DeclineReason::NotParty
            }
        );
        let heads = b.party.status(&id).unwrap();
        assert_eq!(heads["parties"][0]["objects"], 1);
        assert_eq!(kc.party_keys(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_offline_party_receives_its_messages_when_it_returns() {
        let ids = [1, 2];
        let (ka, kb) = (SharedKv::default(), SharedKv::default());
        let cfg = PartyConfig::default();
        let a = up(1, &ids, &ka, &cfg, &[]);
        // B is away: the session opens and the messages wait at A.
        let id = a.party.open(&[addr(2)], PartyKind::Message).await.unwrap();
        a.party.send(&id, b"while you were away").await.unwrap();
        a.party.send(&id, b"and again").await.unwrap();
        let waiting = a.party.status(&id).unwrap();
        assert_eq!(waiting["parties"][1]["hello_pending"], true);
        assert_eq!(waiting["parties"][1]["pending"], 2);
        // B comes back.
        let b = up(2, &ids, &kb, &cfg, &[&a.multiaddr]);
        eventually("A delivers to B once it returns", || {
            taken_by_all(&a.party, &id)
        })
        .await;
        assert_eq!(
            b.party.next(&id).unwrap().unwrap().content,
            b"while you were away"
        );
        assert_eq!(b.party.next(&id).unwrap().unwrap().content, b"and again");
        // B goes away and comes back on the same store: it still reads.
        drop(b);
        a.party.send(&id, b"third").await.unwrap();
        let b = up(2, &ids, &kb, &cfg, &[&a.multiaddr]);
        eventually("A delivers the third", || taken_by_all(&a.party, &id)).await;
        assert_eq!(b.party.next(&id).unwrap().unwrap().content, b"third");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_lost_store_is_refilled_from_the_other_party() {
        let ids = [1, 2];
        let (ka, kb) = (SharedKv::default(), SharedKv::default());
        let cfg = PartyConfig::default();
        let a = up(1, &ids, &ka, &cfg, &[]);
        let b = up(2, &ids, &kb, &cfg, &[&a.multiaddr]);
        let id = a.party.open(&[addr(2)], PartyKind::Message).await.unwrap();
        for i in 0..3u8 {
            a.party
                .send(&id, &noise(10_000, u64::from(i)))
                .await
                .unwrap();
        }
        eventually("B takes A's links", || taken_by_all(&a.party, &id)).await;
        for i in 0..2u8 {
            b.party.send(&id, &[i; 100]).await.unwrap();
        }
        eventually("A takes B's links", || taken_by_all(&b.party, &id)).await;
        let archive = a.party.export(&id).unwrap();
        assert_eq!(b.party.export(&id).unwrap(), archive);
        // B's disk loses every link, its own included.
        b.party.forget_links(&id).unwrap();
        assert!(b.party.export(&id).is_ok_and(|x| x != archive));
        let taken = b.party.refill(&id).await.unwrap();
        assert_eq!(taken, 5);
        assert_eq!(b.party.export(&id).unwrap(), archive);
        let parsed = PartyArchive::read_from(&mut archive.as_slice()).unwrap();
        let heads = PartyStore::new(ka.0.lock().unwrap().clone(), addr(1), [0; 32], 0)
            .heads(&id)
            .unwrap();
        parsed.verify(&heads).unwrap();
    }

    /// The secret of a session is shared, so any party can write a link that
    /// opens in another's name. A chain is refilled from its own sender, and
    /// a forger among the parties neither replaces it nor stops the refill.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_refill_takes_a_chain_from_its_own_sender() {
        let ids = [1, 2, 3];
        let (ka, kb, kc) = (
            SharedKv::default(),
            SharedKv::default(),
            SharedKv::default(),
        );
        let cfg = PartyConfig::default();
        let a = up(1, &ids, &ka, &cfg, &[]);
        let b = up(2, &ids, &kb, &cfg, &[&a.multiaddr]);
        let c = up(3, &ids, &kc, &cfg, &[&a.multiaddr, &b.multiaddr]);
        // The forger is the party that is asked first in party order.
        let mut all = [&a, &b, &c];
        all.sort_by_key(|n| n.party.me());
        let [forger, lost, sender] = all;
        let others = [forger.party.me(), lost.party.me()];
        let id = sender
            .party
            .open(&others, PartyKind::Message)
            .await
            .unwrap();
        sender.party.send(&id, b"what was said").await.unwrap();
        eventually("both take the link", || taken_by_all(&sender.party, &id)).await;

        let name = sender.party.me();
        forger.party.forget_links(&id).unwrap();
        {
            let mut st = forger.party.lock();
            let key = st.store.secret(&id).unwrap().sender_key(&id, &name);
            let head = st.store.head(&id, &name).unwrap().head;
            let (link, _) = crate::bud::party::chain::seal_link(
                b"\x01what was not",
                &key,
                0,
                &head,
                salt(),
                LinkCodec::Chosen,
            )
            .unwrap();
            assert_eq!(st.store.refill(&id, &name, 0, &[link]).unwrap(), 1);
        }
        lost.party.forget_links(&id).unwrap();
        assert_eq!(lost.party.refill(&id).await.unwrap(), 1);
        let read = lost.party.export_open(&id).unwrap();
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].sender, name);
        assert_eq!(read[0].content, b"what was said");
    }

    /// A promoted session is an ordinary sealed object: its archive is
    /// coded and placed like any upload, read back from the shares its
    /// custodians hold, and the other party checks it against the heads it
    /// keeps, opening every link. A changed byte is refused.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_promoted_session_reads_back_from_the_network_and_matches_its_heads() {
        use crate::bud::content_id::ContentKey;
        use crate::bud::limits::{BudLimits, Profile};
        use crate::bud::params::BudParams;
        use crate::bud::pipeline::{
            committed_symbols, prepare_sealed_upload, verify_object_symbols, view_sealed,
        };
        use crate::bud::registry::{BudRegistry, Registered};

        let ids = [1, 2];
        let (ka, kb) = (SharedKv::default(), SharedKv::default());
        let cfg = PartyConfig::default();
        let a = up(1, &ids, &ka, &cfg, &[]);
        let b = up(2, &ids, &kb, &cfg, &[&a.multiaddr]);
        let id = a.party.open(&[addr(2)], PartyKind::Message).await.unwrap();
        a.party.send(&id, &noise(20_000, 3)).await.unwrap();
        eventually("B takes A's links", || taken_by_all(&a.party, &id)).await;
        b.party.send(&id, b"heard you").await.unwrap();
        eventually("A takes B's links", || taken_by_all(&b.party, &id)).await;
        let archive = a.party.export(&id).unwrap();

        // The upload: sealed and coded by the promoting wallet, placed by
        // rule, read back from the custodians' shares.
        let profile = Profile {
            id: 0,
            qr_version: 40,
            symbol_size: 128,
            fps: 10,
            k_max: 16,
        };
        let limits = BudLimits::default();
        let space = committed_symbols(&profile, &BudParams::default()).unwrap();
        let content_key = ContentKey([0x5C; 32]);
        let up_archive =
            prepare_sealed_upload(&archive, &content_key, [0xA7; 32], &profile, &limits, space)
                .unwrap();
        let mut registry = BudRegistry::with_full_custodians(4);
        let Ok(Registered::New(object)) =
            registry.register_placed(addr(1), up_archive.record.clone(), 0, 100)
        else {
            panic!("the archive registers as an object");
        };
        let view = registry.object_view(&object).unwrap();
        let mut symbols = Vec::new();
        for seg in 0..view.segments() {
            for live in view.live_shares(seg) {
                let start = usize::try_from(live.share.first_esi).unwrap();
                let end = start + usize::try_from(live.share.symbols).unwrap();
                symbols.extend(
                    up_archive.segments[usize::try_from(seg).unwrap()][start..end]
                        .iter()
                        .cloned(),
                );
            }
        }
        let verified = verify_object_symbols(&up_archive.record, symbols).unwrap();
        let read = view_sealed(&up_archive.record, &content_key, verified).unwrap();
        assert!(read == archive, "the archive reads back byte for byte");

        // The other party checks it against its own heads and keys.
        let checked = b.party.check_archive(&id, &read).unwrap();
        assert_eq!(checked["matches_heads"], true);
        assert_eq!(checked["links"], 2);
        let mut changed = read.clone();
        if let Some(last) = changed.last_mut() {
            *last ^= 1;
        }
        assert!(b.party.check_archive(&id, &changed).is_err());
        assert!(b.party.check_archive(&[9; 32], &read).is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_full_store_refuses_and_says_so() {
        let ids = [1, 2];
        let (ka, kb) = (SharedKv::default(), SharedKv::default());
        let a = up(1, &ids, &ka, &PartyConfig::default(), &[]);
        let small = PartyConfig {
            store_max_bytes: 2_048,
            ..PartyConfig::default()
        };
        let b = up(2, &ids, &kb, &small, &[&a.multiaddr]);
        let id = a.party.open(&[addr(2)], PartyKind::Message).await.unwrap();
        a.party.send(&id, &noise(8_192, 7)).await.unwrap();
        eventually("A hears that B's store is full", || {
            a.party
                .status(&id)
                .is_ok_and(|v| v["parties"][1]["refused"] == "StoreFull")
        })
        .await;
        let at_b = b.party.status(&id).unwrap();
        assert_eq!(at_b["parties"][0]["objects"], 0);
        assert_eq!(at_b["used_bytes"], 0);
        // The link stays queued at A for when B has room.
        assert_eq!(a.party.status(&id).unwrap()["parties"][1]["pending"], 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn no_third_node_ever_holds_a_party_object() {
        let ids = [1, 2, 3];
        let (ka, kb, kc) = (
            SharedKv::default(),
            SharedKv::default(),
            SharedKv::default(),
        );
        let cfg = PartyConfig::default();
        let a = up(1, &ids, &ka, &cfg, &[]);
        let b = up(2, &ids, &kb, &cfg, &[&a.multiaddr]);
        let c = up(3, &ids, &kc, &cfg, &[&a.multiaddr, &b.multiaddr]);
        let id = a.party.open(&[addr(2)], PartyKind::Message).await.unwrap();
        a.party.send(&id, b"only for B").await.unwrap();
        // B learns of the session from A's hello before it can answer in it.
        eventually("B knows the session", || b.party.status(&id).is_ok()).await;
        b.party.send(&id, b"only for A").await.unwrap();
        eventually("both deliver", || {
            taken_by_all(&a.party, &id) && taken_by_all(&b.party, &id)
        })
        .await;
        // C asks either party for the links, or to close: refused.
        for to in [addr(1), addr(2)] {
            let fetch = c
                .party
                .request(
                    &to,
                    PartyRequest::Fetch {
                        session_id: id,
                        sender: addr(1),
                        from_seq: 0,
                        count: MAX_FETCH_LINKS,
                    },
                )
                .await
                .unwrap();
            assert_eq!(
                fetch,
                PartyResponse::Reject {
                    reason: RejectReason::NotParty
                }
            );
        }
        // C running its own delivery and refill stores none of it.
        c.party.deliver().await;
        assert!(c.party.refill(&id).await.is_err());
        assert!(!c.party.holds(&id));
        assert_eq!(kc.party_keys(), 0);
        assert!(ka.party_keys() > 0 && kb.party_keys() > 0);
    }

    /// Push `n` segments of `who` into `id`, each a distinct few hundred
    /// bytes, as a call's 60 ms frames would be.
    async fn talk(who: &PartyService, id: &[u8; 32], tag: u8, n: u8) -> Vec<Vec<u8>> {
        let mut said = Vec::new();
        for i in 0..n {
            let mut seg = noise(320, u64::from(tag) << 8 | u64::from(i));
            seg[0] = tag;
            seg[1] = i;
            who.push_segment(id, &seg).await.unwrap();
            said.push(seg);
        }
        said
    }

    /// Every segment `who` has heard so far, by sender.
    fn heard(who: &PartyService, id: &[u8; 32], into: &mut BTreeMap<Address, Vec<u8>>) {
        for m in who.next_segments(id, DEFAULT_CALL_BATCH).unwrap() {
            into.entry(m.sender)
                .or_default()
                .extend_from_slice(&m.content);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_call_streams_both_ways_and_both_heads_agree() {
        let ids = [1, 2];
        let (ka, kb) = (SharedKv::default(), SharedKv::default());
        let cfg = PartyConfig::default();
        let a = up(1, &ids, &ka, &cfg, &[]);
        let b = up(2, &ids, &kb, &cfg, &[&a.multiaddr]);
        let id = a.party.open(&[addr(2)], PartyKind::Call).await.unwrap();
        eventually("B takes the call", || taken_by_all(&a.party, &id)).await;
        let (said_a, said_b) =
            tokio::join!(talk(&a.party, &id, 0xA, 40), talk(&b.party, &id, 0xB, 40));
        eventually("both sides deliver", || {
            taken_by_all(&a.party, &id) && taken_by_all(&b.party, &id)
        })
        .await;
        let (mut at_a, mut at_b) = (BTreeMap::new(), BTreeMap::new());
        heard(&a.party, &id, &mut at_a);
        heard(&b.party, &id, &mut at_b);
        assert_eq!(at_b[&addr(1)], said_a.concat());
        assert_eq!(at_a[&addr(2)], said_b.concat());
        let closed = a.party.close(&id).await.unwrap();
        assert_eq!(closed["state"], "Closed");
        assert!(a.party.is_closed(&id) && b.party.is_closed(&id));
        assert_eq!(a.party.export(&id).unwrap(), b.party.export(&id).unwrap());
        // A closed call takes no more segments.
        assert!(a.party.push_segment(&id, b"late").await.is_err());
    }

    /// The service of validator `i` with the way out to the network in the
    /// test's hand.
    fn bare(i: u8, ids: &[u8]) -> (Arc<PartyService>, mpsc::Receiver<NodeCommand>) {
        let (net, commands) = mpsc::channel(16);
        let service = PartyService::new(
            Box::new(SharedKv::default()),
            addr(i),
            &[i; 32],
            &PartyConfig::default(),
            chain_with(ids),
            net,
        )
        .unwrap();
        (Arc::new(service), commands)
    }

    /// A party that never answered held the one delivery round, and with it
    /// every hello and every link to every other party.
    #[tokio::test]
    async fn a_party_that_does_not_answer_holds_up_nobody_else() {
        let (service, mut commands) = bare(3, &[1, 2, 3]);
        let opening = {
            let service = Arc::clone(&service);
            tokio::spawn(async move { service.open(&[addr(1), addr(2)], PartyKind::Message).await })
        };
        let mut held = Vec::new();
        for _ in 0..2 {
            let command = tokio::time::timeout(Duration::from_secs(20), commands.recv())
                .await
                .expect("the second party is asked while the first says nothing");
            let Some(NodeCommand::PartyRequest {
                peer_id, response, ..
            }) = command
            else {
                panic!("a party request");
            };
            held.push((peer_id, response));
        }
        assert_ne!(held[0].0, held[1].0);
        opening.abort();
    }

    /// One party's link that does not open made every read of the session an
    /// error, so it silenced the others.
    #[tokio::test]
    async fn a_link_that_does_not_open_silences_its_sender_alone() {
        let ids = [1, 2, 3];
        let (reader, _commands) = bare(3, &ids);
        let parties: Vec<Address> = ids.iter().map(|i| addr(*i)).collect();
        let dir = DirectoryMap(ids.iter().map(|i| (addr(*i), peer_key(*i))).collect());
        let session = PartySession::new(parties, [5; 32], PartyKind::Message, 8, &dir).unwrap();
        let id = *session.id();
        let secret = SessionSecret::from_bytes([7; 32]);
        reader
            .lock()
            .store
            .open(&session, &addr(2), Some(&secret))
            .unwrap();
        // Party 1 seals under a secret of its own; party 2 under the shared one.
        for (i, sealed_under) in [(1u8, [8u8; 32]), (2, [7; 32])] {
            let mut theirs = PartyStore::new(MemoryKv::default(), addr(i), [i; 32], 1 << 30);
            theirs
                .open(
                    &session,
                    &addr(2),
                    Some(&SessionSecret::from_bytes(sealed_under)),
                )
                .unwrap();
            for n in 0..2u8 {
                let (seq, _) = theirs
                    .send(&id, &[PART_LAST, i, n], LinkCodec::Raw, [n; 32])
                    .unwrap();
                let link = theirs.link(&id, &addr(i), seq).unwrap();
                assert!(matches!(
                    reader
                        .lock()
                        .store
                        .accept_push(&addr(i), &id, &addr(i), seq, &link),
                    PartyResponse::Receipt { .. }
                ));
            }
        }
        let first = reader.next(&id).unwrap().expect("party 2 is heard");
        assert_eq!((first.sender, first.content), (addr(2), vec![2, 0]));
        let rest = reader.next_segments(&id, 8).unwrap();
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].content, vec![2, 1]);
        // Nothing else is left, and the broken chain is still named.
        assert!(reader.next(&id).is_err());
        assert!(reader.next_segments(&id, 8).is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_slow_receiver_coalesces_and_loses_nothing() {
        let ids = [1, 2];
        let (ka, kb) = (SharedKv::default(), SharedKv::default());
        let cfg = PartyConfig::default();
        let a = up(1, &ids, &ka, &cfg, &[]);
        let b = up(2, &ids, &kb, &cfg, &[&a.multiaddr]);
        let id = a.party.open(&[addr(2)], PartyKind::Call).await.unwrap();
        let said = talk(&a.party, &id, 0xA, 100).await;
        eventually("every segment reaches B", || taken_by_all(&a.party, &id)).await;
        // B reads late and asks for at most four records.
        let got = b.party.next_segments(&id, 4).unwrap();
        assert!(got.len() <= 4, "{} records", got.len());
        // Sequence numbers count links: segments pushed while the window
        // was full share one, so the last is A's last link, not segment 99.
        let status = a.party.status(&id).unwrap();
        let links = status["parties"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["me"] == true)
            .and_then(|p| p["objects"].as_u64())
            .unwrap();
        assert!(links <= 100);
        assert_eq!(got.first().map(|m| m.first_seq), Some(0));
        assert_eq!(got.last().map(|m| m.last_seq), Some(links - 1));
        let joined: Vec<u8> = got.iter().flat_map(|m| m.content.clone()).collect();
        assert_eq!(joined, said.concat());
        assert!(b.party.next_segments(&id, 4).unwrap().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_three_party_call_delivers_every_link_to_every_other_party() {
        let ids = [1, 2, 3];
        let (ka, kb, kc) = (
            SharedKv::default(),
            SharedKv::default(),
            SharedKv::default(),
        );
        let cfg = PartyConfig::default();
        let a = up(1, &ids, &ka, &cfg, &[]);
        let b = up(2, &ids, &kb, &cfg, &[&a.multiaddr]);
        let c = up(3, &ids, &kc, &cfg, &[&a.multiaddr, &b.multiaddr]);
        let id = a
            .party
            .open(&[addr(2), addr(3)], PartyKind::Call)
            .await
            .unwrap();
        eventually("B and C take the call", || taken_by_all(&a.party, &id)).await;
        let (sa, sb, sc) = tokio::join!(
            talk(&a.party, &id, 0xA, 12),
            talk(&b.party, &id, 0xB, 12),
            talk(&c.party, &id, 0xC, 12)
        );
        eventually("every party delivers to every other", || {
            [&a, &b, &c].iter().all(|n| taken_by_all(&n.party, &id))
        })
        .await;
        let said: BTreeMap<Address, Vec<u8>> = [
            (addr(1), sa.concat()),
            (addr(2), sb.concat()),
            (addr(3), sc.concat()),
        ]
        .into();
        for (me, node) in [(addr(1), &a), (addr(2), &b), (addr(3), &c)] {
            let mut got = BTreeMap::new();
            heard(&node.party, &id, &mut got);
            let expected: BTreeMap<Address, Vec<u8>> = said
                .iter()
                .filter(|(k, _)| **k != me)
                .map(|(k, v)| (*k, v.clone()))
                .collect();
            assert_eq!(got, expected);
        }
        let closed = b.party.close(&id).await.unwrap();
        assert_eq!(closed["state"], "Closed");
    }

    /// A call at 250 KB/s in 250 ms windows: from push to the opened bytes
    /// at the other party, 95 in 100 segments take under the window plus
    /// 150 ms, no link is lost and both heads agree. Ten minutes unless
    /// `BUD_PARTY_CALL_SECS` says otherwise; the nightly runs it in full.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "a ten-minute call: the nightly runs it"]
    async fn party_call_p95_stays_under_the_window_plus_150_ms() {
        const WINDOW_MS: u64 = 250;
        const SEGMENT: usize = 62_500;
        let secs: u64 = std::env::var("BUD_PARTY_CALL_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(600);
        let ids = [1, 2];
        let (ka, kb) = (SharedKv::default(), SharedKv::default());
        let cfg = PartyConfig::default();
        let a = up(1, &ids, &ka, &cfg, &[]);
        let b = up(2, &ids, &kb, &cfg, &[&a.multiaddr]);
        let id = a.party.open(&[addr(2)], PartyKind::Call).await.unwrap();
        eventually("B takes the call", || taken_by_all(&a.party, &id)).await;
        let total = secs * 1_000 / WINDOW_MS;
        let pushed: Arc<Mutex<Vec<Instant>>> = Arc::new(Mutex::new(Vec::new()));
        let speaker = {
            let party = a.party.clone();
            let pushed = pushed.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_millis(WINDOW_MS));
                for n in 0..total {
                    tick.tick().await;
                    let mut seg = noise(SEGMENT, n);
                    seg[..8].copy_from_slice(&n.to_le_bytes());
                    pushed.lock().unwrap().push(Instant::now());
                    party.push_segment(&id, &seg).await.unwrap();
                }
            })
        };
        let mut latencies_ms: Vec<u128> = Vec::new();
        let mut next_index = 0u64;
        let deadline = Instant::now() + Duration::from_secs(secs + 60);
        while next_index < total {
            assert!(
                Instant::now() < deadline,
                "the call stalled at {next_index}"
            );
            for m in b.party.next_segments(&id, DEFAULT_CALL_BATCH).unwrap() {
                let now = Instant::now();
                for chunk in m.content.chunks(SEGMENT) {
                    let n = u64::from_le_bytes(chunk[..8].try_into().unwrap());
                    assert_eq!(n, next_index, "a segment was lost or reordered");
                    let at = pushed.lock().unwrap()[usize::try_from(n).unwrap()];
                    latencies_ms.push(now.duration_since(at).as_millis());
                    next_index += 1;
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        speaker.await.unwrap();
        latencies_ms.sort_unstable();
        let p95 = latencies_ms[latencies_ms.len() * 95 / 100];
        assert!(
            p95 < u128::from(WINDOW_MS + 150),
            "p95 {p95} ms over {} segments",
            latencies_ms.len()
        );
        let closed = a.party.close(&id).await.unwrap();
        assert_eq!(closed["state"], "Closed");
    }
}
