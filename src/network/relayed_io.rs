//! What a node does for people rather than for the chain: it answers
//! questions that come through another node, and passes on those that do not
//! concern it (`/budlum/bud/relayed/1`), keeps envelopes for devices that
//! are off ([`super::mailbox`]), says the hour of a thousand devices in one
//! word and carries bytes against a meter ([`super::shared_lane`]), and
//! copies the packets of a call ([`super::call`]).
//!
//! A relay sees who asks and a sealed scene; the node that answers sees the
//! question and the relay. Neither writes a sealed object's name to its log.

use crate::bud::grants::check_capsule;
use crate::bud::key_release::{may_release, reseal_share};
use crate::bud::mailbox::is_envelope;
use crate::bud::registry::BudRegistry;
use crate::bud::relayed::{hear, ANSWER_SIZES, ASK_SIZES, LONGEST_ANSWER, LONGEST_ASK};
use crate::chain::chain_actor::ChainHandle;
use crate::core::address::Address;
use crate::crypto::hpke::HpkeKeyPair;
use crate::network::bud_protocol::{ed25519_key_to_peer_id, read_bounded_bytes};
use crate::network::call::CallDesk;
use crate::network::mailbox::Mailbox;
use crate::network::node::NodeCommand;
use crate::network::reports::{self, ReportBox};
use crate::network::shared_lane::{CarryBook, SharedLane};
use futures::future::BoxFuture;
use futures::prelude::*;
use libp2p::{request_response, PeerId, StreamProtocol};
use serde_json::Value;
use std::collections::BTreeSet;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use tokio::sync::{mpsc, oneshot, Semaphore};

/// What one node asks another for a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayedRequest {
    /// A question sealed to the node that gets it.
    Ask(Vec<u8>),
    /// An envelope to keep at a tag.
    Mail {
        /// Where it waits.
        tag: [u8; 32],
        /// The envelope.
        envelope: Vec<u8>,
    },
}

/// What it answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayedResponse {
    /// An answer sealed to the one who asked.
    Answer(Vec<u8>),
    /// The envelope is kept.
    Kept,
    /// Nothing was done, and why.
    Refused(String),
}

/// The longest request on the wire.
pub const MAX_RELAYED_REQUEST: usize = 1 + LONGEST_ASK;
/// The longest answer on the wire.
pub const MAX_RELAYED_RESPONSE: usize = 1 + LONGEST_ANSWER;
/// The longest reason a node gives.
const MAX_REASON: usize = 200;

impl RelayedRequest {
    /// Its bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Ask(sealed) => [&[1][..], sealed].concat(),
            Self::Mail { tag, envelope } => [&[2][..], tag, envelope].concat(),
        }
    }

    /// Reads one; `None` for a length no sealed message has.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (kind, rest) = bytes.split_first()?;
        match kind {
            1 if ASK_SIZES.contains(&rest.len()) => Some(Self::Ask(rest.to_vec())),
            2 => {
                let (tag, envelope) = rest.split_first_chunk::<32>()?;
                is_envelope(envelope).then(|| Self::Mail {
                    tag: *tag,
                    envelope: envelope.to_vec(),
                })
            }
            _ => None,
        }
    }
}

impl RelayedResponse {
    /// Its bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Answer(sealed) => [&[1][..], sealed].concat(),
            Self::Kept => vec![2],
            Self::Refused(reason) => {
                let mut out = vec![3];
                out.extend(reason.bytes().take(MAX_REASON));
                out
            }
        }
    }

    /// Reads one.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (kind, rest) = bytes.split_first()?;
        match kind {
            1 if ANSWER_SIZES.contains(&rest.len()) => Some(Self::Answer(rest.to_vec())),
            2 if rest.is_empty() => Some(Self::Kept),
            3 if rest.len() <= MAX_REASON => {
                Some(Self::Refused(String::from_utf8_lossy(rest).into_owned()))
            }
            _ => None,
        }
    }
}

/// The codec of `/budlum/bud/relayed/1`.
#[derive(Debug, Clone, Default)]
pub struct RelayedCodec;

fn not_relayed() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "not a relayed message")
}

impl request_response::Codec for RelayedCodec {
    type Protocol = StreamProtocol;
    type Request = RelayedRequest;
    type Response = RelayedResponse;

    async fn read_request<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<RelayedRequest>
    where
        T: AsyncRead + Unpin + Send,
    {
        let bytes = read_bounded_bytes(io, MAX_RELAYED_REQUEST).await?;
        RelayedRequest::decode(&bytes).ok_or_else(not_relayed)
    }

    async fn read_response<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<RelayedResponse>
    where
        T: AsyncRead + Unpin + Send,
    {
        let bytes = read_bounded_bytes(io, MAX_RELAYED_RESPONSE).await?;
        RelayedResponse::decode(&bytes).ok_or_else(not_relayed)
    }

    async fn write_request<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        request: RelayedRequest,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&request.encode()).await?;
        io.close().await
    }

    async fn write_response<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        response: RelayedResponse,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&response.encode()).await?;
        io.close().await
    }
}

/// Answers a method of [`crate::bud::relayed::METHODS`] as this node's own
/// door does.
pub type Answerer =
    Arc<dyn Fn(String, Value) -> BoxFuture<'static, Result<Value, String>> + Send + Sync>;

/// Questions answered at once; one more is refused and asked elsewhere.
const AT_ONCE: usize = 64;

struct Serving {
    address: [u8; 32],
    keys: HpkeKeyPair,
    chain: Option<ChainHandle>,
    reports: ReportBox,
}

/// The desk at which a node serves people.
pub struct PeopleDesk {
    net: mpsc::Sender<NodeCommand>,
    serving: OnceLock<Serving>,
    answerer: OnceLock<Answerer>,
    room: Arc<Semaphore>,
    /// Whether the operator offers a relay.
    relay: std::sync::atomic::AtomicBool,
    mail: Mutex<Option<Mailbox>>,
    /// The lane and the meters of a node that offers a relay.
    lane: tokio::sync::Mutex<Option<SharedLane>>,
    carry: Mutex<Option<CarryBook>>,
    /// Paid requests this member released its share for, until it reported.
    released: Mutex<BTreeSet<[u8; 32]>>,
    /// The rooms of the calls it copies for.
    pub calls: CallDesk,
}

impl std::fmt::Debug for PeopleDesk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeopleDesk")
            .field("serves", &self.serving.get().is_some())
            .finish_non_exhaustive()
    }
}

fn held<T>(lock: &Mutex<T>) -> MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Seconds since 1970.
pub(super) fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl PeopleDesk {
    /// A desk that serves nobody yet and reaches other nodes over `net`.
    #[must_use]
    pub fn new(net: mpsc::Sender<NodeCommand>) -> Self {
        Self {
            net,
            serving: OnceLock::new(),
            answerer: OnceLock::new(),
            room: Arc::new(Semaphore::new(AT_ONCE)),
            relay: std::sync::atomic::AtomicBool::new(false),
            mail: Mutex::new(None),
            lane: tokio::sync::Mutex::new(None),
            carry: Mutex::new(None),
            released: Mutex::new(BTreeSet::new()),
            calls: CallDesk::default(),
        }
    }

    /// Serves with the receive key of the validator `address` from now on,
    /// keeps envelopes under `mail` and releases board shares by what `chain`
    /// says.
    ///
    /// # Errors
    ///
    /// The mail directory cannot be used.
    pub fn serve(
        &self,
        address: [u8; 32],
        keys: HpkeKeyPair,
        mail: &Path,
        chain: Option<ChainHandle>,
    ) -> io::Result<()> {
        *held(&self.mail) = Some(Mailbox::open(mail, now_secs())?);
        let _ = self.serving.set(Serving {
            address,
            keys,
            chain,
            reports: ReportBox::open(&mail.with_extension("reports"))?,
        });
        Ok(())
    }

    /// How the methods are answered; set once the node's door is built.
    pub fn answer_with(&self, answerer: Answerer) {
        let _ = self.answerer.set(answerer);
    }

    /// The operator offers a relay: the validator's duty opens the lane and
    /// the meters for it.
    pub fn set_relay(&self) {
        self.relay.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// Whether the operator offers a relay.
    #[must_use]
    pub fn is_relay(&self) -> bool {
        self.relay.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Relays for pay: the shared lane and the meters are kept beside the
    /// database.
    ///
    /// # Errors
    ///
    /// A file that is there and cannot be read: a relay that forgot its keys
    /// would lose what it is owed.
    pub async fn offer(
        &self,
        chain_id: u64,
        address: [u8; 32],
        lane: &Path,
        carry: &Path,
    ) -> Result<(), String> {
        *self.lane.lock().await = Some(SharedLane::open(lane, chain_id)?);
        *held(&self.carry) = Some(CarryBook::open(carry, address)?);
        Ok(())
    }

    /// Whether it relays for pay.
    #[must_use]
    pub fn offers(&self) -> bool {
        held(&self.carry).is_some()
    }

    /// The shared lane, for the duty that speaks on it and for the door.
    pub async fn lane(&self) -> tokio::sync::MutexGuard<'_, Option<SharedLane>> {
        self.lane.lock().await
    }

    /// Runs `f` on the meters.
    ///
    /// # Errors
    ///
    /// This node carries nothing for pay, and what `f` refuses.
    pub fn carry<T>(
        &self,
        f: impl FnOnce(&mut CarryBook) -> Result<T, String>,
    ) -> Result<T, String> {
        held(&self.carry)
            .as_mut()
            .ok_or_else(|| String::from("this node carries nothing for pay"))
            .and_then(f)
    }

    /// Answers a request from another node.
    pub async fn answer(&self, peer: &PeerId, request: RelayedRequest) -> RelayedResponse {
        let refused = |reason: &str| RelayedResponse::Refused(reason.to_owned());
        match request {
            RelayedRequest::Mail { tag, envelope } => self
                .keep(peer.to_bytes(), &tag, &envelope)
                .map_or_else(|e| RelayedResponse::Refused(e), |()| RelayedResponse::Kept),
            RelayedRequest::Ask(sealed) => {
                let Ok(_place) = self.room.try_acquire() else {
                    return refused("busy");
                };
                self.hear(&sealed)
                    .await
                    .map_or_else(|e| RelayedResponse::Refused(e), RelayedResponse::Answer)
            }
        }
    }

    fn keep(&self, from: Vec<u8>, tag: &[u8; 32], envelope: &[u8]) -> Result<(), String> {
        held(&self.mail)
            .as_mut()
            .ok_or_else(|| String::from("this node keeps no envelopes"))?
            .keep(from, tag, envelope, now_secs())
    }

    /// Opens a question, answers it and seals the answer. What the question
    /// was is written nowhere.
    async fn hear(&self, sealed: &[u8]) -> Result<Vec<u8>, String> {
        let (serving, answerer) = self
            .serving
            .get()
            .zip(self.answerer.get())
            .ok_or("this node answers no relayed question")?;
        let mut heard = hear(&serving.keys, sealed).map_err(|e| e.to_string())?;
        let params = std::mem::take(&mut heard.params);
        let answer = if heard.method == "bud_mailboxWait" {
            self.waiting(&params)
        } else if heard.method == "bud_boardRelease" {
            self.release(serving, &params).await
        } else if heard.method == "bud_reportContent" {
            Self::report(serving, params).await
        } else {
            answerer(heard.method.clone(), params).await
        };
        heard.answer(answer).map_err(|e| e.to_string())
    }

    /// `bud_boardRelease`: this member's share of a capsule, sealed again to
    /// the one who asked for the grant on the chain, or, of a time-locked
    /// grant whose hour has come, to `ephemeral`.
    async fn release(&self, serving: &Serving, params: &Value) -> Result<Value, String> {
        let tag = crate::rpc::server::hex32(params, "tag")?;
        let bytes = |name: &str| {
            params
                .get(name)
                .and_then(Value::as_str)
                .map(hex::decode)
                .transpose()
                .map_err(|_| format!("bad `{name}`"))
        };
        let capsule = bytes("capsule")?.ok_or("missing `capsule`")?;
        let ephemeral = bytes("ephemeral")?;
        let chain = serving.chain.as_ref().ok_or("this node sits on no board")?;
        let (row, to, paid) = chain
            .chain_read(move |chain| {
                let registry = &chain.state.bud;
                let now = (
                    chain.state.epoch_index,
                    chain.state.settlement.ldf.final_height,
                );
                may_release(registry, &tag, ephemeral.as_deref(), now)
                    .map(|(row, to)| (row, to, registry.consumption(&tag).is_some()))
            })
            .await
            .ok_or("the chain does not answer")??;
        let capsule = check_capsule(&row, &capsule).map_err(|e| format!("{e:?}"))?;
        let share = reseal_share(&capsule, (&serving.address, &serving.keys), &tag, &to)
            .map_err(|e| e.to_string())?;
        if paid {
            held(&self.released).insert(tag);
        }
        Ok(serde_json::json!({
            "member": hex::encode(serving.address),
            "share": hex::encode(share),
        }))
    }

    /// `bud_reportContent`: keeps the report of one file for the operator,
    /// once the volume on the chain is seen to hold that file.
    async fn report(serving: &Serving, mut params: Value) -> Result<Value, String> {
        let report = reports::asked(&mut params)?;
        let chain = serving.chain.as_ref().ok_or("this node keeps no chain")?;
        let object = report.object;
        let meta = chain
            .chain_read(move |chain| {
                let (_, record) = chain.state.bud.resolve_live_object(&object)?;
                let nfts = &chain.state.nft_registry;
                let owner = Address::from(record.owner);
                let id = *nfts.ids_over_object(&owner, &object).first()?;
                nfts.get_nft(id).map(|nft| nft.meta_commitment)
            })
            .await
            .flatten()
            .ok_or("the network keeps no such volume")?;
        serving.reports.keep(&report, &meta)?;
        Ok(serde_json::json!({ "kept": true }))
    }

    /// The reports this member owes the chain for shares it gave out.
    #[must_use]
    pub fn to_report(&self, registry: &BudRegistry) -> Vec<[u8; 32]> {
        let Some(serving) = self.serving.get() else {
            return Vec::new();
        };
        let mut released = held(&self.released);
        released.retain(|tag| {
            registry
                .consumption(tag)
                .is_some_and(|c| !c.reported.contains(&serving.address))
        });
        released.iter().copied().collect()
    }

    /// `bud_mailboxWait`: the envelopes at a tag after a name.
    fn waiting(&self, params: &Value) -> Result<Value, String> {
        let tag = crate::rpc::server::hex32(params, "tag")?;
        let after = params.get("after").and_then(Value::as_str).unwrap_or("");
        held(&self.mail)
            .as_ref()
            .ok_or_else(|| String::from("this node keeps no envelopes"))?
            .waiting(&tag, after, now_secs())
    }

    /// Sends one request to the validator `server` and waits for its answer.
    ///
    /// # Errors
    ///
    /// The validator has no known peer, or did not answer.
    pub async fn send(
        &self,
        chain: &ChainHandle,
        server: [u8; 32],
        request: RelayedRequest,
    ) -> Result<RelayedResponse, String> {
        if self.serving.get().is_some_and(|s| s.address == server) {
            // Asked through itself a node would see both ends.
            return match request {
                RelayedRequest::Ask(_) => {
                    Err("choose another relay: this node is the one that answers".into())
                }
                RelayedRequest::Mail { tag, envelope } => self
                    .keep(Vec::new(), &tag, &envelope)
                    .map(|()| RelayedResponse::Kept),
            };
        }
        let key = chain
            .validator_peer_id(server)
            .await
            .map_err(str::to_owned)?
            .ok_or("the validator names no peer")?;
        let peer_id = ed25519_key_to_peer_id(&key).map_err(|e| e.to_string())?;
        let (response, rx) = oneshot::channel();
        self.net
            .send(NodeCommand::RelayedRequest {
                peer_id,
                request,
                response,
            })
            .await
            .map_err(|_| String::from("the node is not running"))?;
        rx.await
            .map_err(|_| String::from("the node dropped the request"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bud::relayed::ask;
    use serde_json::json;

    #[test]
    fn a_relayed_message_is_read_back_or_refused() {
        let (scene, envelope) = (ASK_SIZES[0], crate::bud::mailbox::ENVELOPE_SIZES[1]);
        for request in [
            RelayedRequest::Ask(vec![7; scene]),
            RelayedRequest::Mail {
                tag: [3; 32],
                envelope: vec![1; envelope],
            },
        ] {
            let bytes = request.encode();
            assert_eq!(RelayedRequest::decode(&bytes), Some(request));
            assert_eq!(RelayedRequest::decode(&bytes[..bytes.len() - 1]), None);
        }
        for response in [
            RelayedResponse::Answer(vec![1; ANSWER_SIZES[0]]),
            RelayedResponse::Kept,
            RelayedResponse::Refused("no".into()),
        ] {
            assert_eq!(RelayedResponse::decode(&response.encode()), Some(response));
        }
    }

    #[tokio::test]
    async fn a_node_answers_what_was_sealed_to_it() {
        let dir = tempfile::tempdir().unwrap();
        let (net, _rx) = mpsc::channel(1);
        let desk = PeopleDesk::new(net);
        let keys = HpkeKeyPair::generate();
        let public = keys.public_key().to_vec();
        let (sealed, asking) = ask(&public, "bud_laneHour", &json!({ "hour": 4 })).unwrap();
        let peer = PeerId::random();
        let early = desk
            .answer(&peer, RelayedRequest::Ask(sealed.clone()))
            .await;
        assert!(matches!(early, RelayedResponse::Refused(_)));
        desk.serve([1; 32], keys, dir.path(), None).unwrap();
        desk.answer_with(Arc::new(|method, params| {
            Box::pin(async move { Ok(json!([method, params])) })
        }));
        let RelayedResponse::Answer(answer) = desk.answer(&peer, RelayedRequest::Ask(sealed)).await
        else {
            panic!("an answer")
        };
        assert_eq!(
            asking.read(&answer).unwrap(),
            json!(["bud_laneHour", { "hour": 4 }])
        );
        // A sealed question for another node is refused without a word on it.
        let other = HpkeKeyPair::generate();
        let (sealed, _) = ask(other.public_key(), "bud_laneHour", &json!({})).unwrap();
        let refused = desk.answer(&peer, RelayedRequest::Ask(sealed)).await;
        assert!(matches!(refused, RelayedResponse::Refused(_)));
    }
}
