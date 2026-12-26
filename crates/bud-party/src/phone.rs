//! A phone's own connection to the parties of its sessions.
//!
//! A phone is a validator with a registered transport key, so it is a party
//! like any other; it only cannot be dialed. It keeps a reservation at the
//! relays its key ranks first ([`crate::relay`]), reaches the others the same
//! way, and lets the two ends punch through where their networks allow it.
//! It speaks the party protocol and what a connection needs: no block, no
//! gossip, no other storage protocol passes through it.
//!
//! The app gives the validator directory ([`Directory`]). Who a session is
//! shared with hangs on it: a directory that lies about a party's transport
//! key puts another peer in that party's place. The app must read it from a
//! node its owner trusts.

use crate::codec::BudPartyCodec;
use crate::relay::{RelayKeeper, RelayPoint};
use crate::service::{Answer, PartyConfig, PartyMessage, PartyNet, PartyService};
use bud_core::ids::Address;
use bud_core::party::session::PartyKind;
use bud_core::party::store::PartyKv;
use bud_core::party::wire::{PartyRequest, PartyResponse, PARTY_PROTOCOL};
use futures::StreamExt;
use libp2p::core::transport::ListenerId;
use libp2p::request_response::{self, Message, OutboundRequestId, ResponseChannel};
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{
    connection_limits, dcutr, identify, identity, noise, ping, relay, tcp, tls, yamux, Multiaddr,
    PeerId, StreamProtocol, Swarm,
};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;
use tokio::sync::{mpsc, oneshot};

/// How long a party's transport key is believed without being read again.
const KEY_KEPT: Duration = Duration::from_mins(10);

/// How often the offered relays are read, once some are known.
const RELAYS_READ_EVERY: Duration = Duration::from_mins(10);

/// How often they are read before.
const RELAYS_WANTED_EVERY: Duration = Duration::from_secs(5);

/// How often lost reservations are asked for again.
const RESERVE_EVERY: Duration = Duration::from_secs(5);

/// How long one party may take to answer one request.
const REQUEST_TIMEOUT: Duration = Duration::from_mins(1);

/// The most connections a phone has open.
const MAX_CONNECTIONS: u32 = 32;

/// The most requests one peer has open at this phone.
const MAX_STREAMS: usize = 16;

/// The most requests this phone has open.
const MAX_ASKED: usize = 64;

/// The validator directory, as the app reads it. The calls may block.
pub trait Directory: Send + Sync {
    /// The transport key `address` registered, if it is a validator.
    fn peer_key(&self, address: &Address) -> Option<[u8; 32]>;

    /// Every relay offered: its validator's transport key and addresses.
    fn relays(&self) -> Vec<([u8; 32], Vec<String>)>;
}

/// Who the phone is.
pub struct Identity {
    /// Its validator address.
    pub address: Address,
    /// The secret of the transport key it registered.
    pub transport_seed: [u8; 32],
    /// The root its stored session secrets are kept under.
    pub data_root: [u8; 32],
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Identity(..)")
    }
}

/// What the connection is told.
enum Order {
    Ask(
        PeerId,
        PartyRequest,
        oneshot::Sender<Result<PartyResponse, String>>,
    ),
    Reply(ResponseChannel<PartyResponse>, PartyResponse),
    Relays(Vec<RelayPoint>),
    Moved,
}

#[derive(NetworkBehaviour)]
struct Net {
    limits: connection_limits::Behaviour,
    relay: relay::client::Behaviour,
    dcutr: dcutr::Behaviour,
    identify: identify::Behaviour,
    ping: ping::Behaviour,
    party: request_response::Behaviour<BudPartyCodec>,
}

/// The app's directory and the way to the connection.
struct Around {
    directory: Arc<dyn Directory>,
    orders: mpsc::Sender<Order>,
    keys: Mutex<BTreeMap<Address, (Instant, [u8; 32])>>,
}

impl PartyNet for Around {
    fn peer_key<'a>(&'a self, address: &'a Address) -> Answer<'a, Option<[u8; 32]>> {
        Box::pin(async move {
            let keys = || self.keys.lock().unwrap_or_else(PoisonError::into_inner);
            let known = keys().get(address).copied();
            if let Some((read, key)) = known {
                if read.elapsed() < KEY_KEPT {
                    return Some(key);
                }
            }
            let directory = Arc::clone(&self.directory);
            let of = *address;
            let key = tokio::task::spawn_blocking(move || directory.peer_key(&of))
                .await
                .ok()??;
            keys().insert(*address, (Instant::now(), key));
            Some(key)
        })
    }

    fn request(
        &self,
        peer: PeerId,
        request: PartyRequest,
    ) -> Answer<'_, Result<PartyResponse, String>> {
        Box::pin(async move {
            let gone = || String::from("the connection is closed");
            let (answer, rx) = oneshot::channel();
            self.orders
                .send(Order::Ask(peer, request, answer))
                .await
                .map_err(|_| gone())?;
            rx.await.map_err(|_| gone())?
        })
    }
}

/// A phone's sessions, and its connection while this lives.
pub struct Phone {
    runtime: Option<Runtime>,
    service: Arc<PartyService>,
    orders: mpsc::Sender<Order>,
    peer: PeerId,
}

impl std::fmt::Debug for Phone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Phone({})", self.peer)
    }
}

impl Drop for Phone {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

impl Phone {
    /// Connect the phone `who`, whose sessions are kept in `kv`.
    ///
    /// # Errors
    ///
    /// A configuration out of rule, or a system that gives no thread or
    /// socket.
    pub fn start(
        who: &Identity,
        kv: Box<dyn PartyKv + Send>,
        config: &PartyConfig,
        directory: Arc<dyn Directory>,
    ) -> Result<Self, String> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("budlum-party")
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        let key =
            identity::Keypair::ed25519_from_bytes(who.transport_seed).map_err(|e| e.to_string())?;
        let peer = key.public().to_peer_id();
        let (orders, taken) = mpsc::channel(64);
        let around = Arc::new(Around {
            directory: Arc::clone(&directory),
            orders: orders.clone(),
            keys: Mutex::new(BTreeMap::new()),
        });
        let service = Arc::new(PartyService::new(
            kv,
            who.address,
            &who.data_root,
            config,
            around,
        )?);
        let swarm = {
            let _in = runtime.enter();
            swarm(key)?
        };
        runtime.spawn(
            Line {
                swarm,
                keeper: RelayKeeper::new(peer),
                service: Arc::clone(&service),
                orders: orders.clone(),
                asked: HashMap::new(),
            }
            .run(taken),
        );
        runtime.spawn(Arc::clone(&service).run_delivery());
        runtime.spawn(read_relays(directory, orders.clone()));
        Ok(Self {
            runtime: Some(runtime),
            service,
            orders,
            peer,
        })
    }

    fn wait<T>(&self, job: impl std::future::Future<Output = T>) -> Result<T, String> {
        let runtime = self.runtime.as_ref();
        Ok(runtime
            .ok_or_else(|| String::from("the phone is stopped"))?
            .block_on(job))
    }

    /// The phone's libp2p identity.
    #[must_use]
    pub const fn peer(&self) -> &PeerId {
        &self.peer
    }

    /// The service itself, for what is not asked here.
    #[must_use]
    pub fn service(&self) -> &PartyService {
        &self.service
    }

    /// Open a session with `with`: its id.
    ///
    /// # Errors
    ///
    /// [`PartyService::open`].
    pub fn open(&self, with: &[Address], kind: PartyKind) -> Result<[u8; 32], String> {
        self.wait(self.service.open(with, kind))?
    }

    /// Send `content`, a voice message or a file: its first and last link.
    /// A party that is away takes it when it comes back.
    ///
    /// # Errors
    ///
    /// [`PartyService::send`].
    pub fn send(&self, session: &[u8; 32], content: &[u8]) -> Result<(u64, u64), String> {
        self.wait(self.service.send(session, content))?
    }

    /// The next message another party sent whole, if one waits.
    ///
    /// # Errors
    ///
    /// [`PartyService::next`].
    pub fn next(&self, session: &[u8; 32]) -> Result<Option<PartyMessage>, String> {
        self.service.next(session)
    }

    /// Send one segment of a call: the link it goes in.
    ///
    /// # Errors
    ///
    /// [`PartyService::push_segment`].
    ///
    /// Convenience: `mobile/ffi/src/party.rs` calls it.
    pub fn call_push(&self, session: &[u8; 32], segment: &[u8]) -> Result<u64, String> {
        self.wait(self.service.push_segment(session, segment))?
    }

    /// The segments of a call that came, at most `max` of them.
    ///
    /// # Errors
    ///
    /// [`PartyService::next_segments`].
    ///
    /// Convenience: `mobile/ffi/src/party.rs` calls it.
    pub fn call_next(&self, session: &[u8; 32], max: u32) -> Result<Vec<PartyMessage>, String> {
        self.service.next_segments(session, max)
    }

    /// Compare heads with every party and close: the session's state.
    ///
    /// # Errors
    ///
    /// [`PartyService::close`].
    pub fn close(&self, session: &[u8; 32]) -> Result<serde_json::Value, String> {
        self.wait(self.service.close(session))?
    }

    /// The phone woke up or changed networks: every connection is made
    /// again.
    pub fn moved(&self) {
        let _ = self.orders.try_send(Order::Moved);
    }
}

fn swarm(key: identity::Keypair) -> Result<Swarm<Net>, String> {
    let said = |e: &dyn std::fmt::Display| e.to_string();
    let swarm = libp2p::SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            (tls::Config::new, noise::Config::new),
            yamux::Config::default,
        )
        .map_err(|e| said(&e))?
        .with_quic()
        .with_relay_client(
            (tls::Config::new, noise::Config::new),
            yamux::Config::default,
        )
        .map_err(|e| said(&e))?
        .with_behaviour(|key, relay| {
            let me = key.public().to_peer_id();
            Net {
                limits: connection_limits::Behaviour::new(
                    connection_limits::ConnectionLimits::default()
                        .with_max_established(Some(MAX_CONNECTIONS))
                        .with_max_established_per_peer(Some(3)),
                ),
                relay,
                dcutr: dcutr::Behaviour::new(me),
                identify: identify::Behaviour::new(identify::Config::new(
                    "/budlum/1.0.0".to_owned(),
                    key.public(),
                )),
                ping: ping::Behaviour::default(),
                party: request_response::Behaviour::new(
                    [(
                        StreamProtocol::new(PARTY_PROTOCOL),
                        request_response::ProtocolSupport::Full,
                    )],
                    request_response::Config::default()
                        .with_request_timeout(REQUEST_TIMEOUT)
                        .with_max_concurrent_streams(MAX_STREAMS),
                ),
            }
        })
        .map_err(|e| said(&e))?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_mins(2)))
        .build();
    Ok(swarm)
}

/// Read the offered relays for as long as the connection lives.
async fn read_relays(directory: Arc<dyn Directory>, orders: mpsc::Sender<Order>) {
    loop {
        let from = Arc::clone(&directory);
        let read = tokio::task::spawn_blocking(move || {
            from.relays()
                .iter()
                .filter_map(|(key, addrs)| RelayPoint::read(key, addrs))
                .collect::<Vec<_>>()
        });
        let relays = read.await.unwrap_or_default();
        let wait = if relays.is_empty() {
            RELAYS_WANTED_EVERY
        } else if orders.send(Order::Relays(relays)).await.is_ok() {
            RELAYS_READ_EVERY
        } else {
            return;
        };
        tokio::time::sleep(wait).await;
    }
}

/// The connection.
struct Line {
    swarm: Swarm<Net>,
    keeper: RelayKeeper<ListenerId>,
    service: Arc<PartyService>,
    orders: mpsc::Sender<Order>,
    asked: HashMap<OutboundRequestId, oneshot::Sender<Result<PartyResponse, String>>>,
}

impl Line {
    async fn run(mut self, mut orders: mpsc::Receiver<Order>) {
        for any in ["/ip4/0.0.0.0/tcp/0", "/ip4/0.0.0.0/udp/0/quic-v1"] {
            if let Ok(at) = any.parse::<Multiaddr>() {
                let _ = self.swarm.listen_on(at);
            }
        }
        let mut reserve = tokio::time::interval(RESERVE_EVERY);
        loop {
            tokio::select! {
                _ = reserve.tick() => self.reserve(),
                order = orders.recv() => match order {
                    Some(order) => self.told(order),
                    None => return,
                },
                event = self.swarm.select_next_some() => self.saw(event),
            }
        }
    }

    fn reserve(&mut self) {
        let now = Instant::now();
        for (relay, at) in self.keeper.wanted(now) {
            match self.swarm.listen_on(at) {
                Ok(listener) => self.keeper.listening(listener, relay),
                Err(_) => self.keeper.refused(relay, now),
            }
        }
    }

    fn told(&mut self, order: Order) {
        match order {
            Order::Ask(peer, request, answer) => {
                self.asked.retain(|_, waiting| !waiting.is_closed());
                if self.asked.len() >= MAX_ASKED {
                    let _ = answer.send(Err(String::from("too many requests are open")));
                    return;
                }
                let ways = self.keeper.ways_to(&peer);
                let id = self
                    .swarm
                    .behaviour_mut()
                    .party
                    .send_request_with_addresses(&peer, request, ways);
                self.asked.insert(id, answer);
            }
            Order::Reply(channel, reply) => {
                let _ = self
                    .swarm
                    .behaviour_mut()
                    .party
                    .send_response(channel, reply);
            }
            Order::Relays(relays) => {
                self.keeper.offer(relays);
                self.reserve();
            }
            Order::Moved => {
                let peers: Vec<PeerId> = self.swarm.connected_peers().copied().collect();
                for peer in peers {
                    let _ = self.swarm.disconnect_peer_id(peer);
                }
                self.service.peer_connected();
            }
        }
    }

    fn saw(&mut self, event: SwarmEvent<NetEvent>) {
        match event {
            SwarmEvent::ConnectionEstablished { .. } => self.service.peer_connected(),
            SwarmEvent::ListenerClosed { listener_id, .. } => {
                self.keeper.closed(&listener_id, Instant::now());
            }
            SwarmEvent::Behaviour(NetEvent::Party(event)) => match event {
                request_response::Event::Message {
                    peer,
                    message:
                        Message::Request {
                            request, channel, ..
                        },
                    ..
                } => {
                    // The directory may take its time; the connection goes on.
                    let service = Arc::clone(&self.service);
                    let orders = self.orders.clone();
                    tokio::spawn(async move {
                        let reply = service.answer(peer, request).await;
                        let _ = orders.send(Order::Reply(channel, reply)).await;
                    });
                }
                request_response::Event::Message {
                    message:
                        Message::Response {
                            request_id,
                            response,
                        },
                    ..
                } => {
                    if let Some(answer) = self.asked.remove(&request_id) {
                        let _ = answer.send(Ok(response));
                    }
                }
                request_response::Event::OutboundFailure {
                    request_id, error, ..
                } => {
                    if let Some(answer) = self.asked.remove(&request_id) {
                        let _ = answer.send(Err(error.to_string()));
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
}
