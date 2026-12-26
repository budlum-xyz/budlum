//! Party custody on a node: [`PartyService`] with the chain's validator
//! directory behind it and the node's own connections in front.

use std::sync::Arc;
use std::time::Duration;

use libp2p::PeerId;
use tokio::sync::{mpsc, oneshot};

use crate::bud::party::wire::{PartyRequest, PartyResponse};
use crate::bud::registry::Address;
use crate::chain::chain_actor::ChainHandle;
use crate::core::metrics::Metrics;
use crate::network::node::NodeCommand;
use bud_party::relay::RelayPoint;
use bud_party::service::{Answer, PartyNet};

pub use bud_party::service::{
    PartyConfig, PartyMessage, PartyService, DEFAULT_CALL_BATCH, MAX_LINK_CONTENT,
};

/// How often a node reads which relays the directory offers.
const RELAYS_READ_EVERY: Duration = Duration::from_mins(1);

/// The node around its party service.
pub(crate) struct NodeParty {
    pub(crate) chain: ChainHandle,
    pub(crate) net: mpsc::Sender<NodeCommand>,
    pub(crate) metrics: Option<Arc<Metrics>>,
}

impl PartyNet for NodeParty {
    fn peer_key<'a>(&'a self, address: &'a Address) -> Answer<'a, Option<[u8; 32]>> {
        Box::pin(async move { self.chain.validator_peer_id(*address).await.ok().flatten() })
    }

    fn request(
        &self,
        peer_id: PeerId,
        request: PartyRequest,
    ) -> Answer<'_, Result<PartyResponse, String>> {
        Box::pin(async move {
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
        })
    }

    fn delivered(&self, after: Duration, bytes: usize) {
        if let Some(m) = &self.metrics {
            let ms = u32::try_from(after.as_millis()).unwrap_or(u32::MAX);
            m.bud_party_latency_ms.observe(f64::from(ms));
            let kib = u32::try_from(bytes / 1_024).unwrap_or(u32::MAX);
            m.bud_party_link_kib.observe(f64::from(kib));
        }
    }

    fn resent(&self) {
        if let Some(m) = &self.metrics {
            m.bud_party_resends_total.inc();
        }
    }
}

/// Tell the node which relays the directory offers, now and every
/// [`RELAYS_READ_EVERY`], as long as the node runs.
pub(crate) async fn read_relays(chain: ChainHandle, net: mpsc::Sender<NodeCommand>) {
    let mut tick = tokio::time::interval(RELAYS_READ_EVERY);
    loop {
        tick.tick().await;
        let relays: Vec<RelayPoint> = chain
            .relay_offers()
            .await
            .iter()
            .filter_map(|(key, addrs)| RelayPoint::read(key, addrs))
            .collect();
        if net.send(NodeCommand::PartyRelays(relays)).await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::bud::party::archive::PartyArchive;
    use crate::bud::party::session::PartyKind;
    use crate::bud::party::store::{MemoryKv, PARTY_PREFIX};
    use crate::bud::party::store::{PartyKv, PartyStore};
    use crate::bud::party::wire::{DeclineReason, RejectReason};
    use crate::bud::party::{PartyError, MAX_FETCH_LINKS};
    use crate::chain::blockchain::Blockchain;
    use crate::chain::chain_actor::ChainActor;
    use crate::consensus::pow::PoWEngine;
    use crate::network::node::Node;
    use crate::validators::{ValidatorClass, ValidatorRegistration};
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use std::time::Instant;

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
        chain_of(ids, None)
    }

    /// [`chain_with`], where one validator offers a relay at an address.
    fn chain_of(ids: &[u8], relay: Option<(u8, String)>) -> ChainHandle {
        actor_of(blockchain_of(ids, relay))
    }

    /// An actor that runs `bc`.
    pub(crate) fn actor_of(bc: Blockchain) -> ChainHandle {
        let (actor, handle) = ChainActor::new(bc);
        tokio::spawn(async move { actor.run().await });
        handle
    }

    /// The chain of [`chain_of`], before an actor has it.
    pub(crate) fn blockchain_of(ids: &[u8], relay: Option<(u8, String)>) -> Blockchain {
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
                relay_offer: relay.as_ref().filter(|(r, _)| *r == i).map(|(_, at)| {
                    crate::validators::RelayOffer {
                        multiaddrs: vec![at.clone()],
                        capacity_kbps: 100_000,
                    }
                }),
                gateway_offer: None,
                peer_id: peer_key(i),
            };
            bc.state
                .validator_directory
                .register(&reg, 100_000, 1, 0)
                .unwrap();
        }
        bc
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
        up_on(i, chain_with(ids), kv, config, dial)
    }

    /// [`up`], over a chain that is there.
    pub(crate) fn up_on(
        i: u8,
        chain: ChainHandle,
        kv: &SharedKv,
        config: &PartyConfig,
        dial: &[&str],
    ) -> Up {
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

    /// Start validator `i` of `ids` where nobody can dial it: it listens on
    /// no address, and offers of `chain` are its only way.
    fn hidden(i: u8, chain: ChainHandle, kv: &SharedKv) -> Up {
        let kp = libp2p::identity::Keypair::ed25519_from_bytes(seed(i)).unwrap();
        let mut node = Node::with_key(chain.clone(), kp, false, false).unwrap();
        node.enable_party(
            Box::new(kv.clone()),
            addr(i),
            &[i; 32],
            &PartyConfig::default(),
        )
        .unwrap();
        node.use_relays(crate::network::node::RelayUse::Always);
        let client = node.get_client();
        let party = node.party.clone().unwrap();
        let task = tokio::spawn(async move { node.run().await });
        Up {
            task,
            party,
            multiaddr: String::new(),
            chain,
            client,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_unreachable_nodes_complete_a_session_through_a_relay() {
        // Validator 3 offers a relay; 1 and 2 can be dialed by nobody and
        // know no address but what the directory says of 3.
        let ids = [1, 2, 3];
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let at = format!("/ip4/127.0.0.1/tcp/{port}");
        let kc = SharedKv::default();
        let kp = libp2p::identity::Keypair::ed25519_from_bytes(seed(3)).unwrap();
        let mut relay = Node::with_key(chain_with(&ids), kp, false, false).unwrap();
        let cfg = PartyConfig::default();
        relay
            .enable_party(Box::new(kc.clone()), addr(3), &[3; 32], &cfg)
            .unwrap();
        assert!(relay.offer_relay(&[], 8_000).is_err());
        assert!(relay.offer_relay(std::slice::from_ref(&at), 0).is_err());
        relay
            .offer_relay(std::slice::from_ref(&at), 100_000)
            .unwrap();
        relay.listen_multiaddr(&at).unwrap();
        let relay = tokio::spawn(async move { relay.run().await });

        let (ka, kb) = (SharedKv::default(), SharedKv::default());
        let offered = || chain_of(&ids, Some((3, at.clone())));
        let a = hidden(1, offered(), &ka);
        let b = hidden(2, offered(), &kb);
        let id = a.party.open(&[addr(2)], PartyKind::Message).await.unwrap();
        let voice = noise(MAX_LINK_CONTENT + 90_000, 26);
        a.party.send(&id, &voice).await.unwrap();
        eventually("B takes the session through the relay", || {
            taken_by_all(&a.party, &id)
        })
        .await;
        assert!(b.party.next(&id).unwrap().unwrap().content == voice);
        b.party.send(&id, b"heard you").await.unwrap();
        eventually("A takes the answer", || taken_by_all(&b.party, &id)).await;
        assert_eq!(a.party.next(&id).unwrap().unwrap().content, b"heard you");
        a.party.close(&id).await.unwrap();
        assert!(a.party.is_closed(&id));
        // The relay's own party store has not a byte of it.
        assert_eq!(kc.party_keys(), 0);
        relay.abort();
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
