//! Two phones and the relay between them, on one machine.
#![allow(clippy::unwrap_used)]

use bud_core::party::session::PartyKind;
use bud_party::file_store::FileKv;
use bud_party::phone::{Directory, Identity, Phone};
use bud_party::relay::server_config;
use bud_party::service::PartyConfig;
use futures::StreamExt;
use libp2p::identity::Keypair;
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{identify, noise, relay, tcp, yamux, PeerId};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

#[derive(NetworkBehaviour)]
struct RelayNet {
    relay: relay::Behaviour,
    identify: identify::Behaviour,
}

fn key(i: u8) -> Keypair {
    Keypair::ed25519_from_bytes([i; 32]).unwrap()
}

fn public(i: u8) -> [u8; 32] {
    key(i).public().try_into_ed25519().unwrap().to_bytes()
}

/// A relay on loopback: its address, and the circuits it opened.
fn relay_up(i: u8) -> (String, Arc<AtomicU64>) {
    let (say, hear) = mpsc::channel();
    let circuits = Arc::new(AtomicU64::new(0));
    let opened = Arc::clone(&circuits);
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async move {
            let mut swarm = libp2p::SwarmBuilder::with_existing_identity(key(i))
                .with_tokio()
                .with_tcp(
                    tcp::Config::default(),
                    noise::Config::new,
                    yamux::Config::default,
                )
                .unwrap()
                .with_behaviour(|key| RelayNet {
                    relay: relay::Behaviour::new(
                        PeerId::from(key.public()),
                        server_config(100_000, 16),
                    ),
                    identify: identify::Behaviour::new(identify::Config::new(
                        "/budlum/1.0.0".to_owned(),
                        key.public(),
                    )),
                })
                .unwrap()
                .build();
            swarm
                .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
                .unwrap();
            loop {
                match swarm.select_next_some().await {
                    SwarmEvent::NewListenAddr { address, .. } => {
                        swarm.add_external_address(address.clone());
                        say.send(address.to_string()).unwrap();
                    }
                    SwarmEvent::Behaviour(RelayNetEvent::Relay(
                        relay::Event::CircuitReqAccepted { .. },
                    )) => {
                        opened.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {}
                }
            }
        });
    });
    (hear.recv().unwrap(), circuits)
}

/// Validators `1..=3` and one relay.
struct Book {
    relay: ([u8; 32], Vec<String>),
}

impl Directory for Book {
    fn peer_key(&self, address: &[u8; 32]) -> Option<[u8; 32]> {
        (1..=3).find(|i| [*i; 32] == *address).map(public)
    }

    fn relays(&self) -> Vec<([u8; 32], Vec<String>)> {
        vec![self.relay.clone()]
    }
}

fn phone(i: u8, dir: &Path, book: &Arc<Book>) -> Phone {
    let who = Identity {
        address: [i; 32],
        transport_seed: [i; 32],
        data_root: [i; 32],
    };
    let kv = FileKv::open(dir.join(i.to_string())).unwrap();
    let book: Arc<dyn Directory> = book.clone();
    Phone::start(&who, Box::new(kv), &PartyConfig::default(), book).unwrap()
}

fn eventually<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn two_phone_emulators_complete_a_voice_message() {
    let (at, circuits) = relay_up(9);
    let book = Arc::new(Book {
        relay: (public(9), vec![at]),
    });
    let dir = tempfile::tempdir().unwrap();
    let a = phone(1, dir.path(), &book);
    let b = phone(2, dir.path(), &book);
    let c = phone(3, dir.path(), &book);

    // Neither knows an address of the other: they meet at the relay.
    let voice: Vec<u8> = (0..3_500_000u32).map(|i| (i ^ (i >> 7)) as u8).collect();
    let session = a.open(&[[2; 32]], PartyKind::Message).unwrap();
    let (first, last) = a.send(&session, &voice).unwrap();
    assert!(last > first, "the message takes more than one link");
    let heard = eventually("the voice message", || b.next(&session).ok().flatten());
    assert_eq!(heard.sender, [1; 32]);
    assert!(heard.content == voice);
    assert!(circuits.load(Ordering::Relaxed) > 0);
    b.send(&session, b"heard you").unwrap();
    let answer = eventually("the answer", || a.next(&session).ok().flatten());
    assert_eq!(answer.content, b"heard you");

    // A phone that was off takes what it missed when it is back, from the
    // folder it left.
    drop(b);
    a.send(&session, b"while you were away").unwrap();
    let b = phone(2, dir.path(), &book);
    let missed = eventually("the missed message", || b.next(&session).ok().flatten());
    assert_eq!(missed.content, b"while you were away");

    // A call, in order.
    let call = a.open(&[[2; 32]], PartyKind::Call).unwrap();
    for i in 0..20u8 {
        a.call_push(&call, &[i; 800]).unwrap();
    }
    let mut heard = Vec::new();
    eventually("the call", || {
        for m in b.call_next(&call, 64).unwrap_or_default() {
            heard.extend(m.content);
        }
        (heard.len() == 20 * 800).then_some(())
    });
    assert!(heard.chunks(800).zip(0u8..).all(|(s, i)| s == [i; 800]));

    // The network changes under a phone, and the session goes on.
    a.moved();
    a.send(&session, b"on the train").unwrap();
    let later = eventually("after the move", || b.next(&session).ok().flatten());
    assert_eq!(later.content, b"on the train");
    eventually("the close", || {
        let state = a.close(&session).ok()?;
        (state["state"] == "Closed").then_some(())
    });
    assert!(!c.service().holds(&session));
}
