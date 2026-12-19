//! Parties behind NAT meet through a relay.
//!
//! A reachable node serves a bounded circuit relay; a node behind NAT
//! reserves a slot on it and is dialed through it; the two ends then try a
//! direct hole punch. The relay forwards an encrypted stream and keeps no
//! byte of it.

use std::collections::HashSet;
use std::time::Duration;

use libp2p::{
    futures::StreamExt,
    multiaddr::Protocol,
    noise, ping, relay,
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp, yamux, Multiaddr, PeerId, Swarm, SwarmBuilder,
};

use crate::network::node::{
    relay_circuit_addr, relay_service_config, wants_relay_reservation, MAX_RELAY_RESERVATIONS,
    RELAY_HOP_PROTOCOL,
};

#[derive(NetworkBehaviour)]
struct RelayServer {
    relay: relay::Behaviour,
    ping: ping::Behaviour,
}

#[derive(NetworkBehaviour)]
struct RelayedPeer {
    relay_client: relay::client::Behaviour,
    ping: ping::Behaviour,
}

fn server() -> Swarm<RelayServer> {
    let swarm = SwarmBuilder::with_new_identity().with_tokio().with_tcp(
        tcp::Config::default(),
        noise::Config::new,
        yamux::Config::default,
    );
    let Ok(swarm) = swarm else {
        panic!("tcp transport");
    };
    let Ok(swarm) = swarm.with_behaviour(|key| RelayServer {
        relay: relay::Behaviour::new(key.public().to_peer_id(), relay_service_config()),
        ping: ping::Behaviour::new(ping::Config::new().with_interval(Duration::from_millis(200))),
    });
    swarm
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(30)))
        .build()
}

fn relayed() -> Swarm<RelayedPeer> {
    let swarm = SwarmBuilder::with_new_identity().with_tokio().with_tcp(
        tcp::Config::default(),
        noise::Config::new,
        yamux::Config::default,
    );
    let Ok(swarm) = swarm else {
        panic!("tcp transport");
    };
    let Ok(swarm) = swarm.with_relay_client(noise::Config::new, yamux::Config::default) else {
        panic!("relay client transport");
    };
    let Ok(swarm) = swarm.with_behaviour(|_key, relay_client| RelayedPeer {
        relay_client,
        ping: ping::Behaviour::new(ping::Config::new().with_interval(Duration::from_millis(200))),
    });
    swarm
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(30)))
        .build()
}

/// The relay limits are the ones this module promises: a circuit lasts ten
/// minutes at most and carries 64 MiB at most, and one peer holds at most
/// four reservations and four circuits.
#[test]
fn a_relay_serves_bounded_circuits() {
    let config = relay_service_config();
    assert_eq!(config.max_circuit_duration, Duration::from_secs(600));
    assert_eq!(config.max_circuit_bytes, 64 * 1024 * 1024);
    assert_eq!(config.max_reservations_per_peer, 4);
    assert_eq!(config.max_circuits_per_peer, 4);
    assert!(config.max_reservations <= 128 && config.max_circuits <= 32);
}

/// A node asks for a reservation only when it is behind NAT, the peer
/// serves the hop protocol, and it holds fewer than the cap.
#[test]
fn a_node_behind_nat_reserves_on_a_hop_relay() {
    let relay = PeerId::random();
    let mut held = HashSet::new();
    assert!(wants_relay_reservation(true, true, &held, &relay));
    assert!(
        !wants_relay_reservation(false, true, &held, &relay),
        "reachable"
    );
    assert!(
        !wants_relay_reservation(true, false, &held, &relay),
        "no hop"
    );
    held.insert(relay);
    assert!(
        !wants_relay_reservation(true, true, &held, &relay),
        "already held"
    );
    while held.len() < MAX_RELAY_RESERVATIONS {
        held.insert(PeerId::random());
    }
    assert!(
        !wants_relay_reservation(true, true, &held, &PeerId::random()),
        "cap"
    );
    assert_eq!(RELAY_HOP_PROTOCOL, "/libp2p/circuit/relay/0.2.0/hop");
    let addr: Multiaddr = "/ip4/203.0.113.7/tcp/4001"
        .parse()
        .unwrap_or_else(|_| Multiaddr::empty());
    let circuit = relay_circuit_addr(&addr, relay);
    let mut parts = circuit.iter();
    assert!(matches!(parts.next(), Some(Protocol::Ip4(_))));
    assert!(matches!(parts.next(), Some(Protocol::Tcp(4001))));
    assert!(matches!(parts.next(), Some(Protocol::P2p(p)) if p == relay));
    assert!(matches!(parts.next(), Some(Protocol::P2pCircuit)));
}

/// Two nodes that listen on no reachable address meet through a relay: the
/// listener reserves a slot, the dialer reaches it only through the circuit
/// address, and a ping round-trips over the relayed, encrypted connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_unreachable_nodes_meet_through_a_relay() {
    meet_through_a_relay().await;
}

/// Run a relay and two nodes with no reachable listen address, and require
/// the second to reach the first through the relay alone.
pub(crate) async fn meet_through_a_relay() {
    let mut relay_node = server();
    let relay_id = *relay_node.local_peer_id();
    let listen: Multiaddr = "/ip4/127.0.0.1/tcp/0"
        .parse()
        .unwrap_or_else(|_| Multiaddr::empty());
    assert!(relay_node.listen_on(listen).is_ok());
    let relay_addr = loop {
        if let SwarmEvent::NewListenAddr { address, .. } = relay_node.select_next_some().await {
            break address;
        }
    };
    tokio::spawn(async move {
        loop {
            relay_node.select_next_some().await;
        }
    });

    // The listener has no listen address of its own: only the circuit.
    let mut listener = relayed();
    let listener_id = *listener.local_peer_id();
    let circuit = relay_circuit_addr(&relay_addr, relay_id);
    assert!(listener.listen_on(circuit.clone()).is_ok());
    let reserved = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let SwarmEvent::Behaviour(RelayedPeerEvent::RelayClient(
                relay::client::Event::ReservationReqAccepted { relay_peer_id, .. },
            )) = listener.select_next_some().await
            {
                break relay_peer_id;
            }
        }
    })
    .await;
    assert_eq!(
        reserved.ok(),
        Some(relay_id),
        "the relay accepted the reservation"
    );
    let (pinged_tx, mut pinged_rx) = tokio::sync::mpsc::channel::<PeerId>(4);
    tokio::spawn(async move {
        loop {
            if let SwarmEvent::Behaviour(RelayedPeerEvent::Ping(ping::Event {
                peer,
                result: Ok(_),
                ..
            })) = listener.select_next_some().await
            {
                let _ = pinged_tx.send(peer).await;
            }
        }
    });

    let mut dialer = relayed();
    let through = circuit.with(Protocol::P2p(listener_id));
    assert!(dialer.dial(through).is_ok());
    let met = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let SwarmEvent::Behaviour(RelayedPeerEvent::Ping(ping::Event {
                peer,
                result: Ok(_),
                ..
            })) = dialer.select_next_some().await
            {
                if peer == listener_id {
                    break peer;
                }
            }
        }
    })
    .await;
    assert_eq!(
        met.ok(),
        Some(listener_id),
        "the dialer reached the listener through the relay"
    );
    let back = tokio::time::timeout(Duration::from_secs(20), pinged_rx.recv()).await;
    assert!(
        back.ok().flatten().is_some(),
        "the listener saw the dialer over the circuit"
    );
}

/// Parties behind NAT can meet on testnet: libp2p carries relay, hole
/// punching and a reachability probe, the node runs all three, a Garden
/// serves the relay by default, and the gates above hold.
#[test]
fn party_relay_is_open_on_testnet() {
    let manifest = include_str!("../../Cargo.toml");
    let libp2p = manifest
        .split("libp2p = {")
        .nth(1)
        .and_then(|rest| rest.split(']').next())
        .unwrap_or_default();
    for feature in ["\"relay\"", "\"dcutr\"", "\"autonat\""] {
        assert!(libp2p.contains(feature), "libp2p lacks {feature}");
    }
    let node = include_str!("../network/node.rs");
    for needle in [
        "relay_client: relay::client::Behaviour",
        "relay: RelayToggle<relay::Behaviour>",
        "dcutr: dcutr::Behaviour",
        "autonat: autonat::Behaviour",
        ".with_relay_client(",
    ] {
        assert!(node.contains(needle), "node.rs lacks {needle}");
    }
    let entry = include_str!("../node_entry.rs");
    assert!(entry.contains("set_relay_service("));
}
