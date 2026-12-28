//! Where two parties nobody can dial meet.
//!
//! A Full validator that offers a relay says so in its registration. A party
//! behind NAT keeps a reservation at [`RESERVED`] of the offered relays, and
//! whoever wants to reach it must know which. Nothing is asked for that: the
//! relays are ranked by a hash of the relay and the party, so the reader of
//! the same directory gets the same order and tries the first [`TRIED`].
//!
//! A circuit carries a connection the two ends encrypt between themselves.
//! The relay sees whom it connects and how many bytes pass, and holds none
//! of them; [`server_config`] bounds what one circuit may take.

use libp2p::multiaddr::Protocol;
use libp2p::{relay, Multiaddr, PeerId};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// The relays a party keeps a reservation at.
const RESERVED: usize = 2;

/// The relays tried for a reservation, and for a party that is not
/// connected.
const TRIED: usize = 4;

/// The addresses read from one relay's offer.
const MAX_ADDRS: usize = 8;

/// How long a relay that refused, or went, is left alone.
const REST: Duration = Duration::from_mins(1);

/// The most bytes one circuit carries.
const CIRCUIT_BYTES: u64 = 64 << 20;

/// The longest a circuit stays open.
const CIRCUIT_TIME: Duration = Duration::from_mins(10);

/// The most circuits any relay holds open.
const MAX_CIRCUITS: usize = 64;

/// The tag relays are ranked under.
const RANK_TAG: &[u8] = b"bud/party/relay/v1";

/// One offered relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayPoint {
    peer: PeerId,
    addrs: Vec<Multiaddr>,
}

impl RelayPoint {
    /// The relay of the validator with transport key `key`, at the
    /// addresses it offered. An address that names another peer, or another
    /// relay to come through, is left out. `None` when none is left.
    #[must_use]
    pub fn read(key: &[u8; 32], offered: &[String]) -> Option<Self> {
        let peer = crate::ed25519_key_to_peer_id(key).ok()?;
        let addrs: Vec<Multiaddr> = offered
            .iter()
            .take(MAX_ADDRS)
            .filter_map(|a| plain(a.parse().ok()?, &peer))
            .collect();
        (!addrs.is_empty()).then_some(Self { peer, addrs })
    }

    /// Who it is.
    #[must_use]
    pub const fn peer(&self) -> &PeerId {
        &self.peer
    }

    /// Leave out every address `refused` names.
    #[must_use]
    pub fn without(mut self, refused: impl Fn(&Multiaddr) -> bool) -> Option<Self> {
        self.addrs.retain(|a| !refused(a));
        (!self.addrs.is_empty()).then_some(self)
    }

    /// What a party listens on to be reached through this relay, at its
    /// `n`th address, counted round.
    fn circuit(&self, n: usize) -> Option<Multiaddr> {
        let addr = self.addrs.get(n.checked_rem(self.addrs.len())?)?;
        Some(
            addr.clone()
                .with(Protocol::P2p(self.peer))
                .with(Protocol::P2pCircuit),
        )
    }
}

/// `addr` without its trailing peer, if it goes straight to `peer`.
fn plain(mut addr: Multiaddr, peer: &PeerId) -> Option<Multiaddr> {
    if let Some(Protocol::P2p(named)) = addr.iter().last() {
        if named != *peer {
            return None;
        }
        addr.pop();
    }
    let direct = !addr
        .iter()
        .any(|p| matches!(p, Protocol::P2p(_) | Protocol::P2pCircuit));
    (direct && !addr.is_empty()).then_some(addr)
}

/// `relays` in the order `party` uses them.
fn ranked<'r>(relays: &'r [RelayPoint], party: &PeerId) -> Vec<&'r RelayPoint> {
    let mut order: Vec<([u8; 32], &RelayPoint)> = relays
        .iter()
        .filter(|r| r.peer != *party)
        .map(|r| {
            let mut h = Sha256::new();
            h.update(RANK_TAG);
            for id in [r.peer, *party] {
                let bytes = id.to_bytes();
                h.update((bytes.len() as u64).to_le_bytes());
                h.update(bytes);
            }
            (h.finalize().into(), r)
        })
        .collect();
    order.sort_by_key(|a| a.0);
    order.into_iter().map(|(_, r)| r).collect()
}

/// The reservations a party keeps, and the ways to the other parties.
/// `L` names a listener.
#[derive(Debug)]
pub struct RelayKeeper<L> {
    me: PeerId,
    relays: Vec<RelayPoint>,
    held: Vec<(L, PeerId)>,
    rest: BTreeMap<PeerId, (Instant, usize)>,
}

impl<L: PartialEq> RelayKeeper<L> {
    /// No relay known yet.
    #[must_use]
    pub const fn new(me: PeerId) -> Self {
        Self {
            me,
            relays: Vec::new(),
            held: Vec::new(),
            rest: BTreeMap::new(),
        }
    }

    /// The relays the directory offers now, one for each validator.
    pub fn offer(&mut self, mut relays: Vec<RelayPoint>) {
        relays.sort_by_key(|a| a.peer);
        relays.dedup_by(|a, b| a.peer == b.peer);
        self.rest
            .retain(|p, _| relays.binary_search_by(|r| r.peer.cmp(p)).is_ok());
        self.relays = relays;
    }

    /// What to listen on now to have [`RESERVED`] reservations: each relay
    /// with the address through it.
    #[must_use]
    pub fn wanted(&self, now: Instant) -> Vec<(PeerId, Multiaddr)> {
        let missing = RESERVED.saturating_sub(self.held.len());
        ranked(&self.relays, &self.me)
            .into_iter()
            .take(TRIED)
            .filter(|r| !self.held.iter().any(|(_, p)| *p == r.peer))
            .filter_map(|r| {
                let failed = match self.rest.get(&r.peer) {
                    Some((until, _)) if now < *until => return None,
                    Some((_, failed)) => *failed,
                    None => 0,
                };
                Some((r.peer, r.circuit(failed)?))
            })
            .take(missing)
            .collect()
    }

    /// `listener` listens through `relay`.
    pub fn listening(&mut self, listener: L, relay: PeerId) {
        self.held.push((listener, relay));
    }

    /// `relay` could not be listened through; its next address is tried
    /// after a rest.
    pub fn refused(&mut self, relay: PeerId, now: Instant) {
        let failed = self.rest.get(&relay).map_or(0, |(_, n)| *n);
        self.rest
            .insert(relay, (now + REST, failed.wrapping_add(1)));
    }

    /// A listener ended: whether it was a reservation.
    pub fn closed(&mut self, listener: &L, now: Instant) -> bool {
        let Some(at) = self.held.iter().position(|(l, _)| l == listener) else {
            return false;
        };
        let (_, relay) = self.held.swap_remove(at);
        self.refused(relay, now);
        true
    }

    /// The relays this party is reached through.
    pub fn reserved(&self) -> impl Iterator<Item = &PeerId> {
        self.held.iter().map(|(_, p)| p)
    }

    /// The addresses `party` may be reached at through a relay, the likeliest
    /// first.
    #[must_use]
    pub fn ways_to(&self, party: &PeerId) -> Vec<Multiaddr> {
        ranked(&self.relays, party)
            .into_iter()
            .take(TRIED)
            .filter(|r| r.peer != self.me)
            .filter_map(|r| Some(r.circuit(0)?.with(Protocol::P2p(*party))))
            .collect()
    }
}

/// The bounds of a relay that gives `capacity_kbps` kilobits a second: as
/// many circuits as the rate carries when each takes all it may, and at most
/// `max_reservations` parties waiting.
#[must_use]
pub fn server_config(capacity_kbps: u64, max_reservations: usize) -> relay::Config {
    let one_kbps = CIRCUIT_BYTES * 8 / 1_000 / CIRCUIT_TIME.as_secs();
    let circuits = usize::try_from(capacity_kbps / one_kbps).unwrap_or(MAX_CIRCUITS);
    relay::Config {
        max_reservations,
        max_circuits: circuits.clamp(1, MAX_CIRCUITS),
        max_circuit_duration: CIRCUIT_TIME,
        max_circuit_bytes: CIRCUIT_BYTES,
        ..relay::Config::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::identity::Keypair;

    fn key(i: u8) -> ([u8; 32], PeerId) {
        let kp = Keypair::ed25519_from_bytes([i; 32]).unwrap();
        let public = kp.public().try_into_ed25519().unwrap().to_bytes();
        (public, kp.public().to_peer_id())
    }

    fn relay(i: u8) -> RelayPoint {
        let offered = [
            format!("/ip4/10.0.0.{i}/tcp/4001"),
            format!("/ip4/10.0.0.{i}/udp/4001/quic-v1/p2p/{}", key(i).1),
        ];
        RelayPoint::read(&key(i).0, &offered).unwrap()
    }

    #[test]
    fn an_offer_names_its_own_relay_and_goes_straight_to_it() {
        assert_eq!(relay(1).addrs.len(), 2);
        let (public, me) = key(1);
        let other = key(2).1;
        for bad in [
            "not an address".to_owned(),
            format!("/p2p/{me}"),
            format!("/ip4/10.0.0.1/tcp/1/p2p/{other}"),
            format!("/ip4/10.0.0.1/tcp/1/p2p/{other}/p2p-circuit"),
            format!("/ip4/10.0.0.1/tcp/1/p2p/{other}/p2p-circuit/p2p/{me}"),
        ] {
            assert_eq!(
                RelayPoint::read(&public, std::slice::from_ref(&bad)),
                None,
                "{bad}"
            );
        }
        assert_eq!(relay(1).without(|_| true), None);
    }

    #[test]
    fn a_party_is_looked_for_where_it_waits() {
        let relays: Vec<RelayPoint> = (1..=20).map(relay).collect();
        let (a, b) = (key(100).1, key(101).1);
        let mut waits = RelayKeeper::<u32>::new(b);
        waits.offer(relays.iter().rev().cloned().collect());
        let mut asks = RelayKeeper::<u32>::new(a);
        asks.offer(relays);
        let now = Instant::now();
        let wanted = waits.wanted(now);
        assert_eq!(wanted.len(), RESERVED);
        let ways = asks.ways_to(&b);
        assert_eq!(ways.len(), TRIED);
        for (i, (relay, at)) in wanted.into_iter().enumerate() {
            assert_eq!(at.with(Protocol::P2p(b)), ways[i]);
            waits.listening(i as u32, relay);
        }
        assert!(waits.wanted(now).is_empty());

        // A relay that goes is replaced by the next one of the four, and is
        // tried at its next address once it has rested.
        let gone = *waits.reserved().next().unwrap();
        assert!(waits.closed(&0, now));
        assert!(!waits.closed(&0, now));
        let next = waits.wanted(now);
        assert_eq!(next.len(), 1);
        assert_ne!(next[0].0, gone);
        assert!(ways.contains(&next[0].1.clone().with(Protocol::P2p(b))));
        let later = waits.wanted(now + REST);
        assert_eq!(later[0].0, gone);
        assert!(!ways.contains(&later[0].1.clone().with(Protocol::P2p(b))));
    }

    #[test]
    fn a_relay_gives_no_more_than_it_offered() {
        for (kbps, circuits) in [(1, 1), (8_000, 8), (1_000_000, MAX_CIRCUITS)] {
            let config = server_config(kbps, 16);
            assert_eq!(config.max_circuits, circuits);
            assert_eq!(config.max_reservations, 16);
            assert_eq!(config.max_circuit_bytes, CIRCUIT_BYTES);
        }
    }
}
