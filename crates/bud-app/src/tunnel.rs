//! IP between the devices of a circle.
//!
//! Every device has one inner address, made from the circle and its number
//! there, and keeps it for as long as it is a member. The far end is a
//! device of the circle or nothing: there is no way out to the internet, no
//! broadcast and no other network behind a device.

use bud_call::talk::CallSecret;
use bud_call::tunnel::End;
use bud_call::wire::Unit;
use bud_call::CallError;
use bud_circle::circle::Circle;
use bud_core::hash::hash_fields_bytes as h;
use bud_core::sealed_volume::Hash;
use std::collections::BTreeMap;
use std::net::Ipv6Addr;

/// What the system is told a packet may have.
///
/// WIRING: the size the phone app sets on the interface it opens for
/// `Tunnel`.
pub const MTU: usize = 1_280;
const HEAD: usize = 40;

/// Why a packet stayed where it was.
///
/// Convenience: the refusal of `Tunnel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TunnelError {
    /// No IPv6 packet, or one whose length is not its own.
    #[error("not a whole IPv6 packet")]
    Shape,
    /// It names an address that is no device of the circle, or not the
    /// sender's own.
    #[error("the address is no device of the circle")]
    Address,
    /// This device is in no circle.
    #[error("this device is in no circle")]
    Out,
    /// It did not open.
    #[error(transparent)]
    Seal(#[from] CallError),
}

/// The address of `device` in `circle`: `fd`, 56 bits of the circle and 64
/// of the device.
#[must_use]
pub fn address(circle: &Hash, device: u32) -> Ipv6Addr {
    let [a, b, c, d, e, f, g, ..] = h(&[b"BDLM_TUNNEL_NET_V1", circle]);
    let [i0, i1, i2, i3, i4, i5, i6, i7, ..] =
        h(&[b"BDLM_TUNNEL_HOST_V1", circle, &device.to_le_bytes()]);
    Ipv6Addr::from([0xfd, a, b, c, d, e, f, g, i0, i1, i2, i3, i4, i5, i6, i7])
}

/// The two addresses of a packet.
fn ends(packet: &[u8]) -> Result<(Ipv6Addr, Ipv6Addr), TunnelError> {
    let (head, body) = packet
        .split_first_chunk::<HEAD>()
        .ok_or(TunnelError::Shape)?;
    let [first, _, _, _, l0, l1, _, _, rest @ ..] = head;
    if first >> 4 != 6 || usize::from(u16::from_be_bytes([*l0, *l1])) != body.len() {
        return Err(TunnelError::Shape);
    }
    let (from, to) = rest.split_first_chunk::<16>().ok_or(TunnelError::Shape)?;
    let to: [u8; 16] = to.try_into().map_err(|_| TunnelError::Shape)?;
    Ok((Ipv6Addr::from(*from), Ipv6Addr::from(to)))
}

/// This device's end of the tunnel.
///
/// WIRING: a phone app runs it between its system's tunnel interface and the
/// packets of `crates/bud-call/src/tunnel.rs`; the command line opens none.
pub struct Tunnel {
    me: Ipv6Addr,
    peers: BTreeMap<Ipv6Addr, u16>,
    end: End,
}

impl Tunnel {
    /// The tunnel of `circle` in its present epoch. When its members change
    /// it is made again: who was taken out has no key and no address in it.
    ///
    /// # Errors
    ///
    /// [`TunnelError::Out`].
    pub fn new(circle: &Circle) -> Result<Self, TunnelError> {
        let key = circle.call_key().ok_or(TunnelError::Out)?;
        let seat = |device: u32| u16::try_from(device).map_err(|_| TunnelError::Out);
        let me = circle.device();
        let mut peers = BTreeMap::new();
        for device in circle.devices().into_iter().filter(|d| *d != me) {
            peers.insert(address(circle.id(), device), seat(device)?);
        }
        Ok(Self {
            me: address(circle.id(), me),
            peers,
            end: End::new(CallSecret::new(&key, b"bud tunnel ip v6"), seat(me)?),
        })
    }

    /// This device's address.
    #[must_use]
    pub const fn address(&self) -> Ipv6Addr {
        self.me
    }

    /// The addresses that can be reached, for the names a system shows.
    pub fn peers(&self) -> impl Iterator<Item = (Ipv6Addr, u16)> + '_ {
        self.peers.iter().map(|(a, s)| (*a, *s))
    }

    /// The room the devices meet in.
    #[must_use]
    pub fn room(&self) -> [u8; 32] {
        self.end.room()
    }

    /// Seals a packet of this device's system: the seat it goes to and the
    /// bytes for the line.
    ///
    /// # Errors
    ///
    /// [`TunnelError`].
    pub fn send(&mut self, packet: &[u8], now_ms: u64) -> Result<(u16, Vec<u8>), TunnelError> {
        let (from, to) = ends(packet)?;
        let seat = *self.peers.get(&to).ok_or(TunnelError::Address)?;
        if from != self.me {
            return Err(TunnelError::Address);
        }
        Ok((seat, self.end.seal(packet, now_ms)?.encode()))
    }

    /// Opens what came from the line: a packet for this device's system.
    ///
    /// # Errors
    ///
    /// [`TunnelError`] for one that says it is from another device than the
    /// one that sealed it, or is for another than this.
    pub fn receive(&mut self, bytes: &[u8], now_ms: u64) -> Result<Vec<u8>, TunnelError> {
        let (seat, packet) = self.end.open(&Unit::decode(bytes)?, now_ms)?;
        let (from, to) = ends(&packet)?;
        if to != self.me || self.peers.get(&from) != Some(&seat) {
            return Err(TunnelError::Address);
        }
        Ok(packet)
    }
}
