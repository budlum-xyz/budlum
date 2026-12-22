//! The links between the nodes of a `--network` rehearsal, as something the
//! rehearsal can cut.
//!
//! On one machine every node reaches every other one, and the testnet profile
//! refuses loopback advertisements, so a node knows exactly the peer
//! addresses it is given. Each node is given its own forwarding port per seat
//! instead of the seat's own port. A split drops the forwarded connections
//! between its two sides and refuses new ones; healing it lets the nodes dial
//! again, as they would after a real outage.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use super::LOCAL_P2P_BASE;

/// The forwarding port of dialer `d` towards seat `s` is this plus
/// `16 * d + s`.
const LINK_PORT_BASE: u16 = 26000;
const PORTS_PER_DIALER: usize = 16;

/// The places (seats from 1, then the full nodes) cut off from the rest, and
/// the connections that are open.
#[derive(Default)]
struct State {
    apart: BTreeSet<usize>,
    open: Vec<(usize, usize, TcpStream)>,
}

impl State {
    fn is_cut(&self, dialer: usize, seat: usize) -> bool {
        self.apart.contains(&dialer) != self.apart.contains(&seat)
    }
}

/// Every link of the stack.
pub(super) struct Links {
    state: Arc<Mutex<State>>,
}

/// The forwarding port of `dialer` towards `seat`.
fn link_port(dialer: usize, seat: usize) -> Option<u16> {
    dialer
        .checked_mul(PORTS_PER_DIALER)
        .and_then(|row| row.checked_add(seat))
        .and_then(|at| u16::try_from(at).ok())
        .and_then(|at| LINK_PORT_BASE.checked_add(at))
}

/// Forward `from` into `to` until either side ends, then end both.
fn pump(mut from: TcpStream, mut to: TcpStream) {
    let mut buffer = vec![0u8; 64 * 1024];
    while let Ok(read) = from.read(&mut buffer) {
        let Some(chunk) = buffer.get(..read).filter(|chunk| !chunk.is_empty()) else {
            break;
        };
        if to.write_all(chunk).is_err() {
            break;
        }
    }
    let _ = from.shutdown(Shutdown::Both);
    let _ = to.shutdown(Shutdown::Both);
}

/// Carry one accepted connection to `seat`, unless the link is cut.
fn carry(state: &Mutex<State>, dialer: usize, seat: usize, inbound: TcpStream) {
    let Ok(port) = u16::try_from(seat).map(|seat| LOCAL_P2P_BASE + seat) else {
        return;
    };
    if state
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .is_cut(dialer, seat)
    {
        return;
    }
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let Ok(outbound) = TcpStream::connect_timeout(&target, Duration::from_secs(5)) else {
        return;
    };
    let _ = inbound.set_nodelay(true);
    let _ = outbound.set_nodelay(true);
    let (Ok(inbound_copy), Ok(outbound_copy), Ok(handle)) = (
        inbound.try_clone(),
        outbound.try_clone(),
        inbound.try_clone(),
    ) else {
        return;
    };
    {
        let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
        // A connection that has ended has no peer address any more.
        state
            .open
            .retain(|(_, _, stream)| stream.peer_addr().is_ok());
        if state.is_cut(dialer, seat) {
            return;
        }
        state.open.push((dialer, seat, handle));
    }
    std::thread::spawn(move || pump(inbound, outbound_copy));
    std::thread::spawn(move || pump(outbound, inbound_copy));
}

impl Links {
    /// Listen for `dialers` nodes towards `seats` seats.
    pub(super) fn open(dialers: usize, seats: usize) -> Result<Self, String> {
        let state = Arc::new(Mutex::new(State::default()));
        for dialer in 1..=dialers {
            for seat in 1..=seats {
                if dialer == seat {
                    continue;
                }
                let port = link_port(dialer, seat).ok_or("the link ports ran out")?;
                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
                    .map_err(|e| format!("cannot listen on link port {port}: {e}"))?;
                let state = Arc::clone(&state);
                std::thread::spawn(move || {
                    for inbound in listener.incoming().flatten() {
                        carry(&state, dialer, seat, inbound);
                    }
                });
            }
        }
        Ok(Self { state })
    }

    /// `bootnodes` (seat order) as the node at place `dialer` dials them.
    pub(super) fn bootnodes(&self, dialer: usize, bootnodes: &[String]) -> Vec<String> {
        bootnodes
            .iter()
            .zip(1..)
            .map(|(boot, seat)| {
                let direct = format!("/tcp/{}/", usize::from(LOCAL_P2P_BASE) + seat);
                link_port(dialer, seat)
                    .filter(|_| dialer != seat)
                    .map_or_else(
                        || boot.clone(),
                        |port| boot.replace(&direct, &format!("/tcp/{port}/")),
                    )
            })
            .collect()
    }

    /// Cut every link between the places in `apart` and the others.
    pub(super) fn split(&self, apart: &[usize]) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.apart = apart.iter().copied().collect();
        let State { apart, open } = &mut *state;
        open.retain(|(dialer, seat, stream)| {
            let cut = apart.contains(dialer) != apart.contains(seat);
            if cut {
                let _ = stream.shutdown(Shutdown::Both);
            }
            !cut
        });
    }

    /// Let every node reach every other one again.
    pub(super) fn heal(&self) {
        self.split(&[]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_split_ends_the_links_across_it_and_no_other() {
        // Seat 77 is a listener of this test: its P2P port is free.
        const SEAT: usize = 77;
        let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, LOCAL_P2P_BASE + 77)).expect("binds");
        std::thread::spawn(move || {
            for stream in echo.incoming().flatten() {
                std::thread::spawn(move || {
                    let copy = stream.try_clone().expect("clones");
                    pump(stream, copy);
                });
            }
        });
        let links = Links {
            state: Arc::new(Mutex::new(State::default())),
        };
        let front = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("binds");
        let port = front.local_addr().expect("bound").port();
        let state = Arc::clone(&links.state);
        std::thread::spawn(move || {
            for inbound in front.incoming().flatten() {
                carry(&state, 1, SEAT, inbound);
            }
        });
        let dial = || {
            let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connects");
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("sets");
            stream
        };
        let answers = |stream: &mut TcpStream| {
            let mut byte = [0u8; 1];
            stream.write_all(b"x").is_ok() && stream.read_exact(&mut byte).is_ok()
        };
        let mut first = dial();
        assert!(answers(&mut first));
        links.split(&[2]);
        assert!(answers(&mut first), "both ends are on one side");
        links.split(&[1]);
        assert!(!answers(&mut first), "the split ended the connection");
        assert!(!answers(&mut dial()), "and refuses a new one");
        links.heal();
        assert!(answers(&mut dial()));
    }

    #[test]
    fn a_dialer_is_given_its_own_port_towards_each_seat() {
        let links = Links {
            state: Arc::new(Mutex::new(State::default())),
        };
        let boots: Vec<String> = (1..=3)
            .map(|seat| {
                format!(
                    "/ip4/127.0.0.1/tcp/{}/p2p/peer{seat}",
                    LOCAL_P2P_BASE + seat
                )
            })
            .collect();
        assert_eq!(
            links.bootnodes(2, &boots),
            [
                "/ip4/127.0.0.1/tcp/26033/p2p/peer1",
                "/ip4/127.0.0.1/tcp/25002/p2p/peer2",
                "/ip4/127.0.0.1/tcp/26035/p2p/peer3",
            ]
        );
    }
}
