//! What one client may hold of a listener, and for how long.
//!
//! A listener has a fixed number of connections. The accept loop counts them
//! by socket address, and behind a TLS proxy every client has the same one:
//! the proxy's. A client that never finishes a request body, never reads its
//! answer or keeps idle WebSockets open then costs the proxy nothing and takes
//! the listener from everybody else. Two rules close that:
//!
//! * a client, by the address the rate limit uses, holds at most
//!   [`MAX_HELD_BY_CLIENT`] requests and WebSockets at once
//!   ([`HttpConnection::begin`]);
//! * every stage of an HTTP exchange has an end ([`Deadline`], and
//!   [`CALL_LIMIT`] for the body and the call).

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::time::{Instant, Sleep};

/// Requests and WebSockets one client address (an IPv6 `/64`) holds at once.
const MAX_HELD_BY_CLIENT: usize = 32;
/// The same for one IPv6 site, a `/48`, which holds 65,536 such prefixes.
const MAX_HELD_BY_SITE: usize = 4 * MAX_HELD_BY_CLIENT;
/// A connection between two requests. Longer than the two minutes a Go proxy
/// such as Caddy keeps an idle upstream connection, so the proxy closes first.
const IDLE_LIMIT: Duration = Duration::from_secs(150);
/// From the first byte of a request to the end of its headers.
const HEAD_LIMIT: Duration = Duration::from_secs(30);
/// From the headers to the answer: the body and the call.
pub(super) const CALL_LIMIT: Duration = Duration::from_secs(60);
/// From the answer to its last byte.
const RESPONSE_LIMIT: Duration = Duration::from_secs(60);

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How many holds each client has on one listener.
#[derive(Debug, Default)]
pub(super) struct Clients(Mutex<HashMap<IpAddr, usize>>);

/// One of a client's holds, until it is dropped.
#[derive(Debug)]
struct Hold {
    clients: Arc<Clients>,
    client: IpAddr,
}

impl Hold {
    fn take(clients: &Arc<Clients>, client: IpAddr, most: usize) -> Option<Self> {
        let mut held = locked(&clients.0);
        let count = held.entry(client).or_default();
        if *count >= most {
            return None;
        }
        *count += 1;
        drop(held);
        Some(Self {
            clients: clients.clone(),
            client,
        })
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        let mut held = locked(&self.clients.0);
        if let Some(count) = held.get_mut(&self.client) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                held.remove(&self.client);
            }
        }
    }
}

/// One accepted connection: its requests under way, and what its clients
/// hold through it.
#[derive(Debug)]
pub(super) struct HttpConnection {
    clients: Arc<Clients>,
    calls: Mutex<Calls>,
}

#[derive(Debug)]
struct Calls {
    under_way: usize,
    last_end: Instant,
    holds: Vec<Hold>,
}

/// A request between its headers and its answer.
#[derive(Debug)]
pub(super) struct Call(Arc<HttpConnection>);

impl Drop for Call {
    fn drop(&mut self) {
        let mut calls = locked(&self.0.calls);
        calls.under_way = calls.under_way.saturating_sub(1);
        calls.last_end = Instant::now();
    }
}

impl HttpConnection {
    pub(super) fn new(clients: Arc<Clients>) -> Arc<Self> {
        Arc::new(Self {
            clients,
            calls: Mutex::new(Calls {
                under_way: 0,
                last_end: Instant::now(),
                holds: Vec::new(),
            }),
        })
    }

    /// Begin a request of `client`. `None` when the client holds all it may.
    /// The hold outlasts the call: it ends when the answer is written out,
    /// and that of a WebSocket with its connection.
    ///
    /// A loopback address is the operator's own program, or a proxy that
    /// names no client.
    pub(super) fn begin(self: &Arc<Self>, client: Option<IpAddr>) -> Option<Call> {
        let mut holds = Vec::new();
        if let Some(ip) = client {
            let client = super::rate_limit_bucket_key(ip);
            let site = super::site_bucket_key(ip);
            if !client.is_loopback() {
                holds.push(Hold::take(&self.clients, client, MAX_HELD_BY_CLIENT)?);
                if site != client {
                    holds.push(Hold::take(&self.clients, site, MAX_HELD_BY_SITE)?);
                }
            }
        }
        let mut calls = locked(&self.calls);
        calls.under_way += 1;
        calls.holds.append(&mut holds);
        drop(calls);
        Some(Call(self.clone()))
    }

    /// When the last call ended; `None` while one is under way.
    fn rests_since(&self) -> Option<Instant> {
        let calls = locked(&self.calls);
        (calls.under_way == 0).then_some(calls.last_end)
    }

    fn release(&self) {
        let holds = std::mem::take(&mut locked(&self.calls).holds);
        drop(holds);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Idle,
    Head,
    Response,
}

/// The time a connection has for the stage it is in, as its bytes show it. A
/// call under way has [`CALL_LIMIT`] instead.
#[derive(Debug)]
pub(super) struct Deadline {
    connection: Arc<HttpConnection>,
    stage: Stage,
    since: Instant,
    alarm: Pin<Box<Sleep>>,
}

impl Deadline {
    /// A fresh connection owes its first request at once.
    pub(super) fn new(connection: Arc<HttpConnection>) -> Self {
        Self {
            connection,
            stage: Stage::Head,
            since: Instant::now(),
            alarm: Box::pin(tokio::time::sleep(HEAD_LIMIT)),
        }
    }

    fn enter(&mut self, stage: Stage) {
        self.stage = stage;
        self.since = Instant::now();
    }

    /// Bytes came in.
    pub(super) fn read(&mut self) {
        if self.stage == Stage::Idle {
            self.enter(Stage::Head);
        }
    }

    /// Bytes are to go out.
    pub(super) fn writes(&mut self) {
        if self.stage != Stage::Response {
            self.enter(Stage::Response);
        }
    }

    /// Every byte is out.
    pub(super) fn wrote(&mut self) {
        if self.stage == Stage::Response && self.connection.rests_since().is_some() {
            self.connection.release();
            self.enter(Stage::Idle);
        }
    }

    /// Ready once the stage took longer than it may; until then the task is
    /// woken when it will have.
    pub(super) fn poll_over(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Error> {
        let Some(last_end) = self.connection.rests_since() else {
            return Poll::Pending;
        };
        let (since, limit) = match self.stage {
            Stage::Idle => (self.since, IDLE_LIMIT),
            Stage::Head => (self.since, HEAD_LIMIT),
            Stage::Response => (self.since.max(last_end), RESPONSE_LIMIT),
        };
        self.alarm.as_mut().reset(since + limit);
        self.alarm
            .as_mut()
            .poll(cx)
            .map(|()| std::io::Error::from(std::io::ErrorKind::TimedOut))
    }
}

impl Drop for Deadline {
    fn drop(&mut self) {
        self.connection.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLIENT: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 7));

    fn held(clients: &Arc<Clients>) -> usize {
        locked(&clients.0).get(&CLIENT).copied().unwrap_or(0)
    }

    #[tokio::test]
    async fn a_client_holds_no_more_than_its_share_whatever_the_connection() {
        let clients = Arc::new(Clients::default());
        let mut open = Vec::new();
        for _ in 0..MAX_HELD_BY_CLIENT {
            let connection = HttpConnection::new(clients.clone());
            let deadline = Deadline::new(connection.clone());
            drop(connection.begin(Some(CLIENT)).expect("within its share"));
            open.push((connection, deadline));
        }
        let another = HttpConnection::new(clients.clone());
        assert!(another.begin(Some(CLIENT)).is_none(), "one too many");
        let neighbour = "203.0.113.8".parse().ok();
        assert!(another.begin(neighbour).is_some());
        let local = "127.0.0.1".parse().ok();
        assert!(another.begin(local).is_some());

        // The answer is out: the hold ends, the connection stays.
        let (_, deadline) = &mut open[0];
        deadline.writes();
        deadline.wrote();
        assert_eq!(held(&clients), MAX_HELD_BY_CLIENT - 1);
        assert!(another.begin(Some(CLIENT)).is_some());
        // A connection takes its holds with it.
        open.clear();
        assert_eq!(held(&clients), 1, "the one of `another`");
    }

    /// A `/48` holds 65,536 client prefixes. Each has its share, and all of
    /// them together have one more.
    #[tokio::test]
    async fn one_ipv6_site_holds_no_more_than_its_share() {
        let clients = Arc::new(Clients::default());
        let connection = HttpConnection::new(clients.clone());
        let served = (0..1_000u16)
            .filter(|subnet| {
                let ip = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0xcafe, *subnet, 0, 0, 0, 1);
                connection.begin(Some(IpAddr::V6(ip))).is_some()
            })
            .count();
        assert_eq!(served, MAX_HELD_BY_SITE);
        let elsewhere = "2001:db8:beef::1".parse().ok();
        assert!(connection.begin(elsewhere).is_some());
        connection.release();
        assert!(
            locked(&clients.0).is_empty(),
            "a refusal leaves nothing held"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn every_stage_has_an_end_and_a_call_has_its_own() {
        let connection = HttpConnection::new(Arc::new(Clients::default()));
        let mut deadline = Deadline::new(connection.clone());
        let over = |deadline: &mut Deadline| {
            let mut cx = Context::from_waker(std::task::Waker::noop());
            deadline.poll_over(&mut cx).is_ready()
        };
        let sleeps = |limit: Duration| tokio::time::sleep(limit);
        let moment = Duration::from_millis(5);

        sleeps(HEAD_LIMIT - moment).await;
        // More bytes of the same headers buy no time.
        deadline.read();
        assert!(!over(&mut deadline));
        sleeps(moment * 2).await;
        assert!(over(&mut deadline), "headers that never end");

        let call = connection.begin(None).expect("a call");
        sleeps(CALL_LIMIT).await;
        assert!(!over(&mut deadline), "a call under way is not the stream's");
        drop(call);
        deadline.writes();
        sleeps(RESPONSE_LIMIT - moment).await;
        assert!(!over(&mut deadline));
        sleeps(moment * 2).await;
        assert!(over(&mut deadline), "an answer nobody reads");

        deadline.wrote();
        sleeps(IDLE_LIMIT - moment).await;
        assert!(!over(&mut deadline));
        sleeps(moment * 2).await;
        assert!(over(&mut deadline), "nothing more to ask");
    }
}
