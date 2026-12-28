//! What the public listener and the pool stand, as a step of
//! `testnet_rehearsal_doors.rs`.
//!
//! Three things a stranger can do to a public node without a key: send it
//! requests that are none, leave requests unfinished, and fill the pool with
//! payments that outbid everybody. The transactions of the flood are signed by
//! `bud` like any other, against a desk that keeps them back ([`Desk`]), so
//! that all of them arrive at once and from many addresses.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::doors::{note, Signer, World};
use super::network::{field, tries};
use super::{
    call, machine, nonce, quantity, signed_tx_hash, tip, wait_for, wallet, CHAIN_ID, RPC_PORT,
};
use crate::json::{self, Value};
use crate::rpc;

/// What the three attacks leave behind: a node that answers, a chain that
/// goes on, and the payments of others in its blocks.
pub(super) fn withstood(world: &mut World<'_, '_>) -> Result<String, String> {
    let before = resident();
    let rubbish = rubbish()?;
    let unfinished = unfinished()?;
    let flood = flood(world)?;
    let (_, stack) = world.stack()?;
    no_panic(&stack.work_dir.join("logs"))?;
    Ok(format!(
        "{rubbish}; {unfinished}; {flood}; the node takes {} MiB, {} MiB before",
        resident(),
        before
    ))
}

/// Resident memory of the public node, in MiB.
fn resident() -> u64 {
    machine::node_memory()
        .into_iter()
        .find(|(name, _, _)| name == "rpc")
        .map_or(0, |(_, rss, _)| rss / 1024)
}

/// No program of the run wrote a panic to its log.
fn no_panic(logs: &Path) -> Result<(), String> {
    let entries = fs::read_dir(logs).map_err(|e| format!("cannot read {}: {e}", logs.display()))?;
    for path in entries.filter_map(|entry| Some(entry.ok()?.path())) {
        let text = fs::read(&path).unwrap_or_default();
        if let Some(line) = String::from_utf8_lossy(&text)
            .lines()
            .find(|line| line.contains("panicked at"))
        {
            return Err(format!("{}: {line}", path.display()));
        }
    }
    Ok(())
}

/// An address of the documentation range (RFC 5737): a client of the proxy
/// the node trusts.
fn stranger(number: u64) -> String {
    format!("198.51.100.{}", 1 + number % 250)
}

/// An HTTP request of `client` with `headers` and `body`.
fn message(client: &str, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut message = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1:{RPC_PORT}\r\nConnection: close\r\n\
         X-Forwarded-For: {client}\r\n{headers}\r\n"
    )
    .into_bytes();
    message.extend_from_slice(body);
    message
}

/// A JSON-RPC request of `client` that holds `body`.
fn post(client: &str, body: &[u8]) -> Vec<u8> {
    let headers = format!(
        "Content-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    message(client, &headers, body)
}

fn request_of(method: &str, params: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#)
}

/// Requests nobody means, by what is wrong with them.
fn rubbish_table() -> Vec<(&'static str, Vec<u8>)> {
    let client = stranger(0);
    let body = |body: &[u8]| post(&client, body);
    let call = |method: &str, params: &str| body(request_of(method, params).as_bytes());
    let status = request_of("bud_getStatus", "[]");
    let batch = format!("[{}]", vec![status.as_str(); 101].join(","));
    let nested = |depth: usize| [vec![b'['; depth], vec![b']'; depth]].concat();
    vec![
        ("an empty body", body(b"")),
        ("half an object", body(b"{")),
        ("an empty batch", body(b"[]")),
        ("a batch over the limit", body(batch.as_bytes())),
        ("200,000 brackets", body(&nested(100_000))),
        ("text that is no UTF-8", body(&[0xff, 0xfe, 0x00, 0xc3, 0x28])),
        ("a method that is a number", body(br#"{"jsonrpc":"2.0","id":1,"method":7}"#)),
        ("an unknown method", call("bud_giveMeEverything", "[]")),
        ("too few parameters", call("bud_getBalance", "[]")),
        ("a parameter of another type", call("bud_getBalance", r#"[{"a":1}]"#)),
        ("a height beyond u64", call("bud_getBlockByNumber", r#"["0xffffffffffffffffffff"]"#)),
        ("a transaction that is a word", call("bud_sendRawTransaction", r#"["00"]"#)),
        ("a transaction without fields", call("bud_sendRawTransaction", "[{}]")),
        ("brackets for a transaction", {
            let brackets = String::from_utf8_lossy(&nested(5_000)).into_owned();
            call("bud_sendRawTransaction", &brackets)
        }),
        ("a method of the operator", call("bud_shutdown", "[]")),
        ("a body of 17 MiB", body(&vec![b' '; 17 * 1024 * 1024])),
        (
            "two lengths of one body",
            message(
                &client,
                "Content-Type: application/json\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n",
                b"0\r\n\r\nGET / HTTP/1.1\r\n\r\n",
            ),
        ),
        (
            "a megabyte of headers",
            message(&client, &format!("X-Long: {}\r\n", "a".repeat(1 << 20)), b""),
        ),
        ("a TLS handshake", vec![0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03]),
        ("a verb of its own", b"TAKE / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".to_vec()),
    ]
}

/// Every request of [`rubbish_table`] is refused, by an answer or by a closed
/// connection, and the node goes on.
fn rubbish() -> Result<String, String> {
    let table = rubbish_table();
    let mut answers: BTreeMap<String, usize> = BTreeMap::new();
    for (what, bytes) in &table {
        let answer = rpc::provoke(RPC_PORT, bytes, Duration::from_secs(20))
            .map_err(|e| format!("{what}: {e}"))?;
        let answer = match answer {
            Some(reply) if reply.status >= 500 => {
                return Err(format!(
                    "{what} was answered {}: {}",
                    reply.status, reply.body
                ));
            }
            Some(reply) => reply.status.to_string(),
            None => "closed".to_string(),
        };
        *answers.entry(answer).or_default() += 1;
        call("bud_getStatus", "[]").ok_or_else(|| format!("the node is gone after {what}"))?;
    }
    Ok(format!("{} rubbish requests: {answers:?}", table.len()))
}

/// The requests one client may leave unfinished at the public listener.
const SHARE: usize = 32;
/// Connections that never say a word.
const SILENT: usize = 100;

/// One client that leaves its requests unfinished uses up its own share, and
/// connections that say nothing are in nobody's way.
fn unfinished() -> Result<String, String> {
    let (greedy, neighbour) = (stranger(1), stranger(2));
    let status = post(&greedy, request_of("bud_getStatus", "[]").as_bytes());
    let others = post(&neighbour, request_of("bud_getStatus", "[]").as_bytes());
    let answered = |bytes: &[u8]| {
        rpc::provoke(RPC_PORT, bytes, Duration::from_secs(10))
            .ok()
            .flatten()
            .map(|reply| reply.status)
    };
    let connect = || {
        TcpStream::connect((Ipv4Addr::LOCALHOST, RPC_PORT))
            .map_err(|e| format!("a connection was refused: {e}"))
    };
    let mut open = Vec::new();
    for _ in 0..SHARE {
        let mut stream = connect()?;
        let head = "Content-Type: application/json\r\nContent-Length: 100\r\n";
        stream
            .write_all(&message(&greedy, head, b"{"))
            .map_err(|e| format!("half a request was not taken: {e}"))?;
        open.push(stream);
    }
    for _ in 0..SILENT {
        open.push(connect()?);
    }
    wait_for(10, || (answered(&status) == Some(429)).then_some(())).ok_or_else(|| {
        format!(
            "a client with {SHARE} unfinished requests is still answered: {:?}",
            answered(&status)
        )
    })?;
    let started = Instant::now();
    if answered(&others) != Some(200) {
        return Err("another client is not served beside the unfinished requests".into());
    }
    let millis = started.elapsed().as_millis();
    drop(open);
    wait_for(10, || (answered(&status) == Some(200)).then_some(()))
        .ok_or("a client that closed its connections is not served again")?;
    Ok(format!(
        "beside {SHARE} unfinished requests and {SILENT} silent connections another client was \
         answered in {millis} ms"
    ))
}

const FLOODERS: [&str; 3] = ["flood1", "flood2", "flood3"];
/// Signs one payment that bids more than the flood, and one that bids less.
const HONEST: [&str; 2] = ["load-keen", "load-patient"];
/// Payments of each flooder. A block holds some 45.
const EACH: u64 = 50;
const FLOOD_FEE: u64 = 5_000;
const KEEN_FEE: u64 = 8_000;
const PATIENT_FEE: u64 = 1_000;

/// One client's signed payment, kept back at the [`Desk`].
struct Held {
    hash: String,
    request: String,
}

/// A stand-in for the node's address that `bud` signs against: it passes
/// questions on, says yes to a precheck, and keeps what is sent.
#[derive(Default)]
struct Desk {
    held: Mutex<Vec<Held>>,
    /// The node's answers. Nothing `bud` asks for changes while it signs.
    answers: Mutex<BTreeMap<String, String>>,
    closed: AtomicBool,
}

impl Desk {
    fn serve(&self, listener: &TcpListener) {
        while !self.closed.load(Ordering::Acquire) {
            match listener.accept() {
                // One who hangs up in the middle asks again by itself.
                Ok((mut stream, _)) => drop(self.answer(&mut stream)),
                Err(_) => std::thread::sleep(Duration::from_millis(2)),
            }
        }
    }

    fn answer(&self, stream: &mut TcpStream) -> Result<(), String> {
        let request = read_request(stream)?;
        let body = self.reply_to(&request)?;
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        )
        .map_err(|e| e.to_string())
    }

    fn reply_to(&self, request: &str) -> Result<String, String> {
        let asked = json::parse(request)?;
        let result = |value: &str| format!(r#"{{"jsonrpc":"2.0","id":1,"result":{value}}}"#);
        match asked.get("method").and_then(Value::as_str) {
            Some("bud_txPrecheck") => Ok(result(r#"{"accepted":true,"reasons":[]}"#)),
            Some("bud_sendRawTransaction") => {
                let hash = asked
                    .get("params")
                    .and_then(|params| field(params.as_array()?.first()?, "hash"))
                    .ok_or("a transaction without a hash")?;
                let reply = result(&format!("\"{hash}\""));
                let request = request.to_string();
                lock(&self.held).push(Held { hash, request });
                Ok(reply)
            }
            _ => {
                if let Some(known) = lock(&self.answers).get(request) {
                    return Ok(known.clone());
                }
                let reply = rpc::request(
                    "POST",
                    RPC_PORT,
                    "/",
                    Some(request),
                    Duration::from_secs(10),
                )?;
                lock(&self.answers).insert(request.to_string(), reply.body.clone());
                Ok(reply.body)
            }
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The body of one HTTP request with a length.
fn read_request(stream: &mut TcpStream) -> Result<String, String> {
    stream
        .set_nonblocking(false)
        .and_then(|()| stream.set_read_timeout(Some(Duration::from_secs(10))))
        .map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        if let Some(body) = whole_body(&raw)? {
            return Ok(body);
        }
        match stream.read(&mut chunk) {
            Ok(0) => return Err("the request was cut off".into()),
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// The body of the request in `raw`, once all of it is there.
fn whole_body(raw: &[u8]) -> Result<Option<String>, String> {
    let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Ok(None);
    };
    let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
    let length: usize = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .and_then(|length| length.trim().parse().ok())
        .ok_or("a request without a length")?;
    raw[end + 4..]
        .get(..length)
        .map(|body| String::from_utf8(body.to_vec()).map_err(|e| e.to_string()))
        .transpose()
}

/// Sign `EACH` payments of every flooder and one of each honest wallet at a
/// desk, by wallet.
fn signed(world: &mut World<'_, '_>) -> Result<BTreeMap<&'static str, Vec<Held>>, String> {
    let sink = world.wallets.bob.clone();
    let mut signers = Vec::new();
    for name in FLOODERS.into_iter().chain(HONEST) {
        let (count, fee) = match name {
            "load-keen" => (1, KEEN_FEE),
            "load-patient" => (1, PATIENT_FEE),
            _ => (EACH, FLOOD_FEE),
        };
        let first = nonce(&world.address(Signer::Wallet(name))?);
        signers.push((name, world.backend.wallet_path(name), first, count, fee));
    }
    let (root, stack) = world.stack()?;
    let mut all = BTreeMap::new();
    let desks: Vec<Result<(&'static str, Vec<Held>), String>> = std::thread::scope(|scope| {
        let desks: Vec<_> = signers
            .iter()
            .map(|(name, key, first, count, fee)| {
                let (bin_dir, sink) = (&stack.bin_dir, &sink);
                scope.spawn(move || {
                    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                        .and_then(|listener| {
                            listener.set_nonblocking(true)?;
                            Ok(listener)
                        })
                        .map_err(|e| format!("no port for a desk: {e}"))?;
                    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
                    let desk = Desk::default();
                    let signed = std::thread::scope(|scope| {
                        scope.spawn(|| desk.serve(&listener));
                        let signed = (*first..first + count).try_for_each(|nonce| {
                            super::run_bin(
                                bin_dir,
                                root,
                                "bud",
                                &[
                                    "--rpc-url",
                                    &format!("http://127.0.0.1:{port}"),
                                    "--signing-chain-id",
                                    &CHAIN_ID.to_string(),
                                    "tx",
                                    "send",
                                    "--key-file",
                                    key,
                                    "--to",
                                    sink,
                                    "--amount",
                                    "1",
                                    "--fee",
                                    &fee.to_string(),
                                    "--nonce",
                                    &nonce.to_string(),
                                ],
                            )
                            .map(|_| ())
                        });
                        desk.closed.store(true, Ordering::Release);
                        signed
                    });
                    signed.map(|()| {
                        let held = desk
                            .held
                            .into_inner()
                            .unwrap_or_else(PoisonError::into_inner);
                        (*name, held)
                    })
                })
            })
            .collect();
        desks
            .into_iter()
            .map(|desk| {
                desk.join()
                    .unwrap_or_else(|_| Err("a desk fell over".into()))
            })
            .collect()
    });
    for desk in desks {
        let (name, held) = desk?;
        all.insert(name, held);
    }
    Ok(all)
}

/// Hand `held` in, each from an address of its own.
fn release(held: &[Held], from: u64) -> Result<(), String> {
    for (payment, number) in held.iter().zip(from..) {
        let bytes = post(&stranger(number), payment.request.as_bytes());
        let reply = rpc::provoke(RPC_PORT, &bytes, Duration::from_secs(30))?
            .ok_or("the node hung up on a payment")?;
        if rpc::result_string(&reply.body).is_none() {
            return Err(format!(
                "a payment was refused: {} {}",
                reply.status, reply.body
            ));
        }
    }
    Ok(())
}

/// What the flood did to the pool and the price while it was in.
#[derive(Debug, Default)]
struct Pressure {
    pool: u64,
    base_fee: u64,
}

impl Pressure {
    fn look(&mut self) {
        let status = call("bud_getStatus", "[]");
        let of = |name: &str| status.as_ref()?.get(name).and_then(quantity);
        self.pool = self.pool.max(of("mempoolSize").unwrap_or(0));
        self.base_fee = self.base_fee.max(of("baseFee").unwrap_or(0));
    }
}

/// More payments than three blocks hold arrive at once. One that bids more is
/// in a block at once, one that bids less waits and lands, and the price of a
/// place goes up.
fn flood(world: &mut World<'_, '_>) -> Result<String, String> {
    let mut to = Vec::new();
    for name in FLOODERS.into_iter().chain(HONEST) {
        let file = world.backend.wallet_path(name);
        to.push((wallet(world.backend, &file)?, 5));
    }
    world.pay(&to)?;
    let sink = world.wallets.bob.clone();
    for name in FLOODERS.into_iter().chain(HONEST) {
        // An account's first transaction opens it.
        let said = world.settled(
            Signer::Wallet(name),
            &[
                "tx", "send", "--to", &sink, "--amount", "1", "--fee", "1000",
            ],
        )?;
        signed_tx_hash(&said).ok_or("tx send printed no hash")?;
    }
    let started = Instant::now();
    let payments = signed(world)?;
    let total: usize = payments.values().map(Vec::len).sum();
    note(&format!(
        "{total} payments are signed in {} s",
        started.elapsed().as_secs()
    ));

    let mut pressure = Pressure::default();
    pressure.look();
    let calm = pressure.base_fee;
    let from = tip();
    let started = Instant::now();
    std::thread::scope(|scope| {
        let crowd: Vec<_> = FLOODERS
            .iter()
            .zip([10, 70, 130])
            .map(|(name, first)| (payments.get(name).map_or(&[][..], Vec::as_slice), first))
            .map(|(held, first)| scope.spawn(move || release(held, first)))
            .collect();
        crowd.into_iter().try_for_each(|part| {
            part.join()
                .unwrap_or_else(|_| Err("a flooder fell over".into()))
        })
    })?;
    let handed_in = started.elapsed();
    pressure.look();
    let [keen, patient] = HONEST.map(|name| payments.get(name).map_or(&[][..], Vec::as_slice));
    release(patient, 200)?;
    release(keen, 201)?;
    let asked_at = tip();
    let block_of = |held: &[Held]| {
        held.first()
            .and_then(|payment| super::network::standing(&payment.hash))
            .map(|standing| standing.block)
    };
    let all: Vec<&Held> = payments.values().flatten().collect();
    let mut waiting = all;
    wait_for(tries(240), || {
        pressure.look();
        waiting.retain(|payment| super::network::standing(&payment.hash).is_none());
        waiting.is_empty().then_some(())
    })
    .ok_or_else(|| {
        format!(
            "{} payments of the flood are in no block after 240 s",
            waiting.len()
        )
    })?;
    let to = tip();
    let keen = block_of(keen).ok_or("the higher bid is in no block")?;
    let patient = block_of(patient).ok_or("the lower bid is in no block")?;
    if keen > asked_at + 4 || keen > patient {
        return Err(format!(
            "handed in at block {asked_at}, the higher bid landed in {keen} and the lower one in \
             {patient}"
        ));
    }
    if pressure.pool < EACH * 2 || pressure.base_fee <= calm {
        return Err(format!(
            "the flood was none: {pressure:?} against a base fee of {calm} before"
        ));
    }
    Ok(format!(
        "{total} payments handed in within {:.1} s took the pool to {} and the base fee from \
         {calm} to {}; the higher bid of block {asked_at} landed in {keen}, the lower one in \
         {patient}, all of them between {from} and {to}",
        handed_in.as_secs_f64(),
        pressure.pool,
        pressure.base_fee,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_is_whole_when_its_length_is_there() {
        let raw = b"POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\nabcdef";
        assert_eq!(whole_body(raw).expect("a length").as_deref(), Some("abcd"));
        assert_eq!(whole_body(&raw[..40]).expect("a length"), None);
        assert_eq!(whole_body(&raw[..20]).expect("no head yet"), None);
        assert!(whole_body(b"POST / HTTP/1.1\r\n\r\n").is_err());
    }

    #[test]
    fn a_desk_keeps_what_is_sent_and_answers_the_sender() {
        let desk = Desk::default();
        let sent = request_of("bud_sendRawTransaction", r#"[{"hash":"ab12","fee":1}]"#);
        let reply = desk.reply_to(&sent).expect("kept");
        assert_eq!(rpc::result_string(&reply).as_deref(), Some("ab12"));
        assert!(desk.reply_to(&request_of("bud_txPrecheck", "[{}]")).is_ok());
        assert!(desk.reply_to("no request").is_err());
        let held = lock(&desk.held);
        assert_eq!(held.len(), 1);
        assert_eq!((held[0].hash.as_str(), &held[0].request), ("ab12", &sent));
    }

    #[test]
    fn a_panic_in_any_log_is_found() {
        let dir = std::env::temp_dir().join(format!("budlum-load-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("a directory");
        fs::write(dir.join("rpc.log"), "fine\n").expect("a log");
        assert!(no_panic(&dir).is_ok());
        fs::write(
            dir.join("rpc.log"),
            "x\nthread 'a' panicked at src/a.rs:1\n",
        )
        .expect("a log");
        let found = no_panic(&dir).expect_err("the panic");
        assert!(found.contains("src/a.rs:1"), "{found}");
        fs::remove_dir_all(&dir).expect("removed");
    }

    #[test]
    fn a_flood_fills_more_blocks_than_one_and_pays_less_than_the_keen() {
        let table = rubbish_table();
        let names: std::collections::BTreeSet<_> = table.iter().map(|(name, _)| name).collect();
        assert_eq!(names.len(), table.len());
        const {
            assert!(PATIENT_FEE < FLOOD_FEE && FLOOD_FEE < KEEN_FEE);
            assert!(EACH * FLOOD_FEE < 5 * super::super::doors::BUD);
        }
    }
}
