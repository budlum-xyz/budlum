//! How a question reaches a node.
//!
//! A question goes sealed to one node and is carried by another, a relay:
//! the relay knows who asks and the node what is asked. The relay is drawn
//! anew for every run of the program and the nodes for every question, so no
//! two questions of a run need meet at one place. What costs more than a
//! scene is paid from a meter, step by step, by what this device counted
//! itself. A person with a node of their own asks it straight.

use bud_core::lane::{Chain, METER_KEYS, METER_STEPS};
use bud_core::relayed::{ask, ANSWER_SIZES, ASK_SIZES, FREE_ANSWER, METHODS, SHORT_ASK, WINDOW};
use bud_core::sealed_volume::Hash;
use bud_core::ticket::Ticket;
use bud_lane::carry::{CREDIT_BYTES, MAILBOX_TIMES};
use bud_lane::net::{NetError, Network};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

/// The longest answer of a node this device reads.
const LONGEST_REPLY: u64 = 16 << 20;
/// Nodes asked one after another before a question is given up.
const TRIES: usize = 3;
/// The code a relay refuses with when a meter's next step is due.
const DUE: &str = "-32051";

/// The JSON-RPC door of a node, and the wait between two looks.
pub trait Node: Sync {
    /// Asks `method` at `url`.
    ///
    /// # Errors
    ///
    /// The code and the words of a refusal, or why nobody answered.
    fn ask(&self, url: &str, method: &str, params: &Value) -> Result<Value, String>;

    /// Waits before the next look.
    fn rest(&self, time: Duration) {
        std::thread::sleep(time);
    }
}

/// A node over HTTP.
pub struct Http(ureq::Agent);

impl Default for Http {
    fn default() -> Self {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(120)))
            .http_status_as_error(false)
            .user_agent("budlum")
            .build();
        Self(config.into())
    }
}

impl Node for Http {
    fn ask(&self, url: &str, method: &str, params: &Value) -> Result<Value, String> {
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
        let reply = self
            .0
            .post(url)
            .content_type("application/json")
            .send(body.to_string())
            .map_err(|e| format!("{url}: {e}"))?;
        // Said in plain text, before the call is read.
        if reply.status().as_u16() == 429 {
            return Err(format!("{url}: too many requests"));
        }
        let bytes = reply
            .into_body()
            .into_with_config()
            .limit(LONGEST_REPLY)
            .read_to_vec()
            .map_err(|e| format!("{url}: {e}"))?;
        let answer: Value =
            serde_json::from_slice(&bytes).map_err(|_| format!("{url} is no node"))?;
        if let Some(e) = answer.get("error") {
            let code = e.get("code").and_then(Value::as_i64).unwrap_or_default();
            let words = e
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("refused");
            return Err(format!("{code}: {words}"));
        }
        answer
            .get("result")
            .cloned()
            .ok_or_else(|| format!("{url} answered nothing"))
    }
}

/// A relay a person uses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayAt {
    /// Its door.
    pub url: String,
    /// The address its operator is paid at.
    pub address: Hash,
}

/// The ways a person has chosen.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    /// The person's own node: asked straight, and it sees what is asked.
    pub own: Option<String>,
    /// The relays, when there is no own node.
    pub relays: Vec<RelayAt>,
}

/// A meter that is bound to the relay in use.
pub struct Paying {
    /// Its owner in the wallet.
    pub owner: u64,
    /// Its number on the network.
    pub number: u64,
    /// What it was sold as.
    pub ticket: Ticket,
    /// Its keys.
    pub chain: Chain,
    /// The steps whose keys the relay has.
    pub steps: u16,
    /// The bytes this device counted on it.
    pub carried: u64,
    /// Whether the relay knows it to be bound.
    pub bound: bool,
}

impl Paying {
    const fn step(&self) -> u64 {
        self.ticket.bytes() / METER_STEPS as u64
    }

    /// Whether `bytes` more need the key of another step. A relay that asks
    /// for one before is not paid.
    const fn is_due(&self, bytes: u64) -> bool {
        let ahead = if self.bound {
            self.step()
        } else {
            CREDIT_BYTES
        };
        let paid = self.step().saturating_mul(self.steps as u64);
        self.carried.saturating_add(bytes) > paid.saturating_add(ahead)
    }
}

/// The way of this run.
pub struct Ways<'n> {
    node: &'n dyn Node,
    url: String,
    relay: Option<Hash>,
    /// Who may seal an hour: the relays, or the own node.
    doors: Vec<String>,
    servers: OnceLock<Vec<(Hash, Vec<u8>)>>,
    /// The meters of the relay, the one in use first.
    paying: Mutex<Vec<Paying>>,
    /// Those that were used up in this run.
    full: Mutex<Vec<Paying>>,
}

fn method_params(method: &str, params: &Value) -> Value {
    let mut params = params.clone();
    if method == "bud_storageGetSymbols" {
        // A whole window, whatever the holder has: its length tells nothing.
        if let Some(count) = params.get_mut("count") {
            *count = json!(WINDOW);
        }
    }
    params
}

impl<'n> Ways<'n> {
    /// The way of one run: a relay drawn from the person's list, or their
    /// own node.
    ///
    /// # Errors
    ///
    /// The person has named neither.
    pub fn new(node: &'n dyn Node, route: &Route) -> Result<Self, String> {
        if let Some(own) = &route.own {
            return Ok(Self::to(node, route, (own.clone(), None)));
        }
        let at = rand::random::<u32>() as usize % route.relays.len().max(1);
        let relay = route
            .relays
            .get(at)
            .ok_or("name a relay (`bud circle way --relay`) or a node of your own (`--own`)")?;
        Ok(Self::over(node, route, relay))
    }

    /// The way over this relay of the person's list.
    #[must_use]
    pub fn over(node: &'n dyn Node, route: &Route, relay: &RelayAt) -> Self {
        Self::to(node, route, (relay.url.clone(), Some(relay.address)))
    }

    fn to(node: &'n dyn Node, route: &Route, (url, relay): (String, Option<Hash>)) -> Self {
        Self {
            node,
            url,
            relay,
            doors: route.own.as_ref().map_or_else(
                || route.relays.iter().map(|r| r.url.clone()).collect(),
                |own| vec![own.clone()],
            ),
            servers: OnceLock::new(),
            paying: Mutex::default(),
            full: Mutex::default(),
        }
    }

    /// Whether a meter pays on this way.
    #[must_use]
    pub fn is_paid(&self) -> bool {
        self.relay.is_none() || self.paying().first().is_some_and(|p| p.bound)
    }

    /// The relay of this run; none for a node of one's own.
    #[must_use]
    pub const fn relay(&self) -> Option<&Hash> {
        self.relay.as_ref()
    }

    /// Waits before the next look.
    pub fn rest(&self, time: Duration) {
        self.node.rest(time);
    }

    fn paying(&self) -> MutexGuard<'_, Vec<Paying>> {
        self.paying.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Pays with `meter` once those before it are used up.
    pub fn pay_with(&self, meter: Paying) {
        self.paying().push(meter);
    }

    /// The meter in use: its number, the steps paid and the bytes counted.
    #[must_use]
    pub fn paid(&self) -> Option<(u64, u16, u64)> {
        self.paying()
            .first()
            .map(|p| (p.number, p.steps, p.carried))
    }

    /// What this run left on every meter: its owner in the wallet, the steps
    /// paid and the bytes counted.
    #[must_use]
    pub fn counted(&self) -> Vec<(u64, u16, u64)> {
        let full = self.full.lock().unwrap_or_else(PoisonError::into_inner);
        full.iter()
            .chain(self.paying().iter())
            .map(|p| (p.owner, p.steps, p.carried))
            .collect()
    }

    /// Counts `bytes` on the meter, and gives the relay the key of the next
    /// step when they reach into it. A meter that has no step left makes
    /// room for the next one.
    fn count(&self, bytes: u64) -> Result<Option<u64>, String> {
        let mut paying = self.paying();
        loop {
            let Some(meter) = paying.first_mut() else {
                return Ok(None);
            };
            if !meter.is_due(bytes) {
                meter.carried = meter.carried.saturating_add(bytes);
                return Ok(Some(meter.number));
            }
            if !meter.bound {
                return Err("the meter is not bound yet: try again in a few minutes".into());
            }
            let at = meter.steps.checked_add(2).filter(|at| *at <= METER_KEYS);
            let Some(at) = at else {
                if paying.len() < 2 {
                    return Err("the meter is used up: the next one opens by itself".into());
                }
                let mut full = self.full.lock().unwrap_or_else(PoisonError::into_inner);
                full.push(paying.remove(0));
                continue;
            };
            let key = meter.chain.key(at).ok_or("the meter has no such step")?;
            let params = json!([{ "owner": meter.number, "at": at, "key": hex::encode(key) }]);
            self.node.ask(&self.url, "bud_meterPay", &params)?;
            meter.steps = meter.steps.saturating_add(1);
        }
    }

    fn servers(&self) -> Result<&[(Hash, Vec<u8>)], String> {
        if let Some(all) = self.servers.get() {
            return Ok(all);
        }
        let answer = self.node.ask(&self.url, "bud_relayedServers", &json!([]))?;
        let read = |one: &Value| {
            let mut address = [0; 32];
            hex::decode_to_slice(one.get("address")?.as_str()?, &mut address).ok()?;
            let key = hex::decode(one.get("key")?.as_str()?).ok()?;
            // The relay itself would see both ends.
            (Some(&address) != self.relay.as_ref()).then_some((address, key))
        };
        let all: Vec<_> = answer
            .as_array()
            .map(|all| all.iter().filter_map(read).collect())
            .unwrap_or_default();
        if all.is_empty() {
            return Err("no node answers through this relay".into());
        }
        Ok(self.servers.get_or_init(|| all))
    }

    /// One sealed question to `server`.
    fn sealed(
        &self,
        (address, key): &(Hash, Vec<u8>),
        method: &str,
        params: &Value,
    ) -> Result<Value, String> {
        let (sealed, asking) = ask(key, method, params).map_err(|e| e.to_string())?;
        // Counted at the longest answer a paid question may have, for the
        // answer's length is known only after it was carried.
        let big = sealed.len() > SHORT_ASK
            || matches!(
                method,
                "bud_storageGetSymbols" | "bud_mailboxWait" | "bud_storageGetPlacement"
            );
        let [.., longest] = ANSWER_SIZES;
        let (asked, room) = (sealed.len() as u64, longest as u64);
        let meter = if big {
            self.count(asked.saturating_add(room))?
        } else {
            None
        };
        let mut request = json!({
            "server": hex::encode(address),
            "sealed": hex::encode(&sealed),
        });
        if let (Some(meter), Some(map)) = (meter, request.as_object_mut()) {
            map.insert("meter".into(), json!(meter));
        }
        let bytes = self
            .node
            .ask(&self.url, "bud_relayed", &json!([request]))
            .map_err(|e| {
                if e.starts_with(DUE) && meter.is_none() {
                    "the relay carries this for a meter only: buy one with \
                     `bud tickets buy carry64m`"
                        .to_owned()
                } else {
                    e
                }
            })
            .and_then(|answer| {
                answer
                    .get("sealed")
                    .and_then(Value::as_str)
                    .and_then(|s| hex::decode(s).ok())
                    .ok_or_else(|| "the relay answered nothing sealed".to_owned())
            });
        let came = bytes.as_ref().map_or(0, Vec::len);
        if let Some(number) = meter {
            let mut paying = self.paying();
            let Some(meter) = paying.iter_mut().find(|p| p.number == number) else {
                return Err("the meter that was counted on is gone".into());
            };
            let over = room.saturating_sub(came as u64);
            meter.carried = meter.carried.saturating_sub(over);
        } else if came > FREE_ANSWER {
            return Err("the relay answered more than was asked".into());
        }
        asking.read(&bytes?).map_err(|e| e.to_string())
    }

    /// Asks the network: through the relay, a node drawn for this question,
    /// and another one when it does not answer; or the person's own node.
    ///
    /// # Errors
    ///
    /// The refusal of the last node asked.
    pub fn call(&self, method: &str, params: &Value) -> Result<Value, String> {
        let params = method_params(method, params);
        if self.relay.is_none() {
            return self.node.ask(&self.url, method, &json!([params]));
        }
        if !METHODS.contains(&method) {
            return Err(format!("{method} is not asked through a relay"));
        }
        let servers = self.servers()?;
        let first = rand::random::<u32>() as usize % servers.len();
        let mut last = String::from("no node answered");
        for server in servers
            .iter()
            .cycle()
            .skip(first)
            .take(TRIES.min(servers.len()))
        {
            match self.sealed(server, method, &params) {
                Ok(answer) => return Ok(answer),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Asks the relay itself, or the own node: its lane, its meters and its
    /// post. Nothing asked here names a volume.
    ///
    /// # Errors
    ///
    /// The refusal.
    pub fn near(&self, method: &str, params: &Value) -> Result<Value, String> {
        self.node.ask(&self.url, method, &json!([params]))
    }

    /// Leaves an envelope with the network's mailboxes. It counts what five
    /// copies for thirty days cost.
    ///
    /// # Errors
    ///
    /// The refusal; there is no meter.
    pub fn leave(&self, tag: &Hash, envelope: &[u8]) -> Result<(), String> {
        let bytes = (envelope.len() as u64).saturating_mul(MAILBOX_TIMES);
        let meter = self
            .count(bytes)?
            .ok_or("an envelope is paid from a meter: `bud tickets buy carry64m`")?;
        let params = json!({
            "tag": hex::encode(tag),
            "envelope": hex::encode(envelope),
            "meter": meter,
        });
        self.near("bud_mailboxPut", &params).map(|_| ())
    }

    /// The nodes that answer sealed questions, each with its key.
    ///
    /// # Errors
    ///
    /// The relay did not answer.
    pub fn answering(&self) -> Result<&[(Hash, Vec<u8>)], String> {
        self.servers()
    }

    /// The nodes that keep the envelopes under `tag`, nearest first.
    ///
    /// # Errors
    ///
    /// The relay did not answer.
    pub fn keepers(&self, tag: &Hash) -> Result<Vec<(Hash, Vec<u8>)>, String> {
        let servers = self.servers()?;
        let names: Vec<Hash> = servers.iter().map(|(a, _)| *a).collect();
        Ok(bud_core::mailbox::keepers(tag, &names)
            .into_iter()
            .filter_map(|k| servers.iter().find(|(a, _)| *a == k).cloned())
            .collect())
    }

    /// Asks one of [`Self::keepers`], sealed to it.
    ///
    /// # Errors
    ///
    /// The refusal.
    pub fn at(
        &self,
        server: &(Hash, Vec<u8>),
        method: &str,
        params: &Value,
    ) -> Result<Value, String> {
        self.sealed(server, method, params)
    }

    /// The longest question a relay carries.
    #[must_use]
    pub const fn longest() -> usize {
        let [.., longest] = ASK_SIZES;
        longest
    }
}

/// The door of one relay that keeps a shared lane.
///
/// Convenience: what `Ways::door` returns to `crates/bud-home/src/clock.rs`.
pub struct Door<'w, 'n>(&'w Ways<'n>, usize);

impl<'n> Ways<'n> {
    /// How many relays can be asked to seal an hour.
    #[must_use]
    pub const fn doors(&self) -> usize {
        self.doors.len()
    }

    /// The door of relay `at`.
    #[must_use]
    pub const fn door(&self, at: usize) -> Door<'_, 'n> {
        Door(self, at)
    }
}

impl Network for Door<'_, '_> {
    fn ask(&mut self, method: &'static str, params: Value) -> Result<Value, NetError> {
        let refused = || NetError::Refused("no such relay".into());
        let url = self.0.doors.get(self.1).ok_or_else(refused)?;
        self.0
            .node
            .ask(url, method, &json!([params]))
            .map_err(NetError::Refused)
    }
}

/// The door the lane's questions go through.
pub struct Lane<'w, 'n>(pub &'w Ways<'n>);

impl Network for Lane<'_, '_> {
    fn ask(&mut self, method: &'static str, params: Value) -> Result<Value, NetError> {
        self.0.call(method, &params).map_err(NetError::Refused)
    }
}
