//! Every RPC method called with the numbers and strings a careless or hostile
//! client sends: `u64::MAX`, zero, an empty string, a value of the wrong kind.
//!
//! A release node aborts on a panic and on an overflow, so a method that
//! panics on its arguments is a method that stops the node. The argument
//! types are read from `src/rpc/api.rs`, so a new method is covered on the
//! day it is declared.

use crate::chain::blockchain::Blockchain;
use crate::chain::chain_actor::ChainActor;
use crate::chain::snapshot::{StateSnapshotV2, StateSnapshotV2Params};
use crate::consensus::pow::PoWEngine;
use crate::network::node::Node;
use crate::rpc::api::BudlumApiServer;
use crate::rpc::server::{RpcMode, RpcSecurityConfig, RpcServer};
use futures::FutureExt;
use jsonrpsee::core::server::Methods;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::Duration;

const CALLS_PER_METHOD: u64 = 48;

struct Dice(u64);

impl Dice {
    fn roll(&mut self, below: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % below.max(1) as u64) as usize
    }

    fn number(&mut self, max: u64) -> Value {
        let pool = [0, 1, 2, 63, 1 << 20, max / 2, max / 2 + 1, max - 1, max];
        json!(pool[self.roll(pool.len())].min(max))
    }

    fn text(&mut self) -> Value {
        let pool = [
            String::new(),
            String::from("0x"),
            String::from("0"),
            String::from("latest"),
            String::from("0xffffffffffffffff"),
            String::from("18446744073709551615"),
            String::from("340282366920938463463374607431768211455"),
            String::from("a.bud"),
            String::from("\u{130}\u{1F600}\u{0}\u{FEFF}"),
            "11".repeat(32),
            format!("0x{}", "ff".repeat(32)),
            format!("0x{}", "00".repeat(32)),
            "ab".repeat(20),
            format!("0x{}", "cd".repeat(700)),
        ];
        // Most string arguments are 32-byte hex: draw it half of the time.
        let n = if self.roll(2) == 0 {
            9 + self.roll(3)
        } else {
            self.roll(pool.len())
        };
        json!(pool[n])
    }

    /// One value of the declared Rust type.
    fn value(&mut self, ty: &str, fields: &BTreeMap<String, bool>) -> Value {
        if let Some(inner) = ty.strip_prefix("Option<").and_then(|t| t.strip_suffix('>')) {
            return if self.roll(3) == 0 {
                Value::Null
            } else {
                self.value(inner, fields)
            };
        }
        if let Some(inner) = ty.strip_prefix("Vec<").and_then(|t| t.strip_suffix('>')) {
            return (0..self.roll(4))
                .map(|_| self.value(inner, fields))
                .collect();
        }
        match ty.rsplit("::").next().unwrap_or(ty) {
            "u32" | "DomainId" => self.number(u32::MAX.into()),
            "u64" | "usize" => self.number(u64::MAX),
            "bool" => json!(self.roll(2) == 0),
            "Value" => self.object(fields),
            _ => self.text(),
        }
    }

    /// One of the chain's own texts; hex now and then in the `0x` form.
    fn known(&mut self, texts: &[Value]) -> Value {
        let text = texts[self.roll(texts.len())].as_str().expect("a text");
        if self.roll(3) == 0 && hex::decode(text).is_ok_and(|b| !b.is_empty()) {
            return json!(format!("0x{text}"));
        }
        json!(text)
    }

    /// Like [`Self::value`], with what the chain itself holds. The first
    /// argument goes through all of it in turn, the others are drawn.
    fn lived(
        &mut self,
        ty: &str,
        fields: &BTreeMap<String, bool>,
        texts: &[Value],
        numbers: &[Value],
        turn: usize,
    ) -> Value {
        match self.value(ty, fields) {
            Value::String(_) if self.roll(8) != 0 => match texts.get(turn) {
                Some(text) if self.roll(3) != 0 => text.clone(),
                _ => self.known(texts),
            },
            Value::Number(drawn) if self.roll(4) != 0 => {
                let known = &numbers[self.roll(numbers.len())];
                let small = json!(self.roll(12));
                match self.roll(3) {
                    0 => small,
                    _ if ty.contains("64") || ty.contains("usize") => known.clone(),
                    _ if known.as_u64().is_some_and(|n| n <= u32::MAX.into()) => known.clone(),
                    _ => drawn.into(),
                }
            }
            Value::Object(map) => map
                .into_iter()
                .map(|(name, value)| {
                    let new = match value {
                        Value::String(_) if self.roll(8) != 0 => self.known(texts),
                        Value::Number(_) if self.roll(3) != 0 => {
                            numbers[self.roll(numbers.len())].clone()
                        }
                        other => other,
                    };
                    (name, new)
                })
                .collect(),
            other => other,
        }
    }

    /// An object with every field any handler reads.
    fn object(&mut self, fields: &BTreeMap<String, bool>) -> Value {
        let map: serde_json::Map<String, Value> = fields
            .iter()
            .filter_map(|(name, number)| {
                let value = match (self.roll(24), number) {
                    (0, _) => return None,
                    (1, _) => json!([]),
                    (_, true) => self.number(u64::MAX),
                    (_, false) => self.text(),
                };
                Some((name.clone(), value))
            })
            .collect();
        Value::Object(map)
    }
}

/// `(method, argument types)` of every `#[method]` in `src/rpc/api.rs`.
fn declared_methods() -> Vec<(String, Vec<String>)> {
    let source: String = include_str!("../rpc/api.rs")
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect();
    source
        .split("#[method(name = \"")
        .skip(1)
        .map(|rest| {
            let name = &rest[..rest.find('"').expect("a name ends")];
            let args = &rest[rest.find("&self").expect("a method takes self") + 5..];
            let args = &args[..args.find(')').expect("the arguments end")];
            let types = args
                .split(',')
                .filter_map(|arg| arg.split_once(": "))
                .map(|(_, ty)| ty.trim().to_owned())
                .collect();
            (name.to_owned(), types)
        })
        .collect()
}

/// Every field name a handler reads from a request object, and whether it
/// reads a number there.
fn request_fields() -> BTreeMap<String, bool> {
    let mut fields = BTreeMap::new();
    for source in [
        include_str!("../rpc/server.rs"),
        include_str!("../bud/rpc.rs"),
    ] {
        for rest in source.split("get(\"").skip(1) {
            let Some((name, after)) = rest.split_once('"') else {
                continue;
            };
            let near: String = after.chars().take(90).collect();
            *fields.entry(name.to_owned()).or_insert(false) |= near.contains("as_u64");
        }
    }
    fields
}

#[tokio::test]
async fn no_method_panics_on_extreme_arguments() {
    let blockchain = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
    let (actor, chain) = ChainActor::new(blockchain);
    tokio::spawn(async move { actor.run().await });
    let node = Node::new(chain.clone()).expect("node");
    let methods: Methods = RpcServer::new(chain, node.get_client()).into_rpc().into();

    let declared = declared_methods();
    assert!(declared.len() > 250, "read {} methods", declared.len());
    let fields = request_fields();
    assert!(fields.len() > 50, "read {} fields", fields.len());

    let mut dice = Dice(0x0005_EED0_FA11);
    let mut answered = 0u32;
    let mut broken = Vec::new();
    for (name, types) in &declared {
        let calls = if types.is_empty() {
            1
        } else {
            CALLS_PER_METHOD
        };
        for _ in 0..calls {
            let args: Vec<Value> = types.iter().map(|ty| dice.value(ty, &fields)).collect();
            let body = json!({ "jsonrpc": "2.0", "id": 1, "method": name, "params": args });
            let call =
                AssertUnwindSafe(async { methods.raw_json_request(&body.to_string(), 8).await });
            match call.catch_unwind().await {
                Ok(Ok((answer, _))) => {
                    answered += u32::from(answer.get().contains("\"result\""));
                }
                Ok(Err(e)) => broken.push(format!("{name}: {e} on {args:?}")),
                Err(_) => broken.push(format!("{name} panicked on {args:?}")),
            }
        }
        // The chain actor is a task of its own: its panic shows only here.
        let alive = r#"{"jsonrpc":"2.0","id":1,"method":"bud_getBalance","params":["0x0101010101010101010101010101010101010101010101010101010101010101"]}"#;
        let (answer, _) = methods.raw_json_request(alive, 8).await.expect("a call");
        assert!(
            answer.get().contains("\"result\""),
            "{name} stopped the chain actor: {answer}"
        );
    }
    assert!(broken.is_empty(), "{broken:#?}");
    assert!(answered > 1_000, "only {answered} calls were answered");
}

/// Every value of a state file by where it stands: names, addresses and ids
/// as text, byte lists as hex, and numbers.
fn harvest(value: &Value, place: &mut String, texts: &mut Shelves, numbers: &mut Shelves) {
    match value {
        Value::String(text) if text.len() <= 200 => {
            texts.entry(place.clone()).or_default().push(json!(text));
        }
        Value::Number(_) => numbers
            .entry(place.clone())
            .or_default()
            .push(value.clone()),
        Value::Array(items) => {
            let bytes: Option<Vec<u8>> = items
                .iter()
                .map(|n| n.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect();
            match bytes.filter(|b| b.len() == 32 || b.len() == 20) {
                Some(bytes) => texts
                    .entry(place.clone())
                    .or_default()
                    .push(json!(hex::encode(bytes))),
                None => items
                    .iter()
                    .for_each(|item| harvest(item, place, texts, numbers)),
            }
        }
        Value::Object(map) => {
            // A table's keys are values too; its rows share one place.
            let table = map.len() > 40
                || map
                    .keys()
                    .any(|k| k.len() >= 20 || k.parse::<u64>().is_ok());
            for (key, item) in map {
                let end = place.len();
                place.push('/');
                if table {
                    texts
                        .entry(format!("{place}key"))
                        .or_default()
                        .push(json!(key));
                    if let Ok(n) = key.parse::<u64>() {
                        numbers
                            .entry(format!("{place}key"))
                            .or_default()
                            .push(json!(n));
                    }
                } else {
                    place.push_str(key);
                }
                harvest(item, place, texts, numbers);
                place.truncate(end);
            }
        }
        _ => {}
    }
}

type Shelves = BTreeMap<String, Vec<Value>>;

/// Different values of every place, a few of each.
fn a_few_of_each(shelves: &Shelves) -> Vec<Value> {
    let mut seen = std::collections::BTreeSet::new();
    shelves
        .values()
        .flat_map(|shelf| {
            let step = (shelf.len() / 8).max(1);
            shelf.iter().step_by(step)
        })
        .filter(|value| seen.insert(value.to_string()))
        .cloned()
        .collect()
}

/// The same doors on a chain that has lived: names, objects, offers, swaps,
/// pools and committees are there, and the caller names them. A handler that
/// answers "not found" on an empty state runs its real arithmetic only here.
/// A read also writes nothing: the state root is the same after each method.
#[tokio::test]
async fn no_method_panics_on_a_chain_that_has_lived() {
    let state = super::random_history::lived_state();
    let params = StateSnapshotV2Params {
        height: state.current_block_height,
        block_hash: String::new(),
        genesis_hash: String::new(),
        chain_id: 45262,
        finalized_height: 0,
        finalized_hash: String::new(),
        finality_certificates: vec![],
    };
    let file = serde_json::to_value(StateSnapshotV2::from_state(&state, params)).expect("JSON");
    let (mut texts, mut numbers) = (Shelves::new(), Shelves::new());
    harvest(&file, &mut String::new(), &mut texts, &mut numbers);
    let (texts, numbers) = (a_few_of_each(&texts), a_few_of_each(&numbers));
    assert!(texts.len() > 300, "read {} texts", texts.len());

    let mut blockchain = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
    blockchain.state = state;
    let (actor, chain) = ChainActor::new(blockchain);
    tokio::spawn(async move { actor.run().await });
    let node = Node::new(chain.clone()).expect("node");
    let server = RpcServer::with_security_and_mode(
        chain,
        node.get_client(),
        RpcSecurityConfig::operator_default(),
        RpcMode::Operator,
    );
    let methods: Methods = server.into_rpc().into();
    let fields = request_fields();
    let root = || async {
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "bud_getAccountProof",
            "params": ["01".repeat(32)] });
        let call = methods.raw_json_request(&body.to_string(), 8).await;
        call.expect("a call").0.get().to_owned()
    };
    let first = root().await;
    assert!(first.contains("\"result\""), "{first}");

    let mut dice = Dice(0x11FE_D57A_7E00);
    let mut answering = 0u32;
    for (name, types) in declared_methods() {
        let begun = std::time::Instant::now();
        let mut broken = Vec::new();
        let mut spoke = false;
        // The peer doors wait for a running network, which this node has not.
        let calls = if types.is_empty() || name.starts_with("bud_admin") {
            1
        } else {
            texts.len() + 60
        };
        for turn in 0..calls {
            let args: Vec<Value> = types
                .iter()
                .map(|ty| dice.lived(ty, &fields, &texts, &numbers, turn))
                .collect();
            let body = json!({ "jsonrpc": "2.0", "id": 1, "method": name, "params": args });
            let call =
                AssertUnwindSafe(async { methods.raw_json_request(&body.to_string(), 8).await });
            match call.catch_unwind().await {
                Ok(Ok((answer, _))) => {
                    let answer: Value = serde_json::from_str(answer.get()).expect("JSON");
                    spoke |= answer
                        .get("result")
                        .is_some_and(|r| !r.is_null() && *r != json!([]) && *r != json!({}));
                }
                Ok(Err(e)) => broken.push(format!("{e} on {args:?}")),
                Err(_) => broken.push(format!("panicked on {args:?}")),
            }
        }
        assert!(broken.is_empty(), "{name}: {broken:#?}");
        answering += u32::from(spoke);
        // One slow read, repeated, holds up the task that applies blocks.
        let each = begun.elapsed() / u32::try_from(calls).expect("a count");
        assert!(
            calls == 1 || each < Duration::from_millis(20),
            "{name} takes {each:?} a call"
        );
        assert_eq!(
            root().await,
            first,
            "{name} changed the state or stopped the chain actor"
        );
    }
    assert!(answering > 90, "only {answering} methods found a row");
}
