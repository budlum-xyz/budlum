//! Every RPC method called with the numbers and strings a careless or hostile
//! client sends: `u64::MAX`, zero, an empty string, a value of the wrong kind.
//!
//! A release node aborts on a panic and on an overflow, so a method that
//! panics on its arguments is a method that stops the node. The argument
//! types are read from `src/rpc/api.rs`, so a new method is covered on the
//! day it is declared.

use crate::chain::blockchain::Blockchain;
use crate::chain::chain_actor::ChainActor;
use crate::consensus::pow::PoWEngine;
use crate::network::node::Node;
use crate::rpc::api::BudlumApiServer;
use crate::rpc::server::RpcServer;
use futures::FutureExt;
use jsonrpsee::core::server::Methods;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;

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
