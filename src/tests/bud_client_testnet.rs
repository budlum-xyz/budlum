//! `crates/bud-client` against this node's own answers: the plan it prices
//! by, the record it reads back and the placement it cuts and fetches
//! shares by come from the registry through the storage service.

use crate::bud::params::BudParams;
use crate::bud::registry::{BudRegistry, Registered};
use crate::bud::rpc::BudRpcService;
use crate::bud::view::MemorySymbolNetwork;
use bud_client::blocking::{run, Device, Threads};
use bud_client::{get, put, read_range, PutOptions, Registration, Seal};
use bud_core::content_id::ContentKey;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

struct Node {
    registry: Mutex<BudRegistry>,
    service: Mutex<BudRpcService>,
    held: Mutex<BTreeMap<(String, String, u64, u64), Value>>,
}

impl Node {
    fn testnet() -> Self {
        let mut registry = BudRegistry::with_full_custodians(40);
        registry.set_params(BudParams::NEW_CHAIN);
        Self {
            registry: Mutex::new(registry),
            service: Mutex::default(),
            held: Mutex::default(),
        }
    }
}

fn text(p: &Value, at: &str) -> String {
    p.get(at)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

impl Device for Node {
    fn call(&self, method: &str, p: &Value) -> Result<Value, String> {
        let number = |at: &str| p.get(at).and_then(Value::as_u64).unwrap_or(0);
        let of = |esi| (text(p, "object"), text(p, "holder"), number("segment"), esi);
        match method {
            // The holders: what was put is what is served.
            "bud_storagePutSymbols" => {
                let items = p.get("items").and_then(Value::as_array).unwrap();
                let mut held = self.held.lock().unwrap();
                for item in items {
                    let esi = item.pointer("/symbol/esi").and_then(Value::as_u64).unwrap();
                    held.insert(of(esi), item.clone());
                }
                Ok(json!({ "relay_error": null }))
            }
            "bud_storageGetSymbols" => {
                let first = number("first_esi");
                let held = self.held.lock().unwrap();
                let items: Vec<&Value> = held
                    .range(of(first)..of(first + number("count")))
                    .map(|(_, item)| item)
                    .collect();
                Ok(json!({ "items": items }))
            }
            _ => self.service.lock().unwrap().handle(
                method,
                p,
                &self.registry.lock().unwrap(),
                &MemorySymbolNetwork::default(),
                1,
            ),
        }
    }

    fn register(&self, registration: &Registration) -> Result<(), String> {
        let new = self
            .registry
            .lock()
            .unwrap()
            .register_object(
                [7; 32],
                registration.record.clone(),
                1,
                registration.lifetime_epochs,
            )
            .map_err(|e| format!("{e:?}"))?;
        assert!(matches!(new, Registered::New(_)));
        Ok(())
    }

    fn wait(&self, _: Duration) {
        // The epoch whose seed draws the placement comes.
        self.registry.lock().unwrap().place_pending(1);
    }
}

#[test]
fn bud_client_is_open_on_testnet() {
    let node = Node::testnet();
    let host = Threads(&node);
    let dir = tempfile::tempdir().unwrap();
    let content = b"a page stores and a phone reads\n".repeat(9_000);
    let source: &[u8] = &content;
    let key = ContentKey([5; 32]);
    let seal = Seal {
        key: key.clone(),
        salt: None,
    };
    for seal in [None, Some(seal)] {
        let options = PutOptions {
            days: 30,
            seal: seal.clone(),
            ..PutOptions::default()
        };
        let stored = run(put(&host, &source, &options, dir.path())).unwrap();
        assert_eq!(stored.undelivered, 0);
        assert!(stored.fee_atoms > 0);
        let object = hex::decode(&stored.object).unwrap().try_into().unwrap();
        let mut whole = Vec::new();
        let opened = seal.as_ref().map(|s| &s.key);
        run(get(&host, &object, opened, &mut whole)).unwrap();
        assert_eq!(whole, content);
        if seal.is_none() {
            let mut range = Vec::new();
            run(read_range(&host, &object, 50, 5_050, &mut range)).unwrap();
            assert_eq!(range, content[50..5_050]);
        }
    }
}
