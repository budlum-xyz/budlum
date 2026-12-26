//! A chain and its holders in memory, behind the calls a client makes.

use bud_client::blocking::Device;
use bud_client::{Progress, Registration, Stage};
use bud_core::limits::Profile;
use bud_core::params::BudParams;
use bud_core::pipeline::{ObjectRecord, SpacePlan};
use bud_core::placement::Durability;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::Duration;

/// Bytes of pseudo-random content: no codec shortens it, so every encoder
/// makes the same object of it. `js/test.mjs` makes the same bytes.
pub fn noise(len: usize) -> Vec<u8> {
    let mut x = 0x9E37_79B9u32;
    let mut out = Vec::with_capacity(len + 4);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        out.extend_from_slice(&x.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// How that chain codes an object of `class`.
pub fn plan_of(params: &BudParams, class: Durability) -> SpacePlan {
    SpacePlan::of(&Profile::P0, params, 0, class).unwrap()
}

/// What `bud_storagePlan` answers on a chain born with this build's
/// parameters, the fields a client reads.
pub fn plan(params: &BudParams, class: Durability) -> Value {
    let full = plan_of(params, class).full;
    json!({
        "registrable": true,
        "full_holders": 40,
        "needed_holders": params.placement.min_full_holders,
        "lifetime_epochs": 1_000,
        "standalone": { "fee_atoms": 12_345 },
        "limits": params.limits,
        "symbols_per_segment": full,
        "placement_rule": 2,
        "class": class,
        "placement": params.placement,
    })
}

type Held = BTreeMap<(String, u64, u64), Value>;

/// The chain, two holders and their gateway.
#[derive(Default)]
pub struct Chain {
    pub records: Mutex<BTreeMap<String, Value>>,
    pub held: Mutex<Held>,
    /// Segments asked of holders, in order, once each time it changes.
    pub asked: Mutex<Vec<(String, u64)>>,
    pub stages: Mutex<Vec<Stage>>,
    /// Looks at a placement before it is drawn.
    pub undrawn: AtomicU32,
    /// Calls refused for their rate before one is answered.
    pub refusals: AtomicU32,
    /// The first holder answers forged symbols.
    pub forging: AtomicBool,
    /// The second holder's node is away.
    pub away: AtomicBool,
}

const HOLDERS: [[u8; 32]; 2] = [[1; 32], [2; 32]];

impl Chain {
    fn record(&self, object: &str) -> Option<(ObjectRecord, Value)> {
        let row = self.records.lock().unwrap().get(object).cloned()?;
        let record = serde_json::from_value(row.get("record")?.clone()).ok()?;
        Some((record, row))
    }

    /// Put an object on the chain: what a wallet's transaction does.
    pub fn include(&self, record: &ObjectRecord, bases: &[[u8; 32]]) {
        let mut row = json!({ "status": "live", "record": record });
        if !bases.is_empty() {
            row["bases"] = bases.iter().map(hex::encode).collect();
        }
        self.records
            .lock()
            .unwrap()
            .insert(hex::encode(record.commitment), row);
    }

    fn takes(&self, counter: &AtomicU32) -> bool {
        counter
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
    }
}

impl Device for Chain {
    fn call(&self, method: &str, p: &Value) -> Result<Value, String> {
        let object = p["object"].as_str().unwrap_or_default().to_owned();
        let segment = p["segment"].as_u64().unwrap_or(0);
        match method {
            "bud_storagePlan" => {
                let class = Durability::ALL
                    .into_iter()
                    .find(|c| Some(c.name()) == p["class"].as_str())
                    .ok_or("no such class")?;
                Ok(plan(&BudParams::NEW_CHAIN, class))
            }
            "bud_storageGetObject" => Ok(self
                .record(&object)
                .map_or(json!({ "status": "unknown" }), |(_, row)| row)),
            "bud_storageGetPlacement" => {
                if self.takes(&self.undrawn) {
                    return Ok(json!({ "status": "live" }));
                }
                let (record, _) = self.record(&object).ok_or("unknown object")?;
                let count = record
                    .object_len
                    .div_ceil(record.profile.segment_bytes())
                    .max(1);
                let space = record.spaces().at(segment, count);
                let first = space / 2;
                Ok(json!({ "status": "live", "shares": [
                    { "validator": hex::encode(HOLDERS[0]), "class": "Full",
                      "first_esi": 0, "symbols": first },
                    { "validator": hex::encode(HOLDERS[1]), "class": "Full",
                      "first_esi": first, "symbols": space - first },
                ]}))
            }
            "bud_storagePutSymbols" => {
                if self.takes(&self.refusals) {
                    return Err("symbol request rate limit: Exceeded".to_owned());
                }
                let holder = p["holder"].as_str().unwrap_or_default();
                if self.away.load(Ordering::SeqCst) && holder == hex::encode(HOLDERS[1]) {
                    return Ok(json!({ "stored": 0, "relay_error": "no route" }));
                }
                let items = p["items"].as_array().ok_or("no items")?;
                assert!(items.len() <= 64, "the door takes 64 symbols");
                let mut held = self.held.lock().unwrap();
                for item in items {
                    let esi = item["symbol"]["esi"].as_u64().ok_or("no esi")?;
                    held.insert((object.clone(), segment, esi), item.clone());
                }
                Ok(json!({ "stored": items.len(), "relay_error": null }))
            }
            "bud_storageGetSymbols" => {
                if self.takes(&self.refusals) {
                    return Err("symbol request rate limit: Exceeded".to_owned());
                }
                {
                    let mut asked = self.asked.lock().unwrap();
                    let row = (object.clone(), segment);
                    if asked.last() != Some(&row) {
                        asked.push(row);
                    }
                }
                let first = p["first_esi"].as_u64().ok_or("no first_esi")?;
                let count = p["count"].as_u64().ok_or("no count")?;
                let held = self.held.lock().unwrap();
                let mut items: Vec<Value> = held
                    .range((object.clone(), segment, first)..(object, segment, first + count))
                    .map(|(_, item)| item.clone())
                    .collect();
                let first_holder = p["holder"].as_str() == Some(&hex::encode(HOLDERS[0]));
                if self.forging.load(Ordering::SeqCst) && first_holder {
                    for item in &mut items {
                        let byte = &mut item["symbol"]["data"][0];
                        *byte = json!(byte.as_u64().unwrap_or(0) ^ 1);
                    }
                }
                Ok(json!({ "items": items, "symbols": [] }))
            }
            other => Err(format!("no method {other}")),
        }
    }

    fn register(&self, registration: &Registration) -> Result<(), String> {
        assert_eq!(
            registration.object,
            hex::encode(registration.record.commitment)
        );
        assert!(registration.max_fee_atoms >= registration.fee_atoms);
        self.include(&registration.record, &[]);
        Ok(())
    }

    fn progress(&self, progress: Progress) {
        let mut stages = self.stages.lock().unwrap();
        if stages.last() != Some(&progress.stage) {
            stages.push(progress.stage);
        }
    }

    fn wait(&self, _: Duration) {}
}
