//! What a node answers and codes, as JSON for `js/test.mjs`: the plan of
//! every class on a new chain, and the record of pinned content. Run it
//! with `--features zstd-c,machine`, the node's own encoder and the QR videos of
//! the command line.
#![allow(clippy::unwrap_used, reason = "a test tool stops where it fails")]

#[path = "../tests/support/mod.rs"]
#[allow(dead_code, reason = "the tests use the rest")]
mod support;

use bud_core::limits::Profile;
use bud_core::params::BudParams;
use bud_core::placement::Durability;
use bud_core::stream::StreamUpload;
use serde_json::{json, Value};

fn main() {
    let params = BudParams::NEW_CHAIN;
    let plans: serde_json::Map<String, Value> = Durability::ALL
        .into_iter()
        .map(|c| (c.name().to_owned(), support::plan(&params, c)))
        .collect();
    let dir = std::env::temp_dir();
    let records: Vec<Value> = [0usize, 5_000, 300_000, 13_000_000]
        .into_iter()
        .map(|len| {
            let content = support::noise(len);
            let source: &[u8] = &content;
            let plan = support::plan_of(&params, Durability::default());
            let up = StreamUpload::public(&source, &Profile::P0, &params.limits, plan, &dir);
            json!({ "len": len, "record": up.unwrap().record().unwrap().0 })
        })
        .collect();
    println!(
        "{}",
        json!({ "plans": plans, "records": records, "films": films() })
    );
}

/// The videos this processor's own build writes: a page writes the same
/// bytes. `lean` names the version a content is laid beside.
#[cfg(feature = "machine")]
fn films() -> Vec<Value> {
    [(0u32, None), (1, Some(0u32))]
        .into_iter()
        .map(|(version, lean)| {
            let content = support::pages(version);
            let content: &[u8] = &content;
            let near: Vec<Vec<u8>> = lean.into_iter().map(support::pages).collect();
            let film = bud_client::machine::write(&content, &near).unwrap();
            json!({ "version": version, "lean": lean, "film": hex::encode(film) })
        })
        .collect()
}

#[cfg(not(feature = "machine"))]
const fn films() -> Vec<Value> {
    Vec::new()
}
