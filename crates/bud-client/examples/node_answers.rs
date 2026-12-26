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
        json!({ "plans": plans, "records": records, "films": films(), "links": links() })
    );
}

/// Two links and the sealed volumes they lead to, one with a passphrase.
fn links() -> Vec<Value> {
    use bud_core::content_id::ContentId;
    use bud_core::link::Link;
    use bud_core::sealed_volume::{encode_items, item_kind, seal, Class, Frame, Item};
    ["", "a passphrase"]
        .into_iter()
        .map(|word| {
            let link = Link::new(!word.is_empty(), 0);
            let body = b"dear friend".to_vec();
            let items = encode_items(&[Item {
                slot: 7,
                salt: [1; 16],
                kind: item_kind::FILE,
                part: 0,
                parts: 1,
                digest: ContentId::public(&body).digest,
                content_len: body.len() as u64,
                owner: [2; 32],
                owner_blind: [3; 16],
                meta: br#"{"name":"letter.txt","kind":"text/plain"}"#.to_vec(),
                body,
            }]);
            let frame = Frame {
                volume_no: 1,
                blind: [4; 32],
                refs: Vec::new(),
                codec: 0,
                raw_len: items.len() as u64,
                payload: items,
            };
            let key = link.key(word).unwrap();
            let volume = seal(Class::S, &frame.encode(), &key, &[5; 32]).unwrap();
            json!({ "address": link.path(), "word": word, "volume": hex::encode(volume) })
        })
        .collect()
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
