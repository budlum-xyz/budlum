//! The client against a chain in memory: what is put is read back, and
//! nothing the gateway answers is trusted.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "a test stops where it fails"
)]

mod support;

use bud_client::blocking::{run, Threads};
use bud_client::{get, put, read_range, Error, PutOptions, Seal, Stage, Stored};
use bud_core::composite::{map_over, part_key, MapChild};
use bud_core::content_id::ContentKey;
use bud_core::ids::ObjectKey;
use bud_core::limits::Profile;
use bud_core::params::BudParams;
use bud_core::pipeline::prepare_sealed_map;
use bud_core::placement::Durability;
use bud_core::stream::{ObjectView, StreamUpload};
use std::sync::atomic::Ordering;
use support::{noise, plan_of, Chain};

fn store(chain: &Chain, content: &[u8], options: &PutOptions) -> Result<Stored, Error> {
    let dir = tempfile::tempdir().unwrap();
    run(put(&Threads(chain), &content, options, dir.path()))
}

fn key_of(stored: &Stored) -> ObjectKey {
    hex::decode(&stored.object).unwrap().try_into().unwrap()
}

fn read(chain: &Chain, object: &ObjectKey, key: Option<&ContentKey>) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    let len = run(get(&Threads(chain), object, key, &mut out))?;
    assert_eq!(len, out.len() as u64);
    Ok(out)
}

fn text(len: usize) -> Vec<u8> {
    b"Budlum stores the shortest complete representation.\n"
        .iter()
        .copied()
        .cycle()
        .take(len)
        .collect()
}

#[test]
fn what_is_put_is_read_back_public_and_sealed() {
    let two_segments = usize::try_from(Profile::P0.segment_bytes()).unwrap() + 4_321;
    for content in [Vec::new(), text(700), noise(100_000), noise(two_segments)] {
        let chain = Chain::default();
        chain.undrawn.store(3, Ordering::SeqCst);
        let open = store(&chain, &content, &PutOptions::default()).unwrap();
        assert_eq!(open.undelivered, 0);
        assert_eq!(read(&chain, &key_of(&open), None).unwrap(), content);
        assert_eq!(
            *chain.stages.lock().unwrap(),
            [
                Stage::Coding,
                Stage::Registering,
                Stage::Placing,
                Stage::Sending,
                Stage::Reading
            ]
        );

        let key = ContentKey([7; 32]);
        let options = PutOptions {
            seal: Some(Seal {
                key: key.clone(),
                salt: None,
            }),
            ..PutOptions::default()
        };
        let sealed = store(&chain, &content, &options).unwrap();
        assert_ne!(sealed.object, open.object);
        assert_eq!(read(&chain, &key_of(&sealed), Some(&key)).unwrap(), content);
        assert!(read(&chain, &key_of(&sealed), None).is_err());
        let wrong = ContentKey([8; 32]);
        assert!(read(&chain, &key_of(&sealed), Some(&wrong)).is_err());
    }
}

/// The content no codec shortens is one object, whoever codes it: this
/// build has the pure-Rust encoder and the node has libzstd.
#[test]
fn a_browser_build_codes_the_same_record_as_the_node() {
    let content = noise(300_000);
    let chain = Chain::default();
    let stored = store(&chain, &content, &PutOptions::default()).unwrap();
    // The node's own path: the streaming coder over a file.
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("content");
    std::fs::write(&file, &content).unwrap();
    let source = bud_core::stream::FileSource::open(&file).unwrap();
    let node = StreamUpload::public(
        &source,
        &Profile::P0,
        &BudParams::NEW_CHAIN.limits,
        plan_of(&BudParams::NEW_CHAIN, Durability::default()),
        dir.path(),
    )
    .unwrap()
    .record()
    .unwrap()
    .0;
    assert_eq!(stored.record, node);
}

#[test]
fn a_range_is_read_from_the_segments_that_hold_it() {
    let segment = usize::try_from(Profile::P0.segment_bytes()).unwrap();
    let content = noise(3 * segment);
    let chain = Chain::default();
    let stored = store(&chain, &content, &PutOptions::default()).unwrap();
    let object = key_of(&stored);
    let mut out = Vec::new();
    let start = 2 * segment as u64 + 500;
    let threads = Threads(&chain);
    run(read_range(
        &threads,
        &object,
        start,
        start + 70_000,
        &mut out,
    ))
    .unwrap();
    assert_eq!(out, content[2 * segment + 500..2 * segment + 70_500]);
    // The first segment is read for the header alone.
    let asked = chain.asked.lock().unwrap().clone();
    assert_eq!(asked, [(stored.object.clone(), 0), (stored.object, 2)]);
    let past = content.len() as u64 + 1;
    assert!(run(read_range(&threads, &object, 0, past, &mut Vec::new())).is_err());
}

#[test]
fn a_forged_symbol_never_reaches_the_reader() {
    let content = noise(200_000);
    let chain = Chain::default();
    let stored = store(&chain, &content, &PutOptions::default()).unwrap();
    chain.forging.store(true, Ordering::SeqCst);
    // The honest holder's half is repair symbols of a short object and
    // decodes it alone, or the view fails: never other bytes.
    match read(&chain, &key_of(&stored), None) {
        Ok(read) => assert_eq!(read, content),
        Err(e) => assert!(matches!(e, Error::Object(_)), "{e}"),
    }
}

#[test]
fn a_rate_refusal_is_sent_again_and_an_absent_holder_is_counted() {
    let content = noise(400_000);
    let chain = Chain::default();
    chain.refusals.store(9, Ordering::SeqCst);
    chain.away.store(true, Ordering::SeqCst);
    let stored = store(&chain, &content, &PutOptions::default()).unwrap();
    assert!(stored.undelivered > 0);
    assert_eq!(read(&chain, &key_of(&stored), None).unwrap(), content);
    // The same source finishes the upload once the holder is back.
    chain.away.store(false, Ordering::SeqCst);
    let again = PutOptions {
        registered: true,
        ..PutOptions::default()
    };
    let finished = store(&chain, &content, &again).unwrap();
    assert_eq!(finished.object, stored.object);
    assert_eq!(finished.undelivered, 0);
    // Other content is no object of the chain.
    let other = store(&chain, &noise(400_004), &again);
    assert!(matches!(other, Err(Error::Host(_))));
}

#[test]
fn a_sealed_map_opens_through_its_bases() {
    let chain = Chain::default();
    let top = ContentKey([9; 32]);
    let parts = [noise(50_000), text(90_000)];
    let children: Vec<MapChild> = (0u64..)
        .zip(&parts)
        .map(|(i, part)| {
            let options = PutOptions {
                seal: Some(Seal {
                    key: part_key(&top, i),
                    salt: None,
                }),
                ..PutOptions::default()
            };
            let stored = store(&chain, part, &options).unwrap();
            MapChild {
                key: key_of(&stored),
                digest: stored.record.content_id.digest,
                len: part.len() as u64,
                own: true,
            }
        })
        .collect();
    let map = map_over(&children).unwrap();
    let limits = BudParams::NEW_CHAIN.limits;
    let plan = plan_of(&BudParams::NEW_CHAIN, Durability::default());
    let up = prepare_sealed_map(&map.payload, &top, [3; 32], &map.bases, &limits, plan).unwrap();
    chain.include(&up.record, &map.bases);
    for (i, symbols) in (0u64..).zip(&up.segments) {
        let path = up.segment_path(i).unwrap();
        let all = bud_core::client::Share {
            mobile: false,
            segment: i,
            first_esi: 0,
            symbols: u32::try_from(symbols.len()).unwrap(),
            holder: [1; 32],
        };
        let object = up.record.commitment;
        for items in bud_core::client::cut_share(&object, symbols, &path, None, &all).unwrap() {
            for item in items {
                chain.held.lock().unwrap().insert(
                    (hex::encode(object), i, u64::from(item.symbol.esi)),
                    serde_json::to_value(item).unwrap(),
                );
            }
        }
    }
    let whole = read(&chain, &up.record.commitment, Some(&top)).unwrap();
    assert_eq!(whole, parts.concat());
}

/// A view waits for a segment that did not decode and takes it again.
#[test]
fn a_view_takes_the_same_segment_again() {
    let content = noise(10_000);
    let chain = Chain::default();
    let stored = store(&chain, &content, &PutOptions::default()).unwrap();
    let mut view = ObjectView::new(&stored.record, None).unwrap();
    let mut out = Vec::new();
    assert!(view
        .push(bud_core::stream::SegmentFetch::default(), &mut out)
        .is_err());
    assert_eq!(view.wants(), Some(0));
    assert!(out.is_empty());
}
