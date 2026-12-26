//! QR videos through the client: the device writes and plays them, the
//! network carries symbols. Needs `--features machine`.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a test stops where it fails"
)]

mod support;

use bud_client::blocking::{run, Threads};
use bud_client::{get, put, read_range, Lean, PutOptions, Seal, Stored};
use bud_core::content_id::ContentKey;
use bud_core::film::film_name;
use bud_core::ids::ObjectKey;
use std::sync::atomic::Ordering;
use support::{pages, Chain};

fn chain() -> Chain {
    let chain = Chain::default();
    chain.films.store(true, Ordering::SeqCst);
    chain
}

fn store(chain: &Chain, content: &[u8], options: &PutOptions) -> Stored {
    let dir = tempfile::tempdir().unwrap();
    run(put(&Threads(chain), &content, options, dir.path())).unwrap()
}

fn key_of(stored: &Stored) -> ObjectKey {
    hex::decode(&stored.object).unwrap().try_into().unwrap()
}

fn read(chain: &Chain, stored: &Stored, key: Option<&ContentKey>) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    run(get(&Threads(chain), &key_of(stored), key, &mut out)).map_err(|e| e.to_string())?;
    Ok(out)
}

fn sealed(key: u8) -> PutOptions {
    PutOptions {
        seal: Some(Seal {
            key: ContentKey([key; 32]),
            salt: Some([9; 32]),
        }),
        ..PutOptions::default()
    }
}

#[test]
fn a_content_is_put_as_a_video_and_played_back() {
    let chain = chain();
    let first = store(&chain, &pages(0), &PutOptions::default());
    assert_eq!(first.record.codec, bud_codec::QRV);
    assert!(first.sources.is_empty());
    assert_eq!(read(&chain, &first, None).unwrap(), pages(0));

    // The next version is found near the first and leans on it.
    let second = store(&chain, &pages(1), &PutOptions::default());
    assert_eq!(second.sources, std::slice::from_ref(&first.object));
    assert!(second.record.object_len * 4 < first.record.object_len);
    assert_eq!(read(&chain, &second, None).unwrap(), pages(1));
    // A range of a video is a range of what it plays.
    let mut out = Vec::new();
    let threads = Threads(&chain);
    run(read_range(&threads, &key_of(&second), 100, 900, &mut out)).unwrap();
    assert_eq!(out, pages(1)[100..900]);

    // The version before, by name of the object; or nothing at all.
    let on = |lean| PutOptions {
        lean,
        ..PutOptions::default()
    };
    let third = store(&chain, &pages(2), &on(Lean::On(vec![key_of(&second)])));
    assert_eq!(third.sources, [second.object]);
    assert_eq!(read(&chain, &third, None).unwrap(), pages(2));
    let alone = store(&chain, &pages(3), &on(Lean::On(Vec::new())));
    assert!(alone.sources.is_empty());
}

#[test]
fn a_sealed_video_asks_nobody_and_opens_with_its_key() {
    let chain = chain();
    store(&chain, &pages(0), &PutOptions::default());
    chain.methods.lock().unwrap().clear();
    let stored = store(&chain, &pages(1), &sealed(7));
    let asked = chain.methods.lock().unwrap().clone();
    assert!(
        asked.iter().all(|m| !m.contains("Find")),
        "what a sealed content is near to stays here: {asked:?}"
    );
    // The record says nothing of the video.
    assert_eq!(stored.record.codec, 0);
    assert!(stored.sources.is_empty() && stored.record.reference.name.is_none());
    assert!(stored.record.object_len < pages(1).len() as u64);
    let key = ContentKey([7; 32]);
    assert_eq!(read(&chain, &stored, Some(&key)).unwrap(), pages(1));
    assert!(read(&chain, &stored, None).is_err());
    assert!(read(&chain, &stored, Some(&ContentKey([8; 32]))).is_err());
    // Run again with the key and the salt it is the same object.
    let again = PutOptions {
        registered: true,
        ..sealed(7)
    };
    assert_eq!(store(&chain, &pages(1), &again).object, stored.object);
}

#[test]
fn a_device_without_the_machine_says_so() {
    let chain = chain();
    let stored = store(&chain, &pages(0), &PutOptions::default());
    chain.films.store(false, Ordering::SeqCst);
    let why = read(&chain, &stored, None).unwrap_err();
    assert!(why.contains("bud storage get"), "{why}");
    // And stores the way it always did.
    let plain = store(&chain, &pages(5), &PutOptions::default());
    assert_ne!(plain.record.codec, bud_codec::QRV);
    assert_eq!(plain.record.reference.name, Some(film_name(&pages(5))));
}
