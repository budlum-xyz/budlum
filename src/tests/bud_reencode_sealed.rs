//! Difference first, then the seal: a sealed object carries its QR video
//! inside, and only its owner writes it again.

use super::bud_film::{plan, registry, video};
use crate::bud::content_id::{ContentIdKind, ContentKey};
use crate::bud::film::{film_name, Cover};
use crate::bud::limits::{BudLimits, Profile};
use crate::bud::pipeline::ObjectRecord;
use crate::bud::registry::{BudQuery, BudRegistry, Registered, RegistryError};
use crate::bud::seal::Padding;
use crate::bud::stream::{
    taken, view_object_reader_or_film, FileSource, MadeFilm, Seen, StreamUpload,
};

const OWNER: [u8; 32] = [1; 32];
const OTHER: [u8; 32] = [2; 32];
const KEY: [u8; 32] = [7; 32];
const LIFE: u64 = 20_000;

fn content(seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9) | 1;
    (0..60_000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 11) as u8
        })
        .collect()
}

/// The sealed upload of `content` as the video `film`: its record and the
/// object's bytes.
fn sealed(content: &[u8], film: &[u8], salt: u8) -> (ObjectRecord, Vec<u8>) {
    let dir = tempfile::tempdir().unwrap();
    let (file, made) = (dir.path().join("content"), dir.path().join("film"));
    std::fs::write(&file, content).unwrap();
    std::fs::write(&made, film).unwrap();
    let source = FileSource::open(&file).unwrap();
    let up = StreamUpload::film(
        &source,
        Some((ContentKey(KEY), [salt; 32])),
        MadeFilm {
            file: taken(made),
            len: film.len() as u64,
            sources: &[],
        },
        &Profile::P0,
        &BudLimits::TESTNET,
        plan(),
    )
    .unwrap()
    .padded(Padding::Padme)
    .unwrap();
    let (record, _) = up.record().unwrap();
    let mut bytes = Vec::new();
    up.for_each_segment_bytes(|segment| {
        bytes.extend_from_slice(segment);
        Ok(())
    })
    .unwrap();
    (record, bytes)
}

#[test]
fn a_sealed_object_carries_its_difference_video_inside_its_seal() {
    let near = film_name(&content(2));
    let film = video(&content(1), &[near]);
    let (record, bytes) = sealed(&content(1), &film, 3);
    assert_eq!(record.content_id.kind, ContentIdKind::Sealed);
    assert_eq!(record.content_id.len, 0, "the length is not told");
    assert!(record.object_len < 8_192, "the seal is around the video");
    // Neither the video's mark nor the name it leans on is seen outside.
    for hidden in [&b"BQV3"[..], &near] {
        assert!(!bytes.windows(hidden.len()).any(|w| w == hidden));
    }
    let mut inside = Vec::new();
    let mut reader = bytes.as_slice();
    let seen =
        view_object_reader_or_film(&record, Some(&ContentKey(KEY)), &mut reader, &mut inside)
            .unwrap();
    assert!(matches!(seen, Seen::Film(_)));
    assert_eq!(inside, film);
    assert_eq!(Cover::read(&inside).unwrap().sources, vec![near]);
    // Another key opens nothing.
    let mut reader = bytes.as_slice();
    let other = ContentKey([8; 32]);
    assert!(
        view_object_reader_or_film(&record, Some(&other), &mut reader, &mut Vec::new()).is_err()
    );
}

#[test]
fn a_sealed_record_names_no_reference() {
    let names = [film_name(&content(2)), film_name(&content(3))];
    let (record, _) = sealed(&content(1), &video(&content(1), &names), 3);
    assert_eq!(record.codec, 0);
    assert_eq!(record.reference, Default::default());
    // The chain takes no record that tells more.
    let mut r = registry();
    let (old, new) = pair(&mut r);
    let mut telling = r.object(&new).unwrap().record.clone();
    telling.codec = bud_codec::QRV;
    let epoch = r.epoch();
    assert!(r.register_object(OWNER, telling, epoch, LIFE).is_err());
    assert!(r.reencode_sealed(&OWNER, &old, &new).is_ok());
}

/// A sealed object and the same content sealed again as a shorter video.
fn pair(r: &mut BudRegistry) -> ([u8; 32], [u8; 32]) {
    let long = [video(&content(1), &[]), vec![1; 20_000]].concat();
    let short = video(&content(1), &[film_name(&content(2))]);
    let mut put = |film: &[u8], salt| {
        let record = sealed(&content(1), film, salt).0;
        let epoch = r.epoch();
        let Ok(Registered::New(key)) = r.register_placed(OWNER, record, epoch, LIFE) else {
            panic!("a sealed object registers");
        };
        r.confirm_for_tests(&key);
        key
    };
    (put(&long, 3), put(&short, 4))
}

#[test]
fn only_the_owner_can_reencode_a_sealed_object() {
    let mut r = registry();
    let (old, new) = pair(&mut r);
    let root = r.state_root();
    assert_eq!(
        r.reencode_sealed(&OTHER, &old, &new),
        Err(RegistryError::NotAuthorized)
    );
    // The public way, open to anyone, does not take it.
    assert!(r.reencode_object(OWNER, &old, &new).is_err());
    // An NFT on the old object moves first: its holder loses nothing.
    let nft = [0x44; 32];
    r.bind_nft(nft, OWNER, Some(OWNER), &old).unwrap();
    assert!(r.reencode_sealed(&OWNER, &old, &new).is_err());
    r.move_nft(nft, OWNER, Some(OWNER), &new).unwrap();
    assert_ne!(r.state_root(), root);

    r.reencode_sealed(&OWNER, &old, &new).unwrap();
    let due = r.sealed_reencoding(&old).unwrap().due;
    assert_eq!(due, r.epoch() + r.params().reencode.probation_epochs);
    let answer = r.query_json(&BudQuery::Object(old));
    assert_eq!(answer["sealed_reencoding"]["new"], hex::encode(new));
    assert!(r.reencode_sealed(&OWNER, &old, &new).is_err(), "once");

    // Within the probation the owner alone takes it back.
    assert!(r.rollback_reencode(&OTHER, &old).is_err());
    assert!(r.rollback_reencode(&OWNER, &old).is_err(), "the NFT first");
    r.move_nft(nft, OWNER, Some(OWNER), &old).unwrap();
    r.rollback_reencode(&OWNER, &old).unwrap();
    assert!(r.object(&old).is_some() && r.object(&new).is_none());

    // And after it the old object goes.
    let mut r = registry();
    let (old, new) = pair(&mut r);
    r.reencode_sealed(&OWNER, &old, &new).unwrap();
    let due = r.sealed_reencoding(&old).unwrap().due;
    r.step_reencodings_for_tests(due - 1, 40, 4);
    assert!(r.object(&old).is_some());
    r.step_reencodings_for_tests(due, 40, 4);
    assert!(r.object(&old).is_none() && r.object(&new).is_some());
    assert!(r.rollback_reencode(&OWNER, &old).is_err());
}
