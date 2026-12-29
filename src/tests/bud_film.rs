//! QR videos (codec 29) in the chain's registry: what a record may lean on,
//! what that costs, and that no node opens one.

use crate::bud::content_id::{ContentId, ContentIdKind};
use crate::bud::film::{film_name, FilmError, FilmHead, FilmName};
use crate::bud::limits::{BudLimits, Profile};
use crate::bud::params::BudParams;
use crate::bud::pipeline::{prepare_public_upload, PreparedUpload, SpacePlan};
use crate::bud::placement::Durability;
use crate::bud::registry::{BudRegistry, Registered, RegistryError};
use crate::bud::stream::{taken, FileSource, MadeFilm, StreamUpload};

const OWNER: [u8; 32] = [1; 32];
const OTHER: [u8; 32] = [2; 32];
const LIFE: u64 = 500;

pub(super) fn plan() -> SpacePlan {
    SpacePlan::of(&Profile::P0, &BudParams::NEW_CHAIN, 0, Durability::Kale).unwrap()
}

pub(super) fn registry() -> BudRegistry {
    let mut r = BudRegistry::with_full_custodians(40);
    r.set_params(BudParams::NEW_CHAIN);
    r
}

fn content(seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9) | 1;
    (0..6_000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 11) as u8
        })
        .collect()
}

/// A plain public object.
pub(super) fn plain(content: &[u8]) -> PreparedUpload {
    prepare_public_upload(content, &Profile::P0, &BudLimits::TESTNET, plan()).unwrap()
}

/// A video of `content` whose cover names `names`: a cover as `bud-qrv`
/// writes it, and scenes nothing on a node looks into.
pub(super) fn video(content: &[u8], names: &[FilmName]) -> Vec<u8> {
    let own = film_name(content);
    let mut out = b"BQV3".to_vec();
    out.push(match names.len() {
        0 => 0,
        1 => 1 << 2 | 1 << 5,
        _ => 1 << 2,
    });
    let mut n = content.len();
    while n > 127 {
        out.push((n & 127) as u8 | 128);
        n >>= 7;
    }
    out.push(n as u8);
    out.extend_from_slice(&own[..if content.len() > 64 << 10 { 8 } else { 4 }]);
    if names.len() > 1 {
        out.push(names.len() as u8);
    }
    names.iter().for_each(|n| out.extend_from_slice(n));
    out.extend_from_slice(&[0xA5; 3_500]);
    out
}

/// The upload of that video, its record leaning on `sources`.
pub(super) fn film(
    content: &[u8],
    names: &[FilmName],
    sources: &[[u8; 32]],
) -> (crate::bud::pipeline::ObjectRecord, FilmHead) {
    let dir = tempfile::tempdir().unwrap();
    let (file, made) = (dir.path().join("content"), dir.path().join("film"));
    let bytes = video(content, names);
    std::fs::write(&file, content).unwrap();
    std::fs::write(&made, &bytes).unwrap();
    let source = FileSource::open(&file).unwrap();
    let up = StreamUpload::film(
        &source,
        None,
        MadeFilm {
            file: taken(made),
            len: bytes.len() as u64,
            sources,
        },
        &Profile::P0,
        &BudLimits::TESTNET,
        plan(),
    )
    .unwrap();
    let (record, roots) = up.record().unwrap();
    let head = up.film_head(&roots).unwrap();
    (record, head)
}

fn put(r: &mut BudRegistry, owner: [u8; 32], content: &[u8]) -> [u8; 32] {
    let epoch = r.epoch();
    match r.register_placed(owner, plain(content).record, epoch, LIFE) {
        Ok(Registered::New(key)) => {
            confirm(r, &key);
            key
        }
        other => panic!("{other:?}"),
    }
}

fn confirm(r: &mut BudRegistry, key: &[u8; 32]) {
    r.confirm_for_tests(key);
}

/// Register the video of `content` over `sources`.
fn lean(
    r: &mut BudRegistry,
    owner: [u8; 32],
    content: &[u8],
    sources: &[[u8; 32]],
) -> Result<[u8; 32], RegistryError> {
    let names: Vec<FilmName> = sources
        .iter()
        .map(|s| r.object(s).unwrap().record.reference.name.unwrap())
        .collect();
    let (record, head) = film(content, &names, sources);
    let epoch = r.epoch();
    match r.register_film(owner, record, sources, &head, epoch, LIFE)? {
        Registered::New(key) => {
            r.confirm_for_tests(&key);
            Ok(key)
        }
        Registered::Deduplicated(key) => panic!("{} stood before", hex::encode(key)),
    }
}

/// The dependency rule, read from the lock files: what the node, the gateway
/// and the wallet are built from has no part that opens a video.
#[test]
fn a_node_never_opens_an_object() {
    let root = include_str!("../../Cargo.lock");
    for name in ["bud-qrv", "bud-mix", "preflate-rs"] {
        assert!(
            !root.contains(&format!("name = \"{name}\"")),
            "{name} is in the node's lock file"
        );
    }
    // Without the machine a codec 29 payload is refused, never guessed at.
    assert!(bud_codec::decode(bud_codec::QRV, &video(&content(1), &[]), 6_000).is_err());
}

#[test]
fn a_video_stands_and_keeps_its_source() {
    let mut r = registry();
    let source = put(&mut r, OTHER, &content(1));
    let before = r.object(&source).unwrap().expires_at;
    let key = lean(&mut r, OWNER, &content(2), &[source]).unwrap();
    assert_eq!(r.object(&key).unwrap().record.codec, bud_codec::QRV);
    let (video, stands) = (r.object(&key).unwrap(), r.object(&source).unwrap());
    assert!(stands.expires_at >= video.expires_at && stands.expires_at >= before);
    // Its owner lets go: the source is handed over and outlives the video.
    let epoch = r.epoch();
    r.delete_object(&source, &OTHER, epoch).unwrap();
    assert!(r.object(&source).is_some());
    assert!(r.is_retiring(&source));
    assert_eq!(
        lean(&mut r, OWNER, &content(3), &[source]),
        Err(RegistryError::BadBase("the source is retiring"))
    );
}

#[test]
fn a_record_whose_refs_differ_from_the_cover_is_refused() {
    let mut r = registry();
    let (a, b) = (
        put(&mut r, OTHER, &content(1)),
        put(&mut r, OTHER, &content(2)),
    );
    let name = |c: u32| film_name(&content(c));
    let epoch = r.epoch();
    // The record leans on `b`, the cover names `a`.
    let (record, head) = film(&content(3), &[name(1)], &[b]);
    assert_eq!(
        r.register_film(OWNER, record, &[b], &head, epoch, LIFE),
        Err(RegistryError::BadFilm(FilmError::Sources))
    );
    // The transaction lists another source than the record binds.
    let (record, head) = film(&content(3), &[name(1)], &[a]);
    assert!(matches!(
        r.register_film(OWNER, record.clone(), &[b], &head, epoch, LIFE),
        Err(RegistryError::BadBase(_))
    ));
    // The symbol shown is not the object's.
    let mut wrong = head.clone();
    if let Some(byte) = wrong.symbol.last_mut() {
        *byte ^= 1;
    }
    assert_eq!(
        r.register_film(OWNER, record.clone(), &[a], &wrong, epoch, LIFE),
        Err(RegistryError::BadFilm(FilmError::Unproven))
    );
    // A video under the plain registration shows no cover at all.
    assert!(r
        .register_object(OWNER, record.clone(), epoch, LIFE)
        .is_err());
    let root = r.state_root();
    assert!(r
        .register_film(OWNER, record.clone(), &[b], &head, epoch, LIFE)
        .is_err());
    assert_eq!(r.state_root(), root, "a refusal changes nothing");
    assert!(matches!(
        r.register_film(OWNER, record, &[a], &head, epoch, LIFE),
        Ok(Registered::New(_))
    ));
}

#[test]
fn a_public_object_cannot_reference_a_sealed_one() {
    let mut r = registry();
    let mut record = plain(&content(1)).record;
    record.content_id.kind = ContentIdKind::Sealed;
    record.codec = 0;
    record.reference = Default::default();
    let epoch = r.epoch();
    let Ok(Registered::New(sealed)) = r.register_placed(OWNER, record, epoch, LIFE) else {
        panic!("a sealed object registers");
    };
    let (record, head) = film(&content(2), &[film_name(&content(1))], &[sealed]);
    let epoch = r.epoch();
    assert_eq!(
        r.register_film(OWNER, record, &[sealed], &head, epoch, LIFE),
        Err(RegistryError::BadBase(
            "a public video never leans on sealed content"
        ))
    );
}

#[test]
fn the_read_budget_is_computed_from_records_without_decoding() {
    let mut r = registry();
    let first = put(&mut r, OTHER, &content(1));
    let second = lean(&mut r, OTHER, &content(2), &[first]).unwrap();
    let len = |r: &BudRegistry, k: &[u8; 32]| r.object(k).unwrap().record.object_len;
    let both = len(&r, &first) + len(&r, &second);
    // What a cold reader fetches is the source and all it leans on: at a
    // budget of exactly that the video stands, one byte below it does not.
    let mut params = BudParams::NEW_CHAIN;
    params.refs.read_budget_x = 0;
    params.refs.read_budget_min = both - 1;
    r.set_params(params);
    assert_eq!(
        lean(&mut r, OWNER, &content(3), &[second]),
        Err(RegistryError::BadBase(
            "a cold reader would fetch more than the read budget"
        ))
    );
    params.refs.read_budget_min = both;
    r.set_params(params);
    assert!(lean(&mut r, OWNER, &content(3), &[second]).is_ok());
}

#[test]
fn a_version_chain_restarts_every_sixty_four() {
    let mut r = registry();
    let mut last = put(&mut r, OWNER, &content(1));
    let most = r.params().refs.chain_max_differences;
    assert_eq!(most, 63, "no reader follows more differences");
    for version in 2..2 + most {
        last = lean(&mut r, OWNER, &content(version), &[last]).unwrap();
    }
    // The sixty-fifth version cannot lean on the one before: it stands
    // alone, and the next one leans on it.
    let next = content(2 + most);
    assert_eq!(
        lean(&mut r, OWNER, &next, &[last]),
        Err(RegistryError::BadBase(
            "the row of videos is too long: this version stands alone"
        ))
    );
    let alone = lean(&mut r, OWNER, &next, &[]).unwrap();
    assert!(lean(&mut r, OWNER, &content(3 + most), &[alone]).is_ok());
}

#[test]
fn a_text_finds_its_source_by_name() {
    let mut r = registry();
    let source = put(&mut r, OTHER, &content(1));
    let name = film_name(&content(1));
    assert_eq!(r.find_root(&name), vec![source]);
    assert!(r.find_root(&film_name(&content(9))).is_empty());
    // The index is rebuilt from the records alone.
    let bytes = serde_json::to_vec(&r).unwrap();
    let back: BudRegistry = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(back.find_root(&name), vec![source]);
}

#[test]
fn a_referencing_object_pays_a_tenth_of_its_fee_to_its_references() {
    let mut r = registry();
    let mut sources = [
        put(&mut r, OTHER, &content(1)),
        put(&mut r, OTHER, &content(2)),
        put(&mut r, OTHER, &content(3)),
    ];
    sources.sort_unstable();
    let names: Vec<FilmName> = sources
        .iter()
        .map(|s| r.object(s).unwrap().record.reference.name.unwrap())
        .collect();
    // A video that ends before its sources extends none of them: what they
    // get is the tenth, evenly, the remainder to the first.
    let (record, head) = film(&content(4), &names, &sources);
    let held = |r: &BudRegistry, k: &[u8; 32]| r.object(k).unwrap().endowment.total_deposited;
    let before = sources.map(|s| held(&r, &s));
    let (epoch, life) = (r.epoch(), 50);
    let fees = r
        .film_fees(&OWNER, (&record, &sources, &head), life)
        .unwrap();
    assert_eq!(fees.extensions, 0);
    assert_eq!(fees.reference_share, fees.storage / 10);
    assert!(fees.reference_share > 0);
    r.register_film(OWNER, record, &sources, &head, epoch, life)
        .unwrap();
    let after = sources.map(|s| held(&r, &s));
    let share = fees.reference_share;
    for (i, (a, b)) in after.iter().zip(before).enumerate() {
        let part = share / 3 + if i == 0 { share % 3 } else { 0 };
        let split = crate::bud::fees::FeeSplit::without_gateway(part);
        assert_eq!(a - b, split.endowment_share, "source {i}");
    }
    assert_eq!(ContentId::public(&content(4)).len, 6_000);
}
