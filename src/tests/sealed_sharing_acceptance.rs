//! Sealed content and its sharing, end to end over the registry and the
//! wallet: what the chain and the holders see of a sealed upload, a new
//! device that holds only the seed, a publish that joins the public copy of
//! the same content, and a reseal under a new key after a revocation.

use crate::bud::bof1::Object;
use crate::bud::content_id::ContentIdKind;
use crate::bud::grants::{build_grant, compute_grant_tag, Capsule, GrantPolicy, GrantTerms};
use crate::bud::limits::{BudLimits, Profile};
use crate::bud::meter::Meter;
use crate::bud::pipeline::{
    committed_symbols, decode_object, prepare_public_upload, prepare_sealed_object,
    prepare_sealed_upload, verify_object_symbols, view_sealed, PreparedUpload,
};
use crate::bud::registry::{BudRegistry, Registered};
use crate::bud::visibility::{step, Landing, Move, Visibility};
use crate::bud::wallet_data::{Catalog, CatalogEntry, CatalogOp, DataRoot, EntryVisibility};
use crate::crypto::hpke::HpkeKeyPair;

const P: Profile = Profile {
    id: 0,
    qr_version: 40,
    symbol_size: 128,
    fps: 10,
    k_max: 16,
};
const SEED: [u8; 32] = [0x5Eu8; 32];
const ALICE: [u8; 32] = [1u8; 32];
const BOB: [u8; 32] = [2u8; 32];

fn space() -> u32 {
    committed_symbols(&P, &crate::bud::BudParams::default()).unwrap()
}

fn sealed_upload(root: &DataRoot, index: u64, content: &[u8]) -> PreparedUpload {
    prepare_sealed_upload(
        content,
        &root.content_key(1, index),
        root.seal_salt(1, index, content),
        &P,
        &BudLimits::default(),
        space(),
    )
    .unwrap()
}

/// What the holders of `up` keep: every symbol of every segment.
fn held_bytes(up: &PreparedUpload) -> Vec<u8> {
    up.segments
        .iter()
        .flatten()
        .flat_map(|s| s.data.iter().copied())
        .collect()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Open `up` the way a viewer does: the holders' symbols, checked against
/// the record the chain keeps, then the content key.
fn open(
    r: &BudRegistry,
    up: &PreparedUpload,
    key: &crate::bud::content_id::ContentKey,
) -> Result<Vec<u8>, crate::bud::pipeline::PipelineError> {
    let record = r.object(&up.record.commitment).unwrap().record.clone();
    let verified = verify_object_symbols(&record, up.segments.concat())?;
    view_sealed(&record, key, verified)
}

#[test]
fn a_sealed_upload_shows_neither_its_kind_nor_its_name_nor_its_text() {
    let root = DataRoot::from_seed(&SEED);
    let text = b"Dear diary, the meeting moved to Thursday. ".repeat(40);
    let mut image = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
    image.resize(text.len(), 0x7A);
    let name = "holiday-at-the-lake.png";
    let as_text = sealed_upload(&root, 0, &text);
    let as_image = sealed_upload(&root, 1, &image);

    // The chain keeps the same shape for both: no media type, no length
    // past its padding bucket, no content digest it could look up.
    let (a, b) = (&as_text.record, &as_image.record);
    assert_eq!(a.codec, b.codec, "the outer codec names no media type");
    assert_eq!(a.object_len, b.object_len);
    assert_eq!(a.profile, b.profile);
    for record in [a, b] {
        assert_eq!(record.content_id.kind, ContentIdKind::Sealed);
        assert_eq!(record.content_id.len, 0);
        assert_ne!(
            record.content_id.digest,
            crate::bud::content_id::ContentId::public(&text).digest
        );
        assert_ne!(
            record.content_id.digest,
            crate::bud::content_id::ContentId::public(&image).digest
        );
    }

    // The holders keep ciphertext: no word of the text, no image magic, no
    // name.
    for up in [&as_text, &as_image] {
        let held = held_bytes(up);
        for needle in [
            &b"Dear diary"[..],
            b"Thursday",
            b"\x89PNG",
            b"IHDR",
            name.as_bytes(),
        ] {
            assert!(!contains(&held, needle), "a holder reads {needle:?}");
        }
    }

    // The NFT names the object through a commitment only.
    let meta = root.nft_meta_commitment(&b.commitment, name);
    assert!(!contains(&meta, b"holiday"));

    // The registry entry shows a commitment, an owner and a lifetime.
    let mut r = BudRegistry::with_full_custodians(4);
    r.register_placed(ALICE, as_text.record.clone(), 0, 100)
        .unwrap();
    let entry = r.object(&a.commitment).unwrap();
    assert_eq!(entry.owner, ALICE);
    assert_eq!(entry.record, *a);
    // Only the content key opens it.
    assert_eq!(open(&r, &as_text, &root.content_key(1, 0)).unwrap(), text);
    assert!(open(&r, &as_text, &root.content_key(1, 1)).is_err());
}

#[test]
fn a_new_device_with_the_seed_finds_the_catalog_and_opens_every_object() {
    let mut r = BudRegistry::with_full_custodians(4);
    let phone = DataRoot::from_seed(&SEED);
    let files: [(&[u8], &str, &str); 3] = [
        (
            b"a grocery list: milk, rye bread, plums",
            "list.txt",
            "text/plain",
        ),
        (b"\x89PNG\r\n\x1a\n a small picture", "cat.png", "image/png"),
        (b"%PDF-1.7 a signed lease", "lease.pdf", "application/pdf"),
    ];
    let mut catalog = Catalog::new();
    let mut uploads = Vec::new();
    for (index, (content, name, kind)) in (0u64..).zip(files) {
        let up = sealed_upload(&phone, index, content);
        r.register_placed(ALICE, up.record.clone(), 0, 100).unwrap();
        catalog
            .append(
                1,
                CatalogOp::Add(CatalogEntry {
                    device: 1,
                    index,
                    object: up.record.commitment,
                    name: name.to_owned(),
                    kind: kind.to_owned(),
                    visibility: EntryVisibility::Sealed,
                    len: u64::try_from(content.len()).unwrap(),
                    nft: None,
                }),
            )
            .unwrap();
        uploads.push(up);
    }
    let sealed_catalog = catalog
        .seal(&phone, phone.seal_salt(1, 1_000, b"catalog"), None)
        .unwrap();
    let catalog_up = prepare_sealed_object(&sealed_catalog, &P, space()).unwrap();
    r.register_placed(ALICE, catalog_up.record.clone(), 0, 100)
        .unwrap();
    r.set_catalog(phone.catalog_tag(), ALICE, &catalog_up.record.commitment, 1)
        .unwrap();

    // The laptop holds the seed and nothing else.
    let laptop = DataRoot::from_seed(&SEED);
    let pointer = r.catalog(&laptop.catalog_tag()).unwrap();
    assert_eq!(pointer.object, catalog_up.record.commitment);
    let record = r.object(&pointer.object).unwrap().record.clone();
    let verified = verify_object_symbols(&record, catalog_up.segments.concat()).unwrap();
    let bytes = decode_object(&record, verified).unwrap();
    let parsed = Object::decode(&bytes, &mut Meter::for_object(record.object_len)).unwrap();
    let (opened, prev) = Catalog::open(&parsed, &laptop).unwrap();
    assert!(prev.is_none());
    let view = opened.view();
    assert_eq!(view.entries.len(), files.len());
    for (up, (content, name, kind)) in uploads.iter().zip(files) {
        let entry = &view.entries[&up.record.commitment];
        assert_eq!(entry.name, name);
        assert_eq!(entry.kind, kind);
        let key = laptop.content_key(entry.device, entry.index);
        assert_eq!(open(&r, up, &key).unwrap(), content);
    }
    // The laptop's next upload takes the next index of its own device.
    assert_eq!(opened.next_index(1), 3);

    // Another seed finds no catalog, and cannot open this one.
    let stranger = DataRoot::from_seed(&[8u8; 32]);
    assert!(r.catalog(&stranger.catalog_tag()).is_none());
    assert!(Catalog::open(&parsed, &stranger).is_err());
}

#[test]
fn a_published_object_joins_the_public_copy_of_the_same_content() {
    let mut r = BudRegistry::with_full_custodians(4);
    let root = DataRoot::from_seed(&SEED);
    let poem = b"Under the plane tree the light is slow. ".repeat(24);
    let sealed = sealed_upload(&root, 0, &poem);
    let sealed_key = sealed.record.commitment;
    r.register_placed(ALICE, sealed.record.clone(), 0, 100)
        .unwrap();
    let nft = [0x50u8; 32];
    r.bind_nft(nft, ALICE, Some(ALICE), &sealed_key).unwrap();

    // Publishing is a new object: the sealed one never turns public in
    // place.
    assert_eq!(
        step(Visibility::Sealed, Move::Publish),
        Ok(Landing::NewObject(Visibility::Public))
    );
    let public = prepare_public_upload(&poem, &P, &BudLimits::default(), space()).unwrap();
    let public_key = public.record.commitment;
    assert_eq!(
        r.register_placed(ALICE, public.record.clone(), 1, 100),
        Ok(Registered::New(public_key))
    );
    assert_eq!(
        r.move_nft(nft, ALICE, Some(ALICE), &public_key),
        Ok(sealed_key)
    );
    r.delete_object(&sealed_key, &ALICE, 1).unwrap();
    assert!(r.object(&sealed_key).is_none());

    // Bob uploads the same content: nothing new is stored, he joins the
    // published copy.
    let again = prepare_public_upload(&poem, &P, &BudLimits::default(), space()).unwrap();
    assert_eq!(again.record.commitment, public_key);
    let before = r.state_root();
    assert_eq!(
        r.register_object(BOB, again.record, 2, 100),
        Ok(Registered::Deduplicated(public_key))
    );
    assert_eq!(r.state_root(), before, "a dedup writes nothing");
}

#[test]
fn after_a_reseal_under_a_new_key_the_old_grant_holder_opens_nothing_new() {
    let mut r = BudRegistry::with_full_custodians(4);
    let root = DataRoot::from_seed(&SEED);
    let letter = b"The keys are under the third flowerpot. ".repeat(24);
    let first = sealed_upload(&root, 0, &letter);
    let first_key = first.record.commitment;
    r.register_placed(ALICE, first.record.clone(), 0, 100)
        .unwrap();
    let nft = [0x51u8; 32];
    r.bind_nft(nft, ALICE, Some(ALICE), &first_key).unwrap();

    // Alice grants Bob a view: the content key sealed to his receive key.
    let bob_wallet = DataRoot::from_seed(&[0xB0; 32]);
    let bob_receive: HpkeKeyPair = bob_wallet.receive_key().unwrap();
    let nonce = [0x61u8; 32];
    let tag = compute_grant_tag(&nft, &nonce);
    let capsule = Capsule::direct(
        bob_receive.public_key(),
        &tag,
        &first_key,
        &root.content_key(1, 0),
    )
    .unwrap();
    let secret = root.revoke_secret(&nft, &nonce);
    let terms = GrantTerms {
        revoke_secret: &secret,
        capsule: &capsule,
        policy: GrantPolicy::DIRECT,
        expires_at_epoch: 50,
        opens_at_epoch: 0,
    };
    let (row, bytes) = build_grant(&nft, &nonce, &terms, 1).unwrap();
    r.issue_view_grant(&nft, &nonce, &ALICE, (row, &bytes), 1)
        .unwrap();
    let (object, bobs_key) = Capsule::from_bytes(&bytes)
        .unwrap()
        .open_direct(&bob_receive, &tag)
        .unwrap();
    assert_eq!(object, first_key);
    assert_eq!(open(&r, &first, &bobs_key).unwrap(), letter);

    // Alice revokes, then reseals the content under a fresh key into a new
    // object and deletes the old one.
    r.revoke_view_grant(&tag, &secret).unwrap();
    let second = sealed_upload(&root, 1, &letter);
    let second_key = second.record.commitment;
    assert_ne!(second_key, first_key);
    r.register_placed(ALICE, second.record.clone(), 1, 100)
        .unwrap();
    r.delete_object(&first_key, &ALICE, 1).unwrap();
    assert!(r.object(&first_key).is_none());

    // Bob's key opens nothing of the new object; Alice's opens it.
    assert!(open(&r, &second, &bobs_key).is_err());
    assert_eq!(open(&r, &second, &root.content_key(1, 1)).unwrap(), letter);
    // The revoked tag cannot be issued again.
    let (again, again_bytes) = build_grant(&nft, &nonce, &terms, 1).unwrap();
    assert!(r
        .issue_view_grant(&nft, &nonce, &ALICE, (again, &again_bytes), 1)
        .is_err());
}
