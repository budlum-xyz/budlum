//! Sealed volumes and the objects sealed before them, on the chain's side.

use crate::bud::bof1::Object;
use crate::bud::content_id::{ContentIdKind, ContentKey};
use crate::bud::limits::{BudLimits, Profile};
use crate::bud::meter::Meter;
use crate::bud::pipeline::{
    committed_symbols, decode_object, prepare_sealed_object, prepare_sealed_upload,
    verify_object_symbols, view_sealed, ObjectRecord, PreparedUpload,
};
use crate::bud::reference::{ReferenceFields, Sketch};
use crate::bud::registry::{BudRegistry, Registered};
use crate::bud::rpc::{BudRpcService, BudRpcView};
use crate::bud::sealed_volume::{self, encode_items, item_kind, Class, Frame, Item};
use crate::bud::view::NetworkSymbolSource;
use crate::bud::{fountain::Symbol, BudParams};
use serde_json::json;

const OWNER: [u8; 32] = [1; 32];
const KEY: ContentKey = ContentKey([7; 32]);
const P: Profile = Profile::P0;

fn space() -> u32 {
    committed_symbols(&P, &BudParams::default()).unwrap()
}

fn item(body: &[u8]) -> Item {
    Item {
        slot: 0,
        salt: [3; 16],
        kind: item_kind::FILE,
        part: 0,
        parts: 1,
        digest: crate::bud::content_id::ContentId::public(body).digest,
        content_len: body.len() as u64,
        owner: [4; 32],
        owner_blind: [5; 16],
        meta: b"diary.txt".to_vec(),
        body: body.to_vec(),
    }
}

/// A volume of the smallest class around one file, coded as a node of today
/// takes it.
fn volume(body: &[u8], salt: u8) -> (Vec<u8>, PreparedUpload) {
    let raw = encode_items(&[item(body)]);
    let frame = Frame {
        volume_no: 1,
        blind: [6; 32],
        refs: Vec::new(),
        codec: 0,
        raw_len: raw.len() as u64,
        payload: raw,
    };
    let bytes = sealed_volume::seal(Class::S, &frame.encode(), &KEY, &[salt; 32]).unwrap();
    let object = Object::decode(&bytes, &mut Meter::for_object(bytes.len() as u64)).unwrap();
    let up = prepare_sealed_object(&object, &P, space()).unwrap();
    (bytes, up)
}

#[test]
fn todays_node_takes_a_volume_as_a_sealed_object() {
    let (bytes, up) = volume(b"Dear diary, nothing happened.", 8);
    let record = &up.record;
    assert_eq!(record.object_len, Class::S.object_len() as u64);
    assert_eq!(record.content_id.kind, ContentIdKind::Sealed);
    assert_eq!((record.content_id.len, record.codec), (0, 0));

    // The parameters of a network that knows no volumes.
    let mut r = BudRegistry::with_full_custodians(40);
    assert!(!r.params().sealed_tickets_at(0));
    let done = r.register_object(OWNER, record.clone(), 0, 1_000).unwrap();
    assert_eq!(done, Registered::New(record.commitment));
    let kept = r.object(&record.commitment).unwrap().record.clone();
    assert_eq!(&kept, record);

    // Its holders' symbols give the volume back, and its key the file.
    let symbols = verify_object_symbols(&kept, up.segments.concat()).unwrap();
    let back = decode_object(&kept, symbols).unwrap();
    assert_eq!(back, bytes);
    let frame = sealed_volume::open(&back, &KEY).unwrap();
    let items = sealed_volume::decode_items(&frame.payload).unwrap();
    assert_eq!(items, [item(b"Dear diary, nothing happened.")]);

    // Two volumes differ in commitments alone.
    let other = volume(&[9; 5_000], 9).1.record;
    let shape = |r: &ObjectRecord| ObjectRecord {
        content_id: kept.content_id,
        commitment: kept.commitment,
        segments_root: kept.segments_root,
        ..r.clone()
    };
    assert_eq!(shape(&other), kept);
}

#[test]
fn a_sealed_record_that_names_a_reference_is_refused() {
    let record = volume(b"a paper", 8).1.record;
    let named = [
        ReferenceFields {
            name: Some([6; 8]),
            ..Default::default()
        },
        ReferenceFields {
            base: Some([4; 32]),
            ..Default::default()
        },
        ReferenceFields {
            sketch: Some(Sketch([5; 24])),
            ..Default::default()
        },
    ];
    for params in [BudParams::TESTNET, BudParams::NEW_CHAIN] {
        let mut r = BudRegistry::with_full_custodians(40);
        r.set_params(params);
        for reference in &named {
            let telling = ObjectRecord {
                reference: reference.clone(),
                ..record.clone()
            };
            let refused = r.register_object(OWNER, telling, 0, 1_000);
            assert!(refused.is_err(), "{reference:?}");
        }
        // Nor does it say that a QR video is inside.
        let telling = ObjectRecord {
            codec: bud_codec::QRV,
            ..record.clone()
        };
        assert!(r.register_object(OWNER, telling, 0, 1_000).is_err());
        assert!(r.object(&record.commitment).is_none());
    }
}

#[test]
fn a_version_one_object_still_opens() {
    let words = b"sealed long before there were volumes. ".repeat(90);
    let limits = BudLimits::default();
    let up = prepare_sealed_upload(&words, &KEY, [2; 32], &P, &limits, space()).unwrap();
    let mut r = BudRegistry::with_full_custodians(40);
    r.register_object(OWNER, up.record.clone(), 0, 1_000)
        .unwrap();
    let record = r.object(&up.record.commitment).unwrap().record.clone();
    let symbols = || verify_object_symbols(&record, up.segments.concat()).unwrap();
    assert_eq!(view_sealed(&record, &KEY, symbols()).unwrap(), words);
    // A reader tries the volume's keys first; they do not open this one, and
    // its own keys do not open a volume.
    let object = decode_object(&record, symbols()).unwrap();
    assert!(!sealed_volume::is_volume(&object) || sealed_volume::open(&object, &KEY).is_err());
    let (_, volume) = volume(b"a paper", 8);
    let symbols = verify_object_symbols(&volume.record, volume.segments.concat()).unwrap();
    assert!(view_sealed(&volume.record, &KEY, symbols).is_err());
}

/// One node that holds everything of `up`.
struct Holder<'a>(&'a PreparedUpload);

impl NetworkSymbolSource for Holder<'_> {
    fn fetch_holder_symbols(
        &self,
        _: &[u8; 32],
        _: &[u8; 32],
        segment: u64,
        first_esi: u32,
        count: u32,
    ) -> Vec<Symbol> {
        let wanted = first_esi..first_esi.saturating_add(count);
        self.0
            .segments
            .iter()
            .flatten()
            .filter(|s| s.segment == segment && wanted.contains(&s.esi))
            .cloned()
            .collect()
    }
}

#[test]
fn a_sealed_object_leaves_no_access_times() {
    let (_, up) = volume(b"a paper", 8);
    let key = up.record.commitment;
    let mut r = BudRegistry::with_full_custodians(40);
    r.register_object(OWNER, up.record.clone(), 0, 1_000)
        .unwrap();
    let mut service = BudRpcService::default();
    let mut read = 0;
    for (now, first) in [(1_700_000_123, 0_u32), (1_700_054_321, 32)] {
        let view = BudRpcView {
            registry: &r,
            nfts: None,
            epoch: 0,
            accounts: None,
        };
        let params = json!({
            "holder": hex::encode([9; 32]),
            "object": hex::encode(key),
            "segment": 0,
            "first_esi": first,
            "count": 32,
        });
        let answer = service
            .handle_in("bud_storageGetSymbols", &params, view, &Holder(&up), now)
            .unwrap();
        let symbols = answer["symbols"].as_array().unwrap();
        assert_eq!(symbols.len(), 32);
        read += symbols
            .iter()
            .map(|s| s["data_hex"].as_str().unwrap().len() as u64 / 2)
            .sum::<u64>();
    }
    // The class and its bytes are counted; when, and of what, is not.
    let access = service.access();
    let class = Class::S.ticket().class();
    assert_eq!(access.sealed_bytes().get(&class), Some(&read));
    let written = serde_json::to_string(access).unwrap();
    for trace in [hex::encode(key), "17000".to_owned(), format!("{key:?}")] {
        let trace = trace.replace(' ', "");
        assert!(!written.contains(&trace), "{written}");
    }
    // A public object that became sealed takes its times with it.
    let mut tracker = access.clone();
    tracker.record_access(key, false, 1_700_000_123);
    tracker.record_access(key, true, 1_700_000_124);
    let written = serde_json::to_string(&tracker).unwrap();
    assert!(!written.contains("17000"), "{written}");
}
