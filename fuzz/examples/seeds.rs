//! Writes the first inputs of the storage fuzz targets into `corpus/`: one
//! valid input each, so that a run looks past the shape instead of for it.
//!
//! `cargo run --release --example seeds` in this folder. What is drawn at
//! random differs from run to run; every input opens the same way.

use bud_call::{voice::VoiceMessage, wire::Unit};
use bud_circle::tree::Joiner;
use bud_lane::hours::{Hours, NetworkWay, Said};
use bud_origin::import::{read, Known};
use bud_origin::record::{stamp, Place, Source};
use bud_origin::sound::{Score, Voice};
use bud_origin::{Layer, Picture, Row, Timeline, Used};
use bud_qrv::machine::Blind;
use bud_qrv::map::{Copy, Map};
use bud_sync::air::Sender;
use budlum_core::bud::lane::{piece_digest, write_list, LaneSection, Message, Proof};
use budlum_core::bud::live::stream_id;
use budlum_core::bud::live_broadcast::LiveRequest;
use budlum_core::bud::sealed_volume::{birth_proof, encode_items, Frame, Item};
use budlum_core::bud::table::{Change, Shape, Table};
use budlum_core::bud::ticket::{blind, blind_factor, ticket_point};
use std::error::Error;
use std::path::Path;

const LIST: &str = "TITLE: SEED\nFCM: NON-DROP FRAME\n\n\
001  AX       V     C        00:00:01:00 00:00:03:00 01:00:00:00 01:00:02:00\n\
* FROM CLIP NAME: one.mov\n\n\
002  AX       V     C        00:00:05:00 00:00:06:00 01:00:02:00 01:00:03:00\n\
* FROM CLIP NAME: two.mov\n";

/// Bytes that repeat now and then.
fn some(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * i / 7 % 251) as u8).collect()
}

fn item() -> Item {
    Item {
        slot: 7,
        salt: [1; 16],
        kind: 1,
        part: 0,
        parts: 1,
        digest: [2; 32],
        content_len: 5,
        owner: [3; 32],
        owner_blind: [4; 16],
        meta: b"meta".to_vec(),
        body: b"hello".to_vec(),
    }
}

/// `head`, then `body`.
fn after(head: &[u8], body: &[u8]) -> Vec<u8> {
    [head, body].concat()
}

fn main() -> Result<(), Box<dyn Error>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let put = |target: &str, bytes: Vec<u8>| -> Result<(), Box<dyn Error>> {
        let dir = root.join("corpus").join(target);
        std::fs::create_dir_all(&dir)?;
        println!("{target}: {} bytes", bytes.len());
        Ok(std::fs::write(dir.join("valid"), bytes)?)
    };
    let file = |path: &str| std::fs::read(root.join("../crates").join(path));

    // Codes on a screen and in a call.
    let mut sender = Sender::new(
        [4; 5],
        ("a.txt", "text/plain"),
        [2; 32],
        some(500),
        vec![],
        64,
    )?;
    let offer = sender.show()?.ok_or("an offer")?;
    let head = (offer.len().div_ceil(8)) as u8;
    let mut air = after(&[head], &offer);
    air.resize(1 + usize::from(head) * 8, 0);
    put("bud_air_frame_decode", after(&air, &some(200)))?;
    let unit = Unit {
        seat: 3,
        session: [5; 8],
        packets: vec![some(261)],
    };
    put("bud_call_packet_open", unit.encode())?;
    let voice = VoiceMessage {
        packets: vec![[9; 240]; 2],
    };
    put("bud_voice_message_decode", voice.encode())?;
    put(
        "bud_camera_frame_decode",
        after(&[0, 23], &some(24 * 24 * 3)),
    )?;

    // Circles, their boxes and their volumes.
    put("bud_circle_commit_apply", Joiner::new()?.key_package)?;
    put(
        "bud_mailbox_envelope",
        after(&20_000u64.to_le_bytes(), b"hello"),
    )?;
    let mut sheet = b"BRS1".to_vec();
    sheet.resize(2_911, 0);
    put("bud_recovery_sheet_open", sheet)?;
    let items = [item()];
    let table = encode_items(&items);
    put("bud_sealed_volume_items", table.clone())?;
    let frame = Frame {
        volume_no: 4,
        blind: [6; 32],
        refs: Vec::new(),
        codec: 0,
        raw_len: table.len() as u64,
        payload: table,
    };
    put("bud_sealed_volume_open", frame.encode())?;
    let proof = birth_proof(&frame, &items, &item())?;
    let history = [&[1; 32][..], &[2; 32], &proof.encode(), &[3; 48]].concat();
    put("nft_sealed_issue_verify", history)?;
    let mut rows = Table::new([9; 32], Shape::KeyValue);
    let step = rows.next(&[Change::Put(b"name".to_vec(), b"value".to_vec())])?;
    rows.apply([1; 32], &step)?;
    put("bud_table_value_decode", step)?;

    // Lanes, tickets and what a relay carries.
    let word = Message::Word {
        owner: 5,
        at: 2,
        key: [1; 32],
        digest: [2; 32],
    };
    put("bud_lane_message_decode", word.encode())?;
    let section = LaneSection {
        body: Vec::new(),
        words: Some(vec![word]),
        owners: None,
    };
    std::fs::write(
        root.join("corpus/bud_lane_message_decode/section"),
        section.to_wire(),
    )?;
    std::fs::write(
        root.join("corpus/bud_lane_message_decode/list"),
        write_list(&[word]),
    )?;
    let mut hours = Hours::default();
    let place = hours
        .list(7, 2, [1; 16], 10, piece_digest(b"piece"))
        .ok_or("a piece")?;
    hours.close(7);
    let said = Said {
        in_lane: None,
        word,
        mark: [3; 32],
    };
    hours.said(7, said);
    let one = Proof::of(&[[8; 32]], 0).ok_or("a proof")?;
    let way = NetworkWay {
        in_block: one.clone(),
        height: 3,
        block: [4; 32],
        in_hour: one.clone(),
        in_network: one,
    };
    let receipt = hours.receipt(7, place, way).ok_or("a receipt")?;
    put("bud_receipt_decode", after(&[0; 32], &receipt.encode()))?;
    let factor = blind_factor(&[1; 32]);
    let point = blind(&ticket_point(1, 0, 1, &[2; 32]), &factor);
    put(
        "bud_ticket_verify",
        after(&[0; 84], &[point, point].concat()),
    )?;
    let keys = budlum_core::crypto::hpke::HpkeKeyPair::from_seed(&[7; 32])
        .map_err(|e| format!("{e:?}"))?;
    let (asked, _) = budlum_core::bud::relayed::ask(
        keys.public_key(),
        "bud_storageGetCatalog",
        &serde_json::json!([]),
    )?;
    put("bud_relayed_io_decode", after(&[1], &asked))?;
    let live = LiveRequest {
        stream: stream_id(&[1; 32], &[2; 32]),
        after: Some(4),
    };
    put("bud_live_wire_decode", live.encode())?;
    let mut lost = vec![1; 6];
    lost[1] = 4;
    put(
        "bud_outer_decode",
        [&[4, 2, 40][..], &lost, &some(200)].concat(),
    )?;

    // QR videos and what they read.
    put("bud_qrv_decode", file("bud-qrv/tests/data/larger.bqv3")?)?;
    let content = some(300);
    let object = bud_qrv::video::Object::make(&content, &[], &mut Blind)?.to_bytes();
    std::fs::write(root.join("corpus/bud_qrv_decode/small"), &object)?;
    let text = bud_qrv::text::write(&object).into_bytes();
    put("bud_text_armor_b94_decode", text.clone())?;
    put("bud_qrv_letters", text)?;
    let map = Map {
        copies: vec![Copy {
            fresh: 64,
            source: 0,
            at: 10,
            len: 100,
        }],
        near: Vec::new(),
    };
    put(
        "bud_qrv_map_decode",
        [&[4, 200][..], &some(200), &map.to_bytes(1)].concat(),
    )?;
    put("bud_qrv_colour", after(&[0, 1, 20], &some(400)))?;
    put("bud_qr_family_read", after(&[4, 40], &[0, 1, 0, 0]))?;
    let scan = file("bud-qrv/tests/data/scan.tif")?;
    let (from, used, width) = bud_qrv::fax::places(&scan)
        .into_iter()
        .min_by_key(|p| p.1)
        .ok_or("a page")?;
    put(
        "bud_fax_read",
        after(&(width as u16).to_le_bytes(), &scan[from..from + used]),
    )?;

    // Eyes.
    let film = file("bud-mix/tests/data/cavlc.mp4")?;
    put(
        "bud_mix_film",
        after(&(film.len() as u16).to_le_bytes(), &film),
    )?;
    put("bud_film_tables_read", film)?;
    let photo = file("bud-qrv/tests/data/photo.jpg")?;
    put(
        "bud_mix_photo",
        after(&(photo.len() as u16).to_le_bytes(), &photo),
    )?;
    put("bud_mix_pixel", after(&[2, 31, 0, 0], &some(3 * 32 * 8)))?;

    // Edits.
    put("bud_edit_list_decode", LIST.as_bytes().to_vec())?;
    let find = |name: &str| {
        Some(Known {
            source: Source {
                content_id: [name.len() as u8; 32],
                name: name.into(),
                place: Place::Own([0; 16]),
                rate: (30, 1),
                body: Vec::new(),
            },
            size: (64, 36),
            frames: 100_000,
            begins: 0,
        })
    };
    put(
        "bud_edit_record_decode",
        read(LIST.as_bytes())
            .and_then(|list| list.record(find))
            .map_err(|e| format!("{e:?}"))?
            .encode(),
    )?;
    let small = Picture::black(4, 4);
    std::fs::write(
        root.join("corpus/bud_edit_record_decode/stamp"),
        stamp(&small, &[255; 16]),
    )?;
    let score = Score {
        samples: 48_000,
        voices: vec![Voice {
            content_id: [1; 32],
            shift: -400,
            gains: vec![(10, 0), (20, 512)],
        }],
    };
    put("bud_score_decode", score.encode())?;
    let timeline = Timeline {
        w: 64,
        h: 36,
        rate: (30, 1),
        frames: 2,
        sources: vec![Used {
            content_id: [1; 32],
            first: 0,
            count: 2,
        }],
        looks: Vec::new(),
        rows: (0..2)
            .map(|frame| Row {
                frame,
                source: 0,
                at: frame,
                look: 0,
                layer: Layer::whole(64, 36, [65_536, 0, 0, 0, 65_536, 0]),
            })
            .collect(),
    };
    put("bud_timeline_decode", timeline.encode())?;
    let about = br#"{"title":"IMG_1.jpg","photoTakenTime":{"timestamp":"1700000000"},"geoData":{"latitude":41.0,"longitude":29.0}}"#;
    put("bud_import_sidecar_decode", about.to_vec())?;
    Ok(())
}
