//! The seed corpora of the storage layer's fuzz targets.
//!
//! Each seed is one well-formed input of its target, made here by the
//! writer the target's reader answers to, so a fuzz run starts from the
//! shape of a valid input instead of re-deriving it. With
//! `BUD_WRITE_FUZZ_SEEDS` set the seeds are written; without it the
//! committed seeds must still read back, so a format change that strands
//! them fails here first.

use std::path::{Path, PathBuf};

use crate::bud::bof1::Object;
use crate::bud::frame::{frames_for_object_bytes, BudFrame};
use crate::bud::limits::Profile;
use crate::bud::party::wire::{PartyRequest, PartyResponse};
use crate::bud::qr::container::{
    pictures_for, ApngReader, ApngWriter, FrameStreamHeader, FrameStreamReader, FrameStreamWriter,
};
use crate::bud::qr::layout::{read_png, render_png, OpticalLayout, RasterKind};
use crate::bud::text::read_text_stream;
use crate::bud::Meter;

const SMALL: Profile = Profile {
    id: 0,
    qr_version: 5,
    symbol_size: 64,
    fps: 10,
    k_max: 8,
};

const LAYOUT: OpticalLayout = OpticalLayout {
    planes: 3,
    tiles_x: 2,
    tiles_y: 1,
    module_px: 1,
    qr_version: 5,
};

fn frames() -> Vec<BudFrame> {
    let object: Vec<u8> = (0u32..600).map(|i| (i * 17 % 251) as u8).collect();
    frames_for_object_bytes(&object, &SMALL, 1).unwrap()
}

fn corpus(target: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz/corpus")
        .join(target)
}

/// Write `bytes` as the seed when asked to, then read the committed seed.
fn seed(target: &str, name: &str, bytes: &[u8]) -> Vec<u8> {
    let path = corpus(target).join(name);
    if std::env::var_os("BUD_WRITE_FUZZ_SEEDS").is_some() {
        std::fs::create_dir_all(corpus(target)).unwrap();
        std::fs::write(&path, bytes).unwrap();
    }
    let read = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert_eq!(
        read,
        bytes,
        "{} is not what the writer makes",
        path.display()
    );
    read
}

#[test]
fn the_frame_stream_seed_reads_back_to_its_frames() {
    let frames = frames();
    let header = FrameStreamHeader {
        profile_id: 0,
        symbol_size: SMALL.symbol_size,
        frame_count: frames.len() as u64,
        commitment: [7u8; 32],
    };
    let mut w = FrameStreamWriter::new(Vec::new(), header).unwrap();
    for f in &frames {
        w.push(f).unwrap();
    }
    let bytes = seed("bud_frame_stream_decode", "stream", &w.finish().unwrap());
    let mut r = FrameStreamReader::new(bytes.as_slice()).unwrap();
    let mut meter = Meter::for_object(1 << 20);
    let mut back = Vec::new();
    while let Some(f) = r.next_frame(&mut meter).unwrap() {
        back.push(f);
    }
    assert_eq!(back, frames);
}

#[test]
fn the_apng_seed_plays_back_to_its_frames() {
    let frames = frames();
    let pictures = u32::try_from(pictures_for(frames.len() as u64, &LAYOUT)).unwrap();
    let mut w = ApngWriter::new(Vec::new(), LAYOUT, RasterKind::Dense, 10, pictures).unwrap();
    for group in frames.chunks(LAYOUT.symbols()) {
        let wires: Vec<Vec<u8>> = group.iter().map(BudFrame::encode_wire).collect();
        w.push(&wires).unwrap();
    }
    let bytes = seed("bud_apng_decode", "dense", &w.finish().unwrap());
    let mut r = ApngReader::new(bytes.as_slice()).unwrap();
    let mut meter = Meter::for_object(1 << 20);
    let mut back = Vec::new();
    while let Some(group) = r.next_frames(&mut meter).unwrap() {
        back.extend(group);
    }
    assert_eq!(back, frames);
}

#[test]
fn the_layout_seeds_are_a_picture_and_a_layout_chunk() {
    let wires: Vec<Vec<u8>> = frames()
        .iter()
        .take(LAYOUT.symbols())
        .map(BudFrame::encode_wire)
        .collect();
    let png = render_png(&LAYOUT, RasterKind::Dense, &wires).unwrap();
    let picture = seed("bud_qr_layout_read", "picture", &png);
    let read = read_png(&picture).unwrap();
    assert_eq!(read.layout, Some(LAYOUT));

    // The target reads its first six bytes as a layout chunk and the rest
    // as pixel bits.
    let mut chunk = LAYOUT.to_chunk().to_vec();
    chunk.extend((0u8..64).map(|i| i.wrapping_mul(37)));
    let drawn = seed("bud_qr_layout_read", "chunk-and-bits", &chunk);
    let mut head = [0u8; 6];
    head.copy_from_slice(drawn.get(..6).unwrap());
    assert_eq!(OpticalLayout::from_chunk(head).unwrap(), LAYOUT);
}

#[test]
fn the_text_stream_seed_reads_back_to_its_object() {
    let object = Object::raw_public(&b"a seed both text readers take ".repeat(40));
    let text = object.encode_text().unwrap();
    let bytes = seed("bud_text_stream_decode", "raw-public", text.as_bytes());
    let mut streamed = Vec::new();
    read_text_stream(
        bytes.as_slice(),
        &mut streamed,
        &mut Meter::for_object(1 << 22),
    )
    .unwrap();
    assert_eq!(object.encode().unwrap(), streamed);
}

#[test]
fn the_party_wire_seeds_decode_to_their_messages() {
    let fetch = PartyRequest::Fetch {
        session_id: [1; 32],
        sender: [3; 32],
        from_seq: 4,
        count: 16,
    };
    let push = PartyRequest::Push {
        session_id: [1; 32],
        sender: [2; 32],
        seq: 9,
        object: vec![7; 100],
    };
    for (name, request) in [("fetch", fetch), ("push", push)] {
        let bytes = seed("bud_party_wire_decode", name, &request.encode());
        assert_eq!(PartyRequest::decode(&bytes).unwrap(), request);
    }
    let ok = seed("bud_party_wire_decode", "ok", &PartyResponse::Ok.encode());
    assert_eq!(PartyResponse::decode(&ok).unwrap(), PartyResponse::Ok);
}
