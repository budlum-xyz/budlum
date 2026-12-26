//! Collections: files written one after another, each beside the nearest of
//! those before it, and read back from what the volumes keep.
#![allow(clippy::unwrap_used)]

use bud_core::collection::{Kept, Reader, Writer, Written};
use bud_core::film::Cover;
use bud_core::film_process::{digest, Machine};
use bud_core::params::RefParams;
use bud_qrv::video::{Care, Object};
use bud_qrv::zlib::{pack, Way};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The pictures are as large as the ones a collection has: a row of a part is
/// longer than the shortest stretch of a source the machine takes.
const SIDE: usize = 600;

fn machine() -> Machine {
    Machine::at(PathBuf::from(env!("CARGO_BIN_EXE_bud-qrv")))
}

fn crc(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(!0u32, |c, b| {
        (0..8).fold(c ^ u32::from(*b), |c, _| {
            (c >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(c & 1))
        })
    })
}

/// `rows` as zlib packs them for nearly every program that writes PNG.
fn zlibbed(rows: &[u8]) -> Vec<u8> {
    let way = Way {
        level: 6,
        memory: 8,
        strategy: 0,
    };
    let (low, high) = rows.iter().fold((1u32, 0u32), |(low, high), b| {
        let low = (low + u32::from(*b)) % 65_521;
        (low, (high + low) % 65_521)
    });
    let sum = (high << 16 | low).to_be_bytes();
    [&[0x78, 0x9c][..], &pack(rows, way, None).unwrap(), &sum].concat()
}

/// A picture of `SIDE` x `SIDE` colours as a PNG.
fn png(rgb: &[u8]) -> Vec<u8> {
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut chunk = |kind: &[u8], body: &[u8]| {
        out.extend((body.len() as u32).to_be_bytes());
        let named = [kind, body].concat();
        out.extend(&named);
        out.extend(crc(&named).to_be_bytes());
    };
    let side = (SIDE as u32).to_be_bytes();
    chunk(b"IHDR", &[&side[..], &side, &[8, 2, 0, 0, 0]].concat());
    let rows: Vec<u8> = rgb
        .chunks(SIDE * 3)
        .flat_map(|row| [&[0u8][..], row].concat())
        .collect();
    chunk(b"IDAT", &zlibbed(&rows));
    chunk(b"IEND", b"");
    out
}

struct Dice(u32);

impl Dice {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        self.0
    }
}

/// One of a few drawn parts: a block of grain nobody could guess.
fn part(seed: u32, at: (usize, usize), side: usize, rgb: &mut [u8]) {
    let mut dice = Dice(seed.wrapping_mul(0x9e37_79b9) | 1);
    for y in at.1..at.1 + side {
        for x in at.0..at.0 + side {
            for c in 0..3 {
                rgb[(y * SIDE + x) * 3 + c] = (dice.next() >> 24) as u8;
            }
        }
    }
}

/// The `n`th picture of a set drawn from layers: a ground they share, a
/// body, a head, eyes.
fn layered(n: u32) -> Vec<u8> {
    let mut rgb = vec![40u8; SIDE * SIDE * 3];
    part(1 + n % 4, (50, 100), 300, &mut rgb);
    part(11 + n / 4 % 5, (370, 50), 200, &mut rgb);
    part(21 + n / 3 % 6, (370, 330), 180, &mut rgb);
    png(&rgb)
}

fn unrelated(n: u32) -> Vec<u8> {
    let mut rgb = vec![0u8; SIDE * SIDE * 3];
    part(1_000 + n, (0, 0), SIDE, &mut rgb);
    png(&rgb)
}

fn alone(content: &[u8]) -> usize {
    let care = Care {
        checked: false,
        ..Care::default()
    };
    let made = Object::make_wide(content, &[], care).unwrap();
    made.to_bytes().len().min(content.len())
}

fn put(dir: &Path, name: &str, content: &[u8]) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, content).unwrap();
    path
}

fn write_all(writer: &mut Writer<'_>, dir: &Path, contents: &[Vec<u8>]) -> Vec<Written> {
    (0..)
        .zip(contents)
        .map(|(i, c): (usize, _)| writer.write(&put(dir, &format!("file-{i}"), c)).unwrap())
        .collect()
}

fn shelf(written: &[Written]) -> BTreeMap<[u8; 32], (Vec<u8>, Kept)> {
    written
        .iter()
        .map(|w| {
            let id = hex_of(&w.kept.stored);
            (id, (w.stored.clone(), w.kept.clone()))
        })
        .collect()
}

fn hex_of(text: &str) -> [u8; 32] {
    let byte = |i: usize| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap();
    std::array::from_fn(byte)
}

#[test]
fn a_layered_collection_leans_on_its_earlier_members() {
    let dir = tempfile::tempdir().unwrap();
    let machine = machine();
    let mut writer = Writer::new(&machine, dir.path(), RefParams::default());
    let contents: Vec<Vec<u8>> = (0..24).map(layered).collect();
    let written = write_all(&mut writer, dir.path(), &contents);
    let stored: usize = written.iter().map(|w| w.stored.len()).sum();
    let apart: usize = contents.iter().map(|c| alone(c)).sum();
    assert!(written[0].kept.sources.is_empty(), "the first stands alone");
    let leaning = written.iter().filter(|w| !w.kept.sources.is_empty());
    assert!(leaning.count() > 16);
    assert!(written.iter().all(|w| w.kept.sources.len() <= 16));
    assert!(stored * 3 < apart, "{stored} of {apart}");
    // The manifest names what the cover names, by the bytes that are kept.
    let before = shelf(&written);
    for w in &written {
        if w.kept.is_film() {
            let cover = Cover::read(&w.stored).unwrap();
            assert_eq!(cover.sources.len(), w.kept.sources.len());
        }
        assert!(w
            .kept
            .sources
            .iter()
            .all(|s| before.contains_key(&hex_of(s))));
    }
}

#[test]
fn every_member_rebuilds_bit_for_bit() {
    let dir = tempfile::tempdir().unwrap();
    let machine = machine();
    let mut writer = Writer::new(&machine, dir.path(), RefParams::default());
    let mut contents: Vec<Vec<u8>> = (0..10).map(layered).collect();
    contents.push(b"a line of text beside the pictures".to_vec());
    contents.push(contents[3].clone());
    let written = write_all(&mut writer, dir.path(), &contents);
    let kept = shelf(&written);
    // Read in another order than they were written, each once.
    let room = tempfile::tempdir().unwrap();
    let mut reader = Reader::new(Some(&machine), room.path());
    let mut find = |d: &[u8; 32]| kept.get(d).cloned().ok_or_else(|| "gone".to_owned());
    for (w, content) in written.iter().zip(&contents).rev() {
        let path = reader.content(&hex_of(&w.kept.stored), &mut find).unwrap();
        assert!(std::fs::read(path).unwrap() == *content);
    }
    // Without a source, or with other bytes in its place, nothing opens.
    let w = written.iter().find(|w| !w.kept.sources.is_empty()).unwrap();
    let source = hex_of(&w.kept.sources[0]);
    for (n, other) in [None, Some(b"other bytes".to_vec())]
        .into_iter()
        .enumerate()
    {
        let room = room.path().join(n.to_string());
        std::fs::create_dir(&room).unwrap();
        let mut find = |d: &[u8; 32]| {
            let (bytes, line) = kept.get(d).cloned().ok_or("gone")?;
            if *d == source {
                return Ok((other.clone().ok_or("gone")?, line));
            }
            Ok((bytes, line))
        };
        let mut reader = Reader::new(Some(&machine), &room);
        assert!(reader.content(&hex_of(&w.kept.stored), &mut find).is_err());
    }
}

#[test]
fn a_later_mint_leans_on_the_collection() {
    let dir = tempfile::tempdir().unwrap();
    let machine = machine();
    let mut writer = Writer::new(&machine, dir.path(), RefParams::default());
    let contents: Vec<Vec<u8>> = (0..6).map(layered).collect();
    let written = write_all(&mut writer, dir.path(), &contents);
    // Another run knows the collection from its manifest and its contents.
    let later = tempfile::tempdir().unwrap();
    let mut writer = Writer::new(&machine, later.path(), RefParams::default());
    for (i, w) in written.iter().enumerate() {
        let path = dir.path().join(format!("file-{i}"));
        writer
            .stands(&path, w.stored.len() as u64, &w.kept)
            .unwrap();
    }
    // The parts of earlier members, put together as in none of them.
    let new = layered(21);
    assert!(!contents.contains(&new));
    let path = put(later.path(), "new", &new);
    let minted = writer.write(&path).unwrap();
    let kept = shelf(&written);
    assert!(!minted.kept.sources.is_empty());
    assert!(minted
        .kept
        .sources
        .iter()
        .all(|s| kept.contains_key(&hex_of(s))));
    assert!(minted.stored.len() * 10 < alone(&new));
    let room = tempfile::tempdir().unwrap();
    let mut reader = Reader::new(Some(&machine), room.path());
    let own = hex_of(&minted.kept.stored);
    let mut find = |d: &[u8; 32]| {
        if *d == own {
            return Ok((minted.stored.clone(), minted.kept.clone()));
        }
        kept.get(d).cloned().ok_or_else(|| "gone".to_owned())
    };
    let back = reader.content(&own, &mut find).unwrap();
    assert_eq!(digest(&back).unwrap(), digest(&path).unwrap());
}

#[test]
fn an_unrelated_set_costs_nothing_more() {
    let dir = tempfile::tempdir().unwrap();
    let machine = machine();
    let mut writer = Writer::new(&machine, dir.path(), RefParams::default());
    let contents: Vec<Vec<u8>> = (0..5).map(unrelated).collect();
    let written = write_all(&mut writer, dir.path(), &contents);
    for (w, content) in written.iter().zip(&contents) {
        assert!(w.kept.sources.is_empty());
        assert!(w.stored.len() <= alone(content));
    }
}
