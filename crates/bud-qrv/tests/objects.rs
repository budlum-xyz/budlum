//! QR videos as B.U.D. objects: what a client puts and gets, with the helper
//! this crate builds as the machine.
#![allow(clippy::unwrap_used)]

use bud_core::content_id::ContentId;
use bud_core::custody::prove_segment_root;
use bud_core::film::{film_name, straight_bytes, FilmHead};
use bud_core::film_process::{cover_of, digest, Machine, Way};
use bud_core::fountain::Symbol;
use bud_core::limits::{BudLimits, Profile};
use bud_core::pipeline::{ObjectRecord, SpacePlan};
use bud_core::stream::{
    held, view_stream_or_film, FileSource, MadeFilm, Seen, SegmentFetch, StreamUpload,
};
use bud_qrv::video::{name, video_root, Object};
use std::path::{Path, PathBuf};

const PACKAGE: &[u8] = include_bytes!("data/report.zip");
const NEXT: &[u8] = include_bytes!("data/report2.zip");

fn machine() -> Machine {
    Machine::at(PathBuf::from(env!("CARGO_BIN_EXE_bud-qrv")))
}

/// A room for every segment, with the content's name in the record.
fn plan() -> SpacePlan {
    SpacePlan {
        named: true,
        ..SpacePlan::from(4_900)
    }
}

/// One object as its holders have it.
struct Stored {
    record: ObjectRecord,
    roots: Vec<[u8; 32]>,
    head: FilmHead,
    segments: Vec<Vec<Symbol>>,
}

fn store(content: &Path, film: &Path, sources: &[[u8; 32]]) -> Stored {
    let source = FileSource::open(content).unwrap();
    let made = MadeFilm {
        file: held(film.to_path_buf()),
        len: std::fs::metadata(film).unwrap().len(),
        sources,
    };
    let up = StreamUpload::film(
        &source,
        None,
        made,
        &Profile::P0,
        &BudLimits::TESTNET,
        plan(),
    )
    .unwrap();
    let (record, roots) = up.record().unwrap();
    let mut segments = Vec::new();
    up.for_each_segment(|_, symbols, _| {
        segments.push(symbols.to_vec());
        Ok(())
    })
    .unwrap();
    let head = up.film_head(&roots).unwrap();
    Stored {
        record,
        roots,
        head,
        segments,
    }
}

impl Stored {
    /// What holders answer for one segment: symbols from its middle on,
    /// and nothing else of the object.
    fn fetch(&self, index: u64) -> SegmentFetch {
        let at = usize::try_from(index).unwrap();
        let symbols = &self.segments[at];
        SegmentFetch {
            roots: vec![(self.roots[at], prove_segment_root(&self.roots, at).unwrap())],
            symbols: symbols.iter().skip(symbols.len() / 3).cloned().collect(),
            items: Vec::new(),
        }
    }
}

fn get(stored: &Stored, sources: &[PathBuf], dir: &Path) -> Result<Vec<u8>, String> {
    let film = dir.join("got.bqv");
    let mut out = std::fs::File::create(&film).unwrap();
    let seen = view_stream_or_film(&stored.record, None, &mut out, |i| Ok(stored.fetch(i)))
        .map_err(|e| format!("{e:?}"))?;
    let Seen::Film(waits) = seen else {
        return Err("a content came where a video was stored".to_owned());
    };
    let content = dir.join("got");
    machine()
        .play(&film, waits.content_len, sources, &content)
        .map_err(|e| e.to_string())?;
    let mut played = std::fs::File::open(&content).unwrap();
    waits.accept(&mut played).map_err(|e| format!("{e:?}"))?;
    Ok(std::fs::read(&content).unwrap())
}

#[test]
fn a_put_object_is_its_difference_video() {
    let dir = tempfile::tempdir().unwrap();
    let (content, film) = (dir.path().join("a.zip"), dir.path().join("a.bqv"));
    std::fs::write(&content, PACKAGE).unwrap();
    assert_eq!(
        machine().write(&content, &[], &film).unwrap(),
        Some(Way::Opened)
    );
    let stored = store(&content, &film, &[]);
    assert_eq!(stored.record.codec, bud_codec::QRV);
    assert_eq!(stored.record.content_id, ContentId::public(PACKAGE));
    assert_eq!(stored.record.reference.name, Some(film_name(PACKAGE)));
    assert_eq!(film_name(PACKAGE), name(&video_root(PACKAGE)));
    // The object is the video behind its header, and is shorter than the file.
    let video = std::fs::read(&film).unwrap();
    let first = &stored.segments[0][0].data;
    let from = first.windows(4).position(|w| w == b"BQV3").unwrap();
    assert_eq!(
        stored.record.object_len,
        (from + video.len()) as u64,
        "a header and the video"
    );
    let shown = &first[from..];
    let (shown, rest) = shown.split_at(shown.len().min(video.len()));
    assert!(video.starts_with(shown));
    assert!(rest.iter().all(|b| *b == 0), "a short object is filled up");
    assert!(stored.record.object_len < PACKAGE.len() as u64);
    // Its first symbol alone tells the cover.
    let cover = stored.head.cover(&stored.record).unwrap();
    assert_eq!(cover.len, PACKAGE.len() as u64);
    assert!(cover.sources.is_empty());
}

#[test]
fn a_get_reads_only_symbols() {
    let dir = tempfile::tempdir().unwrap();
    let (content, film) = (dir.path().join("a.zip"), dir.path().join("a.bqv"));
    std::fs::write(&content, PACKAGE).unwrap();
    machine().write(&content, &[], &film).unwrap().unwrap();
    let stored = store(&content, &film, &[]);
    // The writer lets go of the file and of the video.
    std::fs::remove_file(&content).unwrap();
    std::fs::remove_file(&film).unwrap();
    assert!(get(&stored, &[], dir.path()).unwrap() == PACKAGE);
}

#[test]
fn two_sources_of_one_name_are_told_apart_by_the_check() {
    let dir = tempfile::tempdir().unwrap();
    let at = |n: &str| dir.path().join(n);
    let (old, new, film) = (at("old"), at("new"), at("new.bqv"));
    std::fs::write(&old, PACKAGE).unwrap();
    std::fs::write(&new, NEXT).unwrap();
    machine()
        .write(&new, std::slice::from_ref(&old), &film)
        .unwrap()
        .unwrap();
    assert_eq!(cover_of(&film).unwrap().sources, vec![film_name(PACKAGE)]);
    let stored = store(&new, &film, &[[7; 32]]);
    assert!(stored.record.object_len * 2 < NEXT.len() as u64);
    // Of two contents a node may give for one name, the check tells which.
    let stranger = at("stranger");
    std::fs::write(&stranger, vec![7u8; PACKAGE.len()]).unwrap();
    assert!(get(&stored, std::slice::from_ref(&stranger), dir.path()).is_err());
    assert!(get(&stored, &[], dir.path()).is_err());
    assert!(get(&stored, &[stranger, old], dir.path()).unwrap() == NEXT);
}

#[test]
fn a_qr_film_restores_the_object_without_a_node() {
    let dir = tempfile::tempdir().unwrap();
    let (content, film) = (dir.path().join("a.zip"), dir.path().join("a.bqv"));
    std::fs::write(&content, PACKAGE).unwrap();
    machine().write(&content, &[], &film).unwrap().unwrap();
    let len = PACKAGE.len() as u64;
    for stack in [1u8, 3, 24] {
        let shown = dir.path().join(format!("shown-{stack}"));
        machine().draw(&film, len, stack, &shown).unwrap();
        // Each picture holds that many symbols, so there are fewer of them.
        let frames = Object::from_bytes(&std::fs::read(&film).unwrap())
            .unwrap()
            .frames()
            .len();
        let pictures = std::fs::read_dir(&shown).unwrap().count();
        assert!(pictures <= frames.div_ceil(usize::from(stack)) && pictures > 0);
        let back = dir.path().join("back");
        machine().play(&shown, len, &[], &back).unwrap();
        assert_eq!(digest(&back).unwrap(), digest(&content).unwrap());
    }
}

#[test]
fn a_film_goes_straight_and_reads_without_the_machine() {
    // Nothing in noise repeats: the scenes are the bytes themselves.
    let mut x = 0x2545_F491u32;
    let noise: Vec<u8> = (0..100_000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 11) as u8
        })
        .collect();
    let dir = tempfile::tempdir().unwrap();
    let (content, film) = (dir.path().join("a"), dir.path().join("a.bqv"));
    std::fs::write(&content, &noise).unwrap();
    machine().write(&content, &[], &film).unwrap().unwrap();
    let video = std::fs::read(&film).unwrap();
    assert!(Object::from_bytes(&video).unwrap().is_straight());
    assert!(
        video.windows(noise.len()).any(|w| w == noise),
        "a reader copies the bytes behind the cover"
    );
    assert!(video.len() <= noise.len() + 64);
}

/// A helper that answers another content than it was given.
#[cfg(unix)]
#[test]
fn a_content_that_does_not_come_back_is_stored_raw() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let liar = dir.path().join("liar");
    let runs = dir.path().join("runs");
    std::fs::write(
        &liar,
        format!(
            "#!/bin/sh\necho \"$@\" >> {}\nprintf BQV3 > \"$3\"\n",
            runs.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&liar, std::fs::Permissions::from_mode(0o700)).unwrap();
    let (content, film) = (dir.path().join("a"), dir.path().join("a.bqv"));
    std::fs::write(&content, PACKAGE).unwrap();
    assert_eq!(Machine::at(liar).write(&content, &[], &film).unwrap(), None);
    assert!(!film.exists(), "nothing of the video stays");
    let runs = std::fs::read_to_string(runs).unwrap();
    for way in ["--quick", "--checked", "--as-is"] {
        assert!(runs.contains(way), "{way} was tried");
    }
    // A helper that falls gives the same answer: the content as it is.
    let falls = Machine::at(PathBuf::from("/bin/false"));
    assert_eq!(falls.write(&content, &[], &film).unwrap(), None);
}

/// `src/tests/bud_scenes.rs` prices this video through the node's RPC, which
/// never carries the machine: it must be what the machine writes.
#[test]
fn the_stored_video_is_what_the_machine_writes() {
    let content: &[u8] = include_bytes!("data/larger.jpg");
    let film: &[u8] = include_bytes!("data/larger.bqv3");
    let object = Object::make_wide(content, &[], bud_qrv::video::Care::default()).unwrap();
    assert_eq!(object.to_bytes(), film);
}

/// A gateway answers a range of what stands in a video as it is from
/// [`straight_bytes`], which knows nothing of the machine.
#[test]
fn what_goes_straight_is_found_without_the_machine() {
    let mut x = 0x9E37_79B9u32;
    let noise: Vec<u8> = (0..60_000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x.to_le_bytes()[1]
        })
        .collect();
    let words = "a holder keeps the symbols it was given; ".repeat(600);
    let mixed = [words.as_bytes(), &noise].concat();
    let mut found = [0u64; 3];
    for (k, content) in [&noise[..], &mixed, words.as_bytes()].iter().enumerate() {
        let object = Object::make_wide(content, &[], bud_qrv::video::Care::default()).unwrap();
        let film = object.to_bytes();
        for s in straight_bytes(&film).unwrap() {
            let at = |from: u64| {
                let from = usize::try_from(from).unwrap();
                from..from + usize::try_from(s.len).unwrap()
            };
            assert_eq!(film[at(s.stored)], content[at(s.content)]);
            found[k] += s.len;
        }
        assert_eq!(object.is_straight(), found[k] == content.len() as u64);
    }
    assert_eq!(found[0], noise.len() as u64, "nothing shortens noise");
    assert_eq!(found[2], 0, "words are the machine's");
}
