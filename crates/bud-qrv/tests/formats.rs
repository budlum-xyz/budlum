//! Packed files: the video shows what is inside, and the file comes back
//! byte for byte.

use bud_qrv::fax;
use bud_qrv::letters::{self, Way};
use bud_qrv::machine::{Blind, Geometry, SCENE_BYTES};
use bud_qrv::unpack::{self, Wish};
use bud_qrv::video::{name, video_root, Care, Object, VideoError, Writing};

const ZIP: &[u8] = include_bytes!("data/archive.zip");
const GZIP: &[u8] = include_bytes!("data/note.gz");
const SCAN: &[u8] = include_bytes!("data/scan.tif");
const PDF: &[u8] = include_bytes!("data/document.pdf");
const COLOUR: &[u8] = include_bytes!("data/colour.png");
const INDEXED: &[u8] = include_bytes!("data/indexed.png");
const PHOTO: &[u8] = include_bytes!("data/photo.jpg");
const LARGER: &[u8] = include_bytes!("data/larger.jpg");
const ORIGINAL: &[u8] = include_bytes!("../../bud-codec/src/jpeg/data/original.jpg");
/// The original turned, smaller, and written by another program.
const COPY: &[u8] = include_bytes!("../../bud-codec/src/jpeg/data/copy.jpg");

const ALL: Wish<'_> = Wish {
    photos: 1 << 24,
    stands: None,
    original: None,
};

fn there_and_back(content: &[u8]) -> Result<Object, VideoError> {
    let made = Object::make(content, &[], &mut Blind)?;
    let mut read = Object::from_bytes(&made.to_bytes())?;
    assert!(read.open(&[], &mut Blind)? == content);
    Ok(made)
}

#[test]
fn every_packed_file_comes_back_and_is_smaller() {
    for (name, content, most) in [
        ("zip", ZIP, 85),
        ("gzip", GZIP, 90),
        ("pdf", PDF, 85),
        ("png", COLOUR, 95),
        ("indexed png", INDEXED, 95),
    ] {
        let o = there_and_back(content).unwrap();
        let bytes = o.to_bytes().len();
        assert!(
            o.opened && bytes * 100 < content.len() * most,
            "{name} {bytes} of {}",
            content.len()
        );
    }
}

/// The page of [`SCAN`] in a document.
fn faxed(stream: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "%PDF-1.4\n5 0 obj\n<</Type/XObject/Subtype/Image/Width 1240/Height 1754\
         /BitsPerComponent 1/ColorSpace/DeviceGray/Filter/CCITTFaxDecode\
         /DecodeParms<</K -1/Columns 1240/Rows 1754>>/Length {}>>\nstream\r\n",
        stream.len()
    )
    .into_bytes();
    out.extend_from_slice(stream);
    out.extend_from_slice(b"\r\nendstream\nendobj\n");
    out
}

#[test]
fn every_fax_page_in_the_corpus_gives_its_own_bytes_back() {
    let mut files = vec![("scan.tif".to_owned(), SCAN.to_vec())];
    let page = fax::places(SCAN)[0];
    files.push(("page.pdf".into(), faxed(&SCAN[page.0..page.0 + page.1])));
    if let Some(dir) = std::env::var_os("BUD_QRV_CORPUS") {
        for file in std::fs::read_dir(dir).unwrap() {
            let path = file.unwrap().path();
            if path.is_file() {
                let name = path.display().to_string();
                files.push((name, std::fs::read(path).unwrap()));
            }
        }
    }
    for (name, content) in files {
        for (from, used, width) in fax::places(&content) {
            let held = &content[from..from + used];
            let shown = fax::open(held, width).unwrap_or_else(|| panic!("{name} at {from}"));
            assert!(fax::close(&shown, used as u64).unwrap() == held, "{name}");
        }
    }
    // The whole way: a page is a plane of the one machine, and a document
    // with the page of a known one is an address.
    let object = there_and_back(SCAN).unwrap();
    let bytes = object.to_bytes().len();
    assert!(
        object.opened && bytes * 100 < SCAN.len() * 75,
        "{bytes} of {}",
        SCAN.len()
    );
    let document = faxed(&SCAN[page.0..page.0 + page.1]);
    let leaning = Object::make(&document, &[SCAN], &mut Blind).unwrap();
    assert!(leaning.to_bytes().len() * 10 < document.len());
}

#[test]
fn the_plane_of_a_picture_comes_from_its_header() {
    let shows = |content| unpack::open(content, ALL, &[], 1).unwrap().sections;
    let mut large = Vec::new();
    for _ in 0..4 {
        large.extend_from_slice(COLOUR);
    }
    // Every picture has a plane of its own, a small one shares one.
    assert!(shows(INDEXED).is_empty());
    let sections = shows(&large);
    assert_eq!(sections.len(), 4);
    let Some(Geometry::Number(n)) = sections[0].plane.map(|p| p.geometry) else {
        panic!("pixels are numbers");
    };
    assert_eq!((n.row, n.width, n.channels), (96 * 3, 1, 3));
    let o = there_and_back(&large).unwrap();
    assert!(matches!(&o.writing, Writing::Difference { lanes, .. }
        if matches!(lanes[0].geometry, Geometry::Number(_))));
}

/// A ZIP of stored files, enough for the machine: it reads no directory.
fn package(files: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in files {
        out.extend_from_slice(b"PK\x03\x04\x14\0\0\0\0\0\0\0\0\0\0\0\0\0");
        out.extend_from_slice(&(f.len() as u32).to_le_bytes());
        out.extend_from_slice(&(f.len() as u32).to_le_bytes());
        out.extend_from_slice(b"\x01\0\0\0f");
        out.extend_from_slice(f);
    }
    out
}

/// A ZIP of one deflated file.
fn zipped(name: &[u8], held: &[u8]) -> Vec<u8> {
    let packed = miniz_oxide::deflate::compress_to_vec(held, 6);
    let mut head = vec![20, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    head.extend_from_slice(&(packed.len() as u32).to_le_bytes());
    head.extend_from_slice(&(held.len() as u32).to_le_bytes());
    head.extend_from_slice(&(name.len() as u32).to_le_bytes());
    [b"PK\x03\x04", &head[..], name, &packed].concat()
}

/// A report with a photograph, as a word processor packs it.
fn report(line: &str) -> Vec<u8> {
    let mut text = String::new();
    let mut x = 7u32;
    for i in 0..4_000 {
        x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        let words = ["scene", "network", "reference", "owner"];
        let (word, number) = (words[(x >> 16) as usize % 4], x >> 20);
        let tail = if i == 1_900 { line } else { "as planned" };
        text += &format!("<w:p><w:t>{i}: the {word} {number} {tail}</w:t></w:p>");
    }
    let held = zipped(b"word/document.xml", text.as_bytes());
    [held, zipped(b"word/photo.jpg", LARGER)].concat()
}

#[test]
fn a_package_in_a_package_opens_too() {
    let content = package(&[LARGER, COLOUR, ZIP]);
    // As it is, and once more deflated.
    for content in [content.clone(), zipped(b"inner.zip", &content)] {
        let o = there_and_back(&content).unwrap();
        assert!(o.opened && o.to_bytes().len() * 100 < content.len() * 90);
    }
}

#[test]
fn a_film_in_a_package_opens_too() {
    let film = include_bytes!("../../bud-mix/tests/data/cabac.mp4");
    let alone = there_and_back(film).unwrap().to_bytes().len();
    // Stored, deflated, and in a package that was stored.
    let deflated = zipped(b"media/film.mp4", film);
    for content in [package(&[film]), deflated, package(&[&package(&[film])])] {
        let o = there_and_back(&content).unwrap();
        let bytes = o.to_bytes().len();
        assert!(o.opened && bytes < film.len(), "{bytes}");
        assert!(bytes < alone + 200, "{bytes} and {alone}");
    }
}

#[test]
fn a_film_opens_in_a_recorder_s_box_too() {
    // The same film as Matroska holds it: its record without a name, a few
    // bytes before every unit.
    let film = include_bytes!("../../bud-mix/tests/data/cavlc.mp4");
    let find = |what: &[u8]| film.windows(4).position(|w| w == what).unwrap() + 4;
    let long = |at: usize| u32::from_be_bytes(film[at..at + 4].try_into().unwrap()) as usize;
    let record = &film[find(b"avcC")..][..60];
    let mut other = [b"\x1A\x45\xDF\xA3\x01\0\0\0\0\0\0\x23", record].concat();
    let mut at = find(b"mdat");
    let end = at - 8 + long(at - 8);
    while at < end {
        let to = at + 4 + long(at);
        other.extend([&[0xA3, 0x41, 0x81, 0, at as u8, 0x80], &film[at..to]].concat());
        at = to;
    }
    let opened = there_and_back(&other).unwrap();
    assert!(opened.opened);
    // Closed, it is longer.
    let care = Care {
        closed: true,
        ..Care::default()
    };
    let closed = Object::make_wide(&other, &[], care).unwrap();
    assert!(opened.to_bytes().len() + 150 < closed.to_bytes().len());
}

#[test]
fn a_known_package_in_a_new_one_stays_whole() -> Result<(), VideoError> {
    // The plain table behind keeps the outer writer from storing the known
    // bytes as they are.
    let table: Vec<u8> = (0..1_200u32)
        .flat_map(|i| format!("{i};{}\n", i * 3 % 17).into_bytes())
        .collect();
    let known = [report("as planned"), table.clone()].concat();
    let new = [report("and it came back"), table].concat();
    // As it is, it is one address; of a new version the parts are.
    for (held, inside) in [(&known, false), (&new, true)] {
        let backup = zipped(b"backup/report.zip", held);
        let made = Object::make(&backup, &[&known], &mut Blind)?;
        assert!(made.opened && made.to_bytes().len() < SCENE_BYTES);
        assert_eq!(made.inside, inside);
        let back = Object::from_bytes(&made.to_bytes())?.open(&[&known], &mut Blind)?;
        assert_eq!(back, backup);
    }
    Ok(())
}

#[test]
fn a_second_version_of_a_package_leans_on_the_first() {
    let (old, new) = (report("as planned"), report("and it came back"));
    let alone = Object::make(&new, &[], &mut Blind)
        .unwrap()
        .to_bytes()
        .len();
    let o = Object::make(&new, &[&old], &mut Blind).unwrap();
    assert!(
        o.to_bytes().len() * 8 < alone,
        "{} {alone}",
        o.to_bytes().len()
    );
    let mut read = Object::from_bytes(&o.to_bytes()).unwrap();
    assert!(read.open(&[&old], &mut Blind).unwrap() == new);
}

#[test]
fn a_cut_or_changed_file_is_still_a_file() {
    for content in [ZIP, GZIP, PDF, COLOUR, INDEXED, PHOTO] {
        there_and_back(&content[..content.len() / 2]).unwrap();
        let mut changed = content.to_vec();
        let at = changed.len() * 2 / 3;
        changed[at] ^= 0x10;
        there_and_back(&changed).unwrap();
    }
}

#[test]
fn a_hostile_video_never_closes_into_something_else() {
    let mut x = 41u32;
    let mut random = || {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x
    };
    for content in [ZIP, COLOUR, LARGER] {
        let o = unpack::open(content, ALL, &[], 1).unwrap();
        assert!(unpack::close(&o.video, &[], 2).unwrap() == content);
        for _ in 0..200 {
            let mut hurt = o.video.clone();
            let n = hurt.len();
            for _ in 0..1 + random() % 3 {
                let at = random() as usize % n;
                hurt[at] = random() as u8;
            }
            // Whatever comes back, the root in the cover decides.
            let _ = unpack::close(&hurt, &[], 1);
        }
        for cut in [0, 1, 2, 7, o.video.len() / 2] {
            let _ = unpack::close(&o.video[..cut], &[], 1);
        }
    }
}

/// `held` holds the copy of a photograph: beside the original it takes less
/// than half of what it takes alone, and it opens with the original only.
fn leans_on_the_original(held: &[u8]) -> Result<(), VideoError> {
    let alone = there_and_back(COPY)?.to_bytes().len();
    let made = Object::make(held, &[PHOTO, COLOUR, ORIGINAL], &mut Blind)?;
    let bytes = made.to_bytes();
    assert!(bytes.len() * 2 < alone, "{} of {alone}", bytes.len());
    // Only the original is named, and nothing opens without it.
    assert_eq!(made.references, [name(&video_root(ORIGINAL))]);
    let mut read = Object::from_bytes(&bytes)?;
    assert!(read.open(&[COLOUR, ORIGINAL], &mut Blind)? == held);
    assert!(Object::from_bytes(&bytes)?
        .open(&[COLOUR], &mut Blind)
        .is_err());
    Ok(())
}

#[test]
fn a_copy_of_a_photo_leans_on_its_original() -> Result<(), VideoError> {
    leans_on_the_original(COPY)
}

#[test]
fn a_copy_in_a_package_of_a_package_finds_its_original() -> Result<(), VideoError> {
    let inner = zipped(b"copy.jpg", COPY);
    leans_on_the_original(&inner)?;
    leans_on_the_original(&zipped(b"copies.zip", &inner))
}

#[test]
fn a_stranger_is_written_by_itself() -> Result<(), VideoError> {
    let alone = there_and_back(COPY)?.to_bytes().len();
    let made = Object::make(COPY, &[LARGER], &mut Blind)?;
    assert!(made.references.is_empty() && made.to_bytes().len() == alone);
    Ok(())
}

/// `bytes` as letters in one line.
fn lettered(bytes: &[u8]) -> Vec<u8> {
    let way = Way {
        filled: true,
        ..Way::default()
    };
    letters::write(bytes, way)
}

#[test]
fn what_travels_as_letters_opens_too() {
    // A drawing with a photograph in it, inside the data of a token, all of
    // it an address: letters in letters in letters.
    let photo = lettered(LARGER);
    let drawing = [
        b"<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"data:image/jpeg;base64,",
        &photo[..],
        b"\"/></svg>",
    ]
    .concat();
    let token = [
        b"{\"name\":\"One\",\"image\":\"data:image/svg+xml;base64,",
        &lettered(&drawing)[..],
        b"\"}",
    ]
    .concat();
    let address = [b"data:application/json;base64,", &lettered(&token)[..]].concat();
    for content in [&drawing, &token, &address] {
        let o = there_and_back(content).unwrap();
        let bytes = o.to_bytes().len();
        // The photograph itself is no longer twice or thrice in letters.
        assert!(o.opened && bytes < LARGER.len() + 200, "{bytes}");
    }
    // Lines as in a letter by post, and a picture in them.
    let way = Way {
        filled: true,
        line: 76,
        wide: true,
        ..Way::default()
    };
    let post = [b"\r\n\r\n", &letters::write(COLOUR, way)[..], b"\r\n--\r\n"].concat();
    let o = there_and_back(&post).unwrap();
    assert!(o.opened && o.to_bytes().len() < COLOUR.len());
}

#[test]
fn places_without_end_are_refused() {
    let mut video = b"\0the end".to_vec();
    for _ in 0..200_000 {
        // One place without a gap, letters in one line; what it held.
        let mut out = vec![1, 0];
        for mut v in [(video.len() as u64 + 1) << 3, 1 << 27] {
            while v > 127 {
                out.push(v as u8 | 128);
                v >>= 7;
            }
            out.push(v as u8);
        }
        out.push(2);
        out.extend_from_slice(&video);
        video = out;
        if video.len() > 1 << 20 {
            break;
        }
    }
    assert_eq!(unpack::close(&video, &[], 1), None);
}
