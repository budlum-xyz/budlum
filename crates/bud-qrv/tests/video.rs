//! Content to QR video to content, for every kind of content and every way
//! the video can be hurt.

use bud_qrv::machine::{self, Blind, Geometry, Haste, Number, Scene, Setup, Watch, SCENE_BYTES};
use bud_qrv::qr::{difference, Layouts, Symbol};
use bud_qrv::unpack::{self, Closing};
use bud_qrv::video::{draw, job, stacks, Care, Object, Plan, Play, Search, VideoError, Writing};
use bud_qrv::{branch, gif, plane};

struct Random(u32);

impl Random {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        self.0
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.next() >> 11) as u8).collect()
    }
}

fn text(n: usize) -> Vec<u8> {
    let mut r = Random(77);
    let words = [
        "scene",
        "difference",
        "machine",
        "nearest",
        "symbol",
        "video",
        "the",
        "of",
        "reads",
    ];
    let mut out = Vec::new();
    while out.len() < n {
        out.extend_from_slice(words[r.next() as usize % words.len()].as_bytes());
        out.push(if r.next().is_multiple_of(9) {
            b'\n'
        } else {
            b' '
        });
    }
    out.truncate(n);
    out
}

fn table(n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0u32;
    while out.len() < n {
        out.extend_from_slice(format!("{i},{},{:.2}\n", i % 7, f64::from(i) * 1.5).as_bytes());
        i += 1;
    }
    out.truncate(n);
    out
}

fn tone(n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut a, mut b) = (0i32, 9000i32);
    while out.len() < n {
        a += b / 16;
        b -= a / 16;
        out.extend_from_slice(&(a as i16).to_le_bytes());
    }
    out.truncate(n);
    out
}

fn contents() -> Vec<(&'static str, Vec<u8>)> {
    let mut r = Random(2_026);
    let mut mixed = r.bytes(SCENE_BYTES);
    mixed.extend(text(9_000));
    vec![
        ("empty", Vec::new()),
        ("one byte", vec![7]),
        ("one scene", text(SCENE_BYTES)),
        ("a scene and a byte", text(SCENE_BYTES + 1)),
        ("text", text(20_000)),
        ("table", table(20_000)),
        ("sound", tone(20_000)),
        ("zeros", vec![0; 30_000]),
        ("random", r.bytes(10_000)),
        ("random, then text", mixed),
    ]
}

fn write(content: &[u8], known: &[&[u8]]) -> Result<Object, VideoError> {
    Object::make(content, known, &mut Blind)
}

#[test]
fn a_content_comes_back_from_the_symbols_alone() {
    let mut layouts = Layouts::default();
    for (name, content) in contents() {
        let written = write(&content, &[]).unwrap();
        let symbols = draw(&written.frames(), &mut layouts).unwrap();
        // Only the pictures cross over; everything else is forgotten.
        let film = gif::write(&symbols, 2, 10);
        let seen: Vec<Vec<u8>> = gif::read(&film)
            .unwrap()
            .iter()
            .map(|p| layouts.read(&gif::sample(p).unwrap()).unwrap().0)
            .collect();
        let mut read = Object::from_frames(seen.iter().map(Vec::as_slice)).unwrap();
        assert!(read.open(&[], &mut Blind).unwrap() == content, "{name}");
        assert!(read == written, "{name}");
        // The stored object is the same bytes without the symbols.
        let joined: usize = written.to_bytes().len();
        let mut stored = Object::from_bytes(&written.to_bytes()).unwrap();
        assert!(stored.open(&[], &mut Blind).unwrap() == content, "{name}");
        assert!(stored == written, "{name}");
        assert!(joined <= content.len() + 18, "{name}: {joined}");
    }
}

#[test]
fn a_smaller_softer_film_in_black_bars_still_reads() {
    let mut layouts = Layouts::default();
    let content = text(9_000);
    let written = write(&content, &[]).unwrap();
    let symbols = draw(&written.frames(), &mut layouts).unwrap();
    let mut seen = Vec::new();
    for p in gif::read(&gif::write(&symbols, 5, 10)).unwrap() {
        // Three pixels of five are kept, each from the four around it.
        let (width, height) = (p.width * 3 / 5, p.height * 3 / 5);
        let bar = 40;
        let mut grey = vec![20u8; (width + 2 * bar) * height];
        for y in 0..height {
            for x in 0..width {
                let (sx, sy) = (x * 5 / 3, y * 5 / 3);
                let around = [(0, 0), (0, 1), (1, 0), (1, 1)].map(|(dx, dy)| {
                    let at = (sy + dy).min(p.height - 1) * p.width + (sx + dx).min(p.width - 1);
                    u32::from(p.grey[at])
                });
                grey[y * (width + 2 * bar) + bar + x] = (around.iter().sum::<u32>() / 4) as u8;
            }
        }
        // A speck of the scene before beside the symbol, and one in the bar.
        for (x, y, g) in [(bar + 4, height / 2, 60), (10, 20, 230)] {
            for row in grey.chunks_mut(width + 2 * bar).skip(y).take(3) {
                row[x..x + 3].fill(g);
            }
        }
        let small = gif::Picture {
            width: width + 2 * bar,
            height,
            grey,
        };
        let symbol = gif::sample(&small).unwrap();
        seen.push(layouts.read(&symbol).unwrap().0);
    }
    let mut read = Object::from_frames(seen.iter().map(Vec::as_slice)).unwrap();
    assert!(read.open(&[], &mut Blind).unwrap() == content);
}

#[test]
fn the_first_symbol_is_the_reference_and_the_rest_are_differences() {
    let content = text(200_000);
    let o = write(&content, &[]).unwrap();
    let frames = o.frames();
    assert!(frames.len() > 3 && frames.len() as u64 * 5 < o.count());
    assert_eq!(&frames[0][..2], b"\xBDR");
    assert!(frames[1..].iter().all(|f| &f[..2] == b"\xBDF"));
    let joined: Vec<u8> = frames.iter().flat_map(|f| &f[4..]).copied().collect();
    assert!(joined == o.to_bytes());
}

#[test]
fn a_reference_shrinks_the_first_scene_too() {
    let old = text(12_000);
    let mut new = old.clone();
    new.splice(5_000..5_004, *b"QR!");
    let alone = write(&new, &[]).unwrap();
    let beside = write(&new, &[&old]).unwrap();
    assert!(beside.to_bytes().len() * 8 < alone.bytes.len());
    let bytes = beside.to_bytes();
    let mut read = Object::from_bytes(&bytes).unwrap();
    assert!(read.open(&[&old], &mut Blind).unwrap() == new);
    let mut read = Object::from_bytes(&bytes).unwrap();
    assert!(matches!(
        read.open(&[&new], &mut Blind),
        Err(VideoError::Reference(_))
    ));
}

#[test]
fn a_hurt_symbol_still_reads_and_a_hurt_object_is_refused() {
    let mut r = Random(5);
    let mut layouts = Layouts::default();
    let content = text(9_000);
    let o = write(&content, &[]).unwrap();
    for payload in o.frames() {
        let mut symbol = layouts.draw(&payload).unwrap();
        // A blot over a hundredth of the symbol.
        let blot = symbol.side / 10;
        let (y, x) = (symbol.side / 2, symbol.side / 2);
        for r in y..y + blot {
            for c in x..x + blot {
                symbol.modules[r * symbol.side + c] = 1;
            }
        }
        let (seen, repaired) = layouts.read(&symbol).unwrap();
        assert_eq!(seen, payload);
        assert!(repaired > 0);
    }
    let bytes = o.to_bytes();
    for _ in 0..24 {
        let mut hurt = bytes.clone();
        let at = r.next() as usize % hurt.len();
        hurt[at] ^= 1 << (r.next() % 8);
        let same = Object::from_bytes(&hurt)
            .and_then(|mut o| o.open(&[], &mut Blind))
            .is_ok_and(|c| c != content);
        assert!(!same, "byte {at}");
    }
    for cut in (0..bytes.len()).step_by(bytes.len() / 24) {
        assert!(Object::from_bytes(&bytes[..cut])
            .and_then(|mut o| o.open(&[], &mut Blind))
            .is_err());
    }
}

#[test]
fn frames_come_in_any_order_and_a_missing_one_is_named() {
    let content = Random(8).bytes(12_000);
    let o = write(&content, &[]).unwrap();
    let mut frames = o.frames();
    let count = frames.len() as u64;
    frames.reverse();
    let twice = frames.iter().chain(&frames).map(Vec::as_slice);
    assert_eq!(Object::from_frames(twice).unwrap(), o);
    let gone = frames.remove(1);
    assert_eq!(
        Object::from_frames(frames.iter().map(Vec::as_slice)),
        Err(VideoError::Missing(count - 2, count))
    );
    let mut other = gone.clone();
    if let Some(b) = other.last_mut() {
        *b ^= 1;
    }
    frames.push(gone);
    frames.push(other);
    assert!(matches!(
        Object::from_frames(frames.iter().map(Vec::as_slice)),
        Err(VideoError::Conflict(_))
    ));
}

#[test]
fn the_difference_of_two_symbols_is_the_symbol_of_the_difference() {
    let mut layouts = Layouts::default();
    let mut r = Random(9);
    for n in [1, 40, 300, 1_200, 2_911] {
        let (a, b) = (r.bytes(n), r.bytes(n));
        let d: Vec<u8> = a.iter().zip(&b).map(|(a, b)| a ^ b).collect();
        let mut draw = |p: &[u8]| -> Symbol { layouts.draw(p).unwrap() };
        let (sa, sb, zero, sd) = (draw(&a), draw(&b), draw(&vec![0; n]), draw(&d));
        assert_eq!(difference(&sa, &sb, &zero).unwrap(), sd);
    }
}

#[test]
fn the_watcher_sees_every_scene_in_order() {
    #[derive(Default, PartialEq)]
    struct Seen {
        content: Vec<u8>,
        difference: Vec<u8>,
        missed: Vec<u8>,
        places: Vec<usize>,
    }
    impl Watch for Seen {
        fn scene(&mut self, s: Scene<'_>) {
            assert_eq!(s.content.len(), s.missed.len());
            self.places.push(s.index);
            self.content.extend_from_slice(s.content);
            self.difference.extend_from_slice(s.difference);
            self.missed.extend_from_slice(s.missed);
        }
    }
    let content = text(8_000);
    let mut made = Seen::default();
    let o = Object::make(&content, &[], &mut made).unwrap();
    assert_eq!(made.places, [0, 1, 2]);
    assert!(made.content == content && made.difference == o.bytes);
    let wrong: u32 = made.missed.iter().map(|m| m.count_ones()).sum();
    assert!(wrong > 0 && wrong < 8_000);
    let mut opened = Seen::default();
    let mut read = Object::from_bytes(&o.to_bytes()).unwrap();
    read.open(&[], &mut opened).unwrap();
    assert!(made == opened);
    let mut long = o.to_bytes();
    long.extend([0; 5]);
    let mut read = Object::from_bytes(&long).unwrap();
    assert!(read.open(&[], &mut Blind).is_err());
}

#[test]
fn branches_turn_there_and_back_for_every_input() {
    let mut r = Random(4);
    for n in [0, 1, 4, 5, 6, 200, 5_000] {
        for (dense, _) in [(false, 0), (true, 0), (true, 1), (true, 2)] {
            let mut code = r.bytes(n);
            if dense {
                for b in &mut code {
                    *b = [0xE8, 0x0F, 0x84, 0, 0xFF, 1][usize::from(*b) % 6];
                }
            }
            let before = code.clone();
            branch::to_places(&mut code);
            branch::to_distances(&mut code);
            assert!(code == before, "{n} {dense}");
        }
    }
}

/// A second of two instruments in both ears, as a recorder writes it: 44 100
/// samples a second, 16 bits, two channels, and a tag behind the sound.
fn recording() -> Vec<u8> {
    let sound = tone(44_100 * 4);
    let mut out = b"RIFF".to_vec();
    out.extend((36 + sound.len() as u32 + 18).to_le_bytes());
    out.extend(b"WAVEfmt \x10\0\0\0\x01\0\x02\0\x44\xAC\0\0\x10\xB1\x02\0\x04\0\x10\0data");
    out.extend((sound.len() as u32).to_le_bytes());
    out.extend(sound);
    out.extend(b"LIST\x0A\0\0\0INFOmusic ");
    out
}

#[test]
fn a_music_recording_comes_back_sample_for_sample() {
    let wave = recording();
    let film = Object::make(&wave, &[], &mut Blind).unwrap().to_bytes();
    assert!(film.len() < wave.len() / 2, "{} bytes", film.len());
    let mut read = Object::from_bytes(&film).unwrap();
    let back = read.open(&[], &mut Blind).unwrap();
    let samples = |file: &[u8]| -> Vec<i16> {
        file[44..44 + 44_100 * 4]
            .chunks_exact(2)
            .map(|b| i16::from_le_bytes([b[0], b[1]]))
            .collect()
    };
    assert_eq!(samples(&back), samples(&wave));
    // And with the file around them: the header and the recorder's own tag.
    assert!(back == wave);
}

#[test]
fn the_plane_is_found() {
    assert_eq!(plane::find(&Random(3).bytes(40_000)), None);
    assert!(matches!(
        plane::find(&table(20_000)).unwrap().0.geometry,
        Geometry::Table { .. }
    ));
    let mut wave =
        b"RIFF\0\0\0\0WAVEfmt \x10\0\0\0\x01\0\x02\0\x44\xAC\0\0\0\0\0\0\x04\0\x10\0data".to_vec();
    wave.extend(40_000u32.to_le_bytes());
    wave.extend(tone(40_000));
    let p = plane::find(&wave).unwrap().0;
    assert_eq!(
        p.geometry,
        Geometry::Number(Number {
            row: 0,
            width: 2,
            channels: 2,
            swap: true,
            signed: true,
            offset: 44,
            phase: 0,
        })
    );
    let mut picture = b"P6\n# x\n40 30\n255\n".to_vec();
    picture.extend((0..3_600u32).map(|i| (i / 50) as u8));
    let Writing::Difference { lanes, .. } = write(&picture, &[]).unwrap().writing else {
        panic!("a smooth picture shrinks");
    };
    assert_eq!(
        lanes[0].geometry,
        Geometry::Number(Number {
            row: 120,
            width: 1,
            channels: 3,
            swap: false,
            signed: false,
            offset: 17,
            phase: 0,
        })
    );
}

/// Bytes as even as a film's.
fn film(n: usize) -> Vec<u8> {
    Random(60).bytes(n)
}

#[test]
fn a_film_goes_straight() {
    let content = film(400_000);
    let o = write(&content, &[]).unwrap();
    assert!(o.is_straight());
    assert_eq!(o.to_bytes().len(), content.len() + 16);
    assert!(o.bytes == content);
}

#[test]
fn what_stands_in_bud_is_one_symbol() {
    for old in [film(400_000), text(100_000), table(100_000), tone(100_000)] {
        // The same content, a trimmed one, one with something new in it.
        let mut later = old.clone();
        later.splice(70_000..70_010, *b"a new line of the owner\n");
        for new in [old.clone(), old[20_000..90_000].to_vec(), later] {
            let o = write(&new, &[&old]).unwrap();
            assert_eq!(o.frames().len(), 1);
            let mut read = Object::from_bytes(&o.to_bytes()).unwrap();
            assert!(read.open(&[b"another", &old], &mut Blind).unwrap() == new);
            assert_eq!(
                Object::from_bytes(&o.to_bytes())
                    .unwrap()
                    .open(&[], &mut Blind),
                Err(VideoError::Reference(o.references[0]))
            );
        }
    }
}

#[test]
fn short_pieces_of_a_film_are_found() {
    // The same packets in another order: every one stands in B.U.D.
    let old = film(300_000);
    let mut new = b"another table of the packets".to_vec();
    for k in 0..700 {
        let at = (k * 7_919) % 299_000;
        new.extend_from_slice(&old[at..at + 300]);
    }
    let o = write(&new, &[&old]).unwrap();
    assert!(o.map.copied() * 100 > o.len * 95);
    let mut read = Object::from_bytes(&o.to_bytes()).unwrap();
    assert!(read.open(&[&old], &mut Blind).unwrap() == new);
}

#[test]
fn what_is_sure_for_millions_of_bytes_comes_back() {
    let mut flat = tone(4_000);
    flat.extend(std::iter::repeat_n([23u8; 3], 900_000).flatten());
    let number = Geometry::Number(Number {
        row: 3_600,
        width: 1,
        channels: 3,
        swap: false,
        signed: false,
        offset: 8,
        phase: 0,
    });
    let index = Geometry::Index { row: 480, back: 0 };
    for geometry in [number, index, Geometry::Text, Geometry::Code] {
        for haste in [Haste::None, Haste::Some, Haste::More] {
            let setup = Setup {
                geometry,
                haste,
                near: &[],
                turns: &[],
            };
            let w = machine::write(&flat, &[flat.len()], setup, &mut Blind).unwrap();
            let parts = [(flat.len(), w.bytes.len())];
            let back = machine::read(&w.bytes, &parts, setup, &mut Blind).unwrap();
            assert!(back.0 == flat, "{geometry:?} {haste:?}");
        }
    }
}

#[test]
fn strangers_beside_a_picture_do_not_keep_it_packed() -> Result<(), VideoError> {
    let picture = include_bytes!("data/colour.png").as_slice();
    let alone = write(picture, &[])?;
    let (story, sheet) = (text(60_000), table(60_000));
    let beside = write(picture, &[&story, &sheet])?;
    assert!(alone.opened && beside.opened);
    assert_eq!(beside.to_bytes().len(), alone.to_bytes().len());
    // Nor does one that shares a few bytes with a photograph.
    let photo = include_bytes!("data/larger.jpg").as_slice();
    let mut stranger = film(4_000);
    stranger.extend_from_slice(&photo[5_000..5_100]);
    let (alone, beside) = (write(photo, &[])?, write(photo, &[&stranger])?);
    assert!(alone.opened && beside.opened);
    assert!(beside.to_bytes().len() <= alone.to_bytes().len());
    Ok(())
}

#[test]
fn a_repeat_inside_the_content_is_an_address() {
    let mut content = film(50_000);
    content.extend_from_within(5_000..45_000);
    let o = write(&content, &[]).unwrap();
    assert!(o.bytes.len() < 50_200);
    let mut read = Object::from_bytes(&o.to_bytes()).unwrap();
    assert!(read.open(&[], &mut Blind).unwrap() == content);
}

#[test]
fn every_number_of_processors_gives_one_object() {
    // Longer than one lane, with a film between two tables.
    let mut content = table(3_000_000);
    content.extend(film(90_000));
    content.extend(text(2_500_000));
    let one = write(&content, &[]).unwrap();
    let Writing::Difference { lanes, parts } = &one.writing else {
        panic!("a table shrinks");
    };
    assert!(lanes.len() > 1);
    assert!(parts.iter().any(|p| p.lane.is_none()));
    let care = Care {
        threads: 3,
        ..Care::default()
    };
    assert!(Object::make_wide(&content, &[], care).unwrap() == one);
    let mut read = Object::from_bytes(&one.to_bytes()).unwrap();
    assert!(read.open_wide(&[], 3).unwrap() == content);
    assert!(read == one);
}

#[test]
fn a_page_hands_the_lanes_to_other_workers() {
    let mut content = text(900_000);
    content.extend(film(40_000));
    let plan = Plan::new(&content, &[], Care::default()).unwrap();
    let written: Vec<_> = (0..plan.lanes.len())
        .map(|k| job::work(&job::to_write(&plan, k), &mut Blind).unwrap())
        .map(|a| job::answer(&a).unwrap())
        .collect();
    let o = plan.finish(&written);
    assert!(o == write(&content, &[]).unwrap());
    let mut read = Object::from_bytes(&o.to_bytes()).unwrap();
    let play = Play::new(&read, &[]).unwrap();
    let lanes = (0..play.lanes.len())
        .map(|k| job::work(&job::to_read(&play, k), &mut Blind).unwrap())
        .map(|a| job::answer(&a).unwrap())
        .map(|w| (w.bytes, w.ends))
        .collect();
    assert!(play.finish(&mut read, lanes, 1).unwrap() == content);
    assert!(read == o);
    // Packed places, and the symbols of the content video, go the same way.
    let packed = include_bytes!("data/archive.zip");
    let search = Search::new(packed, &[], Care::default());
    let shown: Vec<_> = (0..search.spots.len())
        .map(|k| job::work(&job::to_open(&search, packed, &[], k), &mut Blind).unwrap())
        .map(|a| job::opened(&a).unwrap())
        .collect();
    assert_eq!(shown.len(), 2);
    let direct: Vec<_> = (0..2).map(|k| search.open(packed, &[], k)).collect();
    assert!(shown == direct);
    let video = unpack::assemble(packed, &search.spots, shown)
        .unwrap()
        .video;
    let seen: Vec<u8> = (0..stacks(video.len()))
        .flat_map(|k| job::work(&job::to_draw(&video, k), &mut Blind).unwrap())
        .collect();
    assert!(seen == video);
    let closing = Closing::new(&seen, &[]).unwrap();
    let packed_again: Vec<_> = (0..closing.count())
        .map(|k| job::work(&job::to_close(&closing.place(k).unwrap()), &mut Blind).ok())
        .collect();
    assert!(closing.finish(&packed_again).unwrap() == packed);
    assert!(job::work(b"", &mut Blind).is_err());
    assert!(job::work(&[0, 9, 9, 9], &mut Blind).is_err());
}

#[test]
fn a_font_of_a_document_opens() {
    // A document that holds a Type 1 font in a deflate stream, twice under
    // two first glyphs: the second leans on the first.
    let font = |first: &[u8]| {
        let mut glyphs = Vec::new();
        for i in 0..90u32 {
            let body: Vec<u8> = if i == 0 {
                first.to_vec()
            } else {
                (0..60 + i % 40)
                    .map(|k| ((k * k + i * 37) % 251) as u8)
                    .collect()
            };
            glyphs.extend_from_slice(format!("/g{i} {} RD ", body.len()).as_bytes());
            let mut r = 4_330u16;
            glyphs.extend(body.iter().map(|b| {
                let c = b ^ (r >> 8) as u8;
                r = u16::from(c)
                    .wrapping_add(r)
                    .wrapping_mul(52_845)
                    .wrapping_add(22_719);
                c
            }));
            glyphs.extend_from_slice(b" ND\n");
        }
        let mut r = 55_665u16;
        let mut out =
            b"%!PS-AdobeFont-1.0: Test\n/FontName /Test def\ncurrentfile eexec\n".to_vec();
        out.extend(glyphs.iter().map(|b| {
            let c = b ^ (r >> 8) as u8;
            r = u16::from(c)
                .wrapping_add(r)
                .wrapping_mul(52_845)
                .wrapping_add(22_719);
            c
        }));
        out
    };
    let document = |first: &[u8]| {
        let packed = miniz_oxide::deflate::compress_to_vec_zlib(&font(first), 6);
        let mut out = format!(
            "%PDF-1.5\n1 0 obj <</Filter /FlateDecode /Length {}>> stream\n",
            packed.len()
        )
        .into_bytes();
        out.extend_from_slice(&packed);
        out.extend_from_slice(b"\nendstream endobj\n");
        out
    };
    let (one, two) = (document(b"first"), document(b"another outline"));
    let object = Object::make(&two, &[&one], &mut Blind).unwrap();
    let bytes = object.to_bytes();
    assert!(
        object.opened && bytes.len() * 10 < two.len(),
        "{} of {}",
        bytes.len(),
        two.len()
    );
    let back = Object::from_bytes(&bytes)
        .unwrap()
        .open(&[&one], &mut Blind)
        .unwrap();
    assert!(back == two);
}

#[test]
fn a_worker_gets_the_original_with_the_copy() -> Result<(), VideoError> {
    let original = include_bytes!("../../bud-codec/src/jpeg/data/original.jpg").as_slice();
    let copy = include_bytes!("../../bud-codec/src/jpeg/data/copy.jpg").as_slice();
    let known = [original];
    let care = Care {
        checked: false,
        ..Care::default()
    };
    let search = Search::new(copy, &known, care);
    let answer = job::work(&job::to_open(&search, copy, &known, 0), &mut Blind)?;
    let shown = job::opened(&answer)?.unwrap();
    assert_eq!(Some(&shown), search.open(copy, &known, 0).as_ref());
    let plan = search.plan(copy, &known, vec![Some(shown)])?;
    let written: Vec<_> = (0..plan.lanes.len())
        .map(|k| plan.write(k, &mut Blind).unwrap())
        .collect();
    let mut object = plan.finish(&written);
    let mut play = Play::new(&object, &known)?;
    let lanes = (0..play.lanes.len())
        .map(|k| play.read(k, &mut Blind).unwrap())
        .collect();
    let originals = std::mem::take(&mut play.originals);
    let named: Vec<_> = originals.iter().map(|o| (o.0, o.1.as_slice())).collect();
    let video = play.join(&mut object, lanes)?;
    let closing = Closing::new(&video, &named).unwrap();
    let packed = job::work(&job::to_close(&closing.place(0).unwrap()), &mut Blind)?;
    assert!(closing.finish(&[Some(packed)]).unwrap() == copy);
    Ok(())
}
