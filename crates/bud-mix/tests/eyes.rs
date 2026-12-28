//! The eyes: everything comes back bit for bit, hurt things are refused or
//! come back as something, and nothing breaks.

use bud_mix::pixel::Shape;
use bud_mix::{film, photo, pixel};
use sha2::{Digest, Sha256};

const CABAC: &[u8] = include_bytes!("data/cabac.mp4");
const CAVLC: &[u8] = include_bytes!("data/cavlc.mp4");
/// H.265: rows that start before the last one ended, uneven parts, weighed
/// references; and ten bits a sample, two slices a picture.
const WAVES: &[u8] = include_bytes!("data/waves.mp4");
const TEN_BITS: &[u8] = include_bytes!("data/ten_bits.mp4");
const PHOTO: &[u8] = include_bytes!("../../bud-qrv/tests/data/larger.jpg");

struct Dice(u64);

impl Dice {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() >> 20) as usize % n.max(1)
    }
}

/// `b` with a few bits turned, a stretch written over, or its end missing.
fn hurt(d: &mut Dice, b: &[u8]) -> Vec<u8> {
    let mut b = b.to_vec();
    match d.below(6) {
        0 => b.truncate(d.below(b.len())),
        1 => {
            let (at, n) = (d.below(b.len()), d.below(60));
            let with = [0, 255, d.next() as u8][d.below(3)];
            b.iter_mut().skip(at).take(n).for_each(|v| *v = with);
        }
        _ => {
            for _ in 0..=d.below(5) {
                let at = d.below(b.len());
                b[at] ^= 1 << d.below(8);
            }
        }
    }
    b
}

/// The film of an MP4 as other boxes hold it: Matroska, bare, and an AVI with
/// sound between the pictures.
fn other_boxes(d: &mut Dice, mp4: &[u8]) -> [Vec<u8>; 3] {
    let find = |what: &[u8]| mp4.windows(4).position(|w| w == what).unwrap();
    let long = |at: usize| u32::from_be_bytes(mp4[at..at + 4].try_into().unwrap()) as usize;
    let short = |b: &[u8]| usize::from(b[0]) << 8 | usize::from(b[1]);
    // The record names one set of either kind.
    let record = &mp4[find(b"avcC") + 4..];
    let (one, rest) = record[8..].split_at(short(&record[6..]));
    let two = &rest[3..3 + short(&rest[1..])];
    let record = &record[..8 + one.len() + 3 + two.len()];
    let (mut at, end) = (
        find(b"mdat") + 4,
        find(b"mdat") - 4 + long(find(b"mdat") - 4),
    );
    let mut units = Vec::new();
    while at < end {
        units.push(&mp4[at + 4..at + 4 + long(at)]);
        at += 4 + long(at);
    }
    let mut noise = |n: usize| -> Vec<u8> { (0..n).map(|_| d.next() as u8 | 4).collect() };
    let mut matroska = [&b"\x1A\x45\xDF\xA3"[..], &noise(90), record, &noise(40)].concat();
    let sets = [&[0, 0, 0, 1], one, &[0, 0, 0, 1], two].concat();
    let mut bare = sets.clone();
    let mut avi = [&b"RIFF1234AVI H264"[..], &noise(60)].concat();
    for (i, u) in units.into_iter().enumerate() {
        let len = (u.len() as u32).to_be_bytes();
        matroska.extend([&noise(6), &len[..], u].concat());
        bare.extend([&[0, 0, 0, 1], u].concat());
        let sets = if i == 0 { sets.as_slice() } else { &[] };
        let unit = [sets, &[0, 0, 1], u].concat();
        avi.extend([&b"00dc"[..], &(unit.len() as u32).to_le_bytes(), &unit].concat());
        avi.extend([&b"01wb"[..], &[80, 0, 0, 0], &noise(80)].concat());
    }
    [matroska, bare, avi]
}

#[test]
fn films_open_whatever_box_they_come_in() {
    let mut d = Dice(5);
    for film in [CABAC, CAVLC] {
        let alone = film::encode(film, 1).unwrap().len();
        for other in other_boxes(&mut d, film) {
            let coded = film::encode(&other, 2).unwrap();
            assert!(film::is(&coded));
            // As many bytes go as from the MP4, but for four of a length and a
            // few that say where every slice stood.
            let gone = other.len() as i64 - coded.len() as i64;
            assert!(gone + 100 > film.len() as i64 - alone as i64, "{gone}");
            assert_eq!(film::decode(&coded, other.len(), 1), Some(other));
        }
    }
}

#[test]
fn films_come_back_and_are_smaller() {
    for (name, film, most) in [
        ("cabac", CABAC, 100),
        ("cavlc", CAVLC, 97),
        ("waves", WAVES, 92),
        ("ten bits", TEN_BITS, 97),
    ] {
        let coded = film::encode(film, 2).unwrap();
        assert!(film::is(&coded));
        assert!(
            coded.len() * 100 < film.len() * most,
            "{name} {}",
            coded.len()
        );
        assert_eq!(
            film::decode(&coded, film.len(), 1).as_deref(),
            Some(film),
            "{name}"
        );
    }
    assert_eq!(film::encode(PHOTO, 1), None);
}

#[test]
fn photographs_come_back_and_are_smaller() {
    let coded = photo::encode(PHOTO, 2).unwrap();
    assert!(photo::is(&coded));
    assert!(coded.len() * 100 < PHOTO.len() * 85, "{}", coded.len());
    assert_eq!(
        photo::decode(&coded, PHOTO.len(), 1).as_deref(),
        Some(PHOTO)
    );
    assert_eq!(photo::encode(CABAC, 1), None);
}

#[test]
fn pixels_of_every_shape_come_back() {
    let mut d = Dice(3);
    for round in 0..120 {
        let channels = 1 + d.below(4);
        let row = channels * (1 + d.below(120));
        let shape = Shape {
            offset: d.below(30),
            row,
            channels,
            phase: d.below(row / channels) * channels,
        };
        let kind = d.below(4);
        let bytes: Vec<u8> = (0..d.below(9_000))
            .map(|i| match kind {
                0 => d.next() as u8,
                1 => [0, 255][d.below(2)],
                2 => (i / channels) as u8,
                _ => (i % row * 2 + i / row) as u8,
            })
            .collect();
        let w = pixel::write(&bytes, shape, 2_911);
        let r = pixel::read(&w.differences, bytes.len(), shape, 2_911).unwrap();
        assert!(
            r.lane == bytes && r.ends == w.ends && r.missed == w.missed,
            "{round} {shape:?}"
        );
        let _ = pixel::read(&hurt(&mut d, &w.differences), bytes.len(), shape, 2_911);
    }
}

#[test]
fn hurt_files_are_refused_or_come_back() {
    let mut d = Dice(11);
    let boxes = [CABAC, CAVLC].map(|f| other_boxes(&mut d, f));
    let mut files = vec![CABAC, CAVLC, WAVES, TEN_BITS, PHOTO];
    files.extend(boxes.iter().flatten().map(Vec::as_slice));
    for _ in 0..60 {
        for file in &files {
            let h = hurt(&mut d, file);
            if let Some(c) = film::encode(&h, 1) {
                assert!(film::decode(&c, h.len(), 1).as_deref() == Some(&h[..]));
            }
            if let Some(c) = photo::encode(&h, 1) {
                assert!(photo::decode(&c, h.len(), 1).as_deref() == Some(&h[..]));
            }
        }
    }
}

#[test]
fn hurt_codes_never_break_the_reader() {
    let mut d = Dice(29);
    let [_, bare, _] = other_boxes(&mut d, CAVLC);
    let coded = [CABAC, CAVLC, WAVES, TEN_BITS, &bare];
    let coded = coded.map(|f| (f.len(), film::encode(f, 1).unwrap()));
    let photo = photo::encode(PHOTO, 1).unwrap();
    for _ in 0..80 {
        for (len, c) in &coded {
            let _ = film::decode(&hurt(&mut d, c), *len, 1);
        }
        let _ = photo::decode(&hurt(&mut d, &photo), PHOTO.len(), 1);
        let n = d.below(700);
        let made: Vec<u8> = (0..n).map(|_| d.next() as u8).collect();
        let _ = film::read_piece(&made);
        let _ = film::write_piece(&made);
        let _ = photo::read_band(&made);
        let _ = photo::write_band(&made);
    }
}

#[test]
fn the_album_is_the_one_every_eye_has_seen() {
    let digest = |b: &[u8]| -> String {
        Sha256::digest(b)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    assert_eq!(
        photo::ALBUM.map(digest),
        [
            "dd8bb6e4ae34deabeb4337a0a71c42939a13e20d88a23853bb0f628f403a1f7c",
            "4d0169c5aee1e7aa69698d7465766522f455c85a521f484bb29876453e8b3b1a"
        ]
    );
}
