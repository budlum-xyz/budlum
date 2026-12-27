//! Objects nobody wrote: whatever the bytes, reading ends in an answer.

use bud_qrv::machine::{self, Blind, Geometry, Haste, MachineError, Number, Setup};
use bud_qrv::video::{Lane, Object, Writing};
use bud_qrv::{gif, qr};

struct Random(u32);

impl Random {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        self.next() as usize % n.max(1)
    }
}

fn rounds() -> usize {
    std::env::var("HOSTILE_ROUNDS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(40)
}

fn geometry(r: &mut Random) -> Geometry {
    match r.below(7) {
        0 => Geometry::Table {
            sep: r.next() as u8,
        },
        3 => Geometry::Text,
        1 => Geometry::Record {
            step: 1 + r.next() % [4, 40, 65_535][r.below(3)],
            band: r.next() % [1, 8, 65_536][r.below(3)],
        },
        2 => {
            let (width, channels) = (1 + (r.next() % 4) as u8, 1 + (r.next() % 4) as u8);
            Geometry::Number(Number {
                row: r.next() % 90 * u32::from(width) * u32::from(channels),
                width,
                channels,
                swap: r.next().is_multiple_of(2),
                signed: r.next().is_multiple_of(2),
                offset: r.next() % [1, 60, 9_000][r.below(3)],
                phase: 0,
            })
        }
        4 => Geometry::Index {
            row: 1 + r.next() % [8, 700, 65_535][r.below(3)],
            back: r.next() % [1, 9_000, 1 << 28][r.below(3)],
        },
        5 => Geometry::Ink {
            width: 1 + r.below(3_000) as u32,
        },
        _ => Geometry::Code,
    }
}

/// Bytes of a few kinds: noise, runs, steps, text.
fn bytes(r: &mut Random, n: usize) -> Vec<u8> {
    let kind = r.below(4);
    let mut v = 0u8;
    (0..n)
        .map(|i| {
            v = match kind {
                0 => r.next() as u8,
                1 => {
                    if r.next().is_multiple_of(40) {
                        r.next() as u8
                    } else {
                        v
                    }
                }
                2 => v.wrapping_add((r.next() % 5) as u8).wrapping_sub(2),
                _ => {
                    let t = b"scene diff\n\xE8\x0F\x84{}[]\",:";
                    t[(i * 7 + r.below(3)) % t.len()]
                }
            };
            v
        })
        .collect()
}

fn haste(r: &mut Random) -> Haste {
    [Haste::None, Haste::Some, Haste::More, Haste::Deep][r.below(4)]
}

#[test]
fn every_plane_carries_every_content() {
    let mut r = Random(77);
    for _ in 0..rounds() {
        let n = r.below(9_000);
        let content = bytes(&mut r, n);
        let n = r.below(300);
        let old = bytes(&mut r, n);
        let geometry = geometry(&mut r);
        let near = match geometry {
            Geometry::Number(_) => &[][..],
            _ => &old,
        };
        let setup = Setup {
            geometry,
            haste: haste(&mut r),
            near,
            turns: &[],
        };
        // Whole scenes, then the rest.
        let first = r.below(content.len() / 2_911 + 1) * 2_911;
        let mut parts = vec![first, content.len() - first];
        parts.retain(|p| *p > 0);
        let w = machine::write(&content, &parts, setup, &mut Blind);
        // The deep reader reads texts and tables alone; numbers have one of
        // their own.
        let text = matches!(geometry, Geometry::Text | Geometry::Table { .. });
        let number = matches!(geometry, Geometry::Number(_));
        if setup.haste == Haste::Deep && !text && !number {
            assert_eq!(w, Err(MachineError::Deep));
            continue;
        }
        let w = w.unwrap();
        let sizes: Vec<_> = parts.iter().copied().zip(w.parts.iter().copied()).collect();
        let (back, ends) = machine::read(&w.bytes, &sizes, setup, &mut Blind).unwrap();
        assert!(back == content, "{geometry:?}");
        assert!(ends == w.ends, "{geometry:?}");
    }
}

#[test]
fn a_made_up_object_is_refused_or_read_but_never_breaks() {
    let mut r = Random(5);
    for round in 0..rounds() {
        let n = r.below(9_000);
        let content = bytes(&mut r, n);
        let n = r.below(4_000);
        let old = bytes(&mut r, n);
        let known: &[&[u8]] = if round % 2 == 0 { &[] } else { &[&old] };
        let mut o = Object::make(&content, known, &mut Blind).unwrap();
        // A cover that promises other things about the same bytes.
        if let Writing::Difference { lanes, .. } = &mut o.writing {
            if r.below(2) == 0 {
                lanes[0] = Lane {
                    geometry: geometry(&mut r),
                    haste: haste(&mut r),
                };
            }
        }
        o.shown = o.shown.saturating_sub(3) + u64::from(r.next() % 7);
        o.opened ^= r.below(4) == 0;
        let mut bytes = o.to_bytes();
        for _ in 0..r.below(3) {
            let at = r.below(bytes.len());
            bytes[at] = r.next() as u8;
        }
        if let Ok(mut read) = Object::from_bytes(&bytes) {
            if read.shown < 40_000 {
                let _ = read.open(known, &mut Blind);
            }
        }
    }
}

#[test]
fn pictures_nobody_drew_are_refused() {
    let mut r = Random(9);
    let mut layouts = qr::Layouts::default();
    let symbols = [
        layouts.draw(b"\xBDR cover").unwrap(),
        layouts.draw(&[7; 900]).unwrap(),
    ];
    let film = gif::write(&symbols, 2, 9);
    for _ in 0..rounds() * 40 {
        let mut hurt = film.clone();
        for _ in 0..=r.below(4) {
            let at = r.below(hurt.len());
            hurt[at] = r.next() as u8;
        }
        hurt.truncate(1 + r.below(hurt.len()));
        for p in gif::read(&hurt).unwrap_or_default() {
            if let Some(s) = gif::sample(&p) {
                let _ = layouts.read(&s);
            }
        }
    }
    for _ in 0..rounds() * 40 {
        let version = 1 + r.below(12);
        let side = 17 + 4 * version;
        let modules = (0..side * side).map(|_| r.next() as u8 & 1).collect();
        assert!(layouts.read(&qr::Symbol { side, modules }).is_err());
    }
}
