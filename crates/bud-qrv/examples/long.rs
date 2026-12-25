//! Long contents of every kind through every plane and haste, there and back.
//!
//! `cargo run --release --example long -- SEED SECONDS`

use bud_qrv::machine::{self, Blind, Geometry, Haste, Number, Setup};
use std::error::Error;

struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % sides as u64) as usize
    }
}

/// Pieces of every kind, short and long, up to `len` bytes.
fn content(d: &mut Dice, len: usize) -> Vec<u8> {
    let mut b: Vec<u8> = Vec::new();
    while b.len() < len {
        let kind = d.roll(4);
        let m = 1 + d.roll([40, 3_000, 90_000, 900_000][kind]);
        match d.roll(8) {
            0 => {
                let v = d.roll(256) as u8;
                b.extend(std::iter::repeat_n(v, m));
            }
            1 => {
                let row: Vec<u8> = (0..1 + d.roll(5_000)).map(|_| d.roll(256) as u8).collect();
                b.extend(row.iter().cycle().take(m));
            }
            2 => b.extend((0..m).map(|i| (i / 7) as u8)),
            3 => {
                let few = 1 + d.roll(256);
                b.extend((0..m.min(60_000)).map(|_| d.roll(few) as u8));
            }
            4 => {
                let words = ["one ", "scene ", "difference\n", "QR", " 12,", "\t"];
                while b.len() < len && d.roll(400) > 0 {
                    b.extend_from_slice(words[d.roll(6)].as_bytes());
                }
            }
            5 if !b.is_empty() => {
                let from = d.roll(b.len());
                b.extend_from_within(from..(from + m).min(b.len()));
            }
            6 => {
                let (mut x, mut y) = (0i32, 9_000i32);
                b.extend((0..m / 2).flat_map(|_| {
                    x += y / 16;
                    y -= x / 16;
                    (x as i16).to_le_bytes()
                }));
            }
            _ => {
                let mut x = b.last().copied().unwrap_or(9);
                b.extend((0..m.min(90_000)).map(|_| {
                    x = x.wrapping_add(u8::from(d.roll(9) == 0));
                    x
                }));
            }
        }
    }
    b.truncate(len);
    b
}

fn plane(d: &mut Dice) -> Geometry {
    let row = 3 * (1 + d.roll(2_000)) as u32;
    let number = |row, width, channels, swap, signed, offset| {
        Geometry::Number(Number {
            row,
            width,
            channels,
            swap,
            signed,
            offset,
            phase: 0,
        })
    };
    match d.roll(8) {
        0 => Geometry::Text,
        1 => Geometry::Table {
            sep: [0, 44, 32][d.roll(3)],
        },
        2 => Geometry::Record {
            step: 1 + d.roll(600) as u32,
            band: d.roll(5) as u32,
        },
        3 => Geometry::Code,
        4 => Geometry::Index {
            row,
            back: d.roll(2) as u32 * row * 50,
        },
        5 => number(row, 1, 3, false, false, d.roll(900) as u32),
        6 => number(0, 2, 1 + d.roll(2) as u8, true, true, d.roll(99) as u32),
        _ => {
            let (width, channels) = (1 + d.roll(4) as u8, 1 + d.roll(4) as u8);
            let (swap, signed) = (d.roll(2) == 0, d.roll(2) == 0);
            number(0, width, channels, swap, signed, d.roll(99) as u32)
        }
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut given = std::env::args().skip(1).map(|a| a.parse::<u64>());
    let seed = given.next().transpose()?.unwrap_or(1);
    let seconds = given.next().transpose()?.unwrap_or(60);
    let mut d = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let clock = std::time::Instant::now();
    let (mut n, mut all) = (0, 0);
    while clock.elapsed().as_secs() < seconds {
        let len = 20_000 + d.roll(3_000_000);
        let b = content(&mut d, len);
        let geometry = plane(&mut d);
        let near = if matches!(geometry, Geometry::Number(_)) || d.roll(3) > 0 {
            &[][..]
        } else {
            &b[..d.roll(b.len().min(200_000))]
        };
        let haste = [Haste::None, Haste::Some, Haste::More][d.roll(3)];
        let setup = Setup {
            geometry,
            haste,
            near,
            turns: &[],
        };
        let (mut parts, mut left) = (Vec::new(), b.len());
        while left > 0 {
            let part = if d.roll(3) == 0 {
                left
            } else {
                (machine::SCENE_BYTES * (1 + d.roll(200))).min(left)
            };
            parts.push(part);
            left -= part;
        }
        let written = machine::write(&b, &parts, setup, &mut Blind)?;
        let ends: Vec<_> = parts.into_iter().zip(written.parts).collect();
        let back = machine::read(&written.bytes, &ends, setup, &mut Blind);
        if !matches!(&back, Ok((c, e)) if *c == b && *e == written.ends) {
            return Err(format!("seed {seed}, content {n}: {geometry:?} {haste:?}").into());
        }
        n += 1;
        all += b.len();
    }
    println!(
        "seed {seed}: {n} contents, {} MB, all the same",
        all / 1_000_000
    );
    Ok(())
}
