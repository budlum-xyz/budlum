//! Hurts what the eyes read and what they write, and tells where they fall:
//! `hurt SECONDS SEED FILE...`, the files JPEG photographs and films.

use bud_mix::pixel::Shape;
use bud_mix::{film, photo, pixel};
use std::collections::BTreeMap;
use std::error::Error;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Mutex;
use std::time::Instant;

static FELL: Mutex<BTreeMap<String, u64>> = Mutex::new(BTreeMap::new());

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

    fn hurt(&mut self, bytes: &[u8], from: usize) -> Vec<u8> {
        let mut b = bytes.to_vec();
        let from = from.min(b.len().saturating_sub(1));
        let place = |d: &mut Self, b: &[u8]| from + d.below(b.len() - from);
        match self.below(8) {
            0 => {
                let at = place(self, &b);
                b.truncate(at);
            }
            1 => {
                let (at, n) = (place(self, &b), self.below(64));
                for v in b.iter_mut().skip(at).take(n) {
                    *v = self.next() as u8;
                }
            }
            2 => {
                let (at, n) = (place(self, &b), self.below(40));
                for v in b.iter_mut().skip(at).take(n) {
                    *v = [0, 255][self.below(2)];
                }
            }
            3 => {
                let at = place(self, &b);
                let more: Vec<u8> = (0..self.below(9)).map(|_| self.next() as u8).collect();
                b.splice(at..at, more);
            }
            _ => {
                for _ in 0..1 + self.below(6) {
                    let at = place(self, &b);
                    if let Some(v) = b.get_mut(at) {
                        *v ^= 1 << self.below(8);
                    }
                }
            }
        }
        b
    }

    /// Pixels of any shape: noise, runs, two tones, slopes.
    fn pixels(&mut self) -> (Shape, Vec<u8>) {
        let channels = 1 + self.below(4);
        let row = channels * (1 + self.below(200));
        let shape = Shape {
            offset: self.below(30),
            row,
            channels,
            phase: self.below(row / channels) * channels,
        };
        let (kind, count, mut v) = (self.below(4), self.below(20_000), self.next());
        let one = |i: usize| match kind {
            0 => self.next() as u8,
            1 => {
                if i.is_multiple_of(7) {
                    v = self.next();
                }
                v as u8
            }
            2 => [0, 255][self.below(2)],
            _ => (i / channels) as u8,
        };
        (shape, (0..count).map(one).collect())
    }
}

/// Whether a file that an eye takes comes back.
fn whole(file: &[u8], tries: &mut [u64; 3]) -> bool {
    let photograph = photo::encode(file, 1);
    let film = film::encode(file, 1);
    tries[1] += u64::from(photograph.is_some());
    tries[2] += u64::from(film.is_some());
    let same = |b: Option<Vec<u8>>| b.as_deref() == Some(file);
    photograph.is_none_or(|e| same(photo::decode(&e, file.len(), 1)))
        && film.is_none_or(|e| same(film::decode(&e, file.len(), 1)))
}

fn main() -> Result<(), Box<dyn Error>> {
    std::panic::set_hook(Box::new(|p| {
        let at = p.location().map_or(String::new(), ToString::to_string);
        if let Ok(mut fell) = FELL.lock() {
            *fell.entry(at).or_default() += 1;
        }
    }));
    let mut args = std::env::args().skip(1);
    let usage = "hurt SECONDS SEED FILE...";
    let seconds: u64 = args.next().ok_or(usage)?.parse()?;
    let seed: u64 = args.next().ok_or(usage)?.parse()?;
    let mut d = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let files = args.map(std::fs::read).collect::<Result<Vec<_>, _>>()?;
    let mut coded: Vec<(usize, bool, Vec<u8>)> = Vec::new();
    for (k, f) in files.iter().enumerate() {
        coded.extend(photo::encode(f, 1).map(|e| (k, false, e)));
        coded.extend(film::encode(f, 1).map(|e| (k, true, e)));
    }
    if coded.is_empty() {
        return Err("no file an eye takes".into());
    }
    let clock = Instant::now();
    // Tries, photographs and films taken though hurt; and what came back
    // changed.
    let (mut tries, mut changed) = ([0u64; 3], 0u64);
    while clock.elapsed().as_secs() < seconds {
        tries[0] += 1;
        let one = catch_unwind(AssertUnwindSafe(|| match d.below(6) {
            // A hurt payload is refused or comes back as something.
            0 | 1 => {
                let (k, film, e) = &coded[d.below(coded.len())];
                let head = if d.below(2) == 0 { 0 } else { e.len().min(400) };
                let (h, len) = (d.hurt(e, head), files[*k].len());
                let _ = if *film {
                    film::decode(&h, len, 1)
                } else {
                    photo::decode(&h, len, 1)
                };
                true
            }
            // A hurt file is closed, or comes back bit for bit.
            2 | 3 => {
                let k = d.below(files.len());
                whole(&d.hurt(&files[k], 0), &mut tries)
            }
            4 => {
                let (shape, px) = d.pixels();
                let w = pixel::write(&px, shape, 2_911);
                let _ = pixel::read(&d.hurt(&w.differences, 0), px.len(), shape, 2_911);
                let r = pixel::read(&w.differences, px.len(), shape, 2_911);
                r.is_some_and(|r| r.lane == px)
            }
            // Bands and pieces that no head made.
            _ => {
                let n = d.below(3_000);
                let mut b: Vec<u8> = (0..n).map(|_| d.next() as u8).collect();
                if d.below(2) == 0 && b.len() > 200 {
                    let (w, h) = (d.below(20) as u8, d.below(20) as u8);
                    b[..9].copy_from_slice(&[1, w, 0, 0, 0, h, 0, 0, 0]);
                }
                let _ = photo::read_band(&b);
                let _ = photo::write_band(&b);
                let _ = film::read_piece(&b);
                let _ = film::write_piece(&b);
                true
            }
        }));
        changed += u64::from(matches!(one, Ok(false)));
    }
    let [all, photographs, films] = tries;
    println!("{all} tries: {photographs} photographs and {films} films taken though hurt, {changed} came back changed");
    if let Ok(fell) = FELL.lock() {
        fell.iter().for_each(|(at, n)| println!("{n:7} {at}"));
    }
    Ok(())
}
