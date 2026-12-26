//! A photograph whose original stands somewhere already.
//!
//! A phone sends a picture smaller, turned or saved again, and every byte of
//! the file is another one. The picture is not: brought to the copy's size
//! the original says what each coefficient of the copy should be, and only
//! the distance from there is coded. The copy comes back bit for bit; its
//! original is only what it is expected from.
//!
//! Which program made the copy is not known. So the writer tries the usual
//! ways to make a picture smaller and tells the best, and for every
//! frequency both sides learn how much of the original it kept. All of it is
//! whole numbers: every device expects the same.
//!
//! Payload: `5`, version `4`, `u32` name of the original as the caller gives
//! it, a byte for the turn (three bits) and the way (the rest), then as in
//! version 3 the lengths, the frame of head and places, and the range-coded
//! coefficients.

use super::scans::{self, Coefs, Header};
use super::{malformed, MAX_ABS_DC, MAX_AC_CATEGORY, TAG, ZIGZAG};
use crate::rc::{BitCoder, Counter, RangeDecoder, RangeEncoder};
use crate::CodecError;

pub(super) const VERSION: u8 = 4;
/// The basis of the transform times 2^13: half the cosine of `k` sixteenths
/// of a half turn, the first divided by the root of two.
const BASIS: [i32; 8] = [2896, 4017, 3784, 3406, 2896, 2276, 1567, 799];
/// One in the weights of a kernel.
const ONE: i64 = 1 << 14;
/// sinc(x) sinc(x / 3) at every 32nd, times 2^14.
const SINC: [i16; 97] = [
    16384, 16355, 16267, 16122, 15921, 15664, 15354, 14993, 14583, 14128, 13630, 13093, 12521,
    11917, 11287, 10633, 9960, 9273, 8576, 7874, 7170, 6470, 5776, 5094, 4427, 3778, 3151, 2549,
    1975, 1431, 919, 442, 0, -405, -772, -1101, -1391, -1643, -1858, -2035, -2177, -2284, -2358,
    -2400, -2413, -2398, -2359, -2296, -2213, -2113, -1996, -1867, -1728, -1580, -1426, -1269,
    -1111, -953, -798, -646, -501, -362, -232, -111, 0, 100, 190, 268, 335, 390, 435, 468, 492,
    506, 511, 507, 497, 479, 457, 429, 398, 365, 329, 292, 256, 219, 184, 151, 121, 93, 68, 47, 30,
    17, 7, 2, 0,
];
/// The ways to make a picture smaller.
const WAYS: u8 = 7;
/// The side of a [`Look`]'s grid.
const GRID: usize = 16;
/// The most samples of one plane that is brought to a copy's size.
const MAX_SAMPLES: usize = 1 << 27;

/// Samples of one component, 16 to a step of grey, the middle grey 0.
#[derive(Clone)]
struct Samples {
    w: usize,
    h: usize,
    all: Vec<i16>,
}

/// The picture of a photograph.
pub struct Picture {
    planes: Vec<Samples>,
}

impl std::fmt::Debug for Picture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let sides: Vec<_> = self.planes.iter().map(|p| (p.w, p.h)).collect();
        write!(f, "a picture of {sides:?}")
    }
}

// --- the transform --------------------------------------------------------

/// The basis as a table: frequency by place.
const fn basis() -> [[i32; 8]; 8] {
    let mut t = [[0; 8]; 8];
    let mut k = 0;
    while k < 8 {
        let mut n = 0;
        while n < 8 {
            // The angle in 16ths of a half turn, folded into the first.
            let mut a = (2 * n + 1) * k % 32;
            if a > 16 {
                a = 32 - a;
            }
            t[k][n] = if a > 8 {
                -BASIS[16 - a]
            } else if a == 8 {
                0
            } else if a == 0 {
                BASIS[0]
            } else {
                BASIS[a]
            };
            n += 1;
        }
        k += 1;
    }
    t
}
const TABLE: [[i32; 8]; 8] = basis();

/// Coefficients in their natural order to samples times 16.
fn to_samples(x: &[i32; 64]) -> [i32; 64] {
    let mut rows = [0i32; 64];
    for (k, line) in x.as_chunks::<8>().0.iter().enumerate() {
        if line.iter().all(|c| *c == 0) {
            continue;
        }
        // Down the columns: line `k` of the frequencies goes to every row.
        for n in 0..8 {
            let b = TABLE[k][n];
            for i in 0..8 {
                rows[n * 8 + i] += line[i] * b;
            }
        }
    }
    let mut out = [0i32; 64];
    for (row, out) in rows
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(out.chunks_exact_mut(8))
    {
        row.iter_mut()
            .for_each(|v| *v = (*v >> 9).clamp(-65_535, 65_535));
        for k in 0..8 {
            for n in 0..8 {
                out[n] += row[k] * TABLE[k][n];
            }
        }
        out.iter_mut().for_each(|v| *v = (*v + (1 << 12)) >> 13);
    }
    out
}

/// Samples times 16 to coefficients times 64.
fn to_coefs(x: &[i32; 64]) -> [i32; 64] {
    let mut rows = [0i32; 64];
    for (n, line) in x.as_chunks::<8>().0.iter().enumerate() {
        for k in 0..8 {
            let b = TABLE[k][n];
            for i in 0..8 {
                rows[k * 8 + i] += line[i] * b;
            }
        }
    }
    let mut out = [0i32; 64];
    for (row, out) in rows
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(out.chunks_exact_mut(8))
    {
        row.iter_mut().for_each(|v| *v = (*v + (1 << 10)) >> 11);
        for n in 0..8 {
            for k in 0..8 {
                out[k] += row[n] * TABLE[k][n];
            }
        }
        out.iter_mut().for_each(|v| *v = (*v + (1 << 12)) >> 13);
    }
    out
}

impl Picture {
    /// The picture of `jpeg`.
    ///
    /// # Errors
    ///
    /// What the codec does not read.
    pub fn of(jpeg: &[u8]) -> Result<Self, CodecError> {
        let file = scans::apart(jpeg, false)?;
        let mut planes = Vec::new();
        for (c, blocks) in file.header.frame()?.comps.iter().zip(&file.coefs) {
            let quant = quant(&file.header, c.quant)?;
            let ((w, h), across) = (c.sides, c.all.0);
            if w * h > MAX_SAMPLES {
                return Err(malformed("a picture too large"));
            }
            let mut all = vec![0i16; w * h];
            for (i, block) in blocks.iter().enumerate() {
                let (x, y) = (i % across * 8, i / across * 8);
                if x >= w || y >= h {
                    continue;
                }
                let mut wide = [0i32; 64];
                for (c, z) in block.iter().zip(ZIGZAG) {
                    let v = i64::from(*c) * quant[usize::from(z)];
                    wide[usize::from(z)] = v.clamp(-32_767, 32_767) as i32;
                }
                let samples = to_samples(&wide);
                for (row, line) in samples.as_chunks::<8>().0.iter().enumerate().take(h - y) {
                    let n = (w - x).min(8);
                    let at = (y + row) * w + x;
                    for (to, v) in all[at..at + n].iter_mut().zip(line) {
                        *to = (*v).clamp(-2_048, 2_032) as i16;
                    }
                }
            }
            planes.push(Samples { w, h, all });
        }
        Ok(Self { planes })
    }

    /// The picture whose samples stand in `rows`, row after row, a byte a
    /// channel: grey, or red, green and blue; what comes behind them, as
    /// opacity, is passed over.
    #[must_use]
    pub fn flat(w: usize, h: usize, channels: usize, rows: &[u8]) -> Option<Self> {
        let whole = w.checked_mul(h)?.checked_mul(channels)?;
        if w == 0 || h == 0 || channels == 0 || w * h > MAX_SAMPLES || rows.len() != whole {
            return None;
        }
        let of = |parts: [i32; 3], bias: i32| {
            let one = |p: &[u8]| {
                let sum: i32 = parts.iter().zip(p).map(|(a, b)| a * i32::from(*b)).sum();
                ((sum + (1 << 9)) >> 10) as i16 - bias as i16
            };
            let all = rows.chunks_exact(channels).map(one).collect();
            Samples { w, h, all }
        };
        let planes = if channels < 3 {
            vec![of([16_384, 0, 0], 2_048)]
        } else {
            vec![
                of([4_899, 9_617, 1_868], 2_048),
                of([-2_764, -5_428, 8_192], 0),
                of([8_192, -6_860, -1_332], 0),
            ]
        };
        Some(Self { planes })
    }

    /// The sides of the whole picture.
    fn sides(&self) -> (usize, usize) {
        let of = |f: fn(&Samples) -> usize| self.planes.iter().map(f).max().unwrap_or(0);
        (of(|p| p.w), of(|p| p.h))
    }

    /// What it looks like from far away.
    #[must_use]
    pub fn look(&self) -> Look {
        let (w, h) = self.sides();
        let mut grid = [0u8; GRID * GRID];
        if let Some(p) = self.planes.first().filter(|p| p.w >= GRID && p.h >= GRID) {
            for (i, g) in grid.iter_mut().enumerate() {
                let (x, y) = (i % GRID, i / GRID);
                let (x0, x1) = (x * p.w / GRID, (x + 1) * p.w / GRID);
                let (y0, y1) = (y * p.h / GRID, (y + 1) * p.h / GRID);
                // A few rows of every place say enough.
                let step = ((y1 - y0) / 8).max(1);
                let (mut sum, mut n) = (0i64, 0i64);
                for row in (y0..y1).step_by(step) {
                    let line = &p.all[row * p.w + x0..row * p.w + x1];
                    sum += line.iter().map(|v| i64::from(*v)).sum::<i64>();
                    n += line.len() as i64;
                }
                *g = (sum / n.max(1) / 16 + 128).clamp(0, 255) as u8;
            }
        }
        Look {
            w: w as u32,
            h: h as u32,
            grid,
        }
    }
}

fn quant(header: &Header, k: usize) -> Result<[i64; 64], CodecError> {
    header.quant[k].ok_or_else(|| malformed("missing quantisation table"))
}

// --- finding it -----------------------------------------------------------

/// A picture from far away: its sides and 16 by 16 greys.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Look {
    /// Its width.
    pub w: u32,
    /// Its height.
    pub h: u32,
    grid: [u8; GRID * GRID],
}

impl std::fmt::Debug for Look {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "a look of {} by {}", self.w, self.h)
    }
}

/// Where place (`x`, `y`) of a picture turned by `turn` stood before: the
/// lowest bit mirrors, the next two are quarter turns.
fn before(turn: u8, x: usize, y: usize, w: usize, h: usize) -> (usize, usize) {
    // `w` and `h` are the sides after the turn.
    let x = if turn & 1 == 1 { w - 1 - x } else { x };
    match turn >> 1 & 3 {
        0 => (x, y),
        1 => (y, w - 1 - x),
        2 => (w - 1 - x, h - 1 - y),
        _ => (h - 1 - y, x),
    }
}

impl Look {
    /// What `jpeg` looks like, from the first coefficient of its blocks.
    /// `None` for a file the codec does not read and for a tiny one.
    #[must_use]
    pub fn of(jpeg: &[u8]) -> Option<Self> {
        let file = scans::apart(jpeg, false).ok()?;
        let frame = file.header.frame().ok()?;
        let (comp, blocks) = (frame.comps.first()?, file.coefs.first()?);
        let first = quant(&file.header, comp.quant).ok()?[0];
        let (w, h) = (comp.sides.0 / 8, comp.sides.1 / 8);
        if w < GRID || h < GRID {
            return None;
        }
        let mut grid = [0u8; GRID * GRID];
        for (i, g) in grid.iter_mut().enumerate() {
            let (x, y) = (i % GRID, i / GRID);
            let (mut sum, mut n) = (0i64, 0i64);
            for row in y * h / GRID..(y + 1) * h / GRID {
                let line = &blocks[row * comp.all.0..][x * w / GRID..(x + 1) * w / GRID];
                sum += line.iter().map(|b| i64::from(b[0])).sum::<i64>();
                n += line.len() as i64;
            }
            *g = (sum * first / 8 / n.max(1) + 128).clamp(0, 255) as u8;
        }
        Some(Self {
            w: comp.sides.0 as u32,
            h: comp.sides.1 as u32,
            grid,
        })
    }

    /// Bytes of a look: its sides and its greys.
    pub const BYTES: usize = 8 + GRID * GRID;

    /// The look as bytes: width, height, then the greys row by row.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; Self::BYTES] {
        let mut out = [0u8; Self::BYTES];
        out[..4].copy_from_slice(&self.w.to_le_bytes());
        out[4..8].copy_from_slice(&self.h.to_le_bytes());
        out[8..].copy_from_slice(&self.grid);
        out
    }

    /// Read a look back. `None` for a picture without a side.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; Self::BYTES]) -> Option<Self> {
        let side = |at: usize| u32::from_le_bytes([0, 1, 2, 3].map(|k| bytes[at + k]));
        let mut grid = [0u8; GRID * GRID];
        grid.copy_from_slice(&bytes[8..]);
        let (w, h) = (side(0), side(4));
        (w > 0 && h > 0).then_some(Self { w, h, grid })
    }

    /// How far `copy` is from this picture, in sixteenths of a grey step a
    /// place, and the turn that brings it nearest. `None` when it cannot be
    /// a copy.
    #[must_use]
    pub fn far(&self, copy: &Self) -> Option<(u32, u8)> {
        let one = |turn: u8| {
            let (w, h) = if turn & 2 == 0 {
                (self.w, self.h)
            } else {
                (self.h, self.w)
            };
            let (a, b) = (
                u64::from(w) * u64::from(copy.h),
                u64::from(h) * u64::from(copy.w),
            );
            // The same shape, but for a rounded side.
            let least = u64::from(copy.w.min(copy.h)).max(1);
            if a.abs_diff(b) > (a.max(b) / least).max(1) * 2 {
                return None;
            }
            let mut sum = 0u32;
            let (mut own, mut other) = (0i32, 0i32);
            for (i, g) in copy.grid.iter().enumerate() {
                let (x, y) = before(turn, i % GRID, i / GRID, GRID, GRID);
                own += i32::from(self.grid[y * GRID + x]);
                other += i32::from(*g);
            }
            let bias = (own - other) / (GRID * GRID) as i32;
            for (i, g) in copy.grid.iter().enumerate() {
                let (x, y) = before(turn, i % GRID, i / GRID, GRID, GRID);
                let d = i32::from(self.grid[y * GRID + x]) - i32::from(*g) - bias;
                sum += d.unsigned_abs();
            }
            Some((sum * 16 / (GRID * GRID) as u32, turn))
        };
        (0..8).filter_map(one).min()
    }
}

// --- the copy's size ------------------------------------------------------

/// Its samples turned.
fn turned(p: &Samples, turn: u8) -> Samples {
    if turn == 0 {
        return p.clone();
    }
    let (w, h) = if turn & 2 == 0 {
        (p.w, p.h)
    } else {
        (p.h, p.w)
    };
    let mut all = Vec::with_capacity(w * h);
    for y in 0..h {
        all.extend((0..w).map(|x| {
            let (x, y) = before(turn, x, y, w, h);
            p.all[y * p.w + x]
        }));
    }
    Samples { w, h, all }
}

/// The height of kernel `way` at `t`, a distance times 2^12.
fn height(way: u8, t: i64) -> i64 {
    let t = t.abs();
    let cubic = |a: i64| {
        // `a` in quarters; the polynomials of Keys.
        let t2 = (t * t) >> 12;
        let t3 = (t2 * t) >> 12;
        let v = if t < 1 << 12 {
            (((a + 8) * t3 - (a + 12) * t2) >> 2) + (1 << 12)
        } else if t < 2 << 12 {
            (a * (t3 - 5 * t2 + 8 * t - (4 << 12))) >> 2
        } else {
            0
        };
        v << 2
    };
    match way {
        2 => cubic(-2),
        5 => cubic(-3),
        3 => {
            let (at, rest) = ((t >> 7) as usize, t & 127);
            let v = |k: usize| i64::from(SINC.get(k).copied().unwrap_or(0));
            v(at) + (((v(at + 1) - v(at)) * rest) >> 7)
        }
        _ => ((1 << 12) - t).max(0) << 2,
    }
}

/// For every one of `to` places: the first of `from` samples it is made of,
/// and their weights, together [`ONE`].
fn weights(way: u8, from: usize, to: usize) -> Vec<(usize, Vec<i32>)> {
    let (f, t) = (from as i64, to as i64);
    // Kernels 4 and 5 look at the nearest samples only, the others at all
    // that fall together.
    let wide = if way >= 4 {
        1 << 16
    } else {
        ((f << 16) / t).max(1 << 16)
    };
    let reach = match way {
        2 | 5 => 2,
        3 => 3,
        _ => 1,
    } * wide;
    let one = |i: i64| {
        let middle = (((2 * i + 1) * f) << 15) / t - (1 << 15);
        let (first, last) = ((middle - reach + 0xFFFF) >> 16, (middle + reach) >> 16);
        let mut out: Vec<(usize, i64)> = Vec::new();
        for j in first..=last {
            let far = (j << 16) - middle;
            let v = if way == 0 {
                // The part of the sample that lies in the place.
                let half = wide / 2;
                let (a, b) = ((far - (1 << 15)).max(-half), (far + (1 << 15)).min(half));
                (b - a).max(0) >> 2
            } else {
                height(way, (far << 12) / wide)
            };
            let at = j.clamp(0, f - 1) as usize;
            if let Some(l) = out.last_mut().filter(|l| l.0 == at) {
                l.1 += v;
            } else if v != 0 || !out.is_empty() {
                out.push((at, v));
            }
        }
        if out.is_empty() {
            out.push(((middle >> 16).clamp(0, f - 1) as usize, ONE));
        }
        let sum: i64 = out.iter().map(|w| w.1).sum::<i64>().max(1);
        let mut left = ONE;
        for w in &mut out {
            w.1 = w.1 * ONE / sum;
            left -= w.1;
        }
        if let Some(most) = out.iter_mut().max_by_key(|w| w.1) {
            most.1 += left;
        }
        (out[0].0, out.iter().map(|w| w.1 as i32).collect())
    };
    (0..t).map(one).collect()
}

/// Half as many samples across and down, by fours.
fn halved(p: &Samples) -> Samples {
    let (w, h) = (p.w / 2, p.h / 2);
    let mut all = Vec::with_capacity(w * h);
    for y in 0..h {
        let (a, b) = (
            &p.all[2 * y * p.w..][..2 * w],
            &p.all[(2 * y + 1) * p.w..][..2 * w],
        );
        let four = a.as_chunks::<2>().0.iter().zip(b.chunks_exact(2));
        all.extend(four.map(|(a, b)| {
            let sum = i32::from(a[0]) + i32::from(a[1]) + i32::from(b[0]) + i32::from(b[1]);
            ((sum + 2) >> 2) as i16
        }));
    }
    Samples { w, h, all }
}

/// An original on its way to a copy's size.
struct Smaller<'a> {
    from: std::borrow::Cow<'a, Samples>,
    across: Vec<(usize, Vec<i32>)>,
    down: Vec<(usize, Vec<i32>)>,
}

impl<'a> Smaller<'a> {
    fn new(p: &'a Samples, w: usize, h: usize, way: u8) -> Self {
        let mut from = std::borrow::Cow::Borrowed(p);
        if way == 6 {
            while from.w >= 2 * w && from.h >= 2 * h && from.w > 1 && from.h > 1 {
                from = std::borrow::Cow::Owned(halved(&from));
            }
        }
        let way = if way == 6 { 4 } else { way };
        Self {
            across: weights(way, from.w, w),
            down: weights(way, from.h, h),
            from,
        }
    }

    /// Row `y` of the copy, into `out`.
    fn row(&self, y: usize, line: &mut Vec<i32>, out: &mut Vec<i32>) {
        let p = &*self.from;
        line.clear();
        line.resize(p.w, 0);
        let (first, weights) = &self.down[y.min(self.down.len() - 1)];
        for (k, w) in weights.iter().enumerate() {
            let row = &p.all[(first + k).min(p.h - 1) * p.w..][..p.w];
            for (l, v) in line.iter_mut().zip(row) {
                *l += i32::from(*v) * w;
            }
        }
        // Twelve bits go on: four of the samples', eight of the kernel's.
        line.iter_mut().for_each(|l| *l >>= 6);
        out.clear();
        out.extend(self.across.iter().map(|(first, weights)| {
            let from = &line[*first..(*first + weights.len()).min(p.w)];
            let sum: i64 = from
                .iter()
                .zip(weights)
                .map(|(v, w)| i64::from(*v) * i64::from(*w))
                .sum();
            (sum >> 22) as i32
        }));
    }
}

// --- what is expected -----------------------------------------------------

/// The copy's component as the original has it: coefficients in 64ths of
/// their quantisation steps, in the order the file sends them.
struct Expected<'a> {
    smaller: Smaller<'a>,
    quant: [i64; 64],
    across: usize,
    rows: Vec<Vec<i32>>,
    line: Vec<i32>,
}

impl<'a> Expected<'a> {
    fn new(
        p: &'a Samples,
        sides: (usize, usize),
        across: usize,
        quant: [i64; 64],
        way: u8,
    ) -> Self {
        Self {
            smaller: Smaller::new(p, sides.0, sides.1, way),
            quant,
            across,
            rows: vec![Vec::new(); 8],
            line: Vec::new(),
        }
    }

    /// The blocks of row `y`.
    fn blocks(
        &mut self,
        y: usize,
        mut each: impl FnMut(usize, &[i32; 64]) -> Result<(), CodecError>,
    ) -> Result<(), CodecError> {
        for (k, row) in self.rows.iter_mut().enumerate() {
            self.smaller.row(y * 8 + k, &mut self.line, row);
        }
        for x in 0..self.across {
            let mut samples = [0i32; 64];
            for (row, to) in self.rows.iter().zip(samples.chunks_exact_mut(8)) {
                for (k, to) in to.iter_mut().enumerate() {
                    // Past the edge a writer repeats the last sample.
                    *to = row[(x * 8 + k).min(row.len() - 1)];
                }
            }
            let coefs = to_coefs(&samples);
            let mut out = [0i32; 64];
            for (out, z) in out.iter_mut().zip(ZIGZAG) {
                let z = usize::from(z);
                *out = super::div_nearest(i64::from(coefs[z]), self.quant[z].max(1)) as i32;
            }
            each(x, &out)?;
        }
        Ok(())
    }
}

/// Levels of doubt: distances from the expected in 64ths of a step.
const DOUBT: [u32; 13] = [2, 4, 6, 9, 13, 18, 25, 34, 46, 64, 96, 150, 260];
const DOUBTS: usize = DOUBT.len() + 1;
/// Signs, exponents and the bits behind them of a far coefficient.
const STEPS: usize = 12;

struct Model {
    /// It is the nearest whole number: by band, doubt, distance and size.
    hit: Vec<Counter>,
    /// It is above that: by doubt, side and sign.
    above: Vec<Counter>,
    /// One step further: by doubt and how many so far.
    further: Vec<Counter>,
    rest: Vec<Counter>,
}

const fn band(k: usize) -> usize {
    match k {
        0 => 0,
        1..=5 => 1,
        6..=20 => 2,
        _ => 3,
    }
}

impl Model {
    fn new() -> Self {
        Self {
            hit: vec![Counter::NEW; 2 * 4 * DOUBTS * 9 * 3],
            above: vec![Counter::NEW; DOUBTS * 9 * 3],
            further: vec![Counter::NEW; DOUBTS * STEPS],
            rest: vec![Counter::NEW; 32],
        }
    }

    /// Code `v`, expected at `e` 64ths under `doubt`.
    fn one<C: BitCoder>(
        &mut self,
        coder: &mut C,
        at: (usize, usize),
        e: i32,
        doubt: usize,
        v: i32,
    ) -> Result<i32, CodecError> {
        let near = (e + 32) >> 6;
        let off = e - near * 64;
        let size = near.unsigned_abs().min(2) as usize;
        let side = (off.unsigned_abs() / 4) as usize;
        let hit = ((at.0 * 4 + at.1) * DOUBTS + doubt) * 27 + side * 3 + size;
        if self.hit[hit].bit(coder, u32::from(v == near))? == 1 {
            return Ok(near);
        }
        let sign = (near.signum() + 1) as usize;
        let place = (doubt * 9 + ((off + 32) / 8) as usize) * 3 + sign;
        let above = self.above[place].bit(coder, u32::from(v > near))? == 1;
        let more = v.abs_diff(near).saturating_sub(1);
        let mut n = 0u32;
        while (n as usize) < STEPS {
            let far = doubt * STEPS + n as usize;
            if self.further[far].bit(coder, u32::from(more > n))? == 0 {
                break;
            }
            n += 1;
        }
        if n as usize == STEPS {
            // Behind the steps: how many bits, and they.
            let left = more.saturating_sub(n) + 1;
            let mut bits = 0;
            while bits < 15 && self.rest[bits].bit(coder, u32::from(left >> (bits + 1) > 0))? == 1 {
                bits += 1;
            }
            let mut m = 1u32;
            for b in (0..bits).rev() {
                m = m << 1 | self.rest[16 + b].bit(coder, left >> b & 1)?;
            }
            n += m - 1;
        }
        let step = n as i32 + 1;
        Ok(if above { near + step } else { near - step })
    }
}

/// What both sides learn of one component while they go: for each frequency
/// how much of the original is left, and how far it usually lies.
struct Learned {
    with: [i64; 64],
    of: [i64; 64],
    gain: [i64; 64],
    usual: [u32; 64],
}

impl Learned {
    fn new() -> Self {
        Self {
            with: [1 << 18; 64],
            of: [1 << 18; 64],
            gain: [1 << 12; 64],
            usual: [32 * 16; 64],
        }
    }

    /// At the start of a row of blocks.
    fn settle(&mut self) {
        for k in 1..64 {
            self.gain[k] = (self.with[k] * 4_096 / self.of[k].max(1)).clamp(1_024, 8_192);
            if self.of[k] > 1 << 34 {
                self.of[k] >>= 1;
                self.with[k] >>= 1;
            }
        }
    }
}

/// How far a block lay from what was expected of it.
#[derive(Clone, Copy)]
struct Far {
    by: [u16; 64],
    /// The first coefficient's distance with its sign.
    first: i32,
}

/// Code every block of a copy, component after component.
fn code<C: BitCoder>(
    coder: &mut C,
    header: &Header,
    coefs: &mut [Vec<Coefs>],
    planes: &[Samples],
    way: u8,
) -> Result<(), CodecError> {
    let mut model = Model::new();
    for (c, (comp, blocks)) in header.frame()?.comps.iter().zip(coefs).enumerate() {
        let quant = quant(header, comp.quant)?;
        let plane = planes
            .get(c)
            .ok_or_else(|| malformed("the original has no such component"))?;
        let across = comp.all.0;
        let mut expected = Expected::new(plane, comp.sides, across, quant, way);
        let mut learned = Learned::new();
        let kind = usize::from(c > 0);
        let nothing = Far {
            by: [32; 64],
            first: 0,
        };
        let mut above = vec![nothing; across];
        for (y, row) in blocks.chunks_exact_mut(across).enumerate() {
            learned.settle();
            let mut left = nothing;
            expected.blocks(y, |x, e| {
                let up = above[x];
                let mut far = nothing;
                let (mut one, mut two) = (0u32, 0u32);
                for k in 0..64 {
                    let raw = e[k];
                    let e = if k == 0 {
                        raw + (left.first + up.first) / 2
                    } else {
                        ((i64::from(raw) * learned.gain[k] + 2_048) >> 12) as i32
                    };
                    let e = e.clamp(-(MAX_ABS_DC << 7), MAX_ABS_DC << 7);
                    let usual = learned.usual[k] >> 4;
                    let sum = u32::from(left.by[k]) + u32::from(up.by[k]) + 2 * usual + one + two;
                    let doubt = DOUBT.partition_point(|d| d * 6 <= sum);
                    let v = model.one(coder, (kind, band(k)), e, doubt, i32::from(row[x][k]))?;
                    let most = if k == 0 {
                        MAX_ABS_DC
                    } else {
                        1 << MAX_AC_CATEGORY
                    };
                    if v.abs() > most {
                        return Err(malformed("coefficient out of range"));
                    }
                    row[x][k] = v as i16;
                    let by = (v * 64).abs_diff(e).min(4_096);
                    far.by[k] = by as u16;
                    learned.usual[k] = learned.usual[k] + by - (learned.usual[k] >> 4);
                    (two, one) = (one, by);
                    if k == 0 {
                        far.first = (v * 64 - raw).clamp(-(1 << 20), 1 << 20);
                    } else if raw.unsigned_abs() > 16 {
                        let r = i64::from(raw.clamp(-65_536, 65_536));
                        learned.with[k] += r * i64::from(v * 64);
                        learned.of[k] += r * r;
                    }
                }
                above[x] = far;
                left = far;
                Ok(())
            })?;
        }
    }
    Ok(())
}

/// How badly `way` tells the first component, from every sixth row of its
/// blocks or a hundred of them.
fn misses(
    plane: &Samples,
    header: &Header,
    coefs: &[Vec<Coefs>],
    way: u8,
) -> Result<u64, CodecError> {
    let comp = header
        .frame()?
        .comps
        .first()
        .ok_or_else(|| malformed("frame"))?;
    let mut expected = Expected::new(
        plane,
        comp.sides,
        comp.all.0,
        quant(header, comp.quant)?,
        way,
    );
    let mut sum = 0u64;
    for y in (0..comp.all.1).step_by((comp.all.1 / 24).max(1)) {
        expected.blocks(y, |x, e| {
            let block = &coefs[0][y * comp.all.0 + x];
            for k in 1..36 {
                sum += u64::from((i32::from(block[k]) * 64).abs_diff(e[k]).min(256));
            }
            Ok(())
        })?;
    }
    Ok(sum)
}

/// Code `jpeg` as a copy of `original`, turned by `turn` as [`Look::far`]
/// says. `name` tells the reader which original that is.
///
/// # Errors
///
/// [`CodecError::Encode`] for a file this codec does not cover.
pub fn encode(jpeg: &[u8], original: &Picture, name: u32, turn: u8) -> Result<Vec<u8>, CodecError> {
    let refused = |e: CodecError| CodecError::Encode(format!("{e:?}"));
    let mut file = scans::apart(jpeg, true).map_err(refused)?;
    let turn = turn & 7;
    let planes: Vec<Samples> = original.planes.iter().map(|p| turned(p, turn)).collect();
    let first = planes.first().ok_or_else(|| malformed("no picture"))?;
    let same = file
        .header
        .frame()?
        .comps
        .first()
        .is_some_and(|c| c.sides == (first.w, first.h));
    let mut best = (u64::MAX, 0);
    for way in 0..if same { 1 } else { WAYS } {
        best = best.min((misses(first, &file.header, &file.coefs, way)?, way));
    }
    let mut coder = RangeEncoder::new();
    code(&mut coder, &file.header, &mut file.coefs, &planes, best.1).map_err(refused)?;
    let mut start = vec![TAG, VERSION];
    start.extend_from_slice(&name.to_le_bytes());
    start.push(turn | best.1 << 3);
    scans::pack(&start, file, &coder.finish())
}

/// The name of the original `payload` needs. `None` when it needs none.
#[must_use]
pub fn original(payload: &[u8]) -> Option<u32> {
    let name = payload.strip_prefix(&[TAG, VERSION])?.first_chunk::<4>()?;
    Some(u32::from_le_bytes(*name))
}

/// The copy of `content_len` bytes again.
///
/// # Errors
///
/// [`CodecError`] for a malformed payload, another original or a length
/// mismatch.
pub fn decode(payload: &[u8], original: &Picture, content_len: u64) -> Result<Vec<u8>, CodecError> {
    let want =
        usize::try_from(content_len).map_err(|_| CodecError::TooLong { max: content_len })?;
    if content_len > crate::MAX_BLOCK_BYTES {
        return Err(CodecError::TooLong {
            max: crate::MAX_BLOCK_BYTES,
        });
    }
    let how = *payload
        .get(6)
        .filter(|_| payload.starts_with(&[TAG, VERSION]))
        .ok_or_else(|| malformed("tag"))?;
    let (turn, way) = (how & 7, how >> 3);
    if way >= WAYS {
        return Err(malformed("an unknown way"));
    }
    let (mut file, stream) = scans::unpack(&payload[7..], want)?;
    let planes: Vec<Samples> = original.planes.iter().map(|p| turned(p, turn)).collect();
    if planes.iter().any(|p| p.w == 0 || p.h == 0) {
        return Err(malformed("no picture"));
    }
    let mut coder = RangeDecoder::new(stream)?;
    code(&mut coder, &file.header, &mut file.coefs, &planes, way)?;
    if coder.consumed() != stream.len() {
        return Err(malformed("bytes after the coefficient stream"));
    }
    scans::together(&file, want)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORIGINAL: &[u8] = include_bytes!("data/original.jpg");
    /// Turned, smaller, and sent in several scans by another writer.
    const COPY: &[u8] = include_bytes!("data/copy.jpg");

    #[test]
    fn a_copy_comes_back_from_its_original() {
        let picture = Picture::of(ORIGINAL).unwrap();
        let (far, turn) = Look::of(ORIGINAL)
            .unwrap()
            .far(&Look::of(COPY).unwrap())
            .unwrap();
        assert!(far < 100 && turn & 2 == 2, "{far} {turn}");
        let payload = encode(COPY, &picture, 7, turn).unwrap();
        assert!(
            payload.len() * 4 < COPY.len(),
            "{} of {}",
            payload.len(),
            COPY.len()
        );
        assert_eq!(original(&payload), Some(7));
        let len = COPY.len() as u64;
        assert!(decode(&payload, &picture, len).unwrap() == COPY);
        // Beside another picture it is refused or something else.
        let other = Picture::of(COPY).unwrap();
        assert!(decode(&payload, &other, len).map_or(true, |b| b != COPY));
        // A picture that is no original costs little and changes nothing.
        let alone = encode(ORIGINAL, &other, 0, 0).unwrap();
        assert!(decode(&alone, &other, ORIGINAL.len() as u64).unwrap() == ORIGINAL);
    }

    #[test]
    fn the_payload_is_pinned() {
        use sha2::Digest;
        let payload = encode(COPY, &Picture::of(ORIGINAL).unwrap(), 7, 2).unwrap();
        let digest = sha2::Sha256::digest(&payload);
        let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!((payload.len(), hex.as_str()), (1016, "0872a121fdb833e7"));
    }

    #[test]
    fn every_turn_turns_back() {
        for turn in 0..8 {
            let mut seen = [false; 6];
            let (w, h) = if turn & 2 == 0 { (3, 2) } else { (2, 3) };
            for i in 0..6 {
                let (x, y) = before(turn, i % w, i / w, w, h);
                assert!(x < 3 && y < 2 && !std::mem::replace(&mut seen[y * 3 + x], true));
            }
        }
    }

    #[test]
    fn samples_and_coefficients_turn_into_each_other() {
        let x: [i32; 64] = std::array::from_fn(|i| (i as i32 * 73 % 61 - 30) * 16);
        let mut coefs = to_coefs(&x);
        coefs.iter_mut().for_each(|c| *c = (*c + 32) >> 6);
        let back = to_samples(&coefs);
        assert!(x.iter().zip(back).all(|(a, b)| (a - b).abs() <= 24));
    }

    #[test]
    fn hurt_payloads_are_refused_or_read() {
        let rounds: usize = std::env::var("HOSTILE_ROUNDS")
            .ok()
            .and_then(|n| n.parse().ok())
            .unwrap_or(40);
        let picture = Picture::of(ORIGINAL).unwrap();
        let payload = encode(COPY, &picture, 7, 2).unwrap();
        let mut x = 0x9E37_79B9_u64;
        for _ in 0..rounds {
            let mut hurt = payload.clone();
            for _ in 0..2 {
                x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                let at = (x >> 33) as usize % hurt.len();
                hurt[at] ^= 1 << (x >> 61);
            }
            if let Ok(back) = decode(&hurt, &picture, COPY.len() as u64) {
                assert_eq!(back.len(), COPY.len());
            }
        }
    }
}
