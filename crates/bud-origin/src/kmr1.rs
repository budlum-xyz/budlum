//! KMR1, the renderer of the Köken Makinesi (Ek F): it takes the frames of
//! the sources and a timeline, and draws the edit again.
//!
//! All arithmetic is on integers, so the same input gives the same bytes on
//! every device. Samples are 10 bits, 4:2:0, `u16`. A frame is a list of
//! layers from back to front; a layer is one source frame under an affine
//! map, with a straight motion blur, a light and colour matrix, a rectangle
//! and, for lettering and stickers, a stamp of 8-bit opacity. [`light`] lays
//! leaking light over the drawing and puts back what it missed, and [`sound`]
//! does for the ear what this module does for the eye.
//!
//! Nothing here makes a picture up: every sample comes from a source, from the
//! light grid or from the residual. There is no seed and no noise.

pub mod import;
pub mod light;
pub mod mp4;
pub mod record;
pub mod sound;

use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Not a timeline, cut short, or with bytes left over.
    Shape,
    /// A number outside what KMR1 allows.
    Bounds,
    /// A layer names a source or a frame that is not there.
    Source,
}

/// A picture: luma `w` by `h`, chroma half of each, rounded up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picture {
    pub w: usize,
    pub h: usize,
    pub p: [Vec<u16>; 3],
}

impl Picture {
    pub fn black(w: usize, h: usize) -> Self {
        let c = w.div_ceil(2) * h.div_ceil(2);
        Self {
            w,
            h,
            p: [vec![64; w * h], vec![512; c], vec![512; c]],
        }
    }
}

/// A frame of a source as the renderer takes it. Lettering and stickers bring
/// their own opacity, one byte for every luma sample.
#[derive(Debug, Clone, Copy)]
pub struct Frame<'a> {
    pub picture: &'a Picture,
    pub stamp: Option<&'a [u8]>,
}

pub const LINEAR: u8 = 0;
/// Cubic with a = -1/2 (Catmull-Rom).
pub const CUBIC_HALF: u8 = 1;
/// Cubic with a = -3/4, what OpenCV and many editors draw with.
pub const CUBIC_THREE_QUARTERS: u8 = 2;

pub const CLEAR: u8 = 0;
pub const EXTEND: u8 = 1;
pub const MIRROR: u8 = 2;

/// A look, as every editing app has them: a table of 9 by 9 by 9 colours, one
/// every 128 steps of Y, U and V, with straight lines between them. Point
/// (y, u, v) is at `81 y + 9 u + v`; its values go from 0 to 1 024.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Look(pub Vec<[u16; 3]>);

pub const LOOK_POINTS: usize = 729;

impl Look {
    /// The look that changes nothing.
    pub fn plain() -> Self {
        Self(
            (0..LOOK_POINTS)
                .map(|i| [i / 81, i / 9 % 9, i % 9].map(|p| 128 * p as u16))
                .collect(),
        )
    }
    /// The colour (y, u, v), all from 0 to 1 023, after the look.
    fn at(&self, c: [i32; 3], out: usize) -> i32 {
        let sum: i64 = (0..8)
            .map(|corner| {
                let far = [corner >> 2 & 1, corner >> 1 & 1, corner & 1];
                let weight: i32 = (0..3)
                    .map(|i| {
                        if far[i] == 1 {
                            c[i] & 127
                        } else {
                            128 - (c[i] & 127)
                        }
                    })
                    .product();
                let i = (0..3).fold(0, |i, k| 9 * i + (c[k] >> 7) + far[k]);
                i64::from(weight) * i64::from(self.0[i as usize][out])
            })
            .sum();
        ((sum + (1 << 20)) >> 21).min(1023) as i32
    }
}

/// The matrix that leaves light and colour alone.
pub const PLAIN: [i32; 12] = [4096, 0, 0, 0, 0, 4096, 0, 0, 0, 0, 4096, 0];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layer {
    /// From a place on the canvas to a place in the source, Q16:
    /// `xs = a x + b y + c`, `ys = d x + e y + f`.
    pub from: [i32; 6],
    /// The same map at the end of the shutter; equal to `from` when sharp.
    pub to: [i32; 6],
    /// 1 is sharp, 2 to 64 draw a motion blur from `from` to `to`.
    pub taps: u8,
    pub kernel: u8,
    pub border: u8,
    /// Adds to the canvas instead of covering it.
    pub add: bool,
    /// 0 to 256.
    pub alpha: u16,
    /// Seen part of the canvas: x0, y0, x1, y1, the last two outside.
    pub rect: [u16; 4],
    /// `Y' = c0 Y + c1 U + c2 V + c3` and so on, Q12; U and V around zero, the
    /// constants in 10-bit steps.
    pub colour: [i32; 12],
}

impl Layer {
    pub fn whole(w: usize, h: usize, map: [i32; 6]) -> Self {
        Self {
            from: map,
            to: map,
            taps: 1,
            kernel: CUBIC_HALF,
            border: MIRROR,
            add: false,
            alpha: 256,
            rect: [0, 0, w as u16, h as u16],
            colour: PLAIN,
        }
    }
}

// ------------------------------------------------------------------ sampling

/// The four weights of a cubic, in Q12, `p / n` of the way from the second
/// sample to the third; the cubic's own a is `-a / 4`. The exact value is a
/// fraction over `4 n^3`; it is rounded half away from zero, and what is
/// missing to 4 096 goes to the largest weight.
fn cubic(p: i64, n: i64, a: i64) -> [i32; 4] {
    let near = |x: i64| (8 - a) * x * x * x - (12 - a) * x * x * n + 4 * n * n * n;
    let far = |x: i64| -a * x * x * x + 5 * a * x * x * n - 8 * a * x * n * n + 4 * a * n * n * n;
    let d = 4 * n * n * n;
    let mut q = [far(p + n), near(p), near(n - p), far(2 * n - p)].map(|w| {
        let v = w * 4096;
        ((v + if v >= 0 { d / 2 } else { -d / 2 }) / d) as i32
    });
    let big = (0..4).fold(0, |b, i| if q[i] > q[b] { i } else { b });
    q[big] += 4096 - q.iter().sum::<i32>();
    q
}

/// The weights of every kernel for every 1/64 of a pixel.
fn weights() -> [[[i32; 4]; 64]; 3] {
    [0, 2, 3].map(|a| {
        std::array::from_fn(|p| {
            let p = p as i64;
            if a == 0 {
                [0, 4096 - 64 * p as i32, 64 * p as i32, 0]
            } else {
                cubic(p, 64, a)
            }
        })
    })
}

fn fold(v: i64, n: usize, border: u8) -> usize {
    let n = n as i64;
    if (0..n).contains(&v) {
        return v as usize;
    }
    if border == MIRROR && n > 1 {
        let v = v.rem_euclid(2 * n - 2);
        return (if v < n { v } else { 2 * n - 2 - v }) as usize;
    }
    v.clamp(0, n - 1) as usize
}

struct Plane<'a> {
    p: &'a [u16],
    w: usize,
    h: usize,
}

impl Plane<'_> {
    /// The sample at a Q16 place, rounded to 1/64 of a pixel; `None` outside a
    /// clear border.
    fn at(&self, t: &[[[i32; 4]; 64]; 3], x: i64, y: i64, kernel: u8, border: u8) -> Option<i32> {
        let (x, y) = ((x + 512) >> 10, (y + 512) >> 10);
        let (ix, iy, fx, fy) = (x >> 6, y >> 6, (x & 63) as usize, (y & 63) as usize);
        let (w, h) = (self.w as i64, self.h as i64);
        if border == CLEAR && !((0..w).contains(&ix) && (0..h).contains(&iy)) {
            return None;
        }
        let xs = [ix - 1, ix, ix + 1, ix + 2].map(|v| fold(v, self.w, border));
        let ys = [iy - 1, iy, iy + 1, iy + 2].map(|v| fold(v, self.h, border));
        let get = |i: usize, j: usize| i32::from(self.p[ys[j] * self.w + xs[i]]);
        if kernel == LINEAR || (fx, fy) == (0, 0) {
            let row = |j| get(1, j) * (64 - fx as i32) + get(2, j) * fx as i32;
            return Some((row(1) * (64 - fy as i32) + row(2) * fy as i32 + 2048) >> 12);
        }
        let (wx, wy) = (&t[kernel as usize][fx], &t[kernel as usize][fy]);
        let sum: i64 = (0..4)
            .map(|j| i64::from((0..4).map(|i| get(i, j) * wx[i]).sum::<i32>()) * i64::from(wy[j]))
            .sum();
        Some(((sum + (1 << 23)) >> 24).clamp(0, 1023) as i32)
    }
}

// ------------------------------------------------------------------- drawing

/// Draws one layer. `look` comes after the layer's own colour matrix.
pub fn draw(frame: Frame, l: &Layer, look: Option<&Look>, canvas: &mut Picture) {
    let (src, stamp, t) = (frame.picture, frame.stamp, weights());
    let (cw, ch) = (src.w.div_ceil(2), src.h.div_ceil(2));
    let [luma, cb, cr] =
        [(0, src.w, src.h), (1, cw, ch), (2, cw, ch)].map(|(i, w, h)| Plane { p: &src.p[i], w, h });
    let taps = i64::from(l.taps.clamp(1, 64));
    let kernel = if taps > 1 { LINEAR } else { l.kernel };
    // tap q of the shutter, rounded to the nearest, halves up
    let maps: Vec<[i64; 6]> = (0..taps)
        .map(|q| {
            std::array::from_fn(|i| {
                let (a, b) = (i64::from(l.from[i]), i64::from(l.to[i]));
                if taps == 1 {
                    a
                } else {
                    a + ((b - a) * q * 2 + taps - 1).div_euclid(2 * (taps - 1))
                }
            })
        })
        .collect();
    let [x0, y0, x1, y1] = l.rect.map(usize::from);
    let (right, down) = (
        x1.next_multiple_of(2).min(canvas.w),
        y1.next_multiple_of(2).min(canvas.h),
    );
    let chroma_border = if l.border == CLEAR { EXTEND } else { l.border };
    let half_w = canvas.w.div_ceil(2);
    for by in (y0 & !1..down).step_by(2) {
        for bx in (x0 & !1..right).step_by(2) {
            let (mut y, mut seen, mut u, mut v) = ([0i32; 4], [0i32; 4], 0i32, 0i32);
            for m in &maps {
                for k in 0..4 {
                    let (px, py) = ((bx + (k & 1)) as i64, (by + (k >> 1)) as i64);
                    let (sx, sy) = (m[0] * px + m[1] * py + m[2], m[3] * px + m[4] * py + m[5]);
                    if let Some(s) = luma.at(&t, sx, sy, kernel, l.border) {
                        y[k] += s;
                        seen[k] += 1;
                    }
                }
                // a chroma sample sits on the left column, between the two rows
                let (px, py) = (bx as i64, by as i64);
                let sx = (m[0] * px + m[1] * py + m[1] / 2 + m[2]) >> 1;
                let sy = (m[3] * px + m[4] * py + m[4] / 2 + m[5] - 32_768) >> 1;
                u += cb.at(&t, sx, sy, kernel, chroma_border).unwrap_or(512);
                v += cr.at(&t, sx, sy, kernel, chroma_border).unwrap_or(512);
            }
            let n = taps as i32;
            let (u, v) = ((u + n / 2) / n - 512, (v + n / 2) / n - 512);
            let mut opaque = [0i32; 4];
            for k in 0..4 {
                y[k] = if seen[k] > 0 {
                    (y[k] + seen[k] / 2) / seen[k]
                } else {
                    0
                };
                let (px, py) = (bx + (k & 1), by + (k >> 1));
                if px < x0 || py < y0 || px >= x1 || py >= y1 {
                    continue;
                }
                opaque[k] = i32::from(l.alpha) * seen[k] / n;
                if let Some(stamp) = stamp {
                    let m = &maps[0];
                    let sx = (m[0] * px as i64 + m[1] * py as i64 + m[2] + 32_768) >> 16;
                    let sy = (m[3] * px as i64 + m[4] * py as i64 + m[5] + 32_768) >> 16;
                    let inside = (0..src.w as i64).contains(&sx) && (0..src.h as i64).contains(&sy);
                    let s = if inside {
                        i32::from(stamp[sy as usize * src.w + sx as usize])
                    } else {
                        0
                    };
                    opaque[k] = (opaque[k] * (s + (s >> 7)) + 128) >> 8;
                }
            }
            if opaque == [0; 4] {
                continue;
            }
            let mean = (y.iter().sum::<i32>() + 2) >> 2;
            let mix = |c: &[i32], y: i32| {
                let s = [y, u, v]
                    .iter()
                    .zip(c)
                    .map(|(a, b)| i64::from(*a) * i64::from(*b))
                    .sum::<i64>();
                ((s + 4096 * i64::from(c[3]) + 2048) >> 12) as i32
            };
            // the colour of a luma value: its matrix, then the look
            let colour = |y: i32, out: usize| {
                let c = [
                    mix(&l.colour[..4], y),
                    mix(&l.colour[4..8], y),
                    mix(&l.colour[8..], y),
                ];
                let zero = [0, 512, 512];
                match look {
                    None => c[out],
                    Some(k) => {
                        k.at(
                            std::array::from_fn(|i| (c[i] + zero[i]).clamp(0, 1023)),
                            out,
                        ) - zero[out]
                    }
                }
            };
            let blend = |old: u16, new: i32, a: i32, zero: i32| -> u16 {
                let old = i32::from(old);
                let out = if l.add {
                    old + ((new * a + 128) >> 8)
                } else {
                    old + ((((new + zero).clamp(0, 1023) - old) * a + 128) >> 8)
                };
                out.clamp(0, 1023) as u16
            };
            for k in 0..4 {
                let (px, py) = (bx + (k & 1), by + (k >> 1));
                if px < canvas.w && py < canvas.h {
                    let o = &mut canvas.p[0][py * canvas.w + px];
                    *o = blend(*o, colour(y[k], 0), opaque[k], 0);
                }
            }
            let a = (opaque.iter().sum::<i32>() + 2) >> 2;
            for i in 1..3 {
                let o = &mut canvas.p[i][by / 2 * half_w + bx / 2];
                *o = blend(*o, colour(mean, i), a, 512);
            }
        }
    }
}

// ------------------------------------------------------------------ timeline

/// Where a source's bytes are: its content id and the frames the edit uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Used {
    pub content_id: [u8; 32],
    pub first: u32,
    pub count: u32,
}

/// One layer of one frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Row {
    pub frame: u32,
    /// The place of the source in `Timeline::sources`, and a frame of it.
    pub source: u32,
    pub at: u32,
    /// 0 for none, else the place in `Timeline::looks` plus one.
    pub look: u32,
    pub layer: Layer,
}

/// `KZC1`: the whole edit. Rows are in drawing order: by frame, then from
/// back to front. A frame without a row is not drawn: the difference video
/// carries it whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timeline {
    pub w: u16,
    pub h: u16,
    /// Frames a second as a fraction.
    pub rate: (u32, u32),
    pub frames: u32,
    pub sources: Vec<Used>,
    pub looks: Vec<Look>,
    pub rows: Vec<Row>,
}

/// Numbers of a row, each its own plane in the file.
const COLUMNS: usize = 34;
/// The most layers one frame may have, and the most frames, sources, looks
/// and pixels a side an edit may have.
pub const MAX_LAYERS: usize = 16;
pub const MAX_FRAMES: u32 = 1 << 20;
pub const MAX_SOURCES: usize = 1 << 12;
pub const MAX_LOOKS: usize = 64;
pub const MAX_SIDE: u16 = 8_192;

impl Row {
    fn numbers(&self) -> [i32; COLUMNS] {
        let l = &self.layer;
        let mut n = [0; COLUMNS];
        n[..3].copy_from_slice(&[self.frame as i32, self.source as i32, self.at as i32]);
        n[3..9].copy_from_slice(&l.from);
        (0..6).for_each(|i| n[9 + i] = l.to[i].wrapping_sub(l.from[i]));
        n[15] = i32::from_le_bytes([l.taps, l.kernel, l.border, u8::from(l.add)]);
        n[16] = i32::from(l.alpha);
        (0..4).for_each(|i| n[17 + i] = i32::from(l.rect[i]));
        n[21..33].copy_from_slice(&l.colour);
        n[33] = self.look as i32;
        n
    }
    fn from_numbers(n: &[i32; COLUMNS]) -> Result<Self, Refusal> {
        let small = |v: i32, most: i32| {
            if (0..=most).contains(&v) {
                Ok(v)
            } else {
                Err(Refusal::Bounds)
            }
        };
        let [taps, kernel, border, add] = n[15].to_le_bytes();
        let from: [i32; 6] = std::array::from_fn(|i| n[3 + i]);
        let side = i32::from(MAX_SIDE);
        // a map that shrinks more than 64 times or a gain above 64 is no edit
        let tame = (0..6).all(|i| i % 3 == 2 || n[3 + i].unsigned_abs() <= 1 << 22);
        if !(1..=64).contains(&taps)
            || kernel > 2
            || border > 2
            || add > 1
            || !tame
            || n[21..33].iter().any(|c| c.unsigned_abs() > 1 << 18)
        {
            return Err(Refusal::Bounds);
        }
        Ok(Self {
            frame: small(n[0], MAX_FRAMES as i32 - 1)? as u32,
            source: small(n[1], MAX_SOURCES as i32 - 1)? as u32,
            at: small(n[2], i32::MAX)? as u32,
            look: small(n[33], MAX_LOOKS as i32)? as u32,
            layer: Layer {
                from,
                to: std::array::from_fn(|i| from[i].wrapping_add(n[9 + i])),
                taps,
                kernel,
                border,
                add: add == 1,
                alpha: small(n[16], 256)? as u16,
                rect: [
                    small(n[17], side)? as u16,
                    small(n[18], side)? as u16,
                    small(n[19], side)? as u16,
                    small(n[20], side)? as u16,
                ],
                colour: n[21..33].try_into().expect("12"),
            },
        })
    }
}

impl Timeline {
    /// `KZC1`, the head, the sources (40 bytes each), the looks as steps away
    /// from the plain one, then every column of the rows as differences from
    /// row to row, byte plane by byte plane: the planes are what FMD1 packs.
    pub fn encode(&self) -> Vec<u8> {
        let mut o = b"KZC1".to_vec();
        o.extend([self.w.to_le_bytes(), self.h.to_le_bytes()].concat());
        o.extend(
            [
                self.rate.0,
                self.rate.1,
                self.frames,
                self.rows.len() as u32,
            ]
            .map(u32::to_le_bytes)
            .concat(),
        );
        o.extend((self.sources.len() as u32 | (self.looks.len() as u32) << 16).to_le_bytes());
        for s in &self.sources {
            o.extend(
                [
                    &s.content_id[..],
                    &s.first.to_le_bytes(),
                    &s.count.to_le_bytes(),
                ]
                .concat(),
            );
        }
        let plain = Look::plain();
        for out in 0..3 {
            for k in &self.looks {
                (0..LOOK_POINTS).for_each(|i| {
                    o.extend(k.0[i][out].wrapping_sub(plain.0[i][out]).to_le_bytes())
                });
            }
        }
        let rows: Vec<_> = self.rows.iter().map(Row::numbers).collect();
        for c in 0..COLUMNS {
            for byte in 0..4 {
                let mut before = 0i32;
                for r in &rows {
                    o.push(r[c].wrapping_sub(before).to_le_bytes()[byte]);
                    before = r[c];
                }
            }
        }
        o
    }

    pub fn decode(b: &[u8]) -> Result<Self, Refusal> {
        let word = |at: usize| -> Result<u32, Refusal> {
            b.get(at..at + 4)
                .map(|x| u32::from_le_bytes(x.try_into().expect("4")))
                .ok_or(Refusal::Shape)
        };
        if b.get(..4) != Some(b"KZC1") {
            return Err(Refusal::Shape);
        }
        let size = word(4)?;
        let (w, h) = (size as u16, (size >> 16) as u16);
        let (rate, frames) = ((word(8)?, word(12)?), word(16)?);
        let (n, lists) = (word(20)? as usize, word(24)? as usize);
        let (sources, looks) = (lists & 0xFFFF, lists >> 16);
        if w == 0
            || h == 0
            || w > MAX_SIDE
            || h > MAX_SIDE
            || rate.0 == 0
            || rate.1 == 0
            || frames > MAX_FRAMES
            || sources > MAX_SOURCES
            || looks > MAX_LOOKS
            || n > frames as usize * MAX_LAYERS
        {
            return Err(Refusal::Bounds);
        }
        let tables = 28 + 40 * sources;
        let start = tables + 6 * LOOK_POINTS * looks;
        if b.len() != start + 4 * COLUMNS * n {
            return Err(Refusal::Shape);
        }
        let sources: Vec<Used> = b[28..tables]
            .chunks_exact(40)
            .map(|s| Used {
                content_id: s[..32].try_into().expect("32"),
                first: u32::from_le_bytes(s[32..36].try_into().expect("4")),
                count: u32::from_le_bytes(s[36..].try_into().expect("4")),
            })
            .collect();
        let plain = Look::plain();
        let value = |k: usize, i: usize, out: usize| {
            let at = tables + 2 * (LOOK_POINTS * (looks * out + k) + i);
            u16::from_le_bytes([b[at], b[at + 1]]).wrapping_add(plain.0[i][out])
        };
        let looks: Vec<Look> = (0..looks)
            .map(|k| {
                Look(
                    (0..LOOK_POINTS)
                        .map(|i| std::array::from_fn(|out| value(k, i, out)))
                        .collect(),
                )
            })
            .collect();
        if looks
            .iter()
            .any(|k| k.0.iter().flatten().any(|v| *v > 1024))
        {
            return Err(Refusal::Bounds);
        }
        let plane = |c: usize, byte: usize, r: usize| b[start + (4 * c + byte) * n + r];
        let mut numbers = [0i32; COLUMNS];
        let mut rows: Vec<Row> = Vec::with_capacity(n);
        for r in 0..n {
            for (c, v) in numbers.iter_mut().enumerate() {
                *v = v.wrapping_add(i32::from_le_bytes(std::array::from_fn(|k| plane(c, k, r))));
            }
            let row = Row::from_numbers(&numbers)?;
            let used = sources.get(row.source as usize).ok_or(Refusal::Source)?;
            if row.frame >= frames
                || row.look as usize > looks.len()
                || row.at < used.first
                || row.at - used.first >= used.count
            {
                return Err(Refusal::Source);
            }
            let same = rows
                .iter()
                .rev()
                .take_while(|x| x.frame == row.frame)
                .count();
            if same >= MAX_LAYERS || rows.last().is_some_and(|x| x.frame > row.frame) {
                return Err(Refusal::Bounds);
            }
            rows.push(row);
        }
        Ok(Self {
            w,
            h,
            rate,
            frames,
            sources,
            looks,
            rows,
        })
    }

    /// Draws a frame. `fetch(source, at)` gives a frame of a source. `None`
    /// means the timeline does not draw this frame.
    pub fn render<'a>(
        &self,
        frame: u32,
        fetch: impl Fn(u32, u32) -> Option<Frame<'a>>,
    ) -> Result<Option<Picture>, Refusal> {
        let first = self.rows.partition_point(|r| r.frame < frame);
        let rows: Vec<&Row> = self.rows[first..]
            .iter()
            .take_while(|r| r.frame == frame)
            .collect();
        if rows.is_empty() {
            return Ok(None);
        }
        let mut canvas = Picture::black(self.w.into(), self.h.into());
        for r in rows {
            let f = fetch(r.source, r.at).ok_or(Refusal::Source)?;
            if f.stamp
                .is_some_and(|s| s.len() != f.picture.w * f.picture.h)
            {
                return Err(Refusal::Source);
            }
            let look = r.look.checked_sub(1).map(|k| &self.looks[k as usize]);
            draw(f, &r.layer, look, &mut canvas);
        }
        Ok(Some(canvas))
    }
}

/// SHA-256 over the samples of a picture as little-endian `u16`: Y, U, V.
pub fn picture_hash(p: &Picture) -> [u8; 32] {
    let mut s = Sha256::new();
    p.p.iter().flatten().for_each(|v| s.update(v.to_le_bytes()));
    s.finalize().into()
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
