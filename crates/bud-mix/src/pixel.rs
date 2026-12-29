//! What the machine expects of a picture's pixels.
//!
//! A pixel is first asked whether it is the one to the left, above or beside
//! it: drawings mostly are. What is new goes sample by sample. A sample is
//! foretold from the ones around it and from the other colours of its pixel
//! by the straight line that would have foretold the last ones best; what is
//! coded is how far it is off, under what every simpler guess would have said.

use crate::mix::{spread, Coder, Curves, Guess, Reader, Set, Writer};

/// The things a sample is foretold from.
const N: usize = 32;

/// Sums of products of the things, and of the things with the sample.
#[derive(Clone)]
struct Sums {
    a: [[f32; N]; N],
    b: [f32; N],
}

impl Sums {
    const NONE: Self = Self {
        a: [[0.0; N]; N],
        b: [0.0; N],
    };
    #[inline(always)]
    fn add(&mut self, x: &[f32; N], y: f32, weight: f32) {
        for i in 0..N {
            let v = x[i] * weight;
            let row = &mut self.a[i];
            for j in 0..N {
                row[j] += v * x[j];
            }
            self.b[i] += v * y;
        }
    }
    /// `self * keep + other * share`.
    fn join(&mut self, keep: f32, other: &Self, share: f32) {
        for (row, o) in self.a.iter_mut().zip(&other.a) {
            for (v, o) in row.iter_mut().zip(o) {
                *v = *v * keep + *o * share;
            }
        }
        for (v, o) in self.b.iter_mut().zip(&other.b) {
            *v = *v * keep + *o * share;
        }
    }
    /// The weights that fit the sums, if any do.
    fn solve(&self, ridge: f32) -> Option<[f32; N]> {
        let mut a = self.a;
        let mut b = self.b;
        for i in 0..N {
            a[i][i] += a[i][i] * 0.002 + ridge;
        }
        // Elimination without exchange: the sums are symmetric and positive.
        for i in 0..N {
            let d = a[i][i];
            if d.is_nan() || d <= 0.01 {
                return None;
            }
            let r = 1.0 / d;
            let top = a[i];
            for j in i + 1..N {
                let f = top[j] * r;
                let row = &mut a[j];
                for k in 0..N {
                    row[k] -= f * top[k];
                }
                b[j] -= f * b[i];
            }
        }
        for i in (0..N).rev() {
            let mut s = b[i];
            for j in i + 1..N {
                s -= a[i][j] * b[j];
            }
            b[i] = s / a[i][i];
            if b[i].is_nan() || b[i].abs() >= 8.0 {
                return None;
            }
        }
        Some(b)
    }
}

/// Pixels that share their weights.
const TILE: usize = 16;
/// What the tiles say beside each other: the one to the left and all before
/// it, the one above and all before it, those above to the sides.
const LEFT: f32 = 0.4;
const OVER: f32 = 0.85;
const BESIDE: f32 = 0.5;
/// How fast what stands above fades from row to row.
const FALL: f32 = 0.85;
/// What keeps the weights small.
const RIDGE: f32 = 1.0;
/// How much a sample in noise loses of its say.
const NOISE: f32 = 0.1;

/// The straight line that foretells best, over what lies around: the tile to
/// the left and the three above.
struct Line {
    above: Vec<Sums>,
    /// This tile, and the one before it with what it leaned on.
    now: Sums,
    left: Sums,
    base: Sums,
    w: [f32; N],
}

impl Line {
    fn new(width: usize) -> Self {
        let mut w = [0.0; N];
        w[0] = 0.75;
        w[1] = 0.75;
        w[2] = -0.5;
        Self {
            above: vec![Sums::NONE; width.div_ceil(TILE)],
            now: Sums::NONE,
            left: Sums::NONE,
            base: Sums::NONE,
            w,
        }
    }
    #[inline(always)]
    fn say(&self, x: &[f32; N]) -> f32 {
        // Four sums beside each other, joined in one order on every device.
        let mut s = [0.0f32; 4];
        for (w, x) in self.w.as_chunks::<4>().0.iter().zip(x.as_chunks::<4>().0) {
            for k in 0..4 {
                s[k] += w[k] * x[k];
            }
        }
        (s[0] + s[1]) + (s[2] + s[3])
    }
    /// Pixel `x` of a row begins.
    fn turn(&mut self, x: usize) {
        if x.is_multiple_of(TILE) {
            let t = x / TILE;
            if x == 0 {
                self.left = Sums::NONE;
            } else {
                // The tile that ended: to the left of this one, and above.
                self.left.join(LEFT, &self.now, LEFT);
                let now = std::mem::replace(&mut self.now, Sums::NONE);
                self.above[t - 1].join(FALL, &now, 1.0);
            }
            self.base = self.left.clone();
            self.base.join(1.0, &self.above[t], OVER);
            if t > 0 {
                // It holds this row already; what is close counts more anyway.
                self.base.join(1.0, &self.above[t - 1], BESIDE);
            }
            if t + 1 < self.above.len() {
                self.base.join(1.0, &self.above[t + 1], BESIDE);
            }
            if let Some(w) = self.base.solve(RIDGE) {
                self.w = w;
            }
        } else if x.is_multiple_of(TILE / 2) {
            let mut all = self.base.clone();
            all.join(1.0, &self.now, 1.0);
            if let Some(w) = all.solve(RIDGE) {
                self.w = w;
            }
        }
    }
    fn end(&mut self) {
        let now = std::mem::replace(&mut self.now, Sums::NONE);
        if let Some(a) = self.above.last_mut() {
            a.join(FALL, &now, 1.0);
        }
    }
    #[inline(always)]
    fn learn(&mut self, x: &[f32; N], y: f32, noise: i32) {
        // What lies in noise says less.
        let v = noise as f32 * NOISE;
        self.now.add(x, y, 1.0 / (1.0 + v * v));
    }
}

const LOG: [u8; 512] = {
    let mut t = [0u8; 512];
    let mut m = 1u64;
    while m < 512 {
        let v = m + 1;
        let whole = 63 - v.leading_zeros() as u64;
        let mut x = (v << 30) >> whole;
        let mut out = whole;
        let mut i = 0;
        while i < 5 {
            x = (x * x) >> 30;
            out <<= 1;
            if x >= 2 << 30 {
                x >>= 1;
                out |= 1;
            }
            i += 1;
        }
        t[m as usize] = ((out + 1) >> 1) as u8;
        m += 1;
    }
    t
};
#[inline(always)]
fn log(v: i32) -> i16 {
    i16::from(LOG[v.unsigned_abs().min(511) as usize])
}
/// Four classes an octave.
#[inline(always)]
fn fine(v: i32) -> u32 {
    let v = v.max(0) as u32;
    if v < 8 {
        return v;
    }
    let o = 31 - v.leading_zeros();
    ((o - 1) * 4 + (v >> (o - 2) & 3)).min(31)
}
/// A signed distance in fifteen steps.
#[inline(always)]
fn way(v: i32) -> u32 {
    let m = match v.unsigned_abs() {
        0 => 0,
        1 => 1,
        2..=3 => 2,
        4..=6 => 3,
        7..=12 => 4,
        13..=24 => 5,
        25..=50 => 6,
        _ => 7,
    };
    if v < 0 {
        7 - m
    } else {
        7 + m
    }
}

/// A signed distance: every one of the near ones, the far ones by classes.
#[inline(always)]
fn exact(v: i32) -> u32 {
    let m = match v.unsigned_abs() {
        m @ 0..=9 => m,
        10..=12 => 10,
        13..=16 => 11,
        17..=24 => 12,
        25..=40 => 13,
        41..=70 => 14,
        _ => 15,
    };
    if v < 0 {
        16 - m
    } else {
        16 + m
    }
}

struct Pixels {
    t: Curves,
    same: Set<6, 16, { 1 << 13 }>,
    size: Set<12, 24, { 1 << 15 }>,
    deep: Set<12, 24, { 1 << 13 }>,
    sign: Set<8, 16, { 1 << 13 }>,
    scale: Guess<14>,
    lines: Vec<Line>,
}

/// Code a picture of `width` pixels of `ch` samples of a byte. `px` holds it,
/// or is filled; its first `skip` pixels are not the picture's.
fn code<C: Coder>(
    c: &mut C,
    px: &mut [u8],
    missed: &mut [u8],
    skip: usize,
    width: usize,
    ch: usize,
    ycc: bool,
) -> Vec<usize> {
    let mut m = Pixels {
        t: Curves::new(),
        same: Set::new([64, 64, 64], 64, 255, 192),
        size: Set::new([256, 1024, 256], 1024, 400, 96),
        deep: Set::new([64, 256, 256], 256, 400, 96),
        sign: Set::new([64, 256, 64], 256, 600, 64),
        scale: Guess::new(
            4,
            [
                600, 600, 300, 300, 200, 200, 300, 300, 200, 300, 200, 100, 0, 200,
            ],
            1500,
        ),
        lines: (0..ch).map(|_| Line::new(width)).collect(),
    };
    let row = width * ch;
    let rows = px.len().div_ceil(row.max(1));
    let mut marks = Vec::with_capacity(rows);
    let order: &[usize] = match ch {
        3 if ycc => &[0, 1, 2],
        3 => &[1, 0, 2],
        4 if ycc => &[3, 0, 1, 2],
        4 => &[3, 1, 0, 2],
        2 => &[1, 0],
        _ => &[0],
    };
    // How far off every sample was, by place, two rows of them.
    let mut off = vec![[0i16; 4]; 2 * width + 8];
    let mut hits = 0u32;
    for y in 0..rows {
        // The last row may break off.
        for x in if y == 0 { skip } else { 0 }..width.min((px.len() - y * row) / ch) {
            if x % (TILE / 2) == 0 {
                for l in &mut m.lines {
                    l.turn(x);
                }
            }
            let at = y * row + x * ch;
            // The sample `c` of the pixel `dx` to the right and `dy` up.
            let get = |px: &[u8], dx: isize, dy: usize, c: usize| -> i32 {
                let (mut xx, mut dy) = (x as isize + dx, dy);
                if y < dy {
                    if y == 0 {
                        // The first row knows only what is to its left.
                        xx = xx.min(x as isize - 1);
                    }
                    dy = y;
                }
                if xx < 0 {
                    if dy == 0 && y == 0 {
                        return 0;
                    }
                    if dy == 0 {
                        dy = 1;
                    }
                    xx = 0;
                }
                let xx = (xx as usize).min(width - 1);
                i32::from(px[(y - dy) * row + xx * ch + c])
            };
            let whole = |px: &[u8], dx: isize, dy: usize| -> u32 {
                (0..ch).fold(0, |v, c| v << 8 | get(px, dx, dy, c) as u32)
            };
            let (pw, pn, pnw, pne) = (
                whole(px, -1, 0),
                whole(px, 0, 1),
                whole(px, -1, 1),
                whole(px, 1, 1),
            );
            let now: u32 = px[at..at + ch]
                .iter()
                .fold(0, |v, &b| v << 8 | u32::from(b));
            // --- is it one of those around?
            let pattern = u32::from(pw == pn)
                | u32::from(pw == pnw) << 1
                | u32::from(pn == pnw) << 2
                | u32::from(pn == pne) << 3;
            let mut told = 0u32;
            if (pattern & 3 == 3 && ch > 1) || (hits & 0xFFFF).count_ones() >= 6 {
                let pww = whole(px, -2, 0);
                let pnn = whole(px, 0, 2);
                let more = pattern | u32::from(pww == pw) << 4 | u32::from(pnn == pn) << 5;
                let z = [
                    spread(0, more),
                    spread(1, more | (hits & 0xFF) << 8),
                    spread(2, pw.wrapping_mul(0x9E37_79B1) ^ pn),
                    spread(
                        3,
                        (pw.wrapping_mul(0x9E37_79B1) ^ pn).wrapping_mul(0x85EB_CA6B)
                            ^ pnw.wrapping_mul(0xC2B2_AE35)
                            ^ pne,
                    ),
                    spread(4, pw),
                    spread(5, (hits & 0xFFFF) << 4 | pattern & 15),
                ];
                let mut found = None;
                let list = [pw, pn, pne, pnw];
                for (n, &v) in list.iter().enumerate() {
                    if list[..n].contains(&v) {
                        continue;
                    }
                    if m.same.bin(
                        &m.t,
                        c,
                        &z,
                        n,
                        [n, (pattern as usize) << 2 | n, n << 3 | (hits & 7) as usize],
                        (pattern as usize) << 2 | n,
                        now == v,
                    ) {
                        found = Some(v);
                        break;
                    }
                }
                hits = hits << 1 | u32::from(found.is_some());
                if let Some(v) = found {
                    for (k, b) in px[at..at + ch].iter_mut().enumerate() {
                        *b = (v >> (8 * (ch - 1 - k))) as u8;
                    }
                    off[(y & 1) * width + x] = [0; 4];
                    continue;
                }
                told = 1 + (pattern != 0) as u32;
            }
            // --- sample by sample
            let e = |dx: isize, dy: usize| -> [i16; 4] {
                let xx = x as isize + dx;
                if y < dy || xx < 0 || xx >= width as isize {
                    return [0; 4];
                }
                off[((y - dy) & 1) * width + xx as usize]
            };
            let (ew, en, enw, ene, eww) = (e(-1, 0), e(0, 1), e(-1, 1), e(1, 1), e(-2, 0));
            let mut mine = [0i16; 4];
            for (nth, &s) in order.iter().enumerate() {
                let g = |dx: isize, dy: usize| get(px, dx, dy, s);
                let (w, n, nw, ne, ww, nn, nne) = (
                    g(-1, 0),
                    g(0, 1),
                    g(-1, 1),
                    g(1, 1),
                    g(-2, 0),
                    g(0, 2),
                    g(1, 2),
                );
                let (nww, nee, nnw) = (g(-2, 1), g(2, 1), g(-1, 2));
                let base = (w + n + 1) >> 1;
                // The colours of this pixel that are known.
                let first = (nth > 0).then(|| order[usize::from(ch == 4 && nth > 1)]);
                let second = (nth > 1 && !(ch == 4 && nth == 2)).then(|| order[nth - 1]);
                let mut f = [0.0f32; N];
                let own = [w, n, nw, ne, ww, nn, nne, nww, nee, nnw];
                for (f, v) in f.iter_mut().zip(own) {
                    *f = (v - base) as f32;
                }
                let taps: &[(isize, usize)] = if first.is_none() {
                    &[
                        (-3, 0),
                        (0, 3),
                        (2, 2),
                        (-2, 2),
                        (-3, 1),
                        (3, 1),
                        (-1, 3),
                        (1, 3),
                        (-4, 0),
                        (3, 2),
                        (-3, 2),
                        (2, 3),
                        (-2, 3),
                        (4, 1),
                        (-4, 1),
                        (0, 4),
                        (3, 3),
                        (-3, 3),
                        (4, 2),
                        (-4, 2),
                        (-5, 0),
                        (5, 1),
                    ]
                } else {
                    &[(-3, 0), (0, 3), (2, 2), (-2, 2), (-3, 1), (3, 1)]
                };
                let from = N - taps.len();
                for (f, &(dx, dy)) in f[from..].iter_mut().zip(taps) {
                    *f = (g(dx, dy) - base) as f32;
                }
                let mut turn = [0i32; 3];
                if let Some(r) = first {
                    let g = |dx: isize, dy: usize| get(px, dx, dy, r);
                    let (rx, rw, rn, rnw, rne) = (g(0, 0), g(-1, 0), g(0, 1), g(-1, 1), g(1, 1));
                    let rb = (rw + rn + 1) >> 1;
                    for (f, v) in f[10..].iter_mut().zip([
                        rx,
                        rw,
                        rn,
                        rnw,
                        rne,
                        g(-2, 0),
                        g(0, 2),
                        g(-2, 1),
                        g(2, 1),
                    ]) {
                        *f = (v - rb) as f32;
                    }
                    turn = [rx - rw, rx - rn, rx - (rw + rn - rnw)];
                }
                if let Some(r) = second {
                    let g = |dx: isize, dy: usize| get(px, dx, dy, r);
                    let (rx, rw, rn) = (g(0, 0), g(-1, 0), g(0, 1));
                    let rb = (rw + rn + 1) >> 1;
                    for (f, v) in
                        f[19..26]
                            .iter_mut()
                            .zip([rx, rw, rn, g(-1, 1), g(1, 1), g(-2, 0), g(0, 2)])
                    {
                        *f = (v - rb) as f32;
                    }
                }
                let line = m.lines[s].say(&f);
                // In 1/16.
                let fore = (base * 16 + (line * 16.0) as i32).clamp(0, 255 * 16);
                let p = (fore + 8) >> 4;
                let part = ((fore + 8) & 15) as u32 >> 1;
                let grad = (w + n - nw).clamp(0, 255);
                let med = w.max(n).min(w.min(n).max(w + n - nw));
                let (c1, c2, c3) = if first.is_some() {
                    (
                        (w + turn[0]).clamp(0, 255),
                        (n + turn[1]).clamp(0, 255),
                        (w + n - nw + turn[2]).clamp(0, 255),
                    )
                } else {
                    (w, n, med)
                };
                let (odd, low) = ((x & 1) as u32, (y & 1) as u32);
                // How the colour changed from the pixel to the left, and from
                // the one above, as far as two samples tell.
                let (mut tw, mut tn) = (0, 0);
                if let (Some(r), Some(q)) = (first, second) {
                    let g = |dx: isize, dy: usize| get(px, dx, dy, q);
                    tw = (g(0, 0) - g(-1, 0)) - turn[0];
                    tn = (g(0, 0) - g(0, 1)) - turn[1];
                    let _ = r;
                }
                let known = first.map_or(0, |r| i32::from(px[at + r]) as u32)
                    | second.map_or(0, |r| i32::from(px[at + r]) as u32) << 8;
                let (e1, e2) = (
                    first.map_or(0, |r| i32::from(mine[r])),
                    second.map_or(0, |r| i32::from(mine[r])),
                );
                let z = [
                    log(i32::from(ew[s])) * 16,
                    log(i32::from(en[s])) * 16,
                    log(i32::from(enw[s])) * 16,
                    log(i32::from(ene[s])) * 16,
                    log(i32::from(eww[s])) * 16,
                    log(w - nw) * 16,
                    log(n - nw) * 16,
                    log(n - ne) * 16,
                    log(w - ww) * 16,
                    log(e1) * 16,
                    log(e2) * 16,
                    log(med - p) * 16,
                    log(c3 - p) * 16,
                    128,
                ];
                let said = m.scale.say(s, &z);
                let sy = fine(said / 3);
                let ks = s as u32 | told << 2;
                let near = i32::from(ew[s]).abs() + i32::from(en[s]).abs();
                let around = near * 2
                    + i32::from(enw[s]).abs()
                    + i32::from(ene[s]).abs()
                    + i32::from(eww[s]).abs();
                let ne_ = if let Some(r) = first {
                    (ne + get(px, 0, 0, r) - get(px, 1, 1, r)).clamp(0, 255)
                } else {
                    ne
                };
                let x = [
                    spread(0, ks | sy << 4 | part << 9),
                    spread(1, ks | fine(around) << 4 | (fine(e1.abs()) / 2) << 9),
                    spread(2, ks | exact(c1 - p) << 4 | exact(c2 - p) << 9 | odd << 14),
                    spread(
                        3,
                        ks | exact(c1 - p) << 4
                            | odd << 9
                            | if second.is_some() {
                                exact(tw)
                            } else {
                                exact(c3 - p)
                            } << 10,
                    ),
                    spread(
                        4,
                        ks | exact(c2 - p) << 4
                            | low << 9
                            | if second.is_some() {
                                exact(tn)
                            } else {
                                exact(ne_ - p)
                            } << 10,
                    ),
                    spread(
                        5,
                        if let (Some(r), Some(q), false) = (first, second, ycc) {
                            let g = i32::from(px[at + r]);
                            ks | ((i32::from(px[at + q]) - g + 256) as u32 * 512 * 16)
                                | ((p - g + 256) as u32 * 16)
                        } else {
                            ks | known << 4 | (p as u32) << 20
                        },
                    ),
                    spread(6, ks | (p as u32) << 4 | (sy / 4) << 12),
                    spread(
                        7,
                        ks ^ pw.wrapping_mul(0x9E37_79B1)
                            ^ pn.wrapping_mul(0x85EB_CA6B)
                            ^ known.wrapping_mul(77_777),
                    ),
                    spread(
                        8,
                        ks | way(i32::from(ew[s])) << 4
                            | way(i32::from(en[s])) << 8
                            | way(e1) << 12
                            | way(e2) << 16,
                    ),
                    spread(
                        9,
                        ks | fine((w - nw).abs() + (n - nw).abs() + (n - ne).abs()) << 4 | sy << 9,
                    ),
                    spread(
                        10,
                        ks | way(grad - p) << 4 | way(e1) << 8 | exact(med - p) << 12,
                    ),
                    spread(11, (ks | known << 4) ^ pw.wrapping_mul(0x9E37_79B1)),
                ];
                let v = i32::from(px[at + s]);
                let r = v - p;
                let t = &m.t;
                let a = s | (told as usize * 4);
                let sets = |n: usize| {
                    [
                        (a << 4 | n) & 255,
                        (sy as usize) << 4 | n,
                        (part as usize) << 4 | n,
                    ]
                };
                let row_ = |n: usize| (sy as usize) << 4 | n;
                let mut out = 0i32;
                // Whether at all; which way; how far.
                if m.size.bin(t, c, &x, 0, sets(0), row_(0), r != 0) {
                    let up = if p == 0 {
                        true
                    } else if p == 255 {
                        false
                    } else {
                        let q = [
                            spread(0, ks | part << 4 | sy << 8),
                            spread(
                                1,
                                ks | way(w - p) << 4 | way(n - p) << 8 | way(c1 - p) << 12,
                            ),
                            spread(2, ks | way(c3 - p) << 4 | way(med - p) << 8 | part << 12),
                            spread(
                                3,
                                ks | way(i32::from(ew[s])) << 4
                                    | way(i32::from(en[s])) << 8
                                    | way(e1) << 12,
                            ),
                            spread(4, ks | way(e1) << 4 | way(e2) << 8 | part << 12),
                            spread(5, ks | (p as u32) << 4),
                            x[7],
                            spread(
                                6,
                                ks | way(ne - p) << 4 | way(nw - p) << 8 | way(grad - p) << 12,
                            ),
                        ];
                        m.sign.bin(
                            t,
                            c,
                            &q,
                            0,
                            [
                                a,
                                (part as usize) << 5 | sy as usize,
                                (way(c3 - p) as usize) << 2 | s & 3,
                            ],
                            (part as usize) << 5 | sy as usize,
                            r > 0,
                        )
                    };
                    let most = if up { 255 - p } else { p } as u32;
                    let size = r.unsigned_abs();
                    let class = 32 - size.leading_zeros();
                    let side = usize::from(up);
                    let mut n = 1u32;
                    while n < 8 && (1 << n) <= most {
                        let node = if n < 6 {
                            side * 5 + n as usize
                        } else {
                            9 + n as usize - 6 + 2
                        };
                        if !m.size.bin(
                            t,
                            c,
                            &x,
                            node,
                            sets(n.min(6) as usize | side << 3),
                            row_(n.min(6) as usize | side << 3),
                            class > n,
                        ) {
                            break;
                        }
                        n += 1;
                    }
                    let mut g = 1u32;
                    if n > 1 {
                        let mut at = x;
                        for v in &mut at {
                            *v = v.wrapping_add((n << 1 | side as u32).wrapping_mul(0x9E3D_79B1));
                        }
                        for i in (0..n - 1).rev() {
                            let far = (n - 2 - i).min(3) as usize;
                            let node = match far {
                                0 => 0,
                                1 => 1 + (g & 1) as usize,
                                2 => 3 + (g & 3) as usize,
                                _ => 7 + (g & 7) as usize,
                            };
                            let few = (n as usize).min(7);
                            g = g << 1
                                | u32::from(m.deep.bin(
                                    t,
                                    c,
                                    &at,
                                    node,
                                    [
                                        few << 2 | far,
                                        (sy as usize & 31) << 2 | far,
                                        few << 4 | node,
                                    ],
                                    few << 4 | node,
                                    size >> i & 1 == 1,
                                ));
                        }
                    }
                    out = if up { g as i32 } else { -(g as i32) };
                }
                let v = (p + out).clamp(0, 255);
                px[at + s] = v as u8;
                missed[at + s] = (v ^ p) as u8;
                // How far off the line was.
                let miss = v - ((fore + 8) >> 4);
                mine[s] = miss as i16;
                m.scale.learn(s, &z, said, i32::from(log(miss)) * 16);
                m.lines[s].learn(&f, (v - base) as f32, around);
            }
            off[(y & 1) * width + x] = mine;
            if told == 0 {
                hits = hits << 1 | u32::from(whole(px, 0, 0) == pw);
            }
        }
        for l in &mut m.lines {
            l.end();
        }
        marks.push(c.spent());
        if c.dry() {
            break;
        }
    }
    marks
}

/// Pictures that once were photographs in a JPEG: their colours lie on what
/// that format's conversion can give, one colour of four.
pub mod lattice {
    const HALF: i32 = 1 << 15;

    #[inline(always)]
    fn back(y: i32, cb: i32, cr: i32) -> [i32; 3] {
        let (b, r) = (cb - 128, cr - 128);
        [
            (y + ((91_881 * r + HALF) >> 16)).clamp(0, 255),
            (y + ((-22_554 * b - 46_802 * r + HALF) >> 16)).clamp(0, 255),
            (y + ((116_130 * b + HALF) >> 16)).clamp(0, 255),
        ]
    }

    /// Offsets by distance.
    fn offsets() -> Vec<[i32; 3]> {
        let mut v: Vec<[i32; 3]> = (0..125)
            .map(|i| [i / 25 - 2, i / 5 % 5 - 2, i % 5 - 2])
            .collect();
        v.sort_by_key(|o| (o[0] * o[0] + o[1] * o[1] + o[2] * o[2], o[0], o[1], o[2]));
        v
    }

    /// The luma and the colours of `rgb`, and how far they miss it.
    fn find(rgb: [i32; 3], offsets: &[[i32; 3]]) -> ([u8; 3], [i32; 3]) {
        let [r, g, b] = rgb;
        let y = (19_595 * r + 38_470 * g + 7_471 * b + HALF) >> 16;
        let cb = (-11_059 * r - 21_709 * g + 32_768 * b + (128 << 16) + HALF) >> 16;
        let cr = (32_768 * r - 27_439 * g - 5_329 * b + (128 << 16) + HALF) >> 16;
        let mut best = ([0u8; 3], [999i32; 3]);
        let mut least = i32::MAX;
        for o in offsets {
            let t = [y + o[0], cb + o[1], cr + o[2]];
            if t.iter().any(|v| !(0..256).contains(v)) {
                continue;
            }
            let p = back(t[0], t[1], t[2]);
            let miss = [r - p[0], g - p[1], b - p[2]];
            let far = miss.iter().map(|m| m.abs()).sum();
            if far < least {
                least = far;
                best = (t.map(|v| v as u8), miss);
                if far == 0 {
                    break;
                }
            }
        }
        best
    }

    /// The picture on the lattice, and the pixels that miss it: how many lie
    /// between, and by what. Nothing where too many miss.
    pub fn to(px: &[u8], ch: usize) -> Option<(Vec<u8>, Vec<(u32, [i8; 3])>)> {
        let offsets = offsets();
        let of = |p: &[u8]| {
            find(
                [i32::from(p[0]), i32::from(p[1]), i32::from(p[2])],
                &offsets,
            )
        };
        let every = (px.len() / ch / 2_048).max(1);
        // Grey lies on every lattice.
        let (mut seen, mut on) = (0, 0);
        for p in px
            .chunks_exact(ch)
            .step_by(every)
            .filter(|p| p[0] != p[1] || p[1] != p[2])
        {
            seen += 1;
            on += usize::from(of(p).1 == [0; 3]);
        }
        if seen < 200 || on * 10 < seen * 9 {
            return None;
        }
        let mut out = Vec::with_capacity(px.len());
        let mut missed = Vec::new();
        let mut gap = 0u32;
        for p in px.chunks_exact(ch) {
            let (t, miss) = of(p);
            out.extend_from_slice(&t);
            out.extend_from_slice(&p[3..]);
            if miss == [0; 3] {
                gap += 1;
            } else {
                if miss.iter().any(|m| m.abs() > 100) {
                    return None;
                }
                missed.push((gap, miss.map(|m| m as i8)));
                gap = 0;
            }
        }
        Some((out, missed))
    }

    /// The picture again.
    pub fn from(ycc: &mut [u8], ch: usize, missed: &[(u32, [i8; 3])]) {
        for p in ycc.chunks_exact_mut(ch) {
            let rgb = back(i32::from(p[0]), i32::from(p[1]), i32::from(p[2]));
            for (p, v) in p.iter_mut().zip(rgb) {
                *p = v as u8;
            }
        }
        let mut at = 0usize;
        for (gap, miss) in missed {
            at = at.saturating_add(*gap as usize);
            if let Some(p) = ycc.chunks_exact_mut(ch).nth(at) {
                for (p, m) in p.iter_mut().zip(miss) {
                    *p = p.wrapping_add_signed(*m);
                }
            }
            at += 1;
        }
    }
}

/// Bytes that are no pixels: what stands before and behind them.
struct Plain {
    t: Curves,
    set: Set<5, 16, { 1 << 12 }>,
    before: u32,
}

impl Plain {
    fn new() -> Self {
        Self {
            t: Curves::new(),
            set: Set::new([256, 256, 1], 256, 255, 192),
            before: 0,
        }
    }
    fn byte<C: Coder>(&mut self, c: &mut C, v: u8, kind: u32) -> u8 {
        let b = self.before;
        let x = [
            spread(kind << 3, 0),
            spread(kind << 3 | 1, b & 0xFF),
            spread(kind << 3 | 2, b & 0xFFFF),
            spread(kind << 3 | 3, b & 0xFF_FFFF),
            spread(kind << 3 | 4, b),
        ];
        // Two halves, each with a line of its own.
        let high = self.set.number(
            &self.t,
            c,
            &x,
            4,
            [kind as usize & 7, (b & 15) as usize, 0],
            0,
            u32::from(v >> 4),
        );
        let y = x.map(|x| x.wrapping_add((high + 1).wrapping_mul(0x9E3D_79B1)));
        let low = self.set.number(
            &self.t,
            c,
            &y,
            4,
            [8 | kind as usize & 7, 16 | high as usize, 0],
            1,
            u32::from(v & 15),
        );
        let v = (high << 4 | low) as u8;
        self.before = b << 8 | u32::from(v);
        v
    }
    fn number<C: Coder>(&mut self, c: &mut C, v: u32, kind: u32) -> u32 {
        let (mut v, mut out) = (v, 0u32);
        for i in 0..5 {
            let b = self.byte(c, (v & 127) as u8 | u8::from(v > 127) << 7, kind);
            out |= u32::from(b & 127) << (7 * i);
            v >>= 7;
            if b < 128 {
                break;
            }
        }
        out
    }
}

/// How the pixels of a lane lie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shape {
    /// Bytes before the first pixel.
    pub offset: usize,
    /// Bytes in a row.
    pub row: usize,
    /// Samples of one byte in a pixel.
    pub channels: usize,
    /// Bytes of its row that stood before the first pixel.
    pub phase: usize,
}

impl Shape {
    /// Whether this machine reads such pixels.
    #[must_use]
    pub const fn fits(&self) -> bool {
        self.channels >= 1
            && self.channels <= 4
            && self.row > 0
            && self.row <= 1 << 20
            && self.row.is_multiple_of(self.channels)
            && self.phase < self.row
            && self.phase.is_multiple_of(self.channels)
    }
}

/// Code a lane that holds pixels of `shape`; `lane` is filled when it is
/// read. Gives how many bytes were spent after the head and after every row.
fn lane<C: Coder>(
    c: &mut C,
    lane: &mut [u8],
    wrong: &mut [u8],
    shape: Shape,
    told: Option<(Vec<u8>, Vec<(u32, [i8; 3])>)>,
) -> Option<Vec<usize>> {
    let Shape {
        offset,
        row,
        channels: ch,
        phase,
    } = shape;
    let mut plain = Plain::new();
    let offset = offset.min(lane.len());
    let (head, body) = lane.split_at_mut(offset);
    for b in head.iter_mut() {
        *b = plain.byte(c, *b, 0);
    }
    let (px, tail) = body.split_at_mut(body.len() / ch * ch);
    let ycc = c.code(32_768, told.is_some());
    if ycc && ch < 3 {
        return None;
    }
    let mut missed = Vec::new();
    if ycc {
        let (work, list) = told.unwrap_or_default();
        if !work.is_empty() {
            px.copy_from_slice(&work);
        }
        let n = plain.number(c, list.len() as u32, 1);
        if n as usize > px.len() / ch {
            return None;
        }
        for k in 0..n as usize {
            let (gap, miss) = list.get(k).copied().unwrap_or_default();
            let gap = plain.number(c, gap, 1);
            let miss = miss.map(|m| plain.byte(c, m as u8, 2) as i8);
            missed.push((gap, miss));
        }
    }
    let mut marks = vec![c.spent()];
    // The picture stands as if its first row were whole.
    let mut whole = vec![0; phase + px.len()];
    whole[phase..].copy_from_slice(px);
    let mut off = vec![0; whole.len()];
    marks.extend(code(c, &mut whole, &mut off, phase / ch, row / ch, ch, ycc));
    px.copy_from_slice(&whole[phase..]);
    wrong[offset..offset + px.len()].copy_from_slice(&off[phase..]);
    if ycc {
        lattice::from(px, ch, &missed);
    }
    for b in tail {
        *b = plain.byte(c, *b, 3);
    }
    Some(marks)
}

/// Where the difference of every scene of `scene` bytes ends, from the marks.
fn ends(marks: &[usize], len: usize, scene: usize, shape: Shape, all: usize) -> Vec<usize> {
    let count = len.div_ceil(scene);
    let one = |k: usize| {
        if k + 1 == count {
            return all;
        }
        let row = ((k + 1) * scene + shape.phase).saturating_sub(shape.offset) / shape.row;
        marks.get(row).copied().unwrap_or(all).min(all)
    };
    (0..count).map(one).collect()
}

/// A lane of pixels as it was written or read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Done {
    /// Its bytes; empty where the caller has them.
    pub lane: Vec<u8>,
    /// Its differences; empty where the caller has them.
    pub differences: Vec<u8>,
    /// The bits by which every sample is not what was foretold.
    pub missed: Vec<u8>,
    /// Where the difference of every scene ends.
    pub ends: Vec<usize>,
}

/// Write a lane of pixels as differences, its scenes `scene` bytes long.
#[must_use]
pub fn write(content: &[u8], shape: Shape, scene: usize) -> Done {
    let mut w = Writer::new();
    let mut work = content.to_vec();
    let body = content.get(shape.offset..).unwrap_or_default();
    let body = &body[..body.len() / shape.channels * shape.channels];
    let told = if shape.channels >= 3 {
        lattice::to(body, shape.channels)
    } else {
        None
    };
    let mut missed = vec![0; content.len()];
    let marks = lane(&mut w, &mut work, &mut missed, shape, told).unwrap_or_default();
    let differences = w.finish();
    let ends = ends(
        &marks,
        content.len(),
        scene.max(1),
        shape,
        differences.len(),
    );
    Done {
        lane: Vec::new(),
        differences,
        missed,
        ends,
    }
}

/// Read a lane of `len` bytes. Nothing where the differences hold none.
#[must_use]
pub fn read(differences: &[u8], len: usize, shape: Shape, scene: usize) -> Option<Done> {
    let mut r = Reader::new(differences);
    let mut out = vec![0u8; len];
    let mut missed = vec![0; len];
    let marks = lane(&mut r, &mut out, &mut missed, shape, None)?;
    if r.dry() {
        return None;
    }
    let ends = ends(&marks, len, scene.max(1), shape, differences.len());
    Some(Done {
        lane: out,
        differences: Vec::new(),
        missed,
        ends,
    })
}
