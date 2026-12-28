//! What the machine expects of a photograph's coefficients.
//!
//! A block goes in three parts: the seven by seven interior from the lowest
//! frequency, then the first column and the first row, then the mean. Pixels
//! run on across the edges of blocks, and that gives every coefficient two
//! equations: along the edge to the left its row, along the edge above its
//! column. What they ask, what the same place of the blocks around and of the
//! other colours holds, is weighed by how well each has done so far.

use crate::mix::{spread, Coder, Curves, Guess, Reader, Set, Writer};
use crate::wide;
use std::sync::OnceLock;

use bud_codec::jpeg::scans::{Photograph, Plane};

pub type Coefs = [i16; 64];

/// The natural place of every index of the zigzag.
const ZIGZAG: [u8; 64] = crate::tables::ZIGZAG8;
/// The places of the interior in zigzag order.
const INNER: [u8; 49] = {
    let mut t = [0u8; 49];
    let (mut i, mut n) = (0, 0);
    while i < 64 {
        let p = ZIGZAG[i];
        if !p.is_multiple_of(8) && p / 8 != 0 {
            t[n] = p;
            n += 1;
        }
        i += 1;
    }
    t
};
/// Cosines of the transform, 2^13 is one: `[x][u]`.
const COS: [[i32; 8]; 8] = [
    [2896, 4017, 3784, 3406, 2896, 2276, 1567, 799],
    [2896, 3406, 1567, -799, -2896, -4017, -3784, -2276],
    [2896, 2276, -1567, -4017, -2896, 799, 3784, 3406],
    [2896, 799, -3784, -2276, 2896, 3406, -1567, -4017],
    [2896, -799, -3784, 2276, 2896, -3406, -1567, 4017],
    [2896, -2276, -1567, 4017, -2896, -799, 3784, -3406],
    [2896, -3406, 1567, 799, -2896, 4017, -3784, 2276],
    [2896, -4017, 3784, -3406, 2896, -2276, 1567, -799],
];

/// What a coded block leaves for its neighbours.
///
/// Convenience: what a band left, inside the crate.
#[derive(Clone)]
pub struct Left {
    /// Coefficients in natural order.
    pub c: Coefs,
    pub there: bool,
    pub inner: u8,
    pub edge: [u8; 2],
    /// How far off the mean was.
    miss: i32,
    /// Its rows at its last and last but one column, its columns at its last
    /// and last but one row.
    ends: [[i32; 8]; 4],
    /// Its pixels there, in 1/8.
    right: [[i32; 8]; 2],
    below: [[i32; 8]; 2],
}

impl Left {
    pub const NONE: Self = Self {
        c: [0; 64],
        there: false,
        inner: 0,
        edge: [0; 2],
        miss: 0,
        ends: [[0; 8]; 4],
        right: [[0; 8]; 2],
        below: [[0; 8]; 2],
    };
}

const fn steps() -> [u8; 512] {
    let mut t = [0u8; 512];
    let mut i = 0;
    while i < 512 {
        t[i] = match i {
            0..=3 => i as u8,
            4..=5 => 4,
            6..=7 => 5,
            8..=10 => 6,
            11..=14 => 7,
            15..=20 => 8,
            21..=29 => 9,
            30..=42 => 10,
            43..=62 => 11,
            63..=94 => 12,
            95..=150 => 13,
            151..=260 => 14,
            _ => 15,
        };
        i += 1;
    }
    t
}
const STEP: [u8; 512] = steps();
#[inline(always)]
fn step(v: u32) -> u32 {
    u32::from(STEP[v.min(511) as usize])
}

/// `16 log2(1 + m)`.
const LOG: [u8; 2048] = {
    let mut t = [0u8; 2048];
    let mut m = 1u64;
    while m < 2048 {
        // log2 by repeated squaring, four bits behind the point and one to round.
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
fn log(v: i16) -> i32 {
    i32::from(LOG[usize::from(v.unsigned_abs()).min(2047)])
}
#[inline(always)]
fn log32(v: i32) -> i32 {
    i32::from(LOG[v.unsigned_abs().min(2047) as usize])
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

#[derive(Clone)]
pub struct Photo {
    size_in: Guess<18>,
    sign_in: Guess<8>,
    size_ed: Guess<14>,
    sign_ed: Guess<10>,
    mean_of: Guess<10>,
    count_of: Guess<8>,
    t: Curves,
    count: Set<7, 16, { 1 << 12 }>,
    inner: Set<10, 24, { 1 << 17 }>,
    deep: Set<10, 24, { 1 << 14 }>,
    edge: Set<10, 24, { 1 << 16 }>,
    mean: Set<8, 16, { 1 << 11 }>,
    mean_deep: Set<8, 16, { 1 << 10 }>,
    sign: Set<7, 16, { 1 << 14 }>,
}

/// Around a block: left, above, above to the left, above to the right.
pub struct Around<'a> {
    pub left: &'a Left,
    pub up: &'a Left,
    pub corner: &'a Left,
    pub right: &'a Left,
    /// The same place of the components coded before, in 1/16 of this one's
    /// steps.
    pub other: [Option<&'a [i32; 64]>; 2],
}

/// The quantiser of a component and what divides by it.
///
/// Convenience: the type of a public field of a photograph, inside the crate.
pub struct Quant {
    q: [i32; 64],
    /// 2^k over the step and the cosine at the left and the upper edge.
    row: [i32; 64],
    col: [i32; 64],
}

impl Quant {
    pub fn new(q: [i32; 64]) -> Self {
        let q = q.map(|q| q.clamp(1, 16_383));
        let mut row = [0; 64];
        let mut col = [0; 64];
        for p in 0..64 {
            row[p] = (1 << 27) / (q[p] * COS[0][p % 8]);
            col[p] = (1 << 27) / (q[p] * COS[0][p / 8]);
        }
        Self { q, row, col }
    }
    #[inline(always)]
    fn full(&self, p: usize, c: i16) -> i32 {
        (i32::from(c) * self.q[p]).clamp(-16_383, 16_383)
    }
}

/// `a` in 1/16 steps: `by` is 2^27 over the step.
#[inline(always)]
fn part(a: i32, by: i32) -> i32 {
    ((i64::from(a) * i64::from(by)) >> 23).clamp(-32_767, 32_767) as i32
}

/// The known part of a block's rows at its first two columns, of its columns
/// at its first two rows.
struct Known {
    /// At the first, second, last and last but one.
    row: [[i32; 8]; 4],
    col: [[i32; 8]; 4],
}

impl Known {
    #[inline(always)]
    fn add(&mut self, p: usize, v: i32) {
        let (r, c) = (p / 8, p % 8);
        // The cosine at the other end is the same, its sign turned when odd.
        let (a, b) = (v * COS[0][c], v * COS[1][c]);
        let (d, e) = (v * COS[0][r], v * COS[1][r]);
        self.row[0][r] += a;
        self.row[1][r] += b;
        self.row[2][r] += if c % 2 == 0 { a } else { -a };
        self.row[3][r] += if c % 2 == 0 { b } else { -b };
        self.col[0][c] += d;
        self.col[1][c] += e;
        self.col[2][c] += if r % 2 == 0 { d } else { -d };
        self.col[3][c] += if r % 2 == 0 { e } else { -e };
    }
    /// What the four equations ask of the coefficient at `p`, in 1/16 steps.
    #[inline(always)]
    fn ask(&self, q: &Quant, l: &Left, u: &Left, p: usize) -> [i32; 4] {
        let (r, c) = (p / 8, p % 8);
        let mut out = [0; 4];
        if l.there {
            let meets = l.ends[0][r] - self.row[0][r];
            let goes =
                meets + ((l.ends[0][r] - l.ends[1][r]) + (self.row[1][r] - self.row[0][r])) / 2;
            out[0] = part(meets, q.row[p]);
            out[1] = part(goes, q.row[p]);
        }
        if u.there {
            let meets = u.ends[2][c] - self.col[0][c];
            let goes =
                meets + ((u.ends[2][c] - u.ends[3][c]) + (self.col[1][c] - self.col[0][c])) / 2;
            out[2] = part(meets, q.col[p]);
            out[3] = part(goes, q.col[p]);
        }
        out
    }
}

/// Within the twelve bits a [`Guess`] takes.
#[inline(always)]
fn short(v: i32) -> i16 {
    v.clamp(-4095, 4095) as i16
}

#[inline(always)]
fn signed(v: i32) -> u32 {
    fine(v.abs() >> 1) << 1 | u32::from(v < 0)
}

impl Photo {
    /// Trust what was learned only so far.
    fn tire(&mut self, cap: u32) {
        self.count.tire(cap);
        self.inner.tire(cap);
        self.deep.tire(cap);
        self.edge.tire(cap);
        self.mean.tire(cap);
        self.mean_deep.tire(cap);
        self.sign.tire(cap);
    }
    pub fn new() -> Self {
        Self {
            size_in: Guess::new(
                3 * 64,
                [
                    9000, 9000, 3000, 3000, 2000, 2000, 6000, 6000, 3000, 2000, 2000, 1000, 1000,
                    6000, 3000, 0, 0, 0,
                ],
                3000,
            ),
            sign_in: Guess::new(3 * 64, [6000, 2000, 6000, 2000, 0, 0, 0, 0], 1000),
            size_ed: Guess::new(
                3 * 128,
                [
                    9000, 9000, 3000, 9000, 3000, 3000, 3000, 3000, 0, 0, 0, 0, 0, 0,
                ],
                3000,
            ),
            sign_ed: Guess::new(
                3 * 128,
                [10000, 10000, 10000, 10000, 0, 0, 0, 0, 0, 0],
                1000,
            ),
            mean_of: Guess::new(4, [0; 10], 1000),
            count_of: Guess::new(16, [20000, 20000, 6000, 12000, 0, 0, 0, 0], 2000),
            t: Curves::new(),
            count: Set::new([64, 256, 1], 1024, 255, 192),
            inner: Set::new([256, 2048, 2048], 4096, 400, 96),
            deep: Set::new([64, 256, 1024], 1024, 400, 96),
            edge: Set::new([256, 2048, 1024], 4096, 400, 96),
            mean: Set::new([64, 512, 256], 512, 255, 128),
            mean_deep: Set::new([64, 256, 256], 256, 255, 128),
            sign: Set::new([256, 512, 1024], 512, 600, 64),
        }
    }

    /// The bits of a size of one or more, after a sign that did or did not
    /// `agree` with what was asked. `expect`: what it should be.
    #[inline(always)]
    fn size<C: Coder, const N: usize, const W: usize, const L: usize, const D: usize>(
        bank: &mut Set<N, W, L>,
        deep: &mut Set<N, W, D>,
        t: &Curves,
        c: &mut C,
        x: &[u32; N],
        sets: [usize; 3],
        fix: usize,
        agree: bool,
        size: u32,
        expect: u32,
    ) -> u32 {
        // Classes: 1, 2 to 3, 4 to 7 and so on.
        let class = 32 - size.leading_zeros();
        let side = usize::from(agree);
        let mut n = 1u32;
        // Nothing a file can hold is longer than sixteen bits and a sign.
        while n < 17 {
            let at = n as usize;
            let node = if at < 6 {
                side * 5 + at
            } else {
                11 + (at - 6).min(4)
            };
            let few = at.min(6);
            if !bank.bin(
                t,
                c,
                x,
                node,
                [
                    sets[0] << 4 | side << 3 | few,
                    sets[1] << 4 | side << 3 | few,
                    sets[2] << 3 | few,
                ],
                fix << 4 | side << 3 | few,
                class > n,
            ) {
                break;
            }
            n += 1;
        }
        if n == 1 {
            return 1;
        }
        let mut at = *x;
        for a in &mut at {
            *a = a.wrapping_add((n << 1 | u32::from(agree)).wrapping_mul(0x9E3D_79B1));
        }
        let mut s = 1u32;
        for i in (0..n - 1).rev() {
            let far = (n - 2 - i).min(2) as usize;
            // What the expected size says of this bit, while it agrees so far.
            let hint = if expect >> (i + 1) == s {
                1 + (expect >> i & 1)
            } else {
                3 * u32::from(expect >> (i + 1) > s)
            } as usize;
            let node = match far {
                0 => hint,
                1 => 4 | hint << 1 | (s & 1) as usize,
                _ => 12 | hint,
            };
            let few = n.min(7) as usize - 2;
            s = s << 1
                | u32::from(deep.bin(
                    t,
                    c,
                    &at,
                    node,
                    [
                        few << 2 | far,
                        (sets[2] & 63) << 2 | far,
                        few << 4 | hint << 2 | far,
                    ],
                    few << 4 | node,
                    size >> i & 1 == 1,
                ));
        }
        s
    }

    fn the_mean<C: Coder>(
        &mut self,
        c: &mut C,
        kind: usize,
        q: &Quant,
        a: &Around<'_>,
        b: &mut Coefs,
        now: &mut Left,
        known: &Known,
        total: u32,
        near: u32,
    ) -> ([[i32; 8]; 4], [[i32; 8]; 4]) {
        let k = kind as u32;
        let (l, u) = (a.left, a.up);
        // --- the mean, from the pixels on both sides of the edges
        let mut cols = [[0i32; 8]; 4];
        let mut rows = [[0i32; 8]; 4];
        borders(known, &mut cols, &mut rows);
        // In 1/8 of a pixel, the mean the edges ask for.
        let mut asks = [0i32; 16];
        let mut n = 0;
        let mut each = [0i32; 2];
        for (side, (o, far, near)) in [(l, &l.right, &cols), (u, &u.below, &rows)]
            .into_iter()
            .enumerate()
        {
            if !o.there {
                continue;
            }
            for i in 0..8 {
                // Its last pixel, going on as it was going, meets ours.
                let (f1, f0) = (far[1][i], far[0][i]);
                let (n0, n1) = (near[0][i], near[1][i]);
                let v = f0 - n0 + ((f0 - f1) + (n1 - n0)) / 2;
                asks[n] = v;
                n += 1;
                each[side] += v;
            }
        }
        // One step of the mean moves every pixel by an eighth of the quantiser.
        let unit = q.q[0].max(1);
        let (mut guess, mut doubt) = (0i32, 0u32);
        if n > 0 {
            let s = &mut asks[..n];
            s.sort_unstable();
            let mid: i32 = s[n / 4..n - n / 4].iter().sum();
            guess = div(mid * 16, (n - 2 * (n / 4)) as i32 * unit);
            doubt = ((s[n - 1 - n / 8] - s[n / 8]) / unit) as u32;
        }
        let apart = if n == 16 {
            ((each[0] - each[1]).abs() / unit) as u32
        } else {
            511
        };
        let ask = known.ask(q, l, u, 0);
        let rel = |there: bool, v: i32| if there { v - guess } else { 0 };
        let g = [
            rel(l.there, ask[0]),
            rel(l.there, ask[1]),
            rel(u.there, ask[2]),
            rel(u.there, ask[3]),
            rel(l.there, i32::from(l.c[0]) * 16),
            rel(u.there, i32::from(u.c[0]) * 16),
            rel(a.corner.there, i32::from(a.corner.c[0]) * 16),
            rel(a.right.there, i32::from(a.right.c[0]) * 16),
            l.miss,
            u.miss,
        ]
        .map(short);
        let lean = self.mean_of.say(kind, &g);
        let best = guess + lean.clamp(-32_767, 32_767);
        let whole = div(best, 16).clamp(-32_767, 32_767);
        let part = (best - whole * 16 + 8) as u32 >> 1 & 7;
        let v = i32::from(b[0]) - whole;
        let miss =
            step((l.miss.unsigned_abs() + u.miss.unsigned_abs()) / 8 + u32::from(near < 4) * 64);
        let sd = step(doubt);
        let x = [
            spread(16, k | sd << 2 | miss << 6),
            spread(17, k | sd << 2 | step(apart / 4) << 6),
            spread(18, k | step(total) << 2 | miss << 6),
            spread(19, k | step(apart / 4) << 2 | miss << 6),
            spread(20, k | part << 2 | sd << 6 | (miss / 4) << 10),
            spread(21, k | step(doubt / 2 + apart / 8) << 2 | near << 6),
            spread(
                22,
                k | miss << 2 | u32::from(now.edge[0]) << 6 | u32::from(now.edge[1]) << 9,
            ),
            spread(23, k | fine(lean.abs()) << 2 | miss << 7),
        ];
        let set = kind;
        let t = &self.t;
        let sets = [set, set << 4 | sd as usize, 32 | miss as usize];
        let some = self.mean.bin(
            t,
            c,
            &x,
            0,
            [sets[0] << 4, sets[1] << 4, sets[2] << 3],
            sets[1] << 4,
            v != 0,
        );
        let mut out = 0;
        if some {
            let y = [
                spread(21, k | miss << 2),
                spread(
                    22,
                    k | ((1 + l.miss.signum()) as u32 * 3 + (1 + u.miss.signum()) as u32),
                ),
                spread(16, k | part << 2),
                spread(17, k | part << 2 | sd << 6),
                spread(
                    18,
                    k | ((1 + (each[0] - each[1]).signum()) as u32 * 4) | part << 4,
                ),
                spread(19, k | signed(lean) << 2 | part << 8),
                spread(20, k | signed(l.miss) << 2 | signed(u.miss) << 8),
            ];
            let neg = self.sign.bin(
                t,
                c,
                &y.map(|y| y >> 4),
                (y[0] & 15) as usize,
                [128 | kind, 128 | part as usize, 512 | kind],
                128 | part as usize,
                v < 0,
            );
            let size = Self::size(
                &mut self.mean,
                &mut self.mean_deep,
                t,
                c,
                &x,
                sets,
                sets[1],
                false,
                v.unsigned_abs(),
                0,
            ) as i32;
            out = if neg { -size } else { size };
        }
        b[0] = (whole + out).clamp(-32_768, 32_767) as i16;
        now.miss = (i32::from(b[0]) * 16 - best).clamp(-32_767, 32_767);
        self.mean_of
            .learn(kind, &g, lean, i32::from(b[0]) * 16 - guess);
        (cols, rows)
    }

    /// Code a block whose coefficients are in natural order. `kind`: 0 luma,
    /// 1 and 2 the colours.
    pub fn block<C: Coder>(
        &mut self,
        c: &mut C,
        kind: usize,
        q: &Quant,
        a: &Around<'_>,
        b: &mut Coefs,
        now: &mut Left,
    ) {
        let kind = kind.min(2);
        let k = kind as u32;
        let (l, u) = (a.left, a.up);
        let [o1, o2] = a.other;
        let near = 1 + u32::from(l.there) + 2 * u32::from(u.there);
        // --- the interior: how many
        let total = INNER.iter().filter(|&&p| b[usize::from(p)] != 0).count() as u32;
        let of = |o: Option<&[i32; 64]>| {
            o.map_or(0, |o| {
                INNER
                    .iter()
                    .filter(|&&p| o[usize::from(p)].abs() > 8)
                    .count() as i32
            })
        };
        let (c1, c2) = (of(o1), of(o2));
        let f = [
            i32::from(l.inner) * 16,
            i32::from(u.inner) * 16,
            i32::from(a.corner.inner) * 16,
            i32::from(a.right.inner) * 16,
            c1 * 16,
            c2 * 16,
            i32::from(l.edge[0] + l.edge[1] + u.edge[0] + u.edge[1]) * 4,
            64,
        ]
        .map(short);
        let at = kind << 2 | (near as usize - 1);
        let said = self.count_of.say(at, &f);
        let sc = said.clamp(0, 49 * 16) as u32;
        let (sl, su) = (step(u32::from(l.inner)), step(u32::from(u.inner)));
        let x = [
            spread(0, k | (sc / 4) << 2),
            spread(1, k | sl << 2 | su << 7 | near << 12),
            spread(2, k | (sc / 16) << 2 | step(u32::from(a.right.inner)) << 8),
            spread(3, k | step(c1 as u32) << 2 | (sc / 16) << 7),
            spread(4, k | sl << 2 | (sc / 16) << 7),
            spread(5, k | su << 2 | (sc / 16) << 7),
            spread(
                6,
                k | step(c1 as u32) << 2 | step(c2 as u32) << 6 | (sc / 32) << 11,
            ),
        ];
        let total = self
            .count
            .number(&self.t, c, &x, 6, [kind, sc as usize / 64, 0], kind, total)
            .min(49);
        self.count_of.learn(at, &f, said, total as i32 * 16);
        now.inner = total as u8;
        // --- the interior: each
        let mut known = Known {
            row: [[0; 8]; 4],
            col: [[0; 8]; 4],
        };
        // What of the block is said: the writer must not look further either.
        let mut seen = [0i16; 64];
        let mut left = total;
        let mut before = 0u32;
        let mut run = 0u32;
        for (i, &p) in INNER.iter().enumerate() {
            let p = usize::from(p);
            if left == 0 {
                b[p] = 0;
                continue;
            }
            let t = &self.t;
            let rest = 49 - i as u32;
            let (r, col) = (p / 8, p % 8);
            let ask = known.ask(q, l, u, p);
            let g = [
                ask[0],
                ask[1],
                ask[2],
                ask[3],
                i32::from(l.c[p]) * 16,
                i32::from(u.c[p]) * 16,
                o1.map_or(0, |o| o[p]),
                o2.map_or(0, |o| o[p]),
            ]
            .map(short);
            let gp = kind << 6 | p;
            let lean = self.sign_in.say(gp, &g);
            let ring = |o: &Left| {
                (if col > 1 { log(o.c[p - 1]) } else { 0 }
                    + if r > 1 { log(o.c[p - 8]) } else { 0 }
                    + if col < 7 { log(o.c[p + 1]) } else { 0 }
                    + if r < 7 { log(o.c[p + 8]) } else { 0 })
                    >> 1
            };
            let f = [
                log(l.c[p]),
                log(u.c[p]),
                log(a.corner.c[p]),
                log(a.right.c[p]),
                ring(l),
                ring(u),
                if col > 1 { log(seen[p - 1]) } else { 0 },
                if r > 1 { log(seen[p - 8]) } else { 0 },
                if col > 1 && r > 1 {
                    log(seen[p - 9])
                } else {
                    0
                },
                if r > 1 && col < 7 {
                    log(seen[p - 7])
                } else {
                    0
                },
                if col > 1 && r < 7 {
                    log(seen[p + 7])
                } else {
                    0
                },
                if col > 2 { log(seen[p - 2]) } else { 0 },
                if r > 2 { log(seen[p - 16]) } else { 0 },
                (left * 32 / rest) as i32,
                8,
                log32(lean) / 2,
                o1.map_or(0, |o| log32(o[p]) / 2),
                o2.map_or(0, |o| log32(o[p]) / 2),
            ]
            .map(|v| short(v * 16));
            let said = self.size_in.say(gp, &f);
            let sy = fine(said / 2);
            let (ml, mu) = (
                u32::from(l.c[p].unsigned_abs()),
                u32::from(u.c[p].unsigned_abs()),
            );
            let sa = step(
                ((ml + mu) * 13
                    + u32::from(a.corner.c[p].unsigned_abs() + a.right.c[p].unsigned_abs()) * 3)
                    >> 2,
            );
            let so = fine((i32::from(f[6]) + i32::from(f[7]) + i32::from(f[8]) / 2) >> 3);
            let place = k | (i as u32) << 2;
            let lb = if left < 12 { left } else { 10 + step(left) };
            let sg = fine(lean.abs());
            let x = [
                spread(0, place | sy << 8),
                spread(1, place | sa << 8),
                spread(2, place | so << 8 | left.min(3) << 13),
                spread(3, k | sy << 2 | so << 7 | lb << 12),
                spread(4, place | ml.min(7) << 8 | mu.min(7) << 11),
                spread(5, k | lb << 2 | rest << 8 | run.min(3) << 14),
                spread(6, place | sg << 8 | sa.min(7) << 13),
                spread(7, place | step(total) << 8 | step(before) << 12),
                spread(8, k | sy << 2 | sa << 7 | mu.min(3) << 11 | ml.min(3) << 13),
                spread(9, k | sy << 2 | sg << 7 | lb << 12),
            ];
            let v = i32::from(b[p]);
            let set = (k as usize) << 2 | left.min(3) as usize;
            let fix = (k as usize) << 5 | (sy as usize);
            let some = left == rest
                || self
                    .inner
                    .bin(t, c, &x, 0, [set << 4, fix << 4, gp << 3], fix << 4, v != 0);
            if !some {
                b[p] = 0;
                run += 1;
                before = before * 3 / 4;
                self.size_in.learn(gp, &f, said, 0);
                self.sign_in.learn(gp, &g, lean, 0);
                continue;
            }
            let g3 = |v: i16| (1 + v.signum()) as u32;
            let g4 = |o: Option<&[i32; 64]>| {
                o.map_or(3, |o| {
                    if o[p].abs() < 8 {
                        1
                    } else {
                        (1 + o[p].signum()) as u32
                    }
                })
            };
            let y = [
                spread(5, place | g4(o1) << 8 | g4(o2) << 10),
                spread(
                    6,
                    k | o1.map_or(0, |o| signed(o[p])) << 2 | o2.map_or(0, |o| signed(o[p])) << 8,
                ),
                spread(0, place | signed(lean) << 8),
                spread(1, k | signed(lean) << 2 | sy << 8),
                spread(2, k | signed(ask[0]) << 2 | signed(ask[2]) << 8),
                spread(
                    3,
                    place | g3(l.c[p]) << 8 | g3(u.c[p]) << 10 | u32::from(lean < 0) << 12,
                ),
                spread(4, k | signed(ask[1]) << 2 | signed(ask[3]) << 8),
            ];
            let neg = self.sign.bin(
                t,
                c,
                &y,
                sg as usize >> 1,
                [
                    k as usize | 4 | (sg as usize >> 3) << 3,
                    (sg as usize) << 2 | k as usize,
                    gp,
                ],
                (sg as usize) << 2 | k as usize,
                v < 0,
            );
            let agree = neg == (lean < 0);
            let expect = if agree {
                (lean.unsigned_abs() + 8) >> 4
            } else {
                0
            };
            let size = Self::size(
                &mut self.inner,
                &mut self.deep,
                t,
                c,
                &x,
                [set, fix, gp],
                fix,
                agree,
                v.unsigned_abs(),
                expect,
            ) as i32;
            b[p] = if neg { -size } else { size } as i16;
            seen[p] = b[p];
            known.add(p, q.full(p, b[p]));
            self.size_in.learn(gp, &f, said, log(b[p]) * 16);
            self.sign_in.learn(gp, &g, lean, i32::from(b[p]) * 16);
            left -= 1;
            run = 0;
            before = before / 2 + size.unsigned_abs() * 2;
        }
        // --- the first column from the left, the first row from above
        // What the mean would be if the left, or the upper, block went on.
        let goes = |e: &[[i32; 8]; 4], at: usize| e[at][0] + (e[at][0] - e[at + 1][0]) / 2;
        for side in 0..2usize {
            let (from, over) = if side == 0 { (l, u) } else { (u, l) };
            let along = |i: usize| if side == 0 { i * 8 } else { i };
            let have = (1..8).filter(|&i| b[along(i)] != 0).count() as u32;
            let base = k | (side as u32) << 2;
            let of = |o: Option<&[i32; 64]>| {
                o.map_or(0, |o| {
                    (1..8).filter(|&i| o[along(i)].abs() > 8).count() as i32
                })
            };
            let (c1, c2) = (of(o1), of(o2));
            let first = if side == 1 { i32::from(now.edge[0]) } else { 0 };
            let f = [
                i32::from(from.edge[side]) * 16,
                i32::from(over.edge[side]) * 16,
                i32::from(a.corner.edge[side]) * 16,
                i32::from(a.right.edge[side]) * 16,
                c1 * 16,
                c2 * 16,
                total as i32 * 4,
                first * 16 + 16,
            ]
            .map(short);
            let at = 12 + (kind.min(1) << 1 | side);
            let said = self.count_of.say(at, &f);
            let sc = said.clamp(0, 7 * 16) as u32;
            let x = [
                spread(8, base | (sc / 2) << 3),
                spread(
                    9,
                    base | step(total) << 3 | u32::from(from.edge[side]) << 7 | near << 11,
                ),
                spread(10, base | step(total) << 3 | (sc / 8) << 7),
                spread(
                    11,
                    base | (c1 as u32) << 3 | step(total) << 7 | (c2 as u32) << 11,
                ),
                spread(
                    12,
                    base | u32::from(from.edge[side]) << 3
                        | u32::from(over.edge[side]) << 7
                        | (sc / 16) << 11,
                ),
                spread(
                    13,
                    base | (first as u32) << 3 | step(total) << 7 | (sc / 16) << 11,
                ),
                spread(14, base | (first as u32) << 3 | (sc / 4) << 7),
            ];
            let have = self.count.number(
                &self.t,
                c,
                &x,
                3,
                [
                    4 | (base as usize & 3).min(1) << 1 | side,
                    16 | base as usize & 7,
                    0,
                ],
                8 | base as usize & 7,
                have,
            );
            self.count_of.learn(at, &f, said, have as i32 * 16);
            let mut left = have;
            now.edge[side] = left as u8;
            // The mean, guessed from the other side.
            let guess = if l.there && u.there {
                let (e, n) = if side == 0 {
                    (goes(&l.ends, 0), known.row[0][0])
                } else {
                    (goes(&u.ends, 2), known.col[0][0])
                };
                Some(e - n)
            } else {
                None
            };
            let mut line = Known {
                row: known.row,
                col: known.col,
            };
            if let Some(g) = guess {
                if side == 0 {
                    line.col[0][0] += g;
                    line.col[1][0] += g;
                } else {
                    line.row[0][0] += g;
                    line.row[1][0] += g;
                }
            }
            for i in 1..8usize {
                let p = along(i);
                if left == 0 {
                    b[p] = 0;
                    continue;
                }
                let t = &self.t;
                let mut ask = line.ask(q, l, u, p);
                if side == 1 {
                    ask.swap(0, 2);
                    ask.swap(1, 3);
                }
                if guess.is_none() {
                    ask[2] = 0;
                    ask[3] = 0;
                }
                let slope = if i == 1 && side == 1 && a.corner.there && a.right.there {
                    (q.full(0, a.corner.c[0]) - q.full(0, a.right.c[0])) * 73 / 32 / q.q[p]
                } else if i == 1 && side == 0 && a.corner.there {
                    (q.full(0, a.corner.c[0]) - q.full(0, l.c[0])) * 73 / 16 / q.q[p]
                } else {
                    0
                };
                let g = [
                    ask[0],
                    ask[1],
                    ask[2],
                    ask[3],
                    i32::from(from.c[p]) * 16,
                    i32::from(over.c[p]) * 16,
                    slope.clamp(-32_767, 32_767),
                    o1.map_or(0, |o| o[p]),
                    o2.map_or(0, |o| o[p]),
                    i32::from(a.right.c[p]) * 16,
                ]
                .map(short);
                let gp = kind << 4 | side << 3 | i;
                let lean = self.sign_ed.say(gp, &g);
                let f = [
                    log(from.c[p]),
                    log(over.c[p]),
                    log(a.corner.c[p]),
                    log32(lean),
                    log(a.right.c[p]),
                    if i > 1 { log(b[along(i - 1)]) } else { 0 },
                    if i > 2 { log(b[along(i - 2)]) } else { 0 },
                    if side == 1 {
                        log(b[i * 8])
                    } else {
                        log(b[8 + i])
                    },
                    (left * 32 / (8 - i as u32)) as i32,
                    8,
                    o1.map_or(0, |o| log32(o[p]) / 2),
                    o2.map_or(0, |o| log32(o[p]) / 2),
                    (total * 2) as i32,
                    log32(ask[0] - ask[2]),
                ]
                .map(|v| short(v * 16));
                let said = self.size_ed.say(gp, &f);
                let sy = fine(said / 2);
                let sg = fine(lean.abs());
                let place = base | (i as u32) << 3;
                let m = u32::from(from.c[p].unsigned_abs()) * 13
                    + u32::from(over.c[p].unsigned_abs()) * 13
                    + u32::from(a.corner.c[p].unsigned_abs()) * 6;
                let sm = step(m >> 3);
                let last = if i > 1 {
                    step(u32::from(b[along(i - 1)].unsigned_abs()) * 2)
                } else {
                    15
                };
                let x = [
                    spread(30, place | sg << 6 | near << 11),
                    spread(31, place | sy << 6 | left << 11),
                    spread(32, place | sm << 6 | left << 10),
                    spread(33, place | sg << 6 | sy << 11),
                    spread(
                        34,
                        place | fine(ask[0].abs()) << 6 | fine(ask[1].abs()) << 11,
                    ),
                    spread(35, place | last << 6 | sy << 10),
                    spread(36, place | step(total) << 6 | left << 10 | (sg / 4) << 13),
                    spread(37, base | sg << 3 | sy << 8 | left << 13),
                    spread(38, place | fine((lean - ask[0]).abs()) << 6 | sg << 11),
                    spread(39, base | sy << 3 | sm << 8),
                ];
                let v = i32::from(b[p]);
                let set = (k as usize) << 3 | side << 2 | left.min(3) as usize;
                let fix = (base as usize) << 5 | sg as usize;
                let some = left == 8 - i as u32
                    || self
                        .edge
                        .bin(t, c, &x, 0, [set << 4, fix << 4, gp << 3], fix << 4, v != 0);
                if !some {
                    b[p] = 0;
                    self.size_ed.learn(gp, &f, said, 0);
                    self.sign_ed.learn(gp, &g, lean, 0);
                    continue;
                }
                let g3 = |v: i16| (1 + v.signum()) as u32;
                let g4 = |o: Option<&[i32; 64]>| {
                    o.map_or(3, |o| {
                        if o[p].abs() < 8 {
                            1
                        } else {
                            (1 + o[p].signum()) as u32
                        }
                    })
                };
                let y = [
                    spread(13, place | g4(o1) << 6 | g4(o2) << 8),
                    spread(
                        14,
                        base | o1.map_or(0, |o| signed(o[p])) << 3
                            | o2.map_or(0, |o| signed(o[p])) << 9,
                    ),
                    spread(8, place | signed(lean) << 6),
                    spread(9, base | signed(lean) << 3 | sy << 9),
                    spread(10, place | signed(ask[0]) << 6 | signed(ask[2]) << 12),
                    spread(
                        11,
                        place | g3(from.c[p]) << 6 | g3(over.c[p]) << 8 | (signed(lean) / 4) << 10,
                    ),
                    spread(12, place | signed(ask[1]) << 6 | signed(ask[3]) << 12),
                ];
                let neg = self.sign.bin(
                    t,
                    c,
                    &y,
                    sg as usize >> 1,
                    [
                        64 | (base as usize) << 3 | sg as usize >> 2,
                        256 | (sg as usize) << 3 | side << 2 | kind,
                        256 | gp,
                    ],
                    256 | (sg as usize) << 3 | side << 2 | kind,
                    v < 0,
                );
                let agree = neg == (lean < 0);
                let expect = if agree {
                    (lean.unsigned_abs() + 8) >> 4
                } else {
                    0
                };
                let size = Self::size(
                    &mut self.edge,
                    &mut self.deep,
                    t,
                    c,
                    &x,
                    [set, fix, gp],
                    fix,
                    agree,
                    v.unsigned_abs(),
                    expect,
                ) as i32;
                b[p] = if neg { -size } else { size } as i16;
                let full = q.full(p, b[p]);
                known.add(p, full);
                line.add(p, full);
                self.size_ed.learn(gp, &f, said, log(b[p]) * 16);
                self.sign_ed.learn(gp, &g, lean, i32::from(b[p]) * 16);
                left -= 1;
            }
        }
        let (cols, rows) = self.the_mean(c, kind, q, a, b, now, &known, total, near);
        // --- what stays for the next ones
        now.c = *b;
        now.there = true;
        // The mean in 1/8 of a pixel.
        let dc = q.full(0, b[0]);
        for i in 0..8 {
            now.right[0][i] = cols[3][i] + dc;
            now.right[1][i] = cols[2][i] + dc;
            now.below[0][i] = rows[3][i] + dc;
            now.below[1][i] = rows[2][i] + dc;
        }
        let mean = dc * COS[0][0];
        now.ends = [known.row[2], known.row[3], known.col[2], known.col[3]];
        for e in &mut now.ends {
            e[0] += mean;
        }
    }
}

impl Default for Photo {
    fn default() -> Self {
        Self::new()
    }
}

/// To the nearest.
#[inline(always)]
const fn div(a: i32, b: i32) -> i32 {
    (a + b / 2).div_euclid(b)
}

/// The cosines the other way round, for whole vectors: `[u][x]`.
const TURNED: [[i16; 8]; 8] = {
    let mut t = [[0i16; 8]; 8];
    let mut i = 0;
    while i < 64 {
        t[i % 8][i / 8] = COS[i / 8][i % 8] as i16;
        i += 1;
    }
    t
};

/// The first, second, last but one and last column and row of a block's
/// pixels without its mean, in 1/8, from what is known of them.
fn borders(known: &Known, cols: &mut [[i32; 8]; 4], rows: &mut [[i32; 8]; 4]) {
    let line = |v: &[i32; 8]| {
        let mut s = [0i32; 8];
        for (&v, t) in v.iter().zip(&TURNED) {
            let v = i32::from((v >> 12).clamp(-32_768, 32_767) as i16);
            for (s, &t) in s.iter_mut().zip(t) {
                *s += v * i32::from(t);
            }
        }
        s.map(|s| s >> 11)
    };
    for (k, at) in [0usize, 1, 3, 2].into_iter().enumerate() {
        cols[k] = line(&known.row[at]);
        rows[k] = line(&known.col[at]);
    }
}

/// The pixels of a block, in 1/8.
fn pixels(q: &[i32; 64], b: &Coefs) -> [i32; 64] {
    let mut v = [0i32; 64];
    let mut t = [0i32; 64];
    for i in 0..8 {
        for x in 0..8 {
            let mut s = 0i32;
            for j in 0..8 {
                s += (i32::from(b[i * 8 + j]) * q[i * 8 + j]).clamp(-16_383, 16_383) * COS[x][j];
            }
            // No picture comes near; hurt ones must not leave the numbers.
            t[i * 8 + x] = (s >> 10).clamp(-65_536, 65_536);
        }
    }
    for y in 0..8 {
        for x in 0..8 {
            let mut s = 0i32;
            for i in 0..8 {
                s += t[i * 8 + x] * COS[y][i];
            }
            v[y * 8 + x] = s >> 13;
        }
    }
    v
}

/// The coefficients of pixels, in 1/16 of the steps `q`.
fn steps_of(px: &[i32; 64], q: &[i32; 64]) -> [i32; 64] {
    let mut t = [0i32; 64];
    let mut out = [0i32; 64];
    for y in 0..8 {
        for u in 0..8 {
            let mut s = 0i32;
            for x in 0..8 {
                s += (px[y * 8 + x] >> 2) * COS[x][u];
            }
            t[y * 8 + u] = s >> 10;
        }
    }
    for v in 0..8 {
        for u in 0..8 {
            let mut s = 0i64;
            for y in 0..8 {
                s += i64::from(t[y * 8 + u]) * i64::from(COS[y][v]);
            }
            // 1/8 >> 2, 2^3 of the first pass, 2^13 of the second, to 1/16.
            out[v * 8 + u] = ((s >> 10) / i64::from(q[v * 8 + u])).clamp(-32_767, 32_767) as i32;
        }
    }
    out
}

/// A stretch of one component: blocks across and down, its quantiser, and
/// its blocks in zigzag order.
struct Stretch {
    across: usize,
    down: usize,
    q: [i32; 64],
    blocks: Vec<Coefs>,
}

/// Code a band of a photograph, component after component.
fn band<C: Coder>(c: &mut C, planes: &mut [Stretch]) {
    band_with(&mut experienced(), c, planes);
}

/// What every photo eye has seen before the photograph it is asked for: a cup
/// of coffee and a cat. Their bytes belong to the format; a test holds their
/// digests.
///
/// Convenience: `crates/bud-mix/tests/eyes.rs` holds its digest.
pub const ALBUM: [&[u8]; 2] = [
    include_bytes!("../album/kahve.jpg"),
    include_bytes!("../album/kedi.jpg"),
];
/// How far what the album taught is trusted: for so many questions.
const TRUSTED: u32 = 16;

/// A model that has seen the album. It looks once in the life of a program,
/// for a fifth of a second.
fn experienced() -> Photo {
    static SEEN: OnceLock<Photo> = OnceLock::new();
    SEEN.get_or_init(|| {
        let mut m = Photo::new();
        for picture in ALBUM.iter().filter_map(|p| Taking::new(p)) {
            let job = picture.job(0);
            if let Some((mut planes, rest)) = shape(&job) {
                if numbers(rest, &mut planes).is_some() {
                    band_with(&mut m, &mut Nobody, &mut planes);
                }
            }
        }
        m.tire(TRUSTED);
        m
    })
    .clone()
}

/// Writes nothing down.
struct Nobody;

impl Coder for Nobody {
    #[inline(always)]
    fn code(&mut self, _: u32, bit: bool) -> bool {
        bit
    }
}

fn band_with<C: Coder>(m: &mut Photo, c: &mut C, planes: &mut [Stretch]) {
    let mut done: Vec<(usize, usize, [i32; 64], Vec<Coefs>)> = Vec::new();
    let nothing = Left::NONE;
    let last = planes.len();
    for (kind, plane) in planes.iter_mut().enumerate() {
        let (across, down) = (plane.across, plane.down);
        let quant = Quant::new(plane.q);
        let mut above = vec![Left::NONE; across];
        let mut row = vec![Left::NONE; across];
        let mut kept: Vec<Coefs> = Vec::with_capacity(if kind + 1 < last {
            plane.blocks.len()
        } else {
            0
        });
        for y in 0..down {
            for x in 0..across {
                let mut b = natural(&plane.blocks[y * across + x]);
                let mut now = std::mem::replace(&mut row[x], Left::NONE);
                let mut others = [[0i32; 64]; 2];
                let mut there = [false; 2];
                for (n, (w, h, oq, d)) in done.iter().rev().take(2).enumerate() {
                    there[n] = beside(
                        &quant,
                        (*w, *h, oq, d),
                        (across, down),
                        (x, y),
                        &mut others[n],
                    );
                }
                let around = Around {
                    left: if x > 0 { &row[x - 1] } else { &nothing },
                    up: &above[x],
                    corner: if x > 0 { &above[x - 1] } else { &nothing },
                    right: if x + 1 < across {
                        &above[x + 1]
                    } else {
                        &nothing
                    },
                    other: [
                        there[0].then_some(&others[0]),
                        there[1].then_some(&others[1]),
                    ],
                };
                m.block(c, kind, &quant, &around, &mut b, &mut now);
                if kind + 1 < last {
                    kept.push(b);
                }
                plane.blocks[y * across + x] = zigzag(&b);
                row[x] = now;
            }
            std::mem::swap(&mut above, &mut row);
            if c.dry() {
                return;
            }
        }
        done.push((across, down, quant.q, kept));
    }
}

/// The same place of a component coded before, in 1/16 of this one's steps;
/// where that one is finer, its pixels are brought together first.
fn beside(
    quant: &Quant,
    (w, h, oq, d): (usize, usize, &[i32; 64], &[Coefs]),
    (across, down): (usize, usize),
    (x, y): (usize, usize),
    out: &mut [i32; 64],
) -> bool {
    if w == across && h == down {
        let Some(b) = d.get(y * across + x) else {
            return false;
        };
        for p in 0..64 {
            out[p] = ((i32::from(b[p]) * oq[p]).clamp(-16_383, 16_383) * 16 / quant.q[p])
                .clamp(-32_767, 32_767);
        }
        return true;
    }
    if across == 0
        || down == 0
        || w % across != 0
        || h % down != 0
        || w / across > 2
        || h / down > 2
    {
        return false;
    }
    let (sx, sy) = (w / across, h / down);
    let mut px = [0i32; 64];
    for j in 0..sy {
        for i in 0..sx {
            let Some(b) = d.get((y * sy + j) * w + x * sx + i) else {
                return false;
            };
            let v = pixels(oq, b);
            for yy in 0..8 {
                for xx in 0..8 {
                    px[(j * 8 + yy) / sy * 8 + (i * 8 + xx) / sx] += v[yy * 8 + xx];
                }
            }
        }
    }
    let n = (sx * sy) as i32;
    px.iter_mut().for_each(|v| *v /= n);
    *out = steps_of(&px, &quant.q);
    true
}

/// What a payload of this kind begins with, before how many bands it has.
const START: [u8; 2] = [5, 5];
/// So much of a photograph goes in one band: bands are read beside each other.
const BAND: usize = 1 << 20;
const MOST_BANDS: usize = 64;

/// The rows of whole macroblocks band `k` of `count` holds.
const fn rows_of(rows: usize, count: usize, k: usize) -> std::ops::Range<usize> {
    rows * k / count..rows * (k + 1) / count
}

/// Rows of whole macroblocks of a photograph; nothing where its planes do not
/// lie on them.
fn rows(planes: &[Plane]) -> Option<usize> {
    let rows = planes.first().map(|p| p.down / p.each.max(1))?;
    let sound =
        |p: &Plane| p.each > 0 && p.down == rows * p.each && p.blocks.len() == p.across * p.down;
    (rows > 0 && planes.iter().all(sound)).then_some(rows)
}

/// The blocks of band `k` of `count` of every component.
fn stretches(planes: &[Plane], count: usize, k: usize) -> Option<Vec<Stretch>> {
    let r = rows_of(rows(planes)?, count, k);
    let one = |p: &Plane| {
        let row = p.each * p.across;
        Stretch {
            across: p.across,
            down: r.len() * p.each,
            q: p.quant,
            blocks: p.blocks[r.start * row..r.end * row].to_vec(),
        }
    };
    Some(planes.iter().map(one).collect())
}

/// A photograph taken apart. Its bands are written beside each other, each by
/// whoever is free.
pub struct Taking {
    file: Photograph,
    planes: Vec<Plane>,
    count: usize,
}

impl Taking {
    /// Take a photograph apart; nothing for what is no JPEG or none that can
    /// be given back bit for bit.
    #[must_use]
    pub fn new(content: &[u8]) -> Option<Self> {
        let mut file = Photograph::open(content).ok()?;
        let planes = file.take().ok()?;
        let count = ((content.len() + BAND / 2) / BAND).clamp(1, MOST_BANDS.min(rows(&planes)?));
        Some(Self {
            file,
            planes,
            count,
        })
    }

    /// How many bands there are.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// All it takes to write band `k`, for [`write_band`] here or elsewhere.
    #[must_use]
    pub fn job(&self, k: usize) -> Vec<u8> {
        stretches(&self.planes, self.count, k).map_or_else(Vec::new, |b| job(&b, true, &[]))
    }

    /// The payload of the written bands.
    #[must_use]
    pub fn finish(self, bands: &[Vec<u8>]) -> Option<Vec<u8>> {
        if bands.len() != self.count {
            return None;
        }
        let mut coded = vec![self.count as u8];
        for s in bands {
            coded.extend_from_slice(&u32::try_from(s.len()).ok()?.to_le_bytes());
        }
        for s in bands {
            coded.extend_from_slice(s);
        }
        self.file.pack(&START, &coded).ok()
    }
}

/// A photograph shorter, or nothing for what is no JPEG or none that can be
/// given back bit for bit.
#[must_use]
pub fn encode(content: &[u8], threads: usize) -> Option<Vec<u8>> {
    let t = Taking::new(content)?;
    let bands = wide(t.count(), threads, |k| write_band(&t.job(k)));
    t.finish(&bands.into_iter().collect::<Option<Vec<_>>>()?)
}

/// Whether a payload is one of [`encode`].
#[must_use]
pub fn is(payload: &[u8]) -> bool {
    payload.starts_with(&START)
}

/// What a band's work takes: its shape, and its blocks or what codes them.
fn job(band: &[Stretch], blocks: bool, stream: &[u8]) -> Vec<u8> {
    let mut out = vec![band.len() as u8];
    for s in band {
        for n in [s.across as u32, s.down as u32] {
            out.extend_from_slice(&n.to_le_bytes());
        }
        s.q.iter()
            .for_each(|q| out.extend_from_slice(&(*q as u16).to_le_bytes()));
    }
    if blocks {
        out.reserve(band.iter().map(|s| s.blocks.len() * 128).sum());
        for v in band.iter().flat_map(|s| s.blocks.iter().flatten()) {
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
    out.extend_from_slice(stream);
    out
}

/// The shape of a band's work, and what stands behind it.
fn shape(b: &[u8]) -> Option<(Vec<Stretch>, &[u8])> {
    let (&n, mut b) = b.split_first()?;
    let mut out = Vec::new();
    let mut all = 0usize;
    for _ in 0..n {
        let (head, rest) = b.split_at_checked(8 + 128)?;
        b = rest;
        let word = |at: usize| {
            u32::from_le_bytes([head[at], head[at + 1], head[at + 2], head[at + 3]]) as usize
        };
        let (across, down) = (word(0), word(4));
        let blocks = across.checked_mul(down)?;
        all = all.checked_add(blocks).filter(|n| *n <= 1 << 21)?;
        let mut q = [0i32; 64];
        for (q, b) in q.iter_mut().zip(head[8..].as_chunks::<2>().0) {
            *q = i32::from(u16::from_le_bytes(*b));
        }
        out.push(Stretch {
            across,
            down,
            q,
            blocks: vec![[0; 64]; blocks],
        });
    }
    Some((out, b))
}

fn numbers(b: &[u8], bands: &mut [Stretch]) -> Option<()> {
    let mut all = b.as_chunks::<2>().0.iter();
    for v in bands.iter_mut().flat_map(|s| s.blocks.iter_mut().flatten()) {
        *v = i16::from_le_bytes(*all.next()?);
    }
    all.next().is_none().then_some(())
}

/// Write a band: what [`Taking::job`] gave comes back as what codes it.
#[must_use]
pub fn write_band(job: &[u8]) -> Option<Vec<u8>> {
    let (mut b, rest) = shape(job)?;
    numbers(rest, &mut b)?;
    let mut w = Writer::new();
    band(&mut w, &mut b);
    Some(w.finish())
}

/// Read a band: what [`Developing::job`] gave comes back as its blocks.
#[must_use]
pub fn read_band(job: &[u8]) -> Option<Vec<u8>> {
    let (mut b, stream) = shape(job)?;
    let mut r = Reader::new(stream);
    band(&mut r, &mut b);
    if r.dry() {
        return None;
    }
    let mut out = Vec::with_capacity(b.iter().map(|s| s.blocks.len() * 128).sum());
    for v in b.iter().flat_map(|s| s.blocks.iter().flatten()) {
        out.extend_from_slice(&v.to_le_bytes());
    }
    Some(out)
}

/// A photograph on its way back: its bands are read beside each other.
pub struct Developing {
    file: Photograph,
    planes: Vec<Plane>,
    want: usize,
    bands: Vec<Vec<u8>>,
}

impl Developing {
    /// Read the head of a payload of a photograph of `want` bytes.
    #[must_use]
    pub fn new(payload: &[u8], want: usize) -> Option<Self> {
        let (mut file, coded) = Photograph::unpack(payload.strip_prefix(&START)?, want).ok()?;
        let planes = file.take().ok()?;
        // No JPEG has a block in less than two bits.
        let blocks: usize = planes.iter().map(|p| p.blocks.len()).sum();
        if blocks > want.saturating_mul(8).saturating_add(4_096) {
            return None;
        }
        let (&count, rest) = coded.split_first()?;
        let count = usize::from(count);
        if count == 0 || count > MOST_BANDS.min(rows(&planes)?) {
            return None;
        }
        let (lens, mut rest) = rest.split_at_checked(4 * count)?;
        let mut bands = Vec::with_capacity(count);
        for len in lens.as_chunks::<4>().0 {
            let (now, after) = rest.split_at_checked(u32::from_le_bytes(*len) as usize)?;
            rest = after;
            bands.push(now.to_vec());
        }
        rest.is_empty().then_some(Self {
            file,
            planes,
            want,
            bands,
        })
    }

    /// How many bands there are.
    #[must_use]
    pub fn count(&self) -> usize {
        self.bands.len()
    }

    /// All it takes to read band `k`, for [`read_band`] here or elsewhere.
    #[must_use]
    pub fn job(&self, k: usize) -> Vec<u8> {
        let band = stretches(&self.planes, self.count(), k).unwrap_or_default();
        job(&band, false, self.bands.get(k).map_or(&[], Vec::as_slice))
    }

    /// The photograph of the read bands.
    #[must_use]
    pub fn finish(mut self, bands: &[Vec<u8>]) -> Option<Vec<u8>> {
        if bands.len() != self.bands.len() {
            return None;
        }
        let count = bands.len();
        let all = rows(&self.planes)?;
        for (k, b) in bands.iter().enumerate() {
            let r = rows_of(all, count, k);
            let mut b = b.as_slice();
            for p in &mut self.planes {
                let row = p.each * p.across;
                let to = &mut p.blocks[r.start * row..r.end * row];
                let (now, rest) = b.split_at_checked(to.len() * 128)?;
                b = rest;
                for (v, n) in to.iter_mut().flatten().zip(now.as_chunks::<2>().0) {
                    *v = i16::from_le_bytes(*n);
                }
            }
        }
        self.file.put(self.planes);
        self.file.close(self.want).ok()
    }
}

/// The photograph of `want` bytes again.
#[must_use]
pub fn decode(payload: &[u8], want: usize, threads: usize) -> Option<Vec<u8>> {
    let d = Developing::new(payload, want)?;
    let bands = wide(d.count(), threads, |k| read_band(&d.job(k)));
    d.finish(&bands.into_iter().collect::<Option<Vec<_>>>()?)
}

fn natural(z: &Coefs) -> Coefs {
    let mut n = [0; 64];
    for (i, &p) in ZIGZAG.iter().enumerate() {
        n[usize::from(p)] = z[i];
    }
    n
}
fn zigzag(n: &Coefs) -> Coefs {
    let mut z = [0; 64];
    for (i, &p) in ZIGZAG.iter().enumerate() {
        z[i] = n[usize::from(p)];
    }
    z
}
