//! Bins coded with what many contexts say of them, weighed together.
//!
//! Every context keeps the chance of a one it has seen and how often it was
//! asked. Their log-odds are weighed by how well each has done, summed, and
//! corrected once more by what came of such sums before. All of it is whole
//! numbers: every device computes the same.

/// Gives or takes bins.
pub trait Coder {
    /// The next bin is one with probability `p` in 1/65536.
    fn code(&mut self, p: u32, bit: bool) -> bool;
    /// Whole bytes given or taken so far.
    fn spent(&self) -> usize {
        0
    }
    /// Whether more was taken than there is: what follows means nothing, and
    /// nobody waits for it.
    fn dry(&self) -> bool {
        false
    }
}

/// The largest log-odds, in 1/256.
const DMAX: i32 = 2815;

/// Tables every model shares.
#[derive(Clone)]
pub struct Curves {
    /// Log-odds of a chance in 1/4096.
    odds: Box<[i16; 4096]>,
    /// The chance, in 1/65536, of log-odds in 1/256 from -[`HALF`].
    chance: Box<[u16; 8192]>,
    /// How far a context moves that was asked so often, in 1/65536.
    pace: [u32; 1024],
    /// How much a context that was asked so often is trusted, in 1/256.
    trust: [i32; 32],
}

const HALF: i32 = 4096;

/// 65536 / (1 + e^(-(j - 24) / 2)).
const CURVE: [i32; 49] = [
    1, 1, 1, 2, 3, 5, 8, 13, 22, 36, 60, 98, 162, 267, 439, 720, 1179, 1921, 3108, 4971, 7812,
    11955, 17625, 24743, 32768, 40793, 47911, 53581, 57724, 60565, 62428, 63615, 64357, 64816,
    65097, 65269, 65374, 65438, 65476, 65500, 65514, 65523, 65528, 65531, 65533, 65534, 65535,
    65535, 65535,
];

fn heap<T: Clone, const N: usize>(v: T) -> Box<[T; N]> {
    match vec![v; N].into_boxed_slice().try_into() {
        Ok(b) => b,
        Err(_) => unreachable!(),
    }
}

impl Curves {
    pub fn new() -> Self {
        let mut chance = heap(0u16);
        for (i, v) in chance.iter_mut().enumerate() {
            let q = (i as i32 - HALF).clamp(-3071, 3071) + 3072;
            let (lo, w) = ((q >> 7) as usize, q & 127);
            let p = (CURVE[lo] * (128 - w) + CURVE[lo + 1] * w + 64) >> 7;
            *v = p.clamp(16, 65_520) as u16;
        }
        let mut odds = heap(0i16);
        for (i, v) in odds.iter_mut().enumerate() {
            let p = i as u32 * 16 + 8;
            let at = chance.partition_point(|&c| u32::from(c) < p) as i32 - HALF;
            *v = at.clamp(-DMAX, DMAX) as i16;
        }
        let mut pace = [0u32; 1024];
        for (n, v) in pace.iter_mut().enumerate() {
            *v = (65_536.0 / (n as f64 + 1.6)) as u32;
        }
        let mut trust = [0i32; 32];
        for (n, v) in trust.iter_mut().enumerate() {
            *v = (256 * n as i32 + 128) / (n as i32 + 2);
        }
        Self {
            odds,
            chance,
            pace,
            trust,
        }
    }
    /// The log-odds, in 1/256, of a chance in 1/65536.
    #[inline(always)]
    #[must_use]
    pub fn odds(&self, p: u16) -> i16 {
        self.odds[usize::from(p >> 4)]
    }
    /// The chance, in 1/65536, of log-odds in 1/256.
    #[inline(always)]
    #[must_use]
    pub fn squash(&self, d: i32) -> i32 {
        i32::from(self.chance[(d.clamp(-DMAX, DMAX) + HALF) as usize & 8191])
    }
}

impl Default for Curves {
    fn default() -> Self {
        Self::new()
    }
}

/// Sixteen questions a context keeps together, so that asking one brings the
/// others along.
#[derive(Clone, Copy)]
#[repr(align(64))]
struct Line([u32; 16]);

/// Weights of 2 `N` things padded to whole vectors; 2^14 is one.
type Weights<const W: usize> = [i16; W];

/// `N` tables of contexts and the weights between them; `W` is `2 N` made up
/// to a multiple of eight.
#[derive(Clone)]
pub struct Set<const N: usize, const W: usize, const L: usize> {
    /// Chance in the upper 22 bits, times asked in the lower 10.
    lines: Box<[Line; L]>,
    weights: [Vec<Weights<W>>; 3],
    fix: Vec<[u16; 24]>,
    limit: u32,
    rate: i32,
}

/// The two inputs of a slot: its log-odds and how far it is from even, both
/// as far as it is trusted.
#[inline(always)]
fn inputs(t: &Curves, s: u32) -> (i16, i16) {
    let trust = t.trust[(s & 1023).min(31) as usize];
    let odds = (i32::from(t.odds[(s >> 20) as usize]) * trust) >> 8;
    let lean = (((s >> 16) as i32 - 32_768) * trust) >> 13;
    (odds as i16, lean as i16)
}

impl<const N: usize, const W: usize, const L: usize> Set<N, W, L> {
    /// `L` lines (a power of two), `sets` sets of weights of each kind and
    /// `fixes` rows of corrections.
    pub fn new(sets: [usize; 3], fixes: usize, limit: u32, rate: i32) -> Self {
        let mut row = [0u16; 24];
        let c = Curves::new();
        for (j, v) in row.iter_mut().enumerate() {
            *v = c.squash((j as i32 - 12) * 256) as u16;
        }
        let mut first = [0i16; W];
        for (i, v) in first.iter_mut().enumerate() {
            *v = if i < N {
                ((16_384 * 5 / 4) / N) as i16
            } else {
                0
            };
        }
        Self {
            lines: heap(Line([1 << 31; 16])),
            weights: sets.map(|n| vec![first; n.next_power_of_two()]),
            fix: vec![row; fixes.next_power_of_two()],
            limit: limit.min(1022),
            rate,
        }
    }

    /// No context stands for more than `cap` questions.
    pub fn tire(&mut self, cap: u32) {
        for l in self.lines.iter_mut() {
            for s in &mut l.0 {
                *s = *s & !1023 | (*s & 1023).min(cap);
            }
        }
    }

    /// Code one bin: question `node` of the lines `at`, with the weights
    /// `sets` and the row of corrections `fix`.
    #[inline(always)]
    pub fn bin<C: Coder>(
        &mut self,
        t: &Curves,
        c: &mut C,
        at: &[u32; N],
        node: usize,
        sets: [usize; 3],
        fix: usize,
        bit: bool,
    ) -> bool {
        self.told(t, c, at, node, sets, fix, [0; 2], bit)
    }

    /// The same, where somebody else has something to say of it: two more
    /// things to weigh, for which `W` must leave room.
    #[inline(always)]
    pub fn told<C: Coder>(
        &mut self,
        t: &Curves,
        c: &mut C,
        at: &[u32; N],
        node: usize,
        sets: [usize; 3],
        fix: usize,
        more: [i16; 2],
        bit: bool,
    ) -> bool {
        let node = node & 15;
        let mut x = [0i16; W];
        if W >= 2 * N + 2 {
            x[2 * N..2 * N + 2].copy_from_slice(&more);
        }
        for i in 0..N {
            let s = self.lines[at[i] as usize & (L - 1)].0[node];
            (x[i], x[N + i]) = inputs(t, s);
        }
        let [w1, w2, w3] = &mut self.weights;
        let (n1, n2, n3) = (w1.len() - 1, w2.len() - 1, w3.len() - 1);
        let (w1, w2, w3) = (
            &mut w1[sets[0] & n1],
            &mut w2[sets[1] & n2],
            &mut w3[sets[2] & n3],
        );
        let (d1, d2, d3) = (dot(w1, &x), dot(w2, &x), dot(w3, &x));
        let (p1, p2, p3) = (t.squash(d1), t.squash(d2), t.squash(d3));
        let d = ((d1 + d2 + d3) * 21_845) >> 16;
        let p = t.squash(d);
        let rows = self.fix.len() - 1;
        let row = &mut self.fix[fix & rows];
        let q = d + 12 * 256;
        let (lo, part) = ((q >> 8) as usize, q & 255);
        let r = (i32::from(row[lo]) * (256 - part) + i32::from(row[lo + 1]) * part) >> 8;
        let f = ((p + r) >> 1).clamp(24, 65_512);
        let y = c.code(f as u32, bit);
        let aim = if y { 65_535 } else { 0 };
        learn(w1, &x, ((aim - p1) * self.rate) >> 14);
        learn(w2, &x, ((aim - p2) * self.rate) >> 14);
        learn(w3, &x, ((aim - p3) * self.rate) >> 14);
        let near = lo + usize::from(part >= 128);
        let v = i32::from(row[near]);
        row[near] = (v + ((aim - v) >> 6)) as u16;
        let to = if y { (1i64 << 22) - 1 } else { 0 };
        for a in at {
            let s = &mut self.lines[*a as usize & (L - 1)].0[node];
            let n = *s & 1023;
            let p = i64::from(*s >> 10);
            let p = p + (((to - p) * i64::from(t.pace[n as usize])) >> 16);
            *s = (p as u32) << 10 | (n + u32::from(n < self.limit));
        }
        y
    }

    /// The bits of `v` below `1 << bits`, the highest first, at most four of
    /// them in a line.
    #[inline(always)]
    pub fn number<C: Coder>(
        &mut self,
        t: &Curves,
        c: &mut C,
        at: &[u32; N],
        bits: u32,
        sets: [usize; 3],
        fix: usize,
        v: u32,
    ) -> u32 {
        let mut at = *at;
        let mut out = 1u32;
        let mut node = 1usize;
        for i in (0..bits).rev() {
            let one = self.bin(
                t,
                c,
                &at,
                node,
                [
                    sets[0] << 3 | i as usize,
                    sets[1] << 3 | i as usize,
                    sets[2] << 3 | i as usize,
                ],
                fix << 6 | out as usize & 63,
                v >> i & 1 == 1,
            );
            out = out << 1 | u32::from(one);
            node = node << 1 | usize::from(one);
            if node > 15 {
                for a in &mut at {
                    *a = a.wrapping_add(out.wrapping_mul(0x9E3D_79B1));
                }
                node = 1;
            }
        }
        out - (1 << bits)
    }
}

/// The sum of the products, modulo 2^32.
#[cfg(target_arch = "wasm32")]
#[inline(always)]
#[must_use]
pub fn sum<const W: usize>(w: &[i16; W], x: &[i16; W]) -> i32 {
    use std::arch::wasm32::{
        i16x8, i32x4_add, i32x4_dot_i16x8, i32x4_extract_lane, i32x4_splat, v128,
    };
    let eight = |a: &[i16; 8]| -> v128 { i16x8(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]) };
    let mut s = i32x4_splat(0);
    for (w, x) in w.as_chunks::<8>().0.iter().zip(x.as_chunks::<8>().0) {
        s = i32x4_add(s, i32x4_dot_i16x8(eight(w), eight(x)));
    }
    i32x4_extract_lane::<0>(s)
        .wrapping_add(i32x4_extract_lane::<1>(s))
        .wrapping_add(i32x4_extract_lane::<2>(s))
        .wrapping_add(i32x4_extract_lane::<3>(s))
}

/// The sum of the products, modulo 2^32. The compiler makes vectors of the
/// plain loop, and of no other.
#[cfg(not(target_arch = "wasm32"))]
#[inline(always)]
#[must_use]
pub fn sum<const W: usize>(w: &[i16; W], x: &[i16; W]) -> i32 {
    let mut s = 0i32;
    for i in 0..W {
        s = s.wrapping_add(i32::from(w[i]) * i32::from(x[i]));
    }
    s
}

/// What the inputs come to under the weights, in 1/256.
#[inline(always)]
fn dot<const W: usize>(w: &Weights<W>, x: &[i16; W]) -> i32 {
    (sum(w, x) >> 14).clamp(-DMAX, DMAX)
}

#[inline(always)]
fn learn<const W: usize>(w: &mut Weights<W>, x: &[i16; W], e: i32) {
    let e = i32::from((e * 32).clamp(-32_767, 32_767) as i16);
    for i in 0..W {
        // To the nearest of 2^-16, in steps a vector unit has.
        let step = ((i32::from(x[i]) * e) >> 16) as i16;
        w[i] = w[i].saturating_add((step + 1) >> 1);
    }
}

/// Learns while it goes how much each of `N` things says of a value; a weight
/// of 2^12 is one, four more bits stand behind it.
#[derive(Clone)]
pub struct Guess<const N: usize> {
    w: Vec<[i32; N]>,
    rate: i32,
}

impl<const N: usize> Guess<N> {
    pub fn new(places: usize, first: [i32; N], rate: i32) -> Self {
        Self {
            w: vec![first; places],
            rate,
        }
    }
    /// What `x` (each within 12 bits) say, in their own unit.
    #[inline(always)]
    pub fn say(&self, at: usize, x: &[i16; N]) -> i32 {
        let w = &self.w[at];
        let mut s = 0i32;
        for i in 0..N {
            s += i32::from((w[i] >> 4) as i16) * i32::from(x[i]);
        }
        s >> 12
    }
    /// It was `v`.
    #[inline(always)]
    pub fn learn(&mut self, at: usize, x: &[i16; N], said: i32, v: i32) {
        let mut power = 256i32;
        for &x in x {
            power += i32::from(x) * i32::from(x);
        }
        let e = ((i64::from(v - said) * i64::from(self.rate) * 256) / i64::from(power))
            .clamp(-32_767, 32_767) as i16;
        for (w, &x) in self.w[at].iter_mut().zip(x) {
            *w = (*w + ((i32::from(e) * i32::from(x)) >> 8)).clamp(-(1 << 18), (1 << 18) - 1);
        }
    }
}

/// Spread a context over a table of tables.
#[inline(always)]
pub const fn spread(table: u32, a: u32) -> u32 {
    let h = (a.wrapping_add(table.wrapping_mul(0x9E37_79B1))).wrapping_mul(0x85EB_CA6B);
    (h ^ (h >> 15)).wrapping_mul(0x2C1B_3C6D) >> 4
}

// --- the coder ---------------------------------------------------------------

/// Writes bins.
pub struct Writer {
    x1: u32,
    x2: u32,
    pub bytes: Vec<u8>,
}

#[inline(always)]
fn split(x1: u32, x2: u32, p: u32) -> u32 {
    x1 + ((u64::from(x2 - x1) * u64::from(p)) >> 16) as u32
}

impl Writer {
    pub fn new() -> Self {
        Self {
            x1: 0,
            x2: u32::MAX,
            bytes: Vec::new(),
        }
    }
    /// End with the shortest tail that a reader, who reads zeros past the
    /// end, still places between the two bounds.
    pub fn finish(mut self) -> Vec<u8> {
        for k in 0..=4u32 {
            let unit = 1u64 << (32 - 8 * k);
            let v = (u64::from(self.x1) + unit - 1) & !(unit - 1);
            if v <= u64::from(self.x2) {
                let tail = (0..k).map(|q| (v >> (24 - 8 * q)) as u8);
                self.bytes.extend(tail);
                break;
            }
        }
        self.bytes
    }
}

impl Default for Writer {
    fn default() -> Self {
        Self::new()
    }
}

impl Coder for Writer {
    fn spent(&self) -> usize {
        self.bytes.len()
    }
    #[inline(always)]
    fn code(&mut self, p: u32, bit: bool) -> bool {
        let mid = split(self.x1, self.x2, p);
        if bit {
            self.x2 = mid;
        } else {
            self.x1 = mid + 1;
        }
        while (self.x1 ^ self.x2) >> 24 == 0 {
            self.bytes.push((self.x2 >> 24) as u8);
            self.x1 <<= 8;
            self.x2 = self.x2 << 8 | 255;
        }
        bit
    }
}

/// Reads bins; past the end stand zeros.
pub struct Reader<'a> {
    x1: u32,
    x2: u32,
    x: u32,
    pub at: usize,
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        let mut r = Self {
            x1: 0,
            x2: u32::MAX,
            x: 0,
            at: 0,
            bytes,
        };
        for _ in 0..4 {
            r.x = r.x << 8 | r.next();
        }
        r
    }
    #[inline(always)]
    fn next(&mut self) -> u32 {
        let b = self.bytes.get(self.at).map_or(0, |&b| u32::from(b));
        self.at += 1;
        b
    }
}

impl Coder for Reader<'_> {
    fn spent(&self) -> usize {
        self.at - 4
    }
    fn dry(&self) -> bool {
        self.at > self.bytes.len() + 8
    }
    #[inline(always)]
    fn code(&mut self, p: u32, _: bool) -> bool {
        let mid = split(self.x1, self.x2, p);
        let y = self.x <= mid;
        if y {
            self.x2 = mid;
        } else {
            self.x1 = mid + 1;
        }
        while (self.x1 ^ self.x2) >> 24 == 0 {
            self.x1 <<= 8;
            self.x2 = self.x2 << 8 | 255;
            self.x = self.x << 8 | self.next();
        }
        y
    }
}
