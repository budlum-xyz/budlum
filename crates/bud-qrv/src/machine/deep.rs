//! Everything weighed: a reader of texts and tables that are written once.
//! It asks many contexts about every bit instead of a few, hears of each what
//! its history has meant so far, and lets several weighings of the answers
//! vote.

use std::sync::OnceLock;

use bud_mix::mix::{sum, Curves};

use super::{
    bits_of, histories, learn, mix, room, span, Coder, Geometry, Haste, Known, Lines, Machine,
    MachineError, Setup, Tail, DEEP, DIGIT, KIND, LETTER,
};

/// What every deep reader has read before it reads anything, so that the
/// machine knows what the text under a token need not say: a few languages,
/// papers, data, pages and code, written for this. Its bytes belong to the
/// format; a test holds their digest.
const BOOK: [&str; 9] = [
    include_str!("../../reading/10_languages.txt"),
    include_str!("../../reading/20_english.txt"),
    include_str!("../../reading/21_english.txt"),
    include_str!("../../reading/30_turkish.txt"),
    include_str!("../../reading/31_turkish.txt"),
    include_str!("../../reading/40_document.txt"),
    include_str!("../../reading/50_data.txt"),
    include_str!("../../reading/60_page.txt"),
    include_str!("../../reading/70_code.txt"),
];

/// A deep reader that has read the book and the near bytes. The book is read
/// once in the life of a program, in a fifth of a second.
pub(super) fn start(setup: Setup<'_>) -> Result<Machine<DEEP>, MachineError> {
    static READ: OnceLock<Box<Machine<DEEP>>> = OnceLock::new();
    let sep = match setup.geometry {
        Geometry::Text => 0,
        Geometry::Table { sep } => u32::from(sep),
        _ => return Err(MachineError::Deep),
    };
    let read = if let Some(m) = READ.get() {
        m
    } else {
        let mut m = Machine::new(Geometry::Text, Haste::Deep, 1 << 17, 1)?;
        for b in BOOK.iter().flat_map(|page| page.bytes()) {
            m.byte_deep(u32::from(b), &mut Known);
        }
        READ.get_or_init(|| Box::new(m))
    };
    let mut m = Machine::clone(read);
    m.geometry = setup.geometry;
    m.lines.sep = sep;
    for &b in setup.split()?.0 {
        m.byte_deep(u32::from(b), &mut Known);
    }
    Ok(m)
}

/// Contexts asked, and what they and the repeats say together.
pub(super) const ASKED: usize = 21;
const SAID: usize = 2 * ASKED + 6;
/// Lines of four rows: 32 MiB.
const LINES: usize = 1 << 19;
/// Ways to weigh what was said.
const WAYS: usize = 4;
/// Views of a history: the nodes of both halves of a byte.
const VIEWS: usize = 32;

/// Four rows of sixteen bytes, one line of the processor's memory: a check
/// and the histories of the fifteen nodes of half a byte.
#[derive(Clone, Copy)]
#[repr(align(64))]
struct Line([[u8; 16]; 4]);

type Weights = [i16; SAID];

/// Chances after every history.
type Meaning = [u16; 256];

#[derive(Clone)]
pub(super) struct Deep {
    curves: Curves,
    /// Log-odds in 1/128 of the upper twelve bits of a chance.
    odds: Box<[i16; 4096]>,
    lines: Vec<Line>,
    /// The chance of a one after every history, by context.
    maps: Box<[Meaning; ASKED]>,
    /// The same, by the half and the node too.
    finer: Box<[Meaning; ASKED * VIEWS]>,
    /// The chance that a repeat is right, by its length and its past.
    ties: Box<[u16; 2048]>,
    /// The chance of a one by the byte before and the byte so far.
    plain: Box<[u16; 65_536]>,
    ways: [Vec<Weights>; WAYS],
    last: Box<[[i32; WAYS]; 256]>,
    fix: [Box<[[u16; 32]; 65_536]>; 2],
    context: [u32; ASKED],
}

/// What the inputs come to under the weights, in 1/256. No input is above
/// 2^10 and no weight above 2^15: 56 of them fit.
#[inline(always)]
fn dot(w: &Weights, x: &Weights) -> i32 {
    (sum(w, x) >> 13).clamp(-3071, 3071)
}

#[inline(never)]
fn teach(w: &mut [i16], x: &[i16], e: &[i16; 8]) {
    for (w, x) in w
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(x.as_chunks::<8>().0)
    {
        for i in 0..8 {
            let step = ((i32::from(x[i]) * i32::from(e[i])) >> 16) as i16;
            w[i] = w[i].saturating_add((step.wrapping_add(1)) >> 1);
        }
    }
}

/// How fast the weights learn, and the last weights, in 1/2^9 and 1/2^22.
const PACE: i32 = 400;
const LAST_PACE: i64 = 40;

impl Deep {
    pub(super) fn new() -> Box<Self> {
        let curves = Curves::new();
        let (_, seen) = histories();
        let mut map = [32_768u16; 256];
        for (p, seen) in map.iter_mut().zip(&seen) {
            let (n0, n1) = (u32::from(seen[0]), u32::from(seen[1]));
            *p = (((14 * n1 + 4) * 65_536) / (14 * (n0 + n1) + 8)).min(65_535) as u16;
        }
        let mut row = [0u16; 32];
        for (j, v) in row.iter_mut().enumerate() {
            *v = curves.squash((j as i32 - 12) * 256) as u16;
        }
        let mut odds = room(0i16);
        for (p, v) in (0u16..).zip(odds.iter_mut()) {
            *v = (curves.odds(p << 4 | 8) / 2).clamp(-1023, 1023);
        }
        let mut start = [900; SAID];
        start[SAID - 1] = 0;
        let sizes = [256, 1_024, 2_048, 2_048];
        Box::new(Self {
            curves,
            odds,
            lines: vec![Line([[0; 16]; 4]); LINES],
            maps: room(map),
            finer: room(map),
            ties: room(50_000),
            plain: room(32_768),
            ways: sizes.map(|n| vec![start; n]),
            last: room([65_536 / WAYS as i32; WAYS]),
            fix: [room(row), room(row)],
            context: [0; ASKED],
        })
    }
}

/// What a byte is: fourteen kinds.
const fn class(b: u32) -> usize {
    let kind = KIND[(b & 255) as usize];
    if kind & LETTER != 0 {
        1 + (b & 32 == 0) as usize
    } else if kind & DIGIT != 0 {
        3
    } else {
        match b & 255 {
            32 => 4,
            10 | 13 => 5,
            34 | 39 => 6,
            44 | 46 | 58 | 59 => 7,
            40 | 91 | 123 | 60 => 8,
            41 | 93 | 125 | 62 => 9,
            45 | 95 => 10,
            47 | 92 => 11,
            61 | 43 | 42 => 12,
            0 => 13,
            _ => 0,
        }
    }
}

impl<const K: usize> Machine<K> {
    /// The contexts of the next byte.
    #[inline(always)]
    fn deep_contexts(&self, d: &mut Deep) {
        let t: Tail = self.tail;
        let l: &Lines = &self.lines;
        let pos = self.buf.len() as u32;
        let one = t.c4 & 255;
        let two = t.c4 & 0xFFFF;
        let table = matches!(self.geometry, Geometry::Table { .. });
        let (mut above, mut above_next, mut there) = (0, 0, 0);
        let (from, end) = if l.sep == 0 {
            (l.above + (pos - l.line), l.above_end)
        } else if l.field < l.above_count {
            let f = l.field as usize & 63;
            let end = if l.field + 1 < l.above_count {
                l.above_fields[(f + 1) & 63]
            } else {
                l.above_end
            };
            (l.above_fields[f] + (pos - l.fields[f]), end)
        } else {
            (1, 0)
        };
        if from < end {
            above = self.at(from);
            there = 1;
            if from + 1 < end {
                above_next = self.at(from + 1);
            }
        }
        let follow = l.follows[l.slot & 65_535];
        let (top, deep) = (u32::from(l.open[l.depth & 63].0), l.depth.min(15) as u32);
        let column = (pos - l.line).min(255);
        let long = self.expected(1);
        let near = if long > 0 { long } else { self.expected(0) };
        let seen = l.seen_at[(l.token >> 16) as usize & 65_535];
        let known = l.token != 0 && seen != 0;
        let age = if known { bits_of(pos - seen) } else { 0 };
        let length = l.length.min(6) | if known { 8 } else { 0 };
        let up = above | above_next << 8 | there << 16;
        d.context = [
            0,
            two,
            t.c4 & 0x00FF_FFFF,
            t.c4,
            mix(near, one),
            mix(l.word, one),
            mix(l.token1, mix(l.gap, l.token)),
            mix(length, follow & 0xFFFF),
            mix(follow & 0xFF_FFFF, one),
            mix(l.groups0, l.groups1),
            mix(
                l.folded[0],
                mix(l.folded[1], if table { l.folded[2] } else { 0 }),
            ),
            l.folded[0],
            mix(column, above | l.first << 8),
            mix(up, two),
            mix(up, l.field),
            mix(top | (deep << 8), mix(l.indent, one)),
            mix(l.key, l.value),
            mix(l.sounds, top),
            mix(l.plain0, l.plain1),
            mix(l.token, age | l.field << 8),
            mix(l.word, l.first | l.field << 8 | top << 16),
        ];
        for (i, c) in d.context.iter_mut().enumerate() {
            *c = mix(*c, 0x0100 + i as u32);
        }
    }

    /// Code the next byte with everything weighed.
    pub(super) fn byte_deep<C: Coder>(&mut self, byte: u32, coder: &mut C) -> (u32, u8) {
        let Some(mut deep) = self.deep.take() else {
            return (0, 0);
        };
        let d = &mut *deep;
        self.deep_contexts(d);
        let sources = [self.expected(0), self.expected(1)];
        let long = [span(self.match_len[0]), span(self.match_len[1])];
        let bond = [
            long[0] * 16 + (self.match_past[0] & 15) as usize,
            (64 + long[1]) * 16 + (self.match_past[1] & 15) as usize,
        ];
        let c4 = self.tail.c4;
        let one = (c4 & 255) as usize;
        let (k1, k2) = (class(c4), class(c4 >> 8));
        let word = self.lines.length.min(7) as usize;
        let two = (c4 & 0xFFFF).wrapping_mul(0x9E37_79B1);
        let place = if self.lines.sep != 0 {
            self.lines.field.min(31) as usize
        } else {
            let open = self.lines.open[self.lines.depth & 63].0;
            class(u32::from(open)) << 1 | usize::from(self.lines.value != 0)
        };
        let most = d.lines.len() - 1;
        let mut c0 = 1usize;
        let mut missed = 0u8;
        for half in 0..2usize {
            let mut at = [0u32; ASKED];
            let mut rows = [[0u8; 16]; ASKED];
            d.sit(if half == 0 { 0 } else { c0 as u32 }, &mut at, &mut rows);
            let mut node = 1usize;
            for bit in half * 4..half * 4 + 4 {
                let mut x: Weights = [0i16; SAID];
                let view = half << 4 | node & 15;
                // What every history has meant so far, on both accounts.
                let mut slow = [0u16; ASKED];
                let mut fast = [0u16; ASKED];
                for i in 0..ASKED {
                    let s = usize::from(rows[i][node & 15]);
                    slow[i] = d.maps[i][s];
                    fast[i] = d.finer[i << 5 | view & 31][s];
                    x[i] = d.half(slow[i]);
                    x[ASKED + i] = d.half(fast[i]);
                }
                let mut tie = [2047usize; 2];
                for q in 0..2 {
                    if sources[q] >> (8 - bit) == c0 as u32 {
                        tie[q] = bond[q] & 2047;
                        let p = d.ties[tie[q]];
                        let (a, b) = (d.half(p), ((i32::from(p) - 32_768) >> 6) as i16);
                        let one = sources[q] >> (7 - bit) & 1 == 1;
                        let of = 2 * ASKED + 2 * q;
                        (x[of], x[of + 1]) = if one { (a, b) } else { (-a, -b) };
                    }
                }
                let plain = (one << 8 | c0) & 65_535;
                x[SAID - 2] = d.half(d.plain[plain]);
                x[SAID - 1] = 128;
                let sets = [
                    c0 & 255,
                    ((k1 << 3 | word) << 3 | bit) & 1023,
                    ((k1 << 4 | k2) << 3 | bit) & 2047,
                    (place << 3 | bit) & 2047,
                ];
                let mut votes = [0i32; WAYS];
                let mut sum = 0i64;
                let last = &mut d.last[c0 & 255];
                for w in 0..WAYS {
                    votes[w] = dot(&d.ways[w][sets[w]], &x);
                    sum += i64::from(last[w]) * i64::from(votes[w]);
                }
                let v = ((sum >> 16) as i32).clamp(-3071, 3071);
                let p = d.curves.squash(v);
                let q = v + 12 * 256;
                let (lo, part) = ((q >> 8) as usize & 31, q & 255);
                let near = (lo + usize::from(part >= 128)) & 31;
                let at_fix = [
                    plain,
                    (two ^ (c0 as u32).wrapping_mul(0x85EB_CA6B)) as usize >> 16,
                ];
                // The bytes before have a word last: one, and two of double weight.
                let mut f = p;
                for (by, (fix, at)) in (1..).zip(d.fix.iter().zip(at_fix)) {
                    let r = &fix[at & 65_535];
                    f += by
                        * ((i32::from(r[lo]) * (256 - part) + i32::from(r[(lo + 1) & 31]) * part)
                            >> 8);
                }
                let f = (f >> 2).clamp(6, 65_530);
                let y = coder.bit(f as u32, byte >> (7 - bit) & 1) == 1;
                missed = missed << 1 | u8::from((f >= 32_768) != y);
                let aim = if y { 65_535 } else { 0 };
                for w in 0..WAYS {
                    let e = ((aim - d.curves.squash(votes[w])) * PACE) >> 9;
                    teach(
                        &mut d.ways[w][sets[w]],
                        &x,
                        &[e.clamp(-32_767, 32_767) as i16; 8],
                    );
                    last[w] +=
                        ((i64::from(aim - p) * i64::from(votes[w]) * LAST_PACE) >> 22) as i32;
                }
                for (fix, at) in d.fix.iter_mut().zip(at_fix) {
                    learn(&mut fix[at & 65_535][near], aim, 5);
                }
                let next = &self.next[usize::from(y)];
                settle(&mut slow, y, 7);
                settle(&mut fast, y, 6);
                for i in 0..ASKED {
                    let state = &mut rows[i][node & 15];
                    let s = usize::from(*state);
                    d.maps[i][s] = slow[i];
                    d.finer[i << 5 | view & 31][s] = fast[i];
                    *state = next[s];
                }
                for (q, at) in tie.into_iter().enumerate() {
                    if at != 2047 {
                        let right = (sources[q] >> (7 - bit) & 1 == 1) == y;
                        learn(&mut d.ties[at], if right { 65_535 } else { 0 }, 6);
                    }
                }
                learn(&mut d.plain[plain], aim, 4);
                c0 = c0 << 1 | usize::from(y);
                node = node << 1 | usize::from(y);
            }
            for (row, at) in rows.iter().zip(at) {
                d.lines[(at >> 2) as usize & most].0[at as usize & 3] = *row;
            }
        }
        let b = c0 as u32 & 255;
        self.read(b);
        self.deep = Some(deep);
        (b, missed)
    }
}

/// Move chances towards what came, as far from nought as from one at last.
#[inline(always)]
fn settle(chances: &mut [u16; ASKED], y: bool, rate: u32) {
    if y {
        for p in chances {
            *p = p.wrapping_add(!*p >> rate);
        }
    } else {
        for p in chances {
            *p = p.wrapping_sub(*p >> rate);
        }
    }
}

impl Deep {
    /// The log-odds of a chance, in 1/128.
    #[inline(always)]
    fn half(&self, p: u16) -> i16 {
        self.odds[usize::from(p >> 4)]
    }

    /// Find the row of every context for this half of the byte.
    #[inline(always)]
    fn sit(&self, half: u32, at: &mut [u32; ASKED], rows: &mut [[u8; 16]; ASKED]) {
        let salt = half.wrapping_mul(0x3D4D_51CB);
        let most = self.lines.len() - 1;
        let mut whose = [0u8; ASKED];
        let mut fits = [0u8; ASKED];
        // All the lines are asked for before any of them is needed.
        for i in 0..ASKED {
            let h = (self.context[i] ^ salt).wrapping_mul(0x9E37_79B1);
            let check = (h >> 24) as u8 | 1;
            // Both halves of a byte stand in one page.
            let away = if half > 0 { (h >> 3) & 63 } else { 0 };
            let a = (self.context[i] ^ away) as usize & most;
            let line = &self.lines[a].0;
            whose[i] = check;
            at[i] = (a as u32) << 2;
            fits[i] = u8::from(line[0][0] == check)
                | u8::from(line[1][0] == check) << 1
                | u8::from(line[2][0] == check) << 2
                | u8::from(line[3][0] == check) << 3;
        }
        for i in 0..ASKED {
            let line = &self.lines[(at[i] >> 2) as usize & most].0;
            if fits[i] != 0 {
                let q = fits[i].trailing_zeros();
                rows[i] = line[q as usize & 3];
                at[i] |= q;
            } else {
                // The first node's history says how much a row is used.
                let a = usize::from(line[1][1] < line[0][1]);
                let b = 2 + usize::from(line[3][1] < line[2][1]);
                let q = if line[b][1] < line[a][1] { b } else { a };
                rows[i][0] = whose[i];
                at[i] |= q as u32;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    #[test]
    fn the_book_is_the_one_every_reader_has_read() {
        let hash = Sha256::digest(super::BOOK.concat());
        let hash: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hash,
            "d3e97417cebda3d34c51557cc6224dfec0d534633dd5fb3ef4073a5f57aa6875"
        );
    }
}
