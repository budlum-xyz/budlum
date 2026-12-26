//! The difference machine.
//!
//! The machine reads a content scene by scene and, before every module, says
//! what it expects and how sure it is. The coder stores only how wrong it
//! was. The decoder holds the same machine, makes the same guesses and adds
//! the stored surprise, so the scene comes back bit for bit: nothing is
//! generated, a wrong guess costs bits and never changes the output.
//!
//! What makes it quick:
//!
//! * a few contexts, chosen by measurement for each plane the bytes can lie
//!   on ([`Geometry`]), in place of every context that ever helped;
//! * one sum in place of a layer of weights: every context looks up how the
//!   bit went there before (one byte of history) and adds the share of the
//!   log-odds that history has earned. One error teaches all the shares;
//! * one question in place of eight where the scene repeats: "is it the byte
//!   I expect?" ([`Haste`]). Only a byte that surprises is written out;
//! * scenes no machine shortens go straight, without entering it
//!   ([`straight`](crate::straight));
//! * pictures, text and tables of one content, and the pieces of a long one,
//!   go in lanes that need nothing of each other, one for every processor.
//!
//! Everything is integer arithmetic. The same bytes, haste, geometry and
//! near bytes give the same differences on every target.
use bud_mix::pixel::{self, Shape};

mod deep;

/// Content bytes of one scene: the payload of one version 40-L symbol after
/// its 26 byte frame header.
pub const SCENE_BYTES: usize = 2911;

/// How readily the machine asks for a whole byte at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Haste {
    /// Never: the smallest difference, for short content.
    #[default]
    None,
    /// Where it is right 95 times in 100.
    Some,
    /// Where it is right 87 times in 100.
    More,
    /// Never; twice as many contexts are weighed for every bit instead. For
    /// contents that are written once and are short enough to wait for.
    Deep,
}

impl Haste {
    pub(crate) const fn id(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Some => 1,
            Self::More => 2,
            Self::Deep => 3,
        }
    }

    pub(crate) const fn from_id(id: u8) -> Option<Self> {
        Some(match id {
            0 => Self::None,
            1 => Self::Some,
            2 => Self::More,
            3 => Self::Deep,
            _ => return None,
        })
    }

    /// How much trust its sources must have earned before the machine looks
    /// a whole byte up.
    const fn bound(self) -> i32 {
        match self {
            Self::None | Self::Deep => 65_536,
            Self::Some => 60_000,
            Self::More => 52_000,
        }
    }

    /// How sure of the byte it must be then to ask for it.
    const fn sure(self) -> i32 {
        match self {
            Self::None | Self::Deep => 65_536,
            Self::Some => 62_000,
            Self::More => 57_000,
        }
    }
}

/// The plane the bytes of a stream lie on. The encoder finds it, the stream
/// names it, the decoder only reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Geometry {
    /// Running text and source code.
    Text,
    /// Lines and fields: tables, logs, structured data. `sep` is the field
    /// separator, 0 for none.
    Table {
        /// The field separator byte, 0 for none.
        sep: u8,
    },
    /// Fixed records of `step` bytes with lanes of `band` bytes (0: `step`).
    Record {
        /// The record length, 1 to 65 535.
        step: u32,
        /// The lane width, 0 for the record length.
        band: u32,
    },
    /// Whole numbers: samples of sound or pixels.
    Number(Number),
    /// x86-64 machine code.
    Code,
    /// Pixels that are places in a palette.
    Index {
        /// Bytes in a row.
        row: u32,
        /// How far back the same pixel of the picture before is; 0 for none.
        back: u32,
    },
    /// Pixels of one bit, eight in a byte, every row filled up to a whole one.
    Ink {
        /// Pixels in a row.
        width: u32,
    },
}

/// The layout of a stream of numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Number {
    /// Bytes in a row of pixels; 0 for a one dimensional signal.
    pub row: u32,
    /// Bytes in a sample, 1 to 4.
    pub width: u8,
    /// Samples in a pixel or a sound frame, 1 to 4.
    pub channels: u8,
    /// The samples are little endian.
    pub swap: bool,
    /// The samples are signed.
    pub signed: bool,
    /// Where the first sample starts.
    pub offset: u32,
    /// Bytes of its row that stood before the first sample.
    pub phase: u32,
}

/// Why a stream was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MachineError {
    /// The geometry's numbers contradict each other.
    Geometry,
    /// A stream of numbers takes no near bytes.
    Near,
    /// The differences are shorter or longer than their lane.
    Short,
    /// The deep reader reads texts and tables alone.
    Deep,
}

impl std::fmt::Display for MachineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Geometry => write!(f, "the geometry contradicts itself"),
            Self::Near => write!(f, "a stream of numbers takes no near bytes"),
            Self::Short => write!(f, "the differences do not hold the lane"),
            Self::Deep => write!(f, "the deep reader reads texts and tables alone"),
        }
    }
}

impl std::error::Error for MachineError {}

impl Geometry {
    /// Refuse a geometry whose numbers contradict each other.
    ///
    /// # Errors
    ///
    /// [`MachineError::Geometry`].
    pub fn check(&self) -> Result<(), MachineError> {
        let ok = match *self {
            Self::Text | Self::Table { .. } | Self::Code => true,
            Self::Record { step, band } => (1..=65_535).contains(&step) && band <= 65_535,
            Self::Ink { width } => (1..=65_535).contains(&width),
            Self::Index { row, back } => (1..=65_535).contains(&row) && back <= 1 << 28,
            Self::Number(n) => {
                (1..=4).contains(&n.width)
                    && (1..=4).contains(&n.channels)
                    && n.row <= 262_144
                    && n.row % (u32::from(n.width) * u32::from(n.channels)) == 0
            }
        };
        if ok {
            Ok(())
        } else {
            Err(MachineError::Geometry)
        }
    }
}

// --- small numbers ------------------------------------------------------

/// The largest log-odds, in 1/256.
const DMAX: i32 = 3071;
/// 65536 / (1 + e^(-(j - 24) / 2)), the squash curve at steps of 128.
const CURVE: [i32; 49] = [
    1, 1, 1, 2, 3, 5, 8, 13, 22, 36, 60, 98, 162, 267, 439, 720, 1179, 1921, 3108, 4971, 7812,
    11955, 17625, 24743, 32768, 40793, 47911, 53581, 57724, 60565, 62428, 63615, 64357, 64816,
    65097, 65269, 65374, 65438, 65476, 65500, 65514, 65523, 65528, 65531, 65533, 65534, 65535,
    65535, 65535,
];

/// A row of zeros of any size, on the heap.
fn room<T: Clone, const N: usize>(value: T) -> Box<[T; N]> {
    match vec![value; N].into_boxed_slice().try_into() {
        Ok(b) => b,
        // The vector was made N long.
        Err(_) => unreachable!(),
    }
}

/// The logistic curve at `i - 4096`, in 1/65536.
fn squash_curve() -> Box<[u16; 8192]> {
    let mut curve = room(0u16);
    for (i, v) in curve.iter_mut().enumerate() {
        let q = (i as i32 - 4096).clamp(-DMAX, DMAX) + 3072;
        let (lo, w) = ((q >> 7) as usize, q & 127);
        let p = (CURVE[lo] * (128 - w) + CURVE[lo + 1] * w + 64) >> 7;
        *v = p.clamp(2, 65_534) as u16;
    }
    curve
}

/// The log-odds of `p` in 1/65536, in 1/256: the curve read backwards.
fn odds(curve: &[u16; 8192], p: u32) -> i32 {
    curve.partition_point(|&v| u32::from(v) < p) as i32 - 4096
}

/// How many zeros and ones each history has seen.
type Seen = [[u8; 2]; 256];

/// The bit histories: counts of zeros and ones, bounded, with the last bit
/// while the history is short. Built once, by rule.
fn histories() -> ([[u8; 256]; 2], Seen) {
    const BOUND: [i32; 6] = [20, 48, 15, 8, 6, 5];
    fn width(a: i32, b: i32) -> usize {
        let (hi, lo) = if a < b { (b, a) } else { (a, b) };
        let bound = usize::try_from(lo).ok().and_then(|i| BOUND.get(i).copied());
        match bound {
            Some(limit) if hi >= 0 && hi <= limit => 1 + usize::from(lo > 0 && hi + lo <= 17),
            _ => 0,
        }
    }
    fn fade(n: i32) -> i32 {
        [1, 2, 3, 4, 5, 7, 8].iter().filter(|&&k| n >= k).count() as i32
    }
    fn step(zeros: i32, ones: i32, bit: usize) -> (i32, i32) {
        if zeros < ones {
            let (a, b) = step(ones, zeros, 1 - bit);
            return (b, a);
        }
        let (mut n0, mut n1) = if bit == 1 {
            (fade(zeros), ones + 1)
        } else {
            (zeros + 1, fade(ones))
        };
        while width(n0, n1) == 0 {
            if n1 < 2 {
                n0 -= 1;
            } else {
                n0 = (n0 * (n1 - 1) + n1 / 2) / n1;
                n1 -= 1;
            }
        }
        (n0, n1)
    }
    let mut number = std::collections::BTreeMap::new();
    let mut list = Vec::new();
    for total in 0..50i32 {
        for n1 in 0..=total {
            let n0 = total - n1;
            let w = width(n0, n1);
            if w > 0 {
                number.insert((n0, n1, 0usize), list.len());
                number.insert((n0, n1, 1usize), list.len() + w - 1);
                for _ in 0..w {
                    list.push((n0, n1));
                }
            }
        }
    }
    let mut next = [[0u8; 256]; 2];
    let mut seen = [[0u8; 2]; 256];
    for (state, &(n0, n1)) in list.iter().enumerate().take(256) {
        seen[state] = [n0 as u8, n1 as u8];
        for (bit, row) in next.iter_mut().enumerate() {
            let (a, b) = step(n0, n1, bit);
            row[state] = number.get(&(a, b, bit)).copied().unwrap_or(0) as u8;
        }
    }
    (next, seen)
}

#[inline(always)]
const fn mix(a: u32, b: u32) -> u32 {
    let h = a.wrapping_mul(0x9E37_79B1) ^ b.wrapping_mul(0x85EB_CA6B);
    (h ^ (h >> 15)).wrapping_mul(0x2C1B_3C6D)
}

/// Move a sixteen bit probability towards `aim`.
#[inline(always)]
fn learn(p: &mut u16, aim: i32, rate: u32) {
    let v = i32::from(*p);
    *p = (v + ((aim - v) >> rate)) as u16;
}

// --- what a byte is -----------------------------------------------------

const WORD: u8 = 1;
const LETTER: u8 = 2;
const DIGIT: u8 = 4;
const OPEN: u8 = 8;
const CLOSE: u8 = 16;
const QUOTE: u8 = 32;

const KIND: [u8; 256] = {
    let mut k = [0u8; 256];
    let mut b = 0usize;
    while b < 256 {
        k[b] = match b {
            97..=122 | 65..=90 | 128.. => WORD | LETTER,
            48..=57 => WORD | DIGIT,
            95 => WORD,
            40 | 91 | 123 | 60 => OPEN,
            41 | 93 | 125 | 62 => CLOSE,
            34 | 39 | 96 => QUOTE,
            _ => 0,
        };
        b += 1;
    }
    k
};

/// Letters, capitals, digits and the two halves of the high bytes as one
/// byte each; every other byte is itself.
const GROUP: [u8; 256] = {
    let mut g = [0u8; 256];
    let mut b = 0usize;
    while b < 256 {
        g[b] = match b {
            97..=122 => 97,
            65..=90 => 65,
            48..=57 => 48,
            192.. => 0x81,
            128.. => 0x80,
            _ => b as u8,
        };
        b += 1;
    }
    g
};

/// Vowel, consonant, blank, digit, high byte, joiner, punctuation, other.
const SOUND: [u8; 256] = {
    let mut s = [0u8; 256];
    let mut b = 0usize;
    while b < 256 {
        s[b] = match b as u8 | 32 {
            97 | 101 | 105 | 111 | 117 => 1,
            98..=122 => 2,
            _ => match b {
                48..=57 => 4,
                128.. => 5,
                32 | 10 | 9 | 13 => 3,
                39 | 45 => 6,
                46 | 44 | 59 | 58 | 33 | 63 => 7,
                _ => 0,
            },
        };
        b += 1;
    }
    s
};

#[inline(always)]
const fn lower(b: u32) -> u32 {
    if b.wrapping_sub(65) < 26 {
        b + 32
    } else {
        b
    }
}

/// A match length in 32 steps.
#[inline(always)]
const fn span(n: u32) -> usize {
    (match n {
        0..=15 => n,
        16..=31 => 16 + ((n - 16) >> 2),
        32..=63 => 20 + ((n - 32) >> 3),
        64..=511 => 24 + ((n - 64) >> 6),
        _ => 31,
    }) as usize
}

const fn bits_of(v: u32) -> u32 {
    let n = 32 - v.leading_zeros();
    if n > 15 {
        15
    } else {
        n
    }
}

// --- what stands around the next byte -----------------------------------

/// The last bytes, newest lowest.
#[derive(Default, Clone, Copy)]
struct Tail {
    c4: u32,
    c8: u32,
    c12: u32,
    c16: u32,
    c20: u32,
}

/// The line, its fields, the words and the brackets around the next byte.
#[derive(Clone)]
struct Lines {
    sep: u32,
    line: u32,
    above: u32,
    above_end: u32,
    field: u32,
    fields: [u32; 64],
    above_fields: [u32; 64],
    above_count: u32,
    quoted: bool,
    first: u32,
    indent: u32,
    indenting: bool,
    /// Letters, digits and `_`, hashed.
    word: u32,
    /// Letters and numbers, hashed: this one, the one before.
    token: u32,
    token1: u32,
    gap: u32,
    length: u32,
    slot: usize,
    follows: Box<[u32; 65_536]>,
    seen_at: Box<[u32; 65_536]>,
    groups0: u32,
    groups1: u32,
    folded: [u32; 3],
    plain0: u32,
    plain1: u32,
    plain_gap: bool,
    sounds: u32,
    name: u32,
    name1: u32,
    key: u32,
    value: u32,
    open: [(u8, u32); 64],
    depth: usize,
}

impl Lines {
    fn new(sep: u8) -> Self {
        Self {
            sep: u32::from(sep),
            line: 0,
            above: 0,
            above_end: 0,
            field: 0,
            fields: [0; 64],
            above_fields: [0; 64],
            above_count: 0,
            quoted: false,
            first: 0,
            indent: 0,
            indenting: true,
            word: 0,
            token: 0,
            token1: 0,
            gap: 0,
            length: 0,
            slot: 0,
            follows: room(0),
            seen_at: room(0),
            groups0: 0,
            groups1: 0,
            folded: [0; 3],
            plain0: 0,
            plain1: 0,
            plain_gap: false,
            sounds: 0,
            name: 0,
            name1: 0,
            key: 0,
            value: 0,
            open: [(0, 0); 64],
            depth: 0,
        }
    }

    /// `b` was read; `before` came before it and `pos` comes next.
    #[inline(always)]
    fn read(&mut self, b: u32, before: u32, pos: u32) {
        let kind = KIND[(b & 255) as usize];
        if b == 10 {
            let last = (self.field as usize + 1) & 63;
            self.fields[last] = pos;
            self.above_fields = self.fields;
            self.above_count = self.field + 1;
            self.above = self.line;
            self.above_end = pos - 1;
            self.line = pos;
            self.field = 0;
            self.fields[0] = pos;
            self.quoted = false;
            self.first = 0;
            self.indent = 0;
            self.indenting = true;
        } else {
            if self.indenting {
                if b == 32 || b == 9 {
                    self.indent += 1;
                } else {
                    self.indenting = false;
                    self.first = b;
                }
            }
            if b == 34 {
                self.quoted = !self.quoted;
            }
            if self.sep != 0 && b == self.sep && !self.quoted {
                if self.field < 62 {
                    self.field += 1;
                }
                self.fields[self.field as usize & 63] = pos;
            }
        }
        let low = lower(b);
        let number = kind & DIGIT != 0 || (b == 46 && before.wrapping_sub(48) < 10);
        let follow = &mut self.follows[self.slot & 65_535];
        *follow = (*follow << 8) | b;
        if kind & LETTER != 0 || number {
            if self.length == 0 {
                self.gap = 0;
            }
            self.token = mix(self.token.wrapping_add(0x2F0B_4C47), low);
            self.length += 1;
            self.slot = (self.token >> 16) as usize;
        } else {
            let blank = |b: u32| b == 32 || b == 10;
            self.gap = mix(
                self.gap.wrapping_add(0x0051_ED27),
                if b == 10 { 32 } else { b },
            );
            self.slot = (self.gap >> 16) as usize;
            if b != before && !(blank(b) && blank(before)) {
                self.token1 = self.token;
            }
            if self.length > 0 {
                self.seen_at[(self.token >> 16) as usize & 65_535] = pos;
                self.token = 0;
                self.length = 0;
            }
        }
        self.word = if kind & WORD != 0 {
            mix(self.word.wrapping_add(0x0100_0193), low)
        } else {
            0
        };
        let g = u32::from(GROUP[(b & 255) as usize]);
        self.groups1 = (self.groups1 << 8) | (self.groups0 >> 24);
        self.groups0 = (self.groups0 << 8) | g;
        if !(matches!(g, 97 | 65 | 48) && g == self.folded[0] & 255) {
            self.folded[2] = (self.folded[2] << 8) | (self.folded[1] >> 24);
            self.folded[1] = (self.folded[1] << 8) | (self.folded[0] >> 24);
            self.folded[0] = (self.folded[0] << 8) | g;
        }
        let v = u32::from(SOUND[(b & 255) as usize]);
        if v != self.sounds & 7 {
            self.sounds = ((self.sounds << 3) | v) & 0x7FFF;
        }
        if kind & (LETTER | DIGIT) != 0 {
            let c = if kind & DIGIT != 0 { 48 } else { low };
            if self.plain_gap {
                self.plain1 = (self.plain1 << 8) | (self.plain0 >> 24);
                self.plain0 = (self.plain0 << 8) | 32;
                self.plain_gap = false;
            }
            self.plain1 = (self.plain1 << 8) | (self.plain0 >> 24);
            self.plain0 = (self.plain0 << 8) | c;
        } else {
            self.plain_gap = true;
        }
        if kind & WORD != 0 || b == 45 || b == 46 {
            self.name = mix(self.name.wrapping_add(0x9E37), b);
        } else if self.name != 0 {
            self.name1 = self.name;
            self.name = 0;
        }
        match b {
            58 | 61 => {
                self.key = self.name1;
                self.value = 0;
            }
            44 | 10 | 123 | 125 | 59 => self.value = 0,
            _ => self.value = mix(self.value.wrapping_add(1), b),
        }
        if kind & (OPEN | CLOSE | QUOTE) != 0 {
            self.bracket(b, before, pos, kind);
        }
    }

    fn bracket(&mut self, b: u32, before: u32, pos: u32, kind: u8) {
        let (top, _) = self.open[self.depth & 63];
        let quote_ends = kind & QUOTE != 0 && self.depth > 0 && u32::from(top) == b;
        let quote_opens = kind & QUOTE != 0 && KIND[(before & 255) as usize] & WORD == 0;
        if quote_ends {
            self.depth -= 1;
        } else if kind & OPEN != 0 || quote_opens {
            if self.depth > 60 {
                self.depth = 0;
            }
            self.depth += 1;
            self.open[self.depth & 63] = (b as u8, pos);
        } else if kind & CLOSE != 0 {
            let want = match b {
                41 => 40,
                93 => 91,
                125 => 123,
                _ => 60,
            };
            let least = self.depth.saturating_sub(4);
            let mut i = self.depth;
            while i > least && self.open[i & 63].0 != want {
                i -= 1;
            }
            if i > least {
                self.depth = i - 1;
            }
        }
    }
}

/// Where the next byte of machine code stands in its instruction.
#[derive(Default, Clone)]
struct Instruction {
    stage: u32,
    left: u32,
    opcode: u32,
    modrm: u32,
    sib: u32,
    prefix: u32,
    h1: u32,
    h2: u32,
    h3: u32,
    key: u32,
    done: u32,
    value: u32,
    immediate: u32,
    rex: u32,
    map: u32,
}

const fn modrm_one(o: u32) -> bool {
    (o < 0x40 && o & 7 < 4)
        || matches!(o, 0x62 | 0x63 | 0x69 | 0x6B | 0x80..=0x8F | 0xC0 | 0xC1 | 0xC4..=0xC7)
        || matches!(o, 0xD0..=0xD3 | 0xD8..=0xDF | 0xF6 | 0xF7 | 0xFE | 0xFF)
}

const fn immediate_one(o: u32, narrow: bool, rex: u32) -> u32 {
    let wide = if narrow { 2 } else { 4 };
    match o {
        0..=0x3F => match o & 7 {
            4 => 1,
            5 => wide,
            _ => 0,
        },
        0x68 | 0x69 | 0x81 | 0xA9 | 0xC7 => wide,
        0xB8..=0xBF => {
            if rex & 8 != 0 {
                8
            } else {
                wide
            }
        }
        0xE8 | 0xE9 => 4,
        0x70..=0x7F | 0xB0..=0xB7 | 0x6A | 0x6B | 0x80 | 0x82 | 0x83 | 0xA8 => 1,
        0xC0 | 0xC1 | 0xC6 | 0xCD | 0xEB | 0xE0..=0xE7 => 1,
        0xC2 | 0xCA => 2,
        0xC8 => 3,
        0xA0..=0xA3 => 8,
        _ => 0,
    }
}

const fn modrm_two(o: u32) -> bool {
    !matches!(
        o,
        0x80..=0x8F | 0x05 | 0x0B | 0x30..=0x37 | 0x77 | 0xA0..=0xA2 | 0xA8 | 0xA9 | 0xC8..=0xCF
    )
}

const fn immediate_two(o: u32) -> u32 {
    match o {
        0x80..=0x8F => 4,
        0x70..=0x73 | 0xA4 | 0xAC | 0xBA | 0xC2 | 0xC4..=0xC6 => 1,
        _ => 0,
    }
}

impl Instruction {
    fn end(&mut self) {
        self.h3 = self.h2;
        self.h2 = self.h1;
        self.h1 = self.key;
        self.stage = 0;
        self.prefix = 0;
        self.rex = 0;
        self.done = 0;
        self.map = 0;
        self.modrm = 0;
        self.sib = 0;
    }

    fn operands(&mut self) {
        if self.left > 0 {
            self.stage = 5;
        } else if self.immediate > 0 {
            self.stage = 6;
            self.left = self.immediate;
            self.immediate = 0;
        } else {
            self.end();
            return;
        }
        self.done = 0;
        self.value = 0;
    }

    /// Read one byte of code. Stages: 0 opcode, 1 after 0F, 2 after 0F38 or
    /// 0F3A, 3 modrm, 4 sib, 5 displacement, 6 immediate, 7 vex.
    fn step(&mut self, b: u32) {
        match self.stage {
            0 => {
                if matches!(b, 0x66 | 0xF2 | 0xF3 | 0x2E | 0x3E | 0x64 | 0x65 | 0xF0) {
                    self.prefix = b;
                } else if b & 0xF0 == 0x40 {
                    self.rex = b & 15;
                } else if b == 0x0F {
                    self.stage = 1;
                } else if b == 0xC5 || b == 0xC4 {
                    self.stage = 7;
                    self.left = if b == 0xC5 { 1 } else { 2 };
                } else {
                    let narrow = self.prefix == 0x66;
                    self.opcode = b;
                    self.key = b | if narrow { 0x0010_0000 } else { 0 };
                    self.immediate = immediate_one(b, narrow, self.rex);
                    if modrm_one(b) {
                        self.stage = 3;
                    } else {
                        self.left = 0;
                        self.operands();
                    }
                }
            }
            7 => {
                self.left -= 1;
                if self.left == 0 {
                    self.stage = 1;
                }
                self.prefix = b;
            }
            1 => {
                if b == 0x38 || b == 0x3A {
                    self.map = b;
                    self.stage = 2;
                    return;
                }
                self.opcode = b | 0x100;
                self.key = self.opcode | (self.prefix << 12);
                self.immediate = immediate_two(b);
                if modrm_two(b) {
                    self.stage = 3;
                } else {
                    self.left = 0;
                    self.operands();
                }
            }
            2 => {
                self.opcode = b | (self.map << 8);
                self.key = self.opcode;
                self.immediate = u32::from(self.map == 0x3A);
                self.stage = 3;
            }
            3 => {
                let (mode, rm) = (b >> 6, b & 7);
                self.modrm = b;
                self.key |= b << 24;
                if matches!(self.opcode, 0xF6 | 0xF7) && b & 0x38 < 0x10 {
                    self.immediate = if self.opcode == 0xF6 { 1 } else { 4 };
                }
                self.left = match mode {
                    1 => 1,
                    2 => 4,
                    0 if rm == 5 => 4,
                    _ => 0,
                };
                if mode != 3 && rm == 4 {
                    self.stage = 4;
                } else {
                    self.operands();
                }
            }
            4 => {
                self.sib = b;
                if self.modrm >> 6 == 0 && b & 7 == 5 {
                    self.left = 4;
                }
                self.operands();
            }
            stage => {
                self.done += 1;
                self.value = (self.value << 8) | b;
                self.left -= 1;
                if self.left == 0 {
                    if stage == 5 {
                        self.operands();
                    } else {
                        self.end();
                    }
                }
            }
        }
    }
}

const SHORT_LMS: usize = 16;
const MIDDLE_LMS: usize = 32;
const GUESSES: usize = 10;
/// What stands around a sample of a picture: six neighbours, and the steps
/// of the channels before it from three of theirs.
const AROUND: usize = 12;
/// How fast the weights of the neighbours learn, against the size of what
/// they weigh.
const TURN: i64 = 12_000;

/// How far two samples stand apart, as far as the weights need to know it:
/// the squares of 32-bit samples would not fit their sum.
#[inline(always)]
fn apart(a: i32, b: i32) -> i32 {
    const MOST: i64 = (1 << 27) - 1;
    (i64::from(a) - i64::from(b)).clamp(-MOST, MOST) as i32
}

/// Samples of sound or pixels: what the neighbours say of the next one.
#[derive(Clone)]
struct Samples {
    n: Number,
    /// A one dimensional signal: the machine reads how far the guess was off.
    signal: bool,
    frame: u32,
    byte_of: u32,
    channel: u32,
    at: u32,
    guess: [i32; GUESSES],
    code: [u32; GUESSES],
    lms_a: [[i32; SHORT_LMS]; 4],
    lms_b: [[i32; MIDDLE_LMS]; 4],
    /// The last differences of each channel, newest first, twice over.
    past: [[i32; 2 * MIDDLE_LMS]; 4],
    past_at: [usize; 4],
    last: [i32; 4],
    before: [i32; 4],
    act: i64,
    activity: u32,
    z1: [u32; 4],
    z2: [u32; 4],
    zc: [u32; 4],
    /// Pixels: the weights of what stands around a sample, by channel.
    around: [[i32; AROUND]; 4],
    /// What stood around the last one, less the middle guess.
    seen: [i32; AROUND],
    middle: i32,
    /// How far off the guess was, a byte for every byte read.
    off: Vec<u8>,
    near_off: u32,
}

impl Samples {
    fn new(n: Number) -> Self {
        let mut lms_a = [[0i32; SHORT_LMS]; 4];
        let mut lms_b = [[0i32; MIDDLE_LMS]; 4];
        for c in 0..4 {
            lms_a[c][0] = 32_768;
            lms_b[c][0] = 32_768;
        }
        Self {
            n,
            signal: n.row == 0,
            frame: u32::from(n.width) * u32::from(n.channels),
            byte_of: 0,
            channel: 0,
            at: 0,
            guess: [0; GUESSES],
            code: [0; GUESSES],
            lms_a,
            lms_b,
            past: [[0; 2 * MIDDLE_LMS]; 4],
            past_at: [0; 4],
            last: [0; 4],
            before: [0; 4],
            act: 0,
            activity: 0,
            z1: [0; 4],
            z2: [0; 4],
            zc: [0; 4],
            around: [[0; AROUND]; 4],
            seen: [0; AROUND],
            middle: 0,
            off: Vec::new(),
            near_off: 0,
        }
    }

    fn bound(&self, v: i64) -> i32 {
        let half = 1i64 << (8 * u32::from(self.n.width) - 1);
        v.clamp(-half, half - 1) as i32
    }

    /// The sample whose first byte is at `at`; zero before the content.
    #[inline(always)]
    fn sample(&self, buf: &[u8], at: u32) -> i32 {
        let w = u32::from(self.n.width);
        let mut v = 0u32;
        for i in 0..w {
            v = (v << 8) | u32::from(buf.get(at.wrapping_add(i) as usize).copied().unwrap_or(0));
        }
        let top = 1u32 << (8 * w - 1);
        if self.n.signed {
            v ^= top;
        }
        (i64::from(v) - i64::from(top)) as i32
    }

    /// The last differences of channel `ch`, newest first; the other
    /// channel's last eight stand at the end when there is one.
    #[inline(always)]
    fn differences(&self, ch: usize) -> [i32; MIDDLE_LMS] {
        let mut x = [0i32; MIDDLE_LMS];
        let from = self.past_at[ch];
        x.copy_from_slice(&self.past[ch][from..from + MIDDLE_LMS]);
        if self.n.channels > 1 {
            let other = if ch > 0 {
                ch - 1
            } else {
                usize::from(self.n.channels) - 1
            };
            let from = self.past_at[other];
            x[MIDDLE_LMS - 8..].copy_from_slice(&self.past[other][from..from + 8]);
        }
        x
    }

    fn guess_next(&mut self, buf: &[u8], pos: u32) {
        let i = |v: i32| i64::from(v);
        let ch = (self.channel & 3) as usize;
        self.at = pos;
        if self.signal {
            let x = self.differences(ch);
            let dot = |w: &[i32]| -> i64 {
                let s = w
                    .iter()
                    .zip(&x)
                    .fold(0i64, |s, (&w, &x)| s + i64::from(w) * i64::from(x));
                s >> 16
            };
            let (s1, s2) = (self.last[ch], self.before[ch]);
            let pa = self.bound(i(s1) + i(self.bound(dot(&self.lms_a[ch]))));
            let pb = self.bound(i(s1) + i(self.bound(dot(&self.lms_b[ch]))));
            self.guess[0] = s1;
            self.guess[1] = self.bound(2 * i(s1) - i(s2));
            self.guess[3] = pa;
            self.guess[4] = pb;
            self.guess[5] = if ch > 0 {
                self.bound(i(self.last[ch - 1]) + i(s1) - i(self.before[ch - 1]))
            } else {
                self.bound((i(self.guess[1]) + i(pa)) >> 1)
            };
            self.guess[6] = self.bound((i(pa) + 3 * i(pb) + 2) >> 2);
            return;
        }
        let (f, w, row) = (self.frame, u32::from(self.n.width), self.n.row);
        let s = |back: u32| self.sample(buf, pos.wrapping_sub(back));
        let (left, up, corner, right) = (s(f), s(row), s(row + f), s(row.wrapping_sub(f)));
        let plane = i(left) + i(up) - i(corner);
        let (hi, lo) = (left.max(up), left.min(up));
        let median = if corner >= hi {
            lo
        } else if corner <= lo {
            hi
        } else {
            self.bound(plane)
        };
        let half = self.bound((i(left) + i(right)) >> 1);
        let (six, seven) = if ch > 0 {
            let (c, cl, cu) = (s(w), s(w + f), s(w + row));
            (
                self.bound(i(left) + i(c) - i(cl)),
                self.bound(i(up) + i(c) - i(cu)),
            )
        } else {
            let (left2, up2) = (s(2 * f), s(2 * row));
            (
                self.bound(i(up) + i(right) - i(s((2 * row).wrapping_sub(f)))),
                self.bound(2 * i(left) - i(left2) + ((i(up) - i(up2)) >> 1)),
            )
        };
        let mean = self.bound((i(left) + i(up)) >> 1);
        // The same guess on the difference to the channel before.
        let tint = if ch > 0 {
            let (c, l, u, k) = (
                s(w),
                i(left) - i(s(w + f)),
                i(up) - i(s(w + row)),
                i(corner) - i(s(w + row + f)),
            );
            let (hi, lo) = (l.max(u), l.min(u));
            let t = if k >= hi {
                lo
            } else if k <= lo {
                hi
            } else {
                l + u - k
            };
            self.bound(i(c) + t)
        } else {
            median
        };
        let m = tint;
        let mut seen = [0; AROUND];
        let near = [left, up, corner, right, s(2 * f), s(2 * row)];
        for (x, n) in seen.iter_mut().zip(near) {
            *x = apart(n, m);
        }
        if ch > 0 {
            let c = s(w);
            seen[6] = apart(c, s(w + f));
            seen[7] = apart(c, s(w + row));
            seen[8] = apart(c, s(w + row + f));
            if ch > 1 {
                let c = s(2 * w);
                seen[9] = apart(c, s(2 * w + f));
                seen[10] = apart(c, s(2 * w + row));
                seen[11] = apart(c, s(2 * w + row + f));
            }
        }
        let sum = self.around[ch]
            .iter()
            .zip(&seen)
            .fold(0i64, |a, (&w, &x)| a + i(w) * i(x));
        let lms = self.bound(i(m) + ((sum + 32_768) >> 16));
        self.seen = seen;
        self.middle = m;
        let off = |back: u32| {
            u32::from(
                self.off
                    .get(pos.wrapping_sub(back) as usize)
                    .copied()
                    .unwrap_or(0),
            )
        };
        self.near_off = 2 * off(f) + 2 * off(row) + off(row + f) + off(row.wrapping_sub(f));
        self.guess = [
            left,
            up,
            self.bound(plane),
            median,
            mean,
            half,
            six,
            seven,
            lms,
            tint,
        ];
    }

    /// The sample that ends before `pos` is known now.
    fn learn_last(&mut self, buf: &[u8], pos: u32) {
        let v = self.sample(buf, pos.wrapping_sub(u32::from(self.n.width)));
        let ch = (self.channel & 3) as usize;
        if self.signal {
            let x = self.differences(ch);
            let norm: i64 = 1 + x.iter().map(|&x| i64::from(x) * i64::from(x)).sum::<i64>();
            let short: i64 = 1 + x[..SHORT_LMS]
                .iter()
                .map(|&x| i64::from(x) * i64::from(x))
                .sum::<i64>();
            let (ea, eb) = (apart(v, self.guess[3]), apart(v, self.guess[4]));
            let ga = ((i64::from(ea) * 32_768) << 20) / short;
            let gb = ((i64::from(eb) * 24_576) << 20) / norm;
            let turn = |w: &mut [i32], g: i64| {
                for (w, &x) in w.iter_mut().zip(&x) {
                    let v = i64::from(*w) + ((i64::from(x) * g) >> 20);
                    *w = v.clamp(-262_144, 262_143) as i32;
                }
            };
            turn(&mut self.lms_a[ch], ga);
            turn(&mut self.lms_b[ch], gb);
            let d = apart(v, self.last[ch]);
            let at = (self.past_at[ch] + MIDDLE_LMS - 1) % MIDDLE_LMS;
            self.past[ch][at] = d;
            self.past[ch][at + MIDDLE_LMS] = d;
            self.past_at[ch] = at;
            self.before[ch] = self.last[ch];
            self.last[ch] = v;
        }
        if !self.signal {
            let e = i64::from(v) - i64::from(self.guess[8]);
            let norm: i64 = 16
                + self
                    .seen
                    .iter()
                    .map(|&x| i64::from(x) * i64::from(x))
                    .sum::<i64>();
            let step = i64::from(apart(v, self.guess[8])) * TURN / norm;
            for (w, &x) in self.around[ch].iter_mut().zip(&self.seen) {
                *w = (i64::from(*w) + step * i64::from(x)).clamp(-262_144, 262_143) as i32;
            }
            let off = e.unsigned_abs().min(255) as u8;
            self.off.resize(pos as usize - usize::from(self.n.width), 0);
            self.off.resize(pos as usize, off);
        }
        let best = self.guess[if self.signal { 6 } else { 8 }];
        let e = (i64::from(v) - i64::from(best)).abs();
        self.act = (self.act * 7 + (e << 8)) >> 3;
        self.activity = bits_of((self.act >> 8).min(65_535) as u32);
    }

    /// The residual of a sample, folded so that small is near zero.
    fn fold(&self, r: i64) -> u32 {
        let full = 1i64 << (8 * u32::from(self.n.width));
        let half = full >> 1;
        let r = if r < -half {
            r + full
        } else if r >= half {
            r - full
        } else {
            r
        };
        (((r << 1) ^ (r >> 63)) as u64 & (full as u64 - 1)) as u32
    }

    /// The bytes the machine codes for a sample's big endian bytes.
    fn to_residual(&self, sample: &[u8]) -> [u8; 4] {
        let w = u32::from(self.n.width);
        let top = 1u32 << (8 * w - 1);
        let mut v = sample.iter().fold(0u32, |v, &b| (v << 8) | u32::from(b));
        if self.n.signed {
            v ^= top;
        }
        let z = self.fold(i64::from(v) - i64::from(top) - i64::from(self.guess[6]));
        let mut out = [0u8; 4];
        for (i, o) in out.iter_mut().take(w as usize).enumerate() {
            *o = (z >> (8 * (w - 1 - i as u32))) as u8;
        }
        out
    }

    /// Replace the residual just read by the sample it stands for.
    fn restore(&mut self, buf: &mut [u8]) {
        let w = u32::from(self.n.width);
        let from = buf.len() - w as usize;
        let z = buf[from..]
            .iter()
            .fold(0u32, |z, &b| (z << 8) | u32::from(b));
        let r = i64::from(z >> 1) ^ -i64::from(z & 1);
        let full = 1i64 << (8 * w);
        let half = full >> 1;
        let mut c = i64::from(self.guess[6]) + r;
        if c < -half {
            c += full;
        }
        if c >= half {
            c -= full;
        }
        let mut v = (c + half) as u32;
        if self.n.signed {
            v ^= 1u32 << (8 * w - 1);
        }
        for (i, b) in buf[from..].iter_mut().enumerate() {
            *b = (v >> (8 * (w - 1 - i as u32))) as u8;
        }
        let ch = (self.channel & 3) as usize;
        self.z2[ch] = self.z1[ch];
        self.z1[ch] = z;
        self.zc[ch] = z;
    }

    /// What a residual guess expects of the next byte.
    fn residual_code(&self, target: u32, so_far: u32) -> u32 {
        let (w, j) = (u32::from(self.n.width), self.byte_of);
        let sh = 8 * (w - j);
        let top = if sh >= 32 { 0 } else { target >> sh };
        let low = 8 * (w - 1 - j);
        if j == 0 || top == so_far {
            let next = (target >> low) & 255;
            let more = if low >= 2 {
                (target >> (low - 2)) & 3
            } else {
                0
            };
            next | (more << 10)
        } else if top > so_far {
            1 << 8
        } else {
            255 | (2 << 8)
        }
    }

    fn so_far(&self, buf: &[u8]) -> u32 {
        (0..self.byte_of).fold(0, |v, i| {
            (v << 8) | u32::from(buf.get((self.at + i) as usize).copied().unwrap_or(0))
        })
    }

    /// What every guess expects of the next byte of the sample.
    fn codes(&mut self, buf: &[u8]) {
        let (w, j) = (u32::from(self.n.width), self.byte_of);
        let top = 1u32 << (8 * w - 1);
        let half = i64::from(top);
        let sign = if self.n.signed { top } else { 0 };
        let sh = 8 * (w - j);
        let (lo, hi) = if j == 0 {
            (-half, half - 1)
        } else {
            let lo = u64::from(self.so_far(buf)) << sh;
            let hi = lo | ((1u64 << sh) - 1);
            (
                i64::from(lo as u32 ^ sign) - half,
                i64::from(hi as u32 ^ sign) - half,
            )
        };
        let low = 8 * (w - 1 - j);
        for (code, &guess) in self.code.iter_mut().zip(&self.guess) {
            let guess = i64::from(guess);
            let (p, flag) = if guess < lo {
                (lo, 1)
            } else if guess > hi {
                (hi, 2)
            } else {
                (guess, 0)
            };
            let ts = (p + half) as u32 ^ sign;
            let next = (ts >> low) & 255;
            let more = if low >= 2 { (ts >> (low - 2)) & 3 } else { 0 };
            *code = next | (flag << 8) | (more << 10);
        }
    }
}

// --- the machine --------------------------------------------------------

/// How many bytes before `a` and before `b` are the same, up to 320.
#[inline(always)]
fn alike(buf: &[u8], a: usize, b: usize) -> u32 {
    let most = a.min(320);
    let (Some(x), Some(y)) = (buf.get(a - most..a), buf.get(b - most..b)) else {
        return 0;
    };
    let mut same = 0;
    for (x, y) in x.rchunks_exact(8).zip(y.rchunks_exact(8)) {
        let word = |s: &[u8]| s.try_into().map_or(0, u64::from_le_bytes);
        let differ = word(x) ^ word(y);
        if differ != 0 {
            return same + differ.leading_zeros() / 8;
        }
        same += 8;
    }
    let left = most - same as usize;
    let tail = x[..left].iter().rev().zip(y[..left].iter().rev());
    same + tail.take_while(|(x, y)| x == y).count() as u32
}

/// Room for the contexts any geometry sets.
const SEATS: usize = 16;
/// What stands for the contexts of the deep reader, who keeps them himself.
const DEEP: usize = 1;
/// The shortest repeats the two match finders follow.
const REPEAT: [u32; 2] = [6, 20];
/// How fast the shares learn, in 1/256.
const PACE: i32 = 96;
/// And for pixels, whose guesses are steadier.
const PACE_PIXELS: i32 = 64;
/// Rows of the whole-byte question.
const ASKED: usize = 1 << 18;
/// The steps of a correction row and how wide each is.
const FIX: usize = 16;
const STEP: u32 = 9;

/// What became of the question for a whole byte.
enum Answer {
    NotAsked,
    Came(u32),
    Missed(u32),
}

/// Gives or takes the bits of a stream.
trait Coder {
    /// The next bit is one with probability `p` in 1/65536; a writer writes
    /// `bit`, a reader finds it.
    fn bit(&mut self, p: u32, bit: u32) -> u32;
}

/// Four rows of sixteen bytes, one line of the processor's memory. A row is
/// a check and the histories of the fifteen nodes of half a byte.
#[derive(Clone, Copy)]
#[repr(align(64))]
struct Line([[u8; 16]; 4]);

/// A machine of `K` contexts.
#[derive(Clone)]
struct Machine<const K: usize> {
    geometry: Geometry,
    bound: i32,
    sure: i32,
    pace: i32,
    next: [[u8; 256]; 2],
    squash: Box<[u16; 8192]>,
    lines_of: Vec<Line>,
    context: [u32; SEATS],
    /// What each history has earned, in 1/4096 of [`DMAX`]'s unit:
    /// context, half and match, history.
    shares: Box<[i32; 65_536]>,
    lean: [i32; 256],
    bonds: Box<[i32; 8192]>,
    fix1: Box<[[u16; FIX]; 65_536]>,
    asked: Box<[u8; ASKED]>,
    ask_shares: Box<[i32; 65_536]>,
    /// [`odds`] of the trust in a source, by its upper twelve bits.
    ask_odds: Box<[i16; 4096]>,
    ask_fix: Box<[[u16; FIX]; 65_536]>,
    trust: [u16; 512],
    last4: Box<[u16; 65_536]>,
    buf: Vec<u8>,
    tail: Tail,
    after: Box<[u32; 65_536]>,
    match_at: [usize; 2],
    match_len: [u32; 2],
    match_past: [u32; 2],
    heads: [Vec<u32>; 2],
    lines: Lines,
    code: Instruction,
    samples: Samples,
    deep: Option<Box<deep::Deep>>,
}

impl<const K: usize> Machine<K> {
    fn new(
        geometry: Geometry,
        haste: Haste,
        room_for: usize,
        lines: usize,
    ) -> Result<Self, MachineError> {
        geometry.check()?;
        let squash = squash_curve();
        let (next, seen) = histories();
        let mut shares = room(0i32);
        let mut ask_shares = room(0i32);
        for state in 1..256usize {
            let (n0, n1) = (u32::from(seen[state][0]), u32::from(seen[state][1]));
            let p = ((14 * n1 + 4) * 65_536) / (14 * (n0 + n1) + 8);
            let fair = odds(&squash, p) * (4096 * 4 / (2 * K as i32));
            for i in 0..16 {
                for selector in 0..16 {
                    shares[(i << 12) | (selector << 8) | state] = fair;
                    ask_shares[(i << 12) | (selector << 8) | state] = fair;
                }
            }
        }
        let mut ask_odds = room(0i16);
        for (p, v) in (0u32..).zip(ask_odds.iter_mut()) {
            *v = odds(&squash, p << 4 | 8) as i16;
        }
        let mut ramp = [0u16; FIX];
        for (j, v) in ramp.iter_mut().enumerate() {
            let d = ((j as i32) << STEP).wrapping_sub(3072).clamp(-DMAX, DMAX);
            *v = squash[(d + 4096) as usize & 8191];
        }
        let heads = (room_for.max(4096).next_power_of_two()).min(1 << 17);
        let (sep, n) = match geometry {
            Geometry::Table { sep } => (sep, None),
            Geometry::Number(n) => (0, Some(n)),
            _ => (0, None),
        };
        let mut m = Self {
            geometry,
            bound: haste.bound(),
            sure: haste.sure(),
            pace: match geometry {
                Geometry::Number(n) if n.row > 0 => PACE_PIXELS,
                _ => PACE,
            },
            next,
            squash,
            lines_of: vec![Line([[0; 16]; 4]); lines],
            context: [0; SEATS],
            shares,
            lean: [0; 256],
            bonds: room(0),
            fix1: room(ramp),
            asked: room(0),
            ask_shares,
            ask_odds,
            ask_fix: room(ramp),
            trust: [40_000; 512],
            last4: room(0),
            buf: Vec::with_capacity(room_for.min(1 << 26)),
            tail: Tail::default(),
            after: room(0),
            match_at: [0; 2],
            match_len: [0; 2],
            match_past: [0; 2],
            heads: [vec![0; heads], vec![0; heads]],
            lines: Lines::new(sep),
            code: Instruction::default(),
            samples: Samples::new(n.unwrap_or(Number {
                row: 1,
                width: 1,
                channels: 1,
                swap: false,
                signed: false,
                offset: u32::MAX,
                phase: 0,
            })),
            deep: (K == DEEP).then(deep::Deep::new),
        };
        m.look_ahead();
        Ok(m)
    }

    /// Whether the next byte belongs to a sample.
    #[inline(always)]
    fn numbers(&self) -> bool {
        matches!(self.geometry, Geometry::Number(_))
            && self.buf.len() >= self.samples.n.offset as usize
    }

    #[inline(always)]
    fn back(&self, n: usize) -> u32 {
        self.buf
            .len()
            .checked_sub(n)
            .and_then(|at| self.buf.get(at))
            .map_or(0, |&b| u32::from(b))
    }

    #[inline(always)]
    fn at(&self, i: u32) -> u32 {
        self.buf.get(i as usize).map_or(0, |&b| u32::from(b))
    }

    /// The byte that follows the longest repeat, 0 without one, and how the
    /// repeat has done.
    #[inline(always)]
    fn expected(&self, q: usize) -> u32 {
        if self.match_len[q] == 0 {
            return 0;
        }
        self.buf
            .get(self.match_at[q])
            .map_or(0, |&b| u32::from(b) | 256)
    }

    /// Set the contexts of the next byte.
    fn look_ahead(&mut self) {
        let t = self.tail;
        let one = t.c4 & 255;
        let pos = self.buf.len() as u32;
        let long = self.expected(1);
        let near = if long > 0 { long } else { self.expected(0) };
        let past = self.match_past[usize::from(long > 0)];
        let mut c = [0u32; SEATS];
        match self.geometry {
            Geometry::Text | Geometry::Table { .. } => {
                let l = &self.lines;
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
                c[0] = t.c4 & 0xFFFF;
                c[1] = t.c4;
                c[2] = mix(follow & 255, mix(l.groups0, l.groups1));
                if table {
                    c[3] = mix(l.word, l.first | (l.field << 8));
                    c[4] = mix(l.field | (above << 8) | (there << 16), one);
                    c[5] = mix(above | (above_next << 8) | (there << 16), l.field);
                    c[6] = mix(l.plain0, l.plain1);
                    c[7] = mix(l.key, l.value);
                    c[8] = mix(follow & 0xFFFF, l.groups0);
                    c[9] = mix(l.plain0, l.plain1 & 255);
                    c[10] = mix(l.folded[0], mix(l.folded[1], l.folded[2]));
                } else {
                    let seen = l.seen_at[(l.token >> 16) as usize & 65_535];
                    let known = l.token != 0 && seen != 0;
                    let age = if known { bits_of(pos - seen) } else { 0 };
                    let length = l.length.min(6) | if known { 8 } else { 0 };
                    c[3] = l.folded[0];
                    c[4] = l.word;
                    c[5] = mix(top | (deep << 8), mix(l.indent, one));
                    c[6] = mix(length, follow & 0xFFFF);
                    c[7] = t.c4 & 0x00FF_FFFF;
                    c[8] = mix(l.token1, mix(l.gap, l.token));
                    c[9] = mix(l.token, age);
                    c[10] = mix(l.sounds, top);
                }
            }
            Geometry::Record { step, .. } => {
                let lane = pos % step;
                let up = self.back(step as usize);
                let after = self.after[mix(t.c4 & 0xFFFF, 3) as usize >> 16];
                let two = t.c4 >> 8 & 255;
                let class = |b: u32| u32::from(GROUP[(b & 255) as usize]);
                let four = self.back(4) | (pos & 3) << 8;
                c[0] = mix(near, one | two << 8);
                c[1] = t.c4 & 0xF0F0_F0F0;
                c[2] = after & 0x00FF_FFFF;
                c[3] = t.c4 >> 16;
                c[4] = class(t.c4) | class(t.c4 >> 8) << 8 | class(t.c4 >> 16) << 16;
                c[5] = t.c4 & 0x00FF_FFFF;
                c[6] = mix(up, lane);
                c[7] = mix(t.c4 & 0xF0F0_F0F0, t.c8 & 0xF0F0_F0F0);
                c[8] = mix(one.wrapping_sub(self.back(5)) & 255, four);
                c[9] = two;
                c[10] = mix(near, past & 255);
            }
            Geometry::Index { row, back } => {
                let row = row as usize;
                let west = |k: u32| t.c4 >> (8 * k) & 255;
                let (up, past1) = (self.back(row), past & 255);
                let (left_up, right_up) = (self.back(row + 1), self.back(row - 1));
                let same = if back > 0 {
                    self.back(back as usize) | 256
                } else {
                    near
                };
                c[0] = up | one << 8;
                c[1] = mix(up | one << 8 | right_up << 16, 1);
                c[2] = mix(up | one << 8 | left_up << 16, 2);
                c[3] = mix(up | one << 8 | right_up << 16 | left_up << 24, 3);
                c[4] = mix(up | one << 8 | west(1) << 16, 4);
                c[5] = mix(up | self.back(2 * row) << 8 | right_up << 16, 5);
                c[6] = mix(one | west(1) << 8, 6);
                c[7] = mix(same, one);
                c[8] = mix(same, up | one << 8);
                c[9] = mix(up | one << 8 | right_up << 16 | left_up << 24, west(1));
                c[10] = mix(near, past1);
            }
            Geometry::Ink { width } => {
                let row = width.div_ceil(8) as usize;
                // The three bytes above, and the three above those.
                let over = |n: usize| {
                    let (up, right) = (self.back(n), self.back(n - 1));
                    (up, up | right << 8 | self.back(n + 1) << 16)
                };
                let ((up, three), (up2, three2)) = (over(row), over(2 * row));
                let edges = (three >> 14 & 3) | (three >> 14 & 12);
                c[0] = up | one << 8;
                c[1] = mix(up | (three >> 12 & 15) << 8 | (three >> 16 & 15) << 12, one);
                c[2] = mix(up | up2 << 8 | one << 16, 1);
                c[3] = mix(three | one << 24, 2);
                c[4] = mix(three | one << 24, up2);
                c[5] = mix(up | edges << 8 | (one & 7) << 12, 3);
                c[6] = mix(up | edges << 8 | (one & 7) << 12, up2 | 256);
                c[7] = mix(near, up | one << 8);
                c[8] = mix(t.c4 & 0xFFFF, up | 512);
                c[9] = mix(three | one << 24, three2);
                c[10] = mix(near, past & 255);
            }
            Geometry::Code => {
                let i = &self.code;
                let stage = i.stage | (i.done << 3) | (i.left << 6);
                let op = if i.stage > 0 { i.key } else { 0 };
                let full = stage | (i.rex << 12) | (i.prefix << 16);
                let after = self.after[mix(t.c4 & 0xFFFF, 3) as usize >> 16];
                let three = mix(i.h1 & 0xFFF, mix(i.h2 & 0xFFF, mix(i.h3 & 0xFFF, op)));
                c[0] = mix(stage, i.rex | (i.prefix << 4));
                c[1] = mix(stage, three);
                c[2] = mix(near | (one << 9), past & 7);
                c[3] = mix(full, op);
                c[4] = mix(full, mix(op, i.h1));
                c[5] = mix(full, mix(op, mix(i.h1, i.h2)));
                c[6] = mix(stage, mix(op & 0x00FF_FFFF, one));
                c[7] = mix(near, past & 255);
                c[8] = mix(after & 255, t.c4 & 0x00FF_FFFF);
                c[9] = mix(stage, mix(i.sib, i.modrm));
                c[10] = mix(stage, mix(op, t.c4 & 0xFFFF));
            }
            Geometry::Number(n) => {
                if !self.numbers() {
                    for (i, c) in c.iter_mut().enumerate().take(4) {
                        *c = t.c4 & (0xFFu32 << (8 * i)).wrapping_sub(1) & 0x00FF_FFFF;
                    }
                } else if n.row == 0 {
                    let s = &mut self.samples;
                    let (j, ch) = (s.byte_of, (s.channel & 3) as usize);
                    let so_far = s.so_far(&self.buf);
                    let place = j | (s.channel << 4);
                    let code = |s: &Samples, k: usize| {
                        let r = s.fold(i64::from(s.guess[k]) - i64::from(s.guess[6]));
                        s.residual_code(r, so_far)
                    };
                    let (q1, q2) = (bits_of(s.z1[ch]), bits_of(s.z2[ch]));
                    let other = if ch > 0 { bits_of(s.zc[ch - 1]) } else { 0 };
                    let done = if j > 0 { t.c4 & 255 } else { 0 };
                    let a = s.activity;
                    c[0] = code(s, 1);
                    c[1] = q1 | (done << 4);
                    c[2] = a | (q1 << 4) | (q2 << 8) | (done << 12);
                    c[3] = a;
                    c[4] = (code(s, 3) & 0x3FF) | (a << 10) | (q1 << 14);
                    c[5] = code(s, 0);
                    c[6] = other | (a << 4) | (done << 8);
                    c[7] = code(s, 5);
                    c[8] = a | (done << 4);
                    for (i, c) in c.iter_mut().enumerate().take(9) {
                        *c = mix(*c, place | (i as u32) << 8);
                    }
                } else {
                    let s = &mut self.samples;
                    s.codes(&self.buf);
                    let (k, ch) = (s.code, s.channel);
                    let place = s.byte_of | (ch << 4);
                    // Two steps to a doubling.
                    let n = s.near_off;
                    let log = 32 - n.leading_zeros();
                    let q = if n < 2 {
                        n
                    } else {
                        2 * log - 2 + (n >> (log - 2) & 1)
                    };
                    // The whole pixels left and above, and this one so far.
                    let (f, row) = (s.frame, s.n.row);
                    let from = pos - (pos - s.n.offset) % f;
                    let whole = |back: u32| {
                        let at = from.wrapping_sub(back);
                        (0..f).fold(0u32, |v, i| {
                            let b = self.buf.get(at.wrapping_add(i) as usize);
                            v.rotate_left(8) ^ b.map_or(0, |&b| u32::from(b))
                        })
                    };
                    let so_far = (from..pos).fold(0u32, |v, i| {
                        v << 8 | self.buf.get(i as usize).map_or(0, |&b| u32::from(b))
                    });
                    let up = mix(whole(row), so_far);
                    c[0] = k[8];
                    c[1] = k[8] | (q << 12);
                    c[2] = k[9] | (q >> 1) << 12;
                    c[3] = k[8] | (k[9] << 12);
                    c[4] = k[6] | (k[7] << 12);
                    c[5] = k[6] | (k[5] << 12);
                    c[6] = k[7] | (k[3] << 12);
                    c[7] = mix(whole(f), up);
                    c[8] = mix(whole(row.wrapping_sub(f)), up);
                    for (i, c) in c.iter_mut().enumerate().take(9) {
                        *c = mix(*c, place | (i as u32) << 8);
                    }
                }
            }
        }
        for (i, (seat, c)) in self.context.iter_mut().zip(c).enumerate() {
            *seat = mix(c, 0x0100 + i as u32);
        }
    }

    /// Find the row of every context for this half of the byte and take it
    /// out of the table.
    #[inline(always)]
    fn sit(&mut self, half: u32, seat: &mut [u32; K], rows: &mut [[u8; 16]; K]) {
        let salt = half.wrapping_mul(0x3D4D_51CB);
        let most = self.lines_of.len() - 1;
        let mut checks = [0u8; K];
        let mut hits = [0u8; K];
        // All the lines are asked for before any of them is needed.
        for i in 0..K {
            let h = (self.context[i & 15] ^ salt).wrapping_mul(0x9E37_79B1);
            let check = (h >> 24) as u8 | 1;
            // Both halves of a byte stand in one page.
            let away = if half > 0 { (h >> 3) as usize & 63 } else { 0 };
            let at = (self.context[i & 15] as usize ^ away) & most;
            let line = &self.lines_of[at].0;
            checks[i] = check;
            seat[i] = (at * 4) as u32;
            hits[i] = u8::from(line[0][0] == check)
                | u8::from(line[1][0] == check) << 1
                | u8::from(line[2][0] == check) << 2
                | u8::from(line[3][0] == check) << 3;
        }
        for i in 0..K {
            let line = &self.lines_of[(seat[i] >> 2) as usize & most].0;
            if hits[i] != 0 {
                let q = hits[i].trailing_zeros();
                rows[i] = line[q as usize & 3];
                seat[i] += q;
            } else {
                // The first node's history says how much a row is used.
                let a = usize::from(line[1][1] < line[0][1]);
                let b = 2 + usize::from(line[3][1] < line[2][1]);
                let q = if line[b][1] < line[a][1] { b } else { a };
                rows[i] = [0; 16];
                rows[i][0] = checks[i];
                seat[i] += q as u32;
            }
        }
    }

    /// Put the rows back.
    #[inline(always)]
    fn rise(&mut self, seat: &[u32; K], rows: &[[u8; 16]; K]) {
        let most = self.lines_of.len() - 1;
        for (row, &at) in rows.iter().zip(seat) {
            self.lines_of[(at >> 2) as usize & most].0[at as usize & 3] = *row;
        }
    }

    /// The mean of two neighbours of a correction row, and where it learns.
    #[inline(always)]
    fn correct(row: &[u16; FIX], lo: usize, part: i32) -> i32 {
        (i32::from(row[lo & (FIX - 1)]) * ((1 << STEP) - part)
            + i32::from(row[(lo + 1) & (FIX - 1)]) * part)
            >> STEP
    }

    /// Ask for the whole byte where the machine is sure of it. `Some` when
    /// it came as expected.
    #[inline(always)]
    fn ask<C: Coder>(&mut self, byte: u32, coder: &mut C) -> Answer {
        if self.bound > 65_535 {
            return Answer::NotAsked;
        }
        let four = &self.last4[mix(self.tail.c4, 12) as usize >> 16];
        let held = u32::from(*four) >> 8;
        let sources = [
            (
                self.expected(1),
                128 + span(self.match_len[1]) * 4 + (self.match_past[1] & 3) as usize,
            ),
            (
                self.expected(0),
                span(self.match_len[0]) * 4 + (self.match_past[0] & 3) as usize,
            ),
            (
                if held > 0 {
                    u32::from(*four) & 255 | 256
                } else {
                    0
                },
                256 + held as usize,
            ),
        ];
        let mut best = 0;
        let mut expected = 0;
        for &(e, place) in &sources {
            let p = self.trust[place & 511];
            if e > 0 && p > best {
                (best, expected) = (p, e & 255);
            }
        }
        // Two repeats that go on differently: the bits settle it.
        let torn = sources.iter().any(|s| s.0 > 0 && s.0 != expected | 256);
        if i32::from(best)
            < if torn {
                self.bound.max(64_600)
            } else {
                self.bound
            }
        {
            return Answer::NotAsked;
        }
        let agree = sources
            .iter()
            .fold(0usize, |a, s| (a << 1) | usize::from(s.0 == expected | 256));
        let k = K;
        let mut place = [0u32; SEATS];
        let mut cell = [0u16; SEATS];
        let mut sum = i32::from(self.ask_odds[usize::from(best >> 4)]) << 11;
        for i in 0..k {
            let at = mix(self.context[i], expected | 0x0700) as usize >> 14 & (ASKED - 1);
            let c = (i << 12) | (agree << 8) | self.asked[at] as usize;
            place[i] = at as u32;
            cell[i] = c as u16;
            sum += self.ask_shares[c & 65_535];
        }
        let d = (sum >> 12).clamp(-DMAX, DMAX);
        let pm = i32::from(self.squash[(d + 4096) as usize & 8191]);
        let (lo, part) = (
            ((d + 3072) >> STEP) as usize,
            (d + 3072) & ((1 << STEP) - 1),
        );
        let row = (expected | ((self.tail.c4 & 255) << 8)) as usize & 65_535;
        let pa = Self::correct(&self.ask_fix[row], lo, part);
        let p = ((pm + pa + 1) >> 1).clamp(16, 65_533);
        if p < self.sure {
            return Answer::NotAsked;
        }
        let y = coder.bit(p as u32, u32::from(byte == expected));
        let aim = if y == 1 { 65_535 } else { 0 };
        let step = ((aim - pm) * self.pace + 128) >> 8;
        for i in 0..k {
            let share = &mut self.ask_shares[cell[i] as usize];
            *share = share.wrapping_add(step);
            self.asked[place[i] as usize & (ASKED - 1)] =
                self.next[y as usize & 1][(cell[i] & 255) as usize];
        }
        learn(
            &mut self.ask_fix[row][(lo + (part >> (STEP - 1)) as usize) & (FIX - 1)],
            aim,
            6,
        );
        if y == 1 {
            Answer::Came(expected)
        } else {
            Answer::Missed(expected)
        }
    }

    /// Code the next byte. Returns it with a one at every bit that surprised.
    /// A browser swaps in the quick form of a function between two calls, so
    /// there every byte is one.
    #[cfg_attr(not(target_arch = "wasm32"), inline(always))]
    #[cfg_attr(target_arch = "wasm32", inline(never))]
    fn byte<C: Coder>(&mut self, byte: u32, coder: &mut C) -> (u32, u8) {
        if K == DEEP {
            return self.byte_deep(byte, coder);
        }
        let mut sources = [self.expected(0), self.expected(1)];
        match self.ask(byte, coder) {
            Answer::NotAsked => {}
            Answer::Came(b) => {
                self.read(b);
                return (b, 0);
            }
            // A repeat that just said the wrong byte has nothing to add.
            Answer::Missed(e) => {
                for s in &mut sources {
                    if *s == e | 256 {
                        *s = 0;
                    }
                }
            }
        }
        let one = (self.tail.c4 & 255) as usize;
        let numbers = self.numbers();
        let third = if numbers {
            (self.samples.code[if self.samples.signal { 2 } else { 8 }] & 255) as usize
        } else {
            one
        };
        let long = [span(self.match_len[0]), span(self.match_len[1])];
        let kind = match long[0].max(long[1]) {
            0 => 0,
            1..=11 => 1,
            12..=19 => 2,
            _ => 3,
        } + if long[1] > 0 { 4 } else { 0 };
        let kind = if numbers && kind == 0 && !self.samples.signal {
            (bits_of(self.samples.near_off) as usize).min(7)
        } else {
            kind
        };
        let bond = [
            long[0] * 16 + (self.match_past[0] & 15) as usize,
            (64 + long[1]) * 16 + (self.match_past[1] & 15) as usize,
        ];
        let mut c0 = 1usize;
        let mut missed = 0u8;
        for half in 0..2usize {
            let mut seat = [0u32; K];
            let mut rows = [[0u8; 16]; K];
            self.sit(if half == 0 { 0 } else { c0 as u32 }, &mut seat, &mut rows);
            let selector = half | (kind << 1);
            let mut node = 1usize;
            for bit in half * 4..half * 4 + 4 {
                let mut cell = [0u16; K];
                let mut sum = self.lean[c0 & 255];
                for i in 0..K {
                    let c = (i << 12) | (selector << 8) | usize::from(rows[i][node & 15]);
                    cell[i] = c as u16;
                    sum += self.shares[c & 65_535];
                }
                let mut tie = [8191usize; 2];
                for q in 0..2 {
                    if sources[q] >> (8 - bit) == c0 as u32 {
                        let at = (bond[q] * 2 + (sources[q] >> (7 - bit) & 1) as usize) & 8191;
                        tie[q] = at;
                        sum += self.bonds[at];
                    }
                }
                let d = (sum >> 12).clamp(-DMAX, DMAX);
                let pm = i32::from(self.squash[(d + 4096) as usize & 8191]);
                let (lo, part) = (
                    ((d + 3072) >> STEP) as usize,
                    (d + 3072) & ((1 << STEP) - 1),
                );
                let first = (c0 | (third << 8)) & 65_535;
                let pa = Self::correct(&self.fix1[first], lo, part);
                let p = ((pm + 3 * pa + 2) >> 2).clamp(6, 65_530);
                let y = coder.bit(p as u32, (byte >> (7 - bit)) & 1);
                missed = (missed << 1) | u8::from(u32::from(p >= 32_768) != y);
                let aim = if y == 1 { 65_535 } else { 0 };
                let step = ((aim - pm) * self.pace + 128) >> 8;
                self.lean[c0 & 255] += step >> 2;
                let near = (lo + (part >> (STEP - 1)) as usize) & (FIX - 1);
                learn(&mut self.fix1[first][near], aim, 6);
                let next = &self.next[y as usize & 1];
                for i in 0..K {
                    let c = cell[i];
                    let share = &mut self.shares[usize::from(c)];
                    *share = share.wrapping_add(step);
                    rows[i][node & 15] = next[usize::from(c as u8)];
                }
                for at in tie {
                    if at != 8191 {
                        self.bonds[at] += step;
                    }
                }
                c0 = (c0 << 1) | y as usize;
                node = (node << 1) | y as usize;
            }
            self.rise(&seat, &rows);
        }
        let b = c0 as u32 & 255;
        self.read(b);
        (b, missed)
    }

    /// `b` was read: move everything on by one byte.
    #[inline(always)]
    fn read(&mut self, b: u32) {
        let t = self.tail;
        if self.bound < 65_536 {
            let at = mix(t.c4, 12) as usize >> 16;
            let held = self.last4[at];
            let n = held >> 8;
            for q in 0..2 {
                let e = self.expected(q);
                if e > 0 {
                    let place =
                        q * 128 + span(self.match_len[q]) * 4 + (self.match_past[q] & 3) as usize;
                    let aim = if e & 255 == b { 65_535 } else { 0 };
                    learn(&mut self.trust[place & 511], aim, 5);
                }
            }
            if n > 0 {
                let right = u32::from(held & 255) == b;
                learn(
                    &mut self.trust[(256 + n as usize) & 511],
                    if right { 65_535 } else { 0 },
                    5,
                );
            }
            self.last4[at] = if n > 0 && u32::from(held & 255) == b {
                (held & 255) | ((n + 1).min(255) << 8)
            } else if n > 3 {
                (held & 255) | ((n / 2).min(4) << 8)
            } else {
                b as u16 | 256
            };
        }
        if matches!(self.geometry, Geometry::Record { .. } | Geometry::Code) {
            let after = &mut self.after[mix(t.c4 & 0xFFFF, 3) as usize >> 16];
            *after = (*after << 8) | b;
        }
        for q in 0..2 {
            if self.match_len[q] > 0 {
                if self.at(self.match_at[q] as u32) == b {
                    self.match_len[q] += 1;
                    self.match_past[q] = (self.match_past[q] << 1) | 1;
                } else {
                    self.match_past[q] <<= 1;
                    // A repeat that was right five times in eight goes on.
                    self.match_len[q] = u32::from((self.match_past[q] & 255).count_ones() >= 5);
                }
                self.match_at[q] += 1;
            }
        }
        self.tail = Tail {
            c4: (t.c4 << 8) | b,
            c8: (t.c8 << 8) | (t.c4 >> 24),
            c12: (t.c12 << 8) | (t.c8 >> 24),
            c16: (t.c16 << 8) | (t.c12 >> 24),
            c20: (t.c20 << 8) | (t.c16 >> 24),
        };
        self.buf.push(b as u8);
        let pos = self.buf.len() as u32;
        let mut repeats = true;
        match self.geometry {
            Geometry::Text | Geometry::Table { .. } => self.lines.read(b, t.c4 & 255, pos),
            Geometry::Code => self.code.step(b),
            Geometry::Record { .. } | Geometry::Index { .. } | Geometry::Ink { .. } => {}
            Geometry::Number(n) => {
                repeats = n.row > 0;
                self.read_number(pos);
            }
        }
        if repeats {
            self.find_repeats(pos);
        }
        if K != DEEP {
            self.look_ahead();
        }
    }

    fn read_number(&mut self, pos: u32) {
        let n = self.samples.n;
        if pos < n.offset {
            return;
        }
        let rel = pos - n.offset;
        let (w, c) = (u32::from(n.width), u32::from(n.channels));
        self.samples.byte_of = rel % w;
        if rel.is_multiple_of(w) {
            if rel > 0 {
                self.samples.channel = (rel / w + c - 1) % c;
                if self.samples.signal {
                    self.samples.restore(&mut self.buf);
                }
                self.samples.learn_last(&self.buf, pos);
            }
            self.samples.channel = (rel / w) % c;
            self.samples.guess_next(&self.buf, pos);
        }
    }

    /// Look the last bytes up among all that was read.
    #[inline(always)]
    fn find_repeats(&mut self, pos: u32) {
        let t = self.tail;
        let short = mix(t.c4, t.c8 & 0xFFFF);
        let long = mix(mix(t.c4, t.c8), mix(t.c12, mix(t.c16, t.c20)));
        for (q, h) in [short, long].into_iter().enumerate() {
            if pos < REPEAT[q] {
                continue;
            }
            let slots = self.heads[q].len();
            let head = &mut self.heads[q][h as usize >> 11 & (slots - 1)];
            let before = *head as usize;
            if self.match_len[q] < 32 {
                *head = pos;
            }
            if self.match_len[q] == 0 && before > 0 {
                let same = alike(&self.buf, before, pos as usize);
                if same >= REPEAT[q] {
                    self.match_len[q] = same;
                    self.match_at[q] = before;
                }
            }
        }
    }
}

// --- the coder ----------------------------------------------------------

/// Gives nothing and takes nothing: what both sides know is only read.
struct Known;

impl Coder for Known {
    #[inline(always)]
    fn bit(&mut self, _: u32, bit: u32) -> u32 {
        bit
    }
}

#[inline(always)]
fn split(x1: u32, x2: u32, p: u32) -> u32 {
    x1 + ((u64::from(x2 - x1) * u64::from(p)) >> 16) as u32
}

/// Zeros past the end of a stretch a reader takes as said. A stream that
/// goes on further is none.
const UNSAID: usize = 64;

struct Writer {
    x1: u32,
    x2: u32,
    bytes: Vec<u8>,
}

impl Writer {
    /// End a stretch with the shortest tail the reader, who reads zeros past
    /// the end, still places between the two bounds. `from` is where the
    /// stretch began.
    fn close(&mut self, from: usize) {
        for k in 0..=4u32 {
            let unit = 1u64 << (32 - 8 * k);
            let v = (u64::from(self.x1) + unit - 1) & !(unit - 1);
            if v <= u64::from(self.x2) {
                self.bytes.extend((0..k).map(|q| (v >> (24 - 8 * q)) as u8));
                break;
            }
        }
        // Where the machine is sure for long, zeros without end stand here:
        // so many the reader takes as said.
        for _ in 0..UNSAID - 4 {
            if self.bytes.len() > from && self.bytes.last() == Some(&0) {
                self.bytes.pop();
            }
        }
        (self.x1, self.x2) = (0, u32::MAX);
    }
}

impl Coder for Writer {
    #[inline(always)]
    fn bit(&mut self, p: u32, bit: u32) -> u32 {
        let mid = split(self.x1, self.x2, p);
        if bit == 1 {
            self.x2 = mid;
        } else {
            self.x1 = mid + 1;
        }
        while (self.x1 ^ self.x2) & 0xFF00_0000 == 0 {
            self.bytes.push((self.x2 >> 24) as u8);
            self.x1 <<= 8;
            self.x2 = (self.x2 << 8) | 255;
        }
        bit
    }
}

struct Reader<'a> {
    x1: u32,
    x2: u32,
    x: u32,
    /// The code word holds the four bytes from here; past the end are zeros.
    at: usize,
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        let mut r = Self {
            x1: 0,
            x2: u32::MAX,
            x: 0,
            at: 0,
            bytes,
        };
        r.x = (0..4).fold(0, |x, k| (x << 8) | r.next(k));
        r
    }

    #[inline(always)]
    fn next(&self, i: usize) -> u32 {
        self.bytes.get(i).map_or(0, |&b| u32::from(b))
    }
}

impl Coder for Reader<'_> {
    #[inline(always)]
    fn bit(&mut self, p: u32, _: u32) -> u32 {
        let mid = split(self.x1, self.x2, p);
        let y = u32::from(self.x <= mid);
        if y == 1 {
            self.x2 = mid;
        } else {
            self.x1 = mid + 1;
        }
        while (self.x1 ^ self.x2) & 0xFF00_0000 == 0 {
            self.x1 <<= 8;
            self.x2 = (self.x2 << 8) | 255;
            self.at += 1;
            self.x = (self.x << 8) | self.next(self.at + 3);
        }
        y
    }
}

// --- lanes --------------------------------------------------------------

/// One scene, just handled.
#[derive(Debug, Clone, Copy)]
pub struct Scene<'a> {
    /// Its place, from 0.
    pub index: usize,
    /// Its bytes.
    pub content: &'a [u8],
    /// What is stored of it.
    pub difference: &'a [u8],
    /// A one at every bit the machine did not expect.
    pub missed: &'a [u8],
}

/// Watches the machine at its scenes.
pub trait Watch {
    /// A scene is done.
    fn scene(&mut self, scene: Scene<'_>);

    /// `bytes` more were read; the scenes they make are shown later.
    fn passed(&mut self, _bytes: usize) {}
}

/// Watches nothing.
#[derive(Debug, Clone, Copy, Default)]
pub struct Blind;

impl Watch for Blind {
    fn scene(&mut self, _: Scene<'_>) {}
}

/// How a machine is set up: both sides hold the same.
#[derive(Debug, Clone, Copy)]
pub struct Setup<'a> {
    /// The plane.
    pub geometry: Geometry,
    /// How readily it asks for whole bytes.
    pub haste: Haste,
    /// What it reads and does not write: the nearest bytes of other
    /// contents.
    pub near: &'a [u8],
    /// Where in the lane it reads which of them; the ones no turn takes come
    /// first of all.
    pub turns: &'a [Turn],
}

/// A machine stops before a byte it is to write and reads what is known of
/// the bytes around it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Turn {
    /// The byte of the lane.
    pub at: usize,
    /// How many bytes it reads.
    pub len: usize,
}

/// The known bytes of a lane that are still to be read.
struct Later<'a> {
    near: &'a [u8],
    turns: &'a [Turn],
}

impl<'a> Setup<'a> {
    /// The known bytes that come first, and the others.
    fn split(&self) -> Result<(&'a [u8], Later<'a>), MachineError> {
        let later = self.turns.iter().map(|t| t.len).sum::<usize>();
        let first = self.near.len().checked_sub(later);
        let (first, near) = self.near.split_at(first.ok_or(MachineError::Near)?);
        let turns = self.turns;
        Ok((first, Later { near, turns }))
    }
}

impl Later<'_> {
    /// Read what is to be read before byte `at`.
    #[inline(always)]
    fn read<const K: usize>(&mut self, at: usize, m: &mut Machine<K>) -> bool {
        self.turns.first().is_some_and(|t| t.at == at) && self.turn(m)
    }

    #[cold]
    fn turn<const K: usize>(&mut self, m: &mut Machine<K>) -> bool {
        let Some((t, later)) = self.turns.split_first() else {
            return false;
        };
        let (now, near) = self.near.split_at(t.len.min(self.near.len()));
        for &b in now {
            m.byte(u32::from(b), &mut Known);
        }
        (self.near, self.turns) = (near, later);
        true
    }
}

/// The bytes of a lane as differences.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Written {
    /// The differences, one part after another.
    pub bytes: Vec<u8>,
    /// The bytes of each part.
    pub parts: Vec<usize>,
    /// Where each scene's difference ends.
    pub ends: Vec<usize>,
}

/// Turn each whole sample after the offset around: little endian content is
/// read from its most telling byte.
fn turn_samples(content: &mut [u8], n: Number) {
    if n.swap && n.width > 1 {
        let from = (n.offset as usize).min(content.len());
        for sample in content[from..].chunks_exact_mut(usize::from(n.width)) {
            sample.reverse();
        }
    }
}

impl Geometry {
    /// The plane as it lies for bytes that begin `start` later.
    #[must_use]
    pub fn from(self, start: u64) -> Self {
        let Self::Number(n) = self else {
            return self;
        };
        let offset = u64::from(n.offset);
        let frame = u64::from(n.width) * u64::from(n.channels);
        if start <= offset {
            let offset = (offset - start) as u32;
            return Self::Number(Number { offset, ..n });
        }
        let passed = start - offset;
        let offset = (frame - passed % frame) % frame;
        let row = u64::from(n.row.max(1));
        Self::Number(Number {
            offset: offset as u32,
            phase: ((u64::from(n.phase) + passed + offset) % row) as u32,
            ..n
        })
    }
}

/// Lines of four rows for so much content.
const fn lines_for(len: usize) -> usize {
    match len {
        0..=49_152 => 1 << 14,
        49_153..=1_048_576 => 1 << 16,
        _ => 1 << 17,
    }
}

/// A machine that has read the near bytes. `len` bytes follow.
fn start<const K: usize>(setup: Setup<'_>, len: usize) -> Result<Machine<K>, MachineError> {
    if matches!(setup.geometry, Geometry::Number(_)) && !setup.near.is_empty() {
        return Err(MachineError::Near);
    }
    let room_for = len + setup.near.len();
    let mut m = Machine::new(setup.geometry, setup.haste, room_for, lines_for(room_for))?;
    for &b in setup.split()?.0 {
        m.byte(u32::from(b), &mut Known);
    }
    Ok(m)
}

/// The shape of pixels whose samples are bytes: the pixel model reads those.
fn pixels(geometry: Geometry) -> Option<Shape> {
    let Geometry::Number(n) = geometry else {
        return None;
    };
    let shape = Shape {
        offset: n.offset as usize,
        row: n.row as usize,
        channels: usize::from(n.channels),
        phase: n.phase as usize,
    };
    (n.width == 1 && n.row > 0 && shape.fits()).then_some(shape)
}

/// Show the scenes of a lane of pixels.
fn show_pixels(
    lane: &[u8],
    differences: &[u8],
    missed: &[u8],
    ends: &[usize],
    watch: &mut dyn Watch,
) {
    let mut before = 0;
    for (index, (scene, &end)) in lane.chunks(SCENE_BYTES).zip(ends).enumerate() {
        let from = index * SCENE_BYTES;
        watch.scene(Scene {
            index,
            content: scene,
            difference: &differences[before.min(end)..end],
            missed: &missed[from..from + scene.len()],
        });
        before = end;
    }
}

/// A lane of pixels goes in one stretch: the first part says all of it.
fn write_pixels(lane: &[u8], parts: &[usize], shape: Shape, watch: &mut dyn Watch) -> Written {
    let w = pixel::write(lane, shape, SCENE_BYTES);
    show_pixels(lane, &w.differences, &w.missed, &w.ends, watch);
    let mut stored = vec![0; parts.len()];
    if let Some(first) = stored.first_mut() {
        *first = w.differences.len();
    }
    Written {
        bytes: w.differences,
        parts: stored,
        ends: w.ends,
    }
}

fn read_pixels(
    differences: &[u8],
    parts: &[(usize, usize)],
    shape: Shape,
    watch: &mut dyn Watch,
) -> Result<(Vec<u8>, Vec<usize>), MachineError> {
    let len = parts.iter().map(|s| s.0).sum();
    let r = pixel::read(differences, len, shape, SCENE_BYTES).ok_or(MachineError::Short)?;
    watch.passed(len);
    show_pixels(&r.lane, differences, &r.missed, &r.ends, watch);
    Ok((r.lane, r.ends))
}

/// Write the bytes of a lane as differences. `parts` are the lengths that
/// stand together in the content: whole scenes, except at its very end. The
/// machine goes on from part to part; each part's differences stand alone.
///
/// # Errors
///
/// [`MachineError`] for a geometry or near bytes the machine refuses, and
/// for parts that do not add up.
pub fn write(
    lane: &[u8],
    parts: &[usize],
    setup: Setup<'_>,
    watch: &mut dyn Watch,
) -> Result<Written, MachineError> {
    if parts.iter().sum::<usize>() != lane.len() {
        return Err(MachineError::Short);
    }
    if let Some(shape) = pixels(setup.geometry) {
        if !setup.near.is_empty() {
            return Err(MachineError::Near);
        }
        return Ok(write_pixels(lane, parts, shape, watch));
    }
    if matches!(setup.geometry, Geometry::Number(_)) {
        write_with(start::<9>(setup, lane.len())?, lane, parts, setup, watch)
    } else if setup.haste == Haste::Deep {
        write_with(deep::start(setup)?, lane, parts, setup, watch)
    } else {
        write_with(start::<11>(setup, lane.len())?, lane, parts, setup, watch)
    }
}

fn write_with<const K: usize>(
    mut m: Machine<K>,
    lane: &[u8],
    parts: &[usize],
    setup: Setup<'_>,
    watch: &mut dyn Watch,
) -> Result<Written, MachineError> {
    let turned = match setup.geometry {
        Geometry::Number(n) if n.swap => {
            let mut turned = lane.to_vec();
            turn_samples(&mut turned, n);
            Some(turned)
        }
        _ => None,
    };
    let bytes = turned.as_deref().unwrap_or(lane);
    let mut out = Writer {
        x1: 0,
        x2: u32::MAX,
        bytes: Vec::with_capacity(lane.len() / 4 + 64),
    };
    let mut done = Written::default();
    let mut missed = Vec::with_capacity(SCENE_BYTES);
    let width = usize::from(m.samples.n.width);
    let signal = matches!(setup.geometry, Geometry::Number(n) if n.row == 0);
    let mut folded = None;
    let mut later = setup.split()?.1;
    let (mut index, mut at) = (0, 0);
    for part in parts {
        let (from, end) = (out.bytes.len(), at + part);
        while at < end {
            let scene = at..(at + SCENE_BYTES).min(end);
            let before = out.bytes.len();
            missed.clear();
            for i in scene.clone() {
                later.read(i, &mut m);
                let mut c = bytes[i];
                if signal && m.numbers() {
                    let j = m.samples.byte_of as usize;
                    if j == 0 {
                        folded = bytes.get(i..i + width).map(|s| m.samples.to_residual(s));
                    }
                    c = folded.map_or(c, |f| f[j & 3]);
                }
                missed.push(m.byte(u32::from(c), &mut out).1);
            }
            if scene.end == end {
                out.close(from);
                // The tail of a part may be shorter than what was out before.
                let most = out.bytes.len();
                done.ends.iter_mut().for_each(|e| *e = most.min(*e));
            }
            let before = before.min(out.bytes.len());
            watch.scene(Scene {
                index,
                content: &lane[scene.clone()],
                difference: &out.bytes[before..],
                missed: &missed,
            });
            done.ends.push(out.bytes.len());
            index += 1;
            at = scene.end;
        }
        done.parts.push(out.bytes.len() - from);
    }
    done.bytes = out.bytes;
    Ok(done)
}

/// Read a lane back from its differences: `parts` are the lengths and the
/// bytes of each. Returns the lane's bytes and where each scene's difference
/// ends.
///
/// # Errors
///
/// [`MachineError`] for what [`write`] refuses and for differences that are
/// not as long as the parts say.
pub fn read(
    differences: &[u8],
    parts: &[(usize, usize)],
    setup: Setup<'_>,
    watch: &mut dyn Watch,
) -> Result<(Vec<u8>, Vec<usize>), MachineError> {
    if parts.iter().map(|s| s.1).sum::<usize>() != differences.len() {
        return Err(MachineError::Short);
    }
    if let Some(shape) = pixels(setup.geometry) {
        if !setup.near.is_empty() {
            return Err(MachineError::Near);
        }
        return read_pixels(differences, parts, shape, watch);
    }
    let len = parts.iter().map(|s| s.0).sum();
    if matches!(setup.geometry, Geometry::Number(_)) {
        read_with(start::<9>(setup, len)?, differences, parts, setup, watch)
    } else if setup.haste == Haste::Deep {
        read_with(deep::start(setup)?, differences, parts, setup, watch)
    } else {
        read_with(start::<11>(setup, len)?, differences, parts, setup, watch)
    }
}

fn read_with<const K: usize>(
    mut m: Machine<K>,
    differences: &[u8],
    parts: &[(usize, usize)],
    setup: Setup<'_>,
    watch: &mut dyn Watch,
) -> Result<(Vec<u8>, Vec<usize>), MachineError> {
    let len = parts.iter().map(|s| s.0).sum();
    let mut later = setup.split()?.1;
    // The lane so far, and where in what the machine has read it goes on.
    let mut lane = Vec::with_capacity(len);
    let mut known = m.buf.len();
    let mut missed = Vec::with_capacity(len);
    let mut ends = Vec::new();
    let mut at = 0;
    for &(len, stored) in parts {
        let mut r = Reader::new(&differences[at..at + stored]);
        let mut left = len;
        while left > 0 {
            let n = left.min(SCENE_BYTES);
            left -= n;
            for _ in 0..n {
                let read = m.buf.len();
                if later.read(missed.len(), &mut m) {
                    lane.extend_from_slice(&m.buf[known..read]);
                    known = m.buf.len();
                }
                missed.push(m.byte(0, &mut r).1);
            }
            if r.at > stored + UNSAID {
                return Err(MachineError::Short);
            }
            ends.push(at + if left == 0 { stored } else { r.at.min(stored) });
            watch.passed(n);
        }
        if r.at + 4 < stored {
            return Err(MachineError::Short);
        }
        at += stored;
    }
    lane.extend_from_slice(&m.buf[known..]);
    if let Geometry::Number(n) = setup.geometry {
        turn_samples(&mut lane, n);
    }
    let (mut before, mut from, mut index) = (0, 0, 0);
    for &(len, _) in parts {
        for scene in lane[from..from + len].chunks(SCENE_BYTES) {
            let end = ends[index];
            watch.scene(Scene {
                index,
                content: scene,
                difference: &differences[before.min(end)..end],
                missed: &missed[from..from + scene.len()],
            });
            from += scene.len();
            index += 1;
            before = end;
        }
    }
    Ok((lane, ends))
}
