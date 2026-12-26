//! The Group 4 writer: it gives a scanned page of a PDF or TIFF its own bytes
//! back. The page is opened to pixels, one bit each, 1 is ink, and lies on its
//! own plane of the difference machine; [`group4`] is the way home.
//!
//! The rest of the module finds such streams, reads them and frames an opened
//! one. A stream is opened only where one of the two rules gives its bits
//! back; what follows the last row travels as it is.

use crate::video::{put_varint, take_varint};

/// One page: rows of `width` pixels, the first pixel in the top bit of a byte,
/// every row filled up with zeros to a whole byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// Pixels in a row.
    pub width: u32,
    /// Rows.
    pub height: u32,
    /// The rows.
    pub bits: Vec<u8>,
}

/// Run lengths of ITU-T T.4: 0 to 63, then 64, 128 up to 2 560. An entry is
/// the code behind a leading 1.
#[rustfmt::skip]
const WHITE: [u16; 104] = [
    309, 71, 23, 24, 27, 28, 30, 31, 51, 52, 39, 40, 72, 67, 116, 117, 106, 107, 167, 140, 136,
    151, 131, 132, 168, 171, 147, 164, 152, 258, 259, 282, 283, 274, 275, 276, 277, 278, 279, 296,
    297, 298, 299, 300, 301, 260, 261, 266, 267, 338, 339, 340, 341, 292, 293, 344, 345, 346, 347,
    330, 331, 306, 307, 308, 59, 50, 87, 183, 310, 311, 356, 357, 360, 359, 716, 717, 722, 723,
    724, 725, 726, 727, 728, 729, 730, 731, 664, 665, 666, 88, 667, 2056, 2060, 2061, 4114, 4115,
    4116, 4117, 4118, 4119, 4124, 4125, 4126, 4127,
];
#[rustfmt::skip]
const BLACK: [u16; 104] = [
    1079, 10, 7, 6, 11, 19, 18, 35, 69, 68, 132, 133, 135, 260, 263, 536, 1047, 1048, 1032, 2151,
    2152, 2156, 2103, 2088, 2071, 2072, 4298, 4299, 4300, 4301, 4200, 4201, 4202, 4203, 4306,
    4307, 4308, 4309, 4310, 4311, 4204, 4205, 4314, 4315, 4180, 4181, 4182, 4183, 4196, 4197,
    4178, 4179, 4132, 4151, 4152, 4135, 4136, 4184, 4185, 4139, 4140, 4186, 4198, 4199, 1039,
    4296, 4297, 4187, 4147, 4148, 4149, 8300, 8301, 8266, 8267, 8268, 8269, 8306, 8307, 8308,
    8309, 8310, 8311, 8274, 8275, 8276, 8277, 8282, 8283, 8292, 8293, 2056, 2060, 2061, 4114,
    4115, 4116, 4117, 4118, 4119, 4124, 4125, 4126, 4127,
];

#[derive(Default)]
struct Bits {
    out: Vec<u8>,
    len: usize,
}

impl Bits {
    fn put(&mut self, code: u16) {
        for i in (0..15 - code.leading_zeros()).rev() {
            if self.len.is_multiple_of(8) {
                self.out.push(0);
            }
            if let Some(b) = self.out.last_mut().filter(|_| code >> i & 1 == 1) {
                *b |= 128 >> (self.len % 8);
            }
            self.len += 1;
        }
    }
    fn run(&mut self, mut n: usize, ink: bool) {
        let t = if ink { &BLACK } else { &WHITE };
        while n >= 2_560 {
            self.put(t[103]);
            n -= 2_560;
        }
        if n >= 64 {
            self.put(t[63 + n / 64]);
        }
        self.put(t[n % 64]);
    }
}

/// Which rule the writer of a Group 4 stream followed. Both are legal; the
/// second is what Adobe's PDF writers do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Rule {
    /// ITU-T T.6 as it stands.
    Plain = 0,
    /// Before a pass, look on: when five passes in a row do not end in a
    /// vertical mode, one horizontal mode is written instead.
    LookAhead = 1,
}

/// The page as a Group 4 stream, without its end mark, and its length in bits.
/// What follows in the file (end mark, filling) is at most a few bytes and is
/// kept as it is.
#[must_use]
pub fn group4(p: &Page, rule: Rule) -> (Vec<u8>, usize) {
    let w = p.width as usize;
    // The first pixel from `x` on whose colour is not `c`.
    let end = |l: &[bool], x: usize, c: bool| (x..w).find(|x| l[*x] != c).unwrap_or(w);
    // The first change to the other colour right of `x`, and the one after it.
    let changes = |l: &[bool], x: isize, c: bool| {
        let first = ((x + 1) as usize..w)
            .find(|x| l[*x] != c && (if *x > 0 { l[*x - 1] } else { false }) == c);
        let first = first.unwrap_or(w);
        (first, end(l, first, !c))
    };
    let mut out = Bits::default();
    let mut above = vec![false; w];
    for r in p.bits.chunks(w.div_ceil(8)) {
        let line: Vec<bool> = (0..w).map(|x| r[x / 8] >> (7 - x % 8) & 1 == 1).collect();
        let (mut at, mut c) = (-1isize, false);
        while at < w as isize {
            let from = at.max(0) as usize;
            let a1 = end(&line, from, c);
            let (b1, b2) = changes(&above, at, c);
            let shift = |b: usize| a1 as isize - b as isize;
            let mut pass = b2 < a1;
            let mut flat = !pass && shift(b1).abs() > 3;
            if pass && rule == Rule::LookAhead {
                let mut q = b2;
                let ends = (0..5).find_map(|_| {
                    let (e1, e2) = changes(&above, q as isize, c);
                    q = e2;
                    (e2 >= a1).then(|| shift(e1).abs() <= 3)
                });
                flat = ends != Some(true);
                pass = !flat;
            }
            if pass {
                out.put(0b1_0001);
                at = b2 as isize;
            } else if flat {
                let a2 = end(&line, a1, !c);
                out.put(0b1_001);
                out.run(a1 - from, c);
                out.run(a2 - a1, !c);
                at = a2 as isize;
            } else {
                out.put(match shift(b1) {
                    0 => 0b1_1,
                    1 => 0b1_011,
                    -1 => 0b1_010,
                    2 => 0b1_000011,
                    -2 => 0b1_000010,
                    3 => 0b1_0000011,
                    _ => 0b1_0000010,
                });
                at = a1 as isize;
                c = !c;
            }
        }
        above = line;
    }
    (out.out, out.len)
}

// --- the reader ---------------------------------------------------------

/// How an opened page begins; no opened photograph, film or font does.
pub const FIRST: u8 = 7;
/// The most bytes of rows one stream may open to: a page of white costs a bit
/// a row, and a small file must not fill the phone.
const MOST_ROWS: usize = 32 << 20;
/// A stream shorter than this stays closed.
const LEAST: usize = 512;
/// The most streams of one content.
const MOST_PLACES: usize = 1 << 14;
/// Codes are at most so many bits.
const LONGEST_CODE: u32 = 13;

/// From a code behind a leading 1 to its entry, for both colours.
struct Codes([Vec<u8>; 2]);

impl Codes {
    fn new() -> Self {
        Self([&WHITE, &BLACK].map(|table| {
            let mut of = vec![255u8; 1 << (LONGEST_CODE + 1)];
            for (n, &code) in (0u8..).zip(table) {
                of[usize::from(code)] = n;
            }
            of
        }))
    }
}

struct Stream<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Stream<'_> {
    fn bit(&mut self) -> Option<u32> {
        let byte = *self.bytes.get(self.at / 8)?;
        let bit = byte >> (7 - self.at % 8) & 1;
        self.at += 1;
        Some(u32::from(bit))
    }

    /// A run of white or of ink.
    fn run(&mut self, codes: &[u8]) -> Option<usize> {
        let mut all = 0;
        loop {
            let mut code = 1usize;
            let n = loop {
                code = code << 1 | self.bit()? as usize;
                let n = *codes.get(code)?;
                if n != 255 {
                    break usize::from(n);
                }
            };
            if n < 64 {
                return Some(all + n);
            }
            all += (n - 63) * 64;
            if all > 1 << 16 {
                return None;
            }
        }
    }
}

/// How a row goes on.
enum Mode {
    Pass,
    Flat,
    Shift(isize),
}

fn mode(s: &mut Stream<'_>) -> Option<Mode> {
    let mut zeros = 0;
    while s.bit()? == 0 {
        zeros += 1;
        if zeros > 5 {
            // The end mark, or something no page holds.
            return None;
        }
    }
    let side = |s: &mut Stream<'_>, n: isize| Some(if s.bit()? == 1 { n } else { -n });
    Some(match zeros {
        0 => Mode::Shift(0),
        1 => Mode::Shift(side(s, 1)?),
        2 => Mode::Flat,
        3 => Mode::Pass,
        4 => Mode::Shift(side(s, 2)?),
        _ => Mode::Shift(side(s, 3)?),
    })
}

/// One row by the row above it; both are the places where the colour changes,
/// the first of them from white to ink.
fn row(s: &mut Stream<'_>, codes: &Codes, above: &[usize], w: usize) -> Option<Vec<usize>> {
    let mut out: Vec<usize> = Vec::new();
    // Two changes in one place are none.
    let mut change = |at: usize| {
        if out.last() == Some(&at) {
            out.pop();
        } else if at < w {
            out.push(at);
        }
    };
    let (mut at, mut ink, mut near) = (-1isize, false, 0usize);
    while at < w as isize {
        // The first change above, right of `at`, to the other colour.
        while near > 0 && above.get(near - 1).is_some_and(|b| *b as isize > at) {
            near -= 1;
        }
        while above.get(near).is_some_and(|b| *b as isize <= at) {
            near += 1;
        }
        let b1 = near + usize::from((near % 2 == 1) != ink);
        let place = |i: usize| above.get(i).copied().unwrap_or(w);
        match mode(s)? {
            Mode::Pass => at = place(b1 + 1) as isize,
            Mode::Shift(by) => {
                let to = place(b1) as isize + by;
                if to < at.max(0) || to > w as isize {
                    return None;
                }
                change(to as usize);
                at = to;
                ink = !ink;
            }
            Mode::Flat => {
                let from = at.max(0) as usize;
                let middle = from + s.run(&codes.0[usize::from(ink)])?;
                let to = middle + s.run(&codes.0[usize::from(!ink)])?;
                if to > w {
                    return None;
                }
                change(middle);
                change(to);
                at = to as isize;
            }
        }
    }
    Some(out)
}

/// The page a Group 4 stream of rows of `width` pixels holds, as far as whole
/// rows go, and its length in bits.
#[must_use]
pub fn read(stream: &[u8], width: u32) -> Option<(Page, usize)> {
    if width == 0 || width > 65_535 {
        return None;
    }
    let w = width as usize;
    let codes = Codes::new();
    let mut s = Stream {
        bytes: stream,
        at: 0,
    };
    let (mut bits, mut above, mut height, mut end) = (Vec::new(), Vec::new(), 0, 0);
    while let Some(line) = row(&mut s, &codes, &above, w) {
        let from = bits.len();
        bits.resize(from + w.div_ceil(8), 0u8);
        if bits.len() > MOST_ROWS {
            return None;
        }
        for ink in line.chunks(2) {
            let to = ink.get(1).copied().unwrap_or(w);
            let mut x = ink[0];
            while x < to {
                let n = (8 - x % 8).min(to - x);
                bits[from + x / 8] |= (0xFFu8 >> (x % 8)) & (0xFFu16 << (8 - x % 8 - n)) as u8;
                x += n;
            }
        }
        above = line;
        height += 1;
        end = s.at;
    }
    (height > 0).then_some((
        Page {
            width,
            height,
            bits,
        },
        end,
    ))
}

// --- an opened page -----------------------------------------------------

/// The page `held` holds, framed: how its writer worked, its sides, what
/// follows its last row, and the rows. `None` when neither rule gives it
/// back.
#[must_use]
pub fn open(held: &[u8], width: u32) -> Option<Vec<u8>> {
    let (page, bits) = read(held, width)?;
    let tail = &held[bits / 8..];
    if tail.len() * 8 > held.len() + 64 {
        return None;
    }
    [Rule::Plain, Rule::LookAhead].into_iter().find_map(|rule| {
        let (coded, len) = group4(&page, rule);
        let whole = bits / 8;
        let odd = bits % 8;
        let same = len == bits
            && coded[..whole] == held[..whole]
            && (odd == 0 || (coded[whole] ^ held[whole]) >> (8 - odd) == 0);
        same.then(|| {
            let mut out = vec![FIRST, rule as u8];
            for n in [page.width, page.height, tail.len() as u32] {
                put_varint(&mut out, u64::from(n));
            }
            out.extend_from_slice(tail);
            out.extend_from_slice(&page.bits);
            out
        })
    })
}

/// Whether `shown` is an opened page.
#[must_use]
pub fn is(shown: &[u8]) -> bool {
    shown.first() == Some(&FIRST)
}

/// The stream an opened page was. `None` when `shown` is none, or what comes
/// back is not `held` bytes long.
#[must_use]
pub fn close(shown: &[u8], held: u64) -> Option<Vec<u8>> {
    let (&[first, rule], mut rest) = shown.split_first_chunk::<2>()?;
    let rule = match (first, rule) {
        (FIRST, 0) => Rule::Plain,
        (FIRST, 1) => Rule::LookAhead,
        _ => return None,
    };
    let mut small = || u32::try_from(take_varint(&mut rest)?).ok();
    let (width, height, tail) = (small()?, small()?, small()? as usize);
    let (tail, bits) = rest.split_at_checked(tail)?;
    let row = (width as usize).div_ceil(8);
    let sides = (1..=65_535).contains(&width) && bits.len() <= MOST_ROWS;
    if !sides || bits.len() != row.checked_mul(height as usize)? {
        return None;
    }
    let page = Page {
        width,
        height,
        bits: bits.to_vec(),
    };
    let (mut out, len) = group4(&page, rule);
    // The tail begins with the byte the last code ends in.
    out.truncate(len / 8);
    out.extend_from_slice(tail);
    (out.len() as u64 == held).then_some(out)
}

// --- finding ------------------------------------------------------------

/// The Group 4 streams of a PDF or a TIFF: where each starts, its bytes, and
/// the pixels of its rows.
#[must_use]
pub fn places(content: &[u8]) -> Vec<(usize, usize, u32)> {
    let mut out = if content.starts_with(b"%PDF") {
        in_pdf(content)
    } else {
        in_tiff(content).unwrap_or_default()
    };
    out.retain(|p| p.1 >= LEAST);
    out.sort_unstable();
    out.dedup();
    let mut end = 0;
    out.retain(|p| {
        let apart = p.0 >= end;
        if apart {
            end = p.0 + p.1;
        }
        apart
    });
    out
}

fn find(b: &[u8], what: &[u8]) -> Option<usize> {
    b.windows(what.len()).position(|w| w == what)
}

/// The number behind the last `name` of a dictionary.
fn number(of: &[u8], name: &[u8]) -> Option<i64> {
    let at = of.windows(name.len()).rposition(|w| w == name)? + name.len();
    let rest = of.get(at..)?;
    let from = rest.iter().position(|b| !b.is_ascii_whitespace())?;
    let (minus, from) = match rest.get(from)? {
        b'-' => (true, from + 1),
        _ => (false, from),
    };
    let digits = rest[from..].iter().take_while(|b| b.is_ascii_digit());
    let digits: Vec<u8> = digits.copied().take(10).collect();
    let n: i64 = std::str::from_utf8(&digits).ok()?.parse().ok()?;
    Some(if minus { -n } else { n })
}

fn in_pdf(b: &[u8]) -> Vec<(usize, usize, u32)> {
    const NAME: &[u8] = b"/CCITTFaxDecode";
    /// A dictionary is shorter than this on either side of the name.
    const REACH: usize = 2_048;
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(step) = find(&b[i..], NAME) {
        let name = i + step;
        i = name + NAME.len();
        let one = || {
            let before = &b[name.saturating_sub(REACH)..name];
            let starts = before.windows(4).rposition(|w| w == b" obj")?;
            let ahead = &b[name..b.len().min(name + REACH)];
            let ends = find(ahead, b"stream")?;
            let of = [&before[starts..], &ahead[..ends]].concat();
            // Only what stands under this one filter, its rows end to end.
            let other = [&b"/FlateDecode"[..], b"/ASCII", b"/LZWDecode", b"/Crypt"];
            let filled = find(&of, b"/EncodedByteAlign")
                .is_some_and(|at| find(&of[at..of.len().min(at + 24)], b"true").is_some());
            if filled || other.iter().any(|f| find(&of, f).is_some()) || number(&of, b"/K")? >= 0 {
                return None;
            }
            let width = number(&of, b"/Columns").unwrap_or(1_728);
            let mut from = name + ends + 6;
            from += usize::from(b.get(from) == Some(&b'\r'));
            from += usize::from(b.get(from) == Some(&b'\n'));
            let used = find(b.get(from..)?, b"endstream")?;
            Some((from, used, u32::try_from(width).ok()?))
        };
        if let Some(place) = one() {
            i = place.0 + place.1;
            out.push(place);
        }
        if out.len() >= MOST_PLACES {
            break;
        }
    }
    out
}

fn in_tiff(b: &[u8]) -> Option<Vec<(usize, usize, u32)>> {
    let little = match b.get(..4)? {
        b"II*\0" => true,
        b"MM\0*" => false,
        _ => return None,
    };
    let int = |at: usize, n: usize| {
        let bytes = b.get(at..at.checked_add(n)?)?;
        let join = |v: usize, b: &u8| v << 8 | usize::from(*b);
        Some(if little {
            bytes.iter().rev().fold(0, join)
        } else {
            bytes.iter().fold(0, join)
        })
    };
    let mut out = Vec::new();
    let mut at = int(4, 4)?;
    // Pages in a circle end here too.
    for _ in 0..4_096 {
        if at == 0 || out.len() >= MOST_PLACES {
            break;
        }
        let count = int(at, 2)?;
        let entry = |tag: usize| {
            (0..count)
                .map(|k| at + 2 + 12 * k)
                .find(|e| int(*e, 2) == Some(tag))
        };
        // The values of an entry, short or long.
        let values = |tag: usize| -> Option<Vec<usize>> {
            let e = entry(tag)?;
            let size = match int(e + 2, 2)? {
                3 => 2,
                4 => 4,
                _ => return None,
            };
            let n = int(e + 4, 4)?.min(MOST_PLACES);
            let from = if n * size <= 4 { e + 8 } else { int(e + 8, 4)? };
            (0..n).map(|k| int(from + k * size, size)).collect()
        };
        let one =
            |tag: usize, by: usize| values(tag).and_then(|v| v.first().copied()).unwrap_or(by);
        let plain = one(259, 1) == 4 && one(266, 1) == 1 && one(258, 1) == 1 && one(277, 1) == 1;
        if plain {
            let strips = values(273).zip(values(279));
            let width = u32::try_from(one(256, 0)).ok()?;
            for (from, used) in strips.into_iter().flat_map(|(f, u)| f.into_iter().zip(u)) {
                if b.get(from..).is_some_and(|b| b.len() >= used) {
                    out.push((from, used, width));
                }
            }
        }
        at = int(at + 2 + 12 * count, 4)?;
    }
    Some(out)
}

#[cfg(test)]
#[path = "fax_tests.rs"]
mod tests;
