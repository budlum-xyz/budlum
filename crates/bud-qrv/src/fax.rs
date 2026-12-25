//! The Group 4 writer: it gives a scanned page of a PDF or TIFF its own bytes
//! back. The page is opened to pixels, one bit each, 1 is ink, and lies on its
//! own plane of the difference machine; this is the way home.

/// One page: rows of `width` pixels, the first pixel in the top bit of a byte,
/// every row filled up with zeros to a whole byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    pub width: u32,
    pub height: u32,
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
pub fn group4(p: &Page, rule: Rule) -> (Vec<u8>, usize) {
    let w = p.width as usize;
    // The first pixel from `x` on whose colour is not `c`.
    let end = |l: &[bool], x: usize, c: bool| (x..w).find(|x| l[*x] != c).unwrap_or(w);
    // The first change to the other colour right of `x`, and the one after it.
    let changes = |l: &[bool], x: isize, c: bool| {
        let first = ((x + 1) as usize..w).find(|x| l[*x] != c && (if *x > 0 { l[*x - 1] } else { false }) == c);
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

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
