//! QR symbols, exactly: ISO/IEC 18004, byte mode, error correction level L.
//!
//! A symbol is a function of its payload and its version. [`draw`] computes
//! the modules, [`read`] computes the payload back and repairs up to 7% of
//! the codewords, so a scene that was shown, printed or damaged still reads.
//! The writer always uses mask 0: symbols of one version then differ only
//! where their bytes differ, and the difference of two symbols is itself a
//! symbol ([`difference`]).

/// Why a symbol was not drawn or read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QrError {
    /// The payload does not fit the version, or no version.
    TooLong(usize),
    /// Not a square symbol side: 21, 25, ..., 177.
    Side(usize),
    /// The format cells name no level L mask.
    Format,
    /// More codewords are damaged than the symbol can repair.
    Damaged,
    /// The symbol does not carry one byte mode segment.
    NotBytes,
}

impl std::fmt::Display for QrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLong(n) => write!(f, "{n} bytes do not fit the symbol"),
            Self::Side(n) => write!(f, "{n} modules is not a symbol side"),
            Self::Format => write!(f, "the format cells do not read"),
            Self::Damaged => write!(f, "too much of the symbol is damaged"),
            Self::NotBytes => write!(f, "the symbol does not carry bytes"),
        }
    }
}

impl std::error::Error for QrError {}

/// A drawn symbol: `side` by `side` modules, 1 for dark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Symbol {
    /// Modules on a side.
    pub side: usize,
    /// The modules, row by row.
    pub modules: Vec<u8>,
}

/// Total codewords, check codewords in a block, then data codewords and
/// count of the short and of the long blocks. Level L, by version.
const BLOCKS: [(u16, u8, u8, u8, u8, u8); 40] = [
    (26, 7, 19, 1, 0, 0),
    (44, 10, 34, 1, 0, 0),
    (70, 15, 55, 1, 0, 0),
    (100, 20, 80, 1, 0, 0),
    (134, 26, 108, 1, 0, 0),
    (172, 18, 68, 2, 0, 0),
    (196, 20, 78, 2, 0, 0),
    (242, 24, 97, 2, 0, 0),
    (292, 30, 116, 2, 0, 0),
    (346, 18, 68, 2, 69, 2),
    (404, 20, 81, 4, 0, 0),
    (466, 24, 92, 2, 93, 2),
    (532, 26, 107, 4, 0, 0),
    (581, 30, 115, 3, 116, 1),
    (655, 22, 87, 5, 88, 1),
    (733, 24, 98, 5, 99, 1),
    (815, 28, 107, 1, 108, 5),
    (901, 30, 120, 5, 121, 1),
    (991, 28, 113, 3, 114, 4),
    (1085, 28, 107, 3, 108, 5),
    (1156, 28, 116, 4, 117, 4),
    (1258, 28, 111, 2, 112, 7),
    (1364, 30, 121, 4, 122, 5),
    (1474, 30, 117, 6, 118, 4),
    (1588, 26, 106, 8, 107, 4),
    (1706, 28, 114, 10, 115, 2),
    (1828, 30, 122, 8, 123, 4),
    (1921, 30, 117, 3, 118, 10),
    (2051, 30, 116, 7, 117, 7),
    (2185, 30, 115, 5, 116, 10),
    (2323, 30, 115, 13, 116, 3),
    (2465, 30, 115, 17, 0, 0),
    (2611, 30, 115, 17, 116, 1),
    (2761, 30, 115, 13, 116, 6),
    (2876, 30, 121, 12, 122, 7),
    (3034, 30, 121, 6, 122, 14),
    (3196, 30, 122, 17, 123, 4),
    (3362, 30, 122, 4, 123, 18),
    (3532, 30, 117, 20, 118, 4),
    (3706, 30, 118, 19, 119, 6),
];

/// Alignment pattern centres by version, zero padded.
const CENTRES: [[u8; 7]; 40] = [
    [0, 0, 0, 0, 0, 0, 0],
    [6, 18, 0, 0, 0, 0, 0],
    [6, 22, 0, 0, 0, 0, 0],
    [6, 26, 0, 0, 0, 0, 0],
    [6, 30, 0, 0, 0, 0, 0],
    [6, 34, 0, 0, 0, 0, 0],
    [6, 22, 38, 0, 0, 0, 0],
    [6, 24, 42, 0, 0, 0, 0],
    [6, 26, 46, 0, 0, 0, 0],
    [6, 28, 50, 0, 0, 0, 0],
    [6, 30, 54, 0, 0, 0, 0],
    [6, 32, 58, 0, 0, 0, 0],
    [6, 34, 62, 0, 0, 0, 0],
    [6, 26, 46, 66, 0, 0, 0],
    [6, 26, 48, 70, 0, 0, 0],
    [6, 26, 50, 74, 0, 0, 0],
    [6, 30, 54, 78, 0, 0, 0],
    [6, 30, 56, 82, 0, 0, 0],
    [6, 30, 58, 86, 0, 0, 0],
    [6, 34, 62, 90, 0, 0, 0],
    [6, 28, 50, 72, 94, 0, 0],
    [6, 26, 50, 74, 98, 0, 0],
    [6, 30, 54, 78, 102, 0, 0],
    [6, 28, 54, 80, 106, 0, 0],
    [6, 32, 58, 84, 110, 0, 0],
    [6, 30, 58, 86, 114, 0, 0],
    [6, 34, 62, 90, 118, 0, 0],
    [6, 26, 50, 74, 98, 122, 0],
    [6, 30, 54, 78, 102, 126, 0],
    [6, 26, 52, 78, 104, 130, 0],
    [6, 30, 56, 82, 108, 134, 0],
    [6, 34, 60, 86, 112, 138, 0],
    [6, 30, 58, 86, 114, 142, 0],
    [6, 34, 62, 90, 118, 146, 0],
    [6, 30, 54, 78, 102, 126, 150],
    [6, 24, 50, 76, 102, 128, 154],
    [6, 28, 54, 80, 106, 132, 158],
    [6, 32, 58, 84, 110, 136, 162],
    [6, 26, 54, 82, 110, 138, 166],
    [6, 30, 58, 86, 114, 142, 170],
];

// --- GF(256), x^8 + x^4 + x^3 + x^2 + 1 ----------------------------------

struct Field {
    exp: [u8; 512],
    log: [u8; 256],
}

const FIELD: Field = {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x = 1u16;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= 0x11D;
        }
        i += 1;
    }
    Field { exp, log }
};

#[inline]
fn times(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let at = usize::from(FIELD.log[usize::from(a)]) + usize::from(FIELD.log[usize::from(b)]);
    FIELD.exp[at]
}

fn over(a: u8, b: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    let at = usize::from(FIELD.log[usize::from(a)]) + 255 - usize::from(FIELD.log[usize::from(b)]);
    FIELD.exp[at]
}

fn power(e: usize) -> u8 {
    FIELD.exp[e % 255]
}

/// The generator polynomial of `n` check codewords, highest power first,
/// without its leading one.
fn generator(n: usize) -> Vec<u8> {
    let mut g = vec![1u8];
    for i in 0..n {
        let root = power(i);
        let mut next = vec![0u8; g.len() + 1];
        for (k, &c) in g.iter().enumerate() {
            next[k] ^= c;
            next[k + 1] ^= times(c, root);
        }
        g = next;
    }
    g.remove(0);
    g
}

/// The multiples of a generator: what one lead byte adds to the check
/// codewords, 32 bytes in four words.
type Multiples = Box<[[u64; 4]; 256]>;

fn words(bytes: &[u8]) -> [u64; 4] {
    let mut out = [0u64; 4];
    for (i, &b) in bytes.iter().enumerate().take(32) {
        out[i / 8] |= u64::from(b) << (8 * (i % 8));
    }
    out
}

fn multiples(g: &[u8]) -> Multiples {
    let mut out = Box::new([[0u64; 4]; 256]);
    for (lead, row) in (0u8..=255).zip(out.iter_mut()) {
        let line: Vec<u8> = g.iter().map(|&c| times(lead, c)).collect();
        *row = words(&line);
    }
    out
}

/// The check codewords of `data`, first ones lowest.
fn checks(data: &[u8], by: &Multiples) -> [u64; 4] {
    let mut rest = [0u64; 4];
    for &d in data {
        let row = &by[usize::from(d ^ rest[0] as u8)];
        rest = [
            (rest[0] >> 8 | rest[1] << 56) ^ row[0],
            (rest[1] >> 8 | rest[2] << 56) ^ row[1],
            (rest[2] >> 8 | rest[3] << 56) ^ row[2],
            (rest[3] >> 8) ^ row[3],
        ];
    }
    rest
}

/// Repair a block in place: Berlekamp and Massey find the error locator,
/// Chien's search its roots, Forney's formula the error values. Returns the
/// codewords repaired.
fn repair(block: &mut [u8], n: usize) -> Result<usize, QrError> {
    let syndrome = |block: &[u8]| -> Vec<u8> {
        (0..n)
            .map(|i| {
                let x = power(i);
                block.iter().fold(0u8, |s, &c| times(s, x) ^ c)
            })
            .collect()
    };
    let s = syndrome(block);
    if s.iter().all(|&v| v == 0) {
        return Ok(0);
    }
    let mut lambda = vec![1u8];
    let mut prior = vec![1u8];
    let (mut l, mut gap, mut last) = (0usize, 1usize, 1u8);
    for i in 0..n {
        let mut d = s[i];
        for (k, &c) in lambda.iter().enumerate().skip(1) {
            if k <= i && k <= l {
                d ^= times(c, s[i - k]);
            }
        }
        if d == 0 {
            gap += 1;
            continue;
        }
        let scale = over(d, last);
        let mut next = lambda.clone();
        next.resize(next.len().max(prior.len() + gap), 0);
        for (k, &c) in prior.iter().enumerate() {
            next[k + gap] ^= times(c, scale);
        }
        if 2 * l <= i {
            l = i + 1 - l;
            prior = lambda;
            last = d;
            gap = 1;
        } else {
            gap += 1;
        }
        lambda = next;
    }
    if l > n / 2 {
        return Err(QrError::Damaged);
    }
    lambda.truncate(l + 1);
    let mut omega = vec![0u8; n];
    for (i, o) in omega.iter_mut().enumerate() {
        for (k, &c) in lambda.iter().enumerate() {
            if k <= i {
                *o ^= times(c, s[i - k]);
            }
        }
    }
    let mut found = 0;
    for (e, codeword) in block.iter_mut().rev().enumerate() {
        let inverse = power(255 - e % 255);
        let mut value = 0u8;
        let mut slope = 0u8;
        let mut x = 1u8;
        for (k, &c) in lambda.iter().enumerate() {
            let term = times(c, x);
            value ^= term;
            if k % 2 == 1 {
                slope ^= term;
            }
            x = times(x, inverse);
        }
        if value != 0 {
            continue;
        }
        if slope == 0 {
            return Err(QrError::Damaged);
        }
        let top = omega.iter().rev().fold(0u8, |s, &c| times(s, inverse) ^ c);
        // The generator's roots start at a^0, so Forney's value has one
        // more factor of the locator; `slope` already carries its inverse.
        *codeword ^= over(top, slope);
        found += 1;
    }
    if found != l || syndrome(block).iter().any(|&v| v != 0) {
        return Err(QrError::Damaged);
    }
    Ok(found)
}

// --- layout -------------------------------------------------------------

/// Where everything stands in the symbols of one version.
#[derive(Debug, Clone)]
pub struct Layout {
    version: usize,
    side: usize,
    /// The symbol whose codewords are all zero, under mask 0.
    base: Vec<u8>,
    /// The cells of every codeword's bits, in order.
    cells: Vec<[u32; 8]>,
    /// Check codewords in a block.
    checks: usize,
    by: Multiples,
}

const fn main_format(i: usize) -> (usize, usize) {
    match i {
        0..=5 => (8, i),
        6 => (8, 7),
        7 => (8, 8),
        8 => (7, 8),
        _ => (14 - i, 8),
    }
}

const fn side_format(i: usize, side: usize) -> (usize, usize) {
    if i < 7 {
        (side - 1 - i, 8)
    } else {
        (8, side + i - 15)
    }
}

/// The 15 format bits of level L and `mask`, first bit highest.
const fn format_bits(mask: u32) -> u32 {
    let data = 0b01000 | mask;
    let mut rest = data << 10;
    let mut i = 14;
    while i >= 10 {
        if (rest >> i) & 1 == 1 {
            rest ^= 0x537 << (i - 10);
        }
        i -= 1;
    }
    ((data << 10) | rest) ^ 0x5412
}

const fn masked(mask: u32, r: usize, c: usize) -> bool {
    match mask {
        0 => (r + c).is_multiple_of(2),
        1 => r.is_multiple_of(2),
        2 => c.is_multiple_of(3),
        3 => (r + c).is_multiple_of(3),
        4 => (r / 2 + c / 3).is_multiple_of(2),
        5 => (r * c).is_multiple_of(6),
        6 => ((r * c) % 2 + (r * c) % 3).is_multiple_of(2),
        _ => ((r + c) % 2 + (r * c) % 3).is_multiple_of(2),
    }
}

impl Layout {
    /// The layout of `version`, 1 to 40.
    ///
    /// # Errors
    ///
    /// [`QrError::Side`] for another version.
    pub fn new(version: usize) -> Result<Self, QrError> {
        if !(1..=40).contains(&version) {
            return Err(QrError::Side(17 + 4 * version));
        }
        let side = 17 + 4 * version;
        let mut base = vec![0u8; side * side];
        let mut taken = vec![false; side * side];
        let mut set = |r: usize, c: usize, dark: bool| {
            base[r * side + c] = u8::from(dark);
            taken[r * side + c] = true;
        };
        for (fr, fc) in [(0usize, 0usize), (0, side - 7), (side - 7, 0)] {
            for r in fr.saturating_sub(1)..=(fr + 7).min(side - 1) {
                for c in fc.saturating_sub(1)..=(fc + 7).min(side - 1) {
                    let ring = r.abs_diff(fr + 3).max(c.abs_diff(fc + 3));
                    set(r, c, ring != 2 && ring < 4);
                }
            }
        }
        for i in 8..side - 8 {
            set(6, i, i.is_multiple_of(2));
            set(i, 6, i.is_multiple_of(2));
        }
        let last = side - 7;
        let centres = CENTRES[version - 1].map(usize::from);
        for &r0 in centres.iter().filter(|&&v| v > 0) {
            for &c0 in centres.iter().filter(|&&v| v > 0) {
                if matches!((r0, c0), (6, 6)) || (r0, c0) == (6, last) || (r0, c0) == (last, 6) {
                    continue;
                }
                for r in r0 - 2..=r0 + 2 {
                    for c in c0 - 2..=c0 + 2 {
                        set(r, c, r.abs_diff(r0).max(c.abs_diff(c0)) != 1);
                    }
                }
            }
        }
        set(side - 8, 8, true);
        let format = format_bits(0);
        for i in 0..15 {
            let dark = (format >> (14 - i)) & 1 == 1;
            let (r, c) = main_format(i);
            set(r, c, dark);
            let (r, c) = side_format(i, side);
            set(r, c, dark);
        }
        if version >= 7 {
            let mut rest = version as u32;
            for _ in 0..12 {
                rest = (rest << 1) ^ ((rest >> 11) * 0x1F25);
            }
            let word = ((version as u32) << 12) | (rest & 0xFFF);
            for i in 0..18 {
                let dark = (word >> i) & 1 == 1;
                set(side - 11 + i % 3, i / 3, dark);
                set(i / 3, side - 11 + i % 3, dark);
            }
        }
        let total = usize::from(BLOCKS[version - 1].0) * 8;
        let mut cells = Vec::with_capacity(total + 7);
        let mut right = side - 1;
        let mut upward = true;
        loop {
            for i in 0..side {
                let r = if upward { side - 1 - i } else { i };
                for c in [right, right - 1] {
                    let at = r * side + c;
                    if !taken[at] {
                        cells.push(at as u32);
                    }
                }
            }
            upward = !upward;
            match right {
                1 => break,
                8 => right = 5,
                _ => right -= 2,
            }
        }
        // The cells no codeword reaches hold zero, masked like the others.
        for &at in &cells {
            let at = at as usize;
            base[at] = u8::from(masked(0, at / side, at % side));
        }
        let checks = usize::from(BLOCKS[version - 1].1);
        Ok(Self {
            version,
            side,
            base,
            cells: cells[..total].as_chunks().0.to_vec(),
            checks,
            by: multiples(&generator(checks)),
        })
    }

    /// Modules on a side.
    #[must_use]
    pub const fn side(&self) -> usize {
        self.side
    }

    /// Payload bytes a symbol of this version holds.
    #[must_use]
    pub fn capacity(&self) -> usize {
        capacity(self.version)
    }

    /// The blocks: (first data byte, data bytes) of each.
    fn blocks(&self) -> Vec<(usize, usize)> {
        let (_, _, short, shorts, long, longs) = BLOCKS[self.version - 1];
        let mut at = 0;
        let mut out = Vec::new();
        for (len, count) in [(short, shorts), (long, longs)] {
            for _ in 0..count {
                out.push((at, usize::from(len)));
                at += usize::from(len);
            }
        }
        out
    }

    /// The symbol whose codewords are all zero.
    pub(crate) fn base(&self) -> &[u8] {
        &self.base
    }

    /// The cells of every codeword's bits, in order.
    pub(crate) fn cells(&self) -> &[[u32; 8]] {
        &self.cells
    }

    /// Draw `payload`.
    ///
    /// # Errors
    ///
    /// [`QrError::TooLong`].
    pub fn draw(&self, payload: &[u8]) -> Result<Symbol, QrError> {
        let stream = self.stream(payload)?;
        let mut modules = self.base.clone();
        for (cells, &byte) in self.cells.iter().zip(&stream) {
            for (q, &at) in cells.iter().enumerate() {
                modules[at as usize] ^= (byte >> (7 - q)) & 1;
            }
        }
        Ok(Symbol {
            side: self.side,
            modules,
        })
    }

    /// The codewords of the symbol of `payload`, in the order they stand.
    pub(crate) fn stream(&self, payload: &[u8]) -> Result<Vec<u8>, QrError> {
        if payload.len() > self.capacity() {
            return Err(QrError::TooLong(payload.len()));
        }
        let blocks = self.blocks();
        let room = blocks.last().map_or(0, |b| b.0 + b.1);
        let mut data = Vec::with_capacity(room);
        // Mode 0100, the count in 8 or 16 bits, the bytes, 0000: everything
        // after the mode is four bits out of step.
        let n = payload.len();
        let mut carry = 4u8;
        let mut put = |b: u8| {
            data.push((carry << 4) | (b >> 4));
            carry = b & 15;
        };
        if self.version >= 10 {
            put((n >> 8) as u8);
        }
        put((n & 255) as u8);
        for &b in payload {
            put(b);
        }
        data.push(carry << 4);
        let mut pad = [0xECu8, 0x11].into_iter().cycle();
        while data.len() < room {
            data.push(pad.next().unwrap_or(0));
        }
        let check: Vec<[u64; 4]> = blocks
            .iter()
            .map(|&(at, len)| checks(&data[at..at + len], &self.by))
            .collect();
        let longest = blocks.iter().map(|b| b.1).max().unwrap_or(0);
        let mut stream = Vec::with_capacity(self.cells.len());
        for i in 0..longest {
            for &(at, len) in &blocks {
                if i < len {
                    stream.push(data[at + i]);
                }
            }
        }
        for i in 0..self.checks {
            stream.extend(check.iter().map(|c| (c[i / 8] >> (8 * (i % 8))) as u8));
        }
        Ok(stream)
    }

    /// Read the payload of a symbol of this version, repairing it. Returns
    /// it with the number of codewords repaired.
    ///
    /// # Errors
    ///
    /// [`QrError`] when the format does not read, the damage is too large or
    /// the content is not one run of bytes.
    pub fn read(&self, modules: &[u8]) -> Result<(Vec<u8>, usize), QrError> {
        if modules.len() != self.side * self.side {
            return Err(QrError::Side(self.side));
        }
        let mask = self.read_mask(modules)?;
        let mut stream = Vec::with_capacity(self.cells.len());
        for cells in &self.cells {
            let mut byte = 0u8;
            for &at in cells {
                let at = at as usize;
                let flip = match mask {
                    0 => self.base[at],
                    _ => u8::from(masked(mask, at / self.side, at % self.side)),
                };
                byte = (byte << 1) | ((modules[at] & 1) ^ flip);
            }
            stream.push(byte);
        }
        self.payload(stream)
    }

    /// The payload of the codewords as they stand in a symbol, repaired, and
    /// how many of them were.
    pub(crate) fn payload(&self, stream: Vec<u8>) -> Result<(Vec<u8>, usize), QrError> {
        let blocks = self.blocks();
        let n = self.checks;
        let longest = blocks.iter().map(|b| b.1).max().unwrap_or(0);
        let mut parts: Vec<Vec<u8>> = blocks.iter().map(|b| Vec::with_capacity(b.1 + n)).collect();
        let mut next = stream.into_iter();
        for i in 0..longest {
            for (part, b) in parts.iter_mut().zip(&blocks) {
                if i < b.1 {
                    part.push(next.next().unwrap_or(0));
                }
            }
        }
        for _ in 0..n {
            for part in &mut parts {
                part.push(next.next().unwrap_or(0));
            }
        }
        let mut repaired = 0;
        let mut data = Vec::new();
        for (part, b) in parts.iter_mut().zip(&blocks) {
            // A symbol nothing harmed only has to say the same twice.
            let (said, check) = part.split_at(b.1);
            if checks(said, &self.by) != words(check) {
                repaired += repair(part, n)?;
            }
            data.extend_from_slice(&part[..b.1]);
        }
        let nibble = |i: usize| {
            data.get(i / 2)
                .map_or(0, |b| if i.is_multiple_of(2) { b >> 4 } else { b & 15 })
        };
        if nibble(0) != 4 {
            return Err(QrError::NotBytes);
        }
        let wide = if self.version >= 10 { 4 } else { 2 };
        let len = (1..=wide).fold(0usize, |n, i| (n << 4) | usize::from(nibble(i)));
        if len > self.capacity() {
            return Err(QrError::NotBytes);
        }
        let from = 1 + wide;
        let payload = (0..len)
            .map(|i| (nibble(from + 2 * i) << 4) | nibble(from + 2 * i + 1))
            .collect();
        Ok((payload, repaired))
    }

    fn read_mask(&self, modules: &[u8]) -> Result<u32, QrError> {
        let mut words = [0u32; 2];
        for i in 0..15 {
            let (r, c) = main_format(i);
            words[0] = (words[0] << 1) | u32::from(modules[r * self.side + c] & 1);
            let (r, c) = side_format(i, self.side);
            words[1] = (words[1] << 1) | u32::from(modules[r * self.side + c] & 1);
        }
        (0..8u32)
            .flat_map(|m| words.map(|w| ((w ^ format_bits(m)).count_ones(), m)))
            .min()
            .filter(|&(wrong, _)| wrong <= 3)
            .map(|(_, m)| m)
            .ok_or(QrError::Format)
    }
}

/// Payload bytes a symbol of `version` holds, 0 for no version.
#[must_use]
pub fn capacity(version: usize) -> usize {
    let Some(&(_, _, short, shorts, long, longs)) =
        version.checked_sub(1).and_then(|v| BLOCKS.get(v))
    else {
        return 0;
    };
    let data = usize::from(short) * usize::from(shorts) + usize::from(long) * usize::from(longs);
    data - if version >= 10 { 3 } else { 2 }
}

/// The smallest version that holds `len` bytes.
#[must_use]
pub fn version_for(len: usize) -> Option<usize> {
    (1..=40).find(|&v| capacity(v) >= len)
}

/// Layouts, each built once.
#[derive(Debug, Default)]
pub struct Layouts {
    built: std::collections::BTreeMap<usize, Layout>,
}

impl Layouts {
    /// The layout of `version`.
    ///
    /// # Errors
    ///
    /// As [`Layout::new`].
    pub fn get(&mut self, version: usize) -> Result<&Layout, QrError> {
        match self.built.entry(version) {
            std::collections::btree_map::Entry::Occupied(e) => Ok(e.into_mut()),
            std::collections::btree_map::Entry::Vacant(e) => Ok(e.insert(Layout::new(version)?)),
        }
    }

    /// Draw `payload` in the smallest version that holds it.
    ///
    /// # Errors
    ///
    /// [`QrError::TooLong`].
    pub fn draw(&mut self, payload: &[u8]) -> Result<Symbol, QrError> {
        let version = version_for(payload.len()).ok_or(QrError::TooLong(payload.len()))?;
        self.get(version)?.draw(payload)
    }

    /// Read a symbol of any version.
    ///
    /// # Errors
    ///
    /// [`QrError`].
    pub fn read(&mut self, symbol: &Symbol) -> Result<(Vec<u8>, usize), QrError> {
        let version = symbol
            .side
            .checked_sub(17)
            .filter(|v| v % 4 == 0)
            .map(|v| v / 4);
        let version = version.ok_or(QrError::Side(symbol.side))?;
        self.get(version)?.read(&symbol.modules)
    }
}

/// The difference of two symbols of one version, drawn as a symbol.
///
/// Drawing is linear over the bits: patterns, mask and mode are the same in
/// both symbols and the check codewords of a sum are the sum of the check
/// codewords. So `a`, `b` and the symbol of zeros added module by module is
/// the symbol whose payload is `a`'s payload xor `b`'s, and any QR reader
/// reads it.
///
/// All three symbols must carry payloads of one length.
#[must_use]
pub fn difference(a: &Symbol, b: &Symbol, zero: &Symbol) -> Option<Symbol> {
    if a.side != b.side || a.side != zero.side {
        return None;
    }
    Some(Symbol {
        side: a.side,
        modules: a
            .modules
            .iter()
            .zip(&b.modules)
            .zip(&zero.modules)
            .map(|((a, b), z)| a ^ b ^ z)
            .collect(),
    })
}
