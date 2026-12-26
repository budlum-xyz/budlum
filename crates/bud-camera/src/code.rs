//! What the glyphs of a picture spell: frames behind a short head, whitened,
//! and spread over Reed-Solomon blocks so that a spoiled corner costs every
//! block a little.

/// The field of the QR code: `x^8 + x^4 + x^3 + x^2 + 1`.
const fn tables() -> ([u8; 512], [u8; 256]) {
    let (mut exp, mut log) = ([0u8; 512], [0u8; 256]);
    let (mut x, mut i) = (1usize, 0usize);
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x] = i as u8;
        x <<= 1;
        if x > 255 {
            x ^= 0x11D;
        }
        i += 1;
    }
    (exp, log)
}

const TABLES: ([u8; 512], [u8; 256]) = tables();

fn power(i: usize) -> u8 {
    TABLES.0[i % 255]
}

fn mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    TABLES.0[usize::from(TABLES.1[usize::from(a)]) + usize::from(TABLES.1[usize::from(b)])]
}

/// `a / b` for `b != 0`.
fn div(a: u8, b: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    TABLES.0[usize::from(TABLES.1[usize::from(a)]) + 255 - usize::from(TABLES.1[usize::from(b)])]
}

/// The generator of `checks` check bytes, highest power first, without its
/// leading one.
fn generator(checks: usize) -> Vec<u8> {
    let mut g = vec![1u8];
    for i in 0..checks {
        let mut next = g.clone();
        next.push(0);
        for (n, &v) in next.iter_mut().skip(1).zip(&g) {
            *n ^= mul(v, power(i));
        }
        g = next;
    }
    g.remove(0);
    g
}

/// The check bytes of `data` under `generator`.
fn checks_of(data: impl Iterator<Item = u8>, generator: &[u8]) -> Vec<u8> {
    let mut rest = vec![0u8; generator.len()];
    for b in data {
        let factor = b ^ rest[0];
        rest.rotate_left(1);
        if let Some(last) = rest.last_mut() {
            *last = 0;
        }
        for (r, &g) in rest.iter_mut().zip(generator) {
            *r ^= mul(g, factor);
        }
    }
    rest
}

fn syndromes(block: &[u8], checks: usize) -> Vec<u8> {
    (0..checks)
        .map(|j| block.iter().fold(0, |s, &b| mul(s, power(j)) ^ b))
        .collect()
}

fn at(poly: &[u8], x: u8) -> u8 {
    poly.iter().rev().fold(0, |v, &c| mul(v, x) ^ c)
}

/// Repair a block whose last `checks` bytes are checks. How many bytes were
/// wrong; `None` when they were too many, and the block is as it came.
fn repair(block: &mut [u8], checks: usize) -> Option<usize> {
    let s = syndromes(block, checks);
    if s.iter().all(|&v| v == 0) {
        return Some(0);
    }
    // Berlekamp and Massey: the shortest recurrence of the syndromes.
    let (mut locator, mut old, mut len) = (vec![1u8], vec![1u8], 0usize);
    for n in 0..checks {
        old.insert(0, 0);
        let mut gap = 0;
        for (i, &c) in locator.iter().enumerate().take(n + 1) {
            gap ^= mul(c, s[n - i]);
        }
        if gap == 0 {
            continue;
        }
        let mut next = locator.clone();
        next.resize(next.len().max(old.len()), 0);
        for (v, &o) in next.iter_mut().zip(&old) {
            *v ^= mul(o, gap);
        }
        if 2 * len <= n {
            len = n + 1 - len;
            old = locator.iter().map(|&c| div(c, gap)).collect();
        }
        locator = next;
    }
    if len > checks / 2 {
        return None;
    }
    // Forney: the value at every place the locator names.
    let mut value = vec![0u8; checks];
    for (i, &c) in locator.iter().enumerate() {
        for (v, &s) in value.iter_mut().skip(i).zip(&s) {
            *v ^= mul(c, s);
        }
    }
    let slope: Vec<u8> = locator
        .iter()
        .enumerate()
        .map(|(i, &c)| if i % 2 == 1 { c } else { 0 })
        .collect();
    let mut wrong = Vec::with_capacity(len);
    for place in 0..block.len() {
        let inverse = power(255 - place % 255);
        if at(&locator, inverse) != 0 {
            continue;
        }
        // `slope` is x times the derivative, which cancels the place.
        let under = at(&slope, inverse);
        if under == 0 {
            return None;
        }
        wrong.push((block.len() - 1 - place, div(at(&value, inverse), under)));
    }
    if wrong.len() != len {
        return None;
    }
    let flip = |block: &mut [u8]| wrong.iter().for_each(|&(i, v)| block[i] ^= v);
    flip(block);
    if syndromes(block, checks).iter().any(|&v| v != 0) {
        flip(block);
        return None;
    }
    Some(len)
}

/// CRC-32 (ISO 3309), as a PNG has.
fn crc(data: &[u8]) -> u32 {
    !data.iter().fold(!0u32, |mut c, &b| {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = c >> 1 ^ (c & 1) * 0xEDB8_8320;
        }
        c
    })
}

/// Steps of `xorshift64*`: the whitening and every pattern drawn from a seed.
pub(crate) struct Noise(u64);

impl Noise {
    pub(crate) fn new(seed: u64) -> Self {
        // Zero is the one state that never leaves itself.
        Self(seed ^ 0x9E37_79B9_7F4A_7C15).stirred()
    }

    fn stirred(mut self) -> Self {
        if self.0 == 0 {
            self.0 = 1;
        }
        for _ in 0..4 {
            self.next();
        }
        self
    }

    pub(crate) fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// A number below `n`.
    pub(crate) fn below(&mut self, n: usize) -> usize {
        ((self.next() >> 32) * n as u64 >> 32) as usize
    }

    /// A number from 0 to 1.
    pub(crate) fn unit(&mut self) -> f32 {
        (self.next() >> 40) as f32 / (1u64 << 24) as f32
    }
}

const WHITENING: u64 = 0x4255_4443_414D_5032;

fn whiten(bytes: &mut [u8]) {
    let mut noise = Noise::new(WHITENING);
    for b in bytes {
        *b ^= (noise.next() >> 56) as u8;
    }
}

/// `frames(u8) length(u16) crc(u32)`.
const HEAD: usize = 7;

/// How `total` bytes of a picture are cut into blocks of `checks` check
/// bytes each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Code {
    total: usize,
    checks: usize,
    blocks: usize,
}

impl Code {
    /// `None` when the checks leave no room for a head.
    pub(crate) fn new(total: usize, checks: usize) -> Option<Self> {
        let blocks = total.div_ceil(255);
        let code = Self {
            total,
            checks,
            blocks,
        };
        let fits = (2..=128).contains(&checks) && checks % 2 == 0 && blocks > 0;
        (fits && total / blocks > checks && code.room() > 0).then_some(code)
    }

    /// Bytes of frames one picture carries.
    pub(crate) fn room(&self) -> usize {
        (self.total - self.blocks * self.checks).saturating_sub(HEAD)
    }

    fn len_of(&self, block: usize) -> usize {
        self.total / self.blocks + usize::from(block < self.total % self.blocks)
    }

    /// The bytes a picture spells for `frames` of one length.
    pub(crate) fn write(&self, frames: &[Vec<u8>]) -> Option<Vec<u8>> {
        let len = frames.first().map_or(0, Vec::len);
        if frames.iter().any(|f| f.len() != len) || frames.len() * len > self.room() {
            return None;
        }
        let body = frames.concat();
        let mut data = vec![u8::try_from(frames.len()).ok()?];
        data.extend(u16::try_from(len).ok()?.to_le_bytes());
        data.extend(crc(&body).to_le_bytes());
        data.extend(body);
        data.resize(self.total - self.blocks * self.checks, 0);
        let generator = generator(self.checks);
        let mut out = vec![0u8; self.total];
        let mut from = 0;
        for i in 0..self.blocks {
            let own = &data[from..from + self.len_of(i) - self.checks];
            from += own.len();
            let checks = checks_of(own.iter().copied(), &generator);
            for (k, &b) in own.iter().chain(&checks).enumerate() {
                out[k * self.blocks + i] = b;
            }
        }
        whiten(&mut out);
        Some(out)
    }

    /// The frames a picture spelled, the bytes repaired on the way, and what
    /// it would have spelled had nothing been misread.
    pub(crate) fn read(&self, spelled: &[u8]) -> Option<(Vec<Vec<u8>>, usize, Vec<u8>)> {
        if spelled.len() != self.total {
            return None;
        }
        let mut bytes = spelled.to_vec();
        whiten(&mut bytes);
        let (mut data, mut repaired) = (Vec::with_capacity(self.total), 0);
        let mut block = Vec::with_capacity(255);
        for i in 0..self.blocks {
            block.clear();
            block.extend((0..self.len_of(i)).map(|k| bytes[k * self.blocks + i]));
            repaired += repair(&mut block, self.checks)?;
            for (k, &b) in block.iter().enumerate() {
                bytes[k * self.blocks + i] = b;
            }
            data.extend_from_slice(&block[..block.len() - self.checks]);
        }
        whiten(&mut bytes);
        let (head, body) = data.split_at_checked(HEAD)?;
        let len = usize::from(u16::from_le_bytes([head[1], head[2]]));
        let body = body.get(..usize::from(head[0]) * len)?;
        if crc(body).to_le_bytes() != head[3..] {
            return None;
        }
        let frames = if len == 0 {
            Vec::new()
        } else {
            body.chunks_exact(len).map(<[u8]>::to_vec).collect()
        };
        Some((frames, repaired, bytes))
    }
}

/// How glyphs of an alphabet spell bytes: `glyphs` of them carry `bits` bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Spelling {
    radix: usize,
    glyphs: usize,
    bits: usize,
}

impl Spelling {
    /// For an alphabet of `radix`: whole bits a glyph, or 19 bits in four of
    /// the 27 colours.
    pub(crate) fn new(radix: usize) -> Option<Self> {
        let (glyphs, bits) = match radix {
            27 => (4, 19),
            r if r.is_power_of_two() && (2..=1 << 12).contains(&r) => (1, r.ilog2() as usize),
            _ => return None,
        };
        Some(Self {
            radix,
            glyphs,
            bits,
        })
    }

    /// Bytes `count` glyphs spell.
    pub(crate) fn bytes(&self, count: usize) -> usize {
        count / self.glyphs * self.bits / 8
    }

    pub(crate) fn write(&self, bytes: &[u8], count: usize) -> Vec<usize> {
        let mut out = Vec::with_capacity(count);
        let bit = |i: usize| {
            let b = bytes.get(i / 8).copied().unwrap_or(0);
            usize::from(b >> (7 - i % 8) & 1)
        };
        for group in 0..count / self.glyphs {
            let from = group * self.bits;
            let mut v = (from..from + self.bits).fold(0, |v, i| v << 1 | bit(i));
            for _ in 0..self.glyphs {
                out.push(v % self.radix);
                v /= self.radix;
            }
        }
        out.resize(count, 0);
        out
    }

    pub(crate) fn read(&self, glyphs: &[usize]) -> Vec<u8> {
        let mut out = vec![0u8; self.bytes(glyphs.len())];
        for (group, own) in glyphs.chunks_exact(self.glyphs).enumerate() {
            let v = own.iter().rev().fold(0, |v, &g| v * self.radix + g);
            // Four misread colours may name more than nineteen bits hold.
            for i in 0..self.bits {
                let to = group * self.bits + i;
                if let Some(b) = out.get_mut(to / 8) {
                    *b |= ((v >> (self.bits - 1 - i) & 1) as u8) << (7 - to % 8);
                }
            }
        }
        out
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_block_repairs_half_its_checks_and_says_no_past_that() {
        let mut noise = Noise::new(3);
        for (len, checks) in [(255, 32), (90, 16), (40, 2)] {
            let g = generator(checks);
            let data: Vec<u8> = (0..len - checks).map(|_| noise.next() as u8).collect();
            let mut whole = data.clone();
            whole.extend(checks_of(data.iter().copied(), &g));
            assert_eq!(repair(&mut whole.clone(), checks), Some(0));
            for wrong in 1..=checks / 2 {
                let mut hurt = whole.clone();
                let mut places = Vec::new();
                while places.len() < wrong {
                    let p = noise.below(len);
                    if !places.contains(&p) {
                        places.push(p);
                        hurt[p] ^= 1 + noise.below(255) as u8;
                    }
                }
                assert_eq!(repair(&mut hurt, checks), Some(wrong), "{len} {wrong}");
                assert_eq!(hurt, whole);
            }
            let mut lost: Vec<u8> = (0..len).map(|_| noise.next() as u8).collect();
            let came = lost.clone();
            if repair(&mut lost, checks).is_none() {
                assert_eq!(lost, came);
            }
        }
    }

    #[test]
    fn frames_come_back_through_every_spelling() {
        let mut noise = Noise::new(5);
        for radix in [2, 8, 27, 64, 128] {
            let spelling = Spelling::new(radix).unwrap();
            let code = Code::new(spelling.bytes(10_001), 32).unwrap();
            let len = code.room() / 2;
            let frames: Vec<Vec<u8>> = (0..2)
                .map(|_| (0..len).map(|_| noise.next() as u8).collect())
                .collect();
            let bytes = code.write(&frames).unwrap();
            let mut glyphs = spelling.write(&bytes, 10_001);
            assert!(glyphs.iter().all(|&g| g < radix));
            assert_eq!(spelling.read(&glyphs), bytes);
            for _ in 0..20 {
                let at = noise.below(glyphs.len());
                glyphs[at] = noise.below(radix);
            }
            let (back, _, meant) = code.read(&spelling.read(&glyphs)).unwrap();
            assert_eq!(back, frames);
            assert_eq!(meant, bytes);
        }
        assert!(Spelling::new(12).is_none());
        assert!(Code::new(30, 32).is_none());
    }
}
