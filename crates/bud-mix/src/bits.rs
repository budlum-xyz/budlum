//! Bits of an H.264 stream, both ways: plain bits and the arithmetic coder of
//! clause 9.3. One syntax routine drives reader and writer alike: a writer
//! writes the value it is given, a reader ignores it and returns what it reads.

use crate::tables::{CTX_0, CTX_1, CTX_2, CTX_I, LPS, NEXT};

/// Why a stream is not opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bad(pub &'static str);

pub type Res<T> = Result<T, Bad>;

/// Plain bits, read or written.
pub trait Bits {
    /// `n` bits, at most 32.
    fn u(&mut self, n: u32, v: u32) -> Res<u32>;
    /// An unsigned Exp-Golomb number.
    fn ue(&mut self, v: u32) -> Res<u32>;
    /// Whether the slice goes on after this place; a writer is told.
    fn more(&mut self, v: bool) -> bool;
    /// The next 16 bits, without taking them (a reader).
    fn peek16(&self) -> u32;
    /// A code: a reader takes `n` bits it has peeked at, a writer writes them.
    fn code(&mut self, code: u32, n: u32) -> Res<()>;
    /// Whether it reads.
    const READS: bool;

    fn se(&mut self, v: i32) -> Res<i32> {
        let k = if v > 0 {
            2 * v as u32 - 1
        } else {
            (-2 * i64::from(v)) as u32
        };
        let k = self.ue(k)?;
        let half = (k / 2 + (k & 1)) as i32;
        Ok(if k & 1 == 1 { half } else { -half })
    }
    fn flag(&mut self, v: bool) -> Res<bool> {
        Ok(self.u(1, u32::from(v))? == 1)
    }
}

/// Reads bits of an unescaped payload.
#[derive(Clone)]
pub struct BitReader<'a> {
    pub data: &'a [u8],
    pub at: usize,
    /// The place of the stop bit.
    pub end: usize,
}

impl<'a> BitReader<'a> {
    /// The payload ends at its last one bit.
    pub fn new(data: &'a [u8]) -> Self {
        let mut n = data.len();
        while n > 0 && data[n - 1] == 0 {
            n -= 1;
        }
        let end = if n == 0 {
            0
        } else {
            n * 8 - 1 - data[n - 1].trailing_zeros() as usize
        };
        Self { data, at: 0, end }
    }

    #[inline(always)]
    fn window(&self) -> u64 {
        let i = self.at >> 3;
        let word = match self.data.get(i..i + 8) {
            Some(b) => b.try_into().map_or(0, u64::from_be_bytes),
            None => {
                let mut b = [0u8; 8];
                let rest = self.data.get(i..).unwrap_or(&[]);
                b[..rest.len()].copy_from_slice(rest);
                u64::from_be_bytes(b)
            }
        };
        word << (self.at & 7)
    }
}

impl Bits for BitReader<'_> {
    const READS: bool = true;
    #[inline(always)]
    fn u(&mut self, n: u32, _: u32) -> Res<u32> {
        if n == 0 {
            return Ok(0);
        }
        if self.at + n as usize > self.end + 1 {
            return Err(Bad("bits ran out"));
        }
        let v = (self.window() >> (64 - n)) as u32;
        self.at += n as usize;
        Ok(v)
    }
    #[inline(always)]
    fn ue(&mut self, _: u32) -> Res<u32> {
        let w = self.window();
        let z = w.leading_zeros();
        if z > 24 {
            // Longer codes: two steps.
            if z > 31 {
                return Err(Bad("Exp-Golomb code"));
            }
            self.at += z as usize;
            let v = self.u(z + 1, 0)?;
            return Ok(v - 1);
        }
        let n = 2 * z + 1;
        if self.at + n as usize > self.end + 1 {
            return Err(Bad("bits ran out"));
        }
        self.at += n as usize;
        Ok((w >> (64 - n)) as u32 - 1)
    }
    fn more(&mut self, _: bool) -> bool {
        self.at < self.end
    }
    #[inline(always)]
    fn peek16(&self) -> u32 {
        (self.window() >> 48) as u32
    }
    #[inline(always)]
    fn code(&mut self, _: u32, n: u32) -> Res<()> {
        if self.at + n as usize > self.end {
            return Err(Bad("bits ran out"));
        }
        self.at += n as usize;
        Ok(())
    }
}

/// Writes bits.
#[derive(Default, Clone)]
pub struct BitWriter {
    pub out: Vec<u8>,
    word: u64,
    held: u32,
}

impl BitWriter {
    /// Start after the first `bits` bits of `head`.
    pub fn after(head: &[u8], bits: usize) -> Self {
        let mut w = Self {
            out: head[..bits / 8].to_vec(),
            word: 0,
            held: 0,
        };
        if bits & 7 != 0 {
            let n = (bits & 7) as u32;
            w.put(u32::from(head[bits / 8]) >> (8 - n), n);
        }
        w
    }
    #[inline(always)]
    pub fn put(&mut self, v: u32, n: u32) {
        self.word = self.word << n | u64::from(v);
        self.held += n;
        while self.held >= 8 {
            self.held -= 8;
            self.out.push((self.word >> self.held) as u8);
        }
    }
    /// The stop bit and zeros to the end of the byte.
    pub fn stop(mut self) -> Vec<u8> {
        self.put(1, 1);
        if self.held > 0 {
            let n = 8 - self.held;
            self.put(0, n);
        }
        self.out
    }
}

impl Bits for BitWriter {
    const READS: bool = false;
    #[inline(always)]
    fn u(&mut self, n: u32, v: u32) -> Res<u32> {
        if n > 0 {
            self.put(v, n);
        }
        Ok(v)
    }
    #[inline(always)]
    fn ue(&mut self, v: u32) -> Res<u32> {
        let k = v.checked_add(1).ok_or(Bad("Exp-Golomb value"))?;
        let n = 32 - k.leading_zeros();
        self.put(0, n - 1);
        self.put(k, n);
        Ok(v)
    }
    fn more(&mut self, v: bool) -> bool {
        v
    }
    fn peek16(&self) -> u32 {
        0
    }
    #[inline(always)]
    fn code(&mut self, code: u32, n: u32) -> Res<()> {
        self.put(code, n);
        Ok(())
    }
}

/// How many contexts a frame of 4:2:0 or 4:2:2 uses.
pub const CONTEXTS: usize = 460;

/// The states at the start of a slice: the state doubled, plus the likely bit.
pub fn start_states(model: usize, qp: i32) -> [u8; CONTEXTS] {
    let t = [&CTX_I, &CTX_0, &CTX_1, &CTX_2][model & 3];
    let mut s = [0u8; CONTEXTS];
    for (i, s) in s.iter_mut().enumerate() {
        let (m, n) = (i32::from(t[2 * i]), i32::from(t[2 * i + 1]));
        let pre = (((m * qp.clamp(0, 51)) >> 4) + n).clamp(1, 126);
        *s = if pre <= 63 {
            (63 - pre) << 1
        } else {
            (pre - 64) << 1 | 1
        } as u8;
    }
    s
}

/// Bins of the arithmetic coder, read or written.
pub trait Bins {
    fn bin(&mut self, ctx: usize, v: bool) -> bool;
    fn bypass(&mut self, v: bool) -> bool;
    fn end(&mut self, v: bool) -> bool;
    /// Bytes that stand as they are after an end bin that is one.
    fn plain(&mut self, bytes: &mut [u8]) -> Res<()>;
}

/// Next states by state and whether the bin was the likely one.
const fn moves() -> [[u8; 128]; 2] {
    let mut t = [[0u8; 128]; 2];
    let mut s = 0;
    while s < 128 {
        let p = s >> 1;
        let mps = (s & 1) as u8;
        t[1][s] = NEXT[2 * p + 1] << 1 | mps;
        t[0][s] = NEXT[2 * p] << 1 | if p == 0 { 1 - mps } else { mps };
        s += 1;
    }
    t
}
const MOVES: [[u8; 128]; 2] = moves();

pub struct CabacReader<'a, const N: usize = CONTEXTS> {
    pub states: [u8; N],
    range: u32,
    value: u64,
    /// Bits of `value` below the nine the range is compared with.
    bits: i32,
    data: &'a [u8],
    pub at: usize,
}

impl<'a, const N: usize> CabacReader<'a, N> {
    pub fn new(data: &'a [u8], states: [u8; N]) -> Self {
        let mut r = Self {
            states,
            range: 510,
            value: 0,
            bits: -9,
            data,
            at: 0,
        };
        r.fill();
        r
    }
    #[inline(always)]
    fn fill(&mut self) {
        while self.bits < 0 {
            let w = match self.data.get(self.at..self.at + 4) {
                Some(b) => b.try_into().map_or(0, u32::from_be_bytes),
                None => {
                    let mut b = [0u8; 4];
                    let rest = self.data.get(self.at..).unwrap_or(&[]);
                    b[..rest.len()].copy_from_slice(rest);
                    u32::from_be_bytes(b)
                }
            };
            self.at += 4;
            self.value = self.value << 32 | u64::from(w);
            self.bits += 32;
        }
    }
    /// Bits taken so far, with the nine of the start.
    pub fn taken(&self) -> usize {
        (self.at * 8).saturating_sub(self.bits as usize)
    }
    /// Whether more was taken than there is.
    pub const fn dry(&self) -> bool {
        self.at > self.data.len() + 16
    }
}

impl<const N: usize> Bins for CabacReader<'_, N> {
    #[inline(always)]
    fn bin(&mut self, ctx: usize, _: bool) -> bool {
        let s = self.states[ctx];
        let lps = u32::from(LPS[(s >> 1) as usize * 4 + (self.range >> 6 & 3) as usize]);
        self.range -= lps;
        let scaled = u64::from(self.range) << self.bits;
        let likely = self.value < scaled;
        if !likely {
            self.value -= scaled;
            self.range = lps;
        }
        self.states[ctx] = MOVES[usize::from(likely)][usize::from(s & 127)];
        let shift = self.range.leading_zeros() - 23;
        self.range <<= shift;
        self.bits -= shift as i32;
        if self.bits < 0 {
            self.fill();
        }
        (s & 1 == 1) == likely
    }
    #[inline(always)]
    fn bypass(&mut self, _: bool) -> bool {
        self.bits -= 1;
        if self.bits < 0 {
            self.fill();
        }
        let scaled = u64::from(self.range) << self.bits;
        let one = self.value >= scaled;
        if one {
            self.value -= scaled;
        }
        one
    }
    fn end(&mut self, _: bool) -> bool {
        self.range -= 2;
        let scaled = u64::from(self.range) << self.bits;
        if self.value >= scaled {
            return true;
        }
        let shift = self.range.leading_zeros() - 23;
        self.range <<= shift;
        self.bits -= shift as i32;
        if self.bits < 0 {
            self.fill();
        }
        false
    }
    fn plain(&mut self, bytes: &mut [u8]) -> Res<()> {
        let from = self.taken().div_ceil(8);
        let held = self
            .data
            .get(from..from + bytes.len())
            .ok_or(Bad("samples ran out"))?;
        bytes.copy_from_slice(held);
        self.at = from + bytes.len();
        (self.range, self.value, self.bits) = (510, 0, -9);
        self.fill();
        Ok(())
    }
}

pub struct CabacWriter<const N: usize = CONTEXTS> {
    pub states: [u8; N],
    range: u32,
    low: u64,
    queue: i32,
    waiting: usize,
    first: usize,
    pub out: Vec<u8>,
}

impl<const N: usize> CabacWriter<N> {
    /// Write after `out`, which ends on a whole byte.
    pub fn new(out: Vec<u8>, states: [u8; N]) -> Self {
        let first = out.len();
        Self {
            states,
            range: 510,
            low: 0,
            queue: -9,
            waiting: 0,
            first,
            out,
        }
    }
    #[inline(always)]
    fn byte(&mut self) {
        while self.queue >= 0 {
            let out = (self.low >> (self.queue + 10)) as u32;
            self.low &= (0x400u64 << self.queue) - 1;
            self.queue -= 8;
            if out & 255 == 255 {
                self.waiting += 1;
            } else {
                let carry = (out >> 8) as u8;
                if carry > 0 && self.out.len() > self.first {
                    if let Some(l) = self.out.last_mut() {
                        *l = l.wrapping_add(1);
                    }
                }
                for _ in 0..self.waiting {
                    self.out.push(carry.wrapping_sub(1));
                }
                self.waiting = 0;
                self.out.push(out as u8);
            }
        }
    }
    #[inline(always)]
    fn shift(&mut self) {
        let shift = self.range.leading_zeros() - 23;
        self.range <<= shift;
        self.low <<= shift;
        self.queue += shift as i32;
        if self.queue >= 0 {
            self.byte();
        }
    }
    /// After an end bin that is one: the last three bits, the last of them
    /// the stop bit, and zeros to the end of the byte.
    fn flush(&mut self) {
        self.low = (self.low >> 7 | 1) << 10;
        self.queue += 3;
        self.byte();
        let held = self.queue + 8;
        if held > 0 {
            self.low <<= 8 - held;
            self.queue += 8 - held;
            self.byte();
        }
        for _ in 0..self.waiting {
            self.out.push(255);
        }
        self.waiting = 0;
    }
    /// End the slice.
    pub fn finish(mut self) -> Vec<u8> {
        self.flush();
        self.out
    }
}

impl<const N: usize> Bins for CabacWriter<N> {
    #[inline(always)]
    fn bin(&mut self, ctx: usize, v: bool) -> bool {
        let s = self.states[ctx];
        let lps = u32::from(LPS[(s >> 1) as usize * 4 + (self.range >> 6 & 3) as usize]);
        self.range -= lps;
        let likely = (s & 1 == 1) == v;
        if !likely {
            self.low += u64::from(self.range);
            self.range = lps;
        }
        self.states[ctx] = MOVES[usize::from(likely)][usize::from(s & 127)];
        self.shift();
        v
    }
    #[inline(always)]
    fn bypass(&mut self, v: bool) -> bool {
        self.low <<= 1;
        if v {
            self.low += u64::from(self.range);
        }
        self.queue += 1;
        if self.queue >= 0 {
            self.byte();
        }
        v
    }
    fn end(&mut self, v: bool) -> bool {
        self.range -= 2;
        if v {
            self.low += u64::from(self.range);
            self.range = 2;
        }
        self.shift();
        v
    }
    fn plain(&mut self, bytes: &mut [u8]) -> Res<()> {
        self.flush();
        self.out.extend_from_slice(bytes);
        self.first = self.out.len();
        (self.range, self.low, self.queue) = (510, 0, -9);
        Ok(())
    }
}
