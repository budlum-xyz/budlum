//! A binary range coder with adaptive 16-bit probabilities.
//!
//! The coder of the LZMA family: 32-bit range, carry propagation through a
//! cached byte, five flush bytes. One model routine drives both sides through
//! [`BitCoder`]: the encoder codes the bit it is given, the decoder ignores
//! that argument and returns the bit it reads, so the two cannot drift apart.

use crate::CodecError;

/// Probability scale: 16 bits.
const PROB_BITS: u32 = 16;
/// Renormalise below this range.
const TOP: u32 = 1 << 24;
/// The least and the most chance of a zero a model may state.
const P_MIN: i64 = 32;
const P_MAX: i64 = (1 << PROB_BITS) - 32;
/// After this many bits a model learns at its slowest rate.
const SETTLED: u8 = 60;

/// One side of the coder.
pub(crate) trait BitCoder {
    /// Code `bit` (encoder) or read a bit (decoder) when a zero has the
    /// chance `p0` in 2^16.
    fn code(&mut self, p0: u32, bit: u32) -> Result<u32, CodecError>;
}

/// An adaptive bit model: the chance of a zero in 2^16, which learns fast
/// from its first bits and settles to a slow rate.
#[derive(Clone, Copy)]
pub(crate) struct Counter {
    p0: u16,
    seen: u8,
}

impl Counter {
    /// A model that has seen nothing: one half.
    pub(crate) const NEW: Self = Self {
        p0: 1 << (PROB_BITS - 1),
        seen: 0,
    };

    /// Code (or read) one bit under this model, then learn from it.
    pub(crate) fn bit<C: BitCoder>(&mut self, coder: &mut C, bit: u32) -> Result<u32, CodecError> {
        let got = coder.code(u32::from(self.p0), bit)?;
        let target: i64 = if got == 0 { (1 << PROB_BITS) - 1 } else { 0 };
        let p = i64::from(self.p0);
        // A step of 1 / (seen + 1.5) toward the bit just seen.
        let next = p + (target - p) * 2 / (2 * i64::from(self.seen) + 3);
        self.p0 = u16::try_from(next.clamp(P_MIN, P_MAX)).unwrap_or(self.p0);
        if self.seen < SETTLED {
            self.seen += 1;
        }
        Ok(got)
    }
}

/// The encoding side.
pub(crate) struct RangeEncoder {
    low: u64,
    range: u32,
    cache: u8,
    cache_size: u64,
    out: Vec<u8>,
}

impl RangeEncoder {
    pub(crate) const fn new() -> Self {
        Self {
            low: 0,
            range: u32::MAX,
            cache: 0,
            cache_size: 1,
            out: Vec::new(),
        }
    }

    fn shift_low(&mut self) {
        if self.low < 0xFF00_0000 || self.low > u64::from(u32::MAX) {
            let carry = u8::from(self.low > u64::from(u32::MAX));
            let mut temp = self.cache;
            loop {
                self.out.push(temp.wrapping_add(carry));
                temp = 0xFF;
                self.cache_size -= 1;
                if self.cache_size == 0 {
                    break;
                }
            }
            self.cache = ((self.low >> 24) & 0xFF) as u8;
        }
        self.cache_size += 1;
        self.low = (self.low & 0x00FF_FFFF) << 8;
    }

    fn normalize(&mut self) {
        while self.range < TOP {
            self.range <<= 8;
            self.shift_low();
        }
    }

    /// The coded bytes, flushed.
    pub(crate) fn finish(mut self) -> Vec<u8> {
        for _ in 0..5 {
            self.shift_low();
        }
        self.out
    }
}

impl BitCoder for RangeEncoder {
    fn code(&mut self, p0: u32, bit: u32) -> Result<u32, CodecError> {
        let bound = (self.range >> PROB_BITS) * p0;
        if bit == 0 {
            self.range = bound;
        } else {
            self.low += u64::from(bound);
            self.range -= bound;
        }
        self.normalize();
        Ok(bit)
    }
}

/// The decoding side. It never reads past its input: a stream that runs dry
/// is refused, not padded.
pub(crate) struct RangeDecoder<'a> {
    input: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
}

impl<'a> RangeDecoder<'a> {
    pub(crate) fn new(input: &'a [u8]) -> Result<Self, CodecError> {
        let mut dec = Self {
            input,
            pos: 0,
            range: u32::MAX,
            code: 0,
        };
        if dec.next()? != 0 {
            return Err(CodecError::Malformed(String::from(
                "range coder stream does not start with zero",
            )));
        }
        for _ in 0..4 {
            dec.code = (dec.code << 8) | u32::from(dec.next()?);
        }
        Ok(dec)
    }

    fn next(&mut self) -> Result<u8, CodecError> {
        let b = self
            .input
            .get(self.pos)
            .copied()
            .ok_or_else(|| CodecError::Malformed(String::from("range coder stream ran dry")))?;
        self.pos += 1;
        Ok(b)
    }

    fn normalize(&mut self) -> Result<(), CodecError> {
        while self.range < TOP {
            self.range <<= 8;
            self.code = (self.code << 8) | u32::from(self.next()?);
        }
        Ok(())
    }

    /// The bytes read so far.
    pub(crate) const fn consumed(&self) -> usize {
        self.pos
    }
}

impl BitCoder for RangeDecoder<'_> {
    fn code(&mut self, p0: u32, _bit: u32) -> Result<u32, CodecError> {
        let bound = (self.range >> PROB_BITS) * p0;
        let bit = if self.code < bound {
            self.range = bound;
            0
        } else {
            self.code -= bound;
            self.range -= bound;
            1
        };
        self.normalize()?;
        Ok(bit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bits_round_trip_through_both_sides() {
        let bits: Vec<u32> = (0..10_000u32)
            .map(|i| u32::from(i % 7 == 0 || i % 13 == 3))
            .collect();
        let mut probs = [Counter::NEW; 4];
        let mut enc = RangeEncoder::new();
        for (i, &b) in bits.iter().enumerate() {
            probs[i % 4].bit(&mut enc, b).unwrap();
        }
        let stream = enc.finish();
        let mut probs = [Counter::NEW; 4];
        let mut dec = RangeDecoder::new(&stream).unwrap();
        for (i, &b) in bits.iter().enumerate() {
            let got = probs[i % 4].bit(&mut dec, 0).unwrap();
            assert_eq!(got, b, "bit {i}");
        }
        assert!(dec.consumed() <= stream.len());
    }

    #[test]
    fn a_stream_that_runs_dry_is_refused() {
        let mut enc = RangeEncoder::new();
        let mut p = Counter::NEW;
        for i in 0..4_000u32 {
            p.bit(&mut enc, i & 1).unwrap();
        }
        let stream = enc.finish();
        let short = &stream[..stream.len() / 2];
        let mut dec = RangeDecoder::new(short).unwrap();
        let mut p = Counter::NEW;
        let refused = (0..4_000).any(|_| p.bit(&mut dec, 0).is_err());
        assert!(refused);
        assert!(RangeDecoder::new(&[1, 0, 0, 0, 0]).is_err());
    }
}
