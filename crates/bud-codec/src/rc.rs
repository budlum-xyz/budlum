//! A binary range coder with adaptive 11-bit probabilities.
//!
//! The coder of the LZMA family: 32-bit range, carry propagation through a
//! cached byte, five flush bytes. One model routine drives both sides through
//! [`BitCoder`]: the encoder codes the bit it is given, the decoder ignores
//! that argument and returns the bit it reads, so the two cannot drift apart.

use crate::CodecError;

/// Probability scale: 11 bits.
const PROB_BITS: u32 = 11;
/// One half.
pub(crate) const PROB_INIT: u16 = 1 << (PROB_BITS - 1);
/// Adaptation speed.
const MOVE_BITS: u32 = 5;
/// Renormalise below this range.
const TOP: u32 = 1 << 24;

/// One side of the coder.
pub(crate) trait BitCoder {
    /// Code `bit` (encoder) or read a bit (decoder) under the adaptive `prob`.
    fn bit(&mut self, prob: &mut u16, bit: u32) -> Result<u32, CodecError>;
    /// Code `bit` (encoder) or read a bit (decoder) at probability one half.
    fn direct(&mut self, bit: u32) -> Result<u32, CodecError>;
}

fn adapt(prob: &mut u16, bit: u32) {
    if bit == 0 {
        *prob += ((1u16 << PROB_BITS) - *prob) >> MOVE_BITS;
    } else {
        *prob -= *prob >> MOVE_BITS;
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
    fn bit(&mut self, prob: &mut u16, bit: u32) -> Result<u32, CodecError> {
        let bound = (self.range >> PROB_BITS) * u32::from(*prob);
        if bit == 0 {
            self.range = bound;
        } else {
            self.low += u64::from(bound);
            self.range -= bound;
        }
        adapt(prob, bit);
        self.normalize();
        Ok(bit)
    }

    fn direct(&mut self, bit: u32) -> Result<u32, CodecError> {
        self.range >>= 1;
        if bit != 0 {
            self.low += u64::from(self.range);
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
    fn bit(&mut self, prob: &mut u16, _bit: u32) -> Result<u32, CodecError> {
        let bound = (self.range >> PROB_BITS) * u32::from(*prob);
        let bit = if self.code < bound {
            self.range = bound;
            0
        } else {
            self.code -= bound;
            self.range -= bound;
            1
        };
        adapt(prob, bit);
        self.normalize()?;
        Ok(bit)
    }

    fn direct(&mut self, _bit: u32) -> Result<u32, CodecError> {
        self.range >>= 1;
        let bit = if self.code >= self.range {
            self.code -= self.range;
            1
        } else {
            0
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
        let mut probs = [PROB_INIT; 4];
        let mut enc = RangeEncoder::new();
        for (i, &b) in bits.iter().enumerate() {
            if i % 5 == 0 {
                enc.direct(b).unwrap();
            } else {
                enc.bit(&mut probs[i % 4], b).unwrap();
            }
        }
        let stream = enc.finish();
        let mut probs = [PROB_INIT; 4];
        let mut dec = RangeDecoder::new(&stream).unwrap();
        for (i, &b) in bits.iter().enumerate() {
            let got = if i % 5 == 0 {
                dec.direct(0).unwrap()
            } else {
                dec.bit(&mut probs[i % 4], 0).unwrap()
            };
            assert_eq!(got, b, "bit {i}");
        }
        assert!(dec.consumed() <= stream.len());
    }

    #[test]
    fn a_stream_that_runs_dry_is_refused() {
        let mut enc = RangeEncoder::new();
        let mut p = PROB_INIT;
        for i in 0..4_000u32 {
            enc.bit(&mut p, i & 1).unwrap();
        }
        let stream = enc.finish();
        let short = &stream[..stream.len() / 2];
        let mut dec = RangeDecoder::new(short).unwrap();
        let mut p = PROB_INIT;
        let refused = (0..4_000).any(|_| dec.bit(&mut p, 0).is_err());
        assert!(refused);
        assert!(RangeDecoder::new(&[1, 0, 0, 0, 0]).is_err());
    }
}
