//! SHAKE-256 (FIPS 202) on the `keccak` permutation crate.
//!
//! Keccak-f[1600] sponge, rate 136 bytes, capacity 512 bits, SHAKE domain
//! suffix `0x1F`, `pad10*1`, arbitrary output length. Nothing here is new
//! cryptography: it is the FIPS 202 algorithm transcribed with the
//! permutation left to the library.
//!
//! Every call counts the permutations it ran. The count is what the
//! verification cost measurement reports, so the number in the design record
//! is read from the code rather than estimated beside it.
//!
//! WIRING: the signing lane of the node (`src/ldf`) drives this crate; items
//! only a test vector or an independent verifier reaches are public for them.

use keccak::Keccak;

/// Sponge rate of SHAKE-256 in bytes.
pub(crate) const RATE: usize = 136;

/// An incremental SHAKE-256 sponge.
pub(crate) struct Shake256 {
    st: [u64; 25],
    buf: [u8; RATE],
    len: usize,
    keccak: Keccak,
    perms: u64,
}

impl Shake256 {
    pub(crate) fn new() -> Self {
        Self {
            st: [0u64; 25],
            buf: [0u8; RATE],
            len: 0,
            keccak: Keccak::new(),
            perms: 0,
        }
    }

    fn permute(&mut self) {
        let st = &mut self.st;
        self.keccak.with_f1600(|f1600| f1600(st));
        self.perms += 1;
    }

    fn xor_buf(&mut self) {
        for (i, chunk) in self.buf.chunks(8).enumerate() {
            let mut lane = [0u8; 8];
            lane.copy_from_slice(chunk);
            self.st[i] ^= u64::from_le_bytes(lane);
        }
    }

    /// Absorb `data` into the sponge.
    pub(crate) fn absorb(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let take = core::cmp::min(RATE - self.len, data.len());
            self.buf[self.len..self.len + take].copy_from_slice(&data[..take]);
            self.len += take;
            data = &data[take..];
            if self.len == RATE {
                self.xor_buf();
                self.permute();
                self.buf = [0u8; RATE];
                self.len = 0;
            }
        }
    }

    /// Pad, then squeeze `out.len()` bytes. Returns the number of
    /// permutations the whole call ran.
    pub(crate) fn finalize_into(mut self, out: &mut [u8]) -> u64 {
        self.buf[self.len] ^= 0x1F;
        self.buf[RATE - 1] ^= 0x80;
        self.xor_buf();
        self.permute();
        let mut written = 0usize;
        loop {
            let mut block = [0u8; RATE];
            for (i, lane) in self.st[..RATE / 8].iter().enumerate() {
                block[8 * i..8 * i + 8].copy_from_slice(&lane.to_le_bytes());
            }
            let take = core::cmp::min(RATE, out.len() - written);
            out[written..written + take].copy_from_slice(&block[..take]);
            written += take;
            if written == out.len() {
                break;
            }
            self.permute();
        }
        self.perms
    }
}

/// SHAKE-256 of the concatenation of `parts`, 32 output bytes, adding the
/// permutation count to `perms`.
pub(crate) fn shake256_32(parts: &[&[u8]], perms: &mut u64) -> [u8; 32] {
    let mut sponge = Shake256::new();
    for part in parts {
        sponge.absorb(part);
    }
    let mut out = [0u8; 32];
    *perms += sponge.finalize_into(&mut out);
    out
}

/// SHAKE-256 of the concatenation of `parts` into an output of any length.
#[cfg(test)]
pub(crate) fn shake256_into(parts: &[&[u8]], out: &mut [u8]) {
    let mut sponge = Shake256::new();
    for part in parts {
        sponge.absorb(part);
    }
    sponge.finalize_into(out);
}

#[cfg(test)]
mod shake_tests {
    use super::*;

    fn hex32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex literal");
        }
        out
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 7 + 3) % 256) as u8).collect()
    }

    #[test]
    fn empty_message_vector() {
        let mut p = 0;
        assert_eq!(
            shake256_32(&[b""], &mut p),
            hex32("46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"),
        );
        assert_eq!(p, 1);
    }

    #[test]
    fn abc_vector() {
        let mut p = 0;
        assert_eq!(
            shake256_32(&[b"abc"], &mut p),
            hex32("483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"),
        );
    }

    #[test]
    fn rate_boundary_vectors() {
        let mut p = 0;
        assert_eq!(
            shake256_32(&[&pattern(135)], &mut p),
            hex32("0213fc98352f009fafdf8ee1ea36391485a85aa6f6c07a5cd81266d21eb17f9a"),
        );
        assert_eq!(
            shake256_32(&[&pattern(136)], &mut p),
            hex32("c00f43811e5b4a38e14e3c06d8a5ce34115a19cd604ce5bac6c3823b76046d5c"),
        );
        assert_eq!(
            shake256_32(&[&pattern(137)], &mut p),
            hex32("3c983983487bcbe74feba53b35bb1e05812379cb4116d9761f78d2ce3177866e"),
        );
        assert_eq!(
            shake256_32(&[&pattern(272)], &mut p),
            hex32("fbb7df100461f5db3224c3b715603b5a52f92bd0f761d9361d4aa0613d47033b"),
        );
    }

    #[test]
    fn split_absorb_equals_one_shot() {
        let data = pattern(500);
        let mut p = 0;
        let one = shake256_32(&[&data], &mut p);
        let split = shake256_32(&[&data[..1], &data[1..137], &data[137..]], &mut p);
        assert_eq!(one, split);
    }

    #[test]
    fn long_output_crosses_the_rate() {
        // The first 32 bytes of a 200-byte squeeze equal the 32-byte squeeze.
        let mut long = [0u8; 200];
        shake256_into(&[b"abc"], &mut long);
        let mut p = 0;
        assert_eq!(long[..32], shake256_32(&[b"abc"], &mut p));
        assert_ne!(long[136..168], long[..32]);
    }
}
