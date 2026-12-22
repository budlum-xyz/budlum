//! The canonical backend: SHAKE-256 (the FIPS 202 extendable-output member).
//!
//! ## Why this module exists at all
//!
//! The construction rests on a sponge whose analysis base is public and old.
//! The sha3 0.12 crate ships no SHAKE surface, so this module builds the
//! XOF directly on the vetted `keccak` permutation crate: Keccak-f[1600]
//! sponge, rate 1088 (136 bytes), capacity 512, SHAKE domain suffix 0x1F,
//! pad10*1, 32-byte output read. Nothing here is new cryptography; it is the
//! FIPS 202 algorithm transcribed with the permutation left to the library.
//!
//! Cross-vectors: the unit tests pin outputs generated independently with
//! Python `hashlib.shake_256` (CPython 3, OpenSSL EVP) over edge-length
//! messages, including the exact rate boundaries.

use keccak::{Backend, BackendClosure, Keccak, ParState1600, State1600};

use super::hash::{frame_bytes, write_frame, BudlHash, FourChains};

/// Sponge rate for SHAKE-256 in bytes (rate 1088 bits).
const RATE: usize = 136;

/// Run the FIPS 202 sponge over `frame` with the SHAKE suffix and return the
/// first 32 bytes of the XOF stream.
fn shake256_32(frame: &[u8]) -> [u8; 32] {
    let keccak = Keccak::new();
    let mut st = [0u64; 25];
    let mut offset = 0usize;
    while frame.len() - offset >= RATE {
        xor_block(&mut st, &frame[offset..offset + RATE]);
        keccak.with_f1600(|f1600| f1600(&mut st));
        offset += RATE;
    }
    // Final partial block: suffix 0x1F (SHAKE), then pad10*1 with the
    // mandatory terminator bit on the last rate byte. 0x1F < 0x80, so the
    // "suffix fills the last byte" edge (which would need one extra
    // permutation before the terminator) never occurs for SHAKE.
    let rem = &frame[offset..];
    let mut block = [0u8; RATE];
    block[..rem.len()].copy_from_slice(rem);
    block[rem.len()] ^= 0x1F;
    block[RATE - 1] ^= 0x80;
    xor_block(&mut st, &block);
    keccak.with_f1600(|f1600| f1600(&mut st));
    // 32 output bytes < 136-byte rate: the read never crosses a boundary,
    // so no re-permutation on this path ever.
    first_32(&st)
}

/// Keccak-f[1600] on four states, with as many side by side as the machine
/// runs: the permutation crate picks its backend when the program starts.
struct PermuteFour<'a>(&'a mut [State1600; 4]);

impl BackendClosure for PermuteFour<'_> {
    fn call_once<B: Backend>(self) {
        let (together, alone) = ParState1600::<B>::slice_as_chunks_mut(self.0);
        for states in together {
            B::get_par_f1600()(states);
        }
        for state in alone {
            B::get_f1600()(state);
        }
    }
}

/// The one padded block of a frame shorter than the rate and the frame's
/// length, or `None` for a longer frame.
fn single_block(domain: &[u8], parts: &[&[u8]]) -> Option<([u8; RATE], usize)> {
    let mut block = [0u8; RATE];
    let mut len = 0usize;
    let mut fits = true;
    write_frame(domain, parts, |piece| {
        let end = len + piece.len();
        match block.get_mut(len..end) {
            Some(room) if end < RATE => room.copy_from_slice(piece),
            _ => fits = false,
        }
        len = end;
    });
    if !fits {
        return None;
    }
    block[len] ^= 0x1F;
    block[RATE - 1] ^= 0x80;
    Some((block, len))
}

fn first_32(st: &State1600) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (bytes, lane) in out.chunks_exact_mut(8).zip(st) {
        bytes.copy_from_slice(&lane.to_le_bytes());
    }
    out
}

fn xor_block(st: &mut [u64; 25], block: &[u8]) {
    debug_assert_eq!(block.len(), RATE);
    let (words, _) = block.as_chunks::<8>();
    for (lane, word) in st.iter_mut().zip(words) {
        *lane ^= u64::from_le_bytes(*word);
    }
}

/// SHAKE-256 backend behind the [`BudlHash`] seam: FIPS 202 XOF with the
/// 0x1F suffix. This is the canonical backend for long-lived use, exported
/// as [`super::CanonicalHash`]. Distinct function from
/// [`super::hash::Sha3_256Hash`] (their domain suffixes differ by
/// construction); SHA3-256 stays as the cross-check.
///
/// WIRING: exposed as the canonical backend for whoever instantiates the
/// scheme behind the `BudlHash` seam; the differential audit battery and the
/// KAT corpus pin it.
pub struct Shake256Hash;

impl BudlHash for Shake256Hash {
    fn digest32(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
        shake256_32(&frame_bytes(domain, parts))
    }

    fn walk_four(chains: &FourChains<'_>, values: &[[u8; 32]; 4]) -> [[u8; 32]; 4] {
        // One step of a chain is one block, and from step to step only the
        // value and the step number in it change: the block is framed once
        // and those bytes are written over. A step that needs a second block
        // takes the general path.
        let mut blocks = [[0u8; RATE]; 4];
        let mut frame_len = 0usize;
        for (chain, block) in blocks.iter_mut().enumerate() {
            let framed = chains.step_parts(chain, &values[chain], 0, |parts| {
                single_block(chains.domain, parts)
            });
            let Some((first, len)) = framed else {
                return chains.walk_alone::<Self>(values);
            };
            *block = first;
            frame_len = len;
        }
        // The frame ends with the value, the chain number and the step, the
        // last two of four bytes each behind a four-byte length.
        let step_at = frame_len - 4;
        let value_at = step_at - 12 - chains.width;
        let keccak = Keccak::new();
        let mut ends = *values;
        for step in 0..chains.steps {
            for (block, value) in blocks.iter_mut().zip(&ends) {
                block[value_at..value_at + chains.width].copy_from_slice(&value[..chains.width]);
                block[step_at..step_at + 4].copy_from_slice(&step.to_le_bytes());
            }
            let mut states = [[0u64; 25]; 4];
            for (state, block) in states.iter_mut().zip(&blocks) {
                xor_block(state, block);
            }
            keccak.with_backend(PermuteFour(&mut states));
            for (value, state) in ends.iter_mut().zip(&states) {
                value[..chains.width].copy_from_slice(&first_32(state)[..chains.width]);
            }
        }
        // The last blocks hold the values one step before the ends.
        for block in &mut blocks {
            block.fill(0);
        }
        core::hint::black_box(&mut blocks);
        ends
    }
}

#[cfg(test)]
mod shake256_tests {
    use super::*;
    use crate::hash::BudlHash;

    fn hx(s: &str) -> [u8; 32] {
        let bytes: alloc::vec::Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex literal"))
            .collect();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        out
    }

    fn pattern(len: usize) -> alloc::vec::Vec<u8> {
        (0..len).map(|i| ((i * 7 + 3) % 256) as u8).collect()
    }

    #[test]
    fn nist_empty_message_vector() {
        // Cross-implementation anchor (Python hashlib.shake_256):
        // shake256("")[:32] = 46b9dd2b0ba88d13...6ed5762f
        assert_eq!(
            shake256_32(b""),
            hx("46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"),
        );
    }

    #[test]
    fn abc_vector() {
        assert_eq!(
            shake256_32(b"abc"),
            hx("483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"),
        );
    }

    #[test]
    fn rate_boundary_vectors() {
        // A sponge is one padding branch away from a silent wrong answer;
        // pin each boundary of the 136-byte rate.
        assert_eq!(
            shake256_32(&pattern(135)),
            hx("0213fc98352f009fafdf8ee1ea36391485a85aa6f6c07a5cd81266d21eb17f9a"),
            "rate - 1",
        );
        assert_eq!(
            shake256_32(&pattern(136)),
            hx("c00f43811e5b4a38e14e3c06d8a5ce34115a19cd604ce5bac6c3823b76046d5c"),
            "rate",
        );
        assert_eq!(
            shake256_32(&pattern(137)),
            hx("3c983983487bcbe74feba53b35bb1e05812379cb4116d9761f78d2ce3177866e"),
            "rate + 1",
        );
        assert_eq!(
            shake256_32(&pattern(272)),
            hx("fbb7df100461f5db3224c3b715603b5a52f92bd0f761d9361d4aa0613d47033b"),
            "two full rates",
        );
    }

    #[test]
    fn shake_is_not_sha3_over_the_same_frame() {
        // The suffix differs (0x1F vs 0x06), so the two FIPS-202 members must
        // not alias: a backend mixup has to scream here.
        let frame = frame_bytes(b"DOM", &[b"payload"]);
        assert_ne!(
            shake256_32(&frame),
            crate::hash::Sha3_256Hash::digest32(b"DOM", &[b"payload"]),
        );
    }

    #[test]
    fn four_chains_walked_together_end_where_each_ends_alone() {
        // The domain lengths put the frame of a step below, at and past the
        // one-block limit: with a 32-byte value it is `86 + domain` bytes.
        let long = [b'D'; 80];
        for width in [16, 24, 32] {
            for domain in [0, 1, 7, 30, 48, 49, 50, 51, 58, 80] {
                for steps in [0, 1, 2, 15] {
                    let chains = FourChains {
                        domain: &long[..domain],
                        param: [9; 16],
                        position: 77u64.to_le_bytes(),
                        numbers: [3u32, 4, 5, 260].map(u32::to_le_bytes),
                        width,
                        steps,
                    };
                    let mut values = [[0u8; 32]; 4];
                    for (i, value) in values.iter_mut().enumerate() {
                        value[..width].copy_from_slice(&pattern(width + i)[i..]);
                    }
                    assert_eq!(
                        Shake256Hash::walk_four(&chains, &values),
                        chains.walk_alone::<Shake256Hash>(&values),
                        "width {width}, domain {domain}, {steps} steps"
                    );
                }
            }
        }
    }

    #[test]
    fn hash_face_matches_contract() {
        let a = Shake256Hash::digest32(b"DOM-A", &[b"payload"]);
        let b = Shake256Hash::digest32(b"DOM-B", &[b"payload"]);
        assert_ne!(a, b);
        let x = Shake256Hash::digest32(b"D", &[b"ab", b"c"]);
        let y = Shake256Hash::digest32(b"D", &[b"a", b"bc"]);
        assert_ne!(x, y);
    }
}
