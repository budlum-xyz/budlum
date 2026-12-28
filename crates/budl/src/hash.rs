//! Hash backend seam. The whole construction is written against `BudlHash`;
//! parameter rows never touch a concrete hash directly. Both backends are
//! FIPS 202 members; no algebraic hash sits behind the seam.
//!
//! ## Backends
//!
//! - Canonical: [`super::shake256::Shake256Hash`] - the FIPS 202 XOF member
//!   (domain suffix 0x1F, 32-byte read), implemented in-crate on the
//!   `keccak` permutation because sha3 0.12 ships no SHAKE surface. Exposed as
//!   [`super::CanonicalHash`].
//! - Cross-check: [`Sha3_256Hash`] - NIST FIPS 202 fixed-output member,
//!   present and vetted in-tree since M1.
//!
//! Research-line usage note: parameter rows with N < 32 truncate the 32-byte
//! digest under their own domain separation; the truncation argument remains
//! part of the security-argument write-up (research bar item 1).
//!
//! ## Domain packaging (canonical byte sketch)
//!
//! Every call is length-prefixed parts after one domain tag:
//!
//! ```text
//! frame = u16le(dom.len()) || dom || S_i [ u32le(parts[i].len()) || parts[i] ]
//! ```
//!
//! so distinct input shapes can never collide into one preimage. Both
//! backends digest this one frame, written by [`write_frame`]; there is a
//! single source for the framing contract and the battery asserts the
//! property matrix per backend.

use alloc::vec::Vec;

use sha3::{Digest, Sha3_256};

/// Anything the construction needs from a hash family: one deterministic,
/// domain-separated 32-byte digest. Parameter rows with N < 32 truncate
/// under their own domain (see crate doc).
pub trait BudlHash {
    /// Compute a 32-byte digest over `parts` bound to `domain`.
    fn digest32(domain: &[u8], parts: &[&[u8]]) -> [u8; 32];

    /// Walk four hash chains side by side from `values`: exactly what
    /// [`FourChains::walk_alone`] gives. A backend that runs four
    /// permutations at once overrides it; a leaf row is nothing but such
    /// walks, and most of the time to make a lane key goes into them.
    fn walk_four(chains: &FourChains<'_>, values: &[[u8; 32]; 4]) -> [[u8; 32]; 4] {
        chains.walk_alone::<Self>(values)
    }
}

/// Four hash chains that differ in their number and their value. One step of
/// a chain replaces its value `v` by the first `width` bytes of
/// `digest32(domain, [param, position, v[..width], number, step])`, the rest
/// zero; steps count from 0.
pub struct FourChains<'a> {
    /// The domain tag of a step.
    pub domain: &'a [u8],
    /// The public signer parameter.
    pub param: [u8; 16],
    /// The seed-chain position, as the step binds it.
    pub position: [u8; 8],
    /// The numbers of the four chains, as the step binds them.
    pub numbers: [[u8; 4]; 4],
    /// Meaningful bytes of a value, at most 32.
    pub width: usize,
    /// Steps to walk.
    pub steps: u32,
}

impl FourChains<'_> {
    /// Hand the parts of step `step` of chain `chain` on `value` to `read`.
    pub(crate) fn step_parts<T>(
        &self,
        chain: usize,
        value: &[u8; 32],
        step: u32,
        read: impl FnOnce(&[&[u8]]) -> T,
    ) -> T {
        read(&[
            &self.param,
            &self.position,
            &value[..self.width],
            &self.numbers[chain],
            &step.to_le_bytes(),
        ])
    }

    /// The walk one digest at a time.
    pub(crate) fn walk_alone<H: BudlHash + ?Sized>(&self, values: &[[u8; 32]; 4]) -> [[u8; 32]; 4] {
        let mut ends = *values;
        for (chain, value) in ends.iter_mut().enumerate() {
            for step in 0..self.steps {
                let wide =
                    self.step_parts(chain, value, step, |parts| H::digest32(self.domain, parts));
                *value = [0u8; 32];
                value[..self.width].copy_from_slice(&wide[..self.width]);
            }
        }
        ends
    }
}

/// Hand the canonical framing of `parts` under `domain` to `put`, piece by
/// piece. Single source of the packaging contract; backends differ only in
/// what they do to these bytes afterwards.
pub(crate) fn write_frame(domain: &[u8], parts: &[&[u8]], mut put: impl FnMut(&[u8])) {
    let Ok(dom_len) = u16::try_from(domain.len()) else {
        panic!("BUDL domain tag exceeds u16::MAX");
    };
    put(&dom_len.to_le_bytes());
    put(domain);
    for part in parts {
        let Ok(part_len) = u32::try_from(part.len()) else {
            panic!("BUDL hash part exceeds u32::MAX");
        };
        put(&part_len.to_le_bytes());
        put(part);
    }
}

/// The canonical framing of `parts` under `domain` in one buffer.
pub(crate) fn frame_bytes(domain: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut frame =
        Vec::with_capacity(2 + domain.len() + parts.iter().map(|p| 4 + p.len()).sum::<usize>());
    write_frame(domain, parts, |piece| frame.extend_from_slice(piece));
    frame
}

/// SHA3-256 reference backend (NIST FIPS 202). M1's only backend; since M2
/// this is cross-check 1 for the differential battery.
///
/// This backend is exposed for the differential audit battery; the canonical backend is
/// SHAKE-256 and this stays as its cross-check.
pub struct Sha3_256Hash;

impl BudlHash for Sha3_256Hash {
    fn digest32(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
        let mut hasher = Sha3_256::new();
        hasher.update(frame_bytes(domain, parts));
        hasher.finalize().into()
    }
}

#[cfg(test)]
mod hash_tests {
    use super::*;

    #[test]
    fn domain_separation_changes_digest() {
        let a = Sha3_256Hash::digest32(b"DOM-A", &[b"payload"]);
        let b = Sha3_256Hash::digest32(b"DOM-B", &[b"payload"]);
        assert_ne!(a, b, "same payload under two domains must not collide");
    }

    #[test]
    fn packaging_is_length_honest() {
        let a = Sha3_256Hash::digest32(b"D", &[b"ab", b"c"]);
        let b = Sha3_256Hash::digest32(b"D", &[b"a", b"bc"]);
        assert_ne!(a, b, "part boundaries must be visible to the hash");
    }

    #[test]
    fn empty_parts_are_stable() {
        let a = Sha3_256Hash::digest32(b"D", &[]);
        let b = Sha3_256Hash::digest32(b"D", &[]);
        assert_eq!(a, b);
    }

    #[test]
    fn frame_matches_the_documented_sketch() {
        // The byte-level contract auditors re-derive by hand:
        // frame = u16le(dom.len) || dom || u32le(part.len) || part (per part).
        let frame = frame_bytes(b"AB", &[b"xy", b"z"]);
        let expected: &[u8] = &[
            2, 0, b'A', b'B', // u16le(2) || dom
            2, 0, 0, 0, b'x', b'y', // u32le(2) || part 1
            1, 0, 0, 0, b'z', // u32le(1) || part 2
        ];
        assert_eq!(frame, expected);
    }

    #[test]
    fn sha3_256_fips_vector_over_framed_empty_parts() {
        // Framing of H("", [""]) is six zero bytes; the digest must equal the
        // FIPS-202 function applied to those six bytes directly.
        let out = Sha3_256Hash::digest32(b"", &[b""]);
        let mut h = Sha3_256::new();
        h.update([0u8; 6]);
        let expected: [u8; 32] = h.finalize().into();
        assert_eq!(out, expected);
    }

    #[test]
    #[should_panic(expected = "BUDL domain tag exceeds u16::MAX")]
    fn frame_bytes_rejects_domain_length_u16_truncation() {
        let overlong = alloc::vec![b'A'; usize::from(u16::MAX) + 1];
        let _ = Sha3_256Hash::digest32(&overlong, &[b"x"]);
    }
}
