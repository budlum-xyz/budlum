//! WOTS+ of FIPS 205 section 5 with the SHAKE-256 instantiation of
//! section 11.1, and the hash functions it is built from.
//!
//! The functions are the standard's `F`, `H`, `T_l` and `PRF`. The only
//! difference from SLH-DSA is the secret fed to `PRF`: SLH-DSA uses one
//! `SK.seed` for every leaf, BPQS-2 uses the leaf's own seed from the
//! forward-secure chain (`seed.rs`). With the leaf seed set to `SK.seed` the
//! functions here are SLH-DSA's, and the cross test in `tests.rs` holds the
//! crate to that.
//!
//! WIRING: the signing lane of the node (`src/ldf`) drives this crate; items
//! only a test vector or an independent verifier reaches are public for them.

use crate::adrs::{Adrs, WOTS_HASH, WOTS_PK, WOTS_PRF};
use crate::params::{LEN, LEN1, LEN2, LG_W, N, W};
use crate::shake::shake256_32;

/// The public seed of one key together with the running permutation count.
pub(crate) struct Ctx<'a> {
    pk_seed: &'a [u8; N],
    pub(crate) perms: u64,
}

impl<'a> Ctx<'a> {
    pub(crate) fn new(pk_seed: &'a [u8; N]) -> Self {
        Self { pk_seed, perms: 0 }
    }

    /// `F(PK.seed, ADRS, M1) = SHAKE256(PK.seed || ADRS || M1, 8n)`.
    pub(crate) fn f(&mut self, adrs: &Adrs, m: &[u8; N]) -> [u8; N] {
        shake256_32(&[self.pk_seed, adrs.bytes(), m], &mut self.perms)
    }

    /// `H(PK.seed, ADRS, M2) = SHAKE256(PK.seed || ADRS || M2, 8n)`.
    pub(crate) fn h(&mut self, adrs: &Adrs, left: &[u8; N], right: &[u8; N]) -> [u8; N] {
        shake256_32(&[self.pk_seed, adrs.bytes(), left, right], &mut self.perms)
    }

    /// `T_l(PK.seed, ADRS, M_l) = SHAKE256(PK.seed || ADRS || M_l, 8n)`.
    fn t_len(&mut self, adrs: &Adrs, heads: &[[u8; N]]) -> [u8; N] {
        let mut parts: Vec<&[u8]> = Vec::with_capacity(heads.len() + 2);
        parts.push(self.pk_seed);
        parts.push(adrs.bytes());
        for head in heads {
            parts.push(head);
        }
        shake256_32(&parts, &mut self.perms)
    }

    /// `PRF(PK.seed, SK.seed, ADRS) = SHAKE256(PK.seed || ADRS || SK.seed, 8n)`.
    pub(crate) fn prf(&mut self, adrs: &Adrs, seed: &[u8; N]) -> [u8; N] {
        shake256_32(&[self.pk_seed, adrs.bytes(), seed], &mut self.perms)
    }

    /// `chain(X, i, s, PK.seed, ADRS)`.
    fn chain(&mut self, x: [u8; N], start: u32, steps: u32, adrs: &mut Adrs) -> [u8; N] {
        let mut tmp = x;
        for j in start..start + steps {
            adrs.set_hash(j);
            tmp = self.f(adrs, &tmp);
        }
        tmp
    }

    fn chain_secret(&mut self, seed: &[u8; N], adrs: &Adrs, chain: u32) -> [u8; N] {
        let mut sk_adrs = *adrs;
        sk_adrs.set_type_and_clear(WOTS_PRF);
        sk_adrs.set_key_pair(adrs.key_pair());
        sk_adrs.set_chain(chain);
        self.prf(&sk_adrs, seed)
    }

    fn compress(&mut self, adrs: &Adrs, heads: &[[u8; N]]) -> [u8; N] {
        let mut pk_adrs = *adrs;
        pk_adrs.set_type_and_clear(WOTS_PK);
        pk_adrs.set_key_pair(adrs.key_pair());
        self.t_len(&pk_adrs, heads)
    }

    /// `wots_pkGen`: the compressed public key of the one-time key at
    /// `adrs` (type `WOTS_HASH`, key pair set).
    pub(crate) fn pk_gen(&mut self, seed: &[u8; N], adrs: &Adrs) -> [u8; N] {
        let mut heads = [[0u8; N]; LEN];
        let mut chain_adrs = *adrs;
        for (i, head) in heads.iter_mut().enumerate() {
            let chain = i as u32;
            let sk = self.chain_secret(seed, adrs, chain);
            chain_adrs.set_chain(chain);
            *head = self.chain(sk, 0, W - 1, &mut chain_adrs);
        }
        self.compress(adrs, &heads)
    }

    /// `wots_sign` over already computed digits.
    pub(crate) fn sign(
        &mut self,
        digits: &[u32; LEN],
        seed: &[u8; N],
        adrs: &Adrs,
    ) -> [[u8; N]; LEN] {
        let mut sig = [[0u8; N]; LEN];
        let mut chain_adrs = *adrs;
        for (i, slot) in sig.iter_mut().enumerate() {
            let chain = i as u32;
            let sk = self.chain_secret(seed, adrs, chain);
            chain_adrs.set_chain(chain);
            *slot = self.chain(sk, 0, digits[i], &mut chain_adrs);
        }
        sig
    }

    /// `wots_pkFromSig` over already computed digits.
    pub(crate) fn pk_from_sig(
        &mut self,
        sig: &[[u8; N]; LEN],
        digits: &[u32; LEN],
        adrs: &Adrs,
    ) -> [u8; N] {
        let mut heads = [[0u8; N]; LEN];
        let mut chain_adrs = *adrs;
        for (i, head) in heads.iter_mut().enumerate() {
            chain_adrs.set_chain(i as u32);
            *head = self.chain(sig[i], digits[i], W - 1 - digits[i], &mut chain_adrs);
        }
        self.compress(adrs, &heads)
    }
}

/// `base_2b(X, b, out_len)` of FIPS 205 algorithm 4.
pub(crate) fn base_2b(x: &[u8], b: u32, out_len: usize) -> Vec<u32> {
    let mut out = Vec::with_capacity(out_len);
    let mut input = 0usize;
    let mut bits = 0u32;
    let mut total = 0u64;
    let mask = (1u64 << b) - 1;
    for _ in 0..out_len {
        while bits < b {
            total = (total << 8) | u64::from(x.get(input).copied().unwrap_or(0));
            input += 1;
            bits += 8;
        }
        bits -= b;
        out.push(u32::try_from((total >> bits) & mask).unwrap_or(0));
    }
    out
}

/// Message digits followed by checksum digits, the way `wots_sign` of FIPS
/// 205 computes them, for any Winternitz shape. The production shape is
/// [`digits`]; the general form exists so the domination count can run on
/// parameters small enough to enumerate.
pub(crate) fn digits_with(msg: &[u8], lg_w: u32, len1: usize, len2: usize) -> Vec<u32> {
    let w = 1u64 << lg_w;
    let mut out = base_2b(msg, lg_w, len1);
    let mut csum: u64 = out.iter().map(|d| w - 1 - u64::from(*d)).sum();
    let len2_bits = len2 as u32 * lg_w;
    csum <<= (8 - (len2_bits % 8)) % 8;
    let csum_bytes = len2_bits.div_ceil(8) as usize;
    let be = csum.to_be_bytes();
    out.extend(base_2b(&be[8 - csum_bytes..], lg_w, len2));
    out
}

/// The 67 digits of a 32-byte message digest.
pub(crate) fn digits(msg: &[u8; N]) -> [u32; LEN] {
    let v = digits_with(msg, LG_W, LEN1, LEN2);
    let mut out = [0u32; LEN];
    out.copy_from_slice(&v);
    out
}

/// The address of the one-time key at `leaf` of the tree at `base`.
pub(crate) fn leaf_adrs(base: &Adrs, leaf: u32) -> Adrs {
    let mut adrs = *base;
    adrs.set_type_and_clear(WOTS_HASH);
    adrs.set_key_pair(leaf);
    adrs
}

#[cfg(test)]
mod wots_tests {
    use super::*;

    #[test]
    fn base_2b_reads_nibbles_high_first() {
        assert_eq!(base_2b(&[0xAB, 0xCD], 4, 4), vec![0xA, 0xB, 0xC, 0xD]);
        assert_eq!(base_2b(&[0b1110_0100], 2, 4), vec![3, 2, 1, 0]);
    }

    #[test]
    fn checksum_of_the_zero_message_is_the_maximum() {
        let d = digits(&[0u8; N]);
        // csum = 64 * 15 = 960 = 0x3C0, shifted by 4 = 0x3C00 -> digits 3, 12, 0.
        assert_eq!(&d[64..], &[3, 12, 0]);
        let d = digits(&[0xFFu8; N]);
        assert_eq!(&d[64..], &[0, 0, 0]);
    }

    #[test]
    fn a_signature_walks_back_to_the_public_key() {
        let pk_seed = [7u8; N];
        let seed = [9u8; N];
        let mut ctx = Ctx::new(&pk_seed);
        let base = Adrs::new(0, Adrs::tree_address(1, 0xFF04));
        let adrs = leaf_adrs(&base, 5);
        let pk = ctx.pk_gen(&seed, &adrs);
        let d = digits(&[0x5Au8; N]);
        let sig = ctx.sign(&d, &seed, &adrs);
        assert_eq!(ctx.pk_from_sig(&sig, &d, &adrs), pk);
        let other = digits(&[0x5Bu8; N]);
        assert_ne!(ctx.pk_from_sig(&sig, &other, &adrs), pk);
    }
}
