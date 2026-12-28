//! FIPS 180-4 `SHA-256` compression and Bitcoin 80-byte double-SHA256 STARK chip
//! over Goldilocks (`ChipStarkConfig`).
//!
//! Each 64-byte (`16 x u32` big-endian words) compression occupies `64` trace rows
//! (`ROWS_PER_COMPRESSION = 64`), matching the 64 rounds of FIPS 180-4 §6.2.2:
//! - Every constraint has algebraic degree `<= 3`, fitting well below the `1 << 3 = 8`
//!   rate blowup of `ChipStarkConfig` (`log_blowup = 3`, `num_queries = 76`, `pow_bits = 16`).
//!   Degree-3 boolean `XOR3` and `Maj` are factored into degree-2 boolean witness
//!   columns (`COL_MAJ_BITS`, `COL_S0_T_BITS`, `COL_S1_T_BITS`, `COL_W_S0_T_BITS`,
//!   `COL_W_S1_T_BITS`), with `Maj` constrained via the exact quadratic identity
//!   `a + b + c == 2 * maj + (a ^ b ^ c)` over boolean bits.
//! - On rounds `0..16`, `w_r` is cryptographically bound to the committed block word `M_r`.
//! - On rounds `16..64`, `w_r = sigma1(w_{r-2}) + w_{r-7} + sigma0(w_{r-15}) + w_{r-16} mod 2^32`
//!   using a circular 16-word schedule register file (`W[0..16]`) carried row-to-row.
//! - On round `0`, working state `(a..h)` is bound to `input_state[0..8]`, and
//!   saved state `(init_a..init_h)` is initialized to `input_state[0..8]` and
//!   held constant across rounds `0..63`.
//! - On round `63`, feed-forward `out_i = (init_i + next_i) mod 2^32` is proven with
//!   explicit boolean carry + 32-bit range checks and bound to the committed
//!   `output_state[0..8]` in the preprocessed trace.
//!
//! WIRING: `bud-cli prove-btc-headers` drives the Bitcoin path. `bud-proof` STARK
//! coprocessor surface for `SHA-256` consensus header,
//! Merkle branch, and Bitcoin SPV 80-byte double-SHA256 proofs under `ChipStarkConfig`.

use crate::plonky3_prover::{
    prove_chip_with_preprocessed, verify_chip_with_preprocessed, ChipProof,
};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_goldilocks::Goldilocks;
use p3_matrix::dense::RowMajorMatrix;

/// Number of trace rows used by a single SHA-256 64-byte block compression.
pub const ROWS_PER_COMPRESSION: usize = 64;

/// Maximum number of 64-byte compression blocks in a single chip proof (`1024 * 64 = 65536` rows).
pub const MAX_COMPRESSIONS: usize = 1024;

/// Maximum Bitcoin 80-byte headers in a single double-SHA256 batch proof (`3` compressions/header).
pub const MAX_BITCOIN_HEADERS_PER_PROOF: usize = MAX_COMPRESSIONS / 3;

/// Standard FIPS 180-4 SHA-256 initial state words `H^(0)`.
pub const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// Standard FIPS 180-4 §4.2.2 round constants `K_0..K_63`.
pub const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

const WORD_BITS: usize = 32;
const TWO_POW_32: u64 = 1u64 << 32;

// Main trace column layout (`SHA256_TRACE_WIDTH = 568`, max constraint degree = 3).
const COL_STATE: usize = 0; // 0..8: working words a..h
const COL_INIT: usize = 8; // 8..16: block-entry words init_a..init_h
const COL_W_BUF: usize = 16; // 16..32: sliding 16-word schedule window W[0..16]
const COL_A_BITS: usize = 32; // 32..64
const COL_B_BITS: usize = 64; // 64..96
const COL_C_BITS: usize = 96; // 96..128
const COL_E_BITS: usize = 128; // 128..160
const COL_F_BITS: usize = 160; // 160..192
const COL_G_BITS: usize = 192; // 192..224
const COL_W1_BITS: usize = 224; // 224..256: W[1] bits for sigma0
const COL_W14_BITS: usize = 256; // 256..288: W[14] bits for sigma1
const COL_W_CUR_BITS: usize = 288; // 288..320: w_cur bits
const COL_W_CARRY_B0: usize = 320;
const COL_W_CARRY_B1: usize = 321;
const COL_NEW_A_BITS: usize = 322; // 322..354
const COL_NEW_A_C0: usize = 354;
const COL_NEW_A_C1: usize = 355;
const COL_NEW_A_C2: usize = 356;
const COL_NEW_E_BITS: usize = 357; // 357..389
const COL_NEW_E_C0: usize = 389;
const COL_NEW_E_C1: usize = 390;
const COL_NEW_E_C2: usize = 391;
const COL_MAJ_BITS: usize = 392; // 392..424: degree-2 Maj(a, b, c) bits
const COL_AB_XOR_BITS: usize = 424; // 424..456: a ^ b helper bits for Maj
const COL_S0_T_BITS: usize = 456; // 456..488: rotr(a,2) ^ rotr(a,13)
const COL_S1_T_BITS: usize = 488; // 488..520: rotr(e,6) ^ rotr(e,11)
const COL_W_S0_T_BITS: usize = 520; // 520..552: rotr(w1,7) ^ rotr(w1,18)
const COL_W_S1_T_BITS: usize = 552; // 552..584: rotr(w14,17) ^ rotr(w14,19)
const COL_OUT_WORDS: usize = 584; // 584..592: feed-forward output words (populated on round 63)
const COL_OUT_CARRIES: usize = 592; // 592..600: boolean carries for feed-forward additions
const COL_OUT_BITS: usize = 600; // 600..856: 8 * 32 boolean bits range-checking out_words on round 63
const SHA256_TRACE_WIDTH: usize = COL_OUT_BITS + 8 * WORD_BITS; // 856 columns

// Preprocessed column layout (`SHA256_PREP_WIDTH = 16`).
const PREP_IS_ACTIVE: usize = 0;
const PREP_IS_FIRST_ROUND: usize = 1; // active && r == 0
const PREP_IS_MSG_INPUT: usize = 2; // active && r < 16
const PREP_IS_MSG_SCHED: usize = 3; // active && 16 <= r < 64
const PREP_IS_NOT_LAST_ROUND: usize = 4; // active && r < 63
const PREP_IS_LAST_ROUND: usize = 5; // active && r == 63
const PREP_K: usize = 6; // SHA256_K[r] on active rows
const PREP_MSG_WORD: usize = 7; // M_r for active r < 16, else 0
const PREP_STATE_WORDS: usize = 8; // 8..16: input_state on r==0, output_state on r==63, else 0
const SHA256_PREP_WIDTH: usize = 16;

/// Errors returned by the SHA-256 STARK chip prover and verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sha256ChipError {
    /// Empty batch of compression blocks or headers.
    Empty,
    /// Batch exceeds [`MAX_COMPRESSIONS`].
    TooMany(usize),
    /// Mismatched input/output slice lengths or batch metadata.
    ShapeMismatch,
    /// Underlying STARK proof or witness verification failed.
    Rejected(String),
}

/// One FIPS 180-4 512-bit (`16 x u32` big-endian words) compression statement:
/// `output_state = SHA256_Compress(input_state, block_words)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sha256CompressionClaim {
    pub input_state: [u32; 8],
    pub block_words: [u32; 16],
    pub output_state: [u32; 8],
}

/// Cryptographically bound Plonky3 STARK proof over a batch of SHA-256 compressions.
#[derive(Clone)]
pub struct BoundSha256Proof {
    pub num_compressions: usize,
    pub proof: ChipProof,
}

/// Cryptographically bound Plonky3 STARK proof over a batch of 80-byte Bitcoin
/// block headers (`SHA256(SHA256(header_80b))` = 3 compressions per header).
#[derive(Clone)]
pub struct BitcoinDoubleSha256Proof {
    pub num_headers: usize,
    pub compression_proof: BoundSha256Proof,
    /// First-pass digest `SHA256(header_80b)` per header, chaining compression 1 into compression 2.
    pub first_pass_digests: Vec<[u32; 8]>,
    /// Midstate after compressing bytes `0..64` of each 80-byte header, chaining compression 0 into compression 1.
    pub header_midstates: Vec<[u32; 8]>,
}

/// Pure FIPS 180-4 SHA-256 compression oracle (`(state_in, block_words) -> state_out`).
///
/// Convenience: exposed for external callers, chip trace builders, and cross-checks.
#[must_use]
pub fn sha256_compress(state: [u32; 8], block: [u32; 16]) -> [u32; 8] {
    let mut w = [0u32; 64];
    w[..16].copy_from_slice(&block);
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
    for i in 0..64 {
        let big_s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(big_s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let big_s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = big_s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    [
        state[0].wrapping_add(a),
        state[1].wrapping_add(b),
        state[2].wrapping_add(c),
        state[3].wrapping_add(d),
        state[4].wrapping_add(e),
        state[5].wrapping_add(f),
        state[6].wrapping_add(g),
        state[7].wrapping_add(h),
    ]
}

/// Pads an arbitrary byte slice according to FIPS 180-4 §5.1.1 into 512-bit
/// (`[u32; 16]` big-endian word) blocks.
///
/// Convenience: exposed for callers building multi-block SHA-256 compression batches.
#[must_use]
pub fn pad_sha256_blocks(msg: &[u8]) -> Vec<[u32; 16]> {
    let bit_len = (msg.len() as u64).saturating_mul(8);
    let rem = (msg.len() + 9) % 64;
    let pad_zeros = if rem == 0 { 0 } else { 64 - rem };
    let total_len = msg.len() + 1 + pad_zeros + 8;
    let mut buf = Vec::with_capacity(total_len);
    buf.extend_from_slice(msg);
    buf.push(0x80);
    buf.resize(msg.len() + 1 + pad_zeros, 0u8);
    buf.extend_from_slice(&bit_len.to_be_bytes());

    let mut blocks = Vec::with_capacity(total_len / 64);
    for chunk in buf.chunks_exact(64) {
        let mut words = [0u32; 16];
        for (i, w_bytes) in chunk.chunks_exact(4).enumerate() {
            words[i] = u32::from_be_bytes([w_bytes[0], w_bytes[1], w_bytes[2], w_bytes[3]]);
        }
        blocks.push(words);
    }
    blocks
}

fn write_u32_bits(row: &mut [Goldilocks], start: usize, val: u32) {
    for bit in 0..WORD_BITS {
        row[start + bit] = Goldilocks::from_u64(u64::from((val >> bit) & 1));
    }
}

/// Builds the main execution trace for a batch of [`Sha256CompressionClaim`]s.
fn build_sha256_trace(claims: &[Sha256CompressionClaim]) -> RowMajorMatrix<Goldilocks> {
    let num_rows = (claims.len() * ROWS_PER_COMPRESSION).next_power_of_two();
    let mut values = vec![Goldilocks::ZERO; num_rows * SHA256_TRACE_WIDTH];

    for (blk_idx, claim) in claims.iter().enumerate() {
        let mut state = claim.input_state;
        let init = claim.input_state;
        let mut w_buf = [0u32; 16];

        for (r, &k_r) in SHA256_K.iter().enumerate() {
            let row_idx = blk_idx * ROWS_PER_COMPRESSION + r;
            let row = &mut values[row_idx * SHA256_TRACE_WIDTH..(row_idx + 1) * SHA256_TRACE_WIDTH];

            for i in 0..8 {
                row[COL_STATE + i] = Goldilocks::from_u64(u64::from(state[i]));
                row[COL_INIT + i] = Goldilocks::from_u64(u64::from(init[i]));
            }
            for i in 0..16 {
                row[COL_W_BUF + i] = Goldilocks::from_u64(u64::from(w_buf[i]));
            }

            let [a, b, c, d, e, f, g, h] = state;
            write_u32_bits(row, COL_A_BITS, a);
            write_u32_bits(row, COL_B_BITS, b);
            write_u32_bits(row, COL_C_BITS, c);
            write_u32_bits(row, COL_E_BITS, e);
            write_u32_bits(row, COL_F_BITS, f);
            write_u32_bits(row, COL_G_BITS, g);
            write_u32_bits(row, COL_W1_BITS, w_buf[1]);
            write_u32_bits(row, COL_W14_BITS, w_buf[14]);

            let maj = (a & b) ^ (a & c) ^ (b & c);
            let ab_xor = a ^ b;
            let s0_t = a.rotate_right(2) ^ a.rotate_right(13);
            let s1_t = e.rotate_right(6) ^ e.rotate_right(11);
            let w_s0_t = w_buf[1].rotate_right(7) ^ w_buf[1].rotate_right(18);
            let w_s1_t = w_buf[14].rotate_right(17) ^ w_buf[14].rotate_right(19);
            write_u32_bits(row, COL_MAJ_BITS, maj);
            write_u32_bits(row, COL_AB_XOR_BITS, ab_xor);
            write_u32_bits(row, COL_S0_T_BITS, s0_t);
            write_u32_bits(row, COL_S1_T_BITS, s1_t);
            write_u32_bits(row, COL_W_S0_T_BITS, w_s0_t);
            write_u32_bits(row, COL_W_S1_T_BITS, w_s1_t);

            let (w_cur, w_carry) = if r < 16 {
                (claim.block_words[r], 0u64)
            } else {
                let s0 = w_s0_t ^ (w_buf[1] >> 3);
                let s1 = w_s1_t ^ (w_buf[14] >> 10);
                let sum = u64::from(w_buf[0]) + u64::from(s0) + u64::from(w_buf[9]) + u64::from(s1);
                ((sum & 0xFFFF_FFFF) as u32, sum >> 32)
            };
            write_u32_bits(row, COL_W_CUR_BITS, w_cur);
            row[COL_W_CARRY_B0] = Goldilocks::from_u64(w_carry & 1);
            row[COL_W_CARRY_B1] = Goldilocks::from_u64((w_carry >> 1) & 1);

            let big_s1 = s1_t ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let big_s0 = s0_t ^ a.rotate_right(22);

            let sum_a = u64::from(h)
                + u64::from(big_s1)
                + u64::from(ch)
                + u64::from(k_r)
                + u64::from(w_cur)
                + u64::from(big_s0)
                + u64::from(maj);
            let new_a = (sum_a & 0xFFFF_FFFF) as u32;
            let carry_a = sum_a >> 32;
            write_u32_bits(row, COL_NEW_A_BITS, new_a);
            row[COL_NEW_A_C0] = Goldilocks::from_u64(carry_a & 1);
            row[COL_NEW_A_C1] = Goldilocks::from_u64((carry_a >> 1) & 1);
            row[COL_NEW_A_C2] = Goldilocks::from_u64((carry_a >> 2) & 1);

            let sum_e = u64::from(d)
                + u64::from(h)
                + u64::from(big_s1)
                + u64::from(ch)
                + u64::from(k_r)
                + u64::from(w_cur);
            let new_e = (sum_e & 0xFFFF_FFFF) as u32;
            let carry_e = sum_e >> 32;
            write_u32_bits(row, COL_NEW_E_BITS, new_e);
            row[COL_NEW_E_C0] = Goldilocks::from_u64(carry_e & 1);
            row[COL_NEW_E_C1] = Goldilocks::from_u64((carry_e >> 1) & 1);
            row[COL_NEW_E_C2] = Goldilocks::from_u64((carry_e >> 2) & 1);

            let next_state = [new_a, a, b, c, new_e, e, f, g];
            if r == ROWS_PER_COMPRESSION - 1 {
                for i in 0..8 {
                    let out_sum = u64::from(init[i]) + u64::from(next_state[i]);
                    let out_word = (out_sum & 0xFFFF_FFFF) as u32;
                    let out_carry = out_sum >> 32;
                    row[COL_OUT_WORDS + i] = Goldilocks::from_u64(u64::from(out_word));
                    row[COL_OUT_CARRIES + i] = Goldilocks::from_u64(out_carry);
                    write_u32_bits(row, COL_OUT_BITS + i * WORD_BITS, out_word);
                }
            }

            state = next_state;
            for i in 0..15 {
                w_buf[i] = w_buf[i + 1];
            }
            w_buf[15] = w_cur;
        }
    }

    RowMajorMatrix::new(values, SHA256_TRACE_WIDTH)
}

/// Plonky3 AIR proving a batch of FIPS 180-4 SHA-256 block compressions bound
/// to committed `(input_state, block_words, output_state)` preprocessed columns.
#[derive(Clone, Debug)]
struct BoundSha256Air {
    claims: Vec<Sha256CompressionClaim>,
}

impl BoundSha256Air {
    fn constrain_boolean_bits<AB: AirBuilder>(builder: &mut AB, bits: &[AB::Expr; WORD_BITS]) {
        for b in bits {
            builder.assert_bool(b.clone());
        }
    }

    fn pack_bits<AB: AirBuilder>(bits: &[AB::Expr; WORD_BITS]) -> AB::Expr {
        let mut acc = AB::Expr::ZERO;
        let mut pow = 1u64;
        for b in bits {
            acc += AB::Expr::from_u64(pow) * b.clone();
            pow <<= 1;
        }
        acc
    }

    fn xor2<AB: AirBuilder>(x: AB::Expr, y: AB::Expr) -> AB::Expr {
        x.clone() + y.clone() - AB::Expr::TWO * x * y
    }

    fn constrain_xor2_bits<AB: AirBuilder>(
        builder: &mut AB,
        x: &[AB::Expr; WORD_BITS],
        y: &[AB::Expr; WORD_BITS],
        out: &[AB::Expr; WORD_BITS],
    ) {
        for i in 0..WORD_BITS {
            builder.assert_eq(out[i].clone(), Self::xor2::<AB>(x[i].clone(), y[i].clone()));
        }
    }

    fn xor2_packed<AB: AirBuilder>(
        x: &[AB::Expr; WORD_BITS],
        y: &[AB::Expr; WORD_BITS],
    ) -> AB::Expr {
        let mut acc = AB::Expr::ZERO;
        let mut pow = 1u64;
        for i in 0..WORD_BITS {
            acc += AB::Expr::from_u64(pow) * Self::xor2::<AB>(x[i].clone(), y[i].clone());
            pow <<= 1;
        }
        acc
    }

    fn rotr_bits<E: Clone>(bits: &[E; WORD_BITS], shift: usize) -> [E; WORD_BITS] {
        core::array::from_fn(|i| bits[(i + shift) % WORD_BITS].clone())
    }

    fn shr_bits<AB: AirBuilder>(
        bits: &[AB::Expr; WORD_BITS],
        shift: usize,
    ) -> [AB::Expr; WORD_BITS] {
        core::array::from_fn(|i| {
            if i + shift < WORD_BITS {
                bits[i + shift].clone()
            } else {
                AB::Expr::ZERO
            }
        })
    }

    fn ch_word<AB: AirBuilder>(
        e: &[AB::Expr; WORD_BITS],
        f: &[AB::Expr; WORD_BITS],
        g: &[AB::Expr; WORD_BITS],
    ) -> AB::Expr {
        let mut acc = AB::Expr::ZERO;
        let mut pow = 1u64;
        for i in 0..WORD_BITS {
            let bit = e[i].clone() * f[i].clone() + (AB::Expr::ONE - e[i].clone()) * g[i].clone();
            acc += AB::Expr::from_u64(pow) * bit;
            pow <<= 1;
        }
        acc
    }
}

impl<F: PrimeCharacteristicRing + Clone + Send + Sync> BaseAir<F> for BoundSha256Air {
    fn width(&self) -> usize {
        SHA256_TRACE_WIDTH
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        if self.claims.is_empty() {
            return None;
        }
        let num_rows = (self.claims.len() * ROWS_PER_COMPRESSION).next_power_of_two();
        let mut values = vec![F::ZERO; num_rows * SHA256_PREP_WIDTH];

        for (blk_idx, claim) in self.claims.iter().enumerate() {
            for (r, &k_r) in SHA256_K.iter().enumerate() {
                let row_idx = blk_idx * ROWS_PER_COMPRESSION + r;
                let base = row_idx * SHA256_PREP_WIDTH;
                values[base + PREP_IS_ACTIVE] = F::ONE;
                if r == 0 {
                    values[base + PREP_IS_FIRST_ROUND] = F::ONE;
                    for i in 0..8 {
                        values[base + PREP_STATE_WORDS + i] =
                            F::from_u64(u64::from(claim.input_state[i]));
                    }
                }
                if r < 16 {
                    values[base + PREP_IS_MSG_INPUT] = F::ONE;
                    values[base + PREP_MSG_WORD] = F::from_u64(u64::from(claim.block_words[r]));
                } else {
                    values[base + PREP_IS_MSG_SCHED] = F::ONE;
                }
                if r + 1 < ROWS_PER_COMPRESSION {
                    values[base + PREP_IS_NOT_LAST_ROUND] = F::ONE;
                } else {
                    values[base + PREP_IS_LAST_ROUND] = F::ONE;
                    for i in 0..8 {
                        values[base + PREP_STATE_WORDS + i] =
                            F::from_u64(u64::from(claim.output_state[i]));
                    }
                }
                values[base + PREP_K] = F::from_u64(u64::from(k_r));
            }
        }

        Some(RowMajorMatrix::new(values, SHA256_PREP_WIDTH))
    }
}

struct Sha256RowExprs<E> {
    cur_state: [E; 8],
    next_state: [E; 8],
    cur_init: [E; 8],
    next_init: [E; 8],
    cur_w_buf: [E; 16],
    next_w_buf: [E; 16],
    a_bits: [E; WORD_BITS],
    b_bits: [E; WORD_BITS],
    c_bits: [E; WORD_BITS],
    e_bits: [E; WORD_BITS],
    f_bits: [E; WORD_BITS],
    g_bits: [E; WORD_BITS],
    w1_bits: [E; WORD_BITS],
    w14_bits: [E; WORD_BITS],
    w_cur_bits: [E; WORD_BITS],
    w_carry_b0: E,
    w_carry_b1: E,
    new_a_bits: [E; WORD_BITS],
    new_a_c0: E,
    new_a_c1: E,
    new_a_c2: E,
    new_e_bits: [E; WORD_BITS],
    new_e_c0: E,
    new_e_c1: E,
    new_e_c2: E,
    maj_bits: [E; WORD_BITS],
    ab_xor_bits: [E; WORD_BITS],
    s0_t_bits: [E; WORD_BITS],
    s1_t_bits: [E; WORD_BITS],
    w_s0_t_bits: [E; WORD_BITS],
    w_s1_t_bits: [E; WORD_BITS],
    out_words: [E; 8],
    out_carries: [E; 8],
    out_bits: [[E; WORD_BITS]; 8],
    is_active: E,
    is_first_round: E,
    is_msg_input: E,
    is_msg_sched: E,
    is_not_last_round: E,
    is_last_round: E,
    prep_k: E,
    prep_msg_word: E,
    prep_state_words: [E; 8],
}

impl BoundSha256Air {
    fn extract_row_exprs<AB: AirBuilder>(builder: &AB) -> Sha256RowExprs<AB::Expr> {
        let main = builder.main();
        let local = main.current_slice();
        let next = main.next_slice();
        let pre = builder.preprocessed();
        let pre_cur = pre.current_slice();

        let read_bits = |start: usize| -> [AB::Expr; WORD_BITS] {
            core::array::from_fn(|bit| local[start + bit].into())
        };

        Sha256RowExprs {
            cur_state: core::array::from_fn(|i| local[COL_STATE + i].into()),
            next_state: core::array::from_fn(|i| next[COL_STATE + i].into()),
            cur_init: core::array::from_fn(|i| local[COL_INIT + i].into()),
            next_init: core::array::from_fn(|i| next[COL_INIT + i].into()),
            cur_w_buf: core::array::from_fn(|i| local[COL_W_BUF + i].into()),
            next_w_buf: core::array::from_fn(|i| next[COL_W_BUF + i].into()),
            a_bits: read_bits(COL_A_BITS),
            b_bits: read_bits(COL_B_BITS),
            c_bits: read_bits(COL_C_BITS),
            e_bits: read_bits(COL_E_BITS),
            f_bits: read_bits(COL_F_BITS),
            g_bits: read_bits(COL_G_BITS),
            w1_bits: read_bits(COL_W1_BITS),
            w14_bits: read_bits(COL_W14_BITS),
            w_cur_bits: read_bits(COL_W_CUR_BITS),
            w_carry_b0: local[COL_W_CARRY_B0].into(),
            w_carry_b1: local[COL_W_CARRY_B1].into(),
            new_a_bits: read_bits(COL_NEW_A_BITS),
            new_a_c0: local[COL_NEW_A_C0].into(),
            new_a_c1: local[COL_NEW_A_C1].into(),
            new_a_c2: local[COL_NEW_A_C2].into(),
            new_e_bits: read_bits(COL_NEW_E_BITS),
            new_e_c0: local[COL_NEW_E_C0].into(),
            new_e_c1: local[COL_NEW_E_C1].into(),
            new_e_c2: local[COL_NEW_E_C2].into(),
            maj_bits: read_bits(COL_MAJ_BITS),
            ab_xor_bits: read_bits(COL_AB_XOR_BITS),
            s0_t_bits: read_bits(COL_S0_T_BITS),
            s1_t_bits: read_bits(COL_S1_T_BITS),
            w_s0_t_bits: read_bits(COL_W_S0_T_BITS),
            w_s1_t_bits: read_bits(COL_W_S1_T_BITS),
            out_words: core::array::from_fn(|i| local[COL_OUT_WORDS + i].into()),
            out_carries: core::array::from_fn(|i| local[COL_OUT_CARRIES + i].into()),
            out_bits: core::array::from_fn(|i| read_bits(COL_OUT_BITS + i * WORD_BITS)),
            is_active: pre_cur[PREP_IS_ACTIVE].into(),
            is_first_round: pre_cur[PREP_IS_FIRST_ROUND].into(),
            is_msg_input: pre_cur[PREP_IS_MSG_INPUT].into(),
            is_msg_sched: pre_cur[PREP_IS_MSG_SCHED].into(),
            is_not_last_round: pre_cur[PREP_IS_NOT_LAST_ROUND].into(),
            is_last_round: pre_cur[PREP_IS_LAST_ROUND].into(),
            prep_k: pre_cur[PREP_K].into(),
            prep_msg_word: pre_cur[PREP_MSG_WORD].into(),
            prep_state_words: core::array::from_fn(|i| pre_cur[PREP_STATE_WORDS + i].into()),
        }
    }

    fn constrain_all_booleans<AB: AirBuilder>(builder: &mut AB, r: &Sha256RowExprs<AB::Expr>) {
        for bits in [
            &r.a_bits,
            &r.b_bits,
            &r.c_bits,
            &r.e_bits,
            &r.f_bits,
            &r.g_bits,
            &r.w1_bits,
            &r.w14_bits,
            &r.w_cur_bits,
            &r.new_a_bits,
            &r.new_e_bits,
            &r.maj_bits,
            &r.ab_xor_bits,
            &r.s0_t_bits,
            &r.s1_t_bits,
            &r.w_s0_t_bits,
            &r.w_s1_t_bits,
        ] {
            Self::constrain_boolean_bits(builder, bits);
        }
        for ob in &r.out_bits {
            Self::constrain_boolean_bits(builder, ob);
        }
        for flag in [
            r.w_carry_b0.clone(),
            r.w_carry_b1.clone(),
            r.new_a_c0.clone(),
            r.new_a_c1.clone(),
            r.new_a_c2.clone(),
            r.new_e_c0.clone(),
            r.new_e_c1.clone(),
            r.new_e_c2.clone(),
        ] {
            builder.assert_bool(flag);
        }
        for c in &r.out_carries {
            builder.assert_bool(c.clone());
        }
    }

    fn constrain_bitwise_helpers<AB: AirBuilder>(builder: &mut AB, r: &Sha256RowExprs<AB::Expr>) {
        Self::constrain_xor2_bits(builder, &r.a_bits, &r.b_bits, &r.ab_xor_bits);
        for i in 0..WORD_BITS {
            let abc_xor = Self::xor2::<AB>(r.ab_xor_bits[i].clone(), r.c_bits[i].clone());
            builder.assert_eq(
                r.a_bits[i].clone() + r.b_bits[i].clone() + r.c_bits[i].clone(),
                AB::Expr::TWO * r.maj_bits[i].clone() + abc_xor,
            );
        }
        Self::constrain_xor2_bits(
            builder,
            &Self::rotr_bits(&r.a_bits, 2),
            &Self::rotr_bits(&r.a_bits, 13),
            &r.s0_t_bits,
        );
        Self::constrain_xor2_bits(
            builder,
            &Self::rotr_bits(&r.e_bits, 6),
            &Self::rotr_bits(&r.e_bits, 11),
            &r.s1_t_bits,
        );
        Self::constrain_xor2_bits(
            builder,
            &Self::rotr_bits(&r.w1_bits, 7),
            &Self::rotr_bits(&r.w1_bits, 18),
            &r.w_s0_t_bits,
        );
        Self::constrain_xor2_bits(
            builder,
            &Self::rotr_bits(&r.w14_bits, 17),
            &Self::rotr_bits(&r.w14_bits, 19),
            &r.w_s1_t_bits,
        );
    }
}

impl<AB: AirBuilder> Air<AB> for BoundSha256Air
where
    AB::F: Send + Sync,
{
    fn eval(&self, builder: &mut AB) {
        let r = Self::extract_row_exprs(builder);
        Self::constrain_all_booleans(builder, &r);
        Self::constrain_bitwise_helpers(builder, &r);

        let a_val = Self::pack_bits::<AB>(&r.a_bits);
        let b_val = Self::pack_bits::<AB>(&r.b_bits);
        let c_val = Self::pack_bits::<AB>(&r.c_bits);
        let e_val = Self::pack_bits::<AB>(&r.e_bits);
        let f_val = Self::pack_bits::<AB>(&r.f_bits);
        let g_val = Self::pack_bits::<AB>(&r.g_bits);
        let w1_val = Self::pack_bits::<AB>(&r.w1_bits);
        let w14_val = Self::pack_bits::<AB>(&r.w14_bits);
        let w_cur_val = Self::pack_bits::<AB>(&r.w_cur_bits);
        let new_a_val = Self::pack_bits::<AB>(&r.new_a_bits);
        let new_e_val = Self::pack_bits::<AB>(&r.new_e_bits);
        let maj_val = Self::pack_bits::<AB>(&r.maj_bits);

        for (idx, packed) in [
            (0usize, a_val),
            (1, b_val),
            (2, c_val),
            (4, e_val),
            (5, f_val),
            (6, g_val),
        ] {
            builder
                .when(r.is_active.clone())
                .assert_eq(r.cur_state[idx].clone(), packed);
        }
        builder
            .when(r.is_msg_sched.clone())
            .assert_eq(r.cur_w_buf[1].clone(), w1_val);
        builder
            .when(r.is_msg_sched.clone())
            .assert_eq(r.cur_w_buf[14].clone(), w14_val);

        builder
            .when(r.is_msg_input.clone())
            .assert_eq(w_cur_val.clone(), r.prep_msg_word.clone());

        let small_s0 =
            Self::xor2_packed::<AB>(&r.w_s0_t_bits, &Self::shr_bits::<AB>(&r.w1_bits, 3));
        let small_s1 =
            Self::xor2_packed::<AB>(&r.w_s1_t_bits, &Self::shr_bits::<AB>(&r.w14_bits, 10));
        let w_carry = r.w_carry_b0.clone() + AB::Expr::TWO * r.w_carry_b1.clone();
        let two_32 = AB::Expr::from_u64(TWO_POW_32);
        builder.when(r.is_msg_sched.clone()).assert_eq(
            r.cur_w_buf[0].clone() + small_s0 + r.cur_w_buf[9].clone() + small_s1,
            w_cur_val.clone() + two_32.clone() * w_carry,
        );

        let big_s0 = Self::xor2_packed::<AB>(&r.s0_t_bits, &Self::rotr_bits(&r.a_bits, 22));
        let big_s1 = Self::xor2_packed::<AB>(&r.s1_t_bits, &Self::rotr_bits(&r.e_bits, 25));
        let ch_val = Self::ch_word::<AB>(&r.e_bits, &r.f_bits, &r.g_bits);
        let carry_a = r.new_a_c0.clone()
            + AB::Expr::TWO * r.new_a_c1.clone()
            + AB::Expr::from_u64(4) * r.new_a_c2.clone();
        let carry_e = r.new_e_c0.clone()
            + AB::Expr::TWO * r.new_e_c1.clone()
            + AB::Expr::from_u64(4) * r.new_e_c2.clone();

        let temp1_sum =
            r.cur_state[7].clone() + big_s1 + ch_val + r.prep_k.clone() + w_cur_val.clone();
        builder.when(r.is_active.clone()).assert_eq(
            temp1_sum.clone() + big_s0 + maj_val,
            new_a_val.clone() + two_32.clone() * carry_a,
        );
        builder.when(r.is_active.clone()).assert_eq(
            r.cur_state[3].clone() + temp1_sum,
            new_e_val.clone() + two_32.clone() * carry_e,
        );

        for i in 0..8 {
            builder
                .when(r.is_first_round.clone())
                .assert_eq(r.cur_state[i].clone(), r.prep_state_words[i].clone());
            builder
                .when(r.is_first_round.clone())
                .assert_eq(r.cur_init[i].clone(), r.prep_state_words[i].clone());
        }

        let expected_next_state = [
            new_a_val,
            r.cur_state[0].clone(),
            r.cur_state[1].clone(),
            r.cur_state[2].clone(),
            new_e_val,
            r.cur_state[4].clone(),
            r.cur_state[5].clone(),
            r.cur_state[6].clone(),
        ];
        for (i, exp_next) in expected_next_state.iter().enumerate() {
            builder
                .when_transition()
                .when(r.is_not_last_round.clone())
                .assert_eq(r.next_state[i].clone(), exp_next.clone());
            builder
                .when_transition()
                .when(r.is_not_last_round.clone())
                .assert_eq(r.next_init[i].clone(), r.cur_init[i].clone());
        }
        for i in 0..15 {
            builder
                .when_transition()
                .when(r.is_not_last_round.clone())
                .assert_eq(r.next_w_buf[i].clone(), r.cur_w_buf[i + 1].clone());
        }
        builder
            .when_transition()
            .when(r.is_not_last_round.clone())
            .assert_eq(r.next_w_buf[15].clone(), w_cur_val);

        for (i, exp_next) in expected_next_state.iter().enumerate() {
            let out_packed = Self::pack_bits::<AB>(&r.out_bits[i]);
            builder
                .when(r.is_last_round.clone())
                .assert_eq(r.out_words[i].clone(), out_packed);
            builder.when(r.is_last_round.clone()).assert_eq(
                r.cur_init[i].clone() + exp_next.clone(),
                r.out_words[i].clone() + two_32.clone() * r.out_carries[i].clone(),
            );
            builder
                .when(r.is_last_round.clone())
                .assert_eq(r.out_words[i].clone(), r.prep_state_words[i].clone());
        }
    }
}

/// Proves a batch of SHA-256 block compressions in a single Plonky3 STARK proof
/// with every `(input_state, block_words, output_state)` bound into the
/// preprocessed commitment.
///
/// Convenience: exposed for STARK aggregation and external consensus header proofs.
///
/// # Errors
///
/// Returns [`Sha256ChipError`] if the batch is empty, exceeds [`MAX_COMPRESSIONS`],
/// or fails proving.
pub fn prove_bound_sha256_compressions(
    inputs: &[([u32; 8], [u32; 16])],
) -> Result<(BoundSha256Proof, Vec<Sha256CompressionClaim>), Sha256ChipError> {
    if inputs.is_empty() {
        return Err(Sha256ChipError::Empty);
    }
    if inputs.len() > MAX_COMPRESSIONS {
        return Err(Sha256ChipError::TooMany(inputs.len()));
    }

    let claims: Vec<Sha256CompressionClaim> = inputs
        .iter()
        .map(|&(input_state, block_words)| Sha256CompressionClaim {
            input_state,
            block_words,
            output_state: sha256_compress(input_state, block_words),
        })
        .collect();

    let trace = build_sha256_trace(&claims);
    let air = BoundSha256Air {
        claims: claims.clone(),
    };
    let proof =
        prove_chip_with_preprocessed(&air, trace, &[]).map_err(Sha256ChipError::Rejected)?;

    Ok((
        BoundSha256Proof {
            num_compressions: claims.len(),
            proof,
        },
        claims,
    ))
}

/// Verifies a [`BoundSha256Proof`] against the exact claimed [`Sha256CompressionClaim`] slice.
///
/// Convenience: exposed for STARK aggregation and external consensus header verifiers.
///
/// # Errors
///
/// Refuses empty batches, shape mismatches, tampered claims, or invalid STARK proofs.
pub fn verify_bound_sha256_compressions(
    claims: &[Sha256CompressionClaim],
    proof: &BoundSha256Proof,
) -> Result<(), Sha256ChipError> {
    if claims.is_empty() {
        return Err(Sha256ChipError::Empty);
    }
    if claims.len() > MAX_COMPRESSIONS {
        return Err(Sha256ChipError::TooMany(claims.len()));
    }
    if proof.num_compressions != claims.len() {
        return Err(Sha256ChipError::ShapeMismatch);
    }
    let expected_rows = (claims.len() * ROWS_PER_COMPRESSION).next_power_of_two();
    let expected_degree_bits = expected_rows.trailing_zeros() as usize;
    let air = BoundSha256Air {
        claims: claims.to_vec(),
    };
    verify_chip_with_preprocessed(&air, &proof.proof, expected_degree_bits, &[])
        .map_err(Sha256ChipError::Rejected)
}

fn bitcoin_header_padded_blocks(header: &[u8; 80]) -> ([u32; 16], [u32; 16]) {
    let mut b0 = [0u32; 16];
    for (i, chunk) in header[..64].chunks_exact(4).enumerate() {
        b0[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    let mut b1 = [0u32; 16];
    for (i, chunk) in header[64..80].chunks_exact(4).enumerate() {
        b1[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    // Byte 80 = 0x80 => word 4 = 0x8000_0000; 80 bytes = 640 bits => word 15 = 640.
    b1[4] = 0x8000_0000;
    b1[15] = 640;
    (b0, b1)
}

fn second_pass_padded_block(first_digest: &[u32; 8]) -> [u32; 16] {
    let mut b2 = [0u32; 16];
    b2[..8].copy_from_slice(first_digest);
    // Byte 32 = 0x80 => word 8 = 0x8000_0000; 32 bytes = 256 bits => word 15 = 256.
    b2[8] = 0x8000_0000;
    b2[15] = 256;
    b2
}

fn words_to_be_bytes(words: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, w) in words.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
    }
    out
}

fn be_bytes_to_words(bytes: &[u8; 32]) -> [u32; 8] {
    let mut words = [0u32; 8];
    for (i, chunk) in bytes.chunks_exact(4).enumerate() {
        words[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    words
}

/// Proves a batch of 80-byte Bitcoin block headers (`SHA256d(header)`) in one
/// Plonky3 STARK proof (`3` bound SHA-256 compressions per header).
///
/// Convenience: exposed for Bitcoin SPV / AuxPoW / NiPoPoW ZK header proofs.
///
/// # Errors
///
/// Returns [`Sha256ChipError`] if `headers` is empty, `headers.len() > MAX_BITCOIN_HEADERS_PER_PROOF`,
/// or STARK proving fails.
pub fn prove_bitcoin_double_sha256_headers(
    headers: &[[u8; 80]],
) -> Result<(BitcoinDoubleSha256Proof, Vec<[u8; 32]>), Sha256ChipError> {
    if headers.is_empty() {
        return Err(Sha256ChipError::Empty);
    }
    if headers.len() > MAX_BITCOIN_HEADERS_PER_PROOF {
        return Err(Sha256ChipError::TooMany(headers.len().saturating_mul(3)));
    }

    let mut inputs = Vec::with_capacity(headers.len() * 3);
    let mut header_midstates = Vec::with_capacity(headers.len());
    let mut first_pass_digests = Vec::with_capacity(headers.len());
    let mut final_digests = Vec::with_capacity(headers.len());

    for hdr in headers {
        let (b0, b1) = bitcoin_header_padded_blocks(hdr);
        let midstate = sha256_compress(SHA256_IV, b0);
        let first_digest = sha256_compress(midstate, b1);
        let b2 = second_pass_padded_block(&first_digest);
        let second_digest = sha256_compress(SHA256_IV, b2);

        inputs.push((SHA256_IV, b0));
        inputs.push((midstate, b1));
        inputs.push((SHA256_IV, b2));

        header_midstates.push(midstate);
        first_pass_digests.push(first_digest);
        final_digests.push(words_to_be_bytes(&second_digest));
    }

    let (compression_proof, _claims) = prove_bound_sha256_compressions(&inputs)?;
    Ok((
        BitcoinDoubleSha256Proof {
            num_headers: headers.len(),
            compression_proof,
            first_pass_digests,
            header_midstates,
        },
        final_digests,
    ))
}

/// Verifies a [`BitcoinDoubleSha256Proof`] against `(headers, digests)` where
/// `digests[i] == SHA256(SHA256(headers[i]))` in raw big-endian SHA-256 byte order.
///
/// The verifier constructs all `3 * N` [`Sha256CompressionClaim`]s directly from
/// `(headers, digests, proof.header_midstates, proof.first_pass_digests)` so that:
/// 1. Compression `3*i + 0` binds `SHA256_IV` + `header[0..64]` -> `midstate_i`.
/// 2. Compression `3*i + 1` binds the exact same `midstate_i` + `padded(header[64..80])` -> `first_i`.
/// 3. Compression `3*i + 2` binds `SHA256_IV` + `padded(first_i)` -> `digests[i]`.
///
/// Because `BoundSha256Air` commits every input word, block word, and output word
/// into the preprocessed trace, no forged `midstate_i` or `first_i` can ever verify.
///
/// Convenience: exposed for Bitcoin SPV / AuxPoW / NiPoPoW ZK header verifiers.
///
/// # Errors
///
/// Refuses empty inputs, length mismatches, forged intermediate midstates,
/// tampered header/digest bytes, or invalid STARK proofs.
pub fn verify_bitcoin_double_sha256_headers(
    headers: &[[u8; 80]],
    digests: &[[u8; 32]],
    proof: &BitcoinDoubleSha256Proof,
) -> Result<(), Sha256ChipError> {
    if headers.is_empty() {
        return Err(Sha256ChipError::Empty);
    }
    if headers.len() > MAX_BITCOIN_HEADERS_PER_PROOF {
        return Err(Sha256ChipError::TooMany(headers.len().saturating_mul(3)));
    }
    if headers.len() != digests.len()
        || proof.num_headers != headers.len()
        || proof.header_midstates.len() != headers.len()
        || proof.first_pass_digests.len() != headers.len()
    {
        return Err(Sha256ChipError::ShapeMismatch);
    }

    let mut claims = Vec::with_capacity(headers.len() * 3);
    for (i, (hdr, digest_bytes)) in headers.iter().zip(digests.iter()).enumerate() {
        let (b0, b1) = bitcoin_header_padded_blocks(hdr);
        let midstate = proof.header_midstates[i];
        let first_digest = proof.first_pass_digests[i];
        let b2 = second_pass_padded_block(&first_digest);
        let second_digest = be_bytes_to_words(digest_bytes);

        claims.push(Sha256CompressionClaim {
            input_state: SHA256_IV,
            block_words: b0,
            output_state: midstate,
        });
        claims.push(Sha256CompressionClaim {
            input_state: midstate,
            block_words: b1,
            output_state: first_digest,
        });
        claims.push(Sha256CompressionClaim {
            input_state: SHA256_IV,
            block_words: b2,
            output_state: second_digest,
        });
    }

    verify_bound_sha256_compressions(&claims, &proof.compression_proof)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bud_stark::{
        setup_preprocessed, verify_algebra, AlgebraStatement, VerificationError,
    };
    use crate::plonky3_prover::{build_config, ChipExtensionField};
    use p3_field::BasedVectorSpace;

    /// Honest proof fixture reusable across verifier OOD / algebraic forgery tests.
    fn honest_single_proof() -> (Sha256CompressionClaim, BoundSha256Proof) {
        let blocks = pad_sha256_blocks(b"budlum-sha256-stark-mutation");
        let blk = blocks[0];
        let (proof, claims) = prove_bound_sha256_compressions(&[(SHA256_IV, blk)])
            .unwrap_or_else(|e| panic!("honest prove failed: {e:?}"));
        (claims[0], proof)
    }

    fn ext_from_base(v: Goldilocks) -> ChipExtensionField {
        ChipExtensionField::from_basis_coefficients_slice(&[v, Goldilocks::ZERO, Goldilocks::ZERO])
            .unwrap_or_else(|| panic!("cubic basis construction failed"))
    }

    /// Mutates out-of-domain opened values, asserts Stage 2 (`verify_algebra`)
    /// fails with `VerificationError::OodEvaluationMismatch`, and returns the
    /// full `verify_bound_sha256_compressions` verdict so each test asserts `is_err()` directly.
    fn run_forged_algebra_and_full_verifier(
        claim: Sha256CompressionClaim,
        honest: &BoundSha256Proof,
        mutate_local_next: impl FnOnce(&mut [ChipExtensionField], &mut [ChipExtensionField]),
    ) -> Result<(), Sha256ChipError> {
        let mut forged = honest.clone();
        {
            let opened = &mut forged.proof.opened_values;
            let next = opened
                .trace_next
                .as_mut()
                .unwrap_or_else(|| panic!("main_next missing"));
            mutate_local_next(&mut opened.trace_local, next);
        }

        let air = BoundSha256Air {
            claims: vec![claim],
        };
        let config = build_config();
        let (_prover_data, vk) = setup_preprocessed(&config, &air, forged.proof.degree_bits)
            .unwrap_or_else(|| panic!("vk setup failed"));
        let stmt = AlgebraStatement {
            commitments: &forged.proof.commitments,
            opened_values: &forged.proof.opened_values,
            degree_bits: forged.proof.degree_bits,
            public_values: &[],
            preprocessed_vk: Some(&vk),
        };
        let alg_err = verify_algebra(&config, &air, &stmt).err();
        assert!(
            matches!(
                alg_err,
                Some(VerificationError::OodEvaluationMismatch { .. })
            ),
            "expected algebraic OodEvaluationMismatch, got {alg_err:?}"
        );

        verify_bound_sha256_compressions(&[claim], &forged)
    }

    #[test]
    fn honest_single_compression_passes_stage2_algebra() {
        let (claim, honest) = honest_single_proof();
        let air = BoundSha256Air {
            claims: vec![claim],
        };
        let config = build_config();
        let (_pd, vk) = setup_preprocessed(&config, &air, honest.proof.degree_bits)
            .unwrap_or_else(|| panic!("vk setup failed"));
        let stmt = AlgebraStatement {
            commitments: &honest.proof.commitments,
            opened_values: &honest.proof.opened_values,
            degree_bits: honest.proof.degree_bits,
            public_values: &[],
            preprocessed_vk: Some(&vk),
        };
        let transcript = verify_algebra(&config, &air, &stmt)
            .unwrap_or_else(|e| panic!("stage2 algebra failed: {e:?}"));
        assert_eq!(transcript.degree_bits, honest.proof.degree_bits);
    }

    #[test]
    fn verifier_rejects_non_boolean_bit_witness_preserving_packed_word() {
        let (claim, honest) = honest_single_proof();
        // Shift `a_bits[0]` by `+2` and `a_bits[1]` by `-1` at `zeta`:
        // `pack_bits(a_bits)` (`b0 + 2*b1 + ...`) stays 100% invariant, proving that
        // `constrain_boolean_bits` (`b*(b-1) == 0`) is strictly enforced by the AIR!
        let res = run_forged_algebra_and_full_verifier(claim, &honest, |local, _next| {
            local[COL_A_BITS] += ext_from_base(Goldilocks::TWO);
            local[COL_A_BITS + 1] -= ext_from_base(Goldilocks::ONE);
        });
        assert!(res.is_err());
    }

    #[test]
    fn verifier_rejects_corrupted_majority_witness_in_air() {
        let (claim, honest) = honest_single_proof();
        let res = run_forged_algebra_and_full_verifier(claim, &honest, |local, _next| {
            local[COL_MAJ_BITS] += ext_from_base(Goldilocks::ONE);
        });
        assert!(res.is_err());
    }

    #[test]
    fn verifier_rejects_corrupted_message_schedule_expansion_in_air() {
        let (claim, honest) = honest_single_proof();
        let res = run_forged_algebra_and_full_verifier(claim, &honest, |local, _next| {
            local[COL_W_CUR_BITS] += ext_from_base(Goldilocks::ONE);
        });
        assert!(res.is_err());
    }

    #[test]
    fn verifier_rejects_mutated_saved_init_state_across_rounds() {
        let (claim, honest) = honest_single_proof();
        // Perturb `next[COL_INIT]` relative to `local[COL_INIT]`: violates the
        // `is_not_last_round` transition invariant `next_init == cur_init`.
        let res = run_forged_algebra_and_full_verifier(claim, &honest, |_local, next| {
            next[COL_INIT] += ext_from_base(Goldilocks::ONE);
        });
        assert!(res.is_err());
    }

    #[test]
    fn verifier_rejects_overflowed_unreduced_output_word_on_final_round() {
        let (claim, honest) = honest_single_proof();
        // Balance `init + next == out_word + 2^32 * carry` by adding `+2^32` to
        // `out_word` and `-1` to `out_carry`: without `out_bits` + `prep_state_words`
        // binding, the feed-forward sum alone would hold!
        let res = run_forged_algebra_and_full_verifier(claim, &honest, |local, _next| {
            local[COL_OUT_WORDS] += ext_from_base(Goldilocks::from_u64(TWO_POW_32));
            local[COL_OUT_CARRIES] -= ext_from_base(Goldilocks::ONE);
        });
        assert!(res.is_err());
    }

    #[test]
    fn batch_bounds_reject_empty_and_oversized_inputs() {
        let empty_res = prove_bound_sha256_compressions(&[]);
        assert!(empty_res.is_err());
        assert_eq!(empty_res.err(), Some(Sha256ChipError::Empty));
        let dummy = vec![(SHA256_IV, [0u32; 16]); MAX_COMPRESSIONS + 1];
        let oversized_res = prove_bound_sha256_compressions(&dummy);
        assert!(oversized_res.is_err());
        assert_eq!(
            oversized_res.err(),
            Some(Sha256ChipError::TooMany(MAX_COMPRESSIONS + 1))
        );
        let too_many_headers = vec![[0u8; 80]; MAX_BITCOIN_HEADERS_PER_PROOF + 1];
        let hdr_res = prove_bitcoin_double_sha256_headers(&too_many_headers);
        assert!(hdr_res.is_err());
        assert_eq!(
            hdr_res.err(),
            Some(Sha256ChipError::TooMany(
                (MAX_BITCOIN_HEADERS_PER_PROOF + 1) * 3
            ))
        );
    }

    /// What may change: the schedule word that leaves the window before any
    /// round reads it, the schedule carry of a round that takes its word from
    /// the message, the output columns of a round that is not the last, and
    /// nothing else of an active row.
    #[test]
    fn no_other_cell_of_a_bound_compression_is_the_provers_to_choose() {
        let blocks = pad_sha256_blocks(&[0xA7; 80]);
        let middle = sha256_compress(SHA256_IV, blocks[0]);
        let claims = vec![
            Sha256CompressionClaim {
                input_state: SHA256_IV,
                block_words: blocks[0],
                output_state: middle,
            },
            Sha256CompressionClaim {
                input_state: middle,
                block_words: blocks[1],
                output_state: sha256_compress(middle, blocks[1]),
            },
        ];
        let trace = build_sha256_trace(&claims);
        let air = BoundSha256Air { claims };
        let rows = [0, 1, 15, 16, 17, 40, 62, 63, 64, 65, 79, 80, 126, 127];
        let free = crate::free_cells::free_cells_of(&air, &trace, &[], rows, None);
        for (row, column) in free {
            let round = row % ROWS_PER_COMPRESSION;
            let may_be_free = match column {
                COL_W_BUF => round == 0,
                COL_W_CARRY_B0 | COL_W_CARRY_B1 => round < 16,
                c => c >= COL_OUT_WORDS && round != ROWS_PER_COMPRESSION - 1,
            };
            assert!(may_be_free, "row {row} column {column}");
        }
    }
}
