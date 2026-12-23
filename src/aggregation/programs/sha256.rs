//! SHA-256 for the machine: the compression function as a subroutine.
//!
//! The machine has field arithmetic and a 64-bit `And`, no xor and no
//! shift, so both are built from what it has:
//!
//! * `a ^ b = a + b - 2 (a & b)`, exact in the field for operands below
//!   `2^63`;
//! * the rotation of a 32-bit `x` by `r` is the xor of the two halves of the
//!   63-bit integer `x * 2^(32 - r)`, and a shift is its upper half alone.
//!   The xor of several rotations of one word is taken before the halves
//!   are folded, so it folds once.
//!
//! WIRING: used by the program of [`crate::aggregation::pow_chain`].

use super::asm::{Asm, Label, Reg, R};

/// Words of the message block.
pub const BLOCK_WORDS: u64 = 16;
/// Words of the state.
pub const STATE_WORDS: u64 = 8;

/// The initial state of SHA-256.
const INITIAL_STATE: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// The round constants of SHA-256.
const ROUND_CONSTANTS: [u32; 64] = [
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

/// The low 32 bits.
const MASK: Reg = R[9];
/// The inverse of `2^32` in the field.
const INV_32: Reg = R[10];
/// Rotation factors `2^(32 - r)` of the running loop.
const ROT: [Reg; 6] = [R[11], R[12], R[13], R[14], R[15], R[16]];
/// Byte offset of the running loop.
const POINTER: Reg = R[17];
/// Where the running loop stops.
const END: Reg = R[18];
/// Working registers.
const T: [Reg; 9] = [
    R[19], R[20], R[21], R[22], R[23], R[24], R[25], R[26], R[27],
];

/// `2^-32` in the field.
const INVERSE_OF_2_32: u64 = 0xFFFF_FFFE_0000_0002;

/// Rounds one pass of the loop does. The eight state words change places
/// once a round, so after eight they are back in their registers.
const UNROLLED: u64 = 8;

/// The compression function and its memory.
#[derive(Debug, Clone, Copy)]
pub struct Sha256 {
    constants: u64,
    schedule: u64,
    state: u64,
    compress: Label,
}

/// `out = a ^ b`; `scratch` is clobbered and `out` may be `a`.
fn xor(asm: &mut Asm, out: Reg, a: Reg, b: Reg, scratch: Reg) {
    asm.and(scratch, a, b);
    asm.add(out, a, b);
    asm.sub(out, out, scratch);
    asm.sub(out, out, scratch);
}

/// `out = value >> 32`, given `low = value & MASK`; `out` may be `value`.
fn upper_half(asm: &mut Asm, out: Reg, value: Reg, low: Reg) {
    asm.sub(out, value, low);
    asm.mul(out, out, INV_32);
}

/// `out` is the xor of the rotations of `x` by the three factors.
fn three_rotations(asm: &mut Asm, out: Reg, x: Reg, factors: [Reg; 3]) {
    let [f0, f1, f2] = factors;
    let [t0, t1, t2, t3] = [T[0], T[1], T[2], T[3]];
    asm.mul(t0, x, f0);
    asm.mul(t1, x, f1);
    xor(asm, t0, t0, t1, t3);
    asm.mul(t1, x, f2);
    xor(asm, t0, t0, t1, t3);
    asm.and(t2, t0, MASK);
    upper_half(asm, t0, t0, t2);
    xor(asm, out, t0, t2, t3);
}

/// `out` is the xor of two rotations of `x` and one shift.
fn two_rotations_and_a_shift(asm: &mut Asm, out: Reg, x: Reg, factors: [Reg; 3]) {
    let [rotate0, rotate1, shift] = factors;
    let [t0, t1, t2, t3] = [T[0], T[1], T[2], T[3]];
    asm.mul(t0, x, rotate0);
    asm.mul(t1, x, rotate1);
    xor(asm, t0, t0, t1, t3);
    asm.and(t2, t0, MASK);
    // The low half of the shifted word falls off.
    asm.mul(t1, x, shift);
    xor(asm, t0, t0, t1, t3);
    asm.and(t1, t0, MASK);
    upper_half(asm, t0, t0, t1);
    xor(asm, out, t0, t2, t3);
}

impl Sha256 {
    /// Reserve the memory of the function.
    pub fn new(asm: &mut Asm) -> Self {
        Self {
            constants: asm.alloc(ROUND_CONSTANTS.len() as u64),
            schedule: asm.alloc(ROUND_CONSTANTS.len() as u64),
            state: asm.alloc(STATE_WORDS),
            compress: asm.label(),
        }
    }

    /// First cell of the block the next compression reads. It is clobbered
    /// from its seventeenth word on only.
    #[must_use]
    pub const fn block(&self) -> u64 {
        self.schedule
    }

    /// First cell of the state.
    #[must_use]
    pub const fn state(&self) -> u64 {
        self.state
    }

    /// Write the round constants. Once per program, before any compression.
    pub fn emit_init(&self, asm: &mut Asm) {
        for (cell, constant) in (self.constants..).zip(ROUND_CONSTANTS) {
            asm.li(T[0], u64::from(constant));
            asm.store_abs(cell, T[0]);
        }
    }

    /// Set the state to the initial one.
    pub fn emit_start(&self, asm: &mut Asm) {
        for (cell, word) in (self.state..).zip(INITIAL_STATE) {
            asm.li(T[0], u64::from(word));
            asm.store_abs(cell, T[0]);
        }
    }

    /// Absorb the block. Every register from 1 to 27 is clobbered.
    pub fn compress(&self, asm: &mut Asm) {
        asm.call(self.compress);
    }

    /// Fill the block from word `from` on with the padding of a message of
    /// `message_words` words that ends at word `from`.
    pub fn emit_padding(&self, asm: &mut Asm, from: u64, message_words: u64) {
        asm.li(T[0], 0x8000_0000);
        asm.store_abs(self.schedule + from, T[0]);
        asm.li(T[0], 0);
        for word in from + 1..BLOCK_WORDS - 1 {
            asm.store_abs(self.schedule + word, T[0]);
        }
        asm.li(T[0], message_words * 32);
        asm.store_abs(self.schedule + BLOCK_WORDS - 1, T[0]);
    }

    /// The body of the subroutine. Once per program, after its last `Halt`.
    pub fn emit_subroutines(&self, asm: &mut Asm) {
        asm.region("sha256_compress");
        asm.bind(self.compress);
        asm.li(MASK, 0xFFFF_FFFF);
        asm.li(INV_32, INVERSE_OF_2_32);
        self.emit_schedule(asm);
        self.emit_rounds(asm);
        asm.ret();
    }

    fn emit_schedule(&self, asm: &mut Asm) {
        for (factor, bits) in ROT.into_iter().zip([7u32, 18, 3, 17, 19, 10]) {
            asm.li(factor, 1 << (32 - bits));
        }
        let [older, x, s0, s1] = [T[4], T[5], T[6], T[7]];
        asm.li(POINTER, 0);
        asm.li(
            END,
            Asm::address(ROUND_CONSTANTS.len() as u64 - BLOCK_WORDS),
        );
        let next = asm.here();
        asm.load(x, POINTER, self.schedule + 1);
        two_rotations_and_a_shift(asm, s0, x, [ROT[0], ROT[1], ROT[2]]);
        asm.load(x, POINTER, self.schedule + 14);
        two_rotations_and_a_shift(asm, s1, x, [ROT[3], ROT[4], ROT[5]]);
        asm.add(s0, s0, s1);
        asm.load(older, POINTER, self.schedule);
        asm.add(s0, s0, older);
        asm.load(older, POINTER, self.schedule + 9);
        asm.add(s0, s0, older);
        asm.and(s0, s0, MASK);
        asm.store(POINTER, self.schedule + BLOCK_WORDS, s0);
        asm.li(older, Asm::address(1));
        asm.add(POINTER, POINTER, older);
        asm.neq(older, POINTER, END);
        asm.jnz(older, next);
    }

    fn emit_rounds(&self, asm: &mut Asm) {
        for (factor, bits) in ROT.into_iter().zip([6u32, 11, 25, 2, 13, 22]) {
            asm.li(factor, 1 << (32 - bits));
        }
        let mut words: [Reg; 8] = [R[1], R[2], R[3], R[4], R[5], R[6], R[7], R[8]];
        for (cell, word) in (self.state..).zip(words) {
            asm.load_abs(word, cell);
        }
        let [t, u, sum, majority] = [T[4], T[5], T[6], T[7]];
        asm.li(POINTER, 0);
        asm.li(END, Asm::address(ROUND_CONSTANTS.len() as u64));
        let next = asm.here();
        for round in 0..UNROLLED {
            let [a, b, c, d, e, f, g, h] = words;
            // t = h + Sigma1(e) + ch(e, f, g) + k + w
            three_rotations(asm, t, e, [ROT[0], ROT[1], ROT[2]]);
            asm.add(t, t, h);
            asm.and(u, e, f);
            asm.add(t, t, u);
            asm.and(u, e, g);
            asm.sub(u, g, u);
            asm.add(t, t, u);
            asm.load(u, POINTER, self.constants + round);
            asm.add(t, t, u);
            asm.load(u, POINTER, self.schedule + round);
            asm.add(t, t, u);
            // d becomes e and h becomes a.
            three_rotations(asm, sum, a, [ROT[3], ROT[4], ROT[5]]);
            asm.add(d, d, t);
            asm.and(d, d, MASK);
            asm.and(majority, a, b);
            asm.add(u, a, b);
            asm.sub(u, u, majority);
            asm.sub(u, u, majority);
            asm.and(u, u, c);
            asm.add(majority, majority, u);
            asm.add(h, t, sum);
            asm.add(h, h, majority);
            asm.and(h, h, MASK);
            words = [h, a, b, c, d, e, f, g];
        }
        asm.li(t, Asm::address(UNROLLED));
        asm.add(POINTER, POINTER, t);
        asm.neq(t, POINTER, END);
        asm.jnz(t, next);
        for (cell, word) in (self.state..).zip(words) {
            asm.load_abs(t, cell);
            asm.add(t, t, word);
            asm.and(t, t, MASK);
            asm.store_abs(cell, t);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::prog_claim::write_cell;
    use super::*;
    use sha2::Digest;

    #[test]
    fn the_field_constant_is_the_inverse() {
        let product = u128::from(INVERSE_OF_2_32) << 32;
        assert_eq!(product % 0xFFFF_FFFF_0000_0001, 1);
    }

    #[test]
    fn the_program_agrees_with_the_native_hash() {
        // 40 bytes of message: one block, with padding inside it.
        let mut asm = Asm::new();
        let sha = Sha256::new(&mut asm);
        let message = asm.alloc(10);
        sha.emit_init(&mut asm);
        sha.emit_start(&mut asm);
        for word in 0..10 {
            asm.load_abs(R[1], message + word);
            asm.store_abs(sha.block() + word, R[1]);
        }
        sha.emit_padding(&mut asm, 10, 10);
        sha.compress(&mut asm);
        asm.halt();
        sha.emit_subroutines(&mut asm);
        let program = asm.finish().expect("assembles");

        for seed in [0u8, 1, 0x7F, 0xFF] {
            let bytes: Vec<u8> = (0..40u8).map(|i| i.wrapping_mul(29) ^ seed).collect();
            let mut vm = bud_vm::Vm::new(1 << 16);
            for (cell, word) in (message..).zip(bytes.as_chunks::<4>().0) {
                write_cell(&mut vm, cell, u64::from(u32::from_be_bytes(*word)));
            }
            vm.run(&program.code).expect("halts");
            let got: Vec<u8> = (sha.state()..sha.state() + STATE_WORDS)
                .flat_map(|cell| {
                    let at = usize::try_from(cell).unwrap() * 8;
                    let word = u64::from_le_bytes(vm.memory[at..at + 8].try_into().unwrap());
                    u32::try_from(word).expect("32 bits").to_be_bytes()
                })
                .collect();
            assert_eq!(got, sha2::Sha256::digest(&bytes).to_vec(), "seed {seed}");
        }
    }
}
