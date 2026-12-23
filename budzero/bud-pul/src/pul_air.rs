//! The statement-bound sponge of a stamp batch.
//!
//! A stamp claims, for a batch of transactions, that each `(txid,
//! from_address, suite_id)` carries a valid signature of its suite. This
//! module proves one half of that claim and binds it to the statements:
//!
//! * [`PulStatement`] and [`encode_batch`]: the canonical length-prefixed
//!   batch encoding;
//! * [`absorb_states`]: the FIPS-202 `Keccak-f[1600]` absorptions of the
//!   sponge over the encoded batch (rate 136 bytes, `pad10*1` with domain byte
//!   `0x01`);
//! * [`StampSpongeAir`]: the Keccak AIR with every permutation's input and output
//!   state in preprocessed columns the verifier rebuilds from the statements,
//!   and the statement count, block count and squeezed 256-bit digest as public
//!   values constrained against the trace;
//! * [`prove_batch`] / [`verify_batch`]: a proof made for one statement list is
//!   refused beside any other list, reordered, truncated or mutated.
//!
//! What this does not prove: the signature verification of each statement is
//! not part of the trace. A verified batch says "this proof is the sponge of
//! exactly these statements", never "these signatures are valid", and no
//! caller may read it as the latter until that verification is in the trace.
//! WIRING: library - the AIR-shape helpers here are the proof-side surface the chip benches and tests drive; no node path calls them.

use crate::keccak_chip::{
    keccak_f_trace, output_state, KeccakChipError, MAX_PERMUTATIONS, ROWS_PER_PERMUTATION,
};
use bud_proof::chips::p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use bud_proof::plonky3_prover::{
    prove_chip_with_preprocessed, verify_chip_with_preprocessed, ChipProof,
};
use bud_proof::recursion::{
    open_commitment, prove_open_child, Child, ChildShape, ChildStatement, RecursionError,
};
use p3_field::PrimeCharacteristicRing;
use p3_goldilocks::Goldilocks;
use p3_keccak_air::{KeccakAir, NUM_KECCAK_COLS, NUM_ROUNDS, U64_LIMBS};
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;

/// The Keccak-256 rate in bytes.
/// exposed for: the proof/VM crate's test-and-tooling surface - production readers land with the prover wiring.
pub const RATE_BYTES: usize = 136;

/// The bytes one encoded statement takes.
const ENCODED_STATEMENT_BYTES: usize = 3 * 8 + 32 + 32 + 2;

/// The most statements whose sponge still fits the chip's permutation cap:
/// the count word, every statement and at least one padding byte.
const MAX_BATCH_STATEMENTS: usize =
    (MAX_PERMUTATIONS * RATE_BYTES - (8 + 1)) / ENCODED_STATEMENT_BYTES;

/// Packed 32-bit half-lanes per 25-lane Keccak state (`25 * 2 = 50`).
const BOUND_STATE_WORDS: usize = 50;

/// Preprocessed column marking active permutation rows (`0 .. 24 * K`).
const COL_PREP_IS_ACTIVE: usize = BOUND_STATE_WORDS;

/// Preprocessed column marking the single final squeeze row (`24 * (K - 1) + 23`).
const COL_PREP_IS_FINAL_SQUEEZE: usize = BOUND_STATE_WORDS + 1;

/// Total width of [`StampSpongeAir`]'s preprocessed trace.
const SPONGE_PREPROCESSED_WIDTH: usize = BOUND_STATE_WORDS + 2;

/// First-round step-flag column index in `KeccakCols`.
const COL_STEP_FLAG_FIRST: usize = 0;

/// Final-round step-flag column index in `KeccakCols`.
const COL_STEP_FLAG_FINAL: usize = NUM_ROUNDS - 1;

/// Public-value count for [`prove_batch`] / [`verify_batch`].
///
/// Layout:
/// - `[0..2]`:   `statement_count` (`lo`, `hi` `u32` halves)
/// - `[2]`:      `block_count` (`K`)
/// - `[3]`:      `mode_tag` (`BATCH_MODE_TAG`)
/// - `[4..12]`:  8 `u32` little-endian words of `Keccak256(encode_batch(statements))`
const BATCH_PUBLIC_VALUES: usize = 12;

const BATCH_MODE_TAG: u64 = 1;

mod air_cols {
    use super::*;

    const PREIMAGE: usize = NUM_ROUNDS + 1;
    const A_PRIME_PRIME: usize =
        PREIMAGE + 25 * U64_LIMBS + 25 * U64_LIMBS + 5 * 64 + 5 * 64 + 5 * 5 * 64;
    const A_PRIME_PRIME_PRIME_0_0: usize = A_PRIME_PRIME + 25 * U64_LIMBS + 64;

    const _: () = assert!(
        NUM_KECCAK_COLS == A_PRIME_PRIME_PRIME_0_0 + U64_LIMBS,
        "p3-keccak-air KeccakCols layout changed"
    );

    pub fn preimage(y: usize, x: usize, limb: usize) -> usize {
        PREIMAGE + (y * 5 + x) * U64_LIMBS + limb
    }

    pub fn output(y: usize, x: usize, limb: usize) -> usize {
        if y == 0 && x == 0 {
            A_PRIME_PRIME_PRIME_0_0 + limb
        } else {
            A_PRIME_PRIME + (y * 5 + x) * U64_LIMBS + limb
        }
    }
}

/// One proven transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
/// exposed for: the proof/VM crate's test-and-tooling surface - production readers land with the prover wiring.
pub struct PulStatement {
    pub txid: [u8; 32],
    pub from_address: [u8; 32],
    pub suite_id: u16,
}

impl PulStatement {
    /// The canonical encoding: each field preceded by its little-endian u64
    /// length.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ENCODED_STATEMENT_BYTES);
        for field in [
            &self.txid[..],
            &self.from_address[..],
            &self.suite_id.to_be_bytes()[..],
        ] {
            out.extend_from_slice(&(field.len() as u64).to_le_bytes());
            out.extend_from_slice(field);
        }
        out
    }

    fn is_non_zero(&self) -> bool {
        self.txid != [0u8; 32] && self.from_address != [0u8; 32]
    }
}

/// A batch must hold at least one statement, no more than the chip can absorb,
/// and no statement with an all-zero txid or sender.
fn check_batch_bounds(statements: &[PulStatement]) -> Result<(), KeccakChipError> {
    if statements.is_empty() {
        return Err(KeccakChipError::Empty);
    }
    if statements.len() > MAX_BATCH_STATEMENTS {
        return Err(KeccakChipError::TooMany(statements.len()));
    }
    if !statements.iter().all(PulStatement::is_non_zero) {
        return Err(KeccakChipError::Rejected(
            "stamp statement txid and sender address must be non-zero".into(),
        ));
    }
    Ok(())
}

/// The encoded batch: the statement count, then every statement.
#[must_use]
/// exposed for: the proof/VM crate's test-and-tooling surface - production readers land with the prover wiring.
pub fn encode_batch(statements: &[PulStatement]) -> Vec<u8> {
    let mut out = (statements.len() as u64).to_le_bytes().to_vec();
    for statement in statements {
        out.extend_from_slice(&statement.encode());
    }
    out
}

/// The Keccak-f input state of every absorption of the sponge over `bytes`.
#[must_use]
/// exposed for: the proof/VM crate's test-and-tooling surface - production readers land with the prover wiring.
pub fn absorb_states(bytes: &[u8]) -> Vec<[u64; 25]> {
    let mut padded = bytes.to_vec();
    padded.push(0x01);
    while !padded.len().is_multiple_of(RATE_BYTES) {
        padded.push(0);
    }
    if let Some(last) = padded.last_mut() {
        *last |= 0x80;
    }
    let mut state = [0u64; 25];
    let mut inputs = Vec::with_capacity(padded.len() / RATE_BYTES);
    for block in padded.chunks(RATE_BYTES) {
        for (i, lane) in block.chunks(8).enumerate() {
            let mut word = [0u8; 8];
            word.copy_from_slice(lane);
            if let Some(slot) = state.get_mut(i) {
                *slot ^= u64::from_le_bytes(word);
            }
        }
        inputs.push(state);
        let mut next = state;
        keccak_f(&mut next);
        state = next;
    }
    inputs
}

/// Keccak-f[1600], the reference permutation (FIPS 202).
fn keccak_f(a: &mut [u64; 25]) {
    const RC: [u64; 24] = [
        0x0000_0000_0000_0001,
        0x0000_0000_0000_8082,
        0x8000_0000_0000_808A,
        0x8000_0000_8000_8000,
        0x0000_0000_0000_808B,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8009,
        0x0000_0000_0000_008A,
        0x0000_0000_0000_0088,
        0x0000_0000_8000_8009,
        0x0000_0000_8000_000A,
        0x0000_0000_8000_808B,
        0x8000_0000_0000_008B,
        0x8000_0000_0000_8089,
        0x8000_0000_0000_8003,
        0x8000_0000_0000_8002,
        0x8000_0000_0000_0080,
        0x0000_0000_0000_800A,
        0x8000_0000_8000_000A,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8080,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8008,
    ];
    const ROT: [u32; 25] = [
        0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56,
        14,
    ];
    for rc in RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = a[x + 5 * y].rotate_left(ROT[x + 5 * y]);
            }
        }
        for x in 0..5 {
            for y in 0..5 {
                a[x + 5 * y] = b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
            }
        }
        a[0] ^= rc;
    }
}

/// The statement-bound Keccak sponge AIR behind [`prove_batch`].
#[derive(Clone, Debug)]
struct StampSpongeAir {
    inputs: Vec<[u64; 25]>,
    outputs: Vec<[u64; 25]>,
    num_public_values: usize,
}

impl StampSpongeAir {
    fn new(inputs: Vec<[u64; 25]>, outputs: Vec<[u64; 25]>) -> Result<Self, KeccakChipError> {
        if inputs.is_empty() {
            return Err(KeccakChipError::Empty);
        }
        if inputs.len() > MAX_PERMUTATIONS {
            return Err(KeccakChipError::TooMany(inputs.len()));
        }
        if inputs.len() != outputs.len() {
            return Err(KeccakChipError::Rejected(String::from(
                "input/output permutation count mismatch",
            )));
        }
        Ok(Self {
            inputs,
            outputs,
            num_public_values: BATCH_PUBLIC_VALUES,
        })
    }

    fn write_packed_state<F: PrimeCharacteristicRing>(row: &mut [F], state: &[u64; 25]) {
        for (lane, &word) in state.iter().enumerate() {
            let lo = word & 0xFFFF_FFFF;
            let hi = word >> 32;
            let base = 2 * lane;
            if let Some(slot_lo) = row.get_mut(base) {
                *slot_lo = F::from_u64(lo);
            }
            if let Some(slot_hi) = row.get_mut(base + 1) {
                *slot_hi = F::from_u64(hi);
            }
        }
    }
}

impl<F: PrimeCharacteristicRing + Clone + Send + Sync> BaseAir<F> for StampSpongeAir {
    fn width(&self) -> usize {
        NUM_KECCAK_COLS
    }

    fn num_public_values(&self) -> usize {
        self.num_public_values
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        if self.inputs.is_empty() || self.inputs.len() != self.outputs.len() {
            return None;
        }
        let num_rows = (self.inputs.len() * ROWS_PER_PERMUTATION).next_power_of_two();
        let mut values = vec![F::ZERO; num_rows * SPONGE_PREPROCESSED_WIDTH];
        let last_perm = self.inputs.len().saturating_sub(1);

        for (i, (input, output)) in self.inputs.iter().zip(self.outputs.iter()).enumerate() {
            let base_row = i * ROWS_PER_PERMUTATION;
            for r in 0..ROWS_PER_PERMUTATION {
                let row_offset = (base_row + r) * SPONGE_PREPROCESSED_WIDTH;
                if let Some(active) = values.get_mut(row_offset + COL_PREP_IS_ACTIVE) {
                    *active = F::ONE;
                }
            }
            let first_offset = base_row * SPONGE_PREPROCESSED_WIDTH;
            if let Some(slice) = values.get_mut(first_offset..first_offset + BOUND_STATE_WORDS) {
                Self::write_packed_state(slice, input);
            }
            let final_row = base_row + (ROWS_PER_PERMUTATION - 1);
            let final_offset = final_row * SPONGE_PREPROCESSED_WIDTH;
            if let Some(slice) = values.get_mut(final_offset..final_offset + BOUND_STATE_WORDS) {
                Self::write_packed_state(slice, output);
            }
            if i == last_perm {
                if let Some(squeeze_flag) = values.get_mut(final_offset + COL_PREP_IS_FINAL_SQUEEZE)
                {
                    *squeeze_flag = F::ONE;
                }
            }
        }
        Some(RowMajorMatrix::new(values, SPONGE_PREPROCESSED_WIDTH))
    }
}

impl<AB: AirBuilder> Air<AB> for StampSpongeAir
where
    AB::F: Send + Sync,
{
    fn eval(&self, builder: &mut AB) {
        KeccakAir {}.eval(builder);

        let shift = AB::Expr::from_u64(1u64 << 16);
        let pv: Vec<AB::Expr> = builder
            .public_values()
            .iter()
            .cloned()
            .map(Into::into)
            .collect();
        if pv.len() < self.num_public_values {
            return;
        }

        let (is_active, is_final_squeeze, first_step, final_step, prep_words, in_limbs, out_limbs) = {
            let main = builder.main();
            let local = main.current_slice();
            let pre = builder.preprocessed();
            let pre_cur = pre.current_slice();
            if local.len() < NUM_KECCAK_COLS || pre_cur.len() < SPONGE_PREPROCESSED_WIDTH {
                return;
            }

            let is_active: AB::Expr = pre_cur
                .get(COL_PREP_IS_ACTIVE)
                .cloned()
                .map_or(AB::Expr::ZERO, Into::into);
            let is_final_squeeze: AB::Expr = pre_cur
                .get(COL_PREP_IS_FINAL_SQUEEZE)
                .cloned()
                .map_or(AB::Expr::ZERO, Into::into);
            let first_step: AB::Expr = local
                .get(COL_STEP_FLAG_FIRST)
                .cloned()
                .map_or(AB::Expr::ZERO, Into::into);
            let final_step: AB::Expr = local
                .get(COL_STEP_FLAG_FINAL)
                .cloned()
                .map_or(AB::Expr::ZERO, Into::into);
            let prep_words: [AB::Expr; BOUND_STATE_WORDS] = core::array::from_fn(|i| {
                pre_cur.get(i).cloned().map_or(AB::Expr::ZERO, Into::into)
            });
            let in_limbs: [[AB::Expr; 4]; 25] = core::array::from_fn(|lane| {
                let y = lane / 5;
                let x = lane % 5;
                core::array::from_fn(|limb| {
                    local
                        .get(air_cols::preimage(y, x, limb))
                        .cloned()
                        .map_or(AB::Expr::ZERO, Into::into)
                })
            });
            let out_limbs: [[AB::Expr; 4]; 25] = core::array::from_fn(|lane| {
                let y = lane / 5;
                let x = lane % 5;
                core::array::from_fn(|limb| {
                    local
                        .get(air_cols::output(y, x, limb))
                        .cloned()
                        .map_or(AB::Expr::ZERO, Into::into)
                })
            });
            (
                is_active,
                is_final_squeeze,
                first_step,
                final_step,
                prep_words,
                in_limbs,
                out_limbs,
            )
        };

        let bind_input = is_active.clone() * first_step;
        let bind_output = is_active * final_step;

        let mut in_lo_words: [AB::Expr; 25] = core::array::from_fn(|_| AB::Expr::ZERO);
        let mut in_hi_words: [AB::Expr; 25] = core::array::from_fn(|_| AB::Expr::ZERO);
        let mut out_lo_words: [AB::Expr; 4] = core::array::from_fn(|_| AB::Expr::ZERO);
        let mut out_hi_words: [AB::Expr; 4] = core::array::from_fn(|_| AB::Expr::ZERO);

        for lane in 0..25 {
            let base = 2 * lane;
            let in_lo = in_limbs[lane][0].clone() + shift.clone() * in_limbs[lane][1].clone();
            let in_hi = in_limbs[lane][2].clone() + shift.clone() * in_limbs[lane][3].clone();
            let out_lo = out_limbs[lane][0].clone() + shift.clone() * out_limbs[lane][1].clone();
            let out_hi = out_limbs[lane][2].clone() + shift.clone() * out_limbs[lane][3].clone();

            builder
                .when(bind_input.clone())
                .assert_eq(in_lo.clone(), prep_words[base].clone());
            builder
                .when(bind_input.clone())
                .assert_eq(in_hi.clone(), prep_words[base + 1].clone());
            builder
                .when(bind_output.clone())
                .assert_eq(out_lo.clone(), prep_words[base].clone());
            builder
                .when(bind_output.clone())
                .assert_eq(out_hi.clone(), prep_words[base + 1].clone());

            in_lo_words[lane] = in_lo;
            in_hi_words[lane] = in_hi;
            if lane < 4 {
                out_lo_words[lane] = out_lo;
                out_hi_words[lane] = out_hi;
            }
        }

        // Public-value binding on the final squeeze row: all 256 bits of the
        // Keccak-256 digest (lanes 0..4) must equal `pv[4..12]`.
        for lane in 0..4 {
            if let (Some(pv_lo), Some(pv_hi)) = (pv.get(4 + 2 * lane), pv.get(5 + 2 * lane)) {
                builder
                    .when(is_final_squeeze.clone())
                    .assert_eq(out_lo_words[lane].clone(), pv_lo.clone());
                builder
                    .when(is_final_squeeze.clone())
                    .assert_eq(out_hi_words[lane].clone(), pv_hi.clone());
            }
        }

        // First-row public-value binding directly against block 0's preimage wires.
        let mut first_row = builder.when_first_row();
        if let Some(pv_blocks) = pv.get(2) {
            first_row.assert_eq(
                pv_blocks.clone(),
                AB::Expr::from_u64(self.inputs.len() as u64),
            );
        }
        if let Some(pv_mode) = pv.get(3) {
            first_row.assert_eq(pv_mode.clone(), AB::Expr::from_u64(BATCH_MODE_TAG));
        }
        // Lane 0 of `encode_batch`: `statement_count` (`u64` LE) == `pv[0..2]`.
        if let (Some(cnt_lo), Some(cnt_hi)) = (pv.first(), pv.get(1)) {
            first_row.assert_eq(in_lo_words[0].clone(), cnt_lo.clone());
            first_row.assert_eq(in_hi_words[0].clone(), cnt_hi.clone());
        }
    }
}

fn push_u64_halves(pv: &mut Vec<Goldilocks>, value: u64) {
    pv.push(Goldilocks::new(value & 0xFFFF_FFFF));
    pv.push(Goldilocks::new(value >> 32));
}

fn push_bytes32_u32_words(pv: &mut Vec<Goldilocks>, bytes: &[u8; 32]) {
    for chunk in bytes.chunks_exact(4) {
        let mut arr = [0u8; 4];
        arr.copy_from_slice(chunk);
        pv.push(Goldilocks::new(u64::from(u32::from_le_bytes(arr))));
    }
}

fn squeeze_digest_from_state(final_state: &[u64; 25]) -> [u8; 32] {
    let mut digest = [0u8; 32];
    for (lane, &word) in final_state.iter().take(4).enumerate() {
        if let Some(dst) = digest.get_mut(lane * 8..(lane + 1) * 8) {
            dst.copy_from_slice(&word.to_le_bytes());
        }
    }
    digest
}

fn compute_sponge_outputs(inputs: &[[u64; 25]]) -> Vec<[u64; 25]> {
    inputs
        .iter()
        .copied()
        .map(|mut s| {
            keccak_f(&mut s);
            s
        })
        .collect()
}

fn build_batch_public_values(
    statement_count: usize,
    block_count: usize,
    digest: &[u8; 32],
) -> Vec<Goldilocks> {
    let mut pv = Vec::with_capacity(BATCH_PUBLIC_VALUES);
    push_u64_halves(&mut pv, statement_count as u64);
    pv.push(Goldilocks::new(block_count as u64));
    pv.push(Goldilocks::new(BATCH_MODE_TAG));
    push_bytes32_u32_words(&mut pv, digest);
    pv
}

/// A batch proof: the statements and the chip proof over their sponge.
#[derive(Clone)]
/// exposed for: the proof/VM crate's test-and-tooling surface - production readers land with the prover wiring.
pub struct PulBatchProof {
    pub statements: Vec<PulStatement>,
    pub keccak: ChipProof,
}

/// Prove the sponge of a batch with the statement-bound Keccak AIR.
///
/// # Errors
///
/// An empty batch, an oversized batch, or a chip refusal.
/// exposed for: the proof/VM crate's test-and-tooling surface - production readers land with the prover wiring.
pub fn prove_batch(statements: Vec<PulStatement>) -> Result<PulBatchProof, KeccakChipError> {
    let (air, trace, pv) = batch_instance(&statements)?;
    let keccak =
        prove_chip_with_preprocessed(&air, trace, &pv).map_err(KeccakChipError::Rejected)?;
    Ok(PulBatchProof { statements, keccak })
}

/// Verify a batch proof against its statement list inside [`StampSpongeAir`].
///
/// # Errors
///
/// Refuses empty or oversized batches, wrong trace heights, any replayed or
/// mutated statement list, or any invalid STARK proof.
/// exposed for: the proof/VM crate's test-and-tooling surface - production readers land with the prover wiring.
pub fn verify_batch(proof: &PulBatchProof) -> Result<(), KeccakChipError> {
    check_batch_bounds(&proof.statements)?;
    let inputs = absorb_states(&encode_batch(&proof.statements));
    if inputs.len() > MAX_PERMUTATIONS {
        return Err(KeccakChipError::TooMany(inputs.len()));
    }
    let outputs = compute_sponge_outputs(&inputs);
    let final_state = outputs.last().ok_or(KeccakChipError::Empty)?;
    let digest = squeeze_digest_from_state(final_state);
    let pv = build_batch_public_values(proof.statements.len(), inputs.len(), &digest);
    let expected_rows = (inputs.len() * ROWS_PER_PERMUTATION).next_power_of_two();
    let expected_degree_bits = expected_rows.trailing_zeros() as usize;
    let air = StampSpongeAir::new(inputs, outputs)?;
    verify_chip_with_preprocessed(&air, &proof.keccak, expected_degree_bits, &pv)
        .map_err(KeccakChipError::Rejected)
}

/// The AIR, trace and public values of one batch: what
/// [`prove_batch`] proves and a recursive leaf verifies.
fn batch_instance(
    statements: &[PulStatement],
) -> Result<(StampSpongeAir, RowMajorMatrix<Goldilocks>, Vec<Goldilocks>), KeccakChipError> {
    check_batch_bounds(statements)?;
    let inputs = absorb_states(&encode_batch(statements));
    let trace = keccak_f_trace(&inputs)?;
    let outputs: Vec<[u64; 25]> = (0..inputs.len()).map(|i| output_state(&trace, i)).collect();
    let final_state = outputs.last().ok_or(KeccakChipError::Empty)?;
    let digest = squeeze_digest_from_state(final_state);
    let public_values = build_batch_public_values(statements.len(), inputs.len(), &digest);
    let air = StampSpongeAir::new(inputs, outputs)?;
    Ok((air, trace, public_values))
}

fn refused(error: &RecursionError) -> KeccakChipError {
    KeccakChipError::Rejected(error.to_string())
}

/// The shape of a batch proof as a child of a recursive proof. Batches whose
/// sponge has the same number of rows share it.
///
/// # Errors
///
/// An empty or oversized batch.
/// exposed for: the proof/VM crate's test-and-tooling surface - production readers land with the prover wiring.
pub fn batch_child_shape(statements: &[PulStatement]) -> Result<ChildShape, KeccakChipError> {
    let (air, trace, _) = batch_instance(statements)?;
    let log_rows = trace.height().trailing_zeros() as usize;
    Ok(ChildShape::new(
        &air,
        log_rows,
        SPONGE_PREPROCESSED_WIDTH,
        0,
        false,
    ))
}

/// What a verifier expects a batch child to state. The statement list enters
/// through the preprocessed commitment and the digest in the public values.
///
/// # Errors
///
/// An empty or oversized batch.
/// exposed for: the proof/VM crate's test-and-tooling surface - production readers land with the prover wiring.
pub fn batch_child_statement(
    statements: &[PulStatement],
) -> Result<ChildStatement, KeccakChipError> {
    let (air, trace, public_values) = batch_instance(statements)?;
    let log_rows = trace.height().trailing_zeros() as usize;
    let preprocessed = open_commitment(&air, log_rows, 0).map_err(|e| refused(&e))?;
    Ok(ChildStatement {
        preprocessed,
        public_values,
    })
}

/// Prove a batch as a child of a recursive proof.
///
/// # Errors
///
/// As [`prove_batch`].
/// exposed for: the proof/VM crate's test-and-tooling surface - production readers land with the prover wiring.
pub fn prove_batch_child(statements: &[PulStatement]) -> Result<Child, KeccakChipError> {
    let (air, trace, public_values) = batch_instance(statements)?;
    prove_open_child(&air, trace, None, public_values).map_err(|e| refused(&e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reference_permutation_matches_tiny_keccak() {
        let mut ours = [7u64; 25];
        let mut theirs = ours;
        keccak_f(&mut ours);
        tiny_keccak::keccakf(&mut theirs);
        assert_eq!(ours, theirs);
    }

    fn statement(seed: u8) -> PulStatement {
        PulStatement {
            txid: [seed; 32],
            from_address: [seed.wrapping_add(1); 32],
            suite_id: u16::from(seed),
        }
    }

    #[test]
    fn honest_single_and_multiblock_batches_verify_with_bound_public_values() {
        let single = statement(1);
        assert_eq!(
            absorb_states(&encode_batch(std::slice::from_ref(&single))).len(),
            1
        );
        let single_proof = prove_batch(vec![single]).expect("single batch proves");
        assert_eq!(verify_batch(&single_proof), Ok(()));
        assert_eq!(prove_batch(Vec::new()).err(), Some(KeccakChipError::Empty));

        let multi: Vec<PulStatement> = (1..=5).map(statement).collect();
        assert!(absorb_states(&encode_batch(&multi)).len() > 1);
        let multi_proof = prove_batch(multi).expect("multi-block batch proves");
        assert_eq!(verify_batch(&multi_proof), Ok(()));
    }

    #[test]
    fn a_proof_from_another_batch_or_mutated_statement_is_refused() {
        let honest = prove_batch(vec![statement(1), statement(2)]).expect("proves");
        assert_eq!(verify_batch(&honest), Ok(()));

        let with_statements = |statements| {
            let mut proof = honest.clone();
            proof.statements = statements;
            proof
        };

        let replayed = with_statements(vec![statement(9), statement(2)]);
        assert!(matches!(
            verify_batch(&replayed),
            Err(KeccakChipError::Rejected(_))
        ));

        let swapped = with_statements(vec![statement(2), statement(1)]);
        assert!(matches!(
            verify_batch(&swapped),
            Err(KeccakChipError::Rejected(_))
        ));

        let truncated = with_statements(vec![statement(1)]);
        assert!(matches!(
            verify_batch(&truncated),
            Err(KeccakChipError::Rejected(_))
        ));

        let mut from_mutated = honest.statements.clone();
        from_mutated[1].from_address[31] ^= 0x80;
        let mutated_from_proof = with_statements(from_mutated);
        assert!(matches!(
            verify_batch(&mutated_from_proof),
            Err(KeccakChipError::Rejected(_))
        ));

        let mut suite_mutated = honest.statements.clone();
        suite_mutated[0].suite_id ^= 1;
        let mutated_suite_proof = with_statements(suite_mutated);
        assert!(matches!(
            verify_batch(&mutated_suite_proof),
            Err(KeccakChipError::Rejected(_))
        ));
    }

    #[test]
    fn tampered_witness_or_public_values_in_pul_sponge_air_are_refused() {
        let stmts = vec![statement(3), statement(4)];
        let inputs = absorb_states(&encode_batch(&stmts));
        let honest_trace = keccak_f_trace(&inputs).expect("trace");
        let outputs: Vec<[u64; 25]> = (0..inputs.len())
            .map(|i| output_state(&honest_trace, i))
            .collect();
        let digest = squeeze_digest_from_state(outputs.last().expect("non-empty"));
        let pv = build_batch_public_values(stmts.len(), inputs.len(), &digest);
        let air = StampSpongeAir::new(inputs.clone(), outputs.clone()).expect("air");
        let expected_rows = (inputs.len() * ROWS_PER_PERMUTATION).next_power_of_two();
        let deg = expected_rows.trailing_zeros() as usize;

        // Forgery 1 (attacks `is_final_squeeze` public-value digest constraint):
        // Malicious prover proves an internally valid Keccak trace while claiming a
        // forged squeezed digest in `public_values[4]`.
        let mut forged_pv = pv.clone();
        forged_pv[4] += Goldilocks::new(1);
        let forged_pv_attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            prove_chip_with_preprocessed(&air, honest_trace.clone(), &forged_pv)
        }));
        match forged_pv_attempt {
            Err(_) => {}
            Ok(Err(_)) => {}
            Ok(Ok(forged_proof)) => {
                assert!(
                    verify_chip_with_preprocessed(&air, &forged_proof, deg, &forged_pv).is_err(),
                    "forged public digest must not verify"
                );
            }
        }

        // Forgery 2 (attacks `bind_input` preprocessed preimage constraint):
        // Malicious prover generates a valid Keccak-f trace for `forged_inputs`
        // (mutating lane 1 of block 0) and tries to prove it against `air`'s
        // preprocessed `inputs` (even if `outputs` in `air` matched the forged trace).
        let mut forged_inputs = inputs.clone();
        forged_inputs[0][1] ^= 1;
        let forged_trace = keccak_f_trace(&forged_inputs).expect("valid keccak trace");
        let forged_outputs: Vec<[u64; 25]> = (0..forged_inputs.len())
            .map(|i| output_state(&forged_trace, i))
            .collect();
        let forged_digest = squeeze_digest_from_state(forged_outputs.last().expect("non-empty"));
        let forged_matching_pv =
            build_batch_public_values(stmts.len(), inputs.len(), &forged_digest);
        let mismatched_in_air = StampSpongeAir::new(inputs.clone(), forged_outputs).expect("air");
        let forged_in_attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            prove_chip_with_preprocessed(&mismatched_in_air, forged_trace, &forged_matching_pv)
        }));
        match forged_in_attempt {
            Err(_) => {}
            Ok(Err(_)) => {}
            Ok(Ok(forged_proof)) => {
                assert!(
                    verify_chip_with_preprocessed(
                        &mismatched_in_air,
                        &forged_proof,
                        deg,
                        &forged_matching_pv
                    )
                    .is_err(),
                    "forged preimage witness must not verify against preprocessed input commitment"
                );
            }
        }
    }

    /// A window proof is a child of a recursive proof, and the leaf circuit
    /// accepts it only for its own statement list.
    #[test]
    fn a_window_is_a_child_of_a_recursive_proof() {
        use crate::archive::{self, KeepRaw};
        use bud_proof::recursion::Tree;
        let window = [statement(1), statement(2)];
        let other = [statement(1), statement(3)];
        let tree = Tree::new(batch_child_shape(&window).expect("shape"), 1, 1).expect("tree");
        let child = prove_batch_child(&window).expect("child");
        let expected = batch_child_statement(&window).expect("statement");
        assert_eq!(child.statement, expected);

        let relabelled = Child {
            statement: batch_child_statement(&other).expect("statement"),
            proof: child.proof.clone(),
        };
        assert!(matches!(
            tree.prove(std::slice::from_ref(&relabelled)),
            Err(RecursionError::Child(_))
        ));

        let envelope = tree.prove(&[child]).expect("parent");
        let verifier = tree.verifier();
        assert_eq!(verifier.verify(&envelope, &[expected]), Ok(()));
        assert!(verifier.verify(&envelope, &[relabelled.statement]).is_err());

        // R-9: the archive may drop the raw proof only when the aggregate
        // saves half of the bytes and verifies for this very window.
        let bytes = envelope.proof.len();
        let decide = |window: &[PulStatement], witness_bytes: usize, proof: &_| {
            archive::confirm(&verifier, &[window.to_vec()], witness_bytes, proof)
        };
        let span = decide(&window, 2 * bytes + 1, &envelope).expect("replaceable");
        assert_eq!((span.windows(), span.saved_bytes()), (1, bytes + 1));
        assert_eq!(
            decide(&window, 2 * bytes, &envelope).err(),
            Some(KeepRaw::TooLarge)
        );
        assert!(matches!(
            decide(&other, 4 * bytes, &envelope),
            Err(KeepRaw::Unverified(_))
        ));
        let mut damaged = envelope.clone();
        damaged.proof[bytes / 2] ^= 1;
        assert!(matches!(
            decide(&window, 4 * bytes, &damaged),
            Err(KeepRaw::Unverified(_))
        ));
    }

    #[test]
    fn a_stamp_batch_refuses_zero_statements_and_oversize() {
        let mut zero_txid = statement(1);
        zero_txid.txid = [0u8; 32];
        assert!(matches!(
            prove_batch(vec![zero_txid]),
            Err(KeccakChipError::Rejected(_))
        ));
        let mut zero_sender = statement(1);
        zero_sender.from_address = [0u8; 32];
        assert!(matches!(
            prove_batch(vec![zero_sender]),
            Err(KeccakChipError::Rejected(_))
        ));
        let too_many = vec![statement(1); MAX_BATCH_STATEMENTS + 1];
        assert_eq!(
            check_batch_bounds(&too_many),
            Err(KeccakChipError::TooMany(MAX_BATCH_STATEMENTS + 1))
        );
        assert_eq!(check_batch_bounds(&[]), Err(KeccakChipError::Empty));
        let fits = (8 + 1 + MAX_BATCH_STATEMENTS * ENCODED_STATEMENT_BYTES).div_ceil(RATE_BYTES);
        assert!(fits <= MAX_PERMUTATIONS);
    }
}
