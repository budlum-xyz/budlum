//! `TranscriptChip`: Fiat-Shamir duplex transcript over the Keccak chip.
//!
//! Mirrors the exact byte-level schedule of BudZero's native STARK challenger
//! (`SerializingChallenger64<Goldilocks, HashChallenger<u8, Keccak256Hash, 32>>`):
//!
//! * Absorbs canonical Goldilocks field elements (`as_canonical_u64().to_le_bytes()`)
//!   and 32-byte Merkle commitment digests;
//! * Flushes pending input buffers through `Keccak-256` (`rate = 136`, `pad10*1`),
//!   chaining the 32-byte digest into the next `input_buffer` and popping output
//!   bytes from the back (`digest[31], ..., digest[0]`);
//! * Performs rejection-sampled canonical Goldilocks base-field and cubic
//!   extension-field challenge squeezing (`value < Goldilocks::ORDER_U64`);
//! * Enforces proof-of-work grinding checks (`squeeze` 1 byte, absorb witness,
//!   check low `bits` of next sampled `u64` equal zero);
//! * Proves all sponge permutations via [`crate::chips::keccak::BoundKeccakProof`]
//!   (the verifier runs zero `Keccak-f` permutations on the sponge) and proves
//!   all canonical/non-canonical range checks and grinding zero-bit checks
//!   inside `TranscriptSampleAir`.
//!
//! WIRING: library - the transcript step of STARK recursion
//! (`docs/pq/RECURSION_PLAN.md`, R-1); its tests drive it against the native
//! challenger, and the recursion verifier circuits are its later callers.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::Goldilocks;
use p3_matrix::dense::RowMajorMatrix;

use crate::chips::batch::{keccak_f, pad_rate_blocks};
use crate::chips::keccak::{
    prove_bound_keccak_f, verify_bound_keccak_f, BoundKeccakProof, KeccakChipError,
};
use crate::plonky3_prover::{
    prove_chip_with_preprocessed, verify_chip_with_preprocessed, ChipProof,
};

const MAX_SAMPLE_BITS: usize = 62;
const U32_MAX_U64: u64 = 0xFFFF_FFFF;

const SAMPLE_MAIN_WIDTH: usize = 69;
const COL_BITS_BASE: usize = 0; // 0..64
const COL_V_LO: usize = 64;
const COL_V_HI: usize = 65;
const COL_IS_HI_MAX: usize = 66;
const COL_HI_DIFF_INV: usize = 67;
const COL_LO_NONZERO_INV: usize = 68;

const SAMPLE_PREP_WIDTH: usize = 69;
const PREP_IS_ACTIVE: usize = 0;
const PREP_WORD_LO: usize = 1;
const PREP_WORD_HI: usize = 2;
const PREP_REQUIRE_CANONICAL: usize = 3;
const PREP_REQUIRE_NONCANONICAL: usize = 4;
const PREP_GRIND_MASK_BASE: usize = 5; // 5..69 (64 bit flags)

const SAMPLE_PUBLIC_VALUES: usize = 2; // [row_count, mode_tag]
const TRANSCRIPT_SAMPLE_MODE_TAG: u64 = 0x5231_5452; // "R1TR"

/// One deterministic operation in a STARK verifier's Fiat-Shamir transcript.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TranscriptOp {
    /// Absorb one Goldilocks element (`as_canonical_u64().to_le_bytes()`).
    ObserveField(Goldilocks),
    /// Absorb a 32-byte Merkle root / cap digest.
    ObserveDigest([u8; 32]),
    /// Squeeze one canonical Goldilocks challenge (`< Goldilocks::ORDER_U64`).
    SampleBase,
    /// Squeeze one cubic extension challenge (`[c0, c1, c2]` in Goldilocks).
    SampleExt,
    /// Squeeze `bits` uniform low bits from the next sampled `u64` (`0 < bits <= 62`).
    SampleBits(usize),
    /// Verify a proof-of-work grinding witness of `bits` zero bits (`0 <= bits <= 62`).
    CheckGrinding { bits: usize, witness: Goldilocks },
}

/// Output produced by each squeezing or grinding operation in [`TranscriptOp`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TranscriptOutput {
    /// Output of [`TranscriptOp::SampleBase`].
    Base(Goldilocks),
    /// Output of [`TranscriptOp::SampleExt`] (3 canonical Goldilocks basis limbs).
    Ext([u64; 3]),
    /// Output of [`TranscriptOp::SampleBits`].
    Bits(usize),
    /// Output of [`TranscriptOp::CheckGrinding`].
    GrindingPassed,
}

/// Errors returned by transcript simulation, proving, or verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TranscriptChipError {
    /// No squeezing or grinding flush occurred in the transcript.
    EmptySchedule,
    /// Invalid bit count requested in `SampleBits` or `CheckGrinding`.
    InvalidBitWidth(usize),
    /// Grinding witness did not satisfy the required `bits` zero-bit prefix.
    GrindingFailed { bits: usize },
    /// Underlying `BoundKeccakAir` proof failed.
    Keccak(KeccakChipError),
    /// Sample/grinding AIR or transcript consistency check failed.
    Rejected(String),
}

/// Complete STARK-verified proof of a Fiat-Shamir transcript execution.
#[derive(Clone)]
pub struct TranscriptProof {
    /// Outputs of every `Sample*` and `CheckGrinding` step in `ops` order.
    pub outputs: Vec<TranscriptOutput>,
    /// Output states of every `Keccak-f[1600]` permutation across all flushes.
    pub keccak_outputs: Vec<[u64; 25]>,
    /// Number of permutations belonging to each `HashChallenger::flush()`.
    pub flush_perm_counts: Vec<usize>,
    /// Bound Keccak STARK proof over all sponge permutations.
    pub keccak_proof: BoundKeccakProof,
    /// Sample & grinding bit-decomposition STARK proof (`TranscriptSampleAir`).
    pub sample_proof: ChipProof,
}

#[derive(Clone, Copy, Debug)]
struct SampleCheckRow {
    word: u64,
    require_canonical: bool,
    require_noncanonical: bool,
    grind_bits: usize,
}

#[derive(Clone, Debug)]
struct TranscriptSampleAir {
    rows: Vec<SampleCheckRow>,
}

impl TranscriptSampleAir {
    fn new(rows: Vec<SampleCheckRow>) -> Result<Self, TranscriptChipError> {
        if rows.is_empty() {
            return Err(TranscriptChipError::EmptySchedule);
        }
        Ok(Self { rows })
    }

    fn build_main_trace(&self) -> RowMajorMatrix<Goldilocks> {
        let height = self.rows.len().next_power_of_two().max(2);
        let mut values = vec![Goldilocks::ZERO; height * SAMPLE_MAIN_WIDTH];
        for (idx, row) in self.rows.iter().enumerate() {
            let base = idx * SAMPLE_MAIN_WIDTH;
            for b in 0..64 {
                if let Some(cell) = values.get_mut(base + COL_BITS_BASE + b) {
                    *cell = Goldilocks::new((row.word >> b) & 1);
                }
            }
            let v_lo = row.word & U32_MAX_U64;
            let v_hi = row.word >> 32;
            if let Some(c_lo) = values.get_mut(base + COL_V_LO) {
                *c_lo = Goldilocks::new(v_lo);
            }
            if let Some(c_hi) = values.get_mut(base + COL_V_HI) {
                *c_hi = Goldilocks::new(v_hi);
            }
            if v_hi == U32_MAX_U64 {
                if let Some(c_max) = values.get_mut(base + COL_IS_HI_MAX) {
                    *c_max = Goldilocks::ONE;
                }
            } else {
                let diff = Goldilocks::new(U32_MAX_U64 - v_hi);
                if let Some(c_inv) = values.get_mut(base + COL_HI_DIFF_INV) {
                    *c_inv = diff.inverse();
                }
            }
            if v_lo != 0 {
                if let Some(c_lo_inv) = values.get_mut(base + COL_LO_NONZERO_INV) {
                    *c_lo_inv = Goldilocks::new(v_lo).inverse();
                }
            }
        }
        RowMajorMatrix::new(values, SAMPLE_MAIN_WIDTH)
    }

    fn public_values(&self) -> [Goldilocks; SAMPLE_PUBLIC_VALUES] {
        [
            Goldilocks::new(self.rows.len() as u64),
            Goldilocks::new(TRANSCRIPT_SAMPLE_MODE_TAG),
        ]
    }
}

impl<F: PrimeCharacteristicRing + Clone + Send + Sync> BaseAir<F> for TranscriptSampleAir {
    fn width(&self) -> usize {
        SAMPLE_MAIN_WIDTH
    }

    fn num_public_values(&self) -> usize {
        SAMPLE_PUBLIC_VALUES
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        if self.rows.is_empty() {
            return None;
        }
        let height = self.rows.len().next_power_of_two().max(2);
        let mut values = vec![F::ZERO; height * SAMPLE_PREP_WIDTH];
        for (idx, row) in self.rows.iter().enumerate() {
            let base = idx * SAMPLE_PREP_WIDTH;
            if let Some(c) = values.get_mut(base + PREP_IS_ACTIVE) {
                *c = F::ONE;
            }
            if let Some(c) = values.get_mut(base + PREP_WORD_LO) {
                *c = F::from_u64(row.word & U32_MAX_U64);
            }
            if let Some(c) = values.get_mut(base + PREP_WORD_HI) {
                *c = F::from_u64(row.word >> 32);
            }
            if row.require_canonical {
                if let Some(c) = values.get_mut(base + PREP_REQUIRE_CANONICAL) {
                    *c = F::ONE;
                }
            }
            if row.require_noncanonical {
                if let Some(c) = values.get_mut(base + PREP_REQUIRE_NONCANONICAL) {
                    *c = F::ONE;
                }
            }
            for b in 0..row.grind_bits.min(64) {
                if let Some(c) = values.get_mut(base + PREP_GRIND_MASK_BASE + b) {
                    *c = F::ONE;
                }
            }
        }
        Some(RowMajorMatrix::new(values, SAMPLE_PREP_WIDTH))
    }
}

impl<AB: AirBuilder> Air<AB> for TranscriptSampleAir
where
    AB::F: Send + Sync,
{
    fn eval(&self, builder: &mut AB) {
        let pv: Vec<AB::Expr> = builder
            .public_values()
            .iter()
            .cloned()
            .map(Into::into)
            .collect();
        if pv.len() < SAMPLE_PUBLIC_VALUES {
            return;
        }

        let (
            bits,
            v_lo,
            v_hi,
            is_hi_max,
            hi_diff_inv,
            lo_nonzero_inv,
            is_active,
            prep_lo,
            prep_hi,
            req_canon,
            req_noncanon,
            grind_mask,
        ) = {
            let main = builder.main();
            let local = main.current_slice();
            let pre = builder.preprocessed();
            let pre_cur = pre.current_slice();
            if local.len() < SAMPLE_MAIN_WIDTH || pre_cur.len() < SAMPLE_PREP_WIDTH {
                return;
            }
            let bits: [AB::Expr; 64] = core::array::from_fn(|i| {
                local
                    .get(COL_BITS_BASE + i)
                    .cloned()
                    .map_or(AB::Expr::ZERO, Into::into)
            });
            let cell = |idx: usize| -> AB::Expr {
                local.get(idx).cloned().map_or(AB::Expr::ZERO, Into::into)
            };
            let pcell = |idx: usize| -> AB::Expr {
                pre_cur.get(idx).cloned().map_or(AB::Expr::ZERO, Into::into)
            };
            let grind_mask: [AB::Expr; 64] =
                core::array::from_fn(|i| pcell(PREP_GRIND_MASK_BASE + i));
            (
                bits,
                cell(COL_V_LO),
                cell(COL_V_HI),
                cell(COL_IS_HI_MAX),
                cell(COL_HI_DIFF_INV),
                cell(COL_LO_NONZERO_INV),
                pcell(PREP_IS_ACTIVE),
                pcell(PREP_WORD_LO),
                pcell(PREP_WORD_HI),
                pcell(PREP_REQUIRE_CANONICAL),
                pcell(PREP_REQUIRE_NONCANONICAL),
                grind_mask,
            )
        };

        let one = AB::Expr::ONE;
        let u32_max = AB::Expr::from_u64(U32_MAX_U64);

        // 1. Booleanity of all 64 bit columns and `is_hi_max`.
        for b in &bits {
            builder.assert_zero(b.clone() * (one.clone() - b.clone()));
        }
        builder.assert_zero(is_hi_max.clone() * (one.clone() - is_hi_max.clone()));

        // 2. Reconstruct 32-bit halves from bits and bind to preprocessed word halves.
        let mut acc_lo = AB::Expr::ZERO;
        let mut acc_hi = AB::Expr::ZERO;
        for (i, bit) in bits.iter().enumerate() {
            if i < 32 {
                acc_lo += bit.clone() * AB::Expr::from_u64(1u64 << i);
            } else {
                acc_hi += bit.clone() * AB::Expr::from_u64(1u64 << (i - 32));
            }
        }
        builder.assert_eq(v_lo.clone(), acc_lo);
        builder.assert_eq(v_hi.clone(), acc_hi);
        builder
            .when(is_active.clone())
            .assert_eq(v_lo.clone(), prep_lo);
        builder
            .when(is_active.clone())
            .assert_eq(v_hi.clone(), prep_hi);

        // 3. Exact `is_hi_max <=> (v_hi == 0xFFFF_FFFF)` via inverse witness on active rows.
        let hi_diff = u32_max - v_hi;
        builder
            .when(is_active.clone())
            .assert_zero(is_hi_max.clone() * hi_diff.clone());
        builder
            .when(is_active.clone())
            .assert_zero((one.clone() - is_hi_max.clone()) * (hi_diff * hi_diff_inv - one.clone()));

        // 4. Canonical Goldilocks check (`word < 0xFFFF_FFFF_0000_0001`):
        //    When `v_hi == 0xFFFF_FFFF` (`is_hi_max == 1`), `v_lo` must be 0.
        builder
            .when(req_canon)
            .assert_zero(is_hi_max.clone() * v_lo.clone());

        // 5. Non-canonical rejection check (`word >= 0xFFFF_FFFF_0000_0001`):
        //    `is_hi_max` must be 1 and `v_lo` must be non-zero (`v_lo * inv == 1`).
        builder
            .when(req_noncanon.clone())
            .assert_eq(is_hi_max, one.clone());
        builder
            .when(req_noncanon)
            .assert_eq(v_lo * lo_nonzero_inv, one);

        // 6. Proof-of-work grinding zero-bit check: for every bit `i < grind_bits`, `b[i] == 0`.
        for (bit, mask) in bits.iter().zip(grind_mask.iter()) {
            builder.assert_zero(mask.clone() * bit.clone());
        }

        // 7. Public-value binding on row 0.
        let mut first = builder.when_first_row();
        if let (Some(pv_rows), Some(pv_mode)) = (pv.first(), pv.get(1)) {
            first.assert_eq(pv_rows.clone(), AB::Expr::from_u64(self.rows.len() as u64));
            first.assert_eq(
                pv_mode.clone(),
                AB::Expr::from_u64(TRANSCRIPT_SAMPLE_MODE_TAG),
            );
        }
    }
}

struct ScheduleTrace {
    outputs: Vec<TranscriptOutput>,
    keccak_inputs: Vec<[u64; 25]>,
    flush_perm_counts: Vec<usize>,
    sample_rows: Vec<SampleCheckRow>,
}

fn squeeze_digest_from_state(state: &[u64; 25]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (lane, &word) in state.iter().take(4).enumerate() {
        if let Some(dst) = out.get_mut(lane * 8..(lane + 1) * 8) {
            dst.copy_from_slice(&word.to_le_bytes());
        }
    }
    out
}

/// Executes `ops` either natively (`claimed_keccak_outputs == None`) or in
/// zero-Keccak verifier reconstruction mode (`claimed_keccak_outputs == Some(...)`).
fn execute_schedule(
    ops: &[TranscriptOp],
    claimed_keccak_outputs: Option<(&[[u64; 25]], &[usize])>,
) -> Result<ScheduleTrace, TranscriptChipError> {
    let mut input_buffer: Vec<u8> = Vec::new();
    let mut output_buffer: Vec<u8> = Vec::new();
    let mut keccak_inputs: Vec<[u64; 25]> = Vec::new();
    let mut flush_perm_counts: Vec<usize> = Vec::new();
    let mut sample_rows: Vec<SampleCheckRow> = Vec::new();
    let mut outputs: Vec<TranscriptOutput> = Vec::new();
    let mut claimed_offset = 0usize;
    let mut flush_idx = 0usize;

    let mut flush =
        |input_buf: &mut Vec<u8>, output_buf: &mut Vec<u8>| -> Result<(), TranscriptChipError> {
            let blocks = pad_rate_blocks(input_buf);
            input_buf.clear();
            let digest = if let Some((claimed_outs, claimed_counts)) = claimed_keccak_outputs {
                let expected_count = claimed_counts.get(flush_idx).copied().ok_or_else(|| {
                    TranscriptChipError::Rejected(String::from("missing flush_perm_counts entry"))
                })?;
                if expected_count != blocks.len() {
                    return Err(TranscriptChipError::Rejected(String::from(
                        "flush permutation count mismatch",
                    )));
                }
                for (b_idx, block) in blocks.iter().enumerate() {
                    let mut state = if b_idx == 0 {
                        [0u64; 25]
                    } else {
                        claimed_outs
                            .get(claimed_offset + b_idx - 1)
                            .copied()
                            .ok_or_else(|| {
                                TranscriptChipError::Rejected(String::from(
                                    "short keccak_outputs slice",
                                ))
                            })?
                    };
                    for (dst, src) in state.iter_mut().zip(block.iter()) {
                        *dst ^= *src;
                    }
                    keccak_inputs.push(state);
                }
                let last_out = claimed_outs
                    .get(claimed_offset + blocks.len() - 1)
                    .ok_or_else(|| {
                        TranscriptChipError::Rejected(String::from("missing final block output"))
                    })?;
                claimed_offset += blocks.len();
                flush_idx += 1;
                squeeze_digest_from_state(last_out)
            } else {
                let mut state = [0u64; 25];
                for block in &blocks {
                    for (dst, src) in state.iter_mut().zip(block.iter()) {
                        *dst ^= *src;
                    }
                    keccak_inputs.push(state);
                    keccak_f(&mut state);
                }
                squeeze_digest_from_state(&state)
            };
            flush_perm_counts.push(blocks.len());
            input_buf.extend_from_slice(&digest);
            output_buf.clear();
            output_buf.extend_from_slice(&digest);
            Ok(())
        };

    type FlushFn<'a> =
        dyn FnMut(&mut Vec<u8>, &mut Vec<u8>) -> Result<(), TranscriptChipError> + 'a;

    let sample_byte = |input_buf: &mut Vec<u8>,
                       output_buf: &mut Vec<u8>,
                       flush_fn: &mut FlushFn<'_>|
     -> Result<u8, TranscriptChipError> {
        if output_buf.is_empty() {
            flush_fn(input_buf, output_buf)?;
        }
        output_buf
            .pop()
            .ok_or_else(|| TranscriptChipError::Rejected(String::from("empty output buffer")))
    };

    for op in ops {
        match op {
            TranscriptOp::ObserveField(f) => {
                output_buffer.clear();
                input_buffer.extend_from_slice(&f.as_canonical_u64().to_le_bytes());
            }
            TranscriptOp::ObserveDigest(digest) => {
                output_buffer.clear();
                input_buffer.extend_from_slice(digest);
            }
            TranscriptOp::SampleBase => {
                let c = loop {
                    let mut arr = [0u8; 8];
                    for slot in &mut arr {
                        *slot = sample_byte(&mut input_buffer, &mut output_buffer, &mut flush)?;
                    }
                    let word = u64::from_le_bytes(arr);
                    if word < Goldilocks::ORDER_U64 {
                        sample_rows.push(SampleCheckRow {
                            word,
                            require_canonical: true,
                            require_noncanonical: false,
                            grind_bits: 0,
                        });
                        break Goldilocks::new(word);
                    }
                    sample_rows.push(SampleCheckRow {
                        word,
                        require_canonical: false,
                        require_noncanonical: true,
                        grind_bits: 0,
                    });
                };
                outputs.push(TranscriptOutput::Base(c));
            }
            TranscriptOp::SampleExt => {
                let mut limbs = [0u64; 3];
                for limb in &mut limbs {
                    let val = loop {
                        let mut arr = [0u8; 8];
                        for slot in &mut arr {
                            *slot = sample_byte(&mut input_buffer, &mut output_buffer, &mut flush)?;
                        }
                        let word = u64::from_le_bytes(arr);
                        if word < Goldilocks::ORDER_U64 {
                            sample_rows.push(SampleCheckRow {
                                word,
                                require_canonical: true,
                                require_noncanonical: false,
                                grind_bits: 0,
                            });
                            break word;
                        }
                        sample_rows.push(SampleCheckRow {
                            word,
                            require_canonical: false,
                            require_noncanonical: true,
                            grind_bits: 0,
                        });
                    };
                    *limb = val;
                }
                outputs.push(TranscriptOutput::Ext(limbs));
            }
            TranscriptOp::SampleBits(bits) => {
                if *bits == 0 || *bits > MAX_SAMPLE_BITS {
                    return Err(TranscriptChipError::InvalidBitWidth(*bits));
                }
                let mut arr = [0u8; 8];
                for slot in &mut arr {
                    *slot = sample_byte(&mut input_buffer, &mut output_buffer, &mut flush)?;
                }
                let word = u64::from_le_bytes(arr);
                sample_rows.push(SampleCheckRow {
                    word,
                    require_canonical: false,
                    require_noncanonical: false,
                    grind_bits: 0,
                });
                let masked = (word & ((1u64 << *bits) - 1)) as usize;
                outputs.push(TranscriptOutput::Bits(masked));
            }
            TranscriptOp::CheckGrinding { bits, witness } => {
                if *bits > MAX_SAMPLE_BITS {
                    return Err(TranscriptChipError::InvalidBitWidth(*bits));
                }
                if *bits > 0 {
                    // `SerializingChallenger64::check_witness`:
                    // 1. `squeeze()`: pop and discard one byte.
                    let _ = sample_byte(&mut input_buffer, &mut output_buffer, &mut flush)?;
                    // 2. `observe(witness)`: clear output_buffer, append 8 LE bytes.
                    output_buffer.clear();
                    input_buffer.extend_from_slice(&witness.as_canonical_u64().to_le_bytes());
                    // 3. `sample_bits(bits) == 0`: pop 8 bytes and check low `bits` are 0.
                    let mut arr = [0u8; 8];
                    for slot in &mut arr {
                        *slot = sample_byte(&mut input_buffer, &mut output_buffer, &mut flush)?;
                    }
                    let word = u64::from_le_bytes(arr);
                    if (word & ((1u64 << *bits) - 1)) != 0 {
                        return Err(TranscriptChipError::GrindingFailed { bits: *bits });
                    }
                    sample_rows.push(SampleCheckRow {
                        word,
                        require_canonical: false,
                        require_noncanonical: false,
                        grind_bits: *bits,
                    });
                }
                outputs.push(TranscriptOutput::GrindingPassed);
            }
        }
    }

    if let Some((claimed_outs, claimed_counts)) = claimed_keccak_outputs {
        if flush_idx != claimed_counts.len() || claimed_offset != claimed_outs.len() {
            return Err(TranscriptChipError::Rejected(String::from(
                "unused trailing entries in transcript proof",
            )));
        }
    }

    Ok(ScheduleTrace {
        outputs,
        keccak_inputs,
        flush_perm_counts,
        sample_rows,
    })
}

/// Evaluates `ops` with the in-circuit transcript model and returns the exact
/// sequence of [`TranscriptOutput`]s.
///
/// # Errors
///
/// Refuses invalid bit widths or failed grinding witnesses.
pub fn run_transcript_schedule(
    ops: &[TranscriptOp],
) -> Result<Vec<TranscriptOutput>, TranscriptChipError> {
    Ok(execute_schedule(ops, None)?.outputs)
}

/// Proves a Fiat-Shamir transcript execution over `BoundKeccakAir` and
/// `TranscriptSampleAir`.
///
/// # Errors
///
/// Refuses empty flush schedules, invalid bit widths, failed grinding witnesses,
/// or chip proving errors.
pub fn prove_transcript(ops: &[TranscriptOp]) -> Result<TranscriptProof, TranscriptChipError> {
    let trace_sched = execute_schedule(ops, None)?;
    if trace_sched.keccak_inputs.is_empty() || trace_sched.sample_rows.is_empty() {
        return Err(TranscriptChipError::EmptySchedule);
    }
    let (keccak_proof, keccak_outputs) =
        prove_bound_keccak_f(&trace_sched.keccak_inputs).map_err(TranscriptChipError::Keccak)?;
    let sample_air = TranscriptSampleAir::new(trace_sched.sample_rows)?;
    let main_trace = sample_air.build_main_trace();
    let pv = sample_air.public_values();
    let sample_proof = prove_chip_with_preprocessed(&sample_air, main_trace, &pv)
        .map_err(TranscriptChipError::Rejected)?;

    Ok(TranscriptProof {
        outputs: trace_sched.outputs,
        keccak_outputs,
        flush_perm_counts: trace_sched.flush_perm_counts,
        keccak_proof,
        sample_proof,
    })
}

/// Verifies a [`TranscriptProof`] against `ops` without running `Keccak-f[1600]`
/// in the verifier, and returns the verified [`TranscriptOutput`] sequence.
///
/// # Errors
///
/// Refuses any 1-byte mutation in `ops`, tampered `keccak_outputs`, tampered
/// `outputs`, failed grinding witnesses, or invalid STARK proofs.
pub fn verify_transcript(
    ops: &[TranscriptOp],
    proof: &TranscriptProof,
) -> Result<Vec<TranscriptOutput>, TranscriptChipError> {
    let reconstructed =
        execute_schedule(ops, Some((&proof.keccak_outputs, &proof.flush_perm_counts)))?;
    if reconstructed.keccak_inputs.is_empty() || reconstructed.sample_rows.is_empty() {
        return Err(TranscriptChipError::EmptySchedule);
    }
    if reconstructed.outputs != proof.outputs {
        return Err(TranscriptChipError::Rejected(String::from(
            "claimed transcript outputs do not match verified sponge outputs",
        )));
    }
    verify_bound_keccak_f(
        &reconstructed.keccak_inputs,
        &proof.keccak_outputs,
        &proof.keccak_proof,
    )
    .map_err(TranscriptChipError::Keccak)?;

    let sample_air = TranscriptSampleAir::new(reconstructed.sample_rows)?;
    let expected_rows = sample_air.rows.len().next_power_of_two().max(2);
    let expected_degree_bits = expected_rows.trailing_zeros() as usize;
    let pv = sample_air.public_values();
    verify_chip_with_preprocessed(&sample_air, &proof.sample_proof, expected_degree_bits, &pv)
        .map_err(TranscriptChipError::Rejected)?;

    Ok(reconstructed.outputs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plonky3_prover::{chip_ext_to_limbs, ChipExtensionField};
    use p3_challenger::{
        CanObserve, CanSample, CanSampleBits, GrindingChallenger, HashChallenger,
        SerializingChallenger64,
    };
    use p3_keccak::Keccak256Hash;
    use p3_symmetric::Hash;

    type NativeChallenger =
        SerializingChallenger64<Goldilocks, HashChallenger<u8, Keccak256Hash, 32>>;

    struct SplitMix64(u64);

    impl SplitMix64 {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
    }

    fn challenge_bytes(outputs: &[TranscriptOutput]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for out in outputs {
            match out {
                TranscriptOutput::Base(f) => {
                    bytes.extend_from_slice(&f.as_canonical_u64().to_le_bytes());
                }
                TranscriptOutput::Ext(limbs) => {
                    for limb in limbs {
                        bytes.extend_from_slice(&limb.to_le_bytes());
                    }
                }
                TranscriptOutput::Bits(v) => {
                    bytes.extend_from_slice(&(*v as u64).to_le_bytes());
                }
                TranscriptOutput::GrindingPassed => {
                    bytes.push(1);
                }
            }
        }
        bytes
    }

    #[test]
    fn one_thousand_random_transcripts_match_native_challenger_byte_for_byte() {
        for seed in 0..1_000u64 {
            let mut rng = SplitMix64(seed ^ 0xD1B5_4A32_D192_ED03);
            let mut native =
                NativeChallenger::new(HashChallenger::new(Vec::new(), Keccak256Hash {}));
            let mut ops = Vec::new();
            let mut expected = Vec::new();

            let mut init_digest = [0u8; 32];
            for chunk in init_digest.chunks_exact_mut(8) {
                chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
            }
            let h: Hash<Goldilocks, u8, 32> = Hash::from(init_digest);
            native.observe(h);
            ops.push(TranscriptOp::ObserveDigest(init_digest));

            let step_count = 6 + (rng.next_u64() % 12) as usize;
            for _ in 0..step_count {
                match rng.next_u64() % 6 {
                    0 => {
                        let raw = match rng.next_u64() % 8 {
                            0 => 0,
                            1 => Goldilocks::ORDER_U64 - 1,
                            _ => rng.next_u64() % Goldilocks::ORDER_U64,
                        };
                        let f = Goldilocks::new(raw);
                        native.observe(f);
                        ops.push(TranscriptOp::ObserveField(f));
                    }
                    1 => {
                        let mut d = [0u8; 32];
                        for chunk in d.chunks_exact_mut(8) {
                            chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
                        }
                        let h: Hash<Goldilocks, u8, 32> = Hash::from(d);
                        native.observe(h);
                        ops.push(TranscriptOp::ObserveDigest(d));
                    }
                    2 => {
                        let c: Goldilocks = native.sample();
                        ops.push(TranscriptOp::SampleBase);
                        expected.push(TranscriptOutput::Base(c));
                    }
                    3 => {
                        let ext: ChipExtensionField = native.sample();
                        ops.push(TranscriptOp::SampleExt);
                        expected.push(TranscriptOutput::Ext(chip_ext_to_limbs(ext)));
                    }
                    4 => {
                        let bits = 1 + (rng.next_u64() % 23) as usize;
                        let sampled = native.sample_bits(bits);
                        ops.push(TranscriptOp::SampleBits(bits));
                        expected.push(TranscriptOutput::Bits(sampled));
                    }
                    _ => {
                        let bits = 4usize;
                        let witness = native.grind(bits);
                        ops.push(TranscriptOp::CheckGrinding { bits, witness });
                        expected.push(TranscriptOutput::GrindingPassed);
                    }
                }
            }
            let final_ext: ChipExtensionField = native.sample();
            ops.push(TranscriptOp::SampleExt);
            expected.push(TranscriptOutput::Ext(chip_ext_to_limbs(final_ext)));

            let got = run_transcript_schedule(&ops).expect("schedule runs");
            assert_eq!(
                challenge_bytes(&got),
                challenge_bytes(&expected),
                "transcript mismatch on seed {seed}"
            );
        }
    }

    #[test]
    fn transcript_proof_verifies_in_circuit_and_rejects_one_byte_mutation() {
        let mut native = NativeChallenger::new(HashChallenger::new(Vec::new(), Keccak256Hash {}));
        let root_a = [0x42u8; 32];
        let root_b = [0x99u8; 32];
        native.observe(Hash::<Goldilocks, u8, 32>::from(root_a));
        native.observe(Goldilocks::new(Goldilocks::ORDER_U64 - 1));
        let alpha: ChipExtensionField = native.sample();
        native.observe(Hash::<Goldilocks, u8, 32>::from(root_b));
        let pow_witness = native.grind(6);
        let query_idx = native.sample_bits(20);
        let beta: Goldilocks = native.sample();

        let ops = vec![
            TranscriptOp::ObserveDigest(root_a),
            TranscriptOp::ObserveField(Goldilocks::new(Goldilocks::ORDER_U64 - 1)),
            TranscriptOp::SampleExt,
            TranscriptOp::ObserveDigest(root_b),
            TranscriptOp::CheckGrinding {
                bits: 6,
                witness: pow_witness,
            },
            TranscriptOp::SampleBits(20),
            TranscriptOp::SampleBase,
        ];

        let proof = prove_transcript(&ops).expect("transcript proves");
        let verified = verify_transcript(&ops, &proof).expect("transcript verifies");
        assert_eq!(
            verified,
            vec![
                TranscriptOutput::Ext(chip_ext_to_limbs(alpha)),
                TranscriptOutput::GrindingPassed,
                TranscriptOutput::Bits(query_idx),
                TranscriptOutput::Base(beta),
            ]
        );

        // 1-byte mutation in observed digest -> refused.
        let mut mutated_ops = ops.clone();
        if let TranscriptOp::ObserveDigest(ref mut d) = mutated_ops[0] {
            d[17] ^= 0x01;
        }
        assert!(verify_transcript(&mutated_ops, &proof).is_err());

        // 1-byte mutation in observed field element -> refused.
        let mut mutated_field_ops = ops.clone();
        mutated_field_ops[1] = TranscriptOp::ObserveField(Goldilocks::new(12345));
        assert!(verify_transcript(&mutated_field_ops, &proof).is_err());

        // Bad grinding witness -> refused before proving.
        let mut bad_grind_ops = ops.clone();
        bad_grind_ops[4] = TranscriptOp::CheckGrinding {
            bits: 6,
            witness: pow_witness + Goldilocks::new(1),
        };
        // Find a guaranteed failing witness if +1 happened to hit 1/64 zero bits.
        for delta in 1..200u64 {
            let cand = pow_witness + Goldilocks::new(delta);
            bad_grind_ops[4] = TranscriptOp::CheckGrinding {
                bits: 6,
                witness: cand,
            };
            if matches!(
                run_transcript_schedule(&bad_grind_ops),
                Err(TranscriptChipError::GrindingFailed { bits: 6 })
            ) {
                assert!(verify_transcript(&bad_grind_ops, &proof).is_err());
                break;
            }
        }

        // Tampered challenge output in proof -> refused.
        let mut tampered_out_proof = proof.clone();
        tampered_out_proof.outputs[3] = TranscriptOutput::Base(beta + Goldilocks::new(1));
        assert!(verify_transcript(&ops, &tampered_out_proof).is_err());

        // Tampered Keccak output state in proof -> refused.
        let mut tampered_keccak_proof = proof;
        tampered_keccak_proof.keccak_outputs[0][0] ^= 1;
        assert!(verify_transcript(&ops, &tampered_keccak_proof).is_err());
    }

    #[test]
    fn non_canonical_and_grinding_forgeries_are_rejected_by_transcript_sample_air() {
        // Forgery A: attempt to pass `word = Goldilocks::ORDER_U64` (`0xFFFF_FFFF_0000_0001`)
        // as a canonical Goldilocks sample (`require_canonical = true`).
        let non_canon_air = TranscriptSampleAir::new(vec![
            SampleCheckRow {
                word: Goldilocks::ORDER_U64,
                require_canonical: true,
                require_noncanonical: false,
                grind_bits: 0,
            },
            SampleCheckRow {
                word: Goldilocks::ORDER_U64 - 1,
                require_canonical: true,
                require_noncanonical: false,
                grind_bits: 0,
            },
        ])
        .expect("air");
        let trace_a = non_canon_air.build_main_trace();
        let pv_a = non_canon_air.public_values();
        let attempt_a = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            prove_chip_with_preprocessed(&non_canon_air, trace_a, &pv_a)
        }));
        if let Ok(Ok(forged_a)) = attempt_a {
            assert!(verify_chip_with_preprocessed(&non_canon_air, &forged_a, 1, &pv_a).is_err());
        }

        // Honest boundary `ORDER_U64 - 1` (`0xFFFF_FFFF_0000_0000`) MUST succeed!
        let honest_max_air = TranscriptSampleAir::new(vec![
            SampleCheckRow {
                word: Goldilocks::ORDER_U64 - 1,
                require_canonical: true,
                require_noncanonical: false,
                grind_bits: 0,
            },
            SampleCheckRow {
                word: Goldilocks::ORDER_U64,
                require_canonical: false,
                require_noncanonical: true,
                grind_bits: 0,
            },
        ])
        .expect("air");
        let honest_trace = honest_max_air.build_main_trace();
        let pv_honest = honest_max_air.public_values();
        let honest_proof = prove_chip_with_preprocessed(&honest_max_air, honest_trace, &pv_honest)
            .expect("proves");
        verify_chip_with_preprocessed(&honest_max_air, &honest_proof, 1, &pv_honest)
            .expect("boundary ORDER_U64 - 1 canonical and ORDER_U64 non-canonical both verify");

        // Forgery B: attempt to pass a grinding witness whose bit 3 is `1` when `grind_bits = 4`.
        let bad_grind_air = TranscriptSampleAir::new(vec![SampleCheckRow {
            word: 0b1000,
            require_canonical: false,
            require_noncanonical: false,
            grind_bits: 4,
        }])
        .expect("air");
        let trace_b = bad_grind_air.build_main_trace();
        let pv_b = bad_grind_air.public_values();
        let attempt_b = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            prove_chip_with_preprocessed(&bad_grind_air, trace_b, &pv_b)
        }));
        if let Ok(Ok(forged_b)) = attempt_b {
            assert!(verify_chip_with_preprocessed(&bad_grind_air, &forged_b, 1, &pv_b).is_err());
        }
    }

    /// The inverse of a low half is read only where a word must be refused,
    /// that of the high half's distance only where the distance is not zero.
    #[test]
    fn no_cell_of_a_sampled_word_is_the_provers_to_choose() {
        let row = |word, require_noncanonical: bool, grind_bits| SampleCheckRow {
            word,
            require_canonical: !require_noncanonical,
            require_noncanonical,
            grind_bits,
        };
        let air = TranscriptSampleAir::new(vec![
            row(0x0123_4567_89AB_CDEF, false, 0),
            row(0xFFFF_FFFF_0000_0000, false, 0),
            row(0xFFFF_FFFF_0000_0001, true, 0),
            row(0x0123_4567_89AB_0000, false, 16),
        ])
        .expect("air");
        let trace = air.build_main_trace();
        let free = crate::free_cells::free_cells_of(&air, &trace, &air.public_values(), 0..4, None);
        let (high, low) = (COL_HI_DIFF_INV, COL_LO_NONZERO_INV);
        assert_eq!(free, [(0, low), (1, high), (1, low), (2, high), (3, low)]);
    }
}
