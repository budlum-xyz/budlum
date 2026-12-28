//! The recursion AIR: one permutation, four extension multiply-adds and two
//! constants per row, joined by one LogUp bus.
//!
//! The AIR is generic. What a proof under it means is fixed by the
//! preprocessed trace alone, so the preprocessed commitment is the circuit's
//! verification key.
//!
//! Every port is `(address, multiplicity)` in the preprocessed trace and
//! three value columns in the main trace. All ports of one address sum to
//! multiplicity zero with exactly one positive entry, so the bus balances
//! only when they all hold the value of that entry.
//!
//! A permutation row takes each rate lane from a port, from the row before
//! it, or from zero. The flags that say which sit on the row *before*, so
//! the preprocessed trace is opened at one point.

use std::sync::{Arc, OnceLock};

use p3_air::{Air, AirBuilder, BaseAir, ExtensionBuilder, PermutationAirBuilder, WindowAccess};
use p3_field::{
    batch_multiplicative_inverse, BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField64,
};
use p3_matrix::dense::RowMajorMatrix;
use p3_maybe_rayon::prelude::*;

use bud_vm::{POSEIDON_MDS, POSEIDON_RC_FULL};

use super::config::{DIGEST, EF, F, RATE, WIDTH};

const FULL_HALF: usize = 4;
const PARTIAL: usize = 22;
/// S-boxes of one permutation, one committed column each.
const SBOXES: usize = 2 * FULL_HALF * WIDTH + PARTIAL;

// Main columns.
pub(super) const STATE: usize = 0;
const SBOX: usize = STATE + WIDTH;
/// The side of a Merkle step.
pub(super) const BIT: usize = SBOX + SBOXES;
/// The batch challenge and its next three powers.
pub(super) const POW: usize = BIT + 1;
/// The power of the batch challenge the row starts at.
pub(super) const FOLD_A: usize = POW + 12;
/// The running sum of a folded leaf.
pub(super) const ACC: usize = FOLD_A + 3;
pub(super) const ALU: usize = ACC + 3;
pub(super) const ALU_SLOTS: usize = 4;
pub(super) const ALU_PORTS: usize = 4;
/// Main trace width.
pub(super) const MAIN_WIDTH: usize = ALU + 3 * ALU_SLOTS * ALU_PORTS;

// Ports, in bus order.
pub(super) const PORT_IN: usize = 0;
pub(super) const PORT_OUT: usize = PORT_IN + RATE;
pub(super) const PORT_BIT: usize = PORT_OUT + RATE;
pub(super) const PORT_ALPHA: usize = PORT_BIT + 1;
pub(super) const PORT_ACC: usize = PORT_ALPHA + 1;
pub(super) const PORT_ALU: usize = PORT_ACC + 1;
const PORTS: usize = PORT_ALU + ALU_SLOTS * ALU_PORTS;
pub(super) const CONST_PORTS: usize = 2;

// Preprocessed columns: the ports, the constants, the flags of the next row.
pub(super) const P_PORTS: usize = 0;
pub(super) const P_CONST: usize = P_PORTS + 2 * PORTS;
pub(super) const P_F_ENFORCED: usize = P_CONST + 5 * CONST_PORTS;
pub(super) const P_F_RATE: usize = P_F_ENFORCED + RATE;
pub(super) const P_F_CAP: usize = P_F_RATE + 1;
pub(super) const P_F_K: usize = P_F_CAP + 1;
pub(super) const P_F_PATH: usize = P_F_K + 1;
pub(super) const P_F_FOLD: usize = P_F_PATH + 1;
pub(super) const P_F_CONT: usize = P_F_FOLD + 1;
/// Preprocessed trace width.
pub(super) const PRE_WIDTH: usize = P_F_CONT + 1;

/// Fractions summed into one auxiliary column.
const GROUP: usize = 8;
const GROUPS: usize = (PORTS + CONST_PORTS).div_ceil(GROUP);
/// Auxiliary trace width in extension columns: the groups and the running sum.
pub const RECURSION_AUX_WIDTH: usize = GROUPS + 1;

// What `stark-soundness` reads: the largest shapes a tree admits.

/// Rows of the longest circuit or child, as a power of two.
pub const RECURSION_MAX_LOG_ROWS: usize = 20;
/// Openings of the widest child, all commitments together: a column opened at
/// two points counts twice, because the low-degree test batches one quotient,
/// with a power of the challenge of its own, per column and point. The widest
/// child is the Keccak window of the signature stamp, 5324 openings.
pub const MAX_CHILD_OPENINGS: usize = 6144;
/// Ports of the recursion bus per row.
const RECURSION_BUS_PORTS: usize = 37;
/// Fields of one port: the address and three value limbs.
const RECURSION_BUS_FIELDS: usize = 4;
const _: () = {
    assert!(PORTS + CONST_PORTS == RECURSION_BUS_PORTS);
    assert!(RECURSION_BUS_FIELDS == 4);
};

/// A linear form over the state and S-box columns.
#[derive(Clone)]
struct Form {
    coefficients: Vec<F>,
    constant: F,
}

impl Form {
    fn column(index: usize) -> Self {
        let mut coefficients = vec![F::ZERO; WIDTH + SBOXES];
        coefficients[index] = F::ONE;
        Self {
            coefficients,
            constant: F::ZERO,
        }
    }

    fn terms(&self) -> impl Iterator<Item = (usize, F)> + '_ {
        self.coefficients
            .iter()
            .copied()
            .enumerate()
            .filter(|(_, c)| *c != F::ZERO)
    }
}

/// The input of every S-box and the output lanes, as linear forms.
struct Forms {
    sbox_inputs: Vec<Form>,
    outputs: Vec<Form>,
}

/// The permutation with every linear layer composed: the partial rounds keep
/// eleven lanes without an S-box, and expanding them round by round inside
/// the constraints would cost a matrix product per round.
fn forms() -> &'static Forms {
    static FORMS: OnceLock<Forms> = OnceLock::new();
    FORMS.get_or_init(|| {
        let mut state: Vec<Form> = (0..WIDTH).map(|i| Form::column(STATE + i)).collect();
        let mut sbox_inputs = Vec::with_capacity(SBOXES);
        for (round, constants) in POSEIDON_RC_FULL.iter().enumerate() {
            for (lane, c) in state.iter_mut().zip(constants) {
                lane.constant += F::from_u64(*c);
            }
            let partial = (FULL_HALF..FULL_HALF + PARTIAL).contains(&round);
            let boxed = if partial { 1 } else { WIDTH };
            for lane in state.iter_mut().take(boxed) {
                let column = SBOX + sbox_inputs.len();
                sbox_inputs.push(core::mem::replace(lane, Form::column(column)));
            }
            state = POSEIDON_MDS
                .iter()
                .map(|row| {
                    let mut sum = Form {
                        coefficients: vec![F::ZERO; WIDTH + SBOXES],
                        constant: F::ZERO,
                    };
                    for (m, lane) in row.iter().zip(&state) {
                        let m = F::from_u64(*m);
                        for (a, b) in sum.coefficients.iter_mut().zip(&lane.coefficients) {
                            *a += m * *b;
                        }
                        sum.constant += m * lane.constant;
                    }
                    sum
                })
                .collect();
        }
        Forms {
            sbox_inputs,
            outputs: state,
        }
    })
}

/// Fill the S-box columns of one main row from its state columns.
pub(super) fn fill_sboxes(cells: &mut [F]) {
    for (i, form) in forms().sbox_inputs.iter().enumerate() {
        let input: F = form.terms().map(|(c, k)| k * cells[c]).sum::<F>() + form.constant;
        cells[SBOX + i] = input.exp_u64(7);
    }
}

/// The recursion AIR. The prover holds the preprocessed trace; a verifier
/// holds its commitment and leaves it out.
#[derive(Clone, Default)]
pub struct RecursionAir {
    preprocessed: Option<Arc<RowMajorMatrix<F>>>,
}

impl RecursionAir {
    pub(super) fn with_circuit(preprocessed: Arc<RowMajorMatrix<F>>) -> Self {
        Self {
            preprocessed: Some(preprocessed),
        }
    }
}

impl<Fd: Field> BaseAir<Fd> for RecursionAir {
    fn width(&self) -> usize {
        MAIN_WIDTH
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<Fd>> {
        self.preprocessed.as_ref().map(|pre| {
            RowMajorMatrix::new(
                pre.values
                    .iter()
                    .map(|v| Fd::from_u64(v.as_canonical_u64()))
                    .collect(),
                PRE_WIDTH,
            )
        })
    }

    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        Vec::new()
    }

    fn num_public_values(&self) -> usize {
        DIGEST
    }
}

impl<AB: PermutationAirBuilder> Air<AB> for RecursionAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local: Vec<AB::Expr> = main.current_slice().iter().map(|v| (*v).into()).collect();
        let next: Vec<AB::Expr> = main.next_slice().iter().map(|v| (*v).into()).collect();
        let pre: Vec<AB::Expr> = builder
            .preprocessed()
            .current_slice()
            .iter()
            .map(|v| (*v).into())
            .collect();
        let constant = |v: F| AB::Expr::from(AB::F::from_u64(v.as_canonical_u64()));
        let evaluate = |form: &Form| {
            form.terms()
                .fold(constant(form.constant), |acc, (column, k)| {
                    acc + local[column].clone() * constant(k)
                })
        };
        let ext = |row: &[AB::Expr], at: usize| -> [AB::Expr; 3] {
            core::array::from_fn(|i| row[at + i].clone())
        };
        // `X^3 = X + 1`.
        let mul = |a: &[AB::Expr; 3], b: &[AB::Expr; 3]| -> [AB::Expr; 3] {
            let p = |i: usize, j: usize| a[i].clone() * b[j].clone();
            let x3 = p(1, 2) + p(2, 1);
            let x4 = p(2, 2);
            [
                p(0, 0) + x3.clone(),
                p(0, 1) + p(1, 0) + x3 + x4.clone(),
                p(0, 2) + p(1, 1) + p(2, 0) + x4,
            ]
        };

        // The permutation.
        for (i, form) in forms().sbox_inputs.iter().enumerate() {
            let input = evaluate(form);
            let cube = input.clone() * input.clone() * input.clone();
            builder.assert_eq(cube.clone() * cube * input, local[SBOX + i].clone());
        }
        let out: Vec<AB::Expr> = forms().outputs.iter().map(evaluate).collect();

        // The arithmetic slots.
        for slot in 0..ALU_SLOTS {
            let port = |j: usize| ext(&local, ALU + 3 * (slot * ALU_PORTS + j));
            let (a, b, c, d) = (port(0), port(1), port(2), port(3));
            let product = mul(&a, &b);
            for ((p, c), d) in product.into_iter().zip(c).zip(d) {
                builder.assert_zero(p + c - d);
            }
        }

        // The public values sit on the first slot of the first row.
        let public: Vec<AB::Expr> = builder
            .public_values()
            .iter()
            .map(|v| (*v).into())
            .collect();
        for (i, value) in public.into_iter().enumerate() {
            builder
                .when_first_row()
                .assert_eq(local[ALU + i].clone(), value);
        }

        // The powers of the batch challenge.
        let power = |row: &[AB::Expr], i: usize| ext(row, POW + 3 * (i - 1));
        for (i, a, b) in [(2, 1, 1), (3, 2, 1), (4, 2, 2)] {
            let product = mul(&power(&local, a), &power(&local, b));
            for (p, v) in product.into_iter().zip(power(&local, i)) {
                builder.assert_zero(p - v);
            }
        }

        // Where the next permutation takes its state from.
        let flag = |at: usize| pre[at].clone();
        for lane in 0..RATE {
            builder.when_transition().assert_zero(
                flag(P_F_ENFORCED + lane)
                    * (next[STATE + lane].clone() - flag(P_F_RATE) * out[lane].clone()),
            );
        }
        for lane in RATE..WIDTH {
            let k = if lane == RATE {
                flag(P_F_K)
            } else {
                AB::Expr::ZERO
            };
            builder
                .when_transition()
                .assert_zero(next[STATE + lane].clone() - flag(P_F_CAP) * out[lane].clone() - k);
        }
        // A Merkle step keeps the running digest on the side the bit names;
        // the other side is the sibling.
        for lane in 0..DIGEST {
            let bit = next[BIT].clone();
            let left = next[STATE + lane].clone() - out[lane].clone();
            let right = next[STATE + DIGEST + lane].clone() - out[lane].clone();
            builder
                .when_transition()
                .assert_zero(flag(P_F_PATH) * (left.clone() + bit * (right - left)));
        }

        // The folded leaf: `acc' = acc + A * sum(alpha^j * lane_j)` over the
        // lanes the leaf fills, and `A' = A * alpha^8`.
        let half = |offset: usize| -> [AB::Expr; 3] {
            let lane = |j: usize| {
                next[STATE + offset + j].clone() * (AB::Expr::ONE - flag(P_F_ENFORCED + offset + j))
            };
            let powers: [[AB::Expr; 3]; 3] = core::array::from_fn(|i| power(&next, i + 1));
            core::array::from_fn(|i| {
                let first = if i == 0 { lane(0) } else { AB::Expr::ZERO };
                powers
                    .iter()
                    .enumerate()
                    .fold(first, |acc, (j, p)| acc + p[i].clone() * lane(j + 1))
            })
        };
        let high = mul(&power(&next, 4), &half(4));
        let low = half(0);
        let sum = core::array::from_fn(|i| low[i].clone() + high[i].clone());
        let term = mul(&ext(&next, FOLD_A), &sum);
        let alpha8 = mul(&power(&local, 4), &power(&local, 4));
        let advanced = mul(&ext(&local, FOLD_A), &alpha8);
        for i in 0..3 {
            let one = if i == 0 {
                AB::Expr::ONE
            } else {
                AB::Expr::ZERO
            };
            builder.when_transition().assert_zero(
                flag(P_F_FOLD)
                    * (next[ACC + i].clone()
                        - flag(P_F_CONT) * local[ACC + i].clone()
                        - term[i].clone()),
            );
            builder
                .when_transition()
                .assert_zero(flag(P_F_CONT) * (next[FOLD_A + i].clone() - advanced[i].clone()));
            builder
                .when_transition()
                .assert_zero((flag(P_F_FOLD) - flag(P_F_CONT)) * (next[FOLD_A + i].clone() - one));
        }

        // The bus.
        let perm = builder.permutation();
        let (perm_local, perm_next) = (perm.current_slice().to_vec(), perm.next_slice().to_vec());
        let challenges: Vec<AB::ExprEF> = builder
            .permutation_randomness()
            .iter()
            .map(|r| (*r).into())
            .collect();
        let (Some(gamma), Some(beta)) = (challenges.first(), challenges.get(1)) else {
            return;
        };
        let beta2 = beta.clone() * beta.clone();
        let beta3 = beta2.clone() * beta.clone();
        let zero = AB::Expr::ZERO;
        let mut fractions: Vec<(AB::Expr, AB::ExprEF)> = Vec::with_capacity(PORTS + CONST_PORTS);
        let mut push = |address: AB::Expr, multiplicity: AB::Expr, value: [AB::Expr; 3]| {
            let [v0, v1, v2] = value;
            let key = AB::ExprEF::from(address)
                + beta.clone() * AB::ExprEF::from(v0)
                + beta2.clone() * AB::ExprEF::from(v1)
                + beta3.clone() * AB::ExprEF::from(v2);
            fractions.push((multiplicity, gamma.clone() - key));
        };
        let base = |v: &AB::Expr| [v.clone(), zero.clone(), zero.clone()];
        for index in 0..PORTS {
            let value = match index {
                i if i < PORT_OUT => base(&local[STATE + i]),
                i if i < PORT_BIT => base(&out[i - PORT_OUT]),
                PORT_BIT => base(&local[BIT]),
                PORT_ALPHA => ext(&local, POW),
                PORT_ACC => ext(&local, ACC),
                i => ext(&local, ALU + 3 * (i - PORT_ALU)),
            };
            let at = P_PORTS + 2 * index;
            push(pre[at].clone(), pre[at + 1].clone(), value);
        }
        for slot in 0..CONST_PORTS {
            let at = P_CONST + 5 * slot;
            push(pre[at].clone(), pre[at + 1].clone(), ext(&pre, at + 2));
        }
        let mut row_sum = AB::ExprEF::ZERO;
        for (group, column) in fractions.chunks(GROUP).zip(&perm_local) {
            let column: AB::ExprEF = (*column).into();
            // `column * prod(d) = sum(m_i * prod(d_j, j != i))`.
            let mut prefix = vec![AB::ExprEF::ONE];
            for (_, d) in group {
                let last = prefix.last().cloned().unwrap_or(AB::ExprEF::ONE);
                prefix.push(last * d.clone());
            }
            let mut suffix = AB::ExprEF::ONE;
            let mut numerator = AB::ExprEF::ZERO;
            for ((m, d), before) in group.iter().zip(&prefix).rev() {
                numerator += before.clone() * suffix.clone() * AB::ExprEF::from(m.clone());
                suffix *= d.clone();
            }
            builder.assert_zero_ext(column.clone() * suffix - numerator);
            row_sum += column;
        }
        let running: AB::ExprEF = perm_local[GROUPS].into();
        let running_next: AB::ExprEF = perm_next[GROUPS].into();
        builder.when_first_row().assert_zero_ext(running.clone());
        builder
            .when_transition()
            .assert_zero_ext(running_next - running.clone() - row_sum.clone());
        builder.when_last_row().assert_zero_ext(running + row_sum);
    }
}

/// The auxiliary trace: the group sums of every row and their running sum.
pub(super) fn aux_trace(
    main: &RowMajorMatrix<F>,
    pre: &RowMajorMatrix<F>,
    challenges: &[EF],
) -> RowMajorMatrix<F> {
    let gamma = challenges.first().copied().unwrap_or(EF::ZERO);
    let beta = challenges.get(1).copied().unwrap_or(EF::ZERO);
    let (beta2, beta3) = (beta * beta, beta * beta * beta);
    let outputs = &forms().outputs;
    let mut columns: Vec<EF> = main
        .values
        .par_chunks(MAIN_WIDTH)
        .zip(pre.values.par_chunks(PRE_WIDTH))
        .flat_map_iter(|(local, pre)| {
            let out = |lane: usize| {
                let form = &outputs[lane];
                form.terms().map(|(c, k)| k * local[c]).sum::<F>() + form.constant
            };
            let ext = |row: &[F], at: usize| [row[at], row[at + 1], row[at + 2]];
            let base = |v: F| [v, F::ZERO, F::ZERO];
            let port = |index: usize| match index {
                i if i < PORT_OUT => base(local[STATE + i]),
                i if i < PORT_BIT => base(out(i - PORT_OUT)),
                PORT_BIT => base(local[BIT]),
                PORT_ALPHA => ext(local, POW),
                PORT_ACC => ext(local, ACC),
                i if i < PORTS => ext(local, ALU + 3 * (i - PORT_ALU)),
                i => ext(pre, P_CONST + 5 * (i - PORTS) + 2),
            };
            let (multiplicities, denominators): (Vec<F>, Vec<EF>) = (0..PORTS + CONST_PORTS)
                .map(|index| {
                    let at = if index < PORTS {
                        P_PORTS + 2 * index
                    } else {
                        P_CONST + 5 * (index - PORTS)
                    };
                    let [v0, v1, v2] = port(index);
                    let key = beta * v0 + beta2 * v1 + beta3 * v2 + pre[at];
                    (pre[at + 1], gamma - key)
                })
                .unzip();
            let inverses = batch_multiplicative_inverse(&denominators);
            let mut row: Vec<EF> = multiplicities
                .chunks(GROUP)
                .zip(inverses.chunks(GROUP))
                .map(|(m, i)| m.iter().zip(i).map(|(m, i)| *i * *m).sum())
                .collect();
            row.push(EF::ZERO);
            row
        })
        .collect();
    let mut running = EF::ZERO;
    for row in columns.chunks_mut(RECURSION_AUX_WIDTH) {
        let sum: EF = row.iter().take(GROUPS).copied().sum();
        row[GROUPS] = running;
        running += sum;
    }
    let flat = columns
        .iter()
        .flat_map(|v| {
            let coefficients: &[F] = v.as_basis_coefficients_slice();
            coefficients.to_vec()
        })
        .collect();
    RowMajorMatrix::new(flat, 3 * RECURSION_AUX_WIDTH)
}
