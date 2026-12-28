use p3_air::{AirBuilder, ExtensionBuilder, RowWindow, WindowAccess};
use p3_field::{Algebra, BasedVectorSpace, PrimeCharacteristicRing};
use p3_matrix::dense::RowMajorMatrixView;
use p3_matrix::stack::ViewPair;

use crate::bud_stark::{PackedChallenge, PackedVal, StarkGenericConfig, Val};

/// This type is exposed for the callers of `ProverConstraintFolder`.
#[derive(Clone, Debug)]
pub struct AuxWindow<T> {
    pub current: Vec<T>,
    pub next: Vec<T>,
}

impl<T> WindowAccess<T> for AuxWindow<T> {
    fn current_slice(&self) -> &[T] {
        &self.current
    }
    fn next_slice(&self) -> &[T] {
        &self.next
    }
}

fn pack_aux_base_row<SC: StarkGenericConfig>(row: &[PackedVal<SC>]) -> Vec<PackedChallenge<SC>> {
    let dim = <PackedChallenge<SC> as BasedVectorSpace<PackedVal<SC>>>::DIMENSION;
    assert_eq!(
        row.len() % dim,
        0,
        "aux trace width must be a multiple of extension dimension"
    );

    row.chunks_exact(dim)
        .map(|chunk| PackedChallenge::<SC>::from_basis_coefficients_fn(|i| chunk[i]))
        .collect()
}

fn recompose_aux_opening_row<SC: StarkGenericConfig>(row: &[SC::Challenge]) -> Vec<SC::Challenge> {
    let dim = <SC::Challenge as BasedVectorSpace<Val<SC>>>::DIMENSION;
    assert_eq!(
        row.len() % dim,
        0,
        "aux opening width must be a multiple of extension dimension"
    );

    row.chunks_exact(dim)
        .map(|chunk| {
            chunk
                .iter()
                .enumerate()
                .map(|(i, &coeff)| {
                    SC::Challenge::ith_basis_element(i).map_or(SC::Challenge::ZERO, |b| b * coeff)
                })
                .sum()
        })
        .collect()
}

/// Packed constraint folder for SIMD-optimized prover evaluation.
///
/// Uses packed types to evaluate constraints on multiple domain points simultaneously.
///
/// Collects constraints during `air.eval` into separate base/ext vectors, then
/// Combines them in [`Self::finalize_constraints`] using decomposed alpha powers and
/// `packed_linear_combination` for efficient SIMD accumulation.
#[derive(Debug)]
pub struct ProverConstraintFolder<'a, SC: StarkGenericConfig> {
    /// The [`RowMajorMatrixView`] containing rows on which the constraint polynomial is evaluated.
    pub main: RowMajorMatrixView<'a, PackedVal<SC>>,
    /// The auxiliary trace as a [`RowMajorMatrixView`].
    pub aux: RowMajorMatrixView<'a, PackedVal<SC>>,
    /// The preprocessed columns as a [`RowMajorMatrixView`].
    /// Zero-width when the AIR has no preprocessed trace.
    pub preprocessed: RowMajorMatrixView<'a, PackedVal<SC>>,
    /// Pre-built window over the preprocessed columns.
    pub preprocessed_window: RowWindow<'a, PackedVal<SC>>,
    /// Random challenges drawn after main trace commitment.
    pub random: &'a [SC::Challenge],
    /// Public inputs to the [AIR](`p3_air::Air`) implementation.
    pub public_values: &'a [Val<SC>],
    /// Evaluations of the first-row selector polynomial.
    /// Non-zero only on the first trace row.
    pub is_first_row: PackedVal<SC>,
    /// Evaluations of the last-row selector polynomial.
    /// Non-zero only on the last trace row.
    pub is_last_row: PackedVal<SC>,
    /// Evaluations of the transition selector polynomial.
    /// Zero only on the last trace row.
    pub is_transition: PackedVal<SC>,
    /// Base-field alpha powers, reordered to match base constraint emission order.
    /// `base_alpha_powers[d][j]` = d-th basis coefficient of alpha power for j-th base constraint.
    pub base_alpha_powers: &'a [Vec<Val<SC>>],
    /// Extension-field alpha powers, reordered to match ext constraint emission order.
    pub ext_alpha_powers: &'a [SC::Challenge],
    /// Collected base-field constraints for this row
    pub base_constraints: Vec<PackedVal<SC>>,
    /// Collected extension-field constraints for this row
    pub ext_constraints: Vec<PackedChallenge<SC>>,
    /// Current constraint index being processed (debug-only bookkeeping)
    pub constraint_index: usize,
    /// Total number of constraints in the AIR (debug-only bookkeeping)
    pub constraint_count: usize,
}

/// Handles constraint verification for the verifier in a STARK system.
///
/// Similar to [`ProverConstraintFolder`] but operates on committed values rather than the full trace,
/// Using a more efficient accumulation method for verification.
#[derive(Debug)]
pub struct VerifierConstraintFolder<'a, SC: StarkGenericConfig> {
    /// Pair of consecutive rows from the committed polynomial evaluations as a [`ViewPair`].
    pub main: ViewPair<'a, SC::Challenge>,
    /// Pair of consecutive rows from the committed auxiliary trace.
    pub aux: ViewPair<'a, SC::Challenge>,
    /// The preprocessed columns as a [`ViewPair`].
    /// Zero-width when the AIR has no preprocessed trace.
    pub preprocessed: ViewPair<'a, SC::Challenge>,
    /// Pre-built window over the preprocessed columns.
    pub preprocessed_window: RowWindow<'a, SC::Challenge>,
    /// Random challenges drawn after main trace commitment.
    pub random: &'a [SC::Challenge],
    /// Public values that are inputs to the computation
    pub public_values: &'a [Val<SC>],
    /// Evaluations of the first-row selector polynomial.
    /// Non-zero only on the first trace row.
    pub is_first_row: SC::Challenge,
    /// Evaluations of the last-row selector polynomial.
    /// Non-zero only on the last trace row.
    pub is_last_row: SC::Challenge,
    /// Evaluations of the transition selector polynomial.
    /// Zero only on the last trace row.
    pub is_transition: SC::Challenge,
    /// Single challenge value used for constraint combination
    pub alpha: SC::Challenge,
    /// Running accumulator for all constraints
    pub accumulator: SC::Challenge,
}

impl<SC: StarkGenericConfig> ProverConstraintFolder<'_, SC> {
    /// Combine all collected constraints with their pre-computed alpha powers.
    ///
    /// Base constraints use [`Algebra::batched_linear_combination`] per basis dimension,
    /// Decomposing the extension-field multiply into D base-field SIMD dot products.
    /// Extension constraints use the same method with scalar EF coefficients.
    ///
    /// We keep base and extension constraints separate because the base constraints can
    /// Stay in the base field and use packed SIMD arithmetic. Decomposing EF powers of
    /// `alpha` into base-field coordinates turns the base-field fold into a small number
    /// Of packed dot-products, avoiding repeated cross-field promotions.
    #[inline]
    pub fn finalize_constraints(&self) -> PackedChallenge<SC> {
        debug_assert_eq!(self.constraint_index, self.constraint_count);

        let base = &self.base_constraints;
        let base_powers = self.base_alpha_powers;
        let acc = PackedChallenge::<SC>::from_basis_coefficients_fn(|d| {
            PackedVal::<SC>::batched_linear_combination(base, &base_powers[d])
        });
        acc + PackedChallenge::<SC>::batched_linear_combination(
            &self.ext_constraints,
            self.ext_alpha_powers,
        )
    }
}

impl<'a, SC: StarkGenericConfig> AirBuilder for ProverConstraintFolder<'a, SC> {
    type F = Val<SC>;
    type Expr = PackedVal<SC>;
    type Var = PackedVal<SC>;
    type PreprocessedWindow = RowWindow<'a, PackedVal<SC>>;
    type MainWindow = RowWindow<'a, PackedVal<SC>>;
    type PublicVar = Val<SC>;
    type PeriodicVar = PackedVal<SC>;

    #[inline]
    fn is_transition(&self) -> Self::Expr {
        self.is_transition
    }

    #[inline]
    fn main(&self) -> Self::MainWindow {
        RowWindow::from_view(&self.main)
    }

    fn preprocessed(&self) -> &Self::PreprocessedWindow {
        &self.preprocessed_window
    }

    #[inline]
    fn is_first_row(&self) -> Self::Expr {
        self.is_first_row
    }

    #[inline]
    fn is_last_row(&self) -> Self::Expr {
        self.is_last_row
    }

    #[inline]
    fn is_transition_window(&self, size: usize) -> Self::Expr {
        assert!(size <= 2, "only two-row windows are supported, got {size}");
        self.is_transition
    }

    #[inline]
    fn assert_zero<I: Into<Self::Expr>>(&mut self, x: I) {
        self.base_constraints.push(x.into());
        self.constraint_index += 1;
    }

    #[inline]
    fn assert_zeros<const N: usize, I: Into<Self::Expr>>(&mut self, array: [I; N]) {
        let expr_array = array.map(Into::into);
        self.base_constraints.extend(expr_array);
        self.constraint_index += N;
    }

    #[inline]
    fn public_values(&self) -> &[Self::PublicVar] {
        self.public_values
    }
}

impl<SC: StarkGenericConfig> ExtensionBuilder for ProverConstraintFolder<'_, SC> {
    type EF = SC::Challenge;
    type ExprEF = PackedChallenge<SC>;
    type VarEF = PackedChallenge<SC>;

    fn assert_zero_ext<I>(&mut self, x: I)
    where
        I: Into<Self::ExprEF>,
    {
        self.ext_constraints.push(x.into());
        self.constraint_index += 1;
    }
}

impl<SC: StarkGenericConfig> p3_air::PermutationAirBuilder for ProverConstraintFolder<'_, SC> {
    type MP = AuxWindow<PackedChallenge<SC>>;
    type RandomVar = SC::Challenge;
    type PermutationVar = PackedChallenge<SC>;

    fn permutation(&self) -> Self::MP {
        let aux = RowWindow::from_view(&self.aux);
        AuxWindow {
            current: pack_aux_base_row::<SC>(aux.current_slice()),
            next: pack_aux_base_row::<SC>(aux.next_slice()),
        }
    }

    fn permutation_randomness(&self) -> &[Self::RandomVar] {
        self.random
    }

    fn permutation_values(&self) -> &[Self::PermutationVar] {
        &[]
    }
}

impl<'a, SC: StarkGenericConfig> AirBuilder for VerifierConstraintFolder<'a, SC> {
    type F = Val<SC>;
    type Expr = SC::Challenge;
    type Var = SC::Challenge;
    type PreprocessedWindow = RowWindow<'a, SC::Challenge>;
    type MainWindow = RowWindow<'a, SC::Challenge>;
    type PublicVar = Val<SC>;
    type PeriodicVar = SC::Challenge;

    fn is_transition(&self) -> Self::Expr {
        self.is_transition
    }

    fn main(&self) -> Self::MainWindow {
        RowWindow::from_two_rows(self.main.top.values, self.main.bottom.values)
    }

    fn preprocessed(&self) -> &Self::PreprocessedWindow {
        &self.preprocessed_window
    }

    fn is_first_row(&self) -> Self::Expr {
        self.is_first_row
    }

    fn is_last_row(&self) -> Self::Expr {
        self.is_last_row
    }

    fn is_transition_window(&self, size: usize) -> Self::Expr {
        assert!(size <= 2, "only two-row windows are supported, got {size}");
        self.is_transition
    }

    fn assert_zero<I: Into<Self::Expr>>(&mut self, x: I) {
        self.accumulator *= self.alpha;
        self.accumulator += x.into();
    }

    fn public_values(&self) -> &[Self::PublicVar] {
        self.public_values
    }
}

impl<SC: StarkGenericConfig> ExtensionBuilder for VerifierConstraintFolder<'_, SC> {
    type EF = SC::Challenge;
    type ExprEF = SC::Challenge;
    type VarEF = SC::Challenge;

    fn assert_zero_ext<I>(&mut self, x: I)
    where
        I: Into<Self::ExprEF>,
    {
        self.accumulator *= self.alpha;
        self.accumulator += x.into();
    }
}

impl<SC: StarkGenericConfig> p3_air::PermutationAirBuilder for VerifierConstraintFolder<'_, SC> {
    type MP = AuxWindow<SC::Challenge>;
    type RandomVar = SC::Challenge;
    type PermutationVar = SC::Challenge;

    fn permutation(&self) -> Self::MP {
        AuxWindow {
            current: recompose_aux_opening_row::<SC>(self.aux.top.values),
            next: recompose_aux_opening_row::<SC>(self.aux.bottom.values),
        }
    }

    fn permutation_randomness(&self) -> &[Self::RandomVar] {
        self.random
    }

    fn permutation_values(&self) -> &[Self::PermutationVar] {
        &[]
    }
}

#[cfg(test)]
mod tests {
    use p3_air::PermutationAirBuilder;
    use p3_field::{BasedVectorSpace, PrimeCharacteristicRing};
    use p3_goldilocks::Goldilocks;
    use p3_matrix::dense::RowMajorMatrixView;

    use super::*;
    use crate::plonky3_prover::ChipStarkConfig;

    type Challenge = <ChipStarkConfig as StarkGenericConfig>::Challenge;

    #[test]
    fn aux_window_exposes_current_and_next_slices() {
        let win = AuxWindow {
            current: vec![1u64, 2, 3],
            next: vec![4u64, 5, 6],
        };
        assert_eq!(win.current_slice(), &[1, 2, 3]);
        assert_eq!(win.next_slice(), &[4, 5, 6]);
    }

    #[test]
    fn verifier_constraint_folder_accumulates_horner_polynomial() {
        let dim = <Challenge as BasedVectorSpace<Goldilocks>>::DIMENSION;
        let top_main = [Challenge::from_u64(10), Challenge::from_u64(20)];
        let bot_main = [Challenge::from_u64(30), Challenge::from_u64(40)];
        let top_aux = vec![Challenge::from_u64(1); dim];
        let bot_aux = vec![Challenge::from_u64(2); dim];
        let empty: [Challenge; 0] = [];
        let main = ViewPair::new(
            RowMajorMatrixView::new_row(&top_main),
            RowMajorMatrixView::new_row(&bot_main),
        );
        let aux = ViewPair::new(
            RowMajorMatrixView::new_row(&top_aux),
            RowMajorMatrixView::new_row(&bot_aux),
        );
        let preprocessed = ViewPair::new(
            RowMajorMatrixView::new(&empty, 0),
            RowMajorMatrixView::new(&empty, 0),
        );
        let preprocessed_window = RowWindow::from_two_rows(&empty, &empty);
        let pub_vals = [Goldilocks::from_u64(7)];
        let alpha = Challenge::from_u64(5);
        let mut folder = VerifierConstraintFolder::<ChipStarkConfig> {
            main,
            aux,
            preprocessed,
            preprocessed_window,
            random: &empty,
            public_values: &pub_vals,
            is_first_row: Challenge::ONE,
            is_last_row: Challenge::ZERO,
            is_transition: Challenge::ONE,
            alpha,
            accumulator: Challenge::ZERO,
        };
        folder.assert_zero(Goldilocks::from_u64(3));
        folder.assert_zero_ext(Challenge::from_u64(4));
        assert_eq!(
            folder.accumulator,
            Challenge::from_u64(3) * alpha + Challenge::from_u64(4)
        );
        assert_eq!(folder.public_values().len(), 1);
        let perm = folder.permutation();
        assert_eq!(perm.current_slice().len(), 1);
        assert_eq!(perm.next_slice().len(), 1);
    }
}
