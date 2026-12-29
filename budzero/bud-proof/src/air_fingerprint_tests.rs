//! The value of every constraint of [`BudAir`] at fixed pseudo-random points.
//!
//! The circuit is consensus: two nodes with different constraints accept
//! different proofs. The forgery tests show that a wrong row is refused. This
//! one shows that no constraint moved, also where a changed sign or weight
//! leaves the honest and the forged rows of those tests as they are.

use crate::bud_stark::AuxWindow;
use crate::plonky3_air::{BudAir, AUX_WIDTH, PREPROCESSED_WIDTH, TRACE_WIDTH};
use p3_air::{Air, AirBuilder, ExtensionBuilder, PermutationAirBuilder, RowWindow};
use p3_field::PrimeCharacteristicRing;
use p3_goldilocks::Goldilocks;

/// More than any program's public values.
const PUBLIC_VALUES: usize = 128;

/// Field elements from a splitmix64 stream.
fn points(seed: u64, n: usize) -> Vec<Goldilocks> {
    (1..=n as u64)
        .map(|i| {
            let mut z = seed.wrapping_add(i.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            Goldilocks::from_u64(z ^ (z >> 31))
        })
        .collect()
}

/// Folds what the constraints evaluate to, in order.
struct Fingerprint<'a> {
    main: RowWindow<'a, Goldilocks>,
    preprocessed: RowWindow<'a, Goldilocks>,
    public_values: &'a [Goldilocks],
    selectors: [Goldilocks; 3],
    permutation: AuxWindow<Goldilocks>,
    randomness: &'a [Goldilocks],
    count: usize,
    fold: Goldilocks,
}

impl Fingerprint<'_> {
    fn take(&mut self, value: Goldilocks, kind: u64) {
        self.count += 1;
        let base = Goldilocks::from_u64(0x0123_4567_89AB_CDEF);
        self.fold = (self.fold * base + value) * base + Goldilocks::from_u64(kind);
    }
}

impl<'a> AirBuilder for Fingerprint<'a> {
    type F = Goldilocks;
    type Expr = Goldilocks;
    type Var = Goldilocks;
    type PreprocessedWindow = RowWindow<'a, Goldilocks>;
    type MainWindow = RowWindow<'a, Goldilocks>;
    type PublicVar = Goldilocks;
    type PeriodicVar = Goldilocks;

    fn main(&self) -> Self::MainWindow {
        self.main
    }

    fn preprocessed(&self) -> &Self::PreprocessedWindow {
        &self.preprocessed
    }

    fn is_first_row(&self) -> Goldilocks {
        self.selectors[0]
    }

    fn is_last_row(&self) -> Goldilocks {
        self.selectors[1]
    }

    fn is_transition(&self) -> Goldilocks {
        self.selectors[2]
    }

    fn is_transition_window(&self, _size: usize) -> Goldilocks {
        self.selectors[2]
    }

    fn assert_zero<I: Into<Goldilocks>>(&mut self, x: I) {
        self.take(x.into(), 1);
    }

    fn public_values(&self) -> &[Goldilocks] {
        self.public_values
    }
}

impl ExtensionBuilder for Fingerprint<'_> {
    type EF = Goldilocks;
    type ExprEF = Goldilocks;
    type VarEF = Goldilocks;

    fn assert_zero_ext<I: Into<Goldilocks>>(&mut self, x: I) {
        self.take(x.into(), 2);
    }
}

impl PermutationAirBuilder for Fingerprint<'_> {
    type MP = AuxWindow<Goldilocks>;
    type RandomVar = Goldilocks;
    type PermutationVar = Goldilocks;

    fn permutation(&self) -> Self::MP {
        AuxWindow {
            current: self.permutation.current.clone(),
            next: self.permutation.next.clone(),
        }
    }

    fn permutation_randomness(&self) -> &[Goldilocks] {
        self.randomness
    }

    fn permutation_values(&self) -> &[Goldilocks] {
        &[]
    }
}

/// How many constraints there are, and their fold, with `random` challenges
/// and `current` and `next` cells of the permutation rows.
fn fingerprint(random: usize, current: usize, next: usize) -> (usize, u64) {
    use p3_field::PrimeField64;
    let air = BudAir {
        num_steps: 1,
        program: vec![0],
        hiding: false,
    };
    let mut out = (0, Goldilocks::ZERO);
    // Two points: a change that one point happens to hide shows at the other.
    for seed in [1u64, 2] {
        let main = points(seed << 8, 2 * TRACE_WIDTH);
        let preprocessed = points(seed << 8 | 1, 2 * PREPROCESSED_WIDTH);
        let public_values = points(seed << 8 | 2, PUBLIC_VALUES);
        let selectors = points(seed << 8 | 3, 3);
        let permutation = points(seed << 8 | 4, 2 * AUX_WIDTH);
        let randomness = points(seed << 8 | 5, 4);
        let (cur, nxt) = main.split_at(TRACE_WIDTH);
        let (pre_cur, pre_nxt) = preprocessed.split_at(PREPROCESSED_WIDTH);
        let mut builder = Fingerprint {
            main: RowWindow::from_two_rows(cur, nxt),
            preprocessed: RowWindow::from_two_rows(pre_cur, pre_nxt),
            public_values: &public_values,
            selectors: [selectors[0], selectors[1], selectors[2]],
            permutation: AuxWindow {
                current: permutation[..current].to_vec(),
                next: permutation[AUX_WIDTH..AUX_WIDTH + next].to_vec(),
            },
            randomness: &randomness[..random],
            count: 0,
            fold: out.1,
        };
        Air::eval(&air, &mut builder);
        out = (builder.count, builder.fold);
    }
    (out.0, out.1.as_canonical_u64())
}

#[test]
fn the_constraints_of_the_circuit_are_the_pinned_ones() {
    // A change here is a change of the circuit: every node and every verifier
    // has to take it at the same height.
    assert_eq!(
        fingerprint(3, AUX_WIDTH, AUX_WIDTH),
        (1580, 10_978_110_496_896_843_385)
    );
    let without = fingerprint(0, 0, 0);
    assert_eq!(without, (1561, 16_204_040_255_637_263_794));
    // The tables need all three parts. With one missing they are not there,
    // and nothing reads past its end.
    for (random, current, next) in [
        (2, AUX_WIDTH, AUX_WIDTH),
        (3, AUX_WIDTH - 1, AUX_WIDTH),
        (3, AUX_WIDTH, AUX_WIDTH - 1),
    ] {
        assert_eq!(fingerprint(random, current, next), without);
    }
}
