//! Exact BFT quorum arithmetic on `u128`.
//!
//! Every function here has a twin of the same name in
//! `verify/rattle/quorum/src/lib.rt`, whose contracts the Rattle compiler
//! proves over unbounded naturals:
//!
//! | Function | Proved property (for every `u128` input) |
//! |---|---|
//! | [`strict_two_thirds_threshold`] | `2·total < 3·r` and `3·r ≤ 2·total + 3` (the least such `r`) |
//! | `two_thirds_threshold` (private, behind [`reaches_two_thirds`]) | `2·total ≤ 3·r` and `3·r < 2·total + 3` (the least such `r`) |
//! | [`has_strict_two_thirds`] | `total > 0 ∧ 3·signed > 2·total` |
//! | [`reaches_two_thirds`] | `total > 0 ∧ 3·weight ≥ 2·total` |
//! | [`exceeds_one_third`] | `total > 0 ∧ 3·weight > total` |
//!
//! They replace `saturating_mul(3) > saturating_mul(2)` comparisons, which
//! change meaning once a product saturates: with `total > u128::MAX / 2`,
//! `weight.saturating_mul(3) >= total.saturating_mul(2)` accepts any
//! `weight > u128::MAX / 3`, which can be well under two thirds of `total`.
//! None of these functions multiplies, so none can overflow.

/// The least weight `w` with `3·w > 2·total`: a strict two-thirds quorum.
///
/// Writing `total = 3q + r`, it is `2q + 1` for `r < 2` and `2q + 2` for
/// `r = 2`; both are at most `total + 1`, and `2q + 2 ≤ total` when `r = 2`.
#[must_use]
pub const fn strict_two_thirds_threshold(total: u128) -> u128 {
    let q = total / 3;
    if total % 3 == 2 {
        2 * q + 2
    } else {
        2 * q + 1
    }
}

/// The least weight `w` with `3·w ≥ 2·total`: at least two thirds.
#[must_use]
const fn two_thirds_threshold(total: u128) -> u128 {
    2 * (total / 3) + total % 3
}

/// Whether `signed` is strictly more than two thirds of a nonzero `total`.
#[must_use]
pub const fn has_strict_two_thirds(signed: u128, total: u128) -> bool {
    total > 0 && signed >= strict_two_thirds_threshold(total)
}

/// Whether `weight` is at least two thirds of a nonzero `total`.
#[must_use]
pub const fn reaches_two_thirds(weight: u128, total: u128) -> bool {
    total > 0 && weight >= two_thirds_threshold(total)
}

/// Whether `weight` is strictly more than one third of a nonzero `total`.
#[must_use]
pub const fn exceeds_one_third(weight: u128, total: u128) -> bool {
    total > 0 && weight > total / 3
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `x·k` as an exact 256-bit (high, low) pair, by `k` carrying additions.
    fn wide(x: u128, k: u128) -> (u128, u128) {
        let (mut hi, mut lo) = (0u128, 0u128);
        for _ in 0..k {
            let (sum, carried) = lo.overflowing_add(x);
            lo = sum;
            hi += u128::from(carried);
        }
        (hi, lo)
    }

    fn edges() -> Vec<u128> {
        let mut v: Vec<u128> = (0..64).collect();
        for base in [u128::MAX / 3, u128::MAX / 2, u128::MAX / 3 * 2, u128::MAX] {
            for d in 0..6u128 {
                v.push(base.saturating_sub(d));
                v.push(base.saturating_add(d));
            }
        }
        v.push(u128::from(u64::MAX));
        v.push((i64::MAX as u128) / 8);
        v
    }

    #[test]
    fn thresholds_are_the_least_weights_with_their_property() {
        for total in edges() {
            let s = strict_two_thirds_threshold(total);
            assert!(wide(s, 3) > wide(total, 2), "strict above, total {total}");
            if s > 0 {
                assert!(
                    wide(s - 1, 3) <= wide(total, 2),
                    "strict least, total {total}"
                );
            }
            let t = two_thirds_threshold(total);
            assert!(
                wide(t, 3) >= wide(total, 2),
                "at-least above, total {total}"
            );
            if t > 0 {
                assert!(
                    wide(t - 1, 3) < wide(total, 2),
                    "at-least least, total {total}"
                );
            }
        }
    }

    #[test]
    fn predicates_match_the_exact_inequalities() {
        let points = edges();
        for &total in &points {
            for &w in &points {
                let pos = total > 0;
                assert_eq!(
                    has_strict_two_thirds(w, total),
                    pos && wide(w, 3) > wide(total, 2)
                );
                assert_eq!(
                    reaches_two_thirds(w, total),
                    pos && wide(w, 3) >= wide(total, 2)
                );
                assert_eq!(
                    exceeds_one_third(w, total),
                    pos && wide(w, 3) > wide(total, 1)
                );
            }
        }
    }

    /// The case that the saturating form got wrong: 0.6·MAX total, 0.34·MAX weight.
    #[test]
    fn a_third_of_a_huge_total_is_not_two_thirds() {
        let total = u128::MAX / 10 * 6;
        let weight = u128::MAX / 100 * 34;
        assert!(
            weight.saturating_mul(3) >= total.saturating_mul(2),
            "the old form accepts it"
        );
        assert!(!reaches_two_thirds(weight, total));
        assert!(!has_strict_two_thirds(weight, total));
    }

    #[test]
    fn small_totals_match_bft_folklore() {
        assert_eq!(strict_two_thirds_threshold(3), 3);
        assert_eq!(strict_two_thirds_threshold(4), 3);
        assert_eq!(strict_two_thirds_threshold(7), 5);
        assert_eq!(strict_two_thirds_threshold(100), 67);
        assert_eq!(two_thirds_threshold(3), 2);
        assert_eq!(two_thirds_threshold(100), 67);
        assert_eq!(two_thirds_threshold(99), 66);
        assert_eq!(strict_two_thirds_threshold(0), 1);
        assert_eq!(
            strict_two_thirds_threshold(u128::MAX),
            u128::MAX / 3 * 2 + 1
        );
    }
}
