/// Fixed-point denominator, mirroring `core::chain_config::FIXED_POINT_SCALE`.
///
/// It travels with the arithmetic below so the two copies of `penalty_for`
/// (this file and the proof crate) agree on the denominator as well as on the
/// expression: a denominator that drifted would make the mirror equal only on
/// paper.
pub const FIXED_POINT_SCALE: u64 = 1_000_000;

/// The penalty computation exactly as `core::chain_config::slash_penalty`
/// performs it (production slashing calls that function).
///
/// ```text
/// let quotient = (stake as u128 * ratio as u128) / FIXED_POINT_SCALE as u128;
/// // clamped to `stake` instead of narrowed with `as u64`
/// ```
#[must_use]
pub fn penalty_for(stake: u64, slash_ratio_fixed: u64) -> u64 {
    // The quotient is clamped to `stake` instead of being unwrapped into a
    // `u64`.
    //
    // The previous form was `try_from(...).expect(...)`, which asserted the
    // quotient always fits. It does not. At `stake = u64::MAX` and any ratio
    // above `FIXED_POINT_SCALE` the quotient exceeds `u64::MAX`, so the mirror
    // panicked while production, which spelled the same expression with
    // `as u64`, wrapped instead: `ratio = FIXED_POINT_SCALE + 1` turned a
    // 100.0001% slash into one that left 99.9999% of the bond standing. The
    // two copies did not agree, and the mirror test compared them only over
    // ratios at or below the ceiling, where they do. See B35.
    //
    // Clamping is also what makes the bound provable. Measured against the
    // same class of bitvector query Kani issues, negating `penalty <= stake`:
    //
    //     symbolic udiv, 128 bit       TIMEOUT at 120s
    //     symbolic product, no divide  TIMEOUT at  45s
    //     divide by a constant         TIMEOUT at  45s
    //     clamped form                 PROVED  in 0.37s
    //
    // Both terms are walls, not only the divide. The plan recorded earlier,
    // restating the division as a shift/multiply-high pair, would have removed
    // one wall and left the other: `sym * sym` with no divide at all still
    // times out. Clamping moves the property off the arithmetic. `penalty
    // <= stake` is now a fact about a `min`, and holds with no precondition on
    // the ratio, which is the point: it does not depend on governance having
    // validated anything.
    let quotient =
        (u128::from(stake) * u128::from(slash_ratio_fixed)) / u128::from(FIXED_POINT_SCALE);
    if quotient > u128::from(u64::MAX) {
        return stake;
    }
    let narrow = quotient as u64;
    if narrow > stake {
        stake
    } else {
        narrow
    }
}
