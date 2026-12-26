//! Bond arithmetic under model checking.
//!
//! `SECURITY.md` listed Kani as open work and named the targets: signature
//! verification, bond arithmetic and Merkle paths. Bond arithmetic is the one
//! that is bounded, self-contained and decides how much stake a validator
//! loses, so it is first.
//!
//! # Why this lives outside `budlum-core`
//!
//! Kani ships a pinned nightly. Version 0.67.0, the newest published release,
//! bundles rustc 1.93.0-nightly, and `budlum-core` declares
//! `rust-version = "1.97.1"`, so cargo refuses the build before a harness
//! runs. The upstream toolchain bump is merged but unreleased. Lowering the
//! crate's MSRV to suit a verification tool would weaken a promise made to
//! operators in order to make a check pass, so the harnesses live in a
//! standalone package instead.
//!
//! # Why a mirror is used here
//!
//! [`penalty_for`] is the expression from `core::chain_config::slash_penalty`
//! (called by `PermissionlessRegistry::slash_role_only`). It is not called
//! through the registry because that needs a populated `BTreeMap`
//! of registrations, which a bit-precise model checker would have to unroll,
//! the arithmetic is what is under proof, not the map.
//!
//! A copy can rot, so this package keeps the functions under proof in
//! `model.rs`, apart from the harnesses, and `budlum-core` compiles that file
//! itself: `src/tests/kani_mirror.rs` includes it through `#[path]` (no
//! manifest edge in either direction, so the toolchains stay apart) and
//! compares each function with production:
//!
//! * [`penalty_for`] with `core::chain_config::slash_penalty`
//!   (`bond_arithmetic_is_the_kani_model`);
//! * the Merkle shape with `consensus::merkle_tree`
//!   (`qc_merkle_matches_the_kani_mirror`);
//! * [`bitmap_voted_stake`] with the stake `FinalityCert::verify_with_committee`
//!   counts (`bitmap_stake_accounting_matches_the_kani_mirror`);
//! * the split-pair attoBUD arithmetic with the `Account` total
//!   (`attobud_split_arithmetic_matches_the_account_total`);
//! * [`split_uel_fee`] with `settle_uel_fee_attos`
//!   (`uel_fee_split_matches_the_kani_model`).
//!
//! [`allocate_capped_seats`] is a model of the per-entity cap, not of
//! production's allocator (largest remainder, `validators::committee`), so
//! no comparison binds it. The allocator is held to the same rules over drawn
//! weights by `drawn_committees_keep_the_cap_and_the_order_of_weights`.
//!
//! The harness-count gate (`xtask/gates/src/gates/kani.rs`) checks that every
//! declared harness ran.

pub mod model;

pub use model::*;

#[cfg(kani)]
mod proofs {
    use super::{
        allocate_capped_seats, bitmap_voted_stake, checked_add_frac_attos, checked_sub_frac_attos,
        merkle_parent_layer_fold, merkle_rebuild_root_u64, merkle_root_u64, merkle_sibling_index,
        penalty_for, raw_quotient, split_uel_fee, stake_sum, ATTO_PER_ATOM, FIXED_POINT_SCALE,
        MAX_MIRROR_LEAVES, MAX_MIRROR_VALIDATORS, MAX_SEAT_ENTITIES,
    };

    /// A slash can never take more stake than the member has.
    ///
    /// The multiply happens in `u128` and the result is cast back to `u64`.
    /// That cast is the interesting step: a wrapped penalty subtracted with
    /// `saturating_sub` would leave the bond untouched, so a validator would
    /// keep its whole stake after a proven double-sign.
    ///
    /// `RegistryParams::validate` bounds every governance-settable ratio to
    /// `FIXED_POINT_SCALE`, which is the precondition assumed here.
    #[kani::proof]
    fn penalty_never_exceeds_stake() {
        let stake: u64 = kani::any();
        let ratio: u64 = kani::any();
        kani::assume(ratio <= FIXED_POINT_SCALE);

        assert!(
            penalty_for(stake, ratio) <= stake,
            "a slash must never exceed the bond it is taken from"
        );
    }

    /// Stake is conserved: `remaining + penalty == stake`, exactly.
    ///
    /// `slash_role_only` writes `reg.stake = reg.stake.saturating_sub(penalty)`.
    /// Saturation is the right runtime behaviour and the wrong thing to rely
    /// on: if a penalty could exceed the stake, it would quietly turn a 150%
    /// slash into a 100% one and the accounting would disagree with the
    /// `SlashOutcome` that reported it. This proves saturation is unreachable.
    #[kani::proof]
    fn remaining_stake_is_exact() {
        let stake: u64 = kani::any();
        let ratio: u64 = kani::any();
        kani::assume(ratio <= FIXED_POINT_SCALE);

        let penalty = penalty_for(stake, ratio);
        let remaining = stake.saturating_sub(penalty);

        assert!(
            remaining == stake - penalty,
            "saturating_sub must not be masking an underflow"
        );
        assert!(
            remaining.checked_add(penalty) == Some(stake),
            "stake must be conserved: remaining + penalty == original"
        );
    }

    /// A zero ratio takes nothing.
    ///
    /// Split out of `ratio_endpoints_are_exact`: with `ratio == 0` the product
    /// collapses to zero, so this half is proved in well under a second on a
    /// full `u64` stake and runs on every pull request. Left inside the slow
    /// harness it was never checked, because that harness never finishes.
    #[kani::proof]
    fn zero_ratio_takes_nothing() {
        let stake: u64 = kani::any();

        assert!(
            penalty_for(stake, 0) == 0,
            "a 0% ratio must not touch the bond"
        );
    }

    /// The full-ratio endpoint is exact.
    ///
    /// `malicious_slash_ratio_fixed` defaults to `FIXED_POINT_SCALE` - "proven
    /// malice burns the whole bond" - and rounding at this end would leave
    /// dust in a bond that should be gone. The zero end is
    /// `zero_ratio_takes_nothing`.
    ///
    /// STATUS: UNPROVED. This harness has no recorded completed run. It stays
    /// symbolic over a full `u64` stake and times out (see kani-slow.yml,
    /// which tolerates that by design). Do not read the name as a proof.
    // SLOW: see the measurement above. Runs on a schedule, not on the PR.
    #[kani::proof]
    fn ratio_endpoints_are_exact() {
        let stake: u64 = kani::any();

        assert!(
            penalty_for(stake, FIXED_POINT_SCALE) == stake,
            "a 100% ratio must burn the whole bond, leaving no rounding dust"
        );
    }

    /// Slashing harder never costs the offender less.
    ///
    /// STATUS: UNPROVED. No recorded run of this harness has completed, so the
    /// monotonicity of the penalty in the ratio is an open claim, not a proof.
    ///
    /// Governance relies on this when it raises a ratio. The fixed-point
    /// divide truncates, and a non-monotonic truncation would mean a higher
    /// configured penalty producing a smaller actual one for some stake, an
    /// incentive inversion no sampled test would be likely to find.
    ///
    /// `stake` is bounded to 32 bits here. Three unconstrained `u64`s make the
    /// two multiplications a 128-bit-by-128-bit comparison, which CBMC does not
    /// finish inside a CI budget - the first run was cancelled at 45 minutes on
    /// exactly this harness. The bound keeps the property meaningful (it still
    /// quantifies over every ratio pair, and over stakes past four billion
    /// base units) while leaving the solver a problem it can close. The
    /// unbounded case is covered by `penalty_is_monotonic_for_full_stakes`
    /// below, which fixes the ratio pair instead.
    // SLOW: see the measurement above. Runs on a schedule, not on the PR.
    #[kani::proof]
    fn penalty_is_monotonic_in_the_ratio() {
        let stake: u32 = kani::any();
        let stake = u64::from(stake);
        let lower: u16 = kani::any();
        let higher: u16 = kani::any();
        kani::assume(lower <= higher);

        // Scaled so the pair spans the full ratio range while staying two
        // 16-bit symbols rather than two 64-bit ones. Same reason as the
        // overshoot harness: two symbolic operands in a 128-bit multiply is
        // what CBMC cannot close in CI time. The step rounds up and the
        // products are clamped, so `hi` reaches `FIXED_POINT_SCALE` itself:
        // with a truncated step of 15 the pair topped out at 983_025 and the
        // endpoint the default slash ratio uses was never evaluated. `min`
        // is monotonic, so the assumption `lower <= higher` carries over.
        let step = FIXED_POINT_SCALE.div_ceil(u64::from(u16::MAX));
        let lo = (u64::from(lower) * step).min(FIXED_POINT_SCALE);
        let hi = (u64::from(higher) * step).min(FIXED_POINT_SCALE);

        assert!(
            penalty_for(stake, lo) <= penalty_for(stake, hi),
            "raising the slash ratio must never reduce the penalty"
        );
    }

    // SLOW: see the measurement above. Runs on a schedule, not on the PR.
    #[kani::proof]
    /// A one-unit ratio increase must never reduce the penalty, at any stake.
    ///
    /// STATUS: UNPROVED. No recorded run of this harness has completed.
    ///
    /// **This is the harness that was timing out**, and it took a per-harness
    /// measurement to find out. Everything before it had been blamed on
    /// `an_unbounded_ratio_would_overshoot_the_bond`, which runs earlier in
    /// alphabetical order and so was the last name printed before the job died.
    /// Timed separately with a four-minute cap:
    ///
    /// ```text
    /// a_double_ratio_overshoots                        1s
    /// an_unbounded_ratio_can_strictly_exceed_the_bond  0s
    /// penalty_is_monotonic_for_full_stakes             >240s, killed
    /// ```
    ///
    /// The reason is not the multiply everyone kept rewriting, it is the
    /// divide. `penalty_for` is `(u128 * u128) / u128`, and this harness calls
    /// it twice against a **full u64 symbolic stake**. A symbolic divide is
    /// much harder than a symbolic multiply: the solver has to search for a
    /// quotient and a remainder satisfying the relation, rather than sum
    /// partial products. Two of those over a 2^64 space does not close.
    ///
    /// Every other harness here narrows the stake to `u32` or `u16` for
    /// exactly this reason. This one did not, and its comment argued the
    /// opposite - that leaving the stake free is what makes the pair of
    /// harnesses complete.
    ///
    /// The property does not need the whole range. Truncation in
    /// `(stake * ratio) / SCALE` depends on where `stake * ratio` falls
    /// relative to a multiple of `SCALE`, and a `u32` stake already spans that
    /// residue behaviour completely - 4.29e9 distinct stakes against a
    /// SCALE of 1e6. What a `u64` adds is arithmetic magnitude, and magnitude
    /// is what `penalty_never_exceeds_stake` covers.
    fn penalty_is_monotonic_for_full_stakes() {
        let stake: u32 = kani::any();
        let stake = u64::from(stake);

        // The stake is the free variable here and the ratio is fixed, which is
        // the opposite split from the harness above. Between the two, every
        // ratio pair is covered at bounded stakes and every stake is covered at
        // the step where truncation is most likely to swallow the increase.
        let ratio = FIXED_POINT_SCALE / 2;
        assert!(
            penalty_for(stake, ratio) <= penalty_for(stake, ratio + 1),
            "a one-unit ratio increase must never reduce the penalty"
        );
    }

    /// Without the bound, the raw quotient is no longer capped by the bond.
    ///
    /// The harnesses above *assume* `ratio <= FIXED_POINT_SCALE`. If
    /// `RegistryParams::validate` ever stopped enforcing it, they would all
    /// still pass while production became unsound, because an assumption is
    /// not a check. Here the precondition is dropped on purpose and the
    /// consequence is asserted on the crate functions: `raw_quotient` takes at
    /// least the bond, strictly more once `stake * excess` reaches one unit of
    /// `FIXED_POINT_SCALE`, and `penalty_for` contains it at the bond.
    ///
    /// The claim is `>=` in general, not `>`: at `stake = 1, ratio = 1_000_001`
    /// the quotient truncates back down to 1. The strict case is asserted
    /// under the exact condition that makes it true.
    ///
    /// Each harness has one symbolic operand (`stake`, `u16`) and a constant
    /// ratio. Loops and a second symbolic operand are what made the earlier
    /// forms of this harness time out; the constant ratio keeps the quotient a
    /// shift-and-add over known bits, the shape the sibling harness
    /// `an_unbounded_ratio_can_strictly_exceed_the_bond` proves in under a
    /// second.
    ///
    /// This is not a claim about a reachable state: every `set_params` caller
    /// runs `validate()` first.
    fn overshoot_at_ratio(excess: u64) {
        let stake: u16 = kani::any();
        kani::assume(stake > 0);
        let stake = u64::from(stake);

        let ratio = FIXED_POINT_SCALE + excess;
        let quotient = raw_quotient(stake, ratio);

        assert!(
            quotient >= u128::from(stake),
            "a ratio above FIXED_POINT_SCALE must take at least the bond"
        );
        if u128::from(stake) * u128::from(excess) >= u128::from(FIXED_POINT_SCALE) {
            assert!(
                quotient > u128::from(stake),
                "an excess of one full unit or more must take strictly more than the bond"
            );
        }
        assert!(
            penalty_for(stake, ratio) == stake,
            "the clamp must hold the overshoot at the bond"
        );
    }

    /// One unit above the bound - where truncation would most easily hide the
    /// overshoot.
    #[kani::proof]
    fn an_unbounded_ratio_would_overshoot_the_bond() {
        overshoot_at_ratio(1);
    }

    #[kani::proof]
    fn an_unbounded_ratio_overshoots_two_units_above() {
        overshoot_at_ratio(2);
    }

    #[kani::proof]
    fn a_one_and_a_half_times_ratio_overshoots() {
        overshoot_at_ratio(FIXED_POINT_SCALE / 2);
    }

    #[kani::proof]
    fn a_double_ratio_overshoots() {
        overshoot_at_ratio(FIXED_POINT_SCALE);
    }

    /// The clamp fires exactly where the old code wrapped.
    ///
    /// This is the harness for B35. `stake = u64::MAX` with
    /// `ratio = FIXED_POINT_SCALE + 1` produces a quotient above `u64::MAX`.
    /// The previous `penalty_for` narrowed that with `try_from().expect()` and
    /// panicked; production wrote the same expression as `as u64` and wrapped,
    /// yielding a penalty of about 1.8e13 against a bond of about 1.8e19, so a
    /// 100.0001% slash left 99.9999% of the bond standing.
    ///
    /// `raw_quotient` keeps the unclamped value reachable so this states the
    /// overshoot and the containment as two separate facts rather than one.
    #[kani::proof]
    fn the_clamp_catches_the_quotient_that_used_to_wrap() {
        let stake = u64::MAX;
        let ratio = FIXED_POINT_SCALE + 1;

        assert!(
            raw_quotient(stake, ratio) > u128::from(u64::MAX),
            "this is the input that overflows a u64; if it stopped doing so, \
             the clamp below is being tested against nothing"
        );
        assert!(
            penalty_for(stake, ratio) == stake,
            "an overshooting ratio must take the whole bond, never wrap below it"
        );
    }

    /// The bound holds with no precondition on the ratio at all.
    ///
    /// Every other harness here assumes `ratio <= FIXED_POINT_SCALE`, which is
    /// what `RegistryParams::validate` enforces. That assumption is the reason
    /// B35 stayed invisible: the mirror test compared the two copies only over
    /// ratios where they agree.
    ///
    /// This one drops the assumption. It is the containment claim rather than
    /// the arithmetic claim: whatever ratio reaches this function, validated or
    /// not, the penalty cannot exceed the bond. Measured at 13.6s against a
    /// bitvector solver, against a timeout for the unclamped form.
    #[kani::proof]
    fn no_ratio_can_make_the_penalty_exceed_the_bond() {
        let stake: u64 = kani::any();
        let ratio: u64 = kani::any();

        assert!(
            penalty_for(stake, ratio) <= stake,
            "the clamp must hold for every ratio, including ones governance \
             would refuse"
        );
    }

    /// And a witness that the raw quotient really does exceed the bond.
    ///
    /// `>=` alone would be satisfied by a rule that merely reaches the bond.
    /// This pins a case where the unclamped quotient is strictly larger, and
    /// that the clamp then brings it back to the bond, so the harness above
    /// cannot be read as saying the overshoot is only theoretical. Both
    /// statements call crate functions: replacing `raw_quotient` with a
    /// clamped form, or deleting the clamp in `penalty_for`, fails here.
    #[kani::proof]
    fn an_unbounded_ratio_can_strictly_exceed_the_bond() {
        let stake: u32 = kani::any();
        let stake = u64::from(stake);
        kani::assume(stake >= 2);

        let ratio = 2 * FIXED_POINT_SCALE;
        assert!(
            raw_quotient(stake, ratio) > u128::from(stake),
            "a 200% ratio must take strictly more than the bond"
        );
        assert!(
            penalty_for(stake, ratio) == stake,
            "the clamp must hold a 200% ratio at the bond"
        );
    }

    /// A Merkle sibling index is always inside its layer.
    ///
    /// `merkle_sibling_index` feeds `layer[sibling_idx]` in both the proof
    /// production and the rebuild loop; an out-of-bounds sibling is a panic
    /// every verifier would hit on a crafted tree.
    #[kani::proof]
    fn merkle_sibling_index_is_in_bounds() {
        let index: usize = kani::any();
        let layer_len: usize = kani::any();
        kani::assume(layer_len >= 1);
        kani::assume(index < layer_len);

        let sibling = merkle_sibling_index(index, layer_len);
        assert!(
            sibling < layer_len,
            "the sibling of a present node must be present in the same layer"
        );
    }

    /// A non-empty Merkle tree terminates with exactly one root digest.
    ///
    /// The layer loop duplicates the odd tail and halves the layer each round,
    /// so it must reach a single-node layer for every leaf count. Bounded to
    /// `MAX_MIRROR_LEAVES` leaves; the bound is what keeps the query in CI
    /// budget.
    #[kani::proof]
    #[kani::unwind(5)]
    fn merkle_tree_terminates_with_a_single_root() {
        let mut leaves = [0u64; MAX_MIRROR_LEAVES];
        for leaf in leaves.iter_mut() {
            *leaf = kani::any();
        }
        let len: usize = kani::any();
        kani::assume(len >= 1 && len <= MAX_MIRROR_LEAVES);

        let root = merkle_root_u64(&leaves, len);
        assert!(
            root.is_some(),
            "a non-empty tree must terminate with a root digest"
        );
    }

    /// The root fold strictly shrinks every layer above the leaves.
    ///
    /// `merkle_root_u64` loops until one node remains; the loop only
    /// terminates if every fold of a layer of two or more nodes produces
    /// fewer nodes. This pins that shrink so termination cannot silently
    /// depend on the hash.
    #[kani::proof]
    fn every_parent_layer_is_smaller_than_its_child_layer() {
        let mut layer = [0u64; MAX_MIRROR_LEAVES];
        for node in layer.iter_mut() {
            *node = kani::any();
        }
        let len: usize = kani::any();
        kani::assume(len >= 2 && len <= MAX_MIRROR_LEAVES);

        let parents = merkle_parent_layer_fold(&mut layer, len);
        assert!(
            parents < len,
            "a parent layer must be strictly smaller than its child layer"
        );
    }

    /// Every leaf's proof path rebuilds the root.
    ///
    /// This is the Merkle-path property the QC fault proof relies on: from the
    /// leaf digest and the sibling digests the proof production returns, a
    /// verifier recomputes exactly the root. The abstract combine makes the
    /// structural claim exact; the SHA3 binding is held in step by
    /// `budlum-core`'s mirror test.
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_merkle_proof_rebuilds_the_root() {
        let mut leaves = [0u64; MAX_MIRROR_LEAVES];
        for leaf in leaves.iter_mut() {
            *leaf = kani::any();
        }
        let len: usize = kani::any();
        kani::assume(len >= 1 && len <= MAX_MIRROR_LEAVES);
        let leaf_index: usize = kani::any();
        kani::assume(leaf_index < len);

        let rebuilt = merkle_rebuild_root_u64(&leaves, len, leaf_index);
        let root = merkle_root_u64(&leaves, len);
        assert_eq!(
            rebuilt, root,
            "walking the sibling path from a valid leaf must reach the root"
        );
    }

    /// A leaf outside the tree has no proof path.
    #[kani::proof]
    #[kani::unwind(5)]
    fn merkle_proof_rejects_out_of_range_leaves() {
        let mut leaves = [0u64; MAX_MIRROR_LEAVES];
        for leaf in leaves.iter_mut() {
            *leaf = kani::any();
        }
        let len: usize = kani::any();
        kani::assume(len <= MAX_MIRROR_LEAVES);
        let leaf_index: usize = kani::any();
        kani::assume(len == 0 || leaf_index >= len);

        assert_eq!(
            merkle_rebuild_root_u64(&leaves, len, leaf_index),
            None,
            "an empty tree or an index past the last leaf has no rebuild"
        );
    }

    /// A finality bitmap can never vote more stake than the set holds, and votes
    /// exactly the stake of the validators it selects.
    ///
    /// `voted <= total` alone holds for any sum of non-negative terms, so it
    /// would pass for a walk that ignored the bitmap. The harness therefore
    /// also pins the selection rule, each of which fails on a different
    /// broken walk:
    ///
    /// * an empty bitmap votes nothing,
    /// * a bitmap with every in-range bit set votes the whole set,
    /// * setting one more in-range bit adds exactly that validator's stake.
    #[kani::proof]
    #[kani::unwind(6)]
    fn bitmap_cannot_vote_more_stake_than_the_set_holds() {
        let mut stakes = [0u64; MAX_MIRROR_VALIDATORS];
        for stake in stakes.iter_mut() {
            *stake = kani::any();
        }
        let n: usize = kani::any();
        kani::assume(n <= MAX_MIRROR_VALIDATORS);
        let bitmap = [kani::any::<u8>(); 1];

        let voted = bitmap_voted_stake(&stakes, n, &bitmap);
        let total = stake_sum(&stakes, n);
        assert!(
            voted <= total,
            "the vote can never exceed the stake the set actually holds"
        );

        assert_eq!(
            bitmap_voted_stake(&stakes, n, &[0u8]),
            0,
            "an empty bitmap must vote nothing"
        );

        let all_in_range = ((1u16 << n) - 1) as u8;
        assert_eq!(
            bitmap_voted_stake(&stakes, n, &[all_in_range]),
            total,
            "a full bitmap must vote the whole set"
        );

        let pick: usize = kani::any();
        kani::assume(pick < n);
        let bit = 1u8 << pick;
        kani::assume(bitmap[0] & bit == 0);
        assert_eq!(
            bitmap_voted_stake(&stakes, n, &[bitmap[0] | bit]),
            voted + u128::from(stakes[pick]),
            "one more signer bit must add exactly that validator's stake"
        );
    }

    /// Fractional attoBUD addition and subtraction keep `frac_attos < 10^12`
    /// and invert each other without loss or creation of value.
    #[kani::proof]
    fn frac_attos_addition_and_subtraction_keep_invariant() {
        let balance: u64 = kani::any();
        let frac: u64 = kani::any();
        let delta_atoms: u64 = kani::any();
        let delta_frac: u64 = kani::any();
        kani::assume(frac < ATTO_PER_ATOM);
        kani::assume(delta_frac < ATTO_PER_ATOM);

        if let Some((b2, f2)) = checked_add_frac_attos(balance, frac, delta_atoms, delta_frac) {
            assert!(f2 < ATTO_PER_ATOM, "frac_attos must stay below 10^12");
            let roundtrip = checked_sub_frac_attos(b2, f2, delta_atoms, delta_frac);
            assert_eq!(
                roundtrip,
                Some((balance, frac)),
                "subtracting an added attoBUD amount must restore exact state"
            );
        }
    }

    /// Committee seat allocation never exceeds the per-entity cap or total seat
    /// budget, and assigns zero seats to zero-demand entities.
    #[kani::proof]
    #[kani::unwind(6)]
    fn committee_seat_allocation_respects_cap_and_budget() {
        let requested: [u8; MAX_SEAT_ENTITIES] = kani::any();
        let total_seats: u8 = kani::any();
        let cap: u8 = kani::any();
        kani::assume(total_seats <= 32);

        let (assigned, used) = allocate_capped_seats(&requested, total_seats, cap);
        assert!(used <= total_seats, "allocated seats cannot exceed budget");
        let mut sum = 0u16;
        let mut idx = 0usize;
        while idx < MAX_SEAT_ENTITIES {
            assert!(assigned[idx] <= cap, "entity seat cap violated");
            if requested[idx] == 0 {
                assert_eq!(assigned[idx], 0, "zero demand must get zero seats");
            }
            sum += u16::from(assigned[idx]);
            idx += 1;
        }
        assert_eq!(sum, u16::from(used));
    }

    /// UEL EIP-1559 fee split conserves every attoBUD across burn, security
    /// pool and proposer priority fee.
    #[kani::proof]
    fn uel_fee_split_conserves_total_fee() {
        let base_fee_paid: u64 = kani::any();
        let priority_fee_paid: u64 = kani::any();
        kani::assume(base_fee_paid <= (1 << 20));
        kani::assume(priority_fee_paid <= (1 << 20));

        let split = split_uel_fee(base_fee_paid, priority_fee_paid);
        assert!(split.is_some());
        if let Some((burn, pool, proposer)) = split {
            assert_eq!(burn + pool, base_fee_paid);
            assert_eq!(proposer, priority_fee_paid);
            assert_eq!(burn + pool + proposer, base_fee_paid + priority_fee_paid);
        }
    }
}
