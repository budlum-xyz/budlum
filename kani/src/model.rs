//! The arithmetic and tree shape under proof, as plain functions.
//!
//! This file holds no harness and no `cfg(kani)`, so `budlum-core`'s test
//! suite compiles this same text (`src/tests/kani_mirror.rs`, through
//! `#[path]`) and compares every function here with the production code it
//! models. The proofs in `lib.rs` therefore speak about the text the
//! production comparison runs on, not about a copy of it.

/// Fixed-point denominator, mirroring `core::chain_config::FIXED_POINT_SCALE`.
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

/// The unclamped quotient, for the harnesses that are *about* the overshoot.
///
/// `penalty_for` now caps at the bond, so a harness asking "does a ratio above
/// the ceiling take more than the bond?" would be asking about the cap rather
/// than about the arithmetic. This keeps the raw expression available so that
/// question stays answerable, and so the clamp cannot quietly turn those
/// harnesses vacuous.
#[must_use]
pub fn raw_quotient(stake: u64, slash_ratio_fixed: u64) -> u128 {
    (u128::from(stake) * u128::from(slash_ratio_fixed)) / u128::from(FIXED_POINT_SCALE)
}

// ---------------------------------------------------------------------------
// Merkle tree structure (mirrors `consensus::merkle_tree`)
// ---------------------------------------------------------------------------
//
// `SECURITY.md` named Merkle paths and signature verification as open work:
// both reach into third-party crypto crates (SHA3-256, the PQ backends) that a
// model checker would have to unroll, so the harnesses are written against
// extracted, bounded logic first. The extracted logic is the tree *shape*:
// sibling selection, layer growth, root extraction and the proof walk, none of
// which depend on the hash function. The production binding is SHA3-256
// (`consensus::merkle_tree::combine_sha3`); here the shape is checked with an
// abstract 32-byte combine so the solver never sees a hash permutation.
//
// `budlum-core`'s `qc_merkle_matches_the_kani_mirror` keeps the two trees in
// step: it runs the production tree with this file's combine and promotion
// over the same leaves and fails on any divergence.

// The mirrors below are bounded models of the production tree in
// `consensus::merkle_tree`. Production trees are unbounded and hash with
// SHA3-256; a bit-precise model checker cannot close either property
// symbolically, so the harnesses verify the bounded shape on fixed-size
// arrays, and `budlum-core`'s `qc_merkle_matches_the_kani_mirror` pins the
// bounded model to the production tree over concrete vectors. The shape -
// sibling selection, layer growth, root extraction, the proof walk - does not
// depend on the hash, which is what makes the substitution sound.

/// The maximum live leaves the bounded mirrors accept. The mirror test runs
/// production trees of the same sizes, so a drift in this bound is caught.
pub const MAX_MIRROR_LEAVES: usize = 4;

/// Sibling index under the production rule, mirroring
/// `consensus::merkle_tree::merkle_sibling_index`.
///
/// An even node pairs with the next node; an odd node pairs with the
/// previous node. An even node that is the tail of its layer has no sibling
/// at all - it is promoted - and the rebuild walk detects that case before
/// it asks for a sibling here.
#[must_use]
pub fn merkle_sibling_index(index: usize, layer_len: usize) -> usize {
    if index.is_multiple_of(2) {
        (index + 1).min(layer_len.saturating_sub(1))
    } else {
        index.saturating_sub(1)
    }
}

/// Abstract 64-bit node combine used by the harnesses.
///
/// This is NOT the production hash. It is deliberately **not commutative**, so
/// the proof of the rebuild walk actually exercises sibling ordering: a
/// commutative combine (plain xor) would make `combine(left, right) ==
/// combine(right, left)` and could not catch a walk that swaps an odd-indexed
/// child with its sibling. The rotation separates the two sides under xor.
#[must_use]
pub fn combine_nodes_u64(left: u64, right: u64) -> u64 {
    left.rotate_left(17) ^ right.rotate_right(7)
}

/// Abstract 64-bit node promotion used by the harnesses.
///
/// This is NOT the production hash. It is deliberately unreachable from
/// `combine_nodes_u64` (a rotation plus a constant the binary combine never
/// applies), so the proof of the rebuild walk can tell a promoted tail from
/// a self-paired one - the property the duplicate-tail rule could not
/// express.
#[must_use]
pub fn promote_node_u64(node: u64) -> u64 {
    node.rotate_left(13) ^ 0x5A5A_5A5A_5A5A_5A5A
}

/// Fold one parent layer into `layer[0..len]` in place, mirroring
/// `consensus::merkle_tree::merkle_parent_layer` (pairs combined, an
/// unpaired tail promoted - never paired with itself, parents written to
/// the front of the buffer). Returns the number of parents.
#[must_use]
pub fn merkle_parent_layer_fold(layer: &mut [u64; MAX_MIRROR_LEAVES], len: usize) -> usize {
    let mut i = 0;
    let mut out = 0;
    while i < len {
        if i + 1 < len {
            layer[out] = combine_nodes_u64(layer[i], layer[i + 1]);
        } else {
            layer[out] = promote_node_u64(layer[i]);
        }
        i += 2;
        out += 1;
    }
    out
}

/// The root digest over `leaves[0..len]`, or `None` for an empty tree,
/// mirroring `consensus::merkle_tree::merkle_root`.
#[must_use]
pub fn merkle_root_u64(leaves: &[u64; MAX_MIRROR_LEAVES], len: usize) -> Option<u64> {
    if len == 0 {
        return None;
    }
    let mut work = *leaves;
    let mut layer_len = len;
    while layer_len > 1 {
        layer_len = merkle_parent_layer_fold(&mut work, layer_len);
    }
    Some(work[0])
}

/// The value a verifier rebuilds for `leaf_index` by walking the layers with
/// the production sibling rule, mirroring
/// `consensus::merkle_tree::merkle_rebuild_root`. `None` when the leaf is out
/// of range or the tree is empty.
#[must_use]
pub fn merkle_rebuild_root_u64(
    leaves: &[u64; MAX_MIRROR_LEAVES],
    len: usize,
    leaf_index: usize,
) -> Option<u64> {
    if len == 0 || leaf_index >= len {
        return None;
    }
    let mut work = *leaves;
    let mut layer_len = len;
    let mut idx = leaf_index;
    let mut cur = work[idx];
    while layer_len > 1 {
        if idx.is_multiple_of(2) && idx + 1 >= layer_len {
            // The tail of an odd layer is promoted, not paired with itself.
            cur = promote_node_u64(cur);
        } else {
            let sibling_idx = merkle_sibling_index(idx, layer_len);
            let sibling = work[sibling_idx];
            // Order the two children by position: an even node is the left
            // child, an odd node the right child. `verify_inclusion` in
            // `qc.rs` orders the same way; a swapped order only matches the
            // tree under a commutative combine, which is why the harness
            // combine is not one.
            cur = if idx.is_multiple_of(2) {
                combine_nodes_u64(cur, sibling)
            } else {
                combine_nodes_u64(sibling, cur)
            };
        }
        idx /= 2;
        layer_len = merkle_parent_layer_fold(&mut work, layer_len);
    }
    Some(cur)
}

// Signature identity is carried explicitly by protocol objects. No Kani mirror
// classifies a signature or verifier from its byte length.

// ---------------------------------------------------------------------------
// Finality certificate bitmap accounting (mirrors `chain::finality`)
// ---------------------------------------------------------------------------
//
// `FinalityCert::verify` walks the signer bitmap and accumulates the stake of
// every validator whose bit is set. The bounded logic here is the accounting:
// no bitmap can vote more stake than the set holds. The BLS signature check
// itself stays behind the `bls12_381` crate; the accumulation is what decides
// whether a certificate carries the quorum before that check runs.

/// Maximum validators the bounded bitmap mirror accepts.
pub const MAX_MIRROR_VALIDATORS: usize = 4;

/// Voted-stake accumulation, mirroring `FinalityCert::verify`'s bitmap walk in
/// `chain::finality`: a `u128` accumulator and a plain `+=`, as in production.
/// The sum of at most `MAX_MIRROR_VALIDATORS` values of `u64` cannot overflow
/// a `u128`, so no saturation is needed or used.
///
/// `bitmap_stake_accounting_matches_the_kani_mirror` in `budlum-core` compares
/// this function with `ValidatorSetSnapshot::bitmap_voted_stake`, the count
/// `FinalityCert::verify_with_committee` uses. The bound
/// `voted <= total` is true for any non-negative terms, so the harness below
/// also proves the exact selection rule (see its comment).
#[must_use]
pub fn bitmap_voted_stake(
    stakes: &[u64; MAX_MIRROR_VALIDATORS],
    n: usize,
    bitmap: &[u8; 1],
) -> u128 {
    let mut voted_stake: u128 = 0;
    let mut idx = 0;
    while idx < n {
        let byte_idx = idx / 8;
        let bit_idx = idx % 8;
        if byte_idx < bitmap.len() && (bitmap[byte_idx] & (1 << bit_idx)) != 0 {
            voted_stake += u128::from(stakes[idx]);
        }
        idx += 1;
    }
    voted_stake
}

/// The sum of all stakes in the set, the upper bound the accumulation above
/// is checked against.
#[must_use]
pub fn stake_sum(stakes: &[u64; MAX_MIRROR_VALIDATORS], n: usize) -> u128 {
    let mut total: u128 = 0;
    let mut idx = 0;
    while idx < n {
        total += u128::from(stakes[idx]);
        idx += 1;
    }
    total
}

// MEASURED, 2026-08-01: every harness that calls `penalty_for` times out.
//
// Six rewrites went into `an_unbounded_ratio_would_overshoot_the_bond` on the
// theory that its multiplications were the problem. They were not. Timing each
// harness separately in an isolated repo, with a three-minute cap each:
//
//     penalty_is_monotonic_for_full_stakes   TIMEOUT
//     penalty_never_exceeds_stake            TIMEOUT
//     remaining_stake_is_exact               TIMEOUT
//     ratio_endpoints_are_exact              TIMEOUT
//     penalty_is_monotonic_in_the_ratio      TIMEOUT
//     a_double_ratio_overshoots                   1s
//     an_unbounded_ratio_can_strictly_exceed_the_bond  0s
//
// The split is exact: the two that finish are the two that do not call
// `penalty_for`. Stake width does not explain it -
// `penalty_is_monotonic_in_the_ratio` was already narrowed to u16 symbols and
// still times out. Multiplication count does not explain it either.
//
// What `penalty_for` had that nothing else here has is a **symbolic division**:
// `(u128 * u128) / u128`. A solver handles a symbolic multiply by summing
// partial products; a symbolic divide it must encode as a search for a
// quotient and remainder satisfying `n = q*d + r, r < d`, over 128-bit terms.
// That reading named a real cost, and it was still the wrong conclusion.
//
// MEASURED AGAIN, 2026-08-01, second pass. The plan recorded above was to
// restate the division as a shift/multiply-high pair. Before writing it, the
// same class of query was put to a bitvector solver directly, negating
// `penalty <= stake`, with the divide present and removed:
//
//     sym * sym, then divide          TIMEOUT   (penalty_for as written)
//     sym * sym, no divide at all     TIMEOUT
//     sym * const, then divide        TIMEOUT
//     sym * const, no divide          PROVED in 0.02s
//     multiply-high reciprocal        TIMEOUT   (the recorded plan)
//
// The recorded plan does not work. Removing the divide is not sufficient
// because the 128-bit **symbolic product** is a wall on its own: three of the
// four cells time out, and the only affordable one is the cell with neither a
// symbolic product nor a divide. A width sweep puts the cliff between u16 and
// u24 operands, far below the u64 the property needs.
//
// So the expression cannot be rewritten into something a solver closes while
// it still multiplies two symbols. The bound is made structural instead:
// `penalty_for` clamps to `stake`. The clamped form is PROVED in 0.37s, and
// in 13.6s even with the ratio precondition dropped entirely.
//
// What that costs, stated plainly: `penalty <= stake` is no longer evidence
// that the division cannot overshoot. It is evidence that an overshoot cannot
// reach the ledger. The overshoot harnesses below keep asking the first
// question by calling `raw_quotient`, so the clamp cannot turn them vacuous.
//
// MEASURED IN CI, per harness, each in its own job with its own cap:
//
//     penalty_never_exceeds_stake                       1s   was TIMEOUT
//     remaining_stake_is_exact                          6s   was TIMEOUT
//     the_clamp_catches_the_quotient_that_used_to_wrap  1s   new
//     no_ratio_can_make_the_penalty_exceed_the_bond     1s   new
//     an_unbounded_ratio_would_overshoot_the_bond       8s   control, unchanged
//     an_unbounded_ratio_overshoots_two_units_above     7s   control, unchanged
//     a_one_and_a_half_times_ratio_overshoots           1s   control, unchanged
//     a_double_ratio_overshoots                         1s   control, unchanged
//     an_unbounded_ratio_can_strictly_exceed_the_bond   1s   control, unchanged
//
// Three are still slow and the clamp does not help them, which is consistent
// rather than surprising:
//
//     ratio_endpoints_are_exact
//     penalty_is_monotonic_in_the_ratio
//     penalty_is_monotonic_for_full_stakes
//
// Each calls `penalty_for` **twice** and relates the two results. The clamp
// bounds a single call against its own input; it says nothing that lets a
// solver compare two independent quotients, so both symbolic products survive
// in the query. Measured: one clamped call is proved in 0.39s, two clamped
// calls related to each other time out at 90s.
//
// Splitting the asserts does not rescue them either, which was the obvious
// next guess and was measured before being believed:
//
//     ratio_endpoints, both asserts together   TIMEOUT
//       split out `ratio == 0` alone           PROVED in 0.00s
//       split out `ratio == SCALE` alone       TIMEOUT
//
// `ratio == 0` collapses the product to zero, so it is free. `ratio == SCALE`
// leaves `stake * 1_000_000` over a symbolic 64-bit stake, which is the same
// wall as everything else here. The pair is not the problem; a symbolic
// product wider than about 24 bits is.
//
// These three are not CI-budget harnesses, and none of them has a recorded
// completed run: the slash penalty's monotonicity in the ratio is therefore
// UNPROVED. (The `ratio == 0` half was split out as `zero_ratio_takes_nothing`
// and is proved on every pull request.) The property they were
// guarding, `penalty <= stake`, is now proved in a second by a harness that
// does not need them. They are left in place, timing out honestly, rather
// than deleted to make the job green: deleting them would remove the only
// statement in the tree that the truncation is monotonic.
// ---------------------------------------------------------------------------
// UEL fractional attoBUD arithmetic, capped committee seats, and fee split
// ---------------------------------------------------------------------------

/// One whole atom (`10^-6` BUD) holds `10^12` attoBUD (`10^-18` BUD).
pub const ATTO_PER_ATOM: u64 = 1_000_000_000_000;

/// Maximum bounded committee entities in the seat-cap model.
pub const MAX_SEAT_ENTITIES: usize = 4;

/// Checked `(balance, frac_attos) + (delta_atoms, delta_frac)` keeping
/// `frac_attos < ATTO_PER_ATOM` without symbolic division.
#[must_use]
pub fn checked_add_frac_attos(
    balance: u64,
    frac_attos: u64,
    delta_atoms: u64,
    delta_frac: u64,
) -> Option<(u64, u64)> {
    if frac_attos >= ATTO_PER_ATOM || delta_frac >= ATTO_PER_ATOM {
        return None;
    }
    let frac_sum = frac_attos + delta_frac;
    let (carry, new_frac) = if frac_sum >= ATTO_PER_ATOM {
        (1u64, frac_sum - ATTO_PER_ATOM)
    } else {
        (0u64, frac_sum)
    };
    let new_balance = balance.checked_add(delta_atoms)?.checked_add(carry)?;
    Some((new_balance, new_frac))
}

/// Checked `(balance, frac_attos) - (delta_atoms, delta_frac)` keeping
/// `frac_attos < ATTO_PER_ATOM` without symbolic division.
#[must_use]
pub fn checked_sub_frac_attos(
    balance: u64,
    frac_attos: u64,
    delta_atoms: u64,
    delta_frac: u64,
) -> Option<(u64, u64)> {
    if frac_attos >= ATTO_PER_ATOM || delta_frac >= ATTO_PER_ATOM {
        return None;
    }
    let (borrow, new_frac) = if frac_attos < delta_frac {
        (1u64, frac_attos + ATTO_PER_ATOM - delta_frac)
    } else {
        (0u64, frac_attos - delta_frac)
    };
    let new_balance = balance.checked_sub(delta_atoms)?.checked_sub(borrow)?;
    Some((new_balance, new_frac))
}

/// Allocate up to `total_seats` across `MAX_SEAT_ENTITIES` requested quotas,
/// enforcing `per_entity_cap` on every entity.
#[must_use]
pub fn allocate_capped_seats(
    requested: &[u8; MAX_SEAT_ENTITIES],
    total_seats: u8,
    per_entity_cap: u8,
) -> ([u8; MAX_SEAT_ENTITIES], u8) {
    let mut out = [0u8; MAX_SEAT_ENTITIES];
    let mut remaining = total_seats;
    let mut idx = 0usize;
    while idx < MAX_SEAT_ENTITIES {
        let capped = if requested[idx] > per_entity_cap {
            per_entity_cap
        } else {
            requested[idx]
        };
        let grant = if capped > remaining {
            remaining
        } else {
            capped
        };
        out[idx] = grant;
        remaining -= grant;
        idx += 1;
    }
    (out, total_seats - remaining)
}

/// Split UEL fees into `(burned_base_fee, security_pool_base_fee, proposer_priority_fee)`.
///
/// Ten percent of `base_fee_paid` is burned (`base_fee_paid / 10`), the
/// remaining ninety percent enters the Network Security Pool, and the full
/// `priority_fee_paid` goes to the block proposer.
#[must_use]
pub fn split_uel_fee(base_fee_paid: u64, priority_fee_paid: u64) -> Option<(u64, u64, u64)> {
    let _total = base_fee_paid.checked_add(priority_fee_paid)?;
    let burn = base_fee_paid / 10;
    let pool = base_fee_paid - burn;
    Some((burn, pool, priority_fee_paid))
}
