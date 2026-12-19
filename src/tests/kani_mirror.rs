//! The Kani model, compared with production.
//!
//! The harnesses in `kani/src/lib.rs` prove properties of the functions in
//! `kani/src/model.rs`. A proof about a model says something about the node
//! only while the model computes what the node computes, so this module
//! compiles that same file (not a copy of it) and compares each function with
//! the production code it stands for.
//!
//! Two functions there are models of a rule rather than copies of one
//! function: `allocate_capped_seats` (production allocates seats by largest
//! remainder in `validators::committee`, not greedily) and the split-pair
//! attoBUD arithmetic, which production performs on one `u128` total. The
//! first is not compared, because no production function computes it; the
//! second is compared through the `Account` total it stands for.

#[path = "../../kani/src/model.rs"]
pub mod model;

use crate::chain::finality::{ValidatorEntry, ValidatorSetSnapshot};
use crate::consensus::merkle_tree::{
    merkle_parent_layer, merkle_rebuild_root, merkle_root, merkle_sibling_index,
};
use crate::core::address::Address;
use crate::core::chain_config::{slash_penalty, FIXED_POINT_SCALE};

/// A deterministic sample stream, so a failure names its input on rerun.
fn sample(seed: &mut u64) -> u64 {
    *seed = seed
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    *seed ^ (*seed >> 29)
}

#[test]
fn bond_arithmetic_is_the_kani_model() {
    assert_eq!(model::FIXED_POINT_SCALE, FIXED_POINT_SCALE);
    let edges = [
        0,
        1,
        7,
        999_999,
        1_000_000,
        1_000_001,
        u64::MAX / 3,
        u64::MAX - 1,
        u64::MAX,
    ];
    let ratios = [
        0,
        1,
        500_000,
        999_999,
        1_000_000,
        1_000_001,
        2_000_000,
        u64::MAX,
    ];
    let mut seed = 0x5EED_u64;
    let sampled: Vec<(u64, u64)> = (0..20_000)
        .map(|_| (sample(&mut seed), sample(&mut seed) % 3_000_000))
        .collect();
    let grid = edges
        .iter()
        .flat_map(|&stake| ratios.iter().map(move |&ratio| (stake, ratio)));
    for (stake, ratio) in grid.chain(sampled) {
        assert_eq!(
            model::penalty_for(stake, ratio),
            slash_penalty(stake, ratio),
            "stake {stake}, ratio {ratio}"
        );
        // The overshoot harnesses ask about the unclamped quotient; the
        // ledger sees it clamped to the bond.
        let raw = model::raw_quotient(stake, ratio);
        assert_eq!(
            u128::from(slash_penalty(stake, ratio)),
            raw.min(u128::from(stake)),
            "stake {stake}, ratio {ratio}"
        );
    }
}

/// A `u64` node in the first eight bytes of a production digest.
fn node(value: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..8].copy_from_slice(&value.to_le_bytes());
    out
}

fn value(node: &[u8; 32]) -> u64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&node[..8]);
    u64::from_le_bytes(bytes)
}

/// The model's combine, as the production tree's combine argument.
fn model_combine(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    node(model::combine_nodes_u64(value(left), value(right)))
}

/// The model's promotion, as the production tree's promote argument.
fn model_promote(tail: &[u8; 32]) -> [u8; 32] {
    node(model::promote_node_u64(value(tail)))
}

/// The production tree (`consensus::merkle_tree`) and the bounded model
/// build the same layers, root and proof walk for every leaf count the model
/// covers, when both use the model's non-commutative combine. The hash is
/// the only thing production adds, and it is not part of the shape.
#[test]
fn qc_merkle_matches_the_kani_mirror() {
    for index in 0..64usize {
        for layer_len in index + 1..=65 {
            assert_eq!(
                model::merkle_sibling_index(index, layer_len),
                merkle_sibling_index(index, layer_len),
                "index {index}, layer {layer_len}"
            );
        }
    }
    let mut seed = 0x0DD5_u64;
    for _ in 0..200 {
        let values: [u64; model::MAX_MIRROR_LEAVES] = std::array::from_fn(|_| sample(&mut seed));
        for len in 0..=model::MAX_MIRROR_LEAVES {
            let leaves: Vec<[u8; 32]> = values[..len].iter().copied().map(node).collect();

            let mut folded = values;
            let parents = model::merkle_parent_layer_fold(&mut folded, len);
            let production_parents = merkle_parent_layer(&leaves, model_combine, model_promote);
            assert_eq!(parents, production_parents.len(), "{len} leaves");
            for (at, parent) in production_parents.iter().enumerate() {
                assert_eq!(folded[at], value(parent), "{len} leaves, parent {at}");
            }

            let root = merkle_root(&leaves, model_combine, model_promote);
            match model::merkle_root_u64(&values, len) {
                Some(model_root) => assert_eq!(model_root, value(&root), "{len} leaves"),
                None => {
                    assert_eq!(len, 0);
                    assert_eq!(
                        root, [0u8; 32],
                        "an empty production tree has the zero root"
                    );
                }
            }
            for leaf in 0..=len {
                assert_eq!(
                    model::merkle_rebuild_root_u64(&values, len, leaf),
                    merkle_rebuild_root(&leaves, leaf, model_combine, model_promote)
                        .as_ref()
                        .map(value),
                    "{len} leaves, leaf {leaf}"
                );
            }
        }
    }
}

fn snapshot_of(stakes: &[u64]) -> ValidatorSetSnapshot {
    let validators = stakes
        .iter()
        .enumerate()
        .map(|(at, &stake)| ValidatorEntry {
            address: Address::from([u8::try_from(at + 1).expect("a small set"); 32]),
            stake,
            bls_public_key: Vec::new(),
            pop_signature: Vec::new(),
            lane_key: Vec::new(),
        })
        .collect();
    ValidatorSetSnapshot::new(1, validators)
}

/// `FinalityCert::verify_with_committee` counts voted stake with
/// `ValidatorSetSnapshot::bitmap_voted_stake`; the Kani harness proves the
/// bound on the model. Over every bitmap of every set the model covers, the
/// two count the same stake. The model indexes stake by position and
/// production reads it by address; they agree because a snapshot built
/// from state holds each address once (state keys validators by address).
#[test]
fn bitmap_stake_accounting_matches_the_kani_mirror() {
    let mut seed = 0xB17_u64;
    for round in 0..200 {
        for n in 0..=model::MAX_MIRROR_VALIDATORS {
            let raw: Vec<u64> = (0..n)
                .map(|_| {
                    let draw = sample(&mut seed);
                    if round % 2 == 0 {
                        draw
                    } else {
                        draw % 10_000
                    }
                })
                .collect();
            let snapshot = snapshot_of(&raw);
            let mut stakes = [0u64; model::MAX_MIRROR_VALIDATORS];
            for (at, validator) in snapshot.validators.iter().enumerate() {
                stakes[at] = validator.stake;
            }
            let total = model::stake_sum(&stakes, n);
            if let Ok(narrow) = u64::try_from(total) {
                assert_eq!(snapshot.total_stake, narrow);
            }
            for bits in 0..=u8::MAX {
                let voted = snapshot.bitmap_voted_stake(&[bits]);
                assert_eq!(
                    model::bitmap_voted_stake(&stakes, n, &[bits]),
                    voted,
                    "{n} validators, bitmap {bits:#010b}"
                );
                assert!(voted <= total);
            }
        }
    }
}

/// The split-pair attoBUD arithmetic the model proves is the `Account`
/// total (`balance * 10^12 + frac_attos`) production keeps: adding or
/// subtracting through the model lands on the pair production normalizes
/// the same total into, and refuses where production refuses.
#[test]
fn attobud_split_arithmetic_matches_the_account_total() {
    use crate::core::account::{AccountState, ATTOS_PER_ATOM};
    assert_eq!(model::ATTO_PER_ATOM, ATTOS_PER_ATOM);
    let holder = Address::from([0xA7; 32]);
    let mut state = AccountState::new();
    let mut seed = 0xA770_u64;
    let edges = [0, 1, ATTOS_PER_ATOM - 1];
    for case in 0..5_000u64 {
        let balance = match case % 4 {
            0 => u64::MAX - sample(&mut seed) % 4,
            1 => sample(&mut seed) % 8,
            _ => sample(&mut seed),
        };
        let frac = edges
            .get(usize::try_from(case % 5).expect("small"))
            .copied()
            .unwrap_or_else(|| sample(&mut seed) % ATTOS_PER_ATOM);
        let delta_atoms = match case % 3 {
            0 => sample(&mut seed) % 8,
            1 => sample(&mut seed),
            _ => balance,
        };
        let delta_frac = sample(&mut seed) % ATTOS_PER_ATOM;
        let account = state.get_or_create(&holder);
        account.balance = balance;
        account.frac_attos = frac;
        let total = account.checked_total_attos().expect("a valid pair");
        let delta = u128::from(delta_atoms) * u128::from(ATTOS_PER_ATOM) + u128::from(delta_frac);

        let production_add = total.checked_add(delta).and_then(|sum| {
            let mut copy = account.clone();
            copy.set_from_total_attos(sum)
                .ok()
                .map(|()| (copy.balance, copy.frac_attos))
        });
        assert_eq!(
            model::checked_add_frac_attos(balance, frac, delta_atoms, delta_frac),
            production_add,
            "({balance}, {frac}) + ({delta_atoms}, {delta_frac})"
        );
        let production_sub = total.checked_sub(delta).and_then(|rest| {
            let mut copy = account.clone();
            copy.set_from_total_attos(rest)
                .ok()
                .map(|()| (copy.balance, copy.frac_attos))
        });
        assert_eq!(
            model::checked_sub_frac_attos(balance, frac, delta_atoms, delta_frac),
            production_sub,
            "({balance}, {frac}) - ({delta_atoms}, {delta_frac})"
        );
    }
    // An out-of-range fraction is refused by both.
    assert_eq!(model::checked_add_frac_attos(1, ATTOS_PER_ATOM, 0, 0), None);
    let account = state.get_or_create(&holder);
    account.frac_attos = ATTOS_PER_ATOM;
    assert!(account.checked_total_attos().is_err());
}

/// The model's fee split is the split `settle_uel_fee_attos` books when a
/// burn reserve is configured: a tenth of the base fee burned, the rest to
/// the security pool, the whole tip to the proposer. Without a reserve the
/// burn is booked in whole atoms and the sub-atom dust joins the pool; the
/// model does not model that rounding, and this test says so by checking it
/// separately.
#[test]
fn uel_fee_split_matches_the_kani_model() {
    use crate::core::account::{AccountState, ATTOS_PER_ATOM};
    use crate::execution::coordinator::gas::{settle_uel_fee_attos, MIN_UEL_BASE_FEE_ATTOS};
    let payer = Address::from([0xB1; 32]);
    let proposer = Address::from([0xB2; 32]);
    let reserve = Address::from([0xB3; 32]);
    let atom = u128::from(ATTOS_PER_ATOM);
    let mut seed = 0xFEE_u64;
    for case in 0..500u64 {
        let base = MIN_UEL_BASE_FEE_ATTOS + u128::from(sample(&mut seed) % 1_000_000_000_000_000);
        let tip = match case % 3 {
            0 => 0,
            _ => u128::from(sample(&mut seed) % 1_000_000_000_000),
        };
        let (burn, pool, proposer_tip) = model::split_uel_fee(
            u64::try_from(base).expect("sampled below u64"),
            u64::try_from(tip).expect("sampled below u64"),
        )
        .expect("no overflow in the sample");
        for with_reserve in [true, false] {
            let mut state = AccountState::new();
            state.add_balance(&payer, 1_000_000_000_000);
            state.burn_reserve_address = with_reserve.then_some(reserve);
            let settled =
                settle_uel_fee_attos(&mut state, &payer, &proposer, 1, base, base + tip, tip)
                    .expect("a funded payer settles");
            assert_eq!(
                settled.proposer_tip_attos,
                u128::from(proposer_tip),
                "tip {tip}"
            );
            assert_eq!(
                settled.burned_attos + settled.security_pool_attos,
                u128::from(burn) + u128::from(pool),
                "base {base}"
            );
            let expected_burn = if with_reserve {
                u128::from(burn)
            } else {
                u128::from(burn) / atom * atom
            };
            assert_eq!(
                settled.burned_attos, expected_burn,
                "base {base}, reserve {with_reserve}"
            );
        }
    }
}
