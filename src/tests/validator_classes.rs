//! Validator classes and the single registration door, and the Mobile duty
//! lane those classes feed.
//!
//! The lane's two named tests (`mobile_duty_tx_lane_is_rate_limited`,
//! `duty_lane_budget_is_twenty_percent`) live here because the lane exists for
//! the Mobile class: a Full validator answers audits from a machine that pays
//! fees without noticing, and the free, rate limited lane is what makes a
//! phone's duty work affordable.

use crate::bud::tx::BudTx;
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};
use crate::crypto::primitives::{KeyPair, ValidatorKeys};
use crate::execution::executor::Executor;
use crate::mempool::duty_lane::{block_bytes, block_share_bytes, is_duty, window_at, DutyRefusal};
use crate::mempool::pool::{Mempool, MempoolConfig, MempoolError, DEFAULT_DUTY_BLOCK_BYTES};
use crate::validators::{
    quota_update_message, LeaderCommitment, SeatFields, ValidatorClass, ValidatorRegistration,
    ValidatorTx,
};

const TESTNET: u64 = 45261;

fn operator_seed(n: u8) -> [u8; 32] {
    [n; 32]
}

fn operator_key(n: u8) -> Vec<u8> {
    crate::validators::operator_public_key(&operator_seed(n)).unwrap()
}

fn operator_sign(n: u8, chain_id: u64, owner: &Address, quota: u64, seq: u64) -> Vec<u8> {
    crate::validators::operator_key(&operator_seed(n))
        .unwrap()
        .sign(
            crate::crypto::ctx::VALIDATOR_V1,
            &quota_update_message(chain_id, owner, quota, seq),
        )
        .unwrap()
}

struct Fixture {
    owner: Address,
    bls_key: Vec<u8>,
    bls_pop: Vec<u8>,
    seat: SeatFields,
}

fn fixture(owner_byte: u8, chain_id: u64) -> Fixture {
    fixture_for(Address::from([owner_byte; 32]), chain_id)
}

fn fixture_for(owner: Address, chain_id: u64) -> Fixture {
    let keys = ValidatorKeys::generate().unwrap();
    let bls = keys.bls_key.as_ref().unwrap();
    Fixture {
        owner,
        bls_key: bls.public_key.clone(),
        bls_pop: bls.generate_pop(chain_id, &owner),
        seat: SeatFields {
            lane_key: keys
                .test_lane_key_bytes(chain_id)
                .expect("the fixture has a lane key"),
            leader_commitment: LeaderCommitment {
                commitment: [7u8; 32],
                length: 1024,
            },
        },
    }
}

fn registration(f: &Fixture, class: ValidatorClass, n: u8) -> ValidatorRegistration {
    ValidatorRegistration {
        owner: f.owner,
        class,
        operator_key: operator_key(n),
        bls_key: f.bls_key.clone(),
        bls_pop: f.bls_pop.clone(),
        seat: class.holds_seat().then(|| f.seat.clone()),
        custody_quota_bytes: 1 << 30,
        relay_offer: None,
        gateway_offer: None,
        peer_id: [n; 32],
    }
}

fn tx(from: Address, amount: u64, nonce: u64, chain_id: u64, v: ValidatorTx) -> Transaction {
    Transaction::new_with_chain_id(
        from,
        Address::zero(),
        amount,
        1,
        nonce,
        Vec::new(),
        chain_id,
        TransactionType::Validator(v),
    )
}

fn apply(state: &mut AccountState, t: &Transaction) -> Result<(), String> {
    Executor::apply_transaction_checked(state, t).map_err(|e| e.code().to_string())
}

fn funded(owner: &Address, amount: u64) -> AccountState {
    let mut state = AccountState::new();
    state.add_balance(owner, amount);
    state
}

#[test]
fn validator_registration_requires_class_min_stake() {
    // Devnet floors: Full 1_000, Mobile 100.
    let f = fixture(1, DEFAULT_CHAIN_ID);
    let mut state = funded(&f.owner, 10_000);
    let full = registration(&f, ValidatorClass::Full, 1);
    let below = tx(
        f.owner,
        999,
        0,
        DEFAULT_CHAIN_ID,
        ValidatorTx::Register(Box::new(full.clone())),
    );
    assert_eq!(
        apply(&mut state, &below).unwrap_err(),
        "validator_stake_below_class_floor"
    );
    let at_floor = tx(
        f.owner,
        1_000,
        0,
        DEFAULT_CHAIN_ID,
        ValidatorTx::Register(Box::new(full)),
    );
    apply(&mut state, &at_floor).unwrap();
    let validator = state
        .validators
        .get(&f.owner)
        .expect("Full joins the consensus set");
    assert!(validator.active, "a registered Full validator is active");
    assert_eq!(validator.stake, 1_000);
    assert_eq!(
        state.validator_directory.get(&f.owner).unwrap().class,
        ValidatorClass::Full
    );

    let m = fixture(2, DEFAULT_CHAIN_ID);
    let mut state = funded(&m.owner, 10_000);
    let mobile = registration(&m, ValidatorClass::Mobile, 2);
    let below = tx(
        m.owner,
        99,
        0,
        DEFAULT_CHAIN_ID,
        ValidatorTx::Register(Box::new(mobile.clone())),
    );
    assert_eq!(
        apply(&mut state, &below).unwrap_err(),
        "validator_stake_below_class_floor"
    );
    let ok = tx(
        m.owner,
        100,
        0,
        DEFAULT_CHAIN_ID,
        ValidatorTx::Register(Box::new(mobile)),
    );
    apply(&mut state, &ok).unwrap();
    assert!(
        !state.validators.contains_key(&m.owner),
        "a mobile validator holds no consensus seat"
    );
    assert_eq!(state.validator_directory.get(&m.owner).unwrap().stake, 100);
}

/// Governance may vote the bond floor of a seat above the network's. The
/// `Register` door and the class change read the network constant alone, so a
/// bond the vote had ruled out still bought a seat. The vote prices a seat; a
/// phone keeps its own floor.
#[test]
fn a_voted_bond_floor_binds_the_registration_door() {
    let mut state = AccountState::new();
    let mut params = *state.registry.params();
    params.min_stake = 4_000;
    state.registry.set_params(params);

    let f = fixture(0x81, DEFAULT_CHAIN_ID);
    state.add_balance(&f.owner, 10_000);
    let register = |amount, class, n, f: &Fixture| {
        tx(
            f.owner,
            amount,
            0,
            DEFAULT_CHAIN_ID,
            ValidatorTx::Register(Box::new(registration(f, class, n))),
        )
    };
    for below in [1_000, 3_999] {
        assert_eq!(
            apply(&mut state, &register(below, ValidatorClass::Full, 0x81, &f)).unwrap_err(),
            "validator_stake_below_class_floor",
            "a bond of {below} under a voted floor of 4,000"
        );
    }
    assert!(!state.validators.contains_key(&f.owner));
    apply(&mut state, &register(4_000, ValidatorClass::Full, 0x81, &f)).unwrap();
    assert!(state.validators.get(&f.owner).unwrap().active);

    let m = fixture(0x82, DEFAULT_CHAIN_ID);
    state.add_balance(&m.owner, 10_000);
    apply(
        &mut state,
        &register(1_000, ValidatorClass::Mobile, 0x82, &m),
    )
    .expect("the vote does not price a phone");
    let to_full = tx(
        m.owner,
        0,
        1,
        DEFAULT_CHAIN_ID,
        ValidatorTx::ChangeClass {
            new_class: ValidatorClass::Full,
            seat: Some(m.seat.clone()),
        },
    );
    assert_eq!(
        apply(&mut state, &to_full).unwrap_err(),
        "validator_stake_below_class_floor",
        "a mobile bond at the network floor does not buy a seat under the vote"
    );
}

/// A Mobile bond leaves its owner's balance for the directory record and for
/// nothing else, so the supply ledger has to find it there. It did not: each
/// non-seat registration took its bond out of `total_bud_committed` and gave
/// the same amount back as issuance headroom under the cap, room a bridge
/// mint could then fill.
#[test]
fn a_directory_bond_still_counts_against_the_supply_cap() {
    let m = fixture(0x7A, DEFAULT_CHAIN_ID);
    let mut state = funded(&m.owner, 10_000);
    let committed = state.total_bud_committed();
    let headroom = state.supply_capacity_remaining();
    let register = tx(
        m.owner,
        100,
        0,
        DEFAULT_CHAIN_ID,
        ValidatorTx::Register(Box::new(registration(&m, ValidatorClass::Mobile, 0x7A))),
    );
    apply(&mut state, &register).unwrap();
    assert_eq!(state.validator_directory.get(&m.owner).unwrap().stake, 100);
    assert!(!state.validators.contains_key(&m.owner));
    // Only the fee of 1 is in flight; the block's fee split pays it out.
    assert_eq!(
        state.total_bud_committed(),
        committed - 1,
        "the bond is still committed supply"
    );
    assert_eq!(
        state.supply_capacity_remaining(),
        headroom + 1,
        "the bond opens no issuance headroom"
    );
}

/// The bond of a Mobile validator had no way back: `Unstake` reads the
/// consensus set, and the record that held it was never removed.
#[test]
fn a_mobile_validator_leaves_with_its_bond_and_may_return() {
    let m = fixture(0x7B, DEFAULT_CHAIN_ID);
    let mut state = funded(&m.owner, 10_000);
    let register = |nonce| {
        let registration = registration(&m, ValidatorClass::Mobile, 0x7B);
        let register = ValidatorTx::Register(Box::new(registration));
        tx(m.owner, 100, nonce, DEFAULT_CHAIN_ID, register)
    };
    let leave = |nonce| tx(m.owner, 0, nonce, DEFAULT_CHAIN_ID, ValidatorTx::Leave);
    let raise = |nonce| {
        let quota = 2 << 30;
        let update = ValidatorTx::UpdateCustodyQuota {
            owner: m.owner,
            new_quota_bytes: quota,
            seq: 0,
            operator_signature: operator_sign(0x7B, DEFAULT_CHAIN_ID, &m.owner, quota, 0),
        };
        tx(m.owner, 0, nonce, DEFAULT_CHAIN_ID, update)
    };
    assert_eq!(
        apply(&mut state, &leave(0)).unwrap_err(),
        "validator_not_registered"
    );
    apply(&mut state, &register(0)).unwrap();
    apply(&mut state, &raise(1)).unwrap();
    assert_eq!(
        apply(&mut state, &leave(2)).unwrap_err(),
        "validator_quota_pending"
    );
    state.advance_epoch(1_000, DEFAULT_CHAIN_ID);

    let committed = state.total_bud_committed();
    apply(&mut state, &leave(2)).expect("the owner leaves");
    assert!(state.validator_directory.get(&m.owner).is_none());
    assert_eq!(state.total_bud_committed(), committed - 1, "only the fee");
    let window = state.registry.params().unbonding_epochs;
    let entry = &state.unbonding_queue[0];
    assert_eq!((entry.address, entry.amount), (m.owner, 100));
    assert_eq!(entry.release_epoch, state.epoch_index + window);

    // The signature given to the first record does not fit the second.
    apply(&mut state, &register(3)).expect("the owner returns");
    assert_eq!(
        apply(&mut state, &raise(4)).unwrap_err(),
        "validator_quota_sequence"
    );

    let before = state.get_balance(&m.owner);
    for step in 0..=window {
        state.advance_epoch(2_000 + u128::from(step), DEFAULT_CHAIN_ID);
    }
    assert_eq!(
        state.get_balance(&m.owner),
        before + 100,
        "the bond is home"
    );
}

/// A Full validator's stake is in the consensus set and leaves there.
#[test]
fn a_full_validator_does_not_leave_through_the_directory() {
    let f = fixture(0x7C, DEFAULT_CHAIN_ID);
    let mut state = funded(&f.owner, 10_000);
    let register = ValidatorTx::Register(Box::new(registration(&f, ValidatorClass::Full, 0x7C)));
    apply(
        &mut state,
        &tx(f.owner, 1_000, 0, DEFAULT_CHAIN_ID, register),
    )
    .unwrap();
    let leave = tx(f.owner, 0, 1, DEFAULT_CHAIN_ID, ValidatorTx::Leave);
    assert_eq!(
        apply(&mut state, &leave).unwrap_err(),
        "validator_full_leaves_by_unstake"
    );
}

#[test]
fn the_testnet_floors_are_ten_bud_for_a_phone_and_a_thousand_for_a_full_validator() {
    use crate::tokenomics::bud;
    let m = fixture(3, TESTNET);
    let mut state = funded(&m.owner, bud(2_000));
    let mobile = registration(&m, ValidatorClass::Mobile, 3);
    let ten = tx(
        m.owner,
        bud(10),
        0,
        TESTNET,
        ValidatorTx::Register(Box::new(mobile)),
    );
    apply(&mut state, &ten).unwrap();

    let f = fixture(4, TESTNET);
    let mut state = funded(&f.owner, bud(2_000));
    let full = registration(&f, ValidatorClass::Full, 4);
    let ten = tx(
        f.owner,
        bud(10),
        0,
        TESTNET,
        ValidatorTx::Register(Box::new(full.clone())),
    );
    assert_eq!(
        apply(&mut state, &ten).unwrap_err(),
        "validator_stake_below_class_floor"
    );
    let thousand = tx(
        f.owner,
        bud(1_000),
        0,
        TESTNET,
        ValidatorTx::Register(Box::new(full)),
    );
    apply(&mut state, &thousand).unwrap();
}

#[test]
fn mobile_registration_refuses_seat_fields() {
    let f = fixture(5, DEFAULT_CHAIN_ID);
    let mut state = funded(&f.owner, 10_000);

    let mut with_seat = registration(&f, ValidatorClass::Mobile, 5);
    with_seat.seat = Some(f.seat.clone());
    let t = tx(
        f.owner,
        100,
        0,
        DEFAULT_CHAIN_ID,
        ValidatorTx::Register(Box::new(with_seat)),
    );
    assert_eq!(
        apply(&mut state, &t).unwrap_err(),
        "validator_mobile_refuses_seat_fields"
    );

    let mut with_relay = registration(&f, ValidatorClass::MobileOpportunistic, 5);
    with_relay.relay_offer = Some(crate::validators::RelayOffer {
        multiaddrs: vec!["/ip4/203.0.113.7/tcp/5001".into()],
        capacity_kbps: 1_000,
    });
    let t = tx(
        f.owner,
        100,
        0,
        DEFAULT_CHAIN_ID,
        ValidatorTx::Register(Box::new(with_relay)),
    );
    assert_eq!(
        apply(&mut state, &t).unwrap_err(),
        "validator_mobile_refuses_relay_offer"
    );

    let mut with_gateway = registration(&f, ValidatorClass::Mobile, 5);
    with_gateway.gateway_offer = Some(crate::validators::GatewayOffer {
        address: "gw.example".into(),
    });
    let t = tx(
        f.owner,
        100,
        0,
        DEFAULT_CHAIN_ID,
        ValidatorTx::Register(Box::new(with_gateway)),
    );
    assert_eq!(
        apply(&mut state, &t).unwrap_err(),
        "validator_mobile_refuses_gateway_offer"
    );

    // A Full registration without the seat fields is refused the other way.
    let mut no_seat = registration(&f, ValidatorClass::Full, 5);
    no_seat.seat = None;
    let t = tx(
        f.owner,
        1_000,
        0,
        DEFAULT_CHAIN_ID,
        ValidatorTx::Register(Box::new(no_seat)),
    );
    assert_eq!(
        apply(&mut state, &t).unwrap_err(),
        "validator_full_needs_seat_fields"
    );
    assert!(state.validator_directory.is_empty());
}

#[test]
fn change_class_activates_next_epoch() {
    let f = fixture(6, DEFAULT_CHAIN_ID);
    let mut state = funded(&f.owner, 10_000);
    let reg = registration(&f, ValidatorClass::Mobile, 6);
    apply(
        &mut state,
        &tx(
            f.owner,
            1_000,
            0,
            DEFAULT_CHAIN_ID,
            ValidatorTx::Register(Box::new(reg)),
        ),
    )
    .unwrap();

    // Mobile to opportunistic: effective one epoch later.
    let change = tx(
        f.owner,
        0,
        1,
        DEFAULT_CHAIN_ID,
        ValidatorTx::ChangeClass {
            new_class: ValidatorClass::MobileOpportunistic,
            seat: None,
        },
    );
    apply(&mut state, &change).unwrap();
    assert_eq!(
        state.validator_directory.get(&f.owner).unwrap().class,
        ValidatorClass::Mobile,
        "the class does not change in the epoch of the request"
    );
    state.advance_epoch(1_000, DEFAULT_CHAIN_ID);
    assert_eq!(
        state.validator_directory.get(&f.owner).unwrap().class,
        ValidatorClass::MobileOpportunistic
    );

    // Opportunistic to Full: the seat fields arrive with the request, the bond
    // moves into the consensus set at the epoch boundary. A devnet test key
    // signs 16 blocks, and the seat starts in epoch 2, at block 20: a key that
    // is over by then is refused now, not dropped at the boundary.
    let upgrade = |seat| {
        tx(
            f.owner,
            0,
            2,
            DEFAULT_CHAIN_ID,
            ValidatorTx::ChangeClass {
                new_class: ValidatorClass::Full,
                seat: Some(seat),
            },
        )
    };
    assert_eq!(state.epoch_index, 1);
    assert_eq!(
        apply(&mut state, &upgrade(f.seat.clone())).unwrap_err(),
        "validator_lane_key_refused"
    );
    let mut seat = f.seat.clone();
    seat.lane_key = ValidatorKeys::generate()
        .unwrap()
        .lane_signer_in_era(DEFAULT_CHAIN_ID, 8, None)
        .unwrap()
        .key()
        .to_bytes();
    apply(&mut state, &upgrade(seat)).unwrap();
    assert!(!state.validators.contains_key(&f.owner));
    state.advance_epoch(2_000, DEFAULT_CHAIN_ID);
    let record = state.validator_directory.get(&f.owner).unwrap();
    assert_eq!(record.class, ValidatorClass::Full);
    assert_eq!(
        record.stake, 0,
        "the bond left the record for the consensus set"
    );
    let validator = state
        .validators
        .get(&f.owner)
        .expect("Full holds a seat now");
    assert_eq!(validator.stake, 1_000);
    assert!(validator.active);
}

#[test]
fn a_full_validator_does_not_change_class_through_the_directory() {
    let f = fixture(7, DEFAULT_CHAIN_ID);
    let mut state = funded(&f.owner, 10_000);
    let reg = registration(&f, ValidatorClass::Full, 7);
    apply(
        &mut state,
        &tx(
            f.owner,
            1_000,
            0,
            DEFAULT_CHAIN_ID,
            ValidatorTx::Register(Box::new(reg)),
        ),
    )
    .unwrap();
    let change = tx(
        f.owner,
        0,
        1,
        DEFAULT_CHAIN_ID,
        ValidatorTx::ChangeClass {
            new_class: ValidatorClass::Mobile,
            seat: None,
        },
    );
    assert_eq!(
        apply(&mut state, &change).unwrap_err(),
        "validator_full_leaves_through_handover"
    );
}

#[test]
fn operator_key_cannot_withdraw_stake() {
    let f = fixture(8, DEFAULT_CHAIN_ID);
    let mut state = funded(&f.owner, 10_000);
    let reg = registration(&f, ValidatorClass::Mobile, 8);
    apply(
        &mut state,
        &tx(
            f.owner,
            500,
            0,
            DEFAULT_CHAIN_ID,
            ValidatorTx::Register(Box::new(reg)),
        ),
    )
    .unwrap();
    let before = state.validator_directory.get(&f.owner).unwrap().clone();
    let owner_balance_before = state.get_balance(&f.owner);

    // Every owner-only operation names the sender as the owner. An account
    // that is not the owner, such as the operator's own account, is refused.
    let operator_account = Address::from([0xEE; 32]);
    state.add_balance(&operator_account, 100);
    for v in [
        ValidatorTx::ChangeClass {
            new_class: ValidatorClass::MobileOpportunistic,
            seat: None,
        },
        ValidatorTx::RotateOperatorKey {
            new_operator_key: operator_key(99),
        },
    ] {
        let t = tx(operator_account, 0, 0, DEFAULT_CHAIN_ID, v);
        assert_eq!(
            apply(&mut state, &t).unwrap_err(),
            "validator_not_registered"
        );
    }

    // The operator signature unlocks the quota update only, and only the
    // registered operator key's signature does.
    let wrong_key_signature = operator_sign(77, DEFAULT_CHAIN_ID, &f.owner, 2 << 30, 0);
    let forged = tx(
        operator_account,
        0,
        0,
        DEFAULT_CHAIN_ID,
        ValidatorTx::UpdateCustodyQuota {
            owner: f.owner,
            new_quota_bytes: 2 << 30,
            seq: 0,
            operator_signature: wrong_key_signature,
        },
    );
    assert_eq!(
        apply(&mut state, &forged).unwrap_err(),
        "validator_operator_signature_invalid"
    );

    let genuine = tx(
        operator_account,
        0,
        0,
        DEFAULT_CHAIN_ID,
        ValidatorTx::UpdateCustodyQuota {
            owner: f.owner,
            new_quota_bytes: 2 << 30,
            seq: 0,
            operator_signature: operator_sign(8, DEFAULT_CHAIN_ID, &f.owner, 2 << 30, 0),
        },
    );
    apply(&mut state, &genuine).unwrap();
    let after = state.validator_directory.get(&f.owner).unwrap();
    assert_eq!(after.stake, before.stake, "the operator key moved no stake");
    assert_eq!(
        after.class, before.class,
        "the operator key changed no class"
    );
    assert_eq!(
        after.owner, before.owner,
        "the operator key changed no reward address"
    );
    assert_eq!(
        state.get_balance(&f.owner),
        owner_balance_before,
        "the owner balance is untouched"
    );
}

#[test]
fn roles_5_and_9_are_reserved_and_refused() {
    use crate::registry::role::roles;
    let who = Address::from([9u8; 32]);
    let mut state = funded(&who, 10_000_000);
    let min = crate::registry::MIN_REGISTRATION_STAKE;
    for role in [roles::RETIRED[0], roles::CONTENT_VALIDATOR] {
        assert!(matches!(
            state.bond_role(&who, role, min),
            Err(crate::registry::RegistryError::UnsupportedRole { .. })
        ));
        let t = Transaction::new_with_chain_id(
            who,
            Address::zero(),
            min,
            1,
            0,
            Vec::new(),
            DEFAULT_CHAIN_ID,
            TransactionType::RoleBond { role: role.value() },
        );
        assert_eq!(apply(&mut state, &t).unwrap_err(), "role_bond_failed");
    }
    assert_eq!(
        state.get_balance(&who),
        10_000_000,
        "a refused bond moves nothing"
    );
}

#[test]
fn rotate_operator_key_takes_effect_next_epoch() {
    let f = fixture(10, DEFAULT_CHAIN_ID);
    let mut state = funded(&f.owner, 10_000);
    let reg = registration(&f, ValidatorClass::Mobile, 10);
    apply(
        &mut state,
        &tx(
            f.owner,
            500,
            0,
            DEFAULT_CHAIN_ID,
            ValidatorTx::Register(Box::new(reg)),
        ),
    )
    .unwrap();

    let new_key = operator_key(11);
    apply(
        &mut state,
        &tx(
            f.owner,
            0,
            1,
            DEFAULT_CHAIN_ID,
            ValidatorTx::RotateOperatorKey {
                new_operator_key: new_key.clone(),
            },
        ),
    )
    .unwrap();
    assert_eq!(
        state
            .validator_directory
            .get(&f.owner)
            .unwrap()
            .operator_key,
        operator_key(10),
        "the old key stays in force until the next epoch"
    );
    state.advance_epoch(1_000, DEFAULT_CHAIN_ID);
    assert_eq!(
        state
            .validator_directory
            .get(&f.owner)
            .unwrap()
            .operator_key,
        new_key
    );

    let carrier = Address::from([0xCC; 32]);
    state.add_balance(&carrier, 100);
    let quota_tx = |signer: u8, nonce| {
        tx(
            carrier,
            0,
            nonce,
            DEFAULT_CHAIN_ID,
            ValidatorTx::UpdateCustodyQuota {
                owner: f.owner,
                new_quota_bytes: 2 << 30,
                seq: 0,
                operator_signature: operator_sign(signer, DEFAULT_CHAIN_ID, &f.owner, 2 << 30, 0),
            },
        )
    };
    assert_eq!(
        apply(&mut state, &quota_tx(10, 0)).unwrap_err(),
        "validator_operator_signature_invalid",
        "the rotated-out key no longer signs"
    );
    apply(&mut state, &quota_tx(11, 0)).unwrap();
}

#[test]
fn quota_increase_activates_next_epoch() {
    let f = fixture(12, DEFAULT_CHAIN_ID);
    let mut state = funded(&f.owner, 10_000);
    let reg = registration(&f, ValidatorClass::Mobile, 12);
    apply(
        &mut state,
        &tx(
            f.owner,
            500,
            0,
            DEFAULT_CHAIN_ID,
            ValidatorTx::Register(Box::new(reg)),
        ),
    )
    .unwrap();
    let old = state
        .validator_directory
        .get(&f.owner)
        .unwrap()
        .custody_quota_bytes;

    let raise = |quota: u64, seq: u64, nonce: u64| {
        tx(
            f.owner,
            0,
            nonce,
            DEFAULT_CHAIN_ID,
            ValidatorTx::UpdateCustodyQuota {
                owner: f.owner,
                new_quota_bytes: quota,
                seq,
                operator_signature: operator_sign(12, DEFAULT_CHAIN_ID, &f.owner, quota, seq),
            },
        )
    };
    apply(&mut state, &raise(old * 2, 0, 1)).unwrap();
    assert_eq!(
        state
            .validator_directory
            .get(&f.owner)
            .unwrap()
            .custody_quota_bytes,
        old,
        "the quota does not change in the epoch of the request"
    );
    state.advance_epoch(1_000, DEFAULT_CHAIN_ID);
    assert_eq!(
        state
            .validator_directory
            .get(&f.owner)
            .unwrap()
            .custody_quota_bytes,
        old * 2
    );

    // The same signed update cannot be replayed, and a decrease is not an
    // increase: lowering the quota goes through ReleaseShares.
    assert_eq!(
        apply(&mut state, &raise(old * 2, 0, 2)).unwrap_err(),
        "validator_quota_sequence"
    );
    assert_eq!(
        apply(&mut state, &raise(old, 1, 2)).unwrap_err(),
        "validator_quota_decrease_via_release"
    );
}

#[test]
fn the_directory_is_part_of_the_state_root_and_the_snapshot() {
    let f = fixture(13, DEFAULT_CHAIN_ID);
    let mut state = funded(&f.owner, 10_000);
    let before = state.calculate_state_root();
    let reg = registration(&f, ValidatorClass::Mobile, 13);
    apply(
        &mut state,
        &tx(
            f.owner,
            500,
            0,
            DEFAULT_CHAIN_ID,
            ValidatorTx::Register(Box::new(reg)),
        ),
    )
    .unwrap();
    assert_ne!(before, state.calculate_state_root());

    let snapshot = crate::chain::snapshot::StateSnapshotV2::from_state(
        &state,
        crate::chain::snapshot::StateSnapshotV2Params {
            height: 1,
            block_hash: "block-digest".into(),
            genesis_hash: "genesis-digest".into(),
            chain_id: DEFAULT_CHAIN_ID,
            finalized_height: 0,
            finalized_hash: "fin-digest".into(),
            finality_certificates: vec![],
        },
    );
    assert!(snapshot.verify(), "the digest covers the directory");
    let restored = AccountState::from_snapshot_v2(&snapshot);
    assert_eq!(
        restored.validator_directory, state.validator_directory,
        "a restore keeps the directory"
    );
}

#[test]
fn the_validator_transaction_survives_the_wire() {
    let f = fixture(14, DEFAULT_CHAIN_ID);
    let reg = registration(&f, ValidatorClass::Full, 14);
    let original = tx(
        f.owner,
        1_000,
        0,
        DEFAULT_CHAIN_ID,
        ValidatorTx::Register(Box::new(reg)),
    );
    let proto = crate::network::proto_conversions::pb::ProtoTransaction::from(&original);
    let back = Transaction::try_from(proto).expect("the payload decodes");
    assert_eq!(back.tx_type, original.tx_type);
}

#[test]
fn the_directory_answers_get_validator_list_relays_and_list_gateways() {
    use crate::validators::{DirectoryQuery, GatewayOffer, RelayOffer};
    let f = fixture(15, DEFAULT_CHAIN_ID);
    let mut state = funded(&f.owner, 10_000);
    let mut reg = registration(&f, ValidatorClass::Full, 15);
    reg.relay_offer = Some(RelayOffer {
        multiaddrs: vec!["/ip4/203.0.113.7/tcp/5001".into()],
        capacity_kbps: 5_000,
    });
    reg.gateway_offer = Some(GatewayOffer {
        address: "https://gw.example".into(),
    });
    apply(
        &mut state,
        &tx(
            f.owner,
            1_000,
            0,
            DEFAULT_CHAIN_ID,
            ValidatorTx::Register(Box::new(reg)),
        ),
    )
    .unwrap();

    let directory = &state.validator_directory;
    let one = directory.query_json(DirectoryQuery::One(f.owner));
    assert_eq!(one["class"], "full");
    assert_eq!(one["relayOffer"]["capacityKbps"], 5_000);
    assert_eq!(directory.query_json(DirectoryQuery::Relays)["count"], 1);
    assert_eq!(directory.query_json(DirectoryQuery::Gateways)["count"], 1);
    assert!(directory
        .query_json(DirectoryQuery::One(Address::from([0x55; 32])))
        .is_null());
}

/// A signed custody acknowledgement: a duty batch item.
fn duty_ack(keypair: &KeyPair, nonce: u64, object: [u8; 32]) -> Transaction {
    let from = Address::from(keypair.public_key_bytes());
    let mut tx = Transaction::new_with_chain_id(
        from,
        Address::zero(),
        0,
        0,
        nonce,
        Vec::new(),
        DEFAULT_CHAIN_ID,
        TransactionType::Bud(Box::new(BudTx::CustodyAck { object })),
    );
    tx.hash = tx.calculate_hash();
    tx.sign(keypair);
    tx
}

/// One batch per validator per window, and the lane's byte
/// ceiling.
///
/// Four properties, and the third is the one that makes the limit usable: a
/// replacement of the pending batch is admitted, because a phone that collects
/// one more audit before the window closes must be able to say so. Refusing it
/// would leave the validator with either a stale batch on chain or no batch at
/// all until the next window.
#[test]
fn mobile_duty_tx_lane_is_rate_limited() {
    let keypair = KeyPair::from_seed(&[21u8; 32]).unwrap();
    let now: u128 = 4_200_005;
    let window = window_at(now);

    let mut pool = Mempool::new(MempoolConfig {
        // A fee floor the batch must not pay: the lane is free
        // for registered active validators.
        min_fee: 5,
        duty_block_bytes: 64 * 1024,
        ..MempoolConfig::default()
    });

    // An unregistered account cannot bypass `min_fee` or occupy the free duty
    // lane merely by sending a duty-shaped transaction.
    let first = duty_ack(&keypair, 0, [1u8; 32]);
    assert_eq!(first.fee, 0);
    assert!(is_duty(&first));
    assert_eq!(
        pool.admit_at(first.clone(), now),
        Err(MempoolError::FeeTooLow)
    );

    // Once the validator is synced into the active set, its duty batch enters
    // the free lane.
    pool.sync_duty_validators([first.from]);
    assert!(pool.admit_at(first, now).is_ok());

    // A second batch in the same window is refused, and the refusal says which
    // window and which batch is in the way.
    let second = duty_ack(&keypair, 1, [2u8; 32]);
    let refused = pool.admit_at(second, now).unwrap_err();
    assert_eq!(
        refused,
        MempoolError::DutyLaneRefused(DutyRefusal::SecondBatchInWindow {
            window,
            open_nonce: 0,
        })
    );

    // A replacement of the pending batch is admitted: the rule is one batch
    // per window, not one submission.
    let replacement = duty_ack(&keypair, 0, [3u8; 32]);
    assert!(pool.admit_at(replacement, now).is_ok());
    assert_eq!(pool.len(), 1);

    // The next window has its own slot, so the validator keeps sending.
    let next_window = now + 600_000;
    let later = duty_ack(&keypair, 1, [4u8; 32]);
    assert!(pool.admit_at(later, next_window).is_ok());
    assert_eq!(pool.len(), 2);

    // One byte of block budget is smaller than any batch. The batch is refused
    // for exceeding the per-block share before the lane ceiling is consulted,
    // rather than admitted and dropped later.
    let mut tiny = Mempool::new(MempoolConfig {
        min_fee: 1,
        duty_block_bytes: 1,
        ..MempoolConfig::default()
    });
    let tiny_tx = duty_ack(&keypair, 0, [5u8; 32]);
    tiny.sync_duty_validators([tiny_tx.from]);
    let refused = tiny.admit_at(tiny_tx, now);
    assert!(matches!(
        refused,
        Err(MempoolError::DutyLaneRefused(
            DutyRefusal::BatchExceedsBlockShare { .. }
        ))
    ));
    assert_eq!(tiny.len(), 0);
}

/// The duty lane fills at most 20 percent of a block, and
/// the batch past the share waits rather than disappearing.
#[test]
fn duty_lane_budget_is_twenty_percent() {
    assert_eq!(
        block_share_bytes(crate::consensus::MAX_BLOCK_SIZE),
        crate::consensus::MAX_BLOCK_SIZE / 5
    );
    assert_eq!(DEFAULT_DUTY_BLOCK_BYTES, 200_000);

    let now: u128 = 4_200_005;
    let batches: Vec<Transaction> = (1u8..=5)
        .map(|n| {
            let keypair = KeyPair::from_seed(&[n; 32]).unwrap();
            duty_ack(&keypair, 0, [n; 32])
        })
        .collect();
    let per_batch = batches.iter().map(block_bytes).max().unwrap_or(0);
    assert!(per_batch > 0);

    // A block of fifteen batches carries three of them in the lane's fifth.
    let cap = per_batch.saturating_mul(3);
    assert_eq!(block_share_bytes(per_batch.saturating_mul(15)), cap);

    let mut pool = Mempool::new(MempoolConfig {
        min_fee: 1,
        duty_block_bytes: cap,
        ..MempoolConfig::default()
    });
    pool.sync_duty_validators(batches.iter().map(|b| b.from));
    for batch in batches {
        assert!(pool.admit_at(batch, now).is_ok());
    }
    assert_eq!(pool.len(), 5);

    let picked = pool.get_sorted_transactions(64);
    let mut carried = 0usize;
    let mut carried_bytes = 0usize;
    for tx in &picked {
        if is_duty(tx) {
            carried += 1;
            carried_bytes = carried_bytes.saturating_add(block_bytes(tx));
        }
    }
    assert!(
        carried_bytes <= cap,
        "the lane took {carried_bytes} of {cap}"
    );
    assert!(carried > 0);
    assert!(
        carried < 5,
        "the share, not the fee order, is what stops the lane"
    );
    assert_eq!(
        pool.len(),
        5,
        "a batch past the share waits for the next block, it is not dropped"
    );

    // The share is a block rule, not a pool rule: the snapshot the reorg path
    // rebuilds the pool from carries every batch, because a transaction left
    // out of it is a transaction the node forgets.
    assert_eq!(pool.all_pending_transactions(pool.len()).len(), 5);
}

/// Register `keypair`'s account as a validator of `class` on `state`, bonded
/// at the devnet floor, and return its address.
fn register_class(
    state: &mut AccountState,
    keypair: &KeyPair,
    class: ValidatorClass,
    n: u8,
) -> Address {
    let owner = Address::from(keypair.public_key_bytes());
    state.add_balance(&owner, 10_000);
    let f = fixture_for(owner, DEFAULT_CHAIN_ID);
    let bond = if class.holds_seat() { 1_000 } else { 100 };
    let register = tx(
        owner,
        bond,
        state.get_nonce(&owner),
        DEFAULT_CHAIN_ID,
        ValidatorTx::Register(Box::new(registration(&f, class, n))),
    );
    apply(state, &register).unwrap();
    owner
}

/// The free lane's signer set is the validators that still have a bond and
/// may still do duty. A directory record outlives a penalty, so the record
/// alone does not put its owner in the lane.
#[test]
fn duty_lane_signers_exclude_slashed_jailed_and_unbonded_validators() {
    let full_key = KeyPair::from_seed(&[41u8; 32]).unwrap();
    let phone_key = KeyPair::from_seed(&[42u8; 32]).unwrap();
    let mut state = AccountState::new();
    let full = register_class(&mut state, &full_key, ValidatorClass::Full, 41);
    let phone = register_class(&mut state, &phone_key, ValidatorClass::Mobile, 42);
    assert!(state.validator_directory.get(&full).is_some());
    assert!(state.validator_directory.get(&phone).is_some());
    assert_eq!(
        state.duty_lane_signers(),
        std::collections::BTreeSet::from([full, phone]),
        "a bonded Full validator and a bonded phone both have the lane"
    );

    // Each penalty on the consensus entry takes the Full validator out, and
    // the directory record it still has does not put it back.
    for penalty in 0..3u8 {
        let mut penalised = state.clone();
        let seat = penalised.validators.get_mut(&full).unwrap();
        match penalty {
            0 => seat.jailed = true,
            1 => seat.slashed = true,
            _ => seat.active = false,
        }
        assert!(penalised.validator_directory.get(&full).is_some());
        assert_eq!(
            penalised.duty_lane_signers(),
            std::collections::BTreeSet::from([phone])
        );
    }

    // A seat class with no consensus entry at all has no seat to do duty from.
    let mut seatless = state.clone();
    seatless.validators.remove(&full);
    assert_eq!(
        seatless.duty_lane_signers(),
        std::collections::BTreeSet::from([phone])
    );

    // A phone whose bond is gone keeps its record and loses the lane.
    let mut unbonded = state.clone();
    unbonded
        .validator_directory
        .finish_class_change(&phone, ValidatorClass::Mobile, 100);
    assert_eq!(unbonded.validator_directory.get(&phone).unwrap().stake, 0);
    assert_eq!(
        unbonded.duty_lane_signers(),
        std::collections::BTreeSet::from([full])
    );
}

/// The same rule through the chain's own admission door, which installs the
/// signer set on every submission: a bonded phone's free batch is admitted,
/// and the batch of a phone that has no bond left is refused for its fee.
#[test]
fn chain_admission_door_gives_the_free_duty_lane_only_to_bonded_validators() {
    use crate::chain::blockchain::Blockchain;
    use crate::consensus::pow::PoWEngine;

    let bonded_key = KeyPair::from_seed(&[43u8; 32]).unwrap();
    let unbonded_key = KeyPair::from_seed(&[44u8; 32]).unwrap();
    let jailed_key = KeyPair::from_seed(&[45u8; 32]).unwrap();
    let mut chain = Blockchain::new(
        std::sync::Arc::new(PoWEngine::new(0)),
        None,
        DEFAULT_CHAIN_ID,
        None,
    );
    let bonded = register_class(&mut chain.state, &bonded_key, ValidatorClass::Mobile, 43);
    let unbonded = register_class(&mut chain.state, &unbonded_key, ValidatorClass::Mobile, 44);
    let jailed = register_class(&mut chain.state, &jailed_key, ValidatorClass::Full, 45);
    chain
        .state
        .validator_directory
        .finish_class_change(&unbonded, ValidatorClass::Mobile, 100);
    chain.state.validators.get_mut(&jailed).unwrap().jailed = true;

    // Every transaction pays the consensus floor. The lane lifts the node's
    // own pool floor, which here sits above it.
    let floor = chain.state.base_fee;
    chain.mempool.set_min_fee(floor.saturating_add(5));
    let batch_of = |key: &KeyPair, nonce: u64| {
        let from = Address::from(key.public_key_bytes());
        let mut tx = Transaction::new_with_chain_id(
            from,
            Address::zero(),
            0,
            floor,
            nonce,
            Vec::new(),
            DEFAULT_CHAIN_ID,
            TransactionType::Bud(Box::new(BudTx::CustodyAck { object: [9u8; 32] })),
        );
        tx.hash = tx.calculate_hash();
        tx.sign(key);
        tx
    };

    for (key, owner) in [(&unbonded_key, unbonded), (&jailed_key, jailed)] {
        let batch = batch_of(key, chain.state.get_nonce(&owner));
        let refusal = chain
            .add_transaction(batch)
            .expect_err("no bond behind the batch, no lane");
        assert!(refusal.contains("FeeTooLow"), "{refusal}");
    }
    assert_eq!(chain.mempool.len(), 0);

    let batch = batch_of(&bonded_key, chain.state.get_nonce(&bonded));
    chain
        .add_transaction(batch)
        .expect("a bonded phone's duty batch is not held to the pool floor");
    assert_eq!(chain.mempool.len(), 1);
}

/// The lane's pool ceiling is one number for every validator, so it must not
/// belong to whoever reached it first. A validator that parks batches fills
/// the lane, and the next validator's batch still gets in: the room comes from
/// the signer holding the most. A signer never displaces one that holds no
/// more than it would, and a refusal removes nothing.
#[test]
fn duty_lane_ceiling_is_shared_and_not_first_come() {
    let hog = KeyPair::from_seed(&[31u8; 32]).unwrap();
    let other = KeyPair::from_seed(&[32u8; 32]).unwrap();
    let newcomer = KeyPair::from_seed(&[33u8; 32]).unwrap();
    let now: u128 = 4_200_005;
    let window_ms: u128 = 600_000;

    let probes = [
        duty_ack(&hog, 0, [1u8; 32]),
        duty_ack(&hog, 1, [2u8; 32]),
        duty_ack(&hog, 2, [3u8; 32]),
        duty_ack(&hog, 3, [4u8; 32]),
        duty_ack(&other, 0, [5u8; 32]),
        duty_ack(&newcomer, 0, [6u8; 32]),
    ];
    // The batches submitted further down. A batch's size depends on its
    // signature and its fields, so the block share is taken from all of them:
    // none is then refused for its own size, and four of any of them fill the
    // lane.
    let fifth = duty_ack(&hog, 4, [7u8; 32]);
    let other_second = duty_ack(&other, 1, [8u8; 32]);
    let greedy = [
        duty_ack(&other, 2, [9u8; 32]),
        duty_ack(&hog, 2, [10u8; 32]),
    ];
    let largest = probes
        .iter()
        .chain([&fifth, &other_second])
        .chain(greedy.iter())
        .map(block_bytes)
        .max()
        .unwrap();
    let hog_address = probes[0].from;
    let other_address = probes[4].from;
    let newcomer_address = probes[5].from;

    // The lane holds four blocks of its share, so four batches fill it.
    let mut pool = Mempool::new(MempoolConfig {
        min_fee: 5,
        duty_block_bytes: largest,
        ..MempoolConfig::default()
    });
    pool.sync_duty_validators([hog_address, other_address, newcomer_address]);

    // One validator, one batch per window, four windows: the lane is full of
    // batches that all belong to it.
    let mut at = now;
    for batch in &probes[..4] {
        pool.admit_at(batch.clone(), at)
            .expect("the hog's batch fits");
        at += window_ms;
    }
    assert_eq!(pool.len(), 4);
    let late = now + window_ms * 4;

    // It cannot take more than the lane: nobody else holds anything to give.
    assert!(matches!(
        pool.admit_at(fifth, late),
        Err(MempoolError::DutyLaneRefused(
            DutyRefusal::LaneBytesFull { .. }
        ))
    ));
    assert_eq!(pool.len(), 4);

    // Another validator's batch is admitted, and the hog gives up its last
    // batch for it. The batches queued before that one are untouched.
    pool.admit_at(probes[4].clone(), late)
        .expect("a full lane still admits a signer that holds less of it");
    assert_eq!(pool.len(), 4);
    assert!(pool.get(&probes[4].hash).is_some());
    assert!(pool.get(&probes[3].hash).is_none());
    for kept in &probes[..3] {
        assert!(pool.get(&kept.hash).is_some());
    }

    // A second batch of that validator, in the next window, takes one more.
    pool.admit_at(other_second.clone(), late + window_ms)
        .expect("two batches against the hog's three");
    assert!(pool.get(&probes[2].hash).is_none());
    assert_eq!(pool.len(), 4);

    // Now both hold two. Neither can grow at the other's expense: it would
    // hold three against the other's two, and the refusal removes nothing.
    let before: Vec<String> = {
        let mut hashes: Vec<String> = pool
            .all_pending_transactions(pool.len())
            .into_iter()
            .map(|tx| tx.hash)
            .collect();
        hashes.sort();
        hashes
    };
    for batch in greedy {
        let refusal = pool.admit_at(batch, late + window_ms * 2);
        assert!(
            matches!(
                refusal,
                Err(MempoolError::DutyLaneRefused(
                    DutyRefusal::LaneBytesFull { .. }
                ))
            ),
            "{refusal:?}"
        );
    }
    let after: Vec<String> = {
        let mut hashes: Vec<String> = pool
            .all_pending_transactions(pool.len())
            .into_iter()
            .map(|tx| tx.hash)
            .collect();
        hashes.sort();
        hashes
    };
    assert_eq!(before, after, "a refused batch evicts nothing");

    // A third validator has no batch in the lane yet, so it is lighter than
    // both and is admitted. Whoever gives way loses its last batch, never its first.
    pool.admit_at(probes[5].clone(), late + window_ms * 2)
        .expect("a newcomer is lighter than every signer in the lane");
    assert_eq!(pool.len(), 4);
    assert!(pool.get(&probes[5].hash).is_some());
    assert!(pool.get(&probes[0].hash).is_some());
    assert!(pool.get(&probes[4].hash).is_some());
    let hog_second = pool.get(&probes[1].hash).is_some();
    let other_second_kept = pool.get(&other_second.hash).is_some();
    assert!(
        hog_second != other_second_kept,
        "exactly one of the two heavier signers gave up its last batch"
    );
}

/// A batch larger than the lane's share of one block can never be carried by
/// a block, so it is refused at the door instead of holding lane bytes until
/// it expires.
#[test]
fn duty_batch_larger_than_the_block_share_is_refused() {
    let keypair = KeyPair::from_seed(&[34u8; 32]).unwrap();
    let now: u128 = 4_200_005;
    let batch = duty_ack(&keypair, 0, [1u8; 32]);
    let batch_bytes = block_bytes(&batch);

    let mut pool = Mempool::new(MempoolConfig {
        min_fee: 5,
        duty_block_bytes: batch_bytes - 1,
        ..MempoolConfig::default()
    });
    pool.sync_duty_validators([batch.from]);
    assert_eq!(
        pool.admit_at(batch.clone(), now),
        Err(MempoolError::DutyLaneRefused(
            DutyRefusal::BatchExceedsBlockShare {
                batch_bytes,
                share: batch_bytes - 1,
            }
        ))
    );
    assert_eq!(pool.len(), 0);

    // At exactly the share it is a batch a block can carry.
    let mut exact = Mempool::new(MempoolConfig {
        min_fee: 5,
        duty_block_bytes: batch_bytes,
        ..MempoolConfig::default()
    });
    exact.sync_duty_validators([batch.from]);
    exact.admit_at(batch, now).expect("a batch at the share");
    assert_eq!(exact.get_sorted_transactions(8).len(), 1);
}

#[test]
fn resume_validator_is_suspension_only_and_activates_one_epoch_later() {
    let f = fixture(0x70, DEFAULT_CHAIN_ID);
    let mut state = funded(&f.owner, 10_000);
    apply(
        &mut state,
        &tx(
            f.owner,
            1_000,
            0,
            DEFAULT_CHAIN_ID,
            ValidatorTx::Register(Box::new(registration(&f, ValidatorClass::Full, 0x70))),
        ),
    )
    .unwrap();

    let resume = || tx(f.owner, 0, 1, DEFAULT_CHAIN_ID, ValidatorTx::Resume);
    assert_eq!(
        apply(&mut state, &resume()).unwrap_err(),
        "validator_not_suspended",
        "an active validator cannot manufacture a resume request"
    );
    assert_eq!(state.get_nonce(&f.owner), 1, "a refusal spends no nonce");

    let mut params = *state.registry.params();
    params.liveness_max_missed_epochs = 1;
    assert_eq!(
        state
            .liveness
            .record_epoch(1, &[f.owner], |_| false, &params),
        vec![f.owner]
    );
    // Epoch-close applies the tracker's suspension to validator duty.
    state.validators.get_mut(&f.owner).unwrap().active = false;
    state.epoch_index = 1;
    let stake_before = state.validators.get(&f.owner).unwrap().stake;

    apply(&mut state, &resume()).expect("the suspended owner requests resume");
    assert!(state.liveness.is_suspended(&f.owner));
    assert!(!state.validators.get(&f.owner).unwrap().active);

    state.advance_epoch(2, DEFAULT_CHAIN_ID);
    assert!(!state.liveness.is_suspended(&f.owner));
    let validator = state.validators.get(&f.owner).unwrap();
    assert!(validator.active && !validator.slashed && !validator.jailed);
    assert_eq!(
        validator.stake, stake_before,
        "absence and resume move no stake"
    );
}

/// `Stake` with `RegisterConsensusKeys`, and a genesis entry without a peer
/// key, seat a validator that has no directory record. Its suspension used to
/// be final: `Resume` asked for the record and `Register` refuses a seated
/// owner.
#[test]
fn a_seat_without_a_directory_record_can_resume() {
    let f = fixture(0x71, DEFAULT_CHAIN_ID);
    let mut state = funded(&f.owner, 10_000);
    let register = ValidatorTx::Register(Box::new(registration(&f, ValidatorClass::Full, 0x71)));
    apply(
        &mut state,
        &tx(f.owner, 1_000, 0, DEFAULT_CHAIN_ID, register),
    )
    .unwrap();
    state.validator_directory.remove(&f.owner);

    let mut params = *state.registry.params();
    params.liveness_max_missed_epochs = 1;
    state
        .liveness
        .record_epoch(1, &[f.owner], |_| false, &params);
    state.validators.get_mut(&f.owner).unwrap().active = false;
    state.epoch_index = 1;

    let resume = |who: Address, nonce| tx(who, 0, nonce, DEFAULT_CHAIN_ID, ValidatorTx::Resume);
    let stranger = Address::from([0x72; 32]);
    state.add_balance(&stranger, 100);
    assert_eq!(
        apply(&mut state, &resume(stranger, 0)).unwrap_err(),
        "validator_not_registered"
    );
    apply(&mut state, &resume(f.owner, 1)).expect("a seated validator asks to resume");
    state.advance_epoch(2, DEFAULT_CHAIN_ID);
    assert!(!state.liveness.is_suspended(&f.owner));
    assert!(state.validators[&f.owner].active);
}

#[test]
fn duty_lane_full_never_deletes_another_validators_single_live_batch() {
    let keys: Vec<KeyPair> = (61u8..66u8)
        .map(|seed| KeyPair::from_seed(&[seed; 32]).unwrap())
        .collect();
    let now: u128 = 4_200_005;
    let live: Vec<Transaction> = keys[..4]
        .iter()
        .enumerate()
        .map(|(i, k)| duty_ack(k, 0, [i as u8 + 1; 32]))
        .collect();
    let newcomer = duty_ack(&keys[4], 0, [99u8; 32]);
    let batch_size = live
        .iter()
        .chain([&newcomer])
        .map(block_bytes)
        .max()
        .unwrap();
    assert!(
        live.iter().map(block_bytes).sum::<usize>() + block_bytes(&newcomer) > batch_size * 4,
        "5 single live batches must exceed the 4-block duty-lane ceiling"
    );

    // Exact capacity for 4 single-batch validators.
    let mut pool = Mempool::new(MempoolConfig {
        min_fee: 5,
        duty_block_bytes: batch_size,
        ..MempoolConfig::default()
    });
    pool.sync_duty_validators(live.iter().map(|t| t.from).chain([newcomer.from]));

    for batch in &live {
        pool.admit_at(batch.clone(), now)
            .expect("single live batch fits");
    }
    assert_eq!(pool.len(), 4);

    // A 5th validator submitting a batch into a lane where every incumbent
    // holds only a single live batch must be refused and delete nothing.
    let refusal = pool.admit_at(newcomer.clone(), now);
    assert!(
        matches!(
            refusal,
            Err(MempoolError::DutyLaneRefused(
                DutyRefusal::LaneBytesFull { .. }
            ))
        ),
        "expected LaneBytesFull, got {refusal:?}"
    );
    assert_eq!(pool.len(), 4);
    assert!(pool.get(&newcomer.hash).is_none());
    for batch in &live {
        assert!(
            pool.get(&batch.hash).is_some(),
            "single live duty batch must never be evicted"
        );
    }
}

#[test]
fn duty_lane_signers_exclude_underbonded_and_zero_stake_resumed_validators() {
    let f = fixture(0x74, DEFAULT_CHAIN_ID);
    let mut state = funded(&f.owner, 10_000);
    apply(
        &mut state,
        &tx(
            f.owner,
            1_000,
            0,
            DEFAULT_CHAIN_ID,
            ValidatorTx::Register(Box::new(registration(&f, ValidatorClass::Full, 0x74))),
        ),
    )
    .unwrap();
    assert!(state.duty_lane_signers().contains(&f.owner));

    // Case 1: unbonding down to 1 atom (below min_stake) removes duty-lane eligibility
    // even if `active` were still true on a stale record.
    let mut underbonded = state.clone();
    underbonded.validators.get_mut(&f.owner).unwrap().stake = 1;
    underbonded.validators.get_mut(&f.owner).unwrap().active = true;
    assert!(
        !underbonded.duty_lane_signers().contains(&f.owner),
        "1-atom stake below min_stake must not keep free duty lane"
    );

    // Case 2: suspend -> unstake to zero -> Resume -> advance_epoch must NOT
    // re-activate a zero-stake validator or re-admit it to the duty lane.
    let mut params = *state.registry.params();
    params.liveness_max_missed_epochs = 1;
    assert_eq!(
        state
            .liveness
            .record_epoch(1, &[f.owner], |_| false, &params),
        vec![f.owner]
    );
    state.validators.get_mut(&f.owner).unwrap().active = false;
    state.validators.get_mut(&f.owner).unwrap().stake = 0;
    state.epoch_index = 1;

    apply(
        &mut state,
        &tx(f.owner, 0, 1, DEFAULT_CHAIN_ID, ValidatorTx::Resume),
    )
    .expect("resume request queues");
    state.advance_epoch(2, DEFAULT_CHAIN_ID);
    assert!(
        !state.validators.get(&f.owner).unwrap().active,
        "resuming with zero stake must not restore active=true"
    );
    assert!(
        !state.duty_lane_signers().contains(&f.owner),
        "zero-stake resumed validator must not gain free duty lane"
    );
}

/// The testnet Full-validator floor is 1,000 BUD, while the registry's generic
/// floor is only 1,000 atoms. Leaving the generic floor behind must not preserve
/// consensus eligibility or the free duty lane.
#[test]
fn testnet_unstake_below_full_floor_deactivates_and_loses_duty_lane() {
    use crate::core::chain_config::Network;

    let f = fixture(0x75, TESTNET);
    let full_floor = Network::Testnet.min_stake_full();
    let mut state = funded(&f.owner, full_floor.saturating_add(10));
    let registry_floor = state.registry.params().min_stake.max(1);
    assert!(
        registry_floor < full_floor,
        "the test must exercise distinct floors"
    );

    apply(
        &mut state,
        &tx(
            f.owner,
            full_floor,
            0,
            TESTNET,
            ValidatorTx::Register(Box::new(registration(&f, ValidatorClass::Full, 0x75))),
        ),
    )
    .unwrap();
    assert!(state.validators.get(&f.owner).unwrap().active);
    assert!(state
        .duty_lane_signers_for_chain(TESTNET)
        .contains(&f.owner));

    let unstake = Transaction::new_with_chain_id(
        f.owner,
        Address::zero(),
        full_floor - registry_floor,
        1,
        1,
        Vec::new(),
        TESTNET,
        TransactionType::Unstake,
    );
    Executor::apply_transaction_checked(&mut state, &unstake).unwrap();

    let validator = state.validators.get(&f.owner).unwrap();
    assert_eq!(validator.stake, registry_floor);
    assert!(
        !validator.active,
        "stake below the network Full floor must deactivate the validator"
    );
    assert!(
        !state
            .duty_lane_signers_for_chain(TESTNET)
            .contains(&f.owner),
        "underbonded validator must not retain the free duty lane"
    );
}

/// The duty worker builds its transaction from the duty view, and the view
/// names the consensus fee floor: the lane lifts the pool's own floor, so a
/// duty transaction that paid nothing was refused by the chain before the
/// lane was ever asked.
#[test]
fn the_duty_worker_pays_the_floor_its_lane_admits() {
    use crate::chain::blockchain::Blockchain;
    use crate::consensus::pow::PoWEngine;
    let key = KeyPair::from_seed(&[51u8; 32]).unwrap();
    let mut chain = Blockchain::new(
        std::sync::Arc::new(PoWEngine::new(0)),
        None,
        DEFAULT_CHAIN_ID,
        None,
    );
    let owner = register_class(&mut chain.state, &key, ValidatorClass::Mobile, 51);
    chain
        .mempool
        .set_min_fee(chain.state.base_fee.saturating_add(5));
    let view = chain.bud_duty_view(&owner);
    assert!(view.duty_signer);
    assert_eq!(view.fee, chain.state.base_fee);

    let duty = crate::bud::duty::DutySend {
        tx: BudTx::CustodyAck { object: [9u8; 32] },
        proofs: Vec::new(),
        acks: 1,
        answers: 0,
    };
    let mut unpaid = view.transaction(owner, &duty, view.nonce);
    unpaid.fee = 0;
    unpaid.max_fee = 0;
    unpaid.hash = unpaid.calculate_hash();
    unpaid.sign(&key);
    let refusal = chain.add_transaction(unpaid).unwrap_err();
    assert!(refusal.contains("Fee too low"), "{refusal}");

    let mut tx = view.transaction(owner, &duty, view.nonce);
    tx.hash = tx.calculate_hash();
    tx.sign(&key);
    chain
        .add_transaction(tx)
        .expect("a duty transaction at the floor enters the lane");
    assert_eq!(chain.mempool.len(), 1);
}

/// A transaction no block takes, a purchase at a price that has moved, held
/// its nonce until the pool forgot it an hour later, and every custody answer
/// waited behind it. The next one pays a little more and takes its place.
#[test]
fn a_duty_goes_over_what_no_block_takes() {
    use crate::chain::blockchain::Blockchain;
    use crate::consensus::pow::PoWEngine;
    let key = KeyPair::from_seed(&[52u8; 32]).unwrap();
    let engine = std::sync::Arc::new(PoWEngine::new(0));
    let mut chain = Blockchain::new(engine, None, DEFAULT_CHAIN_ID, None);
    let owner = register_class(&mut chain.state, &key, ValidatorClass::Mobile, 52);
    let send = |chain: &mut Blockchain, tx: BudTx| {
        let duty = crate::bud::duty::DutySend {
            tx,
            proofs: Vec::new(),
            acks: 0,
            answers: 0,
        };
        let view = chain.bud_duty_view(&owner);
        let mut tx = view.transaction(owner, &duty, view.nonce);
        tx.sign(&key);
        chain.add_transaction(tx.clone()).map(|()| tx.fee)
    };
    let purchase = BudTx::BuyTickets {
        season: 9,
        class: 1,
        blinded: vec![0; 48],
        max_fee: Some(1),
        nonce: 0,
    };
    let first = send(&mut chain, purchase.clone()).unwrap();
    let ack = BudTx::CustodyAck { object: [9; 32] };
    let over = send(&mut chain, ack.clone()).unwrap();
    assert!(over > first);
    let floor = send(&mut chain, BudTx::CustodyAck { object: [8; 32] }).unwrap();
    assert!(floor <= first, "a duty over a duty pays no more");
    assert!(send(&mut chain, purchase.clone()).unwrap() > floor);
    let over = send(&mut chain, ack).unwrap();
    assert!(send(&mut chain, purchase).unwrap() > over);
    assert_eq!(chain.mempool.len(), 1, "one nonce, one transaction");
}
