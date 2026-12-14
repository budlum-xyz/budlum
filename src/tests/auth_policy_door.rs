//! The account policy end to end: a policy-signed transfer opens the policy,
//! each device spends its own leaves, the root key adds a device through the
//! door, and a spent leaf or an unlisted device is refused at admission and
//! in the executor alike.

use crate::account_abstraction::auth_policy::{
    AuthPolicyTx, DeviceRecord, PolicyChange, PolicyOpening,
};
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};
use crate::crypto::auth_policy::{self as policy, DeviceRow};
use crate::crypto::key_derivation::{PolicyAccount, RootSecret};
use crate::execution::executor::Executor;

const FEE: u64 = 1_000_000;

fn device(root: &RootSecret, device: u32) -> PolicyAccount {
    root.policy_account(0, 0, device, DeviceRow::TestFast, 0)
        .expect("policy account")
}

fn transfer(account: &mut PolicyAccount, to: Address, nonce: u64, leaf: u32) -> Transaction {
    let mut tx = Transaction::new_with_chain_id(
        Address::from(account.address),
        to,
        10,
        FEE,
        nonce,
        vec![],
        DEFAULT_CHAIN_ID,
        TransactionType::Transfer,
    );
    tx.sign_v9(&mut account.signer, leaf, &[0; 32])
        .expect("sign");
    tx
}

fn admit_and_apply(state: &mut AccountState, tx: &Transaction) -> Result<(), String> {
    state.validate_transaction(tx)?;
    let mut copy = state.clone();
    Executor::apply_transaction(&mut copy, tx)?;
    *state = copy;
    Ok(())
}

#[test]
fn a_policy_account_spends_with_every_device_and_never_reuses_a_leaf() {
    let root = RootSecret::derive(&[0x51; 32], "").unwrap();
    let mut first = device(&root, 0);
    let mut second = device(&root, 1);
    let account = Address::from(first.address);
    let to = Address::from([9u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&account, 100 * FEE);

    // The first transaction opens the policy with device 0.
    assert!(state.auth_policies.policy(&account).is_none());
    admit_and_apply(&mut state, &transfer(&mut first, to, 0, 0)).unwrap();
    let opened = state.auth_policies.policy(&account).expect("opened");
    assert_eq!(opened.devices.len(), 1);
    assert_eq!(state.get_balance(&to), 10);

    // A replay of leaf 0 is refused even under a fresh nonce: a fresh signer
    // for the same device would draw the same one-time key.
    let mut replay_signer = device(&root, 0);
    let replay = transfer(&mut replay_signer, to, 1, 0);
    assert!(state
        .validate_transaction(&replay)
        .unwrap_err()
        .contains("leaf 0 is spent"));
    assert!(Executor::apply_transaction(&mut state.clone(), &replay).is_err());

    // Device 1 is not listed yet.
    let early = transfer(&mut second, to, 1, 0);
    assert!(state
        .validate_transaction(&early)
        .unwrap_err()
        .contains("not listed"));

    // The root key lists device 1 through the door; any sender may carry it.
    let carrier_key = crate::crypto::primitives::KeyPair::from_seed(&[4u8; 32]).unwrap();
    let carrier = Address::from(carrier_key.public_key_bytes());
    state.add_balance(&carrier, 100 * FEE);
    let mut change = AuthPolicyTx {
        account,
        opening: None,
        change: PolicyChange::AddDevice(DeviceRecord::of(&second.signer.keys().device)),
        root_key: first.root_public_key.clone(),
        root_signature: Vec::new(),
    };
    change.root_signature = policy::sign_root(
        first.root_seed.as_slice(),
        &change.change_digest(DEFAULT_CHAIN_ID, 0),
    )
    .unwrap();
    let mut door = Transaction::new_with_chain_id(
        carrier,
        Address::zero(),
        0,
        FEE,
        0,
        vec![],
        DEFAULT_CHAIN_ID,
        TransactionType::AuthPolicy(Box::new(change)),
    );
    door.sign(&carrier_key);
    admit_and_apply(&mut state, &door).unwrap();
    assert_eq!(
        state.auth_policies.policy(&account).unwrap().devices.len(),
        2
    );

    // Device 1 starts at its own leaf 0: the very transaction refused while
    // the device was unlisted is admitted now. Its signer already spent leaf 0
    // on it and would refuse a second signature there. Device 0 continues at 1.
    admit_and_apply(&mut state, &early).unwrap();
    admit_and_apply(&mut state, &transfer(&mut first, to, 2, 1)).unwrap();
    assert_eq!(state.get_balance(&to), 30);

    // A key set that is not the policy's is refused.
    let other = RootSecret::derive(&[0x52; 32], "").unwrap();
    let mut stranger = device(&other, 0);
    let mut forged = Transaction::new_with_chain_id(
        account,
        to,
        10,
        FEE,
        3,
        vec![],
        DEFAULT_CHAIN_ID,
        TransactionType::Transfer,
    );
    forged.sign_v9(&mut stranger.signer, 0, &[0; 32]).unwrap();
    assert!(forged.verify(), "the signature itself is valid");
    assert!(state
        .validate_transaction(&forged)
        .unwrap_err()
        .contains("account policy"));
}

#[test]
fn the_root_alone_recovers_an_account_whose_devices_are_lost() {
    let root = RootSecret::derive(&[0x61; 32], "").unwrap();
    let lost = device(&root, 0);
    let mut replacement = device(&root, 7);
    let account = Address::from(lost.address);
    let to = Address::from([8u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&account, 100 * FEE);

    let carrier_key = crate::crypto::primitives::KeyPair::from_seed(&[5u8; 32]).unwrap();
    let carrier = Address::from(carrier_key.public_key_bytes());
    state.add_balance(&carrier, 100 * FEE);

    // The account never transacted: the change carries the opening keys.
    let keys = lost.signer.keys();
    let mut change = AuthPolicyTx {
        account,
        opening: Some(PolicyOpening {
            ed25519: keys.ed25519,
            ml_dsa_87_digest: keys.ml_dsa_87_digest(),
            first_device: DeviceRecord::of(&lost.first_device),
        }),
        change: PolicyChange::AddDevice(DeviceRecord::of(&replacement.signer.keys().device)),
        root_key: lost.root_public_key.clone(),
        root_signature: Vec::new(),
    };
    change.root_signature = policy::sign_root(
        lost.root_seed.as_slice(),
        &change.change_digest(DEFAULT_CHAIN_ID, 0),
    )
    .unwrap();
    let mut door = Transaction::new_with_chain_id(
        carrier,
        Address::zero(),
        0,
        FEE,
        0,
        vec![],
        DEFAULT_CHAIN_ID,
        TransactionType::AuthPolicy(Box::new(change.clone())),
    );
    door.sign(&carrier_key);
    admit_and_apply(&mut state, &door).unwrap();

    // The same signed change does not apply a second time.
    let mut again = door.clone();
    again.nonce = 1;
    again.sign(&carrier_key);
    assert!(admit_and_apply(&mut state, &again).is_err());

    admit_and_apply(&mut state, &transfer(&mut replacement, to, 0, 0)).unwrap();
    assert_eq!(state.get_balance(&to), 10);
}

/// The wallet's own path: the account's device carries the root-signed
/// change itself. On an account that never transacted the carrier's
/// signature opens the policy first, so the change names version 0 and
/// carries no opening keys.
#[test]
fn a_device_carries_its_own_policy_change_on_a_fresh_account() {
    let root = RootSecret::derive(&[0x71; 32], "").unwrap();
    let mut first = device(&root, 0);
    let mut second = device(&root, 2);
    let account = Address::from(first.address);
    let to = Address::from([7u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&account, 100 * FEE);

    let mut change = AuthPolicyTx {
        account,
        opening: None,
        change: PolicyChange::AddDevice(DeviceRecord::of(&second.signer.keys().device)),
        root_key: first.root_public_key.clone(),
        root_signature: Vec::new(),
    };
    change.root_signature = policy::sign_root(
        first.root_seed.as_slice(),
        &change.change_digest(DEFAULT_CHAIN_ID, 0),
    )
    .unwrap();
    let mut door = Transaction::new_with_chain_id(
        account,
        Address::zero(),
        0,
        FEE,
        0,
        vec![],
        DEFAULT_CHAIN_ID,
        TransactionType::AuthPolicy(Box::new(change)),
    );
    door.sign_v9(&mut first.signer, 0, &[0; 32]).unwrap();
    admit_and_apply(&mut state, &door).unwrap();
    let policy = state.auth_policies.policy(&account).expect("opened");
    assert_eq!(policy.devices.len(), 2);
    assert_eq!(policy.version, 1);

    // The new device spends from its own leaf 0, the carrier from leaf 1.
    admit_and_apply(&mut state, &transfer(&mut second, to, 1, 0)).unwrap();
    admit_and_apply(&mut state, &transfer(&mut first, to, 2, 1)).unwrap();
    assert_eq!(state.get_balance(&to), 20);
}
