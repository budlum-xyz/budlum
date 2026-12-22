//! The account policy end to end: a policy-signed transfer opens the policy,
//! each device spends its own leaves, the root key adds a device through the
//! door, a wallet restored from its words lists a new device with the root key
//! alone, and a spent leaf or an unlisted device is refused at admission and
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

/// Device `device` of the account device 0 (nonce `[0; 32]`) opens; every
/// other device has its own nonce and joins that account.
fn device(root: &RootSecret, device: u32) -> PolicyAccount {
    let nonce = [u8::try_from(device).expect("small"); 32];
    let own = root
        .policy_account(0, 0, device, &nonce, DeviceRow::TestFast, 0)
        .expect("policy account");
    if device == 0 {
        own
    } else {
        let opener = root
            .policy_account(0, 0, 0, &[0; 32], DeviceRow::TestFast, 0)
            .expect("policy account");
        own.joined(opener.first_device)
    }
}

fn transfer(
    account: &mut PolicyAccount,
    to: Address,
    nonce: u64,
    leaf: u32,
    opening: bool,
) -> Transaction {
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
    tx.sign_v10(&mut account.signer, leaf, opening, &[0; 32])
        .expect("sign");
    tx
}

fn add_device(tag: u32, joining: &PolicyAccount) -> PolicyChange {
    PolicyChange::AddDevice {
        tag,
        device: DeviceRecord::of(&joining.signer.device()),
    }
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
    assert_eq!(second.address, first.address);
    let to = Address::from([9u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&account, 100 * FEE);

    // The first transaction opens the policy with device 0.
    assert!(state.auth_policies.policy(&account).is_none());
    admit_and_apply(&mut state, &transfer(&mut first, to, 0, 0, true)).unwrap();
    let opened = state.auth_policies.policy(&account).expect("opened");
    assert_eq!(opened.devices.len(), 1);
    assert_eq!(opened.opening_device, first.first_device);
    assert_eq!(state.get_balance(&to), 10);

    // A second opening is refused: the policy is open.
    let mut reopen_signer = device(&root, 0);
    let reopen = transfer(&mut reopen_signer, to, 1, 5, true);
    assert!(state.validate_transaction(&reopen).is_err());

    // A replay of leaf 0 is refused even under a fresh nonce: a fresh signer
    // for the same device would draw the same one-time key.
    let mut replay_signer = device(&root, 0);
    let replay = transfer(&mut replay_signer, to, 1, 0, false);
    assert!(state
        .validate_transaction(&replay)
        .unwrap_err()
        .contains("leaf 0 is spent"));
    assert!(Executor::apply_transaction(&mut state.clone(), &replay).is_err());

    // Device 1 is not listed yet.
    let early = transfer(&mut second, to, 1, 0, false);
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
        change: add_device(1, &second),
        root_key: first.root_public_key.clone(),
        root_signature: Vec::new(),
    };
    change.root_signature = policy::sign_root(
        first.root_seed.as_slice(),
        &change.change_digest(DEFAULT_CHAIN_ID, 0).unwrap(),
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
    // the device was unlisted is admitted now. Device 0 continues at 1.
    admit_and_apply(&mut state, &early).unwrap();
    admit_and_apply(&mut state, &transfer(&mut first, to, 2, 1, false)).unwrap();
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
    forged
        .sign_v10(&mut stranger.signer, 0, false, &[0; 32])
        .unwrap();
    assert!(forged.verify(), "the witness has the right shape");
    assert!(state
        .validate_transaction(&forged)
        .unwrap_err()
        .contains("account policy"));
    assert!(Executor::apply_transaction(&mut state.clone(), &forged).is_err());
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
            device_tag: keys.device_tag,
            first_device: DeviceRecord::of(&keys.device),
            recovery_lock: keys.recovery_lock,
        }),
        change: add_device(7, &replacement),
        root_key: lost.root_public_key.clone(),
        root_signature: Vec::new(),
    };
    change.root_signature = policy::sign_root(
        lost.root_seed.as_slice(),
        &change.change_digest(DEFAULT_CHAIN_ID, 0).unwrap(),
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

    admit_and_apply(&mut state, &transfer(&mut replacement, to, 0, 0, false)).unwrap();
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
        change: add_device(2, &second),
        root_key: first.root_public_key.clone(),
        root_signature: Vec::new(),
    };
    change.root_signature = policy::sign_root(
        first.root_seed.as_slice(),
        &change.change_digest(DEFAULT_CHAIN_ID, 0).unwrap(),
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
    door.sign_v10(&mut first.signer, 0, true, &[0; 32]).unwrap();
    admit_and_apply(&mut state, &door).unwrap();
    let policy = state.auth_policies.policy(&account).expect("opened");
    assert_eq!(policy.devices.len(), 2);
    assert_eq!(policy.version, 1);

    // The new device spends from its own leaf 0, the carrier from leaf 1.
    admit_and_apply(&mut state, &transfer(&mut second, to, 1, 0, false)).unwrap();
    admit_and_apply(&mut state, &transfer(&mut first, to, 2, 1, false)).unwrap();
    assert_eq!(state.get_balance(&to), 20);
}

/// `bud wallet restore`: the words make a new device (a new nonce), never
/// the lost one; the root key alone lists it in a `ROOT` transaction of the
/// account, and the restored device then drops the lost one.
#[test]
fn a_restored_wallet_lists_a_new_device_with_the_root_key_alone() {
    let root = RootSecret::derive(&[0x81; 32], "").unwrap();
    let mut lost = device(&root, 0);
    let account = Address::from(lost.address);
    let to = Address::from([6u8; 32]);
    let mut state = AccountState::new();
    state.add_balance(&account, 100 * FEE);
    admit_and_apply(&mut state, &transfer(&mut lost, to, 0, 0, true)).unwrap();

    // The restored device has a fresh nonce: its key is not the lost one.
    let mut restored = root
        .policy_account(0, 0, 5, &[0x55; 32], DeviceRow::TestFast, 0)
        .unwrap()
        .joined(state.auth_policies.policy(&account).unwrap().opening_device);
    assert_eq!(Address::from(restored.address), account);
    assert_ne!(restored.signer.device(), lost.signer.device());

    let listing = AuthPolicyTx {
        account,
        opening: None,
        change: add_device(5, &restored),
        root_key: restored.root_public_key.clone(),
        root_signature: Vec::new(),
    };
    let mut tx = Transaction::new_with_chain_id(
        account,
        Address::zero(),
        0,
        FEE,
        1,
        vec![],
        DEFAULT_CHAIN_ID,
        TransactionType::AuthPolicy(Box::new(listing.clone())),
    );
    tx.sign_v10_root(restored.root_seed.as_slice()).unwrap();
    // The root witness signs the whole transaction: a raised fee breaks it.
    let mut robbed = tx.clone();
    robbed.fee += 1;
    robbed.hash = robbed.calculate_hash();
    assert!(admit_and_apply(&mut state.clone(), &robbed).is_err());
    admit_and_apply(&mut state, &tx).unwrap();
    assert_eq!(
        state.auth_policies.policy(&account).unwrap().devices.len(),
        2
    );

    // The restored device drops the lost one; the lost key then signs
    // nothing.
    let mut drop_lost = AuthPolicyTx {
        account,
        opening: None,
        change: PolicyChange::RemoveDevice { tag: 0 },
        root_key: restored.root_public_key.clone(),
        root_signature: Vec::new(),
    };
    drop_lost.root_signature = policy::sign_root(
        restored.root_seed.as_slice(),
        &drop_lost.change_digest(DEFAULT_CHAIN_ID, 1).unwrap(),
    )
    .unwrap();
    let mut carrier = Transaction::new_with_chain_id(
        account,
        Address::zero(),
        0,
        FEE,
        2,
        vec![],
        DEFAULT_CHAIN_ID,
        TransactionType::AuthPolicy(Box::new(drop_lost)),
    );
    carrier
        .sign_v10(&mut restored.signer, 0, false, &[0; 32])
        .unwrap();
    admit_and_apply(&mut state, &carrier).unwrap();
    let after = transfer(&mut lost, to, 3, 1, false);
    assert!(state
        .validate_transaction(&after)
        .unwrap_err()
        .contains("not listed"));
    admit_and_apply(&mut state, &transfer(&mut restored, to, 3, 1, false)).unwrap();
}

/// A new account sends twice before its first transaction is in a block. The
/// pool counted the nonce and the balance behind the first one and asked the
/// state for the policy, which had none yet: it refused the second one, and the
/// precheck, which runs the first one before it, had called it good.
#[test]
fn a_new_account_queues_behind_the_transaction_that_opens_it() {
    use crate::chain::blockchain::Blockchain;
    use crate::chain::genesis::GenesisConfig;
    use crate::consensus::pow::PoWEngine;
    let root = RootSecret::derive(&[0x54; 32], "").unwrap();
    let mut first = device(&root, 0);
    let mut stranger = device(&root, 1);
    let account = Address::from(first.address);
    let to = Address::from([9u8; 32]);
    let genesis = GenesisConfig::new(DEFAULT_CHAIN_ID).with_allocation(account, 100 * FEE);
    let mut node = Blockchain::new_with_genesis(
        std::sync::Arc::new(PoWEngine::new(0)),
        None,
        DEFAULT_CHAIN_ID,
        None,
        Some(genesis),
    );
    let opens = transfer(&mut first, to, 0, 0, true);
    let second = transfer(&mut first, to, 1, 1, false);
    let third = transfer(&mut first, to, 2, 2, false);

    // Nothing opens the account yet.
    assert!(node.add_transaction(second.clone()).is_err());
    node.add_transaction(opens).unwrap();
    assert_eq!(node.tx_precheck(&second)["accepted"], true);
    node.add_transaction(second).unwrap();
    // The policy the first one opens is the one that is asked.
    let unlisted = transfer(&mut stranger, to, 2, 0, false);
    let refusal = node.add_transaction(unlisted).unwrap_err();
    assert!(refusal.contains("not listed"), "{refusal}");
    let again = transfer(&mut device(&root, 0), to, 2, 3, true);
    let refusal = node.add_transaction(again).unwrap_err();
    assert!(refusal.contains("already has a policy"), "{refusal}");
    node.add_transaction(third).unwrap();

    let block = node.produce_block(Address::from([7; 32])).expect("block");
    assert_eq!(block.transactions.len(), 3);
    assert_eq!(node.state.get_nonce(&account), 3);
    assert_eq!(node.state.get_balance(&to), 30);
}
