//! Random transactions of every kind, one after the other, through the real
//! executor on one state.
//!
//! What has to hold after each of them, whatever it was:
//!
//! - the books: accounts, bonds, escrows, the bridge and what was destroyed
//!   add up to what was issued;
//! - the sender's nonce moved by one and no other account's did;
//! - the state root the caches give is the root of the state itself.
//!
//! And after all of them: a second node that applies the accepted ones
//! reaches the same root.
//!
//! The payloads come from [`super::chaos_values`], so a transaction type
//! added tomorrow is in this run tomorrow.

use std::collections::BTreeMap;

use serde::{de::DeserializeOwned, Serialize};

use super::chaos_values::Values;
use crate::bud::content_ref::ContentRef;
use crate::core::account::{AccountState, ATTOS_PER_ATOM};
use crate::core::address::Address;
use crate::core::transaction::{Transaction, TransactionType};
use crate::execution::executor::Executor;

pub(super) const CHAIN: u64 = 45_262;
/// The accounts of the run. The transactions name them and little else.
const POOL: [[u8; 32]; 5] = [[0x11; 32], [0x22; 32], [0x33; 32], [0x44; 32], [0x55; 32]];
/// Names, labels and texts.
pub(super) const WORDS: &[&str] = &["alice.bud", "bob.bud", "carol.bud", "shop", "eth", "a"];
const STEPS: usize = 6_000;
/// How many transactions make an epoch here.
const EPOCH: usize = 60;

/// Everything the chain ever issued, in attoBUD, wherever it is now. A
/// locked bridge transfer has left the accounts for the other side.
fn books(state: &AccountState) -> u128 {
    let outside = u128::from(state.burned_total) + state.bridge_state.locked_amount_total();
    state.total_bud_committed_attos() + outside * u128::from(ATTOS_PER_ATOM)
}

fn nonces(state: &AccountState) -> BTreeMap<Address, u64> {
    state.get_all_nonces().into_iter().collect()
}

/// The root of `state` with every cached leaf and level computed again.
fn root_from_scratch(state: &AccountState) -> String {
    let mut state = state.clone();
    state.keys_dirty = true;
    state.calculate_state_root()
}

/// Funded accounts, two of them validators in office.
fn world() -> AccountState {
    let mut state = AccountState::new();
    for account in POOL {
        state
            .try_mint_balance(&Address::from(account), 1_000_000_000_000)
            .unwrap();
    }
    for account in &POOL[..2] {
        let validator = Address::from(*account);
        state.add_validator(validator, 1_000_000);
        state.get_validator_mut(&validator).unwrap().active = true;
    }
    state.current_block_height = 1;
    state
}

/// What a transaction of this type carries in `data`.
fn data(payload: &TransactionType, values: &mut Values) -> Vec<u8> {
    fn wire<T: Serialize + DeserializeOwned>(values: &mut Values) -> Vec<u8> {
        bincode::serialize(&values.make::<T>()).unwrap()
    }
    match payload {
        TransactionType::BnsCreateOffer => wire::<crate::bns::CreateNameOffer>(values),
        TransactionType::BnsCancelOffer
        | TransactionType::BnsBuyName
        | TransactionType::NftBurn => wire::<u64>(values),
        TransactionType::BnsRenew => wire::<(String, u64)>(values),
        TransactionType::BnsTransfer => wire::<(String, Address)>(values),
        TransactionType::BnsSetAddress => wire::<(String, Option<Address>, Option<u32>)>(values),
        TransactionType::BnsSetPrimary => wire::<Option<String>>(values),
        TransactionType::BnsSetRecords => {
            wire::<(String, BTreeMap<String, Option<String>>)>(values)
        }
        TransactionType::BnsSetContent => wire::<(String, Option<ContentRef>)>(values),
        TransactionType::BnsRegisterSubdomain => wire::<(String, String, Address)>(values),
        TransactionType::BnsRemoveSubdomain => wire::<(String, String)>(values),
        TransactionType::BnsSetSubdomainContent => {
            wire::<(String, String, Option<ContentRef>)>(values)
        }
        TransactionType::BnsSetStorage => wire::<(String, [u8; 32], u32)>(values),
        TransactionType::NftMint => wire::<crate::socialfi::NftMintData>(values),
        TransactionType::NftTransfer => wire::<(u64, Address)>(values),
        TransactionType::ContractCall => wire::<Vec<u8>>(values),
        TransactionType::Vote => match values.below(3) {
            0 => {
                let mut vote = vec![u8::try_from(values.below(2)).unwrap()];
                vote.extend(u64::try_from(values.below(4)).unwrap().to_le_bytes());
                vote
            }
            1 => {
                let mut proposal = u64::try_from(values.below(8))
                    .unwrap()
                    .to_le_bytes()
                    .to_vec();
                let what: crate::core::governance::ProposalType = values.make();
                proposal.extend(serde_json::to_vec(&what).unwrap());
                proposal
            }
            _ => Vec::new(),
        },
        _ => Vec::new(),
    }
}

/// An unsigned transaction of any kind from `from`, which names the accounts
/// of `pool` and is well shaped more often than not.
pub(super) fn random_transaction(
    from: Address,
    nonce: u64,
    pool: &[[u8; 32]],
    values: &mut Values,
) -> Transaction {
    let payload: TransactionType = values.make();
    let data = if values.below(16) == 0 {
        values.make()
    } else {
        data(&payload, values)
    };
    let to = if values.below(3) == 0 {
        Address::from(pool[values.below(pool.len())])
    } else {
        Address::zero()
    };
    let amount = [0, 0, 0, 1, 7, 1_000, 5_000, 1_000_000][values.below(8)];
    let fee = [1, 10, 500, 20_000, 3_000_000][values.below(5)];
    let mut tx = Transaction::new_with_chain_id(from, to, amount, fee, nonce, data, CHAIN, payload);
    // The clock of the machine stays out of the run.
    tx.timestamp = 1_700_000_000_000;
    tx.hash = tx.calculate_hash();
    tx
}

/// The name of a payload down to its first field: `Bud(StoreObject`.
fn name(payload: &TransactionType) -> String {
    format!("{payload:?}").chars().take(60).collect()
}

fn run(seed: u64) {
    let mut values = Values::new(seed, &POOL).with_words(WORDS);
    let mut state = world();
    let mut accepted: Vec<Option<Transaction>> = Vec::new();
    let mut kinds: BTreeMap<u32, usize> = BTreeMap::new();
    let mut wrong: BTreeMap<String, String> = BTreeMap::new();
    let mut roots = Vec::new();
    let producer = Address::from(POOL[4]);
    let epoch = |state: &mut AccountState| {
        state.current_block_height += 10;
        state.current_block_unix_secs += 60;
        let now = u128::from(state.current_block_unix_secs) * 1_000;
        state.advance_epoch(now, CHAIN);
    };

    for step in 0..STEPS {
        if step % EPOCH == EPOCH - 1 {
            let before = books(&state);
            epoch(&mut state);
            let after = books(&state);
            if after != before {
                wrong.insert(
                    format!("epoch {}", state.epoch_index),
                    format!("the books went from {before} to {after}"),
                );
            }
            accepted.push(None);
            roots.push(state.calculate_state_root());
            continue;
        }
        let from = Address::from(POOL[values.below(POOL.len())]);
        let tx = random_transaction(from, state.get_nonce(&from), &POOL, &mut values);
        let mut next = state.clone();
        if Executor::apply_block_checked(&mut next, std::slice::from_ref(&tx), Some(&producer))
            .is_err()
        {
            continue;
        }
        let bytes = bincode::serialize(&tx.tx_type).unwrap();
        *kinds
            .entry(u32::from_le_bytes(bytes[..4].try_into().unwrap()))
            .or_default() += 1;
        let (before, after) = (books(&state), books(&next));
        if after != before {
            wrong.insert(
                name(&tx.tx_type),
                format!(
                    "the books went from {before} to {after}, amount {} fee {}",
                    tx.amount, tx.fee
                ),
            );
        }
        let mut expected = nonces(&state);
        *expected.entry(tx.from).or_default() += 1;
        for (account, nonce) in nonces(&next) {
            if expected.get(&account).copied().unwrap_or(0) != nonce {
                wrong.insert(
                    format!("nonce, {}", name(&tx.tx_type)),
                    format!("{account} is at {nonce}, sender {}", tx.from),
                );
            }
        }
        state = next;
        if accepted.len().is_multiple_of(16)
            && state.calculate_state_root() != root_from_scratch(&state)
        {
            wrong.insert(
                format!("root, at or before {}", name(&tx.tx_type)),
                "the cached root is not the root of the state".to_string(),
            );
            state.keys_dirty = true;
        }
        accepted.push(Some(tx));
    }
    assert!(wrong.is_empty(), "seed {seed}: {wrong:#?}");

    // A second node with the same transactions and the same epochs.
    let mut other = world();
    let mut epochs = roots.iter();
    for tx in &accepted {
        if let Some(tx) = tx {
            Executor::apply_block_checked(&mut other, std::slice::from_ref(tx), Some(&producer))
                .unwrap_or_else(|e| panic!("seed {seed}: {} was accepted once: {e}", tx.hash));
        } else {
            epoch(&mut other);
            assert_eq!(
                Some(&other.calculate_state_root()),
                epochs.next(),
                "seed {seed}: two nodes disagree at epoch {}",
                other.epoch_index
            );
        }
    }
    assert_eq!(
        other.calculate_state_root(),
        state.calculate_state_root(),
        "seed {seed}: two nodes disagree at the end"
    );
    // Seeds 1 to 3 carry 17 to 19 kinds into the books: most random
    // payloads name an object, a name or a model this world does not hold,
    // and their doors refuse them, as they must. A generator stuck on one
    // payload, as it was while an alias counted as a variant, gets 5.
    assert!(
        kinds.len() >= 15,
        "seed {seed}: only {} kinds of transaction got through: {kinds:?}",
        kinds.len()
    );
}

#[test]
fn random_transactions_keep_the_books_and_one_root() {
    for seed in 1..=3 {
        run(seed);
    }
}
