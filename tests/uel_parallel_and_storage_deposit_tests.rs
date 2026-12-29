//! Parallel scheduling + per-byte storage deposit tests
//!
//! The deterministic parallel scheduler must produce a state root
//! byte-equal to sequential execution, and both parallel layers (cross-tx
//! waves, intra-EE Block-STM) must stay gated behind explicit policy until
//! activation height + equality evidence are committed.
//!
//! Every namespace's byte growth is priced at the chain's
//! `storage_deposit_attos_per_byte` and escrowed in the keyless storage
//! deposit vault; deletions refund at the same rate; the rate folds into the
//! execution root when non-zero so governance changes are consensus-visible;
//! a sender who cannot fund the net deposit gets a `Revert` receipt and the
//! writes never commit. Default rate `0` keeps pre-pricing roots bit-for-bit.

use budlum_core::core::account::AccountState;
use budlum_core::core::address::Address;
use budlum_core::core::transaction::Transaction;
use budlum_core::execution::coordinator::gas::MIN_UEL_BASE_FEE_ATTOS;
use budlum_core::execution::coordinator::overlay::{BlockReadCache, TxOverlay};
use budlum_core::execution::coordinator::scheduler::{
    execute_block_with_policy, ParallelSchedulerPolicy,
};
use budlum_core::execution::coordinator::state::{
    storage_deposit_vault, ExecutionState, NS_EVM_STORAGE, NS_WASM_STORE,
};
use budlum_core::execution::coordinator::worker::WorkerEndpoint;
use budlum_core::execution::coordinator::{
    ExecutionCoordinator, UelAction, UelReceiptStatus, UelTx, UelTxAuth,
};
use budlum_uel_abi::{BlockContext, EeId, BUDLUM_DEVNET_CHAIN_ID, BUDLUM_TESTNET_CHAIN_ID};

/// `add_balance` credits whole atoms; `spendable_attos` returns attoBUD.
const ATTO: u128 = 1_000_000_000_000;

fn addr(n: u8) -> Address {
    Address::from([n; 32])
}

fn ctx(height: u64) -> BlockContext {
    BlockContext {
        chain_id: BUDLUM_TESTNET_CHAIN_ID,
        height,
        timestamp_ms: 1_762_000_000_000 + height * 2_000,
    }
}

fn funded(addrs: &[Address]) -> AccountState {
    let mut s = AccountState::new();
    for a in addrs {
        s.add_balance(a, 10_000);
    }
    s
}

fn signed_tx(seed: &[u8; 32], nonce: u64, ee: EeId, action: UelAction) -> UelTx {
    UelTx {
        tx_hash: [nonce as u8; 32],
        sender: UelTx::signer_address_from_seed(seed).unwrap_or_else(|e| panic!("sender: {e}")),
        nonce,
        ee,
        action,
        value_attos: 0,
        gas_limit_bgu: 200_000,
        max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
        max_priority_fee_per_bgu_attos: 0,
        auth: UelTxAuth::default(),
    }
    .signed_with_seed(BUDLUM_TESTNET_CHAIN_ID, seed)
    .unwrap_or_else(|e| panic!("sign uel tx: {e}"))
}

// ---------------------------------------------------------------------------
// Parallel scheduler == sequential, both layers gated
// ---------------------------------------------------------------------------

/// Disjoint transfers must schedule into parallel waves whose committed root
/// is byte-equal to plain sequential application of the same block.
#[test]
fn parallel_wave_execution_is_root_equal_to_sequential() {
    let mut base = AccountState::new();
    for n in 1..=6u8 {
        base.add_balance(&addr(n), 1_000);
    }
    let txs: Vec<Transaction> = (1..=3u8)
        .map(|i| {
            let mut tx = Transaction::new(addr(i), addr(i + 3), 10, Vec::new());
            tx.fee = 1;
            tx
        })
        .collect();

    let mut sequential_state = base.clone();
    for tx in &txs {
        let _ = budlum_core::execution::executor::Executor::apply_transaction(
            &mut sequential_state,
            tx,
        );
    }
    let sequential_root = sequential_state.calculate_state_root();

    let mut parallel_state = base.clone();
    let report = execute_block_with_policy(
        &mut parallel_state,
        &txs,
        ParallelSchedulerPolicy {
            chain_id: BUDLUM_DEVNET_CHAIN_ID,
            block_height: 1,
            activation_height: None,
            intra_ee_block_stm_enabled: false,
            intra_ee_equality_verified: false,
        },
    );

    assert_eq!(report.tx_count, 3, "every tx must be scheduled");
    assert_eq!(
        report.sequential_fallback_waves, 0,
        "disjoint transfers must never fall back"
    );
    assert!(
        report.used_parallel_waves,
        "disjoint transfers must share a wave"
    );
    assert!(
        !report.intra_ee_parallelism,
        "intra-EE Block-STM needs its own explicit flags"
    );
    assert_eq!(
        report.state_root, sequential_root,
        "parallel root must be byte-equal to sequential"
    );
    assert_eq!(
        parallel_state.calculate_state_root(),
        sequential_root,
        "committed parallel state must match sequential state"
    );
}

/// The testnet-launch policy keeps both parallel layers closed until an
/// explicit activation height passes, and intra-EE parallelism additionally
/// requires Block-STM enablement plus committed equality evidence.
#[test]
fn scheduler_policy_gates_both_parallel_layers() {
    let mut base = AccountState::new();
    for n in 1..=4u8 {
        base.add_balance(&addr(n), 1_000);
    }
    let txs: Vec<Transaction> = (1..=2u8)
        .map(|i| {
            let mut tx = Transaction::new(addr(i), addr(i + 2), 5, Vec::new());
            tx.fee = 1;
            tx
        })
        .collect();

    // Closed by default: every wave is a sequential fallback wave.
    let mut closed = base.clone();
    let report = execute_block_with_policy(
        &mut closed,
        &txs,
        ParallelSchedulerPolicy {
            block_height: 9,
            activation_height: Some(10),
            ..ParallelSchedulerPolicy::testnet_launch()
        },
    );
    assert!(!report.used_parallel_waves);
    assert_eq!(report.sequential_fallback_waves, txs.len());
    assert!(!report.intra_ee_parallelism);

    // Activation height reached: waves open, root stays identical.
    let mut activated = base.clone();
    let report = execute_block_with_policy(
        &mut activated,
        &txs,
        ParallelSchedulerPolicy {
            block_height: 10,
            activation_height: Some(10),
            ..ParallelSchedulerPolicy::testnet_launch()
        },
    );
    assert!(report.used_parallel_waves, "waves must open at activation");
    assert!(
        !report.intra_ee_parallelism,
        "equality evidence not yet committed"
    );
    assert_eq!(
        activated.calculate_state_root(),
        closed.calculate_state_root(),
        "opening waves must not change the root"
    );

    // Intra-EE layer needs BOTH flags; one alone is not enough.
    let half = ParallelSchedulerPolicy {
        chain_id: BUDLUM_DEVNET_CHAIN_ID,
        block_height: 1,
        activation_height: None,
        intra_ee_block_stm_enabled: true,
        intra_ee_equality_verified: false,
    };
    assert!(!half.intra_ee_parallelism_active());
    let full = ParallelSchedulerPolicy {
        intra_ee_equality_verified: true,
        ..half
    };
    assert!(full.intra_ee_parallelism_active());
    let mut stm = base.clone();
    let report = execute_block_with_policy(&mut stm, &txs, full);
    assert!(report.intra_ee_parallelism);
    assert_eq!(
        stm.calculate_state_root(),
        closed.calculate_state_root(),
        "intra-EE parallelism must not change the root"
    );
}

// ---------------------------------------------------------------------------
// Per-byte storage deposit
// ---------------------------------------------------------------------------

/// Growth pays into the vault per namespace, deletion refunds at the same
/// rate, and refunds are capped at the vault's spendable balance so the
/// escrow can never go negative and nothing is ever minted.
#[test]
fn storage_deposit_charges_growth_and_refunds_deletion() {
    let rate = 1_000u128;
    let sender = addr(9);
    let mut exec = ExecutionState::new();
    exec.set_storage_deposit_rate(rate);
    let mut accounts = funded(&[sender]);
    let vault = storage_deposit_vault();

    let cache = BlockReadCache::new();
    // EVM-rooted overlay: two rows of 6 key and 3 value bytes, 18 bytes of `ee/evm/storage` growth.
    let mut overlay = TxOverlay::new(&accounts, EeId::EVM, 10_000_000);
    overlay
        .write(NS_EVM_STORAGE, b"slot-a", Some(&[1, 2, 3]))
        .expect("write slot-a");
    overlay
        .write(NS_EVM_STORAGE, b"slot-b", Some(&[4, 5, 6]))
        .expect("write slot-b");
    let quote = overlay.storage_deposit_quote(&exec);
    assert_eq!(quote.per_namespace.get(NS_EVM_STORAGE), Some(&18));
    assert_eq!(quote.charge_attos, 18 * rate);
    assert_eq!(quote.refund_attos, 0);
    assert_eq!(quote.net_charge_attos, 18 * rate);
    assert_eq!(quote.net_refund_attos, 0);
    overlay
        .commit_root(&mut exec, &cache)
        .expect("commit evm growth");
    quote
        .settle(&mut accounts, &sender)
        .expect("settle evm growth");

    // WASM-rooted overlay: 7 key and 5 value bytes of `ee/wasm/store` growth, priced per
    // namespace exactly like the EVM bytes.
    let mut overlay = TxOverlay::new(&accounts, EeId::WASM, 10_000_000);
    overlay
        .write(NS_WASM_STORE, b"map-key", Some(&[7, 8, 9, 10, 11]))
        .expect("write map-key");
    let quote = overlay.storage_deposit_quote(&exec);
    assert_eq!(quote.per_namespace.get(NS_WASM_STORE), Some(&12));
    assert_eq!(quote.net_charge_attos, 12 * rate);
    overlay
        .commit_root(&mut exec, &cache)
        .expect("commit wasm growth");
    quote
        .settle(&mut accounts, &sender)
        .expect("settle wasm growth");

    assert_eq!(
        accounts.spendable_attos(&vault),
        30 * rate,
        "growth deposits must be escrowed in the vault"
    );
    assert_eq!(
        accounts.spendable_attos(&sender),
        10_000 * ATTO - 30 * rate,
        "payer must fund the net charge"
    );

    // Deletion refunds at the same rate.
    let mut overlay = TxOverlay::new(&accounts, EeId::EVM, 10_000_000);
    overlay
        .write(NS_EVM_STORAGE, b"slot-a", None)
        .expect("delete slot-a");
    let quote = overlay.storage_deposit_quote(&exec);
    assert_eq!(quote.per_namespace.get(NS_EVM_STORAGE), Some(&-9));
    assert_eq!(quote.charge_attos, 0);
    assert_eq!(quote.refund_attos, 9 * rate);
    assert_eq!(quote.net_refund_attos, 9 * rate);
    assert_eq!(quote.net_charge_attos, 0);
    overlay
        .commit_root(&mut exec, &cache)
        .expect("commit deletion");
    quote
        .settle(&mut accounts, &sender)
        .expect("settle deletion refund");
    assert_eq!(accounts.spendable_attos(&vault), 21 * rate);
    assert_eq!(accounts.spendable_attos(&sender), 10_000 * ATTO - 21 * rate);

    // A refund larger than the vault is capped: no negative escrow, no mint.
    let mut overlay = TxOverlay::new(&accounts, EeId::EVM, 10_000_000);
    overlay
        .write(NS_EVM_STORAGE, b"slot-b", None)
        .expect("delete slot-b");
    let mut wasm_overlay = TxOverlay::new(&accounts, EeId::WASM, 10_000_000);
    wasm_overlay
        .write(NS_WASM_STORE, b"map-key", None)
        .expect("delete map-key");
    let evm_quote = overlay.storage_deposit_quote(&exec);
    let wasm_quote = wasm_overlay.storage_deposit_quote(&exec);
    assert_eq!(
        evm_quote.net_refund_attos + wasm_quote.net_refund_attos,
        21 * rate
    );
    overlay
        .commit_root(&mut exec, &cache)
        .expect("commit mass deletion");
    wasm_overlay
        .commit_root(&mut exec, &cache)
        .expect("commit wasm deletion");
    evm_quote
        .settle(&mut accounts, &sender)
        .expect("capped settle");
    wasm_quote
        .settle(&mut accounts, &sender)
        .expect("capped settle 2");
    assert_eq!(accounts.spendable_attos(&vault), 0, "vault drains to zero");
    assert_eq!(
        accounts.spendable_attos(&sender),
        10_000 * ATTO,
        "payer is made whole, but never beyond the escrow"
    );

    // Over-deletion (refund owed beyond escrow) is capped, never negative:
    // a legacy value written before pricing existed carries no escrow.
    exec.write(NS_EVM_STORAGE, b"legacy", Some(&[0xAA; 4]))
        .expect("seed legacy value");
    let mut overlay = TxOverlay::new(&accounts, EeId::EVM, 10_000_000);
    overlay
        .write(NS_EVM_STORAGE, b"legacy", None)
        .expect("delete the legacy key");
    let quote = overlay.storage_deposit_quote(&exec);
    assert_eq!(
        quote.net_refund_attos,
        10 * rate,
        "the deletion is quoted against committed state"
    );
    overlay
        .commit_root(&mut exec, &cache)
        .expect("commit legacy deletion");
    quote
        .settle(&mut accounts, &sender)
        .expect("capped legacy settle");
    assert_eq!(
        accounts.spendable_attos(&vault),
        0,
        "empty vault must never go negative"
    );
    assert_eq!(
        accounts.spendable_attos(&sender),
        10_000 * ATTO,
        "legacy refund beyond escrow is forgiven, never minted"
    );
}

/// Rate `0` (the default) prices nothing and keeps pre-pricing execution roots
/// bit-for-bit; a non-zero rate folds into the root so governance changes are
/// consensus-visible, and the fold is rate-sensitive.
#[test]
fn deposit_rate_folds_into_execution_root_only_when_nonzero() {
    let mut exec = ExecutionState::new();
    exec.write(NS_EVM_STORAGE, b"k", Some(&[1, 2]))
        .expect("write");
    let default_root = exec.execution_root();
    assert!(ExecutionState::new().is_empty(), "fresh state stays empty");
    exec.set_storage_deposit_rate(0);
    assert_eq!(
        exec.execution_root(),
        default_root,
        "explicit rate 0 must equal the default root"
    );
    exec.set_storage_deposit_rate(1_000);
    let priced_root = exec.execution_root();
    assert_ne!(
        priced_root, default_root,
        "a non-zero rate must change the execution root"
    );
    assert!(!exec.is_empty(), "priced state is never empty");
    exec.set_storage_deposit_rate(2_000);
    assert_ne!(
        exec.execution_root(),
        priced_root,
        "the fold must be rate-sensitive"
    );
    exec.set_storage_deposit_rate(0);
    assert_eq!(
        exec.execution_root(),
        default_root,
        "disabling pricing must restore the pre-pricing root exactly"
    );
}

/// End-to-end through `execute_uel_block`: with pricing off the vault never
/// moves; with a rate set the deploy's namespace growth is escrowed; a sender
/// who cannot fund the net deposit gets a `Revert` and the writes never
/// commit.
#[test]
fn uel_block_settles_storage_deposit_end_to_end() {
    let seed = [0x91u8; 32];
    let sender = UelTx::signer_address_from_seed(&seed).expect("sender");
    let proposer = addr(0x92);

    // Pricing off: default rate 0 leaves the vault untouched.
    let mut state = funded(&[sender, proposer]);
    let mut coord = ExecutionCoordinator::new();
    coord.register_worker(WorkerEndpoint::in_process(|| {
        Box::new(budlum_core::execution::coordinator::evm_ee::EvmEe)
    }));
    let deploy = |nonce: u64| {
        signed_tx(
            &seed,
            nonce,
            EeId::EVM,
            UelAction::Deploy {
                code: vec![0x00],
                salt: [0x93u8; 32],
            },
        )
    };
    let receipts = state
        .execute_uel_block(&mut coord, ctx(1), proposer, &[deploy(0)])
        .expect("deploy at rate 0");
    assert_eq!(receipts[0].status, UelReceiptStatus::Success);
    assert_eq!(
        state.storage_deposit_vault_balance(),
        0,
        "pricing off must never move the vault"
    );

    // Pricing on: the deployed code's namespace growth lands in the vault,
    // charged at exactly `bytes * rate`.
    state
        .execution_state
        .set_storage_deposit_rate(1_000_000_000);
    let receipts = state
        .execute_uel_block(&mut coord, ctx(2), proposer, &[deploy(1)])
        .expect("deploy at rate");
    assert_eq!(receipts[0].status, UelReceiptStatus::Success);
    let vault = state.storage_deposit_vault_balance();
    assert!(
        vault > 0,
        "namespace growth must escrow a deposit, got {vault}"
    );
    assert_eq!(
        vault % 1_000_000_000,
        0,
        "the escrow must be an exact multiple of the per-byte rate"
    );

    // Unpayable deposit: fail closed with a Revert, writes never commit.
    let broke_seed = [0x94u8; 32];
    let broke = UelTx::signer_address_from_seed(&broke_seed).expect("broke sender");
    let mut broke_state = AccountState::new();
    broke_state.add_balance(&broke, 10_000);
    broke_state.add_balance(&proposer, 10_000);
    broke_state
        .execution_state
        .set_storage_deposit_rate(u128::MAX / 4);
    let vault_before = broke_state.storage_deposit_vault_balance();
    let namespaces_before = broke_state.execution_state.namespaces.clone();
    let receipts = broke_state
        .execute_uel_block(
            &mut coord,
            ctx(3),
            proposer,
            &[signed_tx(
                &broke_seed,
                0,
                EeId::EVM,
                UelAction::Deploy {
                    code: vec![0x00],
                    salt: [0x95u8; 32],
                },
            )],
        )
        .expect("block must not die on an unpayable deposit");
    assert_eq!(
        receipts[0].status,
        UelReceiptStatus::Revert,
        "an unfundable net deposit must revert the transaction"
    );
    assert_eq!(
        broke_state.storage_deposit_vault_balance(),
        vault_before,
        "a reverted tx must never touch the vault"
    );
    assert_eq!(
        broke_state.execution_state.namespaces, namespaces_before,
        "a reverted tx must never commit its UEL namespace writes"
    );
}
