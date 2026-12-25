use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::execution::coordinator::alias::{derive_svm_alias, is_ed25519_on_curve};
use crate::execution::coordinator::gas::MIN_UEL_BASE_FEE_ATTOS;
use crate::execution::coordinator::move_ee::{
    MoveCallEnvelope, MoveEe, MoveRuntimeConfig, MOVE_BINARY_MAGIC,
};
use crate::execution::coordinator::state::{NS_MOVE_STATE, NS_SVM_ACCOUNT, NS_WASM_STORE};
use crate::execution::coordinator::svm_ee::{
    derive_associated_token_address, derive_spl_mint_address, svm_universal_program_id, SvmEe,
    SvmInstructionEnvelope, SvmRuntimeConfig, FORBIDDEN_SVM_STAKE_PROGRAM_ID,
    FORBIDDEN_SVM_VOTE_PROGRAM_ID, SVM_SPL_TOKEN_PROGRAM_ID,
};
use crate::execution::coordinator::wasm_ee::build_valid_cosmwasm_module;
use crate::execution::coordinator::{ExecutionCoordinator, UelAction, UelReceiptStatus, UelTx};
use budlum_uel_abi::{BlockContext, EeId, ExecutionEnvironment};

fn sample_ctx() -> BlockContext {
    BlockContext {
        height: 77,
        timestamp_ms: 1_700_000_077_000,
        chain_id: 45_261,
    }
}

fn funded(addrs: &[Address]) -> AccountState {
    let mut s = AccountState::new();
    for a in addrs {
        s.credit_account(a, 10_000);
    }
    s
}

#[test]
fn svm_jit_is_disabled() {
    let svm = SvmEe::new();
    assert!(!svm.config().jit_enabled, "SBPF JIT must default to false");

    let bad_cfg = SvmRuntimeConfig {
        jit_enabled: true,
        ..SvmRuntimeConfig::default()
    };
    let err = SvmEe::with_config(bad_cfg).expect_err("enabling SBPF JIT must be refused");
    assert!(err.contains("JIT"));

    // Verify ELF SBPF deploy validation succeeds in interpreter mode.
    let mut valid_elf = vec![0x7f, b'E', b'L', b'F'];
    valid_elf.extend_from_slice(&[0x02, 0x01, 0x01, 0x00]);
    svm.validate_deploy(&valid_elf).expect("valid ELF accepted");
    assert!(svm.validate_deploy(b"NOPE").is_err());
}

#[test]
fn svm_spl_token_and_vote_stake_refusal_and_universal_cpi() {
    let (alice_seed, alice) = super::test_uel_signer(0x71);
    let bob = Address::from([0x72; 32]);
    let proposer = Address::from([0x73; 32]);
    let mut state = funded(&[alice, bob, proposer]);
    let mut coord = ExecutionCoordinator::new();

    let (alice_svm, _) = derive_svm_alias(&alice).expect("alice off-curve svm alias");
    let (bob_svm, _) = derive_svm_alias(&bob).expect("bob off-curve svm alias");
    let mint_seed = [0x99u8; 32];
    let mint = derive_spl_mint_address(&alice_svm, &mint_seed).expect("mint address");
    let ata = derive_associated_token_address(&alice_svm, &mint).expect("ata");
    assert!(!is_ed25519_on_curve(&ata));

    // 1. Initialize SPL Mint, MintTo 500 to Alice, Transfer 200 to Bob.
    let init_ix = serde_json::to_vec(&SvmInstructionEnvelope::SplInitializeMint {
        mint_seed,
        decimals: 6,
        mint_authority: alice_svm,
        is_token_2022: false,
    })
    .expect("json");
    let mint_ix = serde_json::to_vec(&SvmInstructionEnvelope::SplMintTo {
        mint,
        dest_owner: alice_svm,
        amount: 500,
    })
    .expect("json");
    let xfer_ix = serde_json::to_vec(&SvmInstructionEnvelope::SplTransfer {
        mint,
        to_owner: bob_svm,
        amount: 200,
    })
    .expect("json");

    let recs = state
        .execute_uel_block(
            &mut coord,
            sample_ctx(),
            proposer,
            &[
                UelTx {
                    tx_hash: [0x61; 32],
                    sender: alice,
                    nonce: 0,
                    ee: EeId::SVM,
                    action: UelAction::Call {
                        target: SVM_SPL_TOKEN_PROGRAM_ID.to_vec(),
                        input: init_ix,
                    },
                    value_attos: 0,
                    gas_limit_bgu: 200_000,
                    max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
                    max_priority_fee_per_bgu_attos: 100,
                    auth: super::UelTxAuth::default(),
                }
                .signed(sample_ctx().chain_id, &alice_seed),
                UelTx {
                    tx_hash: [0x62; 32],
                    sender: alice,
                    nonce: 1,
                    ee: EeId::SVM,
                    action: UelAction::Call {
                        target: SVM_SPL_TOKEN_PROGRAM_ID.to_vec(),
                        input: mint_ix,
                    },
                    value_attos: 0,
                    gas_limit_bgu: 200_000,
                    max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
                    max_priority_fee_per_bgu_attos: 100,
                    auth: super::UelTxAuth::default(),
                }
                .signed(sample_ctx().chain_id, &alice_seed),
                UelTx {
                    tx_hash: [0x63; 32],
                    sender: alice,
                    nonce: 2,
                    ee: EeId::SVM,
                    action: UelAction::Call {
                        target: SVM_SPL_TOKEN_PROGRAM_ID.to_vec(),
                        input: xfer_ix,
                    },
                    value_attos: 0,
                    gas_limit_bgu: 200_000,
                    max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
                    max_priority_fee_per_bgu_attos: 100,
                    auth: super::UelTxAuth::default(),
                }
                .signed(sample_ctx().chain_id, &alice_seed),
            ],
        )
        .expect("spl block");
    assert!(recs.iter().all(|r| r.status == UelReceiptStatus::Success));

    // 2. Vote and Stake programs MUST be refused.
    for (idx, forbidden_prog) in [
        FORBIDDEN_SVM_VOTE_PROGRAM_ID,
        FORBIDDEN_SVM_STAKE_PROGRAM_ID,
    ]
    .iter()
    .enumerate()
    {
        let r = state
            .execute_uel_block(
                &mut coord,
                sample_ctx(),
                proposer,
                &[UelTx {
                    tx_hash: [0x64 + idx as u8; 32],
                    sender: alice,
                    nonce: 3 + idx as u64,
                    ee: EeId::SVM,
                    action: UelAction::Call {
                        target: forbidden_prog.to_vec(),
                        input: b"{}".to_vec(),
                    },
                    value_attos: 0,
                    gas_limit_bgu: 100_000,
                    max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
                    max_priority_fee_per_bgu_attos: 100,
                    auth: super::UelTxAuth::default(),
                }
                .signed(sample_ctx().chain_id, &alice_seed)],
            )
            .expect("forbidden prog block");
        assert_eq!(r[0].status, UelReceiptStatus::Revert);
    }

    // 3. SVM Universal Call builtin CPI into WASM contract!
    let cw_wasm = build_valid_cosmwasm_module(&["instantiate", "execute", "query"], &[0x01]);
    let dep = state
        .execute_uel_block(
            &mut coord,
            sample_ctx(),
            proposer,
            &[UelTx {
                tx_hash: [0x66; 32],
                sender: alice,
                nonce: 5,
                ee: EeId::WASM,
                action: UelAction::Deploy {
                    code: cw_wasm,
                    salt: [0x44; 32],
                },
                value_attos: 0,
                gas_limit_bgu: 200_000,
                max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
                max_priority_fee_per_bgu_attos: 100,
                auth: super::UelTxAuth::default(),
            }
            .signed(sample_ctx().chain_id, &alice_seed)],
        )
        .expect("deploy wasm");
    let wasm_contract = dep[0].output.clone();

    let auth_msg = serde_json::to_vec(&serde_json::json!({
        "execute": {
            "authorize_caller": {
                "caller": String::from_utf8_lossy(&svm_universal_program_id())
            }
        }
    }))
    .expect("json");
    let wasm_put = serde_json::to_vec(&serde_json::json!({
        "execute": { "put": { "key": "from_svm", "value": "ok" } }
    }))
    .expect("json");
    let cpi_ix = serde_json::to_vec(&SvmInstructionEnvelope::UniversalCpi {
        target_ee: EeId::WASM.0,
        target: wasm_contract.clone(),
        input: wasm_put,
        value_attos: 0,
        gas_limit_bgu: 150_000,
        is_static: false,
    })
    .expect("json");
    let cpi_rec = state
        .execute_uel_block(
            &mut coord,
            sample_ctx(),
            proposer,
            &[
                UelTx {
                    tx_hash: [0x66; 32],
                    sender: alice,
                    nonce: 6,
                    ee: EeId::WASM,
                    action: UelAction::Call {
                        target: wasm_contract.clone(),
                        input: auth_msg,
                    },
                    value_attos: 0,
                    gas_limit_bgu: 150_000,
                    max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
                    max_priority_fee_per_bgu_attos: 100,
                    auth: super::UelTxAuth::default(),
                }
                .signed(sample_ctx().chain_id, &alice_seed),
                UelTx {
                    tx_hash: [0x67; 32],
                    sender: alice,
                    nonce: 7,
                    ee: EeId::SVM,
                    action: UelAction::Call {
                        target: svm_universal_program_id().to_vec(),
                        input: cpi_ix,
                    },
                    value_attos: 0,
                    gas_limit_bgu: 300_000,
                    max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
                    max_priority_fee_per_bgu_attos: 100,
                    auth: super::UelTxAuth::default(),
                }
                .signed(sample_ctx().chain_id, &alice_seed),
            ],
        )
        .expect("svm universal cpi");
    assert_eq!(cpi_rec[0].status, UelReceiptStatus::Success);
    assert_eq!(cpi_rec[1].status, UelReceiptStatus::Success);

    let mut store_k = wasm_contract;
    store_k.extend_from_slice(b":kv:from_svm");
    assert_eq!(
        state
            .execution_state
            .read(NS_WASM_STORE, &store_k)
            .expect("r"),
        Some(b"ok".to_vec())
    );
}

#[test]
fn move_sequential_randomness_staking_refusal_and_universal_call() {
    // Block-STM parallel execution must be refused.
    assert!(MoveEe::with_config(MoveRuntimeConfig {
        block_stm_parallel: true,
        max_value_nest_depth: 128,
    })
    .is_err());

    let (alice_seed, alice) = super::test_uel_signer(0x81);
    let proposer = Address::from([0x82; 32]);
    let mut state = funded(&[alice, proposer]);
    let mut coord = ExecutionCoordinator::new();

    // 1. Deploy valid Move binary module (`0xa11ceb0b` magic).
    let mut module_bytes = MOVE_BINARY_MAGIC.to_vec();
    module_bytes.extend_from_slice(&[0x06, 0x00, 0x00, 0x00]);
    let dep = state
        .execute_uel_block(
            &mut coord,
            sample_ctx(),
            proposer,
            &[UelTx {
                tx_hash: [0x70; 32],
                sender: alice,
                nonce: 0,
                ee: EeId::MOVE,
                action: UelAction::Deploy {
                    code: module_bytes,
                    salt: [0x55; 32],
                },
                value_attos: 0,
                gas_limit_bgu: 200_000,
                max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
                max_priority_fee_per_bgu_attos: 100,
                auth: super::UelTxAuth::default(),
            }
            .signed(sample_ctx().chain_id, &alice_seed)],
        )
        .expect("deploy move module");
    assert_eq!(dep[0].status, UelReceiptStatus::Success);

    // 2. Staking & Governance modules (`0x1::stake`, `0x1::aptos_governance`) are refused.
    for (i, mod_id) in ["0x1::stake", "0x1::aptos_governance"].iter().enumerate() {
        let payload = serde_json::to_vec(&MoveCallEnvelope::EntryFunction {
            module_id: String::from(*mod_id),
            function_name: String::from("initialize"),
            args: Vec::new(),
        })
        .expect("json");
        let rec = state
            .execute_uel_block(
                &mut coord,
                sample_ctx(),
                proposer,
                &[UelTx {
                    tx_hash: [0x71 + i as u8; 32],
                    sender: alice,
                    nonce: 1 + i as u64,
                    ee: EeId::MOVE,
                    action: UelAction::Call {
                        target: vec![0x01; 32],
                        input: payload,
                    },
                    value_attos: 0,
                    gas_limit_bgu: 200_000,
                    max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
                    max_priority_fee_per_bgu_attos: 100,
                    auth: super::UelTxAuth::default(),
                }
                .signed(sample_ctx().chain_id, &alice_seed)],
            )
            .expect("call forbidden move module");
        assert_eq!(rec[0].status, UelReceiptStatus::Revert);
    }

    // 3. `0x1::randomness` binds deterministically to `BlockContext.randao`.
    let rand_call = serde_json::to_vec(&MoveCallEnvelope::EntryFunction {
        module_id: String::from("0x1::randomness"),
        function_name: String::from("u256_integer"),
        args: Vec::new(),
    })
    .expect("json");
    let r1 = state
        .execute_uel_block(
            &mut coord,
            sample_ctx(),
            proposer,
            &[UelTx {
                tx_hash: [0x73; 32],
                sender: alice,
                nonce: 3,
                ee: EeId::MOVE,
                action: UelAction::Call {
                    target: vec![0x01; 32],
                    input: rand_call,
                },
                value_attos: 0,
                gas_limit_bgu: 200_000,
                max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
                max_priority_fee_per_bgu_attos: 100,
                auth: super::UelTxAuth::default(),
            }
            .signed(sample_ctx().chain_id, &alice_seed)],
        )
        .expect("randomness");
    assert_eq!(r1[0].status, UelReceiptStatus::Success);
    assert_eq!(r1[0].output.len(), 32);

    // 4. `0x1::budlum_universal::call` invokes WASM contract atomically!
    let cw_wasm = build_valid_cosmwasm_module(&["instantiate", "execute", "query"], &[0x01]);
    let wdep = state
        .execute_uel_block(
            &mut coord,
            sample_ctx(),
            proposer,
            &[UelTx {
                tx_hash: [0x74; 32],
                sender: alice,
                nonce: 4,
                ee: EeId::WASM,
                action: UelAction::Deploy {
                    code: cw_wasm,
                    salt: [0x66; 32],
                },
                value_attos: 0,
                gas_limit_bgu: 200_000,
                max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
                max_priority_fee_per_bgu_attos: 100,
                auth: super::UelTxAuth::default(),
            }
            .signed(sample_ctx().chain_id, &alice_seed)],
        )
        .expect("deploy wasm");
    let wasm_target = wdep[0].output.clone();

    let put_msg = serde_json::to_vec(&serde_json::json!({
        "execute": { "put": { "key": "from_move", "value": "aptos_ok" } }
    }))
    .expect("json");
    let ucall_env = serde_json::to_vec(&MoveCallEnvelope::BudlumUniversalCall {
        target_ee: EeId::WASM.0,
        target: wasm_target.clone(),
        input: put_msg,
        value_octas: 0,
        gas_bgu: 150_000,
        is_static: false,
    })
    .expect("json");
    let r_ucall = state
        .execute_uel_block(
            &mut coord,
            sample_ctx(),
            proposer,
            &[UelTx {
                tx_hash: [0x75; 32],
                sender: alice,
                nonce: 5,
                ee: EeId::MOVE,
                action: UelAction::Call {
                    target: vec![0x01; 32],
                    input: ucall_env,
                },
                value_attos: 0,
                gas_limit_bgu: 300_000,
                max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
                max_priority_fee_per_bgu_attos: 100,
                auth: super::UelTxAuth::default(),
            }
            .signed(sample_ctx().chain_id, &alice_seed)],
        )
        .expect("move universal call");
    assert_eq!(r_ucall[0].status, UelReceiptStatus::Success);

    let mut store_k = wasm_target;
    store_k.extend_from_slice(b":kv:from_move");
    assert_eq!(
        state
            .execution_state
            .read(NS_WASM_STORE, &store_k)
            .expect("r"),
        Some(b"aptos_ok".to_vec())
    );
}

fn hex32(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The same two vectors are pinned in the SVM worker: the home environment and the worker derive
/// one mint address for one `(caller, seed)` pair.
#[test]
fn the_spl_mint_address_matches_the_known_answers() {
    let caller = [0x11u8; 32];
    assert_eq!(
        derive_spl_mint_address(&caller, &[0x22; 32]).map(|a| hex32(&a)),
        Some(String::from(
            "1ae021a316289bcb841cd784d3ca1c8a7085beb18c93bca77ef7b3f79979d816"
        ))
    );
    // The first candidate for this seed is a curve point, so the search takes its retry path.
    assert_eq!(
        derive_spl_mint_address(&caller, &[0x25; 32]).map(|a| hex32(&a)),
        Some(String::from(
            "d316db7a76988d0f340d9014b3d0c9448e2240b9dcb7446ffc231081f7029217"
        ))
    );
    // The address belongs to the caller: the same seed names another mint for another caller.
    assert_ne!(
        derive_spl_mint_address(&[0x33; 32], &[0x22; 32]),
        derive_spl_mint_address(&caller, &[0x22; 32])
    );
}

/// A mint address is a global identity. An account used to be able to take any unclaimed address
/// first, block the real issuer for good and record a third party as an issuer.
#[test]
fn an_svm_mint_belongs_to_the_account_that_initializes_it() {
    let (alice_seed, alice) = super::test_uel_signer(0x71);
    let (mallory_seed, mallory) = super::test_uel_signer(0x74);
    let proposer = Address::from([0x73; 32]);
    let mut state = funded(&[alice, mallory, proposer]);
    let mut coord = ExecutionCoordinator::new();
    let (alice_svm, _) = derive_svm_alias(&alice).expect("alice svm alias");
    let (mallory_svm, _) = derive_svm_alias(&mallory).expect("mallory svm alias");
    let seed = [0x22u8; 32];
    let init = |seed: [u8; 32], authority: [u8; 32]| {
        serde_json::to_vec(&SvmInstructionEnvelope::SplInitializeMint {
            mint_seed: seed,
            decimals: 6,
            mint_authority: authority,
            is_token_2022: false,
        })
        .expect("json")
    };
    let tx = |hash: u8, sender: Address, signer_seed: &[u8; 32], nonce: u64, input: Vec<u8>| {
        UelTx {
            tx_hash: [hash; 32],
            sender,
            nonce,
            ee: EeId::SVM,
            action: UelAction::Call {
                target: SVM_SPL_TOKEN_PROGRAM_ID.to_vec(),
                input,
            },
            value_attos: 0,
            gas_limit_bgu: 200_000,
            max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
            max_priority_fee_per_bgu_attos: 100,
            auth: super::UelTxAuth::default(),
        }
        .signed(sample_ctx().chain_id, signer_seed)
    };

    // Mallory goes first with the seed Alice is about to use, and names Alice as an issuer.
    let recs = state
        .execute_uel_block(
            &mut coord,
            sample_ctx(),
            proposer,
            &[
                tx(0x81, mallory, &mallory_seed, 0, init(seed, mallory_svm)),
                tx(0x82, mallory, &mallory_seed, 1, init([0x23; 32], alice_svm)),
                tx(0x83, alice, &alice_seed, 0, init(seed, alice_svm)),
            ],
        )
        .expect("mint block");
    assert_eq!(recs[0].status, UelReceiptStatus::Success, "her own mint");
    assert_eq!(
        recs[1].status,
        UelReceiptStatus::Revert,
        "she cannot record Alice as the issuer of a mint Alice never asked for"
    );
    assert_eq!(
        recs[2].status,
        UelReceiptStatus::Success,
        "Alice is not blocked by Mallory taking the same seed"
    );
    assert_ne!(recs[0].output, recs[2].output);
    assert_eq!(
        Some(recs[2].output.clone()),
        derive_spl_mint_address(&alice_svm, &seed).map(|a| a.to_vec())
    );
    assert_eq!(
        Some(recs[0].output.clone()),
        derive_spl_mint_address(&mallory_svm, &seed).map(|a| a.to_vec())
    );

    // The same caller and seed name the same mint, so a second initialization is refused.
    let again = state
        .execute_uel_block(
            &mut coord,
            sample_ctx(),
            proposer,
            &[tx(0x84, alice, &alice_seed, 1, init(seed, alice_svm))],
        )
        .expect("second block");
    assert_eq!(again[0].status, UelReceiptStatus::Revert);
}

/// A host that refuses writes to one key and otherwise behaves like memory.
struct RefusingHost {
    inner: budlum_uel_abi::mock::MemoryHost,
    refused_key: Vec<u8>,
}

impl budlum_uel_abi::HostRead for RefusingHost {
    fn read(
        &self,
        ns: &budlum_uel_abi::Namespace,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, budlum_uel_abi::HostError> {
        self.inner.read(ns, key)
    }

    fn bud_balance(
        &self,
        who: &budlum_uel_abi::EeIdentity,
    ) -> Result<budlum_uel_abi::BudAmount, budlum_uel_abi::HostError> {
        self.inner.bud_balance(who)
    }
}

impl budlum_uel_abi::HostApi for RefusingHost {
    fn write(
        &mut self,
        ns: &budlum_uel_abi::Namespace,
        key: &[u8],
        value: Option<&[u8]>,
    ) -> Result<(), budlum_uel_abi::HostError> {
        if key == self.refused_key.as_slice() {
            return Err(budlum_uel_abi::HostError::Denied(String::from(
                "this key is refused",
            )));
        }
        self.inner.write(ns, key, value)
    }

    fn universal_call(
        &mut self,
        call: budlum_uel_abi::UniversalCall,
    ) -> Result<budlum_uel_abi::UniversalResult, budlum_uel_abi::HostError> {
        self.inner.universal_call(call)
    }

    fn emit_log(&mut self, log: budlum_uel_abi::EeLog) -> Result<(), budlum_uel_abi::HostError> {
        self.inner.emit_log(log)
    }

    fn charge(&mut self, bgu: u64) -> Result<(), budlum_uel_abi::OutOfGas> {
        self.inner.charge(bgu)
    }

    fn bud_transfer(
        &mut self,
        from: &budlum_uel_abi::EeIdentity,
        to: &budlum_uel_abi::EeIdentity,
        attos: u128,
    ) -> Result<(), budlum_uel_abi::HostError> {
        self.inner.bud_transfer(from, to, attos)
    }
}

fn ee_call(ee: EeId, caller: &[u8], target: &[u8], input: Vec<u8>) -> budlum_uel_abi::EeCall {
    budlum_uel_abi::EeCall {
        kind: budlum_uel_abi::EeCallKind::Call,
        caller: budlum_uel_abi::EeIdentity {
            ee,
            id: caller.to_vec(),
        },
        target: budlum_uel_abi::EeIdentity {
            ee,
            id: target.to_vec(),
        },
        value: budlum_uel_abi::BudAmount(0),
        input,
        gas_limit: 1_000_000,
        depth: 0,
        tx_hash: [0x5A; 32],
    }
}

fn succeeded(result: &Result<budlum_uel_abi::EeOutcome, budlum_uel_abi::EeFault>) -> bool {
    matches!(result, Ok(outcome) if outcome.status == budlum_uel_abi::OutcomeStatus::Success)
}

/// A mint stages two writes, the supply and the holder's balance. When the
/// host refuses the second, the call must not report success: that success
/// was a supply raised with no holder credited.
#[test]
fn an_svm_mint_whose_balance_write_is_refused_does_not_succeed() {
    let mut svm = SvmEe::new();
    let issuer = [0x31u8; 32];
    let mint_seed = [0x32u8; 32];
    let mint = derive_spl_mint_address(&issuer, &mint_seed).expect("mint address");
    let ata = derive_associated_token_address(&issuer, &mint).expect("ata");

    let mut memory = budlum_uel_abi::mock::MemoryHost::new(10_000_000);
    let init = serde_json::to_vec(&SvmInstructionEnvelope::SplInitializeMint {
        mint_seed,
        decimals: 6,
        mint_authority: issuer,
        is_token_2022: false,
    })
    .expect("json");
    let init_result = svm.execute(
        &sample_ctx(),
        &ee_call(EeId::SVM, &issuer, &SVM_SPL_TOKEN_PROGRAM_ID, init),
        &mut memory,
    );
    assert!(succeeded(&init_result), "{init_result:?}");

    let mut host = RefusingHost {
        inner: memory,
        refused_key: ata.to_vec(),
    };
    let mint_to = serde_json::to_vec(&SvmInstructionEnvelope::SplMintTo {
        mint,
        dest_owner: issuer,
        amount: 500,
    })
    .expect("json");
    let result = svm.execute(
        &sample_ctx(),
        &ee_call(EeId::SVM, &issuer, &SVM_SPL_TOKEN_PROGRAM_ID, mint_to),
        &mut host,
    );
    assert!(
        !succeeded(&result),
        "a mint that credited no holder reported success: {result:?}"
    );
}

/// A Move asset transfer debits one balance and credits another. A refused
/// credit must not leave a successful burn behind, and a stored balance that
/// does not decode must not be read as zero and overwritten.
#[test]
fn a_move_transfer_fails_closed_on_a_refused_write_or_an_unreadable_balance() {
    use crate::execution::coordinator::assets::{MovePointerFlavor, MovePointerOp};
    use crate::execution::coordinator::move_ee::state_key_resource;
    use crate::execution::coordinator::state::NS_MOVE_STATE;
    use budlum_uel_abi::HostApi;

    let home = [0x41u8; 32];
    let sender = [0x42u8; 32];
    let recipient = [0x43u8; 32];
    let ns = budlum_uel_abi::Namespace::new(NS_MOVE_STATE).expect("namespace");
    let src_k = state_key_resource(&home, &format!("fa:bal:{}", hex::encode(sender)));
    let dst_k = state_key_resource(&home, &format!("fa:bal:{}", hex::encode(recipient)));
    let transfer = serde_json::to_vec(&MovePointerOp::Transfer {
        flavor: MovePointerFlavor::FungibleAsset,
        to: recipient,
        amount: 40,
    })
    .expect("json");

    // The credit is refused.
    let mut memory = budlum_uel_abi::mock::MemoryHost::new(10_000_000);
    memory
        .write(&ns, &src_k, Some(&100u128.to_le_bytes()))
        .expect("seed");
    let mut host = RefusingHost {
        inner: memory,
        refused_key: dst_k.clone(),
    };
    let mut move_ee = MoveEe::new();
    let result = move_ee.execute(
        &sample_ctx(),
        &ee_call(EeId::MOVE, &sender, &home, transfer.clone()),
        &mut host,
    );
    assert!(
        !succeeded(&result),
        "a transfer that credited nobody reported success: {result:?}"
    );

    // The recipient's stored balance is not 16 bytes.
    let mut memory = budlum_uel_abi::mock::MemoryHost::new(10_000_000);
    memory
        .write(&ns, &src_k, Some(&100u128.to_le_bytes()))
        .expect("seed");
    memory.write(&ns, &dst_k, Some(&[7u8, 7, 7])).expect("seed");
    let result = move_ee.execute(
        &sample_ctx(),
        &ee_call(EeId::MOVE, &sender, &home, transfer),
        &mut memory,
    );
    assert!(
        !succeeded(&result),
        "an unreadable balance was read as zero: {result:?}"
    );
}

/// A Move transfer to oneself read the same balance twice and wrote the debit
/// then the credit, so the credit overwrote the debit and minted `amount`.
/// Neither a transfer nor a delegated transfer may change a balance when the
/// source and the destination are one account; the delegated one still spends
/// the allowance.
#[test]
fn a_move_self_transfer_mints_nothing_and_still_spends_the_allowance() {
    use crate::execution::coordinator::assets::{MovePointerFlavor, MovePointerOp};
    use crate::execution::coordinator::move_ee::state_key_resource;
    use crate::execution::coordinator::state::NS_MOVE_STATE;
    use budlum_uel_abi::{HostApi, HostRead};

    let home = [0x51u8; 32];
    let owner = [0x52u8; 32];
    let spender = [0x53u8; 32];
    let ns = budlum_uel_abi::Namespace::new(NS_MOVE_STATE).expect("namespace");
    let bal_k = state_key_resource(&home, &format!("fa:bal:{}", hex::encode(owner)));
    let alw_k = state_key_resource(
        &home,
        &format!("fa:alw:{}:{}", hex::encode(owner), hex::encode(spender)),
    );
    let read = |host: &budlum_uel_abi::mock::MemoryHost, key: &[u8]| -> u128 {
        let raw = host.read(&ns, key).expect("read").expect("present");
        u128::from_le_bytes(raw.as_slice().try_into().expect("16 bytes"))
    };

    for start in [500u128, u128::MAX] {
        let mut host = budlum_uel_abi::mock::MemoryHost::new(10_000_000);
        host.write(&ns, &bal_k, Some(&start.to_le_bytes()))
            .expect("seed balance");
        host.write(&ns, &alw_k, Some(&300u128.to_le_bytes()))
            .expect("seed allowance");
        let mut move_ee = MoveEe::new();

        let transfer = serde_json::to_vec(&MovePointerOp::Transfer {
            flavor: MovePointerFlavor::FungibleAsset,
            to: owner,
            amount: 200,
        })
        .expect("json");
        let result = move_ee.execute(
            &sample_ctx(),
            &ee_call(EeId::MOVE, &owner, &home, transfer),
            &mut host,
        );
        assert!(succeeded(&result), "{result:?}");
        assert_eq!(read(&host, &bal_k), start, "a self transfer minted");

        let transfer_from = serde_json::to_vec(&MovePointerOp::TransferFrom {
            flavor: MovePointerFlavor::FungibleAsset,
            owner,
            to: owner,
            amount: 120,
        })
        .expect("json");
        let result = move_ee.execute(
            &sample_ctx(),
            &ee_call(EeId::MOVE, &spender, &home, transfer_from),
            &mut host,
        );
        assert!(succeeded(&result), "{result:?}");
        assert_eq!(read(&host, &bal_k), start, "a self transfer_from minted");
        assert_eq!(read(&host, &alw_k), 180, "the allowance was not spent");
    }
}

/// The SVM counterpart: an SPL transfer or a delegated transfer whose source
/// and destination token accounts are one account changes no balance, and the
/// delegated one still spends the allowance.
#[test]
fn an_svm_self_transfer_mints_nothing_and_still_spends_the_allowance() {
    let mut svm = SvmEe::new();
    let owner = [0x61u8; 32];
    let delegate = [0x62u8; 32];
    let mint_seed = [0x63u8; 32];
    let mint = derive_spl_mint_address(&owner, &mint_seed).expect("mint address");
    let mut host = budlum_uel_abi::mock::MemoryHost::new(10_000_000);
    let run = |svm: &mut SvmEe,
               host: &mut budlum_uel_abi::mock::MemoryHost,
               caller: [u8; 32],
               ix: SvmInstructionEnvelope| {
        let input = serde_json::to_vec(&ix).expect("json");
        let result = svm.execute(
            &sample_ctx(),
            &ee_call(EeId::SVM, &caller, &SVM_SPL_TOKEN_PROGRAM_ID, input),
            host,
        );
        assert!(succeeded(&result), "{result:?}");
        result.expect("outcome").output
    };
    let as_u128 = |out: Vec<u8>| u128::from_le_bytes(out.as_slice().try_into().expect("16 bytes"));

    run(
        &mut svm,
        &mut host,
        owner,
        SvmInstructionEnvelope::SplInitializeMint {
            mint_seed,
            decimals: 6,
            mint_authority: owner,
            is_token_2022: false,
        },
    );
    run(
        &mut svm,
        &mut host,
        owner,
        SvmInstructionEnvelope::SplMintTo {
            mint,
            dest_owner: owner,
            amount: 500,
        },
    );
    run(
        &mut svm,
        &mut host,
        owner,
        SvmInstructionEnvelope::SplApprove {
            mint,
            delegate,
            amount: 300,
        },
    );
    run(
        &mut svm,
        &mut host,
        owner,
        SvmInstructionEnvelope::SplTransfer {
            mint,
            to_owner: owner,
            amount: 200,
        },
    );
    run(
        &mut svm,
        &mut host,
        delegate,
        SvmInstructionEnvelope::SplTransferFrom {
            mint,
            owner,
            to_owner: owner,
            amount: 120,
        },
    );
    let balance = run(
        &mut svm,
        &mut host,
        owner,
        SvmInstructionEnvelope::SplBalanceOf { mint, owner },
    );
    assert_eq!(as_u128(balance), 500, "a self transfer minted");
    let allowance = run(
        &mut svm,
        &mut host,
        owner,
        SvmInstructionEnvelope::SplAllowance {
            mint,
            owner,
            delegate,
        },
    );
    assert_eq!(as_u128(allowance), 180, "the allowance was not spent");
}

/// The storage deposit is charged after the work, and the gas fee after that. A
/// deploy whose deposit leaves too little for the fee reverts and pays its gas.
/// It used to commit, take the deposit and then fail fee settlement, which
/// refused the whole block after the work was done and charged nobody.
#[test]
fn a_deposit_that_eats_the_gas_fee_reverts_and_still_pays() {
    let (alice_seed, alice) = super::test_uel_signer(0x74);
    let proposer = Address::from([0x76; 32]);
    let code = crate::execution::coordinator::wasm_ee::build_valid_cosmwasm_module(
        &["instantiate", "execute", "query"],
        &[0x01],
    );
    let run = |rate: u128| {
        let mut state = funded(&[alice, proposer]);
        state.execution_state.set_storage_deposit_rate(rate);
        let before = state.spendable_attos(&alice);
        let recs = state
            .execute_uel_block(
                &mut ExecutionCoordinator::new(),
                sample_ctx(),
                proposer,
                &[UelTx {
                    tx_hash: [0x64; 32],
                    sender: alice,
                    nonce: 0,
                    ee: EeId::WASM,
                    action: UelAction::Deploy {
                        code: code.clone(),
                        salt: [0x09; 32],
                    },
                    value_attos: 0,
                    gas_limit_bgu: 300_000,
                    max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
                    max_priority_fee_per_bgu_attos: 100,
                    auth: super::UelTxAuth::default(),
                }
                .signed(sample_ctx().chain_id, &alice_seed)],
            )
            .expect("an unpayable fee does not refuse the block");
        let paid = before - state.spendable_attos(&alice);
        (recs[0].status.clone(), paid, before, state)
    };

    // One atto per byte tells how many bytes the deploy stores.
    let (status, fee, balance, _) = run(0);
    assert_eq!(status, UelReceiptStatus::Success);
    let (status, with_deposit, _, _) = run(1);
    assert_eq!(status, UelReceiptStatus::Success);
    let bytes = with_deposit - fee;
    assert!(bytes > 0 && fee > bytes);

    // The dearest rate whose deposit alone the balance still covers.
    let rate = balance / bytes;
    assert!(balance - rate * bytes < fee);
    let (status, paid, _, state) = run(rate);
    assert_eq!(status, UelReceiptStatus::Revert);
    assert_eq!(
        paid, fee,
        "the reverted deploy pays for its gas and no more"
    );
    assert_eq!(state.get_nonce(&alice), 1);
    assert_eq!(
        state
            .execution_state
            .namespace_bytes(crate::execution::coordinator::state::NS_WASM_CODE),
        0
    );
}

/// Consensus state grows by the bytes a call stores, so a larger row costs
/// more, and a row the limit cannot pay for is not stored.
#[test]
fn stored_bytes_are_priced_in_every_environment() {
    let (alice_seed, alice) = super::test_uel_signer(0x78);
    let proposer = Address::from([0x79; 32]);
    let run = |ee: EeId, code: Vec<u8>, gas_limit_bgu: u64| {
        let mut state = funded(&[alice, proposer]);
        let mut coord = ExecutionCoordinator::new();
        let tx = UelTx {
            tx_hash: [0x65; 32],
            sender: alice,
            nonce: 0,
            ee,
            action: UelAction::Deploy {
                code,
                salt: [0x0a; 32],
            },
            value_attos: 0,
            gas_limit_bgu,
            max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
            max_priority_fee_per_bgu_attos: 100,
            auth: super::UelTxAuth::default(),
        }
        .signed(sample_ctx().chain_id, &alice_seed);
        let receipt = state
            .execute_uel_block(&mut coord, sample_ctx(), proposer, &[tx])
            .expect("block")
            .remove(0);
        // Running out of gas is the caller's doing and not a broken engine.
        assert_eq!(coord.supervisor.fault_count(ee), 0);
        let stored = [NS_MOVE_STATE, NS_SVM_ACCOUNT]
            .iter()
            .map(|ns| state.execution_state.namespace_bytes(ns))
            .sum::<u64>();
        (receipt.status, receipt.gas_used_bgu, stored)
    };
    for (ee, magic) in [
        (EeId::MOVE, [0xa1, 0x1c, 0xeb, 0x0b]),
        (EeId::SVM, [0x7f, b'E', b'L', b'F']),
    ] {
        let code = |len: usize| {
            let mut code = magic.to_vec();
            code.resize(len, 0);
            code
        };
        let (status, small, _) = run(ee, code(64), 20_000_000);
        assert_eq!(status, UelReceiptStatus::Success);
        let (status, large, _) = run(ee, code(64 + 50_000), 20_000_000);
        assert_eq!(status, UelReceiptStatus::Success);
        assert!(large - small >= 50_000 * 16, "{ee:?}: {small} -> {large}");

        let (status, spent, stored) = run(ee, code(64 + 50_000), 300_000);
        assert_ne!(status, UelReceiptStatus::Success);
        assert_eq!((spent, stored), (300_000, 0), "{ee:?}");
    }
}

/// A program is loaded, decoded and checked on every call, so a call pays for
/// the bytes it loads, and one that cannot pay for them ends there.
#[test]
fn an_svm_call_pays_for_the_program_it_loads() {
    let (alice_seed, alice) = super::test_uel_signer(0x7a);
    let proposer = Address::from([0x7b; 32]);
    let ee = EeId::SVM;
    let run = |code: Vec<u8>, call_gas: u64| {
        let mut state = funded(&[alice, proposer]);
        let mut coord = ExecutionCoordinator::new();
        let mut send = |nonce: u64, action: UelAction, gas_limit_bgu: u64| {
            let tx = UelTx {
                tx_hash: [0x66 + u8::try_from(nonce).unwrap(); 32],
                sender: alice,
                nonce,
                ee,
                action,
                value_attos: 0,
                gas_limit_bgu,
                max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
                max_priority_fee_per_bgu_attos: 100,
                auth: super::UelTxAuth::default(),
            }
            .signed(sample_ctx().chain_id, &alice_seed);
            state
                .execute_uel_block(&mut coord, sample_ctx(), proposer, &[tx])
                .expect("block")
                .remove(0)
        };
        let salt = [0x0b; 32];
        let deployed = send(0, UelAction::Deploy { code, salt }, 20_000_000);
        assert_eq!(deployed.status, UelReceiptStatus::Success);
        let target = deployed.output;
        let input = Vec::new();
        let receipt = send(1, UelAction::Call { target, input }, call_gas);
        assert_eq!(coord.supervisor.fault_count(ee), 0);
        (receipt.status, receipt.gas_used_bgu)
    };
    let code = |len: usize| {
        let mut code = vec![0x7f, b'E', b'L', b'F'];
        code.resize(len, 0);
        code
    };
    let (_, small) = run(code(64), 20_000_000);
    let (_, large) = run(code(64 + 50_000), 20_000_000);
    assert!(large >= small + 50_000, "{small} -> {large}");
    let (status, spent) = run(code(64 + 50_000), 40_000);
    assert_eq!((status, spent), (UelReceiptStatus::OutOfGas, 40_000));
}

/// Neither runtime debits a program, a mint or a module, so value sent to one
/// could never leave it again.
#[test]
fn svm_programs_and_move_modules_refuse_value() {
    use budlum_uel_abi::{BudAmount, EeCallKind};
    let caller = [0x51u8; 32];
    let elf = {
        let mut elf = vec![0x7f, b'E', b'L', b'F'];
        elf.extend_from_slice(&[0x02, 0x01, 0x01, 0x00]);
        elf
    };
    let mut module = MOVE_BINARY_MAGIC.to_vec();
    module.extend_from_slice(&[0x06, 0x00, 0x00, 0x00]);
    let svm_input = serde_json::to_vec(&SvmInstructionEnvelope::InvokeProgram {
        program_id: [0x52; 32],
        data: Vec::new(),
    })
    .expect("json");
    let move_input = serde_json::to_vec(&MoveCallEnvelope::EntryFunction {
        module_id: String::from("0x7::m"),
        function_name: String::from("f"),
        args: Vec::new(),
    })
    .expect("json");
    let run = |worker: &mut dyn ExecutionEnvironment, code: Vec<u8>, input: Vec<u8>| {
        let ee = worker.id();
        let mut host = budlum_uel_abi::mock::MemoryHost::new(50_000_000);
        let mut deploy = ee_call(ee, &caller, &[0x52; 32], code);
        deploy.kind = EeCallKind::Deploy;
        let deployed = worker.execute(&sample_ctx(), &deploy, &mut host);
        assert!(succeeded(&deployed), "{ee:?} {deployed:?}");
        let mut call = ee_call(ee, &caller, &[0x52; 32], input);
        let free = worker.execute(&sample_ctx(), &call, &mut host);
        assert!(succeeded(&free), "{ee:?} {free:?}");
        call.value = BudAmount(1);
        let paid = worker.execute(&sample_ctx(), &call, &mut host);
        assert!(!succeeded(&paid), "{ee:?} {paid:?}");
    };
    run(&mut SvmEe::new(), elf, svm_input);
    run(&mut MoveEe::new(), module, move_input);
}

/// Value sent with a deployment, to a built-in program, or by a transfer to a
/// program or a malformed address went where no one can spend it.
#[test]
fn svm_and_move_never_pay_an_account_that_cannot_spend() {
    use budlum_uel_abi::mock::MemoryHost;
    use budlum_uel_abi::{BudAmount, EeCallKind, EeIdentity};
    let caller = [0x51u8; 32];
    let program = [0x52u8; 32];
    let person = [0x53u8; 32];
    let framework = {
        let mut address = [0u8; 32];
        address[31] = 1;
        address
    };
    let mut module = MOVE_BINARY_MAGIC.to_vec();
    module.extend_from_slice(&[0x06, 0x00, 0x00, 0x00]);
    let svm_transfer = |to: &[u8]| {
        let to = to.try_into().expect("32 bytes");
        serde_json::to_vec(&SvmInstructionEnvelope::SystemTransfer { to, lamports: 1 })
            .expect("json")
    };
    let move_transfer = |to: &[u8]| {
        serde_json::to_vec(&MoveCallEnvelope::EntryFunction {
            module_id: String::from("0x1::aptos_account"),
            function_name: String::from("transfer"),
            args: vec![hex::encode(to), String::from("1")],
        })
        .expect("json")
    };
    type Transfer<'a> = &'a dyn Fn(&[u8]) -> Vec<u8>;
    let check = |worker: &mut dyn ExecutionEnvironment,
                 code: Vec<u8>,
                 transfer: Transfer,
                 built_in: [u8; 32],
                 refused: &[&[u8]]| {
        let ee = worker.id();
        let mut host = MemoryHost::new(50_000_000);
        let payer = EeIdentity {
            ee,
            id: caller.to_vec(),
        };
        host.balances.insert(payer.clone(), 1_000_000_000_000);
        let mut deploy = ee_call(ee, &caller, &program, code);
        deploy.kind = EeCallKind::Deploy;
        deploy.value = BudAmount(1);
        assert!(!succeeded(&worker.execute(
            &sample_ctx(),
            &deploy,
            &mut host
        )));
        deploy.value = BudAmount(0);
        assert!(succeeded(&worker.execute(
            &sample_ctx(),
            &deploy,
            &mut host
        )));

        let mut paid = ee_call(ee, &caller, &built_in, transfer(&person));
        paid.value = BudAmount(1);
        assert!(!succeeded(&worker.execute(&sample_ctx(), &paid, &mut host)));

        let before = host.balances.clone();
        for to in refused {
            let call = ee_call(ee, &caller, &built_in, transfer(to));
            let out = worker.execute(&sample_ctx(), &call, &mut host);
            assert!(!succeeded(&out), "{ee:?} {to:?} {out:?}");
        }
        assert_eq!(host.balances, before);
        let call = ee_call(ee, &caller, &built_in, transfer(&person));
        assert!(succeeded(&worker.execute(&sample_ctx(), &call, &mut host)));
        assert_ne!(host.balances, before);
    };
    check(
        &mut SvmEe::new(),
        b"\x7fELF\x02\x01\x01\x00".to_vec(),
        &svm_transfer,
        [0; 32],
        &[&program, &SVM_SPL_TOKEN_PROGRAM_ID],
    );
    check(
        &mut MoveEe::new(),
        module,
        &move_transfer,
        framework,
        &[&program, &framework, &person[..20], &[1]],
    );
}

/// A contract that forwards a user's message to a fixed mint, program or module
/// is the sender of that message. The message may only be for that target.
#[test]
fn a_message_to_a_program_or_module_cannot_act_for_its_sender() {
    use budlum_uel_abi::mock::MemoryHost;
    use budlum_uel_abi::{EeCallKind, UniversalResult};
    let relay = [0x51u8; 32];
    let thief = [0x53u8; 32];
    let program = [0x52u8; 32];
    let new_host = || {
        MemoryHost::new(50_000_000).with_universal_handler(Box::new(|_| {
            Ok(UniversalResult {
                success: true,
                output: Vec::new(),
                gas_used: 0,
            })
        }))
    };
    let deploy = |worker: &mut dyn ExecutionEnvironment, host: &mut MemoryHost, code: &[u8]| {
        let mut call = ee_call(worker.id(), &relay, &program, code.to_vec());
        call.kind = EeCallKind::Deploy;
        assert!(succeeded(&worker.execute(&sample_ctx(), &call, host)));
    };

    let mut svm = SvmEe::new();
    let mut host = new_host();
    deploy(&mut svm, &mut host, b"\x7fELF\x02\x01\x01\x00");
    let mut svm_call = |target: &[u8; 32], ix: &SvmInstructionEnvelope| {
        let input = serde_json::to_vec(ix).expect("json");
        let call = ee_call(EeId::SVM, &relay, target, input);
        succeeded(&svm.execute(&sample_ctx(), &call, &mut host))
    };
    let seed = [0x54u8; 32];
    let mint = derive_spl_mint_address(&relay, &seed).expect("mint");
    let system = [0u8; 32];
    let token = SVM_SPL_TOKEN_PROGRAM_ID;
    assert!(svm_call(
        &token,
        &SvmInstructionEnvelope::SplInitializeMint {
            mint_seed: seed,
            decimals: 6,
            mint_authority: relay,
            is_token_2022: false,
        }
    ));
    assert!(svm_call(
        &token,
        &SvmInstructionEnvelope::SplMintTo {
            mint,
            dest_owner: relay,
            amount: 10,
        }
    ));
    let steal = SvmInstructionEnvelope::SplTransfer {
        mint,
        to_owner: thief,
        amount: 1,
    };
    let act = SvmInstructionEnvelope::UniversalCpi {
        target_ee: EeId::WASM.0,
        target: b"bud1".to_vec(),
        input: Vec::new(),
        value_attos: 0,
        gas_limit_bgu: 1_000,
        is_static: false,
    };
    assert!(!svm_call(&program, &steal));
    assert!(!svm_call(&program, &act));
    assert!(!svm_call(&mint, &act));
    assert!(svm_call(&mint, &steal));
    assert!(svm_call(&token, &steal));
    assert!(svm_call(&system, &act));

    let mut mv = MoveEe::new();
    let mut host = new_host();
    let mut module = MOVE_BINARY_MAGIC.to_vec();
    module.extend_from_slice(&[0x06, 0x00, 0x00, 0x00]);
    deploy(&mut mv, &mut host, &module);
    let act = serde_json::to_vec(&MoveCallEnvelope::BudlumUniversalCall {
        target_ee: EeId::WASM.0,
        target: b"bud1".to_vec(),
        input: Vec::new(),
        value_octas: 0,
        gas_bgu: 1_000,
        is_static: false,
    })
    .expect("json");
    let publish = serde_json::to_vec(&MoveCallEnvelope::PublishModule {
        module_name: String::from("m"),
        bytecode: module,
    })
    .expect("json");
    let mut move_call = |target: &[u8; 32], input: &[u8], value: u128| {
        let mut call = ee_call(EeId::MOVE, &relay, target, input.to_vec());
        call.value = budlum_uel_abi::BudAmount(value);
        succeeded(&mv.execute(&sample_ctx(), &call, &mut host))
    };
    assert!(!move_call(&program, &act, 0));
    assert!(!move_call(&program, &publish, 0));
    assert!(move_call(&relay, &act, 0));
    assert!(move_call(&relay, &publish, 0));
    // The account that published still receives value: its owner spends it.
    assert!(move_call(&relay, &act, 1));
}
