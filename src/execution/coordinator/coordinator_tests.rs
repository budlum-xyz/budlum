use super::*;
use crate::core::account::{Account, ATTOS_PER_ATOM};
use crate::execution::coordinator::alias::derive_evm_alias;
use crate::execution::coordinator::gas::MIN_UEL_BASE_FEE_ATTOS;
use crate::execution::coordinator::state::ALL_NAMESPACES;
use bud_isa::{Instruction, Opcode};
use std::collections::BTreeSet;
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
static TEST_SOCK_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(unix)]
fn temp_socket_path(label: &str) -> std::path::PathBuf {
    let seq = TEST_SOCK_SEQ.fetch_add(1, Ordering::SeqCst);
    let path = std::env::temp_dir().join(format!(
        "budlum-uel-{label}-{}-{seq}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    path
}

/// Deterministic test environment operating on canonical UEL namespaces.
struct CanonicalTestEe {
    ee: EeId,
    ns: &'static str,
}

impl ExecutionEnvironment for CanonicalTestEe {
    fn id(&self) -> EeId {
        self.ee
    }

    fn validate_deploy(&self, code: &[u8]) -> Result<CodeInfo, EeRefusal> {
        if code.is_empty() {
            return Err(EeRefusal {
                code: RefusalCode::InvalidCode,
                message: String::from("empty code"),
            });
        }
        Ok(CodeInfo {
            code_hash: Sha256::digest(code).into(),
            abi_tag: String::from("test-v1"),
        })
    }

    fn execute(
        &mut self,
        _ctx: &BlockContext,
        call: &EeCall,
        host: &mut dyn HostApi,
    ) -> Result<EeOutcome, EeFault> {
        let ns = Namespace::new(self.ns).expect("valid canonical namespace");
        if call.kind == EeCallKind::Deploy {
            let _ = host.charge(500);
            let _ = host.write(&ns, &call.target.id, Some(&call.input));
            return Ok(EeOutcome {
                status: OutcomeStatus::Success,
                output: call.target.id.clone(),
                gas_used: 500,
            });
        }
        let op = call.input.first().copied().unwrap_or(0);
        match op {
            0x00 => {
                let _ = host.charge(200);
                let key = call.input.get(1..5).unwrap_or(b"k000");
                let val = call.input.get(5..).unwrap_or(b"v");
                host.write(&ns, key, Some(val)).expect("write");
                Ok(EeOutcome {
                    status: OutcomeStatus::Success,
                    output: val.to_vec(),
                    gas_used: 200,
                })
            }
            0x01 => {
                let _ = host.charge(300);
                host.write(&ns, b"reverted-key", Some(b"dirty"))
                    .expect("staged write");
                Ok(EeOutcome {
                    status: OutcomeStatus::Revert,
                    output: b"revert".to_vec(),
                    gas_used: 300,
                })
            }
            0x02 => {
                panic!("injected-worker-panic");
            }
            0x03 => {
                let _ = host.charge(150);
                host.write(&ns, b"outer-key", Some(b"outer-val"))
                    .expect("outer write");
                let to_ee = EeId(call.input.get(1).copied().unwrap_or(EeId::WASM.0));
                let outer_reverts = call.input.get(2).copied() == Some(0xFF);
                let sub_input = call.input.get(3..).unwrap_or(&[]).to_vec();
                let target = EeIdentity::new(to_ee, vec![0xCC; 32]).expect("target");
                let ucall = UniversalCall {
                    from: call.target.clone(),
                    to_ee,
                    target,
                    value: BudAmount(u128::from(ATTOS_PER_ATOM)),
                    input: sub_input,
                    gas_limit: call.gas_limit.saturating_sub(150),
                    is_static: false,
                };
                match host.universal_call(ucall) {
                    Ok(res) => {
                        if outer_reverts {
                            Ok(EeOutcome {
                                status: OutcomeStatus::Revert,
                                output: res.output,
                                gas_used: 150 + res.gas_used,
                            })
                        } else {
                            let tag = u8::from(res.success);
                            Ok(EeOutcome {
                                status: OutcomeStatus::Success,
                                output: vec![tag],
                                gas_used: 150 + res.gas_used,
                            })
                        }
                    }
                    Err(e) => Ok(EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: e.to_string().into_bytes(),
                        gas_used: 250,
                    }),
                }
            }
            0x04 => {
                // Child writes state and claims Success while reporting gas_used > budget.
                host.write(&ns, b"overgas-key", Some(b"unpaid"))
                    .expect("staged write");
                Ok(EeOutcome {
                    status: OutcomeStatus::Success,
                    output: b"stole-gas".to_vec(),
                    gas_used: call.gas_limit.saturating_add(1),
                })
            }
            0x05 => {
                let _ = host.charge(150);
                let to_ee = EeId(call.input.get(1).copied().unwrap_or(EeId::WASM.0));
                let is_static = call.input.get(2).copied() == Some(1);
                let sub_input = call.input.get(3..).unwrap_or(&[]).to_vec();
                let target = EeIdentity::new(to_ee, vec![0xCD; 32]).expect("target");
                let ucall = UniversalCall {
                    from: call.caller.clone(),
                    to_ee,
                    target,
                    value: BudAmount(0),
                    input: sub_input,
                    gas_limit: 5_000,
                    is_static,
                };
                match host.universal_call(ucall) {
                    Ok(res) => Ok(EeOutcome {
                        status: OutcomeStatus::Success,
                        output: vec![u8::from(res.success)],
                        gas_used: 150 + res.gas_used,
                    }),
                    Err(e) => Ok(EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: e.to_string().into_bytes(),
                        gas_used: 250,
                    }),
                }
            }
            0x06 => Ok(EeOutcome {
                status: OutcomeStatus::Success,
                output: call.caller.id.clone(),
                gas_used: 100,
            }),
            _ => Ok(EeOutcome {
                status: OutcomeStatus::InvalidCode,
                output: Vec::new(),
                gas_used: 100,
            }),
        }
    }

    fn query(
        &self,
        _ctx: &BlockContext,
        _q: &EeQuery,
        _host: &dyn HostRead,
    ) -> Result<Vec<u8>, EeRefusal> {
        Ok(Vec::new())
    }
}

fn funded_state(addrs: &[Address]) -> AccountState {
    let mut state = AccountState::new();
    for a in addrs {
        state
            .accounts
            .insert(*a, Account::with_balance(*a, 1_000_000));
    }
    state.keys_dirty = true;
    state
}

fn sample_ctx() -> BlockContext {
    BlockContext {
        chain_id: 45261,
        height: 10,
        timestamp_ms: 1_762_000_000_000,
    }
}

fn make_call_tx(sender: Address, seed: &[u8; 32], nonce: u64, ee: EeId, input: Vec<u8>) -> UelTx {
    let mut tx_hash = [0u8; 32];
    tx_hash[0] = ee.0;
    tx_hash[1..9].copy_from_slice(&nonce.to_le_bytes());
    UelTx {
        tx_hash,
        sender,
        nonce,
        ee,
        action: UelAction::Call {
            target: vec![0xAB; 32],
            input,
        },
        value_attos: 0,
        gas_limit_bgu: 50_000,
        max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
        max_priority_fee_per_bgu_attos: 100,
        auth: UelTxAuth::default(),
    }
    .signed(sample_ctx().chain_id, seed)
}

#[test]
fn uel_worker_panic_yields_fault_receipt() {
    let (sender_seed, sender) = test_uel_signer(0x11);
    let proposer = Address::from([0x99; 32]);
    let mut state = funded_state(&[sender, proposer]);
    let mut coord = ExecutionCoordinator::new();

    #[cfg(unix)]
    let sock_path = {
        let path = temp_socket_path("panic");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind unix socket");
        std::thread::spawn(move || {
            for stream in listener.incoming().take(2).flatten() {
                let mut ee = CanonicalTestEe {
                    ee: EeId::EVM,
                    ns: "ee/evm/storage",
                };
                let _ = budlum_uel_abi::transport::serve_connection(stream, &mut ee);
            }
        });
        coord.register_worker(WorkerEndpoint::unix_socket(EeId::EVM, path.clone(), None));
        path
    };
    #[cfg(not(unix))]
    {
        coord.register_worker(WorkerEndpoint::in_process(|| {
            Box::new(CanonicalTestEe {
                ee: EeId::EVM,
                ns: "ee/evm/storage",
            })
        }));
    }

    let panic_tx = make_call_tx(sender, &sender_seed, 0, EeId::EVM, vec![0x02]);
    let mut ok_input = vec![0x00];
    ok_input.extend_from_slice(b"slotok-after-panic");
    let next_tx = make_call_tx(sender, &sender_seed, 1, EeId::EVM, ok_input);

    let receipts = state
        .execute_uel_block(&mut coord, sample_ctx(), proposer, &[panic_tx, next_tx])
        .expect("panic yields fault receipt without crashing block");
    assert_eq!(receipts.len(), 2);
    let expected_digest = budlum_uel_abi::panic_digest(EeId::EVM, "injected-worker-panic");
    assert_eq!(
        receipts[0].status,
        UelReceiptStatus::Fault {
            ee: EeId::EVM.0,
            panic_digest: expected_digest,
        }
    );
    assert_eq!(receipts[0].gas_used_bgu, 50_000);
    assert_eq!(coord.supervisor().fault_count(EeId::EVM), 1);
    assert_eq!(receipts[1].status, UelReceiptStatus::Success);
    assert_eq!(
        state
            .execution_state
            .read("ee/evm/storage", b"slot")
            .expect("read"),
        Some(b"ok-after-panic".to_vec())
    );
    #[cfg(unix)]
    {
        let _ = std::fs::remove_file(sock_path);
    }
}

#[test]
fn uel_worker_death_does_not_commit() {
    let (sender_seed, sender) = test_uel_signer(0x21);
    let proposer = Address::from([0x22; 32]);
    let mut state = funded_state(&[sender, proposer]);
    let root_before = state.calculate_state_root();
    let exec_root_before = state.execution_state.execution_root();

    let mut coord_dead = ExecutionCoordinator::new();
    #[cfg(unix)]
    let dead_sock = {
        let path = temp_socket_path("dead");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind dead socket");
        std::thread::spawn(move || {
            for mut stream in listener.incoming().take(3).flatten() {
                let hello = budlum_uel_abi::frame::read_frame(&mut stream).expect("hello");
                let reply = budlum_uel_abi::pb::Envelope {
                    abi_version: budlum_uel_abi::ABI_VERSION,
                    request_id: hello.request_id,
                    body: Some(budlum_uel_abi::pb::envelope::Body::Hello(
                        budlum_uel_abi::pb::Hello {
                            ee: u32::from(EeId::EVM.0),
                        },
                    )),
                };
                budlum_uel_abi::frame::write_frame(&mut stream, &reply).expect("reply");
                let _ = budlum_uel_abi::frame::read_frame(&mut stream);
                drop(stream);
            }
        });
        coord_dead.register_worker(WorkerEndpoint::unix_socket(EeId::EVM, path.clone(), None));
        path
    };

    let mut input = vec![0x00];
    input.extend_from_slice(b"key1val1");
    let tx = make_call_tx(sender, &sender_seed, 0, EeId::EVM, input);
    let err = state
        .execute_uel_block(
            &mut coord_dead,
            sample_ctx(),
            proposer,
            std::slice::from_ref(&tx),
        )
        .expect_err("persistent worker death must halt without committing");
    assert!(matches!(
        err,
        CoordinatorError::WorkerHalt { attempts: 3, .. }
    ));
    assert_eq!(state.calculate_state_root(), root_before);
    assert_eq!(state.execution_state.execution_root(), exec_root_before);
    assert_eq!(state.get_nonce(&sender), 0);

    #[cfg(unix)]
    {
        let _ = std::fs::remove_file(dead_sock);
        let recover_sock = temp_socket_path("recover");
        let listener =
            std::os::unix::net::UnixListener::bind(&recover_sock).expect("bind recover socket");
        std::thread::spawn(move || {
            for (idx, mut stream) in listener.incoming().take(2).flatten().enumerate() {
                if idx == 0 {
                    let hello = budlum_uel_abi::frame::read_frame(&mut stream).expect("hello");
                    let reply = budlum_uel_abi::pb::Envelope {
                        abi_version: budlum_uel_abi::ABI_VERSION,
                        request_id: hello.request_id,
                        body: Some(budlum_uel_abi::pb::envelope::Body::Hello(
                            budlum_uel_abi::pb::Hello {
                                ee: u32::from(EeId::EVM.0),
                            },
                        )),
                    };
                    budlum_uel_abi::frame::write_frame(&mut stream, &reply).expect("reply");
                    let _ = budlum_uel_abi::frame::read_frame(&mut stream);
                    drop(stream);
                } else {
                    let mut ee = CanonicalTestEe {
                        ee: EeId::EVM,
                        ns: "ee/evm/storage",
                    };
                    let _ = budlum_uel_abi::transport::serve_connection(stream, &mut ee);
                }
            }
        });
        let mut coord_recover = ExecutionCoordinator::new();
        coord_recover.register_worker(WorkerEndpoint::unix_socket(
            EeId::EVM,
            recover_sock.clone(),
            None,
        ));
        let receipts = state
            .execute_uel_block(&mut coord_recover, sample_ctx(), proposer, &[tx])
            .expect("retry 2 recovers");
        assert_eq!(receipts[0].status, UelReceiptStatus::Success);
        let _ = std::fs::remove_file(recover_sock);
    }
}

#[test]
fn coordinator_overlay_rolls_back_frame() {
    let (sender_seed, sender) = test_uel_signer(0x31);
    let evm_contract = Address::from([0xAB; 32]);
    let proposer = Address::from([0x32; 32]);
    let mut state = funded_state(&[sender, evm_contract, proposer]);
    let mut coord = ExecutionCoordinator::new();
    coord.register_worker(WorkerEndpoint::in_process(|| {
        Box::new(CanonicalTestEe {
            ee: EeId::EVM,
            ns: "ee/evm/storage",
        })
    }));
    coord.register_worker(WorkerEndpoint::in_process(|| {
        Box::new(CanonicalTestEe {
            ee: EeId::WASM,
            ns: "ee/wasm/store",
        })
    }));

    let evm_bal_before = state.get_attos_balance(&evm_contract);
    let tx1 = make_call_tx(
        sender,
        &sender_seed,
        0,
        EeId::EVM,
        vec![0x03, EeId::WASM.0, 0x00, 0x01],
    );
    let r1 = state
        .execute_uel_block(&mut coord, sample_ctx(), proposer, &[tx1])
        .expect("block 1");
    assert_eq!(r1[0].status, UelReceiptStatus::Success);
    assert_eq!(r1[0].output, vec![0u8]);
    assert_eq!(
        state
            .execution_state
            .read("ee/evm/storage", b"outer-key")
            .expect("read"),
        Some(b"outer-val".to_vec())
    );
    assert_eq!(
        state
            .execution_state
            .read("ee/wasm/store", b"reverted-key")
            .expect("read"),
        None
    );
    assert_eq!(state.get_attos_balance(&evm_contract), evm_bal_before);

    let mut tx2_input = vec![0x03, EeId::WASM.0, 0xFF, 0x00];
    tx2_input.extend_from_slice(b"wkeywval");
    let tx2 = make_call_tx(sender, &sender_seed, 1, EeId::EVM, tx2_input);
    let r2 = state
        .execute_uel_block(&mut coord, sample_ctx(), proposer, &[tx2])
        .expect("block 2");
    assert_eq!(r2[0].status, UelReceiptStatus::Revert);
    assert_eq!(
        state
            .execution_state
            .read("ee/wasm/store", b"wkey")
            .expect("read"),
        None
    );
    assert_eq!(state.get_attos_balance(&evm_contract), evm_bal_before);
}

#[test]
fn uel_reentrancy_forbidden() {
    let (sender_seed, sender) = test_uel_signer(0x41);
    let evm_contract = Address::from([0xAB; 32]);
    let wasm_contract = Address::from([0xCC; 32]);
    let proposer = Address::from([0x42; 32]);
    let mut state = funded_state(&[sender, evm_contract, wasm_contract, proposer]);
    let mut coord = ExecutionCoordinator::new();
    coord.register_worker(WorkerEndpoint::in_process(|| {
        Box::new(CanonicalTestEe {
            ee: EeId::EVM,
            ns: "ee/evm/storage",
        })
    }));
    coord.register_worker(WorkerEndpoint::in_process(|| {
        Box::new(CanonicalTestEe {
            ee: EeId::WASM,
            ns: "ee/wasm/store",
        })
    }));

    let chain_input = vec![0x03, EeId::WASM.0, 0x00, 0x03, EeId::EVM.0, 0x00, 0x00];
    let tx = make_call_tx(sender, &sender_seed, 0, EeId::EVM, chain_input);
    let receipts = state
        .execute_uel_block(&mut coord, sample_ctx(), proposer, &[tx])
        .expect("block");
    assert_eq!(receipts[0].status, UelReceiptStatus::Success);
    assert!(
        !receipts[0].output.is_empty() && receipts[0].output == vec![0u8],
        "nested EVM re-entry failed"
    );
    let mut ov = TxOverlay::new(&state, EeId::EVM, 1_000_000);
    ov.push_universal_frame(&state, EeId::WASM, false).unwrap();
    assert!(ov.push_universal_frame(&state, EeId::EVM, false).is_err());
}

#[test]
fn uel_depth_limit() {
    let sender = Address::from([0x51; 32]);
    let mut state = funded_state(&[sender]);
    let mut overlay = TxOverlay::new(&state, EeId(0), 1_000_000);
    for d in 1u8..=8u8 {
        overlay
            .push_universal_frame(&state, EeId(d), false)
            .expect("frames 1..=8 allowed");
    }
    let ninth = overlay.push_universal_frame(&state, EeId(9), false);
    assert_eq!(ninth, Err(HostError::DepthExceeded));
    overlay.rollback_root(&mut state);
}

#[test]
fn execution_root_binds_every_namespace() {
    let mut base = state::ExecutionState::new();
    let empty_root = base.execution_root();
    let mut seen = BTreeSet::new();
    seen.insert(empty_root);

    for (idx, ns) in ALL_NAMESPACES.iter().enumerate() {
        base.write(ns, &[idx as u8, 0xAA], Some(&[0x55, idx as u8]))
            .expect("canonical namespace write");
        let next_root = base.execution_root();
        assert!(
            seen.insert(next_root),
            "namespace `{ns}` write failed to change execution_root uniquely"
        );
    }
    assert_eq!(seen.len(), ALL_NAMESPACES.len() + 1);
}

#[test]
fn uel_cross_arch_roots_equal() {
    let mut exec = state::ExecutionState::new();
    let mut evm_key = [0u8; 52];
    evm_key[..20].copy_from_slice(&[0x11; 20]);
    evm_key[20..].copy_from_slice(&[0x01; 32]);
    let mut evm_val = [0u8; 32];
    evm_val[31] = 0x2a;

    exec.write("ee/evm/storage", &evm_key, Some(&evm_val))
        .expect("evm");
    exec.write("ee/wasm/store", b"bud1contract:count", Some(b"42"))
        .expect("wasm");
    exec.write("ee/svm/account", &[0x33; 32], Some(b"svm-data"))
        .expect("svm");
    exec.write(
        "ee/move/state",
        b"0x1::coin::CoinStore",
        Some(&[1, 2, 3, 4]),
    )
    .expect("move");
    exec.write("ee/budzero/storage", &[0x55; 64], Some(b"stateful"))
        .expect("budzero");
    let mut alias_key = [0x77u8; 33];
    alias_key[32] = 1;
    exec.write("uel/alias", &alias_key, Some(&[0x88; 20]))
        .expect("alias");
    exec.write("uel/assets", &[0x99; 32], Some(b"erc20:BUD"))
        .expect("assets");

    assert_eq!(
        hex::encode(exec.execution_root()),
        "5598c6ef114629591641bdfea88d90fd92e2ac010be57bfecb4d9a63d0d47cb1"
    );
}

#[test]
fn ee_feature_flag_freezes_new_deploys() {
    let (sender_seed, sender) = test_uel_signer(0x61);
    let proposer = Address::from([0x62; 32]);
    let mut state = funded_state(&[sender, proposer]);
    let mut coord = ExecutionCoordinator::new();
    coord.register_worker(WorkerEndpoint::in_process(|| {
        Box::new(CanonicalTestEe {
            ee: EeId::EVM,
            ns: "ee/evm/storage",
        })
    }));

    let deploy1 = UelTx {
        tx_hash: [0xD1; 32],
        sender,
        nonce: 0,
        ee: EeId::EVM,
        action: UelAction::Deploy {
            code: vec![0x60, 0x00, 0x60, 0x00],
            salt: [1u8; 32],
        },
        value_attos: 0,
        gas_limit_bgu: 50_000,
        max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
        max_priority_fee_per_bgu_attos: 0,
        auth: UelTxAuth::default(),
    }
    .signed(sample_ctx().chain_id, &sender_seed);
    let r1 = state
        .execute_uel_block(&mut coord, sample_ctx(), proposer, &[deploy1])
        .expect("deploy 1");
    assert_eq!(r1[0].status, UelReceiptStatus::Success);
    let deployed_addr = r1[0].contract_address.expect("contract address");

    state.execution_state.set_deploy_enabled(EeId::EVM, false);

    let deploy2 = UelTx {
        tx_hash: [0xD2; 32],
        sender,
        nonce: 1,
        ee: EeId::EVM,
        action: UelAction::Deploy {
            code: vec![0x60, 0x01],
            salt: [2u8; 32],
        },
        value_attos: 0,
        gas_limit_bgu: 50_000,
        max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
        max_priority_fee_per_bgu_attos: 0,
        auth: UelTxAuth::default(),
    }
    .signed(sample_ctx().chain_id, &sender_seed);
    let mut call_input = vec![0x00];
    call_input.extend_from_slice(b"livekept");
    let existing_call = UelTx {
        tx_hash: [0xC1; 32],
        sender,
        nonce: 2,
        ee: EeId::EVM,
        action: UelAction::Call {
            target: deployed_addr.0.to_vec(),
            input: call_input,
        },
        value_attos: 0,
        gas_limit_bgu: 50_000,
        max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
        max_priority_fee_per_bgu_attos: 0,
        auth: UelTxAuth::default(),
    }
    .signed(sample_ctx().chain_id, &sender_seed);
    let r2 = state
        .execute_uel_block(
            &mut coord,
            sample_ctx(),
            proposer,
            &[deploy2, existing_call],
        )
        .expect("frozen block still executes");
    assert_eq!(r2[0].status, UelReceiptStatus::DeployFrozen);
    assert!(r2[0].contract_address.is_none());
    assert_eq!(r2[1].status, UelReceiptStatus::Success);
}

#[test]
fn uel_alias_collision_refused() {
    let native = Address::from([0x71; 32]);
    let mut exec = state::ExecutionState::new();
    let alias_bytes = exec
        .ensure_alias_registered(&native, EeId::EVM)
        .expect("register EVM alias");
    let expected = derive_evm_alias(&native);
    assert_eq!(alias_bytes.as_slice(), &expected);
    assert!(exec.check_evm_alias_collision(&expected).is_err());
    assert!(exec.check_evm_alias_collision(&[0xFE; 20]).is_ok());
}

#[test]
fn budzero_stateful_storage_persists_across_blocks() {
    let (sender_seed, sender) = test_uel_signer(0x81);
    let proposer = Address::from([0x82; 32]);
    let mut state = funded_state(&[sender, proposer]);
    let mut coord = ExecutionCoordinator::new();

    let program = [
        Instruction {
            opcode: Opcode::Load,
            rd: 1,
            rs1: 0,
            rs2: 0,
            imm: 7,
        }
        .encode(),
        Instruction {
            opcode: Opcode::Log,
            rd: 0,
            rs1: 1,
            rs2: 0,
            imm: 0,
        }
        .encode(),
        Instruction {
            opcode: Opcode::Halt,
            rd: 0,
            rs1: 0,
            rs2: 0,
            imm: 0,
        }
        .encode(),
    ];
    let code: Vec<u8> = program.into_iter().flat_map(u64::to_le_bytes).collect();

    let deploy = UelTx {
        tx_hash: [0xB1; 32],
        sender,
        nonce: 0,
        ee: EeId::BUDZERO,
        action: UelAction::Deploy {
            code,
            salt: [0xAA; 32],
        },
        value_attos: 0,
        gas_limit_bgu: 200_000,
        max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
        max_priority_fee_per_bgu_attos: 0,
        auth: UelTxAuth::default(),
    }
    .signed(sample_ctx().chain_id, &sender_seed);
    let r1 = state
        .execute_uel_block(&mut coord, sample_ctx(), proposer, &[deploy])
        .expect("deploy budzero contract");
    assert_eq!(r1[0].status, UelReceiptStatus::Success);
    let contract_addr = r1[0].contract_address.expect("budzero contract address");

    let slot = [0x44u8; 32];
    let mut call_data = slot.to_vec();
    call_data.extend_from_slice(b"persisted-budzero-state");
    let call_tx = UelTx {
        tx_hash: [0xB2; 32],
        sender,
        nonce: 1,
        ee: EeId::BUDZERO,
        action: UelAction::Call {
            target: contract_addr.0.to_vec(),
            input: call_data,
        },
        value_attos: 0,
        gas_limit_bgu: 500_000,
        max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
        max_priority_fee_per_bgu_attos: 0,
        auth: UelTxAuth::default(),
    }
    .signed(sample_ctx().chain_id, &sender_seed);
    let r2 = state
        .execute_uel_block(&mut coord, sample_ctx(), proposer, &[call_tx])
        .expect("call budzero contract");
    assert_eq!(r2[0].status, UelReceiptStatus::Success);
    assert_eq!(r2[0].output, 7u64.to_le_bytes().to_vec());

    let mut full_key = contract_addr.0.to_vec();
    full_key.extend_from_slice(&slot);
    assert_eq!(
        state
            .execution_state
            .read("ee/budzero/storage", &full_key)
            .expect("read budfixed-commitment custody"),
        Some(b"persisted-budzero-state".to_vec())
    );
}

/// A `BudZero` call through the coordinator runs the machine and proves nothing, as a bare
/// contract call does. It proved and verified a STARK inside the block, so one cheap transaction
/// with a long loop cost every validator a proof of its whole trace.
#[test]
fn a_budzero_call_in_a_block_runs_without_a_proof() {
    let (sender_seed, sender) = test_uel_signer(0x85);
    let proposer = Address::from([0x86; 32]);
    let mut state = funded_state(&[sender, proposer]);
    let mut coord = ExecutionCoordinator::new();
    let inst = |opcode, rd, rs1, rs2, imm| {
        Instruction {
            opcode,
            rd,
            rs1,
            rs2,
            imm,
        }
        .encode()
        .to_le_bytes()
    };
    // Count down from 8,000 in two steps a turn: 16,003 of the 16,384 steps a
    // call may take.
    let code: Vec<u8> = [
        inst(Opcode::Load, 1, 0, 0, 8_000),
        inst(Opcode::Load, 2, 0, 0, 1),
        inst(Opcode::Sub, 1, 1, 2, 0),
        inst(Opcode::Jnz, 0, 1, 0, -1),
        inst(Opcode::Halt, 0, 0, 0, 0),
    ]
    .concat();
    let tx = |tag: u8, nonce, action| {
        UelTx {
            tx_hash: [tag; 32],
            sender,
            nonce,
            ee: EeId::BUDZERO,
            action,
            value_attos: 0,
            gas_limit_bgu: 1_000_000,
            max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
            max_priority_fee_per_bgu_attos: 0,
            auth: UelTxAuth::default(),
        }
        .signed(sample_ctx().chain_id, &sender_seed)
    };
    let salt = [0xAB; 32];
    let deployed = state
        .execute_uel_block(
            &mut coord,
            sample_ctx(),
            proposer,
            &[tx(
                0xB3,
                0,
                UelAction::Deploy {
                    code: code.clone(),
                    salt,
                },
            )],
        )
        .expect("deploy the counting contract");
    let target = deployed[0].contract_address.expect("a contract address");
    let bare = crate::execution::zkvm::ZkVmExecutor::execute_for_block(
        &code,
        crate::execution::zkvm::DEFAULT_CONTRACT_GAS_LIMIT,
        crate::execution::zkvm::TxContext::default(),
    )
    .expect("the bare call runs");
    assert_eq!(bare.steps, 16_003);
    let called = state
        .execute_uel_block(
            &mut coord,
            sample_ctx(),
            proposer,
            &[tx(
                0xB4,
                1,
                UelAction::Call {
                    target: target.0.to_vec(),
                    input: Vec::new(),
                },
            )],
        )
        .expect("call the counting contract");
    assert_eq!(called[0].status, UelReceiptStatus::Success);
    assert!(called[0].gas_used_bgu >= bare.gas_used);
}

/// A `BudZero` contract's storage is its owner's to write. The owner is the account that deployed
/// it, and a call from anyone else that carries a slot and a value is refused with the storage
/// untouched.
#[test]
fn a_non_owner_cannot_write_the_storage_of_a_budzero_contract() {
    let (owner_seed, owner) = test_uel_signer(0x83);
    let (stranger_seed, stranger) = test_uel_signer(0x84);
    let proposer = Address::from([0x82; 32]);
    let mut state = funded_state(&[owner, stranger, proposer]);
    let mut coord = ExecutionCoordinator::new();

    let program = [
        Instruction {
            opcode: Opcode::Load,
            rd: 1,
            rs1: 0,
            rs2: 0,
            imm: 7,
        }
        .encode(),
        Instruction {
            opcode: Opcode::Log,
            rd: 0,
            rs1: 1,
            rs2: 0,
            imm: 0,
        }
        .encode(),
        Instruction {
            opcode: Opcode::Halt,
            rd: 0,
            rs1: 0,
            rs2: 0,
            imm: 0,
        }
        .encode(),
    ];
    let code: Vec<u8> = program.into_iter().flat_map(u64::to_le_bytes).collect();
    let deploy = UelTx {
        tx_hash: [0xB5; 32],
        sender: owner,
        nonce: 0,
        ee: EeId::BUDZERO,
        action: UelAction::Deploy {
            code,
            salt: [0xAB; 32],
        },
        value_attos: 0,
        gas_limit_bgu: 200_000,
        max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
        max_priority_fee_per_bgu_attos: 0,
        auth: UelTxAuth::default(),
    }
    .signed(sample_ctx().chain_id, &owner_seed);
    let deployed = state
        .execute_uel_block(&mut coord, sample_ctx(), proposer, &[deploy])
        .expect("deploy budzero contract");
    assert_eq!(deployed[0].status, UelReceiptStatus::Success);
    let contract = deployed[0]
        .contract_address
        .expect("budzero contract address");

    let slot = [0x45u8; 32];
    let mut full_key = contract.0.to_vec();
    full_key.extend_from_slice(&slot);
    let write = |hash: u8, sender: Address, seed: &[u8; 32], nonce: u64, value: &[u8]| {
        let mut input = slot.to_vec();
        input.extend_from_slice(value);
        UelTx {
            tx_hash: [hash; 32],
            sender,
            nonce,
            ee: EeId::BUDZERO,
            action: UelAction::Call {
                target: contract.0.to_vec(),
                input,
            },
            value_attos: 0,
            gas_limit_bgu: 500_000,
            max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
            max_priority_fee_per_bgu_attos: 0,
            auth: UelTxAuth::default(),
        }
        .signed(sample_ctx().chain_id, seed)
    };

    // The stranger's write is refused and leaves the slot as it was.
    let refused = state
        .execute_uel_block(
            &mut coord,
            sample_ctx(),
            proposer,
            &[write(
                0xB6,
                stranger,
                &stranger_seed,
                0,
                b"stranger-wrote-this",
            )],
        )
        .expect("stranger block");
    assert_eq!(refused[0].status, UelReceiptStatus::Revert);
    assert_eq!(
        refused[0].output,
        b"unauthorized storage write from budzero".to_vec()
    );
    assert_eq!(
        state
            .execution_state
            .read("ee/budzero/storage", &full_key)
            .expect("read the slot"),
        None
    );

    // Control: the owner can write the same slot.
    let accepted = state
        .execute_uel_block(
            &mut coord,
            sample_ctx(),
            proposer,
            &[write(0xB7, owner, &owner_seed, 1, b"owner-wrote-this")],
        )
        .expect("owner block");
    assert_eq!(accepted[0].status, UelReceiptStatus::Success);
    assert_eq!(
        state
            .execution_state
            .read("ee/budzero/storage", &full_key)
            .expect("read the slot"),
        Some(b"owner-wrote-this".to_vec())
    );
}

#[test]
fn host_bridge_refuses_cross_ee_namespace_write_and_static_write() {
    let actor = Address::from([0x11; 32]);
    let mut state = funded_state(&[actor]);
    let cache = BlockReadCache::new();
    let mut supervisor = WorkerSupervisor::new();
    let mut overlay = TxOverlay::new(&state, EeId::EVM, 100_000);
    let ctx = sample_ctx();

    let mut bridge = HostBridge {
        supervisor: &mut supervisor,
        state: &mut state,
        cache: &cache,
        overlay: &mut overlay,
        ctx: &ctx,
        tx_hash: [0x55; 32],
        root_actor: actor,
        frame_actor: EeIdentity {
            ee: EeId::EVM,
            id: vec![0xAA; 20],
        },
        frame_caller: EeIdentity {
            ee: EeId::EVM,
            id: vec![0x11; 20],
        },
        transport_failure: None,
        read_refused: std::cell::Cell::new(false),
    };

    let wasm_ns = Namespace::new("ee/wasm/store").unwrap();
    let assets_ns = Namespace::new("uel/assets").unwrap();
    let evm_ns = Namespace::new("ee/evm/storage").unwrap();

    assert!(bridge.write(&wasm_ns, b"k", Some(b"v")).is_err());
    assert!(bridge.write(&assets_ns, b"k", Some(b"v")).is_err());
    bridge.write(&evm_ns, b"k", Some(b"v")).unwrap();

    bridge
        .overlay
        .push_universal_frame(bridge.state, EeId::WASM, true)
        .unwrap();
    bridge.frame_actor = EeIdentity {
        ee: EeId::WASM,
        id: b"wasm-target".to_vec(),
    };
    assert!(
        bridge.write(&wasm_ns, b"k2", Some(b"v")).is_err(),
        "static frame must reject state write"
    );
}

#[test]
fn expansion_ee_all_twelve_environments_execute_on_devnet() {
    let (sender_seed, sender) = test_uel_signer(0x77);
    let proposer = Address::from([0x78; 32]);
    let mut state = funded_state(&[sender, proposer]);
    let mut coord = ExecutionCoordinator::new();
    let testnet_ctx = BlockContext {
        height: 55,
        timestamp_ms: 1_700_000_055_000,
        chain_id: crate::core::chain_config::Network::Testnet
            .chain_id()
            .value(),
    };
    let mut testnet_state = state.clone();
    let testnet_before = testnet_state.execution_state.execution_root();
    let refused = testnet_state
        .execute_uel_block(
            &mut coord,
            testnet_ctx,
            proposer,
            &[UelTx {
                tx_hash: [0xBF; 32],
                sender,
                nonce: 0,
                ee: EeId::MOVE_SUI,
                action: UelAction::Deploy {
                    code: b"expansion-contract-0x05".to_vec(),
                    salt: [0u8; 32],
                },
                value_attos: 0,
                gas_limit_bgu: 200_000,
                max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
                max_priority_fee_per_bgu_attos: 100,
                auth: UelTxAuth::default(),
            }
            .signed(testnet_ctx.chain_id, &sender_seed)],
        )
        .expect("testnet refusal receipt");
    assert_eq!(refused[0].status, UelReceiptStatus::Revert);
    assert_eq!(
        testnet_state.execution_state.execution_root(),
        testnet_before
    );

    let ctx = BlockContext {
        height: 55,
        timestamp_ms: 1_700_000_055_000,
        chain_id: crate::core::chain_config::Network::Devnet
            .chain_id()
            .value(),
    };

    let expansion_envs = [
        (EeId::MOVE_SUI, state::NS_SUI_OBJECT),
        (EeId::CAIRO, state::NS_CAIRO_STATE),
        (EeId::NEAR_WASM, state::NS_NEAR_STATE),
        (EeId::POLKAVM, state::NS_POLKAVM_STATE),
        (EeId::TVM, state::NS_TVM_STATE),
        (EeId::UTXO, state::NS_UTXO_STATE),
        (EeId::PLUTUS, state::NS_PLUTUS_STATE),
        (EeId::RV32, state::NS_RV32_STATE),
    ];

    let mut nonce = 0u64;
    for (idx, (ee, ns)) in expansion_envs.iter().enumerate() {
        let idx_byte = u8::try_from(idx).unwrap_or(0);
        let mut code = format!("expansion-contract-0x{:02x}", ee.0).into_bytes();
        code.resize(5_000, 0);
        let code_bytes = code.len() as u64;
        let dep = state
            .execute_uel_block(
                &mut coord,
                ctx,
                proposer,
                &[UelTx {
                    tx_hash: [0xC0u8.saturating_add(idx_byte); 32],
                    sender,
                    nonce,
                    ee: *ee,
                    action: UelAction::Deploy {
                        code,
                        salt: [idx_byte; 32],
                    },
                    value_attos: 0,
                    gas_limit_bgu: 200_000,
                    max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
                    max_priority_fee_per_bgu_attos: 100,
                    auth: UelTxAuth::default(),
                }
                .signed(ctx.chain_id, &sender_seed)],
            )
            .expect("expansion deploy");
        nonce += 1;
        assert_eq!(dep[0].status, UelReceiptStatus::Success);
        let target = dep[0].output.clone();

        // Nothing in these environments spends BUD: value sent to one would be
        // locked, so it is refused and only the fee leaves the sender.
        let before = state.spendable_attos(&sender);
        let paid = state
            .execute_uel_block(
                &mut coord,
                ctx,
                proposer,
                &[UelTx {
                    tx_hash: [0xE0u8.saturating_add(idx_byte); 32],
                    sender,
                    nonce,
                    ee: *ee,
                    action: UelAction::Call {
                        target: target.clone(),
                        input: b"paid".to_vec(),
                    },
                    value_attos: 1_000,
                    gas_limit_bgu: 200_000,
                    max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
                    max_priority_fee_per_bgu_attos: 100,
                    auth: UelTxAuth::default(),
                }
                .signed(ctx.chain_id, &sender_seed)],
            )
            .expect("expansion call with value");
        nonce += 1;
        assert_eq!(paid[0].status, UelReceiptStatus::Revert);
        assert_eq!(
            before - state.spendable_attos(&sender),
            paid[0].fee.burned_attos
                + paid[0].fee.security_pool_attos
                + paid[0].fee.proposer_tip_attos
        );

        let call = state
            .execute_uel_block(
                &mut coord,
                ctx,
                proposer,
                &[UelTx {
                    tx_hash: [0xD0u8.saturating_add(idx_byte); 32],
                    sender,
                    nonce,
                    ee: *ee,
                    action: UelAction::Call {
                        target: target.clone(),
                        input: b"invoke".to_vec(),
                    },
                    value_attos: 0,
                    gas_limit_bgu: 200_000,
                    max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
                    max_priority_fee_per_bgu_attos: 100,
                    auth: UelTxAuth::default(),
                }
                .signed(ctx.chain_id, &sender_seed)],
            )
            .expect("expansion call");
        nonce += 1;
        assert_eq!(call[0].status, UelReceiptStatus::Success);
        // Base price, input, and the whole program with its key.
        let price = 5_000 + 16 * 6 + 6 + target.len() as u64 + code_bytes;
        assert_eq!(call[0].gas_used_bgu, price);

        // One BGU less does not run it.
        let short = state
            .execute_uel_block(
                &mut coord,
                ctx,
                proposer,
                &[UelTx {
                    tx_hash: [0xF0u8.saturating_add(idx_byte); 32],
                    sender,
                    nonce,
                    ee: *ee,
                    action: UelAction::Call {
                        target: target.clone(),
                        input: b"invoke".to_vec(),
                    },
                    value_attos: 0,
                    gas_limit_bgu: price - 1,
                    max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
                    max_priority_fee_per_bgu_attos: 100,
                    auth: UelTxAuth::default(),
                }
                .signed(ctx.chain_id, &sender_seed)],
            )
            .expect("expansion call without the gas to load its program");
        nonce += 1;
        assert_eq!(short[0].status, UelReceiptStatus::OutOfGas);

        let mut proof_key = Vec::with_capacity(5 + target.len() + 5);
        proof_key.extend_from_slice(b"data:");
        proof_key.extend_from_slice(&target);
        proof_key.extend_from_slice(b":last");
        let proof = state
            .execution_state
            .build_execution_proof(ns, &proof_key)
            .expect("expansion proof");
        assert!(state::uel_proof_matches_root(
            &proof,
            &state.execution_state.execution_root()
        ));
    }
}

#[test]
fn unsigned_or_forged_uel_tx_is_refused_without_state_change() {
    let (alice_seed, alice) = test_uel_signer(0xA1);
    let (bob_seed, _bob) = test_uel_signer(0xB2);
    let proposer = Address::from([0xC3; 32]);
    let mut state = funded_state(&[alice, proposer]);
    let mut coord = ExecutionCoordinator::new();
    coord.register_worker(WorkerEndpoint::in_process(|| {
        Box::new(CanonicalTestEe {
            ee: EeId::EVM,
            ns: "ee/evm/storage",
        })
    }));

    let state_root_before = state.calculate_state_root();
    let exec_root_before = state.execution_state.execution_root();
    let bal_before = state.get_attos_balance(&alice);

    // 1. Unsigned UelTx (default empty auth) must fail.
    let unsigned = UelTx {
        tx_hash: [0xE1; 32],
        sender: alice,
        nonce: 0,
        ee: EeId::EVM,
        action: UelAction::Call {
            target: vec![0xAB; 32],
            input: vec![0x00, 1, 2, 3, 4],
        },
        value_attos: 0,
        gas_limit_bgu: 50_000,
        max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
        max_priority_fee_per_bgu_attos: 0,
        auth: UelTxAuth::default(),
    };
    assert!(state
        .execute_uel_block(
            &mut coord,
            sample_ctx(),
            proposer,
            std::slice::from_ref(&unsigned),
        )
        .is_err());

    // 2. Signed by Bob while claiming Alice as sender must fail.
    let wrong_signer = unsigned.clone().signed(sample_ctx().chain_id, &bob_seed);
    assert!(state
        .execute_uel_block(&mut coord, sample_ctx(), proposer, &[wrong_signer])
        .is_err());

    // 3. Signed for a different chain_id must fail.
    let wrong_chain = unsigned
        .clone()
        .signed(sample_ctx().chain_id + 1, &alice_seed);
    assert!(state
        .execute_uel_block(&mut coord, sample_ctx(), proposer, &[wrong_chain])
        .is_err());

    // 4. Tampering with payload after signing must fail.
    let mut tampered = unsigned.clone().signed(sample_ctx().chain_id, &alice_seed);
    tampered.value_attos = 1;
    assert!(state
        .execute_uel_block(&mut coord, sample_ctx(), proposer, &[tampered])
        .is_err());

    // Zero state mutation across all four rejected transactions.
    assert_eq!(state.calculate_state_root(), state_root_before);
    assert_eq!(state.execution_state.execution_root(), exec_root_before);
    assert_eq!(state.get_attos_balance(&alice), bal_before);
    assert_eq!(state.get_nonce(&alice), 0);

    // Control: properly signed by Alice for sample_ctx().chain_id succeeds.
    let valid = unsigned.signed(sample_ctx().chain_id, &alice_seed);
    let receipts = state
        .execute_uel_block(&mut coord, sample_ctx(), proposer, &[valid])
        .expect("valid ML-DSA-87 signed UelTx must succeed");
    assert_eq!(receipts[0].status, UelReceiptStatus::Success);
    assert_eq!(state.get_nonce(&alice), 1);
}

#[test]
fn universal_call_rolls_back_overbudget_child_and_never_leaks_alias_on_static_or_revert() {
    let (alice_seed, alice) = test_uel_signer(0x91);
    let proposer = Address::from([0x92; 32]);
    let mut state = funded_state(&[alice, proposer]);
    let mut coord = ExecutionCoordinator::new();
    coord.register_worker(WorkerEndpoint::in_process(|| {
        Box::new(CanonicalTestEe {
            ee: EeId::EVM,
            ns: "ee/evm/storage",
        })
    }));
    coord.register_worker(WorkerEndpoint::in_process(|| {
        Box::new(CanonicalTestEe {
            ee: EeId::WASM,
            ns: "ee/wasm/store",
        })
    }));
    let wasm_alias_key = super::alias::alias_storage_key(&alice, EeId::WASM);

    // 1. Static cross-EE universal_call succeeds read-only without persisting Alice's WASM alias.
    let static_tx = make_call_tx(
        alice,
        &alice_seed,
        0,
        EeId::EVM,
        vec![0x05, EeId::WASM.0, 1, 0x06],
    );
    let r1 = state
        .execute_uel_block(&mut coord, sample_ctx(), proposer, &[static_tx])
        .unwrap();
    assert_eq!(r1[0].status, UelReceiptStatus::Success);
    assert_eq!(r1[0].output, vec![1]);
    assert!(
        state
            .execution_state
            .read(super::ALIAS_NAMESPACE, &wasm_alias_key)
            .unwrap()
            .is_none(),
        "static cross-EE universal_call must not persist a new target-EE alias"
    );

    // 2. Reverted cross-EE universal_call must roll back the newly inserted target-EE alias.
    let revert_tx = make_call_tx(
        alice,
        &alice_seed,
        1,
        EeId::EVM,
        vec![0x05, EeId::WASM.0, 0, 0x01],
    );
    let r2 = state
        .execute_uel_block(&mut coord, sample_ctx(), proposer, &[revert_tx])
        .unwrap();
    assert_eq!(r2[0].status, UelReceiptStatus::Success);
    assert_eq!(r2[0].output, vec![0]);
    assert!(
        state
            .execution_state
            .read(super::ALIAS_NAMESPACE, &wasm_alias_key)
            .unwrap()
            .is_none(),
        "reverted cross-EE universal_call must roll back Alice's WASM alias"
    );

    // 3. Over-budget child claiming OutcomeStatus::Success must roll back both state and alias.
    let overgas_tx = make_call_tx(
        alice,
        &alice_seed,
        2,
        EeId::EVM,
        vec![0x05, EeId::WASM.0, 0, 0x04],
    );
    let r3 = state
        .execute_uel_block(&mut coord, sample_ctx(), proposer, &[overgas_tx])
        .unwrap();
    assert_eq!(r3[0].status, UelReceiptStatus::Success);
    assert_eq!(
        r3[0].output,
        vec![0],
        "child reporting gas_used > budget must fail"
    );
    assert!(
        state
            .execution_state
            .read("ee/wasm/store", b"overgas-key")
            .unwrap()
            .is_none(),
        "over-budget child write must never commit"
    );
    assert!(
        state
            .execution_state
            .read(super::ALIAS_NAMESPACE, &wasm_alias_key)
            .unwrap()
            .is_none(),
        "over-budget child must also roll back newly inserted alias"
    );
}

/// Deploys a `BudZero` program that logs a constant, owned by `[1; 32]`, and
/// calls it as `caller` with `value` and a storage write.
fn budzero_write_as(caller: EeIdentity, value: u128) -> (EeOutcome, bool) {
    let code: Vec<u8> = [
        (Opcode::Load, 1, 0, 7),
        (Opcode::Log, 0, 1, 0),
        (Opcode::Halt, 0, 0, 0),
    ]
    .into_iter()
    .flat_map(|(opcode, rd, rs1, imm)| {
        Instruction {
            opcode,
            rd,
            rs1,
            rs2: 0,
            imm,
        }
        .encode()
        .to_le_bytes()
    })
    .collect();
    let mut call = EeCall {
        kind: EeCallKind::Deploy,
        caller: EeIdentity::new(EeId::BUDZERO, vec![1; 32]).unwrap(),
        target: EeIdentity::new(EeId::BUDZERO, vec![2; 32]).unwrap(),
        value: BudAmount(0),
        input: code,
        gas_limit: 200_000,
        depth: 0,
        tx_hash: [3; 32],
    };
    let mut host = budlum_uel_abi::mock::MemoryHost::new(1_000_000);
    let mut ee = StatefulBudZeroEe::new();
    let deployed = ee.execute(&sample_ctx(), &call, &mut host).unwrap();
    assert_eq!(deployed.status, OutcomeStatus::Success);
    call.kind = EeCallKind::Call;
    call.caller = caller;
    call.value = BudAmount(value);
    call.input = [[4u8; 32].as_slice(), b"written"].concat();
    let out = ee.execute(&sample_ctx(), &call, &mut host).unwrap();
    let written = host.state.keys().any(|(ns, _)| ns == NS_BUDZERO_STORAGE);
    (out, written)
}

/// The owner was compared by the bytes of its id alone, so an identity of
/// another environment with the same bytes was the owner. Neither may a
/// contract be sent BUD it can never spend.
#[test]
fn the_owner_of_a_budzero_contract_is_a_budzero_account() {
    let id = |ee, bytes: &[u8]| EeIdentity::new(ee, bytes.to_vec()).unwrap();
    let owner = id(EeId::BUDZERO, &[1; 32]);
    let (out, written) = budzero_write_as(owner.clone(), 0);
    assert_eq!((out.status, written), (OutcomeStatus::Success, true));
    for stranger in [
        id(EeId::SVM, &[1; 32]),
        id(EeId::MOVE, &[2; 32]),
        id(EeId::BUDZERO, &[5; 32]),
    ] {
        let (out, written) = budzero_write_as(stranger, 0);
        assert_eq!((out.status, written), (OutcomeStatus::Revert, false));
    }
    let (out, written) = budzero_write_as(owner.clone(), 1);
    assert_eq!((out.status, written), (OutcomeStatus::Revert, false));

    // What a program reads as its sender.
    assert_eq!(budzero_sender(&owner), [1; 32]);
    let evm = budzero_sender(&id(EeId::EVM, &[1; 20]));
    assert_ne!(evm.get(..20), Some([1u8; 20].as_slice()));
    assert_ne!(evm, budzero_sender(&id(EeId::POLKAVM, &[1; 20])));
}
