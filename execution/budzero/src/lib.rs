//! Out-of-process BudZero UEL worker library (`budlum-ee-budzero`).

#![forbid(unsafe_code)]

use bud_isa::{Instruction, MainnetActivation, Opcode};
use bud_vm::Vm;
use budlum_uel_abi::{
    BlockContext, BudAmount, CodeInfo, EeCall, EeCallKind, EeFault, EeId, EeIdentity, EeLog,
    EeOutcome, EeQuery, EeRefusal, ExecutionEnvironment, HostApi, HostError, HostRead, Namespace,
    OutcomeStatus, RefusalCode, UniversalCall,
};
use sha2::{Digest as _, Sha256};

/// Canonical BudZero program namespace.
pub const NS_BUDZERO_PROGRAM: &str = "ee/budzero/program";
/// Canonical BudZero contract storage namespace.
pub const NS_BUDZERO_STORAGE: &str = "ee/budzero/storage";
/// BudZero UEL Universal Call syscall number (`0x40`).
pub const SYSCALL_UNIVERSAL_CALL: i32 = 0x40;

const MAX_CODE_BYTES: usize = 1024 * 1024;
const WORKER_VM_MEMORY_BYTES: usize = 8192;
const MAX_SLOTS_PER_CALL: usize = 256;
const OWNER_KEY_PREFIX: &[u8] = b"owner:";

fn validate_target_id(id: &[u8]) -> Result<(), &'static str> {
    if id.is_empty() {
        return Err("empty BudZero target id");
    }
    if id.starts_with(OWNER_KEY_PREFIX) {
        return Err("reserved BudZero owner key prefix");
    }
    Ok(())
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

fn decode_gated(code: &[u8]) -> Result<Vec<u64>, EeRefusal> {
    if code.is_empty() {
        return Err(EeRefusal {
            code: RefusalCode::InvalidCode,
            message: "empty BudZero bytecode".into(),
        });
    }
    if code.len() > MAX_CODE_BYTES {
        return Err(EeRefusal {
            code: RefusalCode::TooLarge,
            message: "BudZero bytecode exceeds 1 MiB".into(),
        });
    }
    if !code.len().is_multiple_of(8) {
        return Err(EeRefusal {
            code: RefusalCode::InvalidCode,
            message: "BudZero bytecode must be 8-byte aligned".into(),
        });
    }
    let mut words = Vec::with_capacity(code.len() / 8);
    for chunk in code.chunks_exact(8) {
        let arr: [u8; 8] = chunk.try_into().map_err(|_| EeRefusal {
            code: RefusalCode::InvalidCode,
            message: "invalid word slice".into(),
        })?;
        let raw = u64::from_le_bytes(arr);
        Instruction::decode_for_mainnet(raw, MainnetActivation::default()).map_err(|e| {
            EeRefusal {
                code: RefusalCode::InvalidCode,
                message: e.to_string(),
            }
        })?;
        words.push(raw);
    }
    Ok(words)
}

fn take_u32(cur: &mut &[u8]) -> Result<u32, String> {
    let Some((h, t)) = cur.split_at_checked(4) else {
        return Err("truncated u32".into());
    };
    let arr: [u8; 4] = h.try_into().map_err(|_| "bad u32".to_string())?;
    *cur = t;
    Ok(u32::from_le_bytes(arr))
}

fn take_u64(cur: &mut &[u8]) -> Result<u64, String> {
    let Some((h, t)) = cur.split_at_checked(8) else {
        return Err("truncated u64".into());
    };
    let arr: [u8; 8] = h.try_into().map_err(|_| "bad u64".to_string())?;
    *cur = t;
    Ok(u64::from_le_bytes(arr))
}

type ParsedCallPayload = (Vec<u64>, Vec<(u64, u64)>);

fn parse_call_payload(mut cur: &[u8]) -> Result<ParsedCallPayload, String> {
    if cur.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let decl_count = take_u32(&mut cur)? as usize;
    if decl_count > MAX_SLOTS_PER_CALL {
        return Err("declared slot limit exceeded".into());
    }
    let mut declared = Vec::with_capacity(decl_count);
    let mut seen_decl = std::collections::BTreeSet::new();
    for _ in 0..decl_count {
        let s = take_u64(&mut cur)?;
        if !seen_decl.insert(s) {
            return Err("duplicate declared slot in call payload".into());
        }
        declared.push(s);
    }
    let input_count = take_u32(&mut cur)? as usize;
    if input_count > MAX_SLOTS_PER_CALL {
        return Err("input slot limit exceeded".into());
    }
    let mut pairs = Vec::with_capacity(input_count);
    let mut seen_input = std::collections::BTreeSet::new();
    for _ in 0..input_count {
        let s = take_u64(&mut cur)?;
        let v = take_u64(&mut cur)?;
        if !seen_input.insert(s) {
            return Err("duplicate input slot in call payload".into());
        }
        pairs.push((s, v));
    }
    if !cur.is_empty() {
        return Err("trailing bytes in call payload".into());
    }
    Ok((declared, pairs))
}

fn slot_key(contract: &[u8], slot: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(contract.len() + 8);
    key.extend_from_slice(contract);
    key.extend_from_slice(&slot.to_le_bytes());
    key
}

fn encode_owner_record(caller: &EeIdentity) -> Vec<u8> {
    let mut rec = Vec::with_capacity(1 + caller.id.len());
    rec.push(caller.ee.0);
    rec.extend_from_slice(&caller.id);
    rec
}

fn set_caller_identity(vm: &mut Vm, caller: &EeIdentity) {
    let buf: [u8; 32] = match (caller.ee, <[u8; 32]>::try_from(caller.id.as_slice())) {
        (EeId::BUDZERO, Ok(exact)) => exact,
        _ => {
            let mut h = Sha256::new();
            let tag = b"bud-ee-budzero-caller-v1";
            h.update((tag.len() as u64).to_le_bytes());
            h.update(tag);
            h.update(1u64.to_le_bytes());
            h.update([caller.ee.0]);
            h.update((caller.id.len() as u64).to_le_bytes());
            h.update(&caller.id);
            h.finalize().into()
        }
    };
    vm.context.set_sender_bytes(&buf);
}

#[cfg(test)]
fn set_caller_256(vm: &mut Vm, caller_id: &[u8]) {
    set_caller_identity(
        vm,
        &EeIdentity {
            ee: EeId::BUDZERO,
            id: caller_id.to_vec(),
        },
    );
}

fn read_packed_bytes(
    storage: &std::collections::HashMap<u64, u64>,
    base: u64,
    len: usize,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let words = len.div_ceil(8);
    for idx in 0..words {
        let w = storage
            .get(&(base.saturating_add(idx as u64)))
            .copied()
            .unwrap_or(0);
        out.extend_from_slice(&w.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn program_has_universal_syscall(program: &[u64]) -> bool {
    program.iter().any(|&raw| {
        Instruction::decode_for_mainnet(raw, MainnetActivation::default())
            .is_ok_and(|inst| inst.opcode == Opcode::Syscall && inst.imm == SYSCALL_UNIVERSAL_CALL)
    })
}

/// Execution-only BudZero worker engine (`panic = "unwind"`).
#[derive(Debug, Default, Clone, Copy)]
pub struct BudZeroWorker;

impl ExecutionEnvironment for BudZeroWorker {
    fn id(&self) -> EeId {
        EeId::BUDZERO
    }

    fn validate_deploy(&self, code: &[u8]) -> Result<CodeInfo, EeRefusal> {
        let _ = decode_gated(code)?;
        Ok(CodeInfo {
            code_hash: sha256_bytes(code),
            abi_tag: "budzero-v1".into(),
        })
    }

    fn execute(
        &mut self,
        ctx: &BlockContext,
        call: &EeCall,
        host: &mut dyn HostApi,
    ) -> Result<EeOutcome, EeFault> {
        let Ok(prog_ns) = Namespace::new(NS_BUDZERO_PROGRAM) else {
            return Ok(EeOutcome {
                status: OutcomeStatus::Revert,
                output: Vec::new(),
                gas_used: 0,
            });
        };
        let Ok(store_ns) = Namespace::new(NS_BUDZERO_STORAGE) else {
            return Ok(EeOutcome {
                status: OutcomeStatus::Revert,
                output: Vec::new(),
                gas_used: 0,
            });
        };
        if call.caller.id.is_empty()
            || call.target.id.is_empty()
            || call.target.id.starts_with(b"owner:")
        {
            return Ok(EeOutcome {
                status: OutcomeStatus::Revert,
                output: b"invalid BudZero caller or reserved target prefix".to_vec(),
                gas_used: 0,
            });
        }

        if call.target.ee != EeId::BUDZERO {
            return Ok(EeOutcome {
                status: OutcomeStatus::Revert,
                output: b"target EE must be BUDZERO".to_vec(),
                gas_used: 0,
            });
        }
        if let Err(msg) = validate_target_id(&call.target.id) {
            return Ok(EeOutcome {
                status: OutcomeStatus::Revert,
                output: msg.as_bytes().to_vec(),
                gas_used: 0,
            });
        }

        match call.kind {
            EeCallKind::Deploy => {
                if decode_gated(&call.input).is_err() {
                    return Ok(EeOutcome {
                        status: OutcomeStatus::InvalidCode,
                        output: Vec::new(),
                        gas_used: call.gas_limit,
                    });
                }
                // Published code is permanent state every validator keeps:
                // the deploy pays the shared per-byte publication rate.
                let deploy_gas = 5_000u64.saturating_add(
                    u64::try_from(call.input.len())
                        .unwrap_or(u64::MAX)
                        .saturating_mul(25),
                );
                if deploy_gas > call.gas_limit || host.charge(deploy_gas).is_err() {
                    return Ok(EeOutcome {
                        status: OutcomeStatus::OutOfGas,
                        output: Vec::new(),
                        gas_used: call.gas_limit,
                    });
                }
                match host.read(&prog_ns, &call.target.id) {
                    Ok(Some(_)) => {
                        return Ok(EeOutcome {
                            status: OutcomeStatus::Revert,
                            output: b"program already deployed".to_vec(),
                            gas_used: deploy_gas,
                        });
                    }
                    Ok(None) => {}
                    Err(HostError::OutOfGas) => {
                        return Ok(EeOutcome {
                            status: OutcomeStatus::OutOfGas,
                            output: Vec::new(),
                            gas_used: call.gas_limit,
                        });
                    }
                    Err(_) => {
                        return Ok(EeOutcome {
                            status: OutcomeStatus::Revert,
                            output: b"program existence check failed".to_vec(),
                            gas_used: deploy_gas,
                        });
                    }
                }
                let Ok(cp) = host.checkpoint_begin() else {
                    return Ok(EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: Vec::new(),
                        gas_used: call.gas_limit,
                    });
                };
                let owner_record = encode_owner_record(&call.caller);
                if host
                    .write(&prog_ns, &call.target.id, Some(&call.input))
                    .is_err()
                    || host
                        .write(
                            &prog_ns,
                            &[b"owner:", call.target.id.as_slice()].concat(),
                            Some(&owner_record),
                        )
                        .is_err()
                    || host.checkpoint_commit(cp).is_err()
                {
                    host.checkpoint_rollback(cp).map_err(|_| EeFault {
                        ee: EeId::BUDZERO,
                        panic_digest: budlum_uel_abi::panic_digest(
                            EeId::BUDZERO,
                            "checkpoint rollback failed",
                        ),
                    })?;
                    return Ok(EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: Vec::new(),
                        gas_used: call.gas_limit,
                    });
                }
                Ok(EeOutcome {
                    status: OutcomeStatus::Success,
                    output: call.target.id.clone(),
                    gas_used: deploy_gas,
                })
            }
            EeCallKind::Call => {
                let code_bytes = match host.read(&prog_ns, &call.target.id) {
                    Ok(Some(bytes)) => bytes,
                    Ok(None) => {
                        return Ok(EeOutcome {
                            status: OutcomeStatus::Revert,
                            output: b"program not found".to_vec(),
                            gas_used: 0,
                        });
                    }
                    Err(HostError::OutOfGas) => {
                        return Ok(EeOutcome {
                            status: OutcomeStatus::OutOfGas,
                            output: Vec::new(),
                            gas_used: call.gas_limit,
                        });
                    }
                    Err(_) => {
                        return Ok(EeOutcome {
                            status: OutcomeStatus::Revert,
                            output: b"program read failed".to_vec(),
                            gas_used: 0,
                        });
                    }
                };
                let Ok(program) = decode_gated(&code_bytes) else {
                    return Ok(EeOutcome {
                        status: OutcomeStatus::InvalidCode,
                        output: Vec::new(),
                        gas_used: call.gas_limit,
                    });
                };
                let Ok((declared, pairs)) = parse_call_payload(&call.input) else {
                    return Ok(EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: b"malformed call payload".to_vec(),
                        gas_used: 0,
                    });
                };

                // Gas is not a bound on the trace: a one-gas loop records one row
                // per step. The chain's own cap keeps a call at 2^14 rows.
                let mut vm = Vm::with_mainnet_mode(WORKER_VM_MEMORY_BYTES, call.gas_limit, true)
                    .with_step_limit(bud_vm::MAX_CONTRACT_TRACE_STEPS);
                set_caller_identity(&mut vm, &call.caller);
                vm.context.block_height = ctx.height;

                // Every storage slot the bytecode reads or writes must be covered
                // so a caller cannot hide committed state behind an omitted
                // `declared` entry and force a zero read.
                for raw in &program {
                    let Ok(inst) =
                        Instruction::decode_for_mainnet(*raw, MainnetActivation::default())
                    else {
                        return Ok(EeOutcome {
                            status: OutcomeStatus::InvalidCode,
                            output: Vec::new(),
                            gas_used: call.gas_limit,
                        });
                    };
                    if matches!(inst.opcode, Opcode::SRead | Opcode::SWrite) {
                        if inst.imm == -1 {
                            return Ok(EeOutcome {
                                status: OutcomeStatus::InvalidCode,
                                output: b"dynamic BudZero storage slot operand".to_vec(),
                                gas_used: call.gas_limit,
                            });
                        }
                        let slot = bud_vm::constant_storage_slot(inst.imm);
                        let covered = if inst.opcode == Opcode::SWrite {
                            declared.contains(&slot)
                        } else {
                            declared.contains(&slot) || pairs.iter().any(|(s, _)| *s == slot)
                        };
                        if !covered {
                            return Ok(EeOutcome {
                                status: OutcomeStatus::Revert,
                                output: format!("BudZero storage slot {slot} not declared")
                                    .into_bytes(),
                                gas_used: 0,
                            });
                        }
                    }
                }

                for &slot in &declared {
                    if slot >= bud_vm::GOLDILOCKS_P {
                        return Ok(EeOutcome {
                            status: OutcomeStatus::Revert,
                            output: b"non-canonical storage slot in declared list".to_vec(),
                            gas_used: 0,
                        });
                    }
                    let key = slot_key(&call.target.id, slot);
                    match host.read(&store_ns, &key) {
                        Ok(Some(raw)) => {
                            let Ok(arr) = <[u8; 8]>::try_from(raw.as_slice()) else {
                                return Ok(EeOutcome {
                                    status: OutcomeStatus::Revert,
                                    output: b"corrupt committed storage word".to_vec(),
                                    gas_used: 0,
                                });
                            };
                            let word = u64::from_le_bytes(arr);
                            if word >= bud_vm::GOLDILOCKS_P {
                                return Ok(EeOutcome {
                                    status: OutcomeStatus::Revert,
                                    output: b"non-canonical committed storage word".to_vec(),
                                    gas_used: 0,
                                });
                            }
                            vm.storage.insert(slot, word);
                        }
                        Ok(None) => {}
                        Err(HostError::OutOfGas) => {
                            return Ok(EeOutcome {
                                status: OutcomeStatus::OutOfGas,
                                output: Vec::new(),
                                gas_used: call.gas_limit,
                            });
                        }
                        Err(_) => {
                            return Ok(EeOutcome {
                                status: OutcomeStatus::Revert,
                                output: b"committed storage read failed".to_vec(),
                                gas_used: 0,
                            });
                        }
                    }
                }
                for (slot, val) in pairs {
                    if slot >= bud_vm::GOLDILOCKS_P || val >= bud_vm::GOLDILOCKS_P {
                        return Ok(EeOutcome {
                            status: OutcomeStatus::Revert,
                            output: b"non-canonical field element in call input".to_vec(),
                            gas_used: 0,
                        });
                    }
                    let key = slot_key(&call.target.id, slot);
                    let has_committed = match host.read(&store_ns, &key) {
                        Ok(Some(_)) => true,
                        Ok(None) => false,
                        Err(HostError::OutOfGas) => {
                            return Ok(EeOutcome {
                                status: OutcomeStatus::OutOfGas,
                                output: Vec::new(),
                                gas_used: call.gas_limit,
                            });
                        }
                        Err(_) => {
                            return Ok(EeOutcome {
                                status: OutcomeStatus::Revert,
                                output: b"committed storage read failed".to_vec(),
                                gas_used: 0,
                            });
                        }
                    };
                    if declared.contains(&slot) || has_committed {
                        return Ok(EeOutcome {
                            status: OutcomeStatus::Revert,
                            output: b"call input slot collides with declared storage".to_vec(),
                            gas_used: 0,
                        });
                    }
                    vm.storage.insert(slot, val);
                }

                let Ok(call_cp) = host.checkpoint_begin() else {
                    return Ok(EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: Vec::new(),
                        gas_used: call.gas_limit,
                    });
                };

                let mut ucall_gas = 0u64;
                if program_has_universal_syscall(&program) {
                    let expected_owner = encode_owner_record(&call.caller);
                    let is_owner_or_self = if call.caller == call.target {
                        true
                    } else {
                        match host.read(&prog_ns, &[b"owner:", call.target.id.as_slice()].concat())
                        {
                            Ok(Some(owner)) => owner.as_slice() == expected_owner.as_slice(),
                            Ok(None) => false,
                            Err(HostError::OutOfGas) => {
                                let _ = host.checkpoint_rollback(call_cp);
                                return Ok(EeOutcome {
                                    status: OutcomeStatus::OutOfGas,
                                    output: Vec::new(),
                                    gas_used: call.gas_limit,
                                });
                            }
                            Err(_) => {
                                let _ = host.checkpoint_rollback(call_cp);
                                return Ok(EeOutcome {
                                    status: OutcomeStatus::Revert,
                                    output: b"owner read failed".to_vec(),
                                    gas_used: 0,
                                });
                            }
                        }
                    };
                    if !is_owner_or_self {
                        let _ = host.checkpoint_rollback(call_cp);
                        return Ok(EeOutcome {
                            status: OutcomeStatus::Revert,
                            output: b"unauthorized budzero universal syscall".to_vec(),
                            gas_used: 0,
                        });
                    }
                    let meta = vm.storage.get(&0x4000).copied().unwrap_or(0);
                    if (meta >> 9) != 0 {
                        let _ = host.checkpoint_rollback(call_cp);
                        return Ok(EeOutcome {
                            status: OutcomeStatus::Revert,
                            output: b"non-zero reserved bits in budzero universal call meta"
                                .to_vec(),
                            gas_used: 0,
                        });
                    }
                    let to_ee = EeId((meta & 0xff) as u8);
                    let is_static = ((meta >> 8) & 1) != 0;
                    let req_gas = vm.storage.get(&0x4001).copied().unwrap_or(call.gas_limit);
                    let val_lo = u128::from(vm.storage.get(&0x4002).copied().unwrap_or(0));
                    let val_hi = u128::from(vm.storage.get(&0x4003).copied().unwrap_or(0));
                    let value_attos = (val_hi << 64) | val_lo;
                    if is_static && value_attos != 0 {
                        let _ = host.checkpoint_rollback(call_cp);
                        return Ok(EeOutcome {
                            status: OutcomeStatus::Revert,
                            output: b"static budzero universal call cannot carry value".to_vec(),
                            gas_used: 0,
                        });
                    }
                    let raw_t_len = vm.storage.get(&0x4004).copied().unwrap_or(0);
                    let raw_i_len = vm.storage.get(&0x4005).copied().unwrap_or(0);
                    if raw_t_len > 64 || raw_i_len > 16_384 {
                        let _ = host.checkpoint_rollback(call_cp);
                        return Ok(EeOutcome {
                            status: OutcomeStatus::Revert,
                            output: b"budzero universal call length out of bounds".to_vec(),
                            gas_used: 0,
                        });
                    }
                    let t_len = raw_t_len as usize;
                    let i_len = raw_i_len as usize;
                    let target_bytes = read_packed_bytes(&vm.storage, 0x4010, t_len);
                    let input_bytes = read_packed_bytes(&vm.storage, 0x4100, i_len);
                    let Ok(target_id) = EeIdentity::new(to_ee, target_bytes) else {
                        let _ = host.checkpoint_rollback(call_cp);
                        return Ok(EeOutcome {
                            status: OutcomeStatus::Revert,
                            output: b"invalid budzero universal target".to_vec(),
                            gas_used: 0,
                        });
                    };
                    let ucall = UniversalCall {
                        from: call.target.clone(),
                        to_ee,
                        target: target_id,
                        value: BudAmount(value_attos),
                        input: input_bytes,
                        gas_limit: req_gas.min(call.gas_limit),
                        is_static,
                    };
                    match host.universal_call(ucall) {
                        Ok(ures) => {
                            ucall_gas = ures.gas_used;
                            vm.gas_limit = call.gas_limit.saturating_sub(ucall_gas);
                            vm.storage.insert(0x4006, u64::from(ures.success));
                        }
                        Err(HostError::OutOfGas) => {
                            let _ = host.checkpoint_rollback(call_cp);
                            return Ok(EeOutcome {
                                status: OutcomeStatus::OutOfGas,
                                output: Vec::new(),
                                gas_used: call.gas_limit,
                            });
                        }
                        Err(_) => {
                            let _ = host.checkpoint_rollback(call_cp);
                            return Ok(EeOutcome {
                                status: OutcomeStatus::Revert,
                                output: Vec::new(),
                                gas_used: 0,
                            });
                        }
                    }
                }

                let receipt = vm.run_receipt(&program);
                let total_gas = receipt.gas_used.saturating_add(ucall_gas);
                // The host has charged the callee's gas.
                if total_gas > call.gas_limit || host.charge(receipt.gas_used).is_err() {
                    let _ = host.checkpoint_rollback(call_cp);
                    return Ok(EeOutcome {
                        status: OutcomeStatus::OutOfGas,
                        output: Vec::new(),
                        gas_used: call.gas_limit,
                    });
                }
                if !receipt.success {
                    let _ = host.checkpoint_rollback(call_cp);
                    // A VM that stopped for gas ran out of the budget the
                    // call left it (the limit less the universal call's
                    // gas): that is out of gas, charged in full like every
                    // other out-of-gas exit, not a revert. The VM reports
                    // the trace cap with the same error; a run that reached
                    // the cap stays a revert, since more gas would not help.
                    let hit_trace_cap = usize::try_from(receipt.trace_len)
                        .map_or(true, |rows| rows >= bud_vm::MAX_CONTRACT_TRACE_STEPS);
                    if matches!(receipt.error, Some(bud_vm::VmError::OutOfGas)) && !hit_trace_cap {
                        return Ok(EeOutcome {
                            status: OutcomeStatus::OutOfGas,
                            output: Vec::new(),
                            gas_used: call.gas_limit,
                        });
                    }
                    return Ok(EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: Vec::new(),
                        gas_used: total_gas,
                    });
                }
                let ordered_writes: std::collections::BTreeMap<u64, u64> =
                    vm.state_writes.iter().copied().collect();
                for (slot, val) in ordered_writes {
                    let key = slot_key(&call.target.id, slot);
                    if let Err(err) = host.write(&store_ns, &key, Some(&val.to_le_bytes())) {
                        let _ = host.checkpoint_rollback(call_cp);
                        let status = if matches!(err, HostError::OutOfGas) {
                            OutcomeStatus::OutOfGas
                        } else {
                            OutcomeStatus::Revert
                        };
                        return Ok(EeOutcome {
                            status,
                            output: Vec::new(),
                            gas_used: call.gas_limit,
                        });
                    }
                }
                for ev in &receipt.events {
                    if let Err(err) = host.emit_log(EeLog {
                        emitter: call.target.clone(),
                        topics: Vec::new(),
                        data: ev.to_le_bytes().to_vec(),
                    }) {
                        let _ = host.checkpoint_rollback(call_cp);
                        let status = if matches!(err, HostError::OutOfGas) {
                            OutcomeStatus::OutOfGas
                        } else {
                            OutcomeStatus::Revert
                        };
                        return Ok(EeOutcome {
                            status,
                            output: Vec::new(),
                            gas_used: call.gas_limit,
                        });
                    }
                }
                if host.checkpoint_commit(call_cp).is_err() {
                    let _ = host.checkpoint_rollback(call_cp);
                    return Ok(EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: Vec::new(),
                        gas_used: call.gas_limit,
                    });
                }
                let mut out = Vec::with_capacity(receipt.events.len() * 8);
                for ev in &receipt.events {
                    out.extend_from_slice(&ev.to_le_bytes());
                }
                Ok(EeOutcome {
                    status: OutcomeStatus::Success,
                    output: out,
                    gas_used: total_gas,
                })
            }
        }
    }

    fn query(
        &self,
        ctx: &BlockContext,
        q: &EeQuery,
        host: &dyn HostRead,
    ) -> Result<Vec<u8>, EeRefusal> {
        if q.target.ee != EeId::BUDZERO {
            return Err(EeRefusal {
                code: RefusalCode::InvalidCode,
                message: "target EE must be BUDZERO".into(),
            });
        }
        validate_target_id(&q.target.id).map_err(|message| EeRefusal {
            code: RefusalCode::InvalidCode,
            message: message.into(),
        })?;
        let prog_ns = Namespace::new(NS_BUDZERO_PROGRAM).map_err(|e| EeRefusal {
            code: RefusalCode::InvalidCode,
            message: e.to_string(),
        })?;
        let store_ns = Namespace::new(NS_BUDZERO_STORAGE).map_err(|e| EeRefusal {
            code: RefusalCode::InvalidCode,
            message: e.to_string(),
        })?;
        let code_bytes = host
            .read(&prog_ns, &q.target.id)
            .map_err(|e| EeRefusal {
                code: RefusalCode::Denied,
                message: e.to_string(),
            })?
            .ok_or_else(|| EeRefusal {
                code: RefusalCode::InvalidCode,
                message: "program not found".into(),
            })?;
        let program = decode_gated(&code_bytes)?;
        if program_has_universal_syscall(&program) {
            return Err(EeRefusal {
                code: RefusalCode::Denied,
                message: "universal syscall forbidden in read-only query".into(),
            });
        }
        let (declared, pairs) = parse_call_payload(&q.input).map_err(|message| EeRefusal {
            code: RefusalCode::InvalidCode,
            message,
        })?;

        // The read-only path charges no fee, so it needs the same trace cap.
        let mut vm = Vm::with_mainnet_mode(WORKER_VM_MEMORY_BYTES, 1_000_000, true)
            .with_step_limit(bud_vm::MAX_CONTRACT_TRACE_STEPS);
        vm.context.block_height = ctx.height;
        for raw in &program {
            let inst = Instruction::decode_for_mainnet(*raw, MainnetActivation::default())
                .map_err(|e| EeRefusal {
                    code: RefusalCode::InvalidCode,
                    message: format!("invalid BudZero instruction: {e:?}"),
                })?;
            if matches!(inst.opcode, Opcode::SRead | Opcode::SWrite) {
                if inst.imm == -1 {
                    return Err(EeRefusal {
                        code: RefusalCode::InvalidCode,
                        message: "dynamic BudZero storage slot operand".into(),
                    });
                }
                let slot = bud_vm::constant_storage_slot(inst.imm);
                let covered = if inst.opcode == Opcode::SWrite {
                    declared.contains(&slot)
                } else {
                    declared.contains(&slot) || pairs.iter().any(|(s, _)| *s == slot)
                };
                if !covered {
                    return Err(EeRefusal {
                        code: RefusalCode::Denied,
                        message: format!("BudZero storage slot {slot} not declared"),
                    });
                }
            }
        }
        for &slot in &declared {
            if slot >= bud_vm::GOLDILOCKS_P {
                return Err(EeRefusal {
                    code: RefusalCode::InvalidCode,
                    message: "non-canonical storage slot in declared list".into(),
                });
            }
            let key = slot_key(&q.target.id, slot);
            let raw_opt = host.read(&store_ns, &key).map_err(|e| EeRefusal {
                code: RefusalCode::Denied,
                message: e.to_string(),
            })?;
            if let Some(raw) = raw_opt {
                let arr = <[u8; 8]>::try_from(raw.as_slice()).map_err(|_| EeRefusal {
                    code: RefusalCode::Denied,
                    message: "corrupt committed storage word".into(),
                })?;
                let word = u64::from_le_bytes(arr);
                if word >= bud_vm::GOLDILOCKS_P {
                    return Err(EeRefusal {
                        code: RefusalCode::Denied,
                        message: "non-canonical committed storage word".into(),
                    });
                }
                vm.storage.insert(slot, word);
            }
        }
        for (slot, val) in pairs {
            if slot >= bud_vm::GOLDILOCKS_P || val >= bud_vm::GOLDILOCKS_P {
                return Err(EeRefusal {
                    code: RefusalCode::InvalidCode,
                    message: "non-canonical field element in call input".into(),
                });
            }
            let key = slot_key(&q.target.id, slot);
            let has_committed = host
                .read(&store_ns, &key)
                .map_err(|e| EeRefusal {
                    code: RefusalCode::Denied,
                    message: e.to_string(),
                })?
                .is_some();
            if declared.contains(&slot) || has_committed {
                return Err(EeRefusal {
                    code: RefusalCode::Denied,
                    message: "call input slot collides with committed storage".into(),
                });
            }
            vm.storage.insert(slot, val);
        }
        let receipt = vm.run_receipt(&program);
        if !receipt.success {
            return Err(EeRefusal {
                code: RefusalCode::Denied,
                message: "query reverted".into(),
            });
        }
        let mut out = Vec::with_capacity(receipt.events.len() * 8);
        for ev in &receipt.events {
            out.extend_from_slice(&ev.to_le_bytes());
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bud_isa::Opcode;
    use budlum_uel_abi::mock::MemoryHost;
    use budlum_uel_abi::{BudAmount, EeIdentity};

    #[test]
    fn worker_rejects_closed_opcodes_and_executes_four_word_sender() {
        let mut worker = BudZeroWorker;
        let merkle_code = Instruction {
            opcode: Opcode::VerifyMerkle,
            rd: 1,
            rs1: 0,
            rs2: 0,
            imm: 0,
        }
        .encode()
        .to_le_bytes();
        assert!(worker.validate_deploy(&merkle_code).is_err());

        let inf_code = Instruction {
            opcode: Opcode::VerifyInference,
            rd: 1,
            rs1: 0,
            rs2: 0,
            imm: 0,
        }
        .encode()
        .to_le_bytes();
        assert!(worker.validate_deploy(&inf_code).is_err());

        assert!(bud_isa::Instruction::decode_for_mainnet(
            Instruction {
                opcode: Opcode::VerifyMerkle,
                rd: 1,
                rs1: 0,
                rs2: 0,
                imm: 0,
            }
            .encode(),
            bud_isa::MainnetActivation::closed(),
        )
        .is_err());

        let mut code = Vec::new();
        for (idx, imm) in [10i32, 11, 12, 13].into_iter().enumerate() {
            let r = (idx + 1) as u8;
            code.extend_from_slice(
                &Instruction {
                    opcode: Opcode::Syscall,
                    rd: r,
                    rs1: 0,
                    rs2: 0,
                    imm,
                }
                .encode()
                .to_le_bytes(),
            );
            code.extend_from_slice(
                &Instruction {
                    opcode: Opcode::Log,
                    rd: 0,
                    rs1: r,
                    rs2: 0,
                    imm: 0,
                }
                .encode()
                .to_le_bytes(),
            );
        }
        code.extend_from_slice(
            &Instruction {
                opcode: Opcode::Halt,
                rd: 0,
                rs1: 0,
                rs2: 0,
                imm: 0,
            }
            .encode()
            .to_le_bytes(),
        );

        let mut host = MemoryHost::new(2_000_000);
        let Ok(caller) = EeIdentity::new(EeId::BUDZERO, vec![0xAB; 32]) else {
            panic!("caller");
        };
        let Ok(target) = EeIdentity::new(EeId::BUDZERO, vec![0xCD; 32]) else {
            panic!("target");
        };
        let ctx = BlockContext {
            chain_id: 45261,
            height: 1,
            timestamp_ms: 1_000,
        };
        let Ok(dep) = worker.execute(
            &ctx,
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: caller.clone(),
                target: target.clone(),
                value: BudAmount(0),
                input: code,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [1u8; 32],
            },
            &mut host,
        ) else {
            panic!("deploy");
        };
        assert_eq!(dep.status, OutcomeStatus::Success);

        let Ok(res) = worker.execute(
            &ctx,
            &EeCall {
                kind: EeCallKind::Call,
                caller,
                target,
                value: BudAmount(0),
                input: Vec::new(),
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [2u8; 32],
            },
            &mut host,
        ) else {
            panic!("call");
        };
        assert_eq!(res.status, OutcomeStatus::Success);
        assert_eq!(res.output, vec![0xAB; 32]);
    }

    /// A counter loop: `r1 = iterations`, then `r1 -= 1` until it is zero.
    /// It records `3 + 2 * iterations` trace rows and costs about as much gas.
    fn counter_loop(iterations: i32) -> Vec<u8> {
        let steps = [
            Instruction {
                opcode: Opcode::Load,
                rd: 1,
                rs1: 0,
                rs2: 0,
                imm: iterations,
            },
            Instruction {
                opcode: Opcode::Load,
                rd: 2,
                rs1: 0,
                rs2: 0,
                imm: 1,
            },
            Instruction {
                opcode: Opcode::Sub,
                rd: 1,
                rs1: 1,
                rs2: 2,
                imm: 0,
            },
            Instruction {
                opcode: Opcode::Jnz,
                rd: 0,
                rs1: 1,
                rs2: 0,
                imm: -1,
            },
            Instruction {
                opcode: Opcode::Halt,
                rd: 0,
                rs1: 0,
                rs2: 0,
                imm: 0,
            },
        ];
        steps
            .iter()
            .flat_map(|ins| ins.encode().to_le_bytes())
            .collect()
    }

    /// One worker, one in-memory host, one deployed-or-not contract.
    struct Fixture {
        worker: BudZeroWorker,
        host: MemoryHost,
        ctx: BlockContext,
        caller: EeIdentity,
        target: EeIdentity,
    }

    impl Fixture {
        fn new() -> Self {
            let Ok(caller) = EeIdentity::new(EeId::BUDZERO, vec![0xAB; 32]) else {
                panic!("caller");
            };
            let Ok(target) = EeIdentity::new(EeId::BUDZERO, vec![0xCD; 32]) else {
                panic!("target");
            };
            Self {
                worker: BudZeroWorker,
                host: MemoryHost::new(5_000_000),
                ctx: BlockContext {
                    chain_id: 45261,
                    height: 1,
                    timestamp_ms: 1_000,
                },
                caller,
                target,
            }
        }

        fn deploy(&mut self, code: Vec<u8>) {
            let Ok(out) = self.worker.execute(
                &self.ctx,
                &EeCall {
                    kind: EeCallKind::Deploy,
                    caller: self.caller.clone(),
                    target: self.target.clone(),
                    value: BudAmount(0),
                    input: code,
                    gas_limit: 500_000,
                    depth: 0,
                    tx_hash: [1u8; 32],
                },
                &mut self.host,
            ) else {
                panic!("deploy");
            };
            assert_eq!(out.status, OutcomeStatus::Success);
        }

        fn call(&mut self, gas_limit: u64) -> EeOutcome {
            let Ok(out) = self.worker.execute(
                &self.ctx,
                &EeCall {
                    kind: EeCallKind::Call,
                    caller: self.caller.clone(),
                    target: self.target.clone(),
                    value: BudAmount(0),
                    input: Vec::new(),
                    gas_limit,
                    depth: 0,
                    tx_hash: [2u8; 32],
                },
                &mut self.host,
            ) else {
                panic!("call");
            };
            out
        }

        fn query(&self) -> Result<Vec<u8>, EeRefusal> {
            let q = EeQuery {
                target: self.target.clone(),
                input: Vec::new(),
            };
            self.worker.query(&self.ctx, &q, &self.host)
        }
    }

    /// About 20,000 rows: over the cap, and far under a million gas.
    fn over_the_cap() -> Vec<u8> {
        let rows = bud_vm::MAX_CONTRACT_TRACE_STEPS as i32;
        counter_loop(rows / 2 + rows / 8)
    }

    /// Gas is not a bound on the trace. With a million gas, a loop that costs
    /// one gas a step would record a million rows for every validator.
    #[test]
    fn a_call_is_cut_off_at_the_trace_cap_whatever_its_gas() {
        let mut fx = Fixture::new();
        fx.deploy(over_the_cap());
        let out = fx.call(1_000_000);
        assert_eq!(
            out.status,
            OutcomeStatus::Revert,
            "a call that needs more rows than the cap is refused"
        );
    }

    /// The read-only path charges no fee, so it is the cheaper way to spend a
    /// validator's memory. It gets the same cap.
    #[test]
    fn a_query_is_cut_off_at_the_trace_cap() {
        let mut fx = Fixture::new();
        fx.deploy(over_the_cap());
        let refused = fx.query();
        assert!(
            matches!(&refused, Err(r) if r.code == RefusalCode::Denied),
            "a query past the trace cap must be refused: {refused:?}"
        );
    }

    #[test]
    fn a_call_and_a_query_under_the_trace_cap_still_run() {
        let mut fx = Fixture::new();
        fx.deploy(counter_loop(1_000));
        assert_eq!(fx.call(1_000_000).status, OutcomeStatus::Success);
        assert!(fx.query().is_ok());
    }

    #[test]
    fn short_caller_ids_with_trailing_zeros_remain_distinct_and_redeploy_refuses() {
        let mut vm_a = Vm::new(256);
        let mut vm_b = Vm::new(256);
        set_caller_256(&mut vm_a, &[0x42]);
        set_caller_256(&mut vm_b, &[0x42, 0x00]);
        assert_ne!(
            vm_a.context.sender, vm_b.context.sender,
            "distinct variable-length caller ids must not collide under zero-padding"
        );
        let exact = [0x5Au8; 32];
        let mut vm_c = Vm::new(256);
        set_caller_256(&mut vm_c, &exact);
        assert_eq!(vm_c.context.sender, u64::from_le_bytes([0x5Au8; 8]));

        let mut fx = Fixture::new();
        let code = counter_loop(4);
        fx.deploy(code.clone());
        let second = BudZeroWorker
            .execute(
                &BlockContext {
                    chain_id: 1,
                    height: 2,
                    timestamp_ms: 0,
                },
                &EeCall {
                    kind: EeCallKind::Deploy,
                    caller: EeIdentity {
                        ee: EeId::BUDZERO,
                        id: vec![9; 32],
                    },
                    target: fx.target.clone(),
                    value: BudAmount(0),
                    input: code,
                    gas_limit: 100_000,
                    depth: 0,
                    tx_hash: [0xAB; 32],
                },
                &mut fx.host,
            )
            .expect("no fault");
        assert_eq!(second.status, OutcomeStatus::Revert);
    }

    fn encode_call_payload(declared: &[u64], pairs: &[(u64, u64)]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(declared.len() as u32).to_le_bytes());
        for &slot in declared {
            out.extend_from_slice(&slot.to_le_bytes());
        }
        out.extend_from_slice(&(pairs.len() as u32).to_le_bytes());
        for &(slot, val) in pairs {
            out.extend_from_slice(&slot.to_le_bytes());
            out.extend_from_slice(&val.to_le_bytes());
        }
        out
    }

    fn read_slot_and_log_program(slot: i32) -> Vec<u8> {
        let steps = [
            Instruction {
                opcode: Opcode::SRead,
                rd: 1,
                rs1: 0,
                rs2: 0,
                imm: slot,
            },
            Instruction {
                opcode: Opcode::Log,
                rd: 0,
                rs1: 1,
                rs2: 0,
                imm: 0,
            },
            Instruction {
                opcode: Opcode::Halt,
                rd: 0,
                rs1: 0,
                rs2: 0,
                imm: 0,
            },
        ];
        steps
            .iter()
            .flat_map(|ins| ins.encode().to_le_bytes())
            .collect()
    }

    #[test]
    fn query_refuses_call_input_colliding_with_committed_or_declared_storage() {
        let mut fx = Fixture::new();
        fx.deploy(read_slot_and_log_program(7));

        let Ok(store_ns) = Namespace::new(NS_BUDZERO_STORAGE) else {
            panic!("storage namespace");
        };
        let key = slot_key(&fx.target.id, 7);
        assert!(fx
            .host
            .write(&store_ns, &key, Some(&42u64.to_le_bytes()))
            .is_ok());

        // Legitimate read-only query returns the committed storage value.
        let ok = fx.worker.query(
            &fx.ctx,
            &EeQuery {
                target: fx.target.clone(),
                input: encode_call_payload(&[7], &[]),
            },
            &fx.host,
        );
        assert_eq!(ok, Ok(42u64.to_le_bytes().to_vec()));

        // Passing an input pair for a declared slot must be refused.
        let collide_declared = fx.worker.query(
            &fx.ctx,
            &EeQuery {
                target: fx.target.clone(),
                input: encode_call_payload(&[7], &[(7, 999)]),
            },
            &fx.host,
        );
        assert!(
            matches!(&collide_declared, Err(r) if r.code == RefusalCode::Denied),
            "query must refuse input colliding with declared slot: {collide_declared:?}"
        );

        // Omitting the slot from `declared` while it is already committed in storage must also be refused.
        let collide_committed = fx.worker.query(
            &fx.ctx,
            &EeQuery {
                target: fx.target.clone(),
                input: encode_call_payload(&[], &[(7, 999)]),
            },
            &fx.host,
        );
        assert!(
            matches!(&collide_committed, Err(r) if r.code == RefusalCode::Denied),
            "query must refuse input colliding with committed storage: {collide_committed:?}"
        );
    }

    #[test]
    fn execute_and_query_refuse_non_canonical_goldilocks_input_words() {
        let mut fx = Fixture::new();
        fx.deploy(read_slot_and_log_program(9));

        for bad_word in [bud_vm::GOLDILOCKS_P, u64::MAX] {
            let Ok(call_res) = fx.worker.execute(
                &fx.ctx,
                &EeCall {
                    kind: EeCallKind::Call,
                    caller: fx.caller.clone(),
                    target: fx.target.clone(),
                    value: BudAmount(0),
                    input: encode_call_payload(&[], &[(9, bad_word)]),
                    gas_limit: 500_000,
                    depth: 0,
                    tx_hash: [3u8; 32],
                },
                &mut fx.host,
            ) else {
                panic!("call faulted unexpectedly");
            };
            assert_eq!(
                call_res.status,
                OutcomeStatus::Revert,
                "execute must refuse non-canonical word {bad_word}"
            );

            let query_res = fx.worker.query(
                &fx.ctx,
                &EeQuery {
                    target: fx.target.clone(),
                    input: encode_call_payload(&[], &[(9, bad_word)]),
                },
                &fx.host,
            );
            assert!(
                query_res.is_err(),
                "query must refuse non-canonical word {bad_word}: {query_res:?}"
            );
        }

        let max_canonical = bud_vm::GOLDILOCKS_P - 1;
        let Ok(ok_call) = fx.worker.execute(
            &fx.ctx,
            &EeCall {
                kind: EeCallKind::Call,
                caller: fx.caller.clone(),
                target: fx.target.clone(),
                value: BudAmount(0),
                input: encode_call_payload(&[], &[(9, max_canonical)]),
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [4u8; 32],
            },
            &mut fx.host,
        ) else {
            panic!("call faulted unexpectedly");
        };
        assert_eq!(ok_call.status, OutcomeStatus::Success);
        assert_eq!(ok_call.output, max_canonical.to_le_bytes().to_vec());

        let ok_query = fx.worker.query(
            &fx.ctx,
            &EeQuery {
                target: fx.target.clone(),
                input: encode_call_payload(&[], &[(9, max_canonical)]),
            },
            &fx.host,
        );
        assert_eq!(ok_query, Ok(max_canonical.to_le_bytes().to_vec()));
    }

    #[test]
    fn execute_and_query_refuse_corrupt_or_non_canonical_committed_storage_word() {
        let mut fx = Fixture::new();
        fx.deploy(read_slot_and_log_program(11));

        let Ok(store_ns) = Namespace::new(NS_BUDZERO_STORAGE) else {
            panic!("storage namespace");
        };
        assert!(fx
            .host
            .write(&store_ns, &slot_key(&fx.target.id, 11), Some(&[1, 2, 3, 4]))
            .is_ok());
        assert!(fx
            .host
            .write(
                &store_ns,
                &slot_key(&fx.target.id, 12),
                Some(&bud_vm::GOLDILOCKS_P.to_le_bytes()),
            )
            .is_ok());

        for bad_slot in [11u64, 12u64] {
            let Ok(call_res) = fx.worker.execute(
                &fx.ctx,
                &EeCall {
                    kind: EeCallKind::Call,
                    caller: fx.caller.clone(),
                    target: fx.target.clone(),
                    value: BudAmount(0),
                    input: encode_call_payload(&[bad_slot], &[]),
                    gas_limit: 500_000,
                    depth: 0,
                    tx_hash: [5u8; 32],
                },
                &mut fx.host,
            ) else {
                panic!("call faulted unexpectedly");
            };
            assert_eq!(
                call_res.status,
                OutcomeStatus::Revert,
                "execute must fail closed on corrupt/non-canonical committed slot {bad_slot}"
            );

            let query_res = fx.worker.query(
                &fx.ctx,
                &EeQuery {
                    target: fx.target.clone(),
                    input: encode_call_payload(&[bad_slot], &[]),
                },
                &fx.host,
            );
            assert!(
                query_res.is_err(),
                "query must fail closed on corrupt/non-canonical committed slot {bad_slot}: {query_res:?}"
            );
        }
    }

    #[test]
    fn omitted_declared_slot_cannot_hide_committed_storage_or_force_zero_read() {
        let mut fx = Fixture::new();
        let steps = [
            Instruction {
                opcode: Opcode::SRead,
                rd: 1,
                rs1: 0,
                rs2: 0,
                imm: 7,
            },
            Instruction {
                opcode: Opcode::Load,
                rd: 2,
                rs1: 0,
                rs2: 0,
                imm: 1,
            },
            Instruction {
                opcode: Opcode::Add,
                rd: 3,
                rs1: 1,
                rs2: 2,
                imm: 0,
            },
            Instruction {
                opcode: Opcode::SWrite,
                rd: 0,
                rs1: 3,
                rs2: 0,
                imm: 7,
            },
            Instruction {
                opcode: Opcode::Log,
                rd: 0,
                rs1: 3,
                rs2: 0,
                imm: 0,
            },
            Instruction {
                opcode: Opcode::Halt,
                rd: 0,
                rs1: 0,
                rs2: 0,
                imm: 0,
            },
        ];
        fx.deploy(
            steps
                .iter()
                .flat_map(|ins| ins.encode().to_le_bytes())
                .collect(),
        );

        let Ok(store_ns) = Namespace::new(NS_BUDZERO_STORAGE) else {
            panic!("storage namespace");
        };
        let key = slot_key(&fx.target.id, 7);
        assert!(fx
            .host
            .write(&store_ns, &key, Some(&40u64.to_le_bytes()))
            .is_ok());

        // Invoking with an empty `declared` list must be refused rather than reading 0 and writing 1.
        let Ok(call_res) = fx.worker.execute(
            &fx.ctx,
            &EeCall {
                kind: EeCallKind::Call,
                caller: fx.caller.clone(),
                target: fx.target.clone(),
                value: BudAmount(0),
                input: encode_call_payload(&[], &[]),
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [6u8; 32],
            },
            &mut fx.host,
        ) else {
            panic!("call faulted unexpectedly");
        };
        assert_eq!(call_res.status, OutcomeStatus::Revert);
        assert_eq!(
            fx.host.read(&store_ns, &key).ok().flatten(),
            Some(40u64.to_le_bytes().to_vec()),
            "committed slot must remain unchanged when caller omits it from declared list"
        );

        let q_res = fx.worker.query(
            &fx.ctx,
            &EeQuery {
                target: fx.target.clone(),
                input: encode_call_payload(&[], &[]),
            },
            &fx.host,
        );
        assert!(q_res.is_err(), "query omitting required slot must fail");
    }

    #[test]
    fn budzero_deploy_charges_per_byte_and_reports_nonzero_gas_used() {
        let halt = bud_isa::Instruction {
            opcode: bud_isa::Opcode::Halt,
            rd: 0,
            rs1: 0,
            rs2: 0,
            imm: 0,
        }
        .encode();
        let code: Vec<u8> = std::iter::repeat_n(halt, 64)
            .flat_map(u64::to_le_bytes)
            .collect();
        let expected_gas = 5_000 + (code.len() as u64) * 25;
        let mut fx = Fixture::new();

        let Ok(low) = fx.worker.execute(
            &fx.ctx,
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: fx.caller.clone(),
                target: fx.target.clone(),
                value: BudAmount(0),
                input: code.clone(),
                gas_limit: expected_gas - 1,
                depth: 0,
                tx_hash: [0x91; 32],
            },
            &mut fx.host,
        ) else {
            panic!("low deploy");
        };
        assert_eq!(low.status, OutcomeStatus::OutOfGas);

        let Ok(ok) = fx.worker.execute(
            &fx.ctx,
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: fx.caller.clone(),
                target: fx.target.clone(),
                value: BudAmount(0),
                input: code,
                gas_limit: expected_gas,
                depth: 0,
                tx_hash: [0x92; 32],
            },
            &mut fx.host,
        ) else {
            panic!("ok deploy");
        };
        assert_eq!(ok.status, OutcomeStatus::Success);
        assert_eq!(ok.gas_used, expected_gas);
    }

    #[test]
    fn owner_prefix_target_collision_and_duplicate_declared_slots_are_rejected() {
        let mut fx = Fixture::new();
        // Caller ID of 32 zero bytes is simultaneously valid 4-word `Opcode::Halt` bytecode!
        let zero_caller = EeIdentity {
            ee: EeId::BUDZERO,
            id: vec![0u8; 32],
        };
        let victim_target = EeIdentity {
            ee: EeId::BUDZERO,
            id: vec![0x55u8; 32],
        };
        let halt_code = bud_isa::Instruction {
            opcode: bud_isa::Opcode::Halt,
            rd: 0,
            rs1: 0,
            rs2: 0,
            imm: 0,
        }
        .encode()
        .to_le_bytes()
        .to_vec();

        let Ok(dep) = fx.worker.execute(
            &fx.ctx,
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: zero_caller.clone(),
                target: victim_target.clone(),
                value: BudAmount(0),
                input: halt_code.clone(),
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0xA1; 32],
            },
            &mut fx.host,
        ) else {
            panic!("deploy");
        };
        assert_eq!(dep.status, OutcomeStatus::Success);

        // Forged target `b"owner:" ++ victim_target.id` must NOT execute the owner metadata as code!
        let forged_owner_target = EeIdentity {
            ee: EeId::BUDZERO,
            id: [b"owner:".as_slice(), victim_target.id.as_slice()].concat(),
        };
        let Ok(forged_call) = fx.worker.execute(
            &fx.ctx,
            &EeCall {
                kind: EeCallKind::Call,
                caller: fx.caller.clone(),
                target: forged_owner_target.clone(),
                value: BudAmount(0),
                input: Vec::new(),
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0xA2; 32],
            },
            &mut fx.host,
        ) else {
            panic!("forged call");
        };
        assert_eq!(forged_call.status, OutcomeStatus::Revert);

        // Deploying at `b"owner:" ++ ...` must also be refused so owner records can never be clobbered.
        let Ok(forged_dep) = fx.worker.execute(
            &fx.ctx,
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: fx.caller.clone(),
                target: forged_owner_target,
                value: BudAmount(0),
                input: halt_code,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0xA3; 32],
            },
            &mut fx.host,
        ) else {
            panic!("forged deploy");
        };
        assert_eq!(forged_dep.status, OutcomeStatus::Revert);

        // Duplicate slots in `declared` must be rejected in both `execute` and `query`.
        let dup_payload = encode_call_payload(&[7, 7], &[]);
        let Ok(dup_exec) = fx.worker.execute(
            &fx.ctx,
            &EeCall {
                kind: EeCallKind::Call,
                caller: zero_caller,
                target: victim_target.clone(),
                value: BudAmount(0),
                input: dup_payload.clone(),
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0xA4; 32],
            },
            &mut fx.host,
        ) else {
            panic!("dup exec");
        };
        assert_eq!(dup_exec.status, OutcomeStatus::Revert);
        assert!(fx
            .worker
            .query(
                &fx.ctx,
                &EeQuery {
                    target: victim_target,
                    input: dup_payload,
                },
                &fx.host,
            )
            .is_err());
    }

    #[test]
    fn budzero_worker_prevents_owner_key_prefix_collision_and_accounts_duplicate_deploy_gas() {
        let mut worker = BudZeroWorker;
        let mut host = budlum_uel_abi::mock::MemoryHost::new(5_000_000);
        let ctx = BlockContext {
            chain_id: 45_262,
            height: 1,
            timestamp_ms: 1_700_000_000_000,
        };
        let halt_code = Instruction {
            opcode: Opcode::Halt,
            rd: 0,
            rs1: 0,
            rs2: 0,
            imm: 0,
        }
        .encode()
        .to_le_bytes()
        .to_vec();

        // Deploying to reserved "owner:..." target id must be refused so no contract
        // can collide with `owner:<victim>` metadata keys in NS_BUDZERO_PROGRAM.
        let caller = EeIdentity::new(EeId::BUDZERO, vec![0x11; 32]).unwrap();
        let reserved_target = EeIdentity::new(EeId::BUDZERO, b"owner:victim".to_vec()).unwrap();
        let refused = worker
            .execute(
                &ctx,
                &EeCall {
                    kind: EeCallKind::Deploy,
                    caller: caller.clone(),
                    target: reserved_target,
                    value: BudAmount(0),
                    input: halt_code.clone(),
                    gas_limit: 100_000,
                    depth: 0,
                    tx_hash: [0xA1; 32],
                },
                &mut host,
            )
            .unwrap();
        assert_eq!(
            refused.status,
            OutcomeStatus::Revert,
            "deploying to reserved owner: prefix target id must be refused"
        );

        // Duplicate deploy after charging deploy_gas must report deploy_gas, not 0.
        let honest_target = EeIdentity::new(EeId::BUDZERO, vec![0x22; 32]).unwrap();
        let first = worker
            .execute(
                &ctx,
                &EeCall {
                    kind: EeCallKind::Deploy,
                    caller: caller.clone(),
                    target: honest_target.clone(),
                    value: BudAmount(0),
                    input: halt_code.clone(),
                    gas_limit: 100_000,
                    depth: 0,
                    tx_hash: [0xA2; 32],
                },
                &mut host,
            )
            .unwrap();
        assert_eq!(first.status, OutcomeStatus::Success);
        let dup = worker
            .execute(
                &ctx,
                &EeCall {
                    kind: EeCallKind::Deploy,
                    caller,
                    target: honest_target,
                    value: BudAmount(0),
                    input: halt_code,
                    gas_limit: 100_000,
                    depth: 0,
                    tx_hash: [0xA3; 32],
                },
                &mut host,
            )
            .unwrap();
        assert_eq!(dup.status, OutcomeStatus::Revert);
        assert!(
            dup.gas_used > 0,
            "duplicate deploy must report charged deploy_gas"
        );
    }

    #[test]
    fn foreign_ee_caller_cannot_impersonate_budzero_owner_or_sender() {
        let mut fx = Fixture::new();
        // Contract A logs the 4-word VM sender.
        let mut sender_code = Vec::new();
        for (idx, imm) in [10i32, 11, 12, 13].into_iter().enumerate() {
            let r = (idx + 1) as u8;
            sender_code.extend_from_slice(
                &Instruction {
                    opcode: Opcode::Syscall,
                    rd: r,
                    rs1: 0,
                    rs2: 0,
                    imm,
                }
                .encode()
                .to_le_bytes(),
            );
            sender_code.extend_from_slice(
                &Instruction {
                    opcode: Opcode::Log,
                    rd: 0,
                    rs1: r,
                    rs2: 0,
                    imm: 0,
                }
                .encode()
                .to_le_bytes(),
            );
        }
        sender_code.extend_from_slice(
            &Instruction {
                opcode: Opcode::Halt,
                rd: 0,
                rs1: 0,
                rs2: 0,
                imm: 0,
            }
            .encode()
            .to_le_bytes(),
        );
        fx.deploy(sender_code);

        // Foreign SVM caller with identical 32-byte ID must NEVER receive Alice's raw 32-byte sender!
        let foreign_svm_caller = EeIdentity {
            ee: EeId::SVM,
            id: fx.caller.id.clone(),
        };
        let svm_res = fx
            .worker
            .execute(
                &fx.ctx,
                &EeCall {
                    kind: EeCallKind::Call,
                    caller: foreign_svm_caller.clone(),
                    target: fx.target.clone(),
                    value: BudAmount(0),
                    input: Vec::new(),
                    gas_limit: 500_000,
                    depth: 0,
                    tx_hash: [0xB1; 32],
                },
                &mut fx.host,
            )
            .unwrap();
        assert_eq!(svm_res.status, OutcomeStatus::Success);
        assert_ne!(
            svm_res.output, fx.caller.id,
            "foreign classical EE caller must not alias native BudZero 32-byte sender"
        );

        // Contract B contains SYSCALL_UNIVERSAL_CALL (0x40); foreign SVM caller with same raw id bytes
        // must be rejected by owner check!
        let ucall_target = EeIdentity::new(EeId::BUDZERO, vec![0xEE; 32]).unwrap();
        let ucall_code: Vec<u8> = [
            Instruction {
                opcode: Opcode::Syscall,
                rd: 1,
                rs1: 0,
                rs2: 0,
                imm: SYSCALL_UNIVERSAL_CALL,
            },
            Instruction {
                opcode: Opcode::Halt,
                rd: 0,
                rs1: 0,
                rs2: 0,
                imm: 0,
            },
        ]
        .iter()
        .flat_map(|i| i.encode().to_le_bytes())
        .collect();
        let dep_b = fx
            .worker
            .execute(
                &fx.ctx,
                &EeCall {
                    kind: EeCallKind::Deploy,
                    caller: fx.caller.clone(),
                    target: ucall_target.clone(),
                    value: BudAmount(0),
                    input: ucall_code,
                    gas_limit: 500_000,
                    depth: 0,
                    tx_hash: [0xB2; 32],
                },
                &mut fx.host,
            )
            .unwrap();
        assert_eq!(dep_b.status, OutcomeStatus::Success);

        let payload = encode_call_payload(
            &[],
            &[
                (0x4000, u64::from(EeId::EVM.0)),
                (0x4004, 20),
                (0x4010, 0x1111_1111_1111_1111),
                (0x4011, 0x2222_2222_2222_2222),
                (0x4012, 0x3333_3333),
            ],
        );
        let spoof_ucall = fx
            .worker
            .execute(
                &fx.ctx,
                &EeCall {
                    kind: EeCallKind::Call,
                    caller: foreign_svm_caller,
                    target: ucall_target,
                    value: BudAmount(0),
                    input: payload,
                    gas_limit: 500_000,
                    depth: 0,
                    tx_hash: [0xB3; 32],
                },
                &mut fx.host,
            )
            .unwrap();
        assert_eq!(spoof_ucall.status, OutcomeStatus::Revert);

        // Misrouted target.ee != BUDZERO must fail closed on both execute and query.
        let wrong_target = EeIdentity {
            ee: EeId::EVM,
            id: fx.target.id.clone(),
        };
        let misrouted = fx
            .worker
            .execute(
                &fx.ctx,
                &EeCall {
                    kind: EeCallKind::Call,
                    caller: fx.caller.clone(),
                    target: wrong_target.clone(),
                    value: BudAmount(0),
                    input: Vec::new(),
                    gas_limit: 500_000,
                    depth: 0,
                    tx_hash: [0xB4; 32],
                },
                &mut fx.host,
            )
            .unwrap();
        assert_eq!(misrouted.status, OutcomeStatus::Revert);
        assert!(fx
            .worker
            .query(
                &fx.ctx,
                &EeQuery {
                    target: wrong_target,
                    input: Vec::new(),
                },
                &fx.host,
            )
            .is_err());
    }

    #[test]
    fn deploy_and_call_fail_closed_on_host_read_errors() {
        struct FailProgReadHost {
            inner: MemoryHost,
            err_mode: Option<HostError>,
        }
        impl HostRead for FailProgReadHost {
            fn read(&self, ns: &Namespace, key: &[u8]) -> Result<Option<Vec<u8>>, HostError> {
                if ns.as_str() == NS_BUDZERO_PROGRAM {
                    if let Some(ref e) = self.err_mode {
                        return Err(e.clone());
                    }
                }
                self.inner.read(ns, key)
            }
            fn bud_balance(&self, id: &EeIdentity) -> Result<BudAmount, HostError> {
                self.inner.bud_balance(id)
            }
        }
        impl HostApi for FailProgReadHost {
            fn write(
                &mut self,
                ns: &Namespace,
                key: &[u8],
                value: Option<&[u8]>,
            ) -> Result<(), HostError> {
                self.inner.write(ns, key, value)
            }
            fn charge(&mut self, gas: u64) -> Result<(), budlum_uel_abi::OutOfGas> {
                self.inner.charge(gas)
            }
            fn bud_transfer(
                &mut self,
                from: &EeIdentity,
                to: &EeIdentity,
                amount: u128,
            ) -> Result<(), HostError> {
                self.inner.bud_transfer(from, to, amount)
            }
            fn emit_log(&mut self, log: EeLog) -> Result<(), HostError> {
                self.inner.emit_log(log)
            }
            fn universal_call(
                &mut self,
                call: UniversalCall,
            ) -> Result<budlum_uel_abi::UniversalResult, HostError> {
                self.inner.universal_call(call)
            }
            fn checkpoint_begin(&mut self) -> Result<u64, HostError> {
                self.inner.checkpoint_begin()
            }
            fn checkpoint_commit(&mut self, id: u64) -> Result<(), HostError> {
                self.inner.checkpoint_commit(id)
            }
            fn checkpoint_rollback(&mut self, id: u64) -> Result<(), HostError> {
                self.inner.checkpoint_rollback(id)
            }
        }

        let fx = Fixture::new();
        let orig_code = counter_loop(2);
        let evil_code = counter_loop(5);
        let mut host = FailProgReadHost {
            inner: MemoryHost::new(5_000_000),
            err_mode: None,
        };
        let mut worker = BudZeroWorker;
        let dep1 = worker
            .execute(
                &fx.ctx,
                &EeCall {
                    kind: EeCallKind::Deploy,
                    caller: fx.caller.clone(),
                    target: fx.target.clone(),
                    value: BudAmount(0),
                    input: orig_code.clone(),
                    gas_limit: 500_000,
                    depth: 0,
                    tx_hash: [0xC1; 32],
                },
                &mut host,
            )
            .unwrap();
        assert_eq!(dep1.status, OutcomeStatus::Success);

        // When host.read fails with Denied during redeploy, Deploy MUST NOT overwrite orig_code!
        host.err_mode = Some(HostError::Denied("transient read error".into()));
        let dep2 = worker
            .execute(
                &fx.ctx,
                &EeCall {
                    kind: EeCallKind::Deploy,
                    caller: fx.caller.clone(),
                    target: fx.target.clone(),
                    value: BudAmount(0),
                    input: evil_code,
                    gas_limit: 500_000,
                    depth: 0,
                    tx_hash: [0xC2; 32],
                },
                &mut host,
            )
            .unwrap();
        assert_eq!(dep2.status, OutcomeStatus::Revert);

        // When host.read fails with OutOfGas during Call, status must be OutOfGas (not "program not found").
        host.err_mode = Some(HostError::OutOfGas);
        let call_oog = worker
            .execute(
                &fx.ctx,
                &EeCall {
                    kind: EeCallKind::Call,
                    caller: fx.caller.clone(),
                    target: fx.target.clone(),
                    value: BudAmount(0),
                    input: Vec::new(),
                    gas_limit: 500_000,
                    depth: 0,
                    tx_hash: [0xC3; 32],
                },
                &mut host,
            )
            .unwrap();
        assert_eq!(call_oog.status, OutcomeStatus::OutOfGas);

        // Confirm original bytecode survived intact.
        host.err_mode = None;
        let prog_ns = Namespace::new(NS_BUDZERO_PROGRAM).unwrap();
        assert_eq!(host.read(&prog_ns, &fx.target.id).unwrap(), Some(orig_code));
    }

    #[test]
    fn universal_call_rejects_oversized_lengths_bad_meta_and_query_syscall() {
        let mut fx = Fixture::new();
        let ucall_code: Vec<u8> = [
            Instruction {
                opcode: Opcode::Syscall,
                rd: 1,
                rs1: 0,
                rs2: 0,
                imm: SYSCALL_UNIVERSAL_CALL,
            },
            Instruction {
                opcode: Opcode::Halt,
                rd: 0,
                rs1: 0,
                rs2: 0,
                imm: 0,
            },
        ]
        .iter()
        .flat_map(|i| i.encode().to_le_bytes())
        .collect();
        fx.deploy(ucall_code);

        // Oversized target length (> 64) must revert instead of silently truncating to 64 bytes.
        let bad_tlen = encode_call_payload(&[], &[(0x4000, u64::from(EeId::EVM.0)), (0x4004, 65)]);
        let res_tlen = fx
            .worker
            .execute(
                &fx.ctx,
                &EeCall {
                    kind: EeCallKind::Call,
                    caller: fx.caller.clone(),
                    target: fx.target.clone(),
                    value: BudAmount(0),
                    input: bad_tlen,
                    gas_limit: 500_000,
                    depth: 0,
                    tx_hash: [0xD1; 32],
                },
                &mut fx.host,
            )
            .unwrap();
        assert_eq!(res_tlen.status, OutcomeStatus::Revert);

        // Oversized input length (> 16384) must revert instead of silently truncating to 16 KiB.
        let bad_ilen = encode_call_payload(
            &[],
            &[
                (0x4000, u64::from(EeId::BUDZERO.0)),
                (0x4004, 8),
                (0x4005, 16_385),
                (0x4010, 0x1234_5678_9ABC_DEF0),
            ],
        );
        let res_ilen = fx
            .worker
            .execute(
                &fx.ctx,
                &EeCall {
                    kind: EeCallKind::Call,
                    caller: fx.caller.clone(),
                    target: fx.target.clone(),
                    value: BudAmount(0),
                    input: bad_ilen,
                    gas_limit: 500_000,
                    depth: 0,
                    tx_hash: [0xD2; 32],
                },
                &mut fx.host,
            )
            .unwrap();
        assert_eq!(res_ilen.status, OutcomeStatus::Revert);

        // Non-zero reserved bits in meta (bits >= 9) must revert.
        let bad_meta = encode_call_payload(
            &[],
            &[
                (0x4000, u64::from(EeId::BUDZERO.0) | (1u64 << 9)),
                (0x4004, 8),
                (0x4010, 0x1234_5678_9ABC_DEF0),
            ],
        );
        let res_meta = fx
            .worker
            .execute(
                &fx.ctx,
                &EeCall {
                    kind: EeCallKind::Call,
                    caller: fx.caller.clone(),
                    target: fx.target.clone(),
                    value: BudAmount(0),
                    input: bad_meta,
                    gas_limit: 500_000,
                    depth: 0,
                    tx_hash: [0xD3; 32],
                },
                &mut fx.host,
            )
            .unwrap();
        assert_eq!(res_meta.status, OutcomeStatus::Revert);

        // Read-only query() must refuse programs invoking SYSCALL_UNIVERSAL_CALL.
        let q_res = fx.worker.query(
            &fx.ctx,
            &EeQuery {
                target: fx.target.clone(),
                input: Vec::new(),
            },
            &fx.host,
        );
        assert!(q_res.is_err());
    }
}
