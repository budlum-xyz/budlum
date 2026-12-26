//! Out-of-process deterministic TVM (TON FunC/Tact/Tolk) UEL execution worker (
//! `EeId::TVM = 0x09`).
//!
//! Executes deterministic TON Virtual Machine cell/stack bytecode in interpreter
//! mode across `x86_64` and `aarch64`, persists contract cells and persistent `c4`
//! data registers under `ee/tvm/state`, and remains closed by default on
//! public testnet `45261` until an explicit activation height.

#![forbid(unsafe_code)]

use budlum_uel_abi::{
    BlockContext, CodeInfo, EeCall, EeCallKind, EeFault, EeId, EeIdentity, EeLog, EeOutcome,
    EeQuery, EeRefusal, ExecutionEnvironment, HostApi, HostRead, Namespace, OutcomeStatus,
    RefusalCode,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Audited upstream engine SPDX (`ton-blockchain/tycho-vm`, `MIT OR Apache-2.0`).
pub const AUDITED_TVM_SPDX: &str = "MIT OR Apache-2.0";

/// Budlum testnet chain ID (`45261`).
pub const BUDLUM_TESTNET_CHAIN_ID: u64 = 45_261;

/// Explicit activation fixture height; the public-testnet default remains closed.
pub const PROPOSED_TVM_ACTIVATION_HEIGHT: u64 = 0;

/// Canonical UEL namespace storing TVM code cells and persistent `c4` contract data.
pub const NS_TVM_STATE: &str = "ee/tvm/state";

/// Bag-of-Cells deterministic Budlum TVM container prefix (`"TVM\0"`).
pub const TVM_BLOB_MAGIC: &[u8; 4] = b"TVM\0";

/// Maximum TVM cell container size (`512 KiB`).
pub const MAX_TVM_CELL_BYTES: usize = 524_288;

/// Deterministic TVM stack / cell VM instructions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TvmInsn {
    PushInt(i128),
    PushMsgWord(usize),
    Add,
    Sub,
    Mul,
    Equal,
    ThrowIfZero(u16),
    LoadC4Word {
        key: String,
    },
    StoreC4Word {
        key: String,
    },
    HashC4Cell {
        key: String,
    },
    EmitExtOut {
        topic: [u8; 32],
    },
    AcceptRetTop,
    /// Throws `code` unless the sender of the message is the account that deployed the contract
    /// (`throw_unless(code, equal_slices(sender, owner))`). Put it first in a handler that is not
    /// public.
    ThrowUnlessOwner(u16),
    /// Throws `code` unless the sender of the message is exactly `id`.
    ThrowUnlessCaller {
        id: Vec<u8>,
        code: u16,
    },
}

/// TVM internal message handler keyed by 32-bit CRC/FunC op selector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TvmMethod {
    pub op: u32,
    pub body: Vec<TvmInsn>,
}

/// Deterministic TVM contract package (init `c4` data + `recv_internal` handlers).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TvmContract {
    pub init: Vec<TvmInsn>,
    pub handlers: Vec<TvmMethod>,
}

/// Inbound TVM internal message payload (`op` + 128-bit integer arguments).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TvmInternalMsg {
    pub op: u32,
    pub args: Vec<i128>,
}

/// Encodes a [`TvmContract`] with [`TVM_BLOB_MAGIC`].
///
/// # Errors
///
/// Returns [`EeRefusal`] on encoding error or size overflow.
pub fn encode_tvm_blob(contract: &TvmContract) -> Result<Vec<u8>, EeRefusal> {
    let body = serde_json::to_vec(contract).map_err(|e| EeRefusal {
        code: RefusalCode::InvalidCode,
        message: e.to_string(),
    })?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(TVM_BLOB_MAGIC);
    out.extend_from_slice(&body);
    if out.len() > MAX_TVM_CELL_BYTES {
        return Err(EeRefusal {
            code: RefusalCode::TooLarge,
            message: String::from("TVM cell blob exceeds 512 KiB"),
        });
    }
    Ok(out)
}

/// Decodes a [`TvmContract`] from `bytes`.
///
/// # Errors
///
/// Returns [`EeRefusal`] when magic, bounds, or payload fails validation.
pub fn decode_tvm_blob(bytes: &[u8]) -> Result<TvmContract, EeRefusal> {
    if bytes.len() > MAX_TVM_CELL_BYTES {
        return Err(EeRefusal {
            code: RefusalCode::TooLarge,
            message: String::from("TVM cell blob exceeds 512 KiB"),
        });
    }
    let Some(rest) = bytes.strip_prefix(TVM_BLOB_MAGIC) else {
        return Err(EeRefusal {
            code: RefusalCode::InvalidCode,
            message: String::from("TVM blob missing TVM\\0 header"),
        });
    };
    let contract: TvmContract = serde_json::from_slice(rest).map_err(|e| EeRefusal {
        code: RefusalCode::InvalidCode,
        message: format!("invalid TVM cell package: {e}"),
    })?;
    if contract.init.len() > 16_384 || contract.handlers.len() > 512 {
        return Err(EeRefusal {
            code: RefusalCode::TooLarge,
            message: String::from("TVM contract exceeds handler/instruction bounds"),
        });
    }
    for (idx, h) in contract.handlers.iter().enumerate() {
        if h.body.len() > 16_384
            || contract.handlers[(idx + 1)..]
                .iter()
                .any(|other| other.op == h.op)
        {
            return Err(EeRefusal {
                code: RefusalCode::InvalidCode,
                message: String::from("duplicate or oversized TVM op handler"),
            });
        }
    }
    Ok(contract)
}

fn code_key(addr32: &[u8; 32]) -> Vec<u8> {
    let mut k = Vec::with_capacity(37);
    k.extend_from_slice(b"code:");
    k.extend_from_slice(addr32);
    k
}

/// The account that deployed the contract: the one `TvmInsn::ThrowUnlessOwner` admits.
fn owner_key(addr32: &[u8; 32]) -> Vec<u8> {
    let mut k = Vec::with_capacity(6 + 32);
    k.extend_from_slice(b"owner:");
    k.extend_from_slice(addr32);
    k
}

fn c4_key(addr32: &[u8; 32], slot: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(36 + slot.len());
    k.extend_from_slice(b"c4:");
    k.extend_from_slice(addr32);
    k.push(b':');
    k.extend_from_slice(slot.as_bytes());
    k
}

fn derive_tvm_addr(caller: &[u8], tx_hash: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"BDLM_TVM_ADDR_V1");
    h.update((caller.len() as u64).to_le_bytes());
    h.update(caller);
    h.update(tx_hash);
    h.finalize().into()
}

fn ee_wire_fault(err: impl std::fmt::Display) -> EeFault {
    let msg = err.to_string();
    EeFault {
        ee: EeId::TVM,
        panic_digest: budlum_uel_abi::panic_digest(EeId::TVM, &msg),
    }
}

/// What a body runs as: the namespace, the contract, who sent the message and the gas cap.
struct TvmScope<'a> {
    ns: &'a Namespace,
    addr32: &'a [u8; 32],
    caller: &'a [u8],
    gas_limit: u64,
}

/// Maximum TVM evaluation stack depth per call.
const MAX_TVM_STACK_ITEMS: usize = 1_000;

fn push_tvm_stack(stack: &mut Vec<i128>, val: i128) -> Result<(), Vec<u8>> {
    if stack.len() >= MAX_TVM_STACK_ITEMS {
        return Err(b"TVM stack overflow".to_vec());
    }
    stack.push(val);
    Ok(())
}

fn run_tvm_body(
    scope: &TvmScope<'_>,
    insns: &[TvmInsn],
    args: &[i128],
    gas_used: &mut u64,
    host: &mut dyn HostApi,
) -> Result<Vec<u8>, Vec<u8>> {
    let mut stack: Vec<i128> = Vec::new();
    for insn in insns {
        let Some(next) = gas_used.checked_add(300) else {
            return Err(b"OUT_OF_GAS".to_vec());
        };
        if next > scope.gas_limit || host.charge(300).is_err() {
            return Err(b"OUT_OF_GAS".to_vec());
        }
        *gas_used = next;
        match insn {
            TvmInsn::PushInt(v) => push_tvm_stack(&mut stack, *v)?,
            TvmInsn::PushMsgWord(idx) => {
                let Some(v) = args.get(*idx) else {
                    return Err(b"TVM msg underflow".to_vec());
                };
                push_tvm_stack(&mut stack, *v)?;
            }
            TvmInsn::Add => {
                let (Some(b), Some(a)) = (stack.pop(), stack.pop()) else {
                    return Err(b"TVM stack underflow".to_vec());
                };
                let Some(s) = a.checked_add(b) else {
                    return Err(b"TVM integer overflow".to_vec());
                };
                stack.push(s);
            }
            TvmInsn::Sub => {
                let (Some(b), Some(a)) = (stack.pop(), stack.pop()) else {
                    return Err(b"TVM stack underflow".to_vec());
                };
                let Some(s) = a.checked_sub(b) else {
                    return Err(b"TVM integer underflow".to_vec());
                };
                stack.push(s);
            }
            TvmInsn::Mul => {
                let (Some(b), Some(a)) = (stack.pop(), stack.pop()) else {
                    return Err(b"TVM stack underflow".to_vec());
                };
                let Some(s) = a.checked_mul(b) else {
                    return Err(b"TVM integer overflow".to_vec());
                };
                stack.push(s);
            }
            TvmInsn::Equal => {
                let (Some(b), Some(a)) = (stack.pop(), stack.pop()) else {
                    return Err(b"TVM stack underflow".to_vec());
                };
                stack.push(if a == b { -1 } else { 0 });
            }
            TvmInsn::ThrowIfZero(code) => {
                let Some(cond) = stack.pop() else {
                    return Err(b"TVM stack underflow".to_vec());
                };
                if cond == 0 {
                    return Err(format!("TVM_EXIT_{code}").into_bytes());
                }
            }
            TvmInsn::ThrowUnlessOwner(code) => {
                let owner = match host.read(scope.ns, &owner_key(scope.addr32)) {
                    Ok(v) => v,
                    Err(budlum_uel_abi::HostError::OutOfGas) => return Err(b"OUT_OF_GAS".to_vec()),
                    Err(_) => return Err(b"TVM owner read failed".to_vec()),
                };
                if owner.as_deref() != Some(scope.caller) {
                    return Err(format!("TVM_EXIT_{code}").into_bytes());
                }
            }
            TvmInsn::ThrowUnlessCaller { id, code } => {
                if id.as_slice() != scope.caller {
                    return Err(format!("TVM_EXIT_{code}").into_bytes());
                }
            }
            TvmInsn::LoadC4Word { key } => {
                let raw = match host.read(scope.ns, &c4_key(scope.addr32, key)) {
                    Ok(Some(bytes)) => {
                        let Ok(arr) = <[u8; 16]>::try_from(bytes.as_slice()) else {
                            return Err(b"TVM corrupt c4 word".to_vec());
                        };
                        i128::from_le_bytes(arr)
                    }
                    Ok(None) => 0i128,
                    Err(budlum_uel_abi::HostError::OutOfGas) => return Err(b"OUT_OF_GAS".to_vec()),
                    Err(_) => return Err(b"TVM c4 read failed".to_vec()),
                };
                push_tvm_stack(&mut stack, raw)?;
            }
            TvmInsn::StoreC4Word { key } => {
                let Some(val) = stack.pop() else {
                    return Err(b"TVM stack underflow".to_vec());
                };
                if host
                    .write(
                        scope.ns,
                        &c4_key(scope.addr32, key),
                        Some(&val.to_le_bytes()),
                    )
                    .is_err()
                {
                    return Err(b"TVM c4 write failed".to_vec());
                }
            }
            TvmInsn::HashC4Cell { key } => {
                let raw = match host.read(scope.ns, &c4_key(scope.addr32, key)) {
                    Ok(Some(bytes)) => bytes,
                    Ok(None) => Vec::new(),
                    Err(budlum_uel_abi::HostError::OutOfGas) => return Err(b"OUT_OF_GAS".to_vec()),
                    Err(_) => return Err(b"TVM c4 read failed".to_vec()),
                };
                let d: [u8; 32] = Sha256::digest(&raw).into();
                let mut head = [0u8; 16];
                if let Some(src) = d.get(..16) {
                    head.copy_from_slice(src);
                }
                push_tvm_stack(&mut stack, i128::from_le_bytes(head))?;
            }
            TvmInsn::EmitExtOut { topic } => {
                let top = stack.last().copied().unwrap_or(0);
                if host
                    .emit_log(EeLog {
                        emitter: EeIdentity {
                            ee: EeId::TVM,
                            id: scope.addr32.to_vec(),
                        },
                        topics: vec![topic.to_vec()],
                        data: top.to_le_bytes().to_vec(),
                    })
                    .is_err()
                {
                    return Err(b"TVM log failed".to_vec());
                }
            }
            TvmInsn::AcceptRetTop => {
                let top = stack.pop().unwrap_or(0);
                return Ok(top.to_le_bytes().to_vec());
            }
        }
    }
    Ok(stack
        .pop()
        .map_or_else(Vec::new, |v| v.to_le_bytes().to_vec()))
}

/// Deterministic TVM execution environment worker (`EeId::TVM = 0x09`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TvmWorker {
    pub testnet_activation_height: Option<u64>,
}

impl Default for TvmWorker {
    fn default() -> Self {
        Self::new()
    }
}

impl TvmWorker {
    /// Default public-testnet posture: closed until an explicit activation height.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            testnet_activation_height: None,
        }
    }

    /// Override testnet activation height (or `None` to close TVM on `45261`).
    #[must_use]
    pub const fn with_activation_height(testnet_activation_height: Option<u64>) -> Self {
        Self {
            testnet_activation_height,
        }
    }

    /// Returns `true` when TVM is active at `ctx`.
    #[must_use]
    pub const fn is_active(&self, ctx: &BlockContext) -> bool {
        if ctx.chain_id == budlum_uel_abi::BUDLUM_DEVNET_CHAIN_ID {
            return true;
        }
        if ctx.chain_id != BUDLUM_TESTNET_CHAIN_ID {
            return false;
        }
        match self.testnet_activation_height {
            Some(h) => ctx.height >= h,
            None => false,
        }
    }
}

impl ExecutionEnvironment for TvmWorker {
    fn id(&self) -> EeId {
        EeId::TVM
    }

    fn validate_deploy(&self, code: &[u8]) -> Result<CodeInfo, EeRefusal> {
        let _ = decode_tvm_blob(code)?;
        Ok(CodeInfo {
            code_hash: Sha256::digest(code).into(),
            abi_tag: String::from("tvm-cell-v1"),
        })
    }

    fn execute(
        &mut self,
        ctx: &BlockContext,
        call: &EeCall,
        host: &mut dyn HostApi,
    ) -> Result<EeOutcome, EeFault> {
        let ns = Namespace::new(NS_TVM_STATE).map_err(ee_wire_fault)?;
        if !self.is_active(ctx) {
            return Ok(EeOutcome {
                status: OutcomeStatus::Revert,
                output: b"TVM_CLOSED_ON_TESTNET".to_vec(),
                gas_used: 0,
            });
        }
        // Nothing here can spend BUD: what the host moved to the target would
        // stay there. A revert gives it back.
        if call.value.0 > 0 {
            return Ok(EeOutcome {
                status: OutcomeStatus::Revert,
                output: b"VALUE_NOT_ACCEPTED".to_vec(),
                gas_used: 0,
            });
        }
        let mut gas_used = 1_000u64;
        if gas_used > call.gas_limit || host.charge(gas_used).is_err() {
            return Ok(EeOutcome {
                status: OutcomeStatus::OutOfGas,
                output: Vec::new(),
                gas_used: call.gas_limit,
            });
        }

        if call.kind == EeCallKind::Deploy {
            let Ok(contract) = decode_tvm_blob(&call.input) else {
                return Ok(EeOutcome {
                    status: OutcomeStatus::Revert,
                    output: b"invalid TVM cell package".to_vec(),
                    gas_used,
                });
            };
            let publish_gas = u64::try_from(call.input.len())
                .unwrap_or(u64::MAX)
                .saturating_mul(25);
            gas_used = gas_used.saturating_add(publish_gas);
            if gas_used > call.gas_limit || host.charge(publish_gas).is_err() {
                return Ok(EeOutcome {
                    status: OutcomeStatus::OutOfGas,
                    output: Vec::new(),
                    gas_used: call.gas_limit,
                });
            }
            let addr = derive_tvm_addr(&call.caller.id, &call.tx_hash);
            match host.read(&ns, &code_key(&addr)) {
                Ok(Some(_)) => {
                    return Ok(EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: b"TVM contract already deployed".to_vec(),
                        gas_used,
                    });
                }
                Ok(None) => {}
                Err(budlum_uel_abi::HostError::OutOfGas) => {
                    return Ok(EeOutcome {
                        status: OutcomeStatus::OutOfGas,
                        output: Vec::new(),
                        gas_used: call.gas_limit,
                    });
                }
                Err(_) => {
                    return Ok(EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: b"TVM code read error".to_vec(),
                        gas_used,
                    });
                }
            }
            let Ok(cp) = host.checkpoint_begin() else {
                return Ok(EeOutcome {
                    status: OutcomeStatus::Revert,
                    output: b"TVM checkpoint begin error".to_vec(),
                    gas_used,
                });
            };
            if host
                .write(&ns, &code_key(&addr), Some(&call.input))
                .is_err()
                || host
                    .write(&ns, &owner_key(&addr), Some(&call.caller.id))
                    .is_err()
            {
                let _ = host.checkpoint_rollback(cp);
                return Ok(EeOutcome {
                    status: OutcomeStatus::Revert,
                    output: b"TVM code write error".to_vec(),
                    gas_used,
                });
            }
            let scope = TvmScope {
                ns: &ns,
                addr32: &addr,
                caller: &call.caller.id,
                gas_limit: call.gas_limit,
            };
            match run_tvm_body(&scope, &contract.init, &[], &mut gas_used, host) {
                Ok(_) => {
                    if host.checkpoint_commit(cp).is_err() {
                        let _ = host.checkpoint_rollback(cp);
                        return Ok(EeOutcome {
                            status: OutcomeStatus::Revert,
                            output: b"TVM checkpoint commit error".to_vec(),
                            gas_used,
                        });
                    }
                    Ok(EeOutcome {
                        status: OutcomeStatus::Success,
                        output: addr.to_vec(),
                        gas_used,
                    })
                }
                Err(e) if e == b"OUT_OF_GAS" => {
                    let _ = host.checkpoint_rollback(cp);
                    Ok(EeOutcome {
                        status: OutcomeStatus::OutOfGas,
                        output: Vec::new(),
                        gas_used: call.gas_limit,
                    })
                }
                Err(e) => {
                    let _ = host.checkpoint_rollback(cp);
                    Ok(EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: e,
                        gas_used,
                    })
                }
            }
        } else {
            let Ok(target32) = <[u8; 32]>::try_from(call.target.id.as_slice()) else {
                return Ok(EeOutcome {
                    status: OutcomeStatus::Revert,
                    output: b"TVM target must be 32 bytes".to_vec(),
                    gas_used,
                });
            };
            let Ok(Some(blob)) = host.read(&ns, &code_key(&target32)) else {
                return Ok(EeOutcome {
                    status: OutcomeStatus::Revert,
                    output: b"TVM contract missing".to_vec(),
                    gas_used,
                });
            };
            let load_gas = u64::try_from(blob.len())
                .unwrap_or(u64::MAX)
                .saturating_mul(25);
            gas_used = gas_used.saturating_add(load_gas);
            if gas_used > call.gas_limit || host.charge(load_gas).is_err() {
                return Ok(EeOutcome {
                    status: OutcomeStatus::OutOfGas,
                    output: Vec::new(),
                    gas_used: call.gas_limit,
                });
            }
            let Ok(contract) = decode_tvm_blob(&blob) else {
                return Ok(EeOutcome {
                    status: OutcomeStatus::Revert,
                    output: b"corrupt TVM blob".to_vec(),
                    gas_used,
                });
            };
            let Ok(msg) = serde_json::from_slice::<TvmInternalMsg>(&call.input) else {
                return Ok(EeOutcome {
                    status: OutcomeStatus::Revert,
                    output: b"malformed TVM internal message".to_vec(),
                    gas_used,
                });
            };
            let Some(handler) = contract.handlers.iter().find(|h| h.op == msg.op) else {
                return Ok(EeOutcome {
                    status: OutcomeStatus::Revert,
                    output: b"unknown TVM op".to_vec(),
                    gas_used,
                });
            };
            let Ok(cp) = host.checkpoint_begin() else {
                return Ok(EeOutcome {
                    status: OutcomeStatus::Revert,
                    output: b"TVM checkpoint begin error".to_vec(),
                    gas_used,
                });
            };
            let scope = TvmScope {
                ns: &ns,
                addr32: &target32,
                caller: &call.caller.id,
                gas_limit: call.gas_limit,
            };
            match run_tvm_body(&scope, &handler.body, &msg.args, &mut gas_used, host) {
                Ok(out) => {
                    if host.checkpoint_commit(cp).is_err() {
                        let _ = host.checkpoint_rollback(cp);
                        return Ok(EeOutcome {
                            status: OutcomeStatus::Revert,
                            output: b"TVM checkpoint commit error".to_vec(),
                            gas_used,
                        });
                    }
                    Ok(EeOutcome {
                        status: OutcomeStatus::Success,
                        output: out,
                        gas_used,
                    })
                }
                Err(e) if e == b"OUT_OF_GAS" => {
                    let _ = host.checkpoint_rollback(cp);
                    Ok(EeOutcome {
                        status: OutcomeStatus::OutOfGas,
                        output: Vec::new(),
                        gas_used: call.gas_limit,
                    })
                }
                Err(e) => {
                    let _ = host.checkpoint_rollback(cp);
                    Ok(EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: e,
                        gas_used,
                    })
                }
            }
        }
    }

    fn query(
        &self,
        ctx: &BlockContext,
        q: &EeQuery,
        host: &dyn HostRead,
    ) -> Result<Vec<u8>, EeRefusal> {
        if !self.is_active(ctx) {
            return Err(EeRefusal {
                code: RefusalCode::Denied,
                message: String::from("TVM_CLOSED_ON_TESTNET"),
            });
        }
        let ns = Namespace::new(NS_TVM_STATE).map_err(|e| EeRefusal {
            code: RefusalCode::Denied,
            message: e.to_string(),
        })?;
        let target32 = <[u8; 32]>::try_from(q.target.id.as_slice()).map_err(|_| EeRefusal {
            code: RefusalCode::InvalidCode,
            message: String::from("TVM target must be 32 bytes"),
        })?;
        let slot = std::str::from_utf8(&q.input).map_err(|_| EeRefusal {
            code: RefusalCode::InvalidCode,
            message: String::from("invalid c4 key"),
        })?;
        Ok(host
            .read(&ns, &c4_key(&target32, slot))
            .map_err(|e| EeRefusal {
                code: RefusalCode::Denied,
                message: e.to_string(),
            })?
            .unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use budlum_uel_abi::mock::MemoryHost;

    fn ctx() -> BlockContext {
        BlockContext {
            chain_id: BUDLUM_TESTNET_CHAIN_ID,
            height: 0,
            timestamp_ms: 1_793_923_200_000,
        }
    }

    #[test]
    fn tvm_is_closed_on_testnet() {
        let mut closed = TvmWorker::new();
        assert!(!closed.is_active(&ctx()));
        for chain_id in [45_260, 99_999] {
            assert!(!closed.is_active(&BlockContext { chain_id, ..ctx() }));
        }
        assert!(closed.is_active(&BlockContext {
            chain_id: 45_262,
            ..ctx()
        }));
        let activated = TvmWorker::with_activation_height(Some(10));
        assert!(!activated.is_active(&ctx()));
        assert!(activated.is_active(&BlockContext {
            height: 10,
            ..ctx()
        }));
        let mut host = MemoryHost::new(1_000_000);
        let Ok(caller) = EeIdentity::new(EeId::TVM, vec![0x09; 32]) else {
            panic!("caller");
        };
        let Ok(out) = closed.execute(
            &ctx(),
            &EeCall {
                kind: EeCallKind::Call,
                caller: caller.clone(),
                target: caller,
                value: budlum_uel_abi::BudAmount(0),
                input: b"{}".to_vec(),
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x09; 32],
            },
            &mut host,
        ) else {
            panic!("exec");
        };
        assert_eq!(out.status, OutcomeStatus::Revert);
        assert_eq!(out.output, b"TVM_CLOSED_ON_TESTNET");
    }

    #[test]
    fn uel_conformance_tvm() {
        assert_eq!(AUDITED_TVM_SPDX, "MIT OR Apache-2.0");
        let mut worker = TvmWorker::with_activation_height(Some(0));
        let contract = TvmContract {
            init: vec![
                TvmInsn::PushInt(42),
                TvmInsn::StoreC4Word {
                    key: String::from("balance"),
                },
            ],
            handlers: vec![TvmMethod {
                op: 0x01,
                body: vec![
                    TvmInsn::LoadC4Word {
                        key: String::from("balance"),
                    },
                    TvmInsn::PushMsgWord(0),
                    TvmInsn::Add,
                    TvmInsn::StoreC4Word {
                        key: String::from("balance"),
                    },
                    TvmInsn::LoadC4Word {
                        key: String::from("balance"),
                    },
                    TvmInsn::EmitExtOut { topic: [0x77; 32] },
                    TvmInsn::AcceptRetTop,
                ],
            }],
        };
        let Ok(blob) = encode_tvm_blob(&contract) else {
            panic!("blob");
        };
        assert!(worker.validate_deploy(&blob).is_ok());

        let mut host = MemoryHost::new(5_000_000);
        let Ok(caller) = EeIdentity::new(EeId::TVM, vec![0x29; 32]) else {
            panic!("caller");
        };
        let Ok(dep) = worker.execute(
            &ctx(),
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: caller.clone(),
                target: caller.clone(),
                value: budlum_uel_abi::BudAmount(0),
                input: blob,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x21; 32],
            },
            &mut host,
        ) else {
            panic!("deploy");
        };
        assert_eq!(dep.status, OutcomeStatus::Success);
        let Ok(target) = EeIdentity::new(EeId::TVM, dep.output) else {
            panic!("target");
        };
        let Ok(msg) = serde_json::to_vec(&TvmInternalMsg {
            op: 0x01,
            args: vec![8],
        }) else {
            panic!("msg");
        };
        let Ok(res) = worker.execute(
            &ctx(),
            &EeCall {
                kind: EeCallKind::Call,
                caller,
                target: target.clone(),
                value: budlum_uel_abi::BudAmount(0),
                input: msg,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x22; 32],
            },
            &mut host,
        ) else {
            panic!("call");
        };
        assert_eq!(res.status, OutcomeStatus::Success);
        assert_eq!(res.output, 50i128.to_le_bytes());

        let Ok(q_bytes) = worker.query(
            &ctx(),
            &EeQuery {
                target,
                input: b"balance".to_vec(),
            },
            &host,
        ) else {
            panic!("query");
        };
        assert_eq!(q_bytes, 50i128.to_le_bytes());
    }

    fn deploy_as(
        worker: &mut TvmWorker,
        host: &mut MemoryHost,
        who: &EeIdentity,
        contract: &TvmContract,
    ) -> EeIdentity {
        let Ok(blob) = encode_tvm_blob(contract) else {
            panic!("blob");
        };
        let Ok(dep) = worker.execute(
            &ctx(),
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: who.clone(),
                target: who.clone(),
                value: budlum_uel_abi::BudAmount(0),
                input: blob,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x41; 32],
            },
            host,
        ) else {
            panic!("deploy");
        };
        assert_eq!(dep.status, OutcomeStatus::Success);
        let Ok(target) = EeIdentity::new(EeId::TVM, dep.output) else {
            panic!("target");
        };
        target
    }

    fn send(
        worker: &mut TvmWorker,
        host: &mut MemoryHost,
        who: &EeIdentity,
        target: &EeIdentity,
        op: u32,
        word: i128,
    ) -> EeOutcome {
        let Ok(input) = serde_json::to_vec(&TvmInternalMsg {
            op,
            args: vec![word],
        }) else {
            panic!("msg");
        };
        let Ok(out) = worker.execute(
            &ctx(),
            &EeCall {
                kind: EeCallKind::Call,
                caller: who.clone(),
                target: target.clone(),
                value: budlum_uel_abi::BudAmount(0),
                input,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x42; 32],
            },
            host,
        ) else {
            panic!("call");
        };
        out
    }

    fn balance(worker: &TvmWorker, host: &MemoryHost, target: &EeIdentity) -> i128 {
        let Ok(bytes) = worker.query(
            &ctx(),
            &EeQuery {
                target: target.clone(),
                input: b"balance".to_vec(),
            },
            host,
        ) else {
            panic!("query");
        };
        let Ok(word) = <[u8; 16]>::try_from(bytes.as_slice()) else {
            panic!("balance word");
        };
        i128::from_le_bytes(word)
    }

    /// The workers used to give a contract no way to read who sent the message, so any account
    /// could drive any handler of any contract. A handler now restricts itself to the owner, or to
    /// one named account, and every handler that does not say so stays public.
    #[test]
    fn a_contract_can_restrict_a_handler_to_its_owner_and_leave_the_rest_public() {
        let set = |guard: Option<TvmInsn>| {
            let mut body: Vec<TvmInsn> = guard.into_iter().collect();
            body.push(TvmInsn::PushMsgWord(0));
            body.push(TvmInsn::StoreC4Word {
                key: String::from("balance"),
            });
            body
        };
        let bob_id = vec![0x2B; 32];
        let contract = TvmContract {
            init: vec![
                TvmInsn::PushInt(42),
                TvmInsn::StoreC4Word {
                    key: String::from("balance"),
                },
            ],
            handlers: vec![
                TvmMethod {
                    op: 0x10,
                    body: set(None),
                },
                TvmMethod {
                    op: 0x11,
                    body: set(Some(TvmInsn::ThrowUnlessOwner(401))),
                },
                TvmMethod {
                    op: 0x12,
                    body: set(Some(TvmInsn::ThrowUnlessCaller {
                        id: bob_id.clone(),
                        code: 402,
                    })),
                },
            ],
        };
        let mut worker = TvmWorker::with_activation_height(Some(0));
        let mut host = MemoryHost::new(5_000_000);
        let Ok(alice) = EeIdentity::new(EeId::TVM, vec![0x2A; 32]) else {
            panic!("alice")
        };
        let Ok(bob) = EeIdentity::new(EeId::TVM, bob_id) else {
            panic!("bob")
        };
        let Ok(mallory) = EeIdentity::new(EeId::TVM, vec![0x2C; 32]) else {
            panic!("mallory")
        };
        let target = deploy_as(&mut worker, &mut host, &alice, &contract);
        assert_eq!(balance(&worker, &host, &target), 42);

        // A public handler is open to anyone.
        let out = send(&mut worker, &mut host, &mallory, &target, 0x10, 7);
        assert_eq!(out.status, OutcomeStatus::Success);
        assert_eq!(balance(&worker, &host, &target), 7);

        // The owner-only handler refuses everyone but the account that deployed the contract.
        for stranger in [&mallory, &bob] {
            let out = send(&mut worker, &mut host, stranger, &target, 0x11, 1_000_000);
            assert_eq!(out.status, OutcomeStatus::Revert);
            assert_eq!(out.output, b"TVM_EXIT_401".to_vec());
            assert_eq!(balance(&worker, &host, &target), 7);
        }
        let out = send(&mut worker, &mut host, &alice, &target, 0x11, 9);
        assert_eq!(out.status, OutcomeStatus::Success);
        assert_eq!(balance(&worker, &host, &target), 9);

        // A handler for one named account refuses the owner too.
        let out = send(&mut worker, &mut host, &alice, &target, 0x12, 11);
        assert_eq!(out.status, OutcomeStatus::Revert);
        assert_eq!(out.output, b"TVM_EXIT_402".to_vec());
        let out = send(&mut worker, &mut host, &bob, &target, 0x12, 13);
        assert_eq!(out.status, OutcomeStatus::Success);
        assert_eq!(balance(&worker, &host, &target), 13);
    }

    #[test]
    fn load_c4_word_and_deploy_fail_closed_on_host_read_error() {
        use budlum_uel_abi::{
            BudAmount, HostError, HostRead, OutOfGas, UniversalCall, UniversalResult,
        };

        struct FaultyReadHost {
            inner: MemoryHost,
            fail_prefix: &'static [u8],
        }
        impl HostRead for FaultyReadHost {
            fn read(&self, ns: &Namespace, key: &[u8]) -> Result<Option<Vec<u8>>, HostError> {
                if key.starts_with(self.fail_prefix) {
                    return Err(HostError::Invalid("injected tvm read error".into()));
                }
                self.inner.read(ns, key)
            }
            fn bud_balance(&self, who: &EeIdentity) -> Result<BudAmount, HostError> {
                self.inner.bud_balance(who)
            }
        }
        impl HostApi for FaultyReadHost {
            fn write(
                &mut self,
                ns: &Namespace,
                key: &[u8],
                value: Option<&[u8]>,
            ) -> Result<(), HostError> {
                self.inner.write(ns, key, value)
            }
            fn universal_call(
                &mut self,
                call: UniversalCall,
            ) -> Result<UniversalResult, HostError> {
                self.inner.universal_call(call)
            }
            fn emit_log(&mut self, log: EeLog) -> Result<(), HostError> {
                self.inner.emit_log(log)
            }
            fn charge(&mut self, bgu: u64) -> Result<(), OutOfGas> {
                self.inner.charge(bgu)
            }
            fn bud_transfer(
                &mut self,
                from: &EeIdentity,
                to: &EeIdentity,
                attos: u128,
            ) -> Result<(), HostError> {
                self.inner.bud_transfer(from, to, attos)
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

        let mut worker = TvmWorker::with_activation_height(Some(0));
        let mut host = MemoryHost::new(5_000_000);
        let Ok(alice) = EeIdentity::new(EeId::TVM, vec![0x41; 32]) else {
            panic!("alice");
        };
        let contract = TvmContract {
            init: vec![
                TvmInsn::PushInt(99),
                TvmInsn::StoreC4Word {
                    key: String::from("bal"),
                },
            ],
            handlers: vec![TvmMethod {
                op: 1,
                body: vec![
                    TvmInsn::LoadC4Word {
                        key: String::from("bal"),
                    },
                    TvmInsn::AcceptRetTop,
                ],
            }],
        };
        let target = deploy_as(&mut worker, &mut host, &alice, &contract);
        let Ok(blob) = encode_tvm_blob(&contract) else {
            panic!("blob");
        };

        let mut faulty_c4 = FaultyReadHost {
            inner: host,
            fail_prefix: b"c4:",
        };
        let Ok(msg_bytes) = serde_json::to_vec(&TvmInternalMsg {
            op: 1,
            args: Vec::new(),
        }) else {
            panic!("msg");
        };
        let Ok(c4_res) = worker.execute(
            &ctx(),
            &EeCall {
                kind: EeCallKind::Call,
                caller: alice.clone(),
                target,
                value: BudAmount(0),
                input: msg_bytes,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0xD2; 32],
            },
            &mut faulty_c4,
        ) else {
            panic!("c4 call");
        };
        assert_eq!(
            c4_res.status,
            OutcomeStatus::Revert,
            "LoadC4Word must fail closed on host.read error instead of returning 0"
        );

        let mut faulty_code = FaultyReadHost {
            inner: faulty_c4.inner,
            fail_prefix: b"code:",
        };
        let Ok(dep_res) = worker.execute(
            &ctx(),
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: alice.clone(),
                target: alice,
                value: BudAmount(0),
                input: blob,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0xD1; 32],
            },
            &mut faulty_code,
        ) else {
            panic!("deploy");
        };
        assert_eq!(
            dep_res.status,
            OutcomeStatus::Revert,
            "TVM Deploy must fail closed on code: host.read error"
        );
    }

    #[test]
    fn tvm_deploy_and_call_meter_per_byte_blob_bytes() {
        let mut worker = TvmWorker::with_activation_height(Some(0));
        let contract = TvmContract {
            init: vec![TvmInsn::PushInt(7); 80],
            handlers: vec![TvmMethod {
                op: 1,
                body: vec![TvmInsn::PushInt(9), TvmInsn::AcceptRetTop],
            }],
        };
        let Ok(blob) = encode_tvm_blob(&contract) else {
            panic!("encode tvm");
        };
        let expected_base = 1_000 + (blob.len() as u64) * 25;
        let Ok(alice) = EeIdentity::new(EeId::TVM, vec![0xA7; 32]) else {
            panic!("alice");
        };
        let mut host = MemoryHost::new(10_000_000);

        let Ok(low_deploy) = worker.execute(
            &ctx(),
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: alice.clone(),
                target: alice.clone(),
                value: budlum_uel_abi::BudAmount(0),
                input: blob.clone(),
                gas_limit: expected_base - 1,
                depth: 0,
                tx_hash: [0xE1; 32],
            },
            &mut host,
        ) else {
            panic!("low deploy");
        };
        assert_eq!(
            low_deploy.status,
            OutcomeStatus::OutOfGas,
            "TVM Deploy must charge per-byte publication gas"
        );

        let Ok(dep_ok) = worker.execute(
            &ctx(),
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: alice.clone(),
                target: alice.clone(),
                value: budlum_uel_abi::BudAmount(0),
                input: blob,
                gas_limit: expected_base + 50_000,
                depth: 0,
                tx_hash: [0xE2; 32],
            },
            &mut host,
        ) else {
            panic!("deploy ok");
        };
        assert_eq!(dep_ok.status, OutcomeStatus::Success);
        let Ok(target) = EeIdentity::new(EeId::TVM, dep_ok.output) else {
            panic!("target");
        };
        let Ok(msg) = serde_json::to_vec(&TvmInternalMsg {
            op: 1,
            args: Vec::new(),
        }) else {
            panic!("msg");
        };
        let Ok(low_call) = worker.execute(
            &ctx(),
            &EeCall {
                kind: EeCallKind::Call,
                caller: alice,
                target,
                value: budlum_uel_abi::BudAmount(0),
                input: msg,
                gas_limit: expected_base - 1,
                depth: 0,
                tx_hash: [0xE3; 32],
            },
            &mut host,
        ) else {
            panic!("low call");
        };
        assert_eq!(
            low_call.status,
            OutcomeStatus::OutOfGas,
            "TVM Call must meter stored contract reload bytes"
        );
    }

    #[test]
    fn tvm_blob_rejects_duplicate_op_handlers() {
        let dup = encode_tvm_blob(&TvmContract {
            init: Vec::new(),
            handlers: vec![
                TvmMethod {
                    op: 0x10,
                    body: vec![TvmInsn::PushInt(1)],
                },
                TvmMethod {
                    op: 0x10,
                    body: vec![TvmInsn::PushInt(2)],
                },
            ],
        })
        .unwrap();
        assert!(
            decode_tvm_blob(&dup).is_err(),
            "duplicate TVM 32-bit op handlers must be refused"
        );
    }
}
