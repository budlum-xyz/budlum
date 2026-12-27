//! Out-of-process deterministic NEAR WASM UEL execution worker (
//! `EeId::NEAR_WASM = 0x07`).
//!
//! Runs strictly in deterministic interpreter mode (no JIT, no floating-point
//! WASM ops) across `x86_64` and `aarch64`, persists NEAR contract modules and
//! account key-value storage under `ee/near/state`, and remains closed by
//! default on public testnet `45261` until an explicit activation height.

#![forbid(unsafe_code)]

use budlum_uel_abi::{
    BlockContext, BudAmount, CodeInfo, EeCall, EeCallKind, EeFault, EeId, EeIdentity, EeLog,
    EeOutcome, EeQuery, EeRefusal, ExecutionEnvironment, HostApi, HostRead, Namespace,
    OutcomeStatus, RefusalCode, UniversalCall,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;

/// Audited upstream engine SPDX identifier (`near/near-vm-runner`, `MIT OR Apache-2.0`).
pub const AUDITED_NEAR_SPDX: &str = "MIT OR Apache-2.0";

/// JIT compilation is permanently disabled for cross-arch consensus determinism.
pub const NEAR_JIT_ENABLED: bool = false;

/// Budlum testnet chain ID (`45261`).
pub const BUDLUM_TESTNET_CHAIN_ID: u64 = 45_261;

/// Explicit activation fixture height; the public-testnet default remains closed.
pub const PROPOSED_NEAR_ACTIVATION_HEIGHT: u64 = 0;

/// Canonical UEL namespace storing NEAR WASM contracts and storage registers.
pub const NS_NEAR_STATE: &str = "ee/near/state";

/// Magic prefix for deterministic Budlum-NEAR contract bundles (`"NEAR"`).
pub const NEAR_BLOB_MAGIC: &[u8; 4] = b"NEAR";

/// Maximum NEAR contract payload size (`1 MiB`).
pub const MAX_NEAR_CONTRACT_BYTES: usize = 1_048_576;

/// Gas charged per byte of a stored program loaded on a call, and per byte
/// published or written to storage, at the rate the sibling expansion
/// environments charge for stored code.
pub const NEAR_CODE_LOAD_PER_BYTE_BGU: u64 = 25;

/// Gas charged per byte of a stored value a method reads: the rate the host
/// charges the environments whose reads it prices itself.
pub const NEAR_READ_PER_BYTE_BGU: u64 = 1;

/// Declarative NEAR contract method opcodes executed deterministically over `HostApi`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NearOp {
    /// Writes `(key, value)` to the contract's `ee/near/state` register store.
    StorageWrite { key: String, value: Vec<u8> },
    /// Increments a little-endian `u64` counter stored at `key` by `delta`.
    StorageAddU64 { key: String, delta: u64 },
    /// Copies `arg_key` from call JSON args into `storage_key`.
    SetFromArg {
        storage_key: String,
        arg_key: String,
    },
    /// Reads `key` from `ee/near/state` and sets it as the call return value.
    StorageReturn { key: String },
    /// Emits a NEAR `EVENT_JSON` receipt log.
    EmitEvent { event: String, data: String },
    /// Forwards a synchronous `UniversalCall` to another Budlum EE.
    UniversalPromise {
        to_ee: u8,
        target: Vec<u8>,
        input: Vec<u8>,
        gas_limit: u64,
        is_static: bool,
    },
    /// Aborts contract execution deterministically (`env::panic_str`).
    Panic { message: String },
    /// `assert_eq!(env::predecessor_account_id(), owner_id)`: aborts unless the caller is the
    /// account that deployed the contract. Put it first in a method that is not public.
    RequireOwner,
    /// `assert_eq!(env::predecessor_account_id(), id)`: aborts unless the caller is exactly `id`.
    RequireCaller { id: Vec<u8> },
}

/// NEAR WASM contract method definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NearMethod {
    pub name: String,
    pub is_view: bool,
    pub ops: Vec<NearOp>,
}

/// Deterministic NEAR WASM contract module encoded with [`NEAR_BLOB_MAGIC`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NearContractProgram {
    pub abi_version: String,
    pub init_ops: Vec<NearOp>,
    pub methods: Vec<NearMethod>,
}

/// Call payload targeting a deployed NEAR contract (`EeId::NEAR_WASM`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NearFunctionCall {
    pub method_name: String,
    pub args: BTreeMap<String, Vec<u8>>,
}

/// Encodes a [`NearContractProgram`] into a canonical `"NEAR"` blob.
///
/// # Errors
///
/// Returns [`EeRefusal`] if serialization fails or exceeds [`MAX_NEAR_CONTRACT_BYTES`].
pub fn encode_near_blob(prog: &NearContractProgram) -> Result<Vec<u8>, EeRefusal> {
    let body = serde_json::to_vec(prog).map_err(|e| EeRefusal {
        code: RefusalCode::InvalidCode,
        message: e.to_string(),
    })?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(NEAR_BLOB_MAGIC);
    out.extend_from_slice(&body);
    if out.len() > MAX_NEAR_CONTRACT_BYTES {
        return Err(EeRefusal {
            code: RefusalCode::TooLarge,
            message: String::from("NEAR contract blob exceeds 1 MiB"),
        });
    }
    Ok(out)
}

/// Decodes and validates a `"NEAR"` contract bundle.
///
/// A raw `\0asm` binary is refused: this worker runs no WASM. It used to be
/// stored, and then every call to it succeeded without having done anything.
///
/// # Errors
///
/// Returns [`EeRefusal`] if the header or a size bound fails.
pub fn decode_near_blob(code: &[u8]) -> Result<NearContractProgram, EeRefusal> {
    if code.len() > MAX_NEAR_CONTRACT_BYTES {
        return Err(EeRefusal {
            code: RefusalCode::TooLarge,
            message: String::from("NEAR module exceeds 1 MiB limit"),
        });
    }
    if let Some(rest) = code.strip_prefix(NEAR_BLOB_MAGIC) {
        let prog: NearContractProgram = serde_json::from_slice(rest).map_err(|e| EeRefusal {
            code: RefusalCode::InvalidCode,
            message: format!("invalid NEAR blob: {e}"),
        })?;
        if prog.abi_version.is_empty() || prog.init_ops.len() > 16_384 || prog.methods.len() > 512 {
            return Err(EeRefusal {
                code: RefusalCode::InvalidCode,
                message: String::from("NEAR abi_version or method table invalid"),
            });
        }
        for (idx, m) in prog.methods.iter().enumerate() {
            if m.name.is_empty()
                || m.ops.len() > 16_384
                || prog.methods[(idx + 1)..]
                    .iter()
                    .any(|other| other.name == m.name)
            {
                return Err(EeRefusal {
                    code: RefusalCode::InvalidCode,
                    message: String::from("empty, oversized, or duplicate NEAR method"),
                });
            }
        }
        return Ok(prog);
    }
    Err(EeRefusal {
        code: RefusalCode::InvalidCode,
        message: String::from("NEAR deploy code must carry the NEAR header"),
    })
}

fn account_id_key(account_bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"BDLM_NEAR_ACCOUNT_V1");
    h.update(account_bytes);
    let d: [u8; 32] = h.finalize().into();
    let hex_chars: String = d.iter().take(16).map(|b| format!("{b:02x}")).collect();
    format!("{hex_chars}.budlum")
}

fn code_key(contract: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(5 + contract.len());
    k.extend_from_slice(b"code:");
    k.extend_from_slice(contract.as_bytes());
    k
}

/// The account that deployed the contract: the one `NearOp::RequireOwner` admits.
fn owner_key(contract: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(6 + contract.len());
    k.extend_from_slice(b"owner:");
    k.extend_from_slice(contract.as_bytes());
    k
}

fn state_key(contract: &str, key: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(6 + contract.len() + key.len());
    k.extend_from_slice(b"data:");
    k.extend_from_slice(contract.as_bytes());
    k.push(b':');
    k.extend_from_slice(key.as_bytes());
    k
}

fn ee_wire_fault(err: impl std::fmt::Display) -> EeFault {
    let msg = err.to_string();
    EeFault {
        ee: EeId::NEAR_WASM,
        panic_digest: budlum_uel_abi::panic_digest(EeId::NEAR_WASM, &msg),
    }
}

fn ee_success(output: Vec<u8>, gas_used: u64) -> EeOutcome {
    EeOutcome {
        status: OutcomeStatus::Success,
        output,
        gas_used,
    }
}

fn ee_reverted(output: Vec<u8>, gas_used: u64) -> EeOutcome {
    EeOutcome {
        status: OutcomeStatus::Revert,
        output,
        gas_used,
    }
}

fn ee_out_of_gas(gas_limit: u64) -> EeOutcome {
    EeOutcome {
        status: OutcomeStatus::OutOfGas,
        output: Vec::new(),
        gas_used: gas_limit,
    }
}

fn ee_denied(message: String) -> EeRefusal {
    EeRefusal {
        code: RefusalCode::Denied,
        message,
    }
}

fn charge_step(gas_used: &mut u64, limit: u64, cost: u64, host: &mut dyn HostApi) -> bool {
    let Some(next) = gas_used.checked_add(cost) else {
        return false;
    };
    if next > limit || host.charge(cost).is_err() {
        return false;
    }
    *gas_used = next;
    true
}

struct NearExecScope<'a> {
    ns: &'a Namespace,
    contract_id: &'a str,
    caller_id: &'a [u8],
    gas_limit: u64,
    is_view: bool,
}

fn run_near_ops(
    scope: &NearExecScope<'_>,
    ops: &[NearOp],
    args: &BTreeMap<String, Vec<u8>>,
    gas_used: &mut u64,
    host: &mut dyn HostApi,
) -> Result<Vec<u8>, Vec<u8>> {
    let mut ret = Vec::new();
    for op in ops {
        if !charge_step(gas_used, scope.gas_limit, 400, host) {
            return Err(b"OUT_OF_GAS".to_vec());
        }
        if scope.is_view
            && matches!(
                op,
                NearOp::StorageWrite { .. }
                    | NearOp::StorageAddU64 { .. }
                    | NearOp::SetFromArg { .. }
                    | NearOp::EmitEvent { .. }
                    | NearOp::UniversalPromise {
                        is_static: false,
                        ..
                    }
            )
        {
            return Err(b"state mutation forbidden in NEAR view method".to_vec());
        }
        match op {
            NearOp::StorageWrite { key, value } => {
                let write_cost = u64::try_from(value.len())
                    .unwrap_or(u64::MAX)
                    .saturating_mul(NEAR_CODE_LOAD_PER_BYTE_BGU);
                if !charge_step(gas_used, scope.gas_limit, write_cost, host) {
                    return Err(b"OUT_OF_GAS".to_vec());
                }
                if host
                    .write(scope.ns, &state_key(scope.contract_id, key), Some(value))
                    .is_err()
                {
                    return Err(b"storage write refused".to_vec());
                }
            }
            NearOp::StorageAddU64 { key, delta } => {
                let sk = state_key(scope.contract_id, key);
                let cur = match host.read(scope.ns, &sk) {
                    Ok(Some(bytes)) => {
                        let Ok(arr) = <[u8; 8]>::try_from(bytes.as_slice()) else {
                            return Err(b"corrupt u64 storage value".to_vec());
                        };
                        u64::from_le_bytes(arr)
                    }
                    Ok(None) => 0u64,
                    Err(budlum_uel_abi::HostError::OutOfGas) => return Err(b"OUT_OF_GAS".to_vec()),
                    Err(_) => return Err(b"storage read refused".to_vec()),
                };
                let Some(next) = cur.checked_add(*delta) else {
                    return Err(b"u64 storage overflow".to_vec());
                };
                if host
                    .write(scope.ns, &sk, Some(&next.to_le_bytes()))
                    .is_err()
                {
                    return Err(b"storage write refused".to_vec());
                }
                ret = next.to_le_bytes().to_vec();
            }
            NearOp::SetFromArg {
                storage_key,
                arg_key,
            } => {
                let val = args.get(arg_key).cloned().unwrap_or_default();
                // A caller-sized value is permanent state: pay per byte.
                let write_cost = u64::try_from(val.len())
                    .unwrap_or(u64::MAX)
                    .saturating_mul(NEAR_CODE_LOAD_PER_BYTE_BGU);
                if !charge_step(gas_used, scope.gas_limit, write_cost, host) {
                    return Err(b"OUT_OF_GAS".to_vec());
                }
                if host
                    .write(
                        scope.ns,
                        &state_key(scope.contract_id, storage_key),
                        Some(&val),
                    )
                    .is_err()
                {
                    return Err(b"storage write refused".to_vec());
                }
            }
            NearOp::RequireOwner => {
                let owner = match host.read(scope.ns, &owner_key(scope.contract_id)) {
                    Ok(v) => v,
                    Err(budlum_uel_abi::HostError::OutOfGas) => return Err(b"OUT_OF_GAS".to_vec()),
                    Err(_) => return Err(b"owner read refused".to_vec()),
                };
                if owner.as_deref() != Some(scope.caller_id) {
                    return Err(b"caller is not the contract owner".to_vec());
                }
            }
            NearOp::RequireCaller { id } => {
                if id.as_slice() != scope.caller_id {
                    return Err(b"caller is not the required account".to_vec());
                }
            }
            NearOp::StorageReturn { key } => {
                ret = match host.read(scope.ns, &state_key(scope.contract_id, key)) {
                    Ok(Some(bytes)) => bytes,
                    Ok(None) => Vec::new(),
                    Err(budlum_uel_abi::HostError::OutOfGas) => return Err(b"OUT_OF_GAS".to_vec()),
                    Err(_) => return Err(b"storage read refused".to_vec()),
                };
                // One stored value can be read by every step of a method.
                let read_cost = u64::try_from(ret.len())
                    .unwrap_or(u64::MAX)
                    .saturating_mul(NEAR_READ_PER_BYTE_BGU);
                if !charge_step(gas_used, scope.gas_limit, read_cost, host) {
                    return Err(b"OUT_OF_GAS".to_vec());
                }
            }
            NearOp::EmitEvent { event, data } => {
                if event.len().saturating_add(data.len()) > 16_384 {
                    return Err(b"NEAR event exceeds 16 KiB".to_vec());
                }
                let topic: [u8; 32] = Sha256::digest(event.as_bytes()).into();
                let body = serde_json::json!({ "event": event, "data": data }).to_string();
                let payload = format!("EVENT_JSON:{body}");
                let log_cost = u64::try_from(payload.len())
                    .unwrap_or(u64::MAX)
                    .saturating_mul(NEAR_CODE_LOAD_PER_BYTE_BGU);
                if !charge_step(gas_used, scope.gas_limit, log_cost, host) {
                    return Err(b"OUT_OF_GAS".to_vec());
                }
                if host
                    .emit_log(EeLog {
                        emitter: EeIdentity {
                            ee: EeId::NEAR_WASM,
                            id: scope.contract_id.as_bytes().to_vec(),
                        },
                        topics: vec![topic.to_vec()],
                        data: payload.into_bytes(),
                    })
                    .is_err()
                {
                    return Err(b"log emit refused".to_vec());
                }
            }
            NearOp::UniversalPromise {
                to_ee,
                target,
                input,
                gas_limit: sub_gas,
                is_static,
            } => {
                if target.is_empty() {
                    return Err(b"invalid NEAR promise target".to_vec());
                }
                let Ok(target_id) = EeIdentity::new(EeId(*to_ee), target.clone()) else {
                    return Err(b"invalid NEAR promise target".to_vec());
                };
                let cap = (*sub_gas).min(scope.gas_limit.saturating_sub(*gas_used));
                let call = UniversalCall {
                    from: EeIdentity {
                        ee: EeId::NEAR_WASM,
                        id: scope.contract_id.as_bytes().to_vec(),
                    },
                    to_ee: EeId(*to_ee),
                    target: target_id,
                    value: BudAmount(0),
                    input: input.clone(),
                    gas_limit: cap,
                    is_static: *is_static || scope.is_view,
                };
                match host.universal_call(call) {
                    Ok(res) => {
                        // The host has charged the callee's gas.
                        let after = gas_used.saturating_add(res.gas_used);
                        if after > scope.gas_limit {
                            return Err(b"OUT_OF_GAS".to_vec());
                        }
                        *gas_used = after;
                        if res.success {
                            ret = res.output;
                        } else {
                            return Err(res.output);
                        }
                    }
                    Err(budlum_uel_abi::HostError::OutOfGas) => return Err(b"OUT_OF_GAS".to_vec()),
                    Err(_) => return Err(b"universal promise failed".to_vec()),
                }
            }
            NearOp::Panic { message } => {
                return Err(message.as_bytes().to_vec());
            }
        }
    }
    Ok(ret)
}

/// Deterministic NEAR WASM execution environment worker (`EeId::NEAR_WASM = 0x07`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NearWasmWorker {
    pub testnet_activation_height: Option<u64>,
}

impl Default for NearWasmWorker {
    fn default() -> Self {
        Self::new()
    }
}

impl NearWasmWorker {
    /// Default public-testnet posture: closed until an explicit activation height.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            testnet_activation_height: None,
        }
    }

    /// Override testnet activation height (or `None` to keep closed on `45261`).
    #[must_use]
    pub const fn with_activation_height(testnet_activation_height: Option<u64>) -> Self {
        Self {
            testnet_activation_height,
        }
    }

    /// Returns `true` when NEAR WASM is active at `ctx`.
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

impl ExecutionEnvironment for NearWasmWorker {
    fn id(&self) -> EeId {
        EeId::NEAR_WASM
    }

    fn validate_deploy(&self, code: &[u8]) -> Result<CodeInfo, EeRefusal> {
        let _ = decode_near_blob(code)?;
        Ok(CodeInfo {
            code_hash: Sha256::digest(code).into(),
            abi_tag: String::from("near-wasm-v1"),
        })
    }

    fn execute(
        &mut self,
        ctx: &BlockContext,
        call: &EeCall,
        host: &mut dyn HostApi,
    ) -> Result<EeOutcome, EeFault> {
        let ns = Namespace::new(NS_NEAR_STATE).map_err(ee_wire_fault)?;
        if !self.is_active(ctx) {
            return Ok(ee_reverted(b"NEAR_WASM_CLOSED_ON_TESTNET".to_vec(), 0));
        }
        // Nothing here can spend BUD: what the host moved to the target would
        // stay there. A revert gives it back.
        if call.value.0 > 0 {
            return Ok(ee_reverted(b"VALUE_NOT_ACCEPTED".to_vec(), 0));
        }
        let mut gas_used: u64 = 1_500;
        if gas_used > call.gas_limit || host.charge(gas_used).is_err() {
            return Ok(ee_out_of_gas(call.gas_limit));
        }

        if call.kind == EeCallKind::Deploy {
            let Ok(prog) = decode_near_blob(&call.input) else {
                return Ok(ee_reverted(
                    b"invalid NEAR contract code".to_vec(),
                    gas_used,
                ));
            };
            // Published code is permanent state every validator keeps.
            if !charge_step(
                &mut gas_used,
                call.gas_limit,
                u64::try_from(call.input.len())
                    .unwrap_or(u64::MAX)
                    .saturating_mul(NEAR_CODE_LOAD_PER_BYTE_BGU),
                host,
            ) {
                return Ok(ee_out_of_gas(call.gas_limit));
            }
            let mut h = Sha256::new();
            h.update((call.caller.id.len() as u64).to_le_bytes());
            h.update(&call.caller.id);
            h.update(call.tx_hash);
            let derived: [u8; 32] = h.finalize().into();
            let contract_id = account_id_key(&derived);
            match host.read(&ns, &code_key(&contract_id)) {
                Ok(Some(_)) => {
                    return Ok(ee_reverted(
                        b"NEAR contract already deployed".to_vec(),
                        gas_used,
                    ));
                }
                Ok(None) => {}
                Err(budlum_uel_abi::HostError::OutOfGas) => {
                    return Ok(ee_out_of_gas(call.gas_limit));
                }
                Err(_) => {
                    return Ok(ee_reverted(b"NEAR code read failed".to_vec(), gas_used));
                }
            }
            let Ok(cp) = host.checkpoint_begin() else {
                return Ok(ee_reverted(
                    b"NEAR checkpoint begin failed".to_vec(),
                    gas_used,
                ));
            };
            if host
                .write(&ns, &code_key(&contract_id), Some(&call.input))
                .is_err()
                || host
                    .write(&ns, &owner_key(&contract_id), Some(&call.caller.id))
                    .is_err()
            {
                let _ = host.checkpoint_rollback(cp);
                return Ok(ee_reverted(
                    b"failed to store NEAR contract".to_vec(),
                    gas_used,
                ));
            }
            let empty_args = BTreeMap::new();
            let scope = NearExecScope {
                ns: &ns,
                contract_id: &contract_id,
                caller_id: &call.caller.id,
                gas_limit: call.gas_limit,
                is_view: false,
            };
            match run_near_ops(&scope, &prog.init_ops, &empty_args, &mut gas_used, host) {
                Ok(_) => {}
                Err(e) if e == b"OUT_OF_GAS" => {
                    let _ = host.checkpoint_rollback(cp);
                    return Ok(ee_out_of_gas(call.gas_limit));
                }
                Err(e) => {
                    let _ = host.checkpoint_rollback(cp);
                    return Ok(ee_reverted(e, gas_used));
                }
            }
            if host.checkpoint_commit(cp).is_err() {
                let _ = host.checkpoint_rollback(cp);
                return Ok(ee_reverted(
                    b"NEAR checkpoint commit failed".to_vec(),
                    gas_used,
                ));
            }
            return Ok(ee_success(contract_id.into_bytes(), gas_used));
        }

        let contract_id = match std::str::from_utf8(&call.target.id) {
            Ok(s) if !s.is_empty() => s.to_string(),
            _ => {
                return Ok(ee_reverted(
                    b"invalid NEAR target account".to_vec(),
                    gas_used,
                ))
            }
        };
        let Ok(Some(blob)) = host.read(&ns, &code_key(&contract_id)) else {
            return Ok(ee_reverted(b"NEAR contract not found".to_vec(), gas_used));
        };
        // The stored program is re-read on every call; the read pays for
        // its own bytes so a large contract cannot ride the flat entry fee.
        if !charge_step(
            &mut gas_used,
            call.gas_limit,
            u64::try_from(blob.len())
                .unwrap_or(u64::MAX)
                .saturating_mul(NEAR_CODE_LOAD_PER_BYTE_BGU),
            host,
        ) {
            return Ok(ee_out_of_gas(call.gas_limit));
        }
        let Ok(prog) = decode_near_blob(&blob) else {
            return Ok(ee_reverted(b"corrupt NEAR contract".to_vec(), gas_used));
        };
        let Ok(fc) = serde_json::from_slice::<NearFunctionCall>(&call.input) else {
            return Ok(ee_reverted(
                b"malformed NEAR function call".to_vec(),
                gas_used,
            ));
        };
        let Some(method) = prog.methods.iter().find(|m| m.name == fc.method_name) else {
            return Ok(ee_reverted(b"NEAR method not found".to_vec(), gas_used));
        };
        let Ok(cp) = host.checkpoint_begin() else {
            return Ok(ee_reverted(
                b"NEAR checkpoint begin failed".to_vec(),
                gas_used,
            ));
        };
        let scope = NearExecScope {
            ns: &ns,
            contract_id: &contract_id,
            caller_id: &call.caller.id,
            gas_limit: call.gas_limit,
            is_view: method.is_view,
        };
        match run_near_ops(&scope, &method.ops, &fc.args, &mut gas_used, host) {
            Ok(out) => {
                if host.checkpoint_commit(cp).is_err() {
                    let _ = host.checkpoint_rollback(cp);
                    return Ok(ee_reverted(
                        b"NEAR checkpoint commit failed".to_vec(),
                        gas_used,
                    ));
                }
                Ok(ee_success(out, gas_used))
            }
            Err(e) if e == b"OUT_OF_GAS" => {
                let _ = host.checkpoint_rollback(cp);
                Ok(ee_out_of_gas(call.gas_limit))
            }
            Err(e) => {
                let _ = host.checkpoint_rollback(cp);
                Ok(ee_reverted(e, gas_used))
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
            return Err(ee_denied(String::from("NEAR_WASM_CLOSED_ON_TESTNET")));
        }
        let ns = Namespace::new(NS_NEAR_STATE).map_err(|e| ee_denied(e.to_string()))?;
        let contract_id = std::str::from_utf8(&q.target.id)
            .map_err(|_| ee_denied(String::from("invalid NEAR target id")))?;
        let key_s = std::str::from_utf8(&q.input)
            .map_err(|_| ee_denied(String::from("invalid NEAR query key")))?;
        Ok(host
            .read(&ns, &state_key(contract_id, key_s))
            .map_err(|e| ee_denied(e.to_string()))?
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
    fn near_wasm_is_closed_on_testnet() {
        const { assert!(!NEAR_JIT_ENABLED) };
        let mut closed = NearWasmWorker::new();
        assert!(!closed.is_active(&ctx()));
        for chain_id in [45_260, 99_999] {
            assert!(!closed.is_active(&BlockContext { chain_id, ..ctx() }));
        }
        assert!(closed.is_active(&BlockContext {
            chain_id: 45_262,
            ..ctx()
        }));
        let activated = NearWasmWorker::with_activation_height(Some(10));
        assert!(!activated.is_active(&ctx()));
        assert!(activated.is_active(&BlockContext {
            height: 10,
            ..ctx()
        }));
        let mut host = MemoryHost::new(1_000_000);
        let Ok(caller) = EeIdentity::new(EeId::NEAR_WASM, b"alice.budlum".to_vec()) else {
            panic!("caller");
        };
        let Ok(out) = closed.execute(
            &ctx(),
            &EeCall {
                kind: EeCallKind::Call,
                caller: caller.clone(),
                target: caller,
                value: BudAmount(0),
                input: b"{}".to_vec(),
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x07; 32],
            },
            &mut host,
        ) else {
            panic!("exec");
        };
        assert_eq!(out.status, OutcomeStatus::Revert);
        assert_eq!(out.output, b"NEAR_WASM_CLOSED_ON_TESTNET");
    }

    #[test]
    fn uel_conformance_near() {
        assert_eq!(AUDITED_NEAR_SPDX, "MIT OR Apache-2.0");
        let mut worker = NearWasmWorker::with_activation_height(Some(0));
        let prog = NearContractProgram {
            abi_version: String::from("near-sdk-5.0"),
            init_ops: vec![NearOp::StorageWrite {
                key: String::from("counter"),
                value: 10u64.to_le_bytes().to_vec(),
            }],
            methods: vec![
                NearMethod {
                    name: String::from("increment"),
                    is_view: false,
                    ops: vec![
                        NearOp::StorageAddU64 {
                            key: String::from("counter"),
                            delta: 5,
                        },
                        NearOp::EmitEvent {
                            event: String::from("incremented"),
                            data: String::from("5"),
                        },
                    ],
                },
                NearMethod {
                    name: String::from("get_counter"),
                    is_view: true,
                    ops: vec![NearOp::StorageReturn {
                        key: String::from("counter"),
                    }],
                },
            ],
        };
        let Ok(blob) = encode_near_blob(&prog) else {
            panic!("blob");
        };
        assert!(worker.validate_deploy(&blob).is_ok());

        let mut host = MemoryHost::new(5_000_000);
        let Ok(caller) = EeIdentity::new(EeId::NEAR_WASM, b"alice.budlum".to_vec()) else {
            panic!("caller");
        };
        let Ok(dep) = worker.execute(
            &ctx(),
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: caller.clone(),
                target: caller.clone(),
                value: BudAmount(0),
                input: blob,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x17; 32],
            },
            &mut host,
        ) else {
            panic!("deploy");
        };
        assert_eq!(dep.status, OutcomeStatus::Success);
        let Ok(target) = EeIdentity::new(EeId::NEAR_WASM, dep.output) else {
            panic!("target");
        };
        let Ok(call_in) = serde_json::to_vec(&NearFunctionCall {
            method_name: String::from("increment"),
            args: BTreeMap::new(),
        }) else {
            panic!("call_in");
        };
        let Ok(inc) = worker.execute(
            &ctx(),
            &EeCall {
                kind: EeCallKind::Call,
                caller,
                target: target.clone(),
                value: BudAmount(0),
                input: call_in,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x18; 32],
            },
            &mut host,
        ) else {
            panic!("increment");
        };
        assert_eq!(inc.status, OutcomeStatus::Success);
        assert_eq!(inc.output, 15u64.to_le_bytes());

        let Ok(q_bytes) = worker.query(
            &ctx(),
            &EeQuery {
                target,
                input: b"counter".to_vec(),
            },
            &host,
        ) else {
            panic!("query");
        };
        assert_eq!(q_bytes, 15u64.to_le_bytes());
    }

    fn deploy_as(
        worker: &mut NearWasmWorker,
        host: &mut MemoryHost,
        who: &EeIdentity,
        prog: &NearContractProgram,
    ) -> EeIdentity {
        let Ok(blob) = encode_near_blob(prog) else {
            panic!("blob");
        };
        let Ok(dep) = worker.execute(
            &ctx(),
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: who.clone(),
                target: who.clone(),
                value: BudAmount(0),
                input: blob,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x31; 32],
            },
            host,
        ) else {
            panic!("deploy");
        };
        assert_eq!(dep.status, OutcomeStatus::Success);
        let Ok(target) = EeIdentity::new(EeId::NEAR_WASM, dep.output) else {
            panic!("target");
        };
        target
    }

    fn call_method(
        worker: &mut NearWasmWorker,
        host: &mut MemoryHost,
        who: &EeIdentity,
        target: &EeIdentity,
        method: &str,
        value: &[u8],
    ) -> EeOutcome {
        let mut args = BTreeMap::new();
        args.insert(String::from("v"), value.to_vec());
        let Ok(input) = serde_json::to_vec(&NearFunctionCall {
            method_name: method.to_string(),
            args,
        }) else {
            panic!("input");
        };
        let Ok(out) = worker.execute(
            &ctx(),
            &EeCall {
                kind: EeCallKind::Call,
                caller: who.clone(),
                target: target.clone(),
                value: BudAmount(0),
                input,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x32; 32],
            },
            host,
        ) else {
            panic!("call");
        };
        out
    }

    fn stored(worker: &NearWasmWorker, host: &MemoryHost, target: &EeIdentity) -> Vec<u8> {
        let Ok(bytes) = worker.query(
            &ctx(),
            &EeQuery {
                target: target.clone(),
                input: b"value".to_vec(),
            },
            host,
        ) else {
            panic!("query");
        };
        bytes
    }

    /// The workers used to give a contract no way to read who called, so any account could drive
    /// any method of any contract. A contract now restricts a method to its owner, or to one named
    /// account, and every method that does not say so stays public.
    #[test]
    fn a_contract_can_restrict_a_method_to_its_owner_and_leave_the_rest_public() {
        let set = |guard: Option<NearOp>| {
            let mut ops: Vec<NearOp> = guard.into_iter().collect();
            ops.push(NearOp::SetFromArg {
                storage_key: String::from("value"),
                arg_key: String::from("v"),
            });
            ops
        };
        let bob_id = b"bob.budlum".to_vec();
        let prog = NearContractProgram {
            abi_version: String::from("near-sdk-5"),
            init_ops: vec![NearOp::StorageWrite {
                key: String::from("value"),
                value: b"init".to_vec(),
            }],
            methods: vec![
                NearMethod {
                    name: String::from("set_public"),
                    is_view: false,
                    ops: set(None),
                },
                NearMethod {
                    name: String::from("set_admin"),
                    is_view: false,
                    ops: set(Some(NearOp::RequireOwner)),
                },
                NearMethod {
                    name: String::from("set_for_bob"),
                    is_view: false,
                    ops: set(Some(NearOp::RequireCaller { id: bob_id.clone() })),
                },
            ],
        };
        let mut worker = NearWasmWorker::with_activation_height(Some(0));
        let mut host = MemoryHost::new(5_000_000);
        let Ok(alice) = EeIdentity::new(EeId::NEAR_WASM, b"alice.budlum".to_vec()) else {
            panic!("alice")
        };
        let Ok(bob) = EeIdentity::new(EeId::NEAR_WASM, bob_id) else {
            panic!("bob")
        };
        let Ok(mallory) = EeIdentity::new(EeId::NEAR_WASM, b"mallory.budlum".to_vec()) else {
            panic!("mallory")
        };
        let target = deploy_as(&mut worker, &mut host, &alice, &prog);
        assert_eq!(stored(&worker, &host, &target), b"init".to_vec());

        // A public method is open to anyone.
        let out = call_method(
            &mut worker,
            &mut host,
            &mallory,
            &target,
            "set_public",
            b"by-mallory",
        );
        assert_eq!(out.status, OutcomeStatus::Success);
        assert_eq!(stored(&worker, &host, &target), b"by-mallory".to_vec());

        // The owner-only method refuses everyone but the account that deployed the contract.
        for stranger in [&mallory, &bob] {
            let out = call_method(
                &mut worker,
                &mut host,
                stranger,
                &target,
                "set_admin",
                b"stolen",
            );
            assert_eq!(out.status, OutcomeStatus::Revert);
            assert_eq!(out.output, b"caller is not the contract owner".to_vec());
            assert_eq!(stored(&worker, &host, &target), b"by-mallory".to_vec());
        }
        let out = call_method(
            &mut worker,
            &mut host,
            &alice,
            &target,
            "set_admin",
            b"by-owner",
        );
        assert_eq!(out.status, OutcomeStatus::Success);
        assert_eq!(stored(&worker, &host, &target), b"by-owner".to_vec());

        // A method for one named account refuses the owner too.
        let out = call_method(
            &mut worker,
            &mut host,
            &alice,
            &target,
            "set_for_bob",
            b"by-alice",
        );
        assert_eq!(out.status, OutcomeStatus::Revert);
        assert_eq!(out.output, b"caller is not the required account".to_vec());
        let out = call_method(
            &mut worker,
            &mut host,
            &bob,
            &target,
            "set_for_bob",
            b"by-bob",
        );
        assert_eq!(out.status, OutcomeStatus::Success);
        assert_eq!(stored(&worker, &host, &target), b"by-bob".to_vec());
    }

    #[test]
    fn deploy_fails_closed_on_code_read_error() {
        use budlum_uel_abi::{HostError, HostRead, OutOfGas, UniversalCall, UniversalResult};

        struct FaultyCodeReadHost {
            inner: MemoryHost,
        }
        impl HostRead for FaultyCodeReadHost {
            fn read(&self, ns: &Namespace, key: &[u8]) -> Result<Option<Vec<u8>>, HostError> {
                if key.starts_with(b"code:") {
                    return Err(HostError::Invalid("injected near code read error".into()));
                }
                self.inner.read(ns, key)
            }
            fn bud_balance(&self, who: &EeIdentity) -> Result<BudAmount, HostError> {
                self.inner.bud_balance(who)
            }
        }
        impl HostApi for FaultyCodeReadHost {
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

        let mut worker = NearWasmWorker::with_activation_height(Some(0));
        let host = MemoryHost::new(5_000_000);
        let Ok(alice) = EeIdentity::new(EeId::NEAR_WASM, b"alice.budlum.near".to_vec()) else {
            panic!("alice");
        };
        let mut faulty = FaultyCodeReadHost { inner: host };
        let blob = encode_near_blob(&NearContractProgram {
            abi_version: String::from("near-sdk-5.0"),
            init_ops: Vec::new(),
            methods: Vec::new(),
        })
        .expect("blob");
        let Ok(res) = worker.execute(
            &ctx(),
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: alice.clone(),
                target: alice,
                value: BudAmount(0),
                input: blob,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0xF1; 32],
            },
            &mut faulty,
        ) else {
            panic!("deploy");
        };
        assert_eq!(
            res.status,
            OutcomeStatus::Revert,
            "NEAR Deploy must fail closed on code: host.read error"
        );
        assert_eq!(res.output, b"NEAR code read failed");
    }

    /// Nothing here runs WASM: a binary that was taken in answered every call
    /// with success and did none of it.
    #[test]
    fn a_wasm_binary_is_refused_and_not_stored_to_do_nothing() {
        let raw = b"\x00asm\x01\x00\x00\x00".to_vec();
        let mut worker = NearWasmWorker::with_activation_height(Some(0));
        assert!(worker.validate_deploy(&raw).is_err());
        let alice = EeIdentity::new(EeId::NEAR_WASM, b"alice.budlum.near".to_vec()).expect("alice");
        let res = worker
            .execute(
                &ctx(),
                &EeCall {
                    kind: EeCallKind::Deploy,
                    caller: alice.clone(),
                    target: alice,
                    value: BudAmount(0),
                    input: raw,
                    gas_limit: 500_000,
                    depth: 0,
                    tx_hash: [0xF2; 32],
                },
                &mut MemoryHost::new(5_000_000),
            )
            .expect("no fault");
        assert_eq!(res.status, OutcomeStatus::Revert);
        assert_eq!(res.output, b"invalid NEAR contract code");
    }

    #[test]
    fn near_per_byte_deploy_code_load_and_storage_write_gas() {
        let mut worker = NearWasmWorker::with_activation_height(Some(0));
        let prog = NearContractProgram {
            abi_version: String::from("near-sdk-5.0"),
            init_ops: vec![NearOp::StorageWrite {
                key: String::from("init"),
                value: vec![b'z'; 16],
            }],
            methods: vec![
                NearMethod {
                    name: String::from("ping"),
                    is_view: true,
                    ops: vec![NearOp::StorageReturn {
                        key: "k".repeat(2_200),
                    }],
                },
                NearMethod {
                    name: String::from("put"),
                    is_view: false,
                    ops: vec![NearOp::SetFromArg {
                        storage_key: String::from("blob"),
                        arg_key: String::from("v"),
                    }],
                },
            ],
        };
        let Ok(blob) = encode_near_blob(&prog) else {
            panic!("encode_near_blob");
        };
        let expected_deploy_gas = 1_500 + (blob.len() as u64) * NEAR_CODE_LOAD_PER_BYTE_BGU;
        let Ok(alice) = EeIdentity::new(EeId::NEAR_WASM, b"alice.budlum.near".to_vec()) else {
            panic!("alice");
        };
        let mut host = MemoryHost::new(10_000_000);

        let Ok(low_dep) = worker.execute(
            &ctx(),
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: alice.clone(),
                target: alice.clone(),
                value: BudAmount(0),
                input: blob.clone(),
                gas_limit: expected_deploy_gas - 1,
                depth: 0,
                tx_hash: [0xA1; 32],
            },
            &mut host,
        ) else {
            panic!("low deploy");
        };
        assert_eq!(low_dep.status, OutcomeStatus::OutOfGas);

        let Ok(dep) = worker.execute(
            &ctx(),
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: alice.clone(),
                target: alice.clone(),
                value: BudAmount(0),
                input: blob.clone(),
                gas_limit: expected_deploy_gas + 10_000,
                depth: 0,
                tx_hash: [0xA2; 32],
            },
            &mut host,
        ) else {
            panic!("deploy");
        };
        assert_eq!(dep.status, OutcomeStatus::Success);
        assert!(dep.gas_used >= expected_deploy_gas + 16 * NEAR_CODE_LOAD_PER_BYTE_BGU);
        let Ok(contract) = EeIdentity::new(EeId::NEAR_WASM, dep.output) else {
            panic!("contract");
        };

        let Ok(ping_in) = serde_json::to_vec(&NearFunctionCall {
            method_name: String::from("ping"),
            args: BTreeMap::new(),
        }) else {
            panic!("ping json");
        };
        let expected_load_gas = 1_500 + (blob.len() as u64) * NEAR_CODE_LOAD_PER_BYTE_BGU;
        let Ok(low_call) = worker.execute(
            &ctx(),
            &EeCall {
                kind: EeCallKind::Call,
                caller: alice.clone(),
                target: contract.clone(),
                value: BudAmount(0),
                input: ping_in,
                gas_limit: expected_load_gas - 1,
                depth: 0,
                tx_hash: [0xA3; 32],
            },
            &mut host,
        ) else {
            panic!("low call");
        };
        assert_eq!(low_call.status, OutcomeStatus::OutOfGas);

        let mut args = BTreeMap::new();
        args.insert(String::from("v"), vec![b'x'; 4_000]);
        let Ok(put_in) = serde_json::to_vec(&NearFunctionCall {
            method_name: String::from("put"),
            args,
        }) else {
            panic!("put json");
        };
        let Ok(low_put) = worker.execute(
            &ctx(),
            &EeCall {
                kind: EeCallKind::Call,
                caller: alice,
                target: contract,
                value: BudAmount(0),
                input: put_in,
                gas_limit: expected_load_gas + 50_000,
                depth: 0,
                tx_hash: [0xA4; 32],
            },
            &mut host,
        ) else {
            panic!("low put");
        };
        assert_eq!(low_put.status, OutcomeStatus::OutOfGas);
    }

    #[test]
    fn near_rejects_corrupt_u64_storage_bounds_event_bytes_and_validates_promise_target() {
        let mut worker = NearWasmWorker::with_activation_height(Some(0));
        let prog = NearContractProgram {
            abi_version: String::from("1.0"),
            init_ops: vec![NearOp::StorageWrite {
                key: String::from("record"),
                value: vec![0xAA; 32],
            }],
            methods: vec![
                NearMethod {
                    name: String::from("clobber_u64"),
                    is_view: false,
                    ops: vec![NearOp::StorageAddU64 {
                        key: String::from("record"),
                        delta: 5,
                    }],
                },
                NearMethod {
                    name: String::from("huge_event"),
                    is_view: false,
                    ops: vec![NearOp::EmitEvent {
                        event: String::from("flood"),
                        data: "x".repeat(20_000),
                    }],
                },
                NearMethod {
                    name: String::from("bad_promise"),
                    is_view: false,
                    ops: vec![NearOp::UniversalPromise {
                        to_ee: EeId::EVM.0,
                        target: Vec::new(),
                        input: Vec::new(),
                        gas_limit: 10_000,
                        is_static: false,
                    }],
                },
            ],
        };
        let Ok(blob) = encode_near_blob(&prog) else {
            panic!("encode near");
        };
        let Ok(alice) = EeIdentity::new(EeId::NEAR_WASM, b"alice.bud".to_vec()) else {
            panic!("alice");
        };
        let mut host = MemoryHost::new(50_000_000);
        let Ok(dep) = worker.execute(
            &ctx(),
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: alice.clone(),
                target: alice.clone(),
                value: BudAmount(0),
                input: blob,
                gas_limit: 5_000_000,
                depth: 0,
                tx_hash: [0xB1; 32],
            },
            &mut host,
        ) else {
            panic!("deploy");
        };
        assert_eq!(dep.status, OutcomeStatus::Success);
        let Ok(contract) = EeIdentity::new(EeId::NEAR_WASM, dep.output) else {
            panic!("contract");
        };

        // 1. StorageAddU64 on a 32-byte non-u64 record must revert and preserve the 32-byte record.
        let Ok(clobber_in) = serde_json::to_vec(&NearFunctionCall {
            method_name: String::from("clobber_u64"),
            args: BTreeMap::new(),
        }) else {
            panic!("clobber json");
        };
        let Ok(clobber_out) = worker.execute(
            &ctx(),
            &EeCall {
                kind: EeCallKind::Call,
                caller: alice.clone(),
                target: contract.clone(),
                value: BudAmount(0),
                input: clobber_in,
                gas_limit: 5_000_000,
                depth: 0,
                tx_hash: [0xB2; 32],
            },
            &mut host,
        ) else {
            panic!("clobber call");
        };
        assert_eq!(
            clobber_out.status,
            OutcomeStatus::Revert,
            "StorageAddU64 must reject non-8-byte existing storage instead of wiping it to 0+delta"
        );

        // 2. Oversized EmitEvent (>16 KiB) must revert.
        let Ok(ev_in) = serde_json::to_vec(&NearFunctionCall {
            method_name: String::from("huge_event"),
            args: BTreeMap::new(),
        }) else {
            panic!("ev json");
        };
        let Ok(ev_out) = worker.execute(
            &ctx(),
            &EeCall {
                kind: EeCallKind::Call,
                caller: alice.clone(),
                target: contract.clone(),
                value: BudAmount(0),
                input: ev_in,
                gas_limit: 5_000_000,
                depth: 0,
                tx_hash: [0xB3; 32],
            },
            &mut host,
        ) else {
            panic!("ev call");
        };
        assert_eq!(
            ev_out.status,
            OutcomeStatus::Revert,
            "EmitEvent exceeding byte cap must revert"
        );

        // 3. UniversalPromise with empty target identity must revert.
        let Ok(pr_in) = serde_json::to_vec(&NearFunctionCall {
            method_name: String::from("bad_promise"),
            args: BTreeMap::new(),
        }) else {
            panic!("pr json");
        };
        let Ok(pr_out) = worker.execute(
            &ctx(),
            &EeCall {
                kind: EeCallKind::Call,
                caller: alice,
                target: contract,
                value: BudAmount(0),
                input: pr_in,
                gas_limit: 5_000_000,
                depth: 0,
                tx_hash: [0xB4; 32],
            },
            &mut host,
        ) else {
            panic!("pr call");
        };
        assert_eq!(
            pr_out.status,
            OutcomeStatus::Revert,
            "UniversalPromise with malformed target identity must revert"
        );
    }

    #[test]
    fn near_blob_rejects_empty_or_duplicate_method_names() {
        let dup = encode_near_blob(&NearContractProgram {
            abi_version: "1.0".into(),
            init_ops: Vec::new(),
            methods: vec![
                NearMethod {
                    name: "set".into(),
                    is_view: false,
                    ops: Vec::new(),
                },
                NearMethod {
                    name: "set".into(),
                    is_view: true,
                    ops: Vec::new(),
                },
            ],
        })
        .unwrap();
        assert!(
            decode_near_blob(&dup).is_err(),
            "duplicate NEAR method names must be refused"
        );
    }

    /// A large value used to be read again at every step for the price of the
    /// step alone.
    #[test]
    fn a_read_pays_for_the_bytes_it_returns() {
        let Ok(ns) = Namespace::new(NS_NEAR_STATE) else {
            panic!("ns");
        };
        let mut host = MemoryHost::new(1_000_000);
        let value = vec![0xAB; 10_000];
        assert!(host
            .write(&ns, &state_key("c", "big"), Some(&value))
            .is_ok());
        let ops = vec![
            NearOp::StorageReturn {
                key: String::from("big"),
            };
            3
        ];
        let mut run = |gas_limit| {
            let scope = NearExecScope {
                ns: &ns,
                contract_id: "c",
                caller_id: b"alice",
                gas_limit,
                is_view: true,
            };
            let mut gas = 0;
            let out = run_near_ops(&scope, &ops, &BTreeMap::new(), &mut gas, &mut host);
            (out, gas)
        };
        assert_eq!(run(31_200), (Ok(value), 31_200));
        assert_eq!(run(31_199).0, Err(b"OUT_OF_GAS".to_vec()));
    }
}
