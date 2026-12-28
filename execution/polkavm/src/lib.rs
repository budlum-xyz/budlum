//! Out-of-process deterministic PolkaVM (`ink!` / `resolc` RV32EM interpreter) UEL
//! execution worker (`EeId::POLKAVM = 0x08`).
//!
//! Runs strictly in interpreter mode (JIT disabled for consensus determinism across
//! `x86_64` and `aarch64`), persists contract blobs and key-value storage under
//! `ee/polkavm/state`, and enforces launch-closure on testnet `45261`
//! until `PROPOSED_POLKAVM_ACTIVATION_HEIGHT`.

#![forbid(unsafe_code)]

use budlum_uel_abi::{
    BlockContext, CodeInfo, EeCall, EeCallKind, EeFault, EeId, EeIdentity, EeLog, EeOutcome,
    EeQuery, EeRefusal, ExecutionEnvironment, HostApi, HostRead, Namespace, OutcomeStatus,
    RefusalCode,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Audited upstream license (`paritytech/polkavm`, `MIT OR Apache-2.0`).
pub const AUDITED_POLKAVM_SPDX: &str = "MIT OR Apache-2.0";

/// JIT is permanently disabled on Budlum (EE `0x08` runs in interpreter mode).
pub const POLKAVM_JIT_ENABLED: bool = false;

/// Budlum testnet chain ID.
pub const BUDLUM_TESTNET_CHAIN_ID: u64 = 45_261;

/// Explicit activation fixture height; the public-testnet default remains closed.
pub const PROPOSED_POLKAVM_ACTIVATION_HEIGHT: u64 = 0;

/// Canonical UEL namespace storing PolkaVM code blobs and contract key-value storage.
pub const NS_POLKAVM_STATE: &str = "ee/polkavm/state";

/// `.polkavm` container magic (`"PVM\0"`).
pub const POLKAVM_BLOB_MAGIC: &[u8; 4] = b"PVM\0";

/// Maximum `.polkavm` program blob size (`1 MiB`).
pub const MAX_POLKAVM_BLOB_BYTES: usize = 1024 * 1024;

/// RV32EM register count (`a0..a5`, `s0..s1`, `t0..t2`, `ra`, `sp`).
const REG_COUNT: usize = 16;
const MAX_DISPATCHES: usize = 256;
const MAX_INSNS_PER_ENTRY: usize = 16_384;

/// Deterministic RV32EM + `seal_*` (`ink!` / `pallet-revive`) instruction set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolkaVmInsn {
    LoadImm {
        rd: u8,
        imm: u32,
    },
    Add {
        rd: u8,
        rs1: u8,
        rs2: u8,
    },
    Sub {
        rd: u8,
        rs1: u8,
        rs2: u8,
    },
    Mul {
        rd: u8,
        rs1: u8,
        rs2: u8,
    },
    /// `seal_input`: load little-endian `u32` from call input after 4-byte selector.
    SealInputU32 {
        rd: u8,
        word_index: u16,
    },
    /// `seal_set_storage(slot, reg_u32_le)`
    SealSetStorageU32 {
        slot: [u8; 32],
        rs: u8,
    },
    /// `seal_get_storage(slot) -> rd`
    SealGetStorageU32 {
        rd: u8,
        slot: [u8; 32],
    },
    /// `seal_deposit_event(topic, reg_u32_le)`
    SealDepositEvent {
        topic: [u8; 32],
        rs: u8,
    },
    /// `seal_return(reg_u32_le)` and halt cleanly.
    SealReturnU32 {
        rs: u8,
    },
    /// `seal_caller` compared with the account that deployed the contract: aborts unless they are
    /// equal. Put it first in a message that is not public.
    RequireOwner,
    /// `seal_caller` compared with `id`: aborts unless the caller is exactly that account.
    /// An account is its 20-byte alias, a contract its 32-byte address.
    RequireCaller {
        id: Vec<u8>,
    },
}

/// Exported 4-byte selector handler (`ink!` message / constructor or `resolc` ABI).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolkaVmDispatch {
    pub selector: [u8; 4],
    pub insns: Vec<PolkaVmInsn>,
}

/// Decoded `.polkavm` program image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolkaVmProgram {
    pub constructor: Vec<PolkaVmInsn>,
    pub dispatches: Vec<PolkaVmDispatch>,
}

/// Encode a `POLKAVM_BLOB_MAGIC`-prefixed blob.
pub fn encode_polkavm_blob(prog: &PolkaVmProgram) -> Result<Vec<u8>, String> {
    let body = serde_json::to_vec(prog).map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(POLKAVM_BLOB_MAGIC);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decode and validate a `POLKAVM_BLOB_MAGIC`-prefixed `.polkavm` blob.
pub fn decode_polkavm_blob(raw: &[u8]) -> Result<PolkaVmProgram, EeRefusal> {
    if raw.len() < 4 || raw.len() > MAX_POLKAVM_BLOB_BYTES {
        return Err(ee_bad_code("invalid PolkaVM blob length".into()));
    }
    if raw.get(..4) != Some(POLKAVM_BLOB_MAGIC.as_slice()) {
        return Err(ee_bad_code("missing PVM\\0 magic".into()));
    }
    let prog: PolkaVmProgram = serde_json::from_slice(raw.get(4..).unwrap_or_default())
        .map_err(|e| ee_bad_code(format!("corrupt PolkaVM blob: {e}")))?;
    if prog.constructor.len() > MAX_INSNS_PER_ENTRY || prog.dispatches.len() > MAX_DISPATCHES {
        return Err(ee_bad_code("PolkaVM program exceeds entry bounds".into()));
    }
    for (idx, d) in prog.dispatches.iter().enumerate() {
        if d.insns.len() > MAX_INSNS_PER_ENTRY {
            return Err(ee_bad_code(
                "PolkaVM dispatch exceeds instruction bound".into(),
            ));
        }
        if prog.dispatches[(idx + 1)..]
            .iter()
            .any(|other| other.selector == d.selector)
        {
            return Err(ee_bad_code("duplicate PolkaVM 4-byte selector".into()));
        }
        for ins in &d.insns {
            if !regs_in_range(ins) {
                return Err(ee_bad_code("PolkaVM register >= 16".into()));
            }
        }
    }
    for ins in &prog.constructor {
        if !regs_in_range(ins) {
            return Err(ee_bad_code("PolkaVM constructor reg >= 16".into()));
        }
    }
    Ok(prog)
}

const fn regs_in_range(ins: &PolkaVmInsn) -> bool {
    match *ins {
        PolkaVmInsn::LoadImm { rd, .. }
        | PolkaVmInsn::SealInputU32 { rd, .. }
        | PolkaVmInsn::SealGetStorageU32 { rd, .. } => (rd as usize) < REG_COUNT,
        PolkaVmInsn::SealSetStorageU32 { rs, .. }
        | PolkaVmInsn::SealDepositEvent { rs, .. }
        | PolkaVmInsn::SealReturnU32 { rs } => (rs as usize) < REG_COUNT,
        PolkaVmInsn::RequireOwner | PolkaVmInsn::RequireCaller { .. } => true,
        PolkaVmInsn::Add { rd, rs1, rs2 }
        | PolkaVmInsn::Sub { rd, rs1, rs2 }
        | PolkaVmInsn::Mul { rd, rs1, rs2 } => {
            (rd as usize) < REG_COUNT && (rs1 as usize) < REG_COUNT && (rs2 as usize) < REG_COUNT
        }
    }
}

fn code_key(contract: &[u8; 32]) -> Vec<u8> {
    let mut k = b"code:".to_vec();
    k.extend_from_slice(contract);
    k
}

/// The account that deployed the contract: the one `PolkaVmInsn::RequireOwner` admits.
fn owner_key(contract: &[u8; 32]) -> Vec<u8> {
    let mut k = b"owner:".to_vec();
    k.extend_from_slice(contract);
    k
}

fn stor_key(contract: &[u8; 32], slot: &[u8; 32]) -> Vec<u8> {
    let mut k = Vec::with_capacity(69);
    k.extend_from_slice(b"stor:");
    k.extend_from_slice(contract);
    k.extend_from_slice(slot);
    k
}

fn derive_contract_addr(deployer: &[u8], tx_hash: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"BDLM_POLKAVM_ADDR_V1");
    h.update((deployer.len() as u64).to_le_bytes());
    h.update(deployer);
    h.update(tx_hash);
    h.finalize().into()
}

/// What a run executes as: the namespace, the contract, the caller and the gas cap.
struct PvmScope<'a> {
    ns: &'a Namespace,
    contract: &'a [u8; 32],
    caller: &'a [u8],
    gas_limit: u64,
}

fn run_rv32em(
    scope: &PvmScope<'_>,
    insns: &[PolkaVmInsn],
    args_tail: &[u8],
    gas_used: &mut u64,
    host: &mut dyn HostApi,
) -> Result<Vec<u8>, &'static [u8]> {
    let mut regs = [0u32; REG_COUNT];
    for ins in insns {
        let cost = match ins {
            PolkaVmInsn::SealSetStorageU32 { .. } => 4_000u64,
            PolkaVmInsn::SealGetStorageU32 { .. } | PolkaVmInsn::SealDepositEvent { .. } => 800,
            _ => 50,
        };
        let next = gas_used.saturating_add(cost);
        if next > scope.gas_limit || host.charge(cost).is_err() {
            return Err(b"OUT_OF_GAS");
        }
        *gas_used = next;

        match *ins {
            PolkaVmInsn::LoadImm { rd, imm } => {
                if let Some(r) = regs.get_mut(rd as usize) {
                    *r = imm;
                }
            }
            PolkaVmInsn::Add { rd, rs1, rs2 } => {
                let v = regs
                    .get(rs1 as usize)
                    .copied()
                    .unwrap_or(0)
                    .wrapping_add(regs.get(rs2 as usize).copied().unwrap_or(0));
                if let Some(r) = regs.get_mut(rd as usize) {
                    *r = v;
                }
            }
            PolkaVmInsn::Sub { rd, rs1, rs2 } => {
                let v = regs
                    .get(rs1 as usize)
                    .copied()
                    .unwrap_or(0)
                    .wrapping_sub(regs.get(rs2 as usize).copied().unwrap_or(0));
                if let Some(r) = regs.get_mut(rd as usize) {
                    *r = v;
                }
            }
            PolkaVmInsn::Mul { rd, rs1, rs2 } => {
                let v = regs
                    .get(rs1 as usize)
                    .copied()
                    .unwrap_or(0)
                    .wrapping_mul(regs.get(rs2 as usize).copied().unwrap_or(0));
                if let Some(r) = regs.get_mut(rd as usize) {
                    *r = v;
                }
            }
            PolkaVmInsn::SealInputU32 { rd, word_index } => {
                let Some(off) = (word_index as usize).checked_mul(4) else {
                    return Err(b"SEAL_INPUT_OOB");
                };
                let Some(end) = off.checked_add(4) else {
                    return Err(b"SEAL_INPUT_OOB");
                };
                let Some(slice) = args_tail.get(off..end) else {
                    return Err(b"SEAL_INPUT_OOB");
                };
                let Ok(arr) = <[u8; 4]>::try_from(slice) else {
                    return Err(b"SEAL_INPUT_OOB");
                };
                if let Some(r) = regs.get_mut(rd as usize) {
                    *r = u32::from_le_bytes(arr);
                }
            }
            PolkaVmInsn::SealSetStorageU32 { slot, rs } => {
                let val = regs.get(rs as usize).copied().unwrap_or(0).to_le_bytes();
                let sk = stor_key(scope.contract, &slot);
                match host.write(scope.ns, &sk, Some(&val)) {
                    Ok(()) => {}
                    Err(budlum_uel_abi::HostError::OutOfGas) => return Err(b"OUT_OF_GAS"),
                    Err(_) => return Err(b"SEAL_STORAGE_ERR"),
                }
            }
            PolkaVmInsn::SealGetStorageU32 { rd, slot } => {
                let sk = stor_key(scope.contract, &slot);
                let val = match host.read(scope.ns, &sk) {
                    Ok(Some(bytes)) => {
                        let Ok(arr) = <[u8; 4]>::try_from(bytes.as_slice()) else {
                            return Err(b"SEAL_STORAGE_CORRUPT");
                        };
                        u32::from_le_bytes(arr)
                    }
                    Ok(None) => 0,
                    Err(budlum_uel_abi::HostError::OutOfGas) => return Err(b"OUT_OF_GAS"),
                    Err(_) => return Err(b"SEAL_STORAGE_READ_ERR"),
                };
                if let Some(r) = regs.get_mut(rd as usize) {
                    *r = val;
                }
            }
            PolkaVmInsn::SealDepositEvent { topic, rs } => {
                let val = regs.get(rs as usize).copied().unwrap_or(0).to_le_bytes();
                match host.emit_log(EeLog {
                    emitter: EeIdentity {
                        ee: EeId::POLKAVM,
                        id: scope.contract.to_vec(),
                    },
                    topics: vec![topic.to_vec()],
                    data: val.to_vec(),
                }) {
                    Ok(()) => {}
                    Err(budlum_uel_abi::HostError::OutOfGas) => return Err(b"OUT_OF_GAS"),
                    Err(_) => return Err(b"SEAL_LOG_ERR"),
                }
            }
            PolkaVmInsn::RequireOwner => {
                let owner = match host.read(scope.ns, &owner_key(scope.contract)) {
                    Ok(v) => v,
                    Err(budlum_uel_abi::HostError::OutOfGas) => return Err(b"OUT_OF_GAS"),
                    Err(_) => return Err(b"SEAL_OWNER_READ_ERR"),
                };
                if owner.as_deref() != Some(scope.caller) {
                    return Err(b"CALLER_NOT_OWNER");
                }
            }
            PolkaVmInsn::RequireCaller { ref id } => {
                if id.as_slice() != scope.caller {
                    return Err(b"CALLER_NOT_ALLOWED");
                }
            }
            PolkaVmInsn::SealReturnU32 { rs } => {
                let val = regs.get(rs as usize).copied().unwrap_or(0).to_le_bytes();
                return Ok(val.to_vec());
            }
        }
    }
    Ok(Vec::new())
}

/// Out-of-process PolkaVM interpreter worker (`EeId::POLKAVM = 0x08`).
#[derive(Debug, Clone)]
pub struct PolkaVmWorker {
    pub testnet_activation_height: Option<u64>,
}

impl Default for PolkaVmWorker {
    fn default() -> Self {
        Self::new()
    }
}

impl PolkaVmWorker {
    /// Default public-testnet posture: closed until an explicit activation height.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            testnet_activation_height: None,
        }
    }

    /// Override testnet activation height (or `None` to close PolkaVM on `45261`).
    #[must_use]
    pub const fn with_activation_height(testnet_activation_height: Option<u64>) -> Self {
        Self {
            testnet_activation_height,
        }
    }

    /// Returns `true` when PolkaVM is active at `ctx`.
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

impl ExecutionEnvironment for PolkaVmWorker {
    fn id(&self) -> EeId {
        EeId::POLKAVM
    }

    fn validate_deploy(&self, code: &[u8]) -> Result<CodeInfo, EeRefusal> {
        let _ = decode_polkavm_blob(code)?;
        Ok(CodeInfo {
            code_hash: Sha256::digest(code).into(),
            abi_tag: String::from("ink-polkavm-v1"),
        })
    }

    fn execute(
        &mut self,
        ctx: &BlockContext,
        call: &EeCall,
        host: &mut dyn HostApi,
    ) -> Result<EeOutcome, EeFault> {
        let ns = Namespace::new(NS_POLKAVM_STATE).map_err(ee_wire_fault)?;
        if !self.is_active(ctx) {
            return Ok(ee_reverted(b"POLKAVM_CLOSED_ON_TESTNET".to_vec(), 0));
        }
        // Nothing here can spend BUD: what the host moved to the target would
        // stay there. A revert gives it back.
        if call.value.0 > 0 {
            return Ok(ee_reverted(b"VALUE_NOT_ACCEPTED".to_vec(), 0));
        }
        // The host names an account here by its 20-byte alias, and a contract by
        // its 32-byte address.
        let caller = call.caller.id.as_slice();
        let mut gas_used: u64 = 1_000;
        if gas_used > call.gas_limit || host.charge(gas_used).is_err() {
            return Ok(ee_out_of_gas(call.gas_limit));
        }

        if call.kind == EeCallKind::Deploy {
            let Ok(prog) = decode_polkavm_blob(&call.input) else {
                return Ok(ee_reverted(b"bad PolkaVM blob".to_vec(), gas_used));
            };
            // Published code is permanent state every validator keeps:
            // the deploy pays the shared per-byte publication rate.
            let publish_gas = u64::try_from(call.input.len())
                .unwrap_or(u64::MAX)
                .saturating_mul(25);
            gas_used = gas_used.saturating_add(publish_gas);
            if gas_used > call.gas_limit || host.charge(publish_gas).is_err() {
                return Ok(ee_out_of_gas(call.gas_limit));
            }
            let addr = derive_contract_addr(caller, &call.tx_hash);
            match host.read(&ns, &code_key(&addr)) {
                Ok(Some(_)) => {
                    return Ok(ee_reverted(
                        b"PolkaVM contract already deployed".to_vec(),
                        gas_used,
                    ));
                }
                Ok(None) => {}
                Err(budlum_uel_abi::HostError::OutOfGas) => {
                    return Ok(ee_out_of_gas(call.gas_limit));
                }
                Err(_) => {
                    return Ok(ee_reverted(b"PolkaVM code read err".to_vec(), gas_used));
                }
            }
            let Ok(cp) = host.checkpoint_begin() else {
                return Ok(ee_reverted(b"checkpoint begin err".to_vec(), gas_used));
            };
            if host
                .write(&ns, &code_key(&addr), Some(&call.input))
                .is_err()
                || host.write(&ns, &owner_key(&addr), Some(caller)).is_err()
            {
                host.checkpoint_rollback(cp)
                    .map_err(|_| ee_wire_fault("checkpoint rollback failed"))?;
                return Ok(ee_reverted(b"code write err".to_vec(), gas_used));
            }
            let scope = PvmScope {
                ns: &ns,
                contract: &addr,
                caller,
                gas_limit: call.gas_limit,
            };
            match run_rv32em(&scope, &prog.constructor, &[], &mut gas_used, host) {
                Ok(_) => {
                    if host.checkpoint_commit(cp).is_err() {
                        host.checkpoint_rollback(cp)
                            .map_err(|_| ee_wire_fault("checkpoint rollback failed"))?;
                        return Ok(ee_reverted(b"checkpoint commit err".to_vec(), gas_used));
                    }
                    Ok(ee_success(addr.to_vec(), gas_used))
                }
                Err(b"OUT_OF_GAS") => {
                    host.checkpoint_rollback(cp)
                        .map_err(|_| ee_wire_fault("checkpoint rollback failed"))?;
                    Ok(ee_out_of_gas(call.gas_limit))
                }
                Err(r) => {
                    host.checkpoint_rollback(cp)
                        .map_err(|_| ee_wire_fault("checkpoint rollback failed"))?;
                    Ok(ee_reverted(r.to_vec(), gas_used))
                }
            }
        } else {
            let Ok(target32) = <[u8; 32]>::try_from(call.target.id.as_slice()) else {
                return Ok(ee_reverted(
                    b"PolkaVM target must be 32 bytes".to_vec(),
                    gas_used,
                ));
            };
            let Ok(Some(blob)) = host.read(&ns, &code_key(&target32)) else {
                return Ok(ee_reverted(b"PolkaVM contract missing".to_vec(), gas_used));
            };
            let load_gas = u64::try_from(blob.len())
                .unwrap_or(u64::MAX)
                .saturating_mul(25);
            gas_used = gas_used.saturating_add(load_gas);
            if gas_used > call.gas_limit || host.charge(load_gas).is_err() {
                return Ok(ee_out_of_gas(call.gas_limit));
            }
            let Ok(prog) = decode_polkavm_blob(&blob) else {
                return Ok(ee_reverted(b"corrupt PolkaVM blob".to_vec(), gas_used));
            };
            let Some((sel_slice, args_tail)) = call.input.split_at_checked(4) else {
                return Ok(ee_reverted(
                    b"missing 4-byte ink! selector".to_vec(),
                    gas_used,
                ));
            };
            let Some(disp) = prog.dispatches.iter().find(|d| d.selector == sel_slice) else {
                return Ok(ee_reverted(b"unknown ink! selector".to_vec(), gas_used));
            };
            let Ok(cp) = host.checkpoint_begin() else {
                return Ok(ee_reverted(b"checkpoint begin err".to_vec(), gas_used));
            };
            let scope = PvmScope {
                ns: &ns,
                contract: &target32,
                caller,
                gas_limit: call.gas_limit,
            };
            match run_rv32em(&scope, &disp.insns, args_tail, &mut gas_used, host) {
                Ok(out) => {
                    if host.checkpoint_commit(cp).is_err() {
                        host.checkpoint_rollback(cp)
                            .map_err(|_| ee_wire_fault("checkpoint rollback failed"))?;
                        return Ok(ee_reverted(b"checkpoint commit err".to_vec(), gas_used));
                    }
                    Ok(ee_success(out, gas_used))
                }
                Err(b"OUT_OF_GAS") => {
                    host.checkpoint_rollback(cp)
                        .map_err(|_| ee_wire_fault("checkpoint rollback failed"))?;
                    Ok(ee_out_of_gas(call.gas_limit))
                }
                Err(r) => {
                    host.checkpoint_rollback(cp)
                        .map_err(|_| ee_wire_fault("checkpoint rollback failed"))?;
                    Ok(ee_reverted(r.to_vec(), gas_used))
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
            return Err(ee_denied("POLKAVM_CLOSED_ON_TESTNET".into()));
        }
        let ns =
            Namespace::new(NS_POLKAVM_STATE).map_err(|_| ee_denied("bad polkavm ns".into()))?;
        let target32: [u8; 32] = q
            .target
            .id
            .as_slice()
            .try_into()
            .map_err(|_| ee_bad_input("target must be 32 bytes".into()))?;
        let slot: [u8; 32] = q
            .input
            .as_slice()
            .try_into()
            .map_err(|_| ee_bad_input("slot must be 32 bytes".into()))?;
        Ok(host
            .read(&ns, &stor_key(&target32, &slot))
            .map_err(|e| ee_denied(e.to_string()))?
            .unwrap_or_default())
    }
}

fn ee_bad_code(msg: String) -> EeRefusal {
    EeRefusal {
        code: RefusalCode::InvalidCode,
        message: msg,
    }
}
fn ee_denied(msg: String) -> EeRefusal {
    EeRefusal {
        code: RefusalCode::Denied,
        message: msg,
    }
}
fn ee_bad_input(msg: String) -> EeRefusal {
    EeRefusal {
        code: RefusalCode::Unsupported,
        message: msg,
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
fn ee_out_of_gas(gas_used: u64) -> EeOutcome {
    EeOutcome {
        status: OutcomeStatus::OutOfGas,
        output: Vec::new(),
        gas_used,
    }
}
fn ee_wire_fault(err: impl std::fmt::Display) -> EeFault {
    let msg = err.to_string();
    EeFault {
        ee: EeId::POLKAVM,
        panic_digest: budlum_uel_abi::panic_digest(EeId::POLKAVM, &msg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use budlum_uel_abi::mock::MemoryHost;
    use budlum_uel_abi::{BudAmount, OutcomeStatus};

    #[test]
    fn polkavm_is_closed_on_testnet() {
        const { assert!(!POLKAVM_JIT_ENABLED) };
        let mut closed_worker = PolkaVmWorker::new();
        let launch = BlockContext {
            chain_id: BUDLUM_TESTNET_CHAIN_ID,
            height: 0,
            timestamp_ms: 1_793_923_200_000,
        };
        assert!(!closed_worker.is_active(&launch));
        for chain_id in [45_260, 99_999] {
            assert!(!closed_worker.is_active(&BlockContext { chain_id, ..launch }));
        }
        assert!(closed_worker.is_active(&BlockContext {
            chain_id: 45_262,
            ..launch
        }));
        let activated = PolkaVmWorker::with_activation_height(Some(10));
        assert!(!activated.is_active(&launch));
        assert!(activated.is_active(&BlockContext {
            height: 10,
            ..launch
        }));
        let mut host = MemoryHost::new(1_000_000);
        let Ok(caller) = EeIdentity::new(EeId::POLKAVM, vec![0xAA; 32]) else {
            panic!("caller");
        };
        let Ok(out) = closed_worker.execute(
            &BlockContext {
                chain_id: BUDLUM_TESTNET_CHAIN_ID,
                height: 100,
                timestamp_ms: 1_793_923_200_000,
            },
            &EeCall {
                kind: EeCallKind::Call,
                caller: caller.clone(),
                target: caller,
                value: BudAmount(0),
                input: vec![0; 4],
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x01; 32],
            },
            &mut host,
        ) else {
            panic!("exec");
        };
        assert_eq!(out.status, OutcomeStatus::Revert);
        assert_eq!(out.output, b"POLKAVM_CLOSED_ON_TESTNET");
    }

    /// PolkaVM conformance gate: `uel_conformance_polkavm`.
    #[test]
    fn uel_conformance_polkavm() {
        let mut worker = PolkaVmWorker::with_activation_height(Some(0));
        let slot = [0x07u8; 32];
        let prog = PolkaVmProgram {
            constructor: vec![
                PolkaVmInsn::LoadImm { rd: 0, imm: 10 },
                PolkaVmInsn::SealSetStorageU32 { slot, rs: 0 },
            ],
            dispatches: vec![PolkaVmDispatch {
                selector: [0xDE, 0xAD, 0xBE, 0xEF],
                insns: vec![
                    PolkaVmInsn::SealGetStorageU32 { rd: 0, slot },
                    PolkaVmInsn::SealInputU32 {
                        rd: 1,
                        word_index: 0,
                    },
                    PolkaVmInsn::Add {
                        rd: 2,
                        rs1: 0,
                        rs2: 1,
                    },
                    PolkaVmInsn::SealSetStorageU32 { slot, rs: 2 },
                    PolkaVmInsn::SealDepositEvent {
                        topic: [0xEE; 32],
                        rs: 2,
                    },
                    PolkaVmInsn::SealReturnU32 { rs: 2 },
                ],
            }],
        };
        let Ok(blob) = encode_polkavm_blob(&prog) else {
            panic!("blob");
        };
        assert!(worker.validate_deploy(&blob).is_ok());

        let mut host = MemoryHost::new(5_000_000);
        let Ok(caller) = EeIdentity::new(EeId::POLKAVM, vec![0x11; 32]) else {
            panic!("caller");
        };
        let ctx = BlockContext {
            chain_id: BUDLUM_TESTNET_CHAIN_ID,
            height: PROPOSED_POLKAVM_ACTIVATION_HEIGHT,
            timestamp_ms: 1_793_923_200_000,
        };
        let Ok(dep) = worker.execute(
            &ctx,
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: caller.clone(),
                target: caller.clone(),
                value: BudAmount(0),
                input: blob,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x08; 32],
            },
            &mut host,
        ) else {
            panic!("deploy");
        };
        assert_eq!(dep.status, OutcomeStatus::Success);
        let Ok(contract) = EeIdentity::new(EeId::POLKAVM, dep.output) else {
            panic!("contract");
        };

        let mut calldata = vec![0xDE, 0xAD, 0xBE, 0xEF];
        calldata.extend_from_slice(&32u32.to_le_bytes());
        let Ok(call_out) = worker.execute(
            &ctx,
            &EeCall {
                kind: EeCallKind::Call,
                caller,
                target: contract,
                value: BudAmount(0),
                input: calldata,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x09; 32],
            },
            &mut host,
        ) else {
            panic!("call");
        };
        assert_eq!(call_out.status, OutcomeStatus::Success);
        assert_eq!(call_out.output, 42u32.to_le_bytes());
        assert_eq!(host.logs.len(), 1);
    }

    fn ctx_open() -> BlockContext {
        BlockContext {
            chain_id: BUDLUM_TESTNET_CHAIN_ID,
            height: PROPOSED_POLKAVM_ACTIVATION_HEIGHT,
            timestamp_ms: 1_793_923_200_000,
        }
    }

    fn deploy_as(
        worker: &mut PolkaVmWorker,
        host: &mut MemoryHost,
        who: &EeIdentity,
        prog: &PolkaVmProgram,
    ) -> EeIdentity {
        let Ok(blob) = encode_polkavm_blob(prog) else {
            panic!("blob");
        };
        let Ok(dep) = worker.execute(
            &ctx_open(),
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: who.clone(),
                target: who.clone(),
                value: BudAmount(0),
                input: blob,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x61; 32],
            },
            host,
        ) else {
            panic!("deploy");
        };
        assert_eq!(dep.status, OutcomeStatus::Success);
        let Ok(contract) = EeIdentity::new(EeId::POLKAVM, dep.output) else {
            panic!("contract");
        };
        contract
    }

    fn message(
        worker: &mut PolkaVmWorker,
        host: &mut MemoryHost,
        who: &EeIdentity,
        contract: &EeIdentity,
        selector: [u8; 4],
        word: u32,
    ) -> EeOutcome {
        let mut input = selector.to_vec();
        input.extend_from_slice(&word.to_le_bytes());
        let Ok(out) = worker.execute(
            &ctx_open(),
            &EeCall {
                kind: EeCallKind::Call,
                caller: who.clone(),
                target: contract.clone(),
                value: BudAmount(0),
                input,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x62; 32],
            },
            host,
        ) else {
            panic!("call");
        };
        out
    }

    fn stored(
        worker: &PolkaVmWorker,
        host: &MemoryHost,
        contract: &EeIdentity,
        slot: [u8; 32],
    ) -> u32 {
        let Ok(bytes) = worker.query(
            &ctx_open(),
            &EeQuery {
                target: contract.clone(),
                input: slot.to_vec(),
            },
            host,
        ) else {
            panic!("query");
        };
        <[u8; 4]>::try_from(bytes.as_slice()).map_or(0, u32::from_le_bytes)
    }

    /// The workers used to give a contract no way to read who called, so any account could drive
    /// any message of any contract. A message now restricts itself to the owner, or to one named
    /// account, and every message that does not say so stays public.
    #[test]
    fn a_contract_can_restrict_a_message_to_its_owner_and_leave_the_rest_public() {
        let slot = [0x09u8; 32];
        let bob_id = [0x12u8; 20];
        let set = |guard: Option<PolkaVmInsn>| {
            let mut insns: Vec<PolkaVmInsn> = guard.into_iter().collect();
            insns.push(PolkaVmInsn::SealInputU32 {
                rd: 0,
                word_index: 0,
            });
            insns.push(PolkaVmInsn::SealSetStorageU32 { slot, rs: 0 });
            insns
        };
        let public = [0, 0, 0, 1];
        let admin = [0, 0, 0, 2];
        let for_bob = [0, 0, 0, 3];
        let prog = PolkaVmProgram {
            constructor: vec![
                PolkaVmInsn::LoadImm { rd: 0, imm: 10 },
                PolkaVmInsn::SealSetStorageU32 { slot, rs: 0 },
            ],
            dispatches: vec![
                PolkaVmDispatch {
                    selector: public,
                    insns: set(None),
                },
                PolkaVmDispatch {
                    selector: admin,
                    insns: set(Some(PolkaVmInsn::RequireOwner)),
                },
                PolkaVmDispatch {
                    selector: for_bob,
                    insns: set(Some(PolkaVmInsn::RequireCaller {
                        id: bob_id.to_vec(),
                    })),
                },
            ],
        };
        let mut worker = PolkaVmWorker::with_activation_height(Some(0));
        let mut host = MemoryHost::new(5_000_000);
        let Ok(alice) = EeIdentity::new(EeId::POLKAVM, vec![0x11; 20]) else {
            panic!("alice")
        };
        let Ok(bob) = EeIdentity::new(EeId::POLKAVM, bob_id.to_vec()) else {
            panic!("bob")
        };
        let Ok(mallory) = EeIdentity::new(EeId::POLKAVM, vec![0x13; 20]) else {
            panic!("mallory")
        };
        // A contract, named by 32 bytes that begin with the owner's 20.
        let mut lookalike = alice.id.clone();
        lookalike.resize(32, 0);
        let Ok(lookalike) = EeIdentity::new(EeId::POLKAVM, lookalike) else {
            panic!("lookalike")
        };
        let contract = deploy_as(&mut worker, &mut host, &alice, &prog);
        assert_eq!(stored(&worker, &host, &contract, slot), 10);
        assert_ne!(
            deploy_as(&mut worker, &mut host, &lookalike, &prog),
            contract
        );

        // A public message is open to anyone.
        let out = message(&mut worker, &mut host, &mallory, &contract, public, 7);
        assert_eq!(out.status, OutcomeStatus::Success);
        assert_eq!(stored(&worker, &host, &contract, slot), 7);

        // The owner-only message refuses everyone but the account that deployed the contract.
        for stranger in [&mallory, &bob, &lookalike] {
            let out = message(
                &mut worker,
                &mut host,
                stranger,
                &contract,
                admin,
                1_000_000,
            );
            assert_eq!(out.status, OutcomeStatus::Revert);
            assert_eq!(out.output, b"CALLER_NOT_OWNER".to_vec());
            assert_eq!(stored(&worker, &host, &contract, slot), 7);
        }
        let out = message(&mut worker, &mut host, &alice, &contract, admin, 9);
        assert_eq!(out.status, OutcomeStatus::Success);
        assert_eq!(stored(&worker, &host, &contract, slot), 9);

        // A message for one named account refuses the owner too.
        let out = message(&mut worker, &mut host, &alice, &contract, for_bob, 11);
        assert_eq!(out.status, OutcomeStatus::Revert);
        assert_eq!(out.output, b"CALLER_NOT_ALLOWED".to_vec());
        let out = message(&mut worker, &mut host, &bob, &contract, for_bob, 13);
        assert_eq!(out.status, OutcomeStatus::Success);
        assert_eq!(stored(&worker, &host, &contract, slot), 13);
    }

    #[test]
    fn seal_get_storage_and_deploy_fail_closed_on_host_read_error() {
        use budlum_uel_abi::{HostError, HostRead, OutOfGas, UniversalCall, UniversalResult};

        struct FaultyReadHost {
            inner: MemoryHost,
            fail_prefix: &'static [u8],
        }
        impl HostRead for FaultyReadHost {
            fn read(&self, ns: &Namespace, key: &[u8]) -> Result<Option<Vec<u8>>, HostError> {
                if key.starts_with(self.fail_prefix) {
                    return Err(HostError::Invalid("injected pvm read error".into()));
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

        let mut worker = PolkaVmWorker::with_activation_height(Some(0));
        let mut host = MemoryHost::new(5_000_000);
        let Ok(alice) = EeIdentity::new(EeId::POLKAVM, vec![0x51; 32]) else {
            panic!("alice");
        };
        let slot = [0x01; 32];
        let sel = [0xAA, 0xBB, 0xCC, 0xDD];
        let prog = PolkaVmProgram {
            constructor: vec![
                PolkaVmInsn::LoadImm { rd: 1, imm: 77 },
                PolkaVmInsn::SealSetStorageU32 { slot, rs: 1 },
            ],
            dispatches: vec![PolkaVmDispatch {
                selector: sel,
                insns: vec![
                    PolkaVmInsn::SealGetStorageU32 { rd: 1, slot },
                    PolkaVmInsn::SealReturnU32 { rs: 1 },
                ],
            }],
        };
        let contract = deploy_as(&mut worker, &mut host, &alice, &prog);
        let Ok(blob) = encode_polkavm_blob(&prog) else {
            panic!("blob");
        };

        let mut faulty_stor = FaultyReadHost {
            inner: host,
            fail_prefix: b"stor:",
        };
        let Ok(get_res) = worker.execute(
            &ctx_open(),
            &EeCall {
                kind: EeCallKind::Call,
                caller: alice.clone(),
                target: contract,
                value: BudAmount(0),
                input: sel.to_vec(),
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0xE2; 32],
            },
            &mut faulty_stor,
        ) else {
            panic!("get");
        };
        assert_eq!(
            get_res.status,
            OutcomeStatus::Revert,
            "SealGetStorageU32 must fail closed on host.read error instead of loading 0"
        );

        let mut faulty_code = FaultyReadHost {
            inner: faulty_stor.inner,
            fail_prefix: b"code:",
        };
        let Ok(dep_res) = worker.execute(
            &ctx_open(),
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: alice.clone(),
                target: alice,
                value: BudAmount(0),
                input: blob,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0xE1; 32],
            },
            &mut faulty_code,
        ) else {
            panic!("dep");
        };
        assert_eq!(
            dep_res.status,
            OutcomeStatus::Revert,
            "PolkaVM Deploy must fail closed on code: host.read error"
        );
    }

    #[test]
    fn polkavm_deploy_charges_per_byte_of_published_blob() {
        let mut worker = PolkaVmWorker::with_activation_height(Some(0));
        let prog = PolkaVmProgram {
            constructor: vec![PolkaVmInsn::LoadImm { rd: 0, imm: 1 }; 40],
            dispatches: Vec::new(),
        };
        let Ok(blob) = encode_polkavm_blob(&prog) else {
            panic!("blob");
        };
        let expected_base = 1_000 + (blob.len() as u64) * 25;
        let Ok(alice) = EeIdentity::new(EeId::POLKAVM, vec![0x77; 32]) else {
            panic!("alice");
        };
        let mut host = MemoryHost::new(5_000_000);
        let Ok(low) = worker.execute(
            &ctx_open(),
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: alice.clone(),
                target: alice.clone(),
                value: BudAmount(0),
                input: blob.clone(),
                gas_limit: expected_base - 1,
                depth: 0,
                tx_hash: [0xC1; 32],
            },
            &mut host,
        ) else {
            panic!("low");
        };
        assert_eq!(low.status, OutcomeStatus::OutOfGas);

        let Ok(ok) = worker.execute(
            &ctx_open(),
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: alice.clone(),
                target: alice,
                value: BudAmount(0),
                input: blob,
                gas_limit: expected_base + 50_000,
                depth: 0,
                tx_hash: [0xC2; 32],
            },
            &mut host,
        ) else {
            panic!("ok");
        };
        assert_eq!(ok.status, OutcomeStatus::Success);
        assert!(ok.gas_used >= expected_base);
    }

    #[test]
    fn polkavm_call_meters_loaded_blob_bytes() {
        let mut worker = PolkaVmWorker::with_activation_height(Some(0));
        let prog = PolkaVmProgram {
            constructor: Vec::new(),
            dispatches: vec![PolkaVmDispatch {
                selector: [1, 2, 3, 4],
                insns: vec![PolkaVmInsn::LoadImm { rd: 0, imm: 7 }; 40],
            }],
        };
        let Ok(blob) = encode_polkavm_blob(&prog) else {
            panic!("blob");
        };
        let expected_load = 1_000 + (blob.len() as u64) * 25;
        let Ok(alice) = EeIdentity::new(EeId::POLKAVM, vec![0x88; 32]) else {
            panic!("alice");
        };
        let mut host = MemoryHost::new(10_000_000);
        let Ok(dep) = worker.execute(
            &ctx_open(),
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: alice.clone(),
                target: alice.clone(),
                value: BudAmount(0),
                input: blob,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0xD1; 32],
            },
            &mut host,
        ) else {
            panic!("deploy");
        };
        assert_eq!(dep.status, OutcomeStatus::Success);
        let Ok(target) = EeIdentity::new(EeId::POLKAVM, dep.output) else {
            panic!("target");
        };

        let Ok(low_call) = worker.execute(
            &ctx_open(),
            &EeCall {
                kind: EeCallKind::Call,
                caller: alice,
                target,
                value: BudAmount(0),
                input: vec![1, 2, 3, 4],
                gas_limit: expected_load - 1,
                depth: 0,
                tx_hash: [0xD2; 32],
            },
            &mut host,
        ) else {
            panic!("low call");
        };
        assert_eq!(
            low_call.status,
            OutcomeStatus::OutOfGas,
            "PolkaVM Call must meter stored contract reload bytes"
        );
    }

    #[test]
    fn polkavm_rejects_duplicate_selectors_and_reports_charged_base_gas_on_bad_target() {
        let dup_prog = PolkaVmProgram {
            constructor: Vec::new(),
            dispatches: vec![
                PolkaVmDispatch {
                    selector: [1, 2, 3, 4],
                    insns: vec![PolkaVmInsn::LoadImm { rd: 0, imm: 1 }],
                },
                PolkaVmDispatch {
                    selector: [1, 2, 3, 4],
                    insns: vec![PolkaVmInsn::LoadImm { rd: 0, imm: 2 }],
                },
            ],
        };
        let blob = encode_polkavm_blob(&dup_prog).unwrap();
        assert!(
            decode_polkavm_blob(&blob).is_err(),
            "duplicate 4-byte ink! selectors must be refused"
        );

        let mut worker = PolkaVmWorker::with_activation_height(Some(0));
        let mut host = MemoryHost::new(500_000);
        let caller = EeIdentity::new(EeId::POLKAVM, vec![0xAA; 32]).unwrap();
        let short_target = EeIdentity::new(EeId::POLKAVM, vec![0xBB; 20]).unwrap();
        let out = worker
            .execute(
                &ctx_open(),
                &EeCall {
                    kind: EeCallKind::Call,
                    caller,
                    target: short_target,
                    value: BudAmount(0),
                    input: vec![1, 2, 3, 4],
                    gas_limit: 50_000,
                    depth: 0,
                    tx_hash: [0xD1; 32],
                },
                &mut host,
            )
            .unwrap();
        assert_eq!(out.status, OutcomeStatus::Revert);
        assert_eq!(
            out.gas_used, host.gas_charged,
            "reverted call after base charge must report exact gas charged on host"
        );
    }
}
