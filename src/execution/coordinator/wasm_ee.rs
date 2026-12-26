//! WASM (`CosmWasm` ABI) execution environment (`EeId::WASM` = `0x02`) over `HostApi`.
//!
//! Implements  items 1-3 and the WASM leg of :
//! - Deterministic WebAssembly module validation: refuses IEEE-754 floating-point
//!   types (`f32`/`f64`) and opcodes, enforces the 64 MiB (1024-page) memory ceiling,
//!   and refuses IBC entry-point exports (`ibc_channel_*`, `ibc_packet_*`).
//! - `CosmWasm` storage/contract namespaces (`ee/wasm/code`, `ee/wasm/contract`,
//!   `ee/wasm/store`) backed strictly by `HostApi`.
//! - Refuses `StakingMsg`, `DistributionMsg`, `GovMsg`, and `IbcMsg` messages.
//! - Supports `BudlumMsg::UniversalCall` (`SubMsg` reply model), `BudlumQuery::UniversalView`,
//!   CW20 (`cw20-base`), CW721 (`cw721-base`), and zero-balance UEL pointers to EVM.
//!
//! Convenience: exposed for CLI, RPC, SDK, and multi-VM runtime callers.

use crate::core::address::Address;
use crate::execution::coordinator::alias::derive_foreign_cosmos_bech32;
use crate::execution::coordinator::assets::{
    is_pointer_bytecode_prefixed, resolve_pointer_party_for_home,
    verify_canonical_pointer_bytecode, AssetStandard, MovePointerFlavor, MovePointerOp,
    PointerDescriptor, SplPointerOp,
};
use crate::execution::coordinator::evm_ee::solidity_selector;
use crate::execution::coordinator::state::{NS_WASM_CODE, NS_WASM_CONTRACT, NS_WASM_STORE};
use crate::execution::coordinator::universal_call::{
    has_reserved_static_prefix, unwrap_static_universal_input, wrap_static_universal_input,
    BudlumMsg,
};
use crate::object_layer::family::encoding::bech32_decode;
use budlum_uel_abi::{
    BlockContext, BudAmount, CodeInfo, EeCall, EeCallKind, EeFault, EeId, EeIdentity, EeLog,
    EeOutcome, EeQuery, EeRefusal, ExecutionEnvironment, HostApi, HostRead, Namespace,
    OutcomeStatus, RefusalCode, UniversalCall,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sha3::Keccak256;

/// Maximum WASM linear memory in 64 KiB pages (`1024 * 64 KiB = 64 MiB`).
const MAX_WASM_MEMORY_PAGES: u32 = 1_024;
/// Maximum `CosmWasm` module bytecode size (2 MiB).
pub const MAX_WASM_CODE_BYTES: usize = 2 * 1024 * 1024;

/// Forbidden `CosmWasm` IBC export symbols.
pub const FORBIDDEN_IBC_EXPORTS: &[&str] = &[
    "ibc_channel_open",
    "ibc_channel_connect",
    "ibc_channel_close",
    "ibc_packet_receive",
    "ibc_packet_ack",
    "ibc_packet_timeout",
];

/// Forbidden Cosmos / `CosmWasm` message families refused at runtime.
const FORBIDDEN_COSMOS_SUBMSG_KEYS: &[&str] = &["staking", "distribution", "gov", "ibc"];

fn read_leb_u32(buf: &[u8], cur: &mut usize) -> Result<u32, String> {
    let mut result = 0u32;
    let mut shift = 0u32;
    for _ in 0..5 {
        let byte = *buf
            .get(*cur)
            .ok_or_else(|| String::from("truncated WASM LEB128 u32"))?;
        *cur += 1;
        result |= u32::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    Err(String::from("WASM LEB128 u32 overflow"))
}

fn skip_leb_s64(buf: &[u8], cur: &mut usize) -> Result<(), String> {
    for _ in 0..10 {
        let byte = *buf
            .get(*cur)
            .ok_or_else(|| String::from("truncated WASM signed LEB128"))?;
        *cur += 1;
        if byte & 0x80 == 0 {
            return Ok(());
        }
    }
    Err(String::from("WASM signed LEB128 overflow"))
}

fn check_valtype_no_float(vt: u8) -> Result<(), String> {
    if vt == 0x7d || vt == 0x7c {
        return Err(String::from(
            "floating-point WASM value types (f32/f64) are forbidden",
        ));
    }
    Ok(())
}

fn is_float_opcode(op: u8) -> bool {
    matches!(
        op,
        0x2a | 0x2b
            | 0x38
            | 0x39
            | 0x43
            | 0x44
            | 0x5b..=0x66
            | 0x8b..=0xa6
            | 0xa8..=0xab
            | 0xae..=0xbf
    )
}

fn skip_bytes(buf: &[u8], cur: &mut usize, n: usize) -> Result<(), String> {
    let end = cur.saturating_add(n);
    if end > buf.len() {
        return Err(String::from("truncated WASM immediate"));
    }
    *cur = end;
    Ok(())
}

fn skip_leb_u32s(buf: &[u8], cur: &mut usize, n: usize) -> Result<(), String> {
    for _ in 0..n {
        let _ = read_leb_u32(buf, cur)?;
    }
    Ok(())
}

fn scan_code_body_no_floats(body: &[u8]) -> Result<(), String> {
    let mut cur = 0usize;
    let local_decl_count = read_leb_u32(body, &mut cur)?;
    for _ in 0..local_decl_count {
        let _cnt = read_leb_u32(body, &mut cur)?;
        let vt = *body
            .get(cur)
            .ok_or_else(|| String::from("truncated WASM local decl"))?;
        cur += 1;
        check_valtype_no_float(vt)?;
    }
    while cur < body.len() {
        let _ = scan_instruction(body, &mut cur)?;
    }
    Ok(())
}

/// Steps over one instruction with its immediates and returns its opcode.
///
/// The scan reads the code as an engine does only while it knows the length of
/// every instruction: past one it does not know, it takes immediates for
/// opcodes and opcodes for immediates. Such an instruction is refused.
fn scan_instruction(body: &[u8], cur: &mut usize) -> Result<u8, String> {
    let op = *body
        .get(*cur)
        .ok_or_else(|| String::from("truncated WASM instruction"))?;
    *cur += 1;
    if is_float_opcode(op) {
        return Err(format!(
            "floating-point WASM opcode 0x{op:02x} is forbidden"
        ));
    }
    match op {
        // unreachable, nop, else, end, return, drop, select, integer
        // arithmetic and conversions, ref.is_null
        0x00
        | 0x01
        | 0x05
        | 0x0b
        | 0x0f
        | 0x1a
        | 0x1b
        | 0x45..=0x5a
        | 0x67..=0x8a
        | 0xa7
        | 0xac
        | 0xad
        | 0xc0..=0xc4
        | 0xd1 => {}
        // block, loop, if: a value type, or a type index as a signed LEB
        0x02..=0x04 => {
            let bt = *body
                .get(*cur)
                .ok_or_else(|| String::from("truncated blocktype"))?;
            check_valtype_no_float(bt)?;
            skip_leb_s64(body, cur)?;
        }
        // br, br_if, call, local and global access, table access, ref.func
        0x0c | 0x0d | 0x10 | 0x20..=0x26 | 0xd2 => skip_leb_u32s(body, cur, 1)?,
        0x0e => {
            let n = read_leb_u32(body, cur)?;
            for _ in 0..=n {
                let _ = read_leb_u32(body, cur)?;
            }
        }
        // call_indirect, integer loads and stores
        0x11 | 0x28 | 0x29 | 0x2c..=0x37 | 0x3a..=0x3e => skip_leb_u32s(body, cur, 2)?,
        0x1c => {
            let n = read_leb_u32(body, cur)?;
            for _ in 0..n {
                let vt = *body
                    .get(*cur)
                    .ok_or_else(|| String::from("truncated select type"))?;
                check_valtype_no_float(vt)?;
                *cur += 1;
            }
        }
        // memory.size, memory.grow, ref.null
        0x3f | 0x40 | 0xd0 => skip_bytes(body, cur, 1)?,
        0x41 | 0x42 => skip_leb_s64(body, cur)?,
        0xfc => match read_leb_u32(body, cur)? {
            sub_op @ 0..=7 => {
                return Err(format!(
                    "saturating float-to-int opcode 0xfc:{sub_op} is forbidden"
                ));
            }
            // memory.init, memory.copy, table.init, table.copy
            8 | 10 | 12 | 14 => skip_leb_u32s(body, cur, 2)?,
            // data.drop, memory.fill, elem.drop, table.grow, size and fill
            9 | 11 | 13 | 15..=17 => skip_leb_u32s(body, cur, 1)?,
            sub_op => return Err(format!("unknown WASM opcode 0xfc:{sub_op}")),
        },
        _ => return Err(format!("unsupported WASM opcode 0x{op:02x}")),
    }
    Ok(op)
}

/// Reads the limits of a memory and holds them to the 64 MiB ceiling.
fn check_memory_limits(sec: &[u8], sc: &mut usize) -> Result<(), String> {
    let (initial, max) = read_limits(sec, sc)?;
    if initial > MAX_WASM_MEMORY_PAGES {
        return Err(String::from("WASM initial memory exceeds 64 MiB"));
    }
    if max.is_some_and(|max| max > MAX_WASM_MEMORY_PAGES) {
        return Err(String::from("WASM max memory exceeds 64 MiB"));
    }
    Ok(())
}

fn read_limits(sec: &[u8], sc: &mut usize) -> Result<(u32, Option<u32>), String> {
    let flags = *sec
        .get(*sc)
        .ok_or_else(|| String::from("truncated WASM limits"))?;
    *sc += 1;
    // Any other flag is a shared or 64-bit memory, whose limits read otherwise.
    if flags > 1 {
        return Err(format!("unsupported WASM limits flag 0x{flags:02x}"));
    }
    let initial = read_leb_u32(sec, sc)?;
    let max = if flags == 1 {
        Some(read_leb_u32(sec, sc)?)
    } else {
        None
    };
    Ok((initial, max))
}

/// Reads a global's type (value type, then mutability).
fn check_global_type(sec: &[u8], sc: &mut usize) -> Result<(), String> {
    let vt = *sec
        .get(*sc)
        .ok_or_else(|| String::from("truncated WASM global type"))?;
    check_valtype_no_float(vt)?;
    skip_bytes(sec, sc, 2)
}

fn check_import(sec: &[u8], sc: &mut usize) -> Result<(), String> {
    for _ in 0..2 {
        let name_len = read_leb_u32(sec, sc)? as usize;
        skip_bytes(sec, sc, name_len)?;
    }
    let kind = *sec
        .get(*sc)
        .ok_or_else(|| String::from("truncated WASM import"))?;
    *sc += 1;
    match kind {
        0 => skip_leb_u32s(sec, sc, 1),
        1 => {
            skip_bytes(sec, sc, 1)?;
            read_limits(sec, sc).map(|_| ())
        }
        2 => check_memory_limits(sec, sc),
        3 => check_global_type(sec, sc),
        other => Err(format!("unsupported WASM import kind 0x{other:02x}")),
    }
}

/// Validates a WebAssembly binary for UEL determinism, page limits, and `CosmWasm` rules.
///
/// # Errors
///
/// Returns an error if the bytecode uses a reserved pointer prefix, exceeds size or memory
/// bounds, lacks valid WASM headers, uses floating-point instructions, or exports IBC symbols.
pub fn validate_cosmwasm_bytecode(code: &[u8]) -> Result<(), String> {
    if is_pointer_bytecode_prefixed(code) {
        return Err(String::from(
            "system pointer bytecode prefix is reserved for uel/assets",
        ));
    }
    if code.len() > MAX_WASM_CODE_BYTES {
        return Err(String::from("WASM module exceeds 2 MiB size ceiling"));
    }
    let Some(header) = code.get(..8) else {
        return Err(String::from("WASM module shorter than 8-byte header"));
    };
    if header != [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00] {
        return Err(String::from("invalid WASM magic or version"));
    }

    let mut cur = 8usize;
    while cur < code.len() {
        let sec_id = *code
            .get(cur)
            .ok_or_else(|| String::from("truncated WASM section id"))?;
        cur += 1;
        let sec_len = read_leb_u32(code, &mut cur)? as usize;
        let sec = code
            .get(cur..cur.saturating_add(sec_len))
            .ok_or_else(|| String::from("truncated WASM section payload"))?;
        cur += sec_len;

        match sec_id {
            1 => {
                let mut sc = 0usize;
                let count = read_leb_u32(sec, &mut sc)?;
                for _ in 0..count {
                    let form = *sec
                        .get(sc)
                        .ok_or_else(|| String::from("truncated functype"))?;
                    sc += 1;
                    if form != 0x60 {
                        return Err(String::from("invalid WASM functype tag"));
                    }
                    let plen = read_leb_u32(sec, &mut sc)? as usize;
                    for &vt in sec
                        .get(sc..sc + plen)
                        .ok_or_else(|| String::from("truncated params"))?
                    {
                        check_valtype_no_float(vt)?;
                    }
                    sc += plen;
                    let rlen = read_leb_u32(sec, &mut sc)? as usize;
                    for &vt in sec
                        .get(sc..sc + rlen)
                        .ok_or_else(|| String::from("truncated results"))?
                    {
                        check_valtype_no_float(vt)?;
                    }
                    sc += rlen;
                }
            }
            2 => {
                let mut sc = 0usize;
                let count = read_leb_u32(sec, &mut sc)?;
                for _ in 0..count {
                    check_import(sec, &mut sc)?;
                }
            }
            5 => {
                let mut sc = 0usize;
                let count = read_leb_u32(sec, &mut sc)?;
                for _ in 0..count {
                    check_memory_limits(sec, &mut sc)?;
                }
            }
            6 => {
                let mut sc = 0usize;
                let count = read_leb_u32(sec, &mut sc)?;
                for _ in 0..count {
                    check_global_type(sec, &mut sc)?;
                    // The initial value is an expression of its own.
                    while scan_instruction(sec, &mut sc)? != 0x0b {}
                }
            }
            7 => {
                let mut sc = 0usize;
                let count = read_leb_u32(sec, &mut sc)?;
                for _ in 0..count {
                    let name_len = read_leb_u32(sec, &mut sc)? as usize;
                    let name_b = sec
                        .get(sc..sc + name_len)
                        .ok_or_else(|| String::from("truncated export name"))?;
                    sc += name_len;
                    let name = std::str::from_utf8(name_b)
                        .map_err(|_| String::from("non-UTF8 WASM export"))?;
                    if FORBIDDEN_IBC_EXPORTS.contains(&name) || name.starts_with("ibc_") {
                        return Err(format!("IBC entry point `{name}` is refused on Budlum UEL"));
                    }
                    sc += 1;
                    let _idx = read_leb_u32(sec, &mut sc)?;
                }
            }
            10 => {
                let mut sc = 0usize;
                let count = read_leb_u32(sec, &mut sc)?;
                for _ in 0..count {
                    let body_len = read_leb_u32(sec, &mut sc)? as usize;
                    let body = sec
                        .get(sc..sc + body_len)
                        .ok_or_else(|| String::from("truncated code body"))?;
                    sc += body_len;
                    scan_code_body_no_floats(body)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Builds a minimal valid WebAssembly binary carrying `CosmWasm` exports
/// (`instantiate`, `execute`, `query`) so tests and CW20/CW721 templates pass
/// real binary validation.
#[must_use]
pub fn build_valid_cosmwasm_module(export_names: &[&str], body_ops: &[u8]) -> Vec<u8> {
    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    // Section 1: Type `[ -> ]`
    wasm.extend_from_slice(&[0x01, 0x04, 0x01, 0x60, 0x00, 0x00]);
    // Section 3: Function (1 func of type 0)
    wasm.extend_from_slice(&[0x03, 0x02, 0x01, 0x00]);
    // Section 5: Memory (min 1 page, max 256 pages <= 1024)
    wasm.extend_from_slice(&[0x05, 0x05, 0x01, 0x01, 0x01, 0x80, 0x02]);
    // Section 7: Exports
    let mut exp_sec = vec![export_names.len() as u8];
    for name in export_names {
        exp_sec.push(name.len() as u8);
        exp_sec.extend_from_slice(name.as_bytes());
        exp_sec.push(0x00);
        exp_sec.push(0x00);
    }
    wasm.push(0x07);
    wasm.push(exp_sec.len() as u8);
    wasm.extend_from_slice(&exp_sec);
    // Section 10: Code
    let mut func_body = vec![0x00]; // 0 local decls
    func_body.extend_from_slice(body_ops);
    func_body.push(0x0b); // end
    let mut code_sec = vec![0x01, func_body.len() as u8];
    code_sec.extend_from_slice(&func_body);
    wasm.push(0x0a);
    wasm.push(code_sec.len() as u8);
    wasm.extend_from_slice(&code_sec);
    wasm
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct WasmContractMeta {
    pub(crate) code_hash: String,
    pub(crate) creator: String,
    pub(crate) label: String,
}

/// Stateless WASM (`CosmWasm` ABI) execution environment worker (`budlum-ee-wasm`).
#[derive(Debug, Default, Clone)]
pub struct WasmEe;

impl WasmEe {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

pub(crate) fn wasm_store_key(contract: &[u8], key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(contract.len() + 1 + key.len());
    out.extend_from_slice(contract);
    out.push(b':');
    out.extend_from_slice(key);
    out
}

fn read_store(host: &dyn HostRead, contract: &[u8], key: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let ns = Namespace::new(NS_WASM_STORE).map_err(|e| e.to_string())?;
    host.read(&ns, &wasm_store_key(contract, key))
        .map_err(|e| e.to_string())
}

/// BGU charged per byte of key plus value a `CosmWasm` store write stages.
const WASM_STORE_BYTE_BGU: u64 = 200;
/// BGU charged per byte of module code a `CosmWasm` deploy stores.
const WASM_DEPLOY_BYTE_BGU: u64 = 200;
/// Longest store key a message may produce. Every key is a short fixed prefix
/// followed by names the caller chooses.
const MAX_WASM_STORE_KEY_BYTES: usize = 1_280;
/// Largest value one store entry may hold.
const MAX_WASM_STORE_VALUE_BYTES: usize = 64 * 1024;

/// The BGU a store write of `key` and `val` for `contract` costs.
fn store_write_cost(contract: &[u8], key: &[u8], val: Option<&[u8]>) -> u64 {
    let bytes = contract
        .len()
        .saturating_add(1)
        .saturating_add(key.len())
        .saturating_add(val.map_or(0, <[u8]>::len));
    u64::try_from(bytes)
        .unwrap_or(u64::MAX)
        .saturating_mul(WASM_STORE_BYTE_BGU)
}

/// Stage one `CosmWasm` store write.
///
/// This is the only door a message has to `ee/wasm/store`, so the bound on an
/// entry and the price of its bytes live here and not in the message that
/// asked for it: a message shape cannot be cheaper than another, and a shape
/// added later cannot be added unpriced. Consensus state grows by the key and
/// the value, so the charge is linear in both, and a write the remaining
/// budget cannot pay for fails the call.
fn write_store(
    host: &mut dyn HostApi,
    contract: &[u8],
    key: &[u8],
    val: Option<&[u8]>,
) -> Result<(), String> {
    if key.len() > MAX_WASM_STORE_KEY_BYTES {
        return Err(String::from("CosmWasm storage key exceeds 1280 bytes"));
    }
    if val.is_some_and(|v| v.len() > MAX_WASM_STORE_VALUE_BYTES) {
        return Err(String::from("CosmWasm storage value exceeds 64 KiB cap"));
    }
    let ns = Namespace::new(NS_WASM_STORE).map_err(|e| e.to_string())?;
    host.charge(store_write_cost(contract, key, val))
        .map_err(|_| String::from("out of gas writing CosmWasm storage"))?;
    host.write(&ns, &wasm_store_key(contract, key), val)
        .map_err(|e| e.to_string())
}

fn load_contract_meta(
    host: &dyn HostRead,
    contract: &[u8],
) -> Result<Option<WasmContractMeta>, String> {
    let c_ns = Namespace::new(NS_WASM_CONTRACT).map_err(|e| e.to_string())?;
    let Some(meta_b) = host.read(&c_ns, contract).map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    let meta: WasmContractMeta = serde_json::from_slice(&meta_b).map_err(|e| e.to_string())?;
    Ok(Some(meta))
}

fn require_creator_or_self(
    host: &dyn HostRead,
    contract: &[u8],
    sender_str: &str,
) -> Result<(), String> {
    if sender_str == wasm_principal(contract) {
        return Ok(());
    }
    let Some(meta) = load_contract_meta(host, contract)? else {
        return Err(String::from("unknown CosmWasm contract metadata"));
    };
    if meta.creator == sender_str {
        Ok(())
    } else {
        Err(String::from("unauthorized CosmWasm creator action"))
    }
}

fn require_authorized_writer(
    host: &dyn HostRead,
    contract: &[u8],
    sender_str: &str,
) -> Result<(), String> {
    if require_creator_or_self(host, contract, sender_str).is_ok() {
        return Ok(());
    }
    let allow_k = format!("sys:allowed_writer:{sender_str}");
    if read_store(host, contract, allow_k.as_bytes())?.is_some_and(|v| v == b"1") {
        Ok(())
    } else {
        Err(String::from("unauthorized CosmWasm storage write"))
    }
}

fn load_wasm_code(host: &dyn HostRead, contract: &[u8]) -> Result<Vec<u8>, String> {
    let c_ns = Namespace::new(NS_WASM_CONTRACT).map_err(|e| e.to_string())?;
    let Some(meta_b) = host.read(&c_ns, contract).map_err(|e| e.to_string())? else {
        return Ok(Vec::new());
    };
    let meta: serde_json::Value = serde_json::from_slice(&meta_b).map_err(|e| e.to_string())?;
    let Some(ch_hex) = meta.get("code_hash").and_then(|v| v.as_str()) else {
        return Ok(Vec::new());
    };
    let ch = hex::decode(ch_hex).map_err(|e| e.to_string())?;
    let code_ns = Namespace::new(NS_WASM_CODE).map_err(|e| e.to_string())?;
    Ok(host
        .read(&code_ns, &ch)
        .map_err(|e| e.to_string())?
        .unwrap_or_default())
}

/// The name a caller goes by in contract storage: the id itself when it is
/// text, as every `bud1...` alias is, and `0x` with its hex otherwise.
///
/// Decoding raw bytes as text replaced each byte that is not text by the same
/// character, so two callers could share one name, and with it one balance and
/// one set of permissions.
pub(crate) fn wasm_principal(id: &[u8]) -> String {
    std::str::from_utf8(id).map_or_else(|_| format!("0x{}", hex::encode(id)), str::to_owned)
}

/// The EVM address a WASM principal is, as seen by an EVM home contract.
///
/// A `bud1...` name already carries an address: 20 bytes are an EVM address,
/// 32 bytes a native account whose EVM alias the chain derives. Hashing the
/// text instead gave both an address nobody signs for on the EVM side, so
/// tokens sent to them through a pointer could not be moved there again. Any
/// other principal (a contract id) keeps an address of its own by hash.
pub(crate) fn wasm_principal_to_evm20(principal: &str) -> [u8; 20] {
    if let Ok((hrp, bytes)) = bech32_decode(principal) {
        if hrp == "bud" {
            if let Ok(addr20) = <[u8; 20]>::try_from(bytes.as_slice()) {
                return addr20;
            }
            if let Ok(addr32) = <[u8; 32]>::try_from(bytes.as_slice()) {
                return crate::execution::coordinator::alias::derive_evm_alias(&Address::from(
                    addr32,
                ));
            }
        }
    }
    let mut h = Keccak256::new();
    h.update(b"BDLM_EVM_ALIAS_V1");
    h.update(principal.as_bytes());
    let d: [u8; 32] = h.finalize().into();
    let [_, _, _, _, _, _, _, _, _, _, _, _, tail @ ..] = d;
    tail
}

fn abi_word_addr(addr: &[u8; 20]) -> [u8; 32] {
    let mut w = [0u8; 32];
    if let Some(lo) = w.get_mut(12..32) {
        lo.copy_from_slice(addr);
    }
    w
}

fn abi_word_u128(v: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    if let Some(lo) = w.get_mut(16..32) {
        lo.copy_from_slice(&v.to_be_bytes());
    }
    w
}

fn decode_word_addr(raw: &[u8]) -> Result<[u8; 20], String> {
    raw.get(12..32)
        .and_then(|tail| tail.try_into().ok())
        .ok_or_else(|| String::from("home contract returned no address"))
}

fn decode_word_u128(raw: &[u8]) -> u128 {
    let Some(lo) = raw.get(16..32) else {
        return 0;
    };
    let Ok(arr) = <[u8; 16]>::try_from(lo) else {
        return 0;
    };
    u128::from_be_bytes(arr)
}

/// Reads a required non-empty text field of a message.
///
/// A missing field used to read as `""`: the tokens then went to the empty
/// principal, which nobody holds, and the call reported success.
fn msg_text<'a>(msg: &'a serde_json::Value, field: &str) -> Result<&'a str, String> {
    msg.get(field)
        .and_then(serde_json::Value::as_str)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| format!("message field `{field}` must be a non-empty string"))
}

/// Reads a required unsigned integer field written as a decimal string.
///
/// A missing or malformed one used to read as `0`, so a transfer of nothing
/// reported success and a malformed token id acted on token 0.
fn msg_uint(msg: &serde_json::Value, field: &str) -> Result<u128, String> {
    msg_text(msg, field)?
        .parse()
        .map_err(|_| format!("message field `{field}` must be an unsigned integer string"))
}

fn execute_wasm_pointer_to_evm(
    ptr: &PointerDescriptor,
    sender_str: &str,
    msg_json: &serde_json::Value,
    is_static: bool,
    gas_budget: u64,
    host: &mut dyn HostApi,
) -> Result<(OutcomeStatus, Vec<u8>), String> {
    let caller20 = wasm_principal_to_evm20(sender_str);
    let home_evm = ptr.home_ref.clone();

    let call_evm = |host: &mut dyn HostApi, calldata: Vec<u8>, read_only: bool| {
        let wrapped = if read_only {
            wrap_static_universal_input(&calldata)
        } else {
            calldata
        };
        host.universal_call(UniversalCall {
            from: EeIdentity {
                ee: EeId::EVM,
                id: caller20.to_vec(),
            },
            to_ee: EeId::EVM,
            target: EeIdentity {
                ee: EeId::EVM,
                id: home_evm.clone(),
            },
            value: BudAmount(0),
            input: wrapped,
            gas_limit: gas_budget / 2 + 10_000,
            is_static: read_only,
        })
        .map_err(|e| e.to_string())
    };

    if let Some(q_obj) = msg_json.get("query") {
        if let Some(bal_q) = q_obj.get("balance") {
            let addr_s = msg_text(bal_q, "address")?;
            let mut cd = solidity_selector("balanceOf(address)").to_vec();
            cd.extend_from_slice(&abi_word_addr(&wasm_principal_to_evm20(addr_s)));
            let ures = call_evm(host, cd, true)?;
            if !ures.success {
                return Ok((OutcomeStatus::Revert, ures.output));
            }
            let bal = decode_word_u128(&ures.output);
            let out = serde_json::to_vec(&serde_json::json!({ "balance": bal.to_string() }))
                .map_err(|e| e.to_string())?;
            return Ok((OutcomeStatus::Success, out));
        }
        if let Some(alw_q) = q_obj.get("allowance") {
            let owner_s = msg_text(alw_q, "owner")?;
            let spender_s = msg_text(alw_q, "spender")?;
            let mut cd = solidity_selector("allowance(address,address)").to_vec();
            cd.extend_from_slice(&abi_word_addr(&wasm_principal_to_evm20(owner_s)));
            cd.extend_from_slice(&abi_word_addr(&wasm_principal_to_evm20(spender_s)));
            let ures = call_evm(host, cd, true)?;
            if !ures.success {
                return Ok((OutcomeStatus::Revert, ures.output));
            }
            let alw = decode_word_u128(&ures.output);
            let out = serde_json::to_vec(&serde_json::json!({ "allowance": alw.to_string() }))
                .map_err(|e| e.to_string())?;
            return Ok((OutcomeStatus::Success, out));
        }
        if q_obj.get("token_info").is_some() {
            let out = serde_json::to_vec(&serde_json::json!({
                "name": ptr.name,
                "symbol": ptr.symbol,
                "decimals": ptr.decimals,
            }))
            .map_err(|e| e.to_string())?;
            return Ok((OutcomeStatus::Success, out));
        }
        if let Some(owner_q) = q_obj.get("owner_of") {
            let tid: u128 = msg_uint(owner_q, "token_id")?;
            let mut cd = solidity_selector("ownerOf(uint256)").to_vec();
            cd.extend_from_slice(&abi_word_u128(tid));
            let ures = call_evm(host, cd, true)?;
            if !ures.success {
                return Ok((OutcomeStatus::Revert, ures.output));
            }
            // `owner_of` answers with a name here, as a CW721 contract does,
            // not with the ABI word of the home contract.
            let owner = derive_foreign_cosmos_bech32(&decode_word_addr(&ures.output)?);
            return Ok((OutcomeStatus::Success, owner.into_bytes()));
        }
    }

    if is_static {
        return Ok((OutcomeStatus::Revert, b"static CW pointer write".to_vec()));
    }
    let exec_obj = msg_json.get("execute").unwrap_or(msg_json);
    if let Some(tr) = exec_obj.get("transfer") {
        let rcpt = msg_text(tr, "recipient")?;
        let amt: u128 = msg_uint(tr, "amount")?;
        let mut cd = solidity_selector("transfer(address,uint256)").to_vec();
        cd.extend_from_slice(&abi_word_addr(&wasm_principal_to_evm20(rcpt)));
        cd.extend_from_slice(&abi_word_u128(amt));
        let ures = call_evm(host, cd, false)?;
        return Ok((
            if ures.success {
                OutcomeStatus::Success
            } else {
                OutcomeStatus::Revert
            },
            ures.output,
        ));
    }
    if let Some(inc) = exec_obj
        .get("increase_allowance")
        .or_else(|| exec_obj.get("approve"))
    {
        if ptr.standard == AssetStandard::Fungible {
            let spender = msg_text(inc, "spender")?;
            let mut amt: u128 = msg_uint(inc, "amount")?;
            // ERC-20 can only set an allowance, and this message adds to one.
            if exec_obj.get("increase_allowance").is_some() {
                let mut cd = solidity_selector("allowance(address,address)").to_vec();
                cd.extend_from_slice(&abi_word_addr(&caller20));
                cd.extend_from_slice(&abi_word_addr(&wasm_principal_to_evm20(spender)));
                let current = call_evm(host, cd, true)?;
                if !current.success {
                    return Ok((OutcomeStatus::Revert, current.output));
                }
                amt = decode_word_u128(&current.output).saturating_add(amt);
            }
            let mut cd = solidity_selector("approve(address,uint256)").to_vec();
            cd.extend_from_slice(&abi_word_addr(&wasm_principal_to_evm20(spender)));
            cd.extend_from_slice(&abi_word_u128(amt));
            let ures = call_evm(host, cd, false)?;
            return Ok((
                if ures.success {
                    OutcomeStatus::Success
                } else {
                    OutcomeStatus::Revert
                },
                ures.output,
            ));
        }
        let spender = msg_text(inc, "spender")?;
        let tid: u128 = msg_uint(inc, "token_id")?;
        let mut cd = solidity_selector("approve(address,uint256)").to_vec();
        cd.extend_from_slice(&abi_word_addr(&wasm_principal_to_evm20(spender)));
        cd.extend_from_slice(&abi_word_u128(tid));
        let ures = call_evm(host, cd, false)?;
        return Ok((
            if ures.success {
                OutcomeStatus::Success
            } else {
                OutcomeStatus::Revert
            },
            ures.output,
        ));
    }
    if let Some(tf) = exec_obj.get("transfer_from") {
        let owner = msg_text(tf, "owner")?;
        let rcpt = msg_text(tf, "recipient")?;
        let amt: u128 = msg_uint(tf, "amount")?;
        let mut cd = solidity_selector("transferFrom(address,address,uint256)").to_vec();
        cd.extend_from_slice(&abi_word_addr(&wasm_principal_to_evm20(owner)));
        cd.extend_from_slice(&abi_word_addr(&wasm_principal_to_evm20(rcpt)));
        cd.extend_from_slice(&abi_word_u128(amt));
        let ures = call_evm(host, cd, false)?;
        return Ok((
            if ures.success {
                OutcomeStatus::Success
            } else {
                OutcomeStatus::Revert
            },
            ures.output,
        ));
    }
    if let Some(tn) = exec_obj.get("transfer_nft") {
        let rcpt = msg_text(tn, "recipient")?;
        let tid: u128 = msg_uint(tn, "token_id")?;
        // An approved spender moves the token out of its owner's account. The
        // home contract decides whether this caller may.
        let mut cd = solidity_selector("ownerOf(uint256)").to_vec();
        cd.extend_from_slice(&abi_word_u128(tid));
        let owner = call_evm(host, cd, true)?;
        if !owner.success {
            return Ok((OutcomeStatus::Revert, owner.output));
        }
        let mut cd = solidity_selector("safeTransferFrom(address,address,uint256)").to_vec();
        cd.extend_from_slice(&abi_word_addr(&decode_word_addr(&owner.output)?));
        cd.extend_from_slice(&abi_word_addr(&wasm_principal_to_evm20(rcpt)));
        cd.extend_from_slice(&abi_word_u128(tid));
        let ures = call_evm(host, cd, false)?;
        return Ok((
            if ures.success {
                OutcomeStatus::Success
            } else {
                OutcomeStatus::Revert
            },
            ures.output,
        ));
    }
    Ok((
        OutcomeStatus::Revert,
        b"unsupported CW pointer action".to_vec(),
    ))
}

fn parse_wasm_party32(host: &dyn HostRead, home_ee: EeId, raw: &str) -> [u8; 32] {
    let trimmed_raw = raw.trim();
    if let Ok((hrp, bytes)) = bech32_decode(trimmed_raw) {
        if hrp == "bud" {
            if let Ok(arr32) = <[u8; 32]>::try_from(bytes.as_slice()) {
                let resolved = resolve_pointer_party_for_home(host, &arr32, home_ee);
                if let Ok(mapped) = <[u8; 32]>::try_from(resolved.as_slice()) {
                    return mapped;
                }
                return arr32;
            }
        }
    }
    let trimmed = trimmed_raw.trim_start_matches("0x");
    if let Ok(bytes) = hex::decode(trimmed) {
        if let Ok(arr32) = <[u8; 32]>::try_from(bytes.as_slice()) {
            let resolved = resolve_pointer_party_for_home(host, &arr32, home_ee);
            if let Ok(mapped) = <[u8; 32]>::try_from(resolved.as_slice()) {
                return mapped;
            }
            return arr32;
        }
    }
    Sha256::digest(trimmed_raw.as_bytes()).into()
}

fn execute_wasm_pointer_to_svm_or_move(
    ptr: &PointerDescriptor,
    sender_str: &str,
    msg_json: &serde_json::Value,
    is_static: bool,
    gas_budget: u64,
    host: &mut dyn HostApi,
) -> Result<(OutcomeStatus, Vec<u8>), String> {
    let home_ee = EeId(ptr.home_ee);
    if let Some(q_obj) = msg_json.get("query") {
        if q_obj.get("token_info").is_some() {
            let out = serde_json::to_vec(&serde_json::json!({
                "name": ptr.name,
                "symbol": ptr.symbol,
                "decimals": ptr.decimals,
            }))
            .map_err(|e| e.to_string())?;
            return Ok((OutcomeStatus::Success, out));
        }
        let (key_name, raw_payload) = if let Some(bal_q) = q_obj.get("balance") {
            let owner = parse_wasm_party32(host, home_ee, msg_text(bal_q, "address")?);
            let bytes = if home_ee == EeId::SVM {
                serde_json::to_vec(&SplPointerOp::BalanceOf { owner }).map_err(|e| e.to_string())?
            } else {
                serde_json::to_vec(&MovePointerOp::Balance {
                    flavor: MovePointerFlavor::FungibleAsset,
                    owner,
                })
                .map_err(|e| e.to_string())?
            };
            ("balance", bytes)
        } else if let Some(alw_q) = q_obj.get("allowance") {
            let owner = parse_wasm_party32(host, home_ee, msg_text(alw_q, "owner")?);
            let party = parse_wasm_party32(host, home_ee, msg_text(alw_q, "spender")?);
            let bytes = if home_ee == EeId::SVM {
                serde_json::to_vec(&SplPointerOp::Allowance {
                    owner,
                    delegate: party,
                })
                .map_err(|e| e.to_string())?
            } else {
                serde_json::to_vec(&MovePointerOp::Allowance {
                    flavor: MovePointerFlavor::FungibleAsset,
                    owner,
                    spender: party,
                })
                .map_err(|e| e.to_string())?
            };
            ("allowance", bytes)
        } else {
            return Ok((
                OutcomeStatus::Revert,
                b"unsupported CW pointer query".to_vec(),
            ));
        };
        let ures = host
            .universal_call(UniversalCall {
                from: EeIdentity {
                    ee: EeId::WASM,
                    id: sender_str.as_bytes().to_vec(),
                },
                to_ee: home_ee,
                target: EeIdentity {
                    ee: home_ee,
                    id: ptr.home_ref.clone(),
                },
                value: BudAmount(0),
                input: wrap_static_universal_input(&raw_payload),
                gas_limit: gas_budget / 2 + 10_000,
                is_static: true,
            })
            .map_err(|e| e.to_string())?;
        if !ures.success {
            return Ok((OutcomeStatus::Revert, ures.output));
        }
        let num = <[u8; 16]>::try_from(ures.output.as_slice()).map_or(0, u128::from_le_bytes);
        let out = serde_json::to_vec(&serde_json::json!({ key_name: num.to_string() }))
            .map_err(|e| e.to_string())?;
        return Ok((OutcomeStatus::Success, out));
    }

    if is_static {
        return Ok((OutcomeStatus::Revert, b"static CW pointer write".to_vec()));
    }
    let exec_obj = msg_json.get("execute").unwrap_or(msg_json);
    let raw_payload = if let Some(tr) = exec_obj.get("transfer") {
        let to = parse_wasm_party32(host, home_ee, msg_text(tr, "recipient")?);
        let amount: u128 = msg_uint(tr, "amount")?;
        if home_ee == EeId::SVM {
            serde_json::to_vec(&SplPointerOp::Transfer { to, amount }).map_err(|e| e.to_string())?
        } else {
            serde_json::to_vec(&MovePointerOp::Transfer {
                flavor: MovePointerFlavor::FungibleAsset,
                to,
                amount,
            })
            .map_err(|e| e.to_string())?
        }
    } else if let Some(inc) = exec_obj
        .get("increase_allowance")
        .or_else(|| exec_obj.get("approve"))
    {
        let party = parse_wasm_party32(host, home_ee, msg_text(inc, "spender")?);
        let mut amount: u128 = msg_uint(inc, "amount")?;
        // The home program can only set an allowance, and this message adds to one.
        if exec_obj.get("increase_allowance").is_some() {
            let query = serde_json::json!({ "query": { "allowance": {
                "owner": sender_str,
                "spender": msg_text(inc, "spender")?,
            } } });
            let (status, out) = execute_wasm_pointer_to_svm_or_move(
                ptr, sender_str, &query, true, gas_budget, host,
            )?;
            if status != OutcomeStatus::Success {
                return Ok((status, out));
            }
            let current: serde_json::Value =
                serde_json::from_slice(&out).map_err(|e| e.to_string())?;
            amount = msg_uint(&current, "allowance")?.saturating_add(amount);
        }
        if home_ee == EeId::SVM {
            serde_json::to_vec(&SplPointerOp::Approve {
                delegate: party,
                amount,
            })
            .map_err(|e| e.to_string())?
        } else {
            serde_json::to_vec(&MovePointerOp::Approve {
                flavor: MovePointerFlavor::FungibleAsset,
                spender: party,
                amount,
            })
            .map_err(|e| e.to_string())?
        }
    } else if let Some(tf) = exec_obj.get("transfer_from") {
        let owner = parse_wasm_party32(host, home_ee, msg_text(tf, "owner")?);
        let to = parse_wasm_party32(host, home_ee, msg_text(tf, "recipient")?);
        let amount: u128 = msg_uint(tf, "amount")?;
        if home_ee == EeId::SVM {
            serde_json::to_vec(&SplPointerOp::TransferFrom { owner, to, amount })
                .map_err(|e| e.to_string())?
        } else {
            serde_json::to_vec(&MovePointerOp::TransferFrom {
                flavor: MovePointerFlavor::FungibleAsset,
                owner,
                to,
                amount,
            })
            .map_err(|e| e.to_string())?
        }
    } else {
        return Ok((
            OutcomeStatus::Revert,
            b"unsupported CW pointer action".to_vec(),
        ));
    };

    let ures = host
        .universal_call(UniversalCall {
            from: EeIdentity {
                ee: EeId::WASM,
                id: sender_str.as_bytes().to_vec(),
            },
            to_ee: home_ee,
            target: EeIdentity {
                ee: home_ee,
                id: ptr.home_ref.clone(),
            },
            value: BudAmount(0),
            input: raw_payload,
            gas_limit: gas_budget / 2 + 10_000,
            is_static: false,
        })
        .map_err(|e| e.to_string())?;
    Ok((
        if ures.success {
            OutcomeStatus::Success
        } else {
            OutcomeStatus::Revert
        },
        ures.output,
    ))
}

fn handle_cw_query(
    host: &dyn HostRead,
    contract: &[u8],
    q_obj: &serde_json::Value,
) -> Result<Vec<u8>, String> {
    if let Some(bal_q) = q_obj.get("balance") {
        let addr = bal_q
            .get("address")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let k = format!("cw20:bal:{addr}");
        let cur = read_store(host, contract, k.as_bytes())?
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_else(|| String::from("0"));
        return serde_json::to_vec(&serde_json::json!({ "balance": cur }))
            .map_err(|e| e.to_string());
    }
    if let Some(alw_q) = q_obj.get("allowance") {
        let owner = alw_q
            .get("owner")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let spender = alw_q
            .get("spender")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let k = format!("cw20:alw:{owner}:{spender}");
        let cur = read_store(host, contract, k.as_bytes())?
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_else(|| String::from("0"));
        return serde_json::to_vec(&serde_json::json!({ "allowance": cur }))
            .map_err(|e| e.to_string());
    }
    if q_obj.get("token_info").is_some() {
        return Ok(read_store(host, contract, b"cw20:info")?.unwrap_or_else(|| b"{}".to_vec()));
    }
    if let Some(ow_q) = q_obj.get("owner_of") {
        let tid = ow_q
            .get("token_id")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let k = format!("cw721:owner:{tid}");
        let owner = read_store(host, contract, k.as_bytes())?
            .and_then(|b| String::from_utf8(b).ok())
            .ok_or_else(|| String::from("cw721 token not found"))?;
        return Ok(owner.into_bytes());
    }
    if let Some(ni_q) = q_obj.get("nft_info") {
        let tid = ni_q
            .get("token_id")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let k = format!("cw721:uri:{tid}");
        let uri = read_store(host, contract, k.as_bytes())?
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_default();
        return serde_json::to_vec(&serde_json::json!({ "token_uri": uri }))
            .map_err(|e| e.to_string());
    }
    if let Some(raw_q) = q_obj.get("raw") {
        let key_s = raw_q.as_str().unwrap_or_default();
        let kv_key = format!("kv:{key_s}");
        if let Some(val) = read_store(host, contract, kv_key.as_bytes())? {
            return Ok(val);
        }
        return Ok(read_store(host, contract, key_s.as_bytes())?.unwrap_or_default());
    }
    Err(String::from("unknown CosmWasm query"))
}

fn execute_cosmwasm_json(
    contract: &[u8],
    sender_str: &str,
    msg_json: &serde_json::Value,
    is_static: bool,
    gas_budget: u64,
    host: &mut dyn HostApi,
) -> Result<(OutcomeStatus, Vec<u8>), String> {
    for forbidden in FORBIDDEN_COSMOS_SUBMSG_KEYS {
        if msg_json.get(*forbidden).is_some()
            || msg_json
                .get("execute")
                .and_then(|e| e.get(*forbidden))
                .is_some()
        {
            return Ok((
                OutcomeStatus::Revert,
                format!("CosmWasm `{forbidden}` messages are refused on Budlum UEL").into_bytes(),
            ));
        }
    }

    if let Some(q_obj) = msg_json.get("query") {
        return match handle_cw_query(host, contract, q_obj) {
            Ok(bytes) => Ok((OutcomeStatus::Success, bytes)),
            Err(e) => Ok((OutcomeStatus::Revert, e.into_bytes())),
        };
    }

    if is_static {
        return Ok((
            OutcomeStatus::Revert,
            b"state mutation forbidden in static WASM call".to_vec(),
        ));
    }

    let exec_obj = msg_json.get("execute").unwrap_or(msg_json);

    if let Some(auth) = exec_obj.get("authorize_caller") {
        if let Err(reason) = require_creator_or_self(host, contract, sender_str) {
            return Ok((OutcomeStatus::Revert, reason.into_bytes()));
        }
        let caller_str = auth
            .get("caller")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if caller_str.is_empty() {
            return Ok((OutcomeStatus::Revert, b"empty authorized caller".to_vec()));
        }
        let allow_k = format!("sys:allowed_writer:{caller_str}");
        write_store(host, contract, allow_k.as_bytes(), Some(b"1"))?;
        return Ok((OutcomeStatus::Success, b"{\"ok\":true}".to_vec()));
    }

    if let Some(init_cw20) = exec_obj.get("instantiate_cw20") {
        if let Err(reason) = require_creator_or_self(host, contract, sender_str) {
            return Ok((OutcomeStatus::Revert, reason.into_bytes()));
        }
        if read_store(host, contract, b"cw20:info")?.is_some() {
            return Ok((OutcomeStatus::Revert, b"cw20 already instantiated".to_vec()));
        }
        let name = init_cw20
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("CW20");
        let symbol = init_cw20
            .get("symbol")
            .and_then(|v| v.as_str())
            .unwrap_or("CW");
        // A token is instantiated once: a field read as its default because it
        // was malformed could never be put right.
        let decimals = init_cw20.get("decimals").map_or(Ok(6), |v| {
            v.as_u64()
                .and_then(|n| u8::try_from(n).ok())
                .ok_or_else(|| String::from("message field `decimals` must be a number up to 255"))
        })?;
        let mut total = 0u128;
        let mut seen = std::collections::BTreeSet::new();
        if let Some(balances) = init_cw20.get("initial_balances") {
            let arr = balances
                .as_array()
                .ok_or_else(|| String::from("message field `initial_balances` must be a list"))?;
            for item in arr {
                let addr = msg_text(item, "address")?;
                if addr.is_empty() {
                    return Ok((
                        OutcomeStatus::Revert,
                        b"empty cw20 initial balance address".to_vec(),
                    ));
                }
                // A second entry would replace the first balance while both
                // count towards the supply.
                if !seen.insert(addr) {
                    return Ok((
                        OutcomeStatus::Revert,
                        b"duplicate cw20 initial balance address".to_vec(),
                    ));
                }
                let Some(amt_str) = item.get("amount").and_then(|v| v.as_str()) else {
                    return Ok((
                        OutcomeStatus::Revert,
                        b"missing cw20 initial balance amount".to_vec(),
                    ));
                };
                let Ok(amt) = amt_str.parse::<u128>() else {
                    return Ok((
                        OutcomeStatus::Revert,
                        b"invalid cw20 initial balance amount".to_vec(),
                    ));
                };
                let Some(next_total) = total.checked_add(amt) else {
                    return Ok((OutcomeStatus::Revert, b"cw20 supply overflow".to_vec()));
                };
                total = next_total;
                write_store(
                    host,
                    contract,
                    format!("cw20:bal:{addr}").as_bytes(),
                    Some(amt.to_string().as_bytes()),
                )?;
            }
        }
        let info = serde_json::json!({
            "name": name,
            "symbol": symbol,
            "decimals": decimals,
            "total_supply": total.to_string(),
        });
        let info_b = serde_json::to_vec(&info).map_err(|e| e.to_string())?;
        write_store(host, contract, b"cw20:info", Some(&info_b))?;
        return Ok((OutcomeStatus::Success, info_b));
    }

    if let Some(tr) = exec_obj.get("transfer") {
        let rcpt = msg_text(tr, "recipient")?;
        let amt: u128 = msg_uint(tr, "amount")?;
        let fk = format!("cw20:bal:{sender_str}");
        let cur_from: u128 = read_store(host, contract, fk.as_bytes())?
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if cur_from < amt {
            return Ok((OutcomeStatus::Revert, b"insufficient CW20 balance".to_vec()));
        }
        write_store(
            host,
            contract,
            fk.as_bytes(),
            Some((cur_from - amt).to_string().as_bytes()),
        )?;
        let tk = format!("cw20:bal:{rcpt}");
        let cur_to: u128 = read_store(host, contract, tk.as_bytes())?
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        write_store(
            host,
            contract,
            tk.as_bytes(),
            Some(cur_to.saturating_add(amt).to_string().as_bytes()),
        )?;
        let topic_arr: [u8; 32] = Sha256::digest(b"wasm:transfer").into();
        host.emit_log(EeLog {
            emitter: EeIdentity {
                ee: EeId::WASM,
                id: contract.to_vec(),
            },
            topics: vec![topic_arr.to_vec()],
            data: format!("{sender_str}->{rcpt}:{amt}").into_bytes(),
        })
        .map_err(|e| e.to_string())?;
        return Ok((OutcomeStatus::Success, b"{\"ok\":true}".to_vec()));
    }

    if let Some(sa) = exec_obj.get("set_allowance") {
        let spender = msg_text(sa, "spender")?;
        let amt: u128 = msg_uint(sa, "amount")?;
        let ak = format!("cw20:alw:{sender_str}:{spender}");
        write_store(
            host,
            contract,
            ak.as_bytes(),
            Some(amt.to_string().as_bytes()),
        )?;
        return Ok((OutcomeStatus::Success, b"{\"ok\":true}".to_vec()));
    }

    if let Some(inc) = exec_obj.get("increase_allowance") {
        let spender = msg_text(inc, "spender")?;
        let amt: u128 = msg_uint(inc, "amount")?;
        let ak = format!("cw20:alw:{sender_str}:{spender}");
        let cur: u128 = read_store(host, contract, ak.as_bytes())?
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        write_store(
            host,
            contract,
            ak.as_bytes(),
            Some(cur.saturating_add(amt).to_string().as_bytes()),
        )?;
        return Ok((OutcomeStatus::Success, b"{\"ok\":true}".to_vec()));
    }

    if let Some(tf) = exec_obj.get("transfer_from") {
        let owner = msg_text(tf, "owner")?;
        let rcpt = msg_text(tf, "recipient")?;
        let amt: u128 = msg_uint(tf, "amount")?;
        let ak = format!("cw20:alw:{owner}:{sender_str}");
        let alw: u128 = read_store(host, contract, ak.as_bytes())?
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if alw < amt {
            return Ok((
                OutcomeStatus::Revert,
                b"insufficient CW20 allowance".to_vec(),
            ));
        }
        let fk = format!("cw20:bal:{owner}");
        let bal: u128 = read_store(host, contract, fk.as_bytes())?
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if bal < amt {
            return Ok((OutcomeStatus::Revert, b"insufficient CW20 balance".to_vec()));
        }
        write_store(
            host,
            contract,
            ak.as_bytes(),
            Some((alw - amt).to_string().as_bytes()),
        )?;
        write_store(
            host,
            contract,
            fk.as_bytes(),
            Some((bal - amt).to_string().as_bytes()),
        )?;
        let tk = format!("cw20:bal:{rcpt}");
        let cur_to: u128 = read_store(host, contract, tk.as_bytes())?
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        write_store(
            host,
            contract,
            tk.as_bytes(),
            Some(cur_to.saturating_add(amt).to_string().as_bytes()),
        )?;
        return Ok((OutcomeStatus::Success, b"{\"ok\":true}".to_vec()));
    }

    if let Some(mint_nft) = exec_obj.get("mint_nft") {
        if let Err(reason) = require_creator_or_self(host, contract, sender_str) {
            return Ok((OutcomeStatus::Revert, reason.into_bytes()));
        }
        let tid = msg_text(mint_nft, "token_id")?;
        if read_store(host, contract, format!("cw721:owner:{tid}").as_bytes())?.is_some() {
            return Ok((OutcomeStatus::Revert, b"cw721 already minted".to_vec()));
        }
        // Left out, the token is the sender's. Written wrong, it is nobody's.
        let owner = if mint_nft.get("owner").is_some() {
            msg_text(mint_nft, "owner")?
        } else {
            sender_str
        };
        let uri = mint_nft
            .get("token_uri")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        write_store(
            host,
            contract,
            format!("cw721:owner:{tid}").as_bytes(),
            Some(owner.as_bytes()),
        )?;
        write_store(
            host,
            contract,
            format!("cw721:uri:{tid}").as_bytes(),
            Some(uri.as_bytes()),
        )?;
        return Ok((OutcomeStatus::Success, b"{\"ok\":true}".to_vec()));
    }

    if let Some(appr_nft) = exec_obj.get("approve") {
        let spender = msg_text(appr_nft, "spender")?;
        let tid = msg_text(appr_nft, "token_id")?;
        let owner_k = format!("cw721:owner:{tid}");
        let owner = read_store(host, contract, owner_k.as_bytes())?
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_default();
        if owner != sender_str {
            return Ok((OutcomeStatus::Revert, b"not cw721 owner".to_vec()));
        }
        write_store(
            host,
            contract,
            format!("cw721:appr:{tid}").as_bytes(),
            Some(spender.as_bytes()),
        )?;
        return Ok((OutcomeStatus::Success, b"{\"ok\":true}".to_vec()));
    }

    if let Some(tn) = exec_obj.get("transfer_nft") {
        let rcpt = msg_text(tn, "recipient")?;
        let tid = msg_text(tn, "token_id")?;
        let owner_k = format!("cw721:owner:{tid}");
        let appr_k = format!("cw721:appr:{tid}");
        let owner = read_store(host, contract, owner_k.as_bytes())?
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_default();
        let appr = read_store(host, contract, appr_k.as_bytes())?
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_default();
        if sender_str != owner && sender_str != appr {
            return Ok((OutcomeStatus::Revert, b"cw721 unauthorized".to_vec()));
        }
        write_store(host, contract, owner_k.as_bytes(), Some(rcpt.as_bytes()))?;
        write_store(host, contract, appr_k.as_bytes(), None)?;
        return Ok((OutcomeStatus::Success, b"{\"ok\":true}".to_vec()));
    }

    if let Some(custom_val) = exec_obj.get("budlum_msg") {
        if let Err(reason) = require_creator_or_self(host, contract, sender_str) {
            return Ok((OutcomeStatus::Revert, reason.into_bytes()));
        }
        let bmsg: BudlumMsg = serde_json::from_value(custom_val.clone())
            .map_err(|e| format!("invalid BudlumMsg: {e}"))?;
        match bmsg {
            BudlumMsg::UniversalCall {
                target_ee,
                target_hex,
                input_hex,
                value_attos,
                gas_limit_bgu,
            } => {
                let target_b = hex::decode(target_hex).map_err(|e| e.to_string())?;
                let input_b = hex::decode(input_hex).map_err(|e| e.to_string())?;
                if has_reserved_static_prefix(&input_b) {
                    return Err(String::from(
                        "BudlumMsg::UniversalCall input cannot carry reserved static prefix",
                    ));
                }
                let res = host
                    .universal_call(UniversalCall {
                        from: EeIdentity {
                            ee: EeId::WASM,
                            id: contract.to_vec(),
                        },
                        to_ee: EeId(target_ee),
                        target: EeIdentity {
                            ee: EeId(target_ee),
                            id: target_b,
                        },
                        value: BudAmount(value_attos),
                        input: input_b,
                        gas_limit: gas_limit_bgu.min(gas_budget),
                        is_static: false,
                    })
                    .map_err(|e| e.to_string())?;
                return Ok((
                    if res.success {
                        OutcomeStatus::Success
                    } else {
                        OutcomeStatus::Revert
                    },
                    res.output,
                ));
            }
        }
    }

    if let Some(kv) = exec_obj.get("put") {
        // A raw store write is restricted to the contract creator, self, or an
        // explicitly authorized universal caller, and reserved state prefixes
        // (`cw20:`, `cw721:`, `sys:`) may never be overwritten via `put`.
        if let Err(reason) = require_authorized_writer(host, contract, sender_str) {
            return Ok((OutcomeStatus::Revert, reason.into_bytes()));
        }
        let k = kv.get("key").and_then(|v| v.as_str()).unwrap_or_default();
        if k.is_empty()
            || k.len() > 1_024
            || k.starts_with("cw20:")
            || k.starts_with("cw721:")
            || k.starts_with("sys:")
        {
            return Ok((
                OutcomeStatus::Revert,
                b"reserved or oversized CosmWasm storage key".to_vec(),
            ));
        }
        let v = kv.get("value").and_then(|v| v.as_str()).unwrap_or_default();
        if v.len() > MAX_WASM_STORE_VALUE_BYTES {
            return Ok((
                OutcomeStatus::Revert,
                b"CosmWasm storage value exceeds 64 KiB cap".to_vec(),
            ));
        }
        let namespaced = format!("kv:{k}");
        // `write_store` charges the bytes. A write the call's own limit could
        // never pay for is refused before the host is asked.
        if store_write_cost(contract, namespaced.as_bytes(), Some(v.as_bytes())) > gas_budget {
            return Err(String::from("out of gas writing CosmWasm storage"));
        }
        write_store(host, contract, namespaced.as_bytes(), Some(v.as_bytes()))?;
        return Ok((OutcomeStatus::Success, v.as_bytes().to_vec()));
    }

    Ok((
        OutcomeStatus::Revert,
        b"unknown CosmWasm execute message".to_vec(),
    ))
}

impl ExecutionEnvironment for WasmEe {
    fn id(&self) -> EeId {
        EeId::WASM
    }

    fn validate_deploy(&self, code: &[u8]) -> Result<CodeInfo, EeRefusal> {
        validate_cosmwasm_bytecode(code).map_err(|message| EeRefusal {
            code: RefusalCode::InvalidCode,
            message,
        })?;
        let code_hash: [u8; 32] = Sha256::digest(code).into();
        Ok(CodeInfo {
            code_hash,
            abi_tag: String::from("cosmwasm-v1"),
        })
    }

    fn execute(
        &mut self,
        _ctx: &BlockContext,
        call: &EeCall,
        host: &mut dyn HostApi,
    ) -> Result<EeOutcome, EeFault> {
        let (is_static, raw_in) = unwrap_static_universal_input(&call.input);
        if host.charge(15_000).is_err() {
            return Ok(EeOutcome {
                status: OutcomeStatus::OutOfGas,
                output: Vec::new(),
                gas_used: call.gas_limit,
            });
        }
        let sender_str = wasm_principal(&call.caller.id);

        match call.kind {
            EeCallKind::Deploy => {
                if is_static {
                    return Ok(EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: b"static deploy refused".to_vec(),
                        gas_used: 15_000,
                    });
                }
                if let Err(reason) = validate_cosmwasm_bytecode(raw_in) {
                    return Ok(EeOutcome {
                        status: OutcomeStatus::InvalidCode,
                        output: reason.into_bytes(),
                        gas_used: 15_000,
                    });
                }
                // The module is consensus state as well: its bytes are priced
                // like the bytes a contract stores.
                let deploy_gas = u64::try_from(raw_in.len())
                    .unwrap_or(u64::MAX)
                    .saturating_mul(WASM_DEPLOY_BYTE_BGU);
                if host.charge(deploy_gas).is_err() {
                    return Ok(EeOutcome {
                        status: OutcomeStatus::OutOfGas,
                        output: Vec::new(),
                        gas_used: call.gas_limit,
                    });
                }
                let code_hash: [u8; 32] = Sha256::digest(raw_in).into();
                let Ok(code_ns) = Namespace::new(NS_WASM_CODE) else {
                    return Ok(EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: Vec::new(),
                        gas_used: 15_000,
                    });
                };
                let Ok(contract_ns) = Namespace::new(NS_WASM_CONTRACT) else {
                    return Ok(EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: Vec::new(),
                        gas_used: 15_000,
                    });
                };
                match host.read(&contract_ns, &call.target.id) {
                    Ok(Some(_)) => {
                        return Ok(EeOutcome {
                            status: OutcomeStatus::Revert,
                            output: b"target CosmWasm contract already exists".to_vec(),
                            gas_used: 15_000,
                        });
                    }
                    Err(_) => {
                        return Ok(EeOutcome {
                            status: OutcomeStatus::Revert,
                            output: b"failed reading wasm contract meta".to_vec(),
                            gas_used: 15_000,
                        });
                    }
                    Ok(None) => {}
                }
                if host.write(&code_ns, &code_hash, Some(raw_in)).is_err() {
                    return Ok(EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: b"failed writing wasm code".to_vec(),
                        gas_used: 15_000,
                    });
                }
                let meta = WasmContractMeta {
                    code_hash: hex::encode(code_hash),
                    creator: sender_str,
                    label: String::from("cosmwasm"),
                };
                // An unencodable record must not be stored as empty bytes: the
                // contract's metadata would then fail to decode on every read.
                let Ok(meta_b) = serde_json::to_vec(&meta) else {
                    return Ok(EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: b"wasm contract meta does not encode".to_vec(),
                        gas_used: 15_000,
                    });
                };
                if host
                    .write(&contract_ns, &call.target.id, Some(&meta_b))
                    .is_err()
                {
                    return Ok(EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: b"failed writing wasm contract meta".to_vec(),
                        gas_used: 15_000,
                    });
                }
                Ok(EeOutcome {
                    status: OutcomeStatus::Success,
                    output: call.target.id.clone(),
                    gas_used: 25_000u64.saturating_add(deploy_gas),
                })
            }
            EeCallKind::Call => {
                let code = match load_wasm_code(host, &call.target.id) {
                    Ok(c) => c,
                    Err(e) => {
                        return Ok(EeOutcome {
                            status: OutcomeStatus::Revert,
                            output: e.into_bytes(),
                            gas_used: 15_000,
                        });
                    }
                };
                if code.is_empty() {
                    return Ok(EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: b"unknown CosmWasm contract".to_vec(),
                        gas_used: 15_000,
                    });
                }
                let verified_ptr =
                    match verify_canonical_pointer_bytecode(&code, EeId::WASM, &call.target.id) {
                        Ok(ptr) => ptr,
                        Err(reason) => {
                            return Ok(EeOutcome {
                                status: OutcomeStatus::Revert,
                                output: reason.into_bytes(),
                                gas_used: 15_000,
                            });
                        }
                    };
                // A pointer cannot pay BUD out: value sent to one would be lost.
                if call.value.0 > 0 && verified_ptr.is_some() {
                    return Ok(EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: b"pointer contract rejects value".to_vec(),
                        gas_used: 15_000,
                    });
                }
                let Ok(msg_json) = serde_json::from_slice::<serde_json::Value>(raw_in) else {
                    return Ok(EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: b"CosmWasm message must be valid JSON".to_vec(),
                        gas_used: 15_000,
                    });
                };
                let res = if let Some(ptr) = verified_ptr {
                    if EeId(ptr.home_ee) == EeId::EVM {
                        execute_wasm_pointer_to_evm(
                            &ptr,
                            &sender_str,
                            &msg_json,
                            is_static,
                            call.gas_limit,
                            host,
                        )
                    } else {
                        execute_wasm_pointer_to_svm_or_move(
                            &ptr,
                            &sender_str,
                            &msg_json,
                            is_static,
                            call.gas_limit,
                            host,
                        )
                    }
                } else {
                    execute_cosmwasm_json(
                        &call.target.id,
                        &sender_str,
                        &msg_json,
                        is_static,
                        call.gas_limit,
                        host,
                    )
                };
                match res {
                    Ok((status, output)) => Ok(EeOutcome {
                        status,
                        output,
                        gas_used: 20_000,
                    }),
                    Err(msg) if msg.contains("out of gas") => Ok(EeOutcome {
                        status: OutcomeStatus::OutOfGas,
                        output: Vec::new(),
                        gas_used: call.gas_limit,
                    }),
                    Err(msg) => Ok(EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: msg.into_bytes(),
                        gas_used: 20_000,
                    }),
                }
            }
        }
    }

    fn query(
        &self,
        _ctx: &BlockContext,
        q: &EeQuery,
        host: &dyn HostRead,
    ) -> Result<Vec<u8>, EeRefusal> {
        let msg_json: serde_json::Value =
            serde_json::from_slice(&q.input).map_err(|e| EeRefusal {
                code: RefusalCode::InvalidCode,
                message: format!("invalid CosmWasm query JSON: {e}"),
            })?;
        let inner = msg_json.get("query").unwrap_or(&msg_json);
        handle_cw_query(host, &q.target.id, inner).map_err(|message| EeRefusal {
            code: RefusalCode::Denied,
            message,
        })
    }
}

#[cfg(test)]
mod creator_gate_tests {
    use super::*;
    use budlum_uel_abi::{HostError, OutOfGas, UniversalResult};
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct MockHost {
        /// BGU charged so far.
        charged: u64,
        /// The most the host lets a call charge, when set.
        budget: Option<u64>,
        store: BTreeMap<(String, Vec<u8>), Vec<u8>>,
    }

    impl MockHost {
        fn with_creator(contract: &[u8], creator: &str) -> Self {
            let mut host = Self::default();
            let meta = serde_json::json!({
                "code_hash": "00",
                "creator": creator,
                "label": "cosmwasm",
            });
            host.store.insert(
                (NS_WASM_CONTRACT.to_owned(), contract.to_vec()),
                serde_json::to_vec(&meta).unwrap(),
            );
            host
        }
    }

    impl HostRead for MockHost {
        fn read(&self, ns: &Namespace, key: &[u8]) -> Result<Option<Vec<u8>>, HostError> {
            Ok(self
                .store
                .get(&(ns.as_str().to_owned(), key.to_vec()))
                .cloned())
        }

        fn bud_balance(&self, _who: &EeIdentity) -> Result<BudAmount, HostError> {
            Ok(BudAmount(0))
        }
    }

    impl HostApi for MockHost {
        fn write(
            &mut self,
            ns: &Namespace,
            key: &[u8],
            value: Option<&[u8]>,
        ) -> Result<(), HostError> {
            match value {
                Some(v) => {
                    self.store
                        .insert((ns.as_str().to_owned(), key.to_vec()), v.to_vec());
                }
                None => {
                    self.store.remove(&(ns.as_str().to_owned(), key.to_vec()));
                }
            }
            Ok(())
        }

        fn universal_call(&mut self, _call: UniversalCall) -> Result<UniversalResult, HostError> {
            Err(HostError::Denied(String::from("no universal call in test")))
        }

        fn emit_log(&mut self, _log: EeLog) -> Result<(), HostError> {
            Ok(())
        }

        fn charge(&mut self, bgu: u64) -> Result<(), OutOfGas> {
            let next = self.charged.saturating_add(bgu);
            if self.budget.is_some_and(|budget| next > budget) {
                return Err(OutOfGas);
            }
            self.charged = next;
            Ok(())
        }

        fn bud_transfer(
            &mut self,
            _from: &EeIdentity,
            _to: &EeIdentity,
            _attos: u128,
        ) -> Result<(), HostError> {
            Ok(())
        }
    }

    /// What one message charges a fresh host.
    fn charged_by(sender: &str, msg: &serde_json::Value) -> u64 {
        let contract = b"contract-1";
        let mut host = MockHost::with_creator(contract, "creator");
        let (status, _) =
            execute_cosmwasm_json(contract, sender, msg, false, u64::MAX, &mut host).unwrap();
        assert_eq!(status, OutcomeStatus::Success, "msg: {msg}");
        host.charged
    }

    /// Every message that writes the store pays for the bytes of the key and
    /// the value it writes, not only `put`. A caller-chosen name that is 500
    /// bytes longer costs exactly 500 bytes more.
    #[test]
    fn every_store_write_is_priced_by_its_key_and_value_bytes() {
        let short = "r".repeat(100);
        let long = "r".repeat(600);
        // Each shape with the number of keys the chosen name goes into. The
        // last one is `put` at the root of the message, without the `execute`
        // wrapper, which the dispatcher also accepts.
        let message = |shape: &str, name: &str| match shape {
            "transfer" => {
                serde_json::json!({"execute": {"transfer": {"recipient": name, "amount": "0"}}})
            }
            "set_allowance" => {
                serde_json::json!({"execute": {"set_allowance": {"spender": name, "amount": "7"}}})
            }
            "increase_allowance" => serde_json::json!(
                {"execute": {"increase_allowance": {"spender": name, "amount": "7"}}}
            ),
            "mint_nft" => {
                serde_json::json!({"execute": {"mint_nft": {"token_id": name, "owner": "alice"}}})
            }
            "put" => serde_json::json!({"execute": {"put": {"key": name, "value": "v"}}}),
            _ => serde_json::json!({"put": {"key": name, "value": "v"}}),
        };
        for (shape, keys) in [
            ("transfer", 1u64),
            ("set_allowance", 1),
            ("increase_allowance", 1),
            ("mint_nft", 2),
            ("put", 1),
            ("root put", 1),
        ] {
            let base = charged_by("creator", &message(shape, &short));
            let grown = charged_by("creator", &message(shape, &long));
            assert!(base > 0, "{shape} writes the store and must be charged");
            assert_eq!(
                grown - base,
                keys * 500 * WASM_STORE_BYTE_BGU,
                "{shape}: 500 more bytes in {keys} key(s) cost that many more bytes"
            );
        }

        // The value is priced on the same scale as the key.
        let small = charged_by(
            "creator",
            &serde_json::json!({"execute": {"put": {"key": "k", "value": "v"}}}),
        );
        let large = charged_by(
            "creator",
            &serde_json::json!({"execute": {"put": {"key": "k", "value": "v".repeat(1_001)}}}),
        );
        assert_eq!(large - small, 1_000 * WASM_STORE_BYTE_BGU);
    }

    /// A write the remaining budget cannot pay for fails the call and stages
    /// nothing, and a key past the cap is refused whatever the budget.
    #[test]
    fn store_write_fails_when_unpaid_and_refuses_an_oversized_key() {
        let contract = b"contract-1";
        let recipient = "r".repeat(600);
        let transfer =
            serde_json::json!({"execute": {"transfer": {"recipient": recipient, "amount": "0"}}});
        let key = format!("cw20:bal:{recipient}");

        let needed = charged_by("anyone", &transfer);
        let mut poor = MockHost::with_creator(contract, "creator");
        poor.budget = Some(needed - 1);
        let refusal =
            execute_cosmwasm_json(contract, "anyone", &transfer, false, u64::MAX, &mut poor)
                .unwrap_err();
        assert!(refusal.contains("out of gas"), "{refusal}");
        assert!(read_store(&poor, contract, key.as_bytes())
            .unwrap()
            .is_none());

        let mut funded = MockHost::with_creator(contract, "creator");
        funded.budget = Some(needed);
        execute_cosmwasm_json(contract, "anyone", &transfer, false, u64::MAX, &mut funded).unwrap();
        assert!(read_store(&funded, contract, key.as_bytes())
            .unwrap()
            .is_some());

        let oversized = "r".repeat(MAX_WASM_STORE_KEY_BYTES);
        for msg in [
            serde_json::json!({"execute": {"transfer": {"recipient": oversized, "amount": "0"}}}),
            serde_json::json!({"execute": {"set_allowance": {"spender": oversized, "amount": "1"}}}),
        ] {
            let mut host = MockHost::with_creator(contract, "creator");
            let refusal =
                execute_cosmwasm_json(contract, "anyone", &msg, false, u64::MAX, &mut host)
                    .unwrap_err();
            assert!(refusal.contains("storage key exceeds"), "{refusal}");
            assert!(
                host.store
                    .keys()
                    .all(|(_, key)| key.len() < MAX_WASM_STORE_KEY_BYTES),
                "the oversized key is not staged"
            );
        }
    }

    /// A message that leaves out who gets the tokens, how many, or which token
    /// is refused, and writes nothing. Each used to act on `""`, `0` or token
    /// 0 and report success.
    #[test]
    fn a_message_with_a_missing_or_malformed_field_is_refused() {
        let contract = b"contract-1";
        for msg in [
            serde_json::json!({"execute": {"transfer": {"amount": "5"}}}),
            serde_json::json!({"execute": {"transfer": {"recipient": "", "amount": "5"}}}),
            serde_json::json!({"execute": {"transfer": {"recipient": "bob"}}}),
            serde_json::json!({"execute": {"transfer": {"recipient": "bob", "amount": 5}}}),
            serde_json::json!({"execute": {"transfer": {"recipient": "bob", "amount": "-5"}}}),
            serde_json::json!({"execute": {"set_allowance": {"amount": "5"}}}),
            serde_json::json!({"execute": {"increase_allowance": {"spender": "bob"}}}),
            serde_json::json!({"execute": {"transfer_from": {"owner": "x", "amount": "0"}}}),
            serde_json::json!({"execute": {"transfer_nft": {"token_id": "1"}}}),
            serde_json::json!({"execute": {"approve": {"token_id": "1"}}}),
            serde_json::json!({"execute": {"mint_nft": {"owner": "bob"}}}),
            serde_json::json!({"execute": {"mint_nft": {"token_id": 2, "owner": "bob"}}}),
            serde_json::json!({"execute": {"mint_nft": {"token_id": "2", "owner": ""}}}),
            serde_json::json!({"execute": {"instantiate_cw20": {"decimals": 256}}}),
            serde_json::json!({"execute": {"instantiate_cw20": {"decimals": "6"}}}),
            serde_json::json!({"execute": {"instantiate_cw20": {"initial_balances": {}}}}),
        ] {
            let mut host = MockHost::with_creator(contract, "creator");
            host.store.insert(
                (
                    String::from(NS_WASM_STORE),
                    wasm_store_key(contract, b"cw20:bal:creator"),
                ),
                b"100".to_vec(),
            );
            host.store.insert(
                (
                    String::from(NS_WASM_STORE),
                    wasm_store_key(contract, b"cw721:owner:1"),
                ),
                b"creator".to_vec(),
            );
            let before = host.store.clone();
            let refusal =
                execute_cosmwasm_json(contract, "creator", &msg, false, u64::MAX, &mut host)
                    .unwrap_err();
            assert!(refusal.starts_with("message field"), "{msg}: {refusal}");
            assert_eq!(host.store, before, "{msg}");
        }
    }

    #[test]
    fn a_repeated_initial_balance_address_is_refused() {
        let contract = b"contract-1";
        let mut host = MockHost::with_creator(contract, "creator");
        let msg = serde_json::json!({"execute": {"instantiate_cw20": {"initial_balances": [
            {"address": "bob", "amount": "7"},
            {"address": "bob", "amount": "5"},
        ]}}});
        let (status, out) =
            execute_cosmwasm_json(contract, "creator", &msg, false, u64::MAX, &mut host).unwrap();
        assert_eq!(status, OutcomeStatus::Revert);
        assert_eq!(out, b"duplicate cw20 initial balance address");
        assert!(read_store(&host, contract, b"cw20:info").unwrap().is_none());
    }

    /// Tokens sent through a pointer to a `bud1...` name land on the address
    /// its holder controls on the EVM side.
    #[test]
    fn a_wasm_name_maps_to_the_evm_address_its_holder_controls() {
        use crate::execution::coordinator::alias::{
            derive_evm_alias, derive_foreign_cosmos_bech32, derive_wasm_alias,
        };
        let evm = [0x5A; 20];
        assert_eq!(
            wasm_principal_to_evm20(&derive_foreign_cosmos_bech32(&evm)),
            evm
        );
        let native = Address::from([0x77; 32]);
        assert_eq!(
            wasm_principal_to_evm20(&derive_wasm_alias(&native)),
            derive_evm_alias(&native)
        );
        assert_ne!(
            wasm_principal_to_evm20("contract-1"),
            wasm_principal_to_evm20("contract-2")
        );
    }

    #[test]
    fn non_creator_cannot_instantiate_mint_or_put() {
        let contract = b"contract-1";
        let mut host = MockHost::with_creator(contract, "creator");
        for msg in [
            serde_json::json!({
                "execute": {
                    "instantiate_cw20": {
                        "name": "T",
                        "initial_balances": [{"address": "attacker", "amount": "100"}]
                    }
                }
            }),
            serde_json::json!({"execute": {"mint_nft": {"token_id": "1", "owner": "attacker"}}}),
            serde_json::json!({"execute": {"put": {"key": "cw20:bal:attacker", "value": "100"}}}),
        ] {
            let (status, _) =
                execute_cosmwasm_json(contract, "attacker", &msg, false, 100_000, &mut host)
                    .unwrap();
            assert_eq!(status, OutcomeStatus::Revert, "msg: {msg}");
        }
        assert!(read_store(&host, contract, b"cw20:info").unwrap().is_none());
        assert!(read_store(&host, contract, b"cw721:owner:1")
            .unwrap()
            .is_none());
    }

    #[test]
    fn creator_instantiates_once_and_mints_once() {
        let contract = b"contract-1";
        let mut host = MockHost::with_creator(contract, "creator");
        let init = serde_json::json!({
            "execute": {
                "instantiate_cw20": {
                    "name": "T",
                    "initial_balances": [{"address": "creator", "amount": "100"}]
                }
            }
        });
        let (status, _) =
            execute_cosmwasm_json(contract, "creator", &init, false, 100_000, &mut host).unwrap();
        assert_eq!(status, OutcomeStatus::Success);
        let (status, _) =
            execute_cosmwasm_json(contract, "creator", &init, false, 100_000, &mut host).unwrap();
        assert_eq!(status, OutcomeStatus::Revert);

        let mint =
            serde_json::json!({"execute": {"mint_nft": {"token_id": "1", "owner": "alice"}}});
        let (status, _) =
            execute_cosmwasm_json(contract, "creator", &mint, false, 100_000, &mut host).unwrap();
        assert_eq!(status, OutcomeStatus::Success);
        let steal =
            serde_json::json!({"execute": {"mint_nft": {"token_id": "1", "owner": "attacker"}}});
        let (status, _) =
            execute_cosmwasm_json(contract, "creator", &steal, false, 100_000, &mut host).unwrap();
        assert_eq!(status, OutcomeStatus::Revert);
        assert_eq!(
            read_store(&host, contract, b"cw721:owner:1").unwrap(),
            Some(b"alice".to_vec())
        );
    }

    #[test]
    fn authorize_caller_put_prefix_guard_and_integer_extend_opcodes() {
        // 0xac (i64.extend_i32_s) and 0xad (i64.extend_i32_u) are integer ops, not floats.
        let int_wasm =
            build_valid_cosmwasm_module(&["instantiate", "execute", "query"], &[0xac, 0xad]);
        assert!(validate_cosmwasm_bytecode(&int_wasm).is_ok());

        let contract = b"contract-1";
        let mut host = MockHost::with_creator(contract, "creator");
        let auth_by_attacker =
            serde_json::json!({"execute": {"authorize_caller": {"caller": "bridge"}}});
        let (st, _) = execute_cosmwasm_json(
            contract,
            "attacker",
            &auth_by_attacker,
            false,
            100_000,
            &mut host,
        )
        .unwrap();
        assert_eq!(st, OutcomeStatus::Revert);

        let auth_by_creator =
            serde_json::json!({"execute": {"authorize_caller": {"caller": "bridge"}}});
        let (st, _) = execute_cosmwasm_json(
            contract,
            "creator",
            &auth_by_creator,
            false,
            100_000,
            &mut host,
        )
        .unwrap();
        assert_eq!(st, OutcomeStatus::Success);

        let put_ok = serde_json::json!({"execute": {"put": {"key": "hello", "value": "world"}}});
        let (st, _) =
            execute_cosmwasm_json(contract, "bridge", &put_ok, false, 100_000, &mut host).unwrap();
        assert_eq!(st, OutcomeStatus::Success);

        for reserved in [
            "cw20:bal:attacker",
            "cw721:owner:1",
            "sys:allowed_writer:x",
            "",
        ] {
            let put_bad = serde_json::json!({"execute": {"put": {"key": reserved, "value": "x"}}});
            let (st, _) =
                execute_cosmwasm_json(contract, "creator", &put_bad, false, 100_000, &mut host)
                    .unwrap();
            assert_eq!(st, OutcomeStatus::Revert);
        }

        // Large `put` payloads are charged per byte so a small gas stipend runs
        // out of gas instead of writing kilobytes for a flat fee.
        let big_val = "a".repeat(2_048);
        let put_big = serde_json::json!({"execute": {"put": {"key": "blob", "value": big_val}}});
        let err = execute_cosmwasm_json(contract, "creator", &put_big, false, 100_000, &mut host);
        assert!(
            err.is_err(),
            "expected out-of-gas error for 2 KiB put under 100k gas"
        );

        // Oversized values above the 64 KiB cap revert even with ample gas.
        let huge_val = "b".repeat(65 * 1024);
        let put_huge = serde_json::json!({"execute": {"put": {"key": "huge", "value": huge_val}}});
        let (st, _) =
            execute_cosmwasm_json(contract, "creator", &put_huge, false, 50_000_000, &mut host)
                .unwrap();
        assert_eq!(st, OutcomeStatus::Revert);
    }

    /// Two ids that are not text must stay two callers.
    #[test]
    fn callers_whose_ids_are_not_text_keep_names_of_their_own() {
        let (a, b) = ([0xFEu8; 20], [0xFFu8; 20]);
        assert_eq!(String::from_utf8_lossy(&a), String::from_utf8_lossy(&b));
        assert_ne!(wasm_principal(&a), wasm_principal(&b));
        assert_eq!(wasm_principal(b"bud1holder"), "bud1holder");
    }

    /// A float must not pass because the scan lost its place, or because it
    /// sits outside a function body.
    #[test]
    fn floats_are_found_wherever_they_stand() {
        let with_body = |ops: &[u8]| {
            validate_cosmwasm_bytecode(&build_valid_cosmwasm_module(&["execute"], ops))
        };
        // memory.copy, table.get, select (t), a block typed by a two-byte
        // index: each is integer code, and each has immediates of its own.
        for integer in [
            &[0xfc, 0x0a, 0x00, 0x00][..],
            &[0x25, 0x00],
            &[0x1c, 0x01, 0x7f],
            &[0x02, 0xc3, 0x00, 0x0b],
        ] {
            assert_eq!(with_body(integer), Ok(()), "{integer:02x?}");
            // f32.add behind it is still an opcode.
            let mut float = integer.to_vec();
            float.push(0x92);
            assert!(with_body(&float).unwrap_err().contains("0x92"));
        }
        for refused in [
            &[0x1c, 0x01, 0x7d][..],
            &[0xfd, 0x0c],
            &[0xfe, 0x00],
            &[0x12, 0x00],
            &[0xfc, 0x12, 0x00],
        ] {
            assert!(with_body(refused).is_err(), "{refused:02x?}");
        }

        let with_section = |id: u8, payload: &[u8]| {
            let mut module = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, id];
            module.push(payload.len() as u8);
            module.extend_from_slice(payload);
            validate_cosmwasm_bytecode(&module)
        };
        // A global: i32 = 0, then f32 = 0, then i32 set by a float expression.
        assert_eq!(with_section(6, &[1, 0x7f, 0, 0x41, 0, 0x0b]), Ok(()));
        assert!(with_section(6, &[1, 0x7d, 0, 0x43, 0, 0, 0, 0, 0x0b]).is_err());
        assert!(with_section(6, &[1, 0x7f, 0, 0x43, 0, 0, 0, 0, 0x0b]).is_err());
        // Imports: a function, a float global, a memory over the ceiling.
        assert_eq!(with_section(2, &[1, 1, b'e', 1, b'f', 0, 0]), Ok(()));
        assert!(with_section(2, &[1, 1, b'e', 1, b'g', 3, 0x7c, 0]).is_err());
        assert!(with_section(2, &[1, 1, b'e', 1, b'm', 2, 0, 0x81, 0x08]).is_err());
        assert_eq!(
            with_section(2, &[1, 1, b'e', 1, b'm', 2, 0, 0x80, 0x08]),
            Ok(())
        );
        // A 64-bit memory writes its limits another way.
        assert!(with_section(5, &[1, 4, 1]).is_err());
    }
}
