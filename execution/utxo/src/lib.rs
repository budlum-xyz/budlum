//! Out-of-process deterministic Bitcoin Script / Miniscript UEL verification
//! worker (`EeId::UTXO = 0x0A`).
//!
//! Runs strictly in verification-only mode (Bitcoin-style spending conditions
//! evaluated against Budlum assets persisted in `ee/utxo/state`), with no JIT
//! and deterministic execution across `x86_64` and `aarch64`.

#![forbid(unsafe_code)]

use budlum_uel_abi::{
    BlockContext, CodeInfo, EeCall, EeCallKind, EeFault, EeId, EeIdentity, EeLog, EeOutcome,
    EeQuery, EeRefusal, ExecutionEnvironment, HostApi, HostRead, Namespace, OutcomeStatus,
    RefusalCode,
};
use k256::ecdsa::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Audited upstream SPDX license posture (`MIT`).
pub const AUDITED_UTXO_SPDX: &str = "MIT";

/// Budlum testnet chain ID (`45261`).
pub const BUDLUM_TESTNET_CHAIN_ID: u64 = 45_261;

/// Explicit activation fixture height; the public-testnet default remains closed.
pub const PROPOSED_UTXO_ACTIVATION_HEIGHT: u64 = 0;

/// Canonical UEL namespace storing locked UTXO spending scripts and unspent notes.
pub const NS_UTXO_STATE: &str = "ee/utxo/state";

/// Deterministic Budlum UTXO script container prefix (`"UTXO"`).
pub const UTXO_BLOB_MAGIC: &[u8; 4] = b"UTXO";

/// Maximum script program size (`64 KiB`).
pub const MAX_UTXO_SCRIPT_BYTES: usize = 65_536;

/// Deterministic Bitcoin Script / Miniscript verification opcodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScriptOp {
    PushBytes(Vec<u8>),
    PushNum(i64),
    OpDup,
    OpDrop,
    OpSha256,
    OpEqual,
    OpEqualVerify,
    OpVerify,
    OpAdd,
    OpGreaterThanOrEqual,
    OpCheckLockTimeVerify,
    OpCheckMultiSigHash {
        threshold: usize,
        pubkeys: Vec<Vec<u8>>,
    },
    OpReturn,
}

/// Persisted UTXO covenant / locking script bundle encoded with [`UTXO_BLOB_MAGIC`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UtxoLockScript {
    pub witness_ops: Vec<ScriptOp>,
    pub lock_ops: Vec<ScriptOp>,
    pub value_atoms: u64,
}

/// Witness payload passed when spending a deployed UTXO script (`EeCallKind::Call`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UtxoSpendWitness {
    pub unlock_ops: Vec<ScriptOp>,
    pub recipient: [u8; 32],
}

/// Encodes a [`UtxoLockScript`] with [`UTXO_BLOB_MAGIC`].
///
/// # Errors
///
/// Returns [`EeRefusal`] if serialization fails or exceeds [`MAX_UTXO_SCRIPT_BYTES`].
pub fn encode_utxo_script(script: &UtxoLockScript) -> Result<Vec<u8>, EeRefusal> {
    let body = serde_json::to_vec(script).map_err(|e| EeRefusal {
        code: RefusalCode::InvalidCode,
        message: e.to_string(),
    })?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(UTXO_BLOB_MAGIC);
    out.extend_from_slice(&body);
    if out.len() > MAX_UTXO_SCRIPT_BYTES {
        return Err(EeRefusal {
            code: RefusalCode::TooLarge,
            message: String::from("UTXO script exceeds 64 KiB limit"),
        });
    }
    Ok(out)
}

/// Decodes a [`UtxoLockScript`] from `bytes`.
///
/// # Errors
///
/// Returns [`EeRefusal`] if the header, bounds, or script syntax is invalid.
pub fn decode_utxo_script(bytes: &[u8]) -> Result<UtxoLockScript, EeRefusal> {
    if bytes.len() > MAX_UTXO_SCRIPT_BYTES {
        return Err(EeRefusal {
            code: RefusalCode::TooLarge,
            message: String::from("UTXO script exceeds 64 KiB limit"),
        });
    }
    let Some(rest) = bytes.strip_prefix(UTXO_BLOB_MAGIC) else {
        return Err(EeRefusal {
            code: RefusalCode::InvalidCode,
            message: String::from("UTXO script missing UTXO header"),
        });
    };
    let parsed: UtxoLockScript = serde_json::from_slice(rest).map_err(|e| EeRefusal {
        code: RefusalCode::InvalidCode,
        message: format!("invalid UTXO script: {e}"),
    })?;
    if parsed.lock_ops.is_empty()
        || parsed.lock_ops.len() > MAX_UTXO_STACK_ITEMS
        || parsed.witness_ops.len() > MAX_UTXO_STACK_ITEMS
    {
        return Err(EeRefusal {
            code: RefusalCode::InvalidCode,
            message: String::from("UTXO locking script empty or exceeds op bound"),
        });
    }
    for op in parsed.witness_ops.iter().chain(parsed.lock_ops.iter()) {
        match op {
            ScriptOp::PushBytes(b) if b.len() > MAX_UTXO_ELEMENT_BYTES => {
                return Err(EeRefusal {
                    code: RefusalCode::InvalidCode,
                    message: String::from("UTXO PushBytes exceeds 520-byte element limit"),
                });
            }
            ScriptOp::OpCheckMultiSigHash { threshold, pubkeys }
                if *threshold == 0
                    || *threshold > pubkeys.len()
                    || pubkeys.len() > MAX_MULTISIG_PUBKEYS
                    || pubkeys.iter().any(|pk| pk.is_empty() || pk.len() > 65) =>
            {
                return Err(EeRefusal {
                    code: RefusalCode::InvalidCode,
                    message: String::from("invalid UTXO multisig threshold or pubkeys"),
                });
            }
            _ => {}
        }
    }
    Ok(parsed)
}

fn utxo_key(utxo_id: &[u8; 32]) -> Vec<u8> {
    let mut k = Vec::with_capacity(37);
    k.extend_from_slice(b"utxo:");
    k.extend_from_slice(utxo_id);
    k
}

fn spent_key(utxo_id: &[u8; 32]) -> Vec<u8> {
    let mut k = Vec::with_capacity(38);
    k.extend_from_slice(b"spent:");
    k.extend_from_slice(utxo_id);
    k
}

/// Maximum UTXO evaluation stack depth (matches Bitcoin consensus `MAX_STACK_SIZE`).
const MAX_UTXO_STACK_ITEMS: usize = 1_000;
/// Maximum UTXO stack element byte length (matches Bitcoin `MAX_SCRIPT_ELEMENT_SIZE`).
const MAX_UTXO_ELEMENT_BYTES: usize = 520;
/// Maximum pubkeys in `OP_CHECKMULTISIG` (matches Bitcoin standard 20-key ceiling).
const MAX_MULTISIG_PUBKEYS: usize = 20;

fn derive_utxo_id(caller: &[u8], tx_hash: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"BDLM_UTXO_OUTPOINT_V1");
    h.update((caller.len() as u64).to_le_bytes());
    h.update(caller);
    h.update(tx_hash);
    h.finalize().into()
}

/// Digest signed by UTXO multisig witnesses. It binds the signature to the
/// authenticated transaction hash, consumed outpoint, caller identity, and
/// selected payout recipient so proofs cannot be replayed across spends.
#[must_use]
pub fn utxo_multisig_sighash(
    tx_hash: &[u8; 32],
    utxo_id: &[u8; 32],
    spender: &[u8],
    recipient: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"BDLM_UTXO_MULTISIG_SIGHASH_V1");
    h.update(tx_hash);
    h.update(utxo_id);
    h.update((spender.len() as u64).to_le_bytes());
    h.update(spender);
    h.update(recipient);
    h.finalize().into()
}

fn ee_wire_fault(err: impl std::fmt::Display) -> EeFault {
    let msg = err.to_string();
    EeFault {
        ee: EeId::UTXO,
        panic_digest: budlum_uel_abi::panic_digest(EeId::UTXO, &msg),
    }
}

fn is_truthy(item: &[u8]) -> bool {
    item.iter().any(|&b| b != 0)
}

fn pop_i64(stack: &mut Vec<Vec<u8>>) -> Result<i64, Vec<u8>> {
    let Some(raw) = stack.pop() else {
        return Err(b"UTXO stack underflow".to_vec());
    };
    let Ok(arr) = <[u8; 8]>::try_from(raw.as_slice()) else {
        return Err(b"UTXO numeric operand must be 8-byte LE".to_vec());
    };
    Ok(i64::from_le_bytes(arr))
}

fn eval_script(
    ctx: &BlockContext,
    unlock_ops: &[ScriptOp],
    lock_ops: &[ScriptOp],
    sighash: &[u8; 32],
    gas_used: &mut u64,
    gas_limit: u64,
    host: &mut dyn HostApi,
) -> Result<(), Vec<u8>> {
    // BIP-62 SCRIPT_VERIFY_SIGPUSHONLY: spend witnesses may push data only.
    if !unlock_ops
        .iter()
        .all(|op| matches!(op, ScriptOp::PushBytes(_) | ScriptOp::PushNum(_)))
    {
        return Err(b"UTXO unlock_ops must be push-only".to_vec());
    }
    let mut stack: Vec<Vec<u8>> = Vec::new();
    for op in unlock_ops.iter().chain(lock_ops.iter()) {
        let Some(next) = gas_used.checked_add(250) else {
            return Err(b"OUT_OF_GAS".to_vec());
        };
        if next > gas_limit || host.charge(250).is_err() {
            return Err(b"OUT_OF_GAS".to_vec());
        }
        *gas_used = next;
        match op {
            ScriptOp::PushBytes(b) => {
                if b.len() > MAX_UTXO_ELEMENT_BYTES || stack.len() >= MAX_UTXO_STACK_ITEMS {
                    return Err(b"UTXO stack bound exceeded".to_vec());
                }
                stack.push(b.clone());
            }
            ScriptOp::PushNum(n) => {
                if stack.len() >= MAX_UTXO_STACK_ITEMS {
                    return Err(b"UTXO stack bound exceeded".to_vec());
                }
                stack.push(n.to_le_bytes().to_vec());
            }
            ScriptOp::OpDup => {
                if stack.len() >= MAX_UTXO_STACK_ITEMS {
                    return Err(b"UTXO stack bound exceeded".to_vec());
                }
                let Some(top) = stack.last().cloned() else {
                    return Err(b"OP_DUP underflow".to_vec());
                };
                stack.push(top);
            }
            ScriptOp::OpDrop => {
                if stack.pop().is_none() {
                    return Err(b"OP_DROP underflow".to_vec());
                }
            }
            ScriptOp::OpSha256 => {
                let Some(top) = stack.pop() else {
                    return Err(b"OP_SHA256 underflow".to_vec());
                };
                let d: [u8; 32] = Sha256::digest(&top).into();
                stack.push(d.to_vec());
            }
            ScriptOp::OpEqual => {
                let (Some(b), Some(a)) = (stack.pop(), stack.pop()) else {
                    return Err(b"OP_EQUAL underflow".to_vec());
                };
                stack.push(if a == b { vec![1] } else { vec![0] });
            }
            ScriptOp::OpEqualVerify => {
                let (Some(b), Some(a)) = (stack.pop(), stack.pop()) else {
                    return Err(b"OP_EQUALVERIFY underflow".to_vec());
                };
                if a != b {
                    return Err(b"OP_EQUALVERIFY failed".to_vec());
                }
            }
            ScriptOp::OpVerify => {
                let Some(top) = stack.pop() else {
                    return Err(b"OP_VERIFY underflow".to_vec());
                };
                if !is_truthy(&top) {
                    return Err(b"OP_VERIFY failed".to_vec());
                }
            }
            ScriptOp::OpAdd => {
                let b = pop_i64(&mut stack)?;
                let a = pop_i64(&mut stack)?;
                let Some(sum) = a.checked_add(b) else {
                    return Err(b"OP_ADD overflow".to_vec());
                };
                stack.push(sum.to_le_bytes().to_vec());
            }
            ScriptOp::OpGreaterThanOrEqual => {
                let b = pop_i64(&mut stack)?;
                let a = pop_i64(&mut stack)?;
                stack.push(if a >= b { vec![1] } else { vec![0] });
            }
            ScriptOp::OpCheckLockTimeVerify => {
                let req = pop_i64(&mut stack)?;
                let Ok(req_height) = u64::try_from(req) else {
                    return Err(b"OP_CLTV negative height".to_vec());
                };
                if ctx.height < req_height {
                    return Err(b"OP_CLTV timelock unsatisfied".to_vec());
                }
                stack.push(req.to_le_bytes().to_vec());
            }
            ScriptOp::OpCheckMultiSigHash { threshold, pubkeys } => {
                if *threshold == 0
                    || *threshold > pubkeys.len()
                    || pubkeys.len() > MAX_MULTISIG_PUBKEYS
                {
                    return Err(b"invalid multisig threshold".to_vec());
                }
                // Charge ECDSA verification gas proportional to the pubkey set
                // before parsing or verifying secp256k1 points.
                let sig_gas = u64::try_from(pubkeys.len())
                    .unwrap_or(u64::MAX)
                    .saturating_mul(3_000);
                let Some(next_sig_gas) = gas_used.checked_add(sig_gas) else {
                    return Err(b"OUT_OF_GAS".to_vec());
                };
                if next_sig_gas > gas_limit || host.charge(sig_gas).is_err() {
                    return Err(b"OUT_OF_GAS".to_vec());
                }
                *gas_used = next_sig_gas;
                // Parse every key and deduplicate on canonical 33-byte compressed SEC1
                // form so one private key cannot be listed twice in compressed and
                // uncompressed encodings to bypass an M-of-N threshold.
                let mut parsed_keys = Vec::with_capacity(pubkeys.len());
                let mut canonical_unique: std::collections::BTreeSet<Vec<u8>> =
                    std::collections::BTreeSet::new();
                for pk_bytes in pubkeys {
                    let Ok(key) = VerifyingKey::from_sec1_bytes(pk_bytes) else {
                        return Err(b"invalid multisig pubkey".to_vec());
                    };
                    let canonical = key.to_sec1_point(true).as_bytes().to_vec();
                    if !canonical_unique.insert(canonical) {
                        return Err(b"duplicate multisig pubkey".to_vec());
                    }
                    parsed_keys.push(key);
                }
                let mut verified = 0usize;
                let mut next_pubkey = 0usize;
                for _ in 0..*threshold {
                    let Some(sig_bytes) = stack.pop() else {
                        break;
                    };
                    let Ok(signature) = Signature::from_slice(&sig_bytes) else {
                        continue;
                    };
                    // Reject malleable high-S signatures so each signer has a
                    // single canonical witness representation.
                    if signature.normalize_s() != signature {
                        continue;
                    }
                    let mut matched = false;
                    while let Some(key) = parsed_keys.get(next_pubkey) {
                        next_pubkey += 1;
                        if key.verify_prehash(sighash, &signature).is_ok() {
                            verified += 1;
                            matched = true;
                            break;
                        }
                    }
                    if !matched {
                        break;
                    }
                }
                stack.push(if verified >= *threshold {
                    vec![1]
                } else {
                    vec![0]
                });
            }
            ScriptOp::OpReturn => {
                return Err(b"OP_RETURN unspendable output".to_vec());
            }
        }
    }
    let Some(top) = stack.pop() else {
        return Err(b"UTXO script finished with empty stack".to_vec());
    };
    if !is_truthy(&top) {
        return Err(b"UTXO script top-of-stack false".to_vec());
    }
    // BIP-141 SCRIPT_VERIFY_CLEANSTACK: exactly one truthy item may remain.
    if !stack.is_empty() {
        return Err(b"UTXO script must leave a clean stack".to_vec());
    }
    Ok(())
}

/// Deterministic Bitcoin Script verification execution environment (`EeId::UTXO = 0x0A`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UtxoScriptWorker {
    pub testnet_activation_height: Option<u64>,
}

impl Default for UtxoScriptWorker {
    fn default() -> Self {
        Self::new()
    }
}

impl UtxoScriptWorker {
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

    /// Returns `true` when UTXO verification is active at `ctx`.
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

impl ExecutionEnvironment for UtxoScriptWorker {
    fn id(&self) -> EeId {
        EeId::UTXO
    }

    fn validate_deploy(&self, code: &[u8]) -> Result<CodeInfo, EeRefusal> {
        let _ = decode_utxo_script(code)?;
        Ok(CodeInfo {
            code_hash: Sha256::digest(code).into(),
            abi_tag: String::from("utxo-script-v1"),
        })
    }

    fn execute(
        &mut self,
        ctx: &BlockContext,
        call: &EeCall,
        host: &mut dyn HostApi,
    ) -> Result<EeOutcome, EeFault> {
        let ns = Namespace::new(NS_UTXO_STATE).map_err(ee_wire_fault)?;
        if !self.is_active(ctx) {
            return Ok(EeOutcome {
                status: OutcomeStatus::Revert,
                output: b"UTXO_CLOSED_ON_TESTNET".to_vec(),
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
            let Ok(_script) = decode_utxo_script(&call.input) else {
                return Ok(EeOutcome {
                    status: OutcomeStatus::Revert,
                    output: b"invalid UTXO script".to_vec(),
                    gas_used,
                });
            };
            // Published code is permanent state every validator keeps:
            // the deploy pays the shared per-byte publication rate.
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
            let utxo_id = derive_utxo_id(&call.caller.id, &call.tx_hash);
            match host.read(&ns, &utxo_key(&utxo_id)) {
                Ok(Some(_)) => {
                    return Ok(EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: b"UTXO already exists".to_vec(),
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
                        output: b"UTXO existence check failed".to_vec(),
                        gas_used,
                    });
                }
            }
            if host
                .write(&ns, &utxo_key(&utxo_id), Some(&call.input))
                .is_err()
            {
                return Ok(EeOutcome {
                    status: OutcomeStatus::Revert,
                    output: b"UTXO write failed".to_vec(),
                    gas_used,
                });
            }
            return Ok(EeOutcome {
                status: OutcomeStatus::Success,
                output: utxo_id.to_vec(),
                gas_used,
            });
        }

        let Ok(utxo_id) = <[u8; 32]>::try_from(call.target.id.as_slice()) else {
            return Ok(EeOutcome {
                status: OutcomeStatus::Revert,
                output: b"UTXO id must be 32 bytes".to_vec(),
                gas_used,
            });
        };
        match host.read(&ns, &spent_key(&utxo_id)) {
            Ok(Some(_)) => {
                return Ok(EeOutcome {
                    status: OutcomeStatus::Revert,
                    output: b"UTXO already spent".to_vec(),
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
                    output: b"UTXO spent check failed".to_vec(),
                    gas_used,
                });
            }
        }
        let Ok(Some(blob)) = host.read(&ns, &utxo_key(&utxo_id)) else {
            return Ok(EeOutcome {
                status: OutcomeStatus::Revert,
                output: b"UTXO not found".to_vec(),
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
        let Ok(lock) = decode_utxo_script(&blob) else {
            return Ok(EeOutcome {
                status: OutcomeStatus::Revert,
                output: b"corrupt UTXO script".to_vec(),
                gas_used,
            });
        };
        let Ok(witness) = serde_json::from_slice::<UtxoSpendWitness>(&call.input) else {
            return Ok(EeOutcome {
                status: OutcomeStatus::Revert,
                output: b"malformed UTXO witness".to_vec(),
                gas_used,
            });
        };
        if witness.recipient == [0u8; 32] {
            return Ok(EeOutcome {
                status: OutcomeStatus::Revert,
                output: b"UTXO recipient cannot be zero".to_vec(),
                gas_used,
            });
        }

        let sighash =
            utxo_multisig_sighash(&call.tx_hash, &utxo_id, &call.caller.id, &witness.recipient);
        if let Err(err) = eval_script(
            ctx,
            &witness.unlock_ops,
            &lock.lock_ops,
            &sighash,
            &mut gas_used,
            call.gas_limit,
            host,
        ) {
            if err == b"OUT_OF_GAS" {
                return Ok(EeOutcome {
                    status: OutcomeStatus::OutOfGas,
                    output: Vec::new(),
                    gas_used: call.gas_limit,
                });
            }
            return Ok(EeOutcome {
                status: OutcomeStatus::Revert,
                output: err,
                gas_used,
            });
        }

        let Ok(cp) = host.checkpoint_begin() else {
            return Ok(EeOutcome {
                status: OutcomeStatus::Revert,
                output: b"UTXO checkpoint begin failed".to_vec(),
                gas_used,
            });
        };
        if host
            .write(&ns, &spent_key(&utxo_id), Some(&witness.recipient))
            .is_err()
            || host
                .emit_log(EeLog {
                    emitter: EeIdentity {
                        ee: EeId::UTXO,
                        id: utxo_id.to_vec(),
                    },
                    topics: vec![witness.recipient.to_vec()],
                    data: lock.value_atoms.to_le_bytes().to_vec(),
                })
                .is_err()
            || host.checkpoint_commit(cp).is_err()
        {
            let _ = host.checkpoint_rollback(cp);
            return Ok(EeOutcome {
                status: OutcomeStatus::Revert,
                output: b"failed to record UTXO spend".to_vec(),
                gas_used,
            });
        }
        Ok(EeOutcome {
            status: OutcomeStatus::Success,
            output: witness.recipient.to_vec(),
            gas_used,
        })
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
                message: String::from("UTXO_CLOSED_ON_TESTNET"),
            });
        }
        let ns = Namespace::new(NS_UTXO_STATE).map_err(|e| EeRefusal {
            code: RefusalCode::Denied,
            message: e.to_string(),
        })?;
        let utxo_id = <[u8; 32]>::try_from(q.target.id.as_slice()).map_err(|_| EeRefusal {
            code: RefusalCode::InvalidCode,
            message: String::from("UTXO id must be 32 bytes"),
        })?;
        let spent = host
            .read(&ns, &spent_key(&utxo_id))
            .map_err(|e| EeRefusal {
                code: RefusalCode::Denied,
                message: e.to_string(),
            })?
            .is_some();
        Ok(vec![u8::from(spent)])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use budlum_uel_abi::mock::MemoryHost;

    fn ctx(height: u64) -> BlockContext {
        BlockContext {
            chain_id: BUDLUM_TESTNET_CHAIN_ID,
            height,
            timestamp_ms: 1_793_923_200_000,
        }
    }

    #[test]
    fn utxo_is_closed_on_testnet() {
        let mut closed = UtxoScriptWorker::new();
        assert!(!closed.is_active(&ctx(0)));
        for chain_id in [45_260, 99_999] {
            assert!(!closed.is_active(&BlockContext { chain_id, ..ctx(0) }));
        }
        assert!(closed.is_active(&BlockContext {
            chain_id: 45_262,
            ..ctx(0)
        }));
        let activated = UtxoScriptWorker::with_activation_height(Some(10));
        assert!(!activated.is_active(&ctx(9)));
        assert!(activated.is_active(&ctx(10)));
        let mut host = MemoryHost::new(1_000_000);
        let Ok(caller) = EeIdentity::new(EeId::UTXO, vec![0x0A; 32]) else {
            panic!("caller");
        };
        let Ok(out) = closed.execute(
            &ctx(0),
            &EeCall {
                kind: EeCallKind::Call,
                caller: caller.clone(),
                target: caller,
                value: budlum_uel_abi::BudAmount(0),
                input: b"{}".to_vec(),
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x0A; 32],
            },
            &mut host,
        ) else {
            panic!("exec");
        };
        assert_eq!(out.status, OutcomeStatus::Revert);
        assert_eq!(out.output, b"UTXO_CLOSED_ON_TESTNET");
    }

    #[test]
    fn uel_conformance_utxo() {
        assert_eq!(AUDITED_UTXO_SPDX, "MIT");
        let mut worker = UtxoScriptWorker::with_activation_height(Some(0));
        let preimage = b"budlum-htlc-secret".to_vec();
        let hash: [u8; 32] = Sha256::digest(&preimage).into();
        let lock = UtxoLockScript {
            witness_ops: Vec::new(),
            lock_ops: vec![
                ScriptOp::PushNum(5),
                ScriptOp::OpCheckLockTimeVerify,
                ScriptOp::OpDrop,
                ScriptOp::OpSha256,
                ScriptOp::PushBytes(hash.to_vec()),
                ScriptOp::OpEqual,
            ],
            value_atoms: 25_000,
        };
        let Ok(blob) = encode_utxo_script(&lock) else {
            panic!("blob");
        };
        assert!(worker.validate_deploy(&blob).is_ok());

        let mut host = MemoryHost::new(5_000_000);
        let Ok(caller) = EeIdentity::new(EeId::UTXO, vec![0x1A; 32]) else {
            panic!("caller");
        };
        let Ok(dep) = worker.execute(
            &ctx(5),
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: caller.clone(),
                target: caller.clone(),
                value: budlum_uel_abi::BudAmount(0),
                input: blob,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x31; 32],
            },
            &mut host,
        ) else {
            panic!("deploy");
        };
        assert_eq!(dep.status, OutcomeStatus::Success);
        let Ok(target) = EeIdentity::new(EeId::UTXO, dep.output) else {
            panic!("target");
        };

        let Ok(bad_witness) = serde_json::to_vec(&UtxoSpendWitness {
            unlock_ops: vec![ScriptOp::PushBytes(b"wrong".to_vec())],
            recipient: [0x99; 32],
        }) else {
            panic!("bad witness");
        };
        let Ok(early) = worker.execute(
            &ctx(4),
            &EeCall {
                kind: EeCallKind::Call,
                caller: caller.clone(),
                target: target.clone(),
                value: budlum_uel_abi::BudAmount(0),
                input: bad_witness,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x32; 32],
            },
            &mut host,
        ) else {
            panic!("early");
        };
        assert_eq!(early.status, OutcomeStatus::Revert);

        let Ok(good_witness) = serde_json::to_vec(&UtxoSpendWitness {
            unlock_ops: vec![ScriptOp::PushBytes(preimage)],
            recipient: [0x77; 32],
        }) else {
            panic!("good witness");
        };
        let Ok(spent) = worker.execute(
            &ctx(5),
            &EeCall {
                kind: EeCallKind::Call,
                caller: caller.clone(),
                target: target.clone(),
                value: budlum_uel_abi::BudAmount(0),
                input: good_witness.clone(),
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x33; 32],
            },
            &mut host,
        ) else {
            panic!("spend");
        };
        assert_eq!(spent.status, OutcomeStatus::Success);
        assert_eq!(spent.output, [0x77; 32]);

        let Ok(double_spend) = worker.execute(
            &ctx(6),
            &EeCall {
                kind: EeCallKind::Call,
                caller,
                target: target.clone(),
                value: budlum_uel_abi::BudAmount(0),
                input: good_witness,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x34; 32],
            },
            &mut host,
        ) else {
            panic!("double spend");
        };
        assert_eq!(double_spend.status, OutcomeStatus::Revert);

        let Ok(q_bytes) = worker.query(
            &ctx(6),
            &EeQuery {
                target,
                input: Vec::new(),
            },
            &host,
        ) else {
            panic!("query");
        };
        assert_eq!(q_bytes, vec![1]);
    }

    #[test]
    fn multisig_requires_a_real_signature_bound_to_outpoint_spender_and_recipient() {
        use k256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey};

        let Ok(signing_key) = SigningKey::from_bytes((&[7u8; 32]).into()) else {
            panic!("signing key");
        };
        let pubkey = signing_key
            .verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .to_vec();
        let lock = UtxoLockScript {
            witness_ops: Vec::new(),
            lock_ops: vec![ScriptOp::OpCheckMultiSigHash {
                threshold: 1,
                pubkeys: vec![pubkey],
            }],
            value_atoms: 100,
        };
        let Ok(blob) = encode_utxo_script(&lock) else {
            panic!("encode");
        };
        let mut worker = UtxoScriptWorker::with_activation_height(Some(0));
        let mut host = MemoryHost::new(1_000_000);
        let Ok(caller) = EeIdentity::new(EeId::UTXO, vec![0x41; 32]) else {
            panic!("caller");
        };
        let Ok(deploy) = worker.execute(
            &ctx(1),
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: caller.clone(),
                target: caller.clone(),
                value: budlum_uel_abi::BudAmount(0),
                input: blob,
                gas_limit: 100_000,
                depth: 0,
                tx_hash: [0x11; 32],
            },
            &mut host,
        ) else {
            panic!("deploy");
        };
        assert_eq!(deploy.status, OutcomeStatus::Success);
        let Ok(utxo_id) = <[u8; 32]>::try_from(deploy.output.as_slice()) else {
            panic!("utxo id");
        };
        let spend_tx = [0x22; 32];
        let recipient = [0x52; 32];
        let sighash = utxo_multisig_sighash(&spend_tx, &utxo_id, &caller.id, &recipient);
        let Ok(signature): Result<Signature, _> = signing_key.sign_prehash(&sighash) else {
            panic!("sign");
        };
        let Ok(target) = EeIdentity::new(EeId::UTXO, utxo_id.to_vec()) else {
            panic!("target");
        };

        // The formerly public hash commitment is not an ECDSA signature.
        let fake_sig = Sha256::digest(b"attacker chosen").to_vec();
        // The same signature with its `s` on the high half solves the same
        // equation: a second witness for one spend, and refused as one.
        let (r, low_s) = (signature.r(), signature.normalize_s().s());
        let Ok(high) = Signature::from_scalars(r, -*low_s) else {
            panic!("high s");
        };
        assert_ne!(high.normalize_s(), high);
        for (name, refused) in [("fake", fake_sig), ("high s", high.to_bytes().to_vec())] {
            let Ok(witness) = serde_json::to_vec(&UtxoSpendWitness {
                unlock_ops: vec![ScriptOp::PushBytes(refused)],
                recipient,
            }) else {
                panic!("{name} witness");
            };
            let Ok(spend) = worker.execute(
                &ctx(2),
                &EeCall {
                    kind: EeCallKind::Call,
                    caller: caller.clone(),
                    target: target.clone(),
                    value: budlum_uel_abi::BudAmount(0),
                    input: witness,
                    gas_limit: 100_000,
                    depth: 0,
                    tx_hash: spend_tx,
                },
                &mut host,
            ) else {
                panic!("{name} spend");
            };
            assert_eq!(spend.status, OutcomeStatus::Revert, "{name}");
        }

        let Ok(valid_witness) = serde_json::to_vec(&UtxoSpendWitness {
            unlock_ops: vec![ScriptOp::PushBytes(signature.to_bytes().to_vec())],
            recipient,
        }) else {
            panic!("valid witness");
        };
        let Ok(valid_spend) = worker.execute(
            &ctx(2),
            &EeCall {
                kind: EeCallKind::Call,
                caller,
                target,
                value: budlum_uel_abi::BudAmount(0),
                input: valid_witness,
                gas_limit: 100_000,
                depth: 0,
                tx_hash: spend_tx,
            },
            &mut host,
        ) else {
            panic!("valid spend");
        };
        assert_eq!(valid_spend.status, OutcomeStatus::Success);
        assert_eq!(valid_spend.output, recipient.to_vec());
    }

    #[test]
    fn multisig_rejects_same_key_encoded_compressed_and_uncompressed() {
        use k256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey};

        let Ok(signing_key) = SigningKey::from_bytes((&[9u8; 32]).into()) else {
            panic!("signing key");
        };
        let compressed_pk = signing_key
            .verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .to_vec();
        let uncompressed_pk = signing_key
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        assert_ne!(compressed_pk, uncompressed_pk);

        let lock = UtxoLockScript {
            witness_ops: Vec::new(),
            lock_ops: vec![ScriptOp::OpCheckMultiSigHash {
                threshold: 2,
                pubkeys: vec![compressed_pk, uncompressed_pk],
            }],
            value_atoms: 500,
        };
        let Ok(blob) = encode_utxo_script(&lock) else {
            panic!("encode");
        };
        let mut worker = UtxoScriptWorker::with_activation_height(Some(0));
        let mut host = MemoryHost::new(1_000_000);
        let Ok(caller) = EeIdentity::new(EeId::UTXO, vec![0x61; 32]) else {
            panic!("caller");
        };
        let Ok(deploy) = worker.execute(
            &ctx(1),
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: caller.clone(),
                target: caller.clone(),
                value: budlum_uel_abi::BudAmount(0),
                input: blob,
                gas_limit: 100_000,
                depth: 0,
                tx_hash: [0x44; 32],
            },
            &mut host,
        ) else {
            panic!("deploy");
        };
        assert_eq!(deploy.status, OutcomeStatus::Success);
        let Ok(utxo_id) = <[u8; 32]>::try_from(deploy.output.as_slice()) else {
            panic!("utxo id");
        };

        let spend_tx = [0x55; 32];
        let recipient = [0x77; 32];
        let sighash = utxo_multisig_sighash(&spend_tx, &utxo_id, &caller.id, &recipient);
        let Ok(raw_sig): Result<Signature, _> = signing_key.sign_prehash(&sighash) else {
            panic!("sign");
        };
        let sig_bytes = raw_sig.normalize_s().to_bytes().to_vec();
        let Ok(witness) = serde_json::to_vec(&UtxoSpendWitness {
            unlock_ops: vec![
                ScriptOp::PushBytes(sig_bytes.clone()),
                ScriptOp::PushBytes(sig_bytes),
            ],
            recipient,
        }) else {
            panic!("witness");
        };
        let Ok(target) = EeIdentity::new(EeId::UTXO, utxo_id.to_vec()) else {
            panic!("target");
        };
        let Ok(bypass_attempt) = worker.execute(
            &ctx(2),
            &EeCall {
                kind: EeCallKind::Call,
                caller,
                target,
                value: budlum_uel_abi::BudAmount(0),
                input: witness,
                gas_limit: 100_000,
                depth: 0,
                tx_hash: spend_tx,
            },
            &mut host,
        ) else {
            panic!("spend");
        };
        assert_eq!(
            bypass_attempt.status,
            OutcomeStatus::Revert,
            "a single key in compressed + uncompressed SEC1 form must never satisfy 2-of-2 multisig"
        );
    }

    #[test]
    fn spend_fails_closed_when_spent_key_host_read_errors() {
        use budlum_uel_abi::{
            BudAmount, HostError, HostRead, OutOfGas, UniversalCall, UniversalResult,
        };

        struct FailingSpentReadHost {
            inner: MemoryHost,
        }

        impl HostRead for FailingSpentReadHost {
            fn read(&self, ns: &Namespace, key: &[u8]) -> Result<Option<Vec<u8>>, HostError> {
                if key.starts_with(b"spent:") {
                    return Err(HostError::Invalid("injected spent read failure".into()));
                }
                self.inner.read(ns, key)
            }

            fn bud_balance(&self, who: &EeIdentity) -> Result<BudAmount, HostError> {
                self.inner.bud_balance(who)
            }
        }

        impl HostApi for FailingSpentReadHost {
            fn write(
                &mut self,
                ns: &Namespace,
                key: &[u8],
                value: Option<&[u8]>,
            ) -> Result<(), HostError> {
                self.inner.write(ns, key, value)
            }

            fn bud_transfer(
                &mut self,
                from: &EeIdentity,
                to: &EeIdentity,
                attos: u128,
            ) -> Result<(), HostError> {
                self.inner.bud_transfer(from, to, attos)
            }

            fn emit_log(&mut self, log: EeLog) -> Result<(), HostError> {
                self.inner.emit_log(log)
            }

            fn charge(&mut self, bgu: u64) -> Result<(), OutOfGas> {
                self.inner.charge(bgu)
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

            fn universal_call(
                &mut self,
                call: UniversalCall,
            ) -> Result<UniversalResult, HostError> {
                self.inner.universal_call(call)
            }
        }

        let secret = b"fail-closed-spent-check";
        let expected_hash = Sha256::digest(secret).to_vec();
        let lock = UtxoLockScript {
            witness_ops: Vec::new(),
            lock_ops: vec![
                ScriptOp::OpSha256,
                ScriptOp::PushBytes(expected_hash),
                ScriptOp::OpEqual,
            ],
            value_atoms: 250,
        };
        let Ok(blob) = encode_utxo_script(&lock) else {
            panic!("encode");
        };
        let mut worker = UtxoScriptWorker::with_activation_height(Some(0));
        let mut host = MemoryHost::new(1_000_000);
        let Ok(caller) = EeIdentity::new(EeId::UTXO, vec![0x81; 32]) else {
            panic!("caller");
        };
        let Ok(deploy) = worker.execute(
            &ctx(1),
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: caller.clone(),
                target: caller.clone(),
                value: BudAmount(0),
                input: blob,
                gas_limit: 100_000,
                depth: 0,
                tx_hash: [0x61; 32],
            },
            &mut host,
        ) else {
            panic!("deploy");
        };
        assert_eq!(deploy.status, OutcomeStatus::Success);
        let Ok(utxo_id) = <[u8; 32]>::try_from(deploy.output.as_slice()) else {
            panic!("utxo id");
        };
        let Ok(target) = EeIdentity::new(EeId::UTXO, utxo_id.to_vec()) else {
            panic!("target");
        };
        let Ok(witness) = serde_json::to_vec(&UtxoSpendWitness {
            unlock_ops: vec![ScriptOp::PushBytes(secret.to_vec())],
            recipient: [0x91; 32],
        }) else {
            panic!("witness");
        };
        let Ok(first_spend) = worker.execute(
            &ctx(2),
            &EeCall {
                kind: EeCallKind::Call,
                caller: caller.clone(),
                target: target.clone(),
                value: BudAmount(0),
                input: witness.clone(),
                gas_limit: 100_000,
                depth: 0,
                tx_hash: [0x62; 32],
            },
            &mut host,
        ) else {
            panic!("first spend");
        };
        assert_eq!(first_spend.status, OutcomeStatus::Success);

        // Now inject a host.read error on the spent-marker lookup: must NOT double-spend!
        let mut faulty_host = FailingSpentReadHost { inner: host };
        let Ok(second_spend) = worker.execute(
            &ctx(3),
            &EeCall {
                kind: EeCallKind::Call,
                caller,
                target,
                value: BudAmount(0),
                input: witness,
                gas_limit: 100_000,
                depth: 0,
                tx_hash: [0x63; 32],
            },
            &mut faulty_host,
        ) else {
            panic!("second spend");
        };
        assert_eq!(
            second_spend.status,
            OutcomeStatus::Revert,
            "host.read error on spent marker must fail closed instead of double-spending"
        );
    }

    #[test]
    fn utxo_deploy_charges_per_byte_of_published_script() {
        let mut worker = UtxoScriptWorker::with_activation_height(Some(0));
        let lock = UtxoLockScript {
            witness_ops: Vec::new(),
            lock_ops: vec![
                ScriptOp::PushBytes(vec![0x5A; 400]),
                ScriptOp::OpDrop,
                ScriptOp::PushNum(1),
            ],
            value_atoms: 0,
        };
        let Ok(blob) = encode_utxo_script(&lock) else {
            panic!("blob");
        };
        let expected_gas = 1_000 + (blob.len() as u64) * 25;
        let Ok(caller) = EeIdentity::new(EeId::UTXO, vec![0x88; 32]) else {
            panic!("caller");
        };
        let mut host = MemoryHost::new(5_000_000);
        let Ok(low) = worker.execute(
            &ctx(1),
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: caller.clone(),
                target: caller.clone(),
                value: budlum_uel_abi::BudAmount(0),
                input: blob.clone(),
                gas_limit: expected_gas - 1,
                depth: 0,
                tx_hash: [0x71; 32],
            },
            &mut host,
        ) else {
            panic!("low");
        };
        assert_eq!(low.status, OutcomeStatus::OutOfGas);

        let Ok(ok) = worker.execute(
            &ctx(1),
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: caller.clone(),
                target: caller,
                value: budlum_uel_abi::BudAmount(0),
                input: blob,
                gas_limit: expected_gas,
                depth: 0,
                tx_hash: [0x72; 32],
            },
            &mut host,
        ) else {
            panic!("ok");
        };
        assert_eq!(ok.status, OutcomeStatus::Success);
        assert_eq!(ok.gas_used, expected_gas);
    }

    #[test]
    fn utxo_call_meters_multisig_ecdsa_keys_and_script_reload_bytes() {
        use k256::ecdsa::SigningKey;

        let mut pubkeys = Vec::new();
        for idx in 1u8..=8 {
            let mut sk_bytes = [0u8; 32];
            sk_bytes[31] = idx;
            let Ok(sk) = SigningKey::from_bytes((&sk_bytes).into()) else {
                panic!("signing key");
            };
            pubkeys.push(sk.verifying_key().to_sec1_point(true).as_bytes().to_vec());
        }
        let lock = UtxoLockScript {
            witness_ops: Vec::new(),
            lock_ops: vec![ScriptOp::OpCheckMultiSigHash {
                threshold: 1,
                pubkeys,
            }],
            value_atoms: 100,
        };
        let Ok(blob) = encode_utxo_script(&lock) else {
            panic!("encode");
        };
        let mut worker = UtxoScriptWorker::with_activation_height(Some(0));
        let mut host = MemoryHost::new(10_000_000);
        let Ok(caller) = EeIdentity::new(EeId::UTXO, vec![0x91; 32]) else {
            panic!("caller");
        };
        let Ok(dep) = worker.execute(
            &ctx(1),
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: caller.clone(),
                target: caller.clone(),
                value: budlum_uel_abi::BudAmount(0),
                input: blob.clone(),
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x81; 32],
            },
            &mut host,
        ) else {
            panic!("deploy");
        };
        assert_eq!(dep.status, OutcomeStatus::Success);
        let Ok(target) = EeIdentity::new(EeId::UTXO, dep.output) else {
            panic!("target");
        };
        let Ok(witness) = serde_json::to_vec(&UtxoSpendWitness {
            unlock_ops: vec![ScriptOp::PushBytes(vec![0x11; 64])],
            recipient: [0x22; 32],
        }) else {
            panic!("witness");
        };
        let reload_only = 1_000 + (blob.len() as u64) * 25;
        let Ok(low_reload) = worker.execute(
            &ctx(1),
            &EeCall {
                kind: EeCallKind::Call,
                caller: caller.clone(),
                target: target.clone(),
                value: budlum_uel_abi::BudAmount(0),
                input: witness.clone(),
                gas_limit: reload_only - 1,
                depth: 0,
                tx_hash: [0x82; 32],
            },
            &mut host,
        ) else {
            panic!("low reload");
        };
        assert_eq!(
            low_reload.status,
            OutcomeStatus::OutOfGas,
            "UTXO Call must meter stored locking script reload bytes"
        );

        let Ok(low_ecdsa) = worker.execute(
            &ctx(1),
            &EeCall {
                kind: EeCallKind::Call,
                caller,
                target,
                value: budlum_uel_abi::BudAmount(0),
                input: witness,
                gas_limit: reload_only + 5_000,
                depth: 0,
                tx_hash: [0x83; 32],
            },
            &mut host,
        ) else {
            panic!("low ecdsa");
        };
        assert_eq!(
            low_ecdsa.status,
            OutcomeStatus::OutOfGas,
            "OpCheckMultiSigHash must meter per-pubkey secp256k1 decompression/verification gas"
        );
    }

    #[test]
    fn utxo_script_rejects_invalid_multisig_bounds_and_oversized_push_at_decode() {
        let bad_multisig = encode_utxo_script(&UtxoLockScript {
            witness_ops: Vec::new(),
            lock_ops: vec![ScriptOp::OpCheckMultiSigHash {
                threshold: 0,
                pubkeys: Vec::new(),
            }],
            value_atoms: 100,
        })
        .unwrap();
        assert!(
            decode_utxo_script(&bad_multisig).is_err(),
            "zero-threshold multisig locking script must be refused at decode"
        );

        let big_push = encode_utxo_script(&UtxoLockScript {
            witness_ops: Vec::new(),
            lock_ops: vec![ScriptOp::PushBytes(vec![0xAA; 521])],
            value_atoms: 100,
        })
        .unwrap();
        assert!(
            decode_utxo_script(&big_push).is_err(),
            "PushBytes above 520-byte consensus element limit must be refused at decode"
        );
    }
}
