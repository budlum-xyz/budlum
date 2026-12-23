//! The Universal Execution Layer coordinator: account aliases, sparse Merkle
//! namespaces, BGU gas and EIP-1559 fee accounting, nested call-frame overlays,
//! stateful `BudZero` contract execution, and worker supervision.
//!
//! The scheduler executes independent waves in parallel with deterministic
//! sequential fallback and byte-identical checked state transitions.
//! Convenience: exposed for CLI, RPC, SDK, and multi-VM runtime callers.

pub mod alias;
pub mod assets;
pub mod conformance;
pub mod deploy_policy;
pub mod evm_ee;
pub mod expansion_ee;
pub mod foreign;
pub mod gas;
pub mod migration;
pub mod move_ee;
pub mod overlay;
pub mod scheduler;
pub mod state;
pub mod stateful_contract;
pub mod svm_ee;
pub mod universal_call;
pub mod wasm_ee;
pub mod worker;

use crate::core::account::{AccountState, BudEnvUnit};
use crate::core::address::Address;
use crate::core::hash::hash_fields_bytes;
use crate::execution::coordinator::alias::{
    alias_storage_key, derive_contract_account, ALIAS_NAMESPACE,
};
use crate::execution::coordinator::evm_ee::EvmEe;
use crate::execution::coordinator::expansion_ee::{
    CairoEe, MoveSuiEe, NearWasmEe, PlutusEe, PolkaVmEe, Rv32Ee, TvmEe, UtxoEe,
};
use crate::execution::coordinator::foreign::{
    ForeignAdmissionError, ForeignTx, VerifiedForeignOutcome,
};
use crate::execution::coordinator::gas::{
    effective_priority_fee_attos, next_uel_base_fee_attos, settle_uel_fee_attos,
    uel_fee_charge_attos, BlockBguMeter, UelFeeSettlement, MIN_UEL_BASE_FEE_ATTOS,
};
use crate::execution::coordinator::move_ee::MoveEe;
use crate::execution::coordinator::overlay::{BlockReadCache, TxOverlay};
use crate::execution::coordinator::state::{NS_BUDZERO_PROGRAM, NS_BUDZERO_STORAGE};
use crate::execution::coordinator::svm_ee::SvmEe;
use crate::execution::coordinator::universal_call::{
    unwrap_static_universal_input, BUDZERO_SYSCALL_UNIVERSAL_CALL,
};
use crate::execution::coordinator::wasm_ee::WasmEe;
use crate::execution::coordinator::worker::{
    EngineClass, WorkerEndpoint, WorkerError, WorkerSupervisor, MAX_BLOCK_WORKER_RETRIES,
};
use crate::execution::zkvm::{TxContext, ZkVmExecutor, DEFAULT_CONTRACT_GAS_LIMIT};
use budlum_uel_abi::{
    BlockContext, BudAmount, CodeInfo, EeCall, EeCallKind, EeFault, EeId, EeIdentity, EeLog,
    EeOutcome, EeQuery, EeRefusal, ExecutionEnvironment, HostApi, HostError, HostRead, Namespace,
    OutOfGas, OutcomeStatus, RefusalCode, UniversalCall, UniversalResult,
};
use sha2::{Digest, Sha256};
use std::cell::Cell;

/// Maximum `BudZero` contract bytecode size accepted at deployment (256 KiB).
pub const MAX_BUDZERO_CODE_BYTES: usize = 256 * 1024;

/// Typed UEL call payload submitted to the coordinator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UelAction {
    /// Deploy `code` into `ee` (with deterministic `salt`).
    Deploy { code: Vec<u8>, salt: [u8; 32] },
    /// Call deployed `target` in `ee` with `input`.
    Call { target: Vec<u8>, input: Vec<u8> },
}

/// The sender's account-policy authentication of a [`UelTx`]: a `FULL`
/// policy witness, every live leg of the sender's policy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UelTxAuth {
    /// The sender's encoded [`crate::crypto::auth_policy::PolicyOpening`]:
    /// it opens the policy of an account that has none, and otherwise only
    /// carries the lattice key the policy names. Empty when the account is
    /// open and the witness carries the lattice key itself.
    pub policy_keys: Vec<u8>,
    /// The `FULL` witness over [`UelTx::signing_message`] under
    /// `BDLM/UEL_TX/V1`.
    pub signature: Vec<u8>,
}

/// Canonical UEL transaction envelope executed by [`ExecutionCoordinator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UelTx {
    pub tx_hash: [u8; 32],
    pub sender: Address,
    pub nonce: u64,
    pub ee: EeId,
    pub action: UelAction,
    pub value_attos: u128,
    pub gas_limit_bgu: u64,
    pub max_fee_per_bgu_attos: u128,
    pub max_priority_fee_per_bgu_attos: u128,
    pub auth: UelTxAuth,
}

/// Domain-separated prefix identifying an encoded [`UelTx`] inside `Transaction::data`.
pub const UEL_TX_WIRE_MAGIC: &[u8; 14] = b"BDLM_UEL_TX_V1";

/// Returns `true` when `data` begins with [`UEL_TX_WIRE_MAGIC`].
#[must_use]
pub fn is_uel_tx_payload(data: &[u8]) -> bool {
    data.starts_with(UEL_TX_WIRE_MAGIC)
}

/// Whether `data` has the shape of a contract call: an envelope that decodes,
/// or `BudZKVM` bytecode, whose words are eight bytes long.
///
/// Every door asks this one question. They asked the bytecode rule of the
/// envelopes too, whose length is what their contents make it: a UEL envelope
/// got in when its length happened to divide by eight, a stateful call never.
#[must_use]
pub fn is_contract_call_data(data: &[u8]) -> bool {
    if is_uel_tx_payload(data) {
        UelTx::decode(data).is_ok()
    } else if stateful_contract::is_stateful_contract_payload(data) {
        stateful_contract::StatefulContractEnvelope::decode(data).is_ok()
    } else {
        !data.is_empty() && data.len().is_multiple_of(8)
    }
}

impl UelTx {
    /// Deterministic domain-separated digest authenticated by [`Self::auth`].
    /// Decode a [`UelTx`] prefixed by [`UEL_TX_WIRE_MAGIC`].
    ///
    /// # Errors
    ///
    /// Returns an error if the magic prefix is absent or the payload is truncated.
    pub fn decode(data: &[u8]) -> Result<Self, String> {
        let mut cur = data
            .strip_prefix(UEL_TX_WIRE_MAGIC.as_slice())
            .ok_or_else(|| String::from("missing BDLM_UEL_TX_V1 prefix"))?;
        let take = |buf: &mut &[u8], n: usize| -> Result<Vec<u8>, String> {
            let Some((h, t)) = buf.split_at_checked(n) else {
                return Err(String::from("truncated UelTx payload"));
            };
            *buf = t;
            Ok(h.to_vec())
        };
        let tx_hash: [u8; 32] = take(&mut cur, 32)?.try_into().map_err(|_| "bad hash")?;
        let sender_raw: [u8; 32] = take(&mut cur, 32)?.try_into().map_err(|_| "bad sender")?;
        let nonce = u64::from_le_bytes(take(&mut cur, 8)?.try_into().map_err(|_| "bad nonce")?);
        let ee = EeId(take(&mut cur, 1)?[0]);
        let kind = take(&mut cur, 1)?[0];
        let action = match kind {
            0 => {
                let len =
                    u32::from_le_bytes(take(&mut cur, 4)?.try_into().map_err(|_| "len")?) as usize;
                let code = take(&mut cur, len)?;
                let salt: [u8; 32] = take(&mut cur, 32)?.try_into().map_err(|_| "salt")?;
                UelAction::Deploy { code, salt }
            }
            1 => {
                let tlen =
                    u32::from_le_bytes(take(&mut cur, 4)?.try_into().map_err(|_| "tlen")?) as usize;
                let target = take(&mut cur, tlen)?;
                let ilen =
                    u32::from_le_bytes(take(&mut cur, 4)?.try_into().map_err(|_| "ilen")?) as usize;
                let input = take(&mut cur, ilen)?;
                UelAction::Call { target, input }
            }
            other => return Err(format!("unknown UelAction tag {other}")),
        };
        let value_attos = u128::from_le_bytes(take(&mut cur, 16)?.try_into().map_err(|_| "val")?);
        let gas_limit_bgu = u64::from_le_bytes(take(&mut cur, 8)?.try_into().map_err(|_| "gas")?);
        let max_fee_per_bgu_attos =
            u128::from_le_bytes(take(&mut cur, 16)?.try_into().map_err(|_| "mf")?);
        let max_priority_fee_per_bgu_attos =
            u128::from_le_bytes(take(&mut cur, 16)?.try_into().map_err(|_| "mpf")?);
        let keys_len =
            u32::from_le_bytes(take(&mut cur, 4)?.try_into().map_err(|_| "keys")?) as usize;
        let policy_keys = take(&mut cur, keys_len)?;
        let sig_len =
            u32::from_le_bytes(take(&mut cur, 4)?.try_into().map_err(|_| "sig")?) as usize;
        let signature = take(&mut cur, sig_len)?;
        if !cur.is_empty() {
            return Err(String::from("trailing bytes in UelTx payload"));
        }
        Ok(Self {
            tx_hash,
            sender: Address(sender_raw),
            nonce,
            ee,
            action,
            value_attos,
            gas_limit_bgu,
            max_fee_per_bgu_attos,
            max_priority_fee_per_bgu_attos,
            auth: UelTxAuth {
                policy_keys,
                signature,
            },
        })
    }

    pub fn signing_message(&self, chain_id: u64) -> [u8; 32] {
        use sha2::{Digest, Sha256};

        let mut h = Sha256::new();
        h.update(b"BDLM_UEL_TX_V1");
        h.update(chain_id.to_le_bytes());
        h.update(self.tx_hash);
        h.update(self.sender.as_bytes());
        h.update(self.nonce.to_le_bytes());
        h.update([self.ee.0]);
        match &self.action {
            UelAction::Deploy { code, salt } => {
                h.update([0u8]);
                h.update((code.len() as u64).to_le_bytes());
                h.update(code);
                h.update(salt);
            }
            UelAction::Call { target, input } => {
                h.update([1u8]);
                h.update((target.len() as u64).to_le_bytes());
                h.update(target);
                h.update((input.len() as u64).to_le_bytes());
                h.update(input);
            }
        }
        h.update(self.value_attos.to_le_bytes());
        h.update(self.gas_limit_bgu.to_le_bytes());
        h.update(self.max_fee_per_bgu_attos.to_le_bytes());
        h.update(self.max_priority_fee_per_bgu_attos.to_le_bytes());
        h.finalize().into()
    }

    /// The account a wallet seed opens: device 0 of account 0, index 0 of the
    /// root secret the 32-byte seed derives (empty password).
    ///
    /// # Errors
    ///
    /// Returns an error when a key cannot be derived.
    pub fn signer_address_from_seed(seed: &[u8; 32]) -> Result<Address, String> {
        let account = seed_policy_account(seed, 0)?;
        Ok(Address::from(account.address))
    }

    /// Consume `self`, sign it with device 0 of the account `seed` opens, and
    /// return the authenticated envelope. The device leaf is the envelope's
    /// nonce: a wallet that sends nothing else from this device never signs
    /// one leaf twice.
    ///
    /// # Errors
    ///
    /// Returns an error when the nonce is past the device's leaves or signing
    /// fails.
    pub fn signed_with_seed(mut self, chain_id: u64, seed: &[u8; 32]) -> Result<Self, String> {
        let leaf = u32::try_from(self.nonce).map_err(|_| String::from("nonce past the device"))?;
        let digest = self.signing_message(chain_id);
        let (keys, signature) = seed_policy_sign(
            seed,
            crate::crypto::ctx::UEL_TX_V1,
            chain_id,
            Some(leaf),
            &digest,
        )?;
        self.auth = UelTxAuth {
            policy_keys: keys,
            signature,
        };
        Ok(self)
    }

    /// Verify that `self.auth` is a policy witness of `self.sender` over
    /// every transaction field plus `chain_id`, against the sender's policy
    /// in `policies`, whose leaves the account has not spent. Nothing is
    /// spent here; [`Self::spend_sender_leaf`] does it.
    ///
    /// # Errors
    ///
    /// Returns a deterministic rejection reason when authentication is
    /// missing, belongs to another account, reuses a spent leaf, or fails
    /// verification in any live leg.
    pub fn verify_sender_auth(
        &self,
        registry: &crate::crypto::scheme::SchemeStatusRegistry,
        policies: &crate::account_abstraction::auth_policy::AuthPolicyRegistry,
        chain_id: u64,
    ) -> Result<crate::account_abstraction::auth_policy::Authorized, String> {
        if self.auth.signature.is_empty() {
            return Err(String::from("UEL transaction missing sender signature"));
        }
        policies
            .verify_statement(
                registry,
                &self.sender,
                &self.auth.policy_keys,
                crate::crypto::ctx::UEL_TX_V1,
                chain_id,
                &self.signing_message(chain_id),
                &self.auth.signature,
            )
            .map_err(|e| format!("UEL sender policy refused: {e}"))
    }

    /// Verify the envelope and spend its device leaves: the policy opens on
    /// the account's first signature and each signing device moves past its
    /// leaf.
    ///
    /// # Errors
    ///
    /// As [`Self::verify_sender_auth`], or a counter at its end.
    pub fn spend_sender_leaf(
        &self,
        registry: &crate::crypto::scheme::SchemeStatusRegistry,
        policies: &mut crate::account_abstraction::auth_policy::AuthPolicyRegistry,
        chain_id: u64,
    ) -> Result<(), String> {
        let authorized = self.verify_sender_auth(registry, policies, chain_id)?;
        policies
            .commit_tx(&self.sender, &authorized)
            .map_err(|e| format!("UEL sender policy refused: {e}"))
    }
}

/// The device nonce of a seed-held signer. A seed signer is the device: it
/// has nowhere else to keep a nonce, so its device key is a function of the
/// seed alone (a wallet with a device of its own keeps a random nonce).
const SEED_DEVICE_NONCE: [u8; 32] = [0; 32];

/// Device 0 of account 0, index 0 of the root secret `seed` derives, resumed
/// at `next_leaf`.
fn seed_policy_account(
    seed: &[u8; 32],
    next_leaf: u32,
) -> Result<crate::crypto::key_derivation::PolicyAccount, String> {
    crate::crypto::key_derivation::RootSecret::derive(seed, "")
        .and_then(|root| {
            root.policy_account(
                0,
                0,
                0,
                &SEED_DEVICE_NONCE,
                crate::crypto::auth_policy::DeviceRow::D3W8,
                next_leaf,
            )
        })
        .map_err(|e| format!("UEL policy key derivation failed: {e}"))
}

/// Sign `digest` under `ctx` with leaf `leaf` of the account `seed` opens,
/// returning the encoded opening keys and the `FULL` witness. The opening
/// rides along on every statement: it opens the account on its first one and
/// carries the lattice key afterwards.
#[cfg(not(test))]
fn seed_policy_sign(
    seed: &[u8; 32],
    ctx: &[u8],
    chain_id: u64,
    leaf: Option<u32>,
    digest: &[u8; 32],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let leaf = leaf.unwrap_or(0);
    let mut account = seed_policy_account(seed, leaf)?;
    let address = account.address;
    let witness = account
        .signer
        .sign_full(ctx, chain_id, &address, digest, leaf, true, &[0u8; 32])
        .map_err(|e| format!("policy signing failed: {e}"))?;
    Ok((account.signer.keys().encode(), witness))
}

/// The test build keeps one signer per seed: deriving a production device
/// key costs a full tree, and the suites sign hundreds of envelopes. A leaf
/// below the cached signer's position rebuilds it there; no leaf takes the
/// next unspent one.
#[cfg(test)]
fn seed_policy_sign(
    seed: &[u8; 32],
    ctx: &[u8],
    chain_id: u64,
    leaf: Option<u32>,
    digest: &[u8; 32],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    use std::collections::BTreeMap;
    type SeedSigner = (u32, crate::crypto::key_derivation::PolicyAccount);
    thread_local! {
        static SIGNERS: std::cell::RefCell<BTreeMap<[u8; 32], SeedSigner>> =
            const { std::cell::RefCell::new(BTreeMap::new()) };
    }
    SIGNERS.with(|cell| {
        let mut signers = cell.borrow_mut();
        let leaf = leaf.unwrap_or_else(|| signers.get(seed).map_or(0, |(next, _)| *next));
        let stale = signers.get(seed).is_none_or(|(next, _)| leaf < *next);
        if stale {
            signers.insert(*seed, (leaf, seed_policy_account(seed, leaf)?));
        }
        let (next, account) = signers
            .get_mut(seed)
            .ok_or_else(|| String::from("UEL test signer missing"))?;
        let address = account.address;
        let witness = account
            .signer
            .sign_full(ctx, chain_id, &address, digest, leaf, true, &[0u8; 32])
            .map_err(|e| format!("policy signing failed: {e}"))?;
        *next = leaf.saturating_add(1);
        Ok((account.signer.keys().encode(), witness))
    })
}

/// A test account's policy statement: `digest` signed under `ctx` with the
/// next unspent leaf of the account `seed` opens, bound to `chain_id`.
/// Returns the encoded opening keys and the witness.
#[cfg(test)]
pub(crate) fn test_policy_statement(
    seed: &[u8; 32],
    ctx: &[u8],
    chain_id: u64,
    digest: &[u8; 32],
) -> (Vec<u8>, Vec<u8>) {
    seed_policy_sign(seed, ctx, chain_id, None, digest).expect("test policy statement")
}

#[cfg(test)]
pub(crate) fn test_uel_signer(tag: u8) -> ([u8; 32], Address) {
    let seed = [tag; 32];
    let addr = UelTx::signer_address_from_seed(&seed).expect("test UEL signer address");
    (seed, addr)
}

#[cfg(test)]
impl UelTx {
    pub(crate) fn signed(self, chain_id: u64, seed: &[u8; 32]) -> Self {
        self.signed_with_seed(chain_id, seed)
            .expect("sign test UelTx")
    }
}

/// Deterministic terminal status of one UEL transaction receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UelReceiptStatus {
    Success,
    Revert,
    OutOfGas,
    InvalidCode,
    DeployFrozen,
    Fault { ee: u8, panic_digest: [u8; 32] },
}

/// Deterministic receipt produced for every executed UEL transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UelReceipt {
    pub tx_hash: [u8; 32],
    pub status: UelReceiptStatus,
    pub gas_used_bgu: u64,
    pub output: Vec<u8>,
    pub contract_address: Option<Address>,
    pub logs: Vec<(EeId, EeLog)>,
    pub fee: UelFeeSettlement,
}

/// Block-level coordinator failure (never commits partial state).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoordinatorError {
    /// Transaction failed admission checks before execution.
    InvalidBlock(String),
    /// Worker failed non-deterministically across all 3 block retries; node halts.
    WorkerHalt { attempts: usize, cause: String },
    /// A chain configured to run only real engines met a block that needs an
    /// environment currently served by the in-tree interpreter.
    ///
    /// The block is refused before the first write, so the sender, the aliases
    /// and the state root are untouched: refusing an engine the chain did not
    /// agree to is not the same as failing to execute it halfway.
    ModelEngineRefused { ee: EeId },
}

impl std::fmt::Display for CoordinatorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidBlock(msg) => write!(f, "invalid UEL block: {msg}"),
            Self::WorkerHalt { attempts, cause } => {
                write!(f, "UEL halted after {attempts} worker retries: {cause}")
            }
            Self::ModelEngineRefused { ee } => write!(
                f,
                "EE 0x{:02x} is served by this tree's interpreter, not by the engine; \
                 the chain requires real engines",
                ee.0
            ),
        }
    }
}

/// The two writes a block attempt makes about the sender before it knows
/// whether the call will succeed: the sender's foreign-lane registration and
/// its `uel/alias` entry.
///
/// Neither goes through `TxOverlay`, which is the only thing the revert arms
/// roll back, so a call that ends in `Revert`, `OutOfGas` or `InvalidCode`
/// used to leave both behind and changed `execution_root` on a transaction
/// that wrote nothing. That is what
/// `expansion_ee_all_twelve_environments_execute_on_devnet` caught: after a
/// refused `Deploy` the root had moved. The record remembers which of the two
/// this attempt actually created, and only those are undone.
struct CallerRegistration {
    /// The sender the record belongs to.
    sender: Address,
    /// The `uel/alias` key of `(sender, ee)`.
    alias_key: [u8; 33],
    /// Whether this attempt wrote the alias entry (it was absent before).
    wrote_alias: bool,
    /// Whether this attempt recorded the sender as a post-quantum account.
    registered_lane: bool,
}

impl CallerRegistration {
    /// Read what is already there, before the writes happen.
    fn new(state: &AccountState, sender: Address, ee: EeId) -> Result<Self, String> {
        let alias_key = alias_storage_key(&sender, ee);
        Ok(Self {
            sender,
            alias_key,
            wrote_alias: state
                .execution_state
                .read(ALIAS_NAMESPACE, &alias_key)?
                .is_none(),
            registered_lane: {
                let lane = &state.execution_state.foreign_lane;
                !lane.accounts.contains_key(&sender) && !lane.native_pq_accounts.contains(&sender)
            },
        })
    }

    /// Undo the writes this attempt created. A write that was already there
    /// belongs to an earlier transaction and stays.
    fn rollback(self, state: &mut AccountState) {
        if self.wrote_alias {
            let _ = state
                .execution_state
                .write(ALIAS_NAMESPACE, &self.alias_key, None);
        }
        if self.registered_lane {
            state
                .execution_state
                .foreign_lane
                .native_pq_accounts
                .remove(&self.sender);
        }
    }
}

/// Stateful `BudZero` execution adapter closing  (deploy, contract address,
/// and persistent key-value storage in `ee/budzero/{program,storage}`).
#[derive(Debug, Default, Clone)]
pub struct StatefulBudZeroEe;

impl StatefulBudZeroEe {
    /// Creates the stateful `BudZero` execution environment adapter.
    ///
    /// exposed for: `ExecutionCoordinator` default `BudZero` registration.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

fn budzero_owner_key(id: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(6 + id.len());
    k.extend_from_slice(b"owner:");
    k.extend_from_slice(id);
    k
}

impl ExecutionEnvironment for StatefulBudZeroEe {
    fn id(&self) -> EeId {
        EeId::BUDZERO
    }

    fn validate_deploy(&self, code: &[u8]) -> Result<CodeInfo, EeRefusal> {
        if code.is_empty() || !code.len().is_multiple_of(8) {
            return Err(EeRefusal {
                code: RefusalCode::InvalidCode,
                message: String::from("BudZero deploy code must be a positive multiple of 8 bytes"),
            });
        }
        if code.len() > MAX_BUDZERO_CODE_BYTES {
            return Err(EeRefusal {
                code: RefusalCode::TooLarge,
                message: String::from("BudZero deploy code exceeds 256 KiB"),
            });
        }
        if let Err(message) = crate::execution::budzero_ee::decode_budzero_for_testnet(code) {
            return Err(EeRefusal {
                code: RefusalCode::Denied,
                message,
            });
        }
        let code_hash: [u8; 32] = Sha256::digest(code).into();
        Ok(CodeInfo {
            code_hash,
            abi_tag: String::from("budzero-v1"),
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
                gas_used: call.gas_limit,
            });
        };
        let Ok(store_ns) = Namespace::new(NS_BUDZERO_STORAGE) else {
            return Ok(EeOutcome {
                status: OutcomeStatus::Revert,
                output: Vec::new(),
                gas_used: call.gas_limit,
            });
        };

        match call.kind {
            EeCallKind::Deploy => {
                if self.validate_deploy(&call.input).is_err() {
                    return Ok(EeOutcome {
                        status: OutcomeStatus::InvalidCode,
                        output: Vec::new(),
                        gas_used: call.gas_limit,
                    });
                }
                let deploy_gas =
                    5_000u64.saturating_add((call.input.len() as u64).saturating_mul(8));
                if host.charge(deploy_gas).is_err() {
                    return Ok(EeOutcome {
                        status: OutcomeStatus::OutOfGas,
                        output: Vec::new(),
                        gas_used: call.gas_limit,
                    });
                }
                if host
                    .write(&prog_ns, &call.target.id, Some(&call.input))
                    .is_err()
                    || host
                        .write(
                            &prog_ns,
                            &budzero_owner_key(&call.target.id),
                            Some(&call.caller.id),
                        )
                        .is_err()
                {
                    return Ok(EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: Vec::new(),
                        gas_used: deploy_gas,
                    });
                }
                Ok(EeOutcome {
                    status: OutcomeStatus::Success,
                    output: call.target.id.clone(),
                    gas_used: deploy_gas,
                })
            }
            EeCallKind::Call => {
                let code = match host.read(&prog_ns, &call.target.id) {
                    Ok(Some(bytes)) => bytes,
                    _ => {
                        return Ok(EeOutcome {
                            status: OutcomeStatus::InvalidCode,
                            output: Vec::new(),
                            gas_used: call.gas_limit.min(1_000),
                        });
                    }
                };
                let mut caller_addr = [0u8; 32];
                let copy_len = call.caller.id.len().min(32);
                if let (Some(dst), Some(src)) = (
                    caller_addr.get_mut(..copy_len),
                    call.caller.id.get(..copy_len),
                ) {
                    dst.copy_from_slice(src);
                }
                let sender_words =
                    crate::execution::zkvm::address_to_four_words(&Address::from(caller_addr));
                let [w0, ..] = sender_words;
                let vm_ctx = TxContext {
                    sender: w0,
                    sender_words,
                    nonce: 0,
                    block_height: ctx.height,
                };
                // The transaction supplies `call.gas_limit`, and the proving
                // wrapper turns gas into trace rows: an uncapped limit lets
                // one call demand a whole block of proving work. The
                // per-contract ceiling is the bound every other BudZero
                // entry point already applies.
                let gas_limit = call.gas_limit.min(DEFAULT_CONTRACT_GAS_LIMIT);
                let Ok(receipt) = ZkVmExecutor::execute_bytecode(&code, gas_limit, vm_ctx) else {
                    return Ok(EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: Vec::new(),
                        gas_used: gas_limit,
                    });
                };
                let spent = receipt.gas_used.max(1).min(gas_limit);
                if host.charge(spent).is_err() {
                    return Ok(EeOutcome {
                        status: OutcomeStatus::OutOfGas,
                        output: Vec::new(),
                        gas_used: call.gas_limit,
                    });
                }
                let is_owner_or_self = call.caller.id == call.target.id
                    || matches!(
                        host.read(&prog_ns, &budzero_owner_key(&call.target.id)),
                        Ok(Some(ref owner)) if owner.as_slice() == call.caller.id.as_slice()
                    );
                if call.input.first().copied() == Some(BUDZERO_SYSCALL_UNIVERSAL_CALL) {
                    if !is_owner_or_self {
                        return Ok(EeOutcome {
                            status: OutcomeStatus::Revert,
                            output: b"unauthorized 0x40 universal_call".to_vec(),
                            gas_used: spent,
                        });
                    }
                    let Some(&to_ee_b) = call.input.get(1) else {
                        return Ok(EeOutcome {
                            status: OutcomeStatus::Revert,
                            output: b"malformed 0x40 universal_call".to_vec(),
                            gas_used: spent,
                        });
                    };
                    let Some(tlen_s) = call.input.get(2..4) else {
                        return Ok(EeOutcome {
                            status: OutcomeStatus::Revert,
                            output: b"malformed 0x40 target_len".to_vec(),
                            gas_used: spent,
                        });
                    };
                    let tlen = usize::from(u16::from_le_bytes([
                        tlen_s.first().copied().unwrap_or(0),
                        tlen_s.get(1).copied().unwrap_or(0),
                    ]));
                    let Some(target_b) = call.input.get(4..4 + tlen) else {
                        return Ok(EeOutcome {
                            status: OutcomeStatus::Revert,
                            output: b"truncated 0x40 target".to_vec(),
                            gas_used: spent,
                        });
                    };
                    let sub_in = call.input.get(4 + tlen..).unwrap_or(&[]).to_vec();
                    let ures = host
                        .universal_call(UniversalCall {
                            from: call.target.clone(),
                            to_ee: EeId(to_ee_b),
                            target: EeIdentity {
                                ee: EeId(to_ee_b),
                                id: target_b.to_vec(),
                            },
                            value: BudAmount(0),
                            input: sub_in,
                            gas_limit: call.gas_limit.saturating_sub(spent),
                            is_static: false,
                        })
                        .map_err(|_| EeOutcome {
                            status: OutcomeStatus::Revert,
                            output: b"0x40 denied".to_vec(),
                            gas_used: spent,
                        });
                    return match ures {
                        Ok(r) => Ok(EeOutcome {
                            status: if r.success {
                                OutcomeStatus::Success
                            } else {
                                OutcomeStatus::Revert
                            },
                            output: r.output,
                            gas_used: spent.saturating_add(r.gas_used),
                        }),
                        Err(out) => Ok(out),
                    };
                }
                if let (Some(slot), Some(val)) = (call.input.get(..32), call.input.get(32..)) {
                    if !is_owner_or_self {
                        return Ok(EeOutcome {
                            status: OutcomeStatus::Revert,
                            output: b"unauthorized storage write from budzero".to_vec(),
                            gas_used: spent,
                        });
                    }
                    let mut storage_key = Vec::with_capacity(call.target.id.len() + 32);
                    storage_key.extend_from_slice(&call.target.id);
                    storage_key.extend_from_slice(slot);
                    let write_val = if val.is_empty() { None } else { Some(val) };
                    if host.write(&store_ns, &storage_key, write_val).is_err() {
                        return Ok(EeOutcome {
                            status: OutcomeStatus::Revert,
                            output: Vec::new(),
                            gas_used: spent,
                        });
                    }
                }
                let mut out = Vec::with_capacity(receipt.events.len() * 8);
                for ev in &receipt.events {
                    out.extend_from_slice(&ev.to_le_bytes());
                }
                Ok(EeOutcome {
                    status: OutcomeStatus::Success,
                    output: out,
                    gas_used: spent,
                })
            }
        }
    }

    fn query(
        &self,
        _ctx: &BlockContext,
        q: &EeQuery,
        host: &dyn HostRead,
    ) -> Result<Vec<u8>, EeRefusal> {
        let store_ns = Namespace::new(NS_BUDZERO_STORAGE).map_err(|e| EeRefusal {
            code: RefusalCode::InvalidCode,
            message: e.to_string(),
        })?;
        let mut storage_key = Vec::with_capacity(q.target.id.len() + q.input.len());
        storage_key.extend_from_slice(&q.target.id);
        storage_key.extend_from_slice(&q.input);
        host.read(&store_ns, &storage_key)
            .map(Option::unwrap_or_default)
            .map_err(|e| EeRefusal {
                code: RefusalCode::Denied,
                message: e.to_string(),
            })
    }
}

/// Coordinator executing UEL transactions across isolated EE workers.
pub struct ExecutionCoordinator {
    supervisor: WorkerSupervisor,
    /// When set, a block that routes work to an environment served by this
    /// tree's interpreter is refused instead of executed.
    require_real_engines: bool,
}

impl Default for ExecutionCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl ExecutionCoordinator {
    /// Creates a coordinator with the built-in stateful `BudZero` adapter registered.
    ///
    /// exposed for: block execution and EE worker setup.
    #[must_use]
    pub fn new() -> Self {
        let mut supervisor = WorkerSupervisor::new();
        supervisor.register(WorkerEndpoint::in_process(|| {
            Box::new(StatefulBudZeroEe::new())
        }));
        supervisor.register(WorkerEndpoint::in_process(|| Box::new(EvmEe::new())));
        supervisor.register(WorkerEndpoint::in_process(|| Box::new(WasmEe::new())));
        supervisor.register(WorkerEndpoint::in_process(|| Box::new(SvmEe::new())));
        supervisor.register(WorkerEndpoint::in_process(|| Box::new(MoveEe::new())));
        supervisor.register(WorkerEndpoint::in_process(|| Box::new(MoveSuiEe::new())));
        supervisor.register(WorkerEndpoint::in_process(|| Box::new(CairoEe::new())));
        supervisor.register(WorkerEndpoint::in_process(|| Box::new(NearWasmEe::new())));
        supervisor.register(WorkerEndpoint::in_process(|| Box::new(PolkaVmEe::new())));
        supervisor.register(WorkerEndpoint::in_process(|| Box::new(TvmEe::new())));
        supervisor.register(WorkerEndpoint::in_process(|| Box::new(UtxoEe::new())));
        supervisor.register(WorkerEndpoint::in_process(|| Box::new(PlutusEe::new())));
        supervisor.register(WorkerEndpoint::in_process(|| Box::new(Rv32Ee::new())));
        Self {
            supervisor,
            require_real_engines: false,
        }
    }

    /// Registers or overrides a worker endpoint (e.g. `budlum-ee-evm` Unix socket).
    ///
    /// exposed for: registering external `budlum-ee-*` worker sockets (..).
    pub fn register_worker(&mut self, endpoint: WorkerEndpoint) {
        self.supervisor.register(endpoint);
    }

    /// Immutable view of the worker supervisor (fault counts and halt alarms).
    ///
    /// exposed for: node telemetry and halt monitoring.
    #[must_use]
    pub const fn supervisor(&self) -> &WorkerSupervisor {
        &self.supervisor
    }

    /// Engine class answering `ee`, or `None` when no endpoint is registered.
    ///
    /// exposed for: node readiness reads and the opening ladder, which must
    /// publish which environments run on the engine and which on the stand-in.
    #[must_use]
    pub fn engine_class(&self, ee: EeId) -> Option<EngineClass> {
        self.supervisor.engine_class(ee)
    }

    /// Requires every environment a block touches to be served by its engine.
    ///
    /// Off by default so a devnet keeps the interpreters it was built with; a
    /// chain that publishes "real engine" in the feature matrix turns it on.
    ///
    /// exposed for: node configuration and the opening ladder, which set it from
    /// the profile the node runs rather than from a per-block request.
    pub const fn set_require_real_engines(&mut self, required: bool) {
        self.require_real_engines = required;
    }

    /// The first environment in `txs` that `require_real_engines` refuses.
    ///
    /// Exposed so the opening ladder and the rehearsal can ask the same question
    /// of a block before submitting it, instead of discovering it mid-block.
    #[must_use]
    pub fn first_refused_environment(&self, txs: &[UelTx]) -> Option<EeId> {
        if !self.require_real_engines {
            return None;
        }
        txs.iter()
            .map(|tx| tx.ee)
            .find(|ee| self.engine_class(*ee) != Some(EngineClass::Real))
    }

    /// Applies a verified contract or account migration transaction (EVM, WASM, SVM, Move).
    ///
    /// `chain_id` is the chain the node runs. A request never names it.
    ///
    /// exposed for: Migration Kit consensus block execution across all VMs.
    pub fn apply_migration(
        &mut self,
        state: &mut AccountState,
        migrator: &Address,
        tx: crate::execution::coordinator::migration::MigrationTx,
        fee_schedule: &crate::execution::coordinator::migration::MigrationFeeSchedule,
        chain_id: u64,
    ) -> Result<
        crate::execution::coordinator::migration::MigrationTxOutcome,
        crate::execution::coordinator::migration::ImportError,
    > {
        crate::execution::coordinator::migration::apply_migration_tx(
            state,
            migrator,
            tx,
            fee_schedule,
            chain_id,
        )
    }

    /// Applies a verified EVM contract migration transaction ( 2/3 door).
    ///
    /// `chain_id` is the chain the node runs. A request never names it.
    ///
    /// exposed for: EVM Migration Kit consensus block execution.
    pub fn apply_evm_migration(
        &mut self,
        state: &mut AccountState,
        migrator: &Address,
        tx: crate::execution::coordinator::migration::MigrationTx,
        fee_schedule: &crate::execution::coordinator::migration::MigrationFeeSchedule,
        chain_id: u64,
    ) -> Result<
        crate::execution::coordinator::migration::MigrationTxOutcome,
        crate::execution::coordinator::migration::ImportError,
    > {
        crate::execution::coordinator::migration::apply_migration_tx(
            state,
            migrator,
            tx,
            fee_schedule,
            chain_id,
        )
    }

    /// Admits and applies a foreign Compatibility Lane envelope against `state`.
    ///
    /// exposed for: foreign mempool lane and Compatibility Lane RPC gateways (..).
    pub fn process_foreign_envelope(
        &mut self,
        state: &mut AccountState,
        tx: &ForeignTx,
        now_timestamp_secs: u64,
    ) -> Result<VerifiedForeignOutcome, ForeignAdmissionError> {
        let exec_snapshot = state.execution_state.clone();
        let mut lane = state.execution_state.foreign_lane.clone();
        let outcome = lane.process_foreign_tx(tx, &exec_snapshot, state, now_timestamp_secs)?;
        state.execution_state.foreign_lane = lane;
        Ok(outcome)
    }

    /// Executes a block of native Budlum transactions through the deterministic
    /// cross-tx wave scheduler (`scheduler::execute_block_with_policy`) using
    /// the testnet Block-STM launch policy.
    ///
    /// exposed for: block execution and scheduler callers.
    #[must_use]
    pub fn execute_account_block(
        &self,
        state: &mut AccountState,
        txs: &[crate::core::transaction::Transaction],
        policy: crate::execution::coordinator::scheduler::ParallelSchedulerPolicy,
    ) -> crate::execution::coordinator::scheduler::BlockExecutionReport {
        crate::execution::coordinator::scheduler::execute_block_with_policy(state, txs, policy)
    }

    /// Executes a block of native Budlum transactions using scoped parallel
    /// wave execution with deterministic conflict fallback (`execute_block_checked`).
    ///
    /// exposed for: checked parallel block execution callers.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::BudlumError`] if any transaction validation fails
    /// (leaving `state` unchanged).
    pub fn execute_account_block_checked(
        &self,
        state: &mut AccountState,
        txs: &[crate::core::transaction::Transaction],
        block_producer: Option<&Address>,
        config: &crate::execution::coordinator::scheduler::ParallelExecutionConfig,
    ) -> crate::error::BudlumResult<crate::execution::coordinator::scheduler::ScheduleReport> {
        crate::execution::coordinator::scheduler::execute_block_checked(
            state,
            txs,
            block_producer,
            config,
        )
    }

    /// Executes `txs` sequentially inside `ctx`, retrying the whole block up to
    /// 3 times on non-deterministic worker death without ever committing partial state.
    pub fn execute_block(
        &mut self,
        state: &mut AccountState,
        ctx: BlockContext,
        proposer: Address,
        txs: &[UelTx],
    ) -> Result<Vec<UelReceipt>, CoordinatorError> {
        if let Some(ee) = self.first_refused_environment(txs) {
            return Err(CoordinatorError::ModelEngineRefused { ee });
        }
        let mut last_transport_err = String::new();
        for attempt in 1..=MAX_BLOCK_WORKER_RETRIES {
            let mut candidate = state.clone();
            match self.try_execute_block_once(&mut candidate, ctx, proposer, txs) {
                Ok(receipts) => {
                    *state = candidate;
                    return Ok(receipts);
                }
                Err(AttemptError::Deterministic(reason)) => {
                    return Err(CoordinatorError::InvalidBlock(reason));
                }
                Err(AttemptError::Transport(err)) => {
                    last_transport_err = err.to_string();
                    let _ = self.supervisor.restart_all();
                    if attempt == MAX_BLOCK_WORKER_RETRIES {
                        self.supervisor.raise_halt_alarm(last_transport_err.clone());
                    }
                }
            }
        }
        Err(CoordinatorError::WorkerHalt {
            attempts: MAX_BLOCK_WORKER_RETRIES,
            cause: last_transport_err,
        })
    }

    fn try_execute_block_once(
        &mut self,
        state: &mut AccountState,
        ctx: BlockContext,
        proposer: Address,
        txs: &[UelTx],
    ) -> Result<Vec<UelReceipt>, AttemptError> {
        let cache = BlockReadCache::new();
        let mut meter = BlockBguMeter::new();
        let base_fee = state
            .execution_state
            .base_fee_per_bgu_attos
            .max(MIN_UEL_BASE_FEE_ATTOS);
        let mut receipts = Vec::with_capacity(txs.len());

        for tx in txs {
            let schemes = state.scheme_registry.clone();
            tx.spend_sender_leaf(&schemes, &mut state.auth_policies, ctx.chain_id)
                .map_err(AttemptError::Deterministic)?;
            if tx.gas_limit_bgu == 0 {
                return Err(AttemptError::Deterministic(String::from(
                    "gas_limit_bgu must be positive",
                )));
            }
            meter
                .check_admissible(tx.ee, tx.gas_limit_bgu)
                .map_err(AttemptError::Deterministic)?;
            let _ = effective_priority_fee_attos(
                base_fee,
                tx.max_fee_per_bgu_attos,
                tx.max_priority_fee_per_bgu_attos,
            )
            .map_err(AttemptError::Deterministic)?;

            let max_fee_need = u128::from(tx.gas_limit_bgu)
                .checked_mul(tx.max_fee_per_bgu_attos)
                .ok_or_else(|| AttemptError::Deterministic(String::from("fee cap overflow")))?;
            let total_need = max_fee_need
                .checked_add(tx.value_attos)
                .ok_or_else(|| AttemptError::Deterministic(String::from("value + fee overflow")))?;
            if state.spendable_attos(&tx.sender) < total_need {
                return Err(AttemptError::Deterministic(String::from(
                    "insufficient spendable attoBUD for max_fee + value",
                )));
            }
            let acct_nonce = state.get_nonce(&tx.sender);
            if tx.nonce != acct_nonce {
                return Err(AttemptError::Deterministic(format!(
                    "UEL nonce mismatch: expected {acct_nonce}, got {}",
                    tx.nonce
                )));
            }
            if let Some(acct) = state.accounts.get_mut(&tx.sender) {
                acct.nonce = acct.nonce.saturating_add(1);
                state.dirty_accounts.insert(tx.sender);
            }

            if matches!(tx.action, UelAction::Deploy { .. })
                && !state.execution_state.is_deploy_enabled(tx.ee)
            {
                let freeze_gas = tx.gas_limit_bgu.min(2_100);
                meter
                    .record_used(tx.ee, freeze_gas)
                    .map_err(AttemptError::Deterministic)?;
                let fee = settle_uel_fee_attos(
                    state,
                    &tx.sender,
                    &proposer,
                    freeze_gas,
                    base_fee,
                    tx.max_fee_per_bgu_attos,
                    tx.max_priority_fee_per_bgu_attos,
                )
                .map_err(AttemptError::Deterministic)?;
                receipts.push(UelReceipt {
                    tx_hash: tx.tx_hash,
                    status: UelReceiptStatus::DeployFrozen,
                    gas_used_bgu: freeze_gas,
                    output: Vec::new(),
                    contract_address: None,
                    logs: Vec::new(),
                    fee,
                });
                continue;
            }

            let registration = CallerRegistration::new(state, tx.sender, tx.ee)
                .map_err(AttemptError::Deterministic)?;
            if !state
                .execution_state
                .foreign_lane
                .accounts
                .contains_key(&tx.sender)
            {
                state
                    .execution_state
                    .foreign_lane
                    .register_native_pq_account(tx.sender);
            }

            let caller_alias = state
                .execution_state
                .ensure_alias_registered(&tx.sender, tx.ee)
                .map_err(AttemptError::Deterministic)?;
            let caller_id = EeIdentity::new(tx.ee, caller_alias.clone())
                .map_err(|e| AttemptError::Deterministic(e.to_string()))?;

            let (kind, target_id, target_addr, input_bytes) = match &tx.action {
                UelAction::Deploy { code, salt } => {
                    let local_seed = hash_fields_bytes(&[
                        b"BDLM_CONTRACT_ACCOUNT_V1",
                        &tx.sender.0,
                        &tx.nonce.to_le_bytes(),
                        salt,
                    ]);
                    if tx.ee == EeId::EVM {
                        let mut evm_cand = [0u8; 20];
                        if let Some(tail) = local_seed.get(12..32) {
                            evm_cand.copy_from_slice(tail);
                        }
                        state
                            .execution_state
                            .check_evm_alias_collision(&evm_cand)
                            .map_err(AttemptError::Deterministic)?;
                        let c_addr = derive_contract_account(tx.ee, &evm_cand);
                        let id = EeIdentity::new(tx.ee, evm_cand.to_vec())
                            .map_err(|e| AttemptError::Deterministic(e.to_string()))?;
                        (EeCallKind::Deploy, id, Some(c_addr), code.clone())
                    } else {
                        let c_addr = derive_contract_account(tx.ee, &local_seed);
                        let id = EeIdentity::new(tx.ee, c_addr.0.to_vec())
                            .map_err(|e| AttemptError::Deterministic(e.to_string()))?;
                        (EeCallKind::Deploy, id, Some(c_addr), code.clone())
                    }
                }
                UelAction::Call { target, input } => {
                    if tx.ee == EeId::EVM && tx.value_attos > 0 && target.len() != 20 {
                        return Err(AttemptError::Deterministic(String::from(
                            EVM_VALUE_TARGET_NOT_20_BYTES,
                        )));
                    }
                    let c_addr =
                        resolve_identity_address_in_state(&state.execution_state, tx.ee, target);
                    let id = EeIdentity::new(tx.ee, target.clone())
                        .map_err(|e| AttemptError::Deterministic(e.to_string()))?;
                    (EeCallKind::Call, id, Some(c_addr), input.clone())
                }
            };

            let mut overlay = TxOverlay::new(state, tx.ee, tx.gas_limit_bgu);
            let unit = BudEnvUnit::for_ee(tx.ee)
                .ok_or_else(|| AttemptError::Deterministic(String::from("unsupported EE unit")))?;
            if registration.wrote_alias {
                claim_alias_deposit(&mut overlay, state, &tx.sender, tx.ee, &caller_alias)
                    .map_err(|e| AttemptError::Deterministic(e.to_string()))?;
            }
            if tx.value_attos > 0 {
                if let Some(dst) = target_addr {
                    if overlay
                        .transfer_attos(state, &tx.sender, &dst, tx.value_attos, unit)
                        .is_err()
                    {
                        overlay.rollback_root(state);
                        registration.rollback(state);
                        let fail_gas = tx.gas_limit_bgu.min(2_100);
                        meter
                            .record_used(tx.ee, fail_gas)
                            .map_err(AttemptError::Deterministic)?;
                        let fee = settle_uel_fee_attos(
                            state,
                            &tx.sender,
                            &proposer,
                            fail_gas,
                            base_fee,
                            tx.max_fee_per_bgu_attos,
                            tx.max_priority_fee_per_bgu_attos,
                        )
                        .map_err(AttemptError::Deterministic)?;
                        receipts.push(UelReceipt {
                            tx_hash: tx.tx_hash,
                            status: UelReceiptStatus::Revert,
                            gas_used_bgu: fail_gas,
                            output: Vec::new(),
                            contract_address: None,
                            logs: Vec::new(),
                            fee,
                        });
                        continue;
                    }
                }
            }

            let ee_call = EeCall {
                kind,
                caller: caller_id,
                target: target_id,
                value: BudAmount(tx.value_attos),
                input: input_bytes,
                gas_limit: tx.gas_limit_bgu,
                depth: 0,
                tx_hash: tx.tx_hash,
            };

            let exec_res = run_ee_call(
                &mut self.supervisor,
                state,
                &cache,
                &mut overlay,
                &ctx,
                (tx.ee, &ee_call, tx.sender),
            )?;

            match exec_res {
                Ok(outcome) => {
                    let gas_spent = outcome
                        .gas_used
                        .max(overlay.gas_used_bgu())
                        .min(tx.gas_limit_bgu);
                    let (status, logs, created) = match outcome.status {
                        OutcomeStatus::Success => {
                            // State growth is priced per namespace byte.
                            // A net deposit the sender cannot fund reverts the
                            // transaction (writes never commit); the vault
                            // settles refunds on deletion.
                            let deposit = overlay.storage_deposit_quote(&state.execution_state);
                            // The call itself may have moved the sender's
                            // balance (an SVM transfer debits the caller, not
                            // `value`). What is left must still pay the
                            // deposit and the gas fee: otherwise the fee
                            // could not be settled below, and the whole block
                            // would be refused after the work was done for
                            // free.
                            let owed = uel_fee_charge_attos(
                                gas_spent,
                                base_fee,
                                tx.max_fee_per_bgu_attos,
                                tx.max_priority_fee_per_bgu_attos,
                            )
                            // A sum past `u128` is more than anyone holds, so
                            // it reverts this transaction and not the block.
                            .map(|(base_total, tip_total)| {
                                base_total
                                    .saturating_add(tip_total)
                                    .saturating_add(deposit.net_charge_attos)
                            })
                            .map_err(AttemptError::Deterministic)?;
                            if state.spendable_attos(&tx.sender) < owed {
                                overlay.rollback_root(state);
                                registration.rollback(state);
                                (UelReceiptStatus::Revert, Vec::new(), None)
                            } else {
                                let logs = overlay
                                    .commit_root(&mut state.execution_state, &cache)
                                    .map_err(AttemptError::Deterministic)?;
                                deposit
                                    .settle(state, &tx.sender)
                                    .map_err(AttemptError::Deterministic)?;
                                let created = match tx.action {
                                    UelAction::Deploy { .. } => target_addr,
                                    UelAction::Call { .. } => None,
                                };
                                (UelReceiptStatus::Success, logs, created)
                            }
                        }
                        OutcomeStatus::Revert => {
                            overlay.rollback_root(state);
                            registration.rollback(state);
                            (UelReceiptStatus::Revert, Vec::new(), None)
                        }
                        OutcomeStatus::OutOfGas => {
                            overlay.rollback_root(state);
                            registration.rollback(state);
                            (UelReceiptStatus::OutOfGas, Vec::new(), None)
                        }
                        OutcomeStatus::InvalidCode => {
                            overlay.rollback_root(state);
                            registration.rollback(state);
                            (UelReceiptStatus::InvalidCode, Vec::new(), None)
                        }
                    };
                    meter
                        .record_used(tx.ee, gas_spent)
                        .map_err(AttemptError::Deterministic)?;
                    let fee = settle_uel_fee_attos(
                        state,
                        &tx.sender,
                        &proposer,
                        gas_spent,
                        base_fee,
                        tx.max_fee_per_bgu_attos,
                        tx.max_priority_fee_per_bgu_attos,
                    )
                    .map_err(AttemptError::Deterministic)?;
                    receipts.push(UelReceipt {
                        tx_hash: tx.tx_hash,
                        status,
                        gas_used_bgu: gas_spent,
                        output: outcome.output,
                        contract_address: created,
                        logs,
                        fee,
                    });
                }
                Err(fault) => {
                    overlay.rollback_root(state);
                    registration.rollback(state);
                    self.supervisor
                        .note_fault_and_restart(fault.ee)
                        .map_err(AttemptError::Transport)?;
                    meter
                        .record_used(tx.ee, tx.gas_limit_bgu)
                        .map_err(AttemptError::Deterministic)?;
                    let fee = settle_uel_fee_attos(
                        state,
                        &tx.sender,
                        &proposer,
                        tx.gas_limit_bgu,
                        base_fee,
                        tx.max_fee_per_bgu_attos,
                        tx.max_priority_fee_per_bgu_attos,
                    )
                    .map_err(AttemptError::Deterministic)?;
                    receipts.push(UelReceipt {
                        tx_hash: tx.tx_hash,
                        status: UelReceiptStatus::Fault {
                            ee: fault.ee.0,
                            panic_digest: fault.panic_digest,
                        },
                        gas_used_bgu: tx.gas_limit_bgu,
                        output: Vec::new(),
                        contract_address: None,
                        logs: Vec::new(),
                        fee,
                    });
                }
            }
        }

        state.execution_state.base_fee_per_bgu_attos =
            next_uel_base_fee_attos(base_fee, meter.total_used());
        Ok(receipts)
    }
}

enum AttemptError {
    Deterministic(String),
    Transport(WorkerError),
}

fn resolve_identity_address_in_state(
    exec_state: &crate::execution::coordinator::state::ExecutionState,
    ee: EeId,
    id: &[u8],
) -> Address {
    // The alias table first: an SVM or Move alias is 32 bytes long as well, and
    // read as an address it names an account nobody holds a key for.
    exec_state
        .resolve_alias_owner(ee, id)
        .unwrap_or_else(|| unregistered_identity_address(ee, id))
}

/// The account an id stands for while no account has registered it as an alias.
fn unregistered_identity_address(ee: EeId, id: &[u8]) -> Address {
    <[u8; 32]>::try_from(id).map_or_else(|_| derive_contract_account(ee, id), Address::from)
}

/// Pays `owner` what was sent to its alias before the alias was registered.
///
/// An alias is a function of the owner's address, so anyone can compute it and
/// pay it before its owner ever used that environment. Until then the money
/// sits on an account without a key. The overlay takes the payment back with
/// the registration it belongs to.
fn claim_alias_deposit(
    overlay: &mut TxOverlay,
    state: &mut AccountState,
    owner: &Address,
    ee: EeId,
    alias: &[u8],
) -> Result<(), HostError> {
    let waiting = unregistered_identity_address(ee, alias);
    let attos = state.spendable_attos(&waiting);
    if waiting == *owner || attos == 0 {
        return Ok(());
    }
    overlay.transfer_attos(state, &waiting, owner, attos, BudEnvUnit::EvmWei)
}

/// BGU per byte of key and value read by an environment that charges by the step.
const READ_BYTE_BGU: u64 = 1;

/// The EVM worker runs the code at the last 20 bytes of a longer target, and the
/// host credits a 32-byte id as an account of its own. With value, the contract
/// would see a `msg.value` that was paid to an address nobody holds.
const EVM_VALUE_TARGET_NOT_20_BYTES: &str =
    "EVM value-bearing call target must be a 20-byte address";

fn is_system_universal_gateway(ee: EeId, target_id: &[u8]) -> bool {
    match ee {
        EeId::EVM => {
            target_id == crate::execution::coordinator::universal_call::EVM_UNIVERSAL_PRECOMPILE
        }
        EeId::SVM => target_id == crate::execution::coordinator::svm_ee::svm_universal_program_id(),
        EeId::MOVE => {
            let mut fw = [0u8; 32];
            fw[31] = 1;
            target_id == fw
        }
        _ => false,
    }
}

impl HostBridge<'_> {
    /// The account this frame may pay from: that of the contract it runs.
    ///
    /// A transaction names its own target, so the target can be a person. An
    /// account that signs, or the alias of one, is never the contract being
    /// run, and no frame spends its money for having named it.
    fn frame_payer(&self) -> Option<Address> {
        let state = &self.state.execution_state;
        let EeIdentity { ee, id } = &self.frame_actor;
        if state.resolve_alias_owner(*ee, id).is_some() {
            return None;
        }
        let account = unregistered_identity_address(*ee, id);
        let lane = &state.foreign_lane;
        let signs =
            lane.native_pq_accounts.contains(&account) || lane.accounts.contains_key(&account);
        (!signs).then_some(account)
    }
}

struct HostBridge<'a> {
    supervisor: &'a mut WorkerSupervisor,
    state: &'a mut AccountState,
    cache: &'a BlockReadCache,
    overlay: &'a mut TxOverlay,
    ctx: &'a BlockContext,
    tx_hash: [u8; 32],
    root_actor: Address,
    frame_actor: EeIdentity,
    frame_caller: EeIdentity,
    transport_failure: Option<WorkerError>,
    /// The frame asked for a row it could not pay for.
    read_refused: Cell<bool>,
}

fn run_ee_call(
    supervisor: &mut WorkerSupervisor,
    state: &mut AccountState,
    cache: &BlockReadCache,
    overlay: &mut TxOverlay,
    ctx: &BlockContext,
    (ee, call, root_actor): (EeId, &EeCall, Address),
) -> Result<Result<EeOutcome, EeFault>, AttemptError> {
    let mut endpoint = supervisor
        .take_endpoint(ee)
        .map_err(AttemptError::Transport)?;
    let mut bridge = HostBridge {
        supervisor,
        state,
        cache,
        overlay,
        ctx,
        tx_hash: call.tx_hash,
        root_actor,
        frame_actor: EeIdentity {
            ee,
            id: call.target.id.clone(),
        },
        frame_caller: call.caller.clone(),
        transport_failure: None,
        read_refused: Cell::new(false),
    };
    let mut res = endpoint.execute(ctx, call, &mut bridge);
    let nested_transport = bridge.transport_failure.take();
    bridge.overlay.settle_reads();
    // An engine may take a refused read for a missing row and go on. What it
    // did after that rests on a state that is not there.
    if let (true, Ok(Ok(outcome))) = (bridge.read_refused.get(), &mut res) {
        *outcome = EeOutcome {
            status: OutcomeStatus::OutOfGas,
            output: Vec::new(),
            gas_used: call.gas_limit,
        };
    }
    supervisor.register(endpoint);
    if let Some(t_err) = nested_transport {
        return Err(AttemptError::Transport(t_err));
    }
    res.map_err(AttemptError::Transport)
}

impl HostRead for HostBridge<'_> {
    fn read(&self, ns: &Namespace, key: &[u8]) -> Result<Option<Vec<u8>>, HostError> {
        if ns.as_str() == ALIAS_NAMESPACE {
            if let Some(cand) = key.strip_prefix(b"evm:") {
                if let Ok(addr20) = <[u8; 20]>::try_from(cand) {
                    let hit = self
                        .state
                        .execution_state
                        .check_evm_alias_collision(&addr20)
                        .is_err();
                    return Ok(hit.then(|| vec![1u8]));
                }
            }
            return self
                .overlay
                .read(&self.state.execution_state, self.cache, ns.as_str(), key);
        }
        let caller_group =
            crate::execution::coordinator::state::RootGroup::for_ee(self.frame_actor.ee)
                .ok_or_else(|| HostError::Denied(String::from("unknown execution environment")))?;
        let target_group =
            crate::execution::coordinator::state::RootGroup::for_namespace(ns.as_str())
                .ok_or_else(|| {
                    HostError::Denied(format!("unknown UEL namespace `{}`", ns.as_str()))
                })?;
        let uol_allowed = ns.as_str() == crate::execution::coordinator::state::NS_UEL_ASSETS
            && self.frame_actor.ee == EeId::EVM
            && key.starts_with(b"uol:");
        if target_group != caller_group && !uol_allowed {
            return Err(HostError::Denied(format!(
                "EE {:?} cannot read foreign namespace `{}`",
                self.frame_actor.ee,
                ns.as_str()
            )));
        }
        let row = self
            .overlay
            .read(&self.state.execution_state, self.cache, ns.as_str(), key)?;
        // As with the bytes they write, these three do not price what they
        // load, and a program is decoded and checked again on every call.
        if let EeId::SVM | EeId::MOVE | EeId::BUDZERO = self.frame_actor.ee {
            let value_bytes = row.as_ref().map_or(0, Vec::len);
            let bytes = u64::try_from(key.len().saturating_add(value_bytes)).unwrap_or(u64::MAX);
            if self
                .overlay
                .owe_read(bytes.saturating_mul(READ_BYTE_BGU))
                .is_err()
            {
                self.read_refused.set(true);
                return Err(HostError::OutOfGas);
            }
        }
        Ok(row)
    }

    fn bud_balance(&self, who: &EeIdentity) -> Result<BudAmount, HostError> {
        let addr = resolve_identity_address_in_state(&self.state.execution_state, who.ee, &who.id);
        Ok(BudAmount(self.state.get_attos_balance(&addr)))
    }
}

impl HostApi for HostBridge<'_> {
    fn write(&mut self, ns: &Namespace, key: &[u8], value: Option<&[u8]>) -> Result<(), HostError> {
        let caller_group =
            crate::execution::coordinator::state::RootGroup::for_ee(self.frame_actor.ee)
                .ok_or_else(|| HostError::Denied(String::from("unknown execution environment")))?;
        let target_group =
            crate::execution::coordinator::state::RootGroup::for_namespace(ns.as_str())
                .ok_or_else(|| {
                    HostError::Denied(format!("unknown UEL namespace `{}`", ns.as_str()))
                })?;
        let uol_allowed = ns.as_str() == crate::execution::coordinator::state::NS_UEL_ASSETS
            && self.frame_actor.ee == EeId::EVM
            && key.starts_with(b"uol:");
        if target_group != caller_group && !uol_allowed {
            return Err(HostError::Denied(format!(
                "EE {:?} cannot write foreign namespace `{}`",
                self.frame_actor.ee,
                ns.as_str()
            )));
        }
        if self.overlay.is_static() {
            return Err(HostError::Denied(String::from(
                "state write forbidden in static call",
            )));
        }
        // The other environments price the bytes they store themselves. These
        // three charge by the step, so without this a row of any size cost the
        // same.
        if let (EeId::SVM | EeId::MOVE | EeId::BUDZERO, Some(value)) = (self.frame_actor.ee, value)
        {
            let bytes = u64::try_from(key.len().saturating_add(value.len())).unwrap_or(u64::MAX);
            self.overlay
                .charge_bgu(bytes.saturating_mul(evm_ee::STATE_GROWTH_GAS_PER_BYTE))
                .map_err(|_| HostError::OutOfGas)?;
        }
        self.overlay.write(ns.as_str(), key, value)
    }

    fn universal_call(&mut self, call: UniversalCall) -> Result<UniversalResult, HostError> {
        let (prefixed_static, clean_input) = unwrap_static_universal_input(&call.input);
        let is_static = call.is_static || prefixed_static;
        if is_static && call.value.0 > 0 {
            return Err(HostError::Denied(String::from(
                "non-zero value transfer forbidden in static universal call",
            )));
        }
        if call.to_ee == EeId::EVM && call.value.0 > 0 && call.target.id.len() != 20 {
            return Err(HostError::Denied(String::from(
                EVM_VALUE_TARGET_NOT_20_BYTES,
            )));
        }
        // `from` is the worker's claim, and a call without value never reaches
        // the debit check below. Bind it to an identity the host already knows
        // for this frame: an identity in the executing contract's environment,
        // the caller the host handed this frame, or an identity in the callee's
        // own environment. The last is how a worker translates its caller into
        // the callee's namespace before it calls across.
        if call.from.ee != self.frame_actor.ee
            && call.from != self.frame_caller
            && call.from.ee != call.to_ee
        {
            return Err(HostError::Denied(String::from(
                "universal call may only speak for the executing environment, the caller of this frame, or an identity in the callee environment",
            )));
        }
        let budget = call.gas_limit.min(self.overlay.remaining_bgu());
        let parent_depth = self.overlay.universal_depth();
        self.overlay.push_universal_frame_with_budget(
            self.state,
            call.to_ee,
            is_static,
            Some(budget),
        )?;
        if call.value.0 > 0 {
            let Some(unit) = BudEnvUnit::for_ee(call.to_ee) else {
                self.overlay.rollback_universal_frame(self.state);
                return Err(HostError::Invalid(String::from("unsupported target EE")));
            };
            let src = resolve_identity_address_in_state(
                &self.state.execution_state,
                call.from.ee,
                &call.from.id,
            );
            let frame_payer = self.frame_payer();
            let gateway_caller_ok =
                is_system_universal_gateway(self.frame_actor.ee, &self.frame_actor.id)
                    && src
                        == resolve_identity_address_in_state(
                            &self.state.execution_state,
                            self.frame_caller.ee,
                            &self.frame_caller.id,
                        );
            let root_ok = parent_depth == 0 && src == self.root_actor;
            if frame_payer != Some(src) && !root_ok && !gateway_caller_ok {
                self.overlay.rollback_universal_frame(self.state);
                return Err(HostError::Denied(String::from(
                    "universal call may only debit the executing contract or the root transaction sender",
                )));
            }
            if let Err(e) = self
                .state
                .execution_state
                .foreign_lane
                .authorize_holding_access(&self.root_actor, &src)
            {
                self.overlay.rollback_universal_frame(self.state);
                return Err(HostError::Denied(e.to_string()));
            }
            let dst = resolve_identity_address_in_state(
                &self.state.execution_state,
                call.target.ee,
                &call.target.id,
            );
            if let Err(e) = self
                .overlay
                .transfer_attos(self.state, &src, &dst, call.value.0, unit)
            {
                self.overlay.rollback_universal_frame(self.state);
                return Err(e);
            }
        }
        // Record a newly derived target-EE alias only when the frame is
        // non-static AND the child frame ultimately commits; a static call or a
        // reverted/faulted child call must never leak new alias rows into the
        // consensus state root. The overlay undoes the row with the frame, and
        // with every scope around it.
        let child_caller = if call.from.ee != call.to_ee {
            if let Some(owner) = self
                .state
                .execution_state
                .resolve_alias_owner(call.from.ee, &call.from.id)
            {
                let alias_key = alias::alias_storage_key(&owner, call.to_ee);
                let already_present = self
                    .state
                    .execution_state
                    .read(alias::ALIAS_NAMESPACE, &alias_key)
                    .ok()
                    .flatten()
                    .is_some();
                let derived = if is_static || already_present {
                    alias::derive_alias_bytes(&owner, call.to_ee)
                } else {
                    match self
                        .state
                        .execution_state
                        .ensure_alias_registered(&owner, call.to_ee)
                    {
                        Ok(bytes) => {
                            self.overlay.record_alias(alias_key);
                            claim_alias_deposit(
                                self.overlay,
                                self.state,
                                &owner,
                                call.to_ee,
                                &bytes,
                            )
                            .map(|()| bytes)
                            .map_err(|e| e.to_string())
                        }
                        Err(err) => Err(err),
                    }
                };
                match derived {
                    Ok(alias_bytes) => match EeIdentity::new(call.to_ee, alias_bytes) {
                        Ok(mapped) => mapped,
                        Err(_) => call.from,
                    },
                    Err(_) => call.from,
                }
            } else {
                call.from
            }
        } else {
            call.from
        };
        let child_depth = u32::try_from(self.overlay.universal_depth()).unwrap_or(u32::MAX);
        let child_call = EeCall {
            kind: EeCallKind::Call,
            caller: child_caller,
            target: call.target,
            value: call.value,
            input: clean_input.to_vec(),
            gas_limit: budget,
            depth: child_depth,
            tx_hash: self.tx_hash,
        };
        let gas_before = self.overlay.gas_used_bgu();
        match run_ee_call(
            self.supervisor,
            self.state,
            self.cache,
            self.overlay,
            self.ctx,
            (call.to_ee, &child_call, self.root_actor),
        ) {
            Ok(Ok(outcome)) => {
                let already_charged = self.overlay.gas_used_bgu().saturating_sub(gas_before);
                let extra = outcome.gas_used.saturating_sub(already_charged);
                let charge_ok = self.overlay.charge_bgu(extra).is_ok();
                if !charge_ok {
                    let rem = budget.saturating_sub(already_charged);
                    let _ = self.overlay.charge_bgu(rem);
                }
                let total_child = self.overlay.gas_used_bgu().saturating_sub(gas_before);
                let within_budget = outcome.gas_used <= budget && charge_ok;
                if outcome.status == OutcomeStatus::Success && within_budget {
                    self.overlay.commit_universal_frame(self.cache);
                    Ok(UniversalResult {
                        success: true,
                        output: outcome.output,
                        gas_used: total_child,
                    })
                } else {
                    self.overlay.rollback_universal_frame(self.state);
                    let out = if within_budget {
                        outcome.output
                    } else {
                        Vec::new()
                    };
                    Ok(UniversalResult {
                        success: false,
                        output: out,
                        gas_used: total_child,
                    })
                }
            }
            Ok(Err(fault)) => {
                self.overlay.rollback_universal_frame(self.state);
                let _ = self.overlay.charge_bgu(budget);
                if let Err(w_err) = self.supervisor.note_fault_and_restart(fault.ee) {
                    self.transport_failure = Some(w_err);
                    return Err(HostError::Denied(String::from("worker transport lost")));
                }
                Ok(UniversalResult {
                    success: false,
                    output: Vec::new(),
                    gas_used: budget,
                })
            }
            Err(AttemptError::Transport(w_err)) => {
                self.overlay.rollback_universal_frame(self.state);
                self.transport_failure = Some(w_err);
                Err(HostError::Denied(String::from("worker transport lost")))
            }
            Err(AttemptError::Deterministic(reason)) => {
                self.overlay.rollback_universal_frame(self.state);
                Err(HostError::Denied(reason))
            }
        }
    }

    fn emit_log(&mut self, log: EeLog) -> Result<(), HostError> {
        // A log is recorded as fact. The emitter is the worker's claim, and the
        // host knows which environment this frame belongs to.
        if log.emitter.ee != self.frame_actor.ee {
            return Err(HostError::Denied(format!(
                "EE {:?} may not emit a log attributed to environment {:?}",
                self.frame_actor.ee, log.emitter.ee
            )));
        }
        self.overlay.emit_log(log)
    }

    fn charge(&mut self, bgu: u64) -> Result<(), OutOfGas> {
        self.overlay.charge_bgu(bgu)
    }

    fn bud_transfer(
        &mut self,
        from: &EeIdentity,
        to: &EeIdentity,
        attos: u128,
    ) -> Result<(), HostError> {
        let unit = BudEnvUnit::for_ee(self.overlay.current_ee())
            .ok_or_else(|| HostError::Invalid(String::from("unsupported EE unit")))?;
        let src = resolve_identity_address_in_state(&self.state.execution_state, from.ee, &from.id);
        let dst = resolve_identity_address_in_state(&self.state.execution_state, to.ee, &to.id);
        let frame_payer = self.frame_payer();
        let frame_caller = resolve_identity_address_in_state(
            &self.state.execution_state,
            self.frame_caller.ee,
            &self.frame_caller.id,
        );
        let root_caller_ok =
            self.overlay.universal_depth() == 0 && (src == frame_caller || src == self.root_actor);
        if frame_payer != Some(src) && !root_caller_ok {
            return Err(HostError::Denied(String::from(
                "bud transfer may only debit the executing contract or root caller",
            )));
        }
        self.state
            .execution_state
            .foreign_lane
            .authorize_holding_access(&self.root_actor, &src)
            .map_err(|e| HostError::Denied(e.to_string()))?;
        self.overlay
            .transfer_attos(self.state, &src, &dst, attos, unit)
    }

    fn checkpoint_begin(&mut self) -> Result<u64, HostError> {
        self.overlay.begin_checkpoint(self.state)
    }

    fn checkpoint_commit(&mut self, id: u64) -> Result<(), HostError> {
        self.overlay.commit_checkpoint(id)
    }

    fn checkpoint_rollback(&mut self, id: u64) -> Result<(), HostError> {
        self.overlay.rollback_checkpoint(self.state, id)
    }
}

#[cfg(test)]
mod conformance_tests;
#[cfg(test)]
mod coordinator_tests;
#[cfg(test)]
mod evm_wasm_universal_call_tests;
#[cfg(test)]
mod review_2_attack_tests;
#[cfg(test)]
mod svm_move_tests;
#[cfg(test)]
mod worker_identity_tests;

#[cfg(test)]
mod engine_class_tests;
