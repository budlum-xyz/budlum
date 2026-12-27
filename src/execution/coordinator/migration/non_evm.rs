//! Non-EVM verified state migrations (WASM ICS-23, SVM account proof, Move resource proof).
//!
//! Each door verifies finalized source-state inclusion and source-chain deployer/authority
//! cryptography, enforces unoccupied target + alias disjointness, leaves native gas balances
//! at zero, charges [`MigrationFeeSchedule`] before mutating state, and
//! installs state directly into the target execution namespace (`ee/wasm/*`, `ee/svm/account`,
//! `ee/move/state`).
//!
//! Convenience: exposed for CLI, RPC, SDK, and multi-VM runtime callers.

use std::collections::BTreeSet;

use budlum_uel_abi::EeId;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sha3::Sha3_256;

use crate::core::account::{AccountState, BudEnvUnit};
use crate::core::address::Address;
use crate::core::hash::hash_fields_bytes;
use crate::execution::coordinator::alias::derive_contract_account;
use crate::execution::coordinator::foreign::{
    verify_aptos_migration_sig, verify_cosmos_secp256k1_migration_sig,
    verify_solana_ed25519_migration_sig,
};
use crate::execution::coordinator::move_ee::{
    state_key_module, state_key_resource, FORBIDDEN_MOVE_MODULES, MAX_MOVE_BUNDLE_BYTES,
    MOVE_BINARY_MAGIC,
};
use crate::execution::coordinator::state::{
    ExecutionState, NS_MOVE_STATE, NS_SVM_ACCOUNT, NS_WASM_CODE, NS_WASM_CONTRACT, NS_WASM_STORE,
};
use crate::execution::coordinator::svm_ee::{
    SvmAccountData, ELF_MAGIC, FORBIDDEN_SVM_STAKE_PROGRAM_ID, FORBIDDEN_SVM_VOTE_PROGRAM_ID,
    MAX_SBPF_PROGRAM_BYTES, SVM_BPF_LOADER_ID,
};
use crate::execution::coordinator::wasm_ee::{validate_cosmwasm_bytecode, wasm_store_key};
use crate::object_layer::family::encoding::bech32_decode;
use crate::tokenomics::reward_pool::reward_pool_account;

use super::fee::{quote_migration_fee, MigrationFeeQuote, MigrationFeeSchedule, MigrationUsage};
use super::{ImportError, MAX_CHUNK_SLOTS};

/// Maximum Merkle / ICS-23 proof depth accepted by non-EVM migration doors.
const MAX_PROOF_DEPTH: usize = 64;

/// One inner hash folding step in an ICS-23 existence proof (`8.12.3` WASM row).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ics23InnerOp {
    pub prefix: Vec<u8>,
    pub suffix: Vec<u8>,
}

/// ICS-23 IAVL/Merkle existence proof committing `(key, value)` to an app hash root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ics23ExistenceProof {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
    pub leaf_prefix: Vec<u8>,
    pub path: Vec<Ics23InnerOp>,
}

/// Verified `CosmWasm` contract + storage migration request (`8.12.3` WASM row).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmMigrationRequest {
    /// Target Budlum chain ID (`45261` on testnet).
    /// Budlum chain ID the source creator signed for. It must equal the chain
    /// the node runs; the node supplies that, never the request.
    pub budlum_chain_id: u64,
    /// Registered source Cosmos domain ID.
    pub source_domain_id: u32,
    /// Finalized source Cosmos height whose `state_root` is proved.
    pub source_block: u64,
    /// Finalized source `app_hash` / IAVL state root.
    pub state_root: [u8; 32],
    /// `CosmWasm` bech32 contract address to install identically on Budlum.
    pub contract_address: String,
    /// Bech32 address of the contract's creator/admin signer on the source chain.
    pub creator: String,
    /// Compressed 33-byte secp256k1 public key deriving `creator`.
    pub creator_pubkey33: Vec<u8>,
    /// 64-byte low-`s` secp256k1 signature over `wasm_migration_digest`.
    pub creator_signature64: Vec<u8>,
    /// Contract label recorded in `WasmContractMeta`.
    pub label: String,
    /// Deterministic `CosmWasm` bytecode (validated identically to `WasmEe::validate_deploy`).
    pub wasm_code: Vec<u8>,
    /// ICS-23 proof binding `(contract_address, creator, code_hash)` to `state_root`.
    pub contract_info_proof: Ics23ExistenceProof,
    /// ICS-23 proofs for every key-value entry migrated into `ee/wasm/store`.
    pub storage_entries: Vec<Ics23ExistenceProof>,
}

/// Verified Solana account migration request (`8.12.3` SVM row).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SvmMigrationRequest {
    pub budlum_chain_id: u64,
    pub source_domain_id: u32,
    pub source_slot: u64,
    pub accounts_root: [u8; 32],
    pub pubkey: [u8; 32],
    pub owner: [u8; 32],
    pub executable: bool,
    pub rent_epoch: u64,
    pub data: Vec<u8>,
    /// Lamports held in the proven source snapshot (committed in proof only; installed as `0`).
    pub proven_lamports: u64,
    pub proof_index: usize,
    pub proof_siblings: Vec<[u8; 32]>,
    /// Account or owner upgrade authority signing the migration.
    pub authority_pubkey: [u8; 32],
    pub authority_signature64: Vec<u8>,
}

/// Key selector inside a verified Aptos Move state migration (`8.12.3` Move row).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum MoveMigrationEntryKind {
    Module(String),
    Resource(String),
}

/// One proven Move module or resource entry inside [`MoveMigrationRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveStateProofEntry {
    pub kind: MoveMigrationEntryKind,
    pub bytes: Vec<u8>,
    pub index: usize,
    pub siblings: Vec<[u8; 32]>,
}

/// Verified Aptos Move account/module/resource migration request (`8.12.3` Move row).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveMigrationRequest {
    pub budlum_chain_id: u64,
    pub source_domain_id: u32,
    pub source_version: u64,
    pub state_root: [u8; 32],
    pub account: [u8; 32],
    pub signer_pubkey: [u8; 32],
    pub signature64: Vec<u8>,
    pub entries: Vec<MoveStateProofEntry>,
}

fn push_uvarint(out: &mut Vec<u8>, mut v: usize) {
    loop {
        let low = u8::try_from(v & 0x7f).unwrap_or(0);
        v >>= 7;
        if v == 0 {
            out.push(low);
            break;
        }
        out.push(low | 0x80);
    }
}

/// Computes the ICS-23 SHA-256 leaf hash for `(leaf_prefix, key, value)`.
#[must_use]
pub(crate) fn compute_ics23_leaf_hash(leaf_prefix: &[u8], key: &[u8], value: &[u8]) -> [u8; 32] {
    let val_hash: [u8; 32] = Sha256::digest(value).into();
    let mut preimage = Vec::with_capacity(leaf_prefix.len() + key.len() + 48);
    preimage.extend_from_slice(leaf_prefix);
    push_uvarint(&mut preimage, key.len());
    preimage.extend_from_slice(key);
    push_uvarint(&mut preimage, val_hash.len());
    preimage.extend_from_slice(&val_hash);
    Sha256::digest(&preimage).into()
}

/// Maximum ICS-23 inner prefix or suffix length in bytes.
pub(crate) const MAX_ICS23_PREFIX_BYTES: usize = 128;
/// Maximum ICS-23 proven key length in bytes.
pub(crate) const MAX_ICS23_KEY_BYTES: usize = 512;
/// Maximum ICS-23 proven value length in bytes.
pub(crate) const MAX_ICS23_VALUE_BYTES: usize = 64 * 1024;
/// Maximum Move resource value size in bytes for migration (`8.12.3`).
pub(crate) const MAX_MOVE_RESOURCE_BYTES: usize = 64 * 1024;
/// Maximum Move module name or resource type tag length in bytes.
pub(crate) const MAX_MOVE_IDENT_BYTES: usize = 256;
/// `CosmWasm` `x/wasm` store prefix for contract metadata (`ContractKeyPrefix`).
pub(crate) const WASM_CONTRACT_INFO_PREFIX: u8 = 0x02;
/// `CosmWasm` `x/wasm` store prefix for contract storage (`ContractStorePrefix`).
pub(crate) const WASM_CONTRACT_STORE_PREFIX: u8 = 0x03;

/// Canonical ICS-23 key for `CosmWasm` contract metadata under `x/wasm`.
#[must_use]
pub(crate) fn wasm_contract_info_proof_key(contract_address: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + contract_address.len());
    out.push(WASM_CONTRACT_INFO_PREFIX);
    out.extend_from_slice(contract_address.as_bytes());
    out
}

/// Canonical ICS-23 key for one contract-scoped `CosmWasm` storage entry under `x/wasm`.
#[must_use]
pub(crate) fn wasm_storage_proof_key(contract_address: &str, local_key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + contract_address.len() + local_key.len());
    out.push(WASM_CONTRACT_STORE_PREFIX);
    out.extend_from_slice(contract_address.as_bytes());
    out.push(b':');
    out.extend_from_slice(local_key);
    out
}

/// Canonical SHA-256 commitment over every `CosmWasm` storage entry in a migration request.
#[must_use]
pub(crate) fn wasm_storage_entries_hash(entries: &[Ics23ExistenceProof]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"BDLM_WASM_MIGRATION_STORAGE_V1");
    h.update((entries.len() as u64).to_le_bytes());
    for entry in entries {
        h.update((entry.key.len() as u64).to_le_bytes());
        h.update(&entry.key);
        let val_hash: [u8; 32] = Sha256::digest(&entry.value).into();
        h.update((entry.value.len() as u64).to_le_bytes());
        h.update(val_hash);
    }
    h.finalize().into()
}

/// Canonical SHA3-256 commitment over every Move module/resource entry in a migration request.
#[must_use]
pub(crate) fn move_entries_hash(entries: &[MoveStateProofEntry]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"BDLM_MOVE_MIGRATION_ENTRIES_V1");
    h.update((entries.len() as u64).to_le_bytes());
    for entry in entries {
        let (kind_tag, ident): (u8, &str) = match &entry.kind {
            MoveMigrationEntryKind::Module(name) => (0u8, name.as_str()),
            MoveMigrationEntryKind::Resource(tag) => (1u8, tag.as_str()),
        };
        h.update([kind_tag]);
        h.update((ident.len() as u64).to_le_bytes());
        h.update(ident.as_bytes());
        let val_hash: [u8; 32] = Sha3_256::digest(&entry.bytes).into();
        h.update((entry.bytes.len() as u64).to_le_bytes());
        h.update(val_hash);
    }
    h.finalize().into()
}

/// Whether `prefix` is what a Cosmos tree hashes before the key length of a
/// leaf: `0x00` in a `Tendermint` tree; in an IAVL tree the varints of height
/// 0, size 1 and the version, and nothing after them.
///
/// The bytes of a leaf name no field borders. With free bytes here, whoever may
/// write one key of the chain ends it with the length and name of a key that is
/// not theirs, hands the front of it over as the prefix, and has the value they
/// wrote proven under the other name.
fn is_ics23_leaf_prefix(prefix: &[u8]) -> bool {
    /// The bytes of the longest 64-bit varint.
    const MAX_VARINT_BYTES: usize = 10;
    match prefix {
        [0x00] => true,
        [0x00, 0x02, version @ ..] => {
            version.len() <= MAX_VARINT_BYTES
                && version.split_last().is_some_and(|(last, rest)| {
                    *last < 0x80
                        && (*last != 0 || rest.is_empty())
                        && rest.iter().all(|byte| *byte >= 0x80)
                })
        }
        _ => false,
    }
}

/// Verifies an [`Ics23ExistenceProof`] against `expected_root` and returns the node count.
///
/// Enforces IAVL/ICS-23 leaf vs. inner domain separation (a leaf opens with
/// `0x00` and exactly as its tree writes it, a non-empty `inner.prefix` with
/// anything else) and strict length bounds on every proof field to prevent
/// inner-node-as-leaf forgery, a proof of a key hidden in another key, and
/// memory-exhaustion attacks.
///
/// # Errors
///
/// Returns [`ImportError`] when any bound or domain tag is invalid or the reconstructed root mismatches.
pub fn verify_ics23_existence(
    proof: &Ics23ExistenceProof,
    expected_root: &[u8; 32],
) -> Result<u64, ImportError> {
    if proof.path.len() > MAX_PROOF_DEPTH {
        return Err(ImportError::StateError(String::from(
            "ICS-23 proof depth exceeds bound",
        )));
    }
    if !is_ics23_leaf_prefix(&proof.leaf_prefix) {
        return Err(ImportError::StateError(String::from(
            "ICS-23 leaf_prefix is not the opening of a leaf",
        )));
    }
    if proof.key.len() > MAX_ICS23_KEY_BYTES || proof.value.len() > MAX_ICS23_VALUE_BYTES {
        return Err(ImportError::StateError(String::from(
            "ICS-23 proof key or value exceeds bound",
        )));
    }
    let mut current = compute_ics23_leaf_hash(&proof.leaf_prefix, &proof.key, &proof.value);
    for inner in &proof.path {
        if inner.prefix.is_empty()
            || inner.prefix[0] == 0x00
            || inner.prefix.len() > MAX_ICS23_PREFIX_BYTES
            || inner.suffix.len() > MAX_ICS23_PREFIX_BYTES
        {
            return Err(ImportError::StateError(String::from(
                "ICS-23 inner op prefix/suffix invalid or exceeds bound",
            )));
        }
        let mut buf = Vec::with_capacity(inner.prefix.len() + 32 + inner.suffix.len());
        buf.extend_from_slice(&inner.prefix);
        buf.extend_from_slice(&current);
        buf.extend_from_slice(&inner.suffix);
        current = Sha256::digest(&buf).into();
    }
    if current != *expected_root {
        return Err(ImportError::StorageRootMismatch {
            expected: *expected_root,
            computed: current,
        });
    }
    let nodes = 1u64.saturating_add(
        u64::try_from(proof.path.len())
            .map_err(|_| ImportError::StateError(String::from("ICS-23 node count overflow")))?,
    );
    Ok(nodes)
}

/// Computes the domain-separated signing digest for a `8.12.3` WASM migration.
///
/// Commits to `label` and `storage_entries_hash` so a mempool front-runner
/// cannot strip or alter migrated storage entries while reusing the creator's
/// signature.
#[must_use]
pub(crate) fn wasm_migration_digest(
    source: (u64, u32, u64),
    contract_address: &str,
    code_hash: &[u8; 32],
    state_root: &[u8; 32],
    label: &str,
    storage_entries_hash: &[u8; 32],
) -> [u8; 32] {
    let (budlum_chain_id, source_domain_id, source_block) = source;
    hash_fields_bytes(&[
        b"BDLM_WASM_MIGRATION_V2",
        &budlum_chain_id.to_le_bytes(),
        &source_domain_id.to_le_bytes(),
        &source_block.to_le_bytes(),
        contract_address.as_bytes(),
        code_hash,
        state_root,
        label.as_bytes(),
        storage_entries_hash,
    ])
}

/// Computes the domain-separated signing digest for a `8.12.3` SVM migration.
#[must_use]
pub(crate) fn svm_migration_digest(
    budlum_chain_id: u64,
    source_domain_id: u32,
    source_slot: u64,
    pubkey: &[u8; 32],
    accounts_root: &[u8; 32],
) -> [u8; 32] {
    hash_fields_bytes(&[
        b"BDLM_SVM_MIGRATION_V1",
        &budlum_chain_id.to_le_bytes(),
        &source_domain_id.to_le_bytes(),
        &source_slot.to_le_bytes(),
        pubkey,
        accounts_root,
    ])
}

/// Computes the SVM account state leaf hash verified under `accounts_root`.
#[must_use]
pub(crate) fn svm_account_leaf(
    slot: u64,
    pubkey: &[u8; 32],
    lamports: u64,
    owner: &[u8; 32],
    executable: bool,
    rent_epoch: u64,
    data: &[u8],
) -> [u8; 32] {
    let data_hash: [u8; 32] = Sha256::digest(data).into();
    let mut preimage = Vec::with_capacity(128);
    preimage.extend_from_slice(b"BDLM_SVM_ACCOUNT_LEAF_V1");
    preimage.extend_from_slice(&slot.to_le_bytes());
    preimage.extend_from_slice(pubkey);
    preimage.extend_from_slice(&lamports.to_le_bytes());
    preimage.extend_from_slice(owner);
    preimage.push(u8::from(executable));
    preimage.extend_from_slice(&rent_epoch.to_le_bytes());
    preimage.extend_from_slice(&data_hash);
    Sha256::digest(&preimage).into()
}

/// Folds a binary SHA-256 Merkle proof from `leaf` at `index`.
#[must_use]
pub(crate) fn fold_sha256_merkle(leaf: [u8; 32], index: usize, siblings: &[[u8; 32]]) -> [u8; 32] {
    let mut cur = leaf;
    let mut idx = index;
    for sib in siblings {
        let mut h = Sha256::new();
        h.update(b"BDLM_SVM_ACCOUNT_NODE_V1");
        if idx & 1 == 0 {
            h.update(cur);
            h.update(sib);
        } else {
            h.update(sib);
            h.update(cur);
        }
        cur = h.finalize().into();
        idx >>= 1;
    }
    cur
}

/// Computes the domain-separated signing digest for a `8.12.3` Move migration.
///
/// Commits to `entries_hash` so a mempool front-runner cannot strip or alter
/// migrated Move modules/resources while reusing the account owner's signature.
#[must_use]
pub(crate) fn move_migration_digest(
    budlum_chain_id: u64,
    source_domain_id: u32,
    source_version: u64,
    account: &[u8; 32],
    state_root: &[u8; 32],
    entries_hash: &[u8; 32],
) -> [u8; 32] {
    hash_fields_bytes(&[
        b"BDLM_MOVE_MIGRATION_V2",
        &budlum_chain_id.to_le_bytes(),
        &source_domain_id.to_le_bytes(),
        &source_version.to_le_bytes(),
        account,
        state_root,
        entries_hash,
    ])
}

/// Computes the Move state entry leaf hash verified under `state_root`.
#[must_use]
pub(crate) fn move_state_leaf(state_key: &[u8], value: &[u8]) -> [u8; 32] {
    let val_hash: [u8; 32] = Sha3_256::digest(value).into();
    let mut preimage = Vec::with_capacity(32 + state_key.len() + 32);
    preimage.extend_from_slice(b"BDLM_MOVE_STATE_LEAF_V1");
    preimage.extend_from_slice(state_key);
    preimage.extend_from_slice(&val_hash);
    Sha3_256::digest(&preimage).into()
}

/// Folds a binary SHA3-256 Merkle proof from `leaf` at `index`.
#[must_use]
pub(crate) fn fold_sha3_merkle(leaf: [u8; 32], index: usize, siblings: &[[u8; 32]]) -> [u8; 32] {
    let mut cur = leaf;
    let mut idx = index;
    for sib in siblings {
        let mut h = Sha3_256::new();
        h.update(b"BDLM_MOVE_STATE_NODE_V1");
        if idx & 1 == 0 {
            h.update(cur);
            h.update(sib);
        } else {
            h.update(sib);
            h.update(cur);
        }
        cur = h.finalize().into();
        idx >>= 1;
    }
    cur
}

/// The source root must be anchored by an active canonical recognized chain
/// domain whose registered chain id matches the chain's canonical id.
///
/// A request carries its own root, and permissionless domains outside the
/// canonical recognized chain set can anchor registrant-chosen roots. Resolving
/// both canonical membership and `DomainStatus::Active` ensures neither a
/// permissionless registrant nor a frozen/retired domain can vouch for a root.
fn require_attested_root(
    state: &AccountState,
    domain: u32,
    root: &[u8; 32],
) -> Result<(), ImportError> {
    let chain = crate::settlement::domains::anchor_recognized_chain(domain)
        .ok_or(ImportError::SourceNotAttested { domain })?;
    let active_canonical = state
        .settlement
        .domains
        .get(domain)
        .is_some_and(|registered| {
            registered.is_active() && registered.domain_chain_id == chain.canonical_chain_id()
        });
    match state.external_roots.get(&domain) {
        Some(anchored) if active_canonical && anchored == root => Ok(()),
        _ => Err(ImportError::SourceNotAttested { domain }),
    }
}

fn check_target_unoccupied(
    account_state: &AccountState,
    exec_state: &ExecutionState,
    ee: EeId,
    target_key: &[u8],
    ns: &str,
) -> Result<(), ImportError> {
    if exec_state.has_registered_alias_collision(ee, target_key) {
        return Err(ImportError::AddressOccupied);
    }
    if exec_state
        .read(ns, target_key)
        .map_err(ImportError::StateError)?
        .is_some()
    {
        return Err(ImportError::AddressOccupied);
    }
    let bud_addr = derive_contract_account(ee, target_key);
    if super::is_native_contract_account_occupied(account_state, &bud_addr) {
        return Err(ImportError::AddressOccupied);
    }
    Ok(())
}

fn charge_migration_fee(
    state: &mut AccountState,
    migrator: &Address,
    fee: &MigrationFeeQuote,
) -> Result<(), ImportError> {
    if fee.total_attos > 0 {
        let pool = reward_pool_account();
        state
            .transfer_attos_in_unit(migrator, &pool, fee.total_attos, BudEnvUnit::EvmWei)
            .map_err(ImportError::InsufficientMigratorBalance)?;
    }
    Ok(())
}

/// How many 64-byte slots, the unit of the fee schedule, a WASM storage row fills.
///
/// A row holds up to 64 KiB, so counting rows alone would sell it at the price
/// of one EVM slot.
fn wasm_entry_slots(key: &[u8], value: &[u8]) -> u64 {
    (key.len().saturating_add(value.len()) as u64)
        .div_ceil(64)
        .max(1)
}

pub(crate) fn apply_wasm_migration(
    state: &mut AccountState,
    migrator: &Address,
    req: WasmMigrationRequest,
    fee_schedule: &MigrationFeeSchedule,
    chain_id: u64,
) -> Result<([u8; 32], Vec<u8>, usize, MigrationFeeQuote), ImportError> {
    if req.budlum_chain_id != chain_id {
        return Err(ImportError::ChainMismatch {
            signed: req.budlum_chain_id,
            expected: chain_id,
        });
    }
    require_attested_root(state, req.source_domain_id, &req.state_root)?;
    if req.storage_entries.len() > MAX_CHUNK_SLOTS {
        return Err(ImportError::ChunkTooLarge {
            slots: req.storage_entries.len(),
            max: MAX_CHUNK_SLOTS,
        });
    }
    let (_, contract_raw) = bech32_decode(&req.contract_address)
        .map_err(|e| ImportError::StateError(format!("invalid CosmWasm contract address: {e}")))?;
    if contract_raw.is_empty() {
        return Err(ImportError::ContractMismatch);
    }
    let (_, creator_raw) = bech32_decode(&req.creator)
        .map_err(|e| ImportError::StateError(format!("invalid CosmWasm creator address: {e}")))?;
    let creator_addr20: [u8; 20] = creator_raw
        .as_slice()
        .try_into()
        .map_err(|_| ImportError::StateError(String::from("Cosmos creator address != 20 bytes")))?;

    validate_cosmwasm_bytecode(&req.wasm_code).map_err(ImportError::StateError)?;
    let code_hash: [u8; 32] = Sha256::digest(&req.wasm_code).into();
    let storage_hash = wasm_storage_entries_hash(&req.storage_entries);
    let digest = wasm_migration_digest(
        (req.budlum_chain_id, req.source_domain_id, req.source_block),
        &req.contract_address,
        &code_hash,
        &req.state_root,
        &req.label,
        &storage_hash,
    );
    verify_cosmos_secp256k1_migration_sig(
        &digest,
        &req.creator_pubkey33,
        &req.creator_signature64,
        &creator_addr20,
    )
    .map_err(ImportError::StateError)?;

    let expected_info_key = wasm_contract_info_proof_key(&req.contract_address);
    if req.contract_info_proof.key != expected_info_key {
        return Err(ImportError::ContractMismatch);
    }
    let mut total_nodes = verify_ics23_existence(&req.contract_info_proof, &req.state_root)?;
    let proven_info: serde_json::Value = serde_json::from_slice(&req.contract_info_proof.value)
        .map_err(|e| ImportError::StateError(format!("invalid CosmWasm contract info: {e}")))?;
    if proven_info.get("code_hash").and_then(|v| v.as_str())
        != Some(hex::encode(code_hash).as_str())
        || proven_info.get("creator").and_then(|v| v.as_str()) != Some(req.creator.as_str())
    {
        return Err(ImportError::CodeHashMismatch);
    }

    let storage_prefix = wasm_storage_proof_key(&req.contract_address, b"");
    let mut seen_keys = BTreeSet::new();
    let mut local_entries: Vec<(&[u8], &[u8])> = Vec::with_capacity(req.storage_entries.len());
    for entry in &req.storage_entries {
        let Some(local_key) = entry.key.strip_prefix(storage_prefix.as_slice()) else {
            return Err(ImportError::StateError(String::from(
                "WASM storage proof key is not scoped to the migrating contract",
            )));
        };
        if local_key.is_empty() {
            return Err(ImportError::StateError(String::from(
                "WASM storage proof carries an empty contract-local key",
            )));
        }
        if !seen_keys.insert(local_key) {
            return Err(ImportError::StateError(String::from(
                "duplicate WASM migration storage key",
            )));
        }
        let nodes = verify_ics23_existence(entry, &req.state_root)?;
        total_nodes = total_nodes.saturating_add(nodes);
        local_entries.push((local_key, entry.value.as_slice()));
    }

    let contract_bytes = req.contract_address.as_bytes().to_vec();
    check_target_unoccupied(
        state,
        &state.execution_state,
        EeId::WASM,
        &contract_bytes,
        NS_WASM_CONTRACT,
    )?;

    let usage = MigrationUsage {
        proof_nodes: total_nodes,
        code_bytes: u64::try_from(req.wasm_code.len()).map_err(|_| super::MigrationFeeOverflow)?,
        storage_slots: local_entries
            .iter()
            .map(|(key, value)| wasm_entry_slots(key, value))
            .sum(),
    };
    let fee = quote_migration_fee(usage, fee_schedule)?;
    let meta = serde_json::json!({
        "code_hash": hex::encode(code_hash),
        "creator": req.creator,
        "label": req.label,
        "imported_from": {
            "domain_id": req.source_domain_id,
            "block": req.source_block,
            "address": req.contract_address,
        }
    });
    let meta_bytes =
        serde_json::to_vec(&meta).map_err(|e| ImportError::StateError(e.to_string()))?;

    charge_migration_fee(state, migrator, &fee)?;

    state
        .execution_state
        .write(NS_WASM_CODE, &code_hash, Some(&req.wasm_code))
        .map_err(ImportError::StateError)?;
    state
        .execution_state
        .write(NS_WASM_CONTRACT, &contract_bytes, Some(&meta_bytes))
        .map_err(ImportError::StateError)?;
    for (local_key, value) in &local_entries {
        let sk = wasm_store_key(&contract_bytes, local_key);
        state
            .execution_state
            .write(NS_WASM_STORE, &sk, Some(value))
            .map_err(ImportError::StateError)?;
    }
    Ok((code_hash, contract_bytes, local_entries.len(), fee))
}

pub(crate) fn apply_svm_migration(
    state: &mut AccountState,
    migrator: &Address,
    req: SvmMigrationRequest,
    fee_schedule: &MigrationFeeSchedule,
    chain_id: u64,
) -> Result<([u8; 32], usize, MigrationFeeQuote), ImportError> {
    if req.budlum_chain_id != chain_id {
        return Err(ImportError::ChainMismatch {
            signed: req.budlum_chain_id,
            expected: chain_id,
        });
    }
    require_attested_root(state, req.source_domain_id, &req.accounts_root)?;
    if req.pubkey == FORBIDDEN_SVM_VOTE_PROGRAM_ID
        || req.pubkey == FORBIDDEN_SVM_STAKE_PROGRAM_ID
        || req.owner == FORBIDDEN_SVM_VOTE_PROGRAM_ID
        || req.owner == FORBIDDEN_SVM_STAKE_PROGRAM_ID
    {
        return Err(ImportError::StateError(String::from(
            "forbidden Solana Vote/Stake program refused",
        )));
    }
    if req.data.len() > MAX_SBPF_PROGRAM_BYTES {
        return Err(ImportError::StateError(String::from(
            "SVM account data exceeds 512 KiB bound",
        )));
    }
    if req.executable && req.owner == SVM_BPF_LOADER_ID && req.data.get(..4) != Some(&ELF_MAGIC) {
        return Err(ImportError::StateError(String::from(
            "executable BPF loader account must carry ELF magic",
        )));
    }
    if req.proof_siblings.len() > MAX_PROOF_DEPTH {
        return Err(ImportError::StateError(String::from(
            "SVM proof depth exceeds bound",
        )));
    }
    if req.authority_pubkey != req.pubkey && req.authority_pubkey != req.owner {
        return Err(ImportError::StateError(String::from(
            "SVM migration authority must match account pubkey or owner",
        )));
    }
    let sig64: [u8; 64] = req
        .authority_signature64
        .as_slice()
        .try_into()
        .map_err(|_| {
            ImportError::StateError(String::from("SVM authority signature != 64 bytes"))
        })?;
    let digest = svm_migration_digest(
        req.budlum_chain_id,
        req.source_domain_id,
        req.source_slot,
        &req.pubkey,
        &req.accounts_root,
    );
    verify_solana_ed25519_migration_sig(&digest, &req.authority_pubkey, &sig64)
        .map_err(ImportError::StateError)?;

    let leaf = svm_account_leaf(
        req.source_slot,
        &req.pubkey,
        req.proven_lamports,
        &req.owner,
        req.executable,
        req.rent_epoch,
        &req.data,
    );
    let computed_root = fold_sha256_merkle(leaf, req.proof_index, &req.proof_siblings);
    if computed_root != req.accounts_root {
        return Err(ImportError::StorageRootMismatch {
            expected: req.accounts_root,
            computed: computed_root,
        });
    }

    check_target_unoccupied(
        state,
        &state.execution_state,
        EeId::SVM,
        &req.pubkey,
        NS_SVM_ACCOUNT,
    )?;

    let data_len = req.data.len();
    let nodes = 1u64.saturating_add(
        u64::try_from(req.proof_siblings.len())
            .map_err(|_| ImportError::StateError(String::from("SVM proof node count overflow")))?,
    );
    let usage = MigrationUsage {
        proof_nodes: nodes,
        code_bytes: u64::try_from(data_len).map_err(|_| super::MigrationFeeOverflow)?,
        storage_slots: 1,
    };
    let fee = quote_migration_fee(usage, fee_schedule)?;
    let acc = SvmAccountData {
        // Native lamports never migrate across chains.
        lamports: 0,
        owner: req.owner,
        executable: req.executable,
        rent_epoch: req.rent_epoch,
        data: req.data,
    };
    let acc_bytes = serde_json::to_vec(&acc).map_err(|e| ImportError::StateError(e.to_string()))?;

    charge_migration_fee(state, migrator, &fee)?;

    state
        .execution_state
        .write(NS_SVM_ACCOUNT, &req.pubkey, Some(&acc_bytes))
        .map_err(ImportError::StateError)?;
    Ok((req.pubkey, data_len, fee))
}

/// Returns `true` when `addr_str` is a canonical or zero-padded hex encoding
/// of the Aptos framework address `0x1` (case-insensitive `0x`/`0X`).
fn is_framework_address_hex(addr_str: &str) -> bool {
    let trimmed = addr_str.trim();
    let Some(hex_body) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    else {
        return false;
    };
    if hex_body.is_empty()
        || hex_body.len() > 64
        || !hex_body.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return false;
    }
    hex_body.trim_start_matches('0') == "1"
}

fn is_forbidden_move_entry(account: &[u8; 32], kind: &MoveMigrationEntryKind) -> bool {
    let mut framework = [0u8; 32];
    framework[31] = 1;
    let mod_prefix_is_framework = *account == framework;
    match kind {
        MoveMigrationEntryKind::Module(name) => {
            if !mod_prefix_is_framework {
                return false;
            }
            let full = format!("0x1::{}", name.trim());
            FORBIDDEN_MOVE_MODULES.contains(&full.as_str())
        }
        MoveMigrationEntryKind::Resource(tag) => {
            let mut parts = tag.split("::");
            let Some(addr_part) = parts.next() else {
                return false;
            };
            let Some(mod_part) = parts.next() else {
                return false;
            };
            if !is_framework_address_hex(addr_part) {
                return false;
            }
            let full = format!("0x1::{}", mod_part.trim());
            FORBIDDEN_MOVE_MODULES.contains(&full.as_str())
        }
    }
}

fn state_key_move_migrated(account: &[u8; 32]) -> Vec<u8> {
    [b"migrated:".as_slice(), account.as_slice()].concat()
}

fn is_move_account_occupied(
    exec_state: &crate::execution::coordinator::state::ExecutionState,
    account: &[u8; 32],
) -> Result<bool, ImportError> {
    if exec_state
        .read(NS_MOVE_STATE, &state_key_move_migrated(account))
        .map_err(ImportError::StateError)?
        .is_some()
    {
        return Ok(true);
    }
    let mod_prefix = [b"mod:".as_slice(), account.as_slice(), b":".as_slice()].concat();
    if exec_state
        .has_key_with_prefix(NS_MOVE_STATE, &mod_prefix)
        .map_err(ImportError::StateError)?
    {
        return Ok(true);
    }
    let res_prefix = [b"res:".as_slice(), account.as_slice(), b":".as_slice()].concat();
    exec_state
        .has_key_with_prefix(NS_MOVE_STATE, &res_prefix)
        .map_err(ImportError::StateError)
}

pub(crate) fn apply_move_migration(
    state: &mut AccountState,
    migrator: &Address,
    req: MoveMigrationRequest,
    fee_schedule: &MigrationFeeSchedule,
    chain_id: u64,
) -> Result<([u8; 32], usize, MigrationFeeQuote), ImportError> {
    if req.budlum_chain_id != chain_id {
        return Err(ImportError::ChainMismatch {
            signed: req.budlum_chain_id,
            expected: chain_id,
        });
    }
    require_attested_root(state, req.source_domain_id, &req.state_root)?;
    if req.entries.is_empty() || req.entries.len() > MAX_CHUNK_SLOTS {
        return Err(ImportError::ChunkTooLarge {
            slots: req.entries.len(),
            max: MAX_CHUNK_SLOTS,
        });
    }
    if state
        .execution_state
        .has_registered_alias_collision(EeId::MOVE, &req.account)
    {
        return Err(ImportError::AddressOccupied);
    }
    if is_move_account_occupied(&state.execution_state, &req.account)? {
        return Err(ImportError::AddressOccupied);
    }
    let bud_addr = derive_contract_account(EeId::MOVE, &req.account);
    if super::is_native_contract_account_occupied(state, &bud_addr) {
        return Err(ImportError::AddressOccupied);
    }

    let sig64: [u8; 64] = req
        .signature64
        .as_slice()
        .try_into()
        .map_err(|_| ImportError::StateError(String::from("Aptos signature != 64 bytes")))?;
    let entries_hash = move_entries_hash(&req.entries);
    let digest = move_migration_digest(
        req.budlum_chain_id,
        req.source_domain_id,
        req.source_version,
        &req.account,
        &req.state_root,
        &entries_hash,
    );
    verify_aptos_migration_sig(&digest, &req.signer_pubkey, &sig64, &req.account)
        .map_err(ImportError::StateError)?;

    let mut writes: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(req.entries.len());
    let mut seen_keys = BTreeSet::new();
    let mut total_nodes = 0u64;
    let mut total_bytes = 0u64;

    for entry in &req.entries {
        if entry.siblings.len() > MAX_PROOF_DEPTH {
            return Err(ImportError::StateError(String::from(
                "Move state proof depth exceeds bound",
            )));
        }
        if is_forbidden_move_entry(&req.account, &entry.kind) {
            return Err(ImportError::StateError(String::from(
                "forbidden Aptos staking/governance module refused",
            )));
        }
        let state_key = match &entry.kind {
            MoveMigrationEntryKind::Module(name) => {
                if name.is_empty()
                    || name.len() > MAX_MOVE_IDENT_BYTES
                    || entry.bytes.len() > MAX_MOVE_BUNDLE_BYTES
                    || entry.bytes.get(..4) != Some(&MOVE_BINARY_MAGIC)
                {
                    return Err(ImportError::StateError(String::from(
                        "invalid Move module bytecode",
                    )));
                }
                state_key_module(&req.account, name)
            }
            MoveMigrationEntryKind::Resource(tag) => {
                if tag.is_empty()
                    || tag.len() > MAX_MOVE_IDENT_BYTES
                    || entry.bytes.is_empty()
                    || entry.bytes.len() > MAX_MOVE_RESOURCE_BYTES
                {
                    return Err(ImportError::StateError(String::from(
                        "invalid Move resource tag or payload size",
                    )));
                }
                state_key_resource(&req.account, tag)
            }
        };
        if !seen_keys.insert(state_key.clone()) {
            return Err(ImportError::StateError(String::from(
                "duplicate Move migration state key",
            )));
        }
        if state
            .execution_state
            .read(NS_MOVE_STATE, &state_key)
            .map_err(ImportError::StateError)?
            .is_some()
        {
            return Err(ImportError::AddressOccupied);
        }
        let leaf = move_state_leaf(&state_key, &entry.bytes);
        let computed = fold_sha3_merkle(leaf, entry.index, &entry.siblings);
        if computed != req.state_root {
            return Err(ImportError::StorageRootMismatch {
                expected: req.state_root,
                computed,
            });
        }
        total_nodes = total_nodes
            .saturating_add(1)
            .saturating_add(u64::try_from(entry.siblings.len()).unwrap_or(u64::MAX));
        total_bytes =
            total_bytes.saturating_add(u64::try_from(entry.bytes.len()).unwrap_or(u64::MAX));
        writes.push((state_key, entry.bytes.clone()));
    }

    let usage = MigrationUsage {
        proof_nodes: total_nodes,
        code_bytes: total_bytes,
        storage_slots: u64::try_from(writes.len()).map_err(|_| super::MigrationFeeOverflow)?,
    };
    let fee = quote_migration_fee(usage, fee_schedule)?;
    charge_migration_fee(state, migrator, &fee)?;

    for (k, v) in &writes {
        state
            .execution_state
            .write(NS_MOVE_STATE, k, Some(v))
            .map_err(ImportError::StateError)?;
    }
    // Persist a permanent migration marker so later resource/module deletion can never reopen
    // this account for a second migration.
    state
        .execution_state
        .write(
            NS_MOVE_STATE,
            &state_key_move_migrated(&req.account),
            Some(&req.source_version.to_le_bytes()),
        )
        .map_err(ImportError::StateError)?;
    Ok((req.account, writes.len(), fee))
}

#[cfg(test)]
mod fee_tests {
    use super::*;

    #[test]
    fn a_large_wasm_row_pays_for_its_bytes() {
        assert_eq!(wasm_entry_slots(b"k", b""), 1);
        assert_eq!(wasm_entry_slots(&[0; 32], &[0; 32]), 1);
        assert_eq!(wasm_entry_slots(&[0; 32], &[0; 33]), 2);
        assert_eq!(
            wasm_entry_slots(&[0; 64], &[0; MAX_ICS23_VALUE_BYTES]),
            1025
        );
    }
}
