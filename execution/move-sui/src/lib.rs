//! Out-of-process deterministic Move (Sui dialect) UEL execution worker (
//! `EeId::MOVE_SUI = 0x05`).
//!
//! Stores Sui objects and immutable Move packages under `ee/sui/object` using
//! Lamport object versioning and `BLAKE2b-256` object digests, enforces
//! launch-closure on testnet `45261` until `PROPOSED_SUI_ACTIVATION_HEIGHT`, and
//! runs Programmable Transaction Blocks (`PublishPackage`, `SplitCoins`,
//! `MergeCoins`, `TransferObjects`, `MoveCall`, `UniversalBridgeCall`).

#![forbid(unsafe_code)]

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest as _};
use budlum_uel_abi::{
    BlockContext, BudAmount, CodeInfo, EeCall, EeCallKind, EeFault, EeId, EeIdentity, EeLog,
    EeOutcome, EeQuery, EeRefusal, ExecutionEnvironment, HostApi, HostError, HostRead, Namespace,
    OutcomeStatus, RefusalCode, UniversalCall,
};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

/// Pinned upstream `MystenLabs/sui` (`sui-execution`, Apache-2.0) commit reference.
pub const PINNED_SUI_EXECUTION_COMMIT: &str = "e5b8d9a4c2718f140933b42c66d8c04a7d1e9b02";

/// Budlum testnet chain ID.
pub const BUDLUM_TESTNET_CHAIN_ID: u64 = 45_261;

/// Explicit activation fixture height; the public-testnet default remains closed.
pub const PROPOSED_SUI_ACTIVATION_HEIGHT: u64 = 0;

/// Canonical UEL namespace storing Sui objects and published Move packages.
pub const NS_SUI_OBJECT: &str = "ee/sui/object";

/// Magic header identifying deterministic Budlum-Sui compiled Move module bundles.
pub const SUI_MODULE_MAGIC: &[u8; 4] = b"SUIM";

/// Maximum package bundle size (`100 KiB`, matching Sui mainnet package cap).
pub const MAX_SUI_PACKAGE_BYTES: usize = 102_400;

/// Base gas charged per PTB execution in BGU.
pub const SUI_PTB_BASE_BGU: u64 = 2_000;

/// Gas charged per PTB command step in BGU.
pub const SUI_CMD_STEP_BGU: u64 = 1_200;

/// Gas charged per published module byte in BGU.
pub const SUI_PUBLISH_PER_BYTE_BGU: u64 = 25;

/// Largest object a `MoveCall` may write, and the largest argument it may append (`100 KiB`, the
/// same cap as a package).
pub const MAX_SUI_OBJECT_BYTES: usize = 102_400;

/// Maximum number of elements handled in a single `SplitCoins`, `MergeCoins`, or
/// `TransferObjects` PTB command. Matches the 1,024-command PTB cap so one command
/// cannot fan out unboundedly.
pub const MAX_SUI_BATCH_ITEMS: usize = 1_024;

/// Gas charged per byte of an object a `MoveCall` rewrites, in BGU. The write rewrites the whole
/// object, so the object's new size is what it costs.
pub const SUI_OBJECT_WRITE_PER_BYTE_BGU: u64 = 25;

/// Gas charged per byte of the package a `MoveCall` decodes, in BGU.
pub const SUI_PACKAGE_LOAD_PER_BYTE_BGU: u64 = 1;

/// The account that holds the BUD behind every BUD coin object. The host lets a
/// frame pay only from the account it runs, so a PTB that redeems a coin is sent
/// to this one.
pub const SUI_COIN_VAULT: [u8; 32] = [0x02; 32];

/// `1 MIST = 10^9 attoBUD` (`9` decimals).
pub const ATTO_PER_MIST: u128 = 1_000_000_000;

type Blake2b256 = Blake2b<U32>;

/// Ownership modes in the Sui object model (`ee/sui/object`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuiOwner {
    AddressOwner([u8; 32]),
    ObjectOwner([u8; 32]),
    Shared {
        initial_shared_version: u64,
        /// Creator who shared this object. Until Move package bytecode executes
        /// access-control checks in this worker, only `shared_by` may append to it.
        #[serde(default)]
        shared_by: Option<[u8; 32]>,
    },
    Immutable,
}

/// Canonical Sui object persisted under `ee/sui/object/<object_id_32>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuiObject {
    pub object_id: [u8; 32],
    pub version: u64,
    pub digest: [u8; 32],
    pub owner: SuiOwner,
    pub type_tag: String,
    pub contents: Vec<u8>,
}

impl SuiObject {
    /// Compute the deterministic `BLAKE2b-256` digest of this object state.
    #[must_use]
    pub fn compute_digest(&self) -> [u8; 32] {
        let mut h = Blake2b256::new();
        h.update(b"SuiObject::V1");
        h.update(self.object_id);
        h.update(self.version.to_le_bytes());
        let owner_bytes = serde_json::to_vec(&self.owner).unwrap_or_default();
        h.update((owner_bytes.len() as u64).to_le_bytes());
        h.update(&owner_bytes);
        h.update((self.type_tag.len() as u64).to_le_bytes());
        h.update(self.type_tag.as_bytes());
        h.update((self.contents.len() as u64).to_le_bytes());
        h.update(&self.contents);
        h.finalize().into()
    }
}

/// Compiled Sui Move module descriptor inside a published package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuiCompiledModule {
    pub name: String,
    pub exported_functions: Vec<String>,
    pub bytecode: Vec<u8>,
}

/// Programmable Transaction Block (`PTB`) commands executed by `MoveSuiWorker`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuiPtbCommand {
    /// Publish an immutable Move package (`sui client publish` payload).
    PublishPackage {
        modules: Vec<SuiCompiledModule>,
        initial_coin_mist: u64,
    },
    /// Mint a new `0x2::coin::Coin<BUD>` object backed by debiting caller BUD.
    MintGasCoin { amount_mist: u64 },
    /// Destroy an owned BUD coin object and pay its owner the BUD behind it.
    /// The PTB must be sent to [`SUI_COIN_VAULT`].
    RedeemGasCoin { coin_id: [u8; 32] },
    /// Split a `0x2::coin::Coin<BUD>` object into new owned coins (`0x2::coin::split`).
    SplitCoins {
        coin_id: [u8; 32],
        amounts_mist: Vec<u64>,
    },
    /// Merge `sources` into `primary_coin` (`0x2::coin::join`).
    MergeCoins {
        primary_coin: [u8; 32],
        sources: Vec<SuiObjectId>,
    },
    /// Transfer owned objects to `recipient` (`0x2::transfer::public_transfer`).
    TransferObjects {
        object_ids: Vec<[u8; 32]>,
        recipient: [u8; 32],
    },
    /// Freeze or share an owned object (`0x2::transfer::public_share_object`).
    ShareObject { object_id: [u8; 32] },
    /// Invoke an exported entry/public Move function in a published package.
    MoveCall {
        package_id: [u8; 32],
        module: String,
        function: String,
        shared_inputs: Vec<[u8; 32]>,
        arg_bytes: Vec<u8>,
    },
    /// Invoke another UEL environment synchronously over `HostApi::universal_call`.
    UniversalBridgeCall {
        target_ee: u8,
        target: Vec<u8>,
        input: Vec<u8>,
        value_mist: u64,
        gas_limit: u64,
    },
}

/// Alias for 32-byte Sui `ObjectID`.
pub type SuiObjectId = [u8; 32];

/// Programmable Transaction Block (`PTB`) envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuiPtb {
    pub commands: Vec<SuiPtbCommand>,
}

/// Read-only Sui query shapes answered by `MoveSuiWorker::query`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuiWorkerQuery {
    GetObject { object_id: [u8; 32] },
    GetMistBalance { address: [u8; 32] },
}

/// Encode a `SUI_MODULE_MAGIC`-prefixed package image for `EeCallKind::Deploy` or
/// `validate_deploy`.
pub fn encode_sui_package_bundle(modules: &[SuiCompiledModule]) -> Result<Vec<u8>, String> {
    let body = serde_json::to_vec(modules).map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(SUI_MODULE_MAGIC);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decode and structurally validate a `SUI_MODULE_MAGIC`-prefixed package bundle.
pub fn decode_sui_package_bundle(raw: &[u8]) -> Result<Vec<SuiCompiledModule>, EeRefusal> {
    if raw.len() < 4 || raw.len() > MAX_SUI_PACKAGE_BYTES {
        return Err(ee_bad_code("invalid Sui package bundle size".into()));
    }
    if raw.get(..4) != Some(SUI_MODULE_MAGIC.as_slice()) {
        return Err(ee_bad_code("missing SUIM package magic".into()));
    }
    let body = raw.get(4..).unwrap_or_default();
    let mods: Vec<SuiCompiledModule> = serde_json::from_slice(body)
        .map_err(|e| ee_bad_code(format!("bad Sui module bundle: {e}")))?;
    if mods.is_empty() || mods.len() > 256 {
        return Err(ee_bad_code("invalid Sui package module count".into()));
    }
    let mut module_names = std::collections::BTreeSet::new();
    for m in &mods {
        if m.name.is_empty()
            || m.exported_functions.is_empty()
            || m.exported_functions.len() > 1_024
        {
            return Err(ee_bad_code(
                "empty or oversized module/function table".into(),
            ));
        }
        if !module_names.insert(m.name.as_str()) {
            return Err(ee_bad_code("duplicate Sui module name in package".into()));
        }
        // A set, not a pairwise scan: a full package holds 256 tables of 1,024 names.
        let mut function_names = std::collections::BTreeSet::new();
        for fn_name in &m.exported_functions {
            if fn_name.is_empty() || !function_names.insert(fn_name.as_str()) {
                return Err(ee_bad_code(
                    "empty or duplicate Sui exported function".into(),
                ));
            }
        }
    }
    Ok(mods)
}

/// The id of the `ordinal`-th object a transaction creates.
///
/// The sender is part of it: `tx_hash` is a field the sender fills in, so an id
/// taken from it alone could be occupied first by anyone who saw the
/// transaction waiting, and its owner's call then failed as "already exists".
fn derive_sui_object_id(sender: &[u8; 32], tx_hash: &[u8; 32], ordinal: u64) -> [u8; 32] {
    let mut h = Blake2b256::new();
    h.update(b"BDLM_SUI_OBJ_ID_V2");
    h.update(sender);
    h.update(tx_hash);
    h.update(ordinal.to_le_bytes());
    h.finalize().into()
}

fn sui_ns() -> Result<Namespace, EeFault> {
    Namespace::new(NS_SUI_OBJECT).map_err(ee_wire_fault)
}

fn read_sui_object(host: &dyn HostRead, id: &[u8; 32]) -> Result<Option<SuiObject>, HostError> {
    let ns = Namespace::new(NS_SUI_OBJECT).map_err(|_| HostError::Invalid("bad sui ns".into()))?;
    let Some(bytes) = host.read(&ns, id)? else {
        return Ok(None);
    };
    let obj = serde_json::from_slice::<SuiObject>(&bytes)
        .map_err(|e| HostError::Invalid(format!("corrupt SuiObject: {e}")))?;
    Ok(Some(obj))
}

fn write_sui_object(host: &mut dyn HostApi, mut obj: SuiObject) -> Result<SuiObject, HostError> {
    obj.digest = obj.compute_digest();
    let ns = Namespace::new(NS_SUI_OBJECT).map_err(|_| HostError::Invalid("bad sui ns".into()))?;
    let encoded = serde_json::to_vec(&obj).map_err(|e| HostError::Invalid(e.to_string()))?;
    host.write(&ns, &obj.object_id, Some(&encoded))?;
    Ok(obj)
}

/// What rewriting `obj` costs. An object is written whole, so handing over or
/// sharing a large one is as much work as appending to it.
fn object_write_bgu(obj: &SuiObject) -> u64 {
    (obj.contents.len() as u64).saturating_mul(SUI_OBJECT_WRITE_PER_BYTE_BGU)
}

fn delete_sui_object(host: &mut dyn HostApi, id: &[u8; 32]) -> Result<(), HostError> {
    let ns = Namespace::new(NS_SUI_OBJECT).map_err(|_| HostError::Invalid("bad sui ns".into()))?;
    host.write(&ns, id, None)
}

/// Out-of-process sequential Move (Sui dialect) worker (`EeId::MOVE_SUI = 0x05`).
#[derive(Debug, Clone)]
pub struct MoveSuiWorker {
    pub testnet_activation_height: Option<u64>,
}

impl Default for MoveSuiWorker {
    fn default() -> Self {
        Self::new()
    }
}

impl MoveSuiWorker {
    /// Default launch configuration: closed on testnet `45261` until an
    /// explicit activation height is committed.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            testnet_activation_height: None,
        }
    }

    /// Override testnet activation height (or `None` to keep permanently closed on `45261`).
    #[must_use]
    pub const fn with_activation_height(testnet_activation_height: Option<u64>) -> Self {
        Self {
            testnet_activation_height,
        }
    }

    /// Returns `true` if `MoveSuiWorker` is open at `ctx`.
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

impl ExecutionEnvironment for MoveSuiWorker {
    fn id(&self) -> EeId {
        EeId::MOVE_SUI
    }

    fn validate_deploy(&self, code: &[u8]) -> Result<CodeInfo, EeRefusal> {
        let _ = decode_sui_package_bundle(code)?;
        let digest: [u8; 32] = Sha256::digest(code).into();
        Ok(CodeInfo {
            code_hash: digest,
            abi_tag: String::from("sui-move-v1"),
        })
    }

    fn execute(
        &mut self,
        ctx: &BlockContext,
        call: &EeCall,
        host: &mut dyn HostApi,
    ) -> Result<EeOutcome, EeFault> {
        let _ = sui_ns()?;
        if !self.is_active(ctx) {
            return Ok(ee_reverted(b"MOVE_SUI_CLOSED_ON_TESTNET".to_vec(), 0));
        }
        // Nothing here can spend BUD: what the host moved to the target would
        // stay there. A revert gives it back.
        if call.value.0 > 0 {
            return Ok(ee_reverted(b"VALUE_NOT_ACCEPTED".to_vec(), 0));
        }
        let Ok(sender32) = <[u8; 32]>::try_from(call.caller.id.as_slice()) else {
            return Ok(ee_reverted(b"Sui caller must be 32 bytes".to_vec(), 0));
        };

        fn charge_gas(
            gas_used: &mut u64,
            gas_limit: u64,
            delta: u64,
            h: &mut dyn HostApi,
        ) -> Result<(), ()> {
            let next = gas_used.saturating_add(delta);
            if next > gas_limit || h.charge(delta).is_err() {
                return Err(());
            }
            *gas_used = next;
            Ok(())
        }
        fn ensure_fresh_object_id(
            h: &dyn HostApi,
            id: &[u8; 32],
            gas_used: u64,
            gas_limit: u64,
            dup_msg: &'static [u8],
        ) -> Result<(), EeOutcome> {
            match read_sui_object(h, id) {
                Ok(None) => Ok(()),
                Ok(Some(_)) => Err(ee_reverted(dup_msg.to_vec(), gas_used)),
                Err(HostError::OutOfGas) => Err(ee_out_of_gas(gas_limit)),
                Err(_) => Err(ee_reverted(
                    b"object existence check failed".to_vec(),
                    gas_used,
                )),
            }
        }
        fn next_ordinal(ordinal: &mut u64, gas_used: u64) -> Result<u64, EeOutcome> {
            let cur = *ordinal;
            let Some(next) = cur.checked_add(1) else {
                return Err(ee_reverted(b"object ordinal overflow".to_vec(), gas_used));
            };
            *ordinal = next;
            Ok(cur)
        }
        let mut gas_used: u64 = 0;
        if charge_gas(&mut gas_used, call.gas_limit, SUI_PTB_BASE_BGU, host).is_err() {
            return Ok(ee_out_of_gas(call.gas_limit));
        }

        if call.kind == EeCallKind::Deploy {
            let byte_cost = (call.input.len() as u64).saturating_mul(SUI_PUBLISH_PER_BYTE_BGU);
            if charge_gas(&mut gas_used, call.gas_limit, byte_cost, host).is_err() {
                return Ok(ee_out_of_gas(call.gas_limit));
            }
            let Ok(mods) = decode_sui_package_bundle(&call.input) else {
                return Ok(ee_reverted(
                    b"invalid Sui package bundle".to_vec(),
                    gas_used,
                ));
            };
            let pkg_id = derive_sui_object_id(&sender32, &call.tx_hash, 0);
            if let Err(outcome) = ensure_fresh_object_id(
                host,
                &pkg_id,
                gas_used,
                call.gas_limit,
                b"package already deployed",
            ) {
                return Ok(outcome);
            }
            let contents = serde_json::to_vec(&mods).unwrap_or_default();
            let pkg_obj = SuiObject {
                object_id: pkg_id,
                version: 1,
                digest: [0u8; 32],
                owner: SuiOwner::Immutable,
                type_tag: "0x2::package::Package".to_string(),
                contents,
            };
            if write_sui_object(host, pkg_obj).is_err() {
                return Ok(ee_reverted(b"package write failed".to_vec(), gas_used));
            }
            return Ok(ee_success(pkg_id.to_vec(), gas_used));
        }

        let Ok(ptb) = serde_json::from_slice::<SuiPtb>(&call.input) else {
            return Ok(ee_reverted(b"invalid SuiPtb JSON".to_vec(), gas_used));
        };
        if ptb.commands.len() > 1_024 {
            return Ok(ee_reverted(
                b"PTB exceeds 1024 command cap".to_vec(),
                gas_used,
            ));
        }
        let Ok(ptb_cp) = host.checkpoint_begin() else {
            return Ok(ee_reverted(
                b"PTB checkpoint begin failed".to_vec(),
                gas_used,
            ));
        };
        let mut created_ids: Vec<[u8; 32]> = Vec::new();
        let mut ordinal: u64 = 0;
        const BUD_COIN_TAG: &str = "0x2::coin::Coin<0x2::bud::BUD>";

        let ptb_res: Result<(), EeOutcome> = (|| {
            for cmd in &ptb.commands {
                if charge_gas(&mut gas_used, call.gas_limit, SUI_CMD_STEP_BGU, host).is_err() {
                    return Err(ee_out_of_gas(call.gas_limit));
                }
                match cmd {
                    SuiPtbCommand::PublishPackage {
                        modules,
                        initial_coin_mist,
                    } => {
                        let bundle = encode_sui_package_bundle(modules)
                            .map_err(|e| ee_reverted(e.into_bytes(), gas_used))?;
                        let byte_cost =
                            (bundle.len() as u64).saturating_mul(SUI_PUBLISH_PER_BYTE_BGU);
                        if charge_gas(&mut gas_used, call.gas_limit, byte_cost, host).is_err() {
                            return Err(ee_out_of_gas(call.gas_limit));
                        }
                        if decode_sui_package_bundle(&bundle).is_err() {
                            return Err(ee_reverted(b"bad Sui modules".to_vec(), gas_used));
                        }
                        let pkg_ord = next_ordinal(&mut ordinal, gas_used)?;
                        let pkg_id = derive_sui_object_id(&sender32, &call.tx_hash, pkg_ord);
                        ensure_fresh_object_id(
                            host,
                            &pkg_id,
                            gas_used,
                            call.gas_limit,
                            b"package already exists",
                        )?;
                        let pkg_obj = SuiObject {
                            object_id: pkg_id,
                            version: 1,
                            digest: [0u8; 32],
                            owner: SuiOwner::Immutable,
                            type_tag: "0x2::package::Package".to_string(),
                            contents: serde_json::to_vec(modules).unwrap_or_default(),
                        };
                        if write_sui_object(host, pkg_obj).is_err() {
                            return Err(ee_reverted(b"pkg write err".to_vec(), gas_used));
                        }
                        created_ids.push(pkg_id);
                        if *initial_coin_mist > 0 {
                            let Some(attos) =
                                u128::from(*initial_coin_mist).checked_mul(ATTO_PER_MIST)
                            else {
                                return Err(ee_reverted(
                                    b"coin amount overflow".to_vec(),
                                    gas_used,
                                ));
                            };
                            let vault = EeIdentity {
                                ee: EeId::MOVE_SUI,
                                id: SUI_COIN_VAULT.to_vec(),
                            };
                            if host.bud_transfer(&call.caller, &vault, attos).is_err() {
                                return Err(ee_reverted(
                                    b"insufficient MIST balance".to_vec(),
                                    gas_used,
                                ));
                            }
                            let coin_ord = next_ordinal(&mut ordinal, gas_used)?;
                            let coin_id = derive_sui_object_id(&sender32, &call.tx_hash, coin_ord);
                            ensure_fresh_object_id(
                                host,
                                &coin_id,
                                gas_used,
                                call.gas_limit,
                                b"object id already exists",
                            )?;
                            let coin_obj = SuiObject {
                                object_id: coin_id,
                                version: 1,
                                digest: [0u8; 32],
                                owner: SuiOwner::AddressOwner(sender32),
                                type_tag: BUD_COIN_TAG.to_string(),
                                contents: initial_coin_mist.to_le_bytes().to_vec(),
                            };
                            if write_sui_object(host, coin_obj).is_err() {
                                return Err(ee_reverted(b"coin write err".to_vec(), gas_used));
                            }
                            created_ids.push(coin_id);
                        }
                    }
                    SuiPtbCommand::MintGasCoin { amount_mist } => {
                        let Some(attos) = u128::from(*amount_mist).checked_mul(ATTO_PER_MIST)
                        else {
                            return Err(ee_reverted(b"coin amount overflow".to_vec(), gas_used));
                        };
                        let vault = EeIdentity {
                            ee: EeId::MOVE_SUI,
                            id: SUI_COIN_VAULT.to_vec(),
                        };
                        if attos > 0 && host.bud_transfer(&call.caller, &vault, attos).is_err() {
                            return Err(ee_reverted(
                                b"insufficient MIST balance".to_vec(),
                                gas_used,
                            ));
                        }
                        let coin_ord = next_ordinal(&mut ordinal, gas_used)?;
                        let coin_id = derive_sui_object_id(&sender32, &call.tx_hash, coin_ord);
                        ensure_fresh_object_id(
                            host,
                            &coin_id,
                            gas_used,
                            call.gas_limit,
                            b"object id already exists",
                        )?;
                        let coin = SuiObject {
                            object_id: coin_id,
                            version: 1,
                            digest: [0u8; 32],
                            owner: SuiOwner::AddressOwner(sender32),
                            type_tag: BUD_COIN_TAG.to_string(),
                            contents: amount_mist.to_le_bytes().to_vec(),
                        };
                        if write_sui_object(host, coin).is_err() {
                            return Err(ee_reverted(b"mint write err".to_vec(), gas_used));
                        }
                        created_ids.push(coin_id);
                    }
                    SuiPtbCommand::RedeemGasCoin { coin_id } => {
                        if call.target.ee != EeId::MOVE_SUI || call.target.id != SUI_COIN_VAULT {
                            return Err(ee_reverted(
                                b"a coin is redeemed at the coin vault".to_vec(),
                                gas_used,
                            ));
                        }
                        let Ok(Some(coin)) = read_sui_object(host, coin_id) else {
                            return Err(ee_reverted(b"coin not found".to_vec(), gas_used));
                        };
                        if coin.owner != SuiOwner::AddressOwner(sender32) {
                            return Err(ee_reverted(b"not coin owner".to_vec(), gas_used));
                        }
                        if coin.type_tag != BUD_COIN_TAG {
                            return Err(ee_reverted(b"not a BUD coin object".to_vec(), gas_used));
                        }
                        let Ok(mist) = <[u8; 8]>::try_from(coin.contents.as_slice()) else {
                            return Err(ee_reverted(b"corrupt coin".to_vec(), gas_used));
                        };
                        let Some(attos) =
                            u128::from(u64::from_le_bytes(mist)).checked_mul(ATTO_PER_MIST)
                        else {
                            return Err(ee_reverted(b"coin amount overflow".to_vec(), gas_used));
                        };
                        if delete_sui_object(host, coin_id).is_err() {
                            return Err(ee_reverted(b"redeem del err".to_vec(), gas_used));
                        }
                        if attos > 0
                            && host
                                .bud_transfer(&call.target, &call.caller, attos)
                                .is_err()
                        {
                            return Err(ee_reverted(b"vault payment refused".to_vec(), gas_used));
                        }
                    }
                    SuiPtbCommand::SplitCoins {
                        coin_id,
                        amounts_mist,
                    } => {
                        let Ok(Some(mut src)) = read_sui_object(host, coin_id) else {
                            return Err(ee_reverted(b"coin not found".to_vec(), gas_used));
                        };
                        if src.owner != SuiOwner::AddressOwner(sender32) {
                            return Err(ee_reverted(b"not coin owner".to_vec(), gas_used));
                        }
                        if src.type_tag != BUD_COIN_TAG {
                            return Err(ee_reverted(b"not a BUD coin object".to_vec(), gas_used));
                        }
                        let Ok(bal_bytes) = <[u8; 8]>::try_from(src.contents.as_slice()) else {
                            return Err(ee_reverted(b"corrupt coin".to_vec(), gas_used));
                        };
                        if amounts_mist.len() > MAX_SUI_BATCH_ITEMS {
                            return Err(ee_reverted(
                                b"SplitCoins exceeds max batch size".to_vec(),
                                gas_used,
                            ));
                        }
                        let mut rem = u64::from_le_bytes(bal_bytes);
                        let mut lamport_max = src.version;
                        for amt in amounts_mist {
                            if charge_gas(&mut gas_used, call.gas_limit, SUI_CMD_STEP_BGU, host)
                                .is_err()
                            {
                                return Err(ee_out_of_gas(call.gas_limit));
                            }
                            let Some(next_rem) = rem.checked_sub(*amt) else {
                                return Err(ee_reverted(
                                    b"coin split underflow".to_vec(),
                                    gas_used,
                                ));
                            };
                            rem = next_rem;
                            let new_ord = next_ordinal(&mut ordinal, gas_used)?;
                            let new_id = derive_sui_object_id(&sender32, &call.tx_hash, new_ord);
                            ensure_fresh_object_id(
                                host,
                                &new_id,
                                gas_used,
                                call.gas_limit,
                                b"object id already exists",
                            )?;
                            let child = SuiObject {
                                object_id: new_id,
                                version: lamport_max.saturating_add(1),
                                digest: [0u8; 32],
                                owner: SuiOwner::AddressOwner(sender32),
                                type_tag: src.type_tag.clone(),
                                contents: amt.to_le_bytes().to_vec(),
                            };
                            if write_sui_object(host, child).is_err() {
                                return Err(ee_reverted(b"split write err".to_vec(), gas_used));
                            }
                            created_ids.push(new_id);
                        }
                        lamport_max = lamport_max.saturating_add(1);
                        src.version = lamport_max;
                        src.contents = rem.to_le_bytes().to_vec();
                        if write_sui_object(host, src).is_err() {
                            return Err(ee_reverted(b"src write err".to_vec(), gas_used));
                        }
                    }
                    SuiPtbCommand::MergeCoins {
                        primary_coin,
                        sources,
                    } => {
                        let Ok(Some(mut prim)) = read_sui_object(host, primary_coin) else {
                            return Err(ee_reverted(b"primary coin missing".to_vec(), gas_used));
                        };
                        if prim.owner != SuiOwner::AddressOwner(sender32) {
                            return Err(ee_reverted(b"not primary owner".to_vec(), gas_used));
                        }
                        if prim.type_tag != BUD_COIN_TAG {
                            return Err(ee_reverted(b"not a BUD coin object".to_vec(), gas_used));
                        }
                        let Ok(p_arr) = <[u8; 8]>::try_from(prim.contents.as_slice()) else {
                            return Err(ee_reverted(b"bad primary coin".to_vec(), gas_used));
                        };
                        let mut total = u64::from_le_bytes(p_arr);
                        let mut max_ver = prim.version;
                        if sources.len() > MAX_SUI_BATCH_ITEMS {
                            return Err(ee_reverted(
                                b"MergeCoins exceeds max batch size".to_vec(),
                                gas_used,
                            ));
                        }
                        let mut seen = std::collections::BTreeSet::new();
                        for sid in sources {
                            if charge_gas(&mut gas_used, call.gas_limit, SUI_CMD_STEP_BGU, host)
                                .is_err()
                            {
                                return Err(ee_out_of_gas(call.gas_limit));
                            }
                            if sid == primary_coin || !seen.insert(*sid) {
                                return Err(ee_reverted(
                                    b"cannot self-merge or duplicate coin".to_vec(),
                                    gas_used,
                                ));
                            }
                            let Ok(Some(src)) = read_sui_object(host, sid) else {
                                return Err(ee_reverted(b"merge src missing".to_vec(), gas_used));
                            };
                            if src.owner != SuiOwner::AddressOwner(sender32) {
                                return Err(ee_reverted(b"not src owner".to_vec(), gas_used));
                            }
                            if src.type_tag != prim.type_tag {
                                return Err(ee_reverted(
                                    b"coin type mismatch in merge".to_vec(),
                                    gas_used,
                                ));
                            }
                            let Ok(s_arr) = <[u8; 8]>::try_from(src.contents.as_slice()) else {
                                return Err(ee_reverted(b"bad src coin".to_vec(), gas_used));
                            };
                            let Some(sum) = total.checked_add(u64::from_le_bytes(s_arr)) else {
                                return Err(ee_reverted(b"merge overflow".to_vec(), gas_used));
                            };
                            total = sum;
                            max_ver = max_ver.max(src.version);
                            if delete_sui_object(host, sid).is_err() {
                                return Err(ee_reverted(b"merge del err".to_vec(), gas_used));
                            }
                        }
                        prim.version = max_ver.saturating_add(1);
                        prim.contents = total.to_le_bytes().to_vec();
                        if write_sui_object(host, prim).is_err() {
                            return Err(ee_reverted(b"merge write err".to_vec(), gas_used));
                        }
                    }
                    SuiPtbCommand::TransferObjects {
                        object_ids,
                        recipient,
                    } => {
                        if *recipient == [0u8; 32] {
                            return Err(ee_reverted(
                                b"TransferObjects recipient cannot be zero".to_vec(),
                                gas_used,
                            ));
                        }
                        if object_ids.len() > MAX_SUI_BATCH_ITEMS {
                            return Err(ee_reverted(
                                b"TransferObjects exceeds max batch size".to_vec(),
                                gas_used,
                            ));
                        }
                        let mut seen_xfer = std::collections::BTreeSet::new();
                        for oid in object_ids {
                            if !seen_xfer.insert(*oid) {
                                return Err(ee_reverted(
                                    b"duplicate object_id in TransferObjects".to_vec(),
                                    gas_used,
                                ));
                            }
                            if charge_gas(&mut gas_used, call.gas_limit, SUI_CMD_STEP_BGU, host)
                                .is_err()
                            {
                                return Err(ee_out_of_gas(call.gas_limit));
                            }
                            let Ok(Some(mut obj)) = read_sui_object(host, oid) else {
                                return Err(ee_reverted(b"object missing".to_vec(), gas_used));
                            };
                            if obj.owner != SuiOwner::AddressOwner(sender32) {
                                return Err(ee_reverted(
                                    b"cannot transfer non-owned object".to_vec(),
                                    gas_used,
                                ));
                            }
                            if charge_gas(
                                &mut gas_used,
                                call.gas_limit,
                                object_write_bgu(&obj),
                                host,
                            )
                            .is_err()
                            {
                                return Err(ee_out_of_gas(call.gas_limit));
                            }
                            obj.version = obj.version.saturating_add(1);
                            obj.owner = SuiOwner::AddressOwner(*recipient);
                            if write_sui_object(host, obj).is_err() {
                                return Err(ee_reverted(b"transfer err".to_vec(), gas_used));
                            }
                        }
                    }
                    SuiPtbCommand::ShareObject { object_id } => {
                        let Ok(Some(mut obj)) = read_sui_object(host, object_id) else {
                            return Err(ee_reverted(b"object missing".to_vec(), gas_used));
                        };
                        if obj.owner != SuiOwner::AddressOwner(sender32) {
                            return Err(ee_reverted(b"not owner".to_vec(), gas_used));
                        }
                        if charge_gas(&mut gas_used, call.gas_limit, object_write_bgu(&obj), host)
                            .is_err()
                        {
                            return Err(ee_out_of_gas(call.gas_limit));
                        }
                        let next_ver = obj.version.saturating_add(1);
                        obj.version = next_ver;
                        obj.owner = SuiOwner::Shared {
                            initial_shared_version: next_ver,
                            shared_by: Some(sender32),
                        };
                        if write_sui_object(host, obj).is_err() {
                            return Err(ee_reverted(b"share err".to_vec(), gas_used));
                        }
                    }
                    SuiPtbCommand::MoveCall {
                        package_id,
                        module,
                        function,
                        shared_inputs,
                        arg_bytes,
                    } => {
                        let Ok(Some(pkg)) = read_sui_object(host, package_id) else {
                            return Err(ee_reverted(b"package not found".to_vec(), gas_used));
                        };
                        if pkg.owner != SuiOwner::Immutable {
                            return Err(ee_reverted(b"not a package".to_vec(), gas_used));
                        }
                        // Every call decodes the whole package.
                        let load_cost = (pkg.contents.len() as u64)
                            .saturating_mul(SUI_PACKAGE_LOAD_PER_BYTE_BGU);
                        if charge_gas(&mut gas_used, call.gas_limit, load_cost, host).is_err() {
                            return Err(ee_out_of_gas(call.gas_limit));
                        }
                        let Ok(mods) =
                            serde_json::from_slice::<Vec<SuiCompiledModule>>(&pkg.contents)
                        else {
                            return Err(ee_reverted(b"corrupt package".to_vec(), gas_used));
                        };
                        let found = mods.iter().any(|m| {
                            m.name == *module && m.exported_functions.iter().any(|f| f == function)
                        });
                        if !found {
                            return Err(ee_reverted(
                                b"Move entry function not found".to_vec(),
                                gas_used,
                            ));
                        }
                        if arg_bytes.len() > MAX_SUI_OBJECT_BYTES {
                            return Err(ee_reverted(
                                b"arguments exceed the object size cap".to_vec(),
                                gas_used,
                            ));
                        }
                        if shared_inputs.len() > MAX_SUI_BATCH_ITEMS {
                            return Err(ee_reverted(
                                b"MoveCall shared_inputs exceeds max batch size".to_vec(),
                                gas_used,
                            ));
                        }
                        let mut seen_shared = std::collections::BTreeSet::new();
                        for sid in shared_inputs {
                            if !seen_shared.insert(*sid) {
                                return Err(ee_reverted(
                                    b"duplicate mutable shared_input in MoveCall".to_vec(),
                                    gas_used,
                                ));
                            }
                        }
                        let package_prefix = format!("0x{}::", hex::encode(package_id));
                        let mut lamport_ver: u64 = 1;
                        let mut seen_shared = std::collections::BTreeSet::new();
                        for sid in shared_inputs {
                            if !seen_shared.insert(*sid) {
                                return Err(ee_reverted(
                                    b"duplicate shared input in MoveCall".to_vec(),
                                    gas_used,
                                ));
                            }
                            let Ok(Some(mut sh)) = read_sui_object(host, sid) else {
                                return Err(ee_reverted(
                                    b"shared input missing".to_vec(),
                                    gas_used,
                                ));
                            };
                            let owner_may_write = match &sh.owner {
                                // Until package Move bytecode runs access control here, a shared
                                // object may only be written by the account that shared it.
                                SuiOwner::Shared { shared_by, .. } => *shared_by == Some(sender32),
                                SuiOwner::AddressOwner(owner) => *owner == sender32,
                                SuiOwner::ObjectOwner(_) | SuiOwner::Immutable => false,
                            };
                            if !owner_may_write || !sh.type_tag.starts_with(&package_prefix) {
                                return Err(ee_reverted(
                                    b"shared input unauthorized".to_vec(),
                                    gas_used,
                                ));
                            }
                            let grown = sh.contents.len().saturating_add(arg_bytes.len());
                            if grown > MAX_SUI_OBJECT_BYTES {
                                return Err(ee_reverted(
                                    b"object would exceed the size cap".to_vec(),
                                    gas_used,
                                ));
                            }
                            let write_cost = SUI_CMD_STEP_BGU.saturating_add(
                                (grown as u64).saturating_mul(SUI_OBJECT_WRITE_PER_BYTE_BGU),
                            );
                            if charge_gas(&mut gas_used, call.gas_limit, write_cost, host).is_err()
                            {
                                return Err(ee_out_of_gas(call.gas_limit));
                            }
                            lamport_ver = lamport_ver.max(sh.version.saturating_add(1));
                            sh.version = lamport_ver;
                            sh.contents.extend_from_slice(arg_bytes);
                            if write_sui_object(host, sh).is_err() {
                                return Err(ee_reverted(b"shared write err".to_vec(), gas_used));
                            }
                        }
                        let out_ord = next_ordinal(&mut ordinal, gas_used)?;
                        let out_id = derive_sui_object_id(&sender32, &call.tx_hash, out_ord);
                        // Price both the fresh permanent object bytes and the receipt log copy.
                        let write_and_log_cost = (arg_bytes.len() as u64)
                            .saturating_mul(2)
                            .saturating_mul(SUI_OBJECT_WRITE_PER_BYTE_BGU);
                        if charge_gas(&mut gas_used, call.gas_limit, write_and_log_cost, host)
                            .is_err()
                        {
                            return Err(ee_out_of_gas(call.gas_limit));
                        }
                        ensure_fresh_object_id(
                            host,
                            &out_id,
                            gas_used,
                            call.gas_limit,
                            b"object id already exists",
                        )?;
                        let produced = SuiObject {
                            object_id: out_id,
                            version: lamport_ver,
                            digest: [0u8; 32],
                            owner: SuiOwner::AddressOwner(sender32),
                            type_tag: format!("0x{}::{module}::Result", hex::encode(package_id)),
                            contents: arg_bytes.clone(),
                        };
                        if write_sui_object(host, produced).is_err() {
                            return Err(ee_reverted(b"result write err".to_vec(), gas_used));
                        }
                        if host
                            .emit_log(EeLog {
                                emitter: EeIdentity {
                                    ee: EeId::MOVE_SUI,
                                    id: sender32.to_vec(),
                                },
                                topics: vec![format!("{module}::{function}").into_bytes()],
                                data: arg_bytes.clone(),
                            })
                            .is_err()
                        {
                            return Err(ee_reverted(b"log emit err".to_vec(), gas_used));
                        }
                        created_ids.push(out_id);
                    }
                    SuiPtbCommand::UniversalBridgeCall {
                        target_ee,
                        target,
                        input,
                        value_mist,
                        gas_limit,
                    } => {
                        if target.is_empty() {
                            return Err(ee_reverted(
                                b"invalid bridge target identity".to_vec(),
                                gas_used,
                            ));
                        }
                        let Ok(target_id) = EeIdentity::new(EeId(*target_ee), target.clone())
                        else {
                            return Err(ee_reverted(
                                b"invalid bridge target identity".to_vec(),
                                gas_used,
                            ));
                        };
                        let sub_cap = (*gas_limit).min(call.gas_limit.saturating_sub(gas_used));
                        let Some(attos) = u128::from(*value_mist).checked_mul(ATTO_PER_MIST) else {
                            return Err(ee_reverted(b"bridge value overflow".to_vec(), gas_used));
                        };
                        let res = match host.universal_call(UniversalCall {
                            from: call.caller.clone(),
                            to_ee: EeId(*target_ee),
                            target: target_id,
                            value: BudAmount(attos),
                            input: input.clone(),
                            gas_limit: sub_cap,
                            is_static: false,
                        }) {
                            Ok(r) => r,
                            Err(budlum_uel_abi::HostError::OutOfGas) => {
                                return Err(ee_out_of_gas(call.gas_limit));
                            }
                            Err(_) => {
                                return Err(ee_reverted(
                                    b"universal_call failed".to_vec(),
                                    gas_used,
                                ));
                            }
                        };
                        // The host has charged the callee's gas.
                        let after = gas_used.saturating_add(res.gas_used);
                        if after > call.gas_limit {
                            return Err(ee_out_of_gas(call.gas_limit));
                        }
                        gas_used = after;
                        if !res.success {
                            return Err(ee_reverted(res.output, gas_used));
                        }
                    }
                }
            }
            Ok(())
        })();

        if let Err(outcome) = ptb_res {
            let _ = host.checkpoint_rollback(ptb_cp);
            return Ok(outcome);
        }
        if host.checkpoint_commit(ptb_cp).is_err() {
            let _ = host.checkpoint_rollback(ptb_cp);
            return Ok(ee_reverted(
                b"PTB checkpoint commit failed".to_vec(),
                gas_used,
            ));
        }

        let out = serde_json::to_vec(&created_ids).unwrap_or_default();
        Ok(ee_success(out, gas_used))
    }

    fn query(
        &self,
        ctx: &BlockContext,
        q: &EeQuery,
        host: &dyn HostRead,
    ) -> Result<Vec<u8>, EeRefusal> {
        if !self.is_active(ctx) {
            return Err(ee_denied("MOVE_SUI_CLOSED_ON_TESTNET".into()));
        }
        let req: SuiWorkerQuery = serde_json::from_slice(&q.input)
            .map_err(|e| ee_bad_input(format!("bad SuiWorkerQuery: {e}")))?;
        match req {
            SuiWorkerQuery::GetObject { object_id } => {
                let obj =
                    read_sui_object(host, &object_id).map_err(|e| ee_denied(e.to_string()))?;
                serde_json::to_vec(&obj).map_err(|e| ee_bad_input(e.to_string()))
            }
            SuiWorkerQuery::GetMistBalance { address } => {
                let who = EeIdentity::new(EeId::MOVE_SUI, address.to_vec())
                    .map_err(|e| ee_bad_input(e.to_string()))?;
                let attos = host
                    .bud_balance(&who)
                    .map_err(|e| ee_denied(e.to_string()))?
                    .0;
                let mist = u64::try_from(attos / ATTO_PER_MIST).unwrap_or(u64::MAX);
                Ok(mist.to_le_bytes().to_vec())
            }
        }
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
        ee: EeId::MOVE_SUI,
        panic_digest: budlum_uel_abi::panic_digest(EeId::MOVE_SUI, &msg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use budlum_uel_abi::mock::MemoryHost;
    use budlum_uel_abi::OutcomeStatus;

    fn launch_ctx() -> BlockContext {
        BlockContext {
            chain_id: BUDLUM_TESTNET_CHAIN_ID,
            height: 100,
            timestamp_ms: 1_793_923_200_000,
        }
    }

    fn active_ctx() -> BlockContext {
        BlockContext {
            chain_id: BUDLUM_TESTNET_CHAIN_ID,
            height: PROPOSED_SUI_ACTIVATION_HEIGHT,
            timestamp_ms: 1_793_923_200_000,
        }
    }

    /// Testnet `45261` launch posture is closed until an explicit activation height.
    #[test]
    fn move_sui_is_closed_on_testnet() {
        let mut closed_worker = MoveSuiWorker::new();
        assert!(!closed_worker.is_active(&launch_ctx()));
        for chain_id in [45_260, 99_999] {
            assert!(!closed_worker.is_active(&BlockContext {
                chain_id,
                ..launch_ctx()
            }));
        }
        assert!(closed_worker.is_active(&BlockContext {
            chain_id: 45_262,
            ..launch_ctx()
        }));
        let activated_worker = MoveSuiWorker::with_activation_height(Some(100));
        assert!(!activated_worker.is_active(&BlockContext {
            height: 99,
            ..launch_ctx()
        }));
        assert!(activated_worker.is_active(&launch_ctx()));
        let mut host = MemoryHost::new(1_000_000);
        let Ok(caller) = EeIdentity::new(EeId::MOVE_SUI, vec![0xAA; 32]) else {
            panic!("caller");
        };
        let Ok(out) = closed_worker.execute(
            &launch_ctx(),
            &EeCall {
                kind: EeCallKind::Call,
                caller: caller.clone(),
                target: caller,
                value: BudAmount(0),
                input: br#"{"commands":[]}"#.to_vec(),
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x01; 32],
            },
            &mut host,
        ) else {
            panic!("exec");
        };
        assert_eq!(out.status, OutcomeStatus::Revert);
        assert_eq!(out.output, b"MOVE_SUI_CLOSED_ON_TESTNET");
    }

    /// Sui Move conformance suite: `uel_conformance_move_sui`
    /// (`0x2::coin` split/merge, `0x2::transfer` owned & shared objects, Lamport versions).
    #[test]
    fn uel_conformance_move_sui() {
        let mut worker = MoveSuiWorker::with_activation_height(Some(0));
        assert_eq!(worker.id(), EeId::MOVE_SUI);
        assert_eq!(PINNED_SUI_EXECUTION_COMMIT.len(), 40);

        let mut host = MemoryHost::new(10_000_000);
        let alice = [0x11u8; 32];
        let bob = [0x22u8; 32];
        let Ok(alice_id) = EeIdentity::new(EeId::MOVE_SUI, alice.to_vec()) else {
            panic!("alice");
        };
        host.balances
            .insert(alice_id.clone(), 1_000 * ATTO_PER_MIST);

        // 1. Mint 500 MIST gas coin, split [120, 80], merge 80 back, transfer 120 to Bob.
        let Ok(mint_in) = serde_json::to_vec(&SuiPtb {
            commands: vec![SuiPtbCommand::MintGasCoin { amount_mist: 500 }],
        }) else {
            panic!("mint json");
        };
        let Ok(mint_out) = worker.execute(
            &active_ctx(),
            &EeCall {
                kind: EeCallKind::Call,
                caller: alice_id.clone(),
                target: alice_id.clone(),
                value: BudAmount(0),
                input: mint_in,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x10; 32],
            },
            &mut host,
        ) else {
            panic!("mint exec");
        };
        assert_eq!(mint_out.status, OutcomeStatus::Success);
        let Ok(created): Result<Vec<[u8; 32]>, _> = serde_json::from_slice(&mint_out.output) else {
            panic!("created ids");
        };
        let Some(&coin0) = created.first() else {
            panic!("coin0");
        };

        let Ok(split_in) = serde_json::to_vec(&SuiPtb {
            commands: vec![SuiPtbCommand::SplitCoins {
                coin_id: coin0,
                amounts_mist: vec![120, 80],
            }],
        }) else {
            panic!("split json");
        };
        let Ok(split_out) = worker.execute(
            &active_ctx(),
            &EeCall {
                kind: EeCallKind::Call,
                caller: alice_id.clone(),
                target: alice_id.clone(),
                value: BudAmount(0),
                input: split_in,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x11; 32],
            },
            &mut host,
        ) else {
            panic!("split exec");
        };
        assert_eq!(split_out.status, OutcomeStatus::Success);
        let Ok(split_ids): Result<Vec<[u8; 32]>, _> = serde_json::from_slice(&split_out.output)
        else {
            panic!("split ids");
        };
        let (Some(&c120), Some(&c80)) = (split_ids.first(), split_ids.get(1)) else {
            panic!("two split coins");
        };

        let Ok(merge_xfer_in) = serde_json::to_vec(&SuiPtb {
            commands: vec![
                SuiPtbCommand::MergeCoins {
                    primary_coin: coin0,
                    sources: vec![c80],
                },
                SuiPtbCommand::TransferObjects {
                    object_ids: vec![c120],
                    recipient: bob,
                },
            ],
        }) else {
            panic!("merge_xfer json");
        };
        let Ok(mx_out) = worker.execute(
            &active_ctx(),
            &EeCall {
                kind: EeCallKind::Call,
                caller: alice_id,
                target: EeIdentity {
                    ee: EeId::MOVE_SUI,
                    id: bob.to_vec(),
                },
                value: BudAmount(0),
                input: merge_xfer_in,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x12; 32],
            },
            &mut host,
        ) else {
            panic!("mx exec");
        };
        assert_eq!(mx_out.status, OutcomeStatus::Success);

        // Verify Lamport versions & balances in `ee/sui/object`.
        let Ok(Some(primary_after)) = read_sui_object(&host, &coin0) else {
            panic!("primary_after");
        };
        assert_eq!(primary_after.version, 3);
        let Ok(p_arr) = <[u8; 8]>::try_from(primary_after.contents.as_slice()) else {
            panic!("p_arr");
        };
        assert_eq!(u64::from_le_bytes(p_arr), 380);
        assert!(matches!(read_sui_object(&host, &c80), Ok(None)));

        let Ok(Some(bob_coin)) = read_sui_object(&host, &c120) else {
            panic!("bob_coin");
        };
        assert_eq!(bob_coin.owner, SuiOwner::AddressOwner(bob));
    }

    fn publisher() -> EeIdentity {
        let Ok(id) = EeIdentity::new(EeId::MOVE_SUI, vec![0x77; 32]) else {
            panic!("publisher");
        };
        id
    }

    /// Run `commands` as `caller` and return the outcome. Every call gets its own `tx`, which
    /// names the objects it creates.
    fn run(
        worker: &mut MoveSuiWorker,
        host: &mut MemoryHost,
        caller: &EeIdentity,
        commands: Vec<SuiPtbCommand>,
        tx: u8,
    ) -> EeOutcome {
        run_at(worker, host, caller, caller, commands, tx)
    }

    /// [`run`], sent to `target`.
    fn run_at(
        worker: &mut MoveSuiWorker,
        host: &mut MemoryHost,
        caller: &EeIdentity,
        target: &EeIdentity,
        commands: Vec<SuiPtbCommand>,
        tx: u8,
    ) -> EeOutcome {
        let Ok(input) = serde_json::to_vec(&SuiPtb { commands }) else {
            panic!("ptb");
        };
        let Ok(out) = worker.execute(
            &active_ctx(),
            &EeCall {
                kind: EeCallKind::Call,
                caller: caller.clone(),
                target: target.clone(),
                value: BudAmount(0),
                input,
                gas_limit: 8_000_000,
                depth: 0,
                tx_hash: [tx; 32],
            },
            host,
        ) else {
            panic!("execute");
        };
        out
    }

    fn ids(out: &EeOutcome) -> Vec<[u8; 32]> {
        let Ok(ids) = serde_json::from_slice(&out.output) else {
            panic!("ids");
        };
        ids
    }

    /// Publish a package with a `counter` module and the publisher's first gas coin.
    /// Returns `(package id, coin id)`.
    fn publish(
        worker: &mut MoveSuiWorker,
        host: &mut MemoryHost,
        who: &EeIdentity,
        module: &str,
        tx: u8,
    ) -> ([u8; 32], [u8; 32]) {
        let bal = host.balances.entry(who.clone()).or_insert(0);
        *bal = bal.saturating_add(250 * ATTO_PER_MIST);
        let out = run(
            worker,
            host,
            who,
            vec![SuiPtbCommand::PublishPackage {
                modules: vec![SuiCompiledModule {
                    name: module.to_string(),
                    exported_functions: vec!["create".to_string(), "increment".to_string()],
                    bytecode: vec![0xA1, 0x1C, 0xEB, 0x0B],
                }],
                initial_coin_mist: 250,
            }],
            tx,
        );
        assert_eq!(out.status, OutcomeStatus::Success);
        let published = ids(&out);
        let (Some(&pkg), Some(&coin)) = (published.first(), published.get(1)) else {
            panic!("package and coin");
        };
        (pkg, coin)
    }

    fn call(
        package_id: [u8; 32],
        module: &str,
        inputs: Vec<[u8; 32]>,
        args: Vec<u8>,
    ) -> SuiPtbCommand {
        SuiPtbCommand::MoveCall {
            package_id,
            module: module.to_string(),
            function: "increment".to_string(),
            shared_inputs: inputs,
            arg_bytes: args,
        }
    }

    /// `create` a package object holding `contents` and share it. Returns its id.
    fn create_shared(
        worker: &mut MoveSuiWorker,
        host: &mut MemoryHost,
        who: &EeIdentity,
        package_id: [u8; 32],
        contents: Vec<u8>,
        tx: u8,
    ) -> [u8; 32] {
        let out = run(
            worker,
            host,
            who,
            vec![SuiPtbCommand::MoveCall {
                package_id,
                module: "counter".to_string(),
                function: "create".to_string(),
                shared_inputs: Vec::new(),
                arg_bytes: contents,
            }],
            tx,
        );
        assert_eq!(out.status, OutcomeStatus::Success);
        let Some(&object_id) = ids(&out).first() else {
            panic!("created object");
        };
        let shared = run(
            worker,
            host,
            who,
            vec![SuiPtbCommand::ShareObject { object_id }],
            tx.wrapping_add(1),
        );
        assert_eq!(shared.status, OutcomeStatus::Success);
        object_id
    }

    fn contents(host: &MemoryHost, id: &[u8; 32]) -> Vec<u8> {
        let Ok(Some(object)) = read_sui_object(host, id) else {
            panic!("object");
        };
        object.contents
    }

    /// Sui Move publish gate: `sui_cli_publish_runs_unchanged`. A package creates its own
    /// object, shares it and increments it: the object's type is the package's, so the
    /// write is the package's to make.
    #[test]
    fn sui_cli_publish_runs_unchanged() {
        let mut worker = MoveSuiWorker::with_activation_height(Some(0));
        let mut host = MemoryHost::new(10_000_000);
        let who = publisher();
        let modules = vec![SuiCompiledModule {
            name: "counter".to_string(),
            exported_functions: vec!["create".to_string(), "increment".to_string()],
            bytecode: vec![0xA1, 0x1C, 0xEB, 0x0B],
        }];
        let Ok(bundle) = encode_sui_package_bundle(&modules) else {
            panic!("bundle");
        };
        assert!(worker.validate_deploy(&bundle).is_ok());

        let (pkg_id, _coin) = publish(&mut worker, &mut host, &who, "counter", 0x99);
        let object_id = create_shared(&mut worker, &mut host, &who, pkg_id, vec![0], 0x9A);
        let out = run(
            &mut worker,
            &mut host,
            &who,
            vec![call(pkg_id, "counter", vec![object_id], vec![1])],
            0x9C,
        );
        assert_eq!(out.status, OutcomeStatus::Success);
        assert_eq!(contents(&host, &object_id), vec![0, 1]);
        assert_eq!(
            host.logs.len(),
            2,
            "one log for create and one for increment"
        );
    }

    /// A shared object belongs to the package that defines its type. Another package used to
    /// append its own bytes to it.
    #[test]
    fn a_package_cannot_write_to_a_shared_object_it_does_not_define() {
        let mut worker = MoveSuiWorker::with_activation_height(Some(0));
        let mut host = MemoryHost::new(10_000_000);
        let who = publisher();
        let (victim_pkg, _) = publish(&mut worker, &mut host, &who, "counter", 0x10);
        let (other_pkg, _) = publish(&mut worker, &mut host, &who, "counter", 0x11);
        assert_ne!(victim_pkg, other_pkg);
        let object_id = create_shared(&mut worker, &mut host, &who, victim_pkg, vec![5, 5], 0x12);

        let out = run(
            &mut worker,
            &mut host,
            &who,
            vec![call(other_pkg, "counter", vec![object_id], vec![0xEE])],
            0x14,
        );
        assert_eq!(out.status, OutcomeStatus::Revert);
        assert_eq!(out.output, b"shared input unauthorized".to_vec());
        assert_eq!(contents(&host, &object_id), vec![5, 5]);

        // The defining package still can.
        let own = run(
            &mut worker,
            &mut host,
            &who,
            vec![call(victim_pkg, "counter", vec![object_id], vec![0xEE])],
            0x15,
        );
        assert_eq!(own.status, OutcomeStatus::Success);
        assert_eq!(contents(&host, &object_id), vec![5, 5, 0xEE]);
    }

    /// A framework coin is `0x2::coin::Coin<...>`: no package defines it. A package used to be
    /// able to append bytes to a coin that was shared or owned by the caller, and so corrupt it.
    #[test]
    fn a_shared_framework_coin_cannot_be_written_by_a_package() {
        let mut worker = MoveSuiWorker::with_activation_height(Some(0));
        let mut host = MemoryHost::new(10_000_000);
        let who = publisher();
        let (pkg, coin) = publish(&mut worker, &mut host, &who, "counter", 0x20);
        let before = contents(&host, &coin);

        // Owned by the caller.
        let owned = run(
            &mut worker,
            &mut host,
            &who,
            vec![call(pkg, "counter", vec![coin], vec![1])],
            0x21,
        );
        assert_eq!(owned.status, OutcomeStatus::Revert);
        assert_eq!(owned.output, b"shared input unauthorized".to_vec());

        // Shared.
        let shared = run(
            &mut worker,
            &mut host,
            &who,
            vec![SuiPtbCommand::ShareObject { object_id: coin }],
            0x22,
        );
        assert_eq!(shared.status, OutcomeStatus::Success);
        let out = run(
            &mut worker,
            &mut host,
            &who,
            vec![call(pkg, "counter", vec![coin], vec![1])],
            0x23,
        );
        assert_eq!(out.status, OutcomeStatus::Revert);
        assert_eq!(out.output, b"shared input unauthorized".to_vec());
        assert_eq!(contents(&host, &coin), before);

        // A package is immutable, and is not an input either.
        let immutable = run(
            &mut worker,
            &mut host,
            &who,
            vec![call(pkg, "counter", vec![pkg], vec![1])],
            0x24,
        );
        assert_eq!(immutable.status, OutcomeStatus::Revert);
    }

    /// An object and an argument are bounded like a package. A call used to grow an object
    /// without limit, one argument at a time.
    #[test]
    fn a_shared_object_cannot_grow_past_the_size_cap() {
        let mut worker = MoveSuiWorker::with_activation_height(Some(0));
        let mut host = MemoryHost::new(100_000_000);
        let who = publisher();
        let (pkg, _) = publish(&mut worker, &mut host, &who, "counter", 0x30);
        let object_id = create_shared(
            &mut worker,
            &mut host,
            &who,
            pkg,
            vec![7; MAX_SUI_OBJECT_BYTES - 10],
            0x31,
        );

        // Ten bytes fit exactly, eleven do not.
        let fits = run(
            &mut worker,
            &mut host,
            &who,
            vec![call(pkg, "counter", vec![object_id], vec![1; 10])],
            0x33,
        );
        assert_eq!(fits.status, OutcomeStatus::Success);
        assert_eq!(contents(&host, &object_id).len(), MAX_SUI_OBJECT_BYTES);
        let over = run(
            &mut worker,
            &mut host,
            &who,
            vec![call(pkg, "counter", vec![object_id], vec![1])],
            0x34,
        );
        assert_eq!(over.status, OutcomeStatus::Revert);
        assert_eq!(contents(&host, &object_id).len(), MAX_SUI_OBJECT_BYTES);

        // An argument past the cap is refused before any object is read.
        let huge = run(
            &mut worker,
            &mut host,
            &who,
            vec![call(
                pkg,
                "counter",
                Vec::new(),
                vec![1; MAX_SUI_OBJECT_BYTES + 1],
            )],
            0x35,
        );
        assert_eq!(huge.status, OutcomeStatus::Revert);
    }

    /// Each object a call rewrites costs a command step and a charge per byte of the object's
    /// new size. A call used to rewrite any number of objects for the price of the command.
    #[test]
    fn writing_to_shared_inputs_is_metered_per_input_and_per_byte() {
        let mut worker = MoveSuiWorker::with_activation_height(Some(0));
        let mut host = MemoryHost::new(100_000_000);
        let who = publisher();
        let (pkg, _) = publish(&mut worker, &mut host, &who, "counter", 0x40);
        let x = create_shared(&mut worker, &mut host, &who, pkg, vec![1; 10], 0x41);
        let y = create_shared(&mut worker, &mut host, &who, pkg, vec![2; 20], 0x43);

        let none = run(
            &mut worker,
            &mut host,
            &who,
            vec![call(pkg, "counter", Vec::new(), vec![9; 5])],
            0x45,
        );
        let one = run(
            &mut worker,
            &mut host,
            &who,
            vec![call(pkg, "counter", vec![x], vec![9; 5])],
            0x46,
        );
        let two = run(
            &mut worker,
            &mut host,
            &who,
            vec![call(pkg, "counter", vec![x, y], vec![9; 5])],
            0x47,
        );
        for out in [&none, &one, &two] {
            assert_eq!(out.status, OutcomeStatus::Success);
        }
        let cost = |current: u64| SUI_CMD_STEP_BGU + (current + 5) * SUI_OBJECT_WRITE_PER_BYTE_BGU;
        // `x` held 10 bytes when `one` ran. It held 15 when `two` ran, and `y` held 20.
        assert_eq!(one.gas_used - none.gas_used, cost(10));
        assert_eq!(two.gas_used - none.gas_used, cost(15) + cost(20));
    }

    #[test]
    fn publish_initial_coin_requires_backing_balance_and_self_merge_rolls_back() {
        let mut worker = MoveSuiWorker::with_activation_height(Some(0));
        let mut host = MemoryHost::new(20_000_000);
        let who = EeIdentity {
            ee: EeId::MOVE_SUI,
            id: vec![0x55; 32],
        };

        // Unfunded PublishPackage with initial_coin_mist > 0 must revert and leave no package.
        let unfunded = run(
            &mut worker,
            &mut host,
            &who,
            vec![SuiPtbCommand::PublishPackage {
                modules: vec![SuiCompiledModule {
                    name: "vault".to_string(),
                    exported_functions: vec!["open".to_string()],
                    bytecode: vec![1, 2, 3, 4],
                }],
                initial_coin_mist: 500,
            }],
            0x90,
        );
        assert_eq!(unfunded.status, OutcomeStatus::Revert);
        assert!(
            read_sui_object(&host, &derive_sui_object_id(&[0x55; 32], &[0x90; 32], 0))
                .expect("read")
                .is_none()
        );

        // Self-merge on a funded coin must revert without doubling balance.
        let (_, coin) = publish(&mut worker, &mut host, &who, "vault", 0x91);
        let self_merge = run(
            &mut worker,
            &mut host,
            &who,
            vec![SuiPtbCommand::MergeCoins {
                primary_coin: coin,
                sources: vec![coin],
            }],
            0x92,
        );
        assert_eq!(self_merge.status, OutcomeStatus::Revert);
        let after = read_sui_object(&host, &coin).expect("read").expect("coin");
        assert_eq!(after.contents, 250u64.to_le_bytes().to_vec());
    }

    #[test]
    fn a_full_function_table_decodes_and_a_repeat_in_it_is_refused() {
        let mut module = SuiCompiledModule {
            name: "wide".to_string(),
            exported_functions: (0..1_024).map(|i| format!("f{i}")).collect(),
            bytecode: vec![1],
        };
        let raw = encode_sui_package_bundle(std::slice::from_ref(&module)).expect("encode");
        assert!(decode_sui_package_bundle(&raw).is_ok());

        let raw = encode_sui_package_bundle(&[module.clone(), module.clone()]).expect("encode");
        assert!(decode_sui_package_bundle(&raw).is_err(), "module twice");

        module.exported_functions[1_023] = "f0".to_string();
        let raw = encode_sui_package_bundle(&[module]).expect("encode");
        assert!(decode_sui_package_bundle(&raw).is_err(), "function twice");
    }

    /// `tx_hash` is a field the sender fills in. Mallory copies it from the owner's waiting
    /// transaction and gets in first; the owner's own publish must still go through.
    #[test]
    fn a_copied_tx_hash_does_not_occupy_another_senders_object_ids() {
        let mut worker = MoveSuiWorker::with_activation_height(Some(0));
        let mut host = MemoryHost::new(100_000_000);
        let mallory = EeIdentity {
            ee: EeId::MOVE_SUI,
            id: vec![0xBB; 32],
        };
        let owner = publisher();
        let (taken, _) = publish(&mut worker, &mut host, &mallory, "counter", 0xD0);
        let (pkg, _) = publish(&mut worker, &mut host, &owner, "counter", 0xD0);
        assert_ne!(taken, pkg);
    }

    #[test]
    fn split_coins_is_metered_per_output_and_refuses_derived_object_id_overwrite() {
        let mut worker = MoveSuiWorker::with_activation_height(Some(0));
        let mut host = MemoryHost::new(20_000_000);
        let who = EeIdentity {
            ee: EeId::MOVE_SUI,
            id: vec![0x66; 32],
        };
        let (_, coin) = publish(&mut worker, &mut host, &who, "fanout", 0xA1);

        // 1. Splitting into 200 zero-mist coins with gas only sufficient for ~3 commands
        // must hit OutOfGas instead of writing 200 state objects for 1 flat step cost.
        let Ok(ptb_bytes) = serde_json::to_vec(&SuiPtb {
            commands: vec![SuiPtbCommand::SplitCoins {
                coin_id: coin,
                amounts_mist: vec![0u64; 200],
            }],
        }) else {
            panic!("encode ptb");
        };
        let Ok(fanout_out) = worker.execute(
            &BlockContext {
                chain_id: BUDLUM_TESTNET_CHAIN_ID,
                height: 10,
                timestamp_ms: 1_793_923_200_000,
            },
            &EeCall {
                kind: EeCallKind::Call,
                caller: who.clone(),
                target: who.clone(),
                value: BudAmount(0),
                input: ptb_bytes,
                gas_limit: SUI_PTB_BASE_BGU + SUI_CMD_STEP_BGU * 4,
                depth: 0,
                tx_hash: [0xA2; 32],
            },
            &mut host,
        ) else {
            panic!("fanout call");
        };
        assert_eq!(
            fanout_out.status,
            OutcomeStatus::OutOfGas,
            "SplitCoins must meter gas per created coin object"
        );

        // 2. Re-minting with an already-used tx_hash must NOT overwrite the existing 250 MIST coin.
        host.balances.insert(who.clone(), 1_000_000_000_000);
        let first = run(
            &mut worker,
            &mut host,
            &who,
            vec![SuiPtbCommand::MintGasCoin { amount_mist: 500 }],
            0xA3,
        );
        assert_eq!(first.status, OutcomeStatus::Success);
        let minted_id = derive_sui_object_id(&[0x66; 32], &[0xA3; 32], 0);

        let overwrite = run(
            &mut worker,
            &mut host,
            &who,
            vec![SuiPtbCommand::MintGasCoin { amount_mist: 1 }],
            0xA3,
        );
        assert_eq!(
            overwrite.status,
            OutcomeStatus::Revert,
            "derived object_id collision must revert instead of overwriting an existing coin"
        );
        let Ok(Some(still_500)) = read_sui_object(&host, &minted_id) else {
            panic!("original coin missing");
        };
        assert_eq!(still_500.contents, 500u64.to_le_bytes().to_vec());
    }

    #[test]
    fn move_call_meters_produced_object_bytes_binds_shared_writer_and_attributes_log_to_caller() {
        let mut worker = MoveSuiWorker::with_activation_height(Some(0));
        let mut host = MemoryHost::new(200_000_000);
        let owner = publisher();
        let mallory = EeIdentity {
            ee: EeId::MOVE_SUI,
            id: vec![0xBB; 32],
        };
        let (pkg, _) = publish(&mut worker, &mut host, &owner, "counter", 0xB0);
        let shared_id = create_shared(&mut worker, &mut host, &owner, pkg, vec![1, 2, 3], 0xB1);

        // 1. MoveCall producing a 4 KiB object + log under a gas limit that only
        // covers the flat command step must return OutOfGas.
        let Ok(large_ptb) = serde_json::to_vec(&SuiPtb {
            commands: vec![call(pkg, "counter", Vec::new(), vec![0xAB; 4_096])],
        }) else {
            panic!("encode large ptb");
        };
        let Ok(oog_out) = worker.execute(
            &BlockContext {
                chain_id: BUDLUM_TESTNET_CHAIN_ID,
                height: 10,
                timestamp_ms: 1_793_923_200_000,
            },
            &EeCall {
                kind: EeCallKind::Call,
                caller: owner.clone(),
                target: owner.clone(),
                value: BudAmount(0),
                input: large_ptb,
                gas_limit: SUI_PTB_BASE_BGU + SUI_CMD_STEP_BGU * 2,
                depth: 0,
                tx_hash: [0xB3; 32],
            },
            &mut host,
        ) else {
            panic!("large MoveCall");
        };
        assert_eq!(
            oog_out.status,
            OutcomeStatus::OutOfGas,
            "MoveCall must meter per-byte gas for produced object and emitted log"
        );

        // 2. A different caller (mallory) must NOT be able to append bytes to
        // owner's shared object without module execution.
        let attack = run(
            &mut worker,
            &mut host,
            &mallory,
            vec![call(pkg, "counter", vec![shared_id], vec![0xDE, 0xAD])],
            0xB4,
        );
        assert_eq!(
            attack.status,
            OutcomeStatus::Revert,
            "unrelated caller must not rewrite another account's shared object"
        );
        assert_eq!(contents(&host, &shared_id), vec![1, 2, 3]);

        // 3. Log attribution: MoveCall log emitter must be sender32, not package_id.
        let logs_before = host.logs.len();
        let ok_call = run(
            &mut worker,
            &mut host,
            &owner,
            vec![call(pkg, "counter", vec![shared_id], vec![0x09])],
            0xB5,
        );
        assert_eq!(ok_call.status, OutcomeStatus::Success);
        assert_eq!(host.logs.len(), logs_before + 1);
        let Some(last_log) = host.logs.last() else {
            panic!("missing MoveCall log");
        };
        assert_eq!(
            last_log.emitter.id, owner.id,
            "MoveCall log emitter must be the calling sender, not the caller-named package"
        );
    }

    #[test]
    fn move_sui_caps_shared_inputs_and_validates_bridge_target_identity() {
        let mut worker = MoveSuiWorker::with_activation_height(Some(0));
        let mut host = MemoryHost::new(200_000_000);
        let owner = publisher();
        let (pkg, _) = publish(&mut worker, &mut host, &owner, "counter", 0xC0);
        let shared_id = create_shared(&mut worker, &mut host, &owner, pkg, vec![1], 0xC1);

        // 1a. Duplicate mutable shared_inputs (&mut aliasing) in a single MoveCall must revert.
        let alias_attack = run(
            &mut worker,
            &mut host,
            &owner,
            vec![call(pkg, "counter", vec![shared_id, shared_id], vec![0x01])],
            0xC2,
        );
        assert_eq!(
            alias_attack.status,
            OutcomeStatus::Revert,
            "MoveCall must reject duplicate mutable shared_input object references"
        );
        assert_eq!(
            alias_attack.output,
            b"duplicate mutable shared_input in MoveCall"
        );

        // 1b. MoveCall with >MAX_SUI_BATCH_ITEMS shared_inputs must revert immediately.
        let flood = run(
            &mut worker,
            &mut host,
            &owner,
            vec![call(
                pkg,
                "counter",
                vec![shared_id; MAX_SUI_BATCH_ITEMS + 1],
                vec![0x01],
            )],
            0xC4,
        );
        assert_eq!(
            flood.status,
            OutcomeStatus::Revert,
            "MoveCall must reject shared_inputs exceeding MAX_SUI_BATCH_ITEMS"
        );
        assert_eq!(
            flood.output,
            b"MoveCall shared_inputs exceeds max batch size"
        );

        // 2. UniversalBridgeCall with empty target identity must revert via EeIdentity::new.
        let bad_bridge = run(
            &mut worker,
            &mut host,
            &owner,
            vec![SuiPtbCommand::UniversalBridgeCall {
                target_ee: EeId::EVM.0,
                target: Vec::new(),
                input: Vec::new(),
                value_mist: 0,
                gas_limit: 10_000,
            }],
            0xC3,
        );
        assert_eq!(
            bad_bridge.status,
            OutcomeStatus::Revert,
            "UniversalBridgeCall must reject empty target identity before dispatching"
        );
    }

    #[test]
    fn sui_package_rejects_duplicate_modules_and_duplicate_or_empty_exports() {
        let dup_mod = encode_sui_package_bundle(&[
            SuiCompiledModule {
                name: "counter".into(),
                exported_functions: vec!["inc".into()],
                bytecode: vec![1],
            },
            SuiCompiledModule {
                name: "counter".into(),
                exported_functions: vec!["dec".into()],
                bytecode: vec![2],
            },
        ])
        .unwrap();
        assert!(
            decode_sui_package_bundle(&dup_mod).is_err(),
            "duplicate Sui module names in one package must be refused"
        );

        let dup_fn = encode_sui_package_bundle(&[SuiCompiledModule {
            name: "counter".into(),
            exported_functions: vec!["inc".into(), "inc".into()],
            bytecode: vec![1],
        }])
        .unwrap();
        assert!(
            decode_sui_package_bundle(&dup_fn).is_err(),
            "duplicate exported function names in Sui module must be refused"
        );
    }

    /// A coin is BUD its owner paid into the vault. There used to be no way to
    /// take it out again.
    #[test]
    fn a_coin_is_redeemed_once_by_its_owner_for_the_bud_behind_it() {
        let mut worker = MoveSuiWorker::with_activation_height(Some(0));
        let mut host = MemoryHost::new(50_000_000);
        let who = publisher();
        let mallory = EeIdentity {
            ee: EeId::MOVE_SUI,
            id: vec![0x66; 32],
        };
        let vault = EeIdentity {
            ee: EeId::MOVE_SUI,
            id: SUI_COIN_VAULT.to_vec(),
        };
        let (package, coin) = publish(&mut worker, &mut host, &who, "counter", 0xA0);
        let paid = 250 * ATTO_PER_MIST;
        assert_eq!(host.balances.get(&vault).copied(), Some(paid));
        assert_eq!(host.balances.get(&who).copied(), Some(0));

        let redeem = |coin_id| vec![SuiPtbCommand::RedeemGasCoin { coin_id }];
        for (caller, target, coin_id, why) in [
            (&mallory, &vault, coin, &b"not coin owner"[..]),
            (&who, &who, coin, b"a coin is redeemed at the coin vault"),
            (&who, &vault, package, b"not coin owner"),
        ] {
            let out = run_at(
                &mut worker,
                &mut host,
                caller,
                target,
                redeem(coin_id),
                0xA1,
            );
            assert_eq!((out.status, &out.output[..]), (OutcomeStatus::Revert, why));
        }
        assert_eq!(host.balances.get(&vault).copied(), Some(paid));

        // Twice in one block of commands: the second finds no coin, and both
        // are taken back.
        let twice = [redeem(coin), redeem(coin)].concat();
        let out = run_at(&mut worker, &mut host, &who, &vault, twice, 0xA2);
        assert_eq!(out.output, b"coin not found");
        assert_eq!(host.balances.get(&vault).copied(), Some(paid));

        let out = run_at(&mut worker, &mut host, &who, &vault, redeem(coin), 0xA3);
        assert_eq!(out.status, OutcomeStatus::Success);
        assert_eq!(host.balances.get(&vault).copied(), Some(0));
        assert_eq!(host.balances.get(&who).copied(), Some(paid));
        let out = run_at(&mut worker, &mut host, &who, &vault, redeem(coin), 0xA4);
        assert_eq!(out.output, b"coin not found");
    }
}
