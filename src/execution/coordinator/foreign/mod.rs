//! Foreign Compatibility Lane envelopes, classical account isolation, `Adopt`,
//! and Quantum Alert Level gating (sections 8.4.1, 8.4.2, and 8.6.2).
//! Convenience: exposed for CLI, RPC, SDK, and multi-VM runtime callers.

pub mod aptos;
pub mod cosmos;
pub mod ethereum;
pub mod solana;
pub mod sui;

#[cfg(test)]
mod foreign_tests;

use crate::core::account::{
    AccountState, BudEnvUnit, ATTOS_PER_ATOM, ATTOS_PER_LAMPORT, ATTOS_PER_OCTA,
};
use crate::core::address::Address;
use crate::core::hash::hash_fields_bytes;
use crate::core::shared::Shared;
use crate::crypto::secp256k1_recover::recover_address;
use crate::execution::coordinator::alias::{
    derive_evm_alias, derive_foreign_account, derive_foreign_cosmos_bech32, derive_move_alias,
    derive_svm_alias, derive_wasm_alias, AccountQuantumClass, ForeignScheme,
};
use crate::execution::coordinator::foreign::aptos::{
    aptos_ed25519_address, decode_aptos_tx, AptosEnvelopeError, AptosPayloadKind, DecodedAptosTx,
    BUDLUM_APTOS_CHAIN_ID,
};
use crate::execution::coordinator::foreign::cosmos::{
    cosmos_addr20_from_compressed_pubkey, decode_cosmos_tx, decode_msg_send_endpoints,
    CosmosEnvelopeError, DecodedCosmosTx, BUDLUM_COSMOS_CHAIN_ID,
};
use crate::execution::coordinator::foreign::ethereum::{
    decode_ethereum_tx, DecodedEthereumTx, EthereumEnvelopeError, BUDLUM_EVM_CHAIN_ID,
};
use crate::execution::coordinator::foreign::solana::{
    decode_solana_tx, DecodedSolanaTx, SolanaEnvelopeError, MAX_SOLANA_BLOCKHASH_WINDOW,
};
use crate::execution::coordinator::state::ExecutionState;
use budlum_uel_abi::EeId;
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use k256::ecdsa::{Signature as SecpSig, VerifyingKey as SecpVerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Quantum Alert Level governing the foreign Compatibility Lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[repr(u8)]
pub enum QuantumAlertLevel {
    /// Level 0: Compatibility Lane open.
    #[default]
    Level0Open = 0,
    /// Level 1 (Advisory): open; wallet and explorer emit migration warnings.
    Level1Advisory = 1,
    /// Level 2 (Restricted): only direct transfer to a PQ native account and `Adopt` accepted.
    Level2Restricted = 2,
    /// Level 3 (Isolated): only `Adopt` accepted; all other foreign transactions refused.
    Level3Isolated = 3,
}

impl From<crate::security::quantum_canary::AlarmLevel> for QuantumAlertLevel {
    fn from(level: crate::security::quantum_canary::AlarmLevel) -> Self {
        use crate::security::quantum_canary::AlarmLevel;
        match level {
            AlarmLevel::Clear => Self::Level0Open,
            AlarmLevel::Watch => Self::Level1Advisory,
            AlarmLevel::Restrict => Self::Level2Restricted,
            AlarmLevel::Isolate => Self::Level3Isolated,
        }
    }
}

/// Classification of what a foreign transaction intends to do under Quantum Alert rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ForeignIntentKind {
    /// General contract call, deployment, or classical-to-classical transfer.
    GeneralExecution,
    /// Pure value transfer from the foreign account's own balance to a PQ native account.
    TransferToNativePq,
    /// One-time `Adopt` migration of all holdings to a PQ native account.
    Adopt,
}

impl ForeignIntentKind {
    const fn of_envelope(is_rescue: bool) -> Self {
        if is_rescue {
            Self::TransferToNativePq
        } else {
            Self::GeneralExecution
        }
    }
}

/// Moves the attoBUD of a direct transfer to a PQ account. An account that
/// cannot pay keeps its nonce: nothing of the envelope is applied.
fn pay_pq_rescue(
    account_state: &mut AccountState,
    sender: &Address,
    rescue: Option<(Address, u128)>,
    unit: BudEnvUnit,
) -> Result<(), ForeignAdmissionError> {
    let Some((recipient, attos)) = rescue else {
        return Ok(());
    };
    account_state
        .transfer_attos_in_unit(sender, &recipient, attos, unit)
        .map_err(ForeignAdmissionError::InvalidDirectPqRecipient)
}

/// Foreign Compatibility Lane transaction variants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ForeignTx {
    /// Raw RLP Ethereum transaction (`chain_id = 45261`, types `0`, `1`, `2`, `4`).
    Ethereum {
        raw_rlp: Vec<u8>,
        /// Set when `to` is the registered EVM alias of a PQ native account with empty `data`.
        direct_native_pq_recipient: Option<Address>,
    },
    /// Wire-encoded Solana legacy or `v0` transaction.
    Solana {
        raw_wire: Vec<u8>,
        direct_native_pq_recipient: Option<Address>,
    },
    /// BCS-encoded Aptos `SignedTransaction` (`chain_id = 205`).
    Aptos {
        raw_bcs: Vec<u8>,
        direct_native_pq_recipient: Option<Address>,
    },
    /// Protobuf-encoded `cosmos.tx.v1beta1.TxRaw` (`chain_id = "budlum-testnet-1"`).
    Cosmos {
        tx_raw_bytes: Vec<u8>,
        chain_id: String,
        account_number: u64,
        direct_native_pq_recipient: Option<Address>,
    },
    /// Dual-signed one-time migration from a foreign account to a PQ native account.
    Adopt(AdoptForeignAccountTx),
}

/// Classical proof accompanying [`AdoptForeignAccountTx`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClassicalAdoptProof {
    /// 65-byte `r || s || v` recoverable secp256k1 signature over `adopt_signing_digest`.
    EthereumSecp256k1 { signature65: Vec<u8> },
    /// 33-byte compressed secp256k1 pubkey + 64-byte low-`s` signature.
    CosmosSecp256k1 {
        compressed_pubkey33: Vec<u8>,
        signature64: Vec<u8>,
    },
    /// 64-byte Ed25519 signature by the 32-byte Solana public key (`local_id`).
    SolanaEd25519 { signature64: Vec<u8> },
    /// 32-byte Ed25519 pubkey (deriving `local_id`) + 64-byte Ed25519 signature.
    AptosEd25519 {
        pubkey32: [u8; 32],
        signature64: Vec<u8>,
    },
}

/// Dual-signed `Adopt` transaction migrating all holdings of a foreign account
/// to a post-quantum native Budlum account in a single irreversible step (8.4.2 rule 7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdoptForeignAccountTx {
    pub scheme: ForeignScheme,
    pub local_id: Vec<u8>,
    pub native_pq_target: Address,
    /// The target account's encoded
    /// [`crate::crypto::auth_policy::PolicyOpening`] while it has no policy
    /// (or to carry its lattice key); empty otherwise.
    pub policy_keys: Vec<u8>,
    /// The target account's `FULL` policy witness over
    /// `adopt_signing_digest` under `BDLM/ADOPT_FOREIGN/V1`.
    pub policy_signature: Vec<u8>,
    pub classical_proof: ClassicalAdoptProof,
    pub chain_id: u64,
}

/// Canonical digest signed by both the foreign key and the target account's policy.
#[must_use]
pub(crate) fn adopt_signing_digest(
    scheme: ForeignScheme,
    local_id: &[u8],
    native_pq_target: &Address,
    chain_id: u64,
) -> [u8; 32] {
    hash_fields_bytes(&[
        crate::crypto::ctx::ADOPT_FOREIGN_V1,
        &[scheme as u8],
        local_id,
        &native_pq_target.0,
        &chain_id.to_le_bytes(),
    ])
}

/// Per-account record tracked in [`ForeignLaneState`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForeignAccountRecord {
    pub budlum_address: Address,
    pub scheme: ForeignScheme,
    pub local_id: Vec<u8>,
    pub quantum_class: AccountQuantumClass,
    pub account_number: u64,
    pub next_nonce: u64,
    pub adopted_into: Option<Address>,
}

mod serde_sig64_set {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::collections::BTreeSet;

    pub fn serialize<S: Serializer>(
        set: &BTreeSet<[u8; 64]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let hexs: Vec<String> = set.iter().map(hex::encode).collect();
        hexs.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<BTreeSet<[u8; 64]>, D::Error> {
        let hexs = Vec::<String>::deserialize(deserializer)?;
        let mut out = BTreeSet::new();
        for h in hexs {
            let raw = hex::decode(h.strip_prefix("0x").unwrap_or(&h))
                .map_err(serde::de::Error::custom)?;
            let arr: [u8; 64] = raw
                .try_into()
                .map_err(|_| serde::de::Error::custom("expected 64-byte signature"))?;
            out.insert(arr);
        }
        Ok(out)
    }
}

mod serde_sig64_map {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::collections::BTreeMap;

    pub fn serialize<S: Serializer>(
        map: &BTreeMap<[u8; 32], Vec<[u8; 64]>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let str_map: BTreeMap<String, Vec<String>> = map
            .iter()
            .map(|(k, v)| (hex::encode(k), v.iter().map(hex::encode).collect()))
            .collect();
        str_map.serialize(serializer)
    }

    type SigWindowMap = BTreeMap<[u8; 32], Vec<[u8; 64]>>;

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<SigWindowMap, D::Error> {
        let str_map = BTreeMap::<String, Vec<String>>::deserialize(deserializer)?;
        let mut out = BTreeMap::new();
        for (k, vals) in str_map {
            let kb = hex::decode(k.strip_prefix("0x").unwrap_or(&k))
                .map_err(serde::de::Error::custom)?;
            let karr: [u8; 32] = kb
                .try_into()
                .map_err(|_| serde::de::Error::custom("expected 32-byte blockhash"))?;
            let mut sigs = Vec::with_capacity(vals.len());
            for v in vals {
                let vb = hex::decode(v.strip_prefix("0x").unwrap_or(&v))
                    .map_err(serde::de::Error::custom)?;
                let varr: [u8; 64] = vb
                    .try_into()
                    .map_err(|_| serde::de::Error::custom("expected 64-byte signature"))?;
                sigs.push(varr);
            }
            out.insert(karr, sigs);
        }
        Ok(out)
    }
}

/// Stateful admission and replay ledger for the foreign Compatibility Lane.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForeignLaneState {
    pub quantum_alert_level: QuantumAlertLevel,
    pub next_cosmos_account_number: u64,
    pub accounts: BTreeMap<Address, ForeignAccountRecord>,
    pub recent_blockhashes: VecDeque<[u8; 32]>,
    #[serde(with = "serde_sig64_set")]
    pub seen_solana_signatures: BTreeSet<[u8; 64]>,
    /// Tracks Solana signatures per finalized blockhash for bounded eviction.
    #[serde(default, with = "serde_sig64_map")]
    pub solana_sigs_by_blockhash: BTreeMap<[u8; 32], Vec<[u8; 64]>>,
    /// Native post-quantum accounts proven on chain. A recipient absent from
    /// this set is not a PQ target, so the direct-PQ guard fails closed.
    /// Shared between copies of the state: it grows by every account that
    /// calls a contract once.
    #[serde(default)]
    pub native_pq_accounts: Shared<BTreeSet<Address>>,
}

/// Verified outcome of admitting a [`ForeignTx`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifiedForeignOutcome {
    Ethereum {
        budlum_sender: Address,
        decoded: DecodedEthereumTx,
        advisory_warning: bool,
    },
    Solana {
        budlum_sender: Address,
        decoded: DecodedSolanaTx,
        advisory_warning: bool,
    },
    Aptos {
        budlum_sender: Address,
        decoded: DecodedAptosTx,
        advisory_warning: bool,
    },
    Cosmos {
        budlum_sender: Address,
        decoded: DecodedCosmosTx,
        advisory_warning: bool,
    },
    Adopted {
        foreign_address: Address,
        native_pq_target: Address,
        moved_atoms: u64,
        moved_frac_attos: u64,
    },
}

/// Deterministic admission / isolation error on the foreign Compatibility Lane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForeignAdmissionError {
    Ethereum(EthereumEnvelopeError),
    Solana(SolanaEnvelopeError),
    Aptos(AptosEnvelopeError),
    Cosmos(CosmosEnvelopeError),
    AliasCollision,
    NonceMismatch { expected: u64, got: u64 },
    AccountNumberMismatch { expected: u64, got: u64 },
    ClosedByQuantumAlert(QuantumAlertLevel),
    PqHoldingsProtected,
    AccountAlreadyAdopted(Address),
    InvalidAdoptProof(String),
    InvalidDirectPqRecipient(String),
    WrongAdoptChainId { expected: u64, got: u64 },
}

impl std::fmt::Display for ForeignAdmissionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ethereum(e) => write!(f, "{e}"),
            Self::Solana(e) => write!(f, "{e}"),
            Self::Aptos(e) => write!(f, "{e}"),
            Self::Cosmos(e) => write!(f, "{e}"),
            Self::AliasCollision => {
                write!(f, "foreign sender collides with a registered native alias")
            }
            Self::NonceMismatch { expected, got } => {
                write!(
                    f,
                    "foreign nonce/sequence mismatch: expected {expected}, got {got}"
                )
            }
            Self::AccountNumberMismatch { expected, got } => {
                write!(
                    f,
                    "Cosmos account_number mismatch: expected {expected}, got {got}"
                )
            }
            Self::ClosedByQuantumAlert(lvl) => {
                write!(
                    f,
                    "foreign envelope refused under quantum alert level {}",
                    *lvl as u8
                )
            }
            Self::PqHoldingsProtected => {
                write!(
                    f,
                    "classical foreign account cannot touch post-quantum holdings"
                )
            }
            Self::AccountAlreadyAdopted(dst) => {
                write!(f, "foreign account was already adopted into {dst}")
            }
            Self::InvalidAdoptProof(m) => write!(f, "invalid Adopt proof: {m}"),
            Self::InvalidDirectPqRecipient(m) => {
                write!(f, "invalid direct native PQ recipient: {m}")
            }
            Self::WrongAdoptChainId { expected, got } => {
                write!(f, "wrong Adopt chain_id: expected {expected}, got {got}")
            }
        }
    }
}

impl ForeignLaneState {
    /// The bytes the execution root commits to for the lane: every field in
    /// order, each list opened with its count and each byte string with its
    /// length, so two lanes never share their bytes. Written out by hand, for
    /// a serializer returns a `Result` and a root has no room for a failure.
    pub(in crate::execution::coordinator) fn root_bytes(&self) -> Vec<u8> {
        let Self {
            quantum_alert_level,
            next_cosmos_account_number,
            accounts,
            recent_blockhashes,
            seen_solana_signatures,
            solana_sigs_by_blockhash,
            native_pq_accounts,
        } = self;
        fn count(out: &mut Vec<u8>, len: usize) {
            out.extend_from_slice(&(len as u64).to_le_bytes());
        }
        let mut out = vec![*quantum_alert_level as u8];
        out.extend_from_slice(&next_cosmos_account_number.to_le_bytes());
        count(&mut out, accounts.len());
        for (address, record) in accounts {
            let ForeignAccountRecord {
                budlum_address,
                scheme,
                local_id,
                quantum_class,
                account_number,
                next_nonce,
                adopted_into,
            } = record;
            out.extend_from_slice(&address.0);
            out.extend_from_slice(&budlum_address.0);
            out.push(*scheme as u8);
            count(&mut out, local_id.len());
            out.extend_from_slice(local_id);
            out.push(match quantum_class {
                AccountQuantumClass::PostQuantum => 0,
                AccountQuantumClass::Classical => 1,
                AccountQuantumClass::Contract => 2,
            });
            out.extend_from_slice(&account_number.to_le_bytes());
            out.extend_from_slice(&next_nonce.to_le_bytes());
            out.push(u8::from(adopted_into.is_some()));
            if let Some(heir) = adopted_into {
                out.extend_from_slice(&heir.0);
            }
        }
        count(&mut out, recent_blockhashes.len());
        for hash in recent_blockhashes {
            out.extend_from_slice(hash);
        }
        count(&mut out, seen_solana_signatures.len());
        for signature in seen_solana_signatures {
            out.extend_from_slice(signature);
        }
        count(&mut out, solana_sigs_by_blockhash.len());
        for (hash, signatures) in solana_sigs_by_blockhash {
            out.extend_from_slice(hash);
            count(&mut out, signatures.len());
            for signature in signatures {
                out.extend_from_slice(signature);
            }
        }
        count(&mut out, native_pq_accounts.len());
        for address in native_pq_accounts.iter() {
            out.extend_from_slice(&address.0);
        }
        out
    }

    /// Creates an open (Level 0) foreign Compatibility Lane state.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records `address` as a proven native post-quantum account. Only recorded
    /// addresses may be the target of a direct PQ transfer.
    pub fn register_native_pq_account(&mut self, address: Address) {
        // The set is copied on a write, so a known account writes nothing.
        if !self.native_pq_accounts.contains(&address) {
            self.native_pq_accounts.insert(address);
        }
    }

    fn validate_ethereum_pq_rescue(
        &self,
        decoded: &DecodedEthereumTx,
        pq_dst: &Address,
    ) -> Result<u128, ForeignAdmissionError> {
        self.ensure_direct_pq_target(pq_dst)?;
        let expected_to = derive_evm_alias(pq_dst);
        if decoded.tx_type == 4
            || !decoded.authorization_list.is_empty()
            || !decoded.data.is_empty()
            || decoded.to != Some(expected_to)
        {
            return Err(ForeignAdmissionError::InvalidDirectPqRecipient(
                String::from("signed Ethereum recipient/data/type mismatch with PQ alias"),
            ));
        }
        Ok(decoded.value_wei)
    }

    fn validate_solana_pq_rescue(
        &self,
        decoded: &DecodedSolanaTx,
        pq_dst: &Address,
    ) -> Result<u128, ForeignAdmissionError> {
        self.ensure_direct_pq_target(pq_dst)?;
        if !decoded.address_table_lookups.is_empty() || decoded.num_required_signatures != 1 {
            return Err(ForeignAdmissionError::InvalidDirectPqRecipient(
                String::from("Solana direct PQ rescue forbids lookup tables and co-signers"),
            ));
        }
        let (expected_svm, _) =
            derive_svm_alias(pq_dst).map_err(ForeignAdmissionError::InvalidDirectPqRecipient)?;
        let ix = decoded.instructions.first().ok_or_else(|| {
            ForeignAdmissionError::InvalidDirectPqRecipient(String::from(
                "empty Solana instructions for direct PQ transfer",
            ))
        })?;
        let prog = decoded
            .account_keys
            .get(usize::from(ix.program_id_index))
            .copied();
        let src_key = ix
            .accounts
            .first()
            .copied()
            .and_then(|i| decoded.account_keys.get(usize::from(i)).copied());
        let dst_key = ix
            .accounts
            .get(1)
            .copied()
            .and_then(|i| decoded.account_keys.get(usize::from(i)).copied());
        let lamports = ix
            .data
            .get(4..)
            .and_then(|raw| <[u8; 8]>::try_from(raw).ok())
            .map_or(0, u64::from_le_bytes);
        let is_sys_transfer = decoded.instructions.len() == 1
            && ix.accounts.len() == 2
            && prog == Some([0u8; 32])
            && src_key == Some(decoded.fee_payer)
            && dst_key == Some(expected_svm)
            && ix.data.len() == 12
            && ix.data.get(..4) == Some(&2u32.to_le_bytes());
        if !is_sys_transfer {
            return Err(ForeignAdmissionError::InvalidDirectPqRecipient(
                String::from(
                    "Solana tx is not a direct System transfer from fee_payer to PQ alias",
                ),
            ));
        }
        Ok(u128::from(lamports).saturating_mul(ATTOS_PER_LAMPORT))
    }

    fn validate_aptos_pq_rescue(
        &self,
        decoded: &DecodedAptosTx,
        pq_dst: &Address,
    ) -> Result<u128, ForeignAdmissionError> {
        self.ensure_direct_pq_target(pq_dst)?;
        let expected_move = derive_move_alias(pq_dst);
        let mut framework = [0u8; 32];
        framework[31] = 1;
        let octas = match &decoded.payload {
            AptosPayloadKind::EntryFunction {
                module_address,
                module_name,
                function_name,
                args_bcs,
            } if *module_address == framework
                && matches!(
                    (module_name.as_str(), function_name.as_str()),
                    ("aptos_account", "transfer") | ("coin", "transfer")
                )
                && args_bcs.len() == 40
                && args_bcs
                    .get(..32)
                    .and_then(|r| <[u8; 32]>::try_from(r).ok())
                    == Some(expected_move) =>
            {
                args_bcs
                    .get(32..)
                    .and_then(|raw| <[u8; 8]>::try_from(raw).ok())
                    .map(u64::from_le_bytes)
            }
            _ => None,
        };
        let Some(octas) = octas else {
            return Err(ForeignAdmissionError::InvalidDirectPqRecipient(
                String::from("Aptos payload is not a canonical 40-byte transfer to PQ Move alias"),
            ));
        };
        Ok(u128::from(octas).saturating_mul(ATTOS_PER_OCTA))
    }

    fn validate_cosmos_pq_rescue(
        &self,
        decoded: &DecodedCosmosTx,
        sender_bech32: &str,
        pq_dst: &Address,
    ) -> Result<u128, ForeignAdmissionError> {
        self.ensure_direct_pq_target(pq_dst)?;
        let expected_wasm = derive_wasm_alias(pq_dst);
        let only_msg_send = decoded.message_types.len() == 1
            && decoded.message_types.first().map(String::as_str)
                == Some("/cosmos.bank.v1beta1.MsgSend");
        let endpoints = decoded
            .message_payloads
            .first()
            .and_then(|payload| decode_msg_send_endpoints(payload));
        let ubud = match endpoints {
            Some((from, to, coins))
                if only_msg_send
                    && from == sender_bech32
                    && to == expected_wasm
                    && coins.len() <= 1 =>
            {
                match coins.first() {
                    None => Some(0),
                    Some(coin)
                        if coin.denom == "ubud"
                            && coin.amount.bytes().all(|b| b.is_ascii_digit()) =>
                    {
                        coin.amount.parse::<u128>().ok()
                    }
                    Some(_) => None,
                }
            }
            _ => None,
        };
        ubud.and_then(|amount| amount.checked_mul(u128::from(ATTOS_PER_ATOM)))
            .ok_or_else(|| {
                ForeignAdmissionError::InvalidDirectPqRecipient(String::from(
                    "Cosmos tx is not a direct sender-bound ubud MsgSend to PQ WASM alias",
                ))
            })
    }

    /// Validates a foreign envelope against read-only state without cloning
    /// [`AccountState`] or mutating nonces (`a5e532e0`).
    pub fn validate_envelope_readonly(
        &self,
        exec_state: &ExecutionState,
        tx: &ForeignTx,
        now_timestamp_secs: u64,
    ) -> Result<[u8; 32], ForeignAdmissionError> {
        if self.quantum_alert_level == QuantumAlertLevel::Level3Isolated {
            return Err(ForeignAdmissionError::ClosedByQuantumAlert(
                self.quantum_alert_level,
            ));
        }
        match tx {
            ForeignTx::Ethereum {
                raw_rlp,
                direct_native_pq_recipient,
            } => {
                let decoded = decode_ethereum_tx(raw_rlp, BUDLUM_EVM_CHAIN_ID)
                    .map_err(ForeignAdmissionError::Ethereum)?;
                exec_state
                    .check_evm_alias_collision(&decoded.sender)
                    .map_err(|_| ForeignAdmissionError::AliasCollision)?;
                let rescue = match direct_native_pq_recipient {
                    Some(pq_dst) => {
                        Some((*pq_dst, self.validate_ethereum_pq_rescue(&decoded, pq_dst)?))
                    }
                    None => None,
                };
                let _ =
                    self.ensure_alert_allows(ForeignIntentKind::of_envelope(rescue.is_some()))?;
                let (_, _, expected_nonce) = self.foreign_account_expectation(
                    ForeignScheme::EthereumSecp256k1,
                    &decoded.sender,
                )?;
                if decoded.nonce != expected_nonce || expected_nonce == u64::MAX {
                    return Err(ForeignAdmissionError::NonceMismatch {
                        expected: expected_nonce,
                        got: decoded.nonce,
                    });
                }
                Ok(decoded.tx_hash)
            }
            ForeignTx::Cosmos {
                tx_raw_bytes,
                chain_id,
                account_number,
                direct_native_pq_recipient,
            } => {
                let decoded = decode_cosmos_tx(
                    tx_raw_bytes,
                    chain_id,
                    *account_number,
                    BUDLUM_COSMOS_CHAIN_ID,
                )
                .map_err(ForeignAdmissionError::Cosmos)?;
                let cosmos_bech32 = derive_foreign_cosmos_bech32(&decoded.sender_addr20);
                if exec_state.has_registered_alias_collision(EeId::WASM, cosmos_bech32.as_bytes()) {
                    return Err(ForeignAdmissionError::AliasCollision);
                }
                let rescue = match direct_native_pq_recipient {
                    Some(pq_dst) => Some((
                        *pq_dst,
                        self.validate_cosmos_pq_rescue(&decoded, &cosmos_bech32, pq_dst)?,
                    )),
                    None => None,
                };
                let _ =
                    self.ensure_alert_allows(ForeignIntentKind::of_envelope(rescue.is_some()))?;
                let (_, expected_acc_num, expected_nonce) = self.foreign_account_expectation(
                    ForeignScheme::CosmosSecp256k1,
                    &decoded.sender_addr20,
                )?;
                if *account_number != expected_acc_num {
                    return Err(ForeignAdmissionError::AccountNumberMismatch {
                        expected: expected_acc_num,
                        got: *account_number,
                    });
                }
                if decoded.sequence != expected_nonce || expected_nonce == u64::MAX {
                    return Err(ForeignAdmissionError::NonceMismatch {
                        expected: expected_nonce,
                        got: decoded.sequence,
                    });
                }
                Ok(decoded.tx_hash)
            }
            ForeignTx::Aptos {
                raw_bcs,
                direct_native_pq_recipient,
            } => {
                let decoded = decode_aptos_tx(raw_bcs, BUDLUM_APTOS_CHAIN_ID, now_timestamp_secs)
                    .map_err(ForeignAdmissionError::Aptos)?;
                if exec_state.has_registered_alias_collision(EeId::MOVE, &decoded.sender) {
                    return Err(ForeignAdmissionError::AliasCollision);
                }
                let rescue = match direct_native_pq_recipient {
                    Some(pq_dst) => {
                        Some((*pq_dst, self.validate_aptos_pq_rescue(&decoded, pq_dst)?))
                    }
                    None => None,
                };
                let _ =
                    self.ensure_alert_allows(ForeignIntentKind::of_envelope(rescue.is_some()))?;
                let (_, _, expected_nonce) =
                    self.foreign_account_expectation(ForeignScheme::Aptos, &decoded.sender)?;
                if decoded.sequence_number != expected_nonce || expected_nonce == u64::MAX {
                    return Err(ForeignAdmissionError::NonceMismatch {
                        expected: expected_nonce,
                        got: decoded.sequence_number,
                    });
                }
                Ok(decoded.tx_hash)
            }
            ForeignTx::Solana {
                raw_wire,
                direct_native_pq_recipient,
            } => {
                let decoded = decode_solana_tx(raw_wire).map_err(ForeignAdmissionError::Solana)?;
                if exec_state.has_registered_alias_collision(EeId::SVM, &decoded.fee_payer) {
                    return Err(ForeignAdmissionError::AliasCollision);
                }
                if !self.recent_blockhashes.contains(&decoded.recent_blockhash) {
                    return Err(ForeignAdmissionError::Solana(
                        SolanaEnvelopeError::UnknownOrExpiredBlockhash,
                    ));
                }
                if self
                    .seen_solana_signatures
                    .contains(&decoded.fee_payer_signature)
                {
                    return Err(ForeignAdmissionError::Solana(
                        SolanaEnvelopeError::ReplayedSignature,
                    ));
                }
                let rescue = match direct_native_pq_recipient {
                    Some(pq_dst) => {
                        Some((*pq_dst, self.validate_solana_pq_rescue(&decoded, pq_dst)?))
                    }
                    None => None,
                };
                let _ =
                    self.ensure_alert_allows(ForeignIntentKind::of_envelope(rescue.is_some()))?;
                Ok(decoded.tx_hash)
            }
            ForeignTx::Adopt(_) => Err(ForeignAdmissionError::InvalidAdoptProof(String::from(
                "Adopt requires native submission",
            ))),
        }
    }

    /// Pushes a finalized Budlum block hash into the 150-block Solana window,
    /// evicting replay-cache signatures tied to expired blockhashes.
    pub fn record_blockhash(&mut self, blockhash: [u8; 32]) {
        if blockhash == [0u8; 32] || self.recent_blockhashes.contains(&blockhash) {
            return;
        }
        if self.recent_blockhashes.len() >= MAX_SOLANA_BLOCKHASH_WINDOW {
            if let Some(evicted) = self.recent_blockhashes.pop_front() {
                if let Some(sigs) = self.solana_sigs_by_blockhash.remove(&evicted) {
                    for sig in sigs {
                        self.seen_solana_signatures.remove(&sig);
                    }
                }
            }
        }
        self.recent_blockhashes.push_back(blockhash);
    }

    /// Returns the quantum class of `address` (`PostQuantum` only if explicitly
    /// proven/registered as a native PQ account; `Classical` for foreign accounts
    /// and unknown/unregistered addresses so direct-PQ and holding guards fail closed).
    #[must_use]
    pub fn quantum_class_of(&self, address: &Address) -> AccountQuantumClass {
        if let Some(rec) = self.accounts.get(address) {
            return rec.quantum_class;
        }
        if self.native_pq_accounts.contains(address) {
            return AccountQuantumClass::PostQuantum;
        }
        AccountQuantumClass::Classical
    }

    /// Enforces the holding-isolation rule: a classical foreign account may only
    /// mutate classical holdings and may never debit or mutate a PQ account's holdings.
    pub fn authorize_holding_access(
        &self,
        actor: &Address,
        holding_owner: &Address,
    ) -> Result<(), ForeignAdmissionError> {
        let actor_class = self.quantum_class_of(actor);
        let owner_class = self.quantum_class_of(holding_owner);
        if !actor_class.may_touch(owner_class) {
            return Err(ForeignAdmissionError::PqHoldingsProtected);
        }
        if actor_class == AccountQuantumClass::Classical && actor != holding_owner {
            return Err(ForeignAdmissionError::PqHoldingsProtected);
        }
        Ok(())
    }

    fn ensure_alert_allows(
        &self,
        intent: ForeignIntentKind,
    ) -> Result<bool, ForeignAdmissionError> {
        match (self.quantum_alert_level, intent) {
            (QuantumAlertLevel::Level0Open, _) => Ok(false),
            (QuantumAlertLevel::Level1Advisory, _) => Ok(true),
            (
                QuantumAlertLevel::Level2Restricted,
                ForeignIntentKind::TransferToNativePq | ForeignIntentKind::Adopt,
            ) => Ok(true),
            (QuantumAlertLevel::Level2Restricted, ForeignIntentKind::GeneralExecution) => Err(
                ForeignAdmissionError::ClosedByQuantumAlert(self.quantum_alert_level),
            ),
            (QuantumAlertLevel::Level3Isolated, ForeignIntentKind::Adopt) => Ok(true),
            (QuantumAlertLevel::Level3Isolated, _) => Err(
                ForeignAdmissionError::ClosedByQuantumAlert(self.quantum_alert_level),
            ),
        }
    }

    fn ensure_direct_pq_target(&self, pq_dst: &Address) -> Result<(), ForeignAdmissionError> {
        if !self.native_pq_accounts.contains(pq_dst)
            || self.quantum_class_of(pq_dst) != AccountQuantumClass::PostQuantum
        {
            return Err(ForeignAdmissionError::InvalidDirectPqRecipient(
                String::from("target is not a registered post-quantum native account"),
            ));
        }
        Ok(())
    }

    fn foreign_account_expectation(
        &self,
        scheme: ForeignScheme,
        local_id: &[u8],
    ) -> Result<(Address, u64, u64), ForeignAdmissionError> {
        let addr = derive_foreign_account(scheme, local_id);
        if let Some(existing) = self.accounts.get(&addr) {
            if let Some(dst) = existing.adopted_into {
                return Err(ForeignAdmissionError::AccountAlreadyAdopted(dst));
            }
            return Ok((addr, existing.account_number, existing.next_nonce));
        }
        let acc_num = if scheme == ForeignScheme::CosmosSecp256k1 {
            self.next_cosmos_account_number
        } else {
            0
        };
        Ok((addr, acc_num, 0))
    }

    fn upsert_foreign_account(
        &mut self,
        scheme: ForeignScheme,
        local_id: &[u8],
    ) -> Result<&mut ForeignAccountRecord, ForeignAdmissionError> {
        let addr = derive_foreign_account(scheme, local_id);
        if let Some(existing) = self.accounts.get(&addr) {
            if let Some(dst) = existing.adopted_into {
                return Err(ForeignAdmissionError::AccountAlreadyAdopted(dst));
            }
        }
        if !self.accounts.contains_key(&addr) {
            let acc_num = if scheme == ForeignScheme::CosmosSecp256k1 {
                let n = self.next_cosmos_account_number;
                self.next_cosmos_account_number = self.next_cosmos_account_number.saturating_add(1);
                n
            } else {
                0
            };
            self.accounts.insert(
                addr,
                ForeignAccountRecord {
                    budlum_address: addr,
                    scheme,
                    local_id: local_id.to_vec(),
                    quantum_class: AccountQuantumClass::Classical,
                    account_number: acc_num,
                    next_nonce: 0,
                    adopted_into: None,
                },
            );
        }
        self.accounts
            .get_mut(&addr)
            .ok_or_else(|| ForeignAdmissionError::InvalidAdoptProof(String::from("missing record")))
    }

    /// Admits and applies a [`ForeignTx`] against `account_state`.
    pub fn process_foreign_tx(
        &mut self,
        tx: &ForeignTx,
        account_state: &mut AccountState,
        now_timestamp_secs: u64,
    ) -> Result<VerifiedForeignOutcome, ForeignAdmissionError> {
        match tx {
            ForeignTx::Ethereum {
                raw_rlp,
                direct_native_pq_recipient,
            } => {
                let decoded = decode_ethereum_tx(raw_rlp, BUDLUM_EVM_CHAIN_ID)
                    .map_err(ForeignAdmissionError::Ethereum)?;
                account_state
                    .execution_state
                    .check_evm_alias_collision(&decoded.sender)
                    .map_err(|_| ForeignAdmissionError::AliasCollision)?;
                let rescue = match direct_native_pq_recipient {
                    Some(pq_dst) => {
                        Some((*pq_dst, self.validate_ethereum_pq_rescue(&decoded, pq_dst)?))
                    }
                    None => None,
                };
                let advisory_warning =
                    self.ensure_alert_allows(ForeignIntentKind::of_envelope(rescue.is_some()))?;
                let (budlum_sender, _, expected_nonce) = self.foreign_account_expectation(
                    ForeignScheme::EthereumSecp256k1,
                    &decoded.sender,
                )?;
                let Some(next_nonce) = expected_nonce.checked_add(1) else {
                    return Err(ForeignAdmissionError::NonceMismatch {
                        expected: expected_nonce,
                        got: decoded.nonce,
                    });
                };
                if decoded.nonce != expected_nonce {
                    return Err(ForeignAdmissionError::NonceMismatch {
                        expected: expected_nonce,
                        got: decoded.nonce,
                    });
                }
                pay_pq_rescue(account_state, &budlum_sender, rescue, BudEnvUnit::EvmWei)?;
                let rec =
                    self.upsert_foreign_account(ForeignScheme::EthereumSecp256k1, &decoded.sender)?;
                rec.next_nonce = next_nonce;
                Ok(VerifiedForeignOutcome::Ethereum {
                    budlum_sender,
                    decoded,
                    advisory_warning,
                })
            }
            ForeignTx::Solana {
                raw_wire,
                direct_native_pq_recipient,
            } => {
                let decoded = decode_solana_tx(raw_wire).map_err(ForeignAdmissionError::Solana)?;
                if account_state
                    .execution_state
                    .has_registered_alias_collision(EeId::SVM, &decoded.fee_payer)
                {
                    return Err(ForeignAdmissionError::AliasCollision);
                }
                if !self.recent_blockhashes.contains(&decoded.recent_blockhash) {
                    return Err(ForeignAdmissionError::Solana(
                        SolanaEnvelopeError::UnknownOrExpiredBlockhash,
                    ));
                }
                if self
                    .seen_solana_signatures
                    .contains(&decoded.fee_payer_signature)
                {
                    return Err(ForeignAdmissionError::Solana(
                        SolanaEnvelopeError::ReplayedSignature,
                    ));
                }
                let rescue = match direct_native_pq_recipient {
                    Some(pq_dst) => {
                        Some((*pq_dst, self.validate_solana_pq_rescue(&decoded, pq_dst)?))
                    }
                    None => None,
                };
                let advisory_warning =
                    self.ensure_alert_allows(ForeignIntentKind::of_envelope(rescue.is_some()))?;
                let (budlum_sender, _, cur_count) = self.foreign_account_expectation(
                    ForeignScheme::SolanaEd25519,
                    &decoded.fee_payer,
                )?;
                let Some(next_count) = cur_count.checked_add(1) else {
                    return Err(ForeignAdmissionError::NonceMismatch {
                        expected: cur_count,
                        got: cur_count,
                    });
                };
                pay_pq_rescue(
                    account_state,
                    &budlum_sender,
                    rescue,
                    BudEnvUnit::SvmLamport,
                )?;
                let rec =
                    self.upsert_foreign_account(ForeignScheme::SolanaEd25519, &decoded.fee_payer)?;
                rec.next_nonce = next_count;
                self.seen_solana_signatures
                    .insert(decoded.fee_payer_signature);
                self.solana_sigs_by_blockhash
                    .entry(decoded.recent_blockhash)
                    .or_default()
                    .push(decoded.fee_payer_signature);
                Ok(VerifiedForeignOutcome::Solana {
                    budlum_sender,
                    decoded,
                    advisory_warning,
                })
            }
            ForeignTx::Aptos {
                raw_bcs,
                direct_native_pq_recipient,
            } => {
                let decoded = decode_aptos_tx(raw_bcs, BUDLUM_APTOS_CHAIN_ID, now_timestamp_secs)
                    .map_err(ForeignAdmissionError::Aptos)?;
                if account_state
                    .execution_state
                    .has_registered_alias_collision(EeId::MOVE, &decoded.sender)
                {
                    return Err(ForeignAdmissionError::AliasCollision);
                }
                let rescue = match direct_native_pq_recipient {
                    Some(pq_dst) => {
                        Some((*pq_dst, self.validate_aptos_pq_rescue(&decoded, pq_dst)?))
                    }
                    None => None,
                };
                let advisory_warning =
                    self.ensure_alert_allows(ForeignIntentKind::of_envelope(rescue.is_some()))?;
                let (budlum_sender, _, expected_nonce) =
                    self.foreign_account_expectation(ForeignScheme::Aptos, &decoded.sender)?;
                let Some(next_nonce) = expected_nonce.checked_add(1) else {
                    return Err(ForeignAdmissionError::NonceMismatch {
                        expected: expected_nonce,
                        got: decoded.sequence_number,
                    });
                };
                if decoded.sequence_number != expected_nonce {
                    return Err(ForeignAdmissionError::NonceMismatch {
                        expected: expected_nonce,
                        got: decoded.sequence_number,
                    });
                }
                pay_pq_rescue(account_state, &budlum_sender, rescue, BudEnvUnit::MoveOcta)?;
                let rec = self.upsert_foreign_account(ForeignScheme::Aptos, &decoded.sender)?;
                rec.next_nonce = next_nonce;
                Ok(VerifiedForeignOutcome::Aptos {
                    budlum_sender,
                    decoded,
                    advisory_warning,
                })
            }
            ForeignTx::Cosmos {
                tx_raw_bytes,
                chain_id,
                account_number,
                direct_native_pq_recipient,
            } => {
                let decoded = decode_cosmos_tx(
                    tx_raw_bytes,
                    chain_id,
                    *account_number,
                    BUDLUM_COSMOS_CHAIN_ID,
                )
                .map_err(ForeignAdmissionError::Cosmos)?;
                let cosmos_bech32 = derive_foreign_cosmos_bech32(&decoded.sender_addr20);
                if account_state
                    .execution_state
                    .has_registered_alias_collision(EeId::WASM, cosmos_bech32.as_bytes())
                {
                    return Err(ForeignAdmissionError::AliasCollision);
                }
                let rescue = match direct_native_pq_recipient {
                    Some(pq_dst) => Some((
                        *pq_dst,
                        self.validate_cosmos_pq_rescue(&decoded, &cosmos_bech32, pq_dst)?,
                    )),
                    None => None,
                };
                let advisory_warning =
                    self.ensure_alert_allows(ForeignIntentKind::of_envelope(rescue.is_some()))?;
                let (budlum_sender, expected_acc_num, expected_nonce) = self
                    .foreign_account_expectation(
                        ForeignScheme::CosmosSecp256k1,
                        &decoded.sender_addr20,
                    )?;
                if *account_number != expected_acc_num {
                    return Err(ForeignAdmissionError::AccountNumberMismatch {
                        expected: expected_acc_num,
                        got: *account_number,
                    });
                }
                let Some(next_nonce) = expected_nonce.checked_add(1) else {
                    return Err(ForeignAdmissionError::NonceMismatch {
                        expected: expected_nonce,
                        got: decoded.sequence,
                    });
                };
                if decoded.sequence != expected_nonce {
                    return Err(ForeignAdmissionError::NonceMismatch {
                        expected: expected_nonce,
                        got: decoded.sequence,
                    });
                }
                pay_pq_rescue(account_state, &budlum_sender, rescue, BudEnvUnit::WasmUbud)?;
                let rec = self.upsert_foreign_account(
                    ForeignScheme::CosmosSecp256k1,
                    &decoded.sender_addr20,
                )?;
                rec.next_nonce = next_nonce;
                Ok(VerifiedForeignOutcome::Cosmos {
                    budlum_sender,
                    decoded,
                    advisory_warning,
                })
            }
            ForeignTx::Adopt(adopt) => self.apply_adopt_tx(adopt, account_state),
        }
    }

    fn apply_adopt_tx(
        &mut self,
        adopt: &AdoptForeignAccountTx,
        account_state: &mut AccountState,
    ) -> Result<VerifiedForeignOutcome, ForeignAdmissionError> {
        let _ = self.ensure_alert_allows(ForeignIntentKind::Adopt)?;
        if adopt.chain_id != BUDLUM_EVM_CHAIN_ID {
            return Err(ForeignAdmissionError::WrongAdoptChainId {
                expected: BUDLUM_EVM_CHAIN_ID,
                got: adopt.chain_id,
            });
        }
        if self
            .accounts
            .get(&adopt.native_pq_target)
            .is_some_and(|rec| rec.quantum_class == AccountQuantumClass::Classical)
        {
            return Err(ForeignAdmissionError::InvalidAdoptProof(String::from(
                "Adopt target must be a post-quantum native account",
            )));
        }

        let digest = adopt_signing_digest(
            adopt.scheme,
            &adopt.local_id,
            &adopt.native_pq_target,
            adopt.chain_id,
        );
        account_state
            .auth_policies
            .verify_statement(
                &account_state.scheme_registry,
                &adopt.native_pq_target,
                &adopt.policy_keys,
                crate::crypto::ctx::ADOPT_FOREIGN_V1,
                adopt.chain_id,
                &digest,
                &adopt.policy_signature,
            )
            .map_err(|e| ForeignAdmissionError::InvalidAdoptProof(e.to_string()))?;

        verify_classical_adopt_proof(
            adopt.scheme,
            &adopt.local_id,
            &digest,
            &adopt.classical_proof,
            &account_state.execution_state,
        )?;

        // An adopted account can sign nothing more, so what is paid to it later
        // would stay there for good. The heir named the first time may sweep it
        // again. Nobody may name another one.
        let foreign_address = derive_foreign_account(adopt.scheme, &adopt.local_id);
        let total_attos = account_state.spendable_attos(&foreign_address);
        let heir = self
            .accounts
            .get(&foreign_address)
            .and_then(|rec| rec.adopted_into);
        if let Some(heir) = heir {
            if heir != adopt.native_pq_target || total_attos == 0 {
                return Err(ForeignAdmissionError::AccountAlreadyAdopted(heir));
            }
        }
        let atom_scale = u128::from(ATTOS_PER_ATOM);
        let moved_atoms = u64::try_from(total_attos / atom_scale).unwrap_or(u64::MAX);
        let moved_frac_attos = u64::try_from(total_attos % atom_scale).unwrap_or(0);
        if total_attos > 0 {
            account_state
                .transfer_attos_in_unit(
                    &foreign_address,
                    &adopt.native_pq_target,
                    total_attos,
                    BudEnvUnit::EvmWei,
                )
                .map_err(ForeignAdmissionError::InvalidAdoptProof)?;
        }
        if heir.is_none() {
            self.register_native_pq_account(adopt.native_pq_target);
            let rec = self.upsert_foreign_account(adopt.scheme, &adopt.local_id)?;
            rec.adopted_into = Some(adopt.native_pq_target);
        }

        Ok(VerifiedForeignOutcome::Adopted {
            foreign_address,
            native_pq_target: adopt.native_pq_target,
            moved_atoms,
            moved_frac_attos,
        })
    }
}

fn verify_classical_adopt_proof(
    scheme: ForeignScheme,
    local_id: &[u8],
    digest: &[u8; 32],
    proof: &ClassicalAdoptProof,
    exec_state: &ExecutionState,
) -> Result<(), ForeignAdmissionError> {
    match (scheme, proof) {
        (
            ForeignScheme::EthereumSecp256k1,
            ClassicalAdoptProof::EthereumSecp256k1 { signature65 },
        ) => {
            let expected: [u8; 20] = local_id.try_into().map_err(|_| {
                ForeignAdmissionError::InvalidAdoptProof(String::from("EVM local_id != 20 bytes"))
            })?;
            exec_state
                .check_evm_alias_collision(&expected)
                .map_err(|_| ForeignAdmissionError::AliasCollision)?;
            let recovered = recover_address(digest, signature65)
                .map_err(|e| ForeignAdmissionError::InvalidAdoptProof(e.to_string()))?;
            if recovered != expected {
                return Err(ForeignAdmissionError::InvalidAdoptProof(String::from(
                    "recovered Ethereum signer does not match local_id",
                )));
            }
            Ok(())
        }
        (
            ForeignScheme::CosmosSecp256k1,
            ClassicalAdoptProof::CosmosSecp256k1 {
                compressed_pubkey33,
                signature64,
            },
        ) => {
            let expected: [u8; 20] = local_id.try_into().map_err(|_| {
                ForeignAdmissionError::InvalidAdoptProof(String::from(
                    "Cosmos local_id != 20 bytes",
                ))
            })?;
            let cosmos_bech32 = derive_foreign_cosmos_bech32(&expected);
            if exec_state.has_registered_alias_collision(EeId::WASM, cosmos_bech32.as_bytes()) {
                return Err(ForeignAdmissionError::AliasCollision);
            }
            let pk33: [u8; 33] = compressed_pubkey33.as_slice().try_into().map_err(|_| {
                ForeignAdmissionError::InvalidAdoptProof(String::from("Cosmos pubkey != 33 bytes"))
            })?;
            if cosmos_addr20_from_compressed_pubkey(&pk33) != expected {
                return Err(ForeignAdmissionError::InvalidAdoptProof(String::from(
                    "Cosmos pubkey does not derive local_id",
                )));
            }
            let vk = SecpVerifyingKey::from_sec1_bytes(&pk33)
                .map_err(|e| ForeignAdmissionError::InvalidAdoptProof(e.to_string()))?;
            let sig = SecpSig::from_slice(signature64)
                .map_err(|e| ForeignAdmissionError::InvalidAdoptProof(e.to_string()))?;
            if sig.normalize_s() != sig {
                return Err(ForeignAdmissionError::InvalidAdoptProof(String::from(
                    "high-s Cosmos Adopt signature refused",
                )));
            }
            use k256::ecdsa::signature::Verifier as _;
            vk.verify(digest, &sig)
                .map_err(|e| ForeignAdmissionError::InvalidAdoptProof(e.to_string()))
        }
        (ForeignScheme::SolanaEd25519, ClassicalAdoptProof::SolanaEd25519 { signature64 }) => {
            let pk32: [u8; 32] = local_id.try_into().map_err(|_| {
                ForeignAdmissionError::InvalidAdoptProof(String::from(
                    "Solana local_id != 32 bytes",
                ))
            })?;
            if exec_state.has_registered_alias_collision(EeId::SVM, &pk32) {
                return Err(ForeignAdmissionError::AliasCollision);
            }
            let sig64: [u8; 64] = signature64.as_slice().try_into().map_err(|_| {
                ForeignAdmissionError::InvalidAdoptProof(String::from("Solana sig != 64 bytes"))
            })?;
            let vk = EdVerifyingKey::from_bytes(&pk32)
                .map_err(|e| ForeignAdmissionError::InvalidAdoptProof(e.to_string()))?;
            if vk.is_weak() {
                return Err(ForeignAdmissionError::InvalidAdoptProof(String::from(
                    "small-order Solana Ed25519 key refused",
                )));
            }
            vk.verify_strict(digest, &EdSignature::from_bytes(&sig64))
                .map_err(|e| ForeignAdmissionError::InvalidAdoptProof(e.to_string()))
        }
        (
            ForeignScheme::Aptos,
            ClassicalAdoptProof::AptosEd25519 {
                pubkey32,
                signature64,
            },
        ) => {
            let expected: [u8; 32] = local_id.try_into().map_err(|_| {
                ForeignAdmissionError::InvalidAdoptProof(String::from("Aptos local_id != 32 bytes"))
            })?;
            if exec_state.has_registered_alias_collision(EeId::MOVE, &expected) {
                return Err(ForeignAdmissionError::AliasCollision);
            }
            if aptos_ed25519_address(pubkey32) != expected {
                return Err(ForeignAdmissionError::InvalidAdoptProof(String::from(
                    "Aptos pubkey does not derive local_id",
                )));
            }
            let sig64: [u8; 64] = signature64.as_slice().try_into().map_err(|_| {
                ForeignAdmissionError::InvalidAdoptProof(String::from("Aptos sig != 64 bytes"))
            })?;
            let vk = EdVerifyingKey::from_bytes(pubkey32)
                .map_err(|e| ForeignAdmissionError::InvalidAdoptProof(e.to_string()))?;
            if vk.is_weak() {
                return Err(ForeignAdmissionError::InvalidAdoptProof(String::from(
                    "small-order Aptos Ed25519 key refused",
                )));
            }
            vk.verify_strict(digest, &EdSignature::from_bytes(&sig64))
                .map_err(|e| ForeignAdmissionError::InvalidAdoptProof(e.to_string()))
        }
        _ => Err(ForeignAdmissionError::InvalidAdoptProof(String::from(
            "scheme / proof variant mismatch",
        ))),
    }
}

/// Maximum PQ balance ceiling (1 BUD = 10^18 attoBUD) allowed on a classical foreign
/// account for `UOL-K1` gasless home-key stipend eligibility.
pub const MAX_HOME_KEY_STIPEND_PQ_CEILING_ATTOS: u128 = 1_000_000_000_000_000_000;

/// Domain-separated signing digest for a `UOL-K1` home-key stipend call.
#[must_use]
pub(crate) fn home_key_stipend_digest(
    chain_id: u64,
    domain: u32,
    home_address: &[u8],
    nonce: u64,
    requested_stipend_attos: u128,
    action_digest: &[u8; 32],
) -> [u8; 32] {
    hash_fields_bytes(&[
        b"BDLM_UOL_HOME_STIPEND_V1",
        &chain_id.to_le_bytes(),
        &domain.to_le_bytes(),
        home_address,
        &nonce.to_le_bytes(),
        &requested_stipend_attos.to_le_bytes(),
        action_digest,
    ])
}

/// Verifies a `UOL-K1` home-key stipend authorization against the active
/// Quantum Alert level and returns the derived Budlum foreign account + scheme.
///
/// Refuses at Quantum Alert Level 2 (`Level2Restricted`) and Level 3 (`Level3Isolated`).
///
/// # Errors
///
/// Returns [`ForeignAdmissionError`] when blocked by Quantum Alert, stipend limits,
/// or invalid cryptographic proof.
///
/// exposed for: `UOL-K1` (`execute_object_layer_tx`) gasless stipend door.
pub fn verify_home_key_stipend_auth(
    auth: &crate::object_layer::tx::HomeKeyStipendAuth,
    chain_id: u64,
    domain: u32,
    action_digest: &[u8; 32],
    alert_level: QuantumAlertLevel,
) -> Result<(Address, ForeignScheme), ForeignAdmissionError> {
    use crate::object_layer::tx::HomeKeyScheme;

    if alert_level >= QuantumAlertLevel::Level2Restricted {
        return Err(ForeignAdmissionError::ClosedByQuantumAlert(alert_level));
    }
    if auth.requested_stipend_attos == 0
        || auth.requested_stipend_attos > crate::object_layer::registry::MAX_HOME_STIPEND_ATTOS
    {
        return Err(ForeignAdmissionError::InvalidAdoptProof(String::from(
            "UOL-K1 requested stipend exceeds cap or is zero",
        )));
    }
    let digest = home_key_stipend_digest(
        chain_id,
        domain,
        &auth.home_address,
        auth.nonce,
        auth.requested_stipend_attos,
        action_digest,
    );
    let foreign_scheme = match auth.scheme {
        HomeKeyScheme::EthereumSecp256k1 => {
            let expected: [u8; 20] = auth.home_address.as_slice().try_into().map_err(|_| {
                ForeignAdmissionError::InvalidAdoptProof(String::from(
                    "Ethereum home_address != 20 bytes",
                ))
            })?;
            let recovered = recover_address(&digest, &auth.signature)
                .map_err(|e| ForeignAdmissionError::InvalidAdoptProof(e.to_string()))?;
            if recovered != expected {
                return Err(ForeignAdmissionError::InvalidAdoptProof(String::from(
                    "Ethereum stipend signer does not match home_address",
                )));
            }
            ForeignScheme::EthereumSecp256k1
        }
        HomeKeyScheme::SolanaEd25519 => {
            let pk32: [u8; 32] = auth.home_address.as_slice().try_into().map_err(|_| {
                ForeignAdmissionError::InvalidAdoptProof(String::from(
                    "Solana home_address != 32 bytes",
                ))
            })?;
            if !auth.signer_pubkey.is_empty() && auth.signer_pubkey.as_slice() != pk32 {
                return Err(ForeignAdmissionError::InvalidAdoptProof(String::from(
                    "Solana signer_pubkey mismatch",
                )));
            }
            let sig64: [u8; 64] = auth.signature.as_slice().try_into().map_err(|_| {
                ForeignAdmissionError::InvalidAdoptProof(String::from("Solana sig != 64 bytes"))
            })?;
            let vk = EdVerifyingKey::from_bytes(&pk32)
                .map_err(|e| ForeignAdmissionError::InvalidAdoptProof(e.to_string()))?;
            if vk.is_weak() {
                return Err(ForeignAdmissionError::InvalidAdoptProof(String::from(
                    "small-order Solana stipend key refused",
                )));
            }
            vk.verify_strict(&digest, &EdSignature::from_bytes(&sig64))
                .map_err(|e| ForeignAdmissionError::InvalidAdoptProof(e.to_string()))?;
            ForeignScheme::SolanaEd25519
        }
        HomeKeyScheme::AptosEd25519 => {
            let expected: [u8; 32] = auth.home_address.as_slice().try_into().map_err(|_| {
                ForeignAdmissionError::InvalidAdoptProof(String::from(
                    "Aptos home_address != 32 bytes",
                ))
            })?;
            let pk32: [u8; 32] = auth.signer_pubkey.as_slice().try_into().map_err(|_| {
                ForeignAdmissionError::InvalidAdoptProof(String::from("Aptos pubkey != 32 bytes"))
            })?;
            if aptos_ed25519_address(&pk32) != expected {
                return Err(ForeignAdmissionError::InvalidAdoptProof(String::from(
                    "Aptos pubkey does not derive home_address",
                )));
            }
            let sig64: [u8; 64] = auth.signature.as_slice().try_into().map_err(|_| {
                ForeignAdmissionError::InvalidAdoptProof(String::from("Aptos sig != 64 bytes"))
            })?;
            let vk = EdVerifyingKey::from_bytes(&pk32)
                .map_err(|e| ForeignAdmissionError::InvalidAdoptProof(e.to_string()))?;
            if vk.is_weak() {
                return Err(ForeignAdmissionError::InvalidAdoptProof(String::from(
                    "small-order Aptos stipend key refused",
                )));
            }
            vk.verify_strict(&digest, &EdSignature::from_bytes(&sig64))
                .map_err(|e| ForeignAdmissionError::InvalidAdoptProof(e.to_string()))?;
            ForeignScheme::Aptos
        }
        HomeKeyScheme::CosmosSecp256k1 => {
            let expected: [u8; 20] = auth.home_address.as_slice().try_into().map_err(|_| {
                ForeignAdmissionError::InvalidAdoptProof(String::from(
                    "Cosmos home_address != 20 bytes",
                ))
            })?;
            let pk33: [u8; 33] = auth.signer_pubkey.as_slice().try_into().map_err(|_| {
                ForeignAdmissionError::InvalidAdoptProof(String::from("Cosmos pubkey != 33 bytes"))
            })?;
            if cosmos_addr20_from_compressed_pubkey(&pk33) != expected {
                return Err(ForeignAdmissionError::InvalidAdoptProof(String::from(
                    "Cosmos pubkey does not derive home_address",
                )));
            }
            let vk = SecpVerifyingKey::from_sec1_bytes(&pk33)
                .map_err(|e| ForeignAdmissionError::InvalidAdoptProof(e.to_string()))?;
            let sig = SecpSig::from_slice(&auth.signature)
                .map_err(|e| ForeignAdmissionError::InvalidAdoptProof(e.to_string()))?;
            if sig.normalize_s() != sig {
                return Err(ForeignAdmissionError::InvalidAdoptProof(String::from(
                    "high-s Cosmos stipend signature refused",
                )));
            }
            use k256::ecdsa::signature::Verifier as _;
            vk.verify(&digest, &sig)
                .map_err(|e| ForeignAdmissionError::InvalidAdoptProof(e.to_string()))?;
            ForeignScheme::CosmosSecp256k1
        }
    };
    let derived = derive_foreign_account(foreign_scheme, &auth.home_address);
    Ok((derived, foreign_scheme))
}

/// Verifies a Cosmos secp256k1 deployment/admin signature for `8.12.3` WASM migration.
///
/// # Errors
///
/// Returns a reason string on invalid key, address mismatch, high-`s`, or invalid signature.
///
/// exposed for: `execution::coordinator::migration` (`WASM` migration).
pub fn verify_cosmos_secp256k1_migration_sig(
    digest: &[u8; 32],
    compressed_pubkey33: &[u8],
    signature64: &[u8],
    expected_addr20: &[u8; 20],
) -> Result<(), String> {
    let pk33: [u8; 33] = compressed_pubkey33
        .try_into()
        .map_err(|_| String::from("Cosmos migration pubkey != 33 bytes"))?;
    if cosmos_addr20_from_compressed_pubkey(&pk33) != *expected_addr20 {
        return Err(String::from(
            "Cosmos migration pubkey does not derive expected address",
        ));
    }
    let vk = SecpVerifyingKey::from_sec1_bytes(&pk33).map_err(|e| e.to_string())?;
    let sig = SecpSig::from_slice(signature64).map_err(|e| e.to_string())?;
    if sig.normalize_s() != sig {
        return Err(String::from("high-s Cosmos migration signature refused"));
    }
    use k256::ecdsa::signature::Verifier as _;
    vk.verify(digest, &sig).map_err(|e| e.to_string())
}

/// Verifies a Solana Ed25519 upgrade/owner authority signature for `8.12.3` SVM migration.
///
/// # Errors
///
/// Returns a reason string on malformed key or failed strict Ed25519 verification.
///
/// exposed for: `execution::coordinator::migration` (`SVM` migration).
pub fn verify_solana_ed25519_migration_sig(
    digest: &[u8; 32],
    pubkey32: &[u8; 32],
    signature64: &[u8; 64],
) -> Result<(), String> {
    let vk = EdVerifyingKey::from_bytes(pubkey32).map_err(|e| e.to_string())?;
    if vk.is_weak() {
        return Err(String::from("small-order Solana migration pubkey refused"));
    }
    vk.verify_strict(digest, &EdSignature::from_bytes(signature64))
        .map_err(|e| e.to_string())
}

/// Verifies an Aptos Ed25519 account signature for `8.12.3` Move migration.
///
/// # Errors
///
/// Returns a reason string when `pubkey32` does not derive `expected_addr32` or signature fails.
///
/// exposed for: `execution::coordinator::migration` (`Move` migration).
pub fn verify_aptos_migration_sig(
    digest: &[u8; 32],
    pubkey32: &[u8; 32],
    signature64: &[u8; 64],
    expected_addr32: &[u8; 32],
) -> Result<(), String> {
    if aptos_ed25519_address(pubkey32) != *expected_addr32 {
        return Err(String::from(
            "Aptos migration pubkey does not derive account address",
        ));
    }
    let vk = EdVerifyingKey::from_bytes(pubkey32).map_err(|e| e.to_string())?;
    if vk.is_weak() {
        return Err(String::from("small-order Aptos migration pubkey refused"));
    }
    vk.verify_strict(digest, &EdSignature::from_bytes(signature64))
        .map_err(|e| e.to_string())
}
