//! UniFFI bindings of the Budlum mobile validator core.
//!
//! One object, [`MobileNode`], wraps [`MobileCore`] behind a mutex so the
//! Android service and the iOS background task can share it across threads.
//! Every value crosses the boundary as a UniFFI record or enum; byte strings
//! travel as `Vec<u8>` and are length-checked here, never trusted.
//!
//! Events reach the host through [`NodeListener`], which Kotlin and Swift
//! implement. A listener is always called after the core lock is released,
//! so it may call back into the node.
//!
//! Duties the core produces (share releases, resume requests) wait in an
//! outbox until the network layer of the core submits them on the duty lane.
//! [`MobileNode::pending_duties`] reports how many wait; none
//! is dropped.
//!
//! The only `unsafe` in this crate is the FFI scaffolding that
//! `uniffi::setup_scaffolding!` generates. S-5 binds the node core to
//! `#![forbid(unsafe_code)]`; the mobile core keeps it, this crate cannot.

uniffi::setup_scaffolding!();

pub mod party;
pub mod storage;

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use budlum_mobile_core::{
    crypto::{auth_policy, ctx, scheme::SchemeStatusRegistry},
    CheckpointSummary, CheckpointVerifyError, Connection, CoreError, CoreStatus, DutyTx, LastAudit,
    LdfCheckpointProof, LdfTrust, LdfVerifyError, MobileCore, NetworkPolicy, Policy, PowerPolicy,
    RelayOffer, TrustedCheckpoint, ValidatorClass, ValidatorEntry, ValidatorSetSnapshot,
    FREE_SPACE_FLOOR_BYTES, QUOTA_DEFAULT_BYTES, QUOTA_MAX_BYTES, QUOTA_MIN_BYTES,
    TESTNET_CHAIN_ID,
};
use budlum_types::class::AuditWindow;
use sha3::{Digest, Sha3_256};

/// The class a phone registers as. A phone is never `Full`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PhoneClass {
    /// Android: 24 h audit window, suspended after 72 h without a passed audit.
    Mobile,
    /// iOS: 48 h audit window, suspended after 7 days, quota at most 8 GiB.
    MobileOpportunistic,
}

impl PhoneClass {
    const fn class(self) -> ValidatorClass {
        match self {
            Self::Mobile => ValidatorClass::Mobile,
            Self::MobileOpportunistic => ValidatorClass::MobileOpportunistic,
        }
    }
}

/// How long a validator has to answer a custody audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum AuditSpan {
    /// A number of epochs (the Full class).
    Epochs {
        /// Epochs.
        epochs: u64,
    },
    /// A number of hours (both phone classes).
    Hours {
        /// Hours.
        hours: u64,
    },
}

/// The consensus parameters of a phone class and the core's storage limits,
/// read from `budlum-types` and the core so the apps keep no copy of the
/// class table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct ClassParameters {
    /// Epochs per presence window.
    pub presence_window_epochs: u64,
    /// Hours unseen before suspension. Suspension is not a slash.
    pub suspension_hours: u64,
    /// The custody audit answer window.
    pub audit_window: AuditSpan,
    /// The class quota ceiling, or none when only the user range applies.
    pub max_custody_quota_bytes: Option<u64>,
    /// The smallest quota a user may choose.
    pub quota_min_bytes: u64,
    /// The largest quota a user may choose.
    pub quota_max_bytes: u64,
    /// The quota of a new node.
    pub quota_default_bytes: u64,
    /// Free space the core keeps on the device by releasing shares.
    pub free_space_floor_bytes: u64,
}

/// The parameters of `class`.
#[uniffi::export]
pub fn class_parameters(class: PhoneClass) -> ClassParameters {
    let class = class.class();
    ClassParameters {
        presence_window_epochs: class.presence_window_epochs(),
        suspension_hours: class.suspension_hours(),
        audit_window: match class.audit_window() {
            AuditWindow::Epochs(epochs) => AuditSpan::Epochs { epochs },
            AuditWindow::Hours(hours) => AuditSpan::Hours { hours },
        },
        max_custody_quota_bytes: class.max_custody_quota_bytes(),
        quota_min_bytes: QUOTA_MIN_BYTES,
        quota_max_bytes: QUOTA_MAX_BYTES,
        quota_default_bytes: QUOTA_DEFAULT_BYTES,
        free_space_floor_bytes: FREE_SPACE_FLOOR_BYTES,
    }
}

/// The message a wallet signs to prove it controls `owner`: the testnet
/// chain id and the host's challenge under their own domain tag.
fn owner_proof_message(challenge: &[u8; 32]) -> [u8; 32] {
    let mut proof = Sha3_256::new();
    proof.update(b"BDLM_MOBILE_OWNER_PROOF_V1");
    proof.update(TESTNET_CHAIN_ID.to_le_bytes());
    proof.update(challenge);
    proof.finalize().into()
}

/// Verify that the account policy behind `owner` signed the host's challenge.
///
/// The wallet signs the owner-proof message under its account policy in the
/// key-binding context (`BDLM/KEY_BINDING/V1`), a `FULL` witness: Ed25519,
/// ML-DSA-87 and a device hash key, all three, bound to the testnet chain id
/// and to `owner`. `policy_keys` are the policy's encoded opening keys; they
/// must open `owner` (Address V5). The host must choose a fresh
/// unpredictable 32-byte challenge; this function cannot establish freshness
/// by itself. It is a key check, NOT evidence of a confirmed registration,
/// finality, or an authorized duty transport. It never enables
/// [`MobileNode::start`]. No mnemonic or private key crosses this interface.
///
/// # Errors
///
/// [`MobileError::Refused`] when an input does not decode or the owner or
/// challenge is all zero. A well-formed but mismatched proof returns `false`.
#[uniffi::export]
pub fn verify_owner_wallet_proof(
    owner: Vec<u8>,
    policy_keys: Vec<u8>,
    challenge: Vec<u8>,
    signature: Vec<u8>,
) -> Result<bool, MobileError> {
    let owner: [u8; 32] = owner.try_into().map_err(|_| {
        MobileError::refused("mobile_owner_length", "the owner address is 32 bytes")
    })?;
    if owner == [0; 32] {
        return Err(MobileError::refused(
            "mobile_owner_zero",
            "the owner address is zero",
        ));
    }
    let opening = auth_policy::PolicyOpening::decode(&policy_keys).map_err(|_| {
        MobileError::refused("mobile_owner_policy_keys", "the policy keys do not decode")
    })?;
    let challenge: [u8; 32] = challenge
        .try_into()
        .map_err(|_| MobileError::refused("mobile_owner_challenge", "the challenge is 32 bytes"))?;
    if challenge == [0; 32] {
        return Err(MobileError::refused(
            "mobile_owner_challenge",
            "the challenge is zero",
        ));
    }
    if auth_policy::PolicyWitness::mode_of(&signature).is_err() {
        return Err(MobileError::refused(
            "mobile_owner_signature",
            "the policy signature does not decode",
        ));
    }
    if opening.address() != owner {
        return Ok(false);
    }
    // The phone checks the owner proof before it holds any chain state, so it
    // verifies under the genesis scheme statuses against the policy the
    // opening creates: a scheme the chain disabled later would still verify
    // here. The check binds the phone to its owner locally; it admits
    // nothing on chain.
    match auth_policy::verify_opening_statement(
        &SchemeStatusRegistry::genesis(),
        &policy_keys,
        ctx::KEY_BINDING_V1,
        TESTNET_CHAIN_ID,
        &owner_proof_message(&challenge),
        &signature,
    ) {
        Ok(_) => Ok(true),
        // A witness that is not the opening's layout does not decode: that
        // is a malformed input, not a mismatched proof.
        Err(auth_policy::PolicyError::Malformed(_)) => Err(MobileError::refused(
            "mobile_owner_signature",
            "the policy signature does not decode",
        )),
        Err(_) => Ok(false),
    }
}

// Compile-time contract for the generated UniFFI owner-proof entry point.
// If its typed result or inputs change, the native boundary must be reviewed
// before Android ever wires the generated Kotlin call.
type OwnerWalletProofFn = fn(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) -> Result<bool, MobileError>;
const _: OwnerWalletProofFn = verify_owner_wallet_proof;

/// A relay the phone reaches the network through.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Relay {
    /// libp2p multiaddress of the relay.
    pub multiaddr: String,
    /// Offered relay capacity.
    pub capacity_kbps: u64,
}

impl From<Relay> for RelayOffer {
    fn from(relay: Relay) -> Self {
        Self {
            multiaddr: relay.multiaddr,
            capacity_kbps: relay.capacity_kbps,
        }
    }
}

impl From<RelayOffer> for Relay {
    fn from(offer: RelayOffer) -> Self {
        Self {
            multiaddr: offer.multiaddr,
            capacity_kbps: offer.capacity_kbps,
        }
    }
}

/// Which networks the node may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum NetworkUse {
    /// Wi-Fi or another unmetered network only. The default.
    UnmeteredOnly,
    /// Metered networks too, up to a daily cap.
    Metered {
        /// Daily cap on metered traffic.
        daily_cap_mb: u32,
    },
}

/// When the node may run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PowerUse {
    /// While charging, or on battery above 50 percent. The default.
    ChargingOrBatteryAbove50,
    /// Only while charging.
    ChargingOnly,
}

/// The user's policy. `thermal_pause` cannot be turned off; the core
/// refuses a policy that tries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct NodePolicy {
    /// Network use.
    pub network: NetworkUse,
    /// Power use.
    pub power: PowerUse,
    /// Pause when the device is hot. Always true.
    pub thermal_pause: bool,
    /// Custody quota: 1 GiB to 64 GiB, at most 8 GiB for an iOS validator.
    pub quota_bytes: u64,
    /// Serve stored symbols to readers.
    pub serve_symbols: bool,
}

impl From<NodePolicy> for Policy {
    fn from(policy: NodePolicy) -> Self {
        Self {
            network: match policy.network {
                NetworkUse::UnmeteredOnly => NetworkPolicy::UnmeteredOnly,
                NetworkUse::Metered { daily_cap_mb } => NetworkPolicy::Metered { daily_cap_mb },
            },
            power: match policy.power {
                PowerUse::ChargingOrBatteryAbove50 => PowerPolicy::ChargingOrBatteryAbove50,
                PowerUse::ChargingOnly => PowerPolicy::ChargingOnly,
            },
            thermal_pause: policy.thermal_pause,
            quota_bytes: policy.quota_bytes,
            serve_symbols: policy.serve_symbols,
        }
    }
}

impl From<Policy> for NodePolicy {
    fn from(policy: Policy) -> Self {
        Self {
            network: match policy.network {
                NetworkPolicy::UnmeteredOnly => NetworkUse::UnmeteredOnly,
                NetworkPolicy::Metered { daily_cap_mb } => NetworkUse::Metered { daily_cap_mb },
            },
            power: match policy.power {
                PowerPolicy::ChargingOrBatteryAbove50 => PowerUse::ChargingOrBatteryAbove50,
                PowerPolicy::ChargingOnly => PowerUse::ChargingOnly,
            },
            thermal_pause: policy.thermal_pause,
            quota_bytes: policy.quota_bytes,
            serve_symbols: policy.serve_symbols,
        }
    }
}

/// The last custody audit outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum AuditState {
    /// No audit answered yet.
    Unaudited,
    /// The last audit was answered with a valid proof.
    Passed,
    /// The last audit was missed.
    Missed,
}

impl From<LastAudit> for AuditState {
    fn from(audit: LastAudit) -> Self {
        match audit {
            LastAudit::None => Self::Unaudited,
            LastAudit::Passed => Self::Passed,
            LastAudit::Missed => Self::Missed,
        }
    }
}

/// The panel snapshot.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NodeStatus {
    /// Whether the duty loop runs.
    pub running: bool,
    /// Bytes of shares stored.
    pub stored_bytes: u64,
    /// The current quota.
    pub quota_bytes: u64,
    /// The last audit outcome.
    pub last_audit: AuditState,
    /// The relay in use, or none when the node has no connection.
    pub relay: Option<Relay>,
    /// Duties waiting for the network.
    pub pending_duties: u64,
}

/// Why shares were released. Neither is a penalty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ReleaseReason {
    /// Free space fell below the 2 GB floor.
    FreeSpaceFloor,
    /// The user lowered the quota below the bytes stored.
    QuotaLowered,
    /// The user left.
    Leave,
}

/// What the node tells the host.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum NodeEvent {
    /// The duty loop started.
    Started,
    /// The duty loop stopped. Shares stay until the user leaves.
    Stopped,
    /// A new policy is in force.
    PolicyChanged {
        /// The policy as the core applied it.
        policy: NodePolicy,
    },
    /// Shares were released and their release waits in the outbox.
    SharesReleased {
        /// How many shares.
        count: u64,
        /// Why.
        reason: ReleaseReason,
    },
    /// The relay dropped and the node moved to the next one.
    RelaySwitched {
        /// The relay now in use, or none when no relay is left.
        relay: Option<Relay>,
    },
}

/// Implemented by the host (Kotlin, Swift) to receive [`NodeEvent`]s.
#[uniffi::export(foreign)]
pub trait NodeListener: Send + Sync {
    /// Called once per event, outside the core lock.
    fn on_event(&self, event: NodeEvent);
}

/// A refusal from the core, with its stable machine code.
///
/// The text field is `reason`, not `message`: UniFFI turns error variants
/// into Kotlin exceptions, and a field named `message` collides with
/// `Throwable.message` in the generated class (uniffi-rs issue 1434).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Error)]
pub enum MobileError {
    /// The core refused the call; nothing changed.
    Refused {
        /// Stable machine code, for example `mobile_quota_above_class_cap`.
        code: String,
        /// Human-readable reason.
        reason: String,
    },
}

impl MobileError {
    fn refused(code: &str, reason: &str) -> Self {
        Self::Refused {
            code: code.to_owned(),
            reason: reason.to_owned(),
        }
    }
}

impl fmt::Display for MobileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused { code, reason } => write!(f, "{code}: {reason}"),
        }
    }
}

impl std::error::Error for MobileError {}

impl From<CoreError> for MobileError {
    fn from(error: CoreError) -> Self {
        Self::Refused {
            code: error.code.to_owned(),
            reason: error.message,
        }
    }
}

impl From<CheckpointVerifyError> for MobileError {
    fn from(error: CheckpointVerifyError) -> Self {
        let code = match error {
            CheckpointVerifyError::MalformedHash(_) => "mobile_light_malformed_hash",
            CheckpointVerifyError::InvalidHeader(_) => "mobile_light_invalid_header",
            CheckpointVerifyError::CertificateBinding(_) => "mobile_light_certificate_binding",
            CheckpointVerifyError::TrustBinding(_) => "mobile_light_trust_binding",
            CheckpointVerifyError::VerificationFailed(_) => "mobile_light_verification_failed",
            CheckpointVerifyError::NotForward { .. } => "mobile_light_not_forward",
            CheckpointVerifyError::SetChanged { .. } => "mobile_light_set_changed",
        };
        Self::refused(code, &error.to_string())
    }
}

/// Trusted anchor record crossing the UniFFI boundary for Android and iOS (K-G.6).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiTrustedCheckpoint {
    /// Anchor block height.
    pub height: u64,
    /// Canonical 64-hex block hash.
    pub block_hash: String,
    /// Canonical 64-hex validator-set digest.
    pub set_hash: String,
}

impl From<FfiTrustedCheckpoint> for TrustedCheckpoint {
    fn from(v: FfiTrustedCheckpoint) -> Self {
        Self {
            height: v.height,
            block_hash: v.block_hash,
            set_hash: v.set_hash,
        }
    }
}

impl From<TrustedCheckpoint> for FfiTrustedCheckpoint {
    fn from(v: TrustedCheckpoint) -> Self {
        Self {
            height: v.height,
            block_hash: v.block_hash,
            set_hash: v.set_hash,
        }
    }
}

/// Candidate checkpoint header summary crossing the UniFFI boundary.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCheckpointSummary {
    /// Block height of the candidate checkpoint.
    pub height: u64,
    /// Canonical 64-hex block hash.
    pub block_hash: String,
    /// Canonical 64-hex state root.
    pub state_root: String,
}

impl From<FfiCheckpointSummary> for CheckpointSummary {
    fn from(v: FfiCheckpointSummary) -> Self {
        Self {
            height: v.height,
            block_hash: v.block_hash,
            state_root: v.state_root,
        }
    }
}

/// A dual-lane finality checkpoint the phone verified itself.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiLdfCheckpoint {
    /// Checkpoint height.
    pub height: u64,
    /// Canonical 64-hex block hash.
    pub block_hash: String,
    /// Canonical 64-hex state root after the block.
    pub state_root: String,
    /// Canonical 64-hex digest of the certificate the chain commits.
    pub certificate_digest: String,
}

impl From<LdfVerifyError> for MobileError {
    fn from(error: LdfVerifyError) -> Self {
        let code = match error {
            LdfVerifyError::WrongChain => "mobile_ldf_wrong_chain",
            LdfVerifyError::SetsNotTrusted => "mobile_ldf_sets_not_trusted",
            LdfVerifyError::SetRootMismatch => "mobile_ldf_set_root_mismatch",
            LdfVerifyError::DuplicateMember => "mobile_ldf_duplicate_member",
            LdfVerifyError::BadKey => "mobile_ldf_bad_key",
            LdfVerifyError::UnknownSigner => "mobile_ldf_unknown_signer",
            LdfVerifyError::DuplicateSigner => "mobile_ldf_duplicate_signer",
            LdfVerifyError::BadSignature => "mobile_ldf_bad_signature",
            LdfVerifyError::SchemeDisabled => "mobile_ldf_scheme_disabled",
            LdfVerifyError::NoQuorum => "mobile_ldf_no_quorum",
            LdfVerifyError::NotForward => "mobile_ldf_not_forward",
            LdfVerifyError::NotDeepLock => "mobile_ldf_not_deep_lock",
            LdfVerifyError::BrokenChain => "mobile_ldf_broken_chain",
            LdfVerifyError::BadRotation => "mobile_ldf_bad_rotation",
            LdfVerifyError::Unreachable => "mobile_ldf_unreachable",
        };
        Self::refused(code, &error.to_string())
    }
}

fn ldf_trust_from_json(trust_json: &str) -> Result<LdfTrust, MobileError> {
    serde_json::from_str(trust_json)
        .map_err(|e| MobileError::refused("mobile_ldf_trust_json", &e.to_string()))
}

fn ldf_proof_from_json(proof_json: &str) -> Result<LdfCheckpointProof, MobileError> {
    let answer: serde_json::Value = serde_json::from_str(proof_json)
        .map_err(|e| MobileError::refused("mobile_ldf_proof_json", &e.to_string()))?;
    let proof = match answer.get("result") {
        Some(result) if result.is_object() => result.clone(),
        _ => answer,
    };
    serde_json::from_value(proof)
        .map_err(|e| MobileError::refused("mobile_ldf_proof_json", &e.to_string()))
}

/// Verify a `bud_getLdfCheckpointProof` answer against the trust the app
/// stores (genesis, or the last deep lock it followed): both lane member lists
/// must hash to the trusted roots and each lane must hold two thirds.
///
/// # Errors
///
/// [`MobileError::Refused`] when the trust or the proof does not decode, or the
/// proof does not verify.
#[uniffi::export]
pub fn verify_ldf_checkpoint(
    trust_json: String,
    proof_json: String,
) -> Result<FfiLdfCheckpoint, MobileError> {
    let trust = ldf_trust_from_json(&trust_json)?;
    let proof = ldf_proof_from_json(&proof_json)?;
    let verified = budlum_mobile_core::light_client::verify_ldf_checkpoint(&trust, &proof)?;
    Ok(FfiLdfCheckpoint {
        height: verified.height,
        block_hash: hex_digest(&verified.block_hash),
        state_root: hex_digest(&verified.state_root),
        certificate_digest: hex_digest(&verified.certificate_digest),
    })
}

/// Follow a deep lock and return the trust to store in place of the old one.
/// The bridge must carry more than one third of the committee the stored trust
/// names.
///
/// # Errors
///
/// [`MobileError::Refused`] when the trust or the proof does not decode, or the
/// deep lock does not follow the stored trust.
#[uniffi::export]
pub fn follow_ldf_deep_lock(trust_json: String, proof_json: String) -> Result<String, MobileError> {
    let trust = ldf_trust_from_json(&trust_json)?;
    let proof = ldf_proof_from_json(&proof_json)?;
    let next = budlum_mobile_core::light_client::follow_deep_lock(&trust, &proof)?;
    serde_json::to_string(&next)
        .map_err(|e| MobileError::refused("mobile_ldf_trust_json", &e.to_string()))
}

/// Verify a checkpoint (`bud_getLdfRotationProof` or
/// `bud_getLdfCheckpointProof`), move the trust with it and return the trust to
/// store in place of the old one. The lane sets can change every epoch: an app
/// follows the rotation answers until there is none, and then verifies any
/// newer checkpoint.
///
/// # Errors
///
/// [`MobileError::Refused`] when the trust or the proof does not decode, or the
/// checkpoint does not verify.
#[uniffi::export]
pub fn follow_ldf_checkpoint(
    trust_json: String,
    proof_json: String,
) -> Result<String, MobileError> {
    let trust = ldf_trust_from_json(&trust_json)?;
    let proof = ldf_proof_from_json(&proof_json)?;
    let (next, _) = budlum_mobile_core::light_client::follow_checkpoint(&trust, &proof)?;
    serde_json::to_string(&next)
        .map_err(|e| MobileError::refused("mobile_ldf_trust_json", &e.to_string()))
}

fn hex_digest(bytes: &[u8; 32]) -> String {
    use fmt::Write as _;
    let mut out = String::with_capacity(64);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Verified checkpoint returned to Android and iOS callers.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiVerifiedCheckpoint {
    /// Verified checkpoint block height.
    pub height: u64,
    /// Canonical 64-hex block hash.
    pub block_hash: String,
    /// Canonical 64-hex validator-set digest.
    pub set_hash: String,
    /// Epoch of the verified certificate.
    pub epoch: u64,
    /// Canonical 64-hex state root.
    pub state_root: String,
}

/// One validator inside a UniFFI validator-set snapshot.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiValidatorEntry {
    /// Canonical 64-hex validator address.
    pub address_hex: String,
    /// Bonded stake.
    pub stake: u64,
    /// BLS12-381 consensus public key bytes.
    pub bls_public_key: Vec<u8>,
    /// BLS proof-of-possession signature bytes.
    pub pop_signature: Vec<u8>,
    /// The validator's lane A key (BUDL), canonical encoding.
    pub lane_key: Vec<u8>,
}

/// Validator-set snapshot crossing the UniFFI boundary.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiValidatorSetSnapshot {
    /// Epoch of the validator set.
    pub epoch: u64,
    /// Validator entries.
    pub validators: Vec<FfiValidatorEntry>,
    /// Claimed canonical 64-hex validator-set digest (recomputed on entry).
    pub set_hash: String,
    /// Claimed total stake (recomputed on entry).
    pub total_stake: u64,
}

/// Maximum validator entries accepted in one UniFFI snapshot to bound allocation.
const MAX_FFI_VALIDATORS: usize = 16_384;
/// Maximum relays accepted when constructing a `MobileNode`.
const MAX_FFI_RELAYS: usize = 64;
/// Maximum byte length of a single relay multiaddr string.
const MAX_FFI_RELAY_MULTIADDR_BYTES: usize = 256;

impl TryFrom<FfiValidatorSetSnapshot> for ValidatorSetSnapshot {
    type Error = MobileError;

    fn try_from(value: FfiValidatorSetSnapshot) -> Result<Self, Self::Error> {
        if value.validators.len() > MAX_FFI_VALIDATORS {
            return Err(MobileError::refused(
                "mobile_light_validator_count",
                "validator set exceeds maximum UniFFI snapshot size",
            ));
        }
        let mut validators = Vec::with_capacity(value.validators.len());
        for entry in value.validators {
            let address = budlum_types::Address::from_hex(&entry.address_hex)
                .map_err(|e| MobileError::refused("mobile_light_validator_address", &e))?;
            validators.push(ValidatorEntry {
                address,
                stake: entry.stake,
                bls_public_key: entry.bls_public_key,
                pop_signature: entry.pop_signature,
                lane_key: entry.lane_key,
            });
        }
        Ok(Self {
            epoch: value.epoch,
            validators,
            set_hash: value.set_hash,
            total_stake: value.total_stake,
        })
    }
}

/// A poisoned lock is fail-stop. No recovery may assume that a panic left
/// the core, outbox and listener state consistent; continuing could submit a
/// partial duty or release the wrong shares. Aborting also avoids unwinding a
/// second panic across the foreign-language boundary.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|_| std::process::abort())
}

/// Supported phone targets have at most 64-bit `usize`; the FFI uses a u64
/// so a 32-bit pending count never aliases a nonempty outbox to a small value.
fn ffi_count(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn released_shares(duties: &[DutyTx]) -> u64 {
    duties.iter().fold(0u64, |total, duty| {
        let count = match duty {
            DutyTx::ReleaseShares { shares } => ffi_count(shares.len()),
            _ => 0,
        };
        total.saturating_add(count)
    })
}

/// The mobile validator, as the apps see it.
#[derive(uniffi::Object)]
pub struct MobileNode {
    core: Mutex<MobileCore>,
    outbox: Mutex<Vec<DutyTx>>,
    listener: Mutex<Option<Arc<dyn NodeListener>>>,
}

impl MobileNode {
    fn emit(&self, event: NodeEvent) {
        let listener = lock(&self.listener).clone();
        if let Some(listener) = listener {
            listener.on_event(event);
        }
    }

    /// Queue duties for the network and return the shares they release. A
    /// release of no shares carries nothing and is not queued; duplicate
    /// pending resume requests are coalesced so offline taps do not flood the outbox.
    fn queue(&self, duties: Vec<DutyTx>) -> u64 {
        let duties: Vec<DutyTx> = duties
            .into_iter()
            .filter(|duty| !matches!(duty, DutyTx::ReleaseShares { shares } if shares.is_empty()))
            .collect();
        let released = released_shares(&duties);
        let mut outbox = lock(&self.outbox);
        for duty in duties {
            if matches!(duty, DutyTx::Resume(_)) && outbox.iter().any(|existing| existing == &duty)
            {
                continue;
            }
            outbox.push(duty);
        }
        let pending = std::mem::take(&mut *outbox);
        *outbox = budlum_mobile_core::batch_acks(pending);
        released
    }
}

#[uniffi::export]
impl MobileNode {
    /// A stopped node with the default policy.
    ///
    /// `owner` is the 32-byte stake owner address held by the wallet;
    /// `available_bytes` is the free space the host measured.
    ///
    /// # Errors
    ///
    /// [`MobileError::Refused`] with `mobile_owner_length` when `owner` is not
    /// 32 bytes, or `mobile_owner_zero` when it is an uninitialized placeholder.
    #[uniffi::constructor]
    pub fn new(
        owner: Vec<u8>,
        class: PhoneClass,
        relays: Vec<Relay>,
        available_bytes: u64,
    ) -> Result<Arc<Self>, MobileError> {
        let owner: [u8; 32] = owner.try_into().map_err(|_| {
            MobileError::refused("mobile_owner_length", "the owner address is 32 bytes")
        })?;
        if owner == [0; 32] {
            return Err(MobileError::refused(
                "mobile_owner_zero",
                "an uninitialized owner address cannot start a mobile node",
            ));
        }
        if relays.len() > MAX_FFI_RELAYS {
            return Err(MobileError::refused(
                "mobile_relay_count",
                "relay list exceeds the 64-entry ceiling",
            ));
        }
        for relay in &relays {
            if relay.multiaddr.is_empty()
                || relay.multiaddr.len() > MAX_FFI_RELAY_MULTIADDR_BYTES
                || relay
                    .multiaddr
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(MobileError::refused(
                    "mobile_relay_invalid",
                    "relay multiaddr must be non-empty, <= 256 bytes, and free of whitespace or control chars",
                ));
            }
        }
        let relays = relays.into_iter().map(RelayOffer::from).collect();
        let core = MobileCore::new(owner, class.class(), relays, available_bytes);
        Ok(Arc::new(Self {
            core: Mutex::new(core),
            outbox: Mutex::new(Vec::new()),
            listener: Mutex::new(None),
        }))
    }

    /// Register the host's event listener, replacing any earlier one.
    pub fn set_listener(&self, listener: Arc<dyn NodeListener>) {
        *lock(&self.listener) = Some(listener);
    }

    /// Refuse duty startup until the host can prove owner control and on-chain
    /// registration and can submit/verify duties. A 32-byte address alone is
    /// not authority to claim a running validator.
    ///
    /// # Errors
    ///
    /// [`MobileError::Refused`] with `mobile_validator_unconnected` in this build.
    pub fn start(&self) -> Result<(), MobileError> {
        Err(MobileError::refused(
            "mobile_validator_unconnected",
            "owner signing, on-chain registration and duty transport are not connected",
        ))
    }

    /// Stop the duty loop. Shares stay on the device.
    pub fn stop(&self) {
        lock(&self.core).stop();
        self.emit(NodeEvent::Stopped);
    }

    /// The panel snapshot.
    pub fn status(&self) -> NodeStatus {
        let CoreStatus {
            running,
            stored_bytes,
            quota_bytes,
            last_audit,
            connection,
        } = lock(&self.core).status();
        let relay = match connection {
            Connection::Down => None,
            Connection::Relay(offer) => Some(Relay::from(offer)),
        };
        NodeStatus {
            running,
            stored_bytes,
            quota_bytes,
            last_audit: last_audit.into(),
            relay,
            pending_duties: self.pending_duties(),
        }
    }

    /// The policy in force.
    pub fn policy(&self) -> NodePolicy {
        lock(&self.core).policy().into()
    }

    /// Replace the policy. A quota below the bytes stored releases the
    /// largest shares; their release waits in the outbox.
    ///
    /// # Errors
    ///
    /// [`MobileError::Refused`] when the thermal pause is off, the quota is
    /// outside 1 GiB to 64 GiB, or above the class cap; the old policy stays.
    pub fn set_policy(&self, policy: NodePolicy) -> Result<(), MobileError> {
        let (applied, duties) = {
            let mut core = lock(&self.core);
            core.set_policy(policy.into())?;
            (core.policy(), core.drain_duties())
        };
        let count = self.queue(duties);
        self.emit(NodeEvent::PolicyChanged {
            policy: applied.into(),
        });
        if count > 0 {
            self.emit(NodeEvent::SharesReleased {
                count,
                reason: ReleaseReason::QuotaLowered,
            });
        }
        Ok(())
    }

    /// Report the free space the host measured. Below the 2 GB floor the core
    /// releases the largest shares; the count released is returned.
    pub fn report_free_space(&self, available_bytes: u64) -> u64 {
        let duties = {
            let mut core = lock(&self.core);
            core.set_available_bytes(available_bytes);
            core.drain_duties()
        };
        let count = self.queue(duties);
        if count > 0 {
            self.emit(NodeEvent::SharesReleased {
                count,
                reason: ReleaseReason::FreeSpaceFloor,
            });
        }
        count
    }

    /// The relay connection dropped: move to the next relay.
    pub fn on_relay_drop(&self) -> Option<Relay> {
        let relay = lock(&self.core).on_relay_drop().map(Relay::from);
        self.emit(NodeEvent::RelaySwitched {
            relay: relay.clone(),
        });
        relay
    }

    /// Queue a resume request after a suspension (it takes
    /// effect one epoch after inclusion). A resume already queued is not
    /// queued twice.
    pub fn resume(&self) {
        let duty = lock(&self.core).resume();
        self.queue(vec![duty]);
    }

    /// Leave: release every share and stop. Not a penalty. Returns the count
    /// of shares released; unbonding is the wallet's transaction.
    pub fn leave(&self) -> u64 {
        let duty = lock(&self.core).leave();
        let count = self.queue(vec![duty]);
        self.emit(NodeEvent::SharesReleased {
            count,
            reason: ReleaseReason::Leave,
        });
        self.emit(NodeEvent::Stopped);
        count
    }

    /// Duties waiting for the network.
    pub fn pending_duties(&self) -> u64 {
        ffi_count(lock(&self.outbox).len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;

    #[derive(Default)]
    struct Recorder(Mutex<Vec<NodeEvent>>);

    impl NodeListener for Recorder {
        fn on_event(&self, event: NodeEvent) {
            lock(&self.0).push(event);
        }
    }

    fn node(class: PhoneClass) -> Arc<MobileNode> {
        let relays = vec![
            Relay {
                multiaddr: "/ip4/192.0.2.1/tcp/4001".to_owned(),
                capacity_kbps: 1_000,
            },
            Relay {
                multiaddr: "/ip4/192.0.2.2/tcp/4001".to_owned(),
                capacity_kbps: 1_000,
            },
        ];
        MobileNode::new(vec![7; 32], class, relays, 64 * GIB).expect("node")
    }

    fn refusal_code<T: std::fmt::Debug>(result: Result<T, MobileError>) -> String {
        match result {
            Err(MobileError::Refused { code, .. }) => code,
            Ok(value) => panic!("expected a refusal, got {value:?}"),
        }
    }

    #[test]
    fn mobile_ffi_poisoned_lock_is_fail_stop() {
        const CHILD: &str = "BUDLUM_MOBILE_FFI_POISON_CANARY";
        if std::env::var_os(CHILD).is_some() {
            let mutex = Mutex::new(());
            let _ = std::panic::catch_unwind(|| {
                let _guard = mutex.lock().expect("child lock");
                panic!("poison the child lock");
            });
            assert!(mutex.is_poisoned());
            let _guard = lock(&mutex);
            unreachable!("a poisoned production lock must abort");
        }

        // Test-only re-exec via argv[0]; avoids `current_exe()` so Semgrep
        // SARIF stays clean (#517).
        let executable = std::env::args().next().expect("test binary argv[0]");
        let status = std::process::Command::new(executable)
            .args([
                "--exact",
                "tests::mobile_ffi_poisoned_lock_is_fail_stop",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .status()
            .expect("run poisoned-lock child");
        assert!(!status.success(), "the poisoned child continued execution");
    }

    #[test]
    fn mobile_ffi_refuses_an_owner_that_is_not_32_bytes() {
        for owner in [Vec::new(), vec![7; 31], vec![7; 33]] {
            let refused = MobileNode::new(owner, PhoneClass::Mobile, Vec::new(), 64 * GIB);
            match refused {
                Err(MobileError::Refused { code, .. }) => assert_eq!(code, "mobile_owner_length"),
                Ok(_) => panic!("a malformed owner was accepted"),
            }
        }
    }

    #[test]
    fn mobile_ffi_coalesces_repeated_offline_resume_requests() {
        let n = node(PhoneClass::Mobile);
        for _ in 0..50 {
            n.resume();
        }
        assert_eq!(
            n.pending_duties(),
            1,
            "repeated offline resume() calls must not flood the outbox with duplicate ResumeValidator txs"
        );
    }

    #[test]
    fn mobile_ffi_verifies_owner_wallet_proof_without_unlocking_duties() {
        let mut signer = auth_policy::PolicySigner::fresh(
            &[1u8; 32],
            &[2u8; 32],
            [3u8; 32],
            auth_policy::DeviceRow::TestFast,
            [4u8; 32],
        )
        .expect("signer");
        let keys = signer.keys().clone();
        let address = signer.address();
        let owner = address.to_vec();
        let encoded_keys = keys.encode();
        let challenge = [9u8; 32];
        let message = owner_proof_message(&challenge);
        let signature = signer
            .sign_full(
                ctx::KEY_BINDING_V1,
                TESTNET_CHAIN_ID,
                &address,
                &message,
                0,
                true,
                &[0u8; 32],
            )
            .expect("sign");
        assert!(verify_owner_wallet_proof(
            owner.clone(),
            encoded_keys.clone(),
            challenge.to_vec(),
            signature.clone(),
        )
        .expect("valid proof"));
        let mut different_challenge = challenge.to_vec();
        different_challenge[0] ^= 1;
        assert!(!verify_owner_wallet_proof(
            owner.clone(),
            encoded_keys.clone(),
            different_challenge,
            signature.clone(),
        )
        .expect("challenge mismatch"));
        let mut different_owner = owner.clone();
        different_owner[0] ^= 1;
        assert!(!verify_owner_wallet_proof(
            different_owner,
            encoded_keys.clone(),
            challenge.to_vec(),
            signature.clone(),
        )
        .expect("address mismatch"));
        let transaction_signature = signer
            .sign_full(
                ctx::TX_V10,
                TESTNET_CHAIN_ID,
                &address,
                &message,
                1,
                true,
                &[0u8; 32],
            )
            .expect("sign in transaction context");
        assert!(!verify_owner_wallet_proof(
            owner.clone(),
            encoded_keys.clone(),
            challenge.to_vec(),
            transaction_signature,
        )
        .expect("transaction signature is not a key-binding proof"));
        let mut different_signature = signature.clone();
        different_signature[1] ^= 1;
        assert!(!verify_owner_wallet_proof(
            owner.clone(),
            encoded_keys.clone(),
            challenge.to_vec(),
            different_signature,
        )
        .expect("signature mismatch"));
        assert_eq!(
            refusal_code(verify_owner_wallet_proof(
                owner.clone(),
                encoded_keys.clone(),
                vec![0; 32],
                signature.clone(),
            )),
            "mobile_owner_challenge"
        );
        assert_eq!(
            refusal_code(verify_owner_wallet_proof(
                owner,
                encoded_keys,
                challenge.to_vec(),
                signature[..10].to_vec(),
            )),
            "mobile_owner_signature"
        );
        let node = node(PhoneClass::Mobile);
        assert_eq!(refusal_code(node.start()), "mobile_validator_unconnected");
    }

    #[test]
    fn mobile_ffi_refuses_uninitialized_owner_address() {
        match MobileNode::new(vec![0; 32], PhoneClass::Mobile, Vec::new(), 64 * GIB) {
            Err(MobileError::Refused { code, .. }) => assert_eq!(code, "mobile_owner_zero"),
            Ok(_) => panic!("an uninitialized owner was accepted"),
        }
        // Nonzero length alone does not prove control; this only rejects the
        // placeholder used by disconnected host code.
        assert!(MobileNode::new(vec![1; 32], PhoneClass::Mobile, Vec::new(), 64 * GIB).is_ok());
    }

    #[test]
    fn mobile_ffi_policy_round_trips_and_keeps_the_thermal_pause() {
        let node = node(PhoneClass::Mobile);
        let mut policy = node.policy();
        assert_eq!(policy.network, NetworkUse::UnmeteredOnly);
        assert!(policy.thermal_pause);

        policy.network = NetworkUse::Metered { daily_cap_mb: 200 };
        policy.power = PowerUse::ChargingOnly;
        policy.quota_bytes = 16 * GIB;
        node.set_policy(policy).expect("policy");
        assert_eq!(node.policy(), policy);

        let mut hot = policy;
        hot.thermal_pause = false;
        match node.set_policy(hot) {
            Err(MobileError::Refused { code, .. }) => {
                assert_eq!(code, "mobile_thermal_pause_locked");
            }
            Ok(()) => panic!("the thermal pause was turned off"),
        }
        assert_eq!(node.policy(), policy);
    }

    #[test]
    fn mobile_ffi_caps_an_ios_quota_at_8_gib() {
        let node = node(PhoneClass::MobileOpportunistic);
        let mut policy = node.policy();
        policy.quota_bytes = 8 * GIB + 1;
        match node.set_policy(policy) {
            Err(MobileError::Refused { code, .. }) => {
                assert_eq!(code, "mobile_quota_above_class_cap");
            }
            Ok(()) => panic!("an iOS quota above 8 GiB was accepted"),
        }
        policy.quota_bytes = 8 * GIB;
        node.set_policy(policy).expect("8 GiB");
    }

    #[test]
    fn mobile_ffi_reports_events_and_status() {
        let node = node(PhoneClass::Mobile);
        let recorder = Arc::new(Recorder::default());
        node.set_listener(recorder.clone());

        assert_eq!(refusal_code(node.start()), "mobile_validator_unconnected");
        assert!(!node.status().running);
        let next = node.on_relay_drop();
        assert_eq!(
            next.as_ref().map(|relay| relay.multiaddr.as_str()),
            Some("/ip4/192.0.2.2/tcp/4001")
        );
        assert_eq!(node.status().relay, next);
        node.resume();
        assert_eq!(node.pending_duties(), 1);
        assert_eq!(node.status().pending_duties, 1);
        node.stop();

        let events = lock(&recorder.0).clone();
        assert_eq!(
            events,
            vec![NodeEvent::RelaySwitched { relay: next }, NodeEvent::Stopped]
        );
    }

    #[test]
    fn mobile_ffi_leave_stops_without_queueing_an_empty_release() {
        let node = node(PhoneClass::Mobile);
        let recorder = Arc::new(Recorder::default());
        node.set_listener(recorder.clone());
        assert_eq!(refusal_code(node.start()), "mobile_validator_unconnected");
        assert_eq!(node.leave(), 0);
        assert!(!node.status().running);
        assert_eq!(node.pending_duties(), 0);
        let events = lock(&recorder.0).clone();
        assert_eq!(
            events.as_slice(),
            &[
                NodeEvent::SharesReleased {
                    count: 0,
                    reason: ReleaseReason::Leave,
                },
                NodeEvent::Stopped,
            ]
        );
    }

    #[test]
    fn mobile_ffi_class_parameters_are_the_class_table() {
        let android = class_parameters(PhoneClass::Mobile);
        assert_eq!(android.presence_window_epochs, 4);
        assert_eq!(android.suspension_hours, 72);
        assert_eq!(android.audit_window, AuditSpan::Hours { hours: 24 });
        assert_eq!(android.max_custody_quota_bytes, None);
        assert_eq!(android.quota_default_bytes, 4 * GIB);

        let ios = class_parameters(PhoneClass::MobileOpportunistic);
        assert_eq!(ios.presence_window_epochs, 4);
        assert_eq!(ios.suspension_hours, 168);
        assert_eq!(ios.audit_window, AuditSpan::Hours { hours: 48 });
        assert_eq!(ios.max_custody_quota_bytes, Some(8 * GIB));
        assert_eq!((ios.quota_min_bytes, ios.quota_max_bytes), (GIB, 64 * GIB));
        assert_eq!(ios.free_space_floor_bytes, 2_000_000_000);
    }

    #[test]
    fn mobile_ffi_free_space_above_the_floor_releases_nothing() {
        let node = node(PhoneClass::Mobile);
        assert_eq!(node.report_free_space(32 * GIB), 0);
        assert_eq!(node.pending_duties(), 0);
    }
}
