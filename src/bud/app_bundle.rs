//! BUD-APP-1: verifiable site bundles and storage mirror attestations.
//!
//! A `.bud` name resolves to a B.U.D. content reference, and a browser is
//! handed that reference with no way to check it. [`AppBundle`] closes that
//! gap: `bud_bnsGetAppBundle` answers, in one value, the name's state proof
//! (the same [`BnsStateProof`] `bud_bnsGetProof` answers), the content its
//! leaf binds (the site manifest object), that object's record and the
//! isolation policy. A client checks the proof against the BNS root of a
//! header it trusts ([`AppBundle::verify`]), so a node cannot swap the
//! manifest, the owner or the policy; the gateway names
//! [`AppBundle::digest`] in every site answer.
//!
//! [`StorageMirrorAttestation`] is the other half of "verifiable": the object
//! the bundle names is also held outside the chain (IPFS, Arweave) and the
//! mirror's claim to hold it is checked, not believed. The mirror answers one
//! drawn sub-block with the same two-path custody proof the audit path uses
//! ([`CustodyProof::verify`] under `BDLM_BUD_SYMBOLS_V1`), and the verifier's
//! nonce is bound into the attestation, so a replay for another draw fails.
//!
//! Neither type consults chain state. The caller passes the root it trusts and
//! gets a verdict; that is what makes the check usable offline and in a light
//! client.

use serde::{Deserialize, Serialize};

use super::content_id::ContentIdKind;
use super::content_ref::{ContentRef, ContentRefError};
use super::custody::{Audit, CustodyProof, ProofContext, ProofError};
use super::pipeline::ObjectRecord;
use crate::bns::bud::BudNameBinding;
use crate::bns::registry::BnsRegistry;
use crate::bns::types::BnsStateProof;
use crate::core::address::Address;
use crate::core::hash::hash_fields_bytes;

/// Bundle format version this node writes and accepts.
pub const APP_BUNDLE_VERSION: u16 = 1;
/// Domain tag of the bundle digest.
pub const BUNDLE_TAG: &[u8] = b"BDLM_BUD_APP_BUNDLE_V1";
/// Domain tag of the isolation policy digest.
pub const POLICY_TAG: &[u8] = b"BDLM_BUD_APP_POLICY_V1";
/// Domain tag of a storage mirror attestation.
pub const MIRROR_TAG: &[u8] = b"BDLM_STORAGE_MIRROR_V1";

/// The most frame ancestors a policy may allow.
pub const MAX_ORIGINS: usize = 16;
/// The longest allowed origin string.
pub const MAX_ORIGIN_LEN: usize = 128;
/// The largest `storage_quota_bytes` a policy may ask for (1 TiB).
pub const MAX_QUOTA_BYTES: u64 = 1 << 40;
/// The longest name a bundle may bind.
pub const MAX_NAME_LEN: usize = 63;
/// The longest policy RPC allowlist.
pub const MAX_POLICY_METHODS: usize = 64;
/// The longest validity window a bundle may ask for, in epochs.
pub const MAX_LIFETIME_EPOCHS: u64 = 1_000_000;
/// The largest symbol count a mirror attestation may claim (2^24).
pub const MAX_MIRROR_SYMBOLS: u64 = 1 << 24;
/// The largest sub-block count a mirror attestation may claim.
pub const MAX_MIRROR_SUB_BLOCKS: u64 = 4096;

/// Why a bundle or a mirror attestation was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleError {
    /// The bundle was written by another format version.
    WrongVersion(u16),
    /// The name is empty, too long, or not a lowercase `.bud` label.
    InvalidName,
    /// The manifest record is of another object than the name binds.
    ManifestObjectMismatch,
    /// The content reference is structurally invalid.
    InvalidContentRef(ContentRefError),
    /// The reference names a sealed object without the NFT grant it needs.
    SealedWithoutNft,
    /// The isolation policy is malformed; carries the reason.
    Policy(&'static str),
    /// The name proof does not fold to the trusted root; carries why.
    NameProof(String),
    /// The name proof shows the name is not held.
    NameNotInState,
    /// The proven leaf binds another owner or another content.
    NameLeafMismatch,
    /// `issued_epoch` is after `expires_epoch`.
    EpochOrder,
    /// The validity window is longer than [`MAX_LIFETIME_EPOCHS`].
    LifetimeTooLong,
    /// The bundle had expired at the epoch it was checked at.
    Expired {
        /// Epoch the bundle expired at.
        expires_epoch: u64,
        /// Epoch it was checked at.
        at_epoch: u64,
    },
    /// The mirror locator is unset or names an unknown mirror kind.
    BadLocator,
    /// The mirror challenge is out of range for the claimed root.
    BadChallenge,
    /// The attestation answers another nonce than the one drawn.
    WrongNonce,
    /// The mirror proof answers another challenge than the one recorded.
    ProofMismatch,
    /// The mirror proof does not fold to the claimed symbol root.
    ProofPath,
}

impl core::fmt::Display for BundleError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::WrongVersion(v) => write!(f, "bundle version {v} is not {APP_BUNDLE_VERSION}"),
            Self::InvalidName => f.write_str("the bound name is not a .bud label"),
            Self::ManifestObjectMismatch => {
                f.write_str("the manifest record is of another object than the name binds")
            }
            Self::InvalidContentRef(e) => write!(f, "content reference: {e:?}"),
            Self::SealedWithoutNft => f.write_str("a sealed reference needs an NFT grant"),
            Self::Policy(reason) => write!(f, "isolation policy: {reason}"),
            Self::NameProof(reason) => write!(f, "name proof: {reason}"),
            Self::NameNotInState => f.write_str("the name proof shows the name is not held"),
            Self::NameLeafMismatch => f.write_str("the proven leaf binds another owner or content"),
            Self::EpochOrder => f.write_str("issued_epoch is after expires_epoch"),
            Self::LifetimeTooLong => f.write_str("the validity window is longer than allowed"),
            Self::Expired {
                expires_epoch,
                at_epoch,
            } => write!(f, "expired at epoch {expires_epoch}, checked at {at_epoch}"),
            Self::BadLocator => f.write_str("the mirror locator is unset"),
            Self::BadChallenge => f.write_str("the mirror challenge is out of range"),
            Self::WrongNonce => f.write_str("the attestation answers another nonce"),
            Self::ProofMismatch => f.write_str("the mirror proof answers another challenge"),
            Self::ProofPath => f.write_str("the mirror proof does not fold to the symbol root"),
        }
    }
}

impl std::error::Error for BundleError {}

impl From<ContentRefError> for BundleError {
    fn from(e: ContentRefError) -> Self {
        Self::InvalidContentRef(e)
    }
}

/// The isolation an app runs under, committed by [`Self::digest`].
///
/// The fields are the ones a browser actually enforces: which origins may
/// frame the app, how much B.U.D. quota it may spend, which RPC methods it
/// may call, and whether worker scripts and direct network access are allowed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppIsolationPolicy {
    /// Origins allowed to frame the app; `self` or an `https://` origin.
    pub allowed_origins: Vec<String>,
    /// Storage quota the app may spend, in bytes.
    pub storage_quota_bytes: u64,
    /// RPC methods the app may call, as `bud_*` prefixes.
    pub rpc_methods: Vec<String>,
    /// Whether the app may install worker scripts.
    pub worker_scripts_allowed: bool,
    /// Whether the app may open sockets to hosts outside `allowed_origins`.
    pub network_access: bool,
    /// The largest single frame the app may publish.
    pub max_frame_bytes: u32,
}

fn is_valid_policy_origin(origin: &str) -> bool {
    if origin == "self" {
        return true;
    }
    if let Some(rest) = origin.strip_prefix("http://localhost") {
        if rest.is_empty() {
            return true;
        }
        return rest.strip_prefix(':').is_some_and(|port| {
            !port.is_empty()
                && port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|p| p > 0)
        });
    }
    let Some(authority) = origin.strip_prefix("https://") else {
        return false;
    };
    if authority.is_empty() {
        return false;
    }
    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.starts_with('-')
        || host.ends_with('-')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return false;
    }
    match port_opt {
        None => true,
        Some(port) => {
            !port.is_empty()
                && port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|p| p > 0)
        }
    }
}

/// The name record that carries a site's isolation policy, as canonical
/// JSON. The record is in the name's extras, which its leaf commits to.
pub const POLICY_RECORD: &str = "app.policy";

impl AppIsolationPolicy {
    /// The policy of a site whose name sets no [`POLICY_RECORD`]: framed by
    /// itself only, reading names and storage, no workers, no network.
    #[must_use]
    pub fn site_default() -> Self {
        Self {
            allowed_origins: vec!["self".to_string()],
            storage_quota_bytes: 1 << 30,
            rpc_methods: vec!["bud_bns".to_string(), "bud_storageGet".to_string()],
            worker_scripts_allowed: false,
            network_access: false,
            max_frame_bytes: 1 << 20,
        }
    }

    /// The policy a name's records bind: its [`POLICY_RECORD`], or the
    /// default when it sets none.
    ///
    /// # Errors
    ///
    /// [`BundleError::Policy`] for a record that does not parse or validate.
    pub fn bound_by(
        records: &std::collections::BTreeMap<String, String>,
    ) -> Result<Self, BundleError> {
        let policy = match records.get(POLICY_RECORD) {
            Some(text) => serde_json::from_str::<Self>(text)
                .map_err(|_| BundleError::Policy("the policy record does not parse"))?,
            None => Self::site_default(),
        };
        policy.validate()?;
        Ok(policy)
    }

    /// The commitment the bundle carries for this policy.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let flags = [
            u8::from(self.worker_scripts_allowed),
            u8::from(self.network_access),
        ];
        let quota = self.storage_quota_bytes.to_le_bytes();
        let frame = u64::from(self.max_frame_bytes).to_le_bytes();
        let origin_count = (self.allowed_origins.len() as u64).to_le_bytes();
        let method_count = (self.rpc_methods.len() as u64).to_le_bytes();
        let mut fields: Vec<&[u8]> =
            Vec::with_capacity(6 + self.allowed_origins.len() + self.rpc_methods.len());
        fields.push(POLICY_TAG);
        fields.push(&flags);
        fields.push(&quota);
        fields.push(&frame);
        fields.push(&origin_count);
        for origin in &self.allowed_origins {
            fields.push(origin.as_bytes());
        }
        fields.push(&method_count);
        for method in &self.rpc_methods {
            fields.push(method.as_bytes());
        }
        hash_fields_bytes(&fields)
    }

    /// Check the policy a bundle carries.
    ///
    /// # Errors
    ///
    /// [`BundleError::Policy`] naming the first field that is out of range or
    /// not in the canonical form the digest expects (sorted, no duplicates).
    pub fn validate(&self) -> Result<(), BundleError> {
        if self.allowed_origins.len() > MAX_ORIGINS {
            return Err(BundleError::Policy("too many origins"));
        }
        if self.allowed_origins.iter().any(|o| {
            o.len() > MAX_ORIGIN_LEN
                || o.is_empty()
                || o.chars().any(|c| c.is_whitespace() || c.is_control())
                || o.chars().any(|c| c.is_uppercase())
        }) {
            return Err(BundleError::Policy(
                "origin is not lowercase without spaces",
            ));
        }
        if self
            .allowed_origins
            .iter()
            .any(|o| !is_valid_policy_origin(o))
        {
            return Err(BundleError::Policy(
                "origin is not self, https, or localhost",
            ));
        }
        let mut sorted = self.allowed_origins.clone();
        sorted.sort();
        sorted.dedup();
        if sorted != self.allowed_origins {
            return Err(BundleError::Policy("origins are not sorted and unique"));
        }
        if self.storage_quota_bytes == 0 || self.storage_quota_bytes > MAX_QUOTA_BYTES {
            return Err(BundleError::Policy("quota is out of range"));
        }
        if self.rpc_methods.len() > MAX_POLICY_METHODS || self.rpc_methods.is_empty() {
            return Err(BundleError::Policy(
                "the RPC allowlist is empty or too long",
            ));
        }
        if self.rpc_methods.iter().any(|m| {
            m.len() <= "bud_".len()
                || m.len() > MAX_ORIGIN_LEN
                || !m.starts_with("bud_")
                || !m.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        }) {
            return Err(BundleError::Policy("an allowed method is not a bud_* name"));
        }
        let mut sorted_methods = self.rpc_methods.clone();
        sorted_methods.sort();
        sorted_methods.dedup();
        if sorted_methods != self.rpc_methods {
            return Err(BundleError::Policy("RPC methods are not sorted and unique"));
        }
        if self.max_frame_bytes == 0 || u64::from(self.max_frame_bytes) > self.storage_quota_bytes {
            return Err(BundleError::Policy("the frame cap is out of range"));
        }
        Ok(())
    }

    /// Convenience: whether the policy lets the app call `method`.
    ///
    /// A policy entry is a prefix, so `bud_storage` allows
    /// `bud_storageGetGrant` and `bud_storageGetObject`.
    #[must_use]
    pub fn allows_method(&self, method: &str) -> bool {
        self.rpc_methods
            .iter()
            .any(|allowed| method.starts_with(allowed.as_str()))
    }
}

/// A `.bud` site as a client verifies it against a root it trusts: the
/// name's state proof, the content its leaf binds (the site manifest
/// object), that object's record and the isolation policy, in one value
/// (`bud_bnsGetAppBundle`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppBundle {
    /// Format version; must be [`APP_BUNDLE_VERSION`].
    pub version: u16,
    /// The bound name, `<label>.bud`.
    pub name: String,
    /// The name owner the leaf commits to.
    pub owner: Address,
    /// The content the name serves: the site manifest object.
    pub content: ContentRef,
    /// The record of the manifest object.
    pub manifest_record: ObjectRecord,
    /// The isolation policy the site runs under.
    pub policy: AppIsolationPolicy,
    /// The name's state proof, read at `height`.
    pub name_proof: BnsStateProof,
    /// The block the proof was read at; its header commits to the root.
    pub height: u64,
    /// Epoch the bundle was issued at.
    pub issued_epoch: u64,
    /// Epoch the bundle expires at.
    pub expires_epoch: u64,
}

impl AppBundle {
    /// The name binding the leaf must carry.
    ///
    /// # Errors
    ///
    /// [`BundleError::InvalidContentRef`] for a structurally invalid reference
    /// and [`BundleError::SealedWithoutNft`] for a sealed reference with no
    /// NFT grant.
    pub fn binding(&self) -> Result<BudNameBinding, BundleError> {
        let content_ref = ContentRef::new(
            self.content.content_id,
            self.content.object_commitment,
            self.content.nft_id,
        )?;
        if content_ref.content_id.kind == ContentIdKind::Sealed && content_ref.nft_id.is_none() {
            return Err(BundleError::SealedWithoutNft);
        }
        Ok(BudNameBinding {
            name: self.name.clone(),
            owner: self.owner,
            content_ref,
        })
    }

    /// The commitment a gateway names in its answers and a client compares:
    /// the binding, the manifest record, the policy, the root and the
    /// height of the proof, and the window.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let binding = BnsRegistry::content_binding(&self.name, &self.owner, Some(self.content))
            .unwrap_or([0u8; 32]);
        let r = &self.manifest_record;
        hash_fields_bytes(&[
            BUNDLE_TAG,
            &self.version.to_le_bytes(),
            &binding,
            &r.commitment,
            &r.content_id.digest,
            &r.content_id.len.to_le_bytes(),
            &r.object_len.to_le_bytes(),
            &r.codec.to_le_bytes(),
            &r.segments_root,
            &self.policy.digest(),
            &self.name_proof.bns_root,
            &self.height.to_le_bytes(),
            &self.issued_epoch.to_le_bytes(),
            &self.expires_epoch.to_le_bytes(),
        ])
    }

    /// Check the bundle against `trusted_root`, the BNS root of the header at
    /// [`Self::height`] the client trusts, at `at_epoch`.
    ///
    /// # Errors
    ///
    /// The first [`BundleError`] the bundle trips, in this order: version,
    /// name, manifest record, content reference, owner, policy, name proof,
    /// the leaf's owner and content, and the validity window.
    pub fn verify(&self, trusted_root: &[u8; 32], at_epoch: u64) -> Result<(), BundleError> {
        if self.version != APP_BUNDLE_VERSION {
            return Err(BundleError::WrongVersion(self.version));
        }
        if !BnsRegistry::is_valid_name(&self.name) || self.name_proof.name != self.name {
            return Err(BundleError::InvalidName);
        }
        if self.manifest_record.commitment != self.content.object_commitment
            || self.manifest_record.content_id != self.content.content_id
        {
            return Err(BundleError::ManifestObjectMismatch);
        }
        self.binding()?;
        if self.owner == Address::zero() {
            return Err(BundleError::Policy("owner address is unset"));
        }
        self.policy.validate()?;
        let entry = BnsRegistry::verify_state_proof(&self.name_proof, trusted_root, at_epoch)
            .map_err(BundleError::NameProof)?
            .ok_or(BundleError::NameNotInState)?;
        if entry.owner != self.owner || entry.content != Some(self.content) {
            return Err(BundleError::NameLeafMismatch);
        }
        let extras = entry.extras.as_ref().ok_or_else(|| {
            BundleError::NameProof(String::from("the proof withholds the record extras"))
        })?;
        if AppIsolationPolicy::bound_by(&extras.records)? != self.policy {
            return Err(BundleError::Policy("the name binds another policy"));
        }
        if self.issued_epoch > self.expires_epoch || at_epoch < self.issued_epoch {
            return Err(BundleError::EpochOrder);
        }
        if self.expires_epoch - self.issued_epoch > MAX_LIFETIME_EPOCHS {
            return Err(BundleError::LifetimeTooLong);
        }
        if at_epoch >= self.expires_epoch {
            return Err(BundleError::Expired {
                expires_epoch: self.expires_epoch,
                at_epoch,
            });
        }
        Ok(())
    }
}

/// The outside store a mirror attestation is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MirrorKind {
    /// An IPFS `CIDv1` payload digest.
    Ipfs = 1,
    /// An Arweave transaction id.
    Arweave = 2,
}

impl MirrorKind {
    /// The tag the locator digest binds.
    #[must_use]
    pub fn tag(self) -> &'static [u8] {
        match self {
            Self::Ipfs => b"BDLM_MIRROR_IPFS_V1",
            Self::Arweave => b"BDLM_MIRROR_ARWEAVE_V1",
        }
    }

    /// Read a mirror kind from its byte, or `None`.
    #[must_use]
    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Ipfs),
            2 => Some(Self::Arweave),
            _ => None,
        }
    }
}

/// Where a mirror says the object lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirrorLocator {
    /// Which outside store this is.
    pub kind: MirrorKind,
    /// The locator digest: `CIDv1` multihash digest, or Arweave tx id bytes.
    pub digest: [u8; 32],
}

/// The draw a mirror answer is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirrorChallenge {
    /// Segment index the draw is taken from.
    pub segment: u64,
    /// Position of the drawn symbol in the symbol root.
    pub position: u64,
    /// Sub-block index inside the drawn symbol.
    pub sub_block: u64,
    /// The verifier's nonce, so an old answer cannot be replayed.
    pub nonce: [u8; 32],
}

/// A mirror's claim to hold an object, checked rather than believed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageMirrorAttestation {
    /// Format version; must be [`APP_BUNDLE_VERSION`].
    pub version: u16,
    /// The object commitment the mirror claims to hold.
    pub object_commitment: [u8; 32],
    /// The symbol root of the placement the draw is taken from.
    pub symbols_root: [u8; 32],
    /// Number of symbols under that root.
    pub symbol_count: u64,
    /// Sub-blocks per symbol.
    pub sub_blocks: u64,
    /// Where the mirror says the object lives.
    pub locator: MirrorLocator,
    /// The draw the answer is bound to.
    pub challenge: MirrorChallenge,
    /// The two-path custody proof of the drawn sub-block.
    pub proof: CustodyProof,
    /// Epoch the mirror answered at.
    pub attested_epoch: u64,
    /// Epoch the answer stops counting.
    pub expires_epoch: u64,
}

impl StorageMirrorAttestation {
    /// The commitment a client compares across mirrors.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let version = self.version.to_le_bytes();
        let count = self.symbol_count.to_le_bytes();
        let subs = self.sub_blocks.to_le_bytes();
        let segment = self.challenge.segment.to_le_bytes();
        let position = self.challenge.position.to_le_bytes();
        let sub_block = self.challenge.sub_block.to_le_bytes();
        let esi = self.proof.esi.to_le_bytes();
        let attested = self.attested_epoch.to_le_bytes();
        let expires = self.expires_epoch.to_le_bytes();
        let symbol_path_len = (self.proof.symbol_path.len() as u64).to_le_bytes();
        let root_path_len = (self.proof.root_path.len() as u64).to_le_bytes();
        let mut owned: Vec<Vec<u8>> = vec![
            MIRROR_TAG.to_vec(),
            version.to_vec(),
            self.object_commitment.to_vec(),
            self.symbols_root.to_vec(),
            count.to_vec(),
            subs.to_vec(),
            self.locator.kind.tag().to_vec(),
            self.locator.digest.to_vec(),
            segment.to_vec(),
            position.to_vec(),
            sub_block.to_vec(),
            self.challenge.nonce.to_vec(),
            esi.to_vec(),
            self.proof.bytes.to_vec(),
            attested.to_vec(),
            expires.to_vec(),
            symbol_path_len.to_vec(),
        ];
        for step in &self.proof.symbol_path {
            // A step with no sibling is marked, so a short path cannot be
            // confused with a longer one.
            owned.push(match step {
                Some(sibling) => sibling.to_vec(),
                None => vec![0u8],
            });
        }
        owned.push(root_path_len.to_vec());
        for step in &self.proof.root_path {
            owned.push(match step {
                Some(sibling) => sibling.to_vec(),
                None => vec![0u8],
            });
        }
        let fields: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
        hash_fields_bytes(&fields)
    }

    /// Check the attestation against the nonce the verifier drew.
    ///
    /// # Errors
    ///
    /// [`BundleError::WrongVersion`], [`BundleError::BadLocator`],
    /// [`BundleError::BadChallenge`], [`BundleError::WrongNonce`],
    /// [`BundleError::ProofMismatch`], [`BundleError::ProofPath`],
    /// [`BundleError::EpochOrder`], [`BundleError::LifetimeTooLong`] or
    /// [`BundleError::Expired`].
    pub fn verify(&self, expected_nonce: &[u8; 32], at_epoch: u64) -> Result<(), BundleError> {
        if self.version != APP_BUNDLE_VERSION {
            return Err(BundleError::WrongVersion(self.version));
        }
        if self.locator.digest == [0u8; 32] || self.object_commitment == [0u8; 32] {
            return Err(BundleError::BadLocator);
        }
        if self.symbols_root == [0u8; 32]
            || self.symbol_count == 0
            || self.symbol_count > MAX_MIRROR_SYMBOLS
            || self.sub_blocks == 0
            || self.sub_blocks > MAX_MIRROR_SUB_BLOCKS
        {
            return Err(BundleError::BadChallenge);
        }
        if *expected_nonce == [0u8; 32]
            || self.challenge.position >= self.symbol_count
            || self.challenge.sub_block >= self.sub_blocks
            || self.challenge.nonce != *expected_nonce
        {
            return Err(BundleError::WrongNonce);
        }
        if self.attested_epoch > self.expires_epoch || at_epoch < self.attested_epoch {
            return Err(BundleError::EpochOrder);
        }
        if self.expires_epoch - self.attested_epoch > MAX_LIFETIME_EPOCHS {
            return Err(BundleError::LifetimeTooLong);
        }
        if at_epoch >= self.expires_epoch {
            return Err(BundleError::Expired {
                expires_epoch: self.expires_epoch,
                at_epoch,
            });
        }
        let audit = Audit {
            segment: self.challenge.segment,
            position: self.challenge.position,
            sub_block: self.challenge.sub_block,
        };
        let ctx = ProofContext {
            symbol_root: self.symbols_root,
            symbol_count: self.symbol_count,
            sub_blocks: self.sub_blocks,
        };
        match self.proof.verify(&audit, &ctx) {
            Ok(()) => Ok(()),
            Err(ProofError::WrongChallenge) => Err(BundleError::ProofMismatch),
            Err(ProofError::BadPath) => Err(BundleError::ProofPath),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bud::content_id::ContentId;
    use crate::bud::custody;
    use crate::bud::limits::{BudLimits, Profile};
    use crate::bud::pipeline::prepare_public_upload;
    use crate::bud::registry::BudRegistry;

    const PROFILE: Profile = Profile {
        id: 0,
        qr_version: 40,
        symbol_size: 128,
        fps: 10,
        k_max: 16,
    };

    fn addr(byte: u8) -> Address {
        Address::from([byte; 32])
    }

    fn policy() -> AppIsolationPolicy {
        AppIsolationPolicy {
            allowed_origins: vec!["https://app.bud".to_string(), "self".to_string()],
            storage_quota_bytes: 1 << 30,
            rpc_methods: vec!["bud_storage".to_string()],
            worker_scripts_allowed: false,
            network_access: false,
            max_frame_bytes: 1 << 20,
        }
    }

    fn manifest_record(bytes: &[u8]) -> ObjectRecord {
        prepare_public_upload(
            bytes,
            &PROFILE,
            &BudLimits::default(),
            crate::bud::pipeline::test_space(&PROFILE),
        )
        .expect("coded")
        .record
    }

    /// A name registry holding `alice.bud` bound to a site manifest object,
    /// the bundle that proves it, and the root a client trusts.
    fn fixture() -> (AppBundle, [u8; 32]) {
        let owner = addr(1);
        let record = manifest_record(br#"{"index":"index.html","routes":{}}"#);
        let content = ContentRef::new(record.content_id, record.commitment, None).expect("ref");
        let mut bud = BudRegistry::default();
        bud.register_placed(owner.0, record.clone(), 1, 1_000)
            .expect("registered");
        let mut bns = BnsRegistry::new();
        bns.register("alice.bud".to_string(), owner, 1, 1_000)
            .expect("name");
        bns.set_content("alice.bud", &owner, &bud, Some(content), 2)
            .expect("bound");
        let mut records = std::collections::BTreeMap::new();
        records.insert(
            POLICY_RECORD.to_string(),
            Some(serde_json::to_string(&policy()).expect("json")),
        );
        bns.set_records("alice.bud", &owner, &records, 3)
            .expect("policy record");
        let bundle = AppBundle {
            version: APP_BUNDLE_VERSION,
            name: "alice.bud".to_string(),
            owner,
            content,
            manifest_record: record,
            policy: policy(),
            name_proof: bns.prove_name("alice.bud", 10),
            height: 7,
            issued_epoch: 10,
            expires_epoch: 100,
        };
        (bundle, bns.root())
    }

    #[test]
    fn app_bundle_digest_matches_the_wallet_vector() {
        // The bundle `budlum-wallet-core`'s `the_wallet_bundle_digest_is_the_nodes`
        // recomputes: a browser checks a gateway's bundle header with it.
        let content_id = ContentId {
            kind: ContentIdKind::Public,
            digest: [2; 32],
            len: 10,
        };
        let mut record = manifest_record(b"vector");
        record.content_id = content_id;
        record.commitment = [3; 32];
        record.object_len = 100;
        record.codec = 0;
        record.segments_root = [4; 32];
        let bundle = AppBundle {
            version: APP_BUNDLE_VERSION,
            name: "alice.bud".to_string(),
            owner: addr(1),
            content: ContentRef::new(content_id, [3; 32], None).expect("ref"),
            manifest_record: record,
            policy: AppIsolationPolicy::site_default(),
            name_proof: BnsStateProof {
                name: "alice.bud".to_string(),
                included: true,
                bns_root: [5; 32],
                meta_digest: [0; 32],
                names_count: 1,
                epoch: 10,
                entry: None,
                absence: None,
            },
            height: 7,
            issued_epoch: 10,
            expires_epoch: 100,
        };
        assert_eq!(
            hex::encode(bundle.digest()),
            "cf1da2039d4b661673c27b3cb9e66a0fe9f31b4b71de01cb45b649fdcf5dc664"
        );
    }

    #[test]
    fn an_app_bundle_verifies_against_a_trusted_root_and_refuses_a_swapped_manifest() {
        let (bundle, root) = fixture();
        assert_eq!(bundle.verify(&root, 50), Ok(()));
        assert_eq!(bundle.binding().expect("binding").name, "alice.bud");
        assert_ne!(bundle.digest(), [0u8; 32]);
        // Another manifest object in place of the bound one: its record and
        // its reference agree with each other but not with the leaf.
        let swapped = manifest_record(br#"{"index":"evil.html","routes":{}}"#);
        let mut forged = bundle.clone();
        forged.content =
            ContentRef::new(swapped.content_id, swapped.commitment, None).expect("ref");
        forged.manifest_record = swapped;
        assert_eq!(forged.verify(&root, 50), Err(BundleError::NameLeafMismatch));
        assert_ne!(forged.digest(), bundle.digest());
        // A record of another object than the reference names.
        let mut half = bundle;
        half.manifest_record.commitment = [0x99; 32];
        assert_eq!(
            half.verify(&root, 50),
            Err(BundleError::ManifestObjectMismatch)
        );
    }

    #[test]
    fn a_policy_the_name_does_not_bind_is_refused() {
        let (mut bundle, root) = fixture();
        bundle.policy = AppIsolationPolicy::site_default();
        assert_eq!(
            bundle.verify(&root, 50),
            Err(BundleError::Policy("the name binds another policy"))
        );
        assert!(AppIsolationPolicy::site_default().validate().is_ok());
        let none = std::collections::BTreeMap::new();
        assert_eq!(
            AppIsolationPolicy::bound_by(&none),
            Ok(AppIsolationPolicy::site_default())
        );
    }

    #[test]
    fn a_name_proved_against_another_state_root_is_refused() {
        let (bundle, _) = fixture();
        assert!(matches!(
            bundle.verify(&[0x11; 32], 50),
            Err(BundleError::NameProof(_))
        ));
    }

    #[test]
    fn a_bundle_whose_owner_moved_after_the_proof_is_refused() {
        let (mut bundle, root) = fixture();
        bundle.owner = addr(2);
        assert_eq!(bundle.verify(&root, 50), Err(BundleError::NameLeafMismatch));
    }

    #[test]
    fn a_name_the_registry_does_not_hold_is_refused() {
        let owner = addr(1);
        let record = manifest_record(b"{}");
        let content = ContentRef::new(record.content_id, record.commitment, None).expect("ref");
        let mut bns = BnsRegistry::new();
        bns.register("alice.bud".to_string(), owner, 1, 1_000)
            .expect("name");
        let bundle = AppBundle {
            version: APP_BUNDLE_VERSION,
            name: "carol.bud".to_string(),
            owner,
            content,
            manifest_record: record,
            policy: policy(),
            name_proof: bns.prove_name("carol.bud", 10),
            height: 7,
            issued_epoch: 10,
            expires_epoch: 100,
        };
        assert_eq!(
            bundle.verify(&bns.root(), 50),
            Err(BundleError::NameNotInState)
        );
    }

    #[test]
    fn an_expired_bundle_is_refused_with_the_epochs_it_names() {
        let (bundle, root) = fixture();
        assert_eq!(
            bundle.verify(&root, 100),
            Err(BundleError::Expired {
                expires_epoch: 100,
                at_epoch: 100
            })
        );
    }

    #[test]
    fn a_bundle_validity_window_longer_than_the_cap_is_refused() {
        let (mut bundle, root) = fixture();
        bundle.expires_epoch = bundle.issued_epoch + MAX_LIFETIME_EPOCHS + 1;
        assert_eq!(bundle.verify(&root, 50), Err(BundleError::LifetimeTooLong));
    }

    #[test]
    fn a_sealed_reference_without_the_nft_grant_is_refused() {
        let (mut bundle, root) = fixture();
        bundle.content.content_id.kind = ContentIdKind::Sealed;
        bundle.manifest_record.content_id.kind = ContentIdKind::Sealed;
        assert_eq!(bundle.verify(&root, 50), Err(BundleError::SealedWithoutNft));
        assert_eq!(bundle.binding(), Err(BundleError::SealedWithoutNft));
    }

    #[test]
    fn a_policy_with_unsorted_origins_is_refused() {
        let (mut bundle, root) = fixture();
        // "self" sorts after "https://app.bud", so this order is not canonical.
        bundle.policy.allowed_origins = vec!["self".to_string(), "https://app.bud".to_string()];
        assert_eq!(
            bundle.verify(&root, 50),
            Err(BundleError::Policy("origins are not sorted and unique"))
        );
    }

    #[test]
    fn a_policy_quota_over_the_cap_is_refused() {
        let (mut bundle, root) = fixture();
        bundle.policy.storage_quota_bytes = MAX_QUOTA_BYTES + 1;
        assert_eq!(
            bundle.verify(&root, 50),
            Err(BundleError::Policy("quota is out of range"))
        );
    }

    #[test]
    fn a_policy_frame_cap_over_its_quota_is_refused() {
        let (mut bundle, root) = fixture();
        bundle.policy.storage_quota_bytes = 1 << 10;
        bundle.policy.max_frame_bytes = 1 << 20;
        assert_eq!(
            bundle.verify(&root, 50),
            Err(BundleError::Policy("the frame cap is out of range"))
        );
    }

    #[test]
    fn the_policy_digest_follows_every_field() {
        let base = policy();
        let mut wider = base.clone();
        wider.storage_quota_bytes += 1;
        let mut opened = base.clone();
        opened.network_access = true;
        let mut method = base.clone();
        method.rpc_methods = vec!["bud_storageGetGrant".to_string()];
        assert_ne!(base.digest(), wider.digest());
        assert_ne!(base.digest(), opened.digest());
        assert_ne!(base.digest(), method.digest());
        assert!(base.allows_method("bud_storageGetGrant"));
        assert!(!base.allows_method("bud_mint"));
    }

    #[test]
    fn the_bundle_digest_follows_the_policy_and_the_epochs() {
        let (bundle, _) = fixture();
        let mut other = bundle.clone();
        other.policy.rpc_methods = vec!["bud_mine".to_string()];
        assert_ne!(bundle.digest(), other.digest());
        let mut later = bundle.clone();
        later.expires_epoch += 1;
        assert_ne!(bundle.digest(), later.digest());
    }

    fn mirror_fixture() -> (StorageMirrorAttestation, [u8; 32]) {
        let symbol: Vec<u8> = (0..custody::SUB_BLOCK * 4).map(|i| i as u8).collect();
        let leaf = custody::symbol_leaf(&symbol);
        let placed = vec![(0u32, leaf)];
        let proof = custody::prove(0, &placed, 0, &symbol, 3).expect("custody proof");
        let root = custody::symbol_root(&placed);
        let attestation = StorageMirrorAttestation {
            version: APP_BUNDLE_VERSION,
            object_commitment: [0x77; 32],
            symbols_root: root,
            symbol_count: 1,
            sub_blocks: 4,
            locator: MirrorLocator {
                kind: MirrorKind::Ipfs,
                digest: [0x5a; 32],
            },
            challenge: MirrorChallenge {
                segment: 0,
                position: 0,
                sub_block: 3,
                nonce: [0x2b; 32],
            },
            proof,
            attested_epoch: 10,
            expires_epoch: 40,
        };
        (attestation, root)
    }

    #[test]
    fn a_mirror_answer_folds_to_the_symbol_root_it_claims() {
        let (attestation, root) = mirror_fixture();
        assert_eq!(attestation.symbols_root, root);
        assert_eq!(attestation.verify(&[0x2b; 32], 20), Ok(()));
        assert_ne!(attestation.digest(), [0u8; 32]);
    }

    #[test]
    fn a_mirror_answer_to_another_nonce_is_refused() {
        let (attestation, _) = mirror_fixture();
        assert_eq!(
            attestation.verify(&[0x2c; 32], 20),
            Err(BundleError::WrongNonce)
        );
    }

    #[test]
    fn a_mirror_answer_drawn_from_another_position_is_refused() {
        let (mut attestation, _) = mirror_fixture();
        attestation.challenge.position = 1;
        assert_eq!(
            attestation.verify(&[0x2b; 32], 20),
            Err(BundleError::WrongNonce)
        );
    }

    #[test]
    fn a_mirror_answer_with_tampered_bytes_is_refused() {
        let (mut attestation, _) = mirror_fixture();
        attestation.proof.bytes[0] ^= 0xff;
        assert_eq!(
            attestation.verify(&[0x2b; 32], 20),
            Err(BundleError::ProofPath)
        );
    }

    #[test]
    fn an_expired_mirror_answer_is_refused() {
        let (attestation, _) = mirror_fixture();
        assert_eq!(
            attestation.verify(&[0x2b; 32], 40),
            Err(BundleError::Expired {
                expires_epoch: 40,
                at_epoch: 40
            })
        );
    }

    #[test]
    fn a_mirror_answer_with_an_unset_locator_is_refused() {
        let (mut attestation, _) = mirror_fixture();
        attestation.locator.digest = [0u8; 32];
        assert_eq!(
            attestation.verify(&[0x2b; 32], 20),
            Err(BundleError::BadLocator)
        );
    }

    #[test]
    fn a_mirror_answer_claiming_more_symbols_than_the_cap_is_refused() {
        let (mut attestation, _) = mirror_fixture();
        attestation.symbol_count = MAX_MIRROR_SYMBOLS + 1;
        assert_eq!(
            attestation.verify(&[0x2b; 32], 20),
            Err(BundleError::BadChallenge)
        );
    }

    #[test]
    fn mirror_digest_separates_high_esi_and_path_boundaries() {
        let (mut a, _) = mirror_fixture();
        let mut b = a.clone();
        a.proof.esi = 1;
        b.proof.esi = 257;
        assert_ne!(
            a.digest(),
            b.digest(),
            "u32 esi must not be truncated to u8 in mirror digest"
        );

        let (mut left, _) = mirror_fixture();
        let mut right = left.clone();
        left.proof.symbol_path = vec![Some([0x11; 32]), Some([0x22; 32])];
        left.proof.root_path = vec![Some([0x33; 32])];
        right.proof.symbol_path = vec![Some([0x11; 32])];
        right.proof.root_path = vec![Some([0x22; 32]), Some([0x33; 32])];
        assert_ne!(
            left.digest(),
            right.digest(),
            "symbol_path and root_path boundaries must be domain-separated"
        );
    }

    #[test]
    fn mirror_verify_rejects_zero_nonce_future_epoch_and_excess_lifetime() {
        let (mut zero_nonce, _) = mirror_fixture();
        zero_nonce.challenge.nonce = [0u8; 32];
        assert!(zero_nonce.verify(&[0u8; 32], 20).is_err());

        let (future, _) = mirror_fixture();
        assert!(future.verify(&[0x2b; 32], 9).is_err());

        let (mut long_lived, _) = mirror_fixture();
        long_lived.expires_epoch = long_lived.attested_epoch + MAX_LIFETIME_EPOCHS + 1;
        assert!(long_lived.verify(&[0x2b; 32], 20).is_err());
    }

    #[test]
    fn policy_rejects_delimiter_collision_wildcard_rpc_and_spoofed_localhost() {
        let mut split = policy();
        split.allowed_origins = vec!["https://a.bud".to_string(), "https://b.bud".to_string()];
        let mut injected = policy();
        injected.allowed_origins = vec!["https://a.bud\u{1f}https://b.bud".to_string()];
        assert_ne!(
            split.digest(),
            injected.digest(),
            "control delimiter in allowed_origins must not collide policy digests"
        );
        assert!(injected.validate().is_err());

        let mut wildcard = policy();
        wildcard.rpc_methods = vec!["bud_".to_string()];
        assert!(wildcard.validate().is_err());

        let mut unsorted_rpc = policy();
        unsorted_rpc.rpc_methods = vec!["bud_z".to_string(), "bud_a".to_string()];
        assert!(unsorted_rpc.validate().is_err());

        let mut dup_rpc = policy();
        dup_rpc.rpc_methods = vec!["bud_storage".to_string(), "bud_storage".to_string()];
        assert!(dup_rpc.validate().is_err());

        let mut bare_https = policy();
        bare_https.allowed_origins = vec!["https://".to_string()];
        assert!(bare_https.validate().is_err());

        let mut spoofed_local = policy();
        spoofed_local.allowed_origins = vec!["http://localhost.evil.com".to_string()];
        assert!(spoofed_local.validate().is_err());
    }

    #[test]
    fn bundle_verify_rejects_a_zero_owner_a_future_epoch_and_a_bad_name() {
        let (base, root) = fixture();
        assert_eq!(base.verify(&root, 9), Err(BundleError::EpochOrder));
        let mut bad_name = base.clone();
        bad_name.name = "-alice.bud".to_string();
        assert_eq!(bad_name.verify(&root, 50), Err(BundleError::InvalidName));
        bad_name.name = "alice".to_string();
        assert_eq!(bad_name.verify(&root, 50), Err(BundleError::InvalidName));
        let mut zero_owner = base;
        zero_owner.owner = Address::zero();
        assert!(zero_owner.verify(&root, 50).is_err());
    }
}
