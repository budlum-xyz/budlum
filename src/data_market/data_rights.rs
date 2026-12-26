//! Polen Data Rights - AccessGrant v2 primitives.
//!
//! The metaphor for the user: the data bud belongs to the user; what is sold
//! is not the bud itself but its polen. That is why this module defines the
//! triple of `DataAsset` + `AccessGrant` + the AI input-ref gate.
//!
//! The security rule: an AI input_ref pointing at Polen/B.U.D. data cannot be
//! admitted without a valid AccessGrant. There is no DAO or admin override.

use crate::bud::ContentId;
use crate::core::address::Address;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{AssetId, GrantId, Signature64};

/// The AI `input_ref` prefix. A payload starting with it counts as a Polen
/// data-ref and has to pass the strict `AccessGrant` check.
pub const POLLEN_AI_INPUT_REF_PREFIX: &[u8] = b"BDLM_POLLEN_AI_INPUT_REF_V1";

/// HPKE KEM 0x647a, MLKEM768-X25519. The only
/// suite a mainnet policy may name.
/// exposed for: polen surface - offer/data-rights readers land with the polen rollout.
pub const HPKE_SUITE_MLKEM768_X25519: u16 = 0x647a;

/// HPKE KEM 0x0020, X25519 alone. A recorded ciphertext opens once a quantum
/// attacker exists, so it is a devnet and testnet suite only.
/// exposed for: polen surface - offer/data-rights readers land with the polen rollout.
pub const HPKE_SUITE_X25519_ONLY: u16 = 0x0020;

/// Public key size of KEM 0x647a: ML-KEM-768 encapsulation key (1,184 bytes)
/// plus X25519 (32 bytes).
/// exposed for: polen surface - offer/data-rights readers land with the polen rollout.
pub const HPKE_MLKEM768_X25519_PUBLIC_KEY_BYTES: u16 = 1216;

const _: () = assert!(
    HPKE_MLKEM768_X25519_PUBLIC_KEY_BYTES as usize == crate::crypto::hpke::HPKE_PUBLIC_KEY_LEN
);

/// First policy version a mainnet chain accepts. Version 1 carried the
/// X25519-only default; the post-quantum default starts at 2.
/// exposed for: polen surface - offer/data-rights readers land with the polen rollout.
pub const MAINNET_MIN_ENCRYPTION_POLICY_VERSION: u32 = 2;

/// DAO-managed encryption policy. DAO can tune protocol parameters, but it
/// Cannot decrypt data, grant read access, or override owner signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptionPolicy {
    pub version: u32,
    pub hpke_suite_id: u16,
    pub min_public_key_bytes: u16,
    pub max_grant_duration_blocks: u64,
    pub deprecated_after_block: Option<u64>,
    pub active: bool,
}

impl EncryptionPolicy {
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate(&self) -> Result<(), String> {
        if self.version == 0 {
            return Err("EncryptionPolicy version must be >= 1".into());
        }
        if self.hpke_suite_id == 0 {
            return Err("EncryptionPolicy hpke_suite_id must be non-zero".into());
        }
        if self.min_public_key_bytes < 32 {
            return Err("EncryptionPolicy min_public_key_bytes must be >= 32".into());
        }
        if self.max_grant_duration_blocks == 0 {
            return Err("EncryptionPolicy max_grant_duration_blocks must be >= 1".into());
        }
        if let Some(deprecated) = self.deprecated_after_block {
            if deprecated == 0 {
                return Err("EncryptionPolicy deprecated_after_block cannot be zero".into());
            }
        }
        if self.hpke_suite_id == HPKE_SUITE_MLKEM768_X25519
            && self.min_public_key_bytes < HPKE_MLKEM768_X25519_PUBLIC_KEY_BYTES
        {
            return Err(format!(
                "EncryptionPolicy suite 0x{HPKE_SUITE_MLKEM768_X25519:04x} needs min_public_key_bytes >= {HPKE_MLKEM768_X25519_PUBLIC_KEY_BYTES}"
            ));
        }
        Ok(())
    }

    /// The post-quantum default: KEM 0x647a with the full public key size.
    /// Test fixture: production policies arrive through governance.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn post_quantum(
        version: u32,
        max_grant_duration_blocks: u64,
        deprecated_after_block: Option<u64>,
    ) -> Self {
        Self {
            version,
            hpke_suite_id: HPKE_SUITE_MLKEM768_X25519,
            min_public_key_bytes: HPKE_MLKEM768_X25519_PUBLIC_KEY_BYTES,
            max_grant_duration_blocks,
            deprecated_after_block,
            active: true,
        }
    }

    /// [`Self::validate`] plus the rules of the chain the policy is for.
    ///
    /// A mainnet policy names suite 0x647a, and its version is at least
    /// [`MAINNET_MIN_ENCRYPTION_POLICY_VERSION`]. Suite 0x0020 (X25519 only)
    /// is refused there. An unknown chain id is judged as mainnet: a chain
    /// the node cannot name gets the strict rule, not the loose one.
    ///
    /// # Errors
    ///
    /// Returns the first rule the policy breaks.
    pub fn validate_for_chain(&self, chain_id: u64) -> Result<(), String> {
        self.validate()?;
        let relaxed = matches!(
            crate::core::chain_config::Network::from_chain_id(chain_id),
            Some(
                crate::core::chain_config::Network::Devnet
                    | crate::core::chain_config::Network::Testnet
            )
        );
        if relaxed {
            return Ok(());
        }
        if self.hpke_suite_id != HPKE_SUITE_MLKEM768_X25519 {
            return Err(format!(
                "EncryptionPolicy suite 0x{:04x} is refused on mainnet: only 0x{HPKE_SUITE_MLKEM768_X25519:04x} (MLKEM768-X25519) is accepted",
                self.hpke_suite_id
            ));
        }
        if self.version < MAINNET_MIN_ENCRYPTION_POLICY_VERSION {
            return Err(format!(
                "EncryptionPolicy version {} is below the mainnet minimum {MAINNET_MIN_ENCRYPTION_POLICY_VERSION}",
                self.version
            ));
        }
        Ok(())
    }

    /// Whether a grant duration conforms to this policy.
    ///
    /// Until now `max_grant_duration_blocks` was only a stored number: the
    /// policy was recorded, validated and folded into the Merkle leaf, but no
    /// grant was ever measured against it. The DAO's "at most N blocks"
    /// decision was therefore a wish - a grant exceeding the requested
    /// duration was admitted.
    ///
    /// # Errors
    ///
    /// Refuses when the policy is inactive, when it is no longer valid at this
    /// block (`deprecated_after_block`), or when the requested duration
    /// exceeds the ceiling.
    pub fn check_grant_duration(
        &self,
        issued_at_block: u64,
        expires_at_block: u64,
    ) -> Result<(), String> {
        if !self.active {
            return Err(format!(
                "EncryptionPolicy v{} is not active; a grant cannot cite it",
                self.version
            ));
        }
        if let Some(deprecated) = self.deprecated_after_block {
            if issued_at_block >= deprecated {
                return Err(format!(
                    "EncryptionPolicy v{} was deprecated after block {deprecated}; grant issued at {issued_at_block}",
                    self.version
                ));
            }
        }
        // We do not refuse an inverted range here: `validate_shape` already
        // says `expires > issued`. The only question this asks is whether the
        // ceiling was exceeded, and on underflow the answer is "it was".
        let requested = expires_at_block.saturating_sub(issued_at_block);
        if requested > self.max_grant_duration_blocks {
            return Err(format!(
                "AccessGrant duration {requested} exceeds EncryptionPolicy v{} maximum {}",
                self.version, self.max_grant_duration_blocks
            ));
        }
        Ok(())
    }
    #[must_use]
    pub fn calculate_leaf(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_POLLEN_ENCRYPTION_POLICY_V1");
        hasher.update(self.version.to_le_bytes());
        hasher.update(self.hpke_suite_id.to_le_bytes());
        hasher.update(self.min_public_key_bytes.to_le_bytes());
        hasher.update(self.max_grant_duration_blocks.to_le_bytes());
        match self.deprecated_after_block {
            Some(block) => {
                hasher.update([1u8]);
                hasher.update(block.to_le_bytes());
            }
            None => hasher.update([0u8]),
        }
        hasher.update([u8::from(self.active)]);
        hasher.finalize().into()
    }
}

/// The `SaleAuthorization` identity = the canonical seller authorization hash.
pub type SaleAuthorizationId = AssetId;

/// Owner/seller signed authorization to sell polen for a `DataAsset`.
///
/// This is the bridge between "the bud is mine" and "I am selling my polen":
/// The `DataAsset` remains owned by `seller`, while grants may be issued under
/// This bounded authorization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaleAuthorization {
    pub authorization_id: SaleAuthorizationId,
    pub asset_id: AssetId,
    pub seller: Address,
    pub unit_price: u64,
    pub valid_from_block: u64,
    pub expires_at_block: u64,
    pub max_grants: u32,
    #[serde(default)]
    pub grants_issued: u32,
    pub terms_hash: [u8; 32],
    pub seller_signature: Signature64,
}

impl SaleAuthorization {
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new_unsigned(
        asset_id: AssetId,
        seller: Address,
        unit_price: u64,
        valid_from_block: u64,
        expires_at_block: u64,
        max_grants: u32,
        terms_hash: [u8; 32],
    ) -> Self {
        let authorization_id = Self::derive_id(
            &asset_id,
            &seller,
            unit_price,
            valid_from_block,
            expires_at_block,
            max_grants,
            &terms_hash,
        );
        Self {
            authorization_id,
            asset_id,
            seller,
            unit_price,
            valid_from_block,
            expires_at_block,
            max_grants,
            grants_issued: 0,
            terms_hash,
            seller_signature: Signature64::SENTINEL,
        }
    }

    #[must_use]
    pub fn derive_id(
        asset_id: &AssetId,
        seller: &Address,
        unit_price: u64,
        valid_from_block: u64,
        expires_at_block: u64,
        max_grants: u32,
        terms_hash: &[u8; 32],
    ) -> SaleAuthorizationId {
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_POLLEN_SALE_AUTHORIZATION_V1");
        hasher.update(asset_id.0);
        hasher.update(seller.as_bytes());
        hasher.update(unit_price.to_le_bytes());
        hasher.update(valid_from_block.to_le_bytes());
        hasher.update(expires_at_block.to_le_bytes());
        hasher.update(max_grants.to_le_bytes());
        hasher.update(terms_hash);
        AssetId(hasher.finalize().into())
    }

    /// Signing hash for wallets. This deliberately excludes `seller_signature`
    /// And mutable `grants_issued`.
    #[must_use]
    pub fn signing_hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_POLLEN_SALE_AUTHORIZATION_SIGNING_V1");
        hasher.update(self.authorization_id.0);
        hasher.update(self.asset_id.0);
        hasher.update(self.seller.as_bytes());
        hasher.update(self.unit_price.to_le_bytes());
        hasher.update(self.valid_from_block.to_le_bytes());
        hasher.update(self.expires_at_block.to_le_bytes());
        hasher.update(self.max_grants.to_le_bytes());
        hasher.update(self.terms_hash);
        hasher.finalize().into()
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate_shape(&self) -> Result<(), String> {
        if self.authorization_id == SaleAuthorizationId::zero() {
            return Err("SaleAuthorization authorization_id cannot be zero".into());
        }
        if self.asset_id == AssetId::zero() {
            return Err("SaleAuthorization asset_id cannot be zero".into());
        }
        if self.seller == Address::zero() {
            return Err("SaleAuthorization seller cannot be zero".into());
        }
        if self.unit_price == 0 {
            return Err("SaleAuthorization unit_price must be >= 1".into());
        }
        if self.expires_at_block <= self.valid_from_block {
            return Err("SaleAuthorization expires_at_block must be after valid_from_block".into());
        }
        if self.max_grants == 0 {
            return Err("SaleAuthorization max_grants must be >= 1".into());
        }
        if self.grants_issued > self.max_grants {
            return Err("SaleAuthorization grants_issued exceeds max_grants".into());
        }
        if self.seller_signature.is_sentinel() {
            return Err("SaleAuthorization seller_signature sentinel is invalid".into());
        }
        let expected = Self::derive_id(
            &self.asset_id,
            &self.seller,
            self.unit_price,
            self.valid_from_block,
            self.expires_at_block,
            self.max_grants,
            &self.terms_hash,
        );
        if self.authorization_id != expected {
            return Err("SaleAuthorization id does not match canonical preimage".into());
        }
        Ok(())
    }

    #[must_use]
    pub fn can_issue(&self, current_block: u64) -> bool {
        current_block >= self.valid_from_block
            && current_block <= self.expires_at_block
            && self.grants_issued < self.max_grants
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn record_issued_grant(&mut self) -> Result<(), String> {
        if self.grants_issued >= self.max_grants {
            return Err("SaleAuthorization grant limit exhausted".into());
        }
        self.grants_issued = self.grants_issued.saturating_add(1);
        Ok(())
    }

    #[must_use]
    pub fn calculate_leaf(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_POLLEN_SALE_AUTHORIZATION_LEAF_V1");
        hasher.update(self.authorization_id.0);
        hasher.update(self.asset_id.0);
        hasher.update(self.seller.as_bytes());
        hasher.update(self.unit_price.to_le_bytes());
        hasher.update(self.valid_from_block.to_le_bytes());
        hasher.update(self.expires_at_block.to_le_bytes());
        hasher.update(self.max_grants.to_le_bytes());
        hasher.update(self.grants_issued.to_le_bytes());
        hasher.update(self.terms_hash);
        hasher.update(self.seller_signature.as_bytes());
        hasher.finalize().into()
    }
}

/// `DataAsset` lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum DataAssetStatus {
    #[default]
    Active,
    Revoked,
}

/// The user's sellable data asset. The asset itself is not sold; the access
/// polen is sold through an `AccessGrant`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataAsset {
    pub asset_id: AssetId,
    pub owner: Address,
    pub manifest_id: ContentId,
    pub metadata_commitment: [u8; 32],
    pub encrypted: bool,
    #[serde(default)]
    pub status: DataAssetStatus,
}

impl DataAsset {
    #[must_use]
    pub fn new(
        owner: Address,
        manifest_id: ContentId,
        metadata_commitment: [u8; 32],
        encrypted: bool,
    ) -> Self {
        let asset_id = Self::derive_id(&owner, &manifest_id, &metadata_commitment);
        Self {
            asset_id,
            owner,
            manifest_id,
            metadata_commitment,
            encrypted,
            status: DataAssetStatus::Active,
        }
    }

    #[must_use]
    pub fn derive_id(
        owner: &Address,
        manifest_id: &ContentId,
        metadata_commitment: &[u8; 32],
    ) -> AssetId {
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_POLLEN_DATA_ASSET_V1");
        hasher.update(owner.as_bytes());
        hasher.update(manifest_id.digest);
        hasher.update(metadata_commitment);
        AssetId(hasher.finalize().into())
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate(&self) -> Result<(), String> {
        if self.asset_id == AssetId::zero() {
            return Err("DataAsset asset_id cannot be zero".into());
        }
        if self.owner == Address::zero() {
            return Err("DataAsset owner cannot be zero".into());
        }
        let expected = Self::derive_id(&self.owner, &self.manifest_id, &self.metadata_commitment);
        if self.asset_id != expected {
            return Err("DataAsset asset_id does not match canonical preimage".into());
        }
        Ok(())
    }

    #[must_use]
    pub fn is_active(&self) -> bool {
        self.status == DataAssetStatus::Active
    }

    #[must_use]
    pub fn calculate_leaf(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_POLLEN_DATA_ASSET_LEAF_V1");
        hasher.update(self.asset_id.0);
        hasher.update(self.owner.as_bytes());
        hasher.update(self.manifest_id.digest);
        hasher.update(self.metadata_commitment);
        hasher.update([u8::from(self.encrypted)]);
        hasher.update([match self.status {
            DataAssetStatus::Active => 1,
            DataAssetStatus::Revoked => 2,
        }]);
        hasher.finalize().into()
    }
}

/// `AccessGrant` lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum AccessGrantStatus {
    #[default]
    Active,
    Revoked,
}

/// An owner-signed data access permission. The `grantee` is the AI agent or
/// the user who bought the data polen. `max_reads` is the on-chain read
/// consumption limit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessGrant {
    pub grant_id: GrantId,
    pub asset_id: AssetId,
    pub owner: Address,
    pub grantee: Address,
    pub payer: Address,
    pub price_paid: u64,
    pub issued_at_block: u64,
    pub expires_at_block: u64,
    pub max_reads: u32,
    #[serde(default)]
    pub reads_used: u32,
    pub purpose_hash: [u8; 32],
    #[serde(default)]
    pub status: AccessGrantStatus,
    pub owner_signature: Signature64,
    /// The B.U.D. grant row (`bud::grants::GrantRow`) this access stands on.
    /// There is one grant system: the row decides who opens the content, and
    /// this record only narrows it to a grantee, a read count and a purpose.
    /// The chain admits a record only while its row is live, so revoking the
    /// row ends the access. Zero on a record bound to no row, which the
    /// chain refuses.
    #[serde(default)]
    pub bud_grant_tag: [u8; 32],
}

impl AccessGrant {
    /// This function is exposed for the AI data rights tests under `src/tests`.
    ///
    /// The same access bound to the B.U.D. grant row `grant_tag`. Bind
    /// before signing: the signing hash covers the tag.
    #[must_use]
    pub fn bound_to_bud_grant(mut self, grant_tag: [u8; 32]) -> Self {
        self.bud_grant_tag = grant_tag;
        self
    }

    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new_unsigned(
        asset_id: AssetId,
        owner: Address,
        grantee: Address,
        payer: Address,
        price_paid: u64,
        issued_at_block: u64,
        expires_at_block: u64,
        max_reads: u32,
        purpose_hash: [u8; 32],
    ) -> Self {
        let grant_id = Self::derive_id(
            &asset_id,
            &owner,
            &grantee,
            &payer,
            price_paid,
            issued_at_block,
            expires_at_block,
            max_reads,
            &purpose_hash,
        );
        Self {
            grant_id,
            asset_id,
            owner,
            grantee,
            payer,
            price_paid,
            issued_at_block,
            expires_at_block,
            max_reads,
            reads_used: 0,
            purpose_hash,
            status: AccessGrantStatus::Active,
            owner_signature: Signature64::SENTINEL,
            bud_grant_tag: [0u8; 32],
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn derive_id(
        asset_id: &AssetId,
        owner: &Address,
        grantee: &Address,
        payer: &Address,
        price_paid: u64,
        issued_at_block: u64,
        expires_at_block: u64,
        max_reads: u32,
        purpose_hash: &[u8; 32],
    ) -> GrantId {
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_POLLEN_ACCESS_GRANT_V1");
        hasher.update(asset_id.0);
        hasher.update(owner.as_bytes());
        hasher.update(grantee.as_bytes());
        hasher.update(payer.as_bytes());
        hasher.update(price_paid.to_le_bytes());
        hasher.update(issued_at_block.to_le_bytes());
        hasher.update(expires_at_block.to_le_bytes());
        hasher.update(max_reads.to_le_bytes());
        hasher.update(purpose_hash);
        AssetId(hasher.finalize().into())
    }

    /// Signing hash for wallets. Deliberately excludes `owner_signature`,
    /// `reads_used` and `status` (mutable consumption/state fields).
    #[must_use]
    pub fn signing_hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_POLLEN_ACCESS_GRANT_SIGNING_V1");
        hasher.update(self.grant_id.0);
        hasher.update(self.asset_id.0);
        hasher.update(self.owner.as_bytes());
        hasher.update(self.grantee.as_bytes());
        hasher.update(self.payer.as_bytes());
        hasher.update(self.price_paid.to_le_bytes());
        hasher.update(self.issued_at_block.to_le_bytes());
        hasher.update(self.expires_at_block.to_le_bytes());
        hasher.update(self.max_reads.to_le_bytes());
        hasher.update(self.purpose_hash);
        // Folded only when bound, so an unbound record keeps its hash.
        if self.bud_grant_tag != [0u8; 32] {
            hasher.update(b"bud_grant");
            hasher.update(self.bud_grant_tag);
        }
        hasher.finalize().into()
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate_shape(&self) -> Result<(), String> {
        if self.grant_id == GrantId::zero() {
            return Err("AccessGrant grant_id cannot be zero".into());
        }
        if self.asset_id == AssetId::zero() {
            return Err("AccessGrant asset_id cannot be zero".into());
        }
        if self.owner == Address::zero()
            || self.grantee == Address::zero()
            || self.payer == Address::zero()
        {
            return Err("AccessGrant addresses cannot be zero".into());
        }
        if self.expires_at_block <= self.issued_at_block {
            return Err("AccessGrant expires_at_block must be after issued_at_block".into());
        }
        if self.max_reads == 0 {
            return Err("AccessGrant max_reads must be >= 1".into());
        }
        if self.owner_signature.is_sentinel() {
            return Err("AccessGrant owner_signature sentinel is invalid".into());
        }
        let expected = Self::derive_id(
            &self.asset_id,
            &self.owner,
            &self.grantee,
            &self.payer,
            self.price_paid,
            self.issued_at_block,
            self.expires_at_block,
            self.max_reads,
            &self.purpose_hash,
        );
        if self.grant_id != expected {
            return Err("AccessGrant grant_id does not match canonical preimage".into());
        }
        Ok(())
    }

    #[must_use]
    pub fn is_active_for(&self, grantee: &Address, current_block: u64) -> bool {
        self.status == AccessGrantStatus::Active
            && &self.grantee == grantee
            && current_block >= self.issued_at_block
            && current_block <= self.expires_at_block
            && self.reads_used < self.max_reads
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn record_read(&mut self) -> Result<(), String> {
        if self.reads_used >= self.max_reads {
            return Err("AccessGrant read limit exhausted".into());
        }
        self.reads_used = self.reads_used.saturating_add(1);
        Ok(())
    }

    #[must_use]
    pub fn calculate_leaf(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_POLLEN_ACCESS_GRANT_LEAF_V1");
        hasher.update(self.grant_id.0);
        hasher.update(self.asset_id.0);
        hasher.update(self.owner.as_bytes());
        hasher.update(self.grantee.as_bytes());
        hasher.update(self.payer.as_bytes());
        hasher.update(self.price_paid.to_le_bytes());
        hasher.update(self.issued_at_block.to_le_bytes());
        hasher.update(self.expires_at_block.to_le_bytes());
        hasher.update(self.max_reads.to_le_bytes());
        hasher.update(self.reads_used.to_le_bytes());
        hasher.update(self.purpose_hash);
        hasher.update([match self.status {
            AccessGrantStatus::Active => 1,
            AccessGrantStatus::Revoked => 2,
        }]);
        hasher.update(self.owner_signature.as_bytes());
        if self.bud_grant_tag != [0u8; 32] {
            hasher.update(b"bud_grant");
            hasher.update(self.bud_grant_tag);
        }
        hasher.finalize().into()
    }
}

/// Canonical reference embedded in `AiInferenceRequest.input_ref` when the
/// Request wants to read a Polen/B.U.D. `DataAsset`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AiDataInputRef {
    pub asset_id: AssetId,
    pub grant_id: GrantId,
}

impl AiDataInputRef {
    pub const ENCODED_LEN: usize = POLLEN_AI_INPUT_REF_PREFIX.len() + 32 + 32;

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.extend_from_slice(POLLEN_AI_INPUT_REF_PREFIX);
        out.extend_from_slice(&self.asset_id.0);
        out.extend_from_slice(&self.grant_id.0);
        out
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn decode(bytes: &[u8]) -> Result<Option<Self>, String> {
        if !bytes.starts_with(POLLEN_AI_INPUT_REF_PREFIX) {
            return Ok(None);
        }
        if bytes.len() != Self::ENCODED_LEN {
            return Err(format!(
                "Malformed Pollen AI input_ref: expected {} bytes, got {}",
                Self::ENCODED_LEN,
                bytes.len()
            ));
        }
        let mut asset = [0u8; 32];
        let mut grant = [0u8; 32];
        let offset = POLLEN_AI_INPUT_REF_PREFIX.len();
        asset.copy_from_slice(&bytes[offset..offset + 32]);
        grant.copy_from_slice(&bytes[offset + 32..offset + 64]);
        Ok(Some(Self {
            asset_id: AssetId(asset),
            grant_id: AssetId(grant),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(byte: u8) -> Address {
        Address::from([byte; 32])
    }

    #[test]
    fn data_asset_id_is_deterministic() {
        let cid = ContentId::public(b"bud-data");
        let asset = DataAsset::new(addr(1), cid, [9u8; 32], true);
        assert_eq!(
            asset.asset_id,
            DataAsset::derive_id(&addr(1), &cid, &[9u8; 32])
        );
        assert!(asset.validate().is_ok());
    }

    #[test]
    fn access_grant_sentinel_signature_rejected() {
        let grant = AccessGrant::new_unsigned(
            AssetId::from([3u8; 32]),
            addr(1),
            addr(2),
            addr(2),
            10,
            1,
            10,
            1,
            [7u8; 32],
        );
        assert!(grant.validate_shape().unwrap_err().contains("sentinel"));
    }

    #[test]
    fn sale_authorization_id_and_signing_hash_are_stable() {
        let mut auth = SaleAuthorization::new_unsigned(
            AssetId::from([6u8; 32]),
            addr(1),
            99,
            10,
            20,
            2,
            [3u8; 32],
        );
        assert_eq!(
            auth.authorization_id,
            SaleAuthorization::derive_id(
                &AssetId::from([6u8; 32]),
                &addr(1),
                99,
                10,
                20,
                2,
                &[3u8; 32]
            )
        );
        let signing_hash = auth.signing_hash();
        auth.seller_signature = Signature64::from([1u8; 64]);
        assert_eq!(signing_hash, auth.signing_hash());
        assert!(auth.validate_shape().is_ok());
        assert!(auth.can_issue(10));
        auth.record_issued_grant().unwrap();
        auth.record_issued_grant().unwrap();
        assert!(!auth.can_issue(10));
    }

    #[test]
    fn encryption_policy_validates_without_decrypt_authority() {
        let policy = EncryptionPolicy {
            version: 1,
            hpke_suite_id: 0x20,
            min_public_key_bytes: 32,
            max_grant_duration_blocks: 100,
            deprecated_after_block: None,
            active: true,
        };
        assert!(policy.validate().is_ok());
        let json = serde_json::to_string(&policy).unwrap();
        assert!(!json.contains("decrypt"));
        assert!(!json.contains("private"));
        assert!(!json.contains("override"));
    }

    #[test]
    fn mainnet_policy_refuses_the_x25519_only_suite() {
        use crate::core::chain_config::Network;
        let legacy = EncryptionPolicy {
            version: 2,
            hpke_suite_id: HPKE_SUITE_X25519_ONLY,
            min_public_key_bytes: 32,
            max_grant_duration_blocks: 100,
            deprecated_after_block: None,
            active: true,
        };
        let err = legacy
            .validate_for_chain(Network::Mainnet.chain_id().0)
            .unwrap_err();
        assert!(err.contains("refused on mainnet"), "{err}");
        assert!(legacy
            .validate_for_chain(Network::Devnet.chain_id().0)
            .is_ok());
        assert!(legacy
            .validate_for_chain(Network::Testnet.chain_id().0)
            .is_ok());
        // A chain id the node cannot name gets the strict rule.
        assert!(legacy.validate_for_chain(1).is_err());
    }

    #[test]
    fn post_quantum_policy_is_the_mainnet_default() {
        use crate::core::chain_config::Network;
        let policy =
            EncryptionPolicy::post_quantum(MAINNET_MIN_ENCRYPTION_POLICY_VERSION, 100, None);
        assert_eq!(policy.hpke_suite_id, 0x647a);
        assert_eq!(policy.min_public_key_bytes, 1216);
        assert!(policy
            .validate_for_chain(Network::Mainnet.chain_id().0)
            .is_ok());

        let old_version = EncryptionPolicy::post_quantum(1, 100, None);
        assert!(old_version
            .validate_for_chain(Network::Mainnet.chain_id().0)
            .is_err());

        let short_key = EncryptionPolicy {
            min_public_key_bytes: 32,
            ..policy
        };
        assert!(short_key.validate().is_err());
    }

    fn policy_with_max(max: u64) -> EncryptionPolicy {
        EncryptionPolicy {
            version: 1,
            hpke_suite_id: 0x20,
            min_public_key_bytes: 32,
            max_grant_duration_blocks: max,
            deprecated_after_block: None,
            active: true,
        }
    }

    /// A ceiling is only a ceiling when something hits it. If the policy says
    /// 100 blocks, a grant of 101 blocks has to be refused.
    #[test]
    fn a_grant_longer_than_the_policy_maximum_is_refused() {
        let policy = policy_with_max(100);
        assert!(
            policy.check_grant_duration(10, 110).is_ok(),
            "exactly the ceiling has to pass"
        );
        let err = policy
            .check_grant_duration(10, 111)
            .expect_err("a duration above the ceiling has to be refused");
        assert!(err.contains("exceeds EncryptionPolicy"), "{err}");
    }

    /// An inactive policy cannot back a grant.
    #[test]
    fn an_inactive_policy_cannot_back_a_grant() {
        let mut policy = policy_with_max(100);
        policy.active = false;
        assert!(policy.check_grant_duration(10, 20).is_err());
    }

    /// Once the deprecation block is reached the policy no longer passes.
    #[test]
    fn a_deprecated_policy_stops_backing_grants_at_its_block() {
        let mut policy = policy_with_max(100);
        policy.deprecated_after_block = Some(50);
        assert!(policy.check_grant_duration(49, 60).is_ok());
        assert!(policy.check_grant_duration(50, 60).is_err());
        assert!(policy.check_grant_duration(51, 60).is_err());
    }

    #[test]
    fn encryption_policy_rejects_zero_duration() {
        let policy = EncryptionPolicy {
            version: 1,
            hpke_suite_id: 0x20,
            min_public_key_bytes: 32,
            max_grant_duration_blocks: 0,
            deprecated_after_block: None,
            active: true,
        };
        assert!(policy.validate().unwrap_err().contains("duration"));
    }

    #[test]
    fn sale_authorization_sentinel_signature_rejected() {
        let auth = SaleAuthorization::new_unsigned(
            AssetId::from([6u8; 32]),
            addr(1),
            99,
            10,
            20,
            2,
            [3u8; 32],
        );
        assert!(auth.validate_shape().unwrap_err().contains("sentinel"));
    }

    #[test]
    fn ai_data_input_ref_roundtrip_and_malformed() {
        let reference = AiDataInputRef {
            asset_id: AssetId::from([4u8; 32]),
            grant_id: GrantId::from([5u8; 32]),
        };
        let encoded = reference.encode();
        assert_eq!(AiDataInputRef::decode(&encoded).unwrap(), Some(reference));
        assert_eq!(AiDataInputRef::decode(b"plain prompt").unwrap(), None);
        let mut malformed = POLLEN_AI_INPUT_REF_PREFIX.to_vec();
        malformed.push(1);
        assert!(AiDataInputRef::decode(&malformed).is_err());
    }
}
