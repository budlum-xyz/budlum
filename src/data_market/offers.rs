//! AI data marketplace: the seller-offer (`DataOffer`) economy.
//!
//! The Data Rights and Polen hardening adds the `DataAsset` and `AccessGrant`
//! maps to this transitional registry. The rule: an AI cannot read a Polen or
//! B.U.D. data reference without a valid grant.
//! Convenience: exposed for CLI, RPC, SDK, and multi-VM runtime callers.

use crate::bud::ContentId;
use crate::core::address::Address;
use crate::tokenomics::pool_deposit::crowding_floor;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

use super::{
    AccessGrant, AiDataInputRef, AssetId, DataAsset, DataAssetStatus, EncryptionPolicy, GrantId,
    SaleAuthorization, SaleAuthorizationId, Signature64,
};

/// AI Data Marketplace - Economic layer for user-to-AI data sales.
use crate::bns::{CreateNameOffer, NameOffer, OfferKind};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DataOffer {
    pub id: u64,
    pub seller: Address,
    pub cid: ContentId,
    pub price: u64, // Price in $BUD
    pub active: bool,
    /// Block height at listing time; the TTL sweep's age reference. `0`
    /// marks a row recorded before this field existed: its age is unknown,
    /// so it is never TTL-swept (a wrong eviction is not fail-closed), and
    /// it stays out of the root fold so pre-field roots stay byte-identical.
    #[serde(default)]
    pub created_at_block: u64,
}

/// Receipt for an authorization-backed polen purchase. This is not a LUM/DeFi
/// Settlement: `payment_commitment` binds the buyer-side payment proof for a
/// Future adapter while the `DataAsset` ownership remains with `seller`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PollenPurchaseReceipt {
    pub receipt_id: GrantId,
    pub authorization_id: SaleAuthorizationId,
    pub asset_id: AssetId,
    pub seller: Address,
    pub buyer: Address,
    pub grantee: Address,
    pub price_paid: u64,
    pub grant_id: GrantId,
    pub purchased_at_block: u64,
    pub grant_expires_at_block: u64,
    pub max_reads: u32,
    pub terms_hash: [u8; 32],
    pub payment_commitment: [u8; 32],
}

impl PollenPurchaseReceipt {
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        authorization_id: SaleAuthorizationId,
        asset_id: AssetId,
        seller: Address,
        buyer: Address,
        grantee: Address,
        price_paid: u64,
        grant_id: GrantId,
        purchased_at_block: u64,
        grant_expires_at_block: u64,
        max_reads: u32,
        terms_hash: [u8; 32],
        payment_commitment: [u8; 32],
    ) -> Self {
        let receipt_id = Self::derive_id(
            authorization_id,
            asset_id,
            seller,
            buyer,
            grantee,
            price_paid,
            grant_id,
            purchased_at_block,
            grant_expires_at_block,
            max_reads,
            terms_hash,
            payment_commitment,
        );
        Self {
            receipt_id,
            authorization_id,
            asset_id,
            seller,
            buyer,
            grantee,
            price_paid,
            grant_id,
            purchased_at_block,
            grant_expires_at_block,
            max_reads,
            terms_hash,
            payment_commitment,
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn derive_id(
        authorization_id: SaleAuthorizationId,
        asset_id: AssetId,
        seller: Address,
        buyer: Address,
        grantee: Address,
        price_paid: u64,
        grant_id: GrantId,
        purchased_at_block: u64,
        grant_expires_at_block: u64,
        max_reads: u32,
        terms_hash: [u8; 32],
        payment_commitment: [u8; 32],
    ) -> GrantId {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_POLLEN_PURCHASE_RECEIPT_V1");
        hasher.update(authorization_id.0);
        hasher.update(asset_id.0);
        hasher.update(seller.as_bytes());
        hasher.update(buyer.as_bytes());
        hasher.update(grantee.as_bytes());
        hasher.update(price_paid.to_le_bytes());
        hasher.update(grant_id.0);
        hasher.update(purchased_at_block.to_le_bytes());
        hasher.update(grant_expires_at_block.to_le_bytes());
        hasher.update(max_reads.to_le_bytes());
        hasher.update(terms_hash);
        hasher.update(payment_commitment);
        AssetId(hasher.finalize().into())
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate_shape(&self) -> Result<(), String> {
        if self.receipt_id == GrantId::zero() {
            return Err("PollenPurchaseReceipt receipt_id cannot be zero".into());
        }
        if self.authorization_id == SaleAuthorizationId::zero() {
            return Err("PollenPurchaseReceipt authorization_id cannot be zero".into());
        }
        if self.asset_id == AssetId::zero() || self.grant_id == GrantId::zero() {
            return Err("PollenPurchaseReceipt asset/grant id cannot be zero".into());
        }
        if self.seller == Address::zero()
            || self.buyer == Address::zero()
            || self.grantee == Address::zero()
        {
            return Err("PollenPurchaseReceipt addresses cannot be zero".into());
        }
        if self.price_paid == 0 {
            return Err("PollenPurchaseReceipt price_paid must be >= 1".into());
        }
        if self.grant_expires_at_block <= self.purchased_at_block {
            return Err("PollenPurchaseReceipt grant expiry must be after purchase".into());
        }
        if self.max_reads == 0 {
            return Err("PollenPurchaseReceipt max_reads must be >= 1".into());
        }
        if self.payment_commitment == [0u8; 32] {
            return Err("PollenPurchaseReceipt payment_commitment cannot be zero".into());
        }
        let expected = Self::derive_id(
            self.authorization_id,
            self.asset_id,
            self.seller,
            self.buyer,
            self.grantee,
            self.price_paid,
            self.grant_id,
            self.purchased_at_block,
            self.grant_expires_at_block,
            self.max_reads,
            self.terms_hash,
            self.payment_commitment,
        );
        if self.receipt_id != expected {
            return Err("PollenPurchaseReceipt id does not match canonical preimage".into());
        }
        Ok(())
    }

    #[must_use]
    pub fn calculate_leaf(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_POLLEN_PURCHASE_RECEIPT_LEAF_V1");
        hasher.update(self.receipt_id.0);
        hasher.update(self.authorization_id.0);
        hasher.update(self.asset_id.0);
        hasher.update(self.seller.as_bytes());
        hasher.update(self.buyer.as_bytes());
        hasher.update(self.grantee.as_bytes());
        hasher.update(self.price_paid.to_le_bytes());
        hasher.update(self.grant_id.0);
        hasher.update(self.purchased_at_block.to_le_bytes());
        hasher.update(self.grant_expires_at_block.to_le_bytes());
        hasher.update(self.max_reads.to_le_bytes());
        hasher.update(self.terms_hash);
        hasher.update(self.payment_commitment);
        hasher.finalize().into()
    }
}

/// Most offers the registry holds. Closed offers are pruned first when full.
pub(crate) const MAX_OFFERS: usize = 100_000;

/// Live `.bud` listings one seller may hold at once: the table is shared,
/// and without a per-seller ceiling one funded account fills it for good.
pub(crate) const MAX_NAME_OFFERS_PER_SELLER: usize = 64;

/// Live data-offer listings one seller may hold at once, so one funded
/// account cannot exhaust [`MAX_OFFERS`] across the shared marketplace.
/// The row deposit prices the occupancy; this bound is the structural
/// backstop behind it, the same pair every bounded pool carries.
const MAX_DATA_OFFERS_PER_SELLER: usize = 256;

/// Active data assets one owner may hold concurrently so a single account
/// cannot exhaust [`MAX_DATA_ASSETS`].
const MAX_DATA_ASSETS_PER_OWNER: usize = 256;

/// Active sale authorizations one seller may hold concurrently so a single
/// account cannot exhaust [`MAX_SALE_AUTHORIZATIONS`].
const MAX_SALE_AUTHORIZATIONS_PER_SELLER: usize = 256;

/// Active access grants one owner may hold concurrently so a single account
/// cannot exhaust [`MAX_ACCESS_GRANTS`].
const MAX_ACCESS_GRANTS_PER_OWNER: usize = 1_024;

/// Highest price a data listing may ask, bounded by total token supply so
/// settlement arithmetic cannot overflow `u64` and pin an unbuyable slot.
const MAX_DATA_OFFER_PRICE: u64 = crate::tokenomics::BUD_TOTAL_SUPPLY;

/// How far ahead a name listing may expire. The full-table sweep reclaims
/// only expired rows, so the expiry a seller picks is also the lifetime of
/// the table space it occupies. The bound is the longest registration a
/// settled offer could grant: a listing has no reason to outlive the
/// longest life its own product can have.
pub(crate) const MAX_NAME_OFFER_TTL_EPOCHS: u64 = crate::registry::params::MAX_DURATION;
/// Most data assets the registry holds.
pub(crate) const MAX_DATA_ASSETS: usize = 100_000;
/// Most access grants the registry holds.
pub(crate) const MAX_ACCESS_GRANTS: usize = 100_000;

/// How long an ended grant, authorization or receipt stays readable.
const ENDED_KEPT_BLOCKS: u64 = 259_200;
/// Most sale authorizations the registry holds.
pub(crate) const MAX_SALE_AUTHORIZATIONS: usize = 100_000;
/// Most purchase receipts the registry holds.
const MAX_PURCHASE_RECEIPTS: usize = 100_000;
/// Most encryption policy versions the registry holds.
pub(crate) const MAX_ENCRYPTION_POLICIES: usize = 1_024;
/// Most protected-content bindings the registry holds.
const MAX_PROTECTED_CONTENT: usize = 100_000;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MarketplaceRegistry {
    #[serde(default)]
    pub offers: BTreeMap<u64, DataOffer>,
    #[serde(default)]
    pub next_offer_id: u64,
    #[serde(default)]
    pub name_offers: BTreeMap<u64, NameOffer>,
    #[serde(default)]
    pub next_name_offer_id: u64,
    /// Data market: registered data buds. The asset is not sold; its
    /// Access grant is sold via `AccessGrant`.
    #[serde(default)]
    pub data_assets: BTreeMap<AssetId, DataAsset>,
    /// Polen: owner-signed access grants. Strict AI gate consumes these.
    #[serde(default)]
    pub access_grants: BTreeMap<GrantId, AccessGrant>,
    /// Polen: seller/owner signed sale authorizations. These define the
    /// Bounded polen sale terms without transferring `DataAsset` ownership.
    #[serde(default)]
    pub sale_authorizations: BTreeMap<SaleAuthorizationId, SaleAuthorization>,
    /// Polen: purchase receipts produced from authorization-backed grant issue.
    /// They bind a buyer payment commitment to the grant without transferring the asset.
    #[serde(default)]
    pub purchase_receipts: BTreeMap<GrantId, PollenPurchaseReceipt>,
    /// DAO-managed encryption policy parameters. These are protocol settings,
    /// Not decrypt keys or read-grant bypasses.
    #[serde(default)]
    pub encryption_policies: BTreeMap<u32, EncryptionPolicy>,
    /// Which stored objects are sold through Polen.
    ///
    /// Polen governed permission and B.U.D. governed bytes, and the two had
    /// no connection: the same content could be sold here and fetched from
    /// storage by anyone holding the `manifest_id`, with the second path
    /// asking nothing. This binds them, so a read of listed content needs a
    /// live grant and the content can never enter the deduplicated public
    /// class where its existence could be confirmed without payment.
    #[serde(default)]
    pub protected_content: crate::data_market::content_gate::ProtectedContent,
    /// Who holds which rows. Derived from the tables above.
    #[serde(skip)]
    pub(super) index: super::index::MarketIndex,
}

/// Whether `grant` can still authorize a read at height `now`.
pub(super) fn grant_can_read(grant: &AccessGrant, now: u64) -> bool {
    grant.status == super::data_rights::AccessGrantStatus::Active
        && now <= grant.expires_at_block
        && grant.reads_used < grant.max_reads
}

/// Whether `authorization` can still sell a grant at height `now`.
pub(super) const fn authorization_can_sell(authorization: &SaleAuthorization, now: u64) -> bool {
    now <= authorization.expires_at_block && authorization.grants_issued < authorization.max_grants
}

/// What a new row must lock while the shared tables are crowded. The ceilings
/// per owner count one account, and accounts are free: rows that live as long
/// as their writer likes closed a whole table for the base fee of each.
impl MarketplaceRegistry {
    /// The deposit of the next data asset. It never comes back: the content
    /// stays bound to its asset for good, so the row never frees its place.
    pub(crate) fn data_asset_deposit(&self) -> u64 {
        let rows = self.data_assets.len().max(self.protected_content.len());
        crowding_floor(rows, MAX_DATA_ASSETS.min(MAX_PROTECTED_CONTENT))
    }

    /// The deposit of the next sale authorization at height `now`.
    pub(crate) fn sale_authorization_deposit(&self, now: u64) -> u64 {
        crowding_floor(self.live_sales(now), MAX_SALE_AUTHORIZATIONS)
    }

    /// The deposit of the next access grant at height `now`.
    pub(crate) fn access_grant_deposit(&self, now: u64) -> u64 {
        crowding_floor(self.live_grants(now), MAX_ACCESS_GRANTS)
    }

    /// Whether the sale authorization `id` still holds its place at `now`.
    pub(crate) fn holds_sale_authorization(&self, id: &SaleAuthorizationId, now: u64) -> bool {
        self.sale_authorizations
            .get(id)
            .is_some_and(|row| authorization_can_sell(row, now))
    }

    /// Whether the access grant `id` still holds its place at `now`.
    pub(crate) fn holds_access_grant(&self, id: &GrantId, now: u64) -> bool {
        self.access_grants
            .get(id)
            .is_some_and(|row| grant_can_read(row, now))
    }
}

impl MarketplaceRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The canonical signing preimage of a purchase request.
    ///
    /// Security review (HIGH): the buyer signature is bound to ALL of the
    /// purchase parameters - authorization, price, duration, `max_reads`,
    /// `payment_commitment`, expiry. That way the buyer has signed what they
    /// accepted, and an attacker cannot produce a grant in somebody else's name
    /// or on altered terms.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub(crate) fn purchase_signing_hash(
        authorization: &SaleAuthorization,
        buyer: Address,
        grantee: Address,
        current_block: u64,
        grant_duration_blocks: u64,
        max_reads: u32,
        payment_commitment: [u8; 32],
    ) -> Result<[u8; 32], String> {
        let grant_expires_at_block = current_block
            .checked_add(grant_duration_blocks)
            .ok_or("Pollen purchase grant expiry overflow")?;
        if grant_expires_at_block > authorization.expires_at_block {
            return Err("Pollen purchase grant expiry exceeds SaleAuthorization expiry".into());
        }
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_POLLEN_PURCHASE_V1");
        hasher.update(authorization.authorization_id.0);
        hasher.update(authorization.asset_id.0);
        hasher.update(authorization.seller.as_bytes());
        hasher.update(buyer.as_bytes());
        hasher.update(grantee.as_bytes());
        hasher.update(authorization.unit_price.to_le_bytes());
        hasher.update(grant_duration_blocks.to_le_bytes());
        hasher.update(max_reads.to_le_bytes());
        hasher.update(payment_commitment);
        hasher.update(grant_expires_at_block.to_le_bytes());
        Ok(hasher.finalize().into())
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn create_offer(
        &mut self,
        seller: Address,
        cid: ContentId,
        price: u64,
        current_block: u64,
    ) -> Result<u64, String> {
        if price == 0 {
            return Err("Price must be greater than zero".into());
        }
        if price > MAX_DATA_OFFER_PRICE {
            return Err(format!(
                "Price {price} exceeds maximum supply ceiling ({MAX_DATA_OFFER_PRICE})"
            ));
        }
        self.index_mut();
        let seller_live = self.active_offers_of(seller);
        if seller_live >= MAX_DATA_OFFERS_PER_SELLER {
            return Err(format!(
                "seller reached maximum active data offers ({MAX_DATA_OFFERS_PER_SELLER})"
            ));
        }
        // Listing is a claim on the payment stream for these bytes: when the
        // content is already a registered asset or is bound to one, only
        // that asset's owner may list it. Anyone can still list content
        // nobody has registered.
        let owner_of = |asset_id: &AssetId| self.data_assets.get(asset_id).map(|asset| asset.owner);
        if let Some(bound) = self.protected_content.asset_for(&cid) {
            match owner_of(&bound) {
                Some(owner) if owner == seller => {}
                Some(_) | None => {
                    return Err(
                        "Content is bound to a data-market asset another account owns".into(),
                    );
                }
            }
        }
        if self.registered_by_another(cid.digest, seller) {
            return Err("Content is registered as another account's data asset".into());
        }
        if self.offers.len() >= MAX_OFFERS {
            return Err("offer registry is full".into());
        }
        let id = self.next_offer_id;
        // Third instance of the same shape, after `NftRegistry::mint` and
        // the hub's `register_app`: `insert` overwrites, and the
        // record it replaces is another seller's offer. Theirs vanishes from
        // `offers` while the id keeps resolving, now to this seller's price
        // and content.
        //
        // Reachable the same way, through a restore: `offers` and
        // `next_offer_id` are separate fields of the registry that
        // `StateSnapshotV2` carries whole.
        if self.offers.contains_key(&id) {
            return Err(format!(
                "offer id {id} is already live: the registry's counter is behind \
                 its own contents, and minting over it would hand one seller's \
                 listing to another"
            ));
        }
        // `u64::MAX` is the exhaustion mark, never an id. A counter that
        // saturated onto it and issued it would issue it again once the row
        // left `offers` - closed, then reclaimed by the next listing's sweep
        // in the executor - and the live-id guard above cannot see a row that
        // is gone. A purchase signs only the offer id, so a reissued id moves
        // a signed purchase onto another seller's price and content. One value
        // of the space is the price of an id that is issued once.
        let next_offer_id = self
            .next_offer_id
            .checked_add(1)
            .ok_or("offer id space is exhausted")?;
        let offer = DataOffer {
            id,
            seller,
            cid,
            price,
            active: true,
            created_at_block: current_block,
        };
        self.offers.insert(id, offer);
        self.reindex_offer(id);
        self.next_offer_id = next_offer_id;
        Ok(id)
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn close_offer(&mut self, id: u64, caller: &Address) -> Result<(), String> {
        let offer = self.offers.get_mut(&id).ok_or("Offer not found")?;
        if &offer.seller != caller {
            return Err("Not the seller".into());
        }
        offer.active = false;
        self.reindex_offer(id);
        Ok(())
    }

    #[must_use]
    pub fn get_offer(&self, id: u64) -> Option<&DataOffer> {
        self.offers.get(&id)
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn register_data_asset(&mut self, asset: DataAsset) -> Result<AssetId, String> {
        asset.validate()?;
        // The per-owner ceiling counts active rows, so a row that arrives
        // already revoked would take table space no ceiling sees.
        if !asset.is_active() {
            return Err("DataAsset must be registered active".into());
        }
        if self.data_assets.contains_key(&asset.asset_id) {
            return Err("DataAsset already registered".into());
        }
        self.index_mut();
        let owner_active = self.active_assets_of(asset.owner);
        if owner_active >= MAX_DATA_ASSETS_PER_OWNER {
            return Err(format!(
                "owner reached maximum active data assets ({MAX_DATA_ASSETS_PER_OWNER})"
            ));
        }
        if self.data_assets.len() >= MAX_DATA_ASSETS {
            return Err("data asset registry is full".into());
        }
        let id = asset.asset_id;
        self.data_assets.insert(id, asset);
        self.reindex_asset(id);
        Ok(id)
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn revoke_data_asset(
        &mut self,
        asset_id: &AssetId,
        caller: &Address,
    ) -> Result<(), String> {
        let asset = self
            .data_assets
            .get_mut(asset_id)
            .ok_or("DataAsset not found")?;
        if &asset.owner != caller {
            return Err("Only DataAsset owner can revoke".into());
        }
        asset.status = DataAssetStatus::Revoked;
        self.reindex_asset(*asset_id);
        Ok(())
    }

    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn create_access_grant(&mut self, grant: AccessGrant) -> Result<GrantId, String> {
        self.create_access_grant_checked(grant, true)
    }

    /// Record a grant whose owner signed the carrying transaction.
    ///
    /// The in-block door requires `grant.owner == tx.from`, and the
    /// transaction signature (V7 composite on mainnet) is the owner's word,
    /// so the embedded 64-byte owner signature (an Ed25519 signature by an
    /// address that is an Ed25519 key) is not asked for. A V3 owner has no
    /// such key.
    ///
    /// # Errors
    ///
    /// Every check of [`Self::create_access_grant`] but the embedded
    /// signature, and a record that is already used or revoked.
    pub fn create_access_grant_by_owner(&mut self, grant: AccessGrant) -> Result<GrantId, String> {
        // The record comes from the transaction as the sender wrote it. One
        // that is already spent or revoked passes under the per-owner
        // ceiling, which counts live rows only.
        if grant.status != super::data_rights::AccessGrantStatus::Active || grant.reads_used != 0 {
            return Err("AccessGrant must be recorded active and unused".into());
        }
        self.create_access_grant_checked(grant, false)
    }

    fn create_access_grant_checked(
        &mut self,
        grant: AccessGrant,
        check_embedded_signature: bool,
    ) -> Result<GrantId, String> {
        grant.validate_shape()?;
        let asset = self
            .data_assets
            .get(&grant.asset_id)
            .ok_or("AccessGrant references unknown DataAsset")?;
        if !asset.is_active() {
            return Err("AccessGrant references inactive DataAsset".into());
        }
        if grant.owner != asset.owner {
            return Err("AccessGrant owner must match DataAsset owner".into());
        }
        // Security review (HIGH): a grant used to be accepted without the owner
        // signature being verified cryptographically - any 64 bytes that were
        // not the sentinel counted as valid. The signature now has to be a real
        // signature of the owner address, which is an ed25519 public key.
        if check_embedded_signature {
            crate::crypto::primitives::verify_signature(
                &grant.signing_hash(),
                grant.owner_signature.as_bytes(),
                grant.owner.as_bytes(),
            )
            .map_err(|e| format!("AccessGrant owner signature invalid: {e}"))?;
        }
        if self.access_grants.contains_key(&grant.grant_id) {
            return Err("AccessGrant already registered".into());
        }
        self.check_access_grant_capacity(&grant.owner, grant.issued_at_block)?;
        // DAO policy is applied here. Until now `encryption_policies` was a
        // record that was only written and read: `set_encryption_policy`
        // validated and stored it, `active_encryption_policies` listed it, and
        // no grant ever hit it. A ceiling is a ceiling only because something
        // hits it.
        //
        // The most restrictive active policy is chosen. Picking the widest when
        // several are active would make a ceiling the DAO narrowed evadable by
        // adding a new version.
        self.check_dao_grant_duration_ceiling(grant.issued_at_block, grant.expires_at_block)?;
        let id = grant.grant_id;
        self.access_grants.insert(id, grant);
        self.reindex_grant(id);
        Ok(id)
    }

    /// Drops the grants, sale authorizations and purchase receipts whose
    /// time ended [`ENDED_KEPT_BLOCKS`] ago. Nothing can be done with one of
    /// them any more; kept for ever, they would fill their tables and stop
    /// the market for everybody. An authorization that is used up stays until
    /// its time ends, so it cannot be registered and used again.
    pub(crate) fn prune_ended(&mut self, height: u64) {
        let kept = |ends: u64| ends.saturating_add(ENDED_KEPT_BLOCKS) >= height;
        self.access_grants.retain(|_, g| kept(g.expires_at_block));
        self.sale_authorizations
            .retain(|_, a| kept(a.expires_at_block));
        self.purchase_receipts
            .retain(|_, r| kept(r.grant_expires_at_block));
    }

    /// Single capacity gate shared by every path that inserts into `access_grants`.
    ///
    /// `now` is a height the chain has reached. A grant that can no longer
    /// authorize a read (revoked, expired or used up) takes no owner slot,
    /// and a full table drops those rows before it refuses: they would
    /// otherwise hold the shared table for good.
    fn check_access_grant_capacity(&mut self, owner: &Address, now: u64) -> Result<(), String> {
        self.index_mut();
        let owner_live = self.live_grants_of(*owner, now);
        if owner_live >= MAX_ACCESS_GRANTS_PER_OWNER {
            return Err(format!(
                "owner reached maximum active access grants ({MAX_ACCESS_GRANTS_PER_OWNER})"
            ));
        }
        if self.access_grants.len() >= MAX_ACCESS_GRANTS {
            if self.live_grants(now) >= MAX_ACCESS_GRANTS {
                return Err("access grant registry is full".into());
            }
            self.access_grants
                .retain(|_, grant| grant_can_read(grant, now));
        }
        Ok(())
    }

    /// The grant duration ceiling the DAO declares.
    ///
    /// **Why this is a separate function:** the ceiling was written inline
    /// inside `create_access_grant`, and the SECOND path that writes to the
    /// `access_grants` map - `issue_grant_from_sale_authorization`, the
    /// marketplace purchase flow - never looked at the policy at all. An
    /// ordinary buyer carrying a seller-signed `SaleAuthorization` could obtain
    /// a grant exceeding the DAO's ceiling; the only thing bounding its
    /// duration was the authorization window the seller set for themselves,
    /// which has nothing to do with security.
    ///
    /// The rule: **every path that writes to the same map goes through the same
    /// gate.** The check is not copied into two places - had it been, a third
    /// path would diverge again. This is the single definition, and both
    /// callers call it.
    ///
    /// The most restrictive active policy is chosen: picking the widest while
    /// several are active would make a ceiling the DAO narrowed evadable by
    /// adding a new version.
    ///
    /// # Errors
    ///
    /// When an active policy exists and the requested duration exceeds its
    /// ceiling. With no active policy there is no ceiling, and `Ok` is
    /// returned.
    fn check_dao_grant_duration_ceiling(
        &self,
        issued_at_block: u64,
        expires_at_block: u64,
    ) -> Result<(), String> {
        // A policy deprecated before this grant is issued no longer sets the
        // ceiling while a current one exists. If every active policy is
        // deprecated, the strictest one still refuses the grant.
        let current = self
            .encryption_policies
            .values()
            .filter(|p| p.active)
            .filter(|p| !matches!(p.deprecated_after_block, Some(d) if issued_at_block >= d))
            .min_by_key(|p| p.max_grant_duration_blocks);
        let chosen = current.or_else(|| {
            self.encryption_policies
                .values()
                .filter(|p| p.active)
                .min_by_key(|p| p.max_grant_duration_blocks)
        });
        if let Some(policy) = chosen {
            policy.check_grant_duration(issued_at_block, expires_at_block)?;
        }
        Ok(())
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn revoke_access_grant(
        &mut self,
        grant_id: &GrantId,
        caller: &Address,
    ) -> Result<(), String> {
        let grant = self
            .access_grants
            .get_mut(grant_id)
            .ok_or("AccessGrant not found")?;
        if &grant.owner != caller {
            return Err("Only AccessGrant owner can revoke".into());
        }
        grant.status = super::AccessGrantStatus::Revoked;
        self.reindex_grant(*grant_id);
        Ok(())
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn set_encryption_policy(&mut self, policy: EncryptionPolicy) -> Result<(), String> {
        policy.validate()?;
        if !self.encryption_policies.contains_key(&policy.version)
            && self.encryption_policies.len() >= MAX_ENCRYPTION_POLICIES
        {
            return Err("encryption policy registry is full".into());
        }
        self.encryption_policies.insert(policy.version, policy);
        Ok(())
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn create_sale_authorization(
        &mut self,
        authorization: SaleAuthorization,
    ) -> Result<SaleAuthorizationId, String> {
        // No height is known here, so no row counts as expired.
        self.create_sale_authorization_checked(authorization, true, 0)
    }

    /// Record a sale authorization whose seller signed the carrying
    /// transaction: see [`Self::create_access_grant_by_owner`].
    ///
    /// # Errors
    ///
    /// Every check of [`Self::create_sale_authorization`] but the embedded
    /// signature, and a record that is already used up or expired.
    pub fn create_sale_authorization_by_seller(
        &mut self,
        authorization: SaleAuthorization,
        current_block: u64,
    ) -> Result<SaleAuthorizationId, String> {
        // As with grants, the counter is what the sender wrote: a record that
        // arrives used up or expired escapes the per-seller ceiling.
        if authorization.grants_issued != 0 {
            return Err("SaleAuthorization must be recorded with no grants issued".into());
        }
        if authorization.expires_at_block < current_block {
            return Err("SaleAuthorization is already expired".into());
        }
        self.create_sale_authorization_checked(authorization, false, current_block)
    }

    fn create_sale_authorization_checked(
        &mut self,
        authorization: SaleAuthorization,
        check_embedded_signature: bool,
        now: u64,
    ) -> Result<SaleAuthorizationId, String> {
        authorization.validate_shape()?;
        let asset = self
            .data_assets
            .get(&authorization.asset_id)
            .ok_or("SaleAuthorization references unknown DataAsset")?;
        if !asset.is_active() {
            return Err("SaleAuthorization references inactive DataAsset".into());
        }
        if authorization.seller != asset.owner {
            return Err("SaleAuthorization seller must match DataAsset owner".into());
        }
        // Security review (HIGH): an authorization used to be accepted without
        // the seller signature being verified cryptographically, so an attacker
        // could forge an authorization for somebody else's asset. The signature
        // now has to be a real signature of the seller address, which is an
        // ed25519 public key.
        if check_embedded_signature {
            crate::crypto::primitives::verify_signature(
                &authorization.signing_hash(),
                authorization.seller_signature.as_bytes(),
                authorization.seller.as_bytes(),
            )
            .map_err(|e| format!("SaleAuthorization seller signature invalid: {e}"))?;
        }
        if self
            .sale_authorizations
            .contains_key(&authorization.authorization_id)
        {
            return Err("SaleAuthorization already registered".into());
        }
        // An expired authorization can sell nothing, so it takes no seller
        // slot, and a full table drops such rows before it refuses.
        self.index_mut();
        let seller_live = self.live_sales_of(authorization.seller, now);
        if seller_live >= MAX_SALE_AUTHORIZATIONS_PER_SELLER {
            return Err(format!(
                "seller reached maximum active sale authorizations ({MAX_SALE_AUTHORIZATIONS_PER_SELLER})"
            ));
        }
        if self.sale_authorizations.len() >= MAX_SALE_AUTHORIZATIONS {
            if self.live_sales(now) >= MAX_SALE_AUTHORIZATIONS {
                return Err("sale authorization registry is full".into());
            }
            self.sale_authorizations
                .retain(|_, existing| authorization_can_sell(existing, now));
        }
        let id = authorization.authorization_id;
        self.sale_authorizations.insert(id, authorization);
        self.reindex_sale(id);
        Ok(id)
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_grant_from_sale_authorization(
        &mut self,
        authorization_id: SaleAuthorizationId,
        buyer: Address,
        grantee: Address,
        current_block: u64,
        grant_duration_blocks: u64,
        max_reads: u32,
        payment_commitment: [u8; 32],
        buyer_signature: Signature64,
    ) -> Result<(GrantId, PollenPurchaseReceipt), String> {
        if buyer == Address::zero() || grantee == Address::zero() {
            return Err("Pollen purchase buyer/grantee cannot be zero".into());
        }
        if grant_duration_blocks == 0 {
            return Err("Pollen purchase grant_duration_blocks must be >= 1".into());
        }
        if max_reads == 0 {
            return Err("Pollen purchase max_reads must be >= 1".into());
        }
        if payment_commitment == [0u8; 32] {
            return Err("Pollen purchase payment_commitment cannot be zero".into());
        }
        if buyer_signature.is_sentinel() {
            return Err("Pollen purchase buyer_signature sentinel is invalid".into());
        }

        let authorization = self
            .sale_authorizations
            .get(&authorization_id)
            .ok_or("SaleAuthorization not found")?
            .clone();
        authorization.validate_shape()?;
        if !authorization.can_issue(current_block) {
            return Err("SaleAuthorization inactive, expired, or grant limit exhausted".into());
        }

        let asset = self
            .data_assets
            .get(&authorization.asset_id)
            .ok_or("SaleAuthorization references unknown DataAsset")?;
        if !asset.is_active() {
            return Err("SaleAuthorization references inactive DataAsset".into());
        }
        if asset.owner != authorization.seller {
            return Err("SaleAuthorization seller must match DataAsset owner".into());
        }

        // Security review (HIGH): no grant is issued unless the buyer signature
        // has been verified as bound to all of the purchase parameters. The
        // caller has to present a real signature of the buyer address, which is
        // an ed25519 public key.
        let preimage = Self::purchase_signing_hash(
            &authorization,
            buyer,
            grantee,
            current_block,
            grant_duration_blocks,
            max_reads,
            payment_commitment,
        )?;
        crate::crypto::primitives::verify_signature(
            &preimage,
            buyer_signature.as_bytes(),
            buyer.as_bytes(),
        )
        .map_err(|e| format!("Pollen purchase buyer signature invalid: {e}"))?;

        let grant_expires_at_block = current_block
            .checked_add(grant_duration_blocks)
            .ok_or("Pollen purchase grant expiry overflow")?;
        if grant_expires_at_block > authorization.expires_at_block {
            return Err("Pollen purchase grant expiry exceeds SaleAuthorization expiry".into());
        }

        let mut grant = AccessGrant::new_unsigned(
            authorization.asset_id,
            authorization.seller,
            grantee,
            buyer,
            authorization.unit_price,
            current_block,
            grant_expires_at_block,
            max_reads,
            authorization.terms_hash,
        );
        // Authorization-backed grant: `create_sale_authorization` already
        // verified the seller signature cryptographically, so a
        // grant issued from a *registered* authorization carries verified
        // owner consent. The owner_signature field is inherited from the
        // verified authorization rather than re-signed over the grant's own
        // preimage; the grant's admission authority is the verified
        // authorization record, not the field itself.
        grant.owner_signature = authorization.seller_signature.clone();
        grant.validate_shape()?;
        if self.access_grants.contains_key(&grant.grant_id) {
            return Err("AccessGrant already registered".into());
        }
        self.check_access_grant_capacity(&grant.owner, current_block)?;
        // The seller's authorization window is not a SECURITY ceiling: the
        // seller sets it. The DAO's ceiling is applied identically on both
        // paths, or a marketplace purchase would be a side door around it.
        self.check_dao_grant_duration_ceiling(grant.issued_at_block, grant.expires_at_block)?;

        let receipt = PollenPurchaseReceipt::new(
            authorization.authorization_id,
            authorization.asset_id,
            authorization.seller,
            buyer,
            grantee,
            authorization.unit_price,
            grant.grant_id,
            current_block,
            grant_expires_at_block,
            max_reads,
            authorization.terms_hash,
            payment_commitment,
        );
        receipt.validate_shape()?;
        if self.purchase_receipts.contains_key(&receipt.receipt_id) {
            return Err("PollenPurchaseReceipt already registered".into());
        }
        if self.purchase_receipts.len() >= MAX_PURCHASE_RECEIPTS {
            // A receipt stands as long as the grant it paid for can read. Kept
            // for good, the first hundred thousand purchases were the last.
            let grants = &self.access_grants;
            self.purchase_receipts.retain(|_, receipt| {
                grants
                    .get(&receipt.grant_id)
                    .is_some_and(|grant| grant_can_read(grant, current_block))
            });
        }
        if self.purchase_receipts.len() >= MAX_PURCHASE_RECEIPTS {
            return Err("purchase receipt registry is full".into());
        }

        self.sale_authorizations
            .get_mut(&authorization_id)
            .ok_or("SaleAuthorization not found")?
            .record_issued_grant()?;
        let grant_id = grant.grant_id;
        self.access_grants.insert(grant_id, grant);
        self.reindex_grant(grant_id);
        self.reindex_sale(authorization_id);
        self.purchase_receipts
            .insert(receipt.receipt_id, receipt.clone());
        Ok((grant_id, receipt))
    }

    /// Strict AI gate. Returns `Ok(None)` for non-Polen `input_ref` payloads
    /// (legacy prompt/opaque bytes). Returns `Err` for Polen references that
    /// Lack a valid grant. There is no DAO/admin override.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate_ai_read_ref(
        &self,
        input_ref: &[u8],
        requester: &Address,
        current_block: u64,
    ) -> Result<Option<GrantId>, String> {
        let Some(reference) = AiDataInputRef::decode(input_ref)? else {
            return Ok(None);
        };
        let asset = self
            .data_assets
            .get(&reference.asset_id)
            .ok_or("AI data read denied: DataAsset not found")?;
        if !asset.is_active() {
            return Err("AI data read denied: DataAsset inactive".into());
        }
        let grant = self
            .access_grants
            .get(&reference.grant_id)
            .ok_or("AI data read denied: AccessGrant not found")?;
        if grant.asset_id != reference.asset_id {
            return Err("AI data read denied: grant/asset mismatch".into());
        }
        if grant.owner != asset.owner {
            return Err("AI data read denied: grant owner mismatch".into());
        }
        if !grant.is_active_for(requester, current_block) {
            return Err(
                "AI data read denied: AccessGrant inactive, expired, exhausted, or wrong grantee"
                    .into(),
            );
        }
        Ok(Some(reference.grant_id))
    }

    /// A request that names an asset in its perception declaration without a
    /// Polen reference must not point at an asset another account owns.
    /// Without a grant only the owner may name its own asset.
    ///
    /// With a reference the declaration names the asset of the grant: a grant
    /// for one asset opens no other. Either way the declared content is the
    /// asset's own, and content sold under another account's asset cannot be
    /// read under an asset id that says something else.
    ///
    /// # Errors
    ///
    /// The declared asset is not the granted one, belongs to another account
    /// without a grant, or does not hold the declared content.
    pub fn validate_ai_declared_asset(
        &self,
        input_ref: &[u8],
        declared_asset: &AssetId,
        declared_content: &ContentId,
        requester: &Address,
    ) -> Result<(), String> {
        let reference = AiDataInputRef::decode(input_ref)?;
        if reference
            .as_ref()
            .is_some_and(|reference| reference.asset_id != *declared_asset)
        {
            return Err(
                "AI data read denied: the grant is for another asset than the declared one".into(),
            );
        }
        if let Some(asset) = self.data_assets.get(declared_asset) {
            if reference.is_none() && asset.owner != *requester {
                return Err(
                    "AI data read denied: declared asset belongs to another account and no grant was given"
                        .into(),
                );
            }
            if !asset.manifest_id.names_same_bytes(declared_content) {
                return Err(
                    "AI data read denied: the declared content is not the asset's content".into(),
                );
            }
        }
        let sold_by_another = self
            .protected_content
            .asset_for(declared_content)
            .filter(|bound| bound != declared_asset)
            .and_then(|bound| self.data_assets.get(&bound))
            .is_some_and(|asset| asset.owner != *requester);
        if sold_by_another {
            return Err(
                "AI data read denied: the declared content is sold under another account's asset"
                    .into(),
            );
        }
        Ok(())
    }

    /// Put stored content behind an asset's paywall.
    ///
    /// Looks the asset's owner up here rather than trusting a caller-supplied
    /// address, because the whole point of the check is that one account
    /// cannot list another account's content.
    ///
    /// # Errors
    ///
    /// A missing or inactive asset, and anything
    /// [`crate::data_market::content_gate::ProtectedContent::bind`] refuses.
    pub fn bind_content_to_asset(
        &mut self,
        manifest_id: ContentId,
        asset_id: AssetId,
        caller: Address,
    ) -> Result<(), String> {
        let asset = self
            .data_assets
            .get(&asset_id)
            .ok_or("cannot sell content under an asset that does not exist")?;
        if !asset.is_active() {
            return Err("cannot sell content under a revoked asset".into());
        }
        // HIGH (CWE-639, 2026-08-17): manifests are shared,
        // content-addressed identities, so binding another uploader's unowned
        // `manifest_id` to your own asset seizes that content's future read
        // gate. A bind is valid only when the manifest is IDENTICAL to the
        // asset's registered canonical manifest.
        if asset.manifest_id != manifest_id {
            return Err(
                "cannot bind content that does not match the asset's registered manifest".into(),
            );
        }
        if self.protected_content.asset_for(&manifest_id).is_none()
            && self.protected_content.len() >= MAX_PROTECTED_CONTENT
        {
            return Err("protected content registry is full".into());
        }
        let owner = asset.owner;
        self.protected_content
            .bind(manifest_id, asset_id, owner, caller)
            .map_err(|e| e.to_string())
    }

    /// Refuse to let sold content enter the deduplicated public class.
    ///
    /// Called on the declaration path. Deduplication keys on content, so a
    /// listed asset in the public class can be confirmed, or have a missing
    /// field brute-forced, by anyone who can guess most of it. Those are the
    /// confirmation-of-a-file and learn-the-remaining-information attacks,
    /// and paid content is the target they are written for.
    ///
    /// # Errors
    ///
    /// When the content is bound to an asset.
    pub fn check_content_may_be_public(&self, manifest_id: &ContentId) -> Result<(), String> {
        self.protected_content
            .check_may_be_public(manifest_id)
            .map_err(|e| e.to_string())
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn consume_ai_read_grant(
        &mut self,
        grant_id: &GrantId,
        requester: &Address,
        current_block: u64,
    ) -> Result<(), String> {
        let (asset_id, grant_owner) = {
            let grant = self
                .access_grants
                .get(grant_id)
                .ok_or("AccessGrant not found")?;
            (grant.asset_id, grant.owner)
        };
        let asset = self
            .data_assets
            .get(&asset_id)
            .ok_or("access denied: DataAsset not found")?;
        if !asset.is_active() {
            return Err("access denied: DataAsset revoked".into());
        }
        if grant_owner != asset.owner {
            return Err("access denied: grant owner mismatch".into());
        }
        let grant = self
            .access_grants
            .get_mut(grant_id)
            .ok_or("AccessGrant not found")?;
        if !grant.is_active_for(requester, current_block) {
            return Err("AccessGrant cannot be consumed".into());
        }
        grant.record_read()?;
        self.reindex_grant(*grant_id);
        Ok(())
    }

    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_MARKETPLACE_REGISTRY_V3");
        hasher.update(self.next_offer_id.to_le_bytes());
        for (id, offer) in &self.offers {
            hasher.update(b"offer");
            hasher.update(id.to_le_bytes());
            hasher.update(offer.seller.0);
            hasher.update(offer.cid.canonical_bytes());
            hasher.update(offer.price.to_le_bytes());
            hasher.update([u8::from(offer.active)]);
            // Folded only when known: a pre-field row carries 0, adds no
            // bytes here, and keeps every pre-field root byte-identical.
            if offer.created_at_block != 0 {
                hasher.update(b"born");
                hasher.update(offer.created_at_block.to_le_bytes());
            }
        }
        for (asset_id, asset) in &self.data_assets {
            hasher.update(b"asset");
            hasher.update(asset_id.0);
            hasher.update(asset.calculate_leaf());
        }
        for (grant_id, grant) in &self.access_grants {
            hasher.update(b"grant");
            hasher.update(grant_id.0);
            hasher.update(grant.calculate_leaf());
        }
        for (authorization_id, authorization) in &self.sale_authorizations {
            hasher.update(b"sale_authorization");
            hasher.update(authorization_id.0);
            hasher.update(authorization.calculate_leaf());
        }
        for (receipt_id, receipt) in &self.purchase_receipts {
            hasher.update(b"purchase_receipt");
            hasher.update(receipt_id.0);
            hasher.update(receipt.calculate_leaf());
        }
        for (version, policy) in &self.encryption_policies {
            hasher.update(b"encryption_policy");
            hasher.update(version.to_le_bytes());
            hasher.update(policy.calculate_leaf());
        }
        // Decides who may read paid content, so two nodes disagreeing about
        // it would accept different blocks.
        hasher.update(b"protected_content");
        hasher.update(self.protected_content.root());
        if self.next_name_offer_id != 0 || !self.name_offers.is_empty() {
            hasher.update(b"name_offers_v1");
            hasher.update(self.next_name_offer_id.to_le_bytes());
            hasher.update((self.name_offers.len() as u64).to_le_bytes());
            for (id, offer) in &self.name_offers {
                hasher.update(b"name_offer");
                hasher.update(id.to_le_bytes());
                hasher.update(offer.seller.0);
                hasher.update((offer.name.len() as u64).to_le_bytes());
                hasher.update(offer.name.as_bytes());
                hasher.update(offer.price_atoms.to_le_bytes());
                hasher.update(offer.duration.to_le_bytes());
                let kind_tag = match offer.kind {
                    OfferKind::Primary => 0u8,
                    OfferKind::Resale => 1u8,
                };
                hasher.update([kind_tag]);
                hasher.update(offer.expires_at_epoch.to_le_bytes());
                hasher.update([u8::from(offer.active)]);
            }
        }
        hasher.finalize().into()
    }

    /// Open a `.bud` domain listing on the marketplace.
    ///
    /// # Errors
    ///
    /// Refuses zero seller, invalid BNS name, zero price, already-expired
    /// listing window, zero/overflowing primary duration, or full offer table.
    pub fn create_name_offer(
        &mut self,
        seller: Address,
        request: CreateNameOffer,
        current_epoch: u64,
    ) -> Result<u64, String> {
        if seller == Address::zero() {
            return Err("Name offer seller cannot be the zero address".into());
        }
        if !crate::bns::BnsRegistry::is_valid_name(&request.name) {
            return Err("Invalid BNS name: expected <label>.bud with 3..=32 characters".into());
        }
        if request.price_atoms == 0 {
            return Err("Name offer price_atoms must be greater than zero".into());
        }
        if request.expires_at_epoch <= current_epoch {
            return Err("Name offer expires_at_epoch must be in the future".into());
        }
        // The expiry is what lets the full-table sweep reclaim rows; a
        // caller-chosen far future expiry would make its rows permanent.
        if request.expires_at_epoch > current_epoch.saturating_add(MAX_NAME_OFFER_TTL_EPOCHS) {
            return Err(format!(
                "Name offer expires_at_epoch must be within {MAX_NAME_OFFER_TTL_EPOCHS} epochs"
            ));
        }
        // One seller cannot hold the shared table: the per-seller ceiling
        // counts its live rows before the global one is even consulted.
        self.forget_ended_name_offers(current_epoch);
        let live_rows = self.live_name_offers_of(seller, current_epoch);
        if live_rows >= MAX_NAME_OFFERS_PER_SELLER {
            return Err(format!(
                "Name offer seller reached {MAX_NAME_OFFERS_PER_SELLER} live listings"
            ));
        }
        if request.kind == OfferKind::Primary {
            if !crate::bns::BnsRegistry::is_valid_duration(request.duration) {
                return Err(format!(
                    "Primary name offer duration must be in {}..={}",
                    crate::bns::MIN_DURATION,
                    crate::bns::MAX_DURATION
                ));
            }
            if current_epoch.checked_add(request.duration).is_none() {
                return Err("Primary name offer duration overflows epoch counter".into());
            }
        }

        if self.name_offers.len() >= MAX_OFFERS {
            if self.live_name_offers(current_epoch) >= MAX_OFFERS {
                return Err(format!("Name offer table full (max {MAX_OFFERS})"));
            }
            self.name_offers
                .retain(|_, o| o.active && current_epoch < o.expires_at_epoch);
        }

        let id = self.next_name_offer_id;
        if self.name_offers.contains_key(&id) {
            return Err(format!(
                "name offer id {id} is already live: counter is behind map contents"
            ));
        }
        self.next_name_offer_id = id
            .checked_add(1)
            .ok_or_else(|| "Name offer id overflow".to_string())?;
        self.name_offers.insert(
            id,
            NameOffer {
                id,
                seller,
                name: request.name,
                price_atoms: request.price_atoms,
                duration: request.duration,
                kind: request.kind,
                expires_at_epoch: request.expires_at_epoch,
                active: true,
            },
        );
        self.reindex_name_offer(id);
        Ok(id)
    }

    /// Seller-only cancellation of an active `.bud` domain listing.
    ///
    /// # Errors
    ///
    /// Refuses unknown, inactive, or foreign listings.
    pub fn cancel_name_offer(&mut self, offer_id: u64, caller: &Address) -> Result<(), String> {
        let offer = self
            .name_offers
            .get_mut(&offer_id)
            .ok_or_else(|| "Name offer not found".to_string())?;
        if !offer.active {
            return Err("Name offer is already closed".into());
        }
        if &offer.seller != caller {
            return Err("Only the seller can cancel this name offer".into());
        }
        offer.active = false;
        self.reindex_name_offer(offer_id);
        Ok(())
    }

    /// Mark a `.bud` domain listing closed upon settlement.
    ///
    /// # Errors
    ///
    /// Refuses unknown or already-closed listings.
    pub fn close_name_offer(&mut self, offer_id: u64) -> Result<(), String> {
        let offer = self
            .name_offers
            .get_mut(&offer_id)
            .ok_or_else(|| "Name offer not found".to_string())?;
        if !offer.active {
            return Err("Name offer is already closed".into());
        }
        offer.active = false;
        self.reindex_name_offer(offer_id);
        Ok(())
    }

    /// Close any open `Resale` listings for `name` (e.g. when `name` is
    /// transferred directly or purchased via another listing).
    pub fn invalidate_resale_offers_for_name(&mut self, name: &str) {
        self.index_mut();
        for id in self.resales_of(name) {
            if let Some(offer) = self.name_offers.get_mut(&id) {
                offer.active = false;
            }
            self.reindex_name_offer(id);
        }
    }

    #[must_use]
    pub fn get_name_offer(&self, offer_id: u64) -> Option<&NameOffer> {
        self.name_offers.get(&offer_id)
    }

    #[must_use]
    pub fn list_active_name_offers(
        &self,
        current_epoch: u64,
        kind: Option<OfferKind>,
    ) -> Vec<&NameOffer> {
        self.name_offers
            .values()
            .filter(|o| {
                o.active
                    && current_epoch < o.expires_at_epoch
                    && kind.is_none_or(|wanted| o.kind == wanted)
            })
            .collect()
    }
}

#[cfg(test)]
impl MarketplaceRegistry {
    #[must_use]
    pub(crate) fn get_encryption_policy(&self, version: u32) -> Option<&EncryptionPolicy> {
        self.encryption_policies.get(&version)
    }

    #[must_use]
    pub(crate) fn active_encryption_policies(&self) -> Vec<&EncryptionPolicy> {
        self.encryption_policies
            .values()
            .filter(|policy| policy.active)
            .collect()
    }

    #[must_use]
    pub(crate) fn get_sale_authorization(
        &self,
        authorization_id: &SaleAuthorizationId,
    ) -> Option<&SaleAuthorization> {
        self.sale_authorizations.get(authorization_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data_market::AccessGrantStatus;

    /// A deterministic test key pair: the address is the public key, and the
    /// signature comes from this pair.
    ///
    /// Signatures are verified cryptographically, so tests have to produce
    /// real ed25519 signatures.
    fn test_keypair(byte: u8) -> crate::crypto::primitives::KeyPair {
        crate::crypto::primitives::KeyPair::from_seed(&[byte; 32])
            .expect("deterministic test keypair")
    }

    fn addr(byte: u8) -> Address {
        Address::from(test_keypair(byte).public_key_bytes())
    }

    fn signed_sale_authorization(asset: &DataAsset) -> SaleAuthorization {
        signed_sale_authorization_with_limit(asset, 2)
    }

    fn signed_sale_authorization_with_limit(
        asset: &DataAsset,
        max_grants: u32,
    ) -> SaleAuthorization {
        let mut authorization = SaleAuthorization::new_unsigned(
            asset.asset_id,
            asset.owner,
            42,
            10,
            20,
            max_grants,
            [0xAA; 32],
        );
        // Seller signature: asset.owner is addr(1), signed with its test key
        // pair.
        let signer = test_keypair(1);
        authorization.seller_signature =
            super::super::Signature64::from(signer.sign(&authorization.signing_hash()));
        authorization
    }

    fn signed_grant(asset: &DataAsset, grantee: Address, max_reads: u32) -> AccessGrant {
        let mut grant = AccessGrant::new_unsigned(
            asset.asset_id,
            asset.owner,
            grantee,
            grantee,
            42,
            10,
            20,
            max_reads,
            [8u8; 32],
        );
        // Owner signature: asset.owner is addr(1), signed with its test key
        // pair.
        let signer = test_keypair(1);
        grant.owner_signature = super::super::Signature64::from(signer.sign(&grant.signing_hash()));
        grant
    }

    /// The buyer signature for a purchase request, from the security review.
    ///
    /// `buyer_byte` is the byte of the test key pair that produces the buyer
    /// address.
    #[allow(clippy::too_many_arguments)]
    fn signed_purchase(
        registry: &MarketplaceRegistry,
        authorization_id: SaleAuthorizationId,
        buyer: Address,
        grantee: Address,
        current_block: u64,
        grant_duration_blocks: u64,
        max_reads: u32,
        payment_commitment: [u8; 32],
        buyer_byte: u8,
    ) -> Signature64 {
        let auth = registry
            .get_sale_authorization(&authorization_id)
            .expect("authorization must exist for signed purchase");
        // Computing the preimage can fail, on an expiry overrun for instance,
        // and then the operation is refused before it reaches signature
        // verification, because `issue_grant` computes the preimage first.
        // Returning a non-sentinel dummy signature is enough here; the real
        // error is the one the test expects.
        let Ok(preimage) = MarketplaceRegistry::purchase_signing_hash(
            auth,
            buyer,
            grantee,
            current_block,
            grant_duration_blocks,
            max_reads,
            payment_commitment,
        ) else {
            return Signature64::from([1u8; 64]);
        };
        Signature64::from(test_keypair(buyer_byte).sign(&preimage))
    }

    #[test]
    fn root_changes_when_data_asset_or_grant_changes() {
        let mut registry = MarketplaceRegistry::new();
        let root0 = registry.root();
        let asset = DataAsset::new(addr(1), ContentId::public(b"asset"), [1u8; 32], true);
        registry.register_data_asset(asset.clone()).unwrap();
        let root1 = registry.root();
        assert_ne!(root0, root1);
        registry
            .create_access_grant(signed_grant(&asset, addr(2), 1))
            .unwrap();
        let root2 = registry.root();
        assert_ne!(root1, root2);
        registry
            .create_sale_authorization(signed_sale_authorization(&asset))
            .unwrap();
        let root3 = registry.root();
        assert_ne!(root2, root3);
        registry
            .set_encryption_policy(EncryptionPolicy {
                version: 1,
                hpke_suite_id: 0x20,
                min_public_key_bytes: 32,
                max_grant_duration_blocks: 100,
                deprecated_after_block: None,
                active: true,
            })
            .unwrap();
        assert_ne!(root3, registry.root());
    }

    #[test]
    fn ai_read_ref_without_grant_is_default_deny() {
        let mut registry = MarketplaceRegistry::new();
        let asset = DataAsset::new(addr(1), ContentId::public(b"asset"), [1u8; 32], true);
        registry.register_data_asset(asset.clone()).unwrap();
        let reference = AiDataInputRef {
            asset_id: asset.asset_id,
            grant_id: GrantId::from([7u8; 32]),
        };
        let err = registry
            .validate_ai_read_ref(&reference.encode(), &addr(2), 10)
            .unwrap_err();
        assert!(err.contains("AccessGrant not found"));
    }

    #[test]
    fn ai_read_ref_with_valid_grant_consumes_once() {
        let mut registry = MarketplaceRegistry::new();
        let asset = DataAsset::new(addr(1), ContentId::public(b"asset"), [1u8; 32], true);
        registry.register_data_asset(asset.clone()).unwrap();
        let grant_id = registry
            .create_access_grant(signed_grant(&asset, addr(2), 1))
            .unwrap();
        let reference = AiDataInputRef {
            asset_id: asset.asset_id,
            grant_id,
        };
        assert_eq!(
            registry
                .validate_ai_read_ref(&reference.encode(), &addr(2), 10)
                .unwrap(),
            Some(grant_id)
        );
        registry
            .consume_ai_read_grant(&grant_id, &addr(2), 10)
            .unwrap();
        assert!(registry
            .validate_ai_read_ref(&reference.encode(), &addr(2), 10)
            .is_err());
    }

    /// The root fold for a pre-field offer must be byte-identical to the
    /// fold the registry used before `created_at_block` existed: this test
    /// IS that old fold, written out by hand.
    #[test]
    fn a_pre_field_offer_adds_no_born_bytes_to_the_root() {
        let mut registry = MarketplaceRegistry::new();
        registry.offers.insert(
            3,
            DataOffer {
                id: 3,
                seller: addr(1),
                cid: ContentId::public(b"x"),
                price: 9,
                active: true,
                created_at_block: 0,
            },
        );
        registry.next_offer_id = 4;
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_MARKETPLACE_REGISTRY_V3");
        hasher.update(4u64.to_le_bytes());
        hasher.update(b"offer");
        hasher.update(3u64.to_le_bytes());
        hasher.update(addr(1).0);
        hasher.update(ContentId::public(b"x").canonical_bytes());
        hasher.update(9u64.to_le_bytes());
        hasher.update([1u8]);
        hasher.update(b"protected_content");
        hasher.update(registry.protected_content.root());
        let pre_field_fold: [u8; 32] = hasher.finalize().into();
        assert_eq!(
            registry.root(),
            pre_field_fold,
            "an unknown birth block must add no bytes to the fold"
        );
        if let Some(offer) = registry.offers.get_mut(&3) {
            offer.created_at_block = 7;
        }
        assert_ne!(
            registry.root(),
            pre_field_fold,
            "a known birth block is consensus state and must move the root"
        );
    }

    #[test]
    fn a_legacy_offer_blob_without_the_field_reads_back_as_age_unknown() {
        let offer = DataOffer {
            id: 1,
            seller: addr(1),
            cid: ContentId::public(b"x"),
            price: 5,
            active: true,
            created_at_block: 77,
        };
        let mut value = serde_json::to_value(&offer).expect("serialize");
        value
            .as_object_mut()
            .expect("an offer serializes as a map")
            .remove("created_at_block");
        let legacy: DataOffer = serde_json::from_value(value).expect("legacy blob");
        assert_eq!(legacy.created_at_block, 0, "pre-field rows read back as 0");
    }

    #[test]
    fn create_offer_records_the_listing_block() {
        let mut registry = MarketplaceRegistry::new();
        let id = registry
            .create_offer(addr(2), ContentId::public(b"y"), 5, 42)
            .expect("listing");
        let offer = registry.get_offer(id).expect("live offer");
        assert_eq!(offer.created_at_block, 42);
    }

    #[test]
    fn one_seller_cannot_hold_the_data_offer_table_or_ask_an_unpayable_price() {
        let mut reg = MarketplaceRegistry::new();
        let seller = addr(3);
        assert!(
            reg.create_offer(seller, ContentId::public(b"unbuyable"), u64::MAX, 7)
                .is_err(),
            "a u64::MAX price makes purchase arithmetic overflow and pins an unbuyable slot"
        );
        for n in 0..256u32 {
            reg.create_offer(seller, ContentId::public(&n.to_le_bytes()), 100, 7)
                .expect("a seller within the live ceiling lists freely");
        }
        assert!(
            reg.create_offer(seller, ContentId::public(b"one-too-many"), 100, 7)
                .is_err(),
            "the live ceiling refuses the next listing"
        );
        reg.close_offer(0, &seller).expect("the seller closes one");
        reg.create_offer(seller, ContentId::public(b"after-close"), 100, 8)
            .expect("a closed listing frees its ceiling slot");
        let other = addr(9);
        reg.create_offer(other, ContentId::public(b"independent"), 100, 7)
            .expect("another seller is untouched by the first one's ceiling");
    }

    #[test]
    fn offer_registry_is_capped_and_a_closed_offer_gives_its_place_back() {
        let mut registry = MarketplaceRegistry::new();
        for i in 0..MAX_OFFERS as u64 {
            registry.offers.insert(
                i,
                DataOffer {
                    id: i,
                    seller: addr(1),
                    cid: ContentId::public(b"x"),
                    price: 1,
                    active: true,
                    created_at_block: 7,
                },
            );
        }
        registry.next_offer_id = MAX_OFFERS as u64;
        assert!(registry
            .create_offer(addr(2), ContentId::public(b"y"), 5, 7)
            .is_err());
        // The closed offer still holds its place, and the deposit behind it,
        // until the sweep of a new listing takes both.
        registry.close_offer(0, &addr(1)).unwrap();
        assert!(registry
            .create_offer(addr(2), ContentId::public(b"y"), 5, 7)
            .is_err());
        assert_eq!(registry.ended_offers(0, 16), [0]);
        registry.remove_offer(0);
        registry
            .create_offer(addr(2), ContentId::public(b"y"), 5, 7)
            .unwrap();
        assert_eq!(registry.offers.len(), MAX_OFFERS);
    }

    #[test]
    fn ai_read_ref_rejects_revoked_grant() {
        let mut registry = MarketplaceRegistry::new();
        let asset = DataAsset::new(addr(1), ContentId::public(b"asset"), [1u8; 32], true);
        registry.register_data_asset(asset.clone()).unwrap();
        let mut grant = signed_grant(&asset, addr(2), 3);
        grant.status = AccessGrantStatus::Revoked;
        let id = grant.grant_id;
        registry.access_grants.insert(id, grant);
        let reference = AiDataInputRef {
            asset_id: asset.asset_id,
            grant_id: id,
        };
        assert!(registry
            .validate_ai_read_ref(&reference.encode(), &addr(2), 10)
            .is_err());
    }

    #[test]
    fn sale_authorization_requires_matching_asset_owner() {
        let mut registry = MarketplaceRegistry::new();
        let asset = DataAsset::new(addr(1), ContentId::public(b"asset"), [1u8; 32], true);
        registry.register_data_asset(asset.clone()).unwrap();
        let mut authorization = signed_sale_authorization(&asset);
        authorization.seller = addr(9);
        authorization.authorization_id = SaleAuthorization::derive_id(
            &authorization.asset_id,
            &authorization.seller,
            authorization.unit_price,
            authorization.valid_from_block,
            authorization.expires_at_block,
            authorization.max_grants,
            &authorization.terms_hash,
        );
        let err = registry
            .create_sale_authorization(authorization)
            .unwrap_err();
        assert!(err.contains("seller must match"));
    }

    #[test]
    fn sale_authorization_issues_grant_and_purchase_receipt() {
        let mut registry = MarketplaceRegistry::new();
        let asset = DataAsset::new(addr(1), ContentId::public(b"asset"), [1u8; 32], true);
        registry.register_data_asset(asset.clone()).unwrap();
        let authorization_id = registry
            .create_sale_authorization(signed_sale_authorization(&asset))
            .unwrap();
        let root_before = registry.root();

        let buyer = addr(2);
        let buyer_sig = signed_purchase(
            &registry,
            authorization_id,
            buyer,
            buyer,
            10,
            5,
            2,
            [0x99; 32],
            2,
        );
        let (grant_id, receipt) = registry
            .issue_grant_from_sale_authorization(
                authorization_id,
                buyer,
                buyer,
                10,
                5,
                2,
                [0x99; 32],
                buyer_sig,
            )
            .unwrap();

        assert_eq!(receipt.authorization_id, authorization_id);
        assert_eq!(receipt.asset_id, asset.asset_id);
        assert_eq!(receipt.price_paid, 42);
        assert_eq!(receipt.grant_id, grant_id);
        assert_eq!(
            registry
                .sale_authorizations
                .get(&authorization_id)
                .unwrap()
                .grants_issued,
            1
        );
        let reference = AiDataInputRef {
            asset_id: asset.asset_id,
            grant_id,
        };
        assert_eq!(
            registry
                .validate_ai_read_ref(&reference.encode(), &addr(2), 10)
                .unwrap(),
            Some(grant_id)
        );
        assert_ne!(root_before, registry.root());

        // The grant ends at 15 and the authorization at 20. Each stays its
        // time after that and then leaves its table.
        registry.prune_ended(15 + ENDED_KEPT_BLOCKS);
        assert_eq!(registry.access_grants.len(), 1);
        registry.prune_ended(16 + ENDED_KEPT_BLOCKS);
        assert!(registry.access_grants.is_empty() && registry.purchase_receipts.is_empty());
        assert_eq!(registry.sale_authorizations.len(), 1);
        registry.prune_ended(21 + ENDED_KEPT_BLOCKS);
        assert!(registry.sale_authorizations.is_empty());
    }

    /// The DAO ceiling is applied identically on EVERY path that writes to
    /// `access_grants`.
    ///
    /// Security invariant: the ceiling was applied only inside
    /// `create_access_grant`. The marketplace purchase path,
    /// `issue_grant_from_sale_authorization`, never looked at the policy, so an
    /// ordinary buyer carrying a seller-signed authorization could obtain a
    /// grant bounded only by the SELLER's window. A seller's window is not a
    /// security ceiling, because the seller sets it.
    #[test]
    fn dao_duration_ceiling_binds_the_marketplace_purchase_path_too() {
        let mut registry = MarketplaceRegistry::new();
        let asset = DataAsset::new(addr(1), ContentId::public(b"asset"), [1u8; 32], true);
        registry.register_data_asset(asset.clone()).unwrap();
        let authorization_id = registry
            .create_sale_authorization(signed_sale_authorization(&asset))
            .unwrap();

        // The DAO ceiling is 3 blocks. The seller's authorization is open until
        // block 20, so the seller's window would permit a 10-block grant.
        registry
            .set_encryption_policy(crate::data_market::EncryptionPolicy {
                version: 1,
                hpke_suite_id: 0x20,
                min_public_key_bytes: 32,
                max_grant_duration_blocks: 3,
                deprecated_after_block: None,
                active: true,
            })
            .unwrap();

        let buyer = addr(2);
        let over_ceiling = 10;
        let buyer_sig = signed_purchase(
            &registry,
            authorization_id,
            buyer,
            buyer,
            10,
            over_ceiling,
            2,
            [0x99; 32],
            2,
        );
        let err = registry
            .issue_grant_from_sale_authorization(
                authorization_id,
                buyer,
                buyer,
                10,
                over_ceiling,
                2,
                [0x99; 32],
                buyer_sig,
            )
            .expect_err("a purchase exceeding the DAO ceiling must be refused");
        assert!(
            err.contains("exceeds EncryptionPolicy"),
            "the reason should name the ceiling: {err}"
        );

        // A refused purchase must leave NO trace: no grant, no receipt, and no
        // increment on the authorization's counter.
        assert!(registry.access_grants.is_empty());
        assert!(registry.purchase_receipts.is_empty());
        assert_eq!(
            registry
                .sale_authorizations
                .get(&authorization_id)
                .unwrap()
                .grants_issued,
            0
        );

        // The same flow below the ceiling passes: the gate refuses exceeding the
        // ceiling, not purchasing.
        let within = 3;
        let ok_sig = signed_purchase(
            &registry,
            authorization_id,
            buyer,
            buyer,
            10,
            within,
            2,
            [0x99; 32],
            2,
        );
        let (grant_id, _receipt) = registry
            .issue_grant_from_sale_authorization(
                authorization_id,
                buyer,
                buyer,
                10,
                within,
                2,
                [0x99; 32],
                ok_sig,
            )
            .expect("a purchase below the ceiling should pass");
        assert!(registry.access_grants.contains_key(&grant_id));
    }

    /// A purchase leaves a receipt behind, and nothing took one out: after the
    /// hundred thousandth, no data could be bought any more.
    #[test]
    fn a_full_receipt_table_lets_go_of_the_ones_whose_grant_ended() {
        let mut registry = MarketplaceRegistry::new();
        let asset = DataAsset::new(addr(1), ContentId::public(b"asset"), [1u8; 32], true);
        registry.register_data_asset(asset.clone()).unwrap();
        let authorization_id = registry
            .create_sale_authorization(signed_sale_authorization(&asset))
            .unwrap();
        let buy = |registry: &mut MarketplaceRegistry, at: u64, payment: u8| {
            let buyer = addr(2);
            let payment = [payment; 32];
            let signature = signed_purchase(
                registry,
                authorization_id,
                buyer,
                buyer,
                at,
                1,
                2,
                payment,
                2,
            );
            registry.issue_grant_from_sale_authorization(
                authorization_id,
                buyer,
                buyer,
                at,
                1,
                2,
                payment,
                signature,
            )
        };
        let (_, live) = buy(&mut registry, 10, 0x91).expect("the first purchase");
        for n in 1..MAX_PURCHASE_RECEIPTS as u64 {
            let mut old = live.clone();
            old.receipt_id.0[..8].copy_from_slice(&n.to_le_bytes());
            old.grant_id.0[..8].copy_from_slice(&n.to_le_bytes());
            registry.purchase_receipts.insert(old.receipt_id, old);
        }
        assert_eq!(registry.purchase_receipts.len(), MAX_PURCHASE_RECEIPTS);

        let (_, next) = buy(&mut registry, 11, 0x92).expect("a purchase of a full table");
        let kept: Vec<_> = registry.purchase_receipts.keys().copied().collect();
        assert_eq!(kept.len(), 2, "the live receipt and the new one");
        assert!(kept.contains(&live.receipt_id) && kept.contains(&next.receipt_id));
    }

    #[test]
    fn sale_authorization_grant_limit_is_enforced() {
        let mut registry = MarketplaceRegistry::new();
        let asset = DataAsset::new(addr(1), ContentId::public(b"asset"), [1u8; 32], true);
        registry.register_data_asset(asset.clone()).unwrap();
        let authorization_id = registry
            .create_sale_authorization(signed_sale_authorization_with_limit(&asset, 1))
            .unwrap();
        let buyer2 = addr(2);
        let buyer2_sig = signed_purchase(
            &registry,
            authorization_id,
            buyer2,
            buyer2,
            10,
            5,
            1,
            [0x91; 32],
            2,
        );
        registry
            .issue_grant_from_sale_authorization(
                authorization_id,
                buyer2,
                buyer2,
                10,
                5,
                1,
                [0x91; 32],
                buyer2_sig,
            )
            .unwrap();
        let buyer3 = addr(3);
        let buyer3_sig = signed_purchase(
            &registry,
            authorization_id,
            buyer3,
            buyer3,
            11,
            5,
            1,
            [0x92; 32],
            3,
        );
        let err = registry
            .issue_grant_from_sale_authorization(
                authorization_id,
                buyer3,
                buyer3,
                11,
                5,
                1,
                [0x92; 32],
                buyer3_sig,
            )
            .unwrap_err();
        assert!(err.contains("grant limit exhausted"));
    }

    #[test]
    fn sale_purchase_requires_payment_commitment_and_bounded_expiry() {
        let mut registry = MarketplaceRegistry::new();
        let asset = DataAsset::new(addr(1), ContentId::public(b"asset"), [1u8; 32], true);
        registry.register_data_asset(asset.clone()).unwrap();
        let authorization_id = registry
            .create_sale_authorization(signed_sale_authorization(&asset))
            .unwrap();

        let buyer = addr(2);
        let buyer_sig_zero = signed_purchase(
            &registry,
            authorization_id,
            buyer,
            buyer,
            10,
            5,
            1,
            [0u8; 32],
            2,
        );
        let err = registry
            .issue_grant_from_sale_authorization(
                authorization_id,
                buyer,
                buyer,
                10,
                5,
                1,
                [0u8; 32],
                buyer_sig_zero,
            )
            .unwrap_err();
        assert!(err.contains("payment_commitment"));

        let buyer_sig_expiry = signed_purchase(
            &registry,
            authorization_id,
            buyer,
            buyer,
            10,
            11,
            1,
            [0x93; 32],
            2,
        );
        let err = registry
            .issue_grant_from_sale_authorization(
                authorization_id,
                buyer,
                buyer,
                10,
                11,
                1,
                [0x93; 32],
                buyer_sig_expiry,
            )
            .unwrap_err();
        assert!(err.contains("exceeds SaleAuthorization expiry"));
    }

    #[test]
    fn encryption_policy_is_dao_parameter_not_decrypt_authority() {
        let mut registry = MarketplaceRegistry::new();
        registry
            .set_encryption_policy(EncryptionPolicy {
                version: 1,
                hpke_suite_id: 0x20,
                min_public_key_bytes: 32,
                max_grant_duration_blocks: 100,
                deprecated_after_block: None,
                active: true,
            })
            .unwrap();
        assert_eq!(registry.active_encryption_policies().len(), 1);
        let json = serde_json::to_string(&registry).unwrap();
        assert!(!json.contains("decrypt"));
        assert!(!json.contains("private_key"));
    }

    #[test]
    fn a_deprecated_policy_does_not_set_the_ceiling_while_a_current_one_exists() {
        let policy = |version: u32, max: u64, deprecated: Option<u64>| EncryptionPolicy {
            version,
            hpke_suite_id: 0x20,
            min_public_key_bytes: 32,
            max_grant_duration_blocks: max,
            deprecated_after_block: deprecated,
            active: true,
        };
        let mut registry = MarketplaceRegistry::new();
        registry
            .set_encryption_policy(policy(1, 10, Some(50)))
            .unwrap();
        registry
            .set_encryption_policy(policy(2, 100, None))
            .unwrap();
        assert!(registry.check_dao_grant_duration_ceiling(60, 160).is_ok());
        assert!(registry.check_dao_grant_duration_ceiling(60, 161).is_err());
        assert!(registry.check_dao_grant_duration_ceiling(40, 60).is_err());
    }

    #[test]
    fn binding_requires_the_asset_manifest_and_its_owner() {
        let mut registry = MarketplaceRegistry::new();
        let manifest = ContentId::public(b"asset");
        let asset = DataAsset::new(addr(1), manifest, [1u8; 32], true);
        let asset_id = registry.register_data_asset(asset).unwrap();
        let other = ContentId::public(b"someone else's content");
        assert!(registry
            .bind_content_to_asset(other, asset_id, addr(1))
            .is_err());
        assert!(registry
            .bind_content_to_asset(manifest, asset_id, addr(2))
            .is_err());
        assert!(registry
            .bind_content_to_asset(manifest, asset_id, addr(1))
            .is_ok());
        assert!(registry.check_content_may_be_public(&manifest).is_err());
        assert!(registry.check_content_may_be_public(&other).is_ok());
    }

    #[test]
    fn declared_foreign_asset_without_reference_is_denied() {
        let mut registry = MarketplaceRegistry::new();
        let asset = DataAsset::new(addr(1), ContentId::public(b"asset"), [1u8; 32], true);
        registry.register_data_asset(asset.clone()).unwrap();
        let err = registry
            .validate_ai_declared_asset(b"opaque", &asset.asset_id, &asset.manifest_id, &addr(2))
            .unwrap_err();
        assert!(err.contains("another account"), "{err}");
        registry
            .validate_ai_declared_asset(b"opaque", &asset.asset_id, &asset.manifest_id, &addr(1))
            .unwrap();
        registry
            .validate_ai_declared_asset(
                b"opaque",
                &AssetId([9; 32]),
                &ContentId::public(b"free"),
                &addr(2),
            )
            .unwrap();
    }

    /// A grant for one asset opens that asset and its content, nothing else.
    #[test]
    fn a_grant_for_one_asset_does_not_open_another() {
        let mut registry = MarketplaceRegistry::new();
        let cheap = DataAsset::new(addr(1), ContentId::public(b"cheap"), [1u8; 32], true);
        let dear = DataAsset::new(addr(3), ContentId::public(b"dear"), [2u8; 32], true);
        for asset in [&cheap, &dear] {
            registry.register_data_asset(asset.clone()).unwrap();
            registry
                .bind_content_to_asset(asset.manifest_id, asset.asset_id, asset.owner)
                .unwrap();
        }
        let grant = AiDataInputRef {
            asset_id: cheap.asset_id,
            grant_id: AssetId([7; 32]),
        }
        .encode();
        let check = |input: &[u8], asset: AssetId, content| {
            registry.validate_ai_declared_asset(input, &asset, &content, &addr(2))
        };
        check(&grant, cheap.asset_id, cheap.manifest_id).unwrap();
        assert!(check(&grant, dear.asset_id, dear.manifest_id).is_err());
        assert!(check(&grant, cheap.asset_id, dear.manifest_id).is_err());
        // An asset id nobody registered does not hide what is sold, not even
        // under another length.
        let mut twin = dear.manifest_id;
        twin.len += 1;
        assert!(check(b"opaque", AssetId([9; 32]), dear.manifest_id).is_err());
        assert!(check(b"opaque", AssetId([9; 32]), twin).is_err());
    }

    /// Sold bytes stay sold when an offer names them with another length.
    #[test]
    fn an_offer_cannot_relabel_sold_content() {
        let mut registry = MarketplaceRegistry::new();
        let asset = DataAsset::new(addr(1), ContentId::public(b"asset"), [1u8; 32], true);
        registry.register_data_asset(asset.clone()).unwrap();
        let mut twin = asset.manifest_id;
        twin.len += 1;
        assert!(registry.create_offer(addr(2), twin, 5, 1).is_err());
        assert!(registry.create_offer(addr(1), twin, 5, 1).is_ok());
        registry
            .bind_content_to_asset(asset.manifest_id, asset.asset_id, addr(1))
            .unwrap();
        assert!(registry.create_offer(addr(2), twin, 5, 1).is_err());
        assert!(registry.check_content_may_be_public(&twin).is_err());
    }

    #[test]
    fn non_pollen_input_ref_is_not_blocked() {
        let registry = MarketplaceRegistry::new();
        assert_eq!(
            registry
                .validate_ai_read_ref(b"plain legacy prompt", &addr(2), 10)
                .unwrap(),
            None
        );
    }

    /// A counter behind its own contents must not overwrite an offer.
    ///
    /// Third instance of the shape fixed in `NftRegistry::mint` and
    /// the hub's `register_app`. The overwritten record is another
    /// seller's: theirs disappears from `offers` while the id keeps
    /// resolving, now to this seller's price and content, so a buyer paying
    /// against that id pays the wrong party for the wrong thing.
    ///
    /// Reachable through a restore, not within one run: `offers` and
    /// `next_offer_id` are separate fields of the registry `StateSnapshotV2`
    /// carries whole.
    #[test]
    fn creating_an_offer_on_a_live_id_is_refused() {
        let mut reg = MarketplaceRegistry::new();
        let first = Address::from([1u8; 32]);
        let second = Address::from([2u8; 32]);
        let cid = crate::bud::ContentId::from_public_digest([0xAB; 32], 0);

        let id = reg
            .create_offer(first, cid, 100, 7)
            .expect("a fresh registry has no id to collide with");

        // The shape a restored snapshot can carry.
        reg.next_offer_id = id;

        let err = reg
            .create_offer(second, cid, 999, 7)
            .expect_err("creating an offer on a live id must be refused");
        assert!(
            err.contains("already live"),
            "the refusal must name the collision, got: {err}"
        );

        let offer = reg.get_offer(id).expect("the original offer must survive");
        assert_eq!(offer.seller, first);
        assert_eq!(offer.price, 100);
    }

    /// The refusal must stay narrow, or it is a ban on selling.
    #[test]
    fn consecutive_offers_still_work() {
        let mut reg = MarketplaceRegistry::new();
        let seller = Address::from([3u8; 32]);
        let cid = crate::bud::ContentId::from_public_digest([0xCD; 32], 0);

        let a = reg.create_offer(seller, cid, 10, 7).expect("first offer");
        let b = reg.create_offer(seller, cid, 20, 7).expect("second offer");
        assert_ne!(a, b, "an incrementing counter must keep producing new ids");
    }

    #[test]
    fn data_market_sale_uses_grant() {
        let mut reg = MarketplaceRegistry::new();
        let seller = addr(1);
        let buyer = addr(2);
        let stranger = addr(3);
        let bud_cid = crate::bud::content_id::ContentId::public(b"market-dataset-v3");
        let manifest_id = ContentId::from_public_digest(bud_cid.digest, 0);
        let asset = DataAsset::new(seller, manifest_id, [0x55; 32], true);
        let asset_id = reg.register_data_asset(asset.clone()).unwrap();
        reg.bind_content_to_asset(manifest_id, asset_id, seller)
            .unwrap();

        let read = |reg: &MarketplaceRegistry, reader: &Address, grant_id, block| {
            let reference = AiDataInputRef { asset_id, grant_id };
            reg.validate_ai_read_ref(&reference.encode(), reader, block)
        };
        // Naming the asset without a grant is refused.
        assert!(read(&reg, &buyer, crate::data_market::AssetId([0; 32]), 12).is_err());

        // Seller authorizes bounded sale; buyer purchases an AccessGrant.
        let auth = signed_sale_authorization(&asset);
        let auth_id = reg.create_sale_authorization(auth).unwrap();
        let sig = signed_purchase(&reg, auth_id, buyer, buyer, 12, 5, 2, [0xCC; 32], 2);
        let (grant_id, receipt) = reg
            .issue_grant_from_sale_authorization(auth_id, buyer, buyer, 12, 5, 2, [0xCC; 32], sig)
            .unwrap();
        assert_eq!(receipt.grant_id, grant_id);
        assert_eq!(reg.data_assets.get(&asset_id).unwrap().owner, seller);

        // Stranger cannot read with buyer's grant; buyer can read within window.
        assert!(read(&reg, &stranger, grant_id, 12).is_err());
        assert_eq!(read(&reg, &buyer, grant_id, 12), Ok(Some(grant_id)));
        assert!(read(&reg, &buyer, grant_id, 25).is_err());
    }

    #[test]
    fn offer_counter_saturates_and_encryption_policy_cap_holds() {
        let mut reg = MarketplaceRegistry::new();
        let seller = addr(1);
        let cid = ContentId::from_public_digest([0xEE; 32], 0);
        reg.next_offer_id = u64::MAX - 1;
        let id = reg.create_offer(seller, cid, 50, 7).unwrap();
        assert_eq!(id, u64::MAX - 1);
        // The counter rests on the exhaustion mark and issues nothing more.
        assert_eq!(reg.next_offer_id, u64::MAX);
        assert!(reg.create_offer(seller, cid, 50, 7).is_err());
        assert_eq!(reg.next_offer_id, u64::MAX);

        for v in 1..=(MAX_ENCRYPTION_POLICIES as u32) {
            reg.set_encryption_policy(EncryptionPolicy::post_quantum(v, 100, None))
                .unwrap();
        }
        let next_v = (MAX_ENCRYPTION_POLICIES as u32) + 1;
        let over = EncryptionPolicy::post_quantum(next_v, 100, None);
        assert!(reg.set_encryption_policy(over).is_err());
    }

    #[test]
    fn the_last_offer_id_is_issued_once_and_never_reused() {
        let mut reg = MarketplaceRegistry::new();
        let seller = addr(1);
        let other = addr(2);
        let cid = ContentId::from_public_digest([0x7A; 32], 0);
        reg.next_offer_id = u64::MAX - 1;
        let last = u64::MAX - 1;
        assert_eq!(reg.create_offer(seller, cid, 10, 1), Ok(last));
        assert!(reg.create_offer(seller, cid, 99, 1).is_err());
        assert_eq!(reg.offers.get(&last).map(|o| o.seller), Some(seller));
        // The row leaves the map the way the executor's listing sweep takes
        // a closed offer. The id it held must not come back to anyone: a
        // purchase signed for it names the id alone.
        reg.close_offer(last, &seller).unwrap();
        reg.offers.remove(&last);
        let elsewhere = ContentId::from_public_digest([0x7B; 32], 0);
        assert!(reg.create_offer(other, elsewhere, 9_000, 2).is_err());
        assert!(reg.create_offer(seller, cid, 10, 2).is_err());
        assert!(!reg.offers.contains_key(&last));
        assert!(!reg.offers.contains_key(&u64::MAX));
        assert_eq!(reg.next_offer_id, u64::MAX);
    }

    #[test]
    fn listing_content_registered_by_another_is_refused() {
        let mut reg = MarketplaceRegistry::default();
        let owner = addr(1);
        let stranger = addr(2);
        let cid = ContentId::public(b"owned bytes");
        let asset = DataAsset::new(owner, cid, [0x10; 32], false);
        let asset_id = asset.asset_id;
        reg.register_data_asset(asset).unwrap();

        // A stranger cannot claim the payment stream for registered content.
        assert!(reg
            .create_offer(stranger, cid, 100, 7)
            .unwrap_err()
            .contains("another account"));
        // The owner still lists it.
        reg.create_offer(owner, cid, 100, 7).unwrap();

        // Bound content follows its asset's owner the same way.
        reg.protected_content
            .bind(cid, asset_id, owner, owner)
            .unwrap();
        assert!(reg.create_offer(stranger, cid, 100, 7).is_err());
        reg.create_offer(owner, cid, 150, 7).unwrap();
        // Unregistered content stays open to anyone, exactly as before.
        reg.create_offer(stranger, ContentId::public(b"nobody registered this"), 5, 7)
            .unwrap();
    }

    #[test]
    fn one_seller_cannot_hold_the_name_table_and_cannot_pick_an_immortal_expiry() {
        let mut reg = MarketplaceRegistry::default();
        let seller = crate::bns::BNS_PRIMARY_SELLERS[0];
        let request = |n: usize, expires: u64| crate::bns::CreateNameOffer {
            name: format!("isim{n:03}.bud"),
            price_atoms: 1_000,
            duration: 365,
            kind: crate::bns::OfferKind::Primary,
            expires_at_epoch: expires,
        };

        // The expiry is the lifetime of the table row: a far-future value is
        // refused outright.
        assert!(reg
            .create_name_offer(seller, request(0, MAX_NAME_OFFER_TTL_EPOCHS + 2), 1)
            .unwrap_err()
            .contains("within"));

        // The per-seller ceiling trips long before the shared table fills.
        for n in 0..MAX_NAME_OFFERS_PER_SELLER {
            reg.create_name_offer(seller, request(n, 500), 1).unwrap();
        }
        assert!(reg
            .create_name_offer(seller, request(MAX_NAME_OFFERS_PER_SELLER, 500), 1)
            .unwrap_err()
            .contains("live listings"));

        // Another seller is untouched by the first one's ceiling.
        let other = addr(9);
        reg.create_name_offer(other, request(900, 500), 1).unwrap();

        // Data-offer table bounds per-seller live occupancy and refuses overflow prices.
        assert!(
            reg.create_offer(seller, ContentId::public(b"unbuyable"), u64::MAX, 1)
                .is_err(),
            "u64::MAX price makes purchase arithmetic overflow and permanently pins the slot"
        );
        for n in 0..256u32 {
            reg.create_offer(seller, ContentId::public(&n.to_le_bytes()), 100, 1)
                .expect("seller within 256 live data offers");
        }
        assert!(
            reg.create_offer(seller, ContentId::public(b"257th-offer"), 100, 1)
                .is_err(),
            "seller exceeding 256 live data offers must be refused"
        );
        reg.create_offer(other, ContentId::public(b"other-seller-offer"), 100, 1)
            .expect("independent seller remains able to list");
    }

    #[test]
    fn create_name_offer_refuses_stale_counter_overwrite_and_consume_grant_blocks_revoked_asset() {
        let mut reg = MarketplaceRegistry::default();
        let seller_a = crate::bns::BNS_PRIMARY_SELLERS[0];
        let seller_b = addr(8);
        let id0 = reg
            .create_name_offer(
                seller_a,
                crate::bns::CreateNameOffer {
                    name: "first.bud".into(),
                    price_atoms: 1_000,
                    duration: 365,
                    kind: crate::bns::OfferKind::Primary,
                    expires_at_epoch: 500,
                },
                1,
            )
            .unwrap();
        assert_eq!(id0, 0);
        // Simulate stale counter after snapshot restore: must refuse instead of overwriting seller_a.
        reg.next_name_offer_id = 0;
        let overwrite_err = reg
            .create_name_offer(
                seller_b,
                crate::bns::CreateNameOffer {
                    name: "hijack.bud".into(),
                    price_atoms: 1,
                    duration: 365,
                    kind: crate::bns::OfferKind::Primary,
                    expires_at_epoch: 500,
                },
                1,
            )
            .unwrap_err();
        assert!(overwrite_err.contains("already live"));
        assert_eq!(reg.get_name_offer(0).unwrap().seller, seller_a);

        // Revoking a DataAsset must block direct consume_ai_read_grant calls.
        let owner = addr(1);
        let grantee = addr(2);
        let asset = DataAsset::new(
            owner,
            ContentId::public(b"revokable-asset"),
            [3u8; 32],
            true,
        );
        reg.register_data_asset(asset.clone()).unwrap();
        let grant_id = reg
            .create_access_grant_by_owner(signed_grant(&asset, grantee, 5))
            .unwrap();
        reg.revoke_data_asset(&asset.asset_id, &owner).unwrap();
        let consume_err = reg
            .consume_ai_read_grant(&grant_id, &grantee, 10)
            .unwrap_err();
        assert!(consume_err.contains("DataAsset revoked"));

        // Per-owner active DataAsset cap prevents one account from exhausting MAX_DATA_ASSETS.
        let spammer = addr(4);
        for i in 0..MAX_DATA_ASSETS_PER_OWNER {
            let mut key = [0u8; 32];
            key[..8].copy_from_slice(&(i as u64).to_le_bytes());
            let a = DataAsset::new(spammer, ContentId::public(&key), key, true);
            reg.register_data_asset(a).unwrap();
        }
        let overflow_asset =
            DataAsset::new(spammer, ContentId::public(b"257th-asset"), [0xFF; 32], true);
        assert!(reg
            .register_data_asset(overflow_asset)
            .unwrap_err()
            .contains("maximum active data assets"));
        // Independent owner can still register.
        let honest = DataAsset::new(
            addr(5),
            ContentId::public(b"honest-asset"),
            [0xEE; 32],
            true,
        );
        reg.register_data_asset(honest).unwrap();
    }

    /// A dead row takes no slot and no table space: expired authorizations
    /// used to count against their seller for good, and with no way to spend
    /// them on chain a seller had 256 authorizations in a lifetime.
    #[test]
    fn a_dead_row_holds_neither_a_slot_nor_the_table() {
        let asset = DataAsset::new(addr(1), ContentId::public(b"dead rows"), [1u8; 32], true);
        let mut reg = MarketplaceRegistry::new();
        reg.register_data_asset(asset.clone()).unwrap();
        let sale = |price: u64, from: u64, until: u64| {
            let mut a = SaleAuthorization::new_unsigned(
                asset.asset_id,
                asset.owner,
                price,
                from,
                until,
                1,
                [2u8; 32],
            );
            a.seller_signature = Signature64::from([9u8; 64]);
            a
        };
        let slots = MAX_SALE_AUTHORIZATIONS_PER_SELLER as u64;
        for price in 1..=slots {
            reg.create_sale_authorization_by_seller(sale(price, 1, 20), 10)
                .unwrap();
        }
        let next = sale(slots + 1, 1, 90);
        assert!(reg
            .create_sale_authorization_by_seller(next.clone(), 20)
            .is_err());
        reg.create_sale_authorization_by_seller(next, 21).unwrap();

        // The full shared table drops what can no longer sell.
        let filler = sale(1, 1, 20);
        for n in 0..MAX_SALE_AUTHORIZATIONS {
            let mut id = [0xEE; 32];
            id[..8].copy_from_slice(&(n as u64).to_le_bytes());
            reg.sale_authorizations.insert(AssetId(id), filler.clone());
        }
        reg.forget_index();
        reg.create_sale_authorization_by_seller(sale(slots + 2, 1, 90), 21)
            .unwrap();
        assert_eq!(reg.sale_authorizations.len(), 2);

        let grant = |purpose: u8, from: u64, until: u64| {
            let mut g = AccessGrant::new_unsigned(
                asset.asset_id,
                asset.owner,
                addr(2),
                addr(2),
                1,
                from,
                until,
                1,
                [purpose; 32],
            );
            g.owner_signature = Signature64::from([9u8; 64]);
            g
        };
        let filler = grant(1, 10, 20);
        for n in 0..MAX_ACCESS_GRANTS {
            let mut id = [0xEE; 32];
            id[..8].copy_from_slice(&(n as u64).to_le_bytes());
            reg.access_grants.insert(AssetId(id), filler.clone());
        }
        reg.forget_index();
        assert!(reg.create_access_grant_by_owner(grant(2, 20, 90)).is_err());
        reg.create_access_grant_by_owner(grant(2, 21, 90)).unwrap();
        assert_eq!(reg.access_grants.len(), 1);
    }

    /// The ceilings count live rows, so a row the sender wrote as already
    /// dead would fill the shared table past all of them.
    #[test]
    fn a_row_that_arrives_dead_is_refused() {
        let asset = DataAsset::new(addr(1), ContentId::public(b"born dead"), [1u8; 32], true);
        let mut reg = MarketplaceRegistry::new();
        let mut revoked = asset.clone();
        revoked.status = DataAssetStatus::Revoked;
        assert!(reg.register_data_asset(revoked).is_err());
        reg.register_data_asset(asset.clone()).unwrap();

        let mut spent = signed_sale_authorization(&asset);
        spent.grants_issued = spent.max_grants;
        assert!(reg.create_sale_authorization_by_seller(spent, 15).is_err());
        let sale = signed_sale_authorization(&asset);
        assert!(reg
            .create_sale_authorization_by_seller(sale.clone(), 21)
            .is_err());
        reg.create_sale_authorization_by_seller(sale, 20).unwrap();

        let mut used = signed_grant(&asset, addr(2), 1);
        used.reads_used = 1;
        assert!(reg.create_access_grant_by_owner(used).is_err());
        let mut revoked = signed_grant(&asset, addr(2), 1);
        revoked.status = AccessGrantStatus::Revoked;
        assert!(reg.create_access_grant_by_owner(revoked).is_err());
        reg.create_access_grant_by_owner(signed_grant(&asset, addr(2), 1))
            .unwrap();
    }
}
