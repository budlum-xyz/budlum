//! Polen, the B.U.D. data market: one module for listings, sales, data
//! rights and the read gate.
//!
//! * [`sale`]: the optimistic sale an online seller answers and the sale the
//!   Key Release Board releases for an offline one, with the sale lock.
//! * [`DataMarketRegistry`] (this file): a signed purchase that binds a
//!   B.U.D. [`ContentId`] and [`ContentRef`], verifies an ML-DSA-87 buyer
//!   authorization bound to `(chain_id, listing_id, content_id,
//!   price_atoms)`, settles payment and issues an unlinkable `bud::grants`
//!   row.
//! * [`data_rights`], [`offers`], [`content_gate`]: data assets, access
//!   grants and sale authorizations, the registry the chain state holds,
//!   and the gate between a data asset and its bytes.
//!
//! exposed for: Data Market `bud_dataMarket*` RPC handlers and block execution.

mod assets;
/// The read gate that keeps paid content behind the payment that bought it.
pub mod content_gate;
/// Data assets, access grants, sale authorizations and AI input references.
pub mod data_rights;
/// The seller-offer economy and the registry the chain state holds.
pub mod offers;
/// The optimistic sale and the board-released sale.
pub mod sale;

pub use assets::{AssetId, GrantId, Signature64};
pub use content_gate::{ContentGateError, ProtectedContent};
pub use data_rights::{
    AccessGrant, AccessGrantStatus, AiDataInputRef, DataAsset, DataAssetStatus, EncryptionPolicy,
    SaleAuthorization, SaleAuthorizationId, POLLEN_AI_INPUT_REF_PREFIX,
};
pub use offers::{DataOffer, MarketplaceRegistry, PollenPurchaseReceipt};

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::bud::content_id::{ContentId, ContentKey};
use crate::bud::content_ref::{ContentRef, ContentRefError};
use crate::bud::grants::{
    capsule_commitment, compute_grant_tag, Capsule, GrantBudError, GrantPolicy, GrantRow,
};
use crate::bud::registry::{BudRegistry, NftId, ObjectKey, RegistryError};
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::hash::hash_fields_bytes;
use crate::crypto::ctx::DATA_PURCHASE_V1;

/// Domain tag binding a Data Market purchase authorization.
pub const DOMAIN_DATA_MARKET_PURCHASE: &[u8] = b"BDLM_BUD_DATA_MARKET_PURCHASE_V1";

/// Canonical `bud_dataMarket*` JSON-RPC method names ( item 3).
pub const DATA_MARKET_RPC_METHODS: &[&str] = &[
    "bud_dataMarketGetListing",
    "bud_dataMarketGetDataAssets",
    "bud_dataMarketGetAccessGrants",
    "bud_dataMarketGetSaleAuthorizations",
    "bud_dataMarketGetPurchaseReceipts",
    "bud_dataMarketBuildAiInputRef",
    "bud_dataMarketPrepareSaleAuthorization",
    "bud_dataMarketPreparePurchase",
    "bud_dataMarketPurchase",
];

/// Errors refused by the B.U.D. Data Market.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataMarketError {
    ZeroSellerOrPrice,
    PriceOrDurationOutOfRange,
    SellerListingLimitReached,
    DuplicateActiveListing,
    SelfPurchase,
    ExpiryOverflow,
    CapacityExceeded,
    UnknownObject,
    ContentIdMismatch,
    NotObjectOwner,
    InvalidContentRef(ContentRefError),
    UnknownListing,
    InactiveListing,
    ChainIdMismatch { signed: u64, expected: u64 },
    InvalidBuyerSignature,
    PaymentFailed(String),
    ReplayedPurchase,
    Grant(GrantBudError),
    Registry(RegistryError),
}

/// Maximum active and historical listings retained in `DataMarketRegistry`.
pub const MAX_DATA_MARKET_LISTINGS: usize = 65_536;

/// Maximum active listings one seller may hold concurrently so a
/// single account cannot exhaust [`MAX_DATA_MARKET_LISTINGS`].
const MAX_DATA_MARKET_LISTINGS_PER_SELLER: usize = 256;

/// Longest grant window a Data Market listing may advertise,
/// matching the registry duration ceiling so a seller cannot pin an unbuyable
/// `ExpiryOverflow` listing.
const MAX_DATA_MARKET_GRANT_DURATION_EPOCHS: u64 = crate::registry::params::MAX_DURATION;

/// Maximum settled receipts and replay keys retained in `DataMarketRegistry`.
pub const MAX_DATA_MARKET_RECEIPTS: usize = 262_144;

/// On-chain listing of a B.U.D. data object in the Data Market.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataMarketListing {
    pub listing_id: [u8; 32],
    pub seller: Address,
    pub content_ref: ContentRef,
    pub nft_id: NftId,
    pub price_atoms: u64,
    pub grant_duration_epochs: u64,
    pub active: bool,
}

/// A buyer's purchase authorization, signed by the buyer's account policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurchaseAuthorization {
    pub chain_id: u64,
    pub listing_id: [u8; 32],
    pub content_id: ContentId,
    pub price_atoms: u64,
    pub buyer: Address,
    /// Encoded [`crate::crypto::auth_policy::PolicyKeys`] of a device of the
    /// buyer's policy.
    pub buyer_policy_keys: Vec<u8>,
    /// Encoded [`crate::crypto::auth_policy::PolicySignature`] over
    /// [`PurchaseAuthorization::signing_digest`] under
    /// `BDLM/DATA_PURCHASE/V1`.
    pub buyer_signature: Vec<u8>,
    pub buyer_hpke_pk: Vec<u8>,
}

impl PurchaseAuthorization {
    /// Domain-separated digest binding `chain_id`, `listing_id`, `content_id`, and `price_atoms`.
    ///
    /// exposed for: wallet/CLI `bud_dataMarketPreparePurchase` signing.
    #[must_use]
    pub fn signing_digest(&self) -> [u8; 32] {
        hash_fields_bytes(&[
            DOMAIN_DATA_MARKET_PURCHASE,
            &self.chain_id.to_le_bytes(),
            &self.listing_id,
            &self.content_id.digest,
            &self.content_id.len.to_le_bytes(),
            &[self.content_id.kind as u8],
            &self.price_atoms.to_le_bytes(),
            self.buyer.as_bytes(),
            &self.buyer_hpke_pk,
        ])
    }

    /// Verify the buyer's policy signature and the chain binding.
    ///
    /// exposed for: `DataMarketRegistry::settle_purchase_with_grant`.
    pub fn verify_buyer(
        &self,
        accounts: &AccountState,
        expected_chain_id: u64,
    ) -> Result<(), DataMarketError> {
        use crate::crypto::auth_policy::{verify_in, PolicyKeys, PolicySignature};
        if self.chain_id != expected_chain_id {
            return Err(DataMarketError::ChainIdMismatch {
                signed: self.chain_id,
                expected: expected_chain_id,
            });
        }
        let keys = PolicyKeys::decode(&self.buyer_policy_keys)
            .map_err(|_| DataMarketError::InvalidBuyerSignature)?;
        let signature = PolicySignature::decode(&self.buyer_signature)
            .map_err(|_| DataMarketError::InvalidBuyerSignature)?;
        accounts
            .auth_policies
            .check_keys(&self.buyer, &keys, expected_chain_id)
            .map_err(|_| DataMarketError::InvalidBuyerSignature)?;
        verify_in(
            &accounts.scheme_registry,
            &keys,
            DATA_PURCHASE_V1,
            &self.signing_digest(),
            &signature,
        )
        .map_err(|_| DataMarketError::InvalidBuyerSignature)
    }
}

/// Grant-issuance material supplied by the seller when settling a Data Market sale.
#[derive(Debug, Clone)]
pub struct SellerGrantBundle {
    pub grant_nonce: [u8; 32],
    /// `revoke_lock(grant_tag, secret)` for a secret only the seller keeps.
    pub revoke_lock: [u8; 32],
    pub content_key: ContentKey,
}

/// Receipt emitted after settling payment and issuing a `bud::grants` access grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataMarketPurchaseReceipt {
    pub listing_id: [u8; 32],
    pub content_id: ContentId,
    pub grant_tag: [u8; 32],
    pub price_paid_atoms: u64,
    pub expires_at_epoch: u64,
}

/// B.U.D. Data Market registry.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DataMarketRegistry {
    #[serde(with = "crate::core::map_keys")]
    listings: BTreeMap<[u8; 32], DataMarketListing>,
    receipts: Vec<DataMarketPurchaseReceipt>,
    #[serde(default)]
    consumed_purchases: BTreeSet<([u8; 32], Address)>,
}

impl DataMarketRegistry {
    /// Create an empty Data Market registry.
    ///
    /// exposed for: Data Market state initialization.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a B.U.D. object listing in the Data Market.
    ///
    /// exposed for: Data Market listing creation.
    pub fn create_listing(
        &mut self,
        bud: &BudRegistry,
        seller: Address,
        target: (ContentId, ObjectKey, NftId),
        price_atoms: u64,
        grant_duration_epochs: u64,
    ) -> Result<DataMarketListing, DataMarketError> {
        if seller == Address::zero() || price_atoms == 0 || grant_duration_epochs == 0 {
            return Err(DataMarketError::ZeroSellerOrPrice);
        }
        if price_atoms > crate::tokenomics::BUD_TOTAL_SUPPLY
            || grant_duration_epochs > MAX_DATA_MARKET_GRANT_DURATION_EPOCHS
        {
            return Err(DataMarketError::PriceOrDurationOutOfRange);
        }
        let (content_id, object_commitment, nft_id) = target;
        // Only a live object can be sold: a tombstoned or replaced key is
        // not what a buyer would receive.
        let (live_commitment, obj) = bud
            .resolve_live_object(&object_commitment)
            .ok_or(DataMarketError::UnknownObject)?;
        if live_commitment != object_commitment {
            return Err(DataMarketError::UnknownObject);
        }
        if obj.record.content_id != content_id {
            return Err(DataMarketError::ContentIdMismatch);
        }
        if obj.owner != *seller.as_bytes() || !obj.references.contains(&nft_id) {
            return Err(DataMarketError::NotObjectOwner);
        }
        let content_ref = ContentRef::new(content_id, object_commitment, Some(nft_id))
            .map_err(DataMarketError::InvalidContentRef)?;
        let listing_id = hash_fields_bytes(&[
            DOMAIN_DATA_MARKET_PURCHASE,
            b"listing",
            seller.as_bytes(),
            &content_id.digest,
            &object_commitment,
            &nft_id,
        ]);
        if self
            .listings
            .get(&listing_id)
            .is_some_and(|existing| existing.active)
        {
            return Err(DataMarketError::DuplicateActiveListing);
        }
        let seller_active = self
            .listings
            .values()
            .filter(|existing| existing.active && existing.seller == seller)
            .count();
        if seller_active >= MAX_DATA_MARKET_LISTINGS_PER_SELLER {
            return Err(DataMarketError::SellerListingLimitReached);
        }
        if !self.listings.contains_key(&listing_id)
            && self.listings.len() >= MAX_DATA_MARKET_LISTINGS
        {
            // Check whether sweeping inactive listings will free a slot before mutating.
            let active_total = self
                .listings
                .values()
                .filter(|existing| existing.active)
                .count();
            if active_total >= MAX_DATA_MARKET_LISTINGS {
                return Err(DataMarketError::CapacityExceeded);
            }
            self.listings.retain(|_, existing| existing.active);
        }
        let listing = DataMarketListing {
            listing_id,
            seller,
            content_ref,
            nft_id,
            price_atoms,
            grant_duration_epochs,
            active: true,
        };
        self.listings.insert(listing_id, listing.clone());
        Ok(listing)
    }

    /// Deactivate a live listing owned by `seller` so no future settlements fire.
    ///
    /// exposed for: seller listing delist path.
    pub fn deactivate_listing(
        &mut self,
        listing_id: &[u8; 32],
        seller: &Address,
    ) -> Result<(), DataMarketError> {
        let listing = self
            .listings
            .get_mut(listing_id)
            .ok_or(DataMarketError::UnknownListing)?;
        if listing.seller != *seller {
            return Err(DataMarketError::NotObjectOwner);
        }
        listing.active = false;
        Ok(())
    }

    /// Look up a listing by `listing_id`.
    ///
    /// exposed for: `bud_dataMarketGetListing`.
    #[must_use]
    pub fn listing(&self, id: &[u8; 32]) -> Option<&DataMarketListing> {
        self.listings.get(id)
    }

    /// Atomically verify V5 PQ authorization, transfer `price_atoms` from buyer to seller,
    /// and issue an unlinkable `bud::grants` [`GrantRow`] with the `SALE` policy.
    /// Returns the receipt, the row and the capsule bytes sealed to the buyer.
    ///
    /// exposed for: `bud_dataMarketPurchase` settlement.
    pub fn settle_purchase_with_grant(
        &mut self,
        accounts: &mut AccountState,
        bud: &mut BudRegistry,
        expected_chain_id: u64,
        auth: &PurchaseAuthorization,
        seller_grant: &SellerGrantBundle,
        current_epoch: u64,
    ) -> Result<(DataMarketPurchaseReceipt, GrantRow, Vec<u8>), DataMarketError> {
        let _ = DATA_MARKET_RPC_METHODS;
        auth.verify_buyer(accounts, expected_chain_id)?;
        let listing = self
            .listings
            .get(&auth.listing_id)
            .cloned()
            .ok_or(DataMarketError::UnknownListing)?;
        if !listing.active {
            return Err(DataMarketError::InactiveListing);
        }
        if auth.buyer == Address::zero() || auth.buyer == listing.seller {
            return Err(DataMarketError::SelfPurchase);
        }
        if self.receipts.len() >= MAX_DATA_MARKET_RECEIPTS {
            return Err(DataMarketError::CapacityExceeded);
        }
        let (live_commitment, live_obj) = bud
            .resolve_live_object(&listing.content_ref.object_commitment)
            .ok_or(DataMarketError::UnknownObject)?;
        if live_obj.owner != *listing.seller.as_bytes()
            || !live_obj.references.contains(&listing.nft_id)
        {
            return Err(DataMarketError::NotObjectOwner);
        }
        let purchase_key = (auth.listing_id, auth.buyer);
        if self.consumed_purchases.contains(&purchase_key) {
            return Err(DataMarketError::ReplayedPurchase);
        }
        // Guard against post-listing `ReplaceObject` bait-and-switch: the live
        // object's ContentId MUST still match both the listing AND the buyer's
        // signed `auth.content_id`.
        if auth.content_id != listing.content_ref.content_id
            || live_obj.record.content_id != auth.content_id
            || auth.price_atoms != listing.price_atoms
        {
            return Err(DataMarketError::ContentIdMismatch);
        }

        let grant_tag = compute_grant_tag(&listing.nft_id, &seller_grant.grant_nonce);
        let capsule = Capsule::direct(
            &auth.buyer_hpke_pk,
            &grant_tag,
            &live_commitment,
            &seller_grant.content_key,
        )
        .map_err(DataMarketError::Grant)?
        .to_bytes();
        let expires_at_epoch = current_epoch
            .checked_add(listing.grant_duration_epochs)
            .ok_or(DataMarketError::ExpiryOverflow)?;
        let row = GrantRow {
            grant_tag,
            revoke_lock: seller_grant.revoke_lock,
            capsule: capsule_commitment(&capsule)
                .ok_or(DataMarketError::Grant(GrantBudError::InvalidCapsule))?,
            expires_at_epoch,
            policy: GrantPolicy::SALE,
            reserved: 0,
        };

        // Validate every grant-issuance condition BEFORE debiting the buyer.
        bud.validate_view_grant(
            &listing.nft_id,
            &seller_grant.grant_nonce,
            listing.seller.as_bytes(),
            (&row, &capsule),
            current_epoch,
        )
        .map_err(DataMarketError::Registry)?;

        let price_attos = u128::from(listing.price_atoms)
            .checked_mul(u128::from(crate::core::account::ATTOS_PER_ATOM))
            .ok_or_else(|| DataMarketError::PaymentFailed("price_attos overflows u128".into()))?;
        accounts
            .transfer_attos_in_unit(
                &auth.buyer,
                &listing.seller,
                price_attos,
                crate::core::account::BudEnvUnit::BudZeroAtom,
            )
            .map_err(DataMarketError::PaymentFailed)?;
        if let Err(reg_err) = bud.issue_view_grant(
            &listing.nft_id,
            &seller_grant.grant_nonce,
            listing.seller.as_bytes(),
            (row, &capsule),
            current_epoch,
        ) {
            // Roll back buyer payment atomically so buyer never pays without a grant.
            let _ = accounts.transfer_attos_in_unit(
                &listing.seller,
                &auth.buyer,
                price_attos,
                crate::core::account::BudEnvUnit::BudZeroAtom,
            );
            return Err(DataMarketError::Registry(reg_err));
        }
        self.consumed_purchases.insert(purchase_key);

        let receipt = DataMarketPurchaseReceipt {
            listing_id: listing.listing_id,
            content_id: listing.content_ref.content_id,
            grant_tag: row.grant_tag,
            price_paid_atoms: listing.price_atoms,
            expires_at_epoch,
        };
        self.receipts.push(receipt.clone());
        Ok((receipt, row, capsule))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bud::grants::{check_capsule, revoke_lock};
    use crate::bud::limits::{BudLimits, Profile};
    use crate::bud::pipeline::prepare_public_upload;
    use crate::crypto::hpke::HpkeKeyPair;

    const P: Profile = Profile {
        id: 0,
        qr_version: 40,
        symbol_size: 128,
        fps: 10,
        k_max: 16,
    };

    #[test]
    fn data_market_sale_uses_grant() {
        let seller = Address([0x41; 32]);
        let (buyer_pq_seed, buyer) = crate::execution::coordinator::test_uel_signer(0x51);
        let mut accounts = AccountState::new();
        accounts.credit_account(&buyer, 500);

        let mut bud = BudRegistry::default();
        let dataset = b"curated medical sensor telemetry v3".repeat(8);
        let up = prepare_public_upload(
            &dataset,
            &P,
            &BudLimits::default(),
            crate::bud::pipeline::test_space(&P),
        )
        .expect("upload");
        let cid = up.record.content_id;
        let obj_key = up.record.commitment;
        bud.register_placed(seller.0, up.record, 1, 40)
            .expect("register");
        let nft_id = [0x99u8; 32];
        bud.bind_nft(nft_id, seller.0, Some(seller.0), &obj_key)
            .expect("bind nft");

        let mut market = DataMarketRegistry::new();
        assert_eq!(
            market.create_listing(&bud, Address([0x42; 32]), (cid, obj_key, nft_id), 25, 10),
            Err(DataMarketError::NotObjectOwner),
            "a different account cannot list the object"
        );
        assert_eq!(
            market.create_listing(&bud, seller, (cid, obj_key, [0x98; 32]), 25, 10),
            Err(DataMarketError::NotObjectOwner),
            "the seller cannot list an NFT not bound to this object"
        );
        assert!(market.listings.is_empty(), "rejections leave no listing");
        let listing = market
            .create_listing(&bud, seller, (cid, obj_key, nft_id), 25, 10)
            .expect("listing");

        let buyer_hpke = HpkeKeyPair::from_seed(&[0x52u8; 32]).expect("hpke");

        let mut auth = PurchaseAuthorization {
            chain_id: 45_261,
            listing_id: listing.listing_id,
            content_id: cid,
            price_atoms: 25,
            buyer,
            buyer_policy_keys: Vec::new(),
            buyer_signature: Vec::new(),
            buyer_hpke_pk: buyer_hpke.public_key().to_vec(),
        };
        (auth.buyer_policy_keys, auth.buyer_signature) =
            crate::execution::coordinator::test_policy_statement(
                &buyer_pq_seed,
                DATA_PURCHASE_V1,
                &auth.signing_digest(),
            );

        // A listing cannot remain purchasable after its NFT reference is
        // burned, even while the object survives under a different NFT.
        let mut stale_bud = bud.clone();
        stale_bud
            .bind_nft([0x98; 32], seller.0, Some(seller.0), &obj_key)
            .expect("keep object alive under another NFT");
        assert!(!stale_bud
            .burn_reference(&nft_id, &seller.0, 2)
            .expect("burn listed NFT only"));
        let mut stale_accounts = accounts.clone();
        let mut stale_market = market.clone();
        let before_stale_object = stale_bud.state_root();
        assert_eq!(
            stale_market.settle_purchase_with_grant(
                &mut stale_accounts,
                &mut stale_bud,
                45_261,
                &auth,
                &SellerGrantBundle {
                    grant_nonce: [0x71; 32],
                    revoke_lock: [0x72; 32],
                    content_key: ContentKey([0x77; 32]),
                },
                2,
            ),
            Err(DataMarketError::NotObjectOwner)
        );
        assert_eq!(stale_accounts.get_balance(&buyer), 500);
        assert_eq!(stale_bud.state_root(), before_stale_object);
        assert!(stale_market.receipts.is_empty());

        // An attacker must not sign a valid digest naming somebody else's
        // funded buyer address: signature and payer must refer to the same
        // account policy before any debit or grant.
        let victim = Address([0x43; 32]);
        accounts.credit_account(&victim, 500);
        let mut forged = auth.clone();
        forged.buyer = victim;
        (forged.buyer_policy_keys, forged.buyer_signature) =
            crate::execution::coordinator::test_policy_statement(
                &buyer_pq_seed,
                DATA_PURCHASE_V1,
                &forged.signing_digest(),
            );
        let before_accounts = accounts.calculate_state_root();
        let before_bud = bud.state_root();
        let before_receipts = market.receipts.len();
        let forged_result = market.settle_purchase_with_grant(
            &mut accounts,
            &mut bud,
            45_261,
            &forged,
            &SellerGrantBundle {
                grant_nonce: [0x71; 32],
                revoke_lock: [0x72; 32],
                content_key: ContentKey([0x77; 32]),
            },
            2,
        );
        assert!(matches!(
            forged_result,
            Err(DataMarketError::InvalidBuyerSignature)
        ));
        assert_eq!(accounts.calculate_state_root(), before_accounts);
        assert_eq!(bud.state_root(), before_bud);
        assert_eq!(market.receipts.len(), before_receipts);

        // Wrong chain_id must be refused with zero balance mutation (`G-4`).
        let mut wrong_chain = auth.clone();
        wrong_chain.chain_id = 1;
        assert!(market
            .settle_purchase_with_grant(
                &mut accounts,
                &mut bud,
                45_261,
                &wrong_chain,
                &SellerGrantBundle {
                    grant_nonce: [0x61; 32],
                    revoke_lock: [0x72; 32],
                    content_key: ContentKey([0x77; 32]),
                },
                2,
            )
            .is_err());
        assert_eq!(accounts.get_balance(&buyer), 500);

        let revoke_secret = [0x62u8; 32];
        let lock = revoke_lock(&compute_grant_tag(&nft_id, &[0x61; 32]), &revoke_secret);
        let ck = ContentKey([0x77u8; 32]);
        let (rcpt, row, capsule) = market
            .settle_purchase_with_grant(
                &mut accounts,
                &mut bud,
                45_261,
                &auth,
                &SellerGrantBundle {
                    grant_nonce: [0x61; 32],
                    revoke_lock: lock,
                    content_key: ck.clone(),
                },
                2,
            )
            .expect("settle purchase with bud::grants");

        assert_eq!(accounts.get_balance(&buyer), 475);
        assert_eq!(accounts.get_balance(&seller), 25);
        assert!(bud.active_grant(&rcpt.grant_tag, 3).is_some());

        assert_eq!(row.policy, GrantPolicy::SALE);
        let (opened_obj, opened_ck) = check_capsule(&row, &capsule)
            .and_then(|c| c.open_direct(&buyer_hpke, &row.grant_tag))
            .expect("buyer opens the capsule");
        assert_eq!(opened_obj, obj_key);
        assert_eq!(opened_ck, ck);
        assert!(bud.active_grant(&rcpt.grant_tag, 3).is_some());
        assert!(bud
            .active_grant(&rcpt.grant_tag, rcpt.expires_at_epoch)
            .is_none());

        let buyer_balance = accounts.get_balance(&buyer);
        let seller_balance = accounts.get_balance(&seller);
        let replay = market.settle_purchase_with_grant(
            &mut accounts,
            &mut bud,
            45_261,
            &auth,
            &SellerGrantBundle {
                grant_nonce: [0x61; 32],
                revoke_lock: lock,
                content_key: ck,
            },
            3,
        );
        assert_eq!(replay, Err(DataMarketError::ReplayedPurchase));
        assert_eq!(accounts.get_balance(&buyer), buyer_balance);
        assert_eq!(accounts.get_balance(&seller), seller_balance);

        // Regression: expiry overflow, self-purchase wash-trade, and deactivated listing fail closed.
        let (buyer2_seed, buyer2) = crate::execution::coordinator::test_uel_signer(0x58);
        accounts.credit_account(&buyer2, 500);
        let mut auth2 = PurchaseAuthorization {
            chain_id: 45_261,
            listing_id: listing.listing_id,
            content_id: listing.content_ref.content_id,
            price_atoms: listing.price_atoms,
            buyer: buyer2,
            buyer_policy_keys: Vec::new(),
            buyer_signature: Vec::new(),
            buyer_hpke_pk: buyer_hpke.public_key().to_vec(),
        };
        (auth2.buyer_policy_keys, auth2.buyer_signature) =
            crate::execution::coordinator::test_policy_statement(
                &buyer2_seed,
                DATA_PURCHASE_V1,
                &auth2.signing_digest(),
            );
        let lock2 = [0x69u8; 32];
        assert_eq!(
            market.settle_purchase_with_grant(
                &mut accounts,
                &mut bud,
                45_261,
                &auth2,
                &SellerGrantBundle {
                    grant_nonce: [0x68; 32],
                    revoke_lock: lock2,
                    content_key: ContentKey([0x77; 32]),
                },
                u64::MAX,
            ),
            Err(DataMarketError::ExpiryOverflow)
        );
        assert_eq!(accounts.get_balance(&buyer2), 500);

        // Non-owner cannot delist; seller can delist and block future sales.
        assert_eq!(
            market.deactivate_listing(&listing.listing_id, &buyer2),
            Err(DataMarketError::NotObjectOwner)
        );
        market
            .deactivate_listing(&listing.listing_id, &seller)
            .unwrap();
        assert_eq!(
            market.settle_purchase_with_grant(
                &mut accounts,
                &mut bud,
                45_261,
                &auth2,
                &SellerGrantBundle {
                    grant_nonce: [0x68; 32],
                    revoke_lock: lock2,
                    content_key: ContentKey([0x77; 32]),
                },
                3,
            ),
            Err(DataMarketError::InactiveListing)
        );
    }

    #[test]
    fn a_tombstoned_object_cannot_be_listed() {
        let seller = Address([0x41; 32]);
        let mut bud = BudRegistry::default();
        let dataset = b"tombstoned listing check".repeat(8);
        let up = prepare_public_upload(
            &dataset,
            &P,
            &BudLimits::default(),
            crate::bud::pipeline::test_space(&P),
        )
        .expect("upload");
        let cid = up.record.content_id;
        let obj_key = up.record.commitment;
        bud.register_placed(seller.0, up.record, 1, 40)
            .expect("register");
        let nft_id = [0x99u8; 32];
        bud.bind_nft(nft_id, seller.0, Some(seller.0), &obj_key)
            .expect("bind nft");
        assert!(bud
            .burn_reference(&nft_id, &seller.0, 2)
            .expect("burn last reference"));

        let mut market = DataMarketRegistry::new();
        assert_eq!(
            market.create_listing(&bud, seller, (cid, obj_key, nft_id), 25, 10),
            Err(DataMarketError::UnknownObject)
        );
    }

    #[test]
    fn create_listing_refuses_out_of_range_terms_a_live_duplicate_and_a_full_seller() {
        let seller = Address([0x31; 32]);
        let other = Address([0x32; 32]);
        let mut bud = BudRegistry::default();
        let upload = |payload: &[u8]| {
            prepare_public_upload(
                payload,
                &P,
                &BudLimits::default(),
                crate::bud::pipeline::test_space(&P),
            )
            .expect("upload")
        };
        let up = upload(&b"bounded data market payload".repeat(8));
        let cid = up.record.content_id;
        let obj_key = up.record.commitment;
        bud.register_placed(seller.0, up.record, 1, 40)
            .expect("register");
        let other_up = upload(&b"another seller payload".repeat(8));
        let other_cid = other_up.record.content_id;
        let other_key = other_up.record.commitment;
        bud.register_placed(other.0, other_up.record, 1, 40)
            .expect("register other");

        let nft0 = [0x80u8; 32];
        bud.bind_nft(nft0, seller.0, Some(seller.0), &obj_key)
            .expect("bind nft0");

        let mut market = DataMarketRegistry::new();
        assert_eq!(
            market.create_listing(&bud, seller, (cid, obj_key, nft0), u64::MAX, 10),
            Err(DataMarketError::PriceOrDurationOutOfRange)
        );
        assert_eq!(
            market.create_listing(
                &bud,
                seller,
                (cid, obj_key, nft0),
                100,
                MAX_DATA_MARKET_GRANT_DURATION_EPOCHS + 1,
            ),
            Err(DataMarketError::PriceOrDurationOutOfRange)
        );

        let first = market
            .create_listing(&bud, seller, (cid, obj_key, nft0), 100, 10)
            .expect("first listing");
        assert_eq!(
            market.create_listing(&bud, seller, (cid, obj_key, nft0), 200, 10),
            Err(DataMarketError::DuplicateActiveListing),
            "re-listing a live id must not rewrite its price"
        );
        assert_eq!(
            market.listing(&first.listing_id).map(|l| l.price_atoms),
            Some(100)
        );
        market
            .deactivate_listing(&first.listing_id, &seller)
            .expect("deactivate");
        market
            .create_listing(&bud, seller, (cid, obj_key, nft0), 200, 10)
            .expect("relist after deactivate");

        for idx in 1..MAX_DATA_MARKET_LISTINGS_PER_SELLER {
            let mut nft = [0x90u8; 32];
            nft[1..9].copy_from_slice(&(idx as u64).to_le_bytes());
            bud.bind_nft(nft, seller.0, Some(seller.0), &obj_key)
                .expect("bind seller nft");
            market
                .create_listing(&bud, seller, (cid, obj_key, nft), 10, 5)
                .expect("within the per-seller cap");
        }
        let extra = [0xEEu8; 32];
        bud.bind_nft(extra, seller.0, Some(seller.0), &obj_key)
            .expect("bind extra nft");
        assert_eq!(
            market.create_listing(&bud, seller, (cid, obj_key, extra), 10, 5),
            Err(DataMarketError::SellerListingLimitReached)
        );

        let other_nft = [0xF1u8; 32];
        bud.bind_nft(other_nft, other.0, Some(other.0), &other_key)
            .expect("bind other nft");
        market
            .create_listing(&bud, other, (other_cid, other_key, other_nft), 10, 5)
            .expect("another seller is not affected");
    }
}
