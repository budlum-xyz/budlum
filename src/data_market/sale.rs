//! Polen sales: the optimistic sale an online seller answers, and the sale
//! an offline seller leaves to the Key Release Board.
//!
//! **Online seller, no board.**
//!
//! 1. `ListForSale`: the seller lists a sealed object with its price, the
//!    digest of the sale key ([`sale_key_digest`](crate::data_market::sale::sale_key_digest)), an X-Wing receive key and
//!    a bond. Each sale in flight reserves its price from the bond.
//! 2. `BuySale`: the buyer pays into the sale escrow and encapsulates a
//!    per-sale shared secret to the receive key, drawing the encapsulation
//!    from a seed ([`crate::crypto::hpke::encapsulate_seeded`]).
//! 3. `AnswerSale`: the seller decapsulates the secret and writes the sale
//!    key masked with it ([`sale_mask`](crate::data_market::sale::sale_mask)). To anyone without the secret the
//!    value is noise.
//! 4. The buyer unmasks the key, checks it against the digest and opens the
//!    content. Once the dispute window passes, `CloseSale` pays the seller.
//! 5. `DisputeSale`: if the key is wrong the buyer reveals the seed. The
//!    chain encapsulates again, checks the encapsulated key it stored,
//!    unmasks the key and checks the digest itself. A wrong key refunds the
//!    buyer and pays them the price reserved from the seller's bond. A seed
//!    that does not reproduce the encapsulation, or a key that matches,
//!    refuses the dispute.
//!
//! A seller who never answers is not slashed (being offline never is):
//! after the answer deadline `CloseSale` refunds the buyer.
//!
//! **Offline seller, through the board.** The listing names a live
//! `BOARD | SALE | ONCE` grant whose capsule the seller escrowed with the
//! board. `BuySale` pays into escrow and entitles the buyer to that grant;
//! only the buyer may then send `ConsumeGrant`. Once a threshold of members
//! reports the release, `CloseSale` pays the seller; if the grant ends
//! without it, `CloseSale` refunds the buyer.
//!
//! **After a sale** the object carries a `sale_lock_until` epoch: its
//! seller cannot delete, burn or replace it before then, nor while it is
//! listed. The buyer may reseal the content under their own key and keep
//! it as their own object.
//!
//! WIRING: `BudRegistry` holds the [`SaleBook`](crate::data_market::sale::SaleBook) and checks objects, NFTs
//! and board grants before each step; the `ListForSale`, `BuySale`,
//! `AnswerSale`, `DisputeSale`, `CloseSale` and `Delist` transactions drive
//! it, and the executor moves the atoms each step returns through
//! [`escrow_account`](crate::bud::key_release::escrow_account).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::bud::registry::{Address, ObjectKey};
use crate::core::hash::hash_fields_bytes;
use crate::crypto::hpke::{encapsulate_seeded, HPKE_ENCAPPED_KEY_LEN, HPKE_PUBLIC_KEY_LEN};
use crate::tokenomics::pool_deposit::crowding_floor;

/// Domain tag of a sale key's digest.
const SALE_KEY_TAG: &[u8] = b"bud/sale-key/v1";

/// Domain tag of the mask a sale's shared secret makes.
const SALE_MASK_TAG: &[u8] = b"bud/sale-mask/v1";

/// Domain tag of a sale id.
const SALE_ID_TAG: &[u8] = b"bud/sale-id/v1";

/// Domain tag of a listing id.
const LISTING_ID_TAG: &[u8] = b"bud/sale-listing/v2";

/// Domain tag of the sale book's digest.
const BOOK_TAG: &[u8] = b"bud/sale-listing/v1";

/// Domain tag of the sale escrow account.
const SALE_ESCROW_TAG: &[u8] = b"bud/sale-escrow/v1";

/// Epochs a seller has to answer a sale: four hours at 150-second epochs.
pub(crate) const SALE_ANSWER_EPOCHS: u64 = 96;

/// Epochs a buyer has to dispute a posted key: one day.
pub(crate) const SALE_DISPUTE_EPOCHS: u64 = 576;

/// Epochs a sold object stays undeletable by its seller after the sale
/// opens: thirty days.
pub(crate) const SALE_LOCK_EPOCHS: u64 = 17_280;

/// Open listings the book holds.
pub(crate) const MAX_LISTINGS: usize = 65_536;

/// Sales in flight the book holds.
pub(crate) const MAX_SALES: usize = 262_144;

/// The digest a listing names its sale key by, bound to the object.
#[must_use]
pub fn sale_key_digest(object: &ObjectKey, sale_key: &[u8; 32]) -> [u8; 32] {
    hash_fields_bytes(&[SALE_KEY_TAG, object, sale_key])
}

/// The mask a sale's shared secret lays over the sale key.
#[must_use]
pub fn sale_mask(sale_id: &[u8; 32], shared_secret: &[u8; 32]) -> [u8; 32] {
    hash_fields_bytes(&[SALE_MASK_TAG, sale_id, shared_secret])
}

/// `key` under `mask`; the same call takes the mask off again.
#[must_use]
pub fn apply_mask(key: &[u8; 32], mask: &[u8; 32]) -> [u8; 32] {
    let mut out = *key;
    for (byte, m) in out.iter_mut().zip(mask.iter()) {
        *byte ^= m;
    }
    out
}

/// The id of `seller`'s listing on `terms`, the bond aside.
///
/// `BuySale` names a listing by its id alone. The id therefore stands for
/// everything the buyer agreed to: a seller who closes the listing and opens
/// it again at another price, or under a receive key that would make a dispute
/// fail, gets another id, and a purchase already signed is refused.
#[must_use]
pub fn listing_id(seller: &Address, terms: &ListingTerms) -> [u8; 32] {
    let (mode_tag, mode_bytes) = terms.mode.fields();
    let preview: &[u8] = terms.preview.as_ref().map_or(&[], |p| p.as_slice());
    hash_fields_bytes(&[
        LISTING_ID_TAG,
        seller,
        &terms.object,
        &terms.price_atoms.to_le_bytes(),
        &terms.key_digest,
        mode_tag,
        mode_bytes,
        preview,
    ])
}

/// The id of `buyer`'s sale under `listing` with this encapsulated key. An
/// online sale's encapsulation is unique and its `nonce` is zero, so the
/// buyer knows the id before the block; a board sale has none and the
/// book's count of opened sales tells two apart.
#[must_use]
pub fn sale_id(listing: &[u8; 32], buyer: &Address, encapsulated: &[u8], nonce: u64) -> [u8; 32] {
    hash_fields_bytes(&[
        SALE_ID_TAG,
        listing,
        buyer,
        encapsulated,
        &nonce.to_le_bytes(),
    ])
}

/// The account every price and bond in flight sits in. The book tracks
/// whose each atom is, so the account holds exactly their sum.
#[must_use]
pub fn escrow_account() -> Address {
    hash_fields_bytes(&[SALE_ESCROW_TAG])
}

/// How a listing's key reaches its buyer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SaleMode {
    /// The seller answers each sale; buyers encapsulate to this X-Wing key.
    Online {
        /// The seller's receive key.
        receive_key: Vec<u8>,
    },
    /// The board releases the capsule of this `BOARD | SALE | ONCE` grant.
    Board {
        /// The escrowed grant.
        grant_tag: [u8; 32],
    },
}

impl SaleMode {
    /// The mode's name and what it carries, as the hashes take them.
    fn fields(&self) -> (&'static [u8], &[u8]) {
        match self {
            Self::Online { receive_key } => (b"online", receive_key),
            Self::Board { grant_tag } => (b"board", grant_tag),
        }
    }
}

/// One listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listing {
    /// The seller.
    pub seller: Address,
    /// The sealed object sold.
    pub object: ObjectKey,
    /// The price, in atoms.
    pub price_atoms: u64,
    /// [`sale_key_digest`] of the sale key.
    pub key_digest: [u8; 32],
    /// How the key is released.
    pub mode: SaleMode,
    /// The bond still held, in atoms.
    pub bond_atoms: u64,
    /// The part of the bond reserved by sales in flight.
    pub reserved_atoms: u64,
    /// An open preview object, if the listing shows one.
    pub preview: Option<ObjectKey>,
}

/// Where a sale stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Stage {
    /// Paid; the seller has until `answer_by` to post the masked key.
    AwaitingKey {
        /// The last epoch an answer is taken.
        answer_by: u64,
    },
    /// The masked key is posted; the buyer may dispute until
    /// `dispute_until`.
    KeyPosted {
        /// The sale key under the sale's mask.
        masked_key: [u8; 32],
        /// The last epoch a dispute is taken.
        dispute_until: u64,
    },
    /// Paid; the buyer may consume the board grant.
    AwaitingBoard,
}

/// One sale in flight.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sale {
    /// The listing bought.
    pub listing: [u8; 32],
    /// The buyer.
    pub buyer: Address,
    /// The price paid into escrow.
    pub price_atoms: u64,
    /// The encapsulated key of the sale's shared secret (empty for a
    /// board sale).
    pub encapsulated: Vec<u8>,
    /// Where it stands.
    pub stage: Stage,
}

/// The atoms one step moves through
/// [`escrow_account`](crate::bud::key_release::escrow_account).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SaleFlow {
    /// Atoms the signer pays into escrow.
    pub deposit: u64,
    /// Atoms escrow pays out, and to whom.
    pub payouts: [(Address, u64); 2],
}

impl SaleFlow {
    fn deposit(atoms: u64) -> Self {
        Self {
            deposit: atoms,
            ..Self::default()
        }
    }

    fn pay(to: Address, atoms: u64) -> Self {
        Self {
            deposit: 0,
            payouts: [(to, atoms), ([0u8; 32], 0)],
        }
    }

    fn pay_two(first: (Address, u64), second: (Address, u64)) -> Self {
        Self {
            deposit: 0,
            payouts: [first, second],
        }
    }
}

/// Why a sale step was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SaleError {
    /// A price of zero, or a digest of zeros.
    #[error("a listing needs a price and a key digest")]
    EmptyTerms,
    /// The receive key is not an X-Wing key.
    #[error("the receive key is not an X-Wing key")]
    BadReceiveKey,
    /// The bond does not cover one sale.
    #[error("the bond does not cover the price")]
    BondTooSmall,
    /// No such listing.
    #[error("no such listing")]
    UnknownListing,
    /// The object already has an open listing.
    #[error("the object is already listed")]
    AlreadyListed,
    /// No such sale.
    #[error("no such sale")]
    UnknownSale,
    /// The signer is not the party this step needs.
    #[error("the signer is not the party this step needs")]
    NotParty,
    /// The buyer is the seller.
    #[error("a seller does not buy their own listing")]
    SelfPurchase,
    /// The encapsulated key does not fit the listing's mode.
    #[error("the encapsulated key does not fit the listing")]
    BadEncapsulation,
    /// The bond cannot cover another sale in flight.
    #[error("the bond is reserved by the sales in flight")]
    BondReserved,
    /// The sale is not at the stage this step needs.
    #[error("the sale is not at this stage")]
    WrongStage,
    /// The window for this step has closed.
    #[error("the window for this step has closed")]
    WindowClosed,
    /// The window for this step is still open.
    #[error("the window for this step is still open")]
    WindowOpen,
    /// The revealed seed does not reproduce the encapsulated key.
    #[error("the seed does not reproduce the encapsulation")]
    SeedMismatch,
    /// The posted key matches the digest: the dispute fails.
    #[error("the posted key matches its digest")]
    KeyWasRight,
    /// Sales are still in flight.
    #[error("sales are still in flight")]
    SalesInFlight,
    /// The book holds as many entries as it may.
    #[error("the sale book is full")]
    Full,
    /// The book is more than half full, and the bond or the price is below what
    /// a place in it asks for then
    /// ([`crowding_floor`](crate::tokenomics::pool_deposit)).
    #[error("the sale book is crowded: it takes larger bonds and prices only until it empties")]
    Crowded,
    /// An amount overflowed.
    #[error("an amount overflowed")]
    Overflow,
}

/// What a listing step is asked to record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListingTerms {
    /// The sealed object.
    pub object: ObjectKey,
    /// The price, in atoms.
    pub price_atoms: u64,
    /// [`sale_key_digest`] of the sale key.
    pub key_digest: [u8; 32],
    /// How the key is released.
    pub mode: SaleMode,
    /// The bond, in atoms.
    pub bond_atoms: u64,
    /// An open preview object.
    pub preview: Option<ObjectKey>,
}

/// How a board sale's grant stands, read from the registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoardRelease {
    /// Members that reported their release.
    pub reports: usize,
    /// Reports that make a release.
    pub threshold: usize,
    /// Whether the grant is still live.
    pub live: bool,
}

/// The listings, the sales in flight and the sale locks.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaleBook {
    #[serde(with = "crate::core::map_keys")]
    listings: BTreeMap<[u8; 32], Listing>,
    #[serde(with = "crate::core::map_keys")]
    sales: BTreeMap<[u8; 32], Sale>,
    #[serde(with = "crate::core::map_keys")]
    locks: BTreeMap<ObjectKey, u64>,
    /// Board sales opened, so two of one buyer have two ids.
    #[serde(default)]
    opened: u64,
}

impl SaleBook {
    /// Whether the book is as it began. The count of opened sales is part of
    /// it: the id of the next board sale is made of it, so a book whose rows
    /// are all gone still has a digest of its own.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.listings.is_empty()
            && self.sales.is_empty()
            && self.locks.is_empty()
            && self.opened == 0
    }

    /// One listing.
    #[must_use]
    pub fn listing(&self, id: &[u8; 32]) -> Option<&Listing> {
        self.listings.get(id)
    }

    /// One sale in flight.
    #[must_use]
    pub fn sale(&self, id: &[u8; 32]) -> Option<&Sale> {
        self.sales.get(id)
    }

    /// The sales in flight under `listing`.
    #[must_use]
    pub fn sales_of(&self, listing: &[u8; 32]) -> Vec<([u8; 32], &Sale)> {
        self.sales
            .iter()
            .filter(|(_, s)| s.listing == *listing)
            .map(|(id, s)| (*id, s))
            .collect()
    }

    /// The open listing of `object`, if any.
    #[must_use]
    pub fn listing_of(&self, object: &ObjectKey) -> Option<([u8; 32], &Listing)> {
        self.listings
            .iter()
            .find(|(_, l)| l.object == *object)
            .map(|(id, l)| (*id, l))
    }

    /// The epoch until which `object`'s seller may not delete it, if a sale
    /// locks it.
    #[must_use]
    pub fn sale_lock_until(&self, object: &ObjectKey) -> Option<u64> {
        self.locks.get(object).copied()
    }

    /// Whether `object` may not be deleted, burned or replaced at `epoch`:
    /// it is listed, or a sale's lock still holds.
    #[must_use]
    pub fn locks_object(&self, object: &ObjectKey, epoch: u64) -> bool {
        self.locks.get(object).is_some_and(|until| *until > epoch)
            || self.listing_of(object).is_some()
    }

    /// The buyer a board grant was sold to, while the sale is in flight.
    #[must_use]
    pub fn board_buyer(&self, grant_tag: &[u8; 32]) -> Option<Address> {
        self.sales.values().find_map(|sale| {
            let listing = self.listings.get(&sale.listing)?;
            match (&listing.mode, &sale.stage) {
                (SaleMode::Board { grant_tag: tag }, Stage::AwaitingBoard) if tag == grant_tag => {
                    Some(sale.buyer)
                }
                _ => None,
            }
        })
    }

    /// `ListForSale`: record a listing. The registry has checked that the
    /// seller holds the object's NFT, that the object is sealed and live,
    /// and, for a board listing, that the grant is a live `BOARD | SALE |
    /// ONCE` row of that NFT. Returns the listing id and the bond deposit.
    ///
    /// # Errors
    ///
    /// [`SaleError`] for empty terms, a receive key that is not X-Wing, a
    /// bond below the price of an online listing, an object already listed
    /// or a full book.
    pub fn list(
        &mut self,
        seller: Address,
        terms: ListingTerms,
    ) -> Result<([u8; 32], SaleFlow), SaleError> {
        if terms.price_atoms == 0 || terms.key_digest == [0u8; 32] {
            return Err(SaleError::EmptyTerms);
        }
        if let SaleMode::Online { receive_key } = &terms.mode {
            if receive_key.len() != HPKE_PUBLIC_KEY_LEN {
                return Err(SaleError::BadReceiveKey);
            }
            if terms.bond_atoms < terms.price_atoms {
                return Err(SaleError::BondTooSmall);
            }
        }
        if self.listing_of(&terms.object).is_some() {
            return Err(SaleError::AlreadyListed);
        }
        if self.listings.len() >= MAX_LISTINGS {
            return Err(SaleError::Full);
        }
        if terms.bond_atoms < crowding_floor(self.listings.len(), MAX_LISTINGS) {
            return Err(SaleError::Crowded);
        }
        let id = listing_id(&seller, &terms);
        let bond = terms.bond_atoms;
        self.listings.insert(
            id,
            Listing {
                seller,
                object: terms.object,
                price_atoms: terms.price_atoms,
                key_digest: terms.key_digest,
                mode: terms.mode,
                bond_atoms: bond,
                reserved_atoms: 0,
                preview: terms.preview,
            },
        );
        Ok((id, SaleFlow::deposit(bond)))
    }

    /// `Delist`: close a listing with no sale in flight and return its bond.
    ///
    /// # Errors
    ///
    /// [`SaleError::UnknownListing`], [`SaleError::NotParty`] for a signer
    /// that is not the seller, [`SaleError::SalesInFlight`].
    pub fn delist(&mut self, seller: &Address, id: &[u8; 32]) -> Result<SaleFlow, SaleError> {
        let listing = self.listings.get(id).ok_or(SaleError::UnknownListing)?;
        if listing.seller != *seller {
            return Err(SaleError::NotParty);
        }
        if self.sales.values().any(|s| s.listing == *id) {
            return Err(SaleError::SalesInFlight);
        }
        let bond = listing.bond_atoms;
        self.listings.remove(id);
        Ok(SaleFlow::pay(*seller, bond))
    }

    /// `BuySale`: pay the price into escrow and open a sale. An online sale
    /// carries the encapsulated key of its shared secret and reserves the
    /// price from the bond; a board sale carries none and entitles the
    /// buyer to the listing's grant. The object is locked against its
    /// seller until the answer and dispute windows and
    /// `SALE_LOCK_EPOCHS` have passed.
    ///
    /// # Errors
    ///
    /// [`SaleError`] for an unknown listing, a buyer who is the seller, an
    /// encapsulated key that does not fit the mode, a bond already reserved,
    /// a board grant already sold, or a full book.
    pub fn buy(
        &mut self,
        buyer: Address,
        id: &[u8; 32],
        encapsulated: Vec<u8>,
        epoch: u64,
    ) -> Result<([u8; 32], SaleFlow), SaleError> {
        let listing = self.listings.get(id).ok_or(SaleError::UnknownListing)?;
        if listing.seller == buyer {
            return Err(SaleError::SelfPurchase);
        }
        if self.sales.len() >= MAX_SALES {
            return Err(SaleError::Full);
        }
        let price = listing.price_atoms;
        if price < crowding_floor(self.sales.len(), MAX_SALES) {
            return Err(SaleError::Crowded);
        }
        let (stage, reserve) = match &listing.mode {
            SaleMode::Online { .. } => {
                if encapsulated.len() != HPKE_ENCAPPED_KEY_LEN {
                    return Err(SaleError::BadEncapsulation);
                }
                let reserved = listing
                    .reserved_atoms
                    .checked_add(price)
                    .ok_or(SaleError::Overflow)?;
                if reserved > listing.bond_atoms {
                    return Err(SaleError::BondReserved);
                }
                let answer_by = epoch
                    .checked_add(SALE_ANSWER_EPOCHS)
                    .ok_or(SaleError::Overflow)?;
                (Stage::AwaitingKey { answer_by }, price)
            }
            SaleMode::Board { grant_tag } => {
                if !encapsulated.is_empty() {
                    return Err(SaleError::BadEncapsulation);
                }
                if self.board_buyer(grant_tag).is_some() {
                    return Err(SaleError::BondReserved);
                }
                (Stage::AwaitingBoard, 0)
            }
        };
        let lock_until = epoch
            .checked_add(SALE_ANSWER_EPOCHS)
            .and_then(|e| e.checked_add(SALE_DISPUTE_EPOCHS))
            .and_then(|e| e.checked_add(SALE_LOCK_EPOCHS))
            .ok_or(SaleError::Overflow)?;
        let object = listing.object;
        let nonce = if encapsulated.is_empty() {
            self.opened
        } else {
            0
        };
        let sale = sale_id(id, &buyer, &encapsulated, nonce);
        if self.sales.contains_key(&sale) {
            return Err(SaleError::WrongStage);
        }
        if let Some(l) = self.listings.get_mut(id) {
            l.reserved_atoms = l.reserved_atoms.saturating_add(reserve);
        }
        self.opened = self.opened.saturating_add(1);
        self.sales.insert(
            sale,
            Sale {
                listing: *id,
                buyer,
                price_atoms: price,
                encapsulated,
                stage,
            },
        );
        let lock = self.locks.entry(object).or_insert(0);
        *lock = (*lock).max(lock_until);
        Ok((sale, SaleFlow::deposit(price)))
    }

    /// `AnswerSale`: the seller posts the sale key under the sale's mask.
    ///
    /// # Errors
    ///
    /// [`SaleError`] for an unknown sale, a signer that is not the seller,
    /// a sale not awaiting its key, or an answer after the deadline.
    pub fn answer(
        &mut self,
        seller: &Address,
        id: &[u8; 32],
        masked_key: [u8; 32],
        epoch: u64,
    ) -> Result<(), SaleError> {
        let sale = self.sales.get(id).ok_or(SaleError::UnknownSale)?;
        let listing = self
            .listings
            .get(&sale.listing)
            .ok_or(SaleError::UnknownListing)?;
        if listing.seller != *seller {
            return Err(SaleError::NotParty);
        }
        let Stage::AwaitingKey { answer_by } = sale.stage else {
            return Err(SaleError::WrongStage);
        };
        if epoch > answer_by {
            return Err(SaleError::WindowClosed);
        }
        let dispute_until = epoch
            .checked_add(SALE_DISPUTE_EPOCHS)
            .ok_or(SaleError::Overflow)?;
        if let Some(sale) = self.sales.get_mut(id) {
            sale.stage = Stage::KeyPosted {
                masked_key,
                dispute_until,
            };
        }
        Ok(())
    }

    /// `DisputeSale`: the buyer reveals the seed of the sale's
    /// encapsulation. The book encapsulates again to the listing's receive
    /// key, checks the encapsulated key, unmasks the posted key and checks
    /// it against the digest. A wrong key refunds the price and pays the
    /// buyer the price reserved from the bond.
    ///
    /// # Errors
    ///
    /// [`SaleError::SeedMismatch`] for a seed that does not reproduce the
    /// encapsulation, [`SaleError::KeyWasRight`] when the key matches, or
    /// another [`SaleError`] for a wrong party, stage or window.
    pub fn dispute(
        &mut self,
        buyer: &Address,
        id: &[u8; 32],
        seed: &[u8; 32],
        epoch: u64,
    ) -> Result<SaleFlow, SaleError> {
        let sale = self.sales.get(id).ok_or(SaleError::UnknownSale)?;
        if sale.buyer != *buyer {
            return Err(SaleError::NotParty);
        }
        let Stage::KeyPosted {
            masked_key,
            dispute_until,
        } = sale.stage
        else {
            return Err(SaleError::WrongStage);
        };
        if epoch > dispute_until {
            return Err(SaleError::WindowClosed);
        }
        let listing = self
            .listings
            .get(&sale.listing)
            .ok_or(SaleError::UnknownListing)?;
        let SaleMode::Online { receive_key } = &listing.mode else {
            return Err(SaleError::WrongStage);
        };
        let (encapsulated, secret) =
            encapsulate_seeded(receive_key, seed).map_err(|_| SaleError::SeedMismatch)?;
        if encapsulated != sale.encapsulated {
            return Err(SaleError::SeedMismatch);
        }
        let key = apply_mask(&masked_key, &sale_mask(id, &secret));
        if sale_key_digest(&listing.object, &key) == listing.key_digest {
            return Err(SaleError::KeyWasRight);
        }
        let (price, listing_key) = (sale.price_atoms, sale.listing);
        let award = price.checked_add(price).ok_or(SaleError::Overflow)?;
        if let Some(l) = self.listings.get_mut(&listing_key) {
            l.reserved_atoms = l.reserved_atoms.saturating_sub(price);
            l.bond_atoms = l.bond_atoms.saturating_sub(price);
        }
        self.sales.remove(id);
        Ok(SaleFlow::pay(*buyer, award))
    }

    /// `CloseSale`: settle a sale whose window has passed. Signed by
    /// anyone; the stage and the epoch decide.
    ///
    /// * A posted key past its dispute window pays the seller.
    /// * A key never posted by the deadline refunds the buyer, without a
    ///   slash.
    /// * A board sale pays the seller once `release` shows a threshold of
    ///   reports, and refunds the buyer once the grant ended without one.
    ///
    /// # Errors
    ///
    /// [`SaleError::UnknownSale`], or [`SaleError::WindowOpen`] while the
    /// sale's window is still open.
    pub fn close(
        &mut self,
        id: &[u8; 32],
        epoch: u64,
        release: Option<BoardRelease>,
    ) -> Result<SaleFlow, SaleError> {
        let sale = self.sales.get(id).ok_or(SaleError::UnknownSale)?;
        let listing = self
            .listings
            .get(&sale.listing)
            .ok_or(SaleError::UnknownListing)?;
        let (seller, buyer, price) = (listing.seller, sale.buyer, sale.price_atoms);
        let to_seller = match sale.stage {
            Stage::KeyPosted { dispute_until, .. } if epoch > dispute_until => true,
            Stage::AwaitingKey { answer_by } if epoch > answer_by => false,
            Stage::AwaitingBoard => match release {
                Some(r) if r.reports >= r.threshold => true,
                Some(r) if !r.live => false,
                _ => return Err(SaleError::WindowOpen),
            },
            _ => return Err(SaleError::WindowOpen),
        };
        let listing_key = sale.listing;
        let online = matches!(listing.mode, SaleMode::Online { .. });
        self.sales.remove(id);
        if online {
            if let Some(l) = self.listings.get_mut(&listing_key) {
                l.reserved_atoms = l.reserved_atoms.saturating_sub(price);
            }
        } else if let Some(l) = self.listings.get(&listing_key) {
            // A board capsule opens once: its listing ends with its sale and
            // the bond goes back to the seller with the price.
            let bond = l.bond_atoms;
            self.listings.remove(&listing_key);
            return Ok(if to_seller {
                SaleFlow::pay(seller, price.saturating_add(bond))
            } else {
                SaleFlow::pay_two((buyer, price), (seller, bond))
            });
        }
        Ok(SaleFlow::pay(if to_seller { seller } else { buyer }, price))
    }

    /// The sales whose window has passed at `epoch`, and every board sale:
    /// its grant decides, which the registry reads.
    pub(crate) fn maybe_due(&self, epoch: u64) -> Vec<[u8; 32]> {
        self.sales
            .iter()
            .filter(|(_, sale)| match sale.stage {
                Stage::AwaitingKey { answer_by } => epoch > answer_by,
                Stage::KeyPosted { dispute_until, .. } => epoch > dispute_until,
                Stage::AwaitingBoard => true,
            })
            .map(|(id, _)| *id)
            .collect()
    }

    /// Close the listings nobody can buy from any more, for `stands` is false,
    /// and return their bonds. One with a sale in flight waits for it.
    pub(crate) fn close_ended(&mut self, stands: impl Fn(&Listing) -> bool) -> Vec<SaleFlow> {
        let busy: std::collections::BTreeSet<[u8; 32]> =
            self.sales.values().map(|sale| sale.listing).collect();
        let ended: Vec<[u8; 32]> = self
            .listings
            .iter()
            .filter(|(id, listing)| !busy.contains(*id) && !stands(listing))
            .map(|(id, _)| *id)
            .collect();
        ended
            .into_iter()
            .filter_map(|id| self.listings.remove(&id))
            .map(|listing| SaleFlow::pay(listing.seller, listing.bond_atoms))
            .collect()
    }

    /// What the escrow account owes: every bond and every price in flight.
    #[cfg(test)]
    pub(crate) fn escrowed(&self) -> u128 {
        let bonds = self.listings.values().map(|l| u128::from(l.bond_atoms));
        let prices = self.sales.values().map(|s| u128::from(s.price_atoms));
        bonds.chain(prices).sum()
    }

    /// Drop the locks that ended before `epoch`.
    pub fn sweep_locks(&mut self, epoch: u64) {
        self.locks.retain(|_, until| *until > epoch);
    }

    /// The digest of the book: folded into the registry root when the book
    /// holds anything.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let mut acc = hash_fields_bytes(&[BOOK_TAG, b"book"]);
        let mut fold = |fields: &[&[u8]]| {
            let mut all: Vec<&[u8]> = vec![BOOK_TAG, &acc];
            all.extend_from_slice(fields);
            acc = hash_fields_bytes(&all);
        };
        for (id, l) in &self.listings {
            let (mode_tag, mode_bytes) = l.mode.fields();
            let preview = l.preview.map_or_else(Vec::new, |p| p.to_vec());
            fold(&[
                b"listing",
                id,
                &l.seller,
                &l.object,
                &l.price_atoms.to_le_bytes(),
                &l.key_digest,
                mode_tag,
                mode_bytes,
                &l.bond_atoms.to_le_bytes(),
                &l.reserved_atoms.to_le_bytes(),
                &preview,
            ]);
        }
        for (id, s) in &self.sales {
            let stage = match &s.stage {
                Stage::AwaitingKey { answer_by } => {
                    [[0u8].as_slice(), &answer_by.to_le_bytes()].concat()
                }
                Stage::KeyPosted {
                    masked_key,
                    dispute_until,
                } => [[1u8].as_slice(), masked_key, &dispute_until.to_le_bytes()].concat(),
                Stage::AwaitingBoard => vec![2u8],
            };
            fold(&[
                b"sale",
                id,
                &s.listing,
                &s.buyer,
                &s.price_atoms.to_le_bytes(),
                &s.encapsulated,
                &stage,
            ]);
        }
        for (object, until) in &self.locks {
            fold(&[b"lock", object, &until.to_le_bytes()]);
        }
        fold(&[b"opened", &self.opened.to_le_bytes()]);
        acc
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::hpke::HpkeKeyPair;

    const SELLER: Address = [0x51; 32];
    const BUYER: Address = [0x52; 32];
    const OBJECT: ObjectKey = [0x0b; 32];
    const SALE_KEY: [u8; 32] = [0x4b; 32];
    const PRICE: u64 = 1_000;

    fn online_book(seller_key: &HpkeKeyPair, bond: u64) -> (SaleBook, [u8; 32]) {
        let mut book = SaleBook::default();
        let (id, flow) = book
            .list(
                SELLER,
                ListingTerms {
                    object: OBJECT,
                    price_atoms: PRICE,
                    key_digest: sale_key_digest(&OBJECT, &SALE_KEY),
                    mode: SaleMode::Online {
                        receive_key: seller_key.public_key().to_vec(),
                    },
                    bond_atoms: bond,
                    preview: None,
                },
            )
            .unwrap();
        assert_eq!(flow, SaleFlow::deposit(bond));
        (book, id)
    }

    /// The buyer's side of `BuySale`: the encapsulation and its secret.
    fn encapsulate(seller_key: &HpkeKeyPair, seed: [u8; 32]) -> (Vec<u8>, [u8; 32]) {
        let (enc, secret) = encapsulate_seeded(seller_key.public_key(), &seed).unwrap();
        (enc, *secret)
    }

    /// The seller's side of `AnswerSale`.
    fn masked_answer(
        seller_key: &HpkeKeyPair,
        sale: &Sale,
        id: &[u8; 32],
        key: &[u8; 32],
    ) -> [u8; 32] {
        let secret = seller_key.decapsulate(&sale.encapsulated).unwrap();
        apply_mask(key, &sale_mask(id, &secret))
    }

    #[test]
    fn an_honest_online_sale_pays_the_seller_after_the_window() {
        let seller_key = HpkeKeyPair::from_seed(&[0x61; 32]).unwrap();
        let (mut book, listing) = online_book(&seller_key, PRICE);
        let (enc, secret) = encapsulate(&seller_key, [0x71; 32]);
        let (id, paid) = book.buy(BUYER, &listing, enc, 10).unwrap();
        assert_eq!(paid, SaleFlow::deposit(PRICE));
        assert!(book.locks_object(&OBJECT, 10));
        // One sale reserves the whole bond: a second buyer waits.
        let (enc2, _) = encapsulate(&seller_key, [0x72; 32]);
        assert_eq!(
            book.buy([0x53; 32], &listing, enc2, 10),
            Err(SaleError::BondReserved)
        );

        let sale = book.sale(&id).unwrap().clone();
        let masked = masked_answer(&seller_key, &sale, &id, &SALE_KEY);
        assert_eq!(
            book.answer(&BUYER, &id, masked, 11),
            Err(SaleError::NotParty)
        );
        book.answer(&SELLER, &id, masked, 11).unwrap();
        // The buyer unmasks the key and checks it against the digest.
        let key = apply_mask(&masked, &sale_mask(&id, &secret));
        assert_eq!(
            sale_key_digest(&OBJECT, &key),
            book.listing(&listing).unwrap().key_digest
        );
        // A dispute of the right key fails, and so does closing early.
        assert_eq!(
            book.dispute(&BUYER, &id, &[0x71; 32], 12),
            Err(SaleError::KeyWasRight)
        );
        assert_eq!(book.close(&id, 12, None), Err(SaleError::WindowOpen));
        let done = book.close(&id, 12 + SALE_DISPUTE_EPOCHS, None).unwrap();
        assert_eq!(done, SaleFlow::pay(SELLER, PRICE));
        assert_eq!(book.listing(&listing).unwrap().reserved_atoms, 0);
        // The sale lock outlives the sale; the listing still blocks deletion.
        assert_eq!(
            book.sale_lock_until(&OBJECT),
            Some(10 + SALE_ANSWER_EPOCHS + SALE_DISPUTE_EPOCHS + SALE_LOCK_EPOCHS)
        );
        assert_eq!(
            book.delist(&SELLER, &listing).unwrap(),
            SaleFlow::pay(SELLER, PRICE)
        );
        assert!(book.locks_object(&OBJECT, 20));
        book.sweep_locks(20 + SALE_ANSWER_EPOCHS + SALE_DISPUTE_EPOCHS + SALE_LOCK_EPOCHS);
        assert!(!book.locks_object(&OBJECT, 20));
    }

    #[test]
    fn dust_does_not_fill_the_book() {
        let seller_key = HpkeKeyPair::from_seed(&[0x61; 32]).unwrap();
        let floor = crowding_floor(1, 2);
        let (mut book, first) = online_book(&seller_key, PRICE);
        let row = book.listing(&first).unwrap().clone();
        for n in 1..MAX_LISTINGS as u64 / 2 {
            let mut id = [0xAA; 32];
            id[..8].copy_from_slice(&n.to_be_bytes());
            book.listings.insert(id, row.clone());
        }
        let terms = |bond_atoms| ListingTerms {
            object: [0x0c; 32],
            price_atoms: 1,
            key_digest: [1; 32],
            mode: SaleMode::Board { grant_tag: [2; 32] },
            bond_atoms,
            preview: None,
        };
        assert_eq!(book.list(SELLER, terms(floor - 1)), Err(SaleError::Crowded));
        book.list(SELLER, terms(floor)).unwrap();

        // The sales in flight are a table of their own.
        let sale = Sale {
            listing: first,
            buyer: BUYER,
            price_atoms: 1,
            encapsulated: Vec::new(),
            stage: Stage::AwaitingBoard,
        };
        for n in 0..MAX_SALES as u64 / 2 {
            let mut id = [0xAA; 32];
            id[..8].copy_from_slice(&n.to_be_bytes());
            book.sales.insert(id, sale.clone());
        }
        let (enc, _) = encapsulate(&seller_key, [0x71; 32]);
        assert_eq!(
            book.buy(BUYER, &first, enc, 10),
            Err(SaleError::Crowded),
            "a sale of {PRICE} atoms is dust to a crowded book"
        );
    }

    /// The seller reads a purchase before it is in a block, closes the listing
    /// and opens it again: dearer, or under another receive key, which would
    /// leave the buyer a seed that proves nothing.
    #[test]
    fn a_purchase_does_not_land_on_other_terms() {
        let seller_key = HpkeKeyPair::from_seed(&[0x61; 32]).unwrap();
        let other_key = HpkeKeyPair::from_seed(&[0x62; 32]).unwrap();
        let agreed = ListingTerms {
            object: OBJECT,
            price_atoms: PRICE,
            key_digest: sale_key_digest(&OBJECT, &SALE_KEY),
            mode: SaleMode::Online {
                receive_key: seller_key.public_key().to_vec(),
            },
            bond_atoms: 100 * PRICE,
            preview: Some([0x0d; 32]),
        };
        let dearer = ListingTerms {
            price_atoms: 100 * PRICE,
            ..agreed.clone()
        };
        let rekeyed = ListingTerms {
            mode: SaleMode::Online {
                receive_key: other_key.public_key().to_vec(),
            },
            ..agreed.clone()
        };
        let another_preview = ListingTerms {
            preview: None,
            ..agreed.clone()
        };
        let mut book = SaleBook::default();
        let (listing, _) = book.list(SELLER, agreed.clone()).unwrap();
        let (enc, _) = encapsulate(&seller_key, [0x71; 32]);
        for changed in [dearer, rekeyed, another_preview] {
            let open = book.listing_of(&OBJECT).unwrap().0;
            book.delist(&SELLER, &open).unwrap();
            book.list(SELLER, changed).unwrap();
            assert_eq!(
                book.buy(BUYER, &listing, enc.clone(), 10),
                Err(SaleError::UnknownListing)
            );
        }
        // On the terms the buyer agreed to, whatever the bond, it is the
        // same listing.
        let open = book.listing_of(&OBJECT).unwrap().0;
        book.delist(&SELLER, &open).unwrap();
        let lower_bond = ListingTerms {
            bond_atoms: PRICE,
            ..agreed
        };
        assert_eq!(book.list(SELLER, lower_bond).unwrap().0, listing);
        let (_, paid) = book.buy(BUYER, &listing, enc, 10).unwrap();
        assert_eq!(paid, SaleFlow::deposit(PRICE));
    }

    #[test]
    fn a_wrong_key_is_disputed_refunded_and_slashed() {
        let seller_key = HpkeKeyPair::from_seed(&[0x61; 32]).unwrap();
        let (mut book, listing) = online_book(&seller_key, 3 * PRICE);
        let (enc, _) = encapsulate(&seller_key, [0x71; 32]);
        let (id, _) = book.buy(BUYER, &listing, enc, 10).unwrap();
        let sale = book.sale(&id).unwrap().clone();
        let masked = masked_answer(&seller_key, &sale, &id, &[0xee; 32]);
        book.answer(&SELLER, &id, masked, 11).unwrap();
        // A seed that does not reproduce the encapsulation proves nothing.
        assert_eq!(
            book.dispute(&BUYER, &id, &[0x99; 32], 12),
            Err(SaleError::SeedMismatch)
        );
        assert_eq!(
            book.dispute(&SELLER, &id, &[0x71; 32], 12),
            Err(SaleError::NotParty)
        );
        let refund = book.dispute(&BUYER, &id, &[0x71; 32], 12).unwrap();
        assert_eq!(refund, SaleFlow::pay(BUYER, 2 * PRICE));
        assert!(book.sale(&id).is_none());
        let l = book.listing(&listing).unwrap();
        assert_eq!((l.bond_atoms, l.reserved_atoms), (2 * PRICE, 0));
    }

    #[test]
    fn a_silent_seller_refunds_the_buyer_without_a_slash() {
        let seller_key = HpkeKeyPair::from_seed(&[0x61; 32]).unwrap();
        let (mut book, listing) = online_book(&seller_key, PRICE);
        let (enc, _) = encapsulate(&seller_key, [0x71; 32]);
        let (id, _) = book.buy(BUYER, &listing, enc, 10).unwrap();
        assert_eq!(
            book.close(&id, 10 + SALE_ANSWER_EPOCHS, None),
            Err(SaleError::WindowOpen)
        );
        assert_eq!(
            book.answer(&SELLER, &id, [0; 32], 11 + SALE_ANSWER_EPOCHS),
            Err(SaleError::WindowClosed)
        );
        let refund = book.close(&id, 11 + SALE_ANSWER_EPOCHS, None).unwrap();
        assert_eq!(refund, SaleFlow::pay(BUYER, PRICE));
        assert_eq!(book.listing(&listing).unwrap().bond_atoms, PRICE);
    }

    #[test]
    fn a_board_sale_pays_on_release_or_refunds_when_the_grant_ends() {
        let tag = [0x7a; 32];
        let terms = ListingTerms {
            object: OBJECT,
            price_atoms: PRICE,
            key_digest: sale_key_digest(&OBJECT, &SALE_KEY),
            mode: SaleMode::Board { grant_tag: tag },
            bond_atoms: 0,
            preview: None,
        };
        let mut book = SaleBook::default();
        let (listing, _) = book.list(SELLER, terms.clone()).unwrap();
        assert_eq!(
            book.buy(BUYER, &listing, vec![1], 5),
            Err(SaleError::BadEncapsulation)
        );
        let (id, _) = book.buy(BUYER, &listing, Vec::new(), 5).unwrap();
        assert_eq!(book.board_buyer(&tag), Some(BUYER));
        assert_eq!(
            book.buy([0x53; 32], &listing, Vec::new(), 5),
            Err(SaleError::BondReserved)
        );
        let pending = BoardRelease {
            reports: 4,
            threshold: 5,
            live: true,
        };
        assert_eq!(
            book.close(&id, 6, Some(pending)),
            Err(SaleError::WindowOpen)
        );
        let released = BoardRelease {
            reports: 5,
            ..pending
        };
        assert_eq!(
            book.close(&id, 6, Some(released)).unwrap(),
            SaleFlow::pay(SELLER, PRICE)
        );
        assert!(book.listing(&listing).is_none());

        let mut book = SaleBook::default();
        let (listing, _) = book.list(SELLER, terms).unwrap();
        let (id, _) = book.buy(BUYER, &listing, Vec::new(), 5).unwrap();
        let ended = BoardRelease {
            reports: 2,
            threshold: 5,
            live: false,
        };
        assert_eq!(
            book.close(&id, 9, Some(ended)).unwrap(),
            SaleFlow::pay_two((BUYER, PRICE), (SELLER, 0))
        );
    }

    #[test]
    fn a_purchase_never_pays_a_price_its_buyer_did_not_see() {
        let seller_key = HpkeKeyPair::from_seed(&[0x61; 32]).unwrap();
        let (mut book, seen) = online_book(&seller_key, PRICE);
        let shown = book.listing(&seen).unwrap().clone();
        let terms = |price: u64, receive_key: Vec<u8>| ListingTerms {
            object: OBJECT,
            price_atoms: price,
            key_digest: shown.key_digest,
            mode: SaleMode::Online { receive_key },
            bond_atoms: price,
            preview: None,
        };
        let own = seller_key.public_key().to_vec();
        let other = HpkeKeyPair::from_seed(&[0x62; 32]).unwrap();
        for changed in [
            terms(100 * PRICE, own.clone()),
            terms(PRICE, other.public_key().to_vec()),
        ] {
            // The purchase is signed; the seller lists again before it runs.
            let (enc, _) = encapsulate(&seller_key, [0x71; 32]);
            book.delist(&SELLER, &seen).unwrap();
            let (now, _) = book.list(SELLER, changed).unwrap();
            assert_ne!(now, seen);
            assert_eq!(
                book.buy(BUYER, &seen, enc, 10),
                Err(SaleError::UnknownListing)
            );
            book.delist(&SELLER, &now).unwrap();
            assert_eq!(
                book.list(SELLER, terms(PRICE, own.clone())).unwrap().0,
                seen
            );
        }
    }

    #[test]
    fn listings_refuse_bad_terms() {
        let seller_key = HpkeKeyPair::from_seed(&[0x61; 32]).unwrap();
        let mut book = SaleBook::default();
        let terms = ListingTerms {
            object: OBJECT,
            price_atoms: PRICE,
            key_digest: sale_key_digest(&OBJECT, &SALE_KEY),
            mode: SaleMode::Online {
                receive_key: seller_key.public_key().to_vec(),
            },
            bond_atoms: PRICE - 1,
            preview: None,
        };
        assert_eq!(
            book.list(SELLER, terms.clone()),
            Err(SaleError::BondTooSmall)
        );
        let no_price = ListingTerms {
            price_atoms: 0,
            ..terms.clone()
        };
        assert_eq!(book.list(SELLER, no_price), Err(SaleError::EmptyTerms));
        let bad_key = ListingTerms {
            mode: SaleMode::Online {
                receive_key: vec![0; 32],
            },
            bond_atoms: PRICE,
            ..terms
        };
        assert_eq!(book.list(SELLER, bad_key), Err(SaleError::BadReceiveKey));
        let good = ListingTerms {
            bond_atoms: PRICE,
            ..terms
        };
        let (listing, _) = book.list(SELLER, good.clone()).unwrap();
        assert_eq!(book.list(SELLER, good), Err(SaleError::AlreadyListed));
        let (enc, _) = encapsulate(&seller_key, [0x71; 32]);
        assert_eq!(
            book.buy(SELLER, &listing, enc.clone(), 1),
            Err(SaleError::SelfPurchase)
        );
        assert_eq!(
            book.buy(BUYER, &listing, vec![0; 3], 1),
            Err(SaleError::BadEncapsulation)
        );
        let (_, _) = book.buy(BUYER, &listing, enc, 1).unwrap();
        assert_eq!(
            book.delist(&SELLER, &listing),
            Err(SaleError::SalesInFlight)
        );
        assert_ne!(book.digest(), SaleBook::default().digest());
    }
}
