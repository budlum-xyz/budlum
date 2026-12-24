//! Polen, the B.U.D. data market: one module for listings, sales, data
//! rights and the read gate.
//!
//! * [`sale`]: the optimistic sale an online seller answers and the sale the
//!   Key Release Board releases for an offline one, with the sale lock.
//! * [`data_rights`], [`offers`], [`content_gate`]: data assets, access
//!   grants and sale authorizations, the registry the chain state holds,
//!   and the gate between a data asset and its bytes.

mod assets;
/// The read gate that keeps paid content behind the payment that bought it.
pub mod content_gate;
/// Data assets, access grants, sale authorizations and AI input references.
pub mod data_rights;
mod index;
/// The seller-offer economy and the registry the chain state holds.
pub mod offers;

mod rows;
/// The optimistic sale and the board-released sale.
pub mod sale;

pub use assets::{AssetId, GrantId, Signature64};
pub use content_gate::{ContentGateError, ProtectedContent};
pub use data_rights::{
    AccessGrant, AccessGrantStatus, AiDataInputRef, DataAsset, DataAssetStatus, EncryptionPolicy,
    SaleAuthorization, SaleAuthorizationId, POLLEN_AI_INPUT_REF_PREFIX,
};
pub use offers::{DataOffer, MarketplaceRegistry, PollenPurchaseReceipt};
pub use rows::{pick_rows, MarketRows};
