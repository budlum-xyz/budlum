//! Which rows of a marketplace table a read takes.
//!
//! The tables hold up to a hundred thousand rows each, and a read runs in the
//! chain actor: a reader names the rows it answers with, and only those are
//! copied out.

use std::collections::BTreeMap;

use super::{AccessGrant, AssetId, DataAsset, DataOffer, MarketplaceRegistry, SaleAuthorization};
use crate::core::address::Address;

/// The rows a read asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarketRows {
    /// `take` rows after the first `skip`, in key order.
    Slice { skip: usize, take: usize },
    /// Every row the address is a party to.
    Of(Address),
    /// The row under this key.
    One(AssetId),
}

/// Copy out of `table` the rows `rows` names; `party` says whether a row
/// concerns an address.
pub fn pick_rows<T: Clone>(
    table: &BTreeMap<AssetId, T>,
    rows: &MarketRows,
    party: impl Fn(&T, &Address) -> bool,
) -> Vec<T> {
    match rows {
        MarketRows::Slice { skip, take } => {
            table.values().skip(*skip).take(*take).cloned().collect()
        }
        MarketRows::Of(address) => table
            .values()
            .filter(|row| party(row, address))
            .cloned()
            .collect(),
        MarketRows::One(id) => table.get(id).cloned().into_iter().collect(),
    }
}

impl MarketplaceRegistry {
    /// Data assets; a party is the owner.
    #[must_use]
    pub fn data_asset_rows(&self, rows: &MarketRows) -> Vec<DataAsset> {
        pick_rows(&self.data_assets, rows, |a, who| a.owner == *who)
    }

    /// Access grants; the parties are the owner and the grantee.
    #[must_use]
    pub fn access_grant_rows(&self, rows: &MarketRows) -> Vec<AccessGrant> {
        pick_rows(&self.access_grants, rows, |g, who| {
            g.owner == *who || g.grantee == *who
        })
    }

    /// Sale authorizations; a party is the seller.
    #[must_use]
    pub fn sale_authorization_rows(&self, rows: &MarketRows) -> Vec<SaleAuthorization> {
        pick_rows(&self.sale_authorizations, rows, |a, who| a.seller == *who)
    }

    /// `take` open offers after the first `skip` open ones.
    #[must_use]
    pub fn open_offer_page(&self, skip: usize, take: usize) -> Vec<DataOffer> {
        self.offers
            .values()
            .filter(|offer| offer.active)
            .skip(skip)
            .take(take)
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table() -> BTreeMap<AssetId, (u8, u8)> {
        (0..6u8).map(|i| (AssetId([i; 32]), (i, i % 2))).collect()
    }

    #[test]
    fn a_read_copies_the_rows_it_names_and_no_others() {
        let party = |row: &(u8, u8), who: &Address| Address([row.1; 32]) == *who;
        let read = |rows| {
            pick_rows(&table(), &rows, party)
                .into_iter()
                .map(|row| row.0)
                .collect::<Vec<_>>()
        };
        assert_eq!(read(MarketRows::Slice { skip: 0, take: 2 }), vec![0, 1]);
        assert_eq!(read(MarketRows::Slice { skip: 4, take: 9 }), vec![4, 5]);
        assert!(read(MarketRows::Slice { skip: 6, take: 9 }).is_empty());
        assert!(read(MarketRows::Slice {
            skip: usize::MAX,
            take: 1
        })
        .is_empty());
        assert_eq!(read(MarketRows::Of(Address([1; 32]))), vec![1, 3, 5]);
        assert!(read(MarketRows::Of(Address([9; 32]))).is_empty());
        assert_eq!(read(MarketRows::One(AssetId([4; 32]))), vec![4]);
        assert!(read(MarketRows::One(AssetId([7; 32]))).is_empty());
    }

    #[test]
    fn a_page_counts_open_offers_alone() {
        let mut market = MarketplaceRegistry::new();
        for id in 0..6u64 {
            market.offers.insert(
                id,
                DataOffer {
                    id,
                    seller: Address([1; 32]),
                    cid: crate::bud::ContentId::from_public_digest([id as u8; 32], 0),
                    price: 1,
                    active: id % 2 == 1,
                    created_at_block: 1,
                },
            );
        }
        let ids = |skip, take| {
            market
                .open_offer_page(skip, take)
                .iter()
                .map(|o| o.id)
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(0, 2), vec![1, 3]);
        assert_eq!(ids(2, 2), vec![5]);
        assert!(ids(3, 2).is_empty());
    }
}
