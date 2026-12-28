//! Who holds which market rows, and until when.
//!
//! The tables hold up to a hundred thousand rows each and every new row asks
//! how many its owner already holds. Going through the table for the answer
//! made a block of such transactions take minutes once the tables were large,
//! so the answers are kept here. All of it is derived from the tables: serde
//! skips it, and the first write after a load builds it again.

use super::offers::DataOffer;
use super::{AccessGrant, AssetId, DataAsset, MarketplaceRegistry, SaleAuthorization};
use crate::bns::{NameOffer, OfferKind};
use crate::core::address::Address;
use crate::core::chunk_map::ChunkMap;

/// Rows that live until a last height or epoch, unless something ends them
/// before.
#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct LiveRows<K: Ord + Clone + Default> {
    by_owner: ChunkMap<(Address, K), u64>,
    by_end: ChunkMap<(u64, K), Address>,
}

impl<K: Ord + Clone + Default> LiveRows<K> {
    /// `key` belongs to `owner` and `last` is the last height it lives at.
    fn insert(&mut self, owner: Address, key: K, last: u64) {
        self.by_owner.insert((owner, key.clone()), last);
        self.by_end.insert((last, key), owner);
    }

    fn remove(&mut self, owner: Address, key: K) {
        let row = (owner, key);
        if let Some(last) = self.by_owner.remove(&row) {
            self.by_end.remove(&(last, row.1));
        }
    }

    /// Forget the rows that ended before `now`. Each row ends once, so its
    /// own insertion has paid for this.
    fn forget_ended(&mut self, now: u64) {
        loop {
            let first = self.by_end.iter().next();
            let Some((row, owner)) = first.filter(|((last, _), _)| *last < now) else {
                return;
            };
            let (owner, key) = (*owner, row.1.clone());
            self.remove(owner, key);
        }
    }

    /// How many rows live at `now`.
    fn live(&self, now: u64) -> usize {
        let ended = self.by_end.keys().take_while(|(last, _)| *last < now);
        self.by_end.len().saturating_sub(ended.count())
    }

    /// How many rows of `owner` live at `now`.
    fn live_of(&self, owner: Address, now: u64) -> usize {
        let first = (owner, K::default());
        let own = self.by_owner.iter_from(&first);
        own.take_while(|((holder, _), _)| *holder == owner)
            .filter(|(_, last)| **last >= now)
            .count()
    }
}

/// What the writes of the market ask of its tables.
#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct MarketIndex {
    built: bool,
    grants: LiveRows<AssetId>,
    sales: LiveRows<AssetId>,
    name_offers: LiveRows<u64>,
    /// Active assets by owner.
    assets: ChunkMap<(Address, AssetId), ()>,
    /// Every asset by the digest of its content.
    contents: ChunkMap<([u8; 32], AssetId), Address>,
    /// Active offers by seller.
    offers: ChunkMap<(Address, u64), ()>,
    /// Active offers by the height they were made at, where it is known.
    offers_by_age: ChunkMap<(u64, u64), ()>,
    /// Closed offers that still stand in the table.
    closed_offers: ChunkMap<u64, ()>,
    /// Active resale listings by name.
    resales: ChunkMap<(String, u64), ()>,
}

/// The rows of `map` under `first.0`.
fn under<A: Ord + Clone + Default, B: Ord + Clone + Default, V: Clone>(
    map: &ChunkMap<(A, B), V>,
    first: A,
) -> Vec<(B, V)> {
    let first = (first, B::default());
    map.iter_from(&first)
        .take_while(|((a, _), _)| *a == first.0)
        .map(|((_, b), value)| (b.clone(), value.clone()))
        .collect()
}

/// The last height a grant can be read at, if it still can.
fn grant_ends(grant: &AccessGrant) -> Option<u64> {
    let live = super::offers::grant_can_read(grant, 0);
    live.then_some(grant.expires_at_block)
}

fn sale_ends(sale: &SaleAuthorization) -> Option<u64> {
    super::offers::authorization_can_sell(sale, 0).then_some(sale.expires_at_block)
}

impl MarketplaceRegistry {
    /// The index, built from the tables if a load left it empty.
    pub(super) fn index_mut(&mut self) -> &mut MarketIndex {
        if !self.index.built {
            self.index = self.fresh_index();
        }
        &mut self.index
    }

    /// The index as the tables say it is.
    pub(super) fn fresh_index(&self) -> MarketIndex {
        let mut index = MarketIndex {
            built: true,
            ..MarketIndex::default()
        };
        for (id, asset) in &self.data_assets {
            index.note_asset(*id, asset);
        }
        for (id, grant) in &self.access_grants {
            index.note_grant(*id, grant);
        }
        for (id, sale) in &self.sale_authorizations {
            index.note_sale(*id, sale);
        }
        for (id, offer) in &self.offers {
            index.note_offer(*id, offer);
        }
        for (id, offer) in &self.name_offers {
            index.note_name_offer(*id, offer);
        }
        index
    }

    /// A test wrote to a table by hand.
    #[cfg(test)]
    pub(crate) fn forget_index(&mut self) {
        self.index = MarketIndex::default();
    }

    /// Read the index; a registry just loaded builds one for the question.
    fn asked<R>(&self, read: impl FnOnce(&MarketIndex) -> R) -> R {
        if self.index.built {
            read(&self.index)
        } else {
            read(&self.fresh_index())
        }
    }

    /// How many grants can still authorize a read at height `now`.
    pub(super) fn live_grants(&self, now: u64) -> usize {
        self.asked(|index| index.grants.live(now))
    }

    pub(super) fn live_grants_of(&self, owner: Address, now: u64) -> usize {
        self.asked(|index| index.grants.live_of(owner, now))
    }

    /// How many authorizations can still sell at height `now`.
    pub(super) fn live_sales(&self, now: u64) -> usize {
        self.asked(|index| index.sales.live(now))
    }

    pub(super) fn live_sales_of(&self, seller: Address, now: u64) -> usize {
        self.asked(|index| index.sales.live_of(seller, now))
    }

    pub(super) fn live_name_offers(&self, epoch: u64) -> usize {
        self.asked(|index| index.name_offers.live(epoch))
    }

    pub(super) fn live_name_offers_of(&self, seller: Address, epoch: u64) -> usize {
        self.asked(|index| index.name_offers.live_of(seller, epoch))
    }

    pub(super) fn active_assets_of(&self, owner: Address) -> usize {
        self.asked(|index| under(&index.assets, owner).len())
    }

    /// Whether an account other than `owner` registered these bytes.
    pub(super) fn registered_by_another(&self, digest: [u8; 32], owner: Address) -> bool {
        let assets = self.asked(|index| under(&index.contents, digest));
        assets.iter().any(|(_, holder)| *holder != owner)
    }

    pub(super) fn active_offers_of(&self, seller: Address) -> usize {
        self.asked(|index| under(&index.offers, seller).len())
    }

    /// The active resale listings of `name`.
    pub(super) fn resales_of(&self, name: &str) -> Vec<u64> {
        let rows = self.asked(|index| under(&index.resales, name.to_string()));
        rows.into_iter().map(|(id, ())| id).collect()
    }

    /// Bring the index in step after a write to the row under `id`.
    pub(super) fn reindex_asset(&mut self, id: AssetId) {
        self.index_mut();
        if let Some(asset) = self.data_assets.get(&id) {
            self.index.note_asset(id, asset);
        }
    }

    pub(super) fn reindex_grant(&mut self, id: AssetId) {
        self.index_mut();
        if let Some(grant) = self.access_grants.get(&id) {
            self.index.note_grant(id, grant);
        }
    }

    pub(super) fn reindex_sale(&mut self, id: AssetId) {
        self.index_mut();
        if let Some(sale) = self.sale_authorizations.get(&id) {
            self.index.note_sale(id, sale);
        }
    }

    pub(super) fn reindex_name_offer(&mut self, id: u64) {
        self.index_mut();
        if let Some(offer) = self.name_offers.get(&id) {
            self.index.note_name_offer(id, offer);
        }
    }

    pub(super) fn reindex_offer(&mut self, id: u64) {
        self.index_mut();
        if let Some(offer) = self.offers.get(&id) {
            self.index.note_offer(id, offer);
        }
    }

    /// Take the offer `id` off the table.
    pub(crate) fn remove_offer(&mut self, id: u64) {
        self.index_mut();
        if let Some(offer) = self.offers.remove(&id) {
            self.index.forget_offer(id, &offer);
        }
    }

    /// At most `most` offers whose place in the table is over: the closed
    /// ones, then those made before the height `made_before`, oldest first.
    pub(crate) fn ended_offers(&mut self, made_before: u64, most: usize) -> Vec<u64> {
        let index = self.index_mut();
        let closed = index.closed_offers.keys().copied();
        let aged = index.offers_by_age.keys();
        let aged = aged.take_while(|(made, _)| *made < made_before);
        closed.chain(aged.map(|(_, id)| *id)).take(most).collect()
    }

    /// Forget what ended before the height `now`, the one the chain is at.
    /// Asked before a row is written, so a node that built the index from a
    /// snapshot counts what every other node counts.
    pub(crate) fn forget_ended_at(&mut self, now: u64) {
        let index = self.index_mut();
        index.grants.forget_ended(now);
        index.sales.forget_ended(now);
    }

    /// Forget the listings that ended before `epoch`.
    pub(super) fn forget_ended_name_offers(&mut self, epoch: u64) {
        self.index_mut().name_offers.forget_ended(epoch);
    }
}

impl MarketIndex {
    fn note_offer(&mut self, id: u64, offer: &DataOffer) {
        self.forget_offer(id, offer);
        if !offer.active {
            self.closed_offers.insert(id, ());
            return;
        }
        self.offers.insert((offer.seller, id), ());
        // An offer of unknown age is never taken for an old one.
        if offer.created_at_block != 0 {
            self.offers_by_age.insert((offer.created_at_block, id), ());
        }
    }

    fn forget_offer(&mut self, id: u64, offer: &DataOffer) {
        self.offers.remove(&(offer.seller, id));
        self.offers_by_age.remove(&(offer.created_at_block, id));
        self.closed_offers.remove(&id);
    }

    fn note_asset(&mut self, id: AssetId, asset: &DataAsset) {
        let row = (asset.owner, id);
        if asset.is_active() {
            self.assets.insert(row, ());
        } else {
            self.assets.remove(&row);
        }
        let digest = asset.manifest_id.digest;
        self.contents.insert((digest, id), asset.owner);
    }

    fn note_grant(&mut self, id: AssetId, grant: &AccessGrant) {
        match grant_ends(grant) {
            Some(last) => self.grants.insert(grant.owner, id, last),
            None => self.grants.remove(grant.owner, id),
        }
    }

    fn note_sale(&mut self, id: AssetId, sale: &SaleAuthorization) {
        match sale_ends(sale) {
            Some(last) => self.sales.insert(sale.seller, id, last),
            None => self.sales.remove(sale.seller, id),
        }
    }

    fn note_name_offer(&mut self, id: u64, offer: &NameOffer) {
        // A listing is closed at the epoch it names, not after it.
        match offer.expires_at_epoch.checked_sub(1) {
            Some(last) if offer.active => self.name_offers.insert(offer.seller, id, last),
            _ => self.name_offers.remove(offer.seller, id),
        }
        let resale = (offer.name.clone(), id);
        if offer.active && offer.kind == OfferKind::Resale {
            self.resales.insert(resale, ());
        } else {
            self.resales.remove(&resale);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::offers::{authorization_can_sell, grant_can_read};
    use super::super::{AccessGrantStatus, Signature64};
    use super::*;
    use crate::bns::CreateNameOffer;
    use crate::bud::ContentId;

    fn who(n: u64) -> Address {
        Address([u8::try_from(n % 4).unwrap() + 1; 32])
    }

    /// Every answer of the index is the one a walk over the tables gives,
    /// and a node that loaded the tables gives the same one.
    fn check(market: &MarketplaceRegistry, now: u64, step: u64) {
        let bytes = bincode::serialize(market).unwrap();
        let mut loaded: MarketplaceRegistry = bincode::deserialize(&bytes).unwrap();
        loaded.forget_ended_at(now);
        loaded.forget_ended_name_offers(now);
        for m in [market, &loaded] {
            let grants = m.access_grants.values().filter(|g| grant_can_read(g, now));
            assert_eq!(m.live_grants(now), grants.clone().count(), "step {step}");
            let sales = m.sale_authorizations.values();
            let sales = sales.filter(|a| authorization_can_sell(a, now));
            assert_eq!(m.live_sales(now), sales.clone().count(), "step {step}");
            let names = m.name_offers.values();
            let names = names.filter(|o| o.active && now < o.expires_at_epoch);
            assert_eq!(m.live_name_offers(now), names.clone().count());
            for a in (0..4).map(who) {
                let own = grants.clone().filter(|g| g.owner == a).count();
                assert_eq!(m.live_grants_of(a, now), own, "step {step}");
                let own = sales.clone().filter(|s| s.seller == a).count();
                assert_eq!(m.live_sales_of(a, now), own, "step {step}");
                let own = names.clone().filter(|o| o.seller == a).count();
                assert_eq!(m.live_name_offers_of(a, now), own, "step {step}");
                let assets = m.data_assets.values();
                let own = assets.filter(|x| x.owner == a && x.is_active()).count();
                assert_eq!(m.active_assets_of(a), own, "step {step}");
                let offers = m.offers.values();
                let own = offers.filter(|o| o.seller == a && o.active).count();
                assert_eq!(m.active_offers_of(a), own, "step {step}");
            }
            let mut ended = m.clone().ended_offers(now.saturating_sub(9), usize::MAX);
            ended.sort_unstable();
            let over = m.offers.values();
            let over = over.filter(|o| !o.active || o.created_at_block + 9 < now);
            let over: Vec<u64> = over.map(|o| o.id).collect();
            assert_eq!(ended, over, "step {step}");
        }
    }

    #[test]
    fn the_index_answers_as_a_walk_over_the_tables_does() {
        let mut market = MarketplaceRegistry::default();
        let mut seed = 7u64;
        let mut draw = |below: u64| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            (seed >> 33) % below
        };
        let mut ids: [Vec<AssetId>; 3] = Default::default();
        let (mut resales, mut longest) = (0, 0);
        for step in 0..600u64 {
            let now = step / 4 + 1;
            market.forget_ended_at(now);
            let owner = who(draw(4));
            let pick = |ids: &Vec<AssetId>, n: u64| ids.get(usize::try_from(n).unwrap()).copied();
            let (asset, grant) = (pick(&ids[0], draw(40)), pick(&ids[1], draw(60)));
            let digest = [u8::try_from(draw(250)).unwrap(); 32];
            match draw(10) {
                0 | 1 => {
                    let content = ContentId::from_public_digest(digest, 0);
                    let other = market.data_assets.values();
                    let other = other
                        .filter(|a| a.manifest_id.digest == digest)
                        .any(|a| a.owner != owner);
                    assert_eq!(market.registered_by_another(digest, owner), other);
                    let new = DataAsset::new(owner, content, digest, true);
                    ids[0].extend(market.register_data_asset(new));
                }
                2 if draw(4) == 0 => {
                    asset.map(|id| market.revoke_data_asset(&id, &owner));
                }
                2..=4 => {
                    let Some(asset) = asset else { continue };
                    let owner = market.data_assets[&asset].owner;
                    let end = now + draw(40);
                    let mut grant = AccessGrant::new_unsigned(
                        asset,
                        owner,
                        who(draw(4)),
                        owner,
                        0,
                        now,
                        end,
                        2,
                        [9; 32],
                    );
                    grant.owner_signature = Signature64::from([9; 64]);
                    ids[1].extend(market.create_access_grant_by_owner(grant));
                }
                5 => {
                    let Some(asset) = asset else { continue };
                    let owner = market.data_assets[&asset].owner;
                    let end = now + 1 + draw(40);
                    let mut sale =
                        SaleAuthorization::new_unsigned(asset, owner, 5, now, end, 2, [9; 32]);
                    sale.seller_signature = Signature64::from([9; 64]);
                    ids[2].extend(market.create_sale_authorization_by_seller(sale, now));
                }
                6 => {
                    let Some(id) = grant else { continue };
                    let reader = market.access_grants[&id].grantee;
                    if draw(2) == 0 {
                        let _ = market.consume_ai_read_grant(&id, &reader, now);
                    } else {
                        let _ = market.revoke_access_grant(&id, &owner);
                    }
                }
                7 => {
                    let content = ContentId::from_public_digest(digest, 0);
                    let _ = market.create_offer(owner, content, 5, now);
                    let id = draw(market.next_offer_id + 1);
                    let _ = market.close_offer(id, &owner);
                    market.remove_offer(draw(market.next_offer_id + 1));
                    longest = longest.max(market.ended_offers(now, 100).len());
                }
                8 => {
                    let offer = CreateNameOffer {
                        name: format!("name{}.bud", draw(5)),
                        price_atoms: 5,
                        duration: 0,
                        kind: OfferKind::Resale,
                        expires_at_epoch: now + 1 + draw(40),
                    };
                    market.create_name_offer(owner, offer, now).unwrap();
                    let _ = market.cancel_name_offer(draw(60), &owner);
                }
                _ => {
                    let name = format!("name{}.bud", draw(5));
                    let held = |m: &MarketplaceRegistry| {
                        let rows = m.name_offers.values();
                        rows.filter(|o| o.active && o.name == name).count()
                    };
                    resales += held(&market);
                    market.invalidate_resale_offers_for_name(&name);
                    assert_eq!(held(&market), 0);
                }
            }
            market.forget_ended_name_offers(now);
            check(&market, now, step);
        }
        let read_out = market.access_grants.values();
        let revoked = read_out.filter(|g| g.status == AccessGrantStatus::Revoked);
        let sizes = ids.map(|rows| rows.len());
        assert!(sizes.iter().all(|rows| *rows > 10), "{sizes:?}");
        assert!(resales > 5 && revoked.count() > 2, "{resales}");
        assert!(longest > 5, "{longest}");
    }
}
