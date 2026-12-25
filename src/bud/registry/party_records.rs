//! Party records in the registry: the heads the parties of a session agreed
//! on, confirmed by each party's own transaction, and the NFTs bound to
//! them.
//!
//! A record says which validators talked and which heads they agreed on.
//! It does not say the bytes still exist: the chain does not audit party
//! custody. Every rule is checked before any state changes, so a refused
//! transaction changes nothing.
//!
//! Fee: [`super::params::FeeParams::min_fee`] for every started year of the
//! record's life, paid into the custody endowment account and counted in
//! the Network Security Pool total.

use super::*;
use crate::bud::party::chain::PartyHead;

/// The party record key tag.
const PARTY_RECORD_TAG: &[u8] = b"BDLM_BUD_PARTY_RECORD_V1";

/// What a `RegisterPartyRecord` names: the session, its sorted parties,
/// one head a party, and how long the record lives.
#[derive(Debug, Clone, Copy)]
pub struct PartyClaim<'a> {
    /// The session the parties held.
    pub session_id: &'a [u8; 32],
    /// The parties, sorted and distinct.
    pub parties: &'a [Address],
    /// One head a party, in the parties' order.
    pub heads: &'a [PartyHead],
    /// How many epochs the record lives.
    pub lifetime_epochs: u64,
}

/// A record of the heads a session's parties agreed on.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PartyRecord {
    /// The session.
    pub session_id: [u8; 32],
    /// The parties, sorted.
    pub parties: Vec<Address>,
    /// One head a party, in party order.
    pub heads: Vec<PartyHead>,
    /// Who registered it.
    pub registrar: Address,
    /// The parties that confirmed it, the registrar first among them.
    pub confirmed: BTreeSet<Address>,
    /// The epoch it was registered at.
    pub registered_at: u64,
    /// The last epoch an unconfirmed record waits; without end once a party
    /// left a record every party had confirmed.
    pub pending_until: u64,
    /// The epoch it ends at.
    pub expires_at: u64,
}

impl PartyRecord {
    /// Whether every party confirmed it.
    #[must_use]
    pub fn is_confirmed(&self) -> bool {
        self.parties.iter().all(|p| self.confirmed.contains(p))
    }

    /// Whether `who` is a party.
    #[must_use]
    pub fn is_party(&self, who: &Address) -> bool {
        self.parties.binary_search(who).is_ok()
    }

    /// The record's bytes the state root folds.
    fn digest_fields(&self) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&self.session_id);
        v.extend_from_slice(&(self.parties.len() as u64).to_le_bytes());
        for p in &self.parties {
            v.extend_from_slice(p);
        }
        v.extend_from_slice(&heads_bytes(&self.heads));
        v.extend_from_slice(&self.registrar);
        v.extend_from_slice(&(self.confirmed.len() as u64).to_le_bytes());
        for c in &self.confirmed {
            v.extend_from_slice(c);
        }
        v.extend_from_slice(&self.registered_at.to_le_bytes());
        v.extend_from_slice(&self.pending_until.to_le_bytes());
        v.extend_from_slice(&self.expires_at.to_le_bytes());
        v
    }
}

fn heads_bytes(heads: &[PartyHead]) -> Vec<u8> {
    let mut v = Vec::with_capacity(heads.len() * 48 + 8);
    v.extend_from_slice(&(heads.len() as u64).to_le_bytes());
    for h in heads {
        v.extend_from_slice(&h.head);
        v.extend_from_slice(&h.objects.to_le_bytes());
        v.extend_from_slice(&h.bytes.to_le_bytes());
    }
    v
}

/// The key of the record of `heads` of `parties` in `session_id`.
#[must_use]
pub fn party_record_key(
    session_id: &[u8; 32],
    parties: &[Address],
    heads: &[PartyHead],
) -> [u8; 32] {
    let joined: Vec<u8> = parties.iter().flat_map(|p| p.iter().copied()).collect();
    hash_fields_bytes(&[PARTY_RECORD_TAG, session_id, &joined, &heads_bytes(heads)])
}

const fn party_err(why: &'static str) -> RegistryError {
    RegistryError::Party(why)
}

impl BudRegistry {
    /// The record under `key`.
    #[must_use]
    pub fn party_record(&self, key: &[u8; 32]) -> Option<&PartyRecord> {
        self.party_records.get(key)
    }

    /// Every record `who` is a party to.
    #[must_use]
    pub fn party_records_of(&self, who: &Address) -> Vec<[u8; 32]> {
        self.party_records
            .iter()
            .filter(|(_, r)| r.is_party(who))
            .map(|(k, _)| *k)
            .collect()
    }

    /// The record an NFT is bound to, and who bound it.
    #[must_use]
    pub fn party_nft(&self, nft: &NftId) -> Option<([u8; 32], Address)> {
        self.party_nfts.get(nft).copied()
    }

    /// The NFTs bound to record `key`, with the party that bound each.
    #[must_use]
    pub fn party_nfts_of(&self, key: &[u8; 32]) -> Vec<(NftId, Address)> {
        self.party_nfts
            .iter()
            .filter(|(_, (k, _))| k == key)
            .map(|(nft, (_, holder))| (*nft, *holder))
            .collect()
    }

    /// The fee for `epochs` of a record's life: the minimum fee for every
    /// started year.
    ///
    /// # Errors
    ///
    /// [`RegistryError::BadLifetime`] for zero epochs and
    /// [`RegistryError::FeeOverflow`] when the fee does not fit.
    fn party_fee(&self, epochs: u64) -> Result<u64, RegistryError> {
        if epochs == 0 {
            return Err(RegistryError::BadLifetime);
        }
        let per_day = self.params.fee_schedule().epochs_per_day.max(1);
        let per_year = per_day.checked_mul(365).ok_or(RegistryError::FeeOverflow)?;
        let years = epochs.div_ceil(per_year);
        years
            .checked_mul(self.params.fees.min_fee)
            .ok_or(RegistryError::FeeOverflow)
    }

    /// Refuse one more record of `who` past the chain's limit. Those it
    /// confirmed count: a record somebody else wrote it into takes no room.
    fn check_party_room(&self, who: &Address) -> Result<(), RegistryError> {
        let limit =
            usize::try_from(self.params.party.max_records_per_account).unwrap_or(usize::MAX);
        let held = self
            .party_records
            .values()
            .filter(|r| r.confirmed.contains(who))
            .count();
        if held >= limit {
            return Err(party_err(
                "the party holds as many records as the chain allows",
            ));
        }
        Ok(())
    }

    /// `RegisterPartyRecord`: what it costs, checked in full before any
    /// state changes. `validators` holds the parties the validator directory
    /// holds.
    ///
    /// # Errors
    ///
    /// [`RegistryError::Party`] naming the rule that fails,
    /// [`RegistryError::BadLifetime`] and the fee's errors.
    pub fn check_party_record(
        &self,
        signer: &Address,
        claim: &PartyClaim<'_>,
        validators: &BTreeSet<Address>,
        epoch: u64,
    ) -> Result<u64, RegistryError> {
        let PartyClaim {
            session_id,
            parties,
            heads,
            lifetime_epochs,
        } = *claim;
        let max = usize::try_from(self.params.party.max_parties).unwrap_or(usize::MAX);
        crate::bud::party::session::check_parties(parties, max)
            .map_err(|_| party_err("the parties are not 2 to the maximum, sorted and distinct"))?;
        if parties.binary_search(signer).is_err() {
            return Err(party_err("the signer is not a party"));
        }
        if heads.len() != parties.len() {
            return Err(party_err("one head a party"));
        }
        if let Some(_missing) = parties.iter().find(|p| !validators.contains(*p)) {
            return Err(party_err("a party is not a validator"));
        }
        if lifetime_epochs == 0 {
            return Err(RegistryError::BadLifetime);
        }
        epoch
            .checked_add(lifetime_epochs)
            .ok_or(RegistryError::LifetimeOverflow)?;
        if self
            .party_records
            .contains_key(&party_record_key(session_id, parties, heads))
        {
            return Err(party_err("the record is already registered"));
        }
        self.check_party_room(signer)?;
        self.party_fee(lifetime_epochs)
    }

    /// `RegisterPartyRecord`: store the record, confirmed by its registrar.
    /// Returns its fee.
    ///
    /// # Errors
    ///
    /// As [`Self::check_party_record`].
    pub fn register_party_record(
        &mut self,
        signer: Address,
        claim: &PartyClaim<'_>,
        validators: &BTreeSet<Address>,
        epoch: u64,
    ) -> Result<u64, RegistryError> {
        let fee = self.check_party_record(&signer, claim, validators, epoch)?;
        let PartyClaim {
            session_id,
            parties,
            heads,
            lifetime_epochs,
        } = *claim;
        let key = party_record_key(session_id, parties, heads);
        let pending_until = epoch.saturating_add(self.params.party_pending_epochs());
        let expires_at = epoch
            .checked_add(lifetime_epochs)
            .ok_or(RegistryError::LifetimeOverflow)?;
        self.party_records.insert(
            key,
            PartyRecord {
                session_id: *session_id,
                parties: parties.to_vec(),
                heads: heads.to_vec(),
                registrar: signer,
                confirmed: BTreeSet::from([signer]),
                registered_at: epoch,
                pending_until,
                expires_at,
            },
        );
        self.forfeited_pool_total = self.forfeited_pool_total.saturating_add(fee);
        Ok(fee)
    }

    /// `ConfirmPartyRecord`: `signer` confirms the record.
    ///
    /// # Errors
    ///
    /// [`RegistryError::Party`] for an unknown record, a signer that is not
    /// a party, already confirmed or holds its most records, or a record past
    /// its wait.
    pub fn confirm_party_record(
        &mut self,
        signer: &Address,
        key: &[u8; 32],
        epoch: u64,
    ) -> Result<(), RegistryError> {
        let record = self
            .party_records
            .get(key)
            .ok_or_else(|| party_err("no such record"))?;
        if !record.is_party(signer) {
            return Err(party_err("the signer is not a party"));
        }
        if record.confirmed.contains(signer) {
            return Err(party_err("the signer already confirmed"));
        }
        if !record.is_confirmed() && epoch > record.pending_until {
            return Err(party_err("the record waited past its confirmation window"));
        }
        self.check_party_room(signer)?;
        if let Some(record) = self.party_records.get_mut(key) {
            record.confirmed.insert(*signer);
        }
        Ok(())
    }

    /// `BindPartyNft`: bind `nft`, owned by `signer` on chain
    /// (`nft_owner`), to the confirmed record `key`; one NFT a party.
    ///
    /// # Errors
    ///
    /// [`RegistryError::NotAuthorized`] unless `nft_owner == Some(signer)`,
    /// [`RegistryError::NftAlreadyBound`] for an NFT bound to anything, and
    /// [`RegistryError::Party`] for a record that is unknown, unconfirmed,
    /// not the signer's, or already holding the signer's NFT.
    pub fn bind_party_nft(
        &mut self,
        signer: Address,
        nft_owner: Option<Address>,
        nft: NftId,
        key: &[u8; 32],
    ) -> Result<(), RegistryError> {
        if nft_owner != Some(signer) {
            return Err(RegistryError::NotAuthorized);
        }
        let record = self
            .party_records
            .get(key)
            .ok_or_else(|| party_err("no such record"))?;
        if !record.is_party(&signer) {
            return Err(party_err("the signer is not a party"));
        }
        if !record.is_confirmed() {
            return Err(party_err("the record is not confirmed by every party"));
        }
        if self.nfts.contains_key(&nft) || self.party_nfts.contains_key(&nft) {
            return Err(RegistryError::NftAlreadyBound);
        }
        if self
            .party_nfts
            .values()
            .any(|(k, holder)| k == key && *holder == signer)
        {
            return Err(party_err("the party already bound an NFT to this record"));
        }
        self.party_nfts.insert(nft, (*key, signer));
        Ok(())
    }

    /// `UnbindPartyNft`: `signer` takes its NFT off the record it is bound
    /// to.
    ///
    /// # Errors
    ///
    /// [`RegistryError::UnknownNft`] for an NFT bound to no record and
    /// [`RegistryError::NotAuthorized`] for one another party bound.
    pub fn unbind_party_nft(&mut self, signer: &Address, nft: &NftId) -> Result<(), RegistryError> {
        let (_, holder) = self
            .party_nfts
            .get(nft)
            .copied()
            .ok_or(RegistryError::UnknownNft)?;
        if holder != *signer {
            return Err(RegistryError::NotAuthorized);
        }
        self.party_nfts.remove(nft);
        Ok(())
    }

    /// `RenewPartyRecord`: the fee to extend record `key` by `extra_epochs`,
    /// checked before anything changes.
    ///
    /// # Errors
    ///
    /// [`RegistryError::Party`] for an unknown record or a signer that is not
    /// a party, and the fee's and lifetime's errors.
    pub fn check_party_renewal(
        &self,
        signer: &Address,
        key: &[u8; 32],
        extra_epochs: u64,
    ) -> Result<u64, RegistryError> {
        let record = self
            .party_records
            .get(key)
            .ok_or_else(|| party_err("no such record"))?;
        if !record.is_party(signer) {
            return Err(party_err("the signer is not a party"));
        }
        record
            .expires_at
            .checked_add(extra_epochs)
            .ok_or(RegistryError::LifetimeOverflow)?;
        self.party_fee(extra_epochs)
    }

    /// `RenewPartyRecord`: extend the record; its fee.
    ///
    /// # Errors
    ///
    /// As [`Self::check_party_renewal`].
    pub fn renew_party_record(
        &mut self,
        signer: &Address,
        key: &[u8; 32],
        extra_epochs: u64,
    ) -> Result<u64, RegistryError> {
        let fee = self.check_party_renewal(signer, key, extra_epochs)?;
        if let Some(record) = self.party_records.get_mut(key) {
            record.expires_at = record.expires_at.saturating_add(extra_epochs);
        }
        self.forfeited_pool_total = self.forfeited_pool_total.saturating_add(fee);
        Ok(fee)
    }

    /// `LeavePartyRecord`: remove the signer's confirmation and its NFT
    /// binding; a record no party confirms any more is deleted. One that every
    /// party had confirmed stays for the others to its paid end.
    ///
    /// # Errors
    ///
    /// [`RegistryError::Party`] for an unknown record or a signer that is not
    /// a party.
    pub fn leave_party_record(
        &mut self,
        signer: &Address,
        key: &[u8; 32],
    ) -> Result<(), RegistryError> {
        let record = self
            .party_records
            .get_mut(key)
            .ok_or_else(|| party_err("no such record"))?;
        if !record.is_party(signer) {
            return Err(party_err("the signer is not a party"));
        }
        if record.is_confirmed() {
            record.pending_until = u64::MAX;
        }
        record.confirmed.remove(signer);
        let empty = record.confirmed.is_empty();
        self.party_nfts
            .retain(|_, (k, holder)| !(k == key && holder == signer));
        if empty {
            self.drop_party_record(key);
        }
        Ok(())
    }

    fn drop_party_record(&mut self, key: &[u8; 32]) {
        self.party_records.remove(key);
        self.party_nfts.retain(|_, (k, _)| k != key);
    }

    /// The epoch step: a record that waited past its window unconfirmed, or
    /// reached its end, drops with its bindings.
    pub(crate) fn expire_party_records(&mut self, epoch: u64) {
        let due: Vec<[u8; 32]> = self
            .party_records
            .iter()
            .filter(|(_, r)| {
                epoch >= r.expires_at || (!r.is_confirmed() && epoch > r.pending_until)
            })
            .map(|(k, _)| *k)
            .collect();
        for key in due {
            self.drop_party_record(&key);
        }
    }

    /// Fold the party tables into the state root.
    pub(crate) fn fold_party(&self, fold: &mut dyn FnMut(&[&[u8]])) {
        for (key, r) in &self.party_records {
            fold(&[b"party_record", key, &r.digest_fields()]);
        }
        for (nft, (key, holder)) in &self.party_nfts {
            fold(&[b"party_nft", nft, key, holder]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn heads() -> Vec<PartyHead> {
        vec![
            PartyHead {
                head: [1; 32],
                objects: 1,
                bytes: 10,
            },
            PartyHead {
                head: [2; 32],
                objects: 2,
                bytes: 20,
            },
        ]
    }

    fn registered() -> (BudRegistry, [u8; 32]) {
        let mut r = BudRegistry::default();
        let parties = vec![[0xA1; 32], [0xA2; 32]];
        let validators: BTreeSet<Address> = parties.iter().copied().collect();
        let claim = PartyClaim {
            session_id: &[7; 32],
            parties: &parties,
            heads: &heads(),
            lifetime_epochs: 10,
        };
        r.register_party_record([0xA1; 32], &claim, &validators, 0)
            .unwrap();
        (r, party_record_key(&[7; 32], &parties, &heads()))
    }

    #[test]
    fn the_party_fee_is_the_minimum_fee_for_every_started_year() {
        let r = BudRegistry::default();
        let year = r.params().fee_schedule().epochs_per_day * 365;
        let min = r.params().fees.min_fee;
        assert_eq!(r.party_fee(0), Err(RegistryError::BadLifetime));
        assert_eq!(r.party_fee(1), Ok(min));
        assert_eq!(r.party_fee(year), Ok(min));
        assert_eq!(r.party_fee(year + 1), Ok(min * 2));
    }

    #[test]
    fn party_records_enter_the_state_root_and_survive_a_snapshot() {
        let empty = BudRegistry::default().state_root();
        let (mut r, key) = registered();
        let one = r.state_root();
        assert_ne!(one, empty);
        r.confirm_party_record(&[0xA2; 32], &key, 0).unwrap();
        r.bind_party_nft([0xA2; 32], Some([0xA2; 32]), [9; 32], &key)
            .unwrap();
        assert_ne!(r.state_root(), one);
        let json = serde_json::to_string(&r).unwrap();
        let back: BudRegistry = serde_json::from_str(&json).unwrap();
        assert_eq!(back.state_root(), r.state_root());
        assert_eq!(back.party_nft(&[9; 32]), Some((key, [0xA2; 32])));
    }

    #[test]
    fn a_party_bound_nft_binds_to_no_object() {
        let (mut r, key) = registered();
        r.confirm_party_record(&[0xA2; 32], &key, 0).unwrap();
        r.bind_party_nft([0xA1; 32], Some([0xA1; 32]), [9; 32], &key)
            .unwrap();
        assert_eq!(
            r.can_bind_nft([9; 32], [0xA1; 32], Some([0xA1; 32]), &[3; 32]),
            Err(RegistryError::PartyBound)
        );
        assert_eq!(
            r.can_transfer_nft_reference(&[9; 32], &[0xA1; 32], &[0xA5; 32]),
            Err(RegistryError::PartyBound)
        );
    }

    #[test]
    fn a_refused_party_step_changes_nothing() {
        let (mut r, key) = registered();
        let root = r.state_root();
        assert!(r.confirm_party_record(&[0xA1; 32], &key, 0).is_err());
        assert!(r.confirm_party_record(&[0xA9; 32], &key, 0).is_err());
        assert!(r
            .bind_party_nft([0xA1; 32], Some([0xA1; 32]), [9; 32], &key)
            .is_err());
        assert!(r.renew_party_record(&[0xA9; 32], &key, 5).is_err());
        assert!(r.leave_party_record(&[0xA9; 32], &key).is_err());
        assert!(r.unbind_party_nft(&[0xA1; 32], &[9; 32]).is_err());
        assert_eq!(r.state_root(), root);
    }
}
