//! `ReencodeSealed`: the owner writes a sealed object again.
//!
//! Nobody but the owner can tell whether two sealed objects hold the same
//! content, so no committee looks and nobody else may propose one. The new
//! object names nothing outside its seal: what its video leans on, its codec
//! and its cover are inside. The old object stays through the probation of
//! the reencode rules, and within it `RollbackReencode` undoes the step.
//!
//! An object an NFT stands on is not touched: its holder moves the NFT to
//! the new object first (`MoveNft`), so nobody's content changes under them.

use super::hash_fields_bytes;
use super::{Address, BudRegistry, ObjectKey, RegistryError, TombstoneKind};
use crate::bud::content_id::ContentIdKind;

/// Old objects an epoch lets go of, so a block stays bounded.
const LET_GO_PER_EPOCH: usize = 64;

/// A sealed object its owner wrote again, and still kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SealedReencode {
    /// The object that stands now.
    pub new: ObjectKey,
    /// The epoch the old one goes in.
    pub due: u64,
}

const fn bad(why: &'static str) -> RegistryError {
    RegistryError::Reencode(why)
}

impl BudRegistry {
    /// What stands for the sealed object `old` while it is kept.
    #[must_use]
    pub fn sealed_reencoding(&self, old: &ObjectKey) -> Option<&SealedReencode> {
        self.reencode.sealed.get(old)
    }

    /// Whether an NFT is bound to `key`.
    fn has_nft(&self, key: &ObjectKey) -> bool {
        self.objects
            .get(key)
            .is_some_and(|o| !o.references.is_empty())
    }

    /// `ReencodeSealed`: `new`, a sealed object of the signer, stands for
    /// `old` from now on.
    ///
    /// # Errors
    ///
    /// [`RegistryError::NotAuthorized`] for anyone but the owner of both,
    /// and [`RegistryError::Reencode`] naming the rule.
    pub fn reencode_sealed(
        &mut self,
        signer: &Address,
        old: &ObjectKey,
        new: &ObjectKey,
    ) -> Result<(), RegistryError> {
        if !self.params.qrv_rule_1_at(self.epoch) {
            return Err(RegistryError::CodecNotOpen(bud_codec::QRV));
        }
        let (Some(a), Some(b)) = (self.objects.get(old), self.objects.get(new)) else {
            return Err(RegistryError::UnknownObject);
        };
        if a.owner != *signer || b.owner != *signer {
            return Err(RegistryError::NotAuthorized);
        }
        let sealed = |kind| kind == ContentIdKind::Sealed;
        if old == new || !sealed(a.record.content_id.kind) || !sealed(b.record.content_id.kind) {
            return Err(bad("two sealed objects are named"));
        }
        let reference = &b.record.reference;
        if b.record.codec != 0
            || reference.map.is_some()
            || reference.base.is_some()
            || reference.name.is_some()
        {
            return Err(bad("a sealed record tells its codec or its sources"));
        }
        if b.expires_at < a.expires_at {
            return Err(bad("the new object ends before the old one"));
        }
        if !a.custody_confirmed || !b.custody_stands() {
            return Err(bad("both objects are placed and whole"));
        }
        for key in [old, new] {
            if self.reencode.sealed.contains_key(key)
                || self.reencode.sealed.values().any(|r| r.new == *key)
                || self.reencodes(key)
                || self.is_retiring(key)
                || self.replacements.contains_key(key)
                || self.has_dependents(key)
                || self.volume(key).is_some()
                || self.is_map(key)
                || self.part_of.contains_key(key)
            {
                return Err(bad("the object is moving or is no single content"));
            }
            self.refuse_parity(key)?;
            self.refuse_if_sale_locked(key, self.epoch)?;
        }
        if self.has_nft(old) {
            return Err(bad("an NFT stands on the old object: move it first"));
        }
        let due = self
            .epoch
            .saturating_add(self.params.reencode.probation_epochs);
        self.reencode
            .sealed
            .insert(*old, SealedReencode { new: *new, due });
        Ok(())
    }

    /// `RollbackReencode`: the old object stands again and the new one goes.
    ///
    /// # Errors
    ///
    /// [`RegistryError::NotAuthorized`] for anyone but the owner, and
    /// [`RegistryError::Reencode`] once the old object is gone
    /// or an NFT stands on the new one.
    pub fn rollback_reencode(
        &mut self,
        signer: &Address,
        old: &ObjectKey,
    ) -> Result<(), RegistryError> {
        let entry = self
            .reencode
            .sealed
            .get(old)
            .copied()
            .ok_or(bad("the object was not written again, or is gone"))?;
        let owns = |key: &ObjectKey| self.objects.get(key).is_none_or(|o| o.owner == *signer);
        if !self.objects.contains_key(old) || !owns(old) || !owns(&entry.new) {
            return Err(RegistryError::NotAuthorized);
        }
        self.refuse_if_sale_locked(&entry.new, self.epoch)?;
        if self.objects.contains_key(&entry.new) {
            if self.has_nft(&entry.new) {
                return Err(bad("an NFT stands on the new object: move it first"));
            }
            if self.has_dependents(&entry.new) {
                return Err(RegistryError::HasDependents);
            }
            self.reencode.sealed.remove(old);
            self.delete(&entry.new, self.epoch, TombstoneKind::OwnerDeleted);
        } else {
            self.reencode.sealed.remove(old);
        }
        Ok(())
    }

    /// The epoch step: old objects whose time ran out go, and what they did
    /// not spend returns to the owner. One whose successor is lost stays.
    pub(super) fn step_sealed_reencodings(&mut self, epoch: u64) {
        let mut gone = 0;
        let pairs: Vec<(ObjectKey, SealedReencode)> =
            self.reencode.sealed.iter().map(|(k, r)| (*k, *r)).collect();
        for (old, rec) in pairs {
            let stands = self
                .objects
                .get(&rec.new)
                .is_some_and(|o| o.custody_confirmed);
            if !self.objects.contains_key(&old) {
                self.reencode.sealed.remove(&old);
            } else if rec.due <= epoch && gone < LET_GO_PER_EPOCH {
                self.reencode.sealed.remove(&old);
                if stands {
                    gone += 1;
                    self.delete(&old, epoch, TombstoneKind::OwnerDeleted);
                }
            }
        }
    }
}

impl super::reencode::ReencodeBook {
    pub(super) fn sealed_digest(&self, mut acc: [u8; 32]) -> [u8; 32] {
        for (old, rec) in &self.sealed {
            acc = hash_fields_bytes(&[
                &acc,
                b"sealed".as_slice(),
                old,
                &rec.new,
                &rec.due.to_le_bytes(),
            ]);
        }
        acc
    }
}
