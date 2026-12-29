//! The outer code in the registry: a data object and the parity object that
//! keeps it ([`crate::bud::outer`]).
//!
//! The parity object has no life of its own. It ends with the data object,
//! is renewed with it and paid in the same fee, goes when it goes, and takes
//! no reference, no replacement and no dependents.

use super::*;
use crate::bud::outer::Layout;

/// The parity object of a data object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OuterEntry {
    /// The parity object.
    pub object: ObjectKey,
    /// Parity segments of each group.
    pub parity: u8,
}

const NOT_ALONE: RegistryError =
    RegistryError::BadRecord("a parity object follows its data object");

impl BudRegistry {
    /// The parity of the data object at `key`.
    #[must_use]
    pub fn outer(&self, key: &ObjectKey) -> Option<&OuterEntry> {
        self.shelf.outers.get(key)
    }

    /// The data object the parity object at `key` keeps.
    #[must_use]
    pub fn outer_of(&self, key: &ObjectKey) -> Option<&ObjectKey> {
        self.shelf.outer_of.get(key)
    }

    /// Refuse what a parity object does only with its data object.
    pub(super) fn refuse_parity(&self, key: &ObjectKey) -> Result<(), RegistryError> {
        if self.shelf.outer_of.contains_key(key) {
            return Err(NOT_ALONE);
        }
        Ok(())
    }

    /// Hold a `RegisterOuter` to the rules and price it: the parity
    /// object's placed bytes until the data object ends.
    ///
    /// # Errors
    ///
    /// [`RegistryError`] naming what is wrong.
    pub fn outer_fee(
        &self,
        signer: &Address,
        data: &ObjectKey,
        parity: u8,
        record: &ObjectRecord,
        epoch: u64,
    ) -> Result<u64, RegistryError> {
        if !self.params.custody_rule_2_at(epoch) {
            return Err(RegistryError::BadPlacement(
                "the outer code opens with custody rule 2",
            ));
        }
        let entry = self.objects.get(data).ok_or(RegistryError::UnknownObject)?;
        if entry.owner != *signer {
            return Err(RegistryError::NotAuthorized);
        }
        self.refuse_parity(data)?;
        if self.shelf.outers.contains_key(data) {
            return Err(RegistryError::BadRecord("the object has its parity"));
        }
        if self.retiring.contains(data) || self.replacements.contains_key(data) {
            return Err(RegistryError::Retire("the data object is leaving"));
        }
        let left = entry.expires_at.saturating_sub(epoch);
        if left == 0 {
            return Err(RegistryError::BadLifetime);
        }
        check_record(record, &self.params, epoch)?;
        let layout = Layout::new(entry.record.object_len, &entry.record.profile, parity)
            .and_then(|l| l.parity_len());
        if layout != Some(record.object_len)
            || record.content_id.len != record.object_len
            || record.content_id.kind != ContentIdKind::Public
            || record.codec != super::super::bof1::CODEC_RAW
            || record.reference != super::super::reference::ReferenceFields::default()
            || record.profile != entry.record.profile
            || record.class != entry.record.class
        {
            return Err(RegistryError::BadRecord(
                "the parity object does not fit its data object",
            ));
        }
        if self.objects.contains_key(&record.commitment)
            || self.replacements.contains_key(&record.commitment)
        {
            return Err(RegistryError::BadRecord("the parity object is registered"));
        }
        if self.is_taken_down_key(&record.commitment)
            || self.takedowns.contains(&record.content_id.digest)
        {
            return Err(RegistryError::TakenDown);
        }
        self.check_holders()?;
        storage_fee_for_epochs(
            self.billed(record).user_physical_bytes,
            left,
            &self.fees_now(),
        )
        .map_err(fee_error)
    }

    /// `RegisterOuter`: the parity of the signer's object `data`.
    ///
    /// # Errors
    ///
    /// As [`Self::outer_fee`]; nothing changes.
    pub fn register_outer(
        &mut self,
        signer: Address,
        data: &ObjectKey,
        parity: u8,
        record: ObjectRecord,
        epoch: u64,
    ) -> Result<Registered, RegistryError> {
        let fee = self.outer_fee(&signer, data, parity, &record, epoch)?;
        let expires_at = self
            .objects
            .get(data)
            .ok_or(RegistryError::UnknownObject)?
            .expires_at;
        let key = record.commitment;
        let fee_record = self.billed(&record);
        let endowment = ObjectEndowment::new(fee_record, self.split_fee(fee));
        let custody = self.new_custody(&record, epoch);
        self.tombstones.remove(&key);
        self.insert_object(
            key,
            ObjectEntry {
                record,
                owner: signer,
                references: BTreeSet::new(),
                expires_at,
                custody,
                endowment,
                custody_confirmed: false,
            },
        );
        self.shelf.outers.insert(
            *data,
            OuterEntry {
                object: key,
                parity,
            },
        );
        self.shelf.outer_of.insert(key, *data);
        Ok(Registered::New(key))
    }

    /// Forget the pair `key` is in. When it was the data object, the parity
    /// object to drop with it is returned.
    pub(super) fn part_outer(&mut self, key: &ObjectKey) -> Option<ObjectKey> {
        if let Some(data) = self.shelf.outer_of.remove(key) {
            self.shelf.outers.remove(&data);
        }
        let entry = self.shelf.outers.remove(key)?;
        self.shelf.outer_of.remove(&entry.object);
        Some(entry.object)
    }
}
