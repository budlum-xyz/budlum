//! Showing one file of a sealed volume to somebody who has to judge it.
//!
//! A report carries that file's row, its bytes and the proof of its birth.
//! It opens nothing else of the volume and does not say how much else there
//! is; and it cannot show a content the seal does not hold, because the
//! proof leads to the one hash the chain keeps for the volume.

use crate::content_id::ContentId;
use crate::sealed_volume::{
    decode_items, encode_items, verify_birth, BirthProof, Hash, Item, VolumeRefusal,
};
use serde::{Deserialize, Serialize};

/// The longest reason a report gives.
pub const LONGEST_REASON: usize = 1_024;

/// A report of one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    /// The volume it lies in: what a validator declines.
    pub object: Hash,
    /// The proof that it does.
    pub proof: BirthProof,
    /// The file's row and bytes.
    item: String,
    /// Why it is reported.
    pub reason: String,
}

impl Report {
    /// Reports `item`, which was born in the volume of `object`. The owner's
    /// blind goes along, for without it the row cannot be checked; it opens
    /// no other file.
    #[must_use]
    pub fn new(item: &Item, object: Hash, proof: BirthProof, reason: &str) -> Self {
        Self {
            object,
            proof,
            item: hex::encode(encode_items(std::slice::from_ref(item))),
            reason: reason.to_owned(),
        }
    }

    /// The file as the report shows it, for a report whose proof was checked.
    ///
    /// # Errors
    ///
    /// [`VolumeRefusal::Table`] for bytes that are not one file with its row.
    pub fn item(&self) -> Result<Item, VolumeRefusal> {
        let bytes = hex::decode(&self.item).map_err(|_| VolumeRefusal::Table)?;
        let mut items = decode_items(&bytes)?;
        let item = items.pop().ok_or(VolumeRefusal::Table)?;
        if items.is_empty() {
            Ok(item)
        } else {
            Err(VolumeRefusal::Table)
        }
    }

    /// The file, when the volume whose `meta_commitment` the chain keeps
    /// holds it.
    ///
    /// # Errors
    ///
    /// [`VolumeRefusal::Table`] for bytes the row does not name, and
    /// [`VolumeRefusal::Proof`] for a row the volume does not hold.
    pub fn check(&self, meta_commitment: &Hash) -> Result<Item, VolumeRefusal> {
        let item = self.item()?;
        if self.reason.len() > LONGEST_REASON
            || (item.parts == 1 && ContentId::public(&item.body).digest != item.digest)
        {
            return Err(VolumeRefusal::Table);
        }
        verify_birth(meta_commitment, &item.state(), &self.proof)?;
        Ok(item)
    }
}
