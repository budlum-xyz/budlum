//! Showing one file of a sealed volume to somebody who has to judge it.
//!
//! A report carries that file's row, its bytes and the proof of its birth.
//! It opens nothing else of the volume and does not say how much else there
//! is; and it cannot show a content the seal does not hold, because the
//! proof leads to the one hash the chain keeps for the volume.

use crate::circle::{Circle, CircleError};
use crate::shelf::Kit;
use bud_core::circle_book::Id;
use bud_core::content_id::ContentId;
use bud_core::sealed_volume::{decode_items, encode_items, verify_birth, BirthProof, Hash, Item};
use serde::{Deserialize, Serialize};

/// A report of one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Reports `version`. The owner's blind goes along, for without it the
    /// row cannot be checked; it opens no other file.
    ///
    /// # Errors
    ///
    /// [`CircleError`].
    pub fn new(
        kit: &mut Kit<'_>,
        circle: &mut Circle,
        version: &Id,
        reason: &str,
    ) -> Result<Self, CircleError> {
        let (item, object, proof) = circle.born(kit, version)?;
        Ok(Self {
            object,
            proof,
            item: hex::encode(encode_items(&[item])),
            reason: reason.to_owned(),
        })
    }

    /// The file, when the volume whose `meta_commitment` the chain keeps
    /// holds it.
    ///
    /// # Errors
    ///
    /// [`CircleError::Content`] for bytes the row does not name, and
    /// [`CircleError::Volume`] for a row the volume does not hold.
    pub fn check(&self, meta_commitment: &Hash) -> Result<Item, CircleError> {
        let bytes = hex::decode(&self.item).map_err(|_| CircleError::Content)?;
        let mut items = decode_items(&bytes)?;
        let item = items.pop().ok_or(CircleError::Content)?;
        if !items.is_empty()
            || (item.parts == 1 && ContentId::public(&item.body).digest != item.digest)
        {
            return Err(CircleError::Content);
        }
        verify_birth(meta_commitment, &item.state(), &self.proof)?;
        Ok(item)
    }
}
