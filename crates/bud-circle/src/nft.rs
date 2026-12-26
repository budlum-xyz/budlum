//! Handing a sealed NFT on.
//!
//! The one who has it tells the chain one hash: the state after. The one who
//! gets it is handed the file, the proof of its birth and every owner since,
//! walks the whole way on its own device and only then puts the file into a
//! volume of its own. The network sees neither the NFT, nor its volume, nor
//! who gave it to whom.

use crate::circle::CircleError;
use bud_core::content_id::ContentId;
use bud_core::sealed_volume::{
    decode_items, encode_items, owner_state, verify_history, BirthProof, Hash, Item,
};
use serde::{Deserialize, Serialize};

/// An owner of a sealed NFT and the blind of its state.
pub type Owned = (Hash, [u8; 16]);

/// What the giver sends the receiver, inside an envelope.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Handover {
    /// The volume it was born in: its object.
    pub volume: Hash,
    /// The proof that it was.
    pub proof: BirthProof,
    /// Its table row and its content.
    item: String,
    /// Every owner from the first to the receiver.
    pub owners: Vec<Owned>,
}

/// Why a receiver takes no NFT.
///
/// Convenience: the refusal of `without_content`, which
/// `crates/bud-home/src/deeds.rs` calls.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HandoverError {
    /// The way does not lead from the birth to the receiver.
    #[error("its history does not lead to you")]
    History,
    /// The content is not the one the NFT names.
    #[error("the content is not the one it was born with")]
    Content,
    /// The last owner is another one.
    #[error("it was given to somebody else")]
    NotYou,
}

/// The state the giver writes on the chain for the receiver's fresh owner.
#[must_use]
pub fn next_state(item: &Item, to: &Owned) -> Hash {
    owner_state(&item.id(), &to.0, &to.1)
}

impl Handover {
    /// Puts together what the receiver needs. `before` are the owners the
    /// giver knows, itself the last of them.
    #[must_use]
    pub fn new(item: &Item, volume: Hash, proof: BirthProof, before: &[Owned], to: Owned) -> Self {
        Self {
            volume,
            proof,
            item: hex::encode(encode_items(core::slice::from_ref(item))),
            owners: before.iter().copied().chain([to]).collect(),
        }
    }

    /// The same without the file, for a wallet that keeps the file already.
    ///
    /// # Errors
    ///
    /// [`HandoverError::Content`] when it holds no NFT.
    pub fn without_content(&self) -> Result<Self, HandoverError> {
        let bare = Item {
            body: Vec::new(),
            ..self.item()?
        };
        Ok(Self {
            item: hex::encode(encode_items(&[bare])),
            ..self.clone()
        })
    }

    /// The NFT as it is written here, unchecked.
    ///
    /// # Errors
    ///
    /// [`HandoverError::Content`] when it holds none.
    pub fn item(&self) -> Result<Item, HandoverError> {
        let bytes = hex::decode(&self.item).map_err(|_| HandoverError::Content)?;
        let mut items = decode_items(&bytes).map_err(|_| HandoverError::Content)?;
        let item = items.pop().ok_or(HandoverError::Content)?;
        if items.is_empty() {
            Ok(item)
        } else {
            Err(HandoverError::Content)
        }
    }

    /// Its bytes.
    ///
    /// # Errors
    ///
    /// [`CircleError::State`].
    pub fn to_bytes(&self) -> Result<Vec<u8>, CircleError> {
        serde_json::to_vec(self).map_err(|e| CircleError::State(e.to_string()))
    }

    /// The handover in an opened envelope.
    ///
    /// # Errors
    ///
    /// [`CircleError::State`] for other bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CircleError> {
        serde_json::from_slice(bytes).map_err(|e| CircleError::State(e.to_string()))
    }

    /// The NFT with its file, when all of it holds: `meta_commitment` is
    /// what the chain keeps for the volume, `moved` the state an owner wrote
    /// there, `me` the fresh owner this device named to the giver.
    ///
    /// # Errors
    ///
    /// [`HandoverError`] says what does not hold; nothing is taken then.
    pub fn receive(
        &self,
        meta_commitment: &Hash,
        me: &Owned,
        moved: impl Fn(&Hash) -> Option<Hash>,
    ) -> Result<Item, HandoverError> {
        let item = self.item()?;
        if item.content_len != item.body.len() as u64
            || ContentId::public(&item.body).digest != item.digest
        {
            return Err(HandoverError::Content);
        }
        if self.owners.last() != Some(me) {
            return Err(HandoverError::NotYou);
        }
        let last = verify_history(
            meta_commitment,
            &item.id(),
            &self.proof,
            &self.owners,
            moved,
        )
        .map_err(|_| HandoverError::History)?;
        if last != me.0 {
            return Err(HandoverError::NotYou);
        }
        Ok(item)
    }
}
