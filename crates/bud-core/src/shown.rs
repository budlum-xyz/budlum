//! A receipt as a person hands it over: which hour of the network a file
//! existed by.
//!
//! Every step is in it: the file's row leads to its volume, the volume to
//! what a device told the network in one hour, and that hour to the one root
//! a finality certificate signs. Checking it needs that root and nothing of
//! the person's.

use crate::content_id::ContentId;
use crate::lane::{piece_digest, Act, Receipt, Refusal};
use crate::sealed_volume::{
    decode_items, encode_items, verify_birth, BirthProof, Hash, Item, VolumeRefusal,
};
use serde::{Deserialize, Serialize};

/// The step of a receipt that does not hold.
///
/// Convenience: the refusal of `verify`, which `src/bin/budlum-light.rs`
/// calls.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ShownError {
    /// Bytes are missing.
    #[error("the receipt is cut")]
    Cut,
    /// The receipt itself does not lead to the network's root.
    #[error("the receipt does not lead to the network: {0:?}")]
    Receipt(Refusal),
    /// The file's row or its proof cannot be read.
    #[error("the file's row: {0}")]
    Row(VolumeRefusal),
    /// It speaks of no volume.
    #[error("the receipt names no volume")]
    NoVolume,
    /// It speaks of no file.
    #[error("the receipt names no file")]
    NoFile,
    /// The file in hand is another one.
    #[error("the receipt is of another file")]
    OtherFile,
    /// The volume holds no such file.
    #[error("the volume does not hold the file")]
    NotHeld,
    /// The hour lists no such volume.
    #[error("the hour does not list the volume")]
    NotListed,
}

/// A receipt as a file: the hour of a volume, and one file's place in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shown {
    /// The network's number.
    pub chain_id: u64,
    /// The receipt (`BRC1`), hex.
    receipt: String,
    /// What the network was told of the volume, hex: the receipt's piece.
    record: String,
    /// The proof that the file was born in it, hex.
    birth: String,
    /// The file's row without its bytes, hex.
    row: String,
}

/// What a receipt says once it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Says {
    /// The hour of the network the file existed by.
    pub hour: u32,
    /// The digest of the file.
    pub digest: Hash,
    /// Its length.
    pub len: u64,
    /// The volume, as it was recorded.
    pub volume: Hash,
}

impl Shown {
    /// The receipt of `item`, which lies in the volume of `record`.
    #[must_use]
    pub fn new(
        chain_id: u64,
        (receipt, record): (&Receipt, &[u8]),
        (item, birth): (&Item, &BirthProof),
    ) -> Self {
        let mut row = item.clone();
        row.body.clear();
        Self {
            chain_id,
            receipt: hex::encode(receipt.encode()),
            record: hex::encode(record),
            birth: hex::encode(birth.encode()),
            row: hex::encode(encode_items(&[row])),
        }
    }

    /// The bytes one printed scene holds: the receipt alone.
    ///
    /// # Errors
    ///
    /// The file is cut.
    pub fn scene(&self) -> Result<Vec<u8>, ShownError> {
        hex::decode(&self.receipt).map_err(|_| ShownError::Cut)
    }

    /// Checks every step from the file to `hours_root`. With `content`, the
    /// file in hand has to be the one the receipt is of.
    ///
    /// # Errors
    ///
    /// Which step does not hold.
    pub fn verify(&self, hours_root: &Hash, content: Option<&[u8]>) -> Result<Says, ShownError> {
        let cut = |_: hex::FromHexError| ShownError::Cut;
        let receipt = Receipt::decode(&self.scene()?).map_err(|e| ShownError::Receipt(e))?;
        let record = hex::decode(&self.record).map_err(cut)?;
        let Ok(Act::Register(volume)) = Act::decode(&record) else {
            return Err(ShownError::NoVolume);
        };
        let row = hex::decode(&self.row).map_err(cut)?;
        let mut rows = decode_items(&row).map_err(|e| ShownError::Row(e))?;
        let (Some(item), true) = (rows.pop(), rows.is_empty()) else {
            return Err(ShownError::NoFile);
        };
        let birth = BirthProof::decode(&hex::decode(&self.birth).map_err(cut)?)
            .map_err(|e| ShownError::Row(e))?;
        if content.is_some_and(|c| ContentId::public(c).digest != item.digest) {
            return Err(ShownError::OtherFile);
        }
        if verify_birth(&volume.meta_commitment, &item.state(), &birth).is_err() {
            return Err(ShownError::NotHeld);
        }
        if piece_digest(&record) != receipt.piece.digest {
            return Err(ShownError::NotListed);
        }
        let hour = receipt
            .verify(self.chain_id, hours_root)
            .map_err(ShownError::Receipt)?;
        Ok(Says {
            hour,
            digest: item.digest,
            len: item.content_len,
            volume: volume.commitment,
        })
    }
}
