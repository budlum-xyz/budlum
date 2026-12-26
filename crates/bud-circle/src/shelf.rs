//! What a circle asks of the network, the machine and the wallet.

use bud_core::sealed_volume::{Class, Hash};

/// What stands under a tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found {
    /// Nothing was ever written there.
    Nothing,
    /// A volume.
    Volume(Standing),
    /// A volume stood there and its time is over.
    Lapsed,
}

/// A volume on the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Standing {
    /// Its object commitment.
    pub object: Hash,
    /// Its length.
    pub class: Class,
    /// When it ends, in seconds.
    pub end: u64,
}

/// What became of a volume that was brought.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Put {
    /// It stands under its tag.
    Stands(Standing),
    /// Another volume was first under the tag.
    Taken,
}

/// The network could not be asked, or refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ShelfError(pub String);

/// The network, as a circle needs it. An app stands behind it with tickets
/// and one-time owners; nothing here names the circle or its person.
pub trait Shelf {
    /// What stands under a tag.
    ///
    /// # Errors
    ///
    /// [`ShelfError`] when nobody answered: that is not [`Found::Nothing`].
    fn find(&mut self, tag: &Hash) -> Result<Found, ShelfError>;

    /// The sealed bytes of an object.
    ///
    /// # Errors
    ///
    /// [`ShelfError`] when they did not come, or are not the object's.
    fn read(&mut self, object: &Hash) -> Result<Vec<u8>, ShelfError>;

    /// Registers `volume` under `tag`, with what its NFT carries. The first
    /// who writes a tag has it.
    ///
    /// # Errors
    ///
    /// [`ShelfError`] when it is not known whether it stands.
    fn put(&mut self, tag: &Hash, meta: &Hash, volume: &[u8]) -> Result<Put, ShelfError>;

    /// Whether an object is there to stay: its registration is final and its
    /// holders said that they keep its shares.
    ///
    /// # Errors
    ///
    /// [`ShelfError`] when nobody answered.
    fn is_safe(&mut self, object: &Hash) -> Result<bool, ShelfError>;

    /// The content of a public object.
    ///
    /// # Errors
    ///
    /// [`ShelfError`] when it did not come.
    fn public(&mut self, object: &Hash) -> Result<Vec<u8>, ShelfError>;

    /// When a public object ends, in seconds; `None` when it is gone.
    ///
    /// # Errors
    ///
    /// [`ShelfError`] when nobody answered.
    fn public_end(&mut self, object: &Hash) -> Result<Option<u64>, ShelfError>;

    /// The public contents whose digest begins with these five hex digits:
    /// digest and object. The whole digest is never asked for.
    ///
    /// # Errors
    ///
    /// [`ShelfError`] when nobody answered.
    fn basket(&mut self, prefix: &str) -> Result<Vec<(Hash, Hash)>, ShelfError>;
}

/// The QR video machine.
pub trait Machine {
    /// `content` as a QR video that leans on `sources` and was seen to come
    /// back; `None` when it does not.
    fn write(&self, content: &[u8], sources: &[Vec<u8>]) -> Option<Vec<u8>>;

    /// The content of a QR video.
    ///
    /// # Errors
    ///
    /// Why it does not play.
    fn play(&self, film: &[u8], sources: &[Vec<u8>]) -> Result<Vec<u8>, String>;

    /// What a content is compared by: its traces and its looks.
    fn traces(&self, content: &[u8]) -> (Vec<String>, Vec<String>);
}

/// Where the one-time owners of the NFTs come from.
pub trait OwnerSource {
    /// A fresh owner: its number in the wallet and its name.
    ///
    /// # Errors
    ///
    /// [`ShelfError`] when the wallet gives none.
    fn fresh(&mut self) -> Result<(u64, Hash), ShelfError>;
}

/// What a circle works with.
pub struct Kit<'a> {
    /// The network.
    pub shelf: &'a mut dyn Shelf,
    /// The machine.
    pub machine: &'a dyn Machine,
    /// The wallet's owners.
    pub owners: &'a mut dyn OwnerSource,
    /// The clock, in seconds.
    pub now: u64,
}
