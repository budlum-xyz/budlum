use crate::bud::{ContentId, ContentIdKind};
use crate::core::address::Address;
use crate::core::hash::hash_fields_bytes;
use serde::{Deserialize, Serialize};

/// Domain tag of a public NFT's metadata commitment.
/// WIRING: exposed for a client recomputing the commitment a record carries.
pub const NFT_META_DOMAIN: &[u8] = b"BDLM_NFT_META_V1";

/// Whether an NFT's metadata is open on chain.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NftVisibility {
    /// The chain sees only a commitment; the metadata block is sealed inside
    /// the object, and the card shows a neutral "sealed" face.
    Sealed,
    /// Author name, tags and luminance are open on chain.
    Public,
}

impl NftVisibility {
    /// One byte for the registry root.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Sealed => 0,
            Self::Public => 1,
        }
    }

    /// The name an RPC answer shows.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Sealed => "sealed",
            Self::Public => "public",
        }
    }
}

/// The open metadata of a public NFT. A sealed NFT has none on chain.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PublicMeta {
    /// Optional BNS name linked to this NFT at mint time.
    pub author_name: Option<String>,
    /// Luminance (Light Score) in millicandelas (1000 = 1 cd).
    pub luminance: u64,
    /// Tags for categorizing content (e.g. "#education").
    pub tags: Vec<String>,
}

impl PublicMeta {
    /// The commitment a public NFT's record carries: its author name and tags,
    /// each length-prefixed, under [`NFT_META_DOMAIN`]. Luminance is a live
    /// score, not part of what the author published.
    #[must_use]
    pub fn commitment(&self) -> [u8; 32] {
        let mut fields: Vec<Vec<u8>> = Vec::with_capacity(2 + self.tags.len() * 2);
        match &self.author_name {
            Some(name) => {
                fields.push(b"name".to_vec());
                fields.push(name.as_bytes().to_vec());
            }
            None => fields.push(b"noname".to_vec()),
        }
        fields.push((self.tags.len() as u64).to_le_bytes().to_vec());
        for tag in &self.tags {
            fields.push(tag.as_bytes().to_vec());
        }
        let mut all: Vec<&[u8]> = vec![NFT_META_DOMAIN];
        all.extend(fields.iter().map(Vec::as_slice));
        hash_fields_bytes(&all)
    }
}

/// Budlum NFT - Native support for `SocialFi` posts and D-Web content.
/// Every `SocialFi` post is a permanent, owner-controlled NFT naming one
/// B.U.D. object.
///
/// A sealed NFT's record holds the object, its sealed content id (a keyed
/// digest with no length), a metadata commitment and epochs: nothing from
/// which a content type, a name or a tag can be read. Its metadata lives in
/// the sealed metadata block inside the object.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Nft {
    pub id: u64,
    pub owner: Address,
    /// The B.U.D. object commitment the NFT names.
    pub object: [u8; 32],
    /// The object's B.U.D. content id, as its record holds it.
    pub content_id: ContentId,
    pub visibility: NftVisibility,
    /// Public: [`PublicMeta::commitment`]. Sealed: the commitment of the
    /// sealed metadata block inside the object, opaque to the chain.
    pub meta_commitment: [u8; 32],
    pub minted_at_epoch: u64,
    /// The head of the NFT's lineage chain
    /// ([`crate::bud::lineage`]): the mint link first, then every rebind,
    /// succession, publish or reseal.
    pub lineage_head: [u8; 32],
    /// Raised by every succession that makes this NFT's object a new base.
    pub generation: u32,
    /// Open metadata, present exactly when `visibility` is public.
    pub public_meta: Option<PublicMeta>,
}

impl Nft {
    /// The author name, only for a public NFT.
    #[must_use]
    pub fn author_name(&self) -> Option<&str> {
        self.public_meta
            .as_ref()
            .and_then(|m| m.author_name.as_deref())
    }

    /// The luminance, only for a public NFT.
    #[must_use]
    pub fn luminance(&self) -> Option<u64> {
        self.public_meta.as_ref().map(|m| m.luminance)
    }
}

/// The metadata an NFT is minted with.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum NftMeta {
    /// The metadata block is sealed inside the object; the chain keeps only
    /// its commitment.
    Sealed {
        /// The sealed metadata block's commitment.
        meta_commitment: [u8; 32],
    },
    /// Open metadata.
    Public {
        /// Optional BNS name.
        author_name: Option<String>,
        /// Tags.
        tags: Vec<String>,
    },
}

/// What an NFT is minted over: an object, its content id and its metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NftMint {
    /// The B.U.D. object commitment.
    pub object: [u8; 32],
    /// The object's content id, as its record holds it.
    pub content_id: ContentId,
    /// Sealed or public metadata; it must match the content id's kind.
    pub meta: NftMeta,
}

impl NftMint {
    /// A public NFT over public content, with an optional author name.
    #[must_use]
    pub const fn public(
        object: [u8; 32],
        content_id: ContentId,
        author_name: Option<String>,
    ) -> Self {
        Self {
            object,
            content_id,
            meta: NftMeta::Public {
                author_name,
                tags: Vec::new(),
            },
        }
    }

    /// Whether the metadata fits the content: sealed metadata exactly over a
    /// sealed content id that carries no length, public over public.
    #[must_use]
    pub fn fits(&self) -> bool {
        match &self.meta {
            NftMeta::Sealed { meta_commitment } => {
                self.content_id.kind == ContentIdKind::Sealed
                    && self.content_id.len == 0
                    && *meta_commitment != [0u8; 32]
            }
            NftMeta::Public { .. } => self.content_id.kind == ContentIdKind::Public,
        }
    }
}

/// The transaction data of `NftMint`: the object and the metadata. The
/// content id is read from the object's record, never supplied.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NftMintData {
    /// The B.U.D. object commitment.
    pub object: [u8; 32],
    /// Sealed or public metadata.
    pub meta: NftMeta,
}

#[derive(Debug, thiserror::Error)]
pub enum NftError {
    #[error("NFT not found")]
    NotFound,
    #[error("Not the owner")]
    NotOwner,
    #[error("Duplicate ID")]
    DuplicateId,
    #[error("Invalid author name")]
    InvalidName,
    #[error("Invalid tag")]
    InvalidTag,
    #[error("Too many tags")]
    TooManyTags,
    /// The owner's limit, the registry's limit or the id space is reached.
    #[error("Too many NFTs: the owner's limit, the registry's limit or the id space is reached")]
    TooManyNfts,
    #[error("Metadata does not fit the content: sealed metadata needs sealed content without a length, public metadata needs public content")]
    MetaMismatch,
    #[error("A sealed NFT has no open metadata")]
    SealedMetadata,
    #[error("The lineage chain refuses this link")]
    LineageRefused,
    /// A zero owner, recipient, object or content digest names nothing.
    #[error("A zero owner, recipient, object or content digest names nothing")]
    ZeroField,
}
