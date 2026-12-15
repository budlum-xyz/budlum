//! The lineage chain of an NFT: every change of the object an NFT names is a
//! link, and the NFT record carries the head.
//!
//! `head' = Keccak256(LINEAGE_TAG ‖ head ‖ transition)`, starting from
//! [`GENESIS_HEAD`]. A transition names its kind (`Mint`, `Rebind`,
//! `Succession`, `Publish`, `Reseal`, `Burn`), the old and the new object,
//! the content id, the epoch and the generation.
//!
//! [`verify_chain`] recomputes the head from the links and checks what a
//! lineage proof states: the chain starts with a mint, every link continues
//! from the object the previous one ended on, a rebind or a succession keeps
//! the content id, a succession raises the generation, nothing follows a
//! burn, and the last head is the one the record carries. The record
//! inclusion of each object against the checkpoint `bud_root` is checked by
//! the caller, which holds the roots.
//!
//! WIRING: `NftRegistry` extends a chain with [`next_head`] on every mint and
//! move, `bud_storageGetLineage` answers it checked by [`verify_chain`]; the
//! tag, the bound, [`head_of`] and [`LineageError`] are exposed for a light
//! client checking a lineage proof.

use super::content_id::{ContentId, ContentIdKind};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};

/// Domain tag of a lineage link.
const LINEAGE_TAG: &[u8] = b"BDLM_NFT_LINEAGE_V1";

/// The head before the first link.
pub const GENESIS_HEAD: [u8; 32] = [0u8; 32];

/// The most links one NFT's chain may hold. A chain is short (tens of
/// links); the bound keeps a proof's work and a record's history finite.
const MAX_LINEAGE_LINKS: usize = 256;

/// What a link records.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransitionKind {
    /// The NFT was minted over its first object.
    Mint,
    /// The NFT was bound to another object holding the same content.
    Rebind,
    /// The NFT's object became the successor base of a retired object.
    Succession,
    /// A sealed object was published as a public one.
    Publish,
    /// A public object was sealed as a new object.
    Reseal,
    /// The NFT was burned.
    Burn,
    /// An NFT minted over a party record moved to the sealed object that
    /// holds the session's archive: the record was promoted to the network.
    Promote,
}

impl TransitionKind {
    /// One byte for the link encoding.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Mint => 0,
            Self::Rebind => 1,
            Self::Succession => 2,
            Self::Publish => 3,
            Self::Reseal => 4,
            Self::Burn => 5,
            Self::Promote => 6,
        }
    }

    /// The name an RPC answer shows.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Mint => "mint",
            Self::Rebind => "rebind",
            Self::Succession => "succession",
            Self::Publish => "publish",
            Self::Reseal => "reseal",
            Self::Burn => "burn",
            Self::Promote => "promote",
        }
    }
}

/// One link of a lineage chain.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct Transition {
    /// What happened.
    pub kind: TransitionKind,
    /// The object before; zero for a mint.
    pub old_object: [u8; 32],
    /// The object after; for a burn, the object burned.
    pub new_object: [u8; 32],
    /// The content id of the new object.
    pub content_id: ContentId,
    /// The epoch of the transition.
    pub epoch: u64,
    /// The NFT's generation after the transition.
    pub generation: u32,
}

impl Transition {
    /// The canonical bytes a link hashes: fixed width, 118 bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(118);
        out.push(self.kind.tag());
        out.extend_from_slice(&self.old_object);
        out.extend_from_slice(&self.new_object);
        out.extend_from_slice(&self.content_id.canonical_bytes());
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.generation.to_le_bytes());
        out
    }
}

/// The head after `link`.
#[must_use]
pub fn next_head(prev: &[u8; 32], link: &Transition) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(LINEAGE_TAG);
    h.update(prev);
    h.update(link.encode());
    h.finalize().into()
}

test_visible! {
    /// The head of a whole chain from [`GENESIS_HEAD`].
    #[must_use]
    fn head_of(links: &[Transition]) -> [u8; 32] {
        links
            .iter()
            .fold(GENESIS_HEAD, |head, link| next_head(&head, link))
    }
}

/// Why a chain does not prove what it claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LineageError {
    /// No links at all.
    #[error("the chain is empty")]
    Empty,
    /// More links than [`MAX_LINEAGE_LINKS`].
    #[error("the chain has more links than a lineage may hold")]
    TooLong,
    /// The first link is not a mint, or a later link is.
    #[error("link {0}: a chain starts with exactly one mint")]
    BadMint(usize),
    /// A link does not continue from the previous link's object.
    #[error("link {0} does not continue from the previous object")]
    Discontinuous(usize),
    /// A rebind or a succession changed the content id.
    #[error("link {0} changed the content id")]
    ContentChanged(usize),
    /// A publish that is not sealed to public, or a reseal that is not
    /// public to sealed.
    #[error("link {0} does not change the visibility it names")]
    BadVisibilityChange(usize),
    /// The generation went backwards, or a succession did not raise it.
    #[error("link {0} has a wrong generation")]
    BadGeneration(usize),
    /// A link follows a burn.
    #[error("link {0} follows a burn")]
    AfterBurn(usize),
    /// The recomputed head is not the one claimed.
    #[error("the recomputed head differs from the claimed head")]
    HeadMismatch,
    /// A promotion that does not start at a party record's mint, or does
    /// not end at a sealed object.
    #[error("link {0} promotes something that is not a party record")]
    BadPromote(usize),
}

/// Whether `link` is the mint over a party record: a sealed content id with
/// no length whose digest is the record key it names.
#[must_use]
fn is_party_record_link(link: &Transition) -> bool {
    link.kind == TransitionKind::Mint
        && link.content_id.kind == ContentIdKind::Sealed
        && link.content_id.len == 0
        && link.content_id.digest == link.new_object
}

/// Check a chain against the head a record carries.
///
/// # Errors
///
/// [`LineageError`] naming the first link that breaks a rule, or
/// [`LineageError::HeadMismatch`].
pub fn verify_chain(links: &[Transition], claimed_head: &[u8; 32]) -> Result<(), LineageError> {
    let first = links.first().ok_or(LineageError::Empty)?;
    if links.len() > MAX_LINEAGE_LINKS {
        return Err(LineageError::TooLong);
    }
    if first.kind != TransitionKind::Mint || first.old_object != [0u8; 32] {
        return Err(LineageError::BadMint(0));
    }
    let mut prev = first;
    for (i, link) in links.iter().enumerate().skip(1) {
        if prev.kind == TransitionKind::Burn {
            return Err(LineageError::AfterBurn(i));
        }
        if link.old_object != prev.new_object {
            return Err(LineageError::Discontinuous(i));
        }
        if link.generation < prev.generation {
            return Err(LineageError::BadGeneration(i));
        }
        match link.kind {
            TransitionKind::Mint => return Err(LineageError::BadMint(i)),
            TransitionKind::Rebind | TransitionKind::Burn => {
                if link.content_id != prev.content_id {
                    return Err(LineageError::ContentChanged(i));
                }
            }
            TransitionKind::Succession => {
                if link.content_id != prev.content_id {
                    return Err(LineageError::ContentChanged(i));
                }
                if link.generation <= prev.generation {
                    return Err(LineageError::BadGeneration(i));
                }
            }
            TransitionKind::Publish => {
                if prev.content_id.kind != ContentIdKind::Sealed
                    || link.content_id.kind != ContentIdKind::Public
                {
                    return Err(LineageError::BadVisibilityChange(i));
                }
            }
            TransitionKind::Reseal => {
                if prev.content_id.kind != ContentIdKind::Public
                    || link.content_id.kind != ContentIdKind::Sealed
                {
                    return Err(LineageError::BadVisibilityChange(i));
                }
            }
            // Only from the party record the NFT was minted over, and only
            // to a sealed object.
            TransitionKind::Promote => {
                if !is_party_record_link(prev) || link.content_id.kind != ContentIdKind::Sealed {
                    return Err(LineageError::BadPromote(i));
                }
            }
        }
        prev = link;
    }
    if head_of(links) == *claimed_head {
        Ok(())
    } else {
        Err(LineageError::HeadMismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cid(b: u8) -> ContentId {
        ContentId::from_public_digest([b; 32], 0)
    }

    fn mint() -> Transition {
        Transition {
            kind: TransitionKind::Mint,
            old_object: [0u8; 32],
            new_object: [1u8; 32],
            content_id: cid(9),
            epoch: 1,
            generation: 0,
        }
    }

    #[test]
    fn a_rebind_and_a_succession_extend_the_chain() {
        let rebind = Transition {
            kind: TransitionKind::Rebind,
            old_object: [1u8; 32],
            new_object: [2u8; 32],
            epoch: 4,
            ..mint()
        };
        let succession = Transition {
            kind: TransitionKind::Succession,
            old_object: [2u8; 32],
            new_object: [3u8; 32],
            epoch: 7,
            generation: 1,
            ..mint()
        };
        let links = [mint(), rebind, succession];
        let head = head_of(&links);
        assert_ne!(head, GENESIS_HEAD);
        verify_chain(&links, &head).unwrap();
        assert_eq!(head, next_head(&head_of(&links[..2]), &succession));
    }

    #[test]
    fn a_tampered_chain_is_refused() {
        let rebind = Transition {
            kind: TransitionKind::Rebind,
            old_object: [1u8; 32],
            new_object: [2u8; 32],
            ..mint()
        };
        let links = [mint(), rebind];
        let head = head_of(&links);

        let mut changed = links;
        changed[1].content_id = cid(8);
        assert_eq!(
            verify_chain(&changed, &head_of(&changed)),
            Err(LineageError::ContentChanged(1))
        );
        let mut broken = links;
        broken[1].old_object = [7u8; 32];
        assert_eq!(
            verify_chain(&broken, &head_of(&broken)),
            Err(LineageError::Discontinuous(1))
        );
        let mut moved = links;
        moved[1].epoch = 99;
        assert_eq!(verify_chain(&moved, &head), Err(LineageError::HeadMismatch));
        let succession_without_generation = Transition {
            kind: TransitionKind::Succession,
            old_object: [2u8; 32],
            new_object: [3u8; 32],
            ..mint()
        };
        let chain = [mint(), rebind, succession_without_generation];
        assert_eq!(
            verify_chain(&chain, &head_of(&chain)),
            Err(LineageError::BadGeneration(2))
        );
        assert_eq!(verify_chain(&[], &head), Err(LineageError::Empty));
    }

    #[test]
    fn publish_and_reseal_change_visibility_the_way_they_say() {
        let sealed = ContentId {
            kind: ContentIdKind::Sealed,
            digest: [4u8; 32],
            len: 0,
        };
        let sealed_mint = Transition {
            content_id: sealed,
            ..mint()
        };
        let publish = Transition {
            kind: TransitionKind::Publish,
            old_object: [1u8; 32],
            new_object: [5u8; 32],
            content_id: cid(5),
            epoch: 3,
            generation: 0,
        };
        let links = [sealed_mint, publish];
        verify_chain(&links, &head_of(&links)).unwrap();
        let wrong = [mint(), publish];
        assert_eq!(
            verify_chain(&wrong, &head_of(&wrong)),
            Err(LineageError::BadVisibilityChange(1))
        );
        let burn = Transition {
            kind: TransitionKind::Burn,
            old_object: [5u8; 32],
            new_object: [5u8; 32],
            content_id: cid(5),
            epoch: 9,
            generation: 0,
        };
        let after_burn = Transition {
            kind: TransitionKind::Rebind,
            old_object: [5u8; 32],
            new_object: [6u8; 32],
            content_id: cid(5),
            epoch: 10,
            generation: 0,
        };
        let chain = [sealed_mint, publish, burn, after_burn];
        assert_eq!(
            verify_chain(&chain, &head_of(&chain)),
            Err(LineageError::AfterBurn(3))
        );
    }
}
