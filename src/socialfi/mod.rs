//! The `SocialFi` module - the categorisation rename from `src/nft` to
//! `src/socialfi` (`scope_v1`). Only the module path changed; the RPC method
//! strings and the types are the same, so nothing public broke.
pub mod types;

use crate::bud::ContentId;
use crate::core::address::Address;
use crate::core::chunk_map::ChunkMap;
pub use crate::socialfi::types::{
    Nft, NftError, NftMeta, NftMint, NftMintData, NftVisibility, PublicMeta,
};
use crate::tokenomics::pool_deposit::{crowding_floor, occupancy_floor};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub mod nft_folders;
pub use nft_folders::{execute_vault_tx, VaultError, VaultRegistry, VaultTx};

/// Domain tag deriving the 32-byte B.U.D. NFT id from a `SocialFi` `u64` id.
const DOMAIN_SOCIALFI_NFT_ID: &[u8] = b"BDLM_BUD_SOCIALFI_NFT_V1";

/// Derive the canonical 32-byte B.U.D. NFT id of a `SocialFi` `u64` NFT id.
#[must_use]
pub fn derive_bud_nft_id(socialfi_id: u64) -> crate::bud::registry::NftId {
    crate::core::hash::hash_fields_bytes(&[DOMAIN_SOCIALFI_NFT_ID, &socialfi_id.to_le_bytes()])
}

/// Most NFTs one owner can hold.
pub(crate) const MAX_NFTS_PER_OWNER: usize = 100_000;
/// Longest tag in bytes.
pub const MAX_TAG_BYTES: usize = 64;
/// Most tags one NFT can carry.
pub const MAX_TAGS_PER_NFT: usize = 16;
/// Longest author name in bytes.
///
/// Convenience: pub so minting callers can refuse past the same
/// bound the NFT registry validates in this module.
pub const MAX_AUTHOR_NAME_BYTES: usize = 64;

/// Global ceiling on total live NFTs in [`NftRegistry`] so Sybil wallets cannot
/// grow consensus snapshot state without limit.
const MAX_TOTAL_NFTS: usize = 10_000_000;

/// The NFTs the chain carries before a mint locks a deposit. A block that
/// touches the registry copies and hashes all of it, so the rows past these
/// are held by money and not by the base fee alone.
const FREE_NFT_ROWS: usize = 100_000;

const fn is_disallowed_metadata_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

fn check_author_name(name: Option<&String>) -> Result<(), NftError> {
    if name.is_some_and(|n| {
        n.trim().is_empty()
            || n.len() > MAX_AUTHOR_NAME_BYTES
            || n.chars().any(is_disallowed_metadata_char)
    }) {
        return Err(NftError::InvalidName);
    }
    Ok(())
}

fn check_tag(tag: &str) -> Result<(), NftError> {
    if tag.trim().is_empty()
        || tag.len() > MAX_TAG_BYTES
        || tag.chars().any(is_disallowed_metadata_char)
    {
        return Err(NftError::InvalidTag);
    }
    Ok(())
}

/// A move of an NFT, checked and not yet written ([`NftRegistry::plan_rebind`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebindPlan {
    id: u64,
    object: [u8; 32],
    content_id: ContentId,
    head: [u8; 32],
    generation: u32,
    visibility: NftVisibility,
    meta_commitment: [u8; 32],
    public_meta: Option<PublicMeta>,
    links: Vec<crate::bud::lineage::Transition>,
}

impl RebindPlan {
    /// The lineage head the NFT record holds once the move is written.
    #[must_use]
    pub const fn head(&self) -> &[u8; 32] {
        &self.head
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(from = "StoredNfts")]
pub struct NftRegistry {
    /// Id -> nft
    pub nfts: BTreeMap<u64, Nft>,
    /// Owner -> set of `nft_ids`
    pub ownership: BTreeMap<Address, Vec<u64>>,
    pub next_id: u64,
    /// The links of every live NFT's lineage chain, mint first. A burned
    /// NFT leaves nothing behind: its links go with it.
    #[serde(default)]
    pub lineages: BTreeMap<u64, Vec<crate::bud::lineage::Transition>>,
    /// The NFT behind each derived B.U.D. id. A B.U.D. transaction names an NFT
    /// by that id, and finding it used to hash the id of every NFT its sender
    /// holds. Derived from `nfts`, never stored.
    #[serde(skip)]
    by_bud_id: ChunkMap<crate::bud::registry::NftId, u64>,
}

/// The stored form of the registry.
#[derive(Deserialize)]
struct StoredNfts {
    nfts: BTreeMap<u64, Nft>,
    ownership: BTreeMap<Address, Vec<u64>>,
    next_id: u64,
    #[serde(default)]
    lineages: BTreeMap<u64, Vec<crate::bud::lineage::Transition>>,
}

impl From<StoredNfts> for NftRegistry {
    fn from(stored: StoredNfts) -> Self {
        let ids = stored.nfts.keys();
        Self {
            by_bud_id: ids.map(|id| (derive_bud_nft_id(*id), *id)).collect(),
            nfts: stored.nfts,
            ownership: stored.ownership,
            next_id: stored.next_id,
            lineages: stored.lineages,
        }
    }
}

impl NftRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Mint an NFT at the next free id.
    ///
    /// # Errors
    ///
    /// [`NftError::DuplicateId`] when `next_id` already names a live NFT.
    /// That variant existed and nothing ever produced it: `mint` took
    /// `self.next_id`, called `BTreeMap::insert`, and `insert` overwrites.
    /// The overwritten record is the previous owner's: their entry vanishes
    /// from `nfts` while their address keeps the id in `ownership`, so
    /// `get_nft` answers with the new owner and `burn` refuses the old one
    /// as `NotOwner`. The asset is transferred by an id collision, with no
    /// transfer transaction and no event.
    ///
    /// A counter that only ever increments cannot collide on its own, which
    /// is why this was never reached in a single run. `NftRegistry` is
    /// restored wholesale from `StateSnapshotV2`, and `nfts` and `next_id`
    /// are separate fields of that structure: a snapshot whose counter sits
    /// below its highest live id produces exactly this. Refusing here is
    /// cheap; reconciling the two after the fact is not.
    ///
    /// [`NftError::TooManyNfts`] when the owner's or the registry's limit is
    /// reached, or the id space is: `next_id` at `u64::MAX` is the exhaustion
    /// mark and never minted, so a burned last id cannot be minted again.
    ///
    /// A sealed NFT is minted over sealed content with only a metadata
    /// commitment: its record carries no name, tag or luminance, and its
    /// content id carries no length. A public NFT keeps its metadata open.
    /// [`NftError::MetaMismatch`] refuses sealed metadata over public content
    /// and the reverse.
    pub fn mint(&mut self, owner: Address, req: NftMint, epoch: u64) -> Result<u64, NftError> {
        if owner == Address::zero() || req.object == [0u8; 32] || req.content_id.digest == [0u8; 32]
        {
            return Err(NftError::ZeroField);
        }
        if !req.fits() {
            return Err(NftError::MetaMismatch);
        }
        let NftMint {
            object,
            content_id,
            meta,
        } = req;
        let (visibility, meta_commitment, public_meta) = match meta {
            NftMeta::Sealed { meta_commitment } => (NftVisibility::Sealed, meta_commitment, None),
            NftMeta::Public { author_name, tags } => {
                check_author_name(author_name.as_ref())?;
                let mut kept: Vec<String> = Vec::with_capacity(tags.len());
                for tag in tags {
                    check_tag(&tag)?;
                    if !kept.contains(&tag) {
                        if kept.len() >= MAX_TAGS_PER_NFT {
                            return Err(NftError::TooManyTags);
                        }
                        kept.push(tag);
                    }
                }
                let meta = PublicMeta {
                    author_name,
                    luminance: 1000, // Starts with 1 cd
                    tags: kept,
                };
                (NftVisibility::Public, meta.commitment(), Some(meta))
            }
        };
        if self.nfts.len() >= MAX_TOTAL_NFTS
            || self
                .ownership
                .get(&owner)
                .is_some_and(|ids| ids.len() >= MAX_NFTS_PER_OWNER)
        {
            return Err(NftError::TooManyNfts);
        }
        let id = self.next_id;
        if self.nfts.contains_key(&id) {
            return Err(NftError::DuplicateId);
        }
        // `u64::MAX` is the exhaustion mark, never an id. A counter that
        // saturated onto it and minted it would mint it again after a burn:
        // `burn` removes the row, and the duplicate check above cannot see a
        // row that is gone. The checked step runs before any mutation.
        let next_id = self.next_id.checked_add(1).ok_or(NftError::TooManyNfts)?;
        let mint_link = crate::bud::lineage::Transition {
            kind: crate::bud::lineage::TransitionKind::Mint,
            old_object: [0u8; 32],
            new_object: object,
            content_id,
            epoch,
            generation: 0,
        };
        let nft = Nft {
            id,
            owner,
            object,
            content_id,
            visibility,
            meta_commitment,
            minted_at_epoch: epoch,
            lineage_head: crate::bud::lineage::next_head(
                &crate::bud::lineage::GENESIS_HEAD,
                &mint_link,
            ),
            generation: 0,
            public_meta,
        };
        self.nfts.insert(id, nft);
        self.by_bud_id.insert(derive_bud_nft_id(id), id);
        self.lineages.insert(id, vec![mint_link]);
        self.ownership.entry(owner).or_default().push(id);
        self.next_id = next_id;
        Ok(id)
    }

    /// Add an open tag to a public NFT and recommit its metadata.
    ///
    /// # Errors
    ///
    /// [`NftError::InvalidTag`], [`NftError::NotFound`],
    /// [`NftError::TooManyTags`], or [`NftError::SealedMetadata`]: a sealed
    /// NFT's tags live in its sealed metadata block, never on chain.
    pub fn add_tag(&mut self, id: u64, tag: String) -> Result<(), NftError> {
        check_tag(&tag)?;
        let nft = self.nfts.get_mut(&id).ok_or(NftError::NotFound)?;
        let meta = nft.public_meta.as_mut().ok_or(NftError::SealedMetadata)?;
        if !meta.tags.contains(&tag) {
            if meta.tags.len() >= MAX_TAGS_PER_NFT {
                return Err(NftError::TooManyTags);
            }
            meta.tags.push(tag);
            nft.meta_commitment = meta.commitment();
        }
        Ok(())
    }

    /// Move a public NFT's luminance by `delta_mcd`, clamped to `0..=u64::MAX`.
    ///
    /// # Errors
    ///
    /// [`NftError::NotFound`], or [`NftError::SealedMetadata`]: a sealed NFT
    /// shows no luminance on chain.
    pub fn update_luminance(&mut self, id: u64, delta_mcd: i64) -> Result<(), NftError> {
        let nft = self.nfts.get_mut(&id).ok_or(NftError::NotFound)?;
        let meta = nft.public_meta.as_mut().ok_or(NftError::SealedMetadata)?;
        let mut new_val = i128::from(meta.luminance) + i128::from(delta_mcd);
        if new_val < 0 {
            new_val = 0;
        }
        // Clamp to u64::MAX. This used to be an `as u64` truncation, which
        // overflowed silently on a large delta_mcd.
        if new_val > i128::from(u64::MAX) {
            new_val = i128::from(u64::MAX);
        }
        meta.luminance = new_val as u64;
        Ok(())
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn transfer(&mut self, id: u64, from: &Address, to: Address) -> Result<(), NftError> {
        if to == Address::zero() {
            return Err(NftError::ZeroField);
        }
        let nft_owner = self.nfts.get(&id).ok_or(NftError::NotFound)?.owner;
        if &nft_owner != from {
            return Err(NftError::NotOwner);
        }
        if from != &to
            && self
                .ownership
                .get(&to)
                .is_some_and(|ids| ids.len() >= MAX_NFTS_PER_OWNER)
        {
            return Err(NftError::TooManyNfts);
        }

        // Update ownership map. An owner whose list becomes empty loses the
        // entry itself: keeping it would grow snapshots and state roots with
        // owners that hold nothing.
        if let Some(list) = self.ownership.get_mut(from) {
            list.retain(|&x| x != id);
            if list.is_empty() {
                self.ownership.remove(from);
            }
        }
        self.ownership.entry(to).or_default().push(id);

        if let Some(nft) = self.nfts.get_mut(&id) {
            nft.owner = to;
        }
        Ok(())
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn burn(&mut self, id: u64, owner: &Address) -> Result<ContentId, NftError> {
        let nft = self.nfts.get(&id).ok_or(NftError::NotFound)?;
        if &nft.owner != owner {
            return Err(NftError::NotOwner);
        }

        let cid = nft.content_id;

        // Remove from everywhere; an emptied ownership list drops its key
        // for the same reason `transfer` drops it. The lineage goes too: an
        // NFT burned without a successor leaves nothing behind.
        self.nfts.remove(&id);
        self.by_bud_id.remove(&derive_bud_nft_id(id));
        self.lineages.remove(&id);
        if let Some(list) = self.ownership.get_mut(owner) {
            list.retain(|&x| x != id);
            if list.is_empty() {
                self.ownership.remove(owner);
            }
        }

        Ok(cid)
    }

    #[must_use]
    pub fn get_nft(&self, id: u64) -> Option<&Nft> {
        self.nfts.get(&id)
    }

    /// What a mint locks beside its fee. An NFT stays until its holder burns
    /// it and a mint costs little, so a large table asks for a deposit.
    pub(crate) fn mint_deposit(&self) -> u64 {
        occupancy_floor(self.nfts.len(), FREE_NFT_ROWS, MAX_TOTAL_NFTS)
    }

    /// What a transfer to `to` locks. Nobody agrees to receive, so NFTs sent
    /// to an account could fill its list and shut it. Past half full the
    /// sender pays for the place, and whoever burns the NFT takes it out.
    pub(crate) fn transfer_deposit(&self, to: &Address) -> u64 {
        crowding_floor(
            self.ownership.get(to).map_or(0, Vec::len),
            MAX_NFTS_PER_OWNER,
        )
    }

    /// Whether every NFT has the links its head names, and no other id has
    /// any. The root binds the heads alone.
    pub(crate) fn lineages_open(&self) -> bool {
        self.lineages.len() == self.nfts.len()
            && self.nfts.iter().all(|(id, nft)| {
                self.lineages.get(id).is_some_and(|links| {
                    crate::bud::lineage::verify_chain(links, &nft.lineage_head).is_ok()
                })
            })
    }

    /// The links of an NFT's lineage chain, mint first.
    #[must_use]
    pub fn lineage(&self, id: u64) -> Option<&[crate::bud::lineage::Transition]> {
        self.lineages.get(&id).map(Vec::as_slice)
    }

    /// Check a move of an NFT to another object without making it; the move
    /// adds a link to its lineage. A rebind or a succession keeps the content
    /// id (a succession also raises the generation), a publish goes from
    /// sealed to public and a reseal from public to sealed. The new content id
    /// must fit the metadata: a publish opens empty public metadata, a reseal
    /// takes the sealed block's commitment. A caller that must change other
    /// state in the same step plans first, changes that state, then commits
    /// ([`Self::commit_rebind`]).
    ///
    /// # Errors
    ///
    /// [`NftError::NotFound`], [`NftError::LineageRefused`] for a link the
    /// chain rules refuse or a chain at its bound, and
    /// [`NftError::MetaMismatch`] for a reseal without a commitment.
    pub fn plan_rebind(
        &self,
        id: u64,
        kind: crate::bud::lineage::TransitionKind,
        new_object: [u8; 32],
        new_content_id: ContentId,
        epoch: u64,
        sealed_meta: Option<[u8; 32]>,
    ) -> Result<RebindPlan, NftError> {
        use crate::bud::lineage::{next_head, verify_chain, Transition, TransitionKind};
        let nft = self.nfts.get(&id).ok_or(NftError::NotFound)?;
        let links = self.lineages.get(&id).cloned().unwrap_or_default();
        let generation = if kind == TransitionKind::Succession {
            nft.generation.saturating_add(1)
        } else {
            nft.generation
        };
        let link = Transition {
            kind,
            old_object: nft.object,
            new_object,
            content_id: new_content_id,
            epoch,
            generation,
        };
        if matches!(kind, TransitionKind::Mint | TransitionKind::Burn) {
            return Err(NftError::LineageRefused);
        }
        let head = next_head(&nft.lineage_head, &link);
        let mut extended = links;
        extended.push(link);
        verify_chain(&extended, &head).map_err(|_| NftError::LineageRefused)?;
        let (visibility, meta_commitment, public_meta) = match kind {
            TransitionKind::Publish => {
                let meta = PublicMeta {
                    luminance: 1000,
                    ..PublicMeta::default()
                };
                (NftVisibility::Public, meta.commitment(), Some(meta))
            }
            TransitionKind::Reseal => {
                let commitment = sealed_meta
                    .filter(|c| *c != [0u8; 32] && new_content_id.len == 0)
                    .ok_or(NftError::MetaMismatch)?;
                (NftVisibility::Sealed, commitment, None)
            }
            _ => (nft.visibility, nft.meta_commitment, nft.public_meta.clone()),
        };
        Ok(RebindPlan {
            id,
            object: new_object,
            content_id: new_content_id,
            head,
            generation,
            visibility,
            meta_commitment,
            public_meta,
            links: extended,
        })
    }

    /// Write a move [`Self::plan_rebind`] checked. Returns the new head.
    pub fn commit_rebind(&mut self, plan: RebindPlan) -> [u8; 32] {
        if let Some(nft) = self.nfts.get_mut(&plan.id) {
            nft.object = plan.object;
            nft.content_id = plan.content_id;
            nft.lineage_head = plan.head;
            nft.generation = plan.generation;
            nft.visibility = plan.visibility;
            nft.meta_commitment = plan.meta_commitment;
            nft.public_meta = plan.public_meta;
            self.lineages.insert(plan.id, plan.links);
        }
        plan.head
    }

    /// The ids of the NFTs `owner` holds over `object`, lowest first: what
    /// a client reads back after minting.
    #[must_use]
    pub fn ids_over_object(&self, owner: &Address, object: &[u8; 32]) -> Vec<u64> {
        self.ownership.get(owner).map_or_else(Vec::new, |ids| {
            let mut found: Vec<u64> = ids
                .iter()
                .copied()
                .filter(|id| {
                    self.nfts
                        .get(id)
                        .is_some_and(|nft| nft.owner == *owner && nft.object == *object)
                })
                .collect();
            found.sort_unstable();
            found
        })
    }

    /// The `SocialFi` id `signer` owns whose derived B.U.D. id is
    /// `bud_nft_id`.
    #[must_use]
    pub fn owned_id_for_bud_nft(
        &self,
        signer: &Address,
        bud_nft_id: &crate::bud::registry::NftId,
    ) -> Option<u64> {
        let id = *self.by_bud_id.get(bud_nft_id)?;
        self.nfts
            .get(&id)
            .is_some_and(|nft| nft.owner == *signer)
            .then_some(id)
    }

    /// Return whether `signer` currently owns a live `SocialFi` NFT whose
    /// derived 32-byte B.U.D. id matches `bud_nft_id`.
    #[must_use]
    pub(crate) fn signer_owns_bud_nft_id(
        &self,
        signer: &Address,
        bud_nft_id: &crate::bud::registry::NftId,
    ) -> bool {
        self.owned_id_for_bud_nft(signer, bud_nft_id).is_some()
    }

    /// Whether `signer` owns the NFT behind `bud_nft_id` and that NFT names
    /// `object`: a party NFT names its party record.
    pub(crate) fn signer_owns_bud_nft_id_over(
        &self,
        signer: &Address,
        bud_nft_id: &crate::bud::registry::NftId,
        object: &[u8; 32],
    ) -> bool {
        self.owned_id_for_bud_nft(signer, bud_nft_id)
            .and_then(|id| self.nfts.get(&id))
            .is_some_and(|nft| nft.object == *object)
    }
}

impl NftRegistry {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nfts.is_empty() && self.ownership.is_empty() && self.next_id == 0
    }

    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        // V6: collections carry their counts, the record commits its own
        // id next to the map key, and the tag list is counted, so the
        // stream has one parse.
        //
        // Migration policy: see `BnsRegistry::root` (BDLM_BNS_REGISTRY_V2)
        // for the shared rule - the V-bumped roots activate with the hub
        // genesis, there is no pre-launch mainnet state to migrate, and a
        // post-launch bump needs its migration recorded in the same commit.
        hasher.update(b"BDLM_NFT_REGISTRY_V7");
        hasher.update(self.next_id.to_le_bytes());
        hasher.update((self.nfts.len() as u64).to_le_bytes());
        for (id, nft) in &self.nfts {
            hasher.update(id.to_le_bytes());
            hasher.update(nft.id.to_le_bytes());
            hasher.update(nft.owner.0);
            hasher.update(nft.object);
            hasher.update([nft.content_id.kind as u8]);
            hasher.update(nft.content_id.digest);
            hasher.update(nft.content_id.len.to_le_bytes());
            hasher.update([nft.visibility.tag()]);
            hasher.update(nft.meta_commitment);
            hasher.update(nft.minted_at_epoch.to_le_bytes());
            hasher.update(nft.lineage_head);
            hasher.update(nft.generation.to_le_bytes());
            // The None/Some distinction and every variable-length field carry
            // an explicit marker and a u64 length prefix (not usize: four
            // bytes on a 32-bit target, eight on a 64-bit one).
            match nft.public_meta.as_ref() {
                None => hasher.update(b"sealed"),
                Some(meta) => {
                    hasher.update(b"public");
                    hasher.update(meta.luminance.to_le_bytes());
                    match meta.author_name.as_ref() {
                        Some(name) => {
                            hasher.update(b"name:");
                            hasher.update((name.len() as u64).to_le_bytes());
                            hasher.update(name.as_bytes());
                        }
                        None => hasher.update(b"noname"),
                    }
                    hasher.update((meta.tags.len() as u64).to_le_bytes());
                    for tag in &meta.tags {
                        hasher.update(b"tag:");
                        hasher.update((tag.len() as u64).to_le_bytes());
                        hasher.update(tag.as_bytes());
                    }
                }
            }
        }
        hasher.update((self.ownership.len() as u64).to_le_bytes());
        for (owner, ids) in &self.ownership {
            hasher.update(owner.0);
            hasher.update((ids.len() as u64).to_le_bytes());
            for id in ids {
                hasher.update(id.to_le_bytes());
            }
        }
        hasher.finalize().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mint_refuses_an_owner_past_the_nft_cap() {
        let mut reg = NftRegistry::new();
        let owner = Address::from([1u8; 32]);
        let cid = crate::bud::ContentId::from_public_digest([0xCD; 32], 0);
        reg.ownership
            .insert(owner, (0..MAX_NFTS_PER_OWNER as u64).collect());
        reg.next_id = MAX_NFTS_PER_OWNER as u64;
        assert!(matches!(
            reg.mint(
                owner,
                crate::socialfi::NftMint::public(cid.digest, cid, None),
                0
            ),
            Err(NftError::TooManyNfts)
        ));
        assert!(reg.nfts.is_empty());
        assert!(reg
            .mint(
                Address::from([2u8; 32]),
                crate::socialfi::NftMint::public(cid.digest, cid, None),
                0
            )
            .is_ok());
    }

    #[test]
    fn mint_and_transfer_refuse_zero_identities() {
        let mut reg = NftRegistry::new();
        let owner = Address::from([1u8; 32]);
        let cid = crate::bud::ContentId::from_public_digest([0xCD; 32], 0);
        let zero_cid = crate::bud::ContentId::from_public_digest([0u8; 32], 0);
        let mint = |c: crate::bud::ContentId| crate::socialfi::NftMint::public(c.digest, c, None);
        assert!(matches!(
            reg.mint(Address::zero(), mint(cid), 0),
            Err(NftError::ZeroField)
        ));
        assert!(matches!(
            reg.mint(owner, mint(zero_cid), 0),
            Err(NftError::ZeroField)
        ));
        let id = reg.mint(owner, mint(cid), 0).expect("a real mint");
        assert!(matches!(
            reg.transfer(id, &owner, Address::zero()),
            Err(NftError::ZeroField)
        ));
        assert_eq!(reg.nfts.get(&id).map(|n| n.owner), Some(owner));
    }

    #[test]
    fn mint_refuses_an_oversized_author_name() {
        let mut reg = NftRegistry::new();
        let owner = Address::from([1u8; 32]);
        let cid = crate::bud::ContentId::from_public_digest([0xCD; 32], 0);
        let long = "a".repeat(MAX_AUTHOR_NAME_BYTES + 1);
        assert!(matches!(
            reg.mint(
                owner,
                crate::socialfi::NftMint::public(cid.digest, cid, Some(long)),
                0
            ),
            Err(NftError::InvalidName)
        ));
        assert!(reg.nfts.is_empty());
        assert!(reg
            .mint(
                owner,
                crate::socialfi::NftMint::public(
                    cid.digest,
                    cid,
                    Some("a".repeat(MAX_AUTHOR_NAME_BYTES))
                ),
                0
            )
            .is_ok());
    }

    /// A B.U.D. transaction names an NFT by its derived id. The id finds the
    /// NFT for its holder of the moment and for nobody else, also in a registry
    /// read back from storage.
    #[test]
    fn a_derived_id_finds_the_nft_of_its_holder() {
        let mut reg = NftRegistry::new();
        let (alice, bob) = (Address::from([1u8; 32]), Address::from([2u8; 32]));
        let cid = crate::bud::ContentId::from_public_digest([0xCD; 32], 0);
        for _ in 0..5 {
            let mint = crate::socialfi::NftMint::public(cid.digest, cid, None);
            reg.mint(alice, mint, 0).expect("mint");
        }
        reg.transfer(2, &alice, bob).expect("transfer");
        reg.burn(3, &alice).expect("burn");
        let bytes = bincode::serialize(&reg).expect("bytes");
        let back: NftRegistry = bincode::deserialize(&bytes).expect("registry");
        assert_eq!(back.root(), reg.root());
        for reg in [reg, back] {
            for id in 0..7 {
                let derived = derive_bud_nft_id(id);
                let holder = reg.get_nft(id).map(|nft| nft.owner);
                for who in [alice, bob] {
                    let owns = (holder == Some(who)).then_some(id);
                    assert_eq!(reg.owned_id_for_bud_nft(&who, &derived), owns);
                    assert_eq!(
                        reg.signer_owns_bud_nft_id_over(&who, &derived, &cid.digest),
                        owns.is_some()
                    );
                    assert!(!reg.signer_owns_bud_nft_id_over(&who, &derived, &[1; 32]));
                }
            }
        }
    }

    /// An owner whose last NFT leaves them drops out of the ownership map
    /// entirely; the map never carries an owner with an empty id list.
    #[test]
    fn emptied_ownership_entries_are_removed() {
        let mut reg = NftRegistry::new();
        let alice = Address::from([1u8; 32]);
        let bob = Address::from([2u8; 32]);
        let cid = crate::bud::ContentId::from_public_digest([0xCD; 32], 0);
        let id = reg
            .mint(
                alice,
                crate::socialfi::NftMint::public(cid.digest, cid, None),
                0,
            )
            .expect("mint");
        reg.transfer(id, &alice, bob).expect("transfer");
        assert!(
            !reg.ownership.contains_key(&alice),
            "transfer emptied alice"
        );
        reg.burn(id, &bob).expect("burn");
        assert!(!reg.ownership.contains_key(&bob), "burn emptied bob");
        assert!(reg.ownership.is_empty());
    }

    /// The mint counter stops on the exhaustion mark: the last real id
    /// mints once, the next mint is refused instead of wrapping, and a burn
    /// of the last NFT does not hand its id to the next mint.
    #[test]
    fn the_terminal_id_mints_once_and_then_refuses() {
        let mut reg = NftRegistry::new();
        let owner = Address::from([1u8; 32]);
        let cid = crate::bud::ContentId::from_public_digest([0xCD; 32], 0);
        reg.next_id = u64::MAX - 1;
        let id = reg
            .mint(
                owner,
                crate::socialfi::NftMint::public(cid.digest, cid, None),
                0,
            )
            .expect("the last id mints");
        assert_eq!(id, u64::MAX - 1);
        assert_eq!(
            reg.next_id,
            u64::MAX,
            "the counter rests on the exhaustion mark, it does not wrap"
        );
        let err = reg
            .mint(
                owner,
                crate::socialfi::NftMint::public(cid.digest, cid, None),
                0,
            )
            .expect_err("a second mint is refused");
        assert!(matches!(err, NftError::TooManyNfts));
        // Burning the last NFT removes its row; its id stays spent.
        reg.burn(id, &owner).expect("the owner burns");
        let other = Address::from([2u8; 32]);
        assert!(reg
            .mint(
                other,
                crate::socialfi::NftMint::public(cid.digest, cid, None),
                0,
            )
            .is_err());
        assert!(reg.get_nft(id).is_none());
        assert!(reg.get_nft(u64::MAX).is_none());
        assert_eq!(reg.next_id, u64::MAX);
    }

    /// Regression: luminance overflow to `u64::MAX` must be clamped.
    #[test]
    fn luminance_overflow_clamped() {
        let mut reg = NftRegistry::new();
        let owner = Address::from([1u8; 32]);
        let cid = crate::bud::ContentId::from_public_digest([0xAB; 32], 0);
        reg.mint(
            owner,
            crate::socialfi::NftMint::public(cid.digest, cid, None),
            0,
        )
        .expect("fresh registry");
        let nft_id = 0;
        // Mint starts at luminance=1000. Seed near the top so a modest positive
        // Delta crosses u64::MAX and must clamp (not wrap/truncate).
        // Total: (u64::MAX - 1000) + 2000 = u64::MAX + 1000 > u64::MAX → clamp.
        reg.nfts
            .get_mut(&nft_id)
            .unwrap()
            .public_meta
            .as_mut()
            .unwrap()
            .luminance = u64::MAX - 1000;
        reg.update_luminance(nft_id, 2000).unwrap();
        let nft = reg.get_nft(nft_id).unwrap();
        assert_eq!(
            nft.luminance(),
            Some(u64::MAX),
            "luminance must clamp to u64::MAX, not truncate"
        );
    }

    #[test]
    fn root_changes_when_ownership_changes() {
        let mut reg = NftRegistry::new();
        let owner = Address::from([1u8; 32]);
        let new_owner = Address::from([2u8; 32]);
        let cid = crate::bud::ContentId::from_public_digest([0xCD; 32], 0);
        let id = reg
            .mint(
                owner,
                crate::socialfi::NftMint::public(cid.digest, cid, Some("alice".into())),
                0,
            )
            .expect("fresh registry");
        let root_before = reg.root();
        reg.transfer(id, &owner, new_owner).unwrap();
        assert_ne!(root_before, reg.root());
    }

    /// The ownership section commits each owner's id count, so ids cannot
    /// move between two owners without moving the root; and a record's own
    /// `id` is committed next to its map key.
    #[test]
    fn root_distinguishes_ownership_boundaries() {
        let alice = Address::from([1u8; 32]);
        let bob = Address::from([2u8; 32]);
        let cid = crate::bud::ContentId::from_public_digest([0xCD; 32], 0);
        let mut a = NftRegistry::new();
        let first = a
            .mint(
                alice,
                crate::socialfi::NftMint::public(cid.digest, cid, None),
                0,
            )
            .unwrap();
        let second = a
            .mint(
                alice,
                crate::socialfi::NftMint::public(cid.digest, cid, None),
                0,
            )
            .unwrap();
        a.mint(
            bob,
            crate::socialfi::NftMint::public(cid.digest, cid, None),
            0,
        )
        .unwrap();
        let mut b = a.clone();
        // Same ids, same owners in the map, but the ownership vectors are
        // rearranged so the concatenated id bytes stay identical.
        b.ownership.insert(alice, vec![first]);
        b.ownership.insert(bob, vec![second, 2]);
        assert_ne!(a.root(), b.root(), "id counts per owner are committed");

        let mut c = a.clone();
        c.nfts.get_mut(&first).unwrap().id = 99;
        assert_ne!(a.root(), c.root(), "the record's own id is committed");
    }

    /// A counter that disagrees with the map must not overwrite an NFT.
    ///
    /// `NftError::DuplicateId` existed and nothing produced it. `mint` read
    /// `self.next_id` and called `BTreeMap::insert`, which overwrites. The
    /// record replaced is the previous owner's: it disappears from `nfts`
    /// while their address keeps the id in `ownership`, so `get_nft` answers
    /// with the new owner and `burn` refuses the old one as `NotOwner`. An
    /// asset changes hands with no transfer transaction and no event.
    ///
    /// An incrementing counter cannot collide with itself, which is why a
    /// single run never reached it. `NftRegistry` is restored wholesale from
    /// `StateSnapshotV2`, where `nfts` and `next_id` are separate fields, so
    /// a snapshot whose counter sits below its highest live id produces
    /// exactly this state.
    #[test]
    fn minting_onto_a_live_id_is_refused() {
        let mut reg = NftRegistry::new();
        let first = Address::from([1u8; 32]);
        let second = Address::from([2u8; 32]);
        let cid = crate::bud::ContentId::from_public_digest([0xAB; 32], 0);

        let id = reg
            .mint(
                first,
                crate::socialfi::NftMint::public(cid.digest, cid, None),
                0,
            )
            .expect("fresh registry");

        // The shape a restored snapshot can carry: counter behind contents.
        reg.next_id = id;

        let err = reg
            .mint(
                second,
                crate::socialfi::NftMint::public(cid.digest, cid, None),
                1,
            )
            .expect_err("minting onto a live id must be refused");
        assert!(
            matches!(err, NftError::DuplicateId),
            "the refusal must name the collision, got: {err:?}"
        );

        // And the first owner still holds it. Without the refusal, `get_nft`
        // would name `second` here while `ownership` still lists the id under
        // `first`.
        assert_eq!(
            reg.get_nft(id)
                .expect("the original NFT must survive")
                .owner,
            first,
            "a refused mint must not have replaced the existing record"
        );
        reg.burn(id, &first)
            .expect("the original owner must still be able to burn it");
    }

    /// The refusal must stay narrow, or it is a ban on minting.
    #[test]
    fn consecutive_mints_still_work() {
        let mut reg = NftRegistry::new();
        let owner = Address::from([3u8; 32]);
        let cid = crate::bud::ContentId::from_public_digest([0xCD; 32], 0);

        let a = reg
            .mint(
                owner,
                crate::socialfi::NftMint::public(cid.digest, cid, None),
                0,
            )
            .expect("first mint");
        let b = reg
            .mint(
                owner,
                crate::socialfi::NftMint::public(cid.digest, cid, None),
                1,
            )
            .expect("second mint");
        assert_ne!(a, b, "an incrementing counter must keep producing new ids");

        // Burning frees the map entry but not the id: the counter has moved
        // past it, so a later mint does not land there either.
        reg.burn(a, &owner).expect("owner may burn");
        let c = reg
            .mint(
                owner,
                crate::socialfi::NftMint::public(cid.digest, cid, None),
                2,
            )
            .expect("mint after burn");
        assert!(c > b, "ids must not be reused after a burn");
    }

    #[test]
    fn socialfi_nft_burn_needs_owner() {
        let mut reg = NftRegistry::new();
        let owner = Address::from([0x11; 32]);
        let intruder = Address::from([0x22; 32]);
        let bud_cid = crate::bud::content_id::ContentId::public(b"socialfi-media");
        let cid = ContentId::from_public_digest(bud_cid.digest, 0);
        let id = reg
            .mint(
                owner,
                crate::socialfi::NftMint::public(cid.digest, cid, Some("creator".into())),
                5,
            )
            .unwrap();
        let before = reg.root();

        let err = reg
            .burn(id, &intruder)
            .expect_err("non-owner burn must be refused");
        assert!(matches!(err, NftError::NotOwner));
        assert_eq!(reg.root(), before);
        assert_eq!(reg.get_nft(id).unwrap().owner, owner);

        let burned_cid = reg.burn(id, &owner).expect("owner burn succeeds");
        assert_eq!(burned_cid, cid);
        assert!(reg.get_nft(id).is_none());
        assert!(!reg.ownership.contains_key(&owner));
    }

    #[test]
    fn transfer_refuses_recipient_at_max_nfts_per_owner() {
        let mut reg = NftRegistry::new();
        let sender = Address::from([0x31; 32]);
        let recipient = Address::from([0x32; 32]);
        let cid = ContentId::from_public_digest([0xEF; 32], 0);
        let id = reg
            .mint(
                sender,
                crate::socialfi::NftMint::public(cid.digest, cid, None),
                1,
            )
            .expect("mint succeeds");

        let cap = u64::try_from(MAX_NFTS_PER_OWNER).expect("cap fits u64");
        reg.ownership
            .insert(recipient, (100..100 + cap).collect::<Vec<u64>>());
        let before = reg.root();

        let err = reg
            .transfer(id, &sender, recipient)
            .expect_err("recipient at MAX_NFTS_PER_OWNER must refuse incoming transfer");
        assert!(matches!(err, NftError::TooManyNfts));
        assert_eq!(reg.root(), before);
        assert_eq!(reg.get_nft(id).expect("nft remains live").owner, sender);

        // Self-transfer does not increase the holder's count and still succeeds at the cap.
        let mut at_cap: Vec<u64> = (200..200 + cap - 1).collect();
        at_cap.push(id);
        reg.ownership.insert(sender, at_cap);
        reg.transfer(id, &sender, sender)
            .expect("self-transfer at cap must succeed");
        assert_eq!(
            reg.ownership.get(&sender).map(Vec::len),
            Some(MAX_NFTS_PER_OWNER)
        );
    }

    #[test]
    fn mint_and_add_tag_refuse_control_and_bidi_format_characters() {
        let mut reg = NftRegistry::new();
        let owner = Address::from([0x61; 32]);
        let cid = crate::bud::ContentId::from_public_digest([0x62; 32], 0);
        assert!(matches!(
            reg.mint(
                owner,
                crate::socialfi::NftMint::public(cid.digest, cid, Some("alice\u{202E}bob".into())),
                1
            ),
            Err(NftError::InvalidName)
        ));
        assert!(matches!(
            reg.mint(
                owner,
                crate::socialfi::NftMint::public(cid.digest, cid, Some("null\0name".into())),
                1
            ),
            Err(NftError::InvalidName)
        ));
        assert!(matches!(
            reg.mint(
                owner,
                crate::socialfi::NftMint::public(cid.digest, cid, Some("   ".into())),
                1
            ),
            Err(NftError::InvalidName)
        ));
        let id = reg
            .mint(
                owner,
                crate::socialfi::NftMint::public(cid.digest, cid, Some("alice".into())),
                1,
            )
            .expect("clean author name mints");
        assert!(matches!(
            reg.add_tag(id, "art\u{2066}spoof".into()),
            Err(NftError::InvalidTag)
        ));
        assert!(matches!(
            reg.add_tag(id, "bad\ntag".into()),
            Err(NftError::InvalidTag)
        ));
        reg.add_tag(id, "generative".into()).expect("valid tag");
    }

    #[test]
    fn a_sealed_nft_record_reveals_no_type_name_or_tag() {
        let mut reg = NftRegistry::new();
        let owner = Address::from([0x71; 32]);
        let key = crate::bud::ContentKey([0x72; 32]);
        let body = b"a private diary entry, tagged and named inside the object";
        let full = crate::bud::ContentId::sealed(&key, body);
        // The sealed content id as an object record holds it: a keyed digest
        // and no length.
        let sealed_cid = crate::bud::ContentId { len: 0, ..full };
        let meta_commitment = [0x73; 32];

        // Sealed metadata over an id that still carries a length, and public
        // metadata over sealed content, are both refused.
        assert!(matches!(
            reg.mint(
                owner,
                NftMint {
                    object: [0x74; 32],
                    content_id: full,
                    meta: NftMeta::Sealed { meta_commitment },
                },
                1
            ),
            Err(NftError::MetaMismatch)
        ));
        assert!(matches!(
            reg.mint(
                owner,
                NftMint::public([0x74; 32], sealed_cid, Some("alice".into())),
                1
            ),
            Err(NftError::MetaMismatch)
        ));

        let id = reg
            .mint(
                owner,
                NftMint {
                    object: [0x74; 32],
                    content_id: sealed_cid,
                    meta: NftMeta::Sealed { meta_commitment },
                },
                1,
            )
            .expect("sealed mint");
        let nft = reg.get_nft(id).unwrap().clone();
        assert_eq!(nft.visibility, NftVisibility::Sealed);
        assert_eq!(nft.content_id.kind, crate::bud::ContentIdKind::Sealed);
        assert_eq!(nft.content_id.len, 0, "no length to guess a type from");
        assert_ne!(nft.content_id.digest, ContentId::public(body).digest);
        assert!(nft.public_meta.is_none());
        assert_eq!(nft.author_name(), None);
        assert_eq!(nft.luminance(), None);
        assert_eq!(nft.meta_commitment, meta_commitment);
        assert_eq!(
            reg.lineage(id).map(crate::bud::lineage::head_of),
            Some(nft.lineage_head)
        );

        // Nothing open can be added to it afterwards, and the refusals leave
        // the registry root where it was.
        let root = reg.root();
        assert!(matches!(
            reg.add_tag(id, "diary".into()),
            Err(NftError::SealedMetadata)
        ));
        assert!(matches!(
            reg.update_luminance(id, 10),
            Err(NftError::SealedMetadata)
        ));
        assert_eq!(reg.root(), root);

        // The record's serialized bytes hold no plaintext from the object.
        let bytes = bincode::serialize(&nft).unwrap();
        for needle in [&b"diary"[..], b"private", b"tagged"] {
            assert!(!bytes.windows(needle.len()).any(|w| w == needle));
        }
    }
}
