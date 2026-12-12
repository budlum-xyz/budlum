//! B.U.D. `SocialFi` NFT bindings and `nft_folders` registry (Section 5.6).
//! exposed for `SocialFi` transaction execution, RPC handlers, and wallet folder organization.
//!
//! * Every B.U.D. `SocialFi` NFT binds both its [`ContentId`] and its
//!   `object_commitment` ([`ObjectKey`], Section 6.4 Y15).
//! * Minting and burning strictly enforce ownership:
//!   - A caller cannot mint an NFT bound to a third party's sealed object.
//!   - Burning an NFT requires `nft.owner == caller` and decrements the
//!     reference count in [`BudRegistry`] via `burn_reference` / `social_delete`,
//!     so burning one user's NFT never evicts a shared public object while
//!     another owner's NFT still references it.
//! * `nft_folders` organizes owned NFTs into named folders per account.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{NftError, NftMeta, NftMint, NftRegistry, MAX_AUTHOR_NAME_BYTES};
use crate::bud::content_id::{ContentId, ContentIdKind};
use crate::bud::content_ref::{ContentRef, ContentRefError};
use crate::bud::delete::GrantShredAuth;
use crate::bud::registry::{BudRegistry, NftId, ObjectKey, RegistryError};
use crate::core::address::Address;
use crate::core::hash::hash_fields_bytes;

/// Domain tag deriving the 32-byte B.U.D. [`NftId`] from a `SocialFi` `u64` id.
pub const DOMAIN_SOCIALFI_NFT_ID: &[u8] = b"BDLM_BUD_SOCIALFI_NFT_V1";

/// Maximum folders one owner may create.
pub const MAX_FOLDERS_PER_OWNER: usize = 256;

/// Maximum NFTs stored inside a single folder.
pub const MAX_NFTS_PER_FOLDER: usize = 4_096;

/// Maximum UTF-8 byte length of a folder title.
pub const MAX_FOLDER_NAME_BYTES: usize = 64;

/// Global ceiling on NFT folders across all owners.
pub const MAX_TOTAL_NFT_FOLDERS: usize = 1_000_000;

/// Derive the canonical 32-byte [`NftId`] for a `SocialFi` `u64` NFT id.
#[must_use]
pub fn derive_bud_nft_id(socialfi_id: u64) -> NftId {
    hash_fields_bytes(&[DOMAIN_SOCIALFI_NFT_ID, &socialfi_id.to_le_bytes()])
}

/// Errors returned by B.U.D. `SocialFi` NFT bindings and `nft_folders`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SocialFiBudError {
    /// Underlying `SocialFi` NFT error (`NotOwner`, `NotFound`, `InvalidName`, etc.).
    Nft(String),
    /// Referenced `ObjectKey` does not exist in [`BudRegistry`].
    UnknownObject,
    /// Caller attempted to mint against another account's sealed object.
    UnauthorizedSealedObject,
    /// Underlying [`BudRegistry`] binding or burn error.
    Registry(RegistryError),
    /// Invalid `ContentRef`.
    InvalidContentRef(ContentRefError),
    /// Invalid or empty folder name.
    InvalidFolderName,
    /// Folder not found.
    FolderNotFound,
    /// Folder limit exceeded.
    FolderLimitExceeded,
}

impl std::fmt::Display for SocialFiBudError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Nft(msg) => write!(f, "socialfi nft error: {msg}"),
            Self::UnknownObject => f.write_str("unknown B.U.D. object commitment"),
            Self::UnauthorizedSealedObject => {
                f.write_str("caller does not own the target sealed B.U.D. object")
            }
            Self::Registry(e) => write!(f, "bud registry error: {e:?}"),
            Self::InvalidContentRef(e) => write!(f, "invalid ContentRef: {e:?}"),
            Self::InvalidFolderName => f.write_str("invalid folder name"),
            Self::FolderNotFound => f.write_str("nft folder not found"),
            Self::FolderLimitExceeded => f.write_str("nft folder limit exceeded"),
        }
    }
}

impl std::error::Error for SocialFiBudError {}

/// B.U.D. commitment metadata attached to a minted `SocialFi` NFT (Section 6.4 Y15).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudNftCommitment {
    pub id: u64,
    pub nft_id: NftId,
    pub owner: Address,
    pub content_ref: ContentRef,
    pub object_commitment: ObjectKey,
}

/// One user-managed NFT folder (`nft_folders`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftFolder {
    pub folder_id: u64,
    pub owner: Address,
    pub name: String,
    pub nft_ids: Vec<u64>,
}

/// Owner-checked NFT folder registry and B.U.D. `SocialFi` bridge.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NftFolderRegistry {
    commitments: BTreeMap<u64, BudNftCommitment>,
    folders: BTreeMap<u64, NftFolder>,
    owner_folders: BTreeMap<Address, Vec<u64>>,
    next_folder_id: u64,
}

impl NftFolderRegistry {
    /// Create an empty `nft_folders` and B.U.D. commitment registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Look up the B.U.D. commitment record for a minted `SocialFi` NFT.
    #[must_use]
    pub fn commitment(&self, id: u64) -> Option<&BudNftCommitment> {
        self.commitments.get(&id)
    }

    /// Look up a folder by `folder_id`.
    #[must_use]
    pub fn folder(&self, folder_id: u64) -> Option<&NftFolder> {
        self.folders.get(&folder_id)
    }

    /// Mint a `SocialFi` NFT bound to a registered B.U.D. object.
    /// exposed for `SocialFi` mint transaction execution and RPC handlers.
    ///
    /// The NFT names the live object and carries the content id its record
    /// holds; the caller supplies only the metadata. Sealed metadata needs a
    /// sealed object the caller owns, public metadata a public object.
    /// Increments the object's on-chain reference count via
    /// [`BudRegistry::bind_nft`].
    ///
    /// # Errors
    ///
    /// Returns [`SocialFiBudError`] if ownership, metadata, or binding fails.
    pub fn mint_bud_nft(
        &mut self,
        nft_reg: &mut NftRegistry,
        bud_reg: &mut BudRegistry,
        caller: Address,
        object_commitment: ObjectKey,
        epoch: u64,
        meta: NftMeta,
    ) -> Result<BudNftCommitment, SocialFiBudError> {
        if let NftMeta::Public { author_name, .. } = &meta {
            if author_name
                .as_ref()
                .is_some_and(|n| n.is_empty() || n.len() > MAX_AUTHOR_NAME_BYTES)
            {
                return Err(SocialFiBudError::Nft(NftError::InvalidName.to_string()));
            }
        }
        let (live_key, cid, owner_addr) = {
            let (live_key, obj) = bud_reg
                .resolve_live_object(&object_commitment)
                .ok_or(SocialFiBudError::UnknownObject)?;
            (live_key, obj.record.content_id, obj.owner)
        };
        if cid.kind == ContentIdKind::Sealed && owner_addr != caller.0 {
            return Err(SocialFiBudError::UnauthorizedSealedObject);
        }
        let request = NftMint {
            object: live_key,
            content_id: cid,
            meta,
        };
        if !request.fits() {
            return Err(SocialFiBudError::Nft(NftError::MetaMismatch.to_string()));
        }

        // Validate every NFT & B.U.D. precondition before mutating `nft_reg`
        // so failed binds never leave orphaned NFTs minted in `nft_reg`.
        let candidate_id = nft_reg.next_id;
        let candidate_nft_id = derive_bud_nft_id(candidate_id);
        let content_ref = ContentRef::new(cid, live_key, Some(candidate_nft_id))
            .map_err(SocialFiBudError::InvalidContentRef)?;
        bud_reg
            .can_bind_nft(candidate_nft_id, caller.0, Some(caller.0), &live_key)
            .map_err(SocialFiBudError::Registry)?;

        let id = nft_reg
            .mint(caller, request, epoch)
            .map_err(|e| SocialFiBudError::Nft(e.to_string()))?;
        debug_assert_eq!(id, candidate_id);
        let nft_id = derive_bud_nft_id(id);
        bud_reg
            .bind_nft(nft_id, caller.0, Some(caller.0), &live_key)
            .map_err(SocialFiBudError::Registry)?;

        let meta = BudNftCommitment {
            id,
            nft_id,
            owner: caller,
            content_ref,
            object_commitment: live_key,
        };
        self.commitments.insert(id, meta.clone());
        Ok(meta)
    }

    /// Transfer a `SocialFi` NFT to `to`, keeping [`BudRegistry`] ownership
    /// synchronized and removing the transferred id from `caller`'s folders.
    /// exposed for `SocialFi` transfer transaction execution and RPC handlers.
    ///
    /// # Errors
    ///
    /// Returns [`SocialFiBudError`] if `caller` is not the NFT owner or B.U.D.
    /// 3.0 dependency invariants forbid the transfer.
    pub fn transfer_bud_nft(
        &mut self,
        nft_reg: &mut NftRegistry,
        bud_reg: &mut BudRegistry,
        id: u64,
        caller: &Address,
        to: Address,
    ) -> Result<(), SocialFiBudError> {
        let current = nft_reg
            .get_nft(id)
            .ok_or_else(|| SocialFiBudError::Nft(NftError::NotFound.to_string()))?;
        if &current.owner != caller {
            return Err(SocialFiBudError::Nft(NftError::NotOwner.to_string()));
        }
        let nft_id = derive_bud_nft_id(id);
        let has_binding = bud_reg
            .can_transfer_nft_reference(&nft_id, &caller.0, &to.0)
            .map_err(SocialFiBudError::Registry)?;
        nft_reg
            .transfer(id, caller, to)
            .map_err(|e| SocialFiBudError::Nft(e.to_string()))?;
        if has_binding {
            bud_reg
                .transfer_nft_reference(&nft_id, &caller.0, &to.0)
                .map_err(SocialFiBudError::Registry)?;
        }
        if let Some(meta) = self.commitments.get_mut(&id) {
            meta.owner = to;
        }
        if caller != &to {
            if let Some(fids) = self.owner_folders.get(caller).cloned() {
                for fid in fids {
                    if let Some(folder) = self.folders.get_mut(&fid) {
                        folder.nft_ids.retain(|&x| x != id);
                    }
                }
            }
        }
        Ok(())
    }

    /// Burn a `SocialFi` NFT with strict owner verification and B.U.D.
    /// reference release / cryptographic grant shredding.
    /// exposed for `SocialFi` burn transaction execution and RPC handlers.
    ///
    /// # Errors
    ///
    /// Returns [`SocialFiBudError`] if `caller` is not the NFT owner or
    /// reference release fails.
    pub fn burn_bud_nft(
        &mut self,
        nft_reg: &mut NftRegistry,
        bud_reg: &mut BudRegistry,
        id: u64,
        caller: &Address,
        grant_shreds: &[GrantShredAuth],
        epoch: u64,
    ) -> Result<ContentId, SocialFiBudError> {
        let current = nft_reg
            .get_nft(id)
            .ok_or_else(|| SocialFiBudError::Nft(NftError::NotFound.to_string()))?;
        if &current.owner != caller {
            return Err(SocialFiBudError::Nft(NftError::NotOwner.to_string()));
        }
        let meta = self
            .commitments
            .get(&id)
            .cloned()
            .ok_or(SocialFiBudError::UnknownObject)?;

        if meta.content_ref.content_id.kind == ContentIdKind::Sealed || !grant_shreds.is_empty() {
            bud_reg
                .social_delete(&meta.nft_id, &caller.0, grant_shreds, epoch)
                .map_err(SocialFiBudError::Registry)?;
        } else {
            bud_reg
                .burn_reference(&meta.nft_id, &caller.0, epoch)
                .map_err(SocialFiBudError::Registry)?;
        }

        // The last reference of a base others stand on leaves the NFT
        // `Burning`: it stays, out of every folder, until the base's
        // retirement completes and deletes it.
        if !bud_reg.is_burning(&meta.nft_id) {
            nft_reg
                .burn(id, caller)
                .map_err(|e| SocialFiBudError::Nft(e.to_string()))?;
            self.commitments.remove(&id);
        }

        if let Some(fids) = self.owner_folders.get(caller).cloned() {
            for fid in fids {
                if let Some(folder) = self.folders.get_mut(&fid) {
                    folder.nft_ids.retain(|&x| x != id);
                }
            }
        }
        Ok(meta.content_ref.content_id)
    }

    /// Create a named NFT folder owned by `caller`.
    /// exposed for wallet SDK and `SocialFi` `nft_folders` RPC handlers.
    ///
    /// # Errors
    ///
    /// Returns [`SocialFiBudError`] if the name or folder count is out of bounds.
    pub fn create_folder(&mut self, caller: Address, name: &str) -> Result<u64, SocialFiBudError> {
        if caller == Address::zero() {
            return Err(SocialFiBudError::Nft(NftError::NotOwner.to_string()));
        }
        let trimmed = name.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_FOLDER_NAME_BYTES
            || trimmed.chars().any(super::is_disallowed_metadata_char)
        {
            return Err(SocialFiBudError::InvalidFolderName);
        }
        if self.folders.len() >= MAX_TOTAL_NFT_FOLDERS
            || self
                .owner_folders
                .get(&caller)
                .is_some_and(|list| list.len() >= MAX_FOLDERS_PER_OWNER)
        {
            return Err(SocialFiBudError::FolderLimitExceeded);
        }
        let folder_id = self.next_folder_id;
        let next_folder_id = self
            .next_folder_id
            .checked_add(1)
            .ok_or(SocialFiBudError::FolderLimitExceeded)?;
        if self.folders.contains_key(&folder_id) {
            return Err(SocialFiBudError::FolderLimitExceeded);
        }
        self.next_folder_id = next_folder_id;
        self.folders.insert(
            folder_id,
            NftFolder {
                folder_id,
                owner: caller,
                name: trimmed.to_string(),
                nft_ids: Vec::new(),
            },
        );
        self.owner_folders
            .entry(caller)
            .or_default()
            .push(folder_id);
        Ok(folder_id)
    }

    /// Place an owned NFT into an owned folder.
    /// exposed for wallet SDK and `SocialFi` `nft_folders` RPC handlers.
    ///
    /// # Errors
    ///
    /// Returns [`SocialFiBudError`] if `caller` owns neither the folder nor the NFT.
    pub fn add_nft_to_folder(
        &mut self,
        nft_reg: &NftRegistry,
        caller: &Address,
        folder_id: u64,
        nft_id: u64,
    ) -> Result<(), SocialFiBudError> {
        let nft = nft_reg
            .get_nft(nft_id)
            .ok_or_else(|| SocialFiBudError::Nft(NftError::NotFound.to_string()))?;
        if &nft.owner != caller {
            return Err(SocialFiBudError::Nft(NftError::NotOwner.to_string()));
        }
        let folder = self
            .folders
            .get_mut(&folder_id)
            .ok_or(SocialFiBudError::FolderNotFound)?;
        if &folder.owner != caller {
            return Err(SocialFiBudError::Nft(NftError::NotOwner.to_string()));
        }
        if !folder.nft_ids.contains(&nft_id) {
            if folder.nft_ids.len() >= MAX_NFTS_PER_FOLDER {
                return Err(SocialFiBudError::FolderLimitExceeded);
            }
            folder.nft_ids.push(nft_id);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bud::limits::{BudLimits, Profile};
    use crate::bud::pipeline::prepare_public_upload;

    const P: Profile = Profile {
        id: 0,
        qr_version: 40,
        symbol_size: 128,
        fps: 10,
        k_max: 16,
    };

    fn public_meta(author_name: Option<&str>) -> NftMeta {
        NftMeta::Public {
            author_name: author_name.map(String::from),
            tags: Vec::new(),
        }
    }

    #[test]
    fn socialfi_nft_burn_needs_owner() {
        let alice = Address([1u8; 32]);
        let attacker = Address([2u8; 32]);
        let mut nft_reg = NftRegistry::new();
        let mut bud_reg = BudRegistry::with_full_custodians(4);
        let mut folders = NftFolderRegistry::new();

        let body = b"socialfi post protected against third-party burn".repeat(6);
        let up = prepare_public_upload(
            &body,
            &P,
            &BudLimits::default(),
            crate::bud::pipeline::test_space(&P),
        )
        .unwrap();
        let key = up.record.commitment;
        bud_reg.register_placed(alice.0, up.record, 1, 20).unwrap();

        let alice_nft = folders
            .mint_bud_nft(
                &mut nft_reg,
                &mut bud_reg,
                alice,
                key,
                1,
                public_meta(Some("alice")),
            )
            .unwrap();
        let fid = folders.create_folder(alice, "highlights").unwrap();
        folders
            .add_nft_to_folder(&nft_reg, &alice, fid, alice_nft.id)
            .unwrap();

        // Attacker cannot burn Alice's NFT directly.
        assert!(folders
            .burn_bud_nft(&mut nft_reg, &mut bud_reg, alice_nft.id, &attacker, &[], 2)
            .is_err());

        // Even if attacker mints and burns their own NFT referencing the same public object,
        // Alice's object reference stays live (`references.len() == 1`)!
        let attacker_nft = folders
            .mint_bud_nft(
                &mut nft_reg,
                &mut bud_reg,
                attacker,
                key,
                1,
                public_meta(None),
            )
            .unwrap();
        assert_eq!(bud_reg.object(&key).unwrap().references.len(), 2);
        folders
            .burn_bud_nft(
                &mut nft_reg,
                &mut bud_reg,
                attacker_nft.id,
                &attacker,
                &[],
                2,
            )
            .unwrap();
        assert!(bud_reg.object(&key).is_some());
        assert_eq!(bud_reg.object(&key).unwrap().references.len(), 1);
    }

    #[test]
    fn mint_bud_nft_takes_the_record_content_id_and_refuses_mismatched_meta() {
        let alice = Address([1u8; 32]);
        let mut nft_reg = NftRegistry::new();
        let mut bud_reg = BudRegistry::with_full_custodians(4);
        let mut folders = NftFolderRegistry::new();
        let body = b"the nft carries the content id its record holds".repeat(6);
        let up = prepare_public_upload(
            &body,
            &P,
            &BudLimits::default(),
            crate::bud::pipeline::test_space(&P),
        )
        .unwrap();
        let key = up.record.commitment;
        let cid = up.record.content_id;
        bud_reg.register_placed(alice.0, up.record, 1, 20).unwrap();

        // Sealed metadata over a public object is refused before any state moves.
        let err = folders
            .mint_bud_nft(
                &mut nft_reg,
                &mut bud_reg,
                alice,
                key,
                1,
                NftMeta::Sealed {
                    meta_commitment: [7u8; 32],
                },
            )
            .unwrap_err();
        assert!(matches!(err, SocialFiBudError::Nft(_)));
        assert!(nft_reg.nfts.is_empty());
        assert_eq!(bud_reg.object(&key).unwrap().references.len(), 0);

        let minted = folders
            .mint_bud_nft(&mut nft_reg, &mut bud_reg, alice, key, 1, public_meta(None))
            .unwrap();
        let nft = nft_reg.nfts.get(&minted.id).unwrap();
        assert_eq!(nft.object, key);
        assert_eq!(
            nft.content_id, cid,
            "the record's content id, length included"
        );
        assert_eq!(
            nft_reg.lineage(minted.id).map(crate::bud::lineage::head_of),
            Some(nft.lineage_head)
        );
    }

    #[test]
    fn socialfi_nft_transfer_updates_bud_binding_and_clears_sender_folder() {
        let alice = Address([3u8; 32]);
        let bob = Address([4u8; 32]);
        let mut nft_reg = NftRegistry::new();
        let mut bud_reg = BudRegistry::with_full_custodians(4);
        let mut folders = NftFolderRegistry::new();

        let body = b"transferable socialfi bud nft".repeat(5);
        let up = prepare_public_upload(
            &body,
            &P,
            &BudLimits::default(),
            crate::bud::pipeline::test_space(&P),
        )
        .unwrap();
        let key = up.record.commitment;
        bud_reg.register_placed(alice.0, up.record, 1, 20).unwrap();

        let nft = folders
            .mint_bud_nft(&mut nft_reg, &mut bud_reg, alice, key, 1, public_meta(None))
            .unwrap();
        let fid = folders.create_folder(alice, "owned").unwrap();
        folders
            .add_nft_to_folder(&nft_reg, &alice, fid, nft.id)
            .unwrap();

        folders
            .transfer_bud_nft(&mut nft_reg, &mut bud_reg, nft.id, &alice, bob)
            .unwrap();
        assert_eq!(nft_reg.get_nft(nft.id).unwrap().owner, bob);
        assert_eq!(folders.commitment(nft.id).unwrap().owner, bob);
        assert!(folders.folder(fid).unwrap().nft_ids.is_empty());
        assert_eq!(bud_reg.nft_binding(&nft.nft_id), Some((key, bob.0)));
        assert_eq!(bud_reg.object(&key).unwrap().owner, bob.0);
    }

    #[test]
    fn mint_bud_nft_follows_finalized_replacement() {
        use crate::bud::replace::sign_replace_attestation;
        use std::collections::BTreeMap;

        let alice = Address([6u8; 32]);
        let mut nft_reg = NftRegistry::new();
        let mut bud_reg = BudRegistry::with_full_custodians(4);
        let mut folders = NftFolderRegistry::new();

        let body = b"mint nft pointing at finalized replaced commitment".repeat(4);
        let up = prepare_public_upload(
            &body,
            &P,
            &BudLimits::default(),
            crate::bud::pipeline::test_space(&P),
        )
        .unwrap();
        let old_key = up.record.commitment;
        let validators = [[10u8; 32], [11u8; 32], [12u8; 32]];
        bud_reg
            .register_placed(alice.0, up.record.clone(), 0, 50)
            .unwrap();
        let mut new_rec = up.record;
        new_rec.codec = if new_rec.codec == 0 { 1 } else { 0 };
        new_rec.object_len = new_rec.object_len.saturating_add(1);
        new_rec.commitment = [0xC8; 32];
        let vkeys: BTreeMap<[u8; 32], Vec<u8>> = [10u8, 11, 12]
            .into_iter()
            .map(|v| {
                (
                    [v; 32],
                    crate::validators::operator_public_key(&[v; 32]).unwrap(),
                )
            })
            .collect();
        let atts: Vec<_> = [10u8, 11, 12]
            .into_iter()
            .map(|v| sign_replace_attestation([v; 32], &[v; 32], &old_key, &new_rec).unwrap())
            .collect();
        let new_key = bud_reg
            .replace_object(
                (validators[0], 10_000),
                &old_key,
                new_rec,
                &atts,
                (
                    crate::core::transaction::DEFAULT_CHAIN_ID,
                    2,
                    &vkeys,
                    &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
                ),
            )
            .unwrap();
        bud_reg.ack_all(&new_key);
        assert!(bud_reg.object(&old_key).is_none());

        let minted = folders
            .mint_bud_nft(
                &mut nft_reg,
                &mut bud_reg,
                alice,
                old_key,
                3,
                public_meta(None),
            )
            .expect("minting against replaced commitment must follow redirect");
        assert_eq!(minted.object_commitment, new_key);
        assert_eq!(minted.content_ref.object_commitment, new_key);
        assert_eq!(
            bud_reg.nft_binding(&minted.nft_id),
            Some((new_key, alice.0))
        );
    }

    #[test]
    fn mint_bud_nft_does_not_mutate_nft_registry_when_bind_fails() {
        use crate::bud::limits::{BudLimits, Profile};
        use crate::bud::pipeline::prepare_public_upload;
        use crate::bud::replace::sign_replace_attestation;

        let mut folders = NftFolderRegistry::default();
        let mut nft_reg = NftRegistry::new();
        let mut bud_reg = BudRegistry::with_full_custodians(4);
        let alice = Address([0xA5; 32]);
        let validators = [[10u8; 32], [11u8; 32], [12u8; 32]];

        let p = Profile {
            id: 0,
            qr_version: 40,
            symbol_size: 128,
            fps: 10,
            k_max: 64,
        };
        let up = prepare_public_upload(
            b"atomic mint_bud_nft failure leaves nft_registry clean",
            &p,
            &BudLimits::default(),
            crate::bud::pipeline::test_space(&p),
        )
        .unwrap();
        let old_key = up.record.commitment;
        bud_reg
            .register_placed(alice.0, up.record.clone(), 0, 50)
            .unwrap();
        let mut new_rec = up.record;
        new_rec.codec = if new_rec.codec == 0 { 1 } else { 0 };
        new_rec.object_len = new_rec.object_len.saturating_add(1);
        new_rec.commitment = [0xC9; 32];
        let vkeys: BTreeMap<[u8; 32], Vec<u8>> = [10u8, 11, 12]
            .into_iter()
            .map(|v| {
                (
                    [v; 32],
                    crate::validators::operator_public_key(&[v; 32]).unwrap(),
                )
            })
            .collect();
        let atts: Vec<_> = [10u8, 11, 12]
            .into_iter()
            .map(|v| sign_replace_attestation([v; 32], &[v; 32], &old_key, &new_rec).unwrap())
            .collect();
        bud_reg
            .replace_object(
                (validators[0], 10_000),
                &old_key,
                new_rec,
                &atts,
                (
                    crate::core::transaction::DEFAULT_CHAIN_ID,
                    1,
                    &vkeys,
                    &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
                ),
            )
            .unwrap();

        let err = folders
            .mint_bud_nft(
                &mut nft_reg,
                &mut bud_reg,
                alice,
                old_key,
                2,
                public_meta(None),
            )
            .unwrap_err();
        assert!(matches!(err, SocialFiBudError::Registry(_)));
        assert_eq!(nft_reg.next_id, 0);
        assert!(nft_reg.nfts.is_empty());
        assert!(folders.commitments.is_empty());
    }
}
