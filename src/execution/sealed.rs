//! Sealed volumes and their NFTs, where the storage registry and the NFT
//! registry change in one step. An account and a one-time owner go through
//! the same functions.

use crate::bud::lane::VolumeRecord;
use crate::bud::registry::{NftId, ObjectKey};
use crate::bud::sealed_volume::{verify_history, BirthProof, Class};
use crate::bud::tx::Applied;
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::error::{BudlumError, BudlumResult};
use crate::socialfi::nft_folders::derive_bud_nft_id;
use crate::socialfi::{NftMeta, NftMint, NftVisibility};

fn refused(e: impl std::fmt::Debug) -> BudlumError {
    BudlumError::validation("bud_refused", format!("{e:?}"))
}

/// Mint the NFT of a volume that `owner` may record; every check of the
/// record has passed.
fn mint_volume_nft(
    state: &mut AccountState,
    owner: [u8; 32],
    key: ObjectKey,
    record: &VolumeRecord,
) -> BudlumResult<NftId> {
    let request = NftMint {
        object: key,
        content_id: crate::bud::content_id::ContentId {
            kind: crate::bud::content_id::ContentIdKind::Sealed,
            digest: record.content_id,
            len: 0,
        },
        meta: NftMeta::Sealed {
            meta_commitment: record.meta_commitment,
        },
    };
    state
        .nft_registry
        .mint(Address::from(owner), request, state.epoch_index)
        .map(derive_bud_nft_id)
        .map_err(|e| BudlumError::validation("nft_mint_refused", e.to_string()))
}

/// `RegisterSealedVolume`: record, mint, bind and name a volume an account
/// pays for.
///
/// # Errors
///
/// What the registries refuse; nothing has changed then.
pub fn store_volume(
    state: &mut AccountState,
    owner: [u8; 32],
    size: Class,
    record: &VolumeRecord,
) -> BudlumResult<Applied> {
    let epoch = state.epoch_index;
    let key = state
        .bud
        .check_paid_volume(&owner, size, record, epoch)
        .map_err(refused)?;
    let nft = mint_volume_nft(state, owner, key, record)?;
    let (key, fee) = state
        .bud
        .register_sealed_volume(owner, size, record, epoch)
        .map_err(refused)?;
    state
        .bud
        .bind_nft(nft, owner, Some(owner), &key)
        .map_err(refused)?;
    Ok(Applied::SealedVolumeStored(key, fee))
}

/// The same for the one-time owner `name`, on the ticket that opened it. No
/// account is opened and no balance is asked for.
///
/// # Errors
///
/// What the registries refuse; nothing has changed then, and the ticket is
/// still good.
pub fn record_volume(
    state: &mut AccountState,
    name: [u8; 32],
    record: &VolumeRecord,
) -> BudlumResult<ObjectKey> {
    let epoch = state.epoch_index;
    let size = state.bud.unused_size(&name).map_err(refused)?;
    let key = state
        .bud
        .check_sealed_volume(&name, size, record, epoch)
        .map_err(refused)?;
    let nft = mint_volume_nft(state, name, key, record)?;
    let key = state
        .bud
        .record_volume(name, record, epoch)
        .map_err(refused)?;
    state
        .bud
        .bind_nft(nft, name, Some(name), &key)
        .map_err(refused)?;
    Ok(key)
}

/// An owner in the history of a sealed item: its digest and its blind.
type Owner = ([u8; 32], [u8; 16]);

/// `IssueSealedNft`: the sealed NFT `item` becomes one of the chain's, with
/// the birth epoch of the volume it was born in. Its metadata commitment is
/// the item itself, so whoever has the item can open what the NFT is.
///
/// # Errors
///
/// A history that does not lead from the volume to the signer, an object
/// that is not the signer's live one, or a second issue.
pub fn issue(
    state: &mut AccountState,
    signer: &Address,
    volume_nft: u64,
    (item, proof, owners): (&[u8; 32], &[u8], &[Owner]),
    object: &ObjectKey,
) -> BudlumResult<u64> {
    let volume = state
        .nft_registry
        .get_nft(volume_nft)
        .filter(|n| n.visibility == NftVisibility::Sealed)
        .ok_or_else(|| refused("no such volume NFT"))?;
    let (commitment, born) = (volume.meta_commitment, volume.minted_at_epoch);
    let proof = BirthProof::decode(proof).map_err(refused)?;
    let now = verify_history(&commitment, item, &proof, owners, |owner| {
        state.bud.sealed_move(owner).copied()
    })
    .map_err(refused)?;
    if now != *signer.as_bytes() {
        return Err(refused("another account has this NFT"));
    }
    let epoch = state.epoch_index;
    let content_id = state
        .bud
        .object(object)
        .filter(|o| o.owner == now)
        .map(|o| o.record.content_id)
        .ok_or_else(|| refused("the signer has no such object"))?;
    let public = content_id.kind == crate::bud::content_id::ContentIdKind::Public;
    let meta = if public {
        NftMeta::Public {
            author_name: None,
            tags: Vec::new(),
        }
    } else {
        NftMeta::Sealed {
            meta_commitment: *item,
        }
    };
    let nft = derive_bud_nft_id(state.nft_registry.next_id);
    state
        .bud
        .can_bind_nft(nft, now, Some(now), object)
        .map_err(refused)?;
    // An owner that moved or issued stops here.
    state
        .bud
        .check_sealed_move(&now, item, epoch)
        .map_err(refused)?;
    let request = NftMint {
        object: *object,
        content_id: crate::bud::content_id::ContentId {
            len: if public { content_id.len } else { 0 },
            ..content_id
        },
        meta,
    };
    let id = state
        .nft_registry
        .mint(*signer, request, born)
        .map_err(|e| BudlumError::validation("nft_mint_refused", e.to_string()))?;
    state
        .bud
        .mark_issued(now, item, &nft, epoch)
        .map_err(refused)?;
    state
        .bud
        .bind_nft(nft, now, Some(now), object)
        .map_err(refused)?;
    Ok(id)
}
