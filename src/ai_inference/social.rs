//! What a finalized answer leaves behind: an NFT of the requester.
//!
//! WIRING: wired - the executor calls `ai_output_to_nft` when an
//! `AiInferenceResult` finalizes its request, and writes the data market
//! `DataAsset` record of the answer in the same block. Both are best effort:
//! a refusal here never undoes the answer.

use crate::bud::ContentId;
use crate::core::address::Address;
use crate::socialfi::NftRegistry;

/// Mint an AI inference layer AI output as a public NFT on `SocialFi` (the
/// real `NftRegistry::mint`). `output` is the bytes of the AI inference layer
/// inference response; the `ContentId` is `ContentId::public(output)`. The
/// output is not stored as a B.U.D. object here, so the NFT names it by its
/// content digest.
///
/// # Errors
///
/// Whatever `NftRegistry::mint` refuses, which today is a duplicate id: the
/// registry's counter disagreeing with its own contents. Propagated rather
/// than unwrapped, because minting over a live NFT hands somebody else's
/// asset to this caller.
pub fn ai_output_to_nft(
    registry: &mut NftRegistry,
    owner: Address,
    output: &[u8],
    epoch: u64,
) -> Result<(u64, ContentId), crate::socialfi::NftError> {
    let cid = ContentId::public(output);
    let req = crate::socialfi::NftMint::public(cid.digest, cid, Some("ai-inference".to_string()));
    let nft_id = registry.mint(owner, req, epoch)?;
    Ok((nft_id, cid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socialfi::NftRegistry;

    fn addr(b: u8) -> Address {
        Address([b; 32])
    }

    #[test]
    fn ai_output_mints_real_social_nft() {
        let mut registry = NftRegistry::new();
        let owner = addr(1);
        let (nft_id, cid) = ai_output_to_nft(&mut registry, owner, b"ai-inference-output", 10)
            .expect("a fresh registry has no id to collide with");
        let nft = registry.get_nft(nft_id).expect("the answer was minted");
        assert_eq!(nft.owner, owner);
        assert_eq!(cid, ContentId::public(b"ai-inference-output"));
    }
}
