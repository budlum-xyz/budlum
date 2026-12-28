# SocialFi / the NFT registry - a module README

**This is SocialFi's own README, as the module-separation rule requires.**
The root `README.md` is only a dashboard; the maturity and risk warnings live
here.

## Status

- **Maturity:** live (the NFT registry plus the boost economy).
- **Code location:** `src/socialfi/`, with `mod.rs` (`NftRegistry`) and
  `types.rs` (`Nft`).
- **Test count:** 16 unit tests in `src/socialfi/mod.rs` and 15 in
  `src/socialfi/nft_folders.rs`. They run inside the core suite; there is no separate module gate.
- **Root:** the records are hashed in pages of 256 consecutive ids, and a page
  keeps its digest until one of its records is written
  (`src/core/paged_map.rs`). Who holds which NFT is read off the records.
- **Snapshot:** `StateSnapshotV2.nft_registry: Option<NftRegistry>` (inside the
  GAP-2 digest).

## The NFT record

An NFT names one B.U.D. object. Its record is
`Nft { id, owner, object, content_id, visibility, meta_commitment,
minted_at_epoch, lineage_head, public_meta }`:

- `object` is the live object commitment and `content_id` the content id that
  object's record holds. The `NftMint` transaction carries only the object and
  the metadata (`NftMintData`); the executor resolves the object (following a
  finalized replacement), reads the content id from its record, and refuses
  an object it does not hold.
- `visibility` is `Sealed` or `Public`. Public metadata (author name, tags and
  luminance) is open in `public_meta`, and `meta_commitment` commits to the
  name and the tags. A sealed NFT has no `public_meta`: its metadata lives in
  the sealed metadata block inside the object, and `meta_commitment` is that
  block's commitment, opaque to the chain.
- Sealed metadata is accepted only over a sealed content id with no length
  (as a sealed object record holds it), and only from the sealed object's
  owner; public metadata only over a public content id. `NftTag` and
  `NftUpdateLight` refuse a sealed NFT.
- `lineage_head` is the newest object of the NFT's lineage, the minted object
  at first.

So a sealed NFT's chain record holds a keyed digest without a length, a
commitment and epochs: no content type, name or tag can be read from it
(`a_sealed_nft_record_reveals_no_type_name_or_tag`).

## Maturity warnings

- **The boost economy.** NftBoost pays 16% of the amount to the NFT's owner
  and destroys the other 84%, which the destroyed-supply counter records; no
  share goes to a pool or a reserve (`TransactionType::NftBoost` in
  `src/execution/executor.rs`, pinned by
  `boost_pays_the_creator_sixteen_percent_and_holds_nothing_back`). `NftBurn` triggers the storage pruning hook
  (`NodeCommand::StoragePrune`).
- **Out of scope for mainnet v1** (debt M10: SocialFi, the app registry and the
  marketplace are all post-launch). `nft_registry` stays empty on mainnet until
  governance activates it.
- **The NftBoost integer overflow** (security review H3) is closed. The guard
  is in `src/execution/executor.rs`: the cost, the creator share and the pool
  share each go through `checked_add`/`checked_mul` and refuse with a
  validation error rather than wrapping.

  Note: an earlier version of this file said the fix used `saturating_mul`.
  That was measured and is wrong - saturating would have silently capped the
  value, which is the opposite of refusing.

## Next

Extending SocialFi, after mainnet. The boost economy model is documented.
