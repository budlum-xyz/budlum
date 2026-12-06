# Polen: the B.U.D. data market (module README)

The product is called Polen; the code module is `data_market`. The old
`src/pollen/` tree was merged into this one: one module now holds the
listings, the sale flows, the data rights and the read gate.

## Layout

| File | What it holds |
|---|---|
| `mod.rs` | `DataMarketRegistry`: listings of B.U.D. objects and the signed purchase that settles payment and issues a `bud::grants` row |
| `sale.rs` | The two sale flows: the optimistic sale with an online seller and the board-released sale with an offline one |
| `assets.rs` | Base types: `AssetId`, `Signature64`, `GrantId` |
| `data_rights.rs` | `DataAsset`, `AccessGrant`, `SaleAuthorization`, `AiDataInputRef` |
| `offers.rs` | `MarketplaceRegistry`, the registry the chain state holds, and the seller-offer economy |
| `content_gate.rs` | The bridge between a data asset and the B.U.D. bytes behind it |

## Sales

**Online seller, optimistic, no board.**

1. The seller lists the object: its commitment, the price, the digest of the
   sale key and a bond.
2. The buyer pays, and encapsulates a per-sale shared secret to the seller's
   receive key. The encapsulation is drawn from a seed, so the payment is
   locked against a value anyone can recompute once the seed is known.
3. The seller writes the sale key masked with the shared secret. Without the
   secret the value means nothing.
4. The buyer unmasks the key, compares it with the digest and opens the
   content. With no dispute inside the window, the payment goes to the seller.
5. If the key is wrong, the buyer reveals the seed. The chain re-encapsulates,
   checks the encapsulation, unmasks the key and checks it against the digest
   itself: a wrong key refunds the buyer and slashes the seller's bond. A seed
   that does not reproduce the encapsulation, or a key that matches, refuses
   the dispute.

A seller who never answers loses the sale: after the answer deadline the
buyer takes the payment back.

**Offline seller, released by the board.** The seller escrows a `BOARD |
SALE | ONCE` capsule with the Key Release Board when listing. A purchase pays
the seller and consumes that grant with the buyer's ephemeral key; the board
releases the mask once the block is final. A `SALE` board grant is consumed
only through a purchase.

**After a sale** the seller cannot delete or burn the object before its
`sale_lock_until` epoch. The buyer can reseal the content under their own key
and keep it as their own object.

## Data rights

There is one grant system: B.U.D. grant rows decide who opens what. An
`AccessGrant` stands on a live row (`bud_grant_tag`): the chain refuses one
bound to no live row, and an AI read whose row was revoked or ended is
refused. The record itself only narrows the row to a grantee, a read count
and a purpose.

An AI inference request that carries a data-market `AiDataInputRef` is not
admitted without a valid `AccessGrant`. That is an on-chain read prohibition;
it does not by itself keep plaintext from a storage node. Sealed objects and
HPKE key wrapping are what keep the plaintext off every holder.
