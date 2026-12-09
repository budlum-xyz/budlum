# BUDL security argument

Status: an obligation, not a proof. Nothing in this file has been reviewed
by a third party. Every statement is one of PROVEN (follows from a cited
standard or from a computation the tests in this crate repeat), ASSUMED
(named assumption), or OPEN (an obligation with no written proof yet).

## 1. Construction

BUDL (Block-bound, Use-once, Derived Leaf; called BPQS-2 until
2026-12-06) is one tree of the XMSS layer of FIPS 205 (SLH-DSA), SHAKE-256
instantiation, category 5 parameters: `n = 32`, `lg_w = 4`, `len1 = 64`,
`len2 = 3`, `len = 67`. The functions `F`, `H`, `T_l`, `PRF` and the
32-byte address `ADRS` are used exactly as section 11.1 of the standard
defines them. The tree address holds the era number (8 bytes) and the
profile id (4 bytes); the layer address is 0.

Three things differ from SLH-DSA:

1. **Leaf assignment.** The leaf index is a function of the context (a
   height, a checkpoint, a device counter; see `src/leaf_map.rs`). The
   verifier recomputes it and refuses a signature that carries another
   leaf. A leaf is therefore never chosen by the signer.
2. **Leaf seeds.** `PRF` takes the leaf's own seed instead of `SK.seed`.
   Seeds form a SHAKE-256 chain (`src/seed.rs`): the seed of leaf `i + 1` is
   the image of the seed of leaf `i`, and the chain keeps one seed at its
   ratchet position.
3. **Message digest.** The 32-byte digest `D` is the SHAKE-256 image of a
   tag, the randomizer `R`, both halves of the public key, the era, the
   leaf, the length-prefixed context and the 32-byte message. `R` is the
   SHAKE-256 image of a tag, the leaf seed, the era, the leaf, the context
   and the message.

## 2. What the tests hold the code to (PROVEN by repetition)

| Property | Test |
|---|---|
| With every leaf seed set to `SK.seed`, the tree builder at height 8 and layer 7 yields the `PK.root` of SLH-DSA-SHAKE-256s | `tree_builder_reproduces_the_slh_dsa_shake_256s_public_root` |
| The top-layer XMSS signature inside an SLH-DSA signature verifies through the BUDL WOTS+ and path code | `slh_dsa_top_layer_signature_verifies_through_the_budl_path` |
| Wire lengths are 2 568, 2 696, 2 824 and 2 952 bytes | `wire_lengths_are_exact` |
| Wrong leaf, wrong era, wrong context, flipped bytes and cut paths refuse | `verify_refuses_wrong_leaf_era_context_message_and_flipped_bytes` |
| Raising a digit forces a lower checksum digit | `a_digit_raised_with_its_honest_checksum_does_not_verify` |
| No digit vector dominates another, exhaustive count on small shapes | `no_signature_dominates_another_message_exhaustive_count` |
| A used leaf never signs a second message, across a crash, a torn write and a restored backup | `sign_once_returns_the_stored_signature_and_refuses_a_second_message`, `file_store_survives_a_crash_drops_a_torn_tail_and_detects_a_restored_backup` |
| A faulty signature is neither released nor recorded | `a_faulty_signature_is_never_released_or_stored` |
| Leaves below the ratchet cannot be signed | `the_ratchet_makes_old_leaves_unsignable` |

## 3. Single-signature security (replaces the old floor)

The research predecessor of this crate stated a floor of about 2^61 work
for a single signature. That number came from a first-order estimate that
ignored the checksum. With the FIPS 205 checksum, a signature on message
`M` reveals chain positions `d(M)`, and a forgery on `M'` from that
signature alone needs `d(M')_i >= d(M)_i` for every chain `i`. The
checksum makes that impossible for `M' != M` (domination is excluded:
raising any message digit lowers the checksum, and a checksum digit can only
be lowered by inverting `F`). The exhaustive count in the tests confirms
it on shapes small enough to enumerate. PROVEN for the digit arithmetic.

What remains is the hash: a forgery must find a second preimage of `F`
along some chain, a collision of `T_l` or `H`, or a message whose digest
`D` equals a used one. The security of one signature therefore reduces to
the second-preimage resistance of SHAKE-256 in the tweakable-hash model of
the standard. ASSUMED: SHAKE-256 behaves as the tweakable hash the XMSS
reduction of FIPS 205 requires.

## 4. Multi-target separation

Every `F` call is keyed by `PK.seed` and an address that names the era, the
profile, the leaf, the chain and the step. Two chain steps of two keys, or
of two leaves of one key, never hash the same input. This closes the
multi-target attack the research predecessor left open (its chain step
carried only the chain index). PROVEN by construction: the address layout
test pins the bytes.

## 5. Forward security

The seed of a leaf below the ratchet is not stored and cannot be
recomputed: computing it needs a preimage of SHAKE-256. A node taken over
after the ratchet passed a leaf cannot produce a second signature with that
leaf. ASSUMED: preimage resistance of SHAKE-256. The era master chain gives
the same property across eras once the old master is erased.

## 6. Obligations

| Obligation | Status |
|---|---|
| Existential unforgeability under chosen-message attack in the synchronous model, where every leaf is used at most once, adapted from the published reduction for the XMSS layer of FIPS 205 (tweakable hash, WOTS-TW) | OPEN |
| Forward security of the seed chain and the era chain under preimage resistance | OPEN |
| A side-channel review of the signing path | OPEN |
