# Standard 4: EVM dual-seal finality (`evm-ldf`)

| Field | Value |
|---|---|
| Status | Published, version 2 |
| Production source | `contracts/external-domain/BudlumFinalityVerifier.sol`, `contracts/lib/BudlumLaneSet.sol`, `src/consensus/ldf/` |
| Vectors | `docs/standards/vectors/dual-seal-v2.json` |

A Budlum checkpoint is final on an EVM chain when **two independent seals** cover it:

1. **Seal A (classical).** At least two thirds of lane A's weight signed the checkpoint
   precommit with BLS12-381 (min-sig: keys in G2, signatures in G1), checked through the
   EIP-2537 precompiles as one aggregate.
2. **Seal B (hash-based).** At least two thirds of the work-lane committee's weight
   signed the checkpoint subject, each member separately, with LMS over SHA-256
   (RFC 8554, `LMOTS_SHA256_N32_W8` with `LMS_SHA256_M32_H5`, `H10`, `H15` or `H20`; a
   public network signs with `H20`).

There is no BLS-only mode, no optimistic window, no fixed attesting key, no ML-DSA path
and no admin key. A height is recorded only when both seals verify, and it is recorded
as `FinalityMode.Hybrid`.

Version 2 replaces version 1, under which no public network ever certified a checkpoint. It
commits the first slot of every lane key, the member's next and standby keys and the BUDL
parameter (`BDLM_LANE_KEY_V2`), moves the subject to `BDLM_LDF_SUBJECT_V2`, fixes the LMS
leaf by the height, takes the `W8` one-time signatures the networks sign with, adds the
header links of a rotation, and publishes the selectors of `submit` and `rotate` over the
canonical signature Solidity hashes (`((uint64,...),...)`; version 1 had the word `tuple` in
it, so its two selectors named no function).

## 1. Hash

Every digest in this standard is `H(f1, ..., fn)`: SHA-256 over, for each field, its
length as a u64 **little-endian** followed by its bytes. Integers inside fields are
little-endian (`le64`, `le32`, `le128`). This is not standard 3's hash (Keccak-256 over
big-endian packing); a verifier picks the hash by the standard, never by guess.

## 2. Lane sets

A lane member is `(id: bytes32, weight: u128 > 0, key, export_key, next, standby)`. `next` is
the key it signs with once the slots of `key` are over, `standby` a key of the other hash
family it signs with once the chain disabled the scheme of `key`; a member may have neither.
A slot is one block height. `era_start` is the slot the first leaves of a key sign.

| Item | Definition |
|---|---|
| BUDL (lane A) key digest | `H("BDLM_LANE_KEY_V2", [0xA0, row], param, root, le64(window), le64(era_start))`, `param` 16 bytes |
| LMS (lane B) key digest | `H("BDLM_LANE_KEY_V2", [0xB0], lms_public_key, le64(era_start))`, the key 56 bytes |
| member leaf | `H("BDLM_LANE_MEMBER_V1", id, le128(weight), key_digest)`, then as further fields and in this order, each only when present: `export_key`; `"next", next_key_digest`; `"standby", standby_key_digest` |
| lane A `export_key` | empty, or the member's 96-byte compressed G2 BLS key; any other length is refused |
| lane B `export_key` | always empty |

A lane root is the keyed Merkle root over `(id, member_leaf)` under the domain
`D = "BDLM_LANE_SET_V1"`, ids strictly increasing (a repeated or unordered id is
refused):

| Node | Definition |
|---|---|
| empty tree | `H(D, [0x02])` |
| leaf | `H(D, [0x00], id, leaf_value)` |
| inner | `H(D, [0x01], left, right)`, pairing left to right |
| odd node | moves up a level unchanged |

The roots of the next epoch's sets are committed by
`next_lane_set_root = H("BDLM_NEXT_LANE_SET_V1", lane_a_root, lane_b_root, seats_root)`
in the lock fields of an epoch's last checkpoint block.

## 3. The subject and the two messages

```text
Subject { chain_id: u64, height: u64, block_hash, lock_hash, state_root,
          prev_certificate, lane_a_root, lane_b_root: bytes32, policy_id: u32 }

subject_digest = H("BDLM_LDF_SUBJECT_V2", le64(chain_id), le64(height), block_hash,
                   lock_hash, state_root, prev_certificate, lane_a_root, lane_b_root,
                   le32(policy_id))

seal B message = "BDLM_LDF_ATTEST_V1" || 0xB0 || subject_digest
seal A message = "BUDLUM_PRECOMMIT_V2" || "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_"
                 || le64(chain_id) || le64(epoch) || le64(height)
                 || lowercase_hex(block_hash)            (64 ASCII bytes)
```

Seal B signs the whole subject, so it binds the state root and both set roots. Seal A
signs the chain's own precommit preimage, so the same BLS signature finalises the block
on Budlum and on the EVM chain; it binds the epoch, which seal B does not.

## 4. Verification

A proof is `(subject, lane_a members, lane_b members, bls quorum, lane B signatures)`.
A verifier must, in this order:

1. require `subject.chain_id` and `subject.policy_id` to be its own, and its trusted sets to
   be within their window (below);
2. recompute both lane roots from the members and require them equal to
   `subject.lane_a_root` / `subject.lane_b_root`, and those equal to the trusted roots;
3. seal A: the signer bitmap carries one bit per lane A member, low bit first, with no
   bit set past the last member; each set bit's member has a 96-byte export key matching
   the supplied uncompressed key; the signed weight `s` and total weight `t` satisfy
   `t > 0 and 3s >= 2t`; the aggregate verifies over the seal A message;
4. seal B: signatures name member indices strictly increasing and in range (a member
   counts once); each verifies with LMS over the seal B message under the member's `key`, or
   under its `next` key when it has one and `height >= next.era_start`, and carries the leaf
   `q = 2 * (height - era_start) + 1` of that key's tree. A standby key signs lane B with BUDL,
   which this standard does not verify: after a chain disables LMS its proofs are refused;
   `t > 0 and 3s >= 2t`;
5. record `rootAtHeight[height] = state_root` with mode `Hybrid`; a second proof for a
   recorded height with a different state root is refused, never overwritten.

A verifier may check the lane B signatures of one subject over several transactions
(`attestLaneB`) and count them together at step 4; nothing is recorded as final by it.

A rotation additionally opens the hash preimage of the block that commits the next sets, the
last checkpoint block of an epoch, and requires its committed `next_lane_set_root` to equal
the root of the next sets it installs. When that checkpoint missed its certificate, a later
one the same sets certified leads back to the block: `links` holds the hash preimages of the
blocks from the certified one down to the one above the committing block, newest first. Each
must hash to the block it stands for: the first to `subject.block_hash`, every later one and
the committing block to the hash the one before it names in field 3 (64 lowercase hex
digits). A link that commits next lane sets itself is refused: the certified block leads to
the newest commitment, never past it to the sets of an earlier epoch.

The trusted sets certify for a window after they were committed. Members that left take their
bonds out after the chain's unbonding period, and from then on they lose nothing by signing a
second history. A verifier therefore keeps `(trusted_since, window)`:

- `window` is fixed when the verifier is made, never zero, and shorter than the unbonding
  period of the Budlum chain (`unbonding_epochs`). `trusted_since` starts as the time of the
  block that committed the first trusted sets.
- A checkpoint, a rotation and an attestation ahead of one are refused when
  `now > trusted_since + window`.
- A rotation sets `trusted_since` to the time of the block that commits the next sets: field 2
  of its preimage, Unix milliseconds as 16 little-endian bytes, or `now` when that is earlier.
  It is never the time of the call: a verifier handed the hand-overs of long ago would trust
  each old set anew.

A verifier nobody rotated in time accepts nothing more. What it recorded stays, and a new one
starts from sets confirmed out of band. Anyone may rotate, once an epoch is enough.

## 5. Read surface

```solidity
enum FinalityMode { None, ClassicalOnly, PostQuantumOnly, Hybrid }   // 0, 1, 2, 3
interface IBudlumFinality {
    function rootAtHeight(uint64 height) external view returns (bytes32);
    function heightFinal(uint64 height) external view returns (bool);
    function latestFinalHeight() external view returns (uint64);
    function finalityModeAtHeight(uint64 height) external view returns (FinalityMode);
}
```

Only `Hybrid` is ever recorded. `ClassicalOnly` and `PostQuantumOnly` stay in the enum
so a reader keeps one ABI; a consumer must treat anything but `Hybrid` as not final.
The vector file derives every selector from the declarations in the tree, so a changed
struct changes the published selector. Its `lane_b_leaves` table gives the leaf a member signs
with at a height, and `null` where it holds no key for the slot.

## 6. What this standard does not claim

That lane A and the work-lane committee are honest, that the trusted genesis roots were
the right ones, or that the EVM host chain itself is final. A consumer that needs those
reads them elsewhere; this standard pins the bytes both seals sign and the rule that
both must hold.
