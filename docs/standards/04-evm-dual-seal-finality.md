# Standard 4: EVM dual-seal finality (`evm-ldf`)

| Field | Value |
|---|---|
| Status | Published, version 1 |
| Production source | `contracts/external-domain/BudlumFinalityVerifier.sol`, `contracts/lib/BudlumLaneSet.sol`, `src/consensus/ldf/` |
| Vectors | `docs/standards/vectors/dual-seal-v1.json` |

A Budlum checkpoint is final on an EVM chain when **two independent seals** cover it:

1. **Seal A (classical).** At least two thirds of lane A's weight signed the checkpoint
   precommit with BLS12-381 (min-sig: keys in G2, signatures in G1), checked through the
   EIP-2537 precompiles as one aggregate.
2. **Seal B (hash-based).** At least two thirds of the work-lane committee's weight
   signed the checkpoint subject, each member separately, with LMS over SHA-256
   (RFC 8554, `LMOTS_SHA256_N32_W4`).

There is no BLS-only mode, no optimistic window, no fixed attesting key, no ML-DSA path
and no admin key. A height is recorded only when both seals verify, and it is recorded
as `FinalityMode.Hybrid`.

## 1. Hash

Every digest in this standard is `H(f1, ..., fn)`: SHA-256 over, for each field, its
length as a u64 **little-endian** followed by its bytes. Integers inside fields are
little-endian (`le64`, `le32`, `le128`). This is not standard 3's hash (Keccak-256 over
big-endian packing); a verifier picks the hash by the standard, never by guess.

## 2. Lane sets

A lane member is `(id: bytes32, weight: u128 > 0, key_digest: bytes32, export_key)`.

| Item | Definition |
|---|---|
| lane A key digest | `H("BDLM_LANE_KEY_V1", [0xA0, row], root, le64(window), le64(era_start))` |
| lane B key digest | `H("BDLM_LANE_KEY_V1", [0xB0], lms_public_key)`, the key 56 bytes |
| member leaf | `H("BDLM_LANE_MEMBER_V1", id, le128(weight), key_digest)`, with `export_key` appended as a fifth field only when it is non-empty |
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

subject_digest = H("BDLM_LDF_SUBJECT_V1", le64(chain_id), le64(height), block_hash,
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

1. require `subject.chain_id` and `subject.policy_id` to be its own;
2. recompute both lane roots from the members and require them equal to
   `subject.lane_a_root` / `subject.lane_b_root`, and those equal to the trusted roots;
3. seal A: the signer bitmap carries one bit per lane A member, low bit first, with no
   bit set past the last member; each set bit's member has a 96-byte export key matching
   the supplied uncompressed key; the signed weight `s` and total weight `t` satisfy
   `t > 0 and 3s >= 2t`; the aggregate verifies over the seal A message;
4. seal B: signatures name member indices strictly increasing and in range (a member
   counts once); each verifies with LMS over the seal B message; `t > 0 and 3s >= 2t`;
5. record `rootAtHeight[height] = state_root` with mode `Hybrid`; a second proof for a
   recorded height with a different state root is refused, never overwritten.

A rotation additionally opens the hash preimage of the checkpoint block and requires its
committed `next_lane_set_root` to equal the root of the next sets it installs.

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
struct changes the published selector.

## 6. What this standard does not claim

That lane A and the work-lane committee are honest, that the trusted genesis roots were
the right ones, or that the EVM host chain itself is final. A consumer that needs those
reads them elsewhere; this standard pins the bytes both seals sign and the rule that
both must hold.
