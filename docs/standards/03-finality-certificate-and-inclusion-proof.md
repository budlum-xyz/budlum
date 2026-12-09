# Standard 3: Finality certificate, inclusion proof and the LDF anchor

| Field | Value |
|---|---|
| Status | Draft: the certificate and inclusion proof (parts 1 to 9) are implemented; the decision rules of the locked dual finality anchor (part 10) are implemented as pure functions, and the lanes that produce their inputs are not yet in the tree |
| Domain tags | `BDLM_FINALITY_CERT_V1` (certificate), `BDLM_FINALITY_CERT_ROW_V1` (row), `BDLM_FINALITY_CERT_LEAF_V1`, `BDLM_FINALITY_CERT_NODE_V1`, `BDLM_FINALITY_CERT_EMPTY_V1` (bucket tree) |
| Hash | Keccak-256 (legacy padding `0x01`), **not** SHA3-256 (`0x06`), for the certificate; SHA-256 for the lane set root of part 10 |
| Integer encoding | big-endian for every field in this standard |
| Vectors | published together with the LDF certificate implementation |
| Production source | `src/settlement/universal_finality.rs` |

A `GlobalFinalityCertificate` is Budlum's answer to one question: *at settlement
checkpoint H, what verdict did Budlum record for each consensus domain, and what was the
weakest guarantee across the domains it accepted as final?* It is the object an external
chain, wallet or bridge consumes. Nothing in parts 1 to 9 depends on Budlum's node
internals: the certificate is self-contained and its digest is recomputable from the
rows. Part 10 states how the checkpoint that commits the certificate becomes final.

## 1. Row: one domain's certified verdict

```text
DomainFinalityEntry {
  domain_id              u32     registry identifier
  height                 u64     finalized height the verdict refers to
  checkpoint_height      u64     settlement checkpoint at which the row was sealed
  state_root             bytes32 domain state root the verdict commits to
  adapter_id             string  registered finality adapter identifier, UTF-8
  adapter_version        u32
  finality_proof_hash    bytes32 digest of the verified finality proof bound to this row
  guarantee_backing_hash bytes32 digest of the economic/cryptographic backing anchor
  bond_atoms             u128    escrowed slashable operator bond, in atoms
  binds                  u8      bit set of the commitments this row actually bound
  guarantee              AssuranceBundle (standard 1)
  verdict                Established | Refuted{code:u16} | Pending{reason}
}
```

`row_digest = Keccak256(preimage)` where preimage is the concatenation, in this order:

| # | Bytes | Notes |
|---|---|---|
| 1 | `BDLM_FINALITY_CERT_ROW_V1` | 25 ASCII bytes, no terminator |
| 2 | `domain_id` | u32 BE |
| 3 | `height` | u64 BE |
| 4 | `checkpoint_height` | u64 BE |
| 5 | `state_root` | 32 raw bytes |
| 6 | `len(adapter_id)` | u64 BE, saturating |
| 7 | `adapter_id` | UTF-8, no terminator; length-prefixed so `["ab",""]` cannot collide with `["a","b"]` |
| 8 | `adapter_version` | u32 BE |
| 9 | `finality_proof_hash` | 32 raw bytes |
| 10 | `guarantee_backing_hash` | 32 raw bytes |
| 11 | `bond_atoms` | u128 BE |
| 12 | `binds` | 1 byte; a binding set that is not digested could be widened after composition |
| 13 | guarantee | the 17-byte encoding of standard 1 |
| 14 | verdict | 3 bytes, below |

## 2. Guarantee inside a row

The guarantee is absorbed as the 17-byte canonical encoding of
[standard 1](01-assurance-bundle.md), byte for byte. Tagged fields exist so that two
different guarantees never share a digest, and so that a `ProbabilisticWork{4}` folded
from one domain cannot be replayed as a `DataAvailabilitySampled{4}`.

## 3. Verdict

| Verdict | tag | detail (u16 BE) |
|---|---|---|
| `Established` | 0 | 0 |
| `Refuted{code}` | 1 | the domain's own rejection code, verbatim |
| `Pending{EvidenceMissing}` | 2 | 1 |
| `Pending{AttestationUnbound}` | 2 | 2 |
| `Pending{RuleNotSatisfied}` | 2 | 3 |
| `Pending{BondUnverified}` | 2 | 4 |

`Pending` is a debt with a named cause, never a rejection. A consumer that maps
`Pending` to "false" silently turns a missing measurement into a final no, and the
domain's honest operator is punished for the gap.

## 4. Bucket tree

Rows are partitioned into three buckets by verdict (`Established`, `Pending`,
`Refuted`), each **sorted by `domain_id` ascending**, and each committed by its own
binary tree.

```text
leaf(row)      = Keccak256("BDLM_FINALITY_CERT_LEAF_V1" || row_digest(row))
node(l, r)     = Keccak256("BDLM_FINALITY_CERT_NODE_V1" || l || r)
empty_root     = Keccak256("BDLM_FINALITY_CERT_EMPTY_V1")

depth(n)       = 0                                   if n <= 1
               = 1 + depth(ceil(n / 2))              otherwise

root(rows):
  if rows is empty: return empty_root
  level = [ leaf(r) for r in rows ]
  while len(level) > 1:
      next = []
      for i in steps of 2 over level:
          left  = level[i]
          right = level[i+1] if it exists else level[i]   # odd tail pairs with itself
          next.append(node(left, right))
      level = next
  return level[0]
```

Leaf and node tags differ, so a digest can never be reinterpreted as the other kind of
node. An empty bucket has its own root rather than the all-zero string, because a zero
root is a value an attacker can supply for free.

> **Not the settlement tree.** `src/settlement/commitment_tree.rs` uses SHA-256 with
> `BDLM_MERKLE_NODE_V1` and, for an odd tail, a *promotion* tag
> (`BDLM_MERKLE_ODD_PROMOTE_V1`) instead of self-pairing. Two tree shapes exist on
> purpose: the certificate tree is the one an EVM verifier must reproduce inside a
> `keccak256` opcode, where a promotion tag costs an extra hash for no forgery gain.
> A verifier must pick the shape by the domain tag, never by "the Merkle tree".

## 5. Certificate digest

```text
digest = Keccak256(
    "BDLM_FINALITY_CERT_V1"
 || checkpoint_height          u64 BE
 || established_count          u32 BE
 || pending_count              u32 BE
 || refuted_count              u32 BE
 || established_root           bytes32
 || pending_root               bytes32
 || refuted_root               bytes32
 || (0x00                      if no Established row
    0x01 || guarantee_bytes    otherwise: the folded bundle, 17 bytes)
 || (nothing                   if the certificate carries no co-finality record
    0x01 || co_finality_digest otherwise: 32 bytes, below)
)
```

The trailing co-finality term is absent, not `0x00`, when there is no record, so
every certificate sealed before the record existed keeps its digest byte for byte.
The four preimage lengths (with or without the folded bundle, with or without the
record) are pairwise distinct, so no certificate of one shape hashes as another.

`co_finality_digest` is SHA-256 over length-framed fields
(`hash_fields_bytes`: each field is preceded by its length as a little-endian
`u64`):

```text
co_finality_digest = SHA256(frame("BDLM_CO_FINALITY_V1")
    || frame(leg_0) || frame(leg_1) || ... || frame(tail))

leg  (27 bytes) = source_tag u8 (0 lane, 1 echo)
               || source u32 BE (lane: 0 for A, 1 for B; echo: domain_id)
               || family u8 (StakeQuorum 0, AuthorityQuorum 1, Work 2, Space 3,
                             Validity 4, Underivable 5)
               || group u32 BE (0 is the group of the local lanes)
               || guarantee_bytes (standard 1, 17 bytes)
tail (23 bytes) = grade u8 (standard 4 discriminant, 1..4)
               || lanes_to_double_sign u8 || hash_families_to_forge u8
               || join_work u128 BE || join_population u32 BE
```

A record is accepted only if it re-derives from its own legs: lane A then lane B
in group 0 with their own guarantees, echoes in strictly increasing `domain_id`,
groups numbered in order of first appearance, a grade that follows from the
groups, both break counts equal to 2, and a population equal to the number of
distinct groups. The production source is
`src/ldf/grade.rs` (`CoFinality::for_checkpoint`).

`established_count`, `pending_count`, `refuted_count` are the **bucket sizes**, not a
total. The folded guarantee is the `meet` (weakest link) of every `Established` row, in
`domain_id` order; with no `Established` row it is absent, and the `0x00` byte commits
that absence so an absent bundle cannot be forged as an empty one.

## 6. Composition rules a producer must satisfy

A certificate is rejected, fail-closed, if any of these hold. A consumer that trusts a
certificate it did not re-derive inherits every one of these bugs.

| Rule | Why it is not pedantry |
|---|---|
| rows must be non-empty | an empty certificate proves nothing, and "nothing" is what an attacker wants recorded |
| at most 4096 rows | the registry ceiling; an unbounded set is a memory exhaustion attack on every verifying contract |
| `domain_id` unique | two rows for one domain means two final heights, both "final" |
| one `checkpoint_height` for all rows | a certificate mixing checkpoints claims a verdict about a block that did not exist yet for some domain |
| every `Established` row attests all four commitments | a proof binding the state root but not the event root is not "almost final"; it is a different claim |
| every row's `binds` covers its own attestation claim | a row may not claim a binding it did not compute |
| every `Established` row has `fault_tolerance_bps != 0` | 0 bps tolerated faults means the domain grants no safety at all |

## 7. Inclusion proof

```text
DomainFinalityInclusionProof {
  bucket      Established | Pending | Refuted
  leaf_index  u32   zero-based position inside the sorted bucket
  leaf_count  u32   bucket size
  entry       DomainFinalityEntry
  siblings    [bytes32]   bottom-up, exactly depth(leaf_count) of them
}

verify(proof, expected_bucket_root) -> bool:
  if leaf_count == 0 or leaf_index >= leaf_count:            return false
  if bucket does not match entry.verdict:                      return false
  if len(siblings) != depth(leaf_count):                       return false
  acc = leaf(entry); cursor = leaf_index; width = leaf_count
  for s in siblings:
      odd_tail = (width is odd) and (cursor == width - 1)
      if odd_tail != (s == acc):                               return false
      acc = node(acc, s) if cursor is even else node(s, acc)
      cursor = cursor / 2; width = ceil(width / 2)
  return acc == expected_bucket_root
```

The `odd_tail != (s == acc)` line is the whole point of the shape check. The producer
pairs an odd tail with itself, so a proof must be allowed to repeat the running digest,
but **only** at the last node of an odd-width level. Without it the root of a
three-row bucket also opens as a forged four-row proof that presents the duplicated tail
as a second, distinct position: same root, different set.

## 8. Security properties of the certificate

| Claim | Status |
|---|---|
| Second-preimage resistance of a row digest | reduces to Keccak-256 collision resistance; every field is length-prefixed or fixed-width, and each variable field carries a domain tag |
| A proof for bucket A does not verify against bucket B's root | `verify` re-checks that `bucket` matches the row's verdict; a pending row cannot be presented as established |
| A certificate cannot be extended with an extra domain | counts and the root are inside the digest; adding a row changes the root and the count |
| `Pending` cannot be silently re-read as `Refuted` | both carry distinct tags and a named reason; a rejections-only encoding is not representable |
| The verdicts are *correct* | **not** in scope. This standard proves what Budlum recorded. Whether a domain's own finality rule is sound is the adapter's contract, verified separately before its row exists |
| Liveness and availability of rows | not in scope; a proof is useless without the bucket root, which is why it is anchored in `GlobalBlockHeader::finality_certificate_root` |
| Chain binding | **not inside this digest.** The certificate commits `checkpoint_height`, three bucket roots, three counts and the folded guarantee, but no chain id. Two Budlum networks with an identical checkpoint would produce byte-identical certificates. The chain id is bound one level up, in the header and in the LDF certificate of part 10; a consumer that verifies a certificate *without* checking it came from the chain it is on is trusting a cross-network replay |

## 9. Consuming a certificate from a contract

1. Read the checkpoint's certificate root from `IBudlumFinality` (standard 4), which
   only answers for a checkpoint that is LDF-final (part 10);
2. `require(certificate.digest == expected_cert_digest_from_the_settlement_root_chain)`;
3. `require(proof.verify(bucket_root_of(the_bucket_you_need)))`;
4. `require(entry.domain_id == the_domain_you_are_routing_for)`;
5. act on `entry.verdict`, and on the **bundle**, not on the domain's own claim:
   `guarantee.fault_tolerance_bps` and `slashable_backing` are the numbers that pay you
   when the domain lies.

Step 5 is where a bridge usually dies: it verifies the signature of the attestation and
forwards value, then the attesting domain reorganises because its own guarantee was
`ProbabilisticWork{1}`. Budlum records the weakness in the row precisely so a consumer
cannot accidentally average it away.

## 10. The LDF anchor: how the checkpoint becomes final

The certificate above is committed in a settlement header. That header is final only
under **locked dual finality (LDF)**: two local lanes with separate validator sets,
separate hash families and separate verification paths must each certify it.

| | Lane A: signature lane | Lane B: work lane |
|---|---|---|
| Consensus | Budlum proof-of-stake committee finality (seat based BFT) | sequential delay ladder (SHA-256) plus proof work, bonded quorum |
| Signature | BLS12-381 aggregate | LMS-SHA256 (H20, W8) attestations |
| Quorum | seat quorum `floor(2A/3) + 1` | committee seat quorum `floor(2A/3) + 1` |

### 10.1 Validity of an LDF certificate (all of)

1. Lane A's aggregate reaches the seat quorum of the committee in force for the epoch.
2. Lane B's attestations reach the committee seat quorum, each LMS public key opened
   against the lane set root in force for the epoch.
3. Both mutual-lock fields are present: lane A's certificate binds lane B's attestation
   set and the other way round.
4. A single-lane certificate (only lane A, or only lane B) is **never** valid, in any
   mode. Two "lanes" drawn from the same validator set are one lane.
5. Every vote and attestation binds the chain id, the epoch, the checkpoint height and
   the checkpoint hash. A vote with another chain id is refused.

If any condition fails, the checkpoint is not final. There is no "partially final".

### 10.2 Header fields the anchor reads

| Field | Rule |
|---|---|
| `ldf_root` | digest of this checkpoint's LDF certificate |
| `prev_ldf_root` | equal to the previous header's `ldf_root`; a mismatch rejects the block |
| `final_height` | the highest LDF-final checkpoint; never decreases, and stays below the header's own height, because a block cannot carry the certificate that signs it |
| `finality_policy_id` | names a row of the genesis policy table (below); unknown or missing rejects the block |
| `echo_root` | commitments recorded from echo domains; raises the grade, never required for finality |
| `sidecar_hash` | binds large evidence (attestation lists, opening blobs) carried next to the header, not inside it |
| `next_validator_set_hash` | **only** in the last checkpoint block of an epoch: the next epoch's validator set digest |
| `next_lane_set_root` | **only** in the last checkpoint block of an epoch: SHA-256 Merkle root of the next epoch's lane A seat table and lane B committee |

A leaf of the lane set tree is `(lane, seat index, validator address, BLS or LMS public
key, account public key)`. Both epoch-transition fields are equal to their deterministic
derivation from the state at that block, or the block is invalid; any other block that
carries them is invalid; and every block of epoch `e+1` carries a `validator_set_hash`
equal to the `next_validator_set_hash` of epoch `e`'s last checkpoint block.

The hand-over of the committee **is** the LDF certificate of that block: the outgoing
lanes certify the incoming sets, so there is no separate hand-over signature round, and
a light client follows committee changes from those blocks alone.

### 10.3 Policies and grades

| `finality_policy_id` | Condition | Use |
|---|---|---|
| 1 (base, mandatory) | LDF: lanes A and B | every checkpoint |
| 2 | LDF plus at least one echo from a different family (`DualFamily`) | high-value outbound routes |
| 3 and above | LDF plus registered further echoes (`Triple`, `TripleFamily`) | reserved; the type is open to them |

`FinalityGrade { Dual, DualFamily, Triple, TripleFamily }` only counts independent
confirmations. It never changes standard 1's numbers: the folded guarantee keeps its
weakest-link reversibility, `quantum_posture` and fault tolerance.

### 10.4 Honest security statement

- Reverting an LDF-final checkpoint requires breaking **both** lanes: a slashable
  double signature by more than one third in each lane, or forgery in two separate hash
  families.
- The fault-tolerance percentage does not rise (it stays 3333 bps). Two lanes do not add
  bits or percentage points of security; the grade only counts independent
  confirmations.
- Both lanes are bonded in the same token, run the same client and use the same network.
  Independence is at the level of cryptography and verification path, not economics or
  software.
- Liveness is the joint liveness of both lanes: if one stalls, blocks continue as
  provisional blocks, finality stops, and every exit that requires finality waits.

### 10.5 Where the rules live

`src/ldf/` holds every rule of this part that can be decided from values:
`src/ldf/grade.rs` (lane independence, `CoFinality::for_checkpoint`, the genesis
policy table), and `src/settlement/global_block.rs` (`HeaderChainError` for
`ldf_root`, `prev_ldf_root`, `final_height` and `finality_policy_id` succession).
A merge-level policy check in `src/settlement/merge_rule.rs` is marked
`WIRING: unwired`. `CoFinality::for_checkpoint` groups echoes by intersecting
registered members, derives the grade from those groups and counts collateral once per
group. The epoch-transition fields, `echo_root` and `sidecar_hash` are not yet in the
header, and no lane produces a tally yet; until both exist, no header in the tree is
LDF-final.

## Vectors

The vector file for this standard is published together with the LDF certificate
implementation, and covers: row digests, bucket roots, certificate digests, inclusion
proofs (including the odd-tail shape), composition refusals, and for part 10 an LDF
certificate below either lane's quorum, a single-lane certificate, a wrong chain id, a
wrong `next_lane_set_root`, a committee change after the last checkpoint block of an
epoch, and an old committee certifying a new epoch. Until it is in `vectors/` no
implementation may claim conformance to this standard.
