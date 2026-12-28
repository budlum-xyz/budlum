# Light client trust model

This document states what a Budlum light client trusts, what it verifies,
and what it costs a phone to verify it. The certificate format sets the
sizes below. Every behaviour named here is in
`src/light_client/mod.rs` unless the section says it is planned.

## The one thing a light client trusts

A light client starts from a single trust anchor, `TrustedCheckpoint`:

| Field | Meaning |
|---|---|
| `height` | A finalized checkpoint height |
| `block_hash` | The block hash at that height, a canonical 64-hex digest |
| `set_hash` | The hash of the validator set that finalized it |

The anchor is not fetched from the network. It arrives out of band, and a
release of the mobile application embeds one: that is the weak-subjectivity
checkpoint and the mitigation of the risk of a long-range
attack that leads a client to a forged chain. `LightClient::new` refuses an
anchor whose hashes are not canonical, because a malformed anchor would
poison every later verification.

The roots of the two lane sets, `LaneSetRoots` (lane A, the stake lane;
lane B, the work lane committee), are pinned out of band the same way, with
`LightClient::with_lane_roots`. A client without pinned lane roots verifies
no checkpoint at all: there is no BLS-only mode. Once the hub has disabled a
lane scheme, its id is part of the pinned trust too (`with_disabled_schemes`,
`budlum-light --disabled-scheme 0x0411`): the members then sign with standby keys
from the other lane's hash family, and an exporter's word is not enough to
count those.

Everything else the client receives (headers, certificates, validator set
snapshots, lane sets) is untrusted input and is checked against the anchor
and the pinned roots.

## What it verifies

### Headers

`LightClient::verify_header_chain` links a run of headers to the anchor by
hash. A header that is not linked to the anchor cannot be the subject of a
checkpoint. Transaction bodies are never downloaded or replayed.

### Checkpoints: both halves at every checkpoint <!-- claim:L-FINALITY-01 -->

A checkpoint is proven by two certificates over the same header, and
`LightClient::verify_checkpoint` takes both.

The BLS half is a `FinalityCert`, a BLS aggregate signature over the
checkpoint by a quorum of the trusted set (BLS12-381 in the min-sig
arrangement: a 48-byte signature in G1, 96-byte public keys in G2, hashed to
the curve per RFC 9380). The client checks, in order:

1. the validator set snapshot is self-consistent: its `set_hash` and total
 stake are recomputed from its member list, so a crafted snapshot cannot
 lower the total and let a minority pass the quorum;
2. the header hashes to itself and is linked to the anchor;
3. the certificate names exactly that header (height and hash);
4. the certificate and the snapshot carry the trusted `set_hash`;
5. the aggregate signature verifies and carries the stake and signer quorum.

The post-quantum half is an `LdfCertificate`. Its subject names the chain, <!-- claim:L-FINALITY-01 -->
the height, the block hash, the state root, the last certificate the chain
held at the end of that block and the lane set roots in force there; the client checks that the subject names the same header and
state root, that the lane sets it is given hash to the pinned roots, and that
two thirds of lane A weight signed with BUDL over SHAKE-256 and two thirds of <!-- claim:L-FINALITY-01 -->
the lane B committee signed with LMS over SHA-256. Each lane verifies in its <!-- claim:L-FINALITY-01 -->
own hash family, so breaking one family does not forge a certificate.

A certificate whose `set_hash` differs from the trusted one is refused. It is
never silently followed.

### Set changes: the lane set root moves on chain

There is no separate handoff certificate. A block names the lane set that
follows it through `next_lane_set_root`, and the LDF certificate of the
checkpoint that carries the change is signed by the outgoing lanes over a
subject that commits the new roots. A client follows the change by
re-pinning the roots the certified subject names; a set change no certified
subject commits is never followed. A client without the header chain takes the
commit from the hand-over a checkpoint proof carries (see the last section).

### Finality reads: a verified inclusion is not finality

A `finality_reads` entry opens one row of the checkpoint's finality certificate
through the global header (`finality_certificate_root`) and an inclusion proof.
The proof says the row is in the certificate the finalized header commits to;
it says nothing about whether the row is final. A row is therefore printed as
`DOMAIN FINALITY VERIFIED` only when its verdict is `Established` and it carries
every binding named by `--require-binds` (`state_root,tx_root,event_root,parent`).
A `Pending` or `Refuted` row refuses the whole read; nothing is printed as
verified. The `binds=` field on each row names what the row carries.

Where the boundary is today: certificate composition already refuses an
`Established` row whose attestation is not covered by its binds, and the light
client recomposes the certificate before any read. So every `Established` row
that passes verification carries all four bindings, and the binding refusal is
a guard for the consumer that becomes observable only if composition is ever
relaxed. A read does not re-derive the adapter evidence behind a row: it trusts the
checkpoint that commits the certificate and checks what that commitment says.

## What it costs a phone

The BLS half costs tens of bytes per checkpoint: one 48-byte G1 point and a
seat bitmap. The LDF half carries one BUDL L5 signature per lane A signer and <!-- claim:L-FINALITY-01 -->
one LMS signature (`W8`, height 20) per committee member that signed; `docs/pq/MEASUREMENTS.md` prints
the exact signature sizes, the certificate bound for 50 to 1000 lane A
signers and the daily traffic, read from the node library. A phone verifies
both halves at every checkpoint it verifies. A phone that only needs a
recent state root verifies one checkpoint against its trust and follows deep
locks once an hour at most. It does not need to verify every checkpoint.

## What it does not do

- It does not execute transactions or recompute state roots. A verified
 checkpoint carries the header's `state_root`; a state proof is checked
 against that root by whoever needs one.
- It does not guarantee data availability. A certificate proves a quorum
 signed a header, not that the block's data can be fetched.
- It does not discover the anchor. If the embedded checkpoint is too old to
 link to the chain the client sees, the client warns and the response is to
 update the checkpoint; it does not pick a chain by itself.

## Clients without a node: wallet and phone

The wallet core (`crates/wallet-core`, `ldf`) and the mobile core
(`mobile/core`, `MobileLightClient`) verify dual-lane finality with one set of
rules in `crates/budlum-types` (`ldf`), which links neither the node nor its
storage. The node's tests (`src/light_client/ldf_proof.rs`) build certificates
and deep locks with the node's own code and check that the client recomputes
every digest and accepts and refuses the same records.

What the client stores is an `LdfTrust`: the chain id, the finality policy,
the deep lock and epoch lengths, the anchor (its height, its two lane set
roots, the digest of the deep lock it is and the work-lane committee whose
bridge the next deep lock needs) and what it learned since: the newest
checkpoint it verified, the lane set roots in force there and the ones that
follow. It also names the lane signature schemes the chain had disabled when
the trust was taken (`disabledSchemes`, absent while there is none).
`bud_getLdfTrust` returns the trust at the latest deep lock, or the
genesis sets before the first one. The first trust must not come from the node
the client then asks: `budlum-light trust --genesis <file>` prints it from the
published genesis file.

### The proofs a node answers

| Call | Answer |
|---|---|
| `bud_getLdfCheckpointProof(height)` | the certificate with both lanes' signatures, the two member lists that signed it, the hand-over that waits at that height and, at a deep lock height, the link to the previous deep lock and its bridge |
| `bud_getLdfRotationProof(after)` | the first certified checkpoint above `after` that hands over the lane sets, or `null` |
| `bud_getModuleProof(tag, height)` | the root of one state module at a certified checkpoint and its path to the state root the certificate signs |
| `bud_bnsGetProof(name, height)` | a name proof against the registry root at that checkpoint |

A hand-over is committed by the last checkpoint block of an epoch: its header
carries `next_lane_set_root`, a digest over the two set roots and the seats
root. The proof carries that header's fields and, when the certificate came at
a later checkpoint, the headers in between, so a missed certificate does not
strand a client.

### A proof file for a reader without a node

```
budlum-light export --rpc <node> --genesis <file> --out proof.json
budlum-light verify --genesis <file> --export proof.json
```

`export` walks from the published genesis (or from a stored `--trust`) to the
newest certified checkpoint and writes the proofs the walk rests on, with the
root of one state module (`--module`, the `.bud` registry by default) under
that checkpoint's state root. `verify` walks the file again and prints the height
and the two roots. It takes the reader's own genesis or trust file, never one
from the export, and refuses a file whose proofs differ in any byte from what
`export` wrote. One number is not proven: `leafCount`, how many modules the
state has. It says which way the path takes, and a wrong one opens the same
module root or none.

### What the client checks

- `verify_ldf_checkpoint(trust, proof)` accepts a checkpoint only when its
  chain and policy match, both member lists hash to roots the trust holds (the
  anchor's, the ones in force, or the ones that wait), each lane holds two
  thirds (BUDL over SHAKE-256 for lane A, LMS over SHA-256 for lane B), and
  the height is at or above the anchor.
- A member may hold three keys, all of them in its leaf: the key it signs
  with, the one of its next era and a standby from the other hash family. The
  client takes a signature only under the first of them whose era holds the
  checkpoint's slot and whose scheme the trust does not list as disabled, and
  only on the finality leaf of that slot.
- A signature by a standby key of a scheme the trust still counts on is
  refused with `SchemeDisabled`. No proof can tell a client that a scheme was
  disabled: a client that believed one would accept the standby of lane B,
  which is from lane A's family, and one broken hash family would forge both
  lanes. After a chain disabled a lane scheme, its clients need a new trust,
  confirmed out of band.
- `follow_checkpoint(trust, proof)` verifies the checkpoint and moves the
  trust with it: the sets that certified it are in force, and the hand-over it
  carries becomes the sets that wait. The hand-over counts only when the
  header chain hashes from the certified block hash to the block that commits
  it, and no header on the way commits sets of its own: a chain that went on
  past the newest commitment would hand the client back to the sets of an
  earlier epoch, whose members have left and have nothing at stake.
- `follow_deep_lock(trust, proof)` moves the anchor to the next deep lock. It
  must sit at a multiple of the interval above the anchor and name the trusted
  deep lock. Its bridge needs more than a third of the trusted committee over
  `BDLM_DEEP_LOCK_BRIDGE_V1 || previous || subject digest`, signed at a slot
  after the deep lock's own, whose leaf each member spent on its attestation.
  The first deep
  lock after genesis carries no bridge and must be certified by the genesis
  sets.
- `adopt_deep_lock(trust, proof)` takes a deep lock the client reached through
  the epochs as its anchor: the sets the client already admits certified it,
  so it needs no bridge.
- `advance(trust, proof)` takes one proof as far as it leads: over the bridge
  of the deep lock it carries, else as a checkpoint the admitted sets
  certified, which then becomes the anchor.
- `MobileLightClient::advance(proof)` runs it. Nothing moves on an error,
  and there is no way to hand the client a checkpoint someone else verified.

`LdfFollower` (`budlum_types::follow`) puts them together. It names the proof
to fetch next and checks each answer: the wanted checkpoint first, then the
deep locks ahead of the anchor (one per interval), then the hand-overs (one
per epoch). It fetches nothing itself, so the command line client, the wallet
core and a browser page walk the chain the same way.

A state module root read with `ModuleProof::verified_root` counts only when it
opens the state root of a checkpoint the client verified. That is how a wallet
gets the `.bud` registry root a name proof is checked against
(`HeaderFollower` in the wallet core).

The wallet exposes the same checks as JSON functions
(`verify_ldf_checkpoint_json`, `follow_checkpoint_json`,
`follow_deep_lock_json`), through its UniFFI bindings and, with the walk, as
`BrowserHeaderFollower` in its WASM build. The phone app gets them from
`mobile/ffi` (`verify_ldf_checkpoint`, `follow_ldf_checkpoint`,
`follow_ldf_deep_lock`).

Limits, stated rather than hidden:

- A trust carries no time, and the client asks for none. Members that left take
  their bonds out after `unbonding_epochs` and then lose nothing by signing a
  second history. A client that comes back after longer than that, or starts
  from genesis, is as safe as the nodes it asks: it should take a fresh trust
  out of band. The contract verifiers on other chains cannot ask anyone, so
  they refuse a set past its window
  (`docs/standards/04-evm-dual-seal-finality.md`, section 4).
- A checkpoint certified by sets the trust does not hold is refused with
  `SetsNotTrusted` until the client followed the hand-overs or a deep lock up
  to it.
- A checkpoint that finalized after melted weight (the offline ladder) carries
  a certificate below two thirds of the full sets. A client does not follow
  the ladder and refuses it with `NoQuorum`; it goes on with the next
  checkpoint that has a full quorum.
- A node answers a hand-over and a deep lock for the heights it holds. A
  pruned node that no longer has them answers nothing, and the client asks
  another one or re-seeds its trust out of band.
- State module roots and name proofs are answered for the newest checkpoints
  only (32, `CHECKPOINT_VIEWS`): a proof of the state now, not of its history.
