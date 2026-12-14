# Light client trust model

This document states what a Budlum light client trusts, what it verifies,
and what it costs a phone to verify it. It answers the second half of (the undocumented trust model); the certificate format that sets the
sizes below is the implementation track's. Every behaviour named here is in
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
checkpoint of the implementation track job 3 and the mitigation of risk R-27 (a long-range
attack that leads a client to a forged chain). `LightClient::new` refuses an
anchor whose hashes are not canonical, because a malformed anchor would
poison every later verification.

The roots of the two lane sets, `LaneSetRoots` (lane A, the stake lane;
lane B, the work lane committee), are pinned out of band the same way, with
`LightClient::with_lane_roots`. A client without pinned lane roots verifies
no checkpoint at all: there is no BLS-only mode.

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
the height, the block hash, the state root, the previous certificate and the
lane set roots; the client checks that the subject names the same header and
state root, that the lane sets it is given hash to the pinned roots, and that
two thirds of lane A weight signed with BPQS over SHAKE-256 and two thirds of <!-- claim:L-FINALITY-01 -->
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
subject commits is never followed.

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
seat bitmap. The LDF half carries one BPQS L5 signature per lane A signer and <!-- claim:L-FINALITY-01 -->
one LMS H10 signature per committee seat; `docs/pq/MEASUREMENTS.md` prints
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
 update the checkpoint (R-27); it does not pick a chain by itself.

## Clients without a node: wallet and phone

The wallet core (`crates/wallet-core`, `ldf`) and the mobile core
(`mobile/core`, `MobileLightClient`) verify dual-lane finality with one set of
rules in `crates/budlum-types` (`ldf`), which links neither the node nor its
storage. The node's tests (`src/light_client/ldf_proof.rs`) build certificates
and deep locks with the node's own code and check that the client recomputes
every digest and accepts and refuses the same records.

What the client stores is an `LdfTrust`: the chain id, the finality policy,
the deep lock interval, the anchor height, the two lane set roots, the digest
of the last deep lock followed (none at genesis) and the work-lane committee
whose bridge the next deep lock needs. `bud_getLdfTrust` returns the trust at
the latest deep lock, or the genesis sets before the first one; the client
confirms it out of band (the genesis file, or the deep lock digest a header it
already trusts carries) before relying on it.

`bud_getLdfCheckpointProof(height)` answers with the certificate and both
lanes' signatures, the two member lists that signed it and, at a deep lock
height, the deep lock's link to the previous one and its bridge.

- `verify_ldf_checkpoint(trust, proof)` accepts a checkpoint only when its
  chain and policy match, both member lists hash to the trusted roots, each
  lane holds two thirds (BPQS over SHAKE-256 for lane A, LMS over SHA-256 for
  lane B), and the height is at or above the anchor.
- `follow_deep_lock(trust, proof)` moves the trust to a deep lock. The deep
  lock must sit at a multiple of the interval above the anchor and name the
  trusted deep lock. Its bridge needs more than a third of the trusted
  committee over `BDLM_DEEP_LOCK_BRIDGE_V1 || previous || subject digest`. The
  first deep lock after genesis carries no bridge and must be certified by the
  genesis sets.
- `MobileLightClient::advance(proof)` runs both. A proof that carries a deep
  lock moves the lane sets first. Nothing moves on an error, and there is no
  way to hand the client a checkpoint someone else verified.

The wallet exposes the same checks as JSON functions
(`verify_ldf_checkpoint_json`, `follow_deep_lock_json`) and through its UniFFI
bindings. The phone app gets them from `mobile/ffi` (`verify_ldf_checkpoint`,
`follow_ldf_deep_lock`).

Limits, stated rather than hidden:

- Between two deep locks the client verifies only checkpoints certified by the
  sets it trusts. A checkpoint after an epoch rotation is refused with
  `SetsNotTrusted` until the client follows the next deep lock.
- A node answers a proof only while it holds the lane sets that signed the
  checkpoint (the current sets, the pending deep lock's, the last deep lock's
  committee). A client that slept past several set changes asks for each deep
  lock while a node still holds it, or re-seeds its trust out of band.
- If the sets rotate before the first deep lock, a client seeded from genesis
  cannot follow that deep lock. It seeds from the first deep lock instead.
