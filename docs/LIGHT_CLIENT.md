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

The chain's scheme status registry (which signature families the chain has
enabled or disabled) is also pinned out of band, with
`LightClient::with_scheme_registry`. It is consensus state, not wire data;
without it the client verifies under the genesis statuses, and a family the
chain has since disabled would keep verifying.

Everything else the client receives (headers, certificates, validator set
snapshots, handoff certificates) is untrusted input and is checked against
the anchor.

## What it verifies

### Headers

`LightClient::verify_header_chain` links a run of headers to the anchor by
hash. A header that is not linked to the anchor cannot be the subject of a
checkpoint. Transaction bodies are never downloaded or replayed.

### Checkpoints: BLS at every checkpoint

A checkpoint is proven by a `FinalityCert`, a BLS aggregate signature over
the checkpoint by a quorum of the trusted set (BLS12-381 in the min-sig
arrangement: a 48-byte signature in G1, 96-byte public keys in G2, hashed to
the curve per RFC 9380). `LightClient::verify_checkpoint` checks, in order:

1. the validator set snapshot is self-consistent: its `set_hash` and total
 stake are recomputed from its member list, so a crafted snapshot cannot
 lower the total and let a minority pass the quorum;
2. the header hashes to itself and is linked to the anchor;
3. the certificate names exactly that header (height and hash);
4. the certificate and the snapshot carry the trusted `set_hash`;
5. the aggregate signature verifies and carries the stake and signer quorum.

A certificate whose `set_hash` differs from the trusted one is refused. It is
never silently followed: a set change is handled only by the handoff chain
below.

### Mainnet: the post-quantum half is required <!-- claim:L-FINALITY-01 -->

A client built with `LightClient::for_chain` for the mainnet chain id refuses
a BLS-only checkpoint. It advances only through
`LightClient::verify_hybrid_checkpoint` (the BLS certificate plus the
ML-DSA-65 `QcBlob` of the same signers over the same checkpoint) or through
`LightClient::verify_pq_checkpoint` (the ML-DSA-65 quorum alone, with the same
binding chain and the same stake and count quorum, and no validator counted
twice). On testnet and devnet the BLS certificate alone advances the anchor.

### Set changes: post-quantum handoffs only <!-- claim:L-FINALITY-01 -->

When the validator set changes, `LightClient::follow_handoffs` moves the
trusted `set_hash` along the chain of `HandoffCertificate`s. Each step is
signed by the outgoing set and names the incoming set. Only ML-DSA-65
signatures are checked on this path, so the move holds without trusting BLS:
a quantum adversary that can forge BLS signatures still cannot hand the <!-- claim:L-FINALITY-01 -->
client to a set of its choosing. The epoch randomness that seats each
handoff committee is supplied by the caller from an independent source; a
certificate is not allowed to name its own randomness. The anchor height does
not move during a handoff; the next checkpoint verified over the new set
advances it.

This is the split asks to have written down: **BLS at every
checkpoint, post-quantum signatures at every set change.** On mainnet the <!-- claim:L-FINALITY-01 -->
checkpoint carries the post-quantum half as well. <!-- claim:L-FINALITY-01 -->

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

### Acceptance reads: one external proof, from the header alone

The global header's `external_intake_root` is a sorted-key Merkle root over the
external intake: one leaf for the intake's shared state, one per registered
domain, and one per accepted attestation, keyed by domain, external height and
evidence version (`src/cross_domain/external/intake_root.rs`). An
`acceptance_reads` entry carries proofs that each open one acceptance leaf,
from `bud_getExternalAcceptanceProof`; `LightClient::verify_external_acceptance`
checks the checkpoint, the header opening and the path, and prints
`EXTERNAL ACCEPTANCE VERIFIED` with the external height, state root and evidence
digest. A header with no intake root refuses every proof. The proof shows that
the intake accepted the attestation at that block; whether the attestation's
domain is trustworthy is the domain's profile, which the read does not change.

## What it costs a phone

The sizes below are computed from the signature sizes, not measured. They
assume the implementation track's committee of 128 seats.

| Object | Computation | Size |
|---|---|---|
| ML-DSA-65 signature | FIPS 204 | 3309 bytes |
| BLS aggregate signature | one G1 point, compressed | 48 bytes |
| Seat bitmap | 128 bits | 16 bytes |
| Checkpoint, BLS half | aggregate signature plus bitmap | 64 bytes plus the header fields |
| Checkpoint or handoff, post-quantum, every seat signing | 128 x 3309 | 423 552 bytes (about 420 KB) | <!-- claim:L-FINALITY-01 -->
| Same, at the smallest quorum | (floor(2 x 128 / 3) + 1) x 3309 = 86 x 3309 | 284 574 bytes |

So a testnet phone pays tens of bytes per checkpoint, and the post-quantum <!-- claim:L-FINALITY-01 -->
cost only when the set changes. A mainnet phone pays the post-quantum half at <!-- claim:L-FINALITY-01 -->
every checkpoint it verifies; that is the cost records as high for a
phone, and reducing it (fewer checkpoints verified, or a smaller
post-quantum attestation) belongs to the implementation track together with the certificate <!-- claim:L-FINALITY-01 -->
format.

## What it does not do

- It does not execute transactions or recompute state roots. A verified
 checkpoint carries the header's `state_root`; a state proof is checked
 against that root by whoever needs one.
- It does not guarantee data availability. A certificate proves a quorum
 signed a header, not that the block's data can be fetched.
- It does not discover the anchor. If the embedded checkpoint is too old to
 link to the chain the client sees, the client warns and the response is to
 update the checkpoint (R-27); it does not pick a chain by itself.

## Status in the mobile core

The node's light client above is the reference implementation. The mobile
core (`mobile/core`, the implementation track) must verify with the same types, and the implementation track job 1
moves the handoff and checkpoint certificate types into `crates/budlum-types`
for that (K-4). The move waits for the implementation track, which changes those types (vote V3,
the seat bitmap, the handoff certificate signed by seat holders); moving
them before the format settles would move them twice. Until then the mobile
core carries no checkpoint verifier, and it does not carry one that accepts
everything either.
