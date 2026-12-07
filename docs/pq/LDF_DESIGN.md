# Locked dual finality (LDF): design record

This file records the decisions of the locked dual finality design in English. It is a design
record, not a claim: a sentence becomes citable only through `CLAIMS.md` and only up to the rung
its evidence reaches. Every size and time below is a calculation, not a measurement, and carries
the label **not measured** until `MEASUREMENTS.md` records a number for it.

## 1. The result in one paragraph

Finality on the hub needs two native validator lanes to agree on the same checkpoint. The
signing lane (A) is the proof-of-stake set; it signs with BLS12-381 and with BUDL, a
synchronous hash-based signature on SHAKE-256. The work lane (B) is a separate, bonded committee;
it locks blocks with a sequential SHA-256 delay ladder and attests checkpoints with LMS
(RFC 8554, SHA-256). A checkpoint is final only when both lanes reach `floor(2N/3) + 1` of their
own seat weight and each lane's signature binds the other's state (the mutual lock). There is no
lattice signature on the finality path, no single-lane certificate, and no fixed key with
authority over finality or history. Proof compression of epoch evidence is off at genesis.

Budlum does not claim to be secure against quantum computers. It states which part rests on
which assumption and which part is still unproven. The security of the two lanes' hash-based
signatures is designed to reduce to the second-preimage resistance of two different hash
families (SHAKE-256 and SHA-256). That reduction has not been written or audited.

## 2. Where the code lives

| Structure | Path |
|---|---|
| BUDL (FIPS 205 XMSS layer, SHAKE-256, sign-once store, seed ratchet) | `crates/budl` |
| LMS verifier, signer and counter rule | `src/crypto/lms/` |
| Delay ladder (replaces the PoH engine) | `src/consensus/poh.rs` |
| LDF core: votes, commitment tree, certificate, lock, attestations, deep lock, evidence mode, fork choice, grade, keys, slashing, witness store, work lane | `src/ldf/` |
| Decision-controlled LDF state (lane parameters, evidence mode, proof sets, lane kinds, classical cut-offs, protocol version) | `src/ldf/policy.rs`, held by `GovernanceState::ldf` |
| Scheme registry (rows, burned ids, transition sources) | `src/crypto/scheme.rs` |
| Account authorisation policy and address version 4 | `src/crypto/auth_policy.rs`; wallet derivation version 2 with a separate root in `src/crypto/key_derivation.rs` |
| Work-validator role | `src/registry/role.rs` |
| Dual-lane decision rule | `src/core/governance.rs` (`Proposal::finalize`) |
| Hard guardrails | `src/core/constitution.rs` (`HARD_GUARDRAILS`) |
| Canary puzzles and alarm kinds | `src/security/quantum_canary.rs`, `src/security/alarm_effects.rs` |
| `CoFinality` record | `src/ldf/grade.rs`, re-exported from `src/settlement/universal_finality.rs` |

## 3. Hash families and domain separation

| Use | Family |
|---|---|
| Signing-lane signatures (BUDL), vote commitments, commitment tree, addresses, lock-candidate ranking chain of the signing lane, proof Merkle tree | SHAKE-256 / Keccak |
| Work-lane signatures (LMS), delay ladder, work-lane lock-candidate chain, block and global header digests, state roots | SHA-256 |

Every hashed input is length prefixed and carries a `BDLM_*` domain tag registered in
`src/crypto/domain_tags.rs`. A known structural weakness: the state commitments sit in one family
(SHA-2). A structural SHA-2 break takes the state roots and the work-lane signatures down together.

## 4. BUDL

BUDL stands for Block-bound, Use-once, Derived Leaf. It was called BPQS-2 until 2026-12-06; the
rename changed its domain tags, so nothing signed under the old name verifies under the new one.
It is not BudL, the BudZero programming language.

* Profiles `0x0411` to `0x0414` (tree heights 24, 20, 16, 12); wire signatures of 2952, 2824,
  2696 and 2568 bytes. One era key per tree; management leaves 0 (ownership) and 1 (handover).
* The leaf a signature must use is fixed by the leaf map: validator leaves follow the height and
  phase, account leaves follow the attempt counter. A verifier refuses any other leaf.
* A sign-once store records `(era, leaf, binding)` before a signature is released. A second
  message on a used leaf is refused; a store restored from a backup that is behind the chain is
  refused at open. A seed ratchet erases the seeds of used leaves.
* Only SHAKE-256. The former Poseidon2 research backend is deleted.

## 5. LMS (work lane)

* One registered set: `LMS_SHA256_M32_H20` over `LMOTS_SHA256_N32_W8` (scheme `0x0210`),
  56-byte public key, 1772-byte signature.
* The counter rule: a signature counts only if its counter is at or above the next counter the
  chain recorded for the key. Two signatures under one key and counter over different messages
  are slashing evidence.

## 6. Delay ladder

A sequential SHA-256 chain of `LadderTicks` ticks per lock with `LadderCheckpoints` intermediate
values, so a verifier checks the segments in parallel. The ladder gives order and elapsed-work
evidence; it gives no Sybil resistance. Hardware advantage in sequential hashing shrinks its time
guarantee proportionally (the ratio between the reference and the fastest machine is a
measurement obligation).

## 7. Block lock and fork choice

A lock candidate's rank comes from its SHA-256 hash chain and the epoch seed only. The lock
record binds height, round, rank, sealed digest, ladder start and end, intermediate values, the
signer's work-lane index, its LMS counter and its LMS signature (about 2.4 kB, not measured).
After `ProvisionalMinRound` rounds without a lock, provisional blocks continue the chain; finality
waits, and a catch-up lock closes the provisional section. Fork choice: highest LDF-final
checkpoint, then more locked blocks after it, then lower signing-lane round and lock rank, then
the larger ladder counter, then the smaller hash. A provisional block always loses to a locked
block at the same height.

## 8. The LDF certificate

The existing finality certificate gains: the vote commitment root, the LDF bitmap, the ladder
tip, the attestation list, an evidence field (none, open-blob digest or proof digest) and the
deep-lock flag. Rules:

1. Signing-lane votes travel as 32-byte commitments; the BUDL openings travel on the witness
   channel. A vote whose opening is missing is not counted.
2. Each lane needs `floor(2N/3) + 1` of its own weight. A certificate with one lane only is
   refused.
3. Work-lane attestations bind the signing lane's state; openings bind the commitment root.
4. With BLS enabled, the LDF bitmap is a subset of the BLS bitmap.

## 9. Epoch evidence: open blob or proof

| Mode | What the ledger carries | Who decides |
|---|---|---|
| `Open` (genesis) | The commitment of the open blob of openings; the blob is a sidecar with a lifetime | Local verification |
| `Shadow` | Open blob and a proof, compared | Local verification; a divergence freezes and raises an alarm |
| `Proven` | A proof instead of the blob; deep-lock native signatures continue | The proof |

Why `Open` at genesis: by calculation (not measured) a worst-case epoch proof with the current
Keccak circuit is 6 to 8 MB against about 254 kB of openings it would replace. A move to
`Proven` needs all of the following, and a `Proven` decision carries the digests of the evidence
for each condition the code cannot measure itself:

1. Proof bytes below half the opening bytes they replace.
2. Proving time below half an epoch on one reference machine.
3. Peak memory below the reference bound (testnet default 64 GB).
4. Soundness recomputed with the circuit's real trace length, columns and degree: at least 128
   bits in the proven regime, quantum reading written down.
5. At least `ShadowMinEpochs` shadow epochs without divergence (checked from the state).
6. External audit of circuit and verifier.
7. A dual-lane two-thirds decision (the proposal itself).
8. The recursion criteria of `RECURSION_PLAN.md`.

A proof alarm, a SHAKE/Keccak alarm, or `ProofMissLimit` consecutive epochs without a proof
return `Proven` to `Open` on their own. The deep-lock native archive may be off only in `Proven`.

## 10. Deep lock, bridge rule, light client

Every `DeepLockIntervalSecs` (3600 s, a whole number of epochs) the epoch-end certificate is kept
with its native signatures: the certificate, the signing-lane openings, the work-lane
attestations, both set snapshots, bridge signatures of former members, key handovers in the
interval and the previous deep lock's digest. It is archived as an open B.U.D. object.

Bridge rule: a verifier that trusts the previous deep lock accepts the next one when the next one
carries its own quorum in both lanes and, among its signers, members holding more than one third
of the previous sets' weight in each lane, verified with the keys the previous deep lock recorded
(or through a handover the old key authorised). Without a bridge, the interval's epoch-end blobs
are promoted to the permanent record. The light client follows deep locks through the bridge
rule only; there is no BLS-only path.

## 11. Verifier classes

| Class | Who | What they verify |
|---|---|---|
| D1 | A validator at the tip | Both lanes, every opening |
| D2 | A full node inside the retention window | Certificates, plus `SampleOpenings` sampled openings |
| D3 | A node verifying history | The deep-lock chain |
| D4 | A light client | Deep locks through the bridge rule |

## 12. Degradation and liveness

| Situation | Behaviour |
|---|---|
| Work-lane lock leader silent | Backup ranks, at most `MaxLockRanks` candidates |
| No lock at all | Provisional blocks after `ProvisionalMinRound`; the chain continues, finality waits |
| A lane misses its quorum | No certificate; after `LeakStartCheckpoints` the absent seats' weight leaks by `LeakBps` per checkpoint |
| Classical curves fall (`Isolate`) | BLS leaves finality; only the LDF bitmap counts; Ed25519 leaves account policies |
| Lattice alarm | ML-DSA-87 leaves account policies; the minimum stays met through the hash family |
| SHAKE/Keccak alarm | The signing lane's guarantee is lowered; `Proven` returns to `Open`; the record falls to the work lane's level |
| SHA-2 alarm | The work lane, header digests and state roots are untrusted; exits that need finality stop; a hash change needs a version upgrade |
| Hash-signature alarm (SLH-DSA, BUDL or LMS) | The broken scheme leaves the registry; double-signature slashes are recorded and not executed |
| Proof alarm | `Proven` returns to `Open` |

No alarm opens single-lane finality: an alarm lowers the guarantee record and tightens exits.

## 13. Slashing

| Offence | Evidence |
|---|---|
| Double proposal (signing lane) | Two valid openings under one key and proposal leaf for different messages |
| Double prevote or precommit | Two valid openings under one vote leaf for different messages |
| Double lock (work lane) | Two lock signatures for one `(height, round)` over different sealed digests |
| Double attestation | Two attestations for one checkpoint height over different hashes |
| LMS counter reuse | Two signatures under one key and counter over different messages |
| Unbacked attestation | A challenged vote in the bitmap whose opening the attesters cannot produce in time |
| Wrong-kind attestation | Deterministic re-execution |

A double-signature slash executes `SlashExecutionDelayEpochs` after the evidence enters the
ledger, never at once, and is suspended while a hash-signature alarm is active. Evidence does not
expire. Slashing proceeds go where they go today; there is no new pool.

## 14. Keys, handovers and accounts

* Consensus keys: an era key per validator. Registration needs a leaf-0 ownership proof. An
  ordinary handover is authorised by leaf 1 of the old key and must land `KeyChangeDelayEpochs`
  before the era ends; the root key may veto it. An era that ends without a handover suspends the
  seat. An emergency handover needs the root key and takes effect after
  `EmergencyKeyDelayEpochs`.
* Accounts: an `AuthPolicy` lists key entries by role; the address (version 4) is the hash of the
  first policy digest. The network minimum asks for a classical key, a live hash key, an ML-DSA-87
  key and a root key; the hash-family requirement can never be dropped. A policy below the
  minimum is in restricted mode, which admits only policy changes and recovery. Account
  operations have fixed delays and vetoes; device keys carry their own counters.

## 15. Governance

* A proposal passes when the yes weight reaches two thirds of the total in **both** lanes (early
  close; the activation wait starts then). It fails when more than one third votes no in either
  lane, and lapses at its end epoch. There is no 33 percent participation rule.
* New proposal types: scheme status, minimum policy rule, lane parameter (inside coded bounds),
  evidence mode (with evidence digests for `Proven`), proof parameter set, native lane kind (hash
  family derived from the scheme table), classical cut-off (BLS12-381 or Ed25519), protocol
  upgrade, witness and archive parameters.
* Hard guardrails a decision cannot pass: quorum never below two thirds; no single-lane finality;
  native archive off only in `Proven`; work-lane signatures never inside a proof; the minimum
  policy keeps its hash family; no algebraic hash on long-lived paths; no fixed-key finality
  authority; the LDF domain is never disabled; parameters stay inside their coded bounds.
* The DAO is this decision process: its members are the validators of both lanes and its
  authority is two thirds of each. There is no separate token vote, council or treasury.

## 16. Constants (testnet defaults, none measured)

| Constant | Value | Bounds in code |
|---|---|---|
| Work committee seats | 32; at opening `min(32, 2 x work validators)` | 16 to 128 |
| Seats per work validator | 2 | 1 to 4 |
| Ladder ticks | 2^21 | see `src/consensus/poh.rs` |
| Ladder checkpoints | 16 | see `src/consensus/poh.rs` |
| Lock rank timeout | 1000 ms | 250 to 10000 |
| Max lock ranks | 3 | 1 to 8 |
| Provisional minimum round | 2 | 1 to 16 |
| Slash execution delay | 2 epochs | 1 to 64 |
| Leak start | 64 checkpoints | 8 to 4096 |
| Deep-lock interval | 3600 s | 600 to 86400 |
| Work fee share | 2500 bps | 0 to 5000 |
| Work share of consensus payout | 2500 bps | 0 to 5000 |
| Witness retention | 100000 blocks | 10000 to 10000000 |
| Epoch blob lifetime | 1000 epochs | 32 to 1000000 |
| Key change delay | 64 epochs | 4 to 1024 |
| Emergency key delay | 2 epochs | 1 to 64 |
| Shadow minimum | 10000 epochs | 1000 to 1000000 |
| Proof miss limit | 3 | 1 to 64 |
| Sampled openings (D2) | 16 | 4 to 128 |

The authoritative table is `LaneParam::bound` in `src/ldf/params.rs`; this table mirrors it.

## 17. Sizes (128 seats, 86 signers, 32 work seats; not measured)

| Item | Size | Where | Permanent |
|---|---|---|---|
| Signing-lane votes per phase | 128 x 2952 = 377856 bytes | Witness channel | No |
| Certificate core | A few hundred bytes | Ledger | Yes |
| Work-lane attestations | 22 to 32 signatures: 38984 to 56704 bytes | Ledger | For the retention window |
| Block lock | About 2.4 kB | Ledger | For the retention window |
| Epoch-end open blob | About 254 kB | Sidecar, commitment in the ledger | For its lifetime |
| Deep lock | 300 to 350 kB per hour | Archive (open B.U.D. object) | Yes |

## 18. Implementation state

Implemented in this tree with tests: BUDL, LMS, the delay ladder, the LDF core in `src/ldf`,
the scheme registry rows, `AuthPolicy`, the dual-lane decision rule, the guardrails, the new
proposal types and their state, the canary puzzles and alarm rows, the mainnet lane key
types (`src/crypto/mainnet_policy.rs`), the slashing evidence of the two lanes
(`LdfSlashEvidence` in `src/consensus/qc.rs`, feeding the delayed slash queue), the capability
registry with the one acceptance path of a domain commitment (`src/domain/capability.rs`) and
the merge rule (`src/settlement/merge_rule.rs`).

Removed: Anchor V2 with its key ledger and production pipeline, the Root Seal, resealing,
the cold committee and cold wallet, the notary built on anchors and seals, and their context
strings. The state recovery source (`src/domain/pq_canonical.rs`) is bound to the three LDF
levels instead: Polyp is the deep lock, taken only from the start of the chain of deep locks
and through the bridge rule; Ephyra is the LDF certificate; Medusa is the block lock. A level
the chain does not produce yet has no entry, so the recovery tick alarms instead of reverting.

Also removed: the hidden multisig draft of the aggregation layer (64-bit Goldilocks secrets
under Poseidon, below the 256-bit floor and on an algebraic hash), and the machine programs
that verified ML-DSA-87 inside `BudZKVM` together with their chip drafts (the NTT butterfly
chip and its offload driver). The reason is measured: one signature took about twelve million
machine steps, nine tenths of them in `Keccak-f[1600]`, against a prover of about forty thousand
steps a proof, so proof compression of lattice signatures stopped being a target. The tick step
of the aggregation proof tree is named by a label and its objects are verified natively.

The sr25519 VRF is gone from the consensus key registration, the validator record, the seat
fields and the key file. A proposer elects itself only with its leader chain (the hash chain
leader election, HCLE): a genesis validator's chain head is part of its genesis record and active
from the first block, and a later validator registers one with its seat or the leader chain registration transaction.

The global header is version 12 (`src/settlement/global_block.rs`, tag `BDLM_GLOBAL_BLOCK_V12`):
it carries `ldf_root`, `prev_ldf_root`, `final_height`, `finality_policy_id`, `lane_set_roots`,
`deep_lock_digest`, `echo_root`, `sidecar_hash`, `bud_root` and `module_tree_root`; the storage
registry root is gone, `external_intake_root` is a sorted-key Merkle root, and no decoder of an
earlier version remains. The LDF fields are read from the LDF ledger of the settlement registries
(`src/settlement/ldf_ledger.rs`), which keeps the certificate digests of a window, the final height
(it never moves back, and a stored header whose final height moves back is refused), the lane set
roots and the latest deep lock. `echo_root` stays absent until the echo attestations land with the
architecture work.

The block header carries the lock fields (`HeaderLdfFields` in `src/ldf/lock.rs`, `Block::ldf`):
`proposal_commit`, `parent_lock_hash`, `ladder_index`, `ladder_value`, `lane_flags`, and on a
checkpoint block the next epoch's `next_validator_set_hash` and `next_lane_set_root`; the parent
lock rides in the body (`Block::parent_lock`). The block hash seals the fields, the wire carries
both, and every received block passes the header rule (R1, R5, R6, S8): a body lock the header does
not bind or that locks another block is refused, a provisional block needs the provisional round,
and from the first recorded LDF certificate on every block must carry the fields. The former VRF
fields carry the leader chain's eligibility output and reveal and are named for it
(`eligibility_output`, `eligibility_proof`).

Off-ledger data travels in one format, the sidecar (`src/ldf/sidecar.rs`): magic `BLSC`, a
version, the kind (vote opening, epoch-end open blob or deep lock), the chain id, the checkpoint
height and the canonical body, decoded with a bound and refused unless it re-encodes to the same
bytes. The witness channel is the sidecar's gossip topic, `ldf/witness`, which every node joins.
A node keeps an epoch blob only when its commitment is the `sidecar_hash` the LDF ledger recorded
for that checkpoint, for `EpochBlobTtlEpochs`, and a deep lock only when its digest is the one the
ledger recorded; anything the ledger does not bind is ignored and not forwarded, and a sidecar
that does not decode is rejected. Vote openings are carried but not yet kept: first-wins storage
of an unverified opening would let a peer shut out the real one, so they wait for the signing
lane's key registry. The deep-lock archive (`src/settlement/deep_lock_archive.rs`) keeps each
deep lock as an open B.U.D. object (BOF-1, raw codec, public content id) whose content is its
sidecar, refuses a record that does not chain with its archived neighbours, honours the
`native_archive` switch of the evidence mode, survives a restart in the node store, and serves
the object through `bud_getDeepLock`.

Key derivation version 2 (`src/crypto/key_derivation.rs`, mounted in `crates/wallet-core`) serves
the account policy: the transaction keys (Ed25519, ML-DSA-87, one BUDL era master per device, or
a stateless SLH-DSA transaction key) come from one root secret and the SLH-DSA-SHAKE-256s root key
from another, which a wallet may take from a separate seed. A single-seed wallet is allowed and
carries the warning the wallet must show. The wallet derives the first policy and its version-4
address without node code; a node test pins that mirror to `AuthPolicy::digest` and
`AuthPolicy::address_v4`, and both profiles meet the network minimum.

Not yet done, in this order of dependence: the node running both lanes, which also produces the
locks, verifies their signatures against the work-lane committee and writes the LDF ledger; the reduction of the separate
post-quantum handoff committee to the epoch-end certificate; the removal of the ML-DSA-65
validator signature, the ML-DSA quorum certificate blob, the composite signature and `SuiteId`
(replaced by `AuthPolicy`), and with it the version-3 address and the suites, which the account
path of `BDLM/TX/V9` replaces on the executor; the segment attestation of
the aggregation layer on LMS instead of ML-DSA-87, which moves the aggregators to the work lane and
so needs the work-validator role to carry its registered LMS key and counter in the state (an
aggregator key bound only to a local seed would change the aggregator's address at every key
rotation, so no interim scheme is introduced); the producers of the sidecars, which come with the
lanes. Until they land, the chain's finality remains the BLS12-381 certificate with the
ML-DSA-65 quorum certificate blob that `CLAIMS.md` describes, and no document may claim LDF
finality on a running network.

## 19. Known weaknesses

1. The LDF composition has no security proof and no external review.
2. Both lanes are bonded with the same token, run the same client and share the network:
   independence is cryptographic and in the verification path, not economic or in software.
3. The work lane's work gives no Sybil resistance; it is a second bonded committee with order and
   elapsed-work evidence.
4. Stateful signatures carry operational risk. The sign-once store and the chain counters narrow
   it; they do not remove it. An operator running one key on two nodes is slashed.
5. With the current proof stack a proof is larger than the data it compresses; its quantum
   reading is about 64 bits; it is not zero knowledge; there is no recursion.
6. A checkpoint between two deep locks cannot be verified alone from native signatures later.
7. After the retention window a single transaction's authorisation cannot be re-verified.
8. State roots and header digests are SHA-256 only.
9. Two lanes are two halting targets; liveness is more fragile than with one lane.
10. Lock latency is not measured; a 1 s development-network slot may be too short.
11. A validator's hot keys sit on one machine and are stolen together.
12. With a single-seed wallet the AND rule adds nothing against theft.
13. Whoever controls two thirds of both lanes can change everything inside the guardrails.
14. The canary bounty is zero.
15. No testnet default constant has been measured.
16. Key encapsulation (transport, encrypted data) is outside this design.
17. The bridge rule relies on more than one third of the previous committee still being reachable.
18. Weak subjectivity remains: a new node needs a trusted starting digest.
19. A small network is fragile: with 8 + 8 validators at opening, three stopped validators in one
    lane stop finality.
20. The echo grade is extra witness, not a security margin.

## 20. Open authority questions, deliberately left open

Treasury and spending; who changes the guardrails and how (today a version upgrade and the
social layer); the voice of non-validator stakeholders; emergency stop; who publishes client
releases and artefact digests; any founder or company authority (none in this design); who
publishes weak-subjectivity points; persistent mutual veto between lanes (a proposal simply
lapses); canary bounty size; the mainnet value of the work-lane reward share; legal structure;
hardware requirements for mainnet key custody (decided at the external audit).
