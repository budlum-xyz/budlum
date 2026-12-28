# Budlum Core Specification (v0.3)

## 1. Multi-Consensus Settlement

Budlum is the **consensus of consensuses**: a hub for heterogeneous consensus domains. It ensures that state transitions across these domains are archived, verified, and settled deterministically.

### 1.1 Registry-First Archival
All domain commitments (headers, state roots, proofs) are first archived in the `DomainCommitmentRegistry`. This ensures that even if a domain is later frozen due to equivocation, the history remains available for audit and replay.

### 1.2 Equivocation Detection
If a domain producer signs two different commitments for the same height/slot, the settlement layer detects this as **equivocation**.
- **Action**: The domain is immediately marked as `Frozen` in the `ConsensusDomainRegistry`.
- **Slashing**: If the domain has an operator bond, the bond is slashed.

### 1.3 Atomic Persistence
Settlement state transitions (Commitment + Domain Height Update + Hash Update) are performed in a single storage batch to prevent partial state corruption during node crashes.

---

## 2. Validator Economics (PoS)

### 2.1 Slashing Evidence
Double-signing evidence consists of two different headers of one height, each sealed with the lane A key of the same validator. The leader round and the parent do not matter: a height has one block leaf of a lane key, and no signer uses it twice.
- **Propagation**: Evidence is gossiped via `NetworkMessage::SlashingEvidence`.
- **Execution**: When evidence is included in a block, the validator's stake is reduced by `slash_ratio_fixed` and they are moved to the `jailed` state.

### 2.2 Validator Fee Income
Validators receive no block or epoch emission. For each included transaction, the producer is credited exactly once with `tx.fee - metabolic_burn`. The signed `max_fee` and `priority_fee` fields are retained only for wire compatibility and must be zero/equal to the flat fee until a versioned fee-market migration is approved.

---

## 3. Network Protocol

### 3.1 Handshake & Sync
On connection, nodes exchange `Handshake` messages. If a peer reports a higher height, a `GetHeaders` request is automatically triggered.

### 3.2 BLS Finality Protocol (v0.3)

The finality protocol uses BLS12-381 signatures for aggregated threshold verification.

#### 3.2.1 BLS Key Management
- `BlsKeypair` (secret key: `Scalar`, public key: 96-byte G2 compressed) is stored in `ValidatorKeys::bls_key`.
- `ConsensusEngine` trait exposes `bls_secret_key() -> Option<Scalar>` and `bls_public_key() -> Option<Vec<u8>>`.
- PoS engine populates BLS keys from `ValidatorKeys`; PoW/PoA return `None`.

#### 3.2.2 Vote Signing
- `sign_bls(sk, msg)` hashes the message to G1 (`hash_to_g1`) and multiplies by the secret key, producing a 48-byte compressed G1 signature.
- `verify_bls_sig(pk, msg, sig)` verifies the pairing: `e(sig, G2_gen) == e(H(msg), pk)`.

#### 3.2.3 Checkpoints and Locked Dual Finality

A checkpoint is every `finality_checkpoint_interval` blocks: 10 on mainnet,
5 on the testnet, 2 on a devnet (`ConsensusParams`,
`src/core/chain_config.rs`; `FINALITY_CHECKPOINT_INTERVAL = 10` is only the
fallback for an unknown chain id).

A checkpoint is final only under Locked Dual Finality (LDF,
`src/consensus/ldf/`): an `LdfCertificate` carries two separately counted
attestations of the same checkpoint subject, and both must reach two thirds.

1. **Lane A (stake lane).** PoS validators sign the checkpoint subject
   (`CheckpointSubject::message`) with BUDL-2 over SHAKE-256; two thirds of
   lane A weight are required.
2. **Lane B (work lane).** The epoch's work-lane committee
   (`min(32, 2 x lane B validators)` seats) signs the same subject with LMS
   over SHA-256; two thirds of the committee seats are required.

   Both lanes sign with hash signatures from two different hash families
   (`src/consensus/ldf/sig.rs`), so breaking one LDF attestation needs a
   break of both SHAKE-256 and SHA-256. There is no BLS or lattice signature
   on this path.
3. **Certificate.** `LdfCertificate::verify` checks both legs against the
   committed lane sets; the highest checkpoint a verified certificate covers
   is `final_height`, which never decreases. Every block between checkpoints
   is locked by the lane B lock leader (T0); an hourly deep lock keeps one
   certificate forever (T2); echo domains raise the grade of a final
   checkpoint but never make one final.

If either lane loses quorum, blocks continue and finality pauses until the
lane returns. A block that none of its lock leaders locked is provisional. When
lane A is silent for `fallback_gap_slots` slots, the lock leaders propose in its
place.

#### 3.2.4 BLS Finality Certificates
The BLS prevote/precommit round is the certificate shape of the PoS and BFT
finality proofs (`FinalityProof::PoS`, `FinalityProof::Bft`) that domains
present to settlement; a BLS `FinalityCert` alone never makes a hub
checkpoint final. Validators sign prevotes (`Blockchain::sign_prevote()`),
then precommits once prevote quorum (2/3 of stake) is observed
(`Blockchain::sign_precommit()`), and `FinalityAggregator::try_produce_cert()`
aggregates the G1 precommit signatures with a signer bitmap.

A precommit locks its signer. If a reorg takes the checkpoint off the chain, the
node casts no prevote for a later checkpoint until the chain holds the locked
one again, finalizes that height or a later one, or two thirds prevote for a
later checkpoint without it (`Blockchain::check_vote_lock()`). Two branches
could otherwise both reach finality without one member signing twice at one
height.

`FinalityCert::verify(snapshot)`:
1. Validates `set_hash` and epoch match.
2. Builds signer list from bitmap, sums voted stake, checks quorum.
3. Aggregates G2 public keys of signers.
4. Verifies BLS pairing: `e(agg_sig, -G2_gen) + e(H(msg), agg_pk) == 0`.

The gossip path: `GossipSub` → `Node` → `ChainHandle::handle_prevote/handle_precommit` → `ChainActor` → `Blockchain::finality_aggregator`.

### 3.3 JSON-RPC API (`bud_`)

The node exposes a standard JSON-RPC 2.0 interface via **two separate listeners** (public + operator).

#### Public Listener (default: `127.0.0.1:8545`)
- Plain HTTP; the shipped mainnet and testnet profiles keep it on loopback behind a TLS-terminating reverse proxy, so the API key never crosses the network in clear text
- API key auth, CORS allowlists, per-IP rate limiting
- Trusted proxy validation (only configured proxies may set `X-Forwarded-For`)
- 10MB body limit, 500 max connections

#### Operator Listener (default: `127.0.0.1:8546`)
- Localhost-only, no auth, no rate limiting
- 50MB body limit, 10 max connections

| Method | Description |
|--------|-------------|
| `bud_chainId` | Returns the chain ID. |
| `bud_blockNumber` | Returns the latest block height. |
| `bud_sendRawTransaction` | Submits a signed transaction (public). |
| `bud_registerConsensusDomain` | **Operator listener only**; legacy management wrapper, refused on the public listener. The domain operator should submit the signed `Settlement::RegisterDomain` transaction through `bud_sendRawTransaction`. |
| `bud_submitVerifiedDomainCommitment` | **Operator listener only**; legacy management wrapper, refused on the public listener. The domain operator should submit the signed `Settlement::SubmitCommitment` transaction through `bud_sendRawTransaction`. |
| `bud_syncing` | Returns true if the node is currently syncing. |
| `bud_health` | Health status: `status`, `blockHeight`, `peerCount`, `syncing`. |
| `bud_nodeInfo` | Node identity: `chainId`, `peerId`, `validatorSetHash`, `rpcMode`. |

---

## 4. Security & Signing

### 4.1 ConsensusSigner Trait
Block signing is abstracted behind the `ConsensusSigner` trait (`src/crypto/signer.rs`):

- **`KeyPairSigner`**: Local Ed25519 material for block/consensus signatures; it may be augmented with BLS and PQ public/signing material for finality.
- **`Pkcs11Signer`**: Hardware Security Module via `cryptoki` (an operator-selected backend, not a claim that testnet has HSM support). It loads the PKCS#11 module, opens a session on the configured slot, authenticates with the token PIN, and signs via CKM_EDDSA.
- **Testnet profile**: `config/testnet.toml` selects the validator key path and `backend = "softhsm"`; it does not promise a generic Ed25519 key-file default. User V5 transactions use ML-DSA-87 account keys and carry their public key in the signed transaction.

Both consensus backends are injected into `PoSEngine` and `PoAEngine` via `with_signer()` constructors.

### 4.2 P2P Security (v0.3)

- **Persistent Identity**: `load_or_generate_identity_key(path)` loads the P2P Ed25519 keypair from disk or generates and saves a new one. Preserves `PeerId` across restarts.
- **Durable Peer Bans**: Banned `PeerId`s are persisted to JSON every 5 minutes and reloaded on startup. Controlled by `persist_banned_peers` in `SecurityConfig`.
- **mDNS Policy**: Mainnet and Testnet disable mDNS; Devnet enables it. Controlled by `mdns_enabled` in `SecurityConfig`.
- **DNS Seeds**: `resolve_dns_seeds(seeds, port)` resolves DNS hostnames to `/ip4/` or `/ip6/` multiaddrs and dials them at startup.

### 4.3 Storage Architecture

The node keeps its chain in one store (`src/persistence/db.rs`), a `sled` database. The state is not in it: a start takes the newest snapshot file and replays the blocks above it (5.2).

- **Prefixes**:
  - `BLOCK:<hash>`: Full block data; on a pruned node, the header alone for old blocks.
  - `BODIES_PRUNED_THROUGH`: The height through which a pruned node holds only headers. Absent on a node that never pruned.
  - `LDF_CERT:<height>`: LDF certificates (both lanes) of checkpoints.
  - `FINALITY_CERT:<height>`: Finality certificates.
  - `GLOBAL_HEADER:<height>`: Global settlement headers.

---

## 5. State Snapshot V2

### 5.1 Format

A V2 snapshot file (`StateSnapshotV2`, `src/chain/snapshot.rs`) is the whole
consensus state at one height, under a digest and a schema version. The version
in force is `CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION`; a file outside the
supported range is refused.

Every leaf of the state root has one of these sources after a restore:

| Leaf | Source |
|---|---|
| accounts tree | carried: balances, nonces, sub-atom balances, program hashes; the tree is rebuilt |
| `consensus_v1` | carried: validators, unbonding queue, epoch, base fee, token parameters, burn and vesting records |
| `bridge_v1`, `message_v1` | recomputed from the carried bridge state and message registry; the root fields of the file are not trusted |
| `settlement_window_v1` | carried |
| `domain_unfreeze_v1`, `domain_tip_reset_v1` | empty: a block fills and drains both queues before its root is taken |
| every other leaf | recomputed from its registry, which the file carries whole |

The indexes the registries keep for lookups (name expiry, alias owners, message
tallies) are not in the file; each is rebuilt from its rows. A new field of the
state does not compile until it is given one of these sources
(`every_state_field_has_a_snapshot_decision`), and a restored state whose root
differs from the root its block committed does not start the node.

### 5.2 Restore
- `AccountState::from_snapshot_v2()` preserves all consensus metadata for replay equivalence.
- Startup takes the newest V2 snapshot that is bound to its own blocks: the genesis, the block at the snapshot height and the state root that block committed. A V1 file holds balances and nonces only and stops the start.
- A snapshot is a file of the node that wrote it. No peer sends one: a node that joins replays the chain, and the old snapshot messages are ignored and count against the peer that sent them.
