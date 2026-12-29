![Budlum](assets/budlum-consensus-of-consensuses.png)

Budlum, the Consensus of Consensuses.

𝘖𝘯𝘦 𝘱𝘳𝘰𝘰𝘧. 𝘌𝘷𝘦𝘳𝘺 𝘯𝘦𝘵𝘸𝘰𝘳𝘬.

From SWIFT to mBridge, from Bitcoin to Ethereum, from PoW to PoA, every financial system, every blockchain and every consensus meets in a single provable ground.

[![CI](https://github.com/budlum-xyz/budlum/actions/workflows/ci.yml/badge.svg?branch=consensus-of-consensuses&event=push)](https://github.com/budlum-xyz/budlum/actions/workflows/ci.yml?query=branch%3Aconsensus-of-consensuses+event%3Apush)
[![Tests](https://img.shields.io/badge/tests-6839%20lib-blue)](https://github.com/budlum-xyz/budlum/actions/workflows/ci.yml?query=branch%3Aconsensus-of-consensuses+event%3Apush)
[![Rust](https://img.shields.io/badge/rust-1.97.1-orange?logo=rust)](rust-toolchain.toml)
[![License](https://img.shields.io/badge/license-PolyForm%20Shield%201.0.0-blue)](LICENSE.md)

[Architecture](docs/ARCHITECTURE.md) · [Specification](docs/SPECIFICATION.md) · [Security](docs/SECURITY.md) · [Contributing](docs/CONTRIBUTING.md) · [Türkçe](README.tr.md)

> **Status: Testnet (chain id `45261`).** There is no mainnet. The code has not
> had an independent audit. Testnet state can be reset. Nothing here is
> financial advice or a promise of future value.

## Contents

- [How every consensus joins as a domain](#how-every-consensus-joins-as-a-domain)
- [What makes it different](#what-makes-it-different)
- [How a block becomes final](#how-a-block-becomes-final)
- [Architecture](#architecture)
- [Broad Universal Database](#broad-universal-database)
- [Getting started](#getting-started)
- [Roles](#roles)
- [JSON-RPC](#json-rpc)
- [Engineering standards](#engineering-standards)
- [Security](#security)
- [License](#license)

## How every consensus joins as a domain

This is the first thing Budlum does: it unites consensuses by turning each of
them into a domain. A domain keeps its own consensus; Budlum only asks which
finality proof holds for a fact, never which consensus produced it.

```mermaid
flowchart LR
  subgraph Domains["Domains, each under its own consensus"]
    POW["PoW"]
    POS["PoS"]
    BFT["BFT"]
    POA["PoA"]
  end
  ADP["Finality adapter per domain<br/>verifies the proof"]
  REG["Commitment registry<br/>one GlobalBlockHeader"]
  HUB["Hub checkpoint<br/>Locked Dual Finality"]
  FACT["Facts and binding proofs<br/>value and data move between domains"]
  Domains -->|commitment + finality proof| ADP --> REG --> HUB
  HUB -->|echo under the domain's own finality| Domains
  REG --> FACT
```

1. **Register.** A domain is registered on chain with its consensus kind and
   the finality adapter that will judge it (`SettlementTx::RegisterDomain`).
   External networks use their own door (`TransactionType::ExternalDomain`)
   and an `ExternalFinalityAdapter`. See the
   [domain adapter guide](docs/DOMAIN_ADAPTER_GUIDE.md).
2. **Finalize under its own rules.** The domain produces and finalizes its
   blocks the way its consensus says: work, stake, a BFT quorum or authority. Its producer turns a finalized block into a
   `DomainCommitment`: height, state root and the finality proof.
3. **Carry.** The commitment reaches a hub block as
   `SettlementTx::SubmitCommitment`. The block proposer gathers it, any user
   may carry it, and no bond is needed: the proof decides.
4. **Verify.** The hub runs that domain's adapter ([`src/domain/finality_adapter.rs`](src/domain/finality_adapter.rs))
   and refuses anything it cannot prove. Only a verified commitment enters the
   commitment registry, whose root every `GlobalBlockHeader` commits.
5. **Echo.** The domain writes the hub checkpoint and its LDF certificate
   digest into its own next block (`HubEcho`) and finalizes it under its own
   rules. Each echo raises the checkpoint's finality grade.
6. **Bind.** What a domain finalized becomes a fact. A binding proof ties the
   fact to its domain's finality, so any other domain can use it: a bridge
   mint, a delivered message, a content record. See
   [docs/SETTLEMENT.md](docs/SETTLEMENT.md).

| Consensus | What its adapter checks |
|---|---|
| PoW | header chain, accumulated work and confirmation depth |
| PoS | BLS certificate over the registered stake set |
| BFT | BLS commit certificate over the validator set |
| PoA | signatures of the registered authority set |

Other kinds (ZK, DAG, PoH, proof of space) and external chains connect the
same way, each through its own adapter.

## What makes it different

- **Echoes, not dependencies.** In-tree PoW, BFT and PoA domains, and any
  external chain that wants to, write the hub checkpoint into their own blocks
  and finalize it under their own rules. Each echo raises the checkpoint's
  finality grade. Finality never waits for an echo.
- **Binding without relayers.** Proposers carry domain finality proofs into
  blocks, users can attach proofs to their own transactions, and destination
  chains verify the hub themselves. A bonded relayer is an optional service,
  never a requirement. A bridge mint re-derives
  `bridge_payload_hash(asset_id, amount)` before it credits anything.
- **Locked Dual Finality (LDF).** The hub runs two local lanes. Lane A is
  proof of stake: it proposes blocks and votes on checkpoints. Lane B is a
  proof-of-history work lane: it runs a sequential delay ladder, locks every
  block and attests every checkpoint. No block can be built on until lane B
  has locked it, and no checkpoint is final until two thirds of each lane have
  signed it. To revert a final checkpoint, an attacker must make at least a
  third of *both* lanes double-sign.
- **Broad Universal Database (B.U.D.).** Any data becomes a self-describing
  object, the object becomes plain text, the text becomes a QR video, and the
  QR video becomes the original content again. Content is sealed on your
  device by default and opens only for the people you choose.
- **No custody.** Budlum never holds assets in a vault. Value is bound by
  verifiable locks, atomic swaps or remote accounts.
- **Hash signatures in finality.** Lane A signs with BUDL, Budlum's stateful
  hash signature over SHAKE-256 ([`crates/budl`](crates/budl)), and lane B with LMS over SHA-256, so finality
  stands on two separate hash families; the BLS aggregate is an additional
  component, and finality carries no lattice signature. <!-- claim:L-FINALITY-01 -->
  Accounts sign with Ed25519 *and* ML-DSA-87 *and* a per-device hash
  signature. <!-- claim:L-WALLET-01 --> See [docs/pq](docs/pq/README.md).

## How a block becomes final

| State | Meaning | Typical time on testnet |
|---|---|---|
| `in_block` | Lane A proposed the block and lane B locked it | 3 s |
| `final` | Both lanes signed the checkpoint (LDF certificate) | about 15 to 30 s |
| grade | How many independent consensuses echoed that checkpoint: `dual` (LDF), `dual_family` (plus an echo from another family), `triple`, `triple_family` | BFT and PoA echoes about 15 to 30 s more; PoW after its confirmation depth |

There is no single-lane "final". If a lane loses its quorum, transactions keep
flowing, finality pauses until two thirds of the lane sign again, and operations
that need finality wait. A block that none of its three lane B lock leaders
locked is marked `provisional`; a catch-up lock closes that stretch when the
lane returns. If lane A proposes nothing for a minute, the lock leaders propose
in its place.

Operations that create or release value, delete data or release keys take
effect only at `final`. Releases of 100,000 BUD or more (a bridge unlock, a
payment proof for another chain) also ask for an echo from a different
consensus family; what leaves together is counted together.

Every hour (1,200 blocks on testnet) a **deep lock** keeps the hash signatures
of both lanes permanently, and each deep lock must be signed by more than a
third of the previous one's committee. Light clients follow the deep locks
and check any checkpoint in between on request. There is no fixed anchor key
and no cold council: no key outside the lanes can finalize or rewrite history.
<!-- claim:L-FINALITY-01 -->

## Architecture

```mermaid
flowchart TB
  subgraph Core["Consensus core: Locked Dual Finality"]
    A["Lane A · PoS<br/>propose, vote"]
    B["Lane B · PoH work lane<br/>lock, attest, prove"]
    LOCK["Locked block"]
    LDF["LDF certificate<br/>mutual lock"]
    DEEP["Deep lock · hourly"]
    A --> LOCK
    B --> LOCK
    LOCK --> LDF --> DEEP
  end
  subgraph Domains["Echo domains, each keeps its own consensus"]
    POW["PoW (work)"]
    BFT["BFT (stake quorum)"]
    POA["PoA (authority)"]
    EXT["External chains (optional)"]
  end
  subgraph Binding["Binding layer"]
    FACT["Facts · binding proofs · settlement registry"]
    CARRY["Enshrined, user-carried and pull carriage"]
  end
  EXECL["Execution: UEL · BudZero zkVM"]
  BUD["Data: Broad Universal Database"]
  APPS["Applications: BNS · SocialFi · Polen · AI"]
  ACCESS["Access: RPC · gateway · CLI · SDK · wallet"]
  LDF -->|checkpoint| Domains
  Domains -->|echo + finality proof| Binding
  Binding --> Core
  Core --> EXECL --> BUD --> APPS --> ACCESS
```

| Layer | Code |
|---|---|
| Consensus core | [`src/consensus/`](src/consensus), [`src/chain/`](src/chain), [`src/core/`](src/core), [`src/registry/`](src/registry), [`crates/budl/`](crates/budl) |
| Binding | [`src/domain/`](src/domain), [`src/cross_domain/`](src/cross_domain), [`src/object_layer/`](src/object_layer), [`src/unification/`](src/unification), [`src/settlement/`](src/settlement) |
| Execution | [`src/execution/`](src/execution), [`budzero/`](budzero) |
| Data | [`src/bud/`](src/bud), [`crates/bud-codec/`](crates/bud-codec) |
| Applications | [`src/bns/`](src/bns), [`src/socialfi/`](src/socialfi), [`src/data_market/`](src/data_market), [`src/ai/`](src/ai), [`src/ai_inference/`](src/ai_inference) |
| Access | [`src/rpc/`](src/rpc), [`src/bin/`](src/bin), [`crates/wallet-core/`](crates/wallet-core) |

Every block carries one `GlobalBlockHeader` (V12) whose module root commits
to every module's state. Validator keys can live behind a PKCS#11 signer.

BudZero proofs bind map entries, shielded notes and the 32-byte caller with
the 256-bit `hash4` machine hash. Private witnesses are proven in the hiding
class ([`budzero/bud-proof/src/hiding.rs`](budzero/bud-proof/src/hiding.rs)).
A universal light proof records each domain's `UlpVerificationMode` (today
every domain is hub-verified) and is proven under the post-quantum profile. <!-- claim:L-PROOF-03 -->
Recursion ([`budzero/bud-proof/src/recursion/`](budzero/bud-proof/src/recursion))
covers program executions; frame signatures still rest on bonded aggregators.

On-chain AI inference is not verified end to end: what the AI layer checks
today, and what it refuses to claim, is in
[docs/AI_VERIFICATION_STATUS.md](docs/AI_VERIFICATION_STATUS.md).

## Broad Universal Database

```text
content ⇄ object (BOF-1) ⇄ text ⇄ frames ⇄ QR video ⇄ content
```

- **The text is not a recipe.** It is the data itself, written as plain text.
  Turning it back into the content needs only public, deterministic algorithms.
- **What is stored** is the object's symbols, spread across validators so that
  fewer than a third of the holders can disappear without losing the data. The
  text and the QR video are derived on demand and are never stored.
- **Sealed by default.** The chain sees only the digest of the encrypted
  object. You can share with a person, a link, a group, once, for sale on
  Polen, or publish to everyone.
- **Deletion is real.** Burning the NFT deletes the data. If other content is
  stored as a difference against it, a successor is chosen first; the old
  state survives only as a zkVM lineage proof.

## Getting started

Prerequisites: Rust (pinned in [`rust-toolchain.toml`](rust-toolchain.toml)), `protoc`.

```bash
git clone https://github.com/budlum-xyz/budlum.git
cd budlum
cargo build --release
cargo test --lib
cargo test --manifest-path budzero/Cargo.toml --workspace
```

### Join the testnet

```bash
budlum-core --config config/testnet.toml
```

| Service | Address |
|---|---|
| P2P seed | `/dns4/seed1.<TESTNET_DOMAIN>/tcp/5001/p2p/<peer id>` |
| JSON-RPC | `https://rpc.<TESTNET_DOMAIN>` |
| Faucet | `https://faucet.<TESTNET_DOMAIN>` |
| Explorer API | `https://explorer-api.<TESTNET_DOMAIN>` |

`<TESTNET_DOMAIN>` is published by the operators at launch. The testnet is a
multi-device network: at least eight validators in each lane plus the echo
domains' own operators. There is no single-device mode, and Garden also needs
more than one device.

### Wallet, funds, first transaction

```bash
bud wallet create --key-file ./secrets/wallet.json
bud faucet request --url https://faucet.<TESTNET_DOMAIN> --address <your address>
bud --rpc-url http://127.0.0.1:18545 --signing-chain-id 45261 tx send \
  --key-file ./secrets/wallet.json --to <recipient> --amount 1000000
```

A new wallet creates an account policy: Ed25519, ML-DSA-87 and a hash
signature key for this device, with an SLH-DSA root key that alone changes the
policy. Each further device (`bud wallet device add`) adds its own hash
signature key. The 24 words derive every key of the account, the root key
included: keep them offline and apart from every device. <!-- claim:L-WALLET-01 -->

`--signing-chain-id` is required on every signing command: `45260` mainnet,
`45261` testnet, `45262` devnet. 1 BUD = 1,000,000 units.

### Store and open content

```bash
K="--key-file ./secrets/wallet.json"
bud storage put $K ./photo.jpg                  # sealed by default
bud storage put $K ./post.txt --public --mint   # public, minted as an NFT
bud storage text $K <commitment> --bof --out photo.bud.txt  # the object as text
bud storage text $K --import photo.bud.txt --out ./photo.jpg # and back
bud storage qr $K <commitment> --out-dir ./qr   # the QR video, one PNG per frame
bud storage qr $K <commitment> --play ./qr --out ./photo.jpg
bud storage get $K <commitment> --out ./photo.jpg
bud storage grant $K <commitment> --to <receive key> --once
bud storage delete $K <commitment>
```

## Roles

| Role | What it does | Minimum bond |
|---|---|---|
| Validator (lane A) | Proposes hub blocks, votes on checkpoints, holds B.U.D. custody shares | 1,000 BUD |
| Work-lane validator (lane B) | Runs the delay ladder, locks hub blocks, attests checkpoints, produces proof work | 1,000 BUD |
| Domain producer | Produces blocks of an in-tree domain and writes the hub echo (`budlum-domain-producer`) | per domain |
| Key release board member | Holds key shares for one-time, offline-sale and time-locked grants; drawn from both lanes | validator bond |
| Prover | Produces BudZero proofs | see `docs/` |
| Relayer | Optional convenience service for users and intents | bonded |

One address serves one lane; it can switch lanes only at an epoch boundary.
See [docs/TESTNET.md](docs/TESTNET.md),
[docs/VALIDATOR_GUIDE.md](docs/VALIDATOR_GUIDE.md) and [docs/BUD.md](docs/BUD.md).

## JSON-RPC

```bash
curl -s -X POST http://127.0.0.1:18545 \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"bud_getStatus","params":[]}'
```

Method families and their Ethereum, Solana and Aptos counterparts are in
[docs/RPC_COMPAT.md](docs/RPC_COMPAT.md). A transaction receipt (`bud_getTransactionReceipt`)
reports `finality` as `in_block` (with `provisional` set when lane B has not
locked the block) or `final`, and a `grade` once final. The machine-readable
interface is [docs/openrpc.json](docs/openrpc.json) (OpenRPC, generated from the method
declarations); a node answers `rpc.discover` with the same document.

## Engineering standards

Every claim in this file is backed by a gate in [`xtask/gates/`](xtask/gates) and a CI run.
A sentence about a capability enters this README only when its gate is green.
Run the local checks before pushing:

```bash
cargo run --manifest-path xtask/tools/Cargo.toml -- pre-push
```

## Security

Report vulnerabilities privately as described in [docs/SECURITY.md](docs/SECURITY.md).
Budlum has not launched a mainnet and has not been audited.
No external audit has been performed. There is no public testnet or mainnet
evidence yet, and Locked Dual Finality is new and unaudited. Words this project does not use:
`unbreakable`, `quantum-proof`, `100% quantum safe`, and `quantum-resistant`
without a named layer.

## License

PolyForm Shield License 1.0.0. See [LICENSE.md](LICENSE.md).
