![Budlum](assets/budlum-consensus-of-consensuses.png)

Budlum is the next layer of the internet, focused on data sovereignty and social flourishing.

Budlum is the consensus of consensuses.

Every network keeps its own rules. Budlum unifies their finality into a single proof.

PoW, PoS, PoA, BFT and ZK domains each keep their own consensus; Budlum verifies their
finality proofs and records cross-domain value transfer as a cryptographic fact on a single
`GlobalBlockHeader`. Sovereignty over data, keys and computation stays with the participants:
the layer asks which finality proof holds for a fact, never which consensus produced it, so
value moves between domains without trusting an intermediary.

[![CI](https://github.com/budlum-xyz/budlum/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/budlum-xyz/budlum/actions/workflows/ci.yml?query=branch%3Amain+event%3Apush)
[![Tests](https://img.shields.io/badge/tests-6830%20lib-blue)](https://github.com/budlum-xyz/budlum/actions/workflows/ci.yml?query=branch%3Amain+event%3Apush)
[![Rust](https://img.shields.io/badge/rust-1.97.1-orange?logo=rust)](rust-toolchain.toml)
[![License](https://img.shields.io/badge/license-PolyForm%20Shield%201.0.0-blue)](LICENSE.md)

[Architecture](docs/ARCHITECTURE.md) · [Specification](docs/SPECIFICATION.md) · [Security](docs/SECURITY.md) · [Contributing](docs/CONTRIBUTING.md) · [Website](https://github.com/budlum-xyz/budlum.com) · [Türkçe](README.tr.md)

---

> [!WARNING]
> **Budlum has not launched a mainnet and has not been audited.** No public testnet
> launch or mainnet launch is evidenced here. No external audit has been performed.
> This is development software. Do not use it for real-value traffic. The
> testnet launch-gate ledger ([docs/audit/LAUNCH_GATES.md](docs/audit/LAUNCH_GATES.md))
> distinguishes in-tree code and synthetic fixtures from verified deployments.

---

## Contents

- [Why Budlum](#why-budlum)
- [How settlement works](#how-settlement-works)
- [Operator scenarios](#operator-scenarios-code-examples-and-historical-measurement)
- [Repository layout](#repository-layout)
- [Getting started](#getting-started)
- [Running a node](#running-a-node)
- [JSON-RPC](#json-rpc)
- [Engineering standards](#engineering-standards)
- [Security](#security)
- [Project status](#project-status)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [License](#license)

---

## Why Budlum

| Problem | Budlum's answer |
| --- | --- |
| **Fragmentation.** Thousands of isolated chains, each with its own finality, none of which the others can verify. | A settlement layer that verifies *any* domain's finality proof and records the result in one global header. |
| **Bridge risk.** Custodial and multisig bridges have lost billions; the failures are almost always missing verification, not broken cryptography. | Value does not travel as an opaque payload that a relayer vouches for. An object stays under the rule of the chain it was born on and moves with the evidence of that chain's finality; the receiving side verifies the evidence, holds the route to its domain's value ceiling, and refuses all cross-domain value while a hash break is proven. |
| **The quantum horizon.** Ed25519 and ECDSA are expected to be breakable within the lifetime of a chain launched today. | Locked dual finality (LDF), in the tree as a library: a checkpoint is final only with two thirds plus one of the weight of each of two validator lanes, a classical BLS12-381 aggregate together with hash-based signatures (BUDL on the signing lane, LMS on the work lane). No lattice signature sits in finality and proof compression is off. It is not yet the finality path of a running network. <!-- claim:L-LDF-01 --> |
| **Operator custody of user data.** "Decentralized" networks whose storage, RPC and inference all terminate at one company. | No admin key, no pause hook, no whitelist. Storage, RPC and AI endpoints run on any node; participation is stake-gated, not permission-gated. |
| **Unverifiable off-chain compute.** AI output presented as fact with nothing behind it. | An in-tree zkVM (BudZero) that produces and verifies Plonky3 STARK proofs for registered proof-required models bound to chain, model architecture, weights digest, and sender context ([status details](docs/AI_VERIFICATION_STATUS.md)). |

**The data-sovereignty invariant.** No critical function in the network depends on a service
operated by the Budlum team. This is not a value statement, it is a property the test suite
and CI gates enforce, and a pull request that introduces an admin path fails them.

---

## How settlement works

```mermaid
flowchart TB
  subgraph Domains["Sovereign domains, each keeps its own consensus"]
    PoW["PoW domain"]
    PoS["PoS domain"]
    BFT["BFT domain"]
    ZKD["ZK domain"]
    PoA["Isolated PoA / KYC domain"]
  end

  subgraph Adapters["Finality adapters, proof verification, no trust"]
    FA["Domain finality adapters<br/><code>src/domain/</code>"]
    PA["PoA adapter<br/>(isolated, cannot forge into the permissionless set)"]
  end

  subgraph USL["Universal Settlement Layer"]
    CONS["Heterogeneous Consensus engines<br/><code>src/consensus/</code>"]
    FIN["BLS + PQ finality, checkpoints<br/><code>src/chain/</code>"]
    EXEC["Executor + BudZKVM host<br/><code>src/execution/</code>"]
    REG["Permissionless registry<br/>stake · slashing · unbonding"]
  end

  PoW --> FA
  PoS --> FA
  BFT --> FA
  ZKD --> FA
  PoA --> PA
  FA --> CONS
  PA --> CONS
  CONS --> FIN
  FIN --> EXEC
  EXEC --> REG

  FIN --> GBH["GlobalBlockHeader<br/>single settlement record"]
  GBH --> BR["Evidence-carrying objects<br/>finality evidence · per-domain ceiling"]
  GBH --> ST["B.U.D. storage<br/>content-addressed objects · custody proofs · repair"]
  GBH --> ZK["BudZero zkVM<br/>STARK execution proofs"]
  GBH --> AI["AI inference layer<br/>model registry · compute bond"]
```

A domain submits a finality proof. The matching adapter verifies it against that domain's own
rules, a PoA domain's proof is structurally prevented from being valid in the permissionless
set, which is the boundary that makes a KYC'd domain safe to host next to an open one. Once
verified, the commitment enters the `GlobalBlockHeader`, and every downstream subsystem
(cross-domain objects, storage, zkVM, AI) reads settlement from that one record rather than
trusting a domain directly.

### What finality is today

Budlum is built to settle many consensus families. Its own finality today is narrower, and this
page says how. A checkpoint is final when one validator set signs it twice: a BLS12-381
aggregate signature and an ML-DSA-65 signature from the same validators. These are two
signature families, not two independent confirmations: whoever takes over that validator set
signs both.

Locked dual finality asks for more: a second lane with its own validators and its own
mechanism, each lane locked to the other, and a header that is final only when both agree. Its
decision rules are in the tree as checked functions
([`src/ldf/`](src/ldf)) and the
certificate that carries its record is specified in
[`docs/standards/03-finality-certificate-and-inclusion-proof.md`](docs/standards/03-finality-certificate-and-inclusion-proof.md).
No block carries a second lane yet, so no header is final under those rules. Until launch gate
28 in [`docs/audit/LAUNCH_GATES.md`](docs/audit/LAUNCH_GATES.md) has evidence, this paragraph
stays as it is.

### Where the diagrams live

[**ARCHITECTURE.md**](docs/ARCHITECTURE.md) is the reference atlas for this tree: 80 Mermaid
diagrams covering the executor pipeline, bridge verification, the EVM receipt and MPT path,
the snapshot trust boundary, the STARK proof lifecycle, and the governance and tokenomics
state machines. [budzero/ARCHITECTURE.md](budzero/ARCHITECTURE.md) covers the BudZKVM ISA,
VM, prover and verifier separately, since BudZero is its own workspace.

Both are code maps first and design documents second. Where a diagram and the code disagree,
the code is the fact and the diagram is the bug.

---

## Operator scenarios (code examples and historical measurement)

The following describe in-tree paths, not a public-network rehearsal. The
storage benchmark below cites a historical CI job; its result is not a current
B.U.D. or launch-gate measurement. The other examples contain no new
performance measurements.

1. **Canonical proof relay.** `bud-cli relay` first re-derives both canonical
   check programs (private-transfer, syscall-context) from the pinned operand
   values, slot by slot, and compares the recomputed Keccak-256 against the
   pin table: a drifted builder refuses the run before a proof is touched.
   The signed `relay_report.json` is then verified from disk: the pretty JSON
   is regenerated from the parsed report and compared byte-for-byte, the proof
   fingerprint is re-derived from the loaded envelope, and `--payload-out`
   writes the exact bytes the signature covers, so a monitor can re-hash them
   without re-implementing the layout. `--verified-at <unix>` pins the clock
   and makes a re-run reproduce the signature.
2. **AI inference layer grading loop.** `ai-ops tune data.jsonl` validates the dataset
   label (model target, sample count), attaches the curriculum's eval-set
   digest to the plan and checks the binding; `ai-ops eval data.jsonl
   responses.jsonl [MIN_SCORE]` refuses a curriculum whose golden rules pass on
   an empty answer, grades the produced answers against the golden rules, and
   exits non-zero when the report does not clear the gate. On the device side,
   `ai-serve` refuses a consensus bridge whose residency plan streams more
   from disk than the operator's `disk_budget_bytes` allows, before the
   streaming policy decides anything.
3. **Storage throughput.** `cargo bench --bench ratio_rayon` measures the QR
   payload packer on a 96 x 65536 B corpus (6291456 B in, 7 repetitions,
   fastest reported): serial 39.7 MB/s (158352 us), rayon pool 97.5 MB/s
   (64539 us), speedup 2.45x. The packed outputs of the two paths are
   byte-compared; a mismatch exits non-zero. Measured in CI at `usl@967acce4c`
   (job `Timing-Safe Regression`, step `Ratio rayon vs serial throughput`,
   2026-08-30T06:18:49Z).

## Repository layout

This repository is the whole stack. The layers below are **in-tree**, not separate
dependencies, so the entire system builds, tests and ships as one tree.

### The Universal Settlement Layer core: [`src/`](src)

| Path | Role |
| --- | --- |
| [`src/consensus/`](src/consensus) | PoW · PoS · PoA · BFT engines, block-size and reorg-depth bounds |
| [`src/chain/`](src/chain) | Blockchain, BLS/QC finality, checkpoints, snapshots |
| [`src/domain/`](src/domain) | Domain registry and per-domain finality adapters |
| [`src/cross_domain/`](src/cross_domain) | Bridge lifecycle, cross-domain messages, replay protection |
| [`src/execution/`](src/execution) | Transaction executor and BudZKVM host |
| [`src/registry/`](src/registry) | Permissionless stake registry (validator · verifier · relayer · storage) and slashing |
| [`src/core/`](src/core) | Accounts, blocks, transactions, chain config, genesis |
| [`src/mempool/`](src/mempool) | Admission control and cheap pre-signature rejection |
| [`src/network/`](src/network) | libp2p stack, wire protocol, peer scoring and bans |
| [`src/crypto/`](src/crypto) | Ed25519, BLS12-381, ML-DSA-87 (account component only), SLH-DSA (root key), BUDL ([`crates/budl`](crates/budl)), LMS, PKCS#11 |
| [`src/rpc/`](src/rpc) | JSON-RPC: split public/operator listeners, auth, per-IP quota, CORS |
| [`src/tokenomics/`](src/tokenomics) | `$BUD` supply, burn schedule, vesting, validator rewards |

### Composable layers

| Layer | In this repo | What it is |
| --- | --- | --- |
| **BudZero** | [`budzero/`](budzero), [README](budzero/README.md) | ZK-native VM: deterministic ISA, gas-metered VM, compiler, and a Plonky3 STARK prover/verifier |
| **B.U.D.** | [`src/storage/bud3/`](src/storage/bud3) · [`src/storage/`](src/storage) | Broad Universal Database: self-verifying BOF-1 object store, RaptorQ fountain shards, deterministic compression, Merkle custody proofs, and access-tiered encryption |
| **AI inference layer** | [`src/ai_inference/`](src/ai_inference) | Closed-circuit AI layer: model registry, operator compute-bond, effort tiers, Pollen-gated data access, perception declarations (V3), SocialFi output bridge. Off-chain workspace: [`crates/ai-inference/`](crates/ai-inference) |
| **Pollen** | [`src/pollen/`](src/pollen) | Consent-gated data marketplace, grants, encryption, and the gate the AI layer must pass |
| **BNS** | [`src/bns/`](src/bns) | `.bud` naming: registration, renewal, transfer, subdomains, content and storage records |
| **Wallet Core** | [`crates/wallet-core/`](crates/wallet-core), [README](crates/wallet-core/README.md) | BIP39 + SLIP-0010 Ed25519 derivation and transaction signing. A wallet, not a relayer |

### Supporting trees

| Path | Contents |
| --- | --- |
| [`crates/`](crates) | Standalone workspaces: wallet-core, budlum-explorer, ai_inference, note-packing |
| [`docs/`](docs) | Reference docs: ARCHITECTURE, SPECIFICATION, SECURITY, CONTRIBUTING, NOTICE |
| [`config/`](config) | Devnet / testnet / mainnet profiles and genesis templates |
| [`xtask/gates/`](xtask/gates) | CI gates, every one is self-testing (see [Engineering standards](#engineering-standards)) |
| [`kani/`](kani) · [`fuzz/`](fuzz) | Model-checking harnesses and fuzz targets ([fuzz README](fuzz/README.md)) |
| [`benches/`](benches) | Signature-verification, Merkle and single-node throughput benchmarks |
| [`ops/`](ops) | systemd unit, Prometheus config, backup/restore drill |
| [`proto/`](proto) | Protobuf wire schemas |
| [`supply-chain/`](supply-chain) | `cargo-vet` audit records |

### Root files kept at the root

| File | Why it stays at the root |
| --- | --- |
| `Cargo.toml` · `Cargo.lock` · `build.rs` | Cargo package root: the core crate, its benches and the path dependencies (`budzero/*`, `crates/*`) resolve from here |
| `rust-toolchain.toml` | rustup walks up from the working directory and must find it here |
| `buf.yaml` | Protobuf workspace root, paired with `proto/` (Repo Lint gate runs `buf` from the root) |
| `flake.nix` · `flake.lock` | Nix flake discovery is root-only |
| `README.md` | GitHub renders the repo homepage from the root README |
| `LICENSE.md` | GitHub license detection, `cargo-deny` and the `license-consistency` gate read it from the root |
| `.gitignore` · `.gitleaks.toml` | Git and gitleaks resolve configs from the root |

BudZero is a Cargo workspace of its own. It uses the root Nix shell and the root `cargo-deny` policy, and keeps only the files a separate workspace cannot share, each held to the root by a check:

| BudZero file | Why it exists | What holds it to the root |
| --- | --- | --- |
| `budzero/Cargo.lock` | The workspace's own resolution, built with `--locked` | `tree-pin`, and the per-lockfile `cargo-deny` and OSV scans under the root policy |
| `budzero/rust-toolchain.toml` | rustup reads the nearest file when BudZero is built on its own | `docker-toolchain-matches-pin` requires the root channel |
| `budzero/osv-scanner.toml` | osv-scanner reads the config beside the lockfile it scans | A test requires every entry to be a root entry, word for word |
| `budzero/LICENSE` | Licence text shipped with the workspace | `license-consistency` requires the root text |

Container and licence-notice files moved in-tree: `ops/Dockerfile`, `ops/docker-compose*.yml` (build context stays at the root), `docs/NOTICE`.

### Related repositories

| Repository | Purpose |
| --- | --- |
| [budlum-xyz/budlum.com](https://github.com/budlum-xyz/budlum.com) | Project website |
| [budlum-xyz/budlum.xyz](https://github.com/budlum-xyz/budlum.xyz) | Brand and design system |

---

## Getting started

### Prerequisites

- **Rust 1.97.1**: pinned in [`rust-toolchain.toml`](rust-toolchain.toml); `rustup` selects it automatically
- **protoc** (Protocol Buffers compiler): `apt install protobuf-compiler` or `brew install protobuf`
- Optional: [Nix](https://nixos.org), `nix develop` provisions the full toolchain from [`flake.nix`](flake.nix)

### Build and test

```bash
git clone https://github.com/budlum-xyz/budlum.git
cd budlum

cargo build --release              # the core node
cargo test --lib                   # the core test suite

# BudZero / BudZKVM is its own workspace
cargo test --manifest-path budzero/Cargo.toml --workspace
```

Before opening a pull request, run the same checks CI runs:

```bash
cargo run --manifest-path xtask/tools/Cargo.toml -- pre-push   # fmt + clippy, pinned toolchain
```

### Build features

| Feature | Default | Effect |
| --- | --- | --- |
| `p2p-mdns` | - | Devnet-only local peer discovery. Deliberately excluded from release builds so mDNS advisories stay unreachable |

No feature selects a signature backend. Every scheme the chain reads is always compiled,
and the scheme table written into genesis decides which of them are live, so two builds
of one chain cannot disagree about a signature. `cargo build --all-features` is
**expected to build**; CI's feature canary (`cargo check --all-features`) fails the build
when a feature combination breaks, so the guard cannot silently rot.

---

## Running a node

### Devnet, single node

```bash
cargo run --release -- --network devnet
```

### Devnet, four nodes + Prometheus

```bash
docker compose -f ops/docker-compose.yml up   # see ops/docker-compose.yml
cargo run --manifest-path xtask/tools/Cargo.toml -- devnet-multinode-smoke
```

### From a profile

```bash
cargo run --release -- --config config/devnet.toml
```

Profiles live in [`config/`](config): [`devnet.toml`](config/devnet.toml),
[`testnet.toml`](config/testnet.toml), [`archive.toml`](config/archive.toml) and the
[`mainnet.toml`](config/mainnet.toml) ceremony template. The mainnet genesis is an
**unlaunchable template**: bootstrap peers, DNS seeds and allocations are placeholders, and
a fail-closed guard rejects them, so no one can accidentally start "mainnet" against a
ceremony file.

### Testnet

The testnet profile uses chain id `45261` and network magic `BDLT`; this is
configuration, **not** proof that a public network has launched. The operator
must first complete the launch gate (its evidence ledger is [docs/audit/LAUNCH_GATES.md](docs/audit/LAUNCH_GATES.md)): a genesis
ceremony and public endpoint deployment. For a local rehearsal:

- **Create a wallet:** `bud wallet create --key-file ./secrets/wallet.json`
  (24 words; choose a password). The command line wallet holds an ML-DSA-87 key under
  that seed. The account policy ([`src/crypto/auth_policy.rs`](src/crypto/auth_policy.rs))
  defines the default profile, a classical key, a hash-based device key and an
  ML-DSA-87 component, with an SLH-DSA root key that can be kept apart from the daily
  seed; the command line wallet does not write a policy account yet. **One seed does
  not protect against theft:** whoever holds the words holds every key derived from them.
- **Request BUD only after the faucet challenge client is built and
  tested against a running node:** the configured grant is 100 BUD. The source
  implements `budlum-faucet request --url http://127.0.0.1:28600 --address
  0x<64-hex-character-address>`; it fetches and solves a work challenge.
  Address-only POST requests are not valid onboarding. No public faucet DNS is
  published; see [faucet prerequisites](docs/TESTNET.md#use-the-testnet).
- **Join a validator:** generate keys first, then use `bud --rpc-url
  http://127.0.0.1:28545 --signing-chain-id 45261 validator join --key-file
  ./secrets/testnet-validator.key --stake-bud 1000` with enough funds for stake
  and fees; see [validator guide](docs/VALIDATOR_GUIDE.md).
- **Delegate:** `bud delegate --key-file ./secrets/wallet.json --validator
  0x<validator-address> --amount-bud <amount>` with a signing chain id; see
  [delegation guide](docs/DELEGATION.md).
- **Run a node:** `budlum-core --config config/testnet.toml` after the operator
  configures keys, peers and genesis as described in [the operator notes](docs/TESTNET.md).

Every command that signs names its replay domain with `--signing-chain-id 45261` (`45260`
mainnet, `45262` devnet). It has no default and the node's `bud_chainId` answer is only
compared against it: a seed controls the same address on every network, so a node that chose
the id would be choosing where your signature is valid.

Testnet endpoints, parameters and the local rehearsal are in [docs/TESTNET.md](docs/TESTNET.md);
the gates that still stand between testnet and mainnet are in
[docs/MAINNET_READINESS.md](docs/MAINNET_READINESS.md).

### Node roles

`--role` selects the profile a node runs under: `validator`, `sentry`, `seed`, `rpc`,
`archive` or `relayer`. Each has a different exposure surface and a different set of required
guarantees, see [docs/VALIDATOR_ROLES.md](docs/VALIDATOR_ROLES.md). A `relayer` runs the
in-node cross-chain relay worker (validators run it too), keeps full storage and opens no
public listener.

> [!IMPORTANT]
> **Validator keys under locked dual finality:** a signing-lane validator registers a BLS
> key and a BUDL key; a work-lane validator registers an LMS key. Whether mainnet
> requires hardware for them is decided at the external audit, and nothing here claims
> it does. The mainnet profile refuses disk-backed `ValidatorKeys` today; the node
> refuses to start.

### Operating

Metrics are exposed in Prometheus format (default `:9090`; scrape config in
[`ops/prometheus.yml`](ops/prometheus.yml)). A systemd unit is provided at
[`ops/budlum-core.service`](ops/budlum-core.service), and
`cargo run --manifest-path xtask/tools/Cargo.toml -- backup-drill` exercises the
snapshot backup/restore path end to end (set `SOURCE_DB` and `BACKUP_DIR`): run it
before you need it.

---

## JSON-RPC

The node exposes a `bud_`-namespaced JSON-RPC API over **two separate listeners**: a public
one (chain reads, transaction submission) and an operator one bound to loopback (node
control, key operations, peer management). Splitting them means an exposed public port cannot
reach an operator method regardless of how the handler is written.

```bash
curl -s -X POST http://127.0.0.1:8545 \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"bud_getStatus","params":[]}'
```

The API covers chain and account state, blocks, transactions and receipts, the validator set
and slashing history, domain commitments and settlement info, the bridge lifecycle, BNS
resolution, the Pollen marketplace, the AI inference lifecycle, and node health. The full
method list with auth requirements per listener is in
[SPECIFICATION.md](docs/SPECIFICATION.md).

A minimal CLI client ships in the same tree:

```bash
cargo run --bin bud -- query balance <address>
cargo run --bin bud -- query block latest
BUD_PRIV_KEY=<hex-seed> cargo run --bin bud -- --signing-chain-id 45261 tx send --to <address> --amount <n>   # or --priv-key-file <path>
```

Every command that signs takes `--signing-chain-id` (`45260` mainnet, `45261` testnet,
`45262` devnet). It is the only source of the replay domain the signature carries: the
node's `bud_chainId` answer is compared against it and a mismatch is refused before a
signature is spent, because a seed controls the same address on every network and a node
that chose the id would be choosing where your transaction is valid.

---

## Engineering standards

Budlum's CI is not a formality, it is the mechanism the project uses instead of trust.
Every pull request runs the full gate set across dedicated workflows for the core build,
BudZero, determinism, security audit, supply chain, fuzzing, Miri, semver and more.

**What the gates enforce, beyond the usual:**

- **`fmt` and `clippy` with `-D warnings`** against the pinned 1.97.1 toolchain, plus a
  separate pedantic/nursery **ratchet**: the warning count has a checked-in baseline and may
  only go down. Raising the baseline to make a run pass is treated as a defect, not a fix.
- **Determinism.** State roots and block hashes must be reproducible. A dedicated gate proves
  no hashing function iterates an unordered collection, a `HashMap` in a state-root path is
  a chain halt waiting for two nodes to disagree, and the gate catches it at review time.
- **Definition and placeholders.** Gates in `xtask/gates/` check the definition
  block's pinned digest and reject new unrecorded placeholder slots and to-do
  markers. These syntax checks do not establish that a testnet claim is wired
  into production; the launch ledger ([docs/audit/LAUNCH_GATES.md](docs/audit/LAUNCH_GATES.md)) records that
  missing evidence separately.
- **Badge checking.** In CI, the badge gate compares the test count to that
  run's measured count, the Rust version to `rust-toolchain.toml`, the license
  to `Cargo.toml` and the CI badge to its branch and event filter. The static
  count on this page is not evidence of a current testnet CI result or launch
  approval.
- **Tests must be tests.** Every name a gate declares as required is checked to actually carry
  `#[test]`, a required test that silently stopped existing would otherwise pass forever.
- **Public API must be reached.** A `pub fn` in `src/` that nothing outside a test calls is
  recorded in a checked-in list, and the list may only shrink. It is checked in both
  directions: wiring a function up without deleting its line fails too, because a ratchet
  that only counts upward is a to-do list nobody reads. An exemption exists - a
  `/// Convenience:` or `WIRING:` line within fourteen lines above the declaration - and the
  fact that prose can silence this gate is written down in the gate, not patched around.
- **Formal methods.** [Kani](kani) model-checks arithmetic invariants; `cargo fuzz` targets
  cover wire deserialization; Miri runs the suite under UB detection.
- **Supply chain.** `cargo-deny`, `cargo-audit`, `cargo-vet`, `osv-scanner`, Grype, SBOM
  generation, `zizmor` and `actionlint` on the workflows themselves. Actions are SHA-pinned;
  the one git dependency is pinned by full revision with the reason recorded in-tree and
  **the patch itself verified in the vendored source**, because a version number on a git
  dependency is a name, not evidence.

**Two rules make the rest meaningful:**

1. **No gate may be vacuous.** Every gate implements a self-test, which
   injects a real violation and fails if the gate does not catch it. A gate that cannot prove
   it can fail is not a gate, and CI runs the canary next to the check itself.
2. **No gate may be orphaned.** A gate that no workflow invokes fails the build by
   name. Wire it up or delete it, it does not get to sit in the tree inflating a count.

Suppressions are not part of the workflow. `#[allow(...)]`, `#[ignore]`, `|| true` and
baseline inflation are how a green build stops meaning anything, and none of them are
accepted as a fix here.

---

## Security

Report vulnerabilities **privately**: see [SECURITY.md](docs/SECURITY.md). Please do not open a
public issue for anything affecting consensus safety, execution determinism, networking,
storage integrity, cryptography or validator key handling.

Hardening is continuous and adversarial. A sample of what is enforced in code today:

- **Bridge.** A mint re-derives `bridge_payload_hash(asset_id, amount)` and requires a matching
  `Locked` state plus a bounded, recomputed proof. Source-amount confusion, the class behind
  several eight-figure bridge losses, is rejected structurally, not by convention.
- **Consensus bounds.** Reorg depth, block size and finalized-checkpoint conflict are each
  enforced by a single constant with a compile-time assertion tying the layers together, so
  fork-choice and the state machine cannot end up applying different limits.
- **Liveness and slashing.** A jailed validator stops accruing downtime for blocks it is
  forbidden to sign, and every liveness path is asserted to see the same validator set.
- **Keys.** BLS keypair loading validates G2 encoding and that `pk = g·sk`. Mainnet validator
  signing is PKCS#11-only. Signature verification functions are audited for real call sites,
  because a correct-but-uncalled `verify_*` enforces nothing.
- **RPC.** Public auth fails closed with a constant-time API-key comparison, per-IP quotas and
  an explicit CORS allow-list.
- **Fail-closed by default.** Where a guarantee is not yet provable, inference proof
  verification, BudZKVM `VerifyMerkle` at production depth: the path is **disabled**, not
  optimistically allowed. The list of these is in [docs/](docs) rather than left implicit.

**No external audit has been performed.** Nothing above substitutes for one, and no "audited"
claim is made anywhere in this repository.

---

## Project status

**Quantum security, current rung (I-0):** Budlum approaches the quantum threat with a complete plan. Every layer has a defined solution, a metric and a completion gate. The Budlum wallet core signs today with NIST FIPS 204 ML-DSA-87. <!-- claim:S-I0 -->
Budlum finality is designed to rest on the hash-based signatures of two separate validator lanes. Their security is designed to reduce to the second-preimage resistance of two different hash families. The reduction has not been written or audited. <!-- claim:L-LDF-02 -->
Budlum does not claim to be secure against quantum computers. It states which part rests on which assumption and which part is still unproven. <!-- claim:L-CLAIMS-01 -->
Locked dual finality has no public testnet or mainnet evidence and no external audit; its design record is [`docs/pq/LDF_DESIGN.md`](docs/pq/LDF_DESIGN.md). <!-- claim:L-LDF-01 -->
The register of claims, the evidence behind each and the rung each one needs is [`docs/pq/CLAIMS.md`](docs/pq/CLAIMS.md); only the sentence of the rung that has been reached is used.

**In-tree implementation and tests, not public-testnet certification:** Consensus
engines (PoW/PoS/PoA/BFT), hybrid finality <!-- claim:L-FINALITY-01 -->, the locked dual finality library <!-- claim:L-LDF-01 -->, domain adapters,
bridge code, stake registry, BudZero prover, B.U.D. storage modules, BNS names,
marketplace and SocialFi modules, EVM chain adapter, tokenomics, snapshots and
relayer intents exist in the repository. Their presence is **not** proof that
the bridge, a unified B.U.D. production path, cross-environment execution
or a physical-device testnet rehearsal has passed. See the
launch-gate evidence ledger ([docs/audit/LAUNCH_GATES.md](docs/audit/LAUNCH_GATES.md)) for required evidence.

**Deliberately not enabled, and pinned by tests that break if that changes:** on-chain AI
inference proof *verification* ([status](docs/AI_VERIFICATION_STATUS.md)) · BudZKVM
`VerifyMerkle` at production depth.

**Not claimed:** TLA+ formal verification of the protocol · a complete ZK privacy layer ·
full on-chain AI execution · vendor-native BLS/PQ HSM support beyond Ed25519 PKCS#11 ·
an external security audit · a launched mainnet.

The distinction matters: the second group is code that exists and is intentionally gated off,
with a failing test standing guard over the gate. The third group is work that has not been
done, and this page will not imply otherwise.

**Execution environments: engine or model.** Four environments share one gas and state
interface, but they are not equally real. An *engine* executes the code a user deploys; a
*model* accepts and stores it and runs only built-in handlers.

| Environment | Engine or model | What runs today |
| --- | --- | --- |
| EVM (`0x01`) | Engine | An in-tree interpreter of a subset of the Prague opcode set executes deployed bytecode |
| WASM (`0x02`) | Model | Modules are validated and stored; built-in CosmWasm-style handlers (CW20, CW721, universal calls) run, deployed contract code does not |
| SVM (`0x03`) | Model | ELF programs are validated and stored; built-in programs (System, SPL Token, Token-2022, Memo, universal calls) run, there is no SBPF interpreter for deployed programs |
| Move (`0x04`) | Model | A subset of the framework (`aptos_account`, `coin`, `fungible_asset`, `randomness`) runs natively; deployed module bytecode is not executed |

The limits each environment enforces are in [`docs/EXECUTION_LIMITS.md`](docs/EXECUTION_LIMITS.md).

**External finality adapters: network or family model.** Two adapters, the Ethereum sync
committee and the Tendermint commit, are *network* class: each is checked against three real
vectors of that network with their provenance. Every other adapter is a *family model*: it
verifies the rules of its consensus family on constructed data and makes no claim that it
accepts a live network's wire format. The class of every adapter is decided in
[`src/cross_domain/external/wire_compatibility.rs`](src/cross_domain/external/wire_compatibility.rs),
with no default for a new family.

---

## Documentation

| Document | What it covers |
| --- | --- |
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | Reference atlas: 80 diagrams covering system, trust boundary, bridge, EVM verification, snapshot, STARK, governance and tokenomics |
| [SPECIFICATION.md](docs/SPECIFICATION.md) | Protocol specification: consensus, validator economics, network protocol, BLS finality, JSON-RPC surface, snapshot format |
| [SECURITY.md](docs/SECURITY.md) | Disclosure policy, supported versions, what to include in a report |
| [CONTRIBUTING.md](docs/CONTRIBUTING.md) | Development setup, PR expectations, rules for consensus and execution changes |
| [CODE_OF_CONDUCT.md](docs/CODE_OF_CONDUCT.md) | Community expectations |
| [docs/VALIDATOR_ROLES.md](docs/VALIDATOR_ROLES.md) | Node roles and their operational requirements |
| [docs/AI_VERIFICATION_STATUS.md](docs/AI_VERIFICATION_STATUS.md) | Exactly what the AI layer does and does not verify |
| [docs/STORAGE.md](docs/STORAGE.md) | The single storage system (B.U.D.), in construction |
| [budzero/ARCHITECTURE.md](budzero/ARCHITECTURE.md) | BudZKVM ISA, VM, prover and verifier design |
| [docs/standards/README.md](docs/standards/README.md) | Open standards: the assurance bundle, the finality certificate and inclusion proof, the finality read surface, with test vectors |
| [docs/audit/LAUNCH_GATES.md](docs/audit/LAUNCH_GATES.md) | The testnet launch gates and the evidence each one has |
| [docs/audit/FINDINGS.md](docs/audit/FINDINGS.md) | Every finding the tree has acted on, its state and its test |
| [docs/audit/THREAT_MATRIX.md](docs/audit/THREAT_MATRIX.md) | Failure modes, the control against each and how an operator sees it |
| [docs/pq/THREAT_MODEL.md](docs/pq/THREAT_MODEL.md) | The attacker model behind the signature and hash choices, and which accounts are bound to a recovery key |

---

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](docs/CONTRIBUTING.md) first, it sets a higher
bar for consensus and execution changes than for tooling, and explains why.

The short version:

1. Run `cargo run --manifest-path xtask/tools/Cargo.toml -- pre-push` before pushing.
   Formatting is not guessed by hand. `-- install-hook` wires it into `git push`.
2. New behaviour arrives with a test that was observed to fail before the fix.
3. If your change makes a CI gate red, the gate is the finding. Fix the cause, do not silence
   the signal.

---

## License

Licensed under the **PolyForm Shield License 1.0.0**: see [LICENSE.md](LICENSE.md).

PolyForm Shield permits any use **except providing a product that competes** with
Budlum or with any product the licensor provides using it. Source remains readable,
modifiable and redistributable; only competing products are excluded.

> Required Notice: Copyright budlum-xyz (https://github.com/budlum-xyz)


