# Budlum Architecture Atlas

> **Status:** This shows the code map and the target architecture together. The
> `feature-gated`, `planned` and `mainnet blocker` labels in the diagrams are not
> claims of a completed production feature.

## Contents

> 82 sections, one file. The decision not to split it stands; this list is for navigation only.

- [1. Overall system architecture](#1-overall-system-architecture)
- [2. Consensus-domain isolation](#2-consensus-domain-isolation)
- [3. Transaction admission and V4 signing](#3-transaction-admission-and-v4-signing)
- [4. Cross-domain bridge lifecycle](#4-cross-domain-bridge-lifecycle)
- [5. EVM receipt verification path](#5-evm-receipt-verification-path)
- [6. Snapshot trust and schema migration](#6-snapshot-trust-and-schema-migration)
- [7. Critical durability boundary](#7-critical-durability-boundary)
- [8. BudZero execution and proof boundary](#8-budzero-execution-and-proof-boundary)
- [9. AI inference lifecycle](#9-ai-inference-lifecycle)
- [11. Mainnet launch gates](#11-mainnet-launch-gates)
- [12. CI and security gates](#12-ci-and-security-gates)
- [13. Executor: full state transition pipeline](#13-executor-full-state-transition-pipeline)
- [14. Privacy layer: Poseidon circuit + note registry state machine](#14-privacy-layer-poseidon-circuit--note-registry-state-machine)
- [15. Bridge: full cross-domain message verification pipeline](#15-bridge-full-cross-domain-message-verification-pipeline)
- [16. AI inference + execution proof: full lifecycle with STARK](#16-ai-inference--execution-proof-full-lifecycle-with-stark)
- [17. Consensus finality: all 5 domain adapters](#17-consensus-finality-all-5-domain-adapters)
- [18. Registry: complete stake + slash + unbond state machine](#18-registry-complete-stake--slash--unbond-state-machine)
- [19. Wallet: complete signing + privacy + TEE pipeline](#19-wallet-complete-signing--privacy--tee-pipeline)
- [20. BudZero STARK: bytecode to verified proof pipeline](#20-budzero-stark-bytecode-to-verified-proof-pipeline)
- [21. Governance: proposal to execution pipeline](#21-governance-proposal-to-execution-pipeline)
- [22. Tokenomics: burn + vesting + reward state machine](#22-tokenomics-burn--vesting--reward-state-machine)
- [23. P2P protocol stack: libp2p to application](#23-p2p-protocol-stack-libp2p-to-application)
- [24. Pollen data marketplace: full grant + encryption + AI gate](#24-pollen-data-marketplace-full-grant--encryption--ai-gate)
- [25. Cross-domain message verification: EVM MPT deep dive](#25-cross-domain-message-verification-evm-mpt-deep-dive)
- [26. Privacy layer: note lifecycle (D2)](#26-privacy-layer-note-lifecycle-d2)
- [27. Wallet-core architecture](#27-wallet-core-architecture)
- [28. Governance lifecycle](#28-governance-lifecycle)
- [29. Tokenomics flow](#29-tokenomics-flow)
- [30. P2P network topology](#30-p2p-network-topology)
- [31. Permissionless registry architecture](#31-permissionless-registry-architecture)
- [32. PoA domain lifecycle](#32-poa-domain-lifecycle)
- [33. Validator lifecycle: multi-role architecture](#33-validator-lifecycle-multi-role-architecture)
- [34. Pollen data rights lifecycle](#34-pollen-data-rights-lifecycle)
- [35. Relayer policy layer](#35-relayer-policy-layer)
- [36. Fee market (EIP-1559)](#36-fee-market-eip-1559)
- [37. AI execution proof pipeline](#37-ai-execution-proof-pipeline)
- [39. BNS (Budlum Name Service) lifecycle](#39-bns-budlum-name-service-lifecycle)
- [40. SocialFi NFT lifecycle](#40-socialfi-nft-lifecycle)
- [41. budlumxyz app registry](#41-budlumxyz-app-registry)
- [42. Mempool internals](#42-mempool-internals)
- [43. Project Manifest / SDK architecture](#43-project-manifest--sdk-architecture)
- [44. Gateway: Atlas + Passport evidence](#44-gateway-atlas--passport-evidence)
- [45. Settlement commitment tree](#45-settlement-commitment-tree)
- [46. Prover market: proof verification](#46-prover-market-proof-verification)
- [47. Sovereign domain kit](#47-sovereign-domain-kit)
- [48. Constitution engine](#48-constitution-engine)
- [49. Mobile self-hosting profile](#49-mobile-self-hosting-profile)
- [50. Encryption DAO policy lifecycle](#50-encryption-dao-policy-lifecycle)
- [51. Security audit: attack graph](#51-security-audit-attack-graph)
- [52. Panic boundaries: verifier and node liveness](#52-panic-boundaries-verifier-and-node-liveness)
- [53. Account abstraction: the registry and V6 multisig authorization](#53-account-abstraction-the-registry-and-v6-multisig-authorization)
- [54. Sovereign domains: being the same thing the template names](#54-sovereign-domains-being-the-same-thing-the-template-names)
- [55. Proof validity is not an authorization decision](#55-proof-validity-is-not-an-authorization-decision)
- [56. Only the code we put there runs: the zk program allowlist](#56-only-the-code-we-put-there-runs-the-zk-program-allowlist)
- [57. Regeneration: the gate that refuses unauthorized code and regenerates canonical code](#57-regeneration-the-gate-that-refuses-unauthorized-code-and-regenerates-canonical-code)
- [58. Permission at the browser boundary: CORS is not a refusal, it is a delivery decision](#58-permission-at-the-browser-boundary-cors-is-not-a-refusal-it-is-a-delivery-decision)
- [61. Identity limits who, transport limits what it costs: two questions before listening](#61-identity-limits-who-transport-limits-what-it-costs-two-questions-before-listening)
- [62. Two roots: the one consensus reads and the one that can prove](#62-two-roots-the-one-consensus-reads-and-the-one-that-can-prove)
- [63. A guarantee given by adjacency is not a guarantee](#63-a-guarantee-given-by-adjacency-is-not-a-guarantee)
- [64. In a permissioned domain, the absence of admission is not permission](#64-in-a-permissioned-domain-the-absence-of-admission-is-not-permission)
- [65. A check standing on one path is not a rule](#65-a-check-standing-on-one-path-is-not-a-rule)
- [68. A verifier returns what it proved](#68-a-verifier-returns-what-it-proved)
- [69. A single-leaf tree: the self-certifying proof](#69-a-single-leaf-tree-the-self-certifying-proof)
- [73. Two independent compilers: who says the source reached the binary](#73-two-independent-compilers-who-says-the-source-reached-the-binary)
- [75. The declared budget: the list says which code, the gate says how much](#75-the-declared-budget-the-list-says-which-code-the-gate-says-how-much)
- [76. Is the limiter itself limited](#76-is-the-limiter-itself-limited)
- [78. Where the computed thing arrives](#78-where-the-computed-thing-arrives)
- [80. Which arithmetic the division sign describes](#80-which-arithmetic-the-division-sign-describes)
- [81. The product of two defensible limits](#81-the-product-of-two-defensible-limits)
- [82. A disconnect is not an amnesty](#82-a-disconnect-is-not-an-amnesty)
- [83. Who chooses the size of the allocation](#83-who-chooses-the-size-of-the-allocation)
- [84. Where a guarantee lives](#84-where-a-guarantee-lives)
- [85. A gate that panics is a gate that stopped checking](#85-a-gate-that-panics-is-a-gate-that-stopped-checking)
- [86. When ambiguity stops being a reason to skip](#86-when-ambiguity-stops-being-a-reason-to-skip)
- [87. A metric that is never written is a dashboard lie](#87-a-metric-that-is-never-written-is-a-dashboard-lie)
- [89. The root the chain commits is the root the circuit binds](#89-the-root-the-chain-commits-is-the-root-the-circuit-binds)

## 1. Overall system architecture

```mermaid
flowchart TB
  Client[Wallet / dApp / Operator] --> RPC["JSON-RPC + admission"]
  RPC --> MP[Mempool]
  MP --> Chain[ChainActor / Blockchain]
  Chain --> Exec[Transaction Executor]
  Chain --> Consensus[PoW / PoS / PoA / BFT finality]
  Exec --> State[(AccountState)]
  Consensus --> State
  State --> Store["(Durable storage + snapshots)"]
  Chain --> Net[P2P / Gossip]
  Exec --> ZK[BudZero / BudZKVM]
  State --> XD[Cross-domain / bridge state]
  State --> Apps["BNS, B.U.D., Pollen, budlumxyz, SocialFi, AI"]
```

## 2. Consensus-domain isolation

```mermaid
flowchart LR
  POW[Permissionless PoW] --> FA[DomainFinalityAdapter]
  POS[Permissionless PoS] --> FA
  BFT[Permissionless BFT] --> FA
  ZK[ZK proof domain] --> FA
  POA[Isolated PoA / KYC membership] --> PFA[PoA finality adapter]
  FA --> Settlement[Global settlement commitment]
  PFA --> Settlement
  Reg[Permissionless stake registry] -. never shared .-> POA
  PoAReg[Separate PoA membership registry] -. isolated .-> Reg
```

## 3. Transaction admission and V4 signing

```mermaid
sequenceDiagram
  participant C as Client
  participant R as RPC / P2P decoder
  participant M as Mempool
  participant E as Executor
  C ->> C: Canonical V4 payload + signature
  C ->> R: Transaction
  R ->> R: signature_version == V4?
  R ->> R: canonical hash + signature verify
  R ->> M: admitted transaction
  M ->> E: selected block transaction
  E ->> E: nonce / balance / type rules
  E -->> C: state transition or typed rejection
```

## 4. Cross-domain bridge lifecycle

```mermaid
flowchart LR
  Lock[Lock on source domain] --> Event[Committed lock event]
  Event --> Proof[Relayer proof]
  Proof --> Verify[Header / receipt / MPT verification]
  Verify --> Mint[Mint on target]
  Mint --> Burn[Burn on target]
  Burn --> BurnProof[Verified burn event]
  BurnProof --> Unlock[Unlock on original source]
  Verify --> Replay[Replay / correlation / state-machine gates]
  Replay --> Mint
  Replay --> Unlock
```

## 5. EVM receipt verification path

```mermaid
flowchart TB
  Headers["Target header + confirmation chain"] --> HC[Parent hash / height checks]
  Receipt[Receipt envelope bytes] --> RLP[Strict RLP decoder]
  Proof["MPT proof nodes + receipt key"] --> MPT[Merkle-Patricia verifier]
  HC --> Root[receiptsRoot]
  Root --> MPT
  RLP --> Log["Status + emitter + topic0 + payload checks"]
  MPT --> ReceiptValue[Committed receipt bytes]
  ReceiptValue --> RLP
  Log --> Deposit[Verified deposit facts]
```

## 6. Snapshot trust and schema migration

```mermaid
flowchart LR
  Live[AccountState] --> S4[Schema-4 canonical digest]
  S4 --> Sign[Manifest signer / signature]
  Sign --> Disk[(Snapshot storage)]
  Disk --> Load[Loader]
  Load --> Integrity["Digest + field manifest verify"]
  Integrity --> Auth[External trust policy verify]
  Auth --> Restore[Restore state]
  Integrity --> Quarantine[Quarantine / fail-loud]
  Auth --> Quarantine
  Legacy[Schema-2/3 legacy import] --> Versioned[Version-specific digest]
  Versioned --> Integrity
```

## 7. Critical durability boundary

```mermaid
flowchart LR
  Input[Verified bridge / QC / finality input] --> Stage[Stage next state]
  Stage --> Batch[Atomic durable batch]
  Batch --> Flush["Apply + flush"]
  Flush --> Publish[Publish in-memory state]
  Flush -->|failure| Stop[Fail-stop / operator recovery]
  Publish --> Next[Relay / finality continuation]
```

## 8. BudZero execution and proof boundary

```mermaid
flowchart LR
  Contract[Contract bytecode] --> VM[bud-vm execution]
  VM --> Trace[Execution trace]
  Trace --> Proof[bud-proof / STARK proof]
  Proof --> Verify[Budlum verifier]
  Verify --> Exec[Executor state transition]
  VM --> Host[Host calls: AI request / chain integration]
```

## 9. AI inference lifecycle

```mermaid
flowchart LR
  Model[Model registration] --> Request["Inference request + fee escrow"]
  Request --> Verifiers[Permissionless AI verifiers]
  Verifiers --> Results[Signed result commitments]
  Results --> Threshold[Agreement / equivocation checks]
  Threshold --> Outcome["Finalized outcome + callback"]
  Threshold --> Reclaim[Expired no-consensus fee reclaim]
```

## 11. Mainnet launch gates

```mermaid
flowchart TD
  Sign[signing V4] --> P2[P2 snapshot integrity]
  P2 --> N[Critical durability]
  N --> Audit[External audit / bounty]
  Audit --> Fuzz[Long-running fuzz campaign]
  Fuzz --> HSM[Vendor-native HSM decision/test]
  HSM --> Ceremony["Genesis ceremony + bootnodes"]
  Ceremony --> Freeze[Genesis hash freeze]
  Freeze --> Launch[Mainnet launch approval]
  ZKGate[VerifyMerkle soundness or explicit feature gate] --> Launch
```

## 12. CI and security gates

```mermaid
flowchart LR
  Push[Commit / PR] --> Fmt["Format + lint"]
  Fmt --> Core[Core / BudZero tests]
  Core --> Invariants["BNS, B.U.D., PoA invariant gates"]
  Invariants --> Coverage[Coverage ratchet]
  Coverage --> Supply["deny, SBOM, secret scan, geiger, udeps"]
  Supply --> Smoke[Docker / multinode smoke]
  Smoke --> CI[CI verdict]
  Fuzz["Fuzz quick + nightly campaigns"] -. ongoing evidence .-> CI
```


---

# Comprehensive System Diagrams (Detailed Data Flow)

## 13. Executor: full state transition pipeline

```mermaid
flowchart TD
  subgraph sg1[RPC / P2P Admission]

    Raw[Raw tx bytes] --> Decode["Transaction::decode V4"]
    Decode --> SigCheck["canonical_signing_hash + ed25519 verify"]
    SigCheck -->|fail| RejectSig[REJECT: invalid_signature]
    SigCheck -->|pass| Nonce["nonce == expected_nonce?"]
    Nonce -->|fail| RejectNonce[REJECT: nonce_mismatch]
    Nonce -->|pass| Pool[Mempool admission]
  end

  subgraph sg2[apply_transaction_checked]

    Pool --> Type{TransactionType?}
    Type -->|Transfer| T1[sender.balance.checked_sub total_cost]
    T1 --> T2[receiver.balance.checked_add amount]
    T2 --> T3["sender.nonce += 1"]
    Type -->|Stake| S1[add_validator or increase stake]
    S1 --> S2["C3: has_consensus_keys? -> reject if new + no keys"]
    S2 --> S3[sync_validator_registration]
    Type -->|Unstake| U1["current_stake >= amount?"]
    U1 --> U2[reduce_vote_weight for active proposals]
    U2 --> U3[validator.stake -= amount]
    U3 --> U4[unbonding_queue.push release_epoch]
    Type -->|AiInferenceRequest| AI1["sender.balance >= max_fee + fee?"]
    AI1 --> AI2[ai_registry.submit_request]
    AI2 --> AI3[escrow max_fee from sender]
    Type -->|AiAttachExecutionProof| AE1["structural verify + program_hash bind"]
    AE1 --> AE2[STARK verify via DefaultAdapter]
    AE2 --> AE3[attach_execution_proof]
    AE3 --> AE4[try_finalize_with_proofs]
    Type -->|PrivateTransferSubmit| P1[note_registry.apply_transfer]
    P1 --> P2[live_commitments.remove spent]
    P2 --> P3[spent_nullifiers.insert]
    P3 --> P4[output_commitments.insert]
    Type -->|BridgeLock| BL1[bridge_state.lock]
    BL1 --> BL2[expiry_queue.push]
    Type -->|NftBoost| NB1["booster.balance >= amount + fee"]
    NB1 --> NB2[creator.checked_add creator_share 16%]
    NB2 --> NB3["pending_bud_boost_share += bud_share 4%"]
    NB3 --> NB4[treasury.checked_add protocol_share 80%]
  end

  subgraph sg3[Fee deduction -all tx types]

    T3 --> Fee[sender.balance.saturating_sub tx.fee]
    Fee --> NonceInc[sender.nonce.saturating_add 1]
  end
```

## 14. Privacy layer: Poseidon circuit + note registry state machine

```mermaid
flowchart TD
  subgraph sg4[Wallet-side key derivation]

    Seed[wallet_seed 32 bytes] --> DS[derive_spend_secret SHA3-256 seed // commitment -> u64]
    Seed --> DB[derive_blinding SHA3-256 seed // counter -> u64]
    Seed --> DV[derive_view_key SHA3-256 seed // 0xVIEW -> 32 bytes]
    Addr[address] --> Tag[address_to_recipient_tag SHA3-256 -> u64]
  end

  subgraph sg5[PrivacyCommit opcode -0x20]

    Amount[rs1 = amount u64] --> PC[Poseidon4_hash3 amount blinding recipient_tag]
    Blinding[rs2 = blinding u64 full] --> PC
    RecipTag[imm = recipient_tag i32] --> PC
    PC --> CommitOut[rd = commitment u64]
    CommitOut --> Insert[note_registry.insert_note commitment]
    Insert --> LiveSet[live_commitments BTreeSet]
  end

  subgraph sg6[NullifierCheck opcode -0x21]

    Secret[rs2 = spend_secret] --> NC[Poseidon4_hash secret DOMAIN_NULLIFIER]
    NC --> NullOut[derived_nullifier u64]
    Claimed[rs1 = claimed_nullifier] --> EqCheck{derived == claimed?}
    NullOut --> EqCheck
    EqCheck -->|yes| Rd1[rd = 1 valid]
    EqCheck -->|no| Rd0[rd = 0 invalid]
    Rd1 --> SpentSet[spent_nullifiers BTreeSet insert]
    SpentSet --> DoubleSpend{already in set?}
    DoubleSpend -->|yes| Reject[REJECT: double-spend]
  end

  subgraph sg7[SumConservation opcode -0x22]

    SumIn[rs1 = Sum input amounts] --> SC{sum_in == sum_out AND both < P}
    SumOut[rs2 = Sum output amounts] --> SC
    SC -->|yes| Rd1c[rd = 1 balanced]
    SC -->|no| Rd0c[rd = 0 unbalanced]
  end

  subgraph sg8[AIR constraints -plonky3_air]

    Selector[is_privacy_commit selector -> opcode 0x20]
    PoseidonState[s0=rs1 s1=rs2 blinding s2=imm recipient s3..7=0]
    NullSelector[is_nullifier_check -> opcode 0x21]
    NullState[s0=rs2 secret s1=DOMAIN_NULLIFIER s2..7=0]
    SumSelector[is_sum_conservation -> opcode 0x22]
    SumState[s0=rs1 sum_in s1=rs2 sum_out]
    S2Guard["Goldilocks P bound: both < 0xFFFFFFFF00000001"]
  end
```

## 15. Bridge: full cross-domain message verification pipeline

```mermaid
flowchart TD
  subgraph sg9[Source domain -e.g. Ethereum]

    Tx[Lock transaction] --> Event[Emitted lock event]
    Event --> Block[Block with receipts_root]
    Block --> Confirm[N confirmation blocks]
  end

  subgraph sg10[Relayer proof construction]

    Confirm --> Header["Target header + confirmation chain"]
    Header --> Receipt[Receipt envelope bytes]
    Receipt --> MPTProof["MPT proof nodes + receipt key"]
    MPTProof --> CrossMsg[CrossDomainMessage constructed]
    CrossMsg --> MsgId[message_id = hash fields]
    CrossMsg --> PayloadHash[payload_hash = bridge_payload_hash asset_id amount]
    CrossMsg --> Correlation[correlation_id for burn->unlock]
  end

  subgraph sg11[Budlum verification pipeline]

    MsgId --> VerifyId[message.verify_id hash check]
    VerifyId -->|fail| Reject1[REJECT: invalid_message_id]
    VerifyId -->|pass| ParentCheck["parent_hash + height checks"]
    ParentCheck --> RLPLDecode[Strict RLP decoder]
    RLPLDecode --> MPTVerify[Merkle-Patricia verifier]
    MPTVerify --> ReceiptValue[Committed receipt bytes]
    ReceiptValue --> StatusCheck["status == Success?"]
    StatusCheck -->|fail| Reject2[REJECT: receipt_failed]
    StatusCheck -->|pass| EmitterCheck["emitter + topic0 match?"]
    EmitterCheck --> PayloadCheck[": payload_hash == bridge_payload_hash"]
    PayloadCheck -->|fail| Reject3[REJECT: payload_hash_mismatch]
    PayloadCheck -->|pass| ReplayCheck["replay.is_processed?"]
    ReplayCheck -->|yes| Reject4[REJECT: already_processed]
    ReplayCheck -->|pass| Kind{MessageKind?}
    Kind -->|BridgeLock| Mint[bridge_state.mint -> add_balance recipient]
    Kind -->|BridgeBurn| Unlock[bridge_state.unlock -> refund owner]
  end

  subgraph sg12[Safety gates]

    Expiry[expiry_height check] --> Mint
    Correlation2[correlation_id mandatory for burn] --> Unlock
    AmountCheck["amount <= u64::MAX"] --> Mint
    FeeCheck[1% relayer fee calculation] --> Mint
    ReplayNonce[: ReplayNonceStore pruning MAX=65536] --> ReplayCheck
  end
```

## 16. AI inference + execution proof: full lifecycle with STARK

```mermaid
flowchart TD
  subgraph sg13[Model registration]

    Owner[Model owner address] --> Spec["AiModelSpec: model_hash + version + thresholds"]
    Spec --> Class[execution_class: FixedPointMlpV1 = 1]
    Class --> ProgHash[execution_program_hash = matmul_program_hash spec]
    Spec --> RequireProof[require_execution_proof flag]
    Spec --> Reg[ai_registry.models.insert model_id -> spec]
    Reg --> ModelRoot[ai_root -> AccountState.calculate_state_root]
  end

  subgraph sg14[Inference request]

    User[Requester] --> Req["AiInferenceRequest: model_id + input_commitment + max_fee"]
    Req --> Balance2["sender.balance >= max_fee + tx.fee"]
    Balance -->|fail| Reject1[REJECT: insufficient_balance]
    Balance -->|pass| Submit[ai_registry.submit_request]
    Submit --> Escrow[escrow max_fee from sender]
    Submit --> ReqId[request_id = calculate_id canonical hash]
  end

  subgraph sg15[Verifier responses]

    Req --> V1[Verifier 1: compute output -> sign result]
    Req --> V2[Verifier 2: compute output -> sign result]
    Req --> VN[Verifier N: compute output -> sign result]
    V1 --> R1["AiInferenceResult: output_commitment + signature"]
    V2 --> R2["AiInferenceResult: output_commitment + signature"]
    VN --> RN["AiInferenceResult: output_commitment + signature"]
  end

  subgraph sg16[Agreement threshold]

    R1 --> Agree[agreeing_verifiers: same output_commitment]
    R2 --> Agree
    RN --> Agree
    Agree --> Count{count >= agreement_threshold?}
    Count -->|yes| Finalize[Finalized outcome]
    Count -->|no| Wait[Wait for more results]
    Wait --> Deadline{deadline_block exceeded?}
    Deadline -->|yes| Reclaim[requester reclaims escrowed max_fee]
    Deadline -->|no| Wait
  end

  subgraph sg17[Execution proof pipeline]

    Model2["FixedPointMlpSpec dims+weights+biases"] --> Host[eval_fixed_point_mlp i32 MAC host]
    Host --> Output[output limbs i32 vec]
    Model2 --> Guest["build_matmul_guest_program: Load+Mul+Add+ReLU+Poseidon+Halt"]
    Guest --> Bytecode[encoded u64 instructions]
    Bytecode --> ProgHash2[program_hash_from_words SHA3-256]
    Model2 --> Weights[weights_digest SHA3-256]
    Bytecode --> Prove[prove_bytecode -> STARK proof]
    Prove --> Envelope["ProofEnvelope: degree_bits + proof_bytes postcard"]
    Envelope --> Proof["AiExecutionProof: commitments + hash + proof"]
  end

  subgraph sg18[Proof attachment + finalization]

    Proof --> AttachTx[AiAttachExecutionProof tx]
    AttachTx --> StructVerify[verify_execution_proof_structural_with_model]
    StructVerify --> CommitCheck["commitments_match request+result"]
    StructVerify --> ModelBind["program_hash == spec.execution_program_hash"]
    StructVerify --> SizeCheck["proof_bytes <= MAX_PROOF_BYTES"]
    AttachTx --> StarkVerify[verify_execution_proof_stark via DefaultAdapter]
    StarkVerify --> Envelope2[deserialize ProofEnvelope postcard]
    Envelope2 --> PUBCheck[public_inputs_hash match]
    Envelope2 --> DegreeCheck["degree_bits <= MAX_DEGREE_BITS"]
    Envelope2 --> BackendCheck[backend contains Plonky3 or test]
    StarkVerify --> FRI[FRI verification]
    AttachTx --> Attach[attach_execution_proof request_id verifier]
    Attach --> TryFinal[try_finalize_with_proofs]
    TryFinal --> RequireCheck{require_execution_proof?}
    RequireCheck -->|yes| ProofRequired[proof must be attached]
    RequireCheck -->|no| AttestOnly[attestation sufficient]
  end

  subgraph sg19[Gas metering]

    GasEst[estimate_full_gas spec proof_bytes_len]
    GasEst --> Structural["GAS_BASE_STRUCTURAL 500 + 2/param + 50/layer"]
    GasEst --> Stark["GAS_BASE_STARK 10000 + 100/KiB proof"]
    GasEst --> Budget{gas <= max_fee?}
    Budget -->|no| RejectGas[REJECT: gas_exceeded]
  end
```

## 17. Consensus finality: all 5 domain adapters

```mermaid
flowchart TD
  subgraph sg20[PoW domain adapter]

    PowCommit["DomainCommitment: domain_block_hash + cumulative_work"]
    PowProof["FinalityProof::PoW: nonce + extra_nonce"]
    PowVerify["verify: declared_head_hash == commitment.domain_block_hash"]
    PowVerify --> WorkCheck[cumulative_work internal consistency]
    WorkCheck --> MinWork[min_work threshold check]
  end

  subgraph sg21[PoS domain adapter]

    PosCommit["DomainCommitment: validators_root + epoch"]
    PosProof["FinalityProof::PoS: BLS certificate"]
    PosVerify[verify: cert.verify BLS aggregate signature]
    PosVerify --> SignerCheck["signers subset of validator_set"]
    SignerCheck --> Threshold["2/3+ stake threshold"]
    PosVRF[VRF: calculate_seed -> validator selection]
    PosVRF --> SeedRisk[C2: poison fallback -> predictable seed]
  end

  subgraph sg22[BFT domain adapter]

    BftCommit["DomainCommitment: round + state_hash"]
    BftProof["FinalityProof::BFT: BLS certificate"]
    BftVerify[verify: BLS cert with signer_count]
    BftVerify --> QuorumCheck[quorum threshold met]
  end

  subgraph sg23[ZK domain adapter]

    ZkCommit["DomainCommitment: proof_hash + program_hash"]
    ZkProof["FinalityProof::ZK: STARK ProofEnvelope"]
    ZkVerify[verify: ProofClaimRegistry first-valid-wins]
    ZkVerify --> StarkCheck["DefaultAdapter::verify envelope"]
    StarkCheck --> PublicInputs[public_inputs_hash match]
  end

  subgraph sg24[PoA domain adapter -isolated]

    PoaCommit["DomainCommitment: authorities_root + round"]
    PoaProof["FinalityProof::PoA: authorities + signatures vec"]
    PoaVerify[verify: ed25519 signature set]
    PoaVerify --> PoaMsg[poa_commit_signing_message commitment-bound]
    PoaMsg --> QuorumPoa[quorum count met no stake]
    PoaIsolation[PoA NO stake in PermissionlessRegistry]
    PoaIsolation --> SeparateReg[PoaMembershipRegistry KYC-only]
  end

  subgraph sg25[Global settlement]

    PowVerify --> Global["GlobalBlockHeader 12+ roots"]
    PosVerify --> Global
    BftVerify --> Global
    ZkVerify --> Global
    PoaVerify --> Global
    Global --> DomainSep[BDLM_GLOBAL_BLOCK_V2 domain separation]
    Checkpoint[finality checkpoint block] --> Build[apply_block_end_roots builds the header in block]
    Build --> Global
    Global --> Summary[global_header_summary in the state root]
    Global --> Reads[bud_getGlobalHeader / bud_getGlobalHeaderProof]
  end
```

The global header is a consensus object. The
transition of every finality checkpoint block builds it from the state at the
end of that block, so every node derives the same bytes; the state root
commits its hash as `global_header_summary`, and the checkpoint's finality
certificate covers the block that commits it. The header carries no state
root and no block hash, so nothing it folds depends on it. Operators read
headers and root proofs with `bud_getGlobalHeader` and
`bud_getGlobalHeaderProof`; `bud_sealGlobalHeader` is refused. A light client
walks trust anchor, finality certificate, block, global header, root:
`budlum-light` checks the last step with a header opening from the export
(`global_headers`, `--require-global-headers`). The walk then reaches past the
hub: each entry of the export's `finality_reads` carries the Universal
Finality Certificate and inclusion proofs for the domain rows a client wants,
and the certificate is accepted only if the verified header commits to it
(`finality_certificate_root`). One trust anchor thus verifies the finalized
root of every domain the certificate carries, and each read prints the
`--trusted-finality-checkpoint` / `--trusted-finality-digest` pair that
`bud finality show` and `bud finality route` require.

## 18. Registry: complete stake + slash + unbond state machine

```mermaid
stateDiagram-v2
  [*] --> Unregistered
  Unregistered --> Staked: Stake tx (amount >= MIN_STAKE)
  Staked --> Active: sync_validator_registration
  Active --> Active: additional Stake (increase stake)
  Active --> Slashed: SlashingReport (DoubleSign/MaliciousBehaviour)
  Active --> Jailed: SlashingReport (LivenessFault)
  Active --> Unbonding: Unstake tx
  Slashed --> Unregistered: stake = 0 (100% slash)
  Slashed --> Active: partial slash (stake > 0)
  Jailed --> Active: jail_until <= current_epoch
  Jailed --> Slashed: escalated evidence
  Unbonding --> Unregistered: epoch >= release_epoch -> balance refund
  Unbonding --> Slashed: slash during unbonding

  note right of Active
    RoleId: VALIDATOR VERIFIER RELAYER
    PROVER STORAGE_OPERATOR AI_VERIFIER
    ATTESTER AI_OPERATOR CONTENT_VALIDATOR
    Cross-role: slash one -> jail ALL
  end note

  note right of Slashed
    slash_ratio configurable per condition
    DoubleSign: 100%
    MaliciousBehaviour: 100%
    LivenessFault: configurable %
    slash_amount = stake x ratio
  end note
```

## 19. Wallet: complete signing + privacy + TEE pipeline

```mermaid
flowchart TD
  subgraph sg26[Key derivation]

    Entropy[CSPRNG 16/32 bytes getrandom] --> Mnemonic[BIP39 2048-word English wordlist]
    Mnemonic --> Checksum[checksum verify: SHA256 first N bits]
    Mnemonic --> Seed[PBKDF2-HMAC-SHA512 2048 iterations -> 32 bytes]
    Seed --> SLIP10[SLIP-10 Ed25519 hardened HD m/44'/coin'/account']
    SLIP10 --> SigningKey[ed25519_dalek SigningKey]
    SigningKey --> VerifyingKey[VerifyingKey 32 bytes]
    VerifyingKey --> Address[SHA3-256 -> BudlumAddress]
  end

  subgraph sg27[V4 transaction signing]

    Payload[Transaction payload] --> Canonical[canonical_signing_hash V4]
    Canonical --> Fields["chain_id + nonce + to + amount + fee + data + type"]
    Fields --> Preimage[SHA3-256 domain-separated preimage]
    Preimage --> Ed25519Sign[SigningKey.sign preimage]
    Ed25519Sign --> Signature[ed25519 Signature 64 bytes]
    Signature --> Tx["Transaction: payload + signature + V4 marker"]
  end

  subgraph sg28[Privacy key derivation]

    Seed --> SpendSecret[derive_spend_secret seed // commitment -> u64]
    Seed --> Blinding[derive_blinding seed // counter -> u64]
    Seed --> ViewKey[derive_view_key seed // 0xVIEW -> 32 bytes]
    SpendSecret --> Nullifier[Poseidon2 secret DOMAIN_NULLIFIER]
    Blinding --> Commit[Poseidon3 amount blinding recipient_tag]
  end

  subgraph sg29[TEE execution-time confidentiality]

    TeeConfig[TeeBackendKind: None/ClientSgx/ServerNitro]
    TeeConfig -->|None| NoTee[Plaintext signing path]
    TeeConfig -->|Sgx/Nitro| TeeRuntime[TeeRuntime.seal_private_intent]
    TeeRuntime -->|available| Sealed[Sealed intent -> enclave]
    TeeRuntime -->|unavailable| FailClosed[FAIL-CLOSED: refuse plaintext]
  end

  subgraph sg30[Memory safety]

    Drop["Wallet::drop"] --> ZeroizeMnemonic[mnemonic.zeroize]
    Drop --> ZeroizeSeed[seed.zeroize]
    Drop --> ZeroizeKey[signing_key zeroize internal]
  end

  subgraph sg31[Social recovery]

    Guardians["GuardianApproval: threshold + timelock"] --> Proposal[RecoveryProposal]
    Proposal --> Digest[BDLM_WALLET_RECOVERY_PROPOSAL_V1 domain-separated]
    Proposal --> Timelock["executable_after = created_block + timelock"]
    Proposal --> Rotate[rotate_guardian for compromised]
  end
```

## 20. BudZero STARK: bytecode to verified proof pipeline

```mermaid
flowchart TD
  subgraph sg32[Guest program construction]

    Spec[FixedPointMlpSpec] --> Guest[build_matmul_guest_program]
    Guest --> Load["Load instructions: weights + inputs from memory"]
    Guest --> Mul[Mul instructions: weight x input]
    Guest --> Add["Add instructions: accumulate + bias"]
    Guest --> ReLU["Lt + Jnz conditional: if acc < 0 -> acc = 0"]
    Guest --> Poseidon[Poseidon commitment over outputs]
    Guest --> Halt[Halt instruction]
    Guest --> Words[Vec u64 encoded instructions]
    Words --> ProgHash[program_hash_from_words SHA3-256]
  end

  subgraph sg33[bud-vm execution]

    Words --> Decode[decode_instruction raw u64 -> Instruction]
    Decode --> MainnetGate["MainnetActivation: VerifyMerkle + VerifyInference gates"]
    MainnetGate --> S5["S5: env var gate REMOVED, always full activation"]
    Decode --> Execute[opcode dispatch: Add/Sub/Mul/Load/Store/Poseidon/etc]
    Execute --> Trace[Execution trace: Vec Step]
    Trace --> Fields[pc next_pc opcode rs1 rs2 rd imm registers memory]
    Trace --> MerkleExp[VerifyMerkle: 64 expansion rows per path step]
    Trace --> InferExp[VerifyInference: 8 expansion rows commitment chain]
    Trace --> GasUsed[gas_used accumulation per opcode cost]
  end

  subgraph sg34[bud-proof AIR constraints -plonky3_air]

    Trace --> Matrix[RowMajorMatrix TRACE_WIDTH=414 columns]
    Matrix --> Selectors["38 opcode selectors boolean + exclusive sum"]
    Matrix --> RegBus[Register bus LogUp argument]
    Matrix --> MemBus[Memory bus LogUp argument]
    Matrix --> ProgBus[Program bus LogUp argument]
    Matrix --> PoseidonC[Poseidon gadget: 4 rounds alpha=7 MDS 8x8]
    Matrix --> MerkleC["Merkle path: 64-round Poseidon chain + root check"]
    Matrix --> InferC["VerifyInference: selector + expansion commitment consistency"]
    Matrix --> S2C[SumConservation: Goldilocks P bound guard]
    Matrix --> S6C[Syscall: unknown imm -> rd_val_new = 0 polynomial guard]
    Matrix --> PrivacyC[PrivacyCommit: s0=amount s1=blinding s2=recipient_tag]
    Matrix --> PublicInputs[48 public values: chain_id roots gas exit_code trace_len event_digest]
  end

  subgraph sg35[Plonky3 STARK prover]

    Matrix --> Commit1[Commit phase 1: main trace Merkle]
    Commit1 --> Commit2[Commit phase 2: auxiliary trace LogUp]
    Commit2 --> FRI[FRI folding: degree reduction]
    FRI --> Query[Query phase: random openings]
    Query --> ProofBytes[Proof bytes serialized]
    ProofBytes --> Envelope[ProofEnvelope: version backend degree_bits public_inputs_hash proof_bytes]
    Envelope --> Postcard[postcard serialize]
  end

  subgraph sg36[Verifier]

    Postcard --> Deserialize[postcard deserialize ProofEnvelope]
    Deserialize --> PUBHash[public_inputs_hash match]
    Deserialize --> DegreeCheck["degree_bits <= MAX_DEGREE_BITS"]
    Deserialize --> BackendCheck["backend in Plonky3 test"]
    Deserialize --> FRIVerify[FRI verification]
    FRIVerify --> Result{valid?}
    Result -->|yes| Accept[ACCEPT: proof verified]
    Result -->|no| Reject[REJECT: invalid proof]
  end
```

## 21. Governance: proposal to execution pipeline

```mermaid
flowchart TD
  subgraph sg37[Proposal creation]

    Proposer[Proposer address] --> Type{ProposalType?}
    Type -->|ChangeBlockReward| P1[value: new reward amount]
    Type -->|ChangeFeeParams| P2[value: new fee parameters]
    Type -->|SetConstitutionParameter| P3["key + value bounded"]
    Type -->|SetEncryptionPolicy| P4["policy: version + suite + limits"]
    P1 --> Gov[governance.proposals.push]
    P2 --> Gov
    P3 --> Gov
    P4 --> Gov
    Gov --> Epoch["start_epoch + end_epoch"]
    Gov --> Activation[activation_epoch timelock]
  end

  subgraph sg38[Voting period]

    Epoch --> Active[Active status]
    Active --> Vote[Voter: stake-weighted]
    Vote --> For["votes_for += voter.stake"]
    Vote --> Against["votes_against += voter.stake"]
    Vote --> Snapshot[voter_weights snapshot]
    Snapshot --> Unstake[Unstake during voting -> reduce_vote_weight]
    Active --> Cancel[cancel_proposal owner-only]
  end

  subgraph sg39["Epoch advance: finalize"]

    EndEpoch["current_epoch >= end_epoch"] --> Finalize[proposal.finalize]
    Finalize --> TotalStake[total_stake = get_total_stake]
    TotalStake --> Quorum[quorum_pct = 33%]
    Quorum --> Check{votes >= quorum AND for > against?}
    Check -->|yes| Passed[Status: Passed]
    Check -->|no| Rejected[Status: Rejected]
  end

  subgraph sg40["Activation: execute"]

    Passed --> ActCheck["current_epoch >= activation_epoch?"]
    ActCheck -->|yes| Execute[execute_proposal]
    ActCheck -->|no| Wait[Wait for activation]
    Execute -->|ChangeBlockReward| SetReward[block_reward = new_value]
    Execute -->|ChangeFeeParams| SetFee[fee_params = new_value]
    Execute -->|SetConstitutionParameter| SetConst[parameter update with whitelist check]
    Execute -->|SetEncryptionPolicy| SetEnc[encryption_policies.insert DAO-managed]
    Execute --> Whitelist[GOVERNANCE_PARAMETER_WHITELIST validation]
    Whitelist -->|not whitelisted| RejectParam[REJECT: non_whitelisted_parameter]
  end
```

## 22. Tokenomics: burn + vesting + reward state machine

```mermaid
flowchart TD
  subgraph sg41[Genesis allocation -100M BUD, 6 decimals]

    Total[100_000_000 x BUD_UNIT] --> Community[10M -> community accounts]
    Total --> Liquidity[10M -> liquidity accounts]
    Total --> Ecosystem[20M -> ecosystem accounts]
    Total --> Team["20M -> team_vesting cliff+linear"]
    Total --> BurnReserve[40M -> burn_reserve_address]
  end

  subgraph sg42[process_timed_burn -epoch-triggered]

    Epoch[advance_epoch] --> Trigger[process_timed_burn called]
    Trigger --> Rate[annual_burn_rate x BUD_UNIT / epochs_per_year]
    Rate --> BurnFrom[burn_from burn_reserve_address amount]
    BurnFrom --> Supply[circulating_supply decreases]
    BurnFrom --> Exhausted{reserve == 0?}
    Exhausted -->|yes| Stop[Stop burning]
    Exhausted -->|no| Continue[Continue next epoch]
  end

  subgraph sg43[Metabolic tx-fee burn]

    Tx[Transaction applied] --> Fee[tx.fee collected]
    Fee --> Ratio[tx_fee_burn_ratio x fee]
    Ratio --> BurnFee[burn_from sender amount]
    Fee --> Remainder[remainder -> proposer/treasury]
  end

  subgraph sg44[Team vesting -cliff + linear]

    TeamAlloc[20M team allocation] --> Cliff[cliff_epochs: no unlock]
    Cliff --> Linear[linear unlock per epoch after cliff]
    Linear --> Spendable["spendable_balance = balance - locked_at epoch"]
    Spendable --> Transfer{transfer amount <= spendable?}
    Transfer -->|yes| Allow[Transfer allowed]
    Transfer -->|no| RejectVest[REJECT: vesting_locked]
  end

  subgraph sg45[Supply cap enforcement]

    BlockReward[block_reward mint] --> CapCheck["total_bud_committed <= 100M?"]
    CapCheck -->|yes| Mint[Allow mint]
    CapCheck -->|no| CapReject[REJECT: supply_cap_exceeded]
    TotalBud["total_bud_committed = circulating + staked + unbonding"]
    TotalBud --> CapCheck
  end

  subgraph sg46[Fee market -EIP-1559]

    BaseFee[block base_fee] --> Adjust[±12.5% based on gas usage]
    Adjust --> NewBase[block N base_fee]
    Tx2[Transaction] --> Effective["effective_fee = min max_fee base_fee+priority"]
    Effective --> Burn2[base_fee portion burned]
    Effective --> Tip[priority_fee -> proposer]
  end
```

## 23. P2P protocol stack: libp2p to application

```mermaid
flowchart TD
  subgraph sg47[Transport layer]

    TCP[TCP /ip4/0.0.0.0/tcp/4001]
    QUIC[QUIC /ip4/0.0.0.0/udp/4001/quic-v1]
    Identity[Ed25519 PeerId identity key]
    TCP --> Libp2p[libp2p Swarm]
    QUIC --> Libp2p
    Identity --> Libp2p
  end

  subgraph sg48[Peer discovery]

    Kademlia[Kademlia DHT]
    Bootstrap[Bootstrap nodes from config]
    DNS[Dns seed resolution]
    Kademlia --> Peers[PeerManager known peers]
    Bootstrap --> Kademlia
    DNS --> Bootstrap
  end

  subgraph sg49[Gossipsub messaging]

    Topics[Topic: blocks txs finality snapshots]
    MsgIn[Incoming message] --> Dedup[MessageId dedup SipHash]
    Dedup --> Validate[Message validation]
    Validate --> SizeCheck[MAX_MESSAGE_SIZE 10MB]
    SizeCheck -->|oversized| Score1[report_oversized_message penalty]
    SizeCheck -->|ok| Dispatch[Dispatch to handler]
    Dispatch --> BlockHandler[block received -> validate_and_add_block]
    Dispatch --> TxHandler[tx received -> mempool admission]
    Dispatch --> FinalityHandler[finality cert -> apply_qc_fault_verdict]
  end

  subgraph sg50[Reputation scoring]

    Score[PeerScore: -100 to 100]
    Score --> Good["Valid block/tx relay: +reward"]
    Score --> Bad1[Invalid block: report_invalid_block penalty]
    Score --> Bad2[Invalid tx: report_invalid_tx penalty]
    Score --> Bad3[Oversized msg: report_oversized_message penalty]
    Score --> RateLimit[Rate limit exhaustion: dedicated penalty]
    Score --> Ban{score <= -100?}
    Ban -->|yes| BanPeer["Ban peer + disconnect"]
    Ban -->|no| Continue[Continue connection]
    Eclipse[max_peers_per_subnet /24 = 4] --> Score
    Eclipse --> Idempotent[note_connected/disconnected idempotent]
  end

  subgraph sg51[Snapshot synchronization]

    SnapReq[Snapshot request] --> Chunks[MAX_SNAPSHOT_CHUNKS = 4096]
    Chunks --> Concurrent[MAX_CONCURRENT_SNAPSHOTS = 10]
    Chunks --> Verify["Schema-4 digest + field manifest verify"]
    Verify --> Restore[Restore AccountState]
    Verify --> Quarantine[Quarantine on failure]
  end
```

## 24. Pollen data marketplace: full grant + encryption + AI gate

```mermaid
flowchart TD
  subgraph sg52[DataAsset registration]

    Owner[Data owner address] --> Asset["DataAsset: asset_id + metadata"]
    Asset --> Registry[MarketplaceRegistry.data_assets.insert]
    Asset --> Root1[data_assets_root -> Pollen root -> state_root]
  end

  subgraph sg53[AccessGrant lifecycle]

    Asset --> Grant["AccessGrant: grant_id + grantee + scope + expiry + max_reads"]
    Grant --> GrantReg[MarketplaceRegistry.access_grants.insert]
    Grant --> Root2[access_grants_root -> Pollen root]
    Grant --> Revoke[Revoke: owner-only -> remove from registry]
    Grant --> Expire["Expiry: block > expiry_block -> invalid"]
    Grant --> Exhaust[max_reads reached -> exhausted]
  end

  subgraph sg54[SaleAuthorization + purchase]

    Asset --> Sale["SaleAuthorization: seller + buyer + price + duration"]
    Sale --> SaleReg[MarketplaceRegistry.sale_authorizations.insert]
    Sale --> Purchase["PollenPurchaseReceipt: seller auth + buyer + grant + payment"]
    Purchase --> IssueGrant[issue_grant_from_sale_authorization]
    IssueGrant --> NewGrant[New AccessGrant for buyer]
    Purchase --> ReceiptReg[purchase_receipts.insert -> root]
  end

  subgraph sg55[EncryptionPolicy -DAO-managed]

    DAO[Governance proposal] --> SetPolicy[SetEncryptionPolicy action]
    SetPolicy --> Policy["EncryptionPolicy: version + hpke_suite + min_key + max_duration"]
    Policy --> PolicyReg[MarketplaceRegistry.encryption_policies.insert]
    Policy --> NoDecrypt[NO decrypt/key/read override fields]
    Policy --> AssetPolicy[AssetEncryptionPolicy per-asset]
    AssetPolicy --> Validate["validate_static: algorithm + key_length + rotation"]
    Validate --> RejectNone["EncryptionAlgorithm::None REJECTED"]
  end

  subgraph sg56[AI inference data gate]

    Req[AiInferenceRequest] --> InputRef["input_ref: Pollen data reference?"]
    InputRef -->|no poll| Legacy["Legacy opaque path, no grant needed"]
    InputRef -->|yes poll| GrantCheck{valid AccessGrant exists?}
    GrantCheck -->|no grant| Deny1[REJECT: ai_data_access_denied]
    GrantCheck -->|expired| Deny2[REJECT: grant_expired]
    GrantCheck -->|revoked| Deny3[REJECT: grant_revoked]
    GrantCheck -->|exhausted| Deny4[REJECT: grant_exhausted]
    GrantCheck -->|wrong grantee| Deny5[REJECT: grantee_mismatch]
    GrantCheck -->|valid| Allow[ALLOW: data read permitted]
    Allow --> Consume[Increment read count]
    Consume --> FailCheck[Failed request does NOT consume grant]
  end

  subgraph sg57[D-Web Passport evidence]

    BNSName[BNS name] --> Profile[DwebPassportProfile]
    Profile --> Evidence[EvidenceCard: BNS verified/expired]
    Profile --> PollenSummary[Pollen lineage counts]
    Profile --> Bundle[PassportProofBundle deterministic root]
    Bundle --> Warning["Warning hash only, NO plaintext"]
    Profile --> RPC[bud_passportGetProfile read-only]
    Bundle --> RPC2[bud_passportGetProofBundle read-only]
  end
```

## 25. Cross-domain message verification: EVM MPT deep dive

```mermaid
flowchart TD
  subgraph sg58[Target chain header validation]

    BlockNum[block_number] --> Height["source_height >= deployment_height"]
    ParentHash[parent_hash] --> Chain[chain continuity check]
    Confirm[N confirmations] --> Depth["depth >= min_confirmations"]
    ReceiptsRoot[receipts_root] --> MPT[MPT root for proof verification]
    StateRoot[state_root] --> AccRoot[account state verification]
  end

  subgraph sg59[Strict RLP decoding]

    Bytes[Receipt envelope bytes] --> Prefix[RLP prefix byte]
    Prefix -->|0xf7..0xff| List[RLP list header]
    Prefix -->|0x80..0xb7| String[RLP string]
    List --> Status[Status field: 0x0 = fail 0x1 = success]
    List --> Logs[Logs array]
    Logs --> Topic0[topic0: event signature]
    Logs --> Emitter["Emitter address: known contract?"]
    Logs --> Data[Data: payload bytes]
  end

  subgraph sg60[Merkle-Patricia trie verification]

    Key[RLP encode receipt index] --> Nibble[Convert to nibbles]
    Nibble --> Root[Start at receipts_root]
    Root --> Node{Node type?}
    Node -->|Branch| Branch["16 children + value"]
    Node -->|Extension| Extension["shared nibbles + next"]
    Node -->|Leaf| Leaf["remaining nibbles + value"]
    Branch --> Match[Match next nibble -> child]
    Extension --> Shared[Verify shared prefix matches]
    Leaf --> Remain[Verify remaining nibbles match]
    Match --> Next[Recurse into child node]
    Shared --> Next
    Remain --> Value[Extract leaf value = receipt bytes]
  end

  subgraph sg61[Payload verification]

    Value --> DecodeReceipt[Decode receipt bytes]
    DecodeReceipt --> StatusCheck{status == 0x1 success?}
    StatusCheck -->|no| Reject1[REJECT: transaction_failed]
    StatusCheck -->|yes| EmitterCheck{emitter in allowlist?}
    EmitterCheck -->|no| Reject2[REJECT: unknown_emitter]
    EmitterCheck -->|yes| TopicCheck{topic0 matches expected event?}
    TopicCheck -->|no| Reject3[REJECT: wrong_event_type]
    TopicCheck -->|yes| PayloadHash[": payload_hash == bridge_payload_hash asset_id amount"]
    PayloadHash -->|fail| Reject4[REJECT: payload_hash_mismatch]
    PayloadHash -->|pass| Accept[ACCEPT: verified deposit/lock facts]
  end
```
## 26. Privacy layer: note lifecycle (D2)

```mermaid
flowchart LR
  Seed[Wallet seed] --> Derive["derive_spend_secret + derive_blinding"]
  Derive --> Note[PrivateNoteInput / PrivateNoteOutput]
  Note --> Commit[PrivacyCommit opcode -> Poseidon3]
  Commit --> Reg[L1NoteRegistry live_commitments]
  Note --> Null[NullifierCheck opcode -> Poseidon2]
  Null --> Spent[spent_nullifiers set]
  Reg --> Transfer[PrivateTransferSubmit tx]
  Transfer --> Verify[SumConservation opcode]
  Transfer --> Apply["apply_transfer: remove commitment + insert nullifier"]
  ViewKey[View key disclosure] -. selective .-> Audit[Auditor / authority]
  TEE[TEE opt-in] -. encrypt .-> Note
```

## 27. Wallet-core architecture

```mermaid
flowchart TD
  Entropy[CSPRNG entropy] --> BIP39[BIP39 mnemonic 12/24 words]
  BIP39 --> Seed[PBKDF2 -> 32-byte seed]
  Seed --> SLIP10[SLIP-10 Ed25519 HD derivation]
  SLIP10 --> KeyPair["SigningKey + VerifyingKey"]
  KeyPair --> Address[SHA3-256 -> BudlumAddress]
  KeyPair --> Sign[V4 canonical signing]
  Seed --> Privacy[derive_spend_secret / derive_blinding]
  Seed --> ViewKey[derive_view_key]
  TEE[TeeRuntime opt-in] -. seal .-> Sign
  Zeroize[Zeroize on drop] -. cleanup .-> Seed
  Zeroize -. cleanup .-> BIP39
  Recovery[Social recovery guardians] -. restore .-> Seed
```

## 28. Governance lifecycle

```mermaid
flowchart LR
  Propose[Proposal submitted] --> Active[Active voting period]
  Active --> Vote[Stake-weighted votes for/against]
  Active --> Timelock[activation_epoch timelock]
  Vote --> Finalize[Epoch advance -> finalize]
  Finalize -->|quorum met + majority| Passed[Passed]
  Finalize -->|quorum not met| Rejected[Rejected]
  Passed --> Execute[Execute governance action]
  Timelock --> Execute
  Execute --> Params[Update chain parameters]
  Execute --> BlockReward[Change block reward]
  Execute --> Constitution[Update constitution guardrails]
  Cancel[Proposal cancellation] -. owner only .-> Active
```

## 29. Tokenomics flow

```mermaid
flowchart TD
  Genesis[100M BUD genesis] --> Community[Community 10M]
  Genesis --> Liquidity[Liquidity 10M]
  Genesis --> Ecosystem[Ecosystem 20M]
  Genesis --> Team["Team 20M vesting cliff+linear"]
  Genesis --> BurnReserve[Burn reserve 40M]
  BurnReserve --> TimedBurn[process_timed_burn epoch-triggered]
  TxnFee[Tx fee] --> FeeBurn[tx_fee_burn_ratio metabolic burn]
  TxnFee --> Proposer[Proposer tip]
  TxnFee --> Treasury[Treasury share]
  BlockReward[block_reward mint] --> Proposer2[Block producer]
  TimedBurn --> Sink["Burn sink, supply decreases"]
  FeeBurn --> Sink
```

## 30. P2P network topology

```mermaid
flowchart TB
  Node[Budlum node] --> Gossip[Gossipsub topics]
  Gossip --> Blocks[Block announcements]
  Gossip --> Txs[Transaction relay]
  Gossip --> Finality[Finality certificates]
  Node --> Peers[PeerManager]
  Peers --> MaxPeers[MAX_PEERS = 50]
  Peers --> Subnet[max_peers_per_subnet /24 = 4]
  Peers --> Score[Reputation scoring]
  Score --> Ban["Ban threshold <= -100"]
  Node --> Snap[Snapshot sync]
  Snap --> Chunks[MAX_SNAPSHOT_CHUNKS = 4096]
  Snap --> Concurrent[MAX_CONCURRENT_SNAPSHOTS = 10]
  Node --> Identity[Ed25519 identity key]
  Identity --> Auth[Peer authentication]
```

## 31. Permissionless registry architecture

```mermaid
flowchart LR
  Stake[Stake tx] --> Reg[PermissionlessRegistry]
  Reg --> Roles["RoleId: VALIDATOR, VERIFIER, RELAYER, PROVER, STORAGE_OPERATOR, AI_VERIF..."]
  Reg --> Slash[SlashingReport -> slash]
  Slash --> DoubleSign[DoubleSign -> 100%]
  Slash --> Liveness[LivenessFault -> configurable]
  Slash --> Malicious[MaliciousBehaviour -> 100%]
  Reg --> Unbond[Unbond tx -> unbonding_queue]
  Unbond --> Epoch[Epoch advance -> release]
  CrossRole[Cross-role slashing] -. slash one .-> AllRoles[All roles jailed]
```

## 32. PoA domain lifecycle

```mermaid
flowchart LR
  KYC[KYC / identity verification] --> Membership[PoaMembershipRegistry]
  Membership --> Admin[Admin approval]
  Admin --> Active[Active PoA member]
  Active --> Sign[Ed25519 finality signatures]
  Active --> Compliance[PoaComplianceRegistry]
  Compliance --> Screen[Address screening]
  Compliance --> Freeze[Asset freeze]
  Compliance --> TravelRule[Travel rule metadata hash]
  Compliance --> Audit[Append-only audit log]
  Isolation[PoA isolated from permissionless domains] -. no shared registry .-> Permissionless["Permissionless PoW / PoS / BFT domains"]
```

## 33. Validator lifecycle: multi-role architecture

```mermaid
flowchart TD
  Genesis[Genesis config] --> Val[Validator created with keys]
  Stake[Stake tx] --> Active[Active validator]

  subgraph sg1["Role 1: Consensus Validation"]
    Active --> Propose[Block proposal via VRF]
    Active --> Finality[BLS finality signing]
    Active --> Witness[Epoch witness + vote]
    Propose --> ConsensusReward[Block reward + fee tip]
    Finality --> FinalityReward[Finality signing reward]
  end

  subgraph sg2["Role 2: AI inference layer CPU/System Provider"]
    Active --> AiBond[AI_OPERATOR role bond]
    AiBond --> AiCompute[CPU/GPU compute for AI inference]
    AiCompute --> AiServe[Serve AI inference requests]
    AiServe --> AiReward[Inference service reward]
    AiServe --> AiSlash[Compute fault -> slash]
  end

  subgraph sg3["Role 3: B.U.D. Storage Verification"]
    Active --> StorageBond[STORAGE_OPERATOR role bond]
    StorageBond --> StorageStore[Store content shards]
    StorageStore --> StorageChallenge[Respond to retrieval challenges]
    StorageChallenge --> StorageProof[VerifyMerkle 64-depth proof]
    StorageProof --> StorageReward[Storage operator reward]
    StorageChallenge --> StorageSlash[Challenge failure -> slash]
  end

  subgraph sg4[Cross-Role Slashing]
    Slash[Slashing evidence] --> Jailed[Jailed until epoch N]
    AiSlash --> Jailed
    StorageSlash --> Jailed
    Jailed --> Release[Jail release]
    Release --> Active
    Liveness["Missed epochs > threshold"] --> LivenessSlash[Liveness report -> slash all roles]
    CrossRole[Slash one role -> jail ALL roles]
  end

  Unstake[Unstake tx] --> Unbonding[Unbonding queue]
  Unbonding --> Epoch[Epoch advance -> release stake]
```

## 34. Pollen data rights lifecycle

```mermaid
flowchart LR
  Asset[DataAsset registered] --> Grant[AccessGrant issued]
  Grant --> Grantee["Grantee address + scope + expiry"]
  Asset --> Sale[SaleAuthorization]
  Sale --> Buyer[Buyer purchases access]
  Buyer --> Purchase[PollenPurchaseReceipt]
  Grant --> AI[AI inference request]
  AI --> Gate[Pollen data gate: valid grant required]
  Gate -->|grant valid| Allow[Allow data read]
  Gate -->|no grant| Deny["Deny, strict default-deny"]
  Encrypt[EncryptionPolicy DAO-managed] -. parameters .-> Asset
  Revoke[Revoke grant/asset] -. owner only .-> Grant
```

## 35. Relayer policy layer

```mermaid
flowchart LR
  User[User intent] --> Intent[UserIntent signed]
  Intent --> Pool[Intent pool]
  Pool --> Solver[Solver bids]
  Solver --> Best[Best bid selection]
  Best --> Settle[IntentSettlement]
  Settle --> Execute[Execute settlement]
  Policy[PolicyEnvelope] --> FeeCap[Fee cap enforcement]
  Policy --> Deadline[Deadline validation]
  Policy --> Domain[Domain allowlist]
  Policy --> Replay[Replay nonce check]
  Slashing[Relayer slashing] --> Griefing[Griefing -> 100%]
  Slashing --> FrontRunning[Front-running -> 100%]
  Slashing --> WrongRelay[Wrong-relay -> 100%]
```

## 36. Fee market (EIP-1559)

```mermaid
flowchart LR
  Block[Block base_fee] --> Calc[next_base_fee calculation]
  Calc --> Adjustment[±12.5% adjustment based on gas usage]
  Adjustment --> BaseFee[Block N base_fee]
  Tx[Transaction] --> Bid["FeeBid: max_fee + max_priority_fee"]
  Bid --> Effective["effective_fee = min(max_fee, base_fee + priority)"]
  Effective --> Check["effective_fee >= base_fee?"]
  Check -->|yes| Accept[Accepted]
  Check -->|no| Reject["Rejected, underpriced"]
  Accept --> Burn[base_fee burned]
  Accept --> Tip[priority_fee -> proposer]
```

## 37. AI execution proof pipeline

```mermaid
flowchart TD
  Model[FixedPointMlpSpec] --> Host[Host eval_fixed_point_mlp i32 MAC]
  Host --> Output[Output limbs]
  Model --> Guest[build_matmul_guest_program BudZKVM instructions]
  Guest --> ProgramHash[program_hash_from_words]
  Model --> Weights[weights_digest SHA3-256]
  Weights --> Bytecode["Guest bytecode: Load + Mul + Add + ReLU + Poseidon + Halt"]
  Bytecode --> Prove[prove_bytecode -> STARK proof]
  Prove --> Envelope[ProofEnvelope postcard]
  Envelope --> Attach[AiAttachExecutionProof tx]
  Attach --> Verify["Structural verify + program_hash bind"]
  Verify --> STARK[STARK verify via DefaultAdapter]
  STARK --> Finalize[try_finalize_with_proofs]
```

## 39. BNS (Budlum Name Service) lifecycle

```mermaid
flowchart LR
  Register[Register name 3-32 chars] --> Cost[Cost = base x multiplier x duration]
  Cost --> Owner[Owner address bound]
  Owner --> Resolve[resolve_content -> address]
  Owner --> SetContent[set_content -> CID/hash]
  Owner --> Transfer[Transfer to new owner]
  Owner --> Renew[Renew before expiry]
  Expiry[Expiry epoch reached] --> Grace[Grace period 3000 epochs]
  Grace -->|original owner| Renew2[Renew only by original owner]
  Grace -->|expired| Available[Name available for re-registration]
  Squat[Front-running squatting protection] -. grace period .-> Grace
```

## 40. SocialFi NFT lifecycle

```mermaid
flowchart LR
  Object[Live B.U.D. object] --> Mint[Mint NFT: object + metadata]
  Mint --> Record["Record: object, content id from the object record, visibility, meta commitment, lineage head"]
  Record --> Sealed[Sealed: commitment only, no name, tags or luminance]
  Record --> Public[Public: author name, tags, luminance=1000]
  Public --> Luminance[update_luminance delta i64]
  Luminance --> Positive[Positive: amplify reach]
  Luminance --> Negative[Negative: reduce reach]
  Mint --> Transfer[Transfer to new owner]
  Mint --> Burn[Burn -> CID returned]
  Registry[NftRegistry next_id auto-increment] --> Mint
  Guard[Luminance clamp i128 -> safe range] --> Luminance
```

## 41. budlumxyz app registry

```mermaid
flowchart LR
  Developer[Developer address] --> Register[register_app auto-increment ID]
  Register --> Record["AppRecord: website_url + manifest_id"]
  Record --> Update[update_app URL/manifest]
  Register --> SelfVerify[verify_app developer self-verify]
  SelfVerify --> Attested[developer_attested = true]
  Attested --> Verified[verified = true DAO override reserved]
  Root[Registry root hash] --> StateRoot[AccountState state_root]
  Audit[Attestation audit trail] --> SelfVerify
```

## 42. Mempool internals

```mermaid
flowchart TD
  Tx[Incoming transaction] --> Decode["V4 decode + signature verify"]
  Decode --> Admit["Admission: nonce + balance + type rules"]
  Admit --> Pool[Mempool pool max_size=20000]
  Pool --> PerSender[max_per_sender=100]
  Pool --> Evict[evict_lowest_fee when full]
  Pool --> RBF[Replace-By-Fee: higher fee replaces]
  Pool --> Dedup[Duplicate tx rejection]
  Pool --> Select[Block producer selects by fee priority]
  Select --> Block[Included in next block]
  Select --> Expire[Stale tx removed after N blocks]
```

## 43. Project Manifest / SDK architecture

```mermaid
flowchart LR
  Manifest[ProjectManifest deterministic] --> Project["Project ID + labels"]
  Project --> DevNet[Local devnet topology]
  Project --> BudL[BudL package fixtures]
  Project --> Proof[Proof fixtures]
  Project --> Pollen[Pollen fixtures]
  Project --> Relayer[Relayer policy fixtures]
  Manifest --> Flags[SDK feature flags]
  Flags --> Offline[Offline default: no external network]
  Flags --> Safety[Safety fixtures: verified proof required]
  Safety --> NoMock[Pollen fixture cannot bypass AI grant]
  Project --> Traversal[Path traversal rejection]
```

## 44. Gateway: Atlas + Passport evidence

```mermaid
flowchart LR
  Address[BudlumAddress] --> Atlas[AtlasWalletContext]
  Atlas --> Account[Account state evidence]
  Atlas --> Pollen[Pollen lineage summary]
  Atlas --> Domain["Domain trace + wallet graph"]
  Name[BNS name] --> Passport[DwebPassportProfile]
  Passport --> Evidence[EvidenceCard: verified/expired/pending]
  Passport --> Bundle[PassportProofBundle deterministic root]
  Bundle --> Warning["Warning hash only, no plaintext"]
  Atlas --> RPC[bud_atlasGetWalletContext read-only]
  Passport --> RPC2[bud_passportGetProofBundle read-only]
  NoPlaintext[Endpoint never returns raw data] -. enforced .-> RPC
  NoPlaintext -. enforced .-> RPC2
```

## 45. Settlement commitment tree

```mermaid
flowchart TD
  Block[Block commitment] --> Roots["12+ root fields"]
  Roots --> DomainReg[domain_registry_root]
  Roots --> Commitment[commitment_root]
  Roots --> Message[message_root]
  Roots --> Bridge[bridge_root]
  Roots --> Replay[replay_root]
  Roots --> Settlement[settlement_root]
  Roots --> Storage[storage_root]
  Roots --> AI[ai_root]
  Roots --> Pollen[pollen_root]
  DomainSep[BDLM_GLOBAL_BLOCK_V2 domain separation] --> Hash[GlobalBlockHeader hash]
  Proof[SettlementProofVerifier] --> Merkle["Merkle proof + domain/height/index check"]
  Merkle --> Forge[expected_block_hash forgery gate]
```

## 46. Prover market: proof verification

```mermaid
flowchart LR
  Task[ProofTask created] --> Assign[Assigned to prover]
  Assign --> Prove[Prover generates STARK proof]
  Prove --> Receipt["ProofReceipt: task_id + prover + hash + reward"]
  Receipt --> Verify["Verification: task_id + prover + epoch + hash + reward cap"]
  Verify -->|valid| Complete[complete_task -> reward committed]
  Verify -->|invalid| Reject["Reject, task stays active"]
  Policy[First valid receipt wins] --> Complete
  Policy --> Duplicate[Identical duplicate -> idempotent]
  Limits["Active tasks + pending receipts bounded"] --> Task
```

## 47. Sovereign domain kit

```mermaid
flowchart LR
  Template[SovereignDomainTemplate] --> Class[SovereignDomainClass enum]
  Class --> PoA[EnterprisePoa -> requires PoA consensus]
  Class --> Custom[Custom class label validated]
  Template --> Compliance[ComplianceEvidence hash/root only]
  Compliance --> NoPII[No private KYC/passport on-chain]
  Template --> Lifecycle[Lifecycle: draft -> active -> retired]
  Lifecycle --> NoReactivate[Retired cannot re-activate]
  Template --> Audit["AuditExportBundle template + compliance root"]
  Audit --> Bounded[Bounded height span]
```

## 48. Constitution engine

```mermaid
flowchart TD
  Guardrails[Hard guardrails immutable] --> NoWhitelist[No permissionless whitelist]
  Guardrails --> NoDecrypt[No AI read/decrypt override]
  Guardrails --> PoAIsolation[PoA domain isolation]
  Guardrails --> NoCustody[No private key custody]
  Guardrails --> EvidenceOnly[Evidence-only API]
  Params[Mutable bounded params] --> HaltMax[emergency_halt_max_epochs]
  Params --> PropMin[constitution_proposal_min_epochs]
  Governance[SetConstitutionParameter proposal] --> Params
  Governance -->|hard guardrail update| Reject[Fail-closed rejected]
  Root[Constitution root hash] --> StateRoot[AccountState state_root]
```

## 49. Mobile self-hosting profile

```mermaid
flowchart LR
  Profile[MobileNodeProfile] --> Power[PowerMode: battery/saver/performance]
  Power --> Battery[BatteryStatus validated]
  Profile --> Network["NetworkStatus: bandwidth + latency + NAT"]
  Profile --> Storage["StorageStatus: capacity + availability"]
  Network --> Relay[Relay address for NAT traversal]
  Storage --> Critical[Critical content requires paid replica]
  Profile --> Opportunistic["Opportunistic hosting, not always-on"]
  Profile --> Scheduled[Scheduled replication windows]
  BatteryCheck[Impossible battery state rejected] --> Battery
  BandwidthCheck[Zero bandwidth rejected] --> Network
```

## 50. Encryption DAO policy lifecycle

```mermaid
flowchart LR
  DAO[Governance proposal] --> SetPolicy[SetEncryptionPolicy action]
  SetPolicy --> Policy["EncryptionPolicy: version + suite + limits"]
  Policy --> Active[active = true]
  Policy --> Deprecated[deprecated_after_block set]
  Policy --> MinKey[min_public_key_bytes enforced]
  Policy --> MaxGrant[max_grant_duration_blocks enforced]
  Policy --> NoDecrypt[No decrypt/key/read override fields]
  Asset[AssetEncryptionPolicy per-asset] --> Validate["validate_static: algorithm + key length + rotation"]
  Validate --> Reject["EncryptionAlgorithm::None rejected"]
  Root[Pollen root hash] --> StateRoot[AccountState state_root]
```

## 51. Security audit: attack graph

```mermaid
flowchart TD
  CIPat[CI PAT leak] --> MainBranch[main branch compromise]
  MainBranch --> CodeManip[Code manipulation]
  PKCS11[PKCS11 data object] --> BLSExtract[BLS key extraction]
  BLSExtract --> FinalityForge[Finality forge]
  BLSExtract --> FixH1["Closed: CKA_EXTRACTABLE false, key never leaves the token"]
  BLSBias["BLS hash_to_g1 bias"] --> FinalityManip[Finality manipulation]
  FinalityManip --> FixC1["Closed: dual SHA3-256 LO/HI, bias below the field modulus"]
  RPCNoAuth[RPC no auth] --> BridgeMint[Unauth bridge mint]
  BridgeMint --> FixR2["Closed: require_operator on every mint path"]
  BridgeNoPayload[Bridge mint no payload check] --> FundInflation[Fund inflation]
  FundInflation --> FixB2["Closed: payload_hash verified against the deposit"]
  SaturatingArith[saturating arithmetic] --> SilentLoss[Silent BUD loss]
  SilentLoss --> FixE1["Closed: checked arithmetic, a refusal instead of a rounded balance"]
  BlindingTrunc[Blinding truncation] --> PrivacyBreak[Privacy break]
  PrivacyBreak --> FixS1["Closed: register-based blinding, full-width factor"]
  NullifierCollision[Nullifier collision] --> DoubleSpend[Double-spend]
  PoseidonDesync[Poseidon constants desync] --> AllProofsFail[All proofs rejected]
  SeedMemory[Seed in memory] --> TotalLoss[Total fund loss]
```

## 52. Panic boundaries: verifier and node liveness

The release profile uses `panic = "abort"`. The consequence in one sentence:
every `unwrap`/`expect` in production code is a liveness hole if it can be
triggered. If a peer can stop the node with a single malformed message, an
attacker slows the network without breaking a single cryptographic assumption.

`unwrap_used` and `expect_used` are therefore `deny` workspace-wide (root
`Cargo.toml`, `[lints.clippy]`). The count was measured before the gate went up:
150 violations on the production path, all closed. The gate itself was tested  -
adding a temporary `unwrap` to production code makes `clippy --lib -D warnings`
fail with 101, removing it returns 0.

Exemptions are narrow and justified:

| Where | Why exempt |
|---|---|
| `#[cfg(test)]` modules, `#[test]` functions | In a test a panic is the correct behaviour: it is how a broken invariant reports itself. |
| `build.rs` | Runs at build time, not on a running node; if protobuf generation fails the build must stop loudly. |
| `benches/` | Measurement harness; if a setup step fails the measurement must stop. |
| `Blockchain::last_block` | Returns `&Block`, so there is no owned value to fall back to; the chain is seeded with genesis at construction. Marked individually. |

How the violations were closed falls into three patterns:

1. **Parsing attacker input.** If the guard exists but is *distant*, localise it.
   Inside `verify_bls_sig` there was an expression of distance between the
   `is_none()` check and the `unwrap()`; `CtOption::into_option()` fuses the two
   into one step, so a malformed key can only be an `Err`. The same holds for the
   STARK verifier: the shape check lived in `valid_shape` while the read was
   hundreds of lines away; the read site now carries its own check.
2. **State root computations.** These run identically on every node. A panic here
   does not drop one node, it drops the whole cluster at once. A serialisation
   failure (impossible for a derived `Serialize`) now falls back to a fixed
   marker byte: `BDLM_*_SERIALIZE_FAILED`. An empty byte is not used - two
   distinct states hashing to the same value is a fork with no error visible
   anywhere.
3. **Fixed-bound arithmetic.** Expressions like `digest[..8].try_into().expect(...)`
   were converted to fixed-size array reads (`copy_from_slice`), since the slice
   length is already constant. No panic is left to reason about.

The transaction admission path matters especially: inside `Mempool` a
replacement (RBF) candidate's target was read from the same map, so the `unwrap`
was safe - but any peer can trigger that path by sending a transaction. It is
now reported as a rejected transaction.

```mermaid
flowchart TD
  Peer["Peer: byte string"] --> Parse["Parsing"]
  Parse -->|"before: unwrap"| Abort["panic = abort: the node dies"]
  Parse -->|"now: into_option / ok_or"| Reject["Err: message refused, node lives"]
  Root["State root computation"] -->|"before: expect"| AllDown["Whole cluster falls at once"]
  Root -->|"now: fixed marker"| Deterministic["Root stays deterministic"]
  Gate["clippy: unwrap_used / expect_used = deny"] --> Parse
  Gate --> Root
  Gate --> Proof["A new violation is red in CI"]
```

## 53. Account abstraction: the registry and V6 multisig authorization

The account abstraction layer carried a two-part gap for a long time. The code
was written, it bound to real ML-DSA-87 and its tests passed; but no production
path could reach it. There were two separate causes and both were measured, not
guessed.

**The first was the state layer.** `QuantumAccount::validate_all` enforced rules
like "the threshold cannot exceed the guardian count" and "a zero threshold is
not allowed". But searching production code for `QuantumAccount` returned zero
results: the account was stored nowhere. An account type without a record that
holds it is only a type; its protection is only an intention.

`QuantumAccountRegistry` was written as a gate over that gap. Registration
happens under two conditions: the declared address must equal the address
derived from the account's public key, **and** `validate_all` must pass. Without
the second the rules are not enforced; without the first an account could be
registered under an address carrying someone else's key. Updates use the
clone-validate-write pattern: a change that invalidates the record is not
applied and the record stays as it was. The validity of a record must not be
left to the individual care of every path that writes to it.

**The second was the authorization layer.** `MultisigPolicy` performed a real
`t-of-n` check: every signature verified individually, a repeat of the same
owner not counted, anything below threshold refused. But the transaction schema
carried a single signature, so no transaction could bring it an authorization.
The rule existed in code; the path to apply it did not.

`SIGNATURE_VERSION_V6` opens that path. In a V6 transaction the single-signature
field stays empty and `authorization` takes its place: the owner set, the
threshold and `(owner, signature)` pairs. Two design decisions carry this.

**The address is derived from the set.** `from` is the hash of the owner set and
the threshold (`BDLM_TX_V6_MULTISIG_ADDRESS`). Without this, an attacker
collecting valid signatures could associate their own set with someone else's
address: signatures verify, the address is not checked, the account is spent.
The threshold must enter the derivation too, because the same three owners under
`2-of-3` and `3-of-3` are two different security statements; if they share an
address the lower threshold spends the higher one's funds.

**The set is in the signature's scope, the signatures are not.** The owner set
and threshold enter the preimage; the signatures themselves do not. Had the set
been left out, an intermediary could change the set and carry the signatures
across unchanged. Had the signatures been inside, a signature would be signing
itself.

Versions do not mix: a V4/V5 transaction carrying `authorization` is refused, a
V6 transaction carrying a single signature is refused. When two sources of
authority sit side by side, which one binds is left to the reader - and that is
exactly the shape of silent drift.

Verification is stateless: because the set arrives with the transaction,
`verify()` need not read account state. This is a deliberate choice - the set
could have been stored on chain, but then a signature's validity would depend on
a state read.

```mermaid
flowchart TD
  Owners["Owner set + threshold"] --> Addr["from = H(set, threshold)"]
  Owners --> Preimage["Signature preimage"]
  Tx["Transaction fields"] --> Preimage
  Preimage --> Sigs["t ML-DSA-87 signatures"]
  Sigs --> V["verify_v6"]
  Addr --> Bind{"Is from derived from the set?"}
  V --> Bind
  Bind -->|"no"| Reject["Refused: binding broken"]
  Bind -->|"yes"| Policy{"MultisigPolicy: threshold met?"}
  Policy -->|"repeat / foreign / short"| Reject
  Policy -->|"yes"| Accept["Accepted"]
  Registry["QuantumAccountRegistry"] -->|"validate_all gate"| Shape["Account shape valid"]
```

**Boundary.** The registry validates the **shape** of an account; V6 validates
the **authority** of a spend. These are separate decisions and they live in
separate places. An account being registered does not mean it authorized every
transaction, and a signature set meeting the threshold does not mean the account
is registered.

## 54. Sovereign domains: being the same thing the template names

The Sovereign Domain Kit defines how we describe a domain to an auditor: its
class (CBDC, public sector, enterprise PoA, consortium), its consensus type, its
operator, its KYC requirement and the roots of its compliance evidence. The kit
was written correctly - a PoA template could not pass without requiring KYC, the
identity was recomputed from the fields, lifecycle transitions were checked.
None of these were what was missing.

**What was missing was a check on what the template described.** A template
could say "PoA, KYC required" for `domain_id = 7`. No code looked at whether
domain 7 was actually registered as `PoS`. Both records were valid in
themselves; together they were lying. The document handed to the auditor would
say "this domain is permissioned and KYC'd" while the chain kept running
permissionlessly, and no log would say so.

The same defect existed for the operator: the operator a template pointed at did
not have to be the domain's actual operator, so an audit document could be
written on behalf of someone else's domain.

`register_template_for_domain` establishes that link. Three gates in order: the
domain must be registered, the consensus type must match, the operator must
match. The template's own validation runs **after** these - you first need to
know that the thing it names exists and is that thing.

The same class of defect was present in the audit bundle. `AuditExportBundle`
carries a `template_id` and validates itself against that identity; but the
identity comes from inside the bundle. A bundle produced with a fabricated
`template_id` would pass its own consistency check. `validate_audit_export` now
looks the identity up in the registry first: if it does not correspond to a
registered template the bundle is refused. Something validating itself is not
validation.

Both entries open outside the node (`bud_registerSovereignTemplate`,
`bud_validateSovereignAuditExport`). Template registration requires operator
authority; audit validation does not, because asking whether a document is valid
is not a privileged operation.

```mermaid
flowchart TD
  Tmpl["Sovereign template: id, type, operator, KYC"] --> G1{"Domain registered?"}
  Reg["ConsensusDomainRegistry"] --> G1
  G1 -->|"no"| Rej["Refused"]
  G1 -->|"yes"| G2{"Consensus type equal?"}
  G2 -->|"claims PoA, registered PoS"| Rej
  G2 -->|"yes"| G3{"Operator equal?"}
  G3 -->|"no"| Rej
  G3 -->|"yes"| G4{"Template's own validation"}
  G4 -->|"PoA but no KYC"| Rej
  G4 -->|"passed"| Acc["Registered, root changes"]
  Bundle["Audit bundle: template_id"] --> L{"Identity present in registry?"}
  Acc --> L
  L -->|"no"| Rej
  L -->|"yes"| B2["Bundle validated against the template"]
```

**Boundary.** This link guarantees the template **describes the right domain**;
it does not guarantee that the compliance evidence inside the template is
actually correct. Compliance roots are produced off chain and the chain only
carries them. We do not claim otherwise: roots are stored as hashes and their
contents never enter the chain.

## 55. Proof validity is not an authorization decision

A STARK verifier says exactly one thing: "this program ran this way with these
public inputs." What it does not say is that those public inputs are the
**right** ones. Which chain, which domain and which height the inputs belong to
is not something the proof system constrains; it is something the verifier must
check in its own code.

Everywhere this distinction is skipped, the same class of defect appears. Three
were found in Budlum and all three had the same shape: **the proof was valid,
the claim was a lie.**

**1. Chain binding.** `submit_zk_proof` compared the sender-supplied
`public_inputs.chain_id` against nothing. A proof produced for another chain, and
entirely valid on that chain, would verify here too and advance a domain. The
check was placed before fee collection: a refused proof burns no fee, because no
work was done to burn it for.

**2. The same defect, second site.** On the AI execution path `program_hash` was
compared against the registry but `chain_id` was not. It is now bound to
`tx.chain_id`; because that field is in the transaction's signature preimage the
sender cannot choose it freely. When you find a defect, looking for where else
the same shape lives is as important as fixing the defect itself.

**3. Claim replay.** This was the most serious. The hash binding the transport
message to the proof was over `(proof, public inputs, program)`. The key of an
accepted claim, however, was `(target domain, height)`. So **which claim** the
proof was submitted for lay outside the preimage, and one valid proof could be
submitted for every not-yet-claimed (domain, height) pair. The attacker never
touches the proof; they only rebuild the message. A "first valid wins" policy
does not catch this, because every new pair looks like a new claim to it.

Target domain and height were taken into the preimage and the domain separator
moved to `V2`; old hashes are deliberately invalid.

```mermaid
flowchart TD
  Sub["Proof submission: proof + public inputs + program"] --> B{"Binding hash holds?"}
  B -->|"no"| Rej["Refused"]
  B -->|"yes"| C{"Is chain_id this chain?"}
  C -->|"another chain"| Rej
  C -->|"yes"| P{"Program on the domain allowlist?"}
  P -->|"no / list empty"| Rej
  P -->|"yes"| Fee["Fee collected"]
  Fee --> V{"STARK verification"}
  V -->|"invalid"| Burn["Fee burns"]
  V -->|"valid"| Claim{"Claim policy: first valid wins"}
  Claim --> Acc["Accepted"]
  Note["Target domain + height in the binding hash"] --> B
```

**Boundary.** These three gates guarantee the proof belongs to the **right
claim**; they do not guarantee that the state transition inside the claim
matches the chain's real state. `final_state_root` is recorded and used for
conflict detection, but it is not compared against the domain's real root. We do
not claim it is.

## 56. Only the code we put there runs: the zk program allowlist

> **These proofs do not hide anything.** Before reading further: the "zk" in
> this section's title, and the `BudZero` name, describe *succinct verifiable
> computation*, not privacy. The PCS is `TwoAdicFriPcs`, whose `Pcs::ZK` is
> `false`, so the prover never commits a randomization polynomial. A Budlum
> STARK proves that a computation happened; it does **not** keep that
> computation's witness secret, and a holder of a proof plus the public inputs
> should assume the execution trace is recoverable. That is the intended trade
> for storage and finality proofs, and it is stated here because the naming
> invites the opposite assumption. The test `zk_flag_is_pinned` fails if the
> PCS ever starts claiming `ZK`, so this paragraph cannot silently go stale.

The previous section covers the three gates that guarantee a proof belongs to
the **right claim**. Even after all of them pass, one question stayed open: what
**code** was proved?

### The gap

`Plonky3Adapter::verify` computes the Keccak-256 hash of the program and
compares it against `public_inputs.program_hash`. That check is real, but what it
says is narrower than it appears: because the sender supplies both the program
and the expected hash, the two validate each other and **always agree**. The
check says "the program you sent matches the hash you sent." It does not say
"this program is entitled to advance this domain."

The consequence: an attacker takes a program they wrote themselves - say a
three-line program that moves the state root to a value of their choosing - runs
it **honestly**, and produces a genuine STARK. The proof is flawless. No
cryptographic check can catch it, because the lie is not in the proof. A proof
system is designed to say "this program ran this way"; "should this program have
run" is not its question.

This is the widest example of the class where the verifier must check, in its own
code, the space the proof system **does not constrain**. The three previous gates
bind the proof's identity; this gate binds the proof's **authority**.

### The gate

`ConsensusDomain` now carries a `zk_program_allowlist`: the hashes of the
programs permitted to advance that domain. `submit_zk_proof` computes the hash of
the submitted program and looks it up; absent, it refuses.

The allowlist identity is the **same** value the verifier binds against the AIR
(untagged Keccak-256, words little-endian). Deliberately the same: using a
separate tagged hash would leave room for drift between "the program on the list"
and "the program that was proved."

The gate stands **before the fee**. An unauthorized program is refused without
producing a monetary side effect; the cost of refusal is not charged to an
account that does not own it.

### Empty list = closed door

The direction of the default is the most important part of this design. The list
is born empty and an empty list accepts **no** proof. A domain cannot be advanced
by zk until its operator explicitly supplies a program list.

The inverse default - "empty list means open to everyone" - looks convenient and
is catastrophic: every newly created domain, and every legacy record migrating
through bincode, would be born silent. A domain registers through the
`SettlementTx::RegisterDomain` transaction with the list it carries, and the
operator changes it only through `SettlementTx::SetZkProgram`, in block.
Which programs a domain permits is never inferred: an unknown permission is
not permission.

```mermaid
flowchart TD
  A["Attacker writes their own program"] --> B["Runs it honestly"]
  B --> C["Produces a genuine, valid STARK"]
  C --> D{"program_hash check"}
  D -->|"passes: they supplied both"| E{"Domain allowlist"}
  E -->|"program not on list"| F["Refused - before any fee"]
  E -->|"list empty"| F
  E -->|"program on list"| G["STARK verified"]
  G --> H["Claim evaluated"]
```

### The AI path: same class, different shape

At first glance the AI inference path carries the same hole, but it **does not**,
and where the difference lies is instructive.

`submit_zk_proof` took the program **from the sender**. The AI path does not:
`guest_program_for_model` **rebuilds it from the model's registered dimensions**
and the proof is verified against that program. Authority already comes from the
registry, not from the sender. The second instance of the same class was already
**closed** here.

But the registration itself carried a separate defect. `execution_program_hash`
and `execution_dims` were supplied separately and nothing checked that the two
described the **same program**. If they diverge, no valid proof can pass for that
model: the model stays in a state where its registration was accepted but it can
never be verified.

This is not a forgery hole - it is fail-closed. It is a silent trap: it surfaces
the error not at the record, but much later at verification time. Registration
now rebuilds the program from the dimensions and compares the hash; the
inconsistency is refused at its source.

**The two surfaces in one sentence:** if authority comes from the sender you need
an allowlist; if it comes from the registry you need the registry's own internal
consistency.

### What this gate does not prevent

If a program **on** the allowlist is itself defective, this gate does not help; it
binds authority, not correctness. What goes on the list is a governance question
and is deliberately left outside the code: a domain declares its own set. The
soundness of the AIR itself (under-constrained defects) is also out of scope here
 -  that is a separate surface left to external audit.

## 57. Regeneration: the gate that refuses unauthorized code and regenerates canonical code

The previous two sections bind the proof's **identity** and its **authority**.
Both rest on a single value: the program's canonical hash. This section describes
the mechanism that protects that value itself.

### Problem: four sources for the same value

Which program a zk proof was produced for is stated by a single value. That value
is currently computed in **four separate places**, across **three crates**, using
**two different hash libraries**:

| Where | For what | Library |
|---|---|---|
| `src/prover/mod.rs` | domain allowlist identity | `sha3` |
| `src/ai/execution/guest.rs` | AI model registration | `sha3` |
| the storage challenge (removed since, with the legacy storage tree) | storage challenge | `sha3` |
| `budzero/bud-proof/src/plonky3_prover.rs` | **verifier**, bound to the AIR | `tiny_keccak` |

That all four return the same result is an **assumption**, and assumptions go
stale. If they diverge, what happens is silent: the hash written to the allowlist
and the hash the verifier computes from the proof differ. At that moment either
every honest proof is refused (the domain locks up), or - if the ordering goes
the other way - a program that is not on the list counts as being on it.

The compiler cannot see this: all four functions are individually correct, what
is wrong is the **relationship** between them. A type check does not express a
relationship.

### Solution: regenerate the value, do not trust the code

`xtask/gates/src/gates/regeneration.rs` implements Keccak-256 **inside itself**,
using none of the hash libraries in the tree. Then:

1. It validates its own implementation against known vectors (empty input,
   `"abc"`). If the gate itself is wrong, nothing it says is worth anything.
2. It **regenerates** the canonical value.
3. It verifies from source that every implementation in the tree uses the
   canonical feed (words little-endian, no tag).

The gate does not believe what the code says; it computes the value itself. The
idea of producing a value by a second independent route and comparing comes from
the compiler-trust literature: instead of trusting one source, compare two
independent productions.

```mermaid
flowchart TD
  G["regeneration gate"] --> S{"Is its own Keccak correct?"}
  S -->|"vectors do not hold"| X["FAIL: the gate is untrustworthy"]
  S -->|"yes"| R["Regenerate the canonical value"]
  R --> C{"Does every implementation use the canonical feed?"}
  C -->|"a tag was added"| F["FAIL: divergence"]
  C -->|"the feed changed"| F
  C -->|"a surface disappeared"| F
  C -->|"all identical"| P["PASS"]
```

### Why not at runtime

The idea "let the code renew itself when an attack is detected" is appealing and
correct in the **wrong place**. If a node changes its own code at runtime it is no
longer running the same program as the others - that is not a defence, it is a
**consensus split**. The attacker's cheapest victory would be to trigger the
defence and cut the network in two.

Regeneration is therefore a **pre-release** gate: drift never reaches production.
Renewal happens at build time, not at runtime; determinism is preserved.

### Convergence: it unites, it does not divide

This is the core property of the gate and where it earns its name. A "renewal"
mechanism set up wrongly splits the network. The condition for setting it up
correctly is **convergence**: every node starting from a different point must
arrive at the same canonical result.

The gate does not claim this, it measures it:

* **Idempotence** - the second production equals the first. Otherwise two nodes
  would arrive at different places from the same source; precisely the split we
  are avoiding.
* **Repair** - a corrupted input is **brought back** to canonical form, not just
  refused and abandoned. "Let it be regenerated" means exactly this.

Together these give: in the face of an unauthorized code entry, the answer is not
"let every node find its own solution" but "let everyone return to the same
canonical state." The network is protected, not divided.

### The gate's own weak spot: a hand-maintained list

The first version **counted the three production sites by hand**. This was the
self-amputation point inside the invention: if a fourth site produced the same
hash tomorrow, the list would stay silent - and that silence is exactly what the
gate exists to prevent.

Measurement confirmed it. The tree contained **more** than the three counted by
hand:

| New site found | What it does |
|---|---|
| `src/execution/zkvm.rs` | `hash_u64_words`, the zkVM's own program hash |
| `src/ai_inference/verify.rs` | `build_public_inputs` on the AI inference layer STARK path |
| the storage challenge (removed since, with the legacy storage tree) | storage challenge program hash |

All three are production code, all three were where the gate could not see.

The gate no longer says **"check what I know", it says "find whatever is there and
check it"**. It walks the source tree and discovers every site that feeds a
Keccak/SHA3 hasher with program words; it currently finds **7 sites**.

## 58. Permission at the browser boundary: CORS is not a refusal, it is a delivery decision

For a client running inside a browser, such as Budlum Explorer, the node's RPC surface is
determined not only by what the server returns but by whether the browser
delivers that response to JavaScript. These are two separate decisions and each
must have its own counterpart in the code.

The `RpcSecurityConfig.cors_origins` field promised the second by its name but
only did the first: it looked the incoming request's `Origin` header up against
the list and refused, and when it allowed, it added no `Access-Control-*` header
to the response. The result was the opposite of what the name promised:

- **Even an allowed origin was blocked.** The server returned 200 and the right
  body; the browser, finding no `Access-Control-Allow-Origin`, did not hand the
  response to the caller. Listing an origin in the configuration changed nothing.
- **Preflight died at authentication.** Before a `POST` with custom headers a
  browser sends an `OPTIONS` preflight, and it does not put `x-api-key` on that
  request. With `auth_required=true` the preflight got 401 and the real request
  was never sent. In other words, with authentication enabled a browser client was
  structurally impossible.

Written as a rule: **a permission decision is only a permission if it appears in
the response.** A configuration field that implements only the refusal side does
not carry the authority its name implies.

```mermaid
flowchart TD
  B["Browser: fetch from Budlum Explorer"] --> Pre{"Custom header? preflight needed"}
  Pre -->|"yes"| OPT["OPTIONS preflight, no x-api-key"]
  OPT --> Auth1{"before: authentication runs first"}
  Auth1 -->|"401"| Dead["Real request never sent"]
  OPT --> Order["now: IP allowlist + origin check, then answer preflight"]
  Order --> Outcome{"cors_outcome"}
  Pre -->|"no"| Outcome
  Outcome -->|"not configured / not a browser"| NA["NotApplicable: no header"]
  Outcome -->|"origin not on list"| Deny["Deny"]
  Outcome -->|"origin allowed"| Allow["Allow(origin)"]
  Allow --> H["Allow-Origin reflected + Vary: Origin + methods + headers"]
  H --> Codes["Also added to 401 and 429"]
  Allow --> NoCred["Allow-Credentials: never sent"]
```

The counterpart in the code (`src/rpc/server.rs`):

- `cors_outcome` is the single decision point and produces one of three results:
  `NotApplicable` (CORS not configured, or the request is not from a browser),
  `Allow(origin)`, `Deny`. The previous `is_origin_allowed` was deleted; two
  separate origin decisions could drift apart.
- **Closed by default:** if `cors_origins` is empty no header is emitted. Browser
  access requires an explicit configuration.
- For an allowed origin the response gains `Access-Control-Allow-Origin` (the
  reflected origin), `Vary: Origin`, the permitted methods and the permitted
  headers. `Vary` is required: the response varies by origin, and an intermediate
  cache must not serve a response produced for one origin to another.
- The headers are added not only to successful responses but **also to 401 and
  429**. Otherwise the client cannot see the real error and treats everything as
  an indistinguishable network failure.
- Preflight is answered **before** authentication. This is safe because preflight
  changes no state: it only answers "may this origin try", and the IP allowlist
  and origin check run before it.
- `Access-Control-Allow-Credentials` is **never** sent. Identity is carried by the
  `x-api-key` / `Authorization` header, not by a cookie, so a `*` configuration
  cannot turn into a session-stealing path.

What it does not prevent: CORS is a browser contract, not access control. A
non-browser client writes the `Origin` header however it likes. Authority comes
from authentication, the IP allowlist and rate limiting; this section only makes
it possible for the browser to do the right thing.

## 61. Identity limits who, transport limits what it costs: two questions before listening

Authentication decides **who** may call. Transport limits decide **how much an
accepted caller may cost**. These are two different questions and answering one
does not answer the other: an authorized client can also exhaust the node's memory
with a single request.

`validate_rpc_security_config` asked only the first question for a long time: with
`auth_required=true`, is the API key empty. Because the second question was never
asked, a configuration leaving `max_request_body_size` and `max_connections` as
`None` **could pass validation and start listening**; the limit at that point was
not ours, it was the transport library's default.

The divergence came from the structure itself: these two fields were `Option` and
three of the four constructors (`default`, `operator_default`, direct struct
construction) set a value while `from_env` **left both `None`**. So the release's
security posture depended on which constructor the config came from. In production
`main.rs` filled the fields in by hand after the constructor; every call path that
did not do so silently stayed unlimited.

```mermaid
flowchart TD
  C1["default"] --> Set["value set"]
  C2["operator_default"] --> Set
  C3["direct struct construction"] --> Set
  C4["from_env"] -->|"before: both None"| None1["Limit belongs to the transport library"]
  C4 -->|"now: RPC_DEFAULT_BODY_LIMIT / CONNECTION_LIMIT"| Set
  Set --> V{"validate_rpc_security_config"}
  None1 --> V
  V -->|"field absent"| Rej["Startup error - fail-closed"]
  V -->|"value 0: a lock, not a limit"| Rej
  V -->|"above BODY_LIMIT_CEILING"| Rej
  V -->|"above CONNECTION_LIMIT_CEILING"| Rej
  V -->|"present and actually limiting"| Listen["Listener opens"]
```

**What the code does:**

- `from_env` now fills both fields (`RPC_DEFAULT_BODY_LIMIT`,
  `RPC_DEFAULT_CONNECTION_LIMIT`). A caller wanting its own value overwrites after
  construction; a caller that says nothing stays **limited**.
- `validate_rpc_security_config` checks that both fields **exist** and **actually
  limit**. Four refused cases: field absent; value `0` (a lock, not a limit); value
  above `RPC_BODY_LIMIT_CEILING`; value above `RPC_CONNECTION_LIMIT_CEILING`. A
  number large enough to exhaust memory is not a limit, it is a misconfiguration.
- The check runs inside `run`, before the listener opens. A refused configuration
  is a startup error, not a warning (fail-closed).

**Boundary:** these limits are one node's admission gate. Distributed rate
limiting, per-client quotas and the upstream reverse proxy's own limits are
separate layers; the check here does not replace them.

## 62. Two roots: the one consensus reads and the one that can prove

The chain now has **two** roots over account state. This is not an inconsistency
but a deliberate separation: the two roots bind the same account set but **under
different structures**, because they answer two different questions.

**The consensus root** (`core::account::calculate_state_root`) asks: *what is the
state?* Leaves are ordered by the account map's iteration order, the tree is
cached and updated incrementally over dirty accounts. Block production and
validation read this. This root does not change; changing it forks the chain.

**The proving root** (`persistence::state_trie`) asks: *how do you prove it?* The
consensus root cannot answer that question, and the reason is not an omission but
its structure:

- **There is no cryptographic link between leaf position and address.** Position
  comes from the account map's traversal order. A path out of this tree says
  "there is such a leaf somewhere"; it does **not** say whose leaf it is. A
  verifier could relabel the path as the proof of another address.
- **Absence proofs cannot be given in bounded size.** The only way to show an
  address is *not* in the tree is to send all leaves and let the verifier search:
  the witness grows with account count, O(n).

In the trie, position **is the address bits**. This yields two consequences:
inclusion and exclusion are the same fixed-depth (256) proof, and a proof cannot
be relabelled to another address - `MerkleProof::verify` checks at every step that
the direction bit matches the corresponding bit of the address, and if it does not
the proof **fails**.

```mermaid
flowchart TD
  A["Account state"] --> C["Consensus root: calculate_state_root"]
  A --> T["Proving root: merkle_trie"]
  C --> Q1["Question: what is the state?"]
  T --> Q2["Question: how do you prove it?"]
  C --> P1["Leaf position = map traversal order"]
  P1 --> W1["No address binding: a path can be relabelled"]
  P1 --> W2["Absence proof O(n)"]
  T --> P2["Leaf position = address bits"]
  P2 --> S1["Inclusion and exclusion: same 256-depth proof"]
  P2 --> S2["Direction bit must match the address bit"]
  T --> Cache["ProofTrieCache: keyed by height, lazy"]
  Cache --> RPC["bud_getAccountProof -> field named proofRoot"]
  RPC --> FC["Node verifies its own bundle first; failure = -32603"]
```

**Surface:** `prove_account` produces an `AccountProofBundle`; the chain actor
serves it via the `GetAccountProof` command; RPC exposes it as
`bud_getAccountProof`. The field is deliberately named **`proofRoot`**, not
`stateRoot`: a client conflating the two roots would verify against the wrong
value.

**Fail-closed:** the node does not put a bundle on the wire without verifying it
against its own root. A bundle that fails to verify is a node error, not a client
error, and is refused with `-32603`; distinguishing a corrupt proof from a forged
one is not the caller's job.

**What it does not do:** the root a bundle carries is not trustworthy merely
because it carries it. A verifier must either obtain that root from an independent
source, or learn only that the bundle is internally consistent. A proof guarantees
only what it states.

### 62.1 The cost was measured, and the measurement changed the design

Measurement (reference machine, release):

| Accounts | Root build | 1 proof | 10 proofs | Verification | Proof size |
|---|---|---|---|---|---|
| 100 | 4.6 ms | 4.6 ms | - | 32 µs | 8288 B |
| 1000 | 44.7 ms | 45.4 ms | 459 ms | 32 µs | 8288 B |
| 5000 | 221 ms | 229 ms | **2.23 s** | 32 µs | 8288 B |

Three things read out of this:

1. **Verification is constant** (32 µs) and **proof size is constant** (8288 B),
   whatever the account count. That is why we wanted the trie; the measurement
   confirms it.
2. **Producing a proof costs the same as building the root.** So the expensive part
   is not the traversal, it is **building the tree itself**.
3. And here is the real finding: **10 proofs cost 10× one proof.** The tenth call
   was paying to rebuild the tree the first had already built.

The third item is a design error, not a performance note. `bud_getAccountProof` is
remotely triggered; every request rebuilding the tree from scratch gives the caller
a **work multiplier**.

**The first fix was wrong.** A ceiling was put in first (`MAX_PROOF_ACCOUNTS`):
refuse the request if the account count is exceeded. But instead of solving the
cost this **turned the feature off** - in a growing network the proof service would
one day quietly stop, and the reason would not be a design choice but a forgotten
constant. The ceiling looked like a limit; it was actually a surrender.

**The right fix is to keep the tree.** `ProofTrieCache` builds the trie **at most
once per height**:

- **Lazy:** if no proof is requested the tree is never built. Running the node does
  not pay for a feature nobody uses.
- **Keyed by height:** state changes only with a block, so a tree carrying the
  height it was built at is either current or discarded. Not a flag or a timestamp
  but the **height** - because a flag can be forgotten, a height cannot.
- Result: the first request at a height builds the tree, every later one is a tree
  walk (32 µs on the verification side, 256 levels on the production side).

**Why a stale tree is dangerous:** a proof belonging to the state at build time
**verifies against its own root**. So a stale proof does not look broken - it looks
correct and answers the wrong question. Two tests hold this: `prove_from_trie` and
`prove_account` must produce the **same** bundle for every address (the cache may
not give a different answer), and the root **must change** when state changes
(otherwise staleness could not be detected).

### 62.2 Why now, while the network is unused

This work was deliberately done **before usage began**. As long as the two roots
sit together there is no fork question; but adding a second root while the chain is
live means adding a new field that has to be agreed upon. Adding it now costs only
CPU; adding it later would cost a version migration.

The measurement itself also changed the design: the cache requirement was born from
a **number**, not from a document. That could only be measured once the code
existed. The order is: **code first, then measurement, then design** - the reverse
is optimising by guesswork.

## 63. A guarantee given by adjacency is not a guarantee

In the `bud_stark` verifier, `recompose_quotient_from_chunks` produces Lagrange
coefficients from the **domain list** but walks the sum by the index of the **chunk
list**. The two lists must be equal in length. Code checking that equality did
exist - but in **another function**: `valid_shape` inside
`verify_with_preprocessed`.

That is not a guarantee, it is an **adjacency**. It has three problems:

1. **The function is `pub`.** A second caller added tomorrow does not inherit that
   check; nothing reminds it.
2. **The chunk count comes from the far side.** A proof is data someone else
   produced; a length mismatch is not a software bug, it is **attacker input**.
3. **The failure mode is a panic, not a refusal.** On the verifier path a panic is a
   remotely triggerable node stop. Refusing a bad proof is our job; **stopping**
   because of a bad proof is not.

The old code defended itself in a comment: *"We checked in valid_shape ... hence the
unwrap will never panic."* What a comment guarantees is not what the compiler
guarantees. The comment was true - **today** and **for that one caller**.

```mermaid
flowchart TD
  P["Proof from the far side"] --> VW["verify_with_preprocessed"]
  VW --> VS["valid_shape: length equality checked HERE"]
  VS --> RQ["recompose_quotient_from_chunks"]
  RQ -->|"before: unwrap, defended by a comment"| Panic["Panic = remote node stop"]
  New["A second caller added tomorrow"] -.->|"pub fn: inherits no check"| RQ
  RQ -->|"now: returns Option, get(...)"| Opt{"Lengths equal?"}
  Opt -->|"no"| NoneR["None -> InvalidProofShape"]
  Opt -->|"yes"| Val["Challenge value"]
  NoneR --> Ref["Refused, node lives"]
```

**What was done:** the precondition was moved **next to** the code that would be
wrong if it were violated. The function now returns `Option<SC::Challenge>` and
gives `None` if the lengths disagree; the caller turns that into
`VerificationError::InvalidProofShape`. Indexing is written with `get(...)`: what
excludes the panic is no longer a comment but the type itself.

**Why `Option`, why not repair:** a proof whose shape does not match the pattern is
not a proof that needs fixing - it **is not a proof**. Padding the shortfall with
zeros would make the verifier accept something it must not accept.

**General rule:** *if it is clear whom a check serves, that check lives next to
them.* Code relying on a distant check silently becomes vulnerable when that check
moves or a new path opens; and nobody notices, because everything compiles and all
tests pass.

## 64. In a permissioned domain, the absence of admission is not permission

Two admission models sat side by side in PoA and **the compliant one was switched
off**.

`registry/poa_onboarding` carries a full admission lifecycle: a per-domain admin,
approve/reject/revoke, an immutable audit trail, and a **KYC validity horizon**.
Consensus never saw any of it; what it looked at was a flat `Vec<Address>` on
`PoAEngine`. That vector is only filled by `with_authorities` and no production
path called it. All three setup sites left the list empty.

And an empty list meant **"no filter"**.

The result must be read like this: a domain that was supposed to be permissioned
was **running permissionlessly** because its admission list was never filled - and
it looked healthy. The compliance layer that had been written (KYC horizon, revoke
path, audit trail) was deciding nothing.

```mermaid
flowchart TD
  Admin["Domain admin"] --> Rec["Admission record: (domain, account) + KYC horizon"]
  Rec --> State["AccountState.poa_onboarding - consensus state"]
  State --> Close["End of block: refresh_poa_admissions"]
  Close --> Derived["AccountState.poa_admitted - derived set"]
  Derived --> F1{"Active in the permissionless set?"}
  F1 -->|"no"| Out["Cannot produce blocks"]
  F1 -->|"yes"| F2{"Live admission record? KYC not expired?"}
  F2 -->|"stale approval"| Out
  F2 -->|"yes"| F3{"Operator's local authorities list"}
  F3 -->|"non-empty: narrows further"| Allow["May produce blocks"]
  F3 -->|"empty: no widening"| Allow
  Empty["Empty admission set"] -->|"before: no filter"| Danger["Domain runs permissionlessly"]
  Empty -->|"now: nobody is authorized"| Safe["Domain produces no blocks"]
  Derived -.->|"NOT written to the snapshot; recomputed from records"| Close
```

### What changed

**1. The admission record is in chain state.** `AccountState.poa_onboarding`. A
whitelist that consensus agrees on cannot be a field in one node's engine; it has
to be something every node answers identically. It is carried through snapshots
with `#[serde(default)]`, so old snapshots still load.

**2. The derived set is computed at block close.** `refresh_poa_admissions` rebuilds
`AccountState.poa_admitted` at the end of every block.

Why there: `whitelist()` needs `&mut`, because it writes the **first observation**
of an expiring KYC horizon into the audit trail. Consensus reads state immutably and
on the hot path. But that is not the real reason - the real reason is that **when
the observation happens must be independent of who asked**. At block close every
node makes the observation at the same index with the same state, so the compliance
record is identical on all of them. A record whose content depends on query traffic
is not a record.

The derived set is **not written to the snapshot**, it is recomputed from the
records. Had it been written, a hand-edited snapshot could carry an admission set its
own records do not support.

**3. The filter is fail-closed.** Two gates, both mandatory: a validator must be
active in the permissionless set **and** carry a live admission record. A live record
means an unexpired KYC horizon - that is, a stale approval stops authorizing blocks
**with nobody doing anything**.

An empty admission set now means "nobody is authorized" and the domain produces no
blocks until someone is admitted. **A silent stop is reversible; a silent opening is
not.**

**4. The operator list narrows, it does not widen.** If the engine's own
`authorities` vector is non-empty it constrains the set further. An operator's local
list **cannot admit** an account the chain has not admitted.

**5. The domain comes from configuration.** `PoAConfig.domain`. Developers set up
their own permissioned domains; each domain has its own admin and its own admission
set. An engine looking at the wrong domain would read **someone else's admission
decisions**, so the domain is stated once where the engine is configured.

**6. Full isolation between domains.** An admission record is keyed by
`(domain, account)`. A domain's admin admits only into their own domain; an attempt
to write into another domain **returns an error**. One domain collapsing does not
affect another.

### Boundary

This is a decision about **who** may produce blocks in a PoA domain. It does not say
the produced block is **correct**: signature verification, state transition and
finality rules say that. Admission is authorization; correctness is a separate
question.

## 65. A check standing on one path is not a rule

`BridgeRelayerPipeline` was never constructed in production. It looked like a "dead
module"; measurement said something else.

The work it did **was already being done, inline and in order, on two production
paths**: `Blockchain::submit_relay_proof` and the executor's foreign-outcome handler.
Both walk the same six steps: open the lock, fetch the transfer, take the fee, two
overflow refusals, write the recipient's and the relayer's balances.

The second was written by copying the first - and **says so in its own comment**:
*"Now uses the same logic as submit_relay_proof."*

### What the copy failed to carry

When a lock is opened, two domains must agree: the domain the lock is **opened in**,
and the domain the burn message **targets**. If they differ, the message is talking
about **a different transfer** than the one about to be opened.

That check existed on the first path and not on the second.

The result: which check applied depended on **which door the message came in
through**. And the attacker picks the door.

```mermaid
flowchart TD
  M["Burn message"] --> D1["Door 1: submit_relay_proof"]
  M --> D2["Door 2: executor foreign-outcome handler"]
  D1 --> S1["Open lock / fetch transfer / take fee / 2 overflow refusals / write balances"]
  D2 --> S2["Same six steps - written by copying"]
  S1 -->|"had it"| Chk["burn target domain == lock domain?"]
  S2 -->|"MISSING"| Gap["Check skipped: attacker picks the door"]
  Chk --> Now["now: check_burn_matches_lock_domain - one definition, two calls"]
  Gap --> Now
  Now --> T1["Test 1: behaviour"]
  Now --> T2["Test 2: reads CALL SITES via include_str!"]
  T2 --> Why["The defect was structural: the bug was where the logic was ABSENT"]
```

### The fix

`check_burn_matches_lock_domain`: one definition, two calls. The rule now stands
**above** the callers, not inside one of them.

The principle: **a check living inside one caller is not a rule, it is a habit.**
Callers get added; a rule with only one home is open to the next caller forgetting it.

This is the same shape seen in the DAO grant ceiling and in the two roots: a
check present on one path, absent on the other. When the same shape appears three
times, the shape is not a coincidence.

### What the test reads

The second test reads **call sites, not behaviour** (`include_str!` over two files).
The reason is that the defect is **structural**: the logic was correct everywhere it
existed, the problem was where it did **not** exist. Testing behaviour proves only the
tested path - the missing path was not being tested at all.

It also verifies the old inline comparison has **not come back**: one rule, one home.

### What happened to the pipeline

It was not deleted. What it promised - listing the bridge steps in one place - was
right; it was simply **at the wrong layer**. As shared checks move under
`cross_domain/bridge`, what the pipeline says finds its counterpart in the code.

## 68. A verifier returns what it proved

`EvmChainAdapter::verify_deposit` was verifying an Ethereum deposit proof and two
things were wrong.

The first: it did the verification twice. `verify_evm_receipt` was called, its result
discarded as `_verified`, and then the header chain and MPT were resolved again in the
same function body. The shape from section 65: if a check has two copies, when one is
fixed and the other forgotten the attacker picks which one applies.

The second and more important: **the type it returned did not carry what it proved.**
`verify_evm_receipt` verifies five things - is the header chain confirmed, does the MPT
bind the receipt to receiptsRoot, is the receipt decodable, is `status` successful, and
does the expected deposit log from the bridge contract actually exist. The result of
those five checks is a `VerifiedDeposit`: tx hash, deposit payload, block number.

The function returned an `EthReceipt` instead. `EthReceipt` is a raw receipt; it carries
neither the fact that `status` was checked nor that the log was found. So a function
named `verify_deposit` handed its caller a value that **looks unverified**. The caller
either repeats the checks needlessly, or does not repeat them and assumes the function
did them. In the second case the code works but nobody can read why; in the first, a
third copy of the check is born.

```mermaid
flowchart TD
  P["Deposit proof"] --> VR["verify_evm_receipt: 5 checks"]
  VR --> C1["header chain confirmed"]
  VR --> C2["MPT binds receipt to receiptsRoot"]
  VR --> C3["receipt decodable"]
  VR --> C4["status successful"]
  VR --> C5["expected deposit log present"]
  C5 --> VD["VerifiedDeposit: tx hash, payload, block number"]
  Old["before: result discarded as _verified"] --> Dup["header chain + MPT resolved AGAIN in the same body"]
  Dup --> Ret["Returned EthReceipt: carries neither status nor the log"]
  Ret --> Caller{"What does the caller do?"}
  Caller -->|"repeats the checks"| Third["A third copy of the check is born"]
  Caller -->|"does not repeat"| Blind["Works, but nobody can read why"]
  VD --> New["now: one line - the type says what was proved"]
```

The fix reduced the function to a single line: `verify_evm_receipt(proof)`. The type
signature now states what was proved. Deleting the duplicated code left `verify_chain`,
`mpt`, `decode_receipt` and the local `decode_header_or_err` unused, and they were
removed - measurable evidence of the duplicated verification.

The principle is the same as the stale tree in section 62: **a value that correctly
answers the wrong question is more dangerous than a wrong answer**, because it looks
right.

## 69. A single-leaf tree: the self-certifying proof

Before signing, the relayer checks a receipt proof produced by an adapter with
`verify_receipt_proof`. The file's own header justified the step like this: *"an adapter
is assumed only to be a source, not to be correct; its own verifier runs against its own
output."*

The check existed and **measured nothing.**

`MerkleProof::verify` starts at the leaf, takes one hash step per sibling in the
`siblings` list, and compares the result with the expected root. If the list is empty no
step is taken and the comparison becomes `leaf == expected_root`.

`EvmChainAdapter::generate_receipt_proof` produced exactly that: an empty sibling list,
and the **same value** for `leaf` and `root`. Every proof the adapter produced was bound
to pass the adapter's own check. The test pinned that equality too
(`assert_eq!(proof.leaf, root)`), so the defect was being preserved.

A leaf is not verified against its own root. Such a proof shows only that the prover can
repeat itself.

```mermaid
flowchart TD
  GP["generate_receipt_proof"] -->|"before"| E["Empty sibling list, leaf == root"]
  E --> VP["verify_receipt_proof -> MerkleProof::verify"]
  VP --> Zero["No sibling: no hash step taken"]
  Zero --> Cmp["Comparison collapses to leaf == expected_root"]
  Cmp --> Always["ALWAYS passes - measures nothing"]
  Always --> T["The test pinned the equality: the defect was preserved"]
  GP -->|"now"| Err["Returns an error: this adapter does not read Ethereum"]
  VP -->|"now"| Guard["Empty sibling list refused BEFORE verify is called"]
  Guard --> Rel["Relayer signs nothing"]
  Err --> Rel
  Rel --> Late["A silent relayer delays a transfer"]
  Sign["Signing an unverified success makes the lie true"] -.->|"worse"| Late
```

Two changes were made.

`verify_receipt_proof` now refuses an empty sibling list **before** `verify` is called.
Refusing afterwards would be meaningless; the call would already have passed.

`generate_receipt_proof` stopped producing valid-looking output and returns an error:
this adapter does not read Ethereum, therefore it cannot produce a receipt proof. The
most dangerous form of a stub is one that produces valid-looking output; a refusing stub
says it is incomplete, a valid-looking stub hides the incompleteness.

The relayer, seeing this, signs nothing. A silent relayer delays a transfer; a relayer
signing an unverified success makes the lie true, because the signature makes it genuine.

The principle is in the same family as sections 62 and 68: **a check that always passes is
worse than a check that does not exist**, because the reader believes there is a check
there.

## 73. Two independent compilers: who says the source reached the binary

Every check in this document rests on one assumption: the running binary was born from the
source we read. Reading the source, running the tests, building the gates - all of it says
something only if that assumption holds.

What proves the assumption is the compiler, and the compiler is also a program. A compiler that
adds something not in the source can be written so as to leave no trace in its own source
either: it reproduces the same addition when compiling the new compiler. No check that reads the
source can see this, because the problem is not in the source.

### Determinism is not enough

`determinism.yml` verifies that compiling the same source twice yields the same genesis hash, and
that is valuable: the build is not picking up something process-dependent. But the **same**
compiler runs twice. If a backdoor exists both runs produce the same surplus and the comparison
passes. A check that always passes is worse than a check that does not exist (see section 69).

### The solution is not trust but a second witness

The same source is compiled with **two different compilers**. If both produce the same result,
the two must have independently added the same surplus. Two different versions, two different
binaries, two different build histories - their having been compromised identically is a far
weaker assumption than trusting a single compiler.

This does not declare a compiler "clean". What it does is raise the condition a backdoor needs in
order to stay invisible.

```mermaid
flowchart TD
  Src["Same source"] --> C1["Compiler A"]
  Src --> C2["Compiler B"]
  C1 --> B1["Binary A"]
  C2 --> B2["Binary B"]
  B1 --> X1{"Compare binaries bit for bit?"}
  X1 -->|"path prefixes, incremental metadata, absolute paths in panic messages"| Red["Red on every run -> the gate gets switched off -> nothing is measured"]
  B1 --> D1["Genesis hash + canonical program hash"]
  B2 --> D2["Genesis hash + canonical program hash"]
  D1 --> Eq{"Equal?"}
  D2 --> Eq
  Eq -->|"no"| Fail["FAIL: divergence"]
  Eq -->|"a value could not be produced"| Fail2["FAIL - not skipped: the unmeasurable is not green"]
  Eq -->|"yes"| Pass["PASS: two independent witnesses"]
  Det["determinism.yml: same compiler twice"] -.->|"a backdoor reproduces itself in both runs"| Weak["Always passes"]
```

### What is compared, and why not the binary

Rust binaries are not bit-for-bit reproducible today: path prefixes, incremental compilation
metadata and absolute paths in panic messages leave different bytes across two runs. These
differences do not change behaviour. Comparing binaries would make the job red on every run, and a
gate that stays red gets switched off - meaning nothing is measured in the end.

What is compared is the **canonical summary of behaviour**: the genesis hash and the canonical
program hash. Both are values the chain agrees on, and exactly where a backdoor would need to hide.
A compiler that changes generated code cannot operate without shifting these values.

If a value cannot be produced the job returns **red**, it is not skipped. Something unmeasurable
cannot be counted green; an empty comparison looks like a comparison that passed.

### Why weekly

Two full release builds are expensive and the class this check catches does not change on every
commit. Checks that catch source changes run on every push; this one checks the ground beneath them.

## 75. The declared budget: the list says which code, the gate says how much

The program allowlist (section 2, tier 2) says **which code** may advance a domain, and while the
list is empty the door is closed. That was how proof validity was kept from being confused with an
authorization decision.

The question it did not ask: how much may that code, once past the list, spend.

`gas_limit` and `gas_used` are carried inside the public inputs and enter the binding hash, so the
sender cannot change either after the fact. But the two were never checked against each other. A
proof with `gas_used > gas_limit` was accepted because the values were signed consistently: the
declared ceiling was recorded and nothing read it.

```mermaid
flowchart TD
  PI["Public inputs: gas_limit + gas_used"] --> BH["Both enter the binding hash - sender cannot alter them"]
  BH --> Sign["Signed consistently"]
  Sign --> Old["before: never compared against each other"]
  Old --> Acc["gas_used > gas_limit was ACCEPTED"]
  Acc --> Why["The STARK does not constrain this relation - the ceiling is just one of two numbers"]
  Sign --> Order["Check order, all before the fee"]
  Order --> S1["1b chain binding"]
  S1 --> S2["1c allowlist"]
  S2 --> S3["1d freshness"]
  S3 --> S4["1e continuity"]
  S4 --> S5["1f budget: gas_used > gas_limit?"]
  S5 -->|"yes"| Rej["Refused - sender's balance untouched"]
  S5 -->|"no - spending exactly the ceiling is fine"| Fee["Fee collected"]
```

### The proof system does not constrain this relation

A STARK says "this program ran this way with these public inputs." It does not say the declared
ceiling was not exceeded, because the ceiling is not something it constrains - it is one of two
numbers inside the public inputs.

The same class as section 69: **the verifier must check, in its own code, the space the proof
system does not constrain.** There it was an empty sibling list; here it is an unchecked ceiling.

### Why the allowlist does not cover this

They are different questions. The list determines who may enter, the budget what they may do
inside. A program on the list spending more than it declared could grow the verification work
without bound - and being on the list, it would pass every check.

The check runs **before** the fee, in the same order as the others: chain binding (1b), allowlist
(1c), freshness (1d), continuity (1e), budget (1f). A refused proof does not touch the sender's
balance.

### The difference between `>` and `>=`

Spending exactly the ceiling is accepted. Writing `>=` would refuse an honest program that spends
what it declared; a declared limit is a ceiling, not a threshold forbidden to reach.

## 76. Is the limiter itself limited

This section follows a single question, and in this round that question gave the same answer in
nine separate places: **writing a limit does not mean the limit binds.**

### The class itself

There are three things in a codebase that look like limits, and all three make the reader feel the
same way:

1. **A computed but never consulted limit.** `supply_capacity_remaining` correctly computed the 100
   million supply ceiling. No production path called it - only tests. The ceiling was a document;
   every asset arriving over the bridge was minted directly with `try_add_balance`.
2. **A limit that measures but is not itself measured.** `step_budget` bound how many steps a
   generation recipe could spend. The budget itself was free across the `u32` range: a recipe
   declaring close to four billion steps could make **every validator that recorded it** do that work.
3. **A limit refused in one step and free in two.** The plugin registry refused re-registration. Next
   to it sat `remove`, and `remove` + `register` did exactly what was refused - without a trace.

What the three share: someone reading the code sees a limit. In all three there is no limit. And that
is worse than having no limit at all, because a missing limit waits to be written; a limit that
appears to exist counts as written.

```mermaid
flowchart TD
  L1["Computed but not consulted: supply_capacity_remaining"] --> Look["All three LOOK like a limit"]
  L2["Measures but is not measured: step_budget free across u32"] --> Look
  L3["Refused in one step, free in two: remove + register"] --> Look
  Look --> None["In all three there is NO limit"]
  None --> Worse["Worse than no limit: a missing limit waits to be written; an apparent one counts as written"]
  Tests["Why the tests did not catch it"] --> Beh["They verified EXISTING behaviour, and it was self-consistent"]
  Beh --> Link["What was missing was not a bug but a LINK"]
  Link --> Red["So each new test was seen RED first"]
  Red --> Shape["And the shape of red mattered: it must fall when the gate is WEAKENED, not only when removed"]
  Shape --> Ex1["Supply ceiling test falls when stake is taken out of the denominator"]
  Shape --> Ex2["Frame binding test falls when the session anchor is removed - but only when two streams carry the SAME bytes"]
```

### Why the tests had not caught it

They were not expected to. In all three cases the tests were verifying **existing behaviour** and that
behaviour was self-consistent. `remove` really removed, `step_budget` really measured,
`supply_capacity_remaining` really computed correctly. What was missing was not a bug but a **link**:
the computed thing being consulted, the measuring thing being measured, the refused thing being refused
on every path.

That is why every test written in this round was shown **red** first, and the shape of the red mattered:
it had to fall not when the gate was removed but when the gate was **weakened**. The supply ceiling test
falls when stake is taken out of the denominator. The frame binding test falls when the session anchor is
removed - but only when two streams carry the **same bytes**, because that is the measure of collision.

### Source-reading gates: what they catch and what they do not

Three new gates read source text. This is a conscious trade-off:

- `transcript-mirrors` compares the prover's and verifier's absorption sequence by order and type.
  Measuring it at runtime would require producing and verifying a full proof; the question here is
  narrower and answerable in source. **It does not catch:** both sides absorbing the same wrong thing in
  the same order.
- `proof-deps-are-exactly-pinned` looks for `p3-*` dependencies written with `=x.y.z`. This gate's first
  run found a concrete divergence: the root `Cargo.lock` held 0.6.2, `budzero/Cargo.lock` held 0.6.3  -
  the same caret manifest, two different versions, in one repository.
- `minting-paths-are-counted` counts every production line that adds balance and compares the count
  against a justified list. The gate **cannot infer** which call is a transfer and which is a mint  -
  that is an accounting question. So the justification for each call site is written inside the gate and
  adding a new call turns it red. The friction is deliberate: silently adding a supply-creating path is
  the most expensive mistake this chain can make, and the gate costs one line of justification.

### A refundable bond is not a limit

Domain registration is not permissioned; anyone who deposits enough bond can open a domain. A bond reads
like a cost but it is not a **spent** fee, it is a **refundable** deposit. Every registered domain adds a
leaf to the registration root and that root is regenerated every block - so the whole network bears the
cost while the domain owner gets their money back after a while.

`MAX_REGISTERED_DOMAINS` breaks that composition. When the ceiling fills, new registrations are refused,
and that forces a governance decision: raise the ceiling or retire the unused. From a silently growing
cost to a discussed decision.

### Entropy: the measurable and the unmeasurable

`seed_from_entropy` accepted input of any length and **always** returned 32 bytes. The output always looks
high-entropy; SHA3-256's output reads like a random bit string even from a single-byte input. What breaks a
seed is not the shape of the output but the search space of the input.

The lower bound was set on length, not on Shannon entropy. The reason is honesty: 32 zero bytes and 32 bytes
from a CSPRNG are **indistinguishable** at this layer. Length is the part that is on the right side and
measurable; the quality of the source is the caller's responsibility and the error message says so.

### Revocability

The same principle in two places: if there is a way to accept something, there must be a way to withdraw it.

`zk_program_allowlist` was being read (`submit_zk_proof`, fail-closed) but **could not be filled**: the field
was written as `Vec::new()` at construction and no other code touched it. There could never be anything behind
the door. Now there is `allow_zk_program` and `revoke_zk_program`. Revocation is not retroactive: proofs
accepted before the withdrawal stay valid, the chain's history is not rewritten.

For plugins the same principle inverted: replacement was **not** prevented, because a faulty plugin must be
replaceable. What is prevented is replacement happening unseen. `replace` writes the old and new adapter names
into a trail and the trail accumulates - a deleted trail makes the trail itself meaningless.

## 78. Where the computed thing arrives

BudZero's `VerifyMerkle` operation performs a path verification: over 64 rounds the leaf is passed through Poseidon
with one sibling value per round, and the result is expected to equal the claimed root. The proof circuit constrained
each of those rounds row by row - that the sibling value really was read from memory, that the direction bit matched
the key, that Poseidon was computed correctly, that the round counter did not skip. All of it was in place.

The only thing missing was **binding where the chain arrived to the root**.

The root comparison looked at a cell in the operation's **own** row, not in the expansion rows. The proving side wrote
the output of round 64 into that cell - but no constraint forced it. So a malicious producer could, without touching
the 64 expansion rows at all (the chain stays perfectly self-consistent), write into that one cell the very root they
claimed. Equality is obtained for free, the operation says "verified". 64 rounds are computed and their result is
skipped.

This was measured: before the constraint was added, such a proof was produced and it **verified**.

```mermaid
flowchart TD
  Op["Operation row"] --> Exp["64 expansion rows"]
  Exp --> R1["Round 1: Poseidon(leaf, sibling)"]
  R1 --> Rn["... round 64"]
  Rn --> Out["Output of round 64"]
  Op --> Cell["Root comparison looked at a cell in the OPERATION row"]
  Cell --> Free["Nothing forced round 64's output into that cell"]
  Free --> Attack["Write the claimed root there, touch no expansion row"]
  Attack --> Verified["Chain stays self-consistent - the proof VERIFIED (measured)"]
  Fix["Fix: the operation row comes BEFORE the expansions"]
  Fix --> Window["The circuit's two-row window cannot look back from the last expansion"]
  Window --> Carry["So the expected value is carried FORWARD"]
  Carry --> Col["A column already defined but read by no constraint took the job"]
  Col --> Chk["Operation row -> first expansion -> unchanged through -> equality with round 64's output"]
```

The gap was closed by carrying a column. Because the operation's row comes **before** the expansions, the circuit's
two-row window cannot look back from the last expansion; instead the expected value is carried forward. A column that
was already defined but read by no constraint took on that job: it is passed from the operation row into the first
expansion, travels unchanged through the expansions, and is checked for equality with the output produced in the last
round.

**A column that is defined but never consulted is worse than a column that does not exist** - to the reader it looks
like it is being checked.

The operation is still disabled in production. But its justification has changed: not a missing constraint, but
**external audit**. The distinction matters, because the previous state of the code declared path verification
"complete" and that declaration was true within its own frame - what was missing was a link nobody had written down as
a separate item. A soundness claim convincing the person who wrote it is not enough.

## 80. Which arithmetic the division sign describes

In BudL, `/` executes as `Opcode::Div` in the VM and this is **field division**: `rs1 * rs2^-1 mod p` over the Goldilocks
prime field. The AIR constraint pins exactly that - `rd * rs2 = rs1` - and in the division-by-zero case it explicitly pins
`rd` to 0, because that equation holds vacuously for `rs2 = 0` and without the pin a malicious prover could put any value
in place of the quotient.

This choice is right for a ZK circuit. Integer division requires range-checking the quotient and the remainder separately
in the circuit; the field inverse is expressed with a single multiplication constraint.

The problem was not in the semantics but in **what the sign told whom**. A developer writing `let x = 7 / 2;` on a `u64`
expects 3. The measured result is `9223372034707292164` - 7 multiplied by the field inverse of 2. Likewise `7 / 0` does not
error, it returns 0. Both behaviours are consistent in field arithmetic and silently wrong under an integer expectation: a
contract branching on such a value takes the wrong branch and no error appears anywhere.

```mermaid
flowchart TD
  Src["BudL source: a / b"] --> Ty{"Operand type"}
  Ty -->|"u64"| Rej["sema.rs refuses BinOp::Div"]
  Ty -->|"field"| Ok["Allowed - the writer chose field arithmetic knowingly"]
  Rej --> Reason["7 / 2 measured 9223372034707292164; 7 / 0 returns 0 silently"]
  Reason --> Risk["A contract branching on that value takes the wrong branch, no error anywhere"]
  Ok --> VM["VM: Opcode::Div = rs1 * rs2^-1 mod p"]
  VM --> AIR["AIR: rd * rs2 = rs1, and rd pinned to 0 when rs2 = 0"]
  AIR --> Vac["Without the pin the equation is vacuous at zero: a prover could put any value there"]
  Gate["Gate sits in the SEMANTIC layer, not the execution layer"] --> Rej
  Gate --> Unchanged["VM and AIR unchanged - what had to change was which intent can reach the opcode"]
  M1["Mutation: remove the gate"] --> R1["Refusal test goes red"]
  M2["Mutation: extend the ban to every type"] --> R2["field control group goes red"]
  R2 --> Ctl["Without the control group an over-broad ban would pass unnoticed"]
```

The gate was therefore placed in the semantic layer, not the execution layer: `sema.rs` refuses `BinOp::Div` on `Type::U64`
operands and leaves it free over `field`. Whoever writes `field` chose field arithmetic knowingly; whoever writes `u64` did
not. The VM and the AIR did not change - what had to change was which intent could reach that opcode.

All three were measured: removing the gate turns the refusal test red, extending the gate to every type turns the `field`
control group red. Without the control group an over-broad ban would have passed unnoticed.

## 81. The product of two defensible limits

The mempool had two limits and both were reasonable. `max_size` capped the number of pending transactions; `MAX_TX_SIZE`
capped a single transaction. Neither capped the thing the machine actually has to hold. Twenty thousand slots times one
hundred kibibytes is 1.95 GiB of resident memory reachable from the network, on a node whose whole budget is smaller than
that. No individual admission was wrong. The product was never bounded, so it was never checked.

```mermaid
flowchart TD
  Count["max_size: 20 000 entries - defensible"] --> Product
  Size["MAX_TX_SIZE: 100 KiB per transaction - defensible"] --> Product
  Product["Product: 1.95 GiB resident - never checked"] --> Budget["Node budget is smaller than the product"]
  Budget --> Third["Third limit: max_pool_bytes"]
  Third --> Default["Default 256 MiB, mainnet 512 MiB"]
  Third --> Charged["charged_bytes: what the entry costs the node, not what the wire carried"]
```

The fix is a third limit that measures the quantity being defended: `max_pool_bytes`, defaulting to 256 MiB and raised to
512 MiB for mainnet. Admission charges `charged_bytes()` - the cost of holding the entry, not the size of the wire
encoding - against `resident_bytes`, and a pool that cannot make room refuses with `PoolBytesFull`.

The ordering inside the admission path carries the security property, and it is not the obvious one:

```mermaid
sequenceDiagram
  participant Tx as Incoming transaction
  participant Pool as Mempool
  participant Victim as Resident entry
  Tx->>Pool: submit
  Pool->>Pool: 1. count check
  Pool->>Pool: 2. byte check - BEFORE any eviction
  Note over Pool: a transaction that will be refused evicts nothing
  Pool->>Victim: 3. replacement removal, only for an accepted entry
```

If eviction ran before the byte check, a transaction too large to be admitted would still have displaced a resident entry
on its way to being refused. That is a free deletion primitive: an attacker who cannot get anything into the pool can
still empty it. Checking bytes before evicting means the only transaction that can remove another is one that is itself
being kept. The pool exposes `budlum_mempool_bytes` so the operator sees the quantity the limit defends, not a proxy
for it.

## 82. A disconnect is not an amnesty

Peer scoring keeps a record per peer id. Peer ids are free to make, so the table that holds them is an attacker-writable
allocation: a node that opens and drops connections under fresh identities grows the score table without limit. The table
needs a ceiling - `MAX_SCORED_PEERS` at 4 096 - but the ceiling immediately raises a second question, which is who gets
dropped when it is reached.

The wrong answer is to drop the score when the peer disconnects. It looks like housekeeping and it is a laundering
service: any peer that has earned a bad score reconnects clean, and the scoring system stops describing anything.

```mermaid
stateDiagram-v2
  [*] --> Scored: first message
  Scored --> Scored: record_valid / record_invalid
  Scored --> Queued: note_peer_disconnected - score KEPT, peer queued for eviction
  Queued --> Scored: note_peer_connected - removed from the queue, record intact
  Queued --> [*]: evicted first when the ceiling is reached
  Scored --> [*]: evicted only after the queue is empty
```

A disconnect therefore changes eligibility for eviction, never the score itself. `enforce_score_ceiling` drains the
disconnected queue first and only reaches connected peers when nothing else is left, so a peer that is currently talking
to us keeps its history while churned identities pay for the churn. `budlum_gossip_scored_peers` reports the table's
occupancy.

Each of those three invariants is held by a test that a mutation kills: disabling the ceiling turns the churn test red,
deleting the score on disconnect turns the laundering test red, and removing the disconnected-first branch turns the
eviction-priority test red. The third one did not hold at first. The eviction test scored its resident peer like the
churn, and with equal scores the fallback path happened to spare it by the id tie-break, so deleting the queue left the
suite green. Scoring the resident deliberately *above* the churn makes it the fallback's first victim - and only then
does the test measure the queue instead of a coincidence.

## 83. Who chooses the size of the allocation

A node reads five files it did not receive over the network: a state snapshot, the vote history, the persisted ban list,
the relayer cursor, and `budlum.toml`. Each was read with `fs::read_to_string`, and each read looked safe for the same
reason: the node wrote the file itself, so the size is the node's own.

That reasoning is about provenance, and provenance is not what the allocator uses. `read_to_string` allocates whatever
is in the file *now*. A snapshot directory is a directory; anything that can place a file in it has chosen the size of
an allocation inside the process. On a 1 984 MB host a four-gigabyte candidate is not a parse error - it is an abort,
and it happens *before* the parser that every one of these call sites already guards with.

```mermaid
flowchart TD
  P["operator-supplied path"] --> M{"metadata length > limit?"}
  M -->|"yes"| R1["TooLarge - nothing read"]
  M -->|"no, or length unavailable"| T["read, bounded to limit + 1 bytes"]
  T --> C{"bytes read > limit?"}
  C -->|"yes"| R2["TooLarge - allocation stopped at limit + 1"]
  C -->|"no"| U{"valid UTF-8?"}
  U -->|"no"| R3["NotUtf8"]
  U -->|"yes"| Ok["contents"]
```

Two checks, because neither is sufficient. The metadata length is a hint that can be raced and, on `/proc`, is simply
false - those files report zero and then produce content. So metadata is a fast rejection and `Read::take` is the
enforcement. The bound is `limit + 1` rather than `limit`: a read that stops exactly at the ceiling cannot distinguish a
file that fits from one that was truncated to fit, and a silently truncated snapshot is worse than a refused one,
because the parser then reports a syntax error and sends the operator to look at the wrong thing.

The ceilings are per kind rather than global - 512 MiB for a snapshot, 16 MiB for the ban list, 1 MiB for the small
control files - and they are ordered by what they carry, which a test asserts. None of them is tight. Tightness is not
the property being bought: the property is that a number exists and that exceeding it produces a named refusal instead
of an abort.

The refusal also has to keep a distinction the callers already made. An absent vote history, ban list or cursor is the
normal state of a first boot and is silent; a file that exists and cannot be used is an operator problem and is logged.
So the error answers `is_not_found()`, and an oversized file answers **false** to it - it is present and wrong, which is
the case this exists to make visible. The compiler found the three call sites that depended on this by refusing to
compile `e.kind()`; a bare `io::Error` would have let all three keep compiling while quietly reclassifying an oversized
file as a clean first boot.

This is the same shape as the mempool ceiling and the score table: a quantity that is small in every real
run is still unbounded until something states the bound.

## 84. Where a guarantee lives

The wallet builds a change output only when the input note is larger than the payment. That output needs two secrets the
caller supplies, and both are `Option`. The code read them with `expect("validated")`, and the word was accurate: the
same function calls `validate_conservation()` on its first line, and that check refuses a change transfer whose secrets
are missing. The panic could not fire.

It could not fire *because of a check somewhere else*. That is a different property from cannot fire, and the difference
is invisible at the point where the value is read.

```mermaid
flowchart TD
  R["change transfer request"] --> V{"validate_conservation"}
  V -->|"refuses"| E1["InvalidPrivateTransfer - no output built"]
  V -->|"passes"| B["build change output"]
  B --> S{"both change secrets present?"}
  S -->|"no"| E2["InvalidPrivateTransfer - second line of defence"]
  S -->|"yes"| O["change output"]
  E1 -.->|"guard removed or bypassed"| S
```

The dotted edge is the whole argument. Delete the validation call, or add a second caller that reaches the builder
without it, and the `expect` version aborts the process - inside a wallet, while holding the user's note witnesses and
spend secrets in memory. The `let ... else` version answers with the refusal the caller already knows how to handle.

This was measured rather than assumed. A test that passes a change request with one secret missing is green against
*both* versions, because the early validation refuses first and the reader never runs. Removing that one line from the
builder separates them: the refusal stays green, the `expect` fails with a panic. A test whose value only appears under
mutation is still worth keeping, provided the mutation result is written down next to it - otherwise a later reader sees
a test that would pass with the guard deleted and concludes it tests nothing.

The other three sites in the same crate are the opposite case, and they are worth separating from the first. They read
the first eight bytes of a 32-byte hash with `out[..8].try_into().expect("SHA3-256 output is always 32 bytes")`. The
claim is true and always will be. But the compiler cannot see that a slice of a known-size array has a known size, so a
panic branch survives into the binary and the `.expect()` string becomes an assertion the next reader has to re-verify
by hand. Destructuring the array instead - `let [b0, ..., b7, ..] = out;` - moves the same claim into the build. There
is no branch left, so there is nothing to re-verify.

Both changes point the same way. A guarantee should live in the code that depends on it: as a refusal when the condition
is a runtime fact, and as a pattern the build checks when it is not.

## 85. A gate that panics is a gate that stopped checking

The workspace crates deny `unwrap_used` and `expect_used`. `xtask/gates` was
left out, on the reasoning that gate code is not production code: it does not
ship in the node binary, and if it breaks, a developer sees the break
immediately.

The reasoning is wrong in two ways, and only the second is obvious.

The first: a panic in a gate is a worse *report* than a failure. CI prints a
backtrace, and whoever reads it has to work out whether the tree is broken or
the gate is. A finding says what is wrong in a sentence written by someone who
knew what the check was for; a backtrace says a slice index was out of range in
a function whose name means nothing to the reader.

The second is the one that matters for coverage. A gate runs as a process. When
it panics, the process is gone, and **every check it had not reached yet is
silently not performed**. A malformed input in one file does not merely fail
that file's check - it removes the rest of the run. The gate reports one loud
problem and hides an unknown number of quiet ones, which is the opposite of what
a gate is for.

```mermaid
flowchart TD
    A[Gate starts] --> B{Input malformed}
    B -->|Returns Err| C[One finding printed]
    C --> D[Remaining checks still run]
    B -->|Panics| E[Backtrace printed]
    E --> F[Process gone]
    F --> G[Remaining checks never run]
    G --> H[Absence of findings is not evidence]
```

### What is exempt, and why it is structural

Two categories are not defects, and both are recognised by shape rather than by
an allowlist. An allowlist would need maintaining, and a stale allowlist grants
permissions nobody remembers granting.

**Canary bodies.** A self-test asserts that a gate behaves; panicking is the
assertion mechanism, and it happens under `--self-test`, where a backtrace is
the expected way to report a broken canary. Recognised by the function name.

**`write!` and `writeln!` into a `String`.** `std::fmt::Write` for `String`
cannot fail; the `Result` exists only because the trait is shared with
`io::Write`, where it can. Rewriting these buys nothing and costs readability.

### Counting the debt correctly

The first measurement of this debt reported 295 findings. The number was wrong
three times over, and each correction is a lesson about measuring before fixing.

Excluding `#[cfg(test)]` by brace depth rather than by a line-oriented guess
took it to 181. Then `.expect(` turned out to match `self.expect(Token::Comma)`
- a parser method returning `Result`, not a panic - which alone accounted for 81
phantom findings in one file. Requiring a string-literal argument took the count
to 94. Splitting canaries and infallible `String` writes out left **27 real
panic points**, all in gate code.

Fixing 295 things would have been a month of work against a number that was
mostly an artefact of the grep that produced it.

### The ratchet, and why duplicates need an ordinal

`.github/gate-panics-baseline.txt` records the 27, and `gates-do-not-panic`
fails in both directions: a new panic point is a finding, and a baseline entry
that is no longer a panic point is also a finding, so the file cannot rot into a
permanent excuse for a tree that no longer exists.

The baseline key is `path + ordinal + source text`, not `path + line`. Line
numbers would make every inserted comment above a panic point look like one
entry disappearing and another appearing, for a change that moved nothing.

The ordinal exists because the first version keyed on `path + text` alone, and
that collapsed the four identical `runtime.quote([0u8; 32]).unwrap()` lines in
one file into a single entry. Removing three of the four would then have left
the fourth matching the same key, and the ratchet would have reported no change
for work that removed three quarters of the debt. Four identical lines are four
debts. The ordinal only shifts when a duplicate is genuinely added or removed,
which is exactly when the debt changed.

Four points were removed rather than recorded, because each was a question asked
twice. `mermaid.rs` matched `Some(_o)` and then unwrapped the same `Option`;
`wire_fields_are_signed.rs` checked `is_none()` and then unwrapped;
`refusals_no_mutate.rs` searched for `fn ` a second time in a slice that began
with it; and the zero-storage-frozen gate (removed since) asked `contains` whether a test existed
and then `find` where it was, unwrapping the second on the strength of the
first. In every case the panic was defending an invariant the same function had
just established, and restructuring so the answer is only obtained once removed
both the duplication and the panic.

## 86. When ambiguity stops being a reason to skip

`no-idle-code` asks, for every public item, whether any other production file
names it. When two files define the same name the question has no honest answer:
a mention of `is_valid` elsewhere in the tree does not say which `is_valid` it
reached, and calling either one idle would be a guess. So ambiguous names were
skipped, and the count of skips was printed alongside the result.

Printing the number is what eventually exposed the problem. The gate was
reporting **1267 skipped items against 4614 public items** - over a quarter of
the public surface checked by nothing at all, sitting in plain sight at the end
of a green line.

### The case that needs no guess

The skip is right whenever there is something to be ambiguous about. There is
one case where there is not: when *no* file outside the defining set mentions
the name at all.

If the tree contains zero mentions, then no definition under that name was
reached - whichever one a mention would have meant. The ambiguity is about
*attribution*, and attribution only matters once there is something to
attribute. At zero, every candidate is unreached, and the gate can say so
without guessing.

```mermaid
flowchart TD
    A[Public name] --> B{Defined in more than one file}
    B -->|No| C[Reached, or idle]
    B -->|Yes| D{Mentioned outside the defining files}
    D -->|Yes, at least once| E[Skip: which one was meant is a guess]
    D -->|No mentions at all| F[Every definition is unreached]
    F --> G[Same finding as idle, same baseline]
```

This moved **191 items** out of the blind spot and onto the ratchet, leaving
1076 genuinely undecidable. They are folded into the existing baseline rather
than reported separately: a reader does not care why the scan was unsure of a
name, only that nothing calls it.

### What the widened scan found

Most of the 191 are ordinary debt. Some are worth naming, because a duplicated
name is itself a signal:

- `MAX_BLOCK_SIZE` is defined twice, at 1_000_000 and 1_048_576. This one is
  deliberate and already defended by a test: the consensus bound is measured
  over JSON and the transport bound over protobuf, and the transport bound must
  stay the looser of the two or gossip admits blocks every validator then
  refuses. Both constants document the other.
- `MAX_DECOMPRESSED_BYTES` is defined twice, at 100 MB and 4 GiB, in two
  different layers of the same format.
- `PROTOCOL_VERSION` exists as both a `u32` and a `&str`.

None of these were introduced by the change; the gate simply had no way to
mention them before. A name that means two things is not automatically wrong -
the block-size pair is the example of doing it correctly, with each constant
naming the other and a test pinning the relationship - but it is always worth a
reader's attention, and a gate that skips the whole category gives it none.

### The canary pair

Two canaries, because a one-sided check here would be worse than none. Two
definitions with no outside mention must FAIL, and the same pair with one
outside mention must PASS. Without the second canary, a gate that simply stopped
skipping ambiguous names would look correct while making exactly the guess the
skip existed to avoid.

## 87. A metric that is never written is a dashboard lie

Prometheus scrapes are trusted in a way log lines are not. An operator looking
at a permanent zero next to a real counter does not read "this path was never
wired"; they read "the network is quiet". The tree has paid for that confusion
once already: `budlum_peer_count` sat beside `budlum_p2p_peers_connected`, only
the second was ever set, and scrapes reported a healthy mesh next to a gauge
that never left zero.

### What the gate asks

`metrics-are-written` walks every `pub field: IntCounter | IntGauge | Histogram`
in `src/core/metrics.rs` and asks whether any production `.rs` file writes it.
A write is a call of the form `.<field>.<method>(...)` after three scrubbing
steps:

1. `#[cfg(test)]` items are stripped, bodyful and bodyless. A bodyless
   attribute (`#[cfg(test)] use foo;`) has no `{`; matching braces from the next
   opening brace in the file would swallow the rest of the crate, so the scan
   asks whether the decorated item has a body before walking.
2. Comments and string literals are replaced with spaces, so a name that
   appears only in prose cannot count as a write. A temporary mutation that
   comments out `.p2p_gossip_duplicates.inc()` must turn the gate red; without
   this step it stayed green.
3. Whitespace is collapsed entirely so a call that spans lines still matches.

The methods counted are the prometheus mutators this tree actually uses:
`set`, `inc`, `dec`, `add`, `sub`, `observe`, `inc_by`, `add_by`,
`start_timer`, and `observe_closure_duration`. Histograms written only through
`start_timer()` are honest writes - the timer observes on drop - and a canary
pins that.

### Why a ratchet and not a ban

Some metrics name surfaces that are not yet on a production path. Those can be
recorded in `.github/unwritten-metrics-baseline.txt` so the gate fails on
**new** unwritten metrics without forcing a half-honest bind. The baseline only
shrinks: a line for a metric that is now written is itself a failure, so the
file cannot rot into a permanent excuse.

The adoption path preferred binding over baselining. Thirteen metrics were
unwritten when the gate first measured the tree. One was deleted
(`peer_count`, a duplicate of `p2p_peers_connected`). The rest were bound to
real events or live state:

| Metric | Bind |
|---|---|
| `mempool_sender_count` | `emit_chain_metrics` from `Mempool::sender_count` |
| `p2p_gossip_duplicates` | per-duplicate branch in the gossip handler |
| `p2p_sync_requests` | inbound `/sync` accept and outbound `send_request` |
| `peer_connection_quality` | mean gossip score on connect/disconnect |
| `storage_db_size_bytes` | `Storage::size_on_disk` on chain metric emit |
| `bridge_amount_locked` | sum of `BridgeStatus::Locked` amounts |
| `bridge_transfers_total` | successful bridge mint |
| `bns_names_registered` | committed `BnsRegister` transactions |
| `ai_requests_total` | committed `AiInferenceRequest` transactions |
| `ai_outcomes_finalized` | registry outcome-length delta across apply |
| `slashing_events_total` | QC fault slash, actionable registry slash, storage bond burn |
| `settlement_equivocations_detected` | drained finality equivocation reports |

Cumulative getters are not bind points. Setting a counter from
`GossipDedup::total_duplicates()` would require a gauge and would hide the rate
under a level; the event branch is the honest increment.

### The canary set

Written tree PASSes. Unwritten field FAILs. Baseline exempts. Stale baseline
FAILs. Multi-line write counts. `start_timer` counts. `#[cfg(test)]` write does
not. Bodyless `#[cfg(test)]` does not swallow the file. Identity boundary holds
(`m11` is not satisfied by `m11_extra`). Comment-only write FAILs. Near-empty
metrics struct FAILs the vacuity floor.

```mermaid
flowchart TD
    A[Field in metrics.rs] --> B{Written in production after scrub}
    B -->|Yes| C{On baseline}
    C -->|Yes| D[FAIL: stale baseline entry]
    C -->|No| E[OK]
    B -->|No| F{On baseline}
    F -->|Yes| G[OK: recorded debt]
    F -->|No| H[FAIL: new unwritten metric]
```

## 89. The root the chain commits is the root the circuit binds

Section 55 said `final_state_root` is recorded for conflict detection and not compared against the
domain's real root. That was an honest boundary; this section is about the field itself.

`ExecutionPublicInputs` carries two 32-byte fields that describe the outcome of a run.
`state_writes_digest` is a Poseidon chain over every `SWrite` the program executed, in order, and the
AIR derives it from the trace: the accumulator starts at zero, advances only on `SWrite` rows and is
compared against `public[48..56]` on the last real row (constraint (2b)). `final_state_root` is not
derived from anything. The prover writes it into the last row and the AIR compares that row against
`public[18..26]` (constraint (2)); a value that only has to equal itself is a value the prover
chooses.

```mermaid
flowchart LR
  T["Execution trace: SWrite rows"] --> Acc["Poseidon accumulator, AIR-carried"]
  Acc --> SWD["state_writes_digest = public[48..56]  (derived)"]
  P["Prover"] --> FSR["final_state_root = public[18..26]  (asserted)"]
  SWD --> Eq{"1g: equal?"}
  FSR --> Eq
  Eq -->|"no"| Rej["Refused before the fee"]
  Eq -->|"yes"| Commit["domain.last_committed_hash = final_state_root"]
```

### What was measured

Two things, on 2026-09-03.

First, constraint (2b) in `plonky3_air.rs` had the right comment and the wrong body: it compared
`COL_FINAL_ROOT_0` against `public[18..26]`, a copy of constraint (2). A program that wrote storage
proved and verified with an all-zero `state_writes_digest`, and with a digest one bit away from the
truth. The existing tamper tests did not see it because they alter a public input **after** proving,
and Fiat-Shamir refuses any such change regardless of what the AIR constrains. Only a wrong value
chosen **before** proving reaches the constraint; `soundness_negatives.rs` now bakes one in, and that
test fails against the old body.

Second, `submit_zk_proof` stored `final_state_root` as the domain's `last_committed_hash` without
asking whether it was the proven value. `build_public_inputs` sets `final_state_root` equal to
`state_writes_digest`, so every proof the chain's own prover produces carries the equality; a
submission built by anything else could carry a proof of one transition and commit the root of
another.

### The two halves

The chain does not trust the equality to hold; it checks it. Gate 1g refuses a submission whose
`final_state_root` differs from its `state_writes_digest`, before the fee like the other shape checks
(1b through 1f). With (2b) fixed, the value that reaches `last_committed_hash` is one the circuit
derived from the execution.

The AIR half changes the constraint set, so the BudZero source pins moved with it and every proof
produced under the old constraints is refused by the new verifier; there is no deployed chain
carrying such proofs. The alternative, deriving `final_state_root` inside the circuit as a hash of
the initial root and the digest, was considered and set aside: it changes the meaning of a field the
chain and the bridge already read, and the equality gives the same guarantee without a migration.

## 90. The relayer verifies the deposit, not a path

Section 68 fixed what `EvmChainAdapter::verify_deposit` returned; section 69 fixed what the trait
path `verify_receipt_proof` accepted. Neither changed which of the two the relayer ran. The worker
decoded a bare `MerkleProof` out of every observation and called `verify_receipt_proof`: a Merkle
path against a receipts root the observation itself declared, with a leaf bound to the transaction
hash and the bridge address. No header chain, no confirmation window, no receipt status, no deposit
log. `verify_deposit` did all of that and had no caller; a test in `adapter.rs` pinned the gap by
name and the unwired-guards baseline carried it with a note that wiring it was "a bridge-design
question, not a call site".

It became a call site the moment `--evm-bridge-address` let an operator register the adapter. From
then on a configured node ran the weaker check on real deposits and the file's own header went on
calling the other one the real safe path.

### What changed

`ChainAdapter` gained `verify_observation(&RelayerExternalResult)`. The default is the old
behaviour, a bincode `MerkleProof` through `verify_receipt_proof`, so the test adapters that model a
chain as a single Merkle tree keep working. The EVM adapter overrides it:

- `receipt_proof` must decode as a `DepositProofPackage`: target header, confirmation headers, MPT
  nodes, receipt key, transaction hash. A bare `MerkleProof` is refused with a message that names
  what is missing.
- The package is borrowed as an `EvmDepositProof` with the **adapter's** bridge address, deposit
  topic and confirmation floor. The package does not carry those three, so a relayer cannot choose
  which contract's log to match or how deep a reorg to survive.
- `verify_deposit` runs, and three bindings follow it: the package's transaction hash is the
  observation's, the `receiptsRoot` the header chain proves is the `external_state_root` the
  observation declares (the root the executor will look up in `external_roots`), and `success`
  agrees with the receipt status the verifier already required to be true.

The worker calls `verify_observation` and no longer decodes a proof itself. The unwired-guards
baseline went from four to three, and the test that pinned the gap was replaced by one that pins
the wiring: the worker must not go back to reading a Merkle path, and the override must keep
delegating to the one verifier.

### What did not change

The offline adapter still cannot produce an observation; `generate_receipt_proof` refuses, so a
node with the bridge configured and no RPC-backed proof assembler signs nothing, as before. The
executor's own gate is untouched: a `RelayerResult` still needs its root in the finalized
`external_roots` registry, which no relayer can write. `verify_observation` is the relayer refusing
to sign a lie; it is not the chain accepting a truth.
