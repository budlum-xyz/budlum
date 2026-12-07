# Threat matrix

Each row is a way the network can fail, the control the tree carries against it, how an operator
sees it happen, and how far the control goes today. The attacker model behind the signature and hash
choices is in [THREAT_MODEL.md](../pq/THREAT_MODEL.md); the findings behind these rows are in
[FINDINGS.md](FINDINGS.md).

A control is **enforced** when the code refuses the failure and a test proves it, **partial**
when part of the path is covered, and **open** when the tree has no control yet. A detection
column names a metric written by the node or an alert in `ops/monitoring/alerts.yml`; "none" means
no signal exists yet.

| Threat | Control in the tree | Detection | State |
|---|---|---|---|
| A lattice scheme is broken and signatures under it are forged | Every value-bearing signature pairs two assumption families; the canary turns a proven break into a scheme status change in the same block (`src/security/quantum_canary.rs`) | `budlum_quantum_alarm_level`, `budlum_scheme_status`; alerts `BudlumQuantumAlarmRaised`, `BudlumQuantumFamilyBroken`, `BudlumSignatureSchemeDisabled` | enforced |
| The hash family is broken and cross-domain value is moved under forged commitments | A hash-break alarm closes cross-domain value at every intake (`src/security/alarm_effects.rs`) | `budlum_quantum_degradation_mode`; alert `BudlumCrossDomainClosedByHashBreak` | enforced |
| A disabled scheme still verifies on a path that reads the genesis scheme table | Ratchet on such calls (`.github/genesis-scheme-registry-baseline.txt`); the live registry is in the account state | `budlum_scheme_status` | partial |
| An attacker who can solve elliptic-curve discrete logarithms forges the Ed25519 key of a validator account | The block signature carries an ML-DSA-65 half; the account itself has no recovery key | none | open |
| One validator set signs both finality lanes and is counted twice | Lane independence is enforced by mutually exclusive role assignment (`src/ldf/`); the merge-level policy checks in `src/settlement/merge_rule.rs` are marked `WIRING: unwired` | none | partial: decided, not enforced on blocks |
| Finality stalls when many validators leave at once | Finality lag and stall tracking | `budlum_finality_lag_checkpoints`, `budlum_finality_stalled`; alerts `BudlumFinalityLagCheckpoints`, `BudlumChainHalted` | partial: detected, recovery is manual |
| A partition longer than one epoch forms two recovery committees | Recovery threshold alarm | alert `BudlumFinalityRecoveryThreshold` | partial |
| An external domain submits a forged finality proof | Each adapter verifies the domain's own rules; family-model adapters are labelled and carry no network claim (`src/cross_domain/external/wire_compatibility.rs`) | `budlum_settlement_equivocations_detected`, `budlum_sentry_alerts_total` | partial: network class for two families only |
| A PoA domain's proof is replayed into the permissionless set | The PoA adapter is isolated from the permissionless registry (`src/domain/`) | `budlum_poa_admission_domains` | enforced |
| A cross-domain message moves more value than its domain's ceiling | Route finality and ceiling checks (`src/settlement/domains.rs`, `src/cross_domain/bridge_tx.rs`) | `budlum_cross_domain_message_rows` | enforced |
| ML-DSA and SLH-DSA witnesses fill the block budget, or a peer cannot serve a full block | Separate body and witness budgets (`src/consensus/budget.rs`); the response limit covers the budget at compile time (`src/network/witness_protocol.rs`) | none | enforced |
| Nodes on different architectures compute different state roots | Deterministic consensus code: no floats, no hash-map iteration, no wall clock | `budlum_state_root_mismatch_total`; alert `BudlumStateRootMismatch` | partial: no cross-architecture CI run yet |
| A light client is led onto a long-range fork | Light-client verification (`src/light_client/`) | none | partial |
| The public RPC is flooded | Method classes and per-IP rate limits (`src/rpc/`) | `budlum_rpc_rate_limited_total`; alerts `BudlumRpcRateLimitedSpike`, `BudlumRpcRefusalRateHigh` | enforced |
| The faucet is drained by bots | A work proof whose difficulty rises with grants, plus cooldowns and caps (`src/bin/budlum-faucet.rs`) | alert `BudlumFaucetGrantSpike` | enforced |
| A storage operator deletes its share and rebuilds it only when audited | Custody audits with a short window (`src/storage/`) | `budlum_bud3_audit_latency_seconds`, `budlum_bud3_segments_at_risk`, `budlum_bud3_repair_backlog` | partial |
| Phones behind NAT cannot connect | Relay reservations | `budlum_relay_reservations`; alerts `BudlumRelayReservationsStuck`, `BudlumRelayReservationNeedsOperator` | partial |
| The genesis file carries a wrong key or supply | The genesis is a template until the ceremony (`config/testnet-genesis.json`) | ceremony output | open: no ceremony rehearsal yet |
| A dependency with a forbidden licence or an unvetted crate enters the build | Licence and advisory policy (`.quality/deny.toml`), vetted supply chain (`supply-chain/`) | CI | enforced |
| "Testnet ready" is announced before the evidence exists | Every launch gate stays at "no evidence" until a recorded run closes it ([LAUNCH_GATES.md](LAUNCH_GATES.md)) | the launch-gate table | enforced |
