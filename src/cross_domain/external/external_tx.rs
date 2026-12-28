//! External-domain writes as signed, in-block transactions.
//!
//! The intake (`IntakeState`) records which external domains are registered,
//! who is bonded to carry their evidence, which evidence formats are valid at
//! which heights, how multi-prover rounds decide, and which attestations were
//! accepted. Every one of those writes used to reach the intake through an
//! operator RPC on one node, outside a block:
//! the node that served the call held a registry no peer could reproduce.
//!
//! This family moves them into the block. Each variant is applied by the
//! executor's `ExternalDomain` arm, inside block execution, from a
//! transaction the sender signed, against `AccountState::settlement`. The
//! operator RPCs that used to perform them refuse and name these doors.
//!
//! Who may sign what:
//!
//! - registration: the poster, whose balance funds the bond;
//! - evidence: the submitter named in the evidence, so a bond and a
//!   refusal count attach to the account that carried it;
//! - a prover bond: the prover itself;
//! - readmission, a version fork and a quorum policy: the registrant, the
//!   account that posted the registration bond. Those are rules of one
//!   registration, decided by the bond that backs it; no other key holds
//!   them, and there is no network-wide key at all.
//!
//! - contradiction challenge: any non-self challenger supplying a second
//!   cryptographically verified finality proof at the same external
//!   `(height, evidence_version)` and distinct `state_root`; atomically
//!   withdraws the false attestation, freezes the domain, slashes the
//!   carrier's escrowed bond at the routing ceiling, and pays the challenger
//!   reward (`bud_slashExternalProver` RPC stays refused in favor of this
//!   signed in-block transaction).

use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::cross_domain::external::ethereum::BlsVerifier;
use crate::cross_domain::external::intake::{
    AdapterSpec, IntakeError, IntakeState, RegistrationRequest, ScheduledForkChallenge,
};
use crate::cross_domain::external::quorum::QuorumPolicy;
use crate::cross_domain::external::spec::{DomainKey, RawConsensusEvidence};
use serde::{Deserialize, Serialize};

/// The longest readmission reason a transaction may carry. The reason is
/// stored in the domain's history, which is consensus state.
const MAX_READMIT_REASON_BYTES: usize = 256;

/// One external-domain write. The actor of every variant is `tx.from`,
/// already signed; a variant that names an account (the poster, the
/// submitter) must name the sender.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExternalDomainTx {
    /// Register an external domain: build the adapter from its spec, run
    /// admission against the golden sample, lock the bond from the poster.
    /// Boxed: the request carries the golden evidence payload.
    Register(Box<RegistrationRequest>),
    /// Submit finality evidence for a registered domain. Boxed for the
    /// payload.
    SubmitEvidence(Box<RawConsensusEvidence>),
    /// Bond the sender as an additional prover of a registered domain.
    BondProver { domain: DomainKey, bond_atoms: u128 },
    /// Re-run admission for a faulted domain from its stored spec and
    /// golden sample, and readmit it when the self-test still passes.
    Readmit { domain: DomainKey, reason: String },
    /// Schedule an evidence-format fork of a registered domain.
    ScheduleFork {
        domain: DomainKey,
        old_version: u32,
        new_version: u32,
        fork_height: u64,
        grace_heights: u64,
    },
    /// Install a multi-prover quorum policy for a registered domain.
    SetQuorumPolicy {
        domain: DomainKey,
        policy: QuorumPolicy,
    },
    /// Prove an accepted external finality attestation false by supplying a
    /// cryptographically verified conflicting proof for the same external
    /// `(height, evidence_version)` and distinct `state_root`. Atomically
    /// withdraws the false attestation, freezes the domain (`Faulted`),
    /// slashes the carrier's escrowed bond, and pays the challenger reward.
    /// APPENDED (tag `6`).
    ChallengeContradiction(Box<RawConsensusEvidence>),
    /// Refute an accepted attestation whose slot the external chain has moved
    /// past, by supplying the successor proof that descends from a different
    /// parent. The successor's own adapter verifies it; the predecessor it
    /// contradicts is found from the accepted book at `height - 1`.
    /// APPENDED (tag `7`).
    ChallengeAncestry(Box<RawConsensusEvidence>),
    /// Submit an objective cryptographic protocol equivocation or `BitVM2`
    /// single-step `DisproveScript` fraud proof against a serving external
    /// domain (`HotStuffQc`, `CasperFfg`, `MysticetiDag`, or `BitVmCovenant`),
    /// atomically recording an adverse round and freezing the domain
    /// (`DomainState::Faulted`). APPENDED LAST (tag `8`).
    SubmitFaultProof {
        domain: DomainKey,
        proof: ObjectiveFaultProof,
    },
    /// Permissionlessly rotate a registered external domain's pinned sync
    /// committee or BFT validator set using a cryptographic rotation proof
    /// (Ethereum SSZ branch or ICS-07 Tendermint skipping / bisection update),
    /// eliminating governance votes for routine committee turnover.
    /// APPENDED LAST (tag `9`).
    RotateCommittee {
        domain: DomainKey,
        proof: CommitteeRotationProof,
    },
    /// Begin the sender's exit from a domain's prover set. From here on the
    /// sender carries no new evidence, and the bond stays escrowed and
    /// slashable for the chain's unbonding window; nothing is returned here.
    /// The registrant leaves by retiring the domain instead.
    /// APPENDED LAST (tag `10`).
    Unbond { domain: DomainKey },
    /// Return the sender's bond once its exit has served the unbonding
    /// window. APPENDED LAST (tag `11`).
    Withdraw { domain: DomainKey },
    /// Retire a domain at its registrant's request, or at anybody's once it
    /// stayed faulted for as long as an idle settlement domain keeps its
    /// place. This registration never serves again and every bond begins its
    /// exit; the chain can be registered anew when they are paid out.
    /// APPENDED LAST (tag `12`).
    Retire { domain: DomainKey, reason: String },
    /// Refute a fork that `ScheduleFork` queued, inside its challenge window,
    /// with finality evidence of the outgoing version past the claimed sunset
    /// height. Cancels the fork and slashes the proposer's bond.
    /// APPENDED LAST (tag `13`).
    ChallengeScheduledFork(Box<ScheduledForkChallenge>),
    /// Register a rollup settling on a serving Ethereum parent domain,
    /// escrowing a deposit (`IntakeState::register_rollup_domain`).
    /// APPENDED LAST (tag `14`).
    RegisterRollup(Box<crate::cross_domain::external::rollup_l1::RollupRegistrationRequest>),
    /// Prove one rollup batch against a finalized parent height with account
    /// and storage proofs (`IntakeState::submit_rollup_state_proof`).
    /// APPENDED LAST (tag `15`).
    SubmitRollupStateProof(
        Box<crate::cross_domain::external::rollup_l1::RollupStateProofSubmission>,
    ),
    /// Remove a rollup domain; its poster gets the deposit back.
    /// APPENDED LAST (tag `16`).
    RetireRollup { domain: DomainKey },
}

/// Cryptographic proof authorizing a permissionless committee or validator-set
/// rotation on a serving external domain without a governance vote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommitteeRotationProof {
    /// Ethereum Altair/Deneb/Electra sequential sync-committee rotation proved
    /// via an SSZ Merkle branch (`EthereumSyncAdapter::rotate_committee_with_ssz_branch`).
    EthereumSyncSsz(Box<crate::cross_domain::external::ethereum::EthereumSyncRotationPayload>),
    /// Single-hop ICS-07 Tendermint skipping commit rotation
    /// (`IntakeState::rotate_tendermint_anchor`).
    TendermintSkip {
        anchor_commit: Box<crate::cross_domain::external::tendermint::TendermintCommitEvidence>,
        update: Box<crate::cross_domain::external::tendermint::TendermintCommitEvidence>,
        next_validators_proof: Option<(
            [u8; 32],
            crate::cross_domain::external::tendermint::Rfc6962Proof,
        )>,
        trusting_period_secs: u64,
    },
    /// Multi-hop ICS-07 Tendermint bisection rotation
    /// (`IntakeState::rotate_tendermint_anchor_bisection`).
    TendermintBisection {
        /// A commit the pinned set signed inside the trusting period: the
        /// one source of the height, the time and the next set the steps
        /// start from.
        anchor_commit: Box<crate::cross_domain::external::tendermint::TendermintCommitEvidence>,
        steps: Vec<crate::cross_domain::external::tendermint::TendermintCommitEvidence>,
        trusting_period_secs: u64,
    },
    /// GRANDPA scheduled authority-set change: a justification by the pinned
    /// set finalizing a header that commits to `next_authorities`, plus a
    /// justification by the new set that becomes each registered domain's
    /// golden sample (`IntakeState::rotate_grandpa_authority_set`).
    /// APPENDED (tag `3`).
    GrandpaScheduledChange {
        handoff: Vec<u8>,
        next_authorities: Vec<crate::cross_domain::external::polkadot_grandpa::GrandpaAuthority>,
        next_golden: Box<RawConsensusEvidence>,
    },
    /// Avalanche P-Chain validator handoff: Warp evidence by the pinned table
    /// whose header commits to `(next_p_chain_height, next_validators)`, plus
    /// Warp evidence by the new table that becomes each registered domain's
    /// golden sample (`IntakeState::rotate_avalanche_subnet`).
    /// APPENDED (tag `4`).
    AvalanchePChainHandoff {
        handoff: Vec<u8>,
        next_p_chain_height: u64,
        next_validators:
            Vec<crate::cross_domain::external::avalanche_warp::AvalancheSubnetValidator>,
        next_golden: Box<RawConsensusEvidence>,
    },
}

/// Objective protocol-level cryptographic equivocation or single-step fraud
/// proof carried by [`ExternalDomainTx::SubmitFaultProof`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ObjectiveFaultProof {
    /// Double-vote equivocation in the same `(epoch, view)` for an
    /// `AdapterSpec::HotStuffQc` domain.
    HotStuffEquivocation(Box<crate::cross_domain::external::hotstuff::HotStuffEquivocationProof>),
    /// Rule-1 (double-vote) or Rule-2 (surround-vote) equivocation for an
    /// `AdapterSpec::CasperFfg` domain.
    CasperFfgEquivocation(Box<crate::cross_domain::external::casper_ffg::FfgEquivocationProof>),
    /// Same-round conflicting vertex equivocation for an
    /// `AdapterSpec::MysticetiDag` domain.
    MysticetiEquivocation(
        Box<crate::cross_domain::external::mysticeti_dag::MysticetiEquivocationProof>,
    ),
    /// Single-step `DisproveScript` execution fraud proof for an
    /// `AdapterSpec::BitVmCovenant` domain.
    BitVmDisprove(Box<crate::cross_domain::external::bitvm_covenant::DisproveScriptProof>),
    /// Objective Bullshark `DAG-BFT` equivocation proof (double availability
    /// certificate or same-round vertex fork) for an
    /// `AdapterSpec::DagCertificate` domain. APPENDED (tag `4`).
    DagEquivocation(Box<crate::cross_domain::external::dag_bft::DagEquivocationProof>),
    /// Objective ICS-07 `Tendermint`/`CometBFT` misbehaviour proof (double-sign,
    /// BFT time violation, or lunatic header) bound to the domain's pinned
    /// validator-set commitment for an `AdapterSpec::TendermintCommit` domain.
    /// APPENDED (tag `5`).
    TendermintMisbehaviour {
        trusted: Box<crate::cross_domain::external::tendermint::TrustedTendermintState>,
        params: crate::cross_domain::external::tendermint::TendermintLightParams,
        evidence: Box<crate::cross_domain::external::tendermint::TendermintMisbehaviour>,
    },
    /// Objective Babylon EOTS equivocation proof (one provider signing two
    /// conflicting epoch votes) bound to the domain's governance-pinned
    /// epoch-key table for an `AdapterSpec::BabylonEots` domain.
    /// APPENDED (tag `6`).
    BabylonEotsEquivocation(
        Box<crate::cross_domain::external::babylon_eots::EotsEquivocationProof>,
    ),
    /// Objective `HoneyBadgerBFT` Bracha RBC double-root equivocation proof
    /// bound to the domain's governance-pinned committee for an
    /// `AdapterSpec::HoneyBadgerBft` domain. APPENDED (tag `7`).
    HoneyBadgerRbcEquivocation(
        Box<crate::cross_domain::external::honeybadger_bft::RbcEquivocationProof>,
    ),
    /// Objective NEAR Doomslug double-vote or surround-vote slashing proof
    /// bound to the domain's pinned epoch for an
    /// `AdapterSpec::NearDoomslugBft` domain. APPENDED (tag `8`).
    NearDoomslugSlash(Box<crate::cross_domain::external::near_doomslug::NearApprovalSlashProof>),
    /// Objective `PoSpace+VDF` double-signage equivocation proof for an
    /// `AdapterSpec::PoSpaceVdf` domain. APPENDED (tag `9`).
    PoSpaceDoubleSignage {
        first: Box<crate::cross_domain::external::pospace_vdf::SignedPoSpaceSignage>,
        second: Box<crate::cross_domain::external::pospace_vdf::SignedPoSpaceSignage>,
    },
    /// Multi-header proof-of-work witness for an `AdapterSpec::BitcoinSpv`
    /// domain: the header chain an accepted attestation committed to and a
    /// competing chain from the same pinned checkpoint that leaves the
    /// attested block out and carries at least the registered confirmation
    /// depth more work. Withdraws the out-worked attestation and freezes the
    /// domain; no bond is charged. APPENDED (tag `10`).
    WorkReorg(Box<crate::cross_domain::external::work_reorg::WorkReorgProof>),
    /// Objective GRANDPA double-precommit equivocation (one authority signing
    /// two different targets in the same `(set_id, round)`) for an
    /// `AdapterSpec::PolkadotGrandpa` domain. APPENDED (tag `11`).
    GrandpaEquivocation(
        Box<crate::cross_domain::external::polkadot_grandpa::GrandpaEquivocationProof>,
    ),
    /// Objective Avalanche Warp contradiction (one P-Chain validator signing
    /// two block hashes at the same height) for an `AdapterSpec::AvalancheWarp`
    /// domain. Freezes the domain; no bond is charged. APPENDED (tag `12`).
    AvalancheWarpContradiction(
        Box<crate::cross_domain::external::avalanche_warp::AvalancheWarpContradictionProof>,
    ),
    /// A data-availability committee that signed two data roots at one height,
    /// or certified a square whose rows and columns disagree, for an
    /// `AdapterSpec::DataAvailability` domain. APPENDED (tag `13`).
    DataAvailabilityFault(Box<crate::cross_domain::external::da_sampling::DaFaultProof>),
    /// One validator that voted for two blocks in one round, for an
    /// `AdapterSpec::AptosJolteonBft` domain. APPENDED (tag `14`).
    JolteonEquivocation(
        Box<crate::cross_domain::external::aptos_jolteon_bft::JolteonEquivocationProof>,
    ),
}

/// What the executor hands the door: the signer, the chain, the fee the
/// sender must still hold after the door has run, and the pairing
/// implementation (the executor passes the production one; tests pass a
/// fixture verifier, because fixture evidence carries no curve points).
pub struct ExternalDomainTxContext {
    pub sender: Address,
    pub chain_id: u64,
    pub fee: u64,
    pub bls: fn() -> Box<dyn BlsVerifier>,
}

/// Why an external-domain transaction was refused. A refused transaction
/// changes nothing; a submission the registry refused but recorded is not an
/// error (see [`execute_external_domain_tx`]).
/// exposed for `execute_external_domain_tx`: reported via `Display` in executor.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExternalDomainTxError {
    #[error("external domains are not enabled on mainnet")]
    MainnetDisabled,
    #[error("ethereum sync committee finality is closed on testnet")]
    TestnetSyncCommitteeDisabled,
    #[error("the registration poster must be the transaction sender")]
    PosterIsNotSender,
    #[error("the evidence submitter must be the transaction sender")]
    SubmitterIsNotSender,
    #[error("only the registrant of this domain may change its rules")]
    NotTheRegistrant,
    #[error("no external domain is registered under this key")]
    UnknownDomain,
    #[error("bond {0} does not fit the balance type")]
    BondTooLarge(u128),
    #[error("the sender holds {balance}, and the bond plus the fee need {needed}")]
    BondUnfunded { needed: u64, balance: u64 },
    #[error("the readmission reason is {len} bytes; the limit is {max}")]
    ReasonTooLong { len: usize, max: usize },
    #[error("refused by the intake: {0}")]
    Intake(String),
    #[error("refused by the version policy: {0}")]
    Fork(String),
    #[error("the registrant's bond leaves only by retiring the domain")]
    RegistrantMustRetire,
    #[error("the domain's freeze has not run its resolution period; readmission opens at block {opens_at}")]
    FreezeUnresolved { opens_at: u64 },
    #[error("the quantum alarm stands at Isolate and the domain has shown no post-quantum scheme")]
    ClassicalUnderQuantumAlarm,
}

impl From<IntakeError> for ExternalDomainTxError {
    fn from(e: IntakeError) -> Self {
        Self::Intake(e.to_string())
    }
}

impl From<crate::cross_domain::external::registry::RegistryError> for ExternalDomainTxError {
    fn from(e: crate::cross_domain::external::registry::RegistryError) -> Self {
        Self::Intake(e.to_string())
    }
}

fn is_mainnet(chain_id: u64) -> bool {
    chain_id
        == crate::core::chain_config::Network::Mainnet
            .chain_id()
            .value()
}

fn is_testnet(chain_id: u64) -> bool {
    chain_id
        == crate::core::chain_config::Network::Testnet
            .chain_id()
            .value()
}

/// Whether this transaction operates on an Ethereum sync-committee adapter.
///
/// The public testnet gate covers the complete lifecycle, not only
/// registration. This keeps restored pre-activation state fail-closed too.
fn uses_ethereum_sync(state: &AccountState, tx: &ExternalDomainTx) -> bool {
    let entry_is_sync = |domain: &DomainKey| {
        state
            .settlement
            .external_intake
            .entries
            .get(domain)
            .is_some_and(|entry| matches!(&entry.spec, AdapterSpec::EthereumSync { .. }))
    };
    match tx {
        ExternalDomainTx::Register(request) => {
            matches!(&request.spec, AdapterSpec::EthereumSync { .. })
        }
        ExternalDomainTx::SubmitEvidence(evidence)
        | ExternalDomainTx::ChallengeContradiction(evidence)
        | ExternalDomainTx::ChallengeAncestry(evidence) => {
            entry_is_sync(&DomainKey::from_parts(&evidence.adapter, &evidence.network))
        }
        ExternalDomainTx::BondProver { domain, .. }
        | ExternalDomainTx::Readmit { domain, .. }
        | ExternalDomainTx::ScheduleFork { domain, .. }
        | ExternalDomainTx::SetQuorumPolicy { domain, .. }
        | ExternalDomainTx::SubmitFaultProof { domain, .. }
        | ExternalDomainTx::RotateCommittee { domain, .. }
        | ExternalDomainTx::Unbond { domain }
        | ExternalDomainTx::Withdraw { domain }
        | ExternalDomainTx::Retire { domain, .. } => entry_is_sync(domain),
        ExternalDomainTx::ChallengeScheduledFork(challenge) => entry_is_sync(&challenge.domain),
        ExternalDomainTx::RegisterRollup(request) => entry_is_sync(&request.spec.parent_domain),
        ExternalDomainTx::SubmitRollupStateProof(proof) => state
            .settlement
            .external_intake
            .rollup_domains
            .get(&proof.rollup_domain)
            .is_some_and(|rollup| entry_is_sync(&rollup.spec.parent_domain)),
        // A deposit can always leave.
        ExternalDomainTx::RetireRollup { .. } => false,
    }
}

/// Apply one external-domain write to `state`.
///
/// Every variant decides its refusals before it writes, and a refusal leaves
/// the state as it was, with one deliberate exception: evidence the registry
/// refuses for a registered domain is an accepted transaction. The registry
/// records the refusal (the domain's and the prover's refusal counters are
/// part of its public profile), the sender pays the fee, and the attestation
/// book does not move. Evidence for an unknown domain, or a submission that
/// left the intake untouched, is refused like any other door.
///
/// # Errors
///
/// The [`ExternalDomainTxError`] that names the failed check.
pub fn execute_external_domain_tx(
    state: &mut AccountState,
    ctx: &ExternalDomainTxContext,
    tx: &ExternalDomainTx,
) -> Result<(), ExternalDomainTxError> {
    if is_mainnet(ctx.chain_id) {
        return Err(ExternalDomainTxError::MainnetDisabled);
    }
    if is_testnet(ctx.chain_id) && uses_ethereum_sync(state, tx) {
        return Err(ExternalDomainTxError::TestnetSyncCommitteeDisabled);
    }
    match tx {
        ExternalDomainTx::Register(request) => register(state, ctx, request),
        ExternalDomainTx::SubmitEvidence(evidence) => submit_evidence(state, ctx, evidence),
        ExternalDomainTx::BondProver { domain, bond_atoms } => {
            bond_prover(state, ctx, domain, *bond_atoms)
        }
        ExternalDomainTx::Readmit { domain, reason } => readmit(state, ctx, domain, reason),
        ExternalDomainTx::ScheduleFork {
            domain,
            old_version,
            new_version,
            fork_height,
            grace_heights,
        } => {
            require_fork_proposer(state, ctx, domain, *new_version, *fork_height)?;
            schedule_fork(
                state,
                ctx,
                domain,
                (*old_version, *new_version),
                *fork_height,
                *grace_heights,
            )
        }
        ExternalDomainTx::SetQuorumPolicy { domain, policy } => {
            require_registrant(state, ctx, domain)?;
            require_domain_mutable(state, domain)?;
            state
                .settlement
                .external_intake
                .set_quorum_policy(domain, *policy)
                .map_err(ExternalDomainTxError::from)
        }
        ExternalDomainTx::ChallengeContradiction(evidence) => {
            challenge_contradiction(state, ctx, evidence)
        }
        ExternalDomainTx::ChallengeAncestry(evidence) => challenge_ancestry(state, ctx, evidence),
        ExternalDomainTx::SubmitFaultProof { domain, proof } => {
            submit_fault_proof(state, domain, proof)
        }
        ExternalDomainTx::RotateCommittee { domain, proof } => {
            rotate_committee(state, domain, proof)
        }
        ExternalDomainTx::Unbond { domain } => unbond(state, ctx, domain),
        ExternalDomainTx::Withdraw { domain } => withdraw(state, ctx, domain),
        ExternalDomainTx::Retire { domain, reason } => {
            if !is_abandoned(state, domain) {
                require_registrant(state, ctx, domain)?;
            }
            let epoch = state.epoch_index;
            let intake = &mut state.settlement.external_intake;
            intake.registry.retire(domain, reason, epoch)?;
            intake.quorum.close_disputes(domain);
            Ok(())
        }
        ExternalDomainTx::ChallengeScheduledFork(challenge) => {
            challenge_scheduled_fork(state, ctx, challenge)
        }
        ExternalDomainTx::RegisterRollup(request) => register_rollup(state, ctx, request),
        ExternalDomainTx::SubmitRollupStateProof(proof) => {
            if proof.submitter != ctx.sender {
                return Err(ExternalDomainTxError::SubmitterIsNotSender);
            }
            state
                .settlement
                .external_intake
                .submit_rollup_state_proof(proof)
                .map(|_| ())
                .map_err(ExternalDomainTxError::from)
        }
        ExternalDomainTx::RetireRollup { domain } => retire_rollup(state, ctx, domain),
    }
}

/// Lock the deposit, then register; a refused registration hands it back.
fn register_rollup(
    state: &mut AccountState,
    ctx: &ExternalDomainTxContext,
    request: &crate::cross_domain::external::rollup_l1::RollupRegistrationRequest,
) -> Result<(), ExternalDomainTxError> {
    if request.poster != ctx.sender {
        return Err(ExternalDomainTxError::PosterIsNotSender);
    }
    let bond = fundable_bond(state, ctx, request.bond_atoms)?;
    state
        .lock_external_bond(&ctx.sender, bond)
        .map_err(ExternalDomainTxError::Intake)?;
    if let Err(err) = state
        .settlement
        .external_intake
        .register_rollup_domain(request.clone())
    {
        state
            .release_external_bond(&ctx.sender, bond)
            .map_err(ExternalDomainTxError::Intake)?;
        return Err(err.into());
    }
    Ok(())
}

/// Remove the rollup and release its deposit; a failed release restores it.
fn retire_rollup(
    state: &mut AccountState,
    ctx: &ExternalDomainTxContext,
    domain: &DomainKey,
) -> Result<(), ExternalDomainTxError> {
    let intake_before = state.settlement.external_intake.clone();
    let freed = state
        .settlement
        .external_intake
        .retire_rollup_domain(domain, &ctx.sender)?;
    let Ok(atoms) = u64::try_from(freed) else {
        state.settlement.external_intake = intake_before;
        return Err(ExternalDomainTxError::BondTooLarge(freed));
    };
    if atoms > 0 {
        if let Err(err) = state.release_external_bond(&ctx.sender, atoms) {
            state.settlement.external_intake = intake_before;
            return Err(ExternalDomainTxError::Intake(err));
        }
    }
    Ok(())
}

/// Begins the sender's exit from `domain`. Moves no atoms: the bond stays
/// escrowed and slashable until [`withdraw`] after the unbonding window. The
/// registrant's bond is what admitted the domain, so it leaves only through
/// retirement.
fn unbond(
    state: &mut AccountState,
    ctx: &ExternalDomainTxContext,
    domain: &DomainKey,
) -> Result<(), ExternalDomainTxError> {
    let registrant = state
        .settlement
        .external_intake
        .entries
        .get(domain)
        .ok_or(ExternalDomainTxError::UnknownDomain)?
        .registrant;
    if registrant == ctx.sender {
        return Err(ExternalDomainTxError::RegistrantMustRetire);
    }
    let epoch = state.epoch_index;
    state
        .settlement
        .external_intake
        .registry
        .request_unbond(domain, ctx.sender, epoch)
        .map(|_| ())
        .map_err(ExternalDomainTxError::from)
}

/// Returns the sender's bond once its exit has served the unbonding window,
/// which is the chain's evidence window (`RegistryParams::unbonding_epochs`),
/// the same one validator stake waits. The registry decides the amount and
/// drops the bond; the escrow release follows, and a failed release restores
/// the registry so a refusal never moves atoms.
fn withdraw(
    state: &mut AccountState,
    ctx: &ExternalDomainTxContext,
    domain: &DomainKey,
) -> Result<(), ExternalDomainTxError> {
    let epoch = state.epoch_index;
    let window = state.registry.params().unbonding_epochs;
    let intake_before = state.settlement.external_intake.clone();
    let intake = &mut state.settlement.external_intake;
    let awaits = intake.awaits_decision(domain, &ctx.sender);
    let freed = intake
        .registry
        .withdraw_bond(domain, ctx.sender, epoch, window, awaits)?;
    let Ok(atoms) = u64::try_from(freed) else {
        state.settlement.external_intake = intake_before;
        return Err(ExternalDomainTxError::BondTooLarge(freed));
    };
    if atoms > 0 {
        if let Err(err) = state.release_external_bond(&ctx.sender, atoms) {
            state.settlement.external_intake = intake_before;
            return Err(ExternalDomainTxError::Intake(err));
        }
    }
    Ok(())
}

/// The pairing implementation a spec needs, or none for a spec that needs
/// no curve arithmetic.
/// How long a faulted domain waits for its registrant alone: as long as an
/// idle settlement domain keeps its place.
const ABANDONED_AFTER_BLOCKS: u64 = crate::domain::registry::DOMAIN_INACTIVITY_RETIREMENT_BLOCKS;

/// Pays the bonds of retired domains out once their window has passed. No
/// transaction is asked for: the name of the chain is free again only when no
/// bond is left on it, and a prover that never came for its bond would hold it.
pub(crate) fn release_retired_bonds(state: &mut AccountState) {
    let window = state.registry.params().unbonding_epochs;
    let intake = &state.settlement.external_intake;
    let due: Vec<(DomainKey, Address, u128)> = intake
        .registry
        .matured_retired_bonds(state.epoch_index, window)
        .into_iter()
        .filter(|(domain, prover, _)| !intake.awaits_decision(domain, prover))
        .collect();
    for (domain, prover, atoms) in due {
        let paid = u64::try_from(atoms)
            .map_err(|_| ExternalDomainTxError::BondTooLarge(atoms).to_string())
            .and_then(|atoms| match atoms {
                0 => Ok(()),
                atoms => state.release_external_bond(&prover, atoms),
            });
        if let Err(reason) = paid {
            tracing::error!(%prover, %reason, "the bond of a retired external domain stays");
            continue;
        }
        let registry = &mut state.settlement.external_intake.registry;
        if let Some(reg) = registry.domain_mut(&domain) {
            reg.provers.remove(&prover);
            reg.sync_record_bond_facts();
        }
    }
}

fn bls_for(spec: &AdapterSpec, ctx: &ExternalDomainTxContext) -> Option<Box<dyn BlsVerifier>> {
    matches!(spec, AdapterSpec::EthereumSync { .. }).then(ctx.bls)
}

/// The bond as a balance amount, and the refusal when the sender cannot pay
/// it and still pay the fee the executor charges afterwards.
fn fundable_bond(
    state: &AccountState,
    ctx: &ExternalDomainTxContext,
    bond_atoms: u128,
) -> Result<u64, ExternalDomainTxError> {
    let bond =
        u64::try_from(bond_atoms).map_err(|_| ExternalDomainTxError::BondTooLarge(bond_atoms))?;
    // The spendable balance, not the raw one: a bond is a spend, and the
    // locked part of a vesting account does not fund collateral.
    let balance = state.spendable_balance(&ctx.sender);
    let needed = bond
        .checked_add(ctx.fee)
        .ok_or(ExternalDomainTxError::BondTooLarge(bond_atoms))?;
    if balance < needed {
        return Err(ExternalDomainTxError::BondUnfunded { needed, balance });
    }
    Ok(bond)
}

fn require_registrant(
    state: &AccountState,
    ctx: &ExternalDomainTxContext,
    domain: &DomainKey,
) -> Result<(), ExternalDomainTxError> {
    let entry = state
        .settlement
        .external_intake
        .entries
        .get(domain)
        .ok_or(ExternalDomainTxError::UnknownDomain)?;
    if entry.registrant != ctx.sender {
        return Err(ExternalDomainTxError::NotTheRegistrant);
    }
    Ok(())
}

/// Who may schedule a fork: the registrant, or, for the exact canonical
/// activation the spec's network pins, any prover with a live bond on the
/// domain, so a public network's hard fork never waits on the registrant.
/// Whether a faulted domain waited [`ABANDONED_AFTER_BLOCKS`] for the
/// readmission that is its registrant's alone to ask for. Anybody may retire
/// it then, or a registrant that is gone would hold the chain for ever.
fn is_abandoned(state: &AccountState, domain: &DomainKey) -> bool {
    use crate::cross_domain::external::profile::DomainState;
    let registry = &state.settlement.external_intake.registry;
    registry.domain(domain).is_some_and(|reg| {
        let last = reg.record.history.last();
        reg.record.state == DomainState::Faulted
            && last.is_some_and(|event| {
                registry.height().saturating_sub(event.at_height) >= ABANDONED_AFTER_BLOCKS
            })
    })
}

fn require_fork_proposer(
    state: &AccountState,
    ctx: &ExternalDomainTxContext,
    domain: &DomainKey,
    new_version: u32,
    fork_height: u64,
) -> Result<(), ExternalDomainTxError> {
    let intake = &state.settlement.external_intake;
    let entry = intake
        .entries
        .get(domain)
        .ok_or(ExternalDomainTxError::UnknownDomain)?;
    if entry.registrant == ctx.sender {
        return Ok(());
    }
    let canonical = entry.spec.pinned_fork_height(new_version) == Some(fork_height);
    let bonded = intake
        .registry
        .domain(domain)
        .and_then(|reg| reg.provers.get(&ctx.sender))
        .is_some_and(crate::cross_domain::external::prover::ProverBond::stands);
    if canonical && bonded {
        return Ok(());
    }
    Err(ExternalDomainTxError::NotTheRegistrant)
}

fn require_domain_mutable(
    state: &AccountState,
    domain: &DomainKey,
) -> Result<(), ExternalDomainTxError> {
    use crate::cross_domain::external::profile::DomainState;
    let reg = state
        .settlement
        .external_intake
        .registry
        .domain(domain)
        .ok_or(ExternalDomainTxError::UnknownDomain)?;
    if matches!(
        reg.record.state,
        DomainState::QuantumIsolated | DomainState::Retired
    ) {
        return Err(ExternalDomainTxError::Intake(
            "domain is quantum-isolated or retired and cannot mutate rules or readmit".into(),
        ));
    }
    Ok(())
}

/// Whether the quantum alarm stands at Isolate.
fn quantum_alarm_isolates(state: &AccountState) -> bool {
    state.settlement.quantum.alarm().level() >= crate::security::quantum_canary::AlarmLevel::Isolate
}

/// Whether the schemes a domain has shown are all hash based: the one kind
/// of record the isolation sweep leaves serving.
fn shows_post_quantum(facts: &crate::crypto::facts::CryptoFacts) -> bool {
    facts.quantum_class() == Some(crate::crypto::facts::QuantumClass::Hash)
}

fn register(
    state: &mut AccountState,
    ctx: &ExternalDomainTxContext,
    request: &RegistrationRequest,
) -> Result<(), ExternalDomainTxError> {
    if is_testnet(ctx.chain_id) && matches!(request.spec, AdapterSpec::EthereumSync { .. }) {
        return Err(ExternalDomainTxError::TestnetSyncCommitteeDisabled);
    }
    if request.poster != ctx.sender {
        return Err(ExternalDomainTxError::PosterIsNotSender);
    }
    let bond = fundable_bond(state, ctx, request.bond_atoms)?;
    let bls = bls_for(&request.spec, ctx);
    let intake = &state.settlement.external_intake;
    intake.check_registration(request, bls.as_deref())?;
    let (admission, observed_crypto) = IntakeState::examine(request, bls)?;
    // Under the alarm at Isolate only a domain that has shown a hash-based
    // scheme may enter service: the question the isolation sweep asks.
    // Refused before the bond moves, so the refusal writes nothing.
    if quantum_alarm_isolates(state) && !shows_post_quantum(&observed_crypto) {
        return Err(ExternalDomainTxError::ClassicalUnderQuantumAlarm);
    }
    // The bond is locked first, from a balance already checked to hold it
    // and the fee, and handed back if the intake refuses: a registration
    // never stands without the bond behind it.
    state
        .lock_external_bond(&ctx.sender, bond)
        .map_err(ExternalDomainTxError::Intake)?;
    let key = match state
        .settlement
        .external_intake
        .seat_examined(request.clone(), admission)
    {
        Ok(k) => k,
        Err(e) => {
            state
                .release_external_bond(&ctx.sender, bond)
                .map_err(ExternalDomainTxError::Intake)?;
            return Err(e.into());
        }
    };
    if !observed_crypto.is_empty() {
        if let Some(reg) = state.settlement.external_intake.registry.domain_mut(&key) {
            reg.record.crypto_facts.merge(&observed_crypto);
        }
    }
    Ok(())
}

fn submit_evidence(
    state: &mut AccountState,
    ctx: &ExternalDomainTxContext,
    evidence: &RawConsensusEvidence,
) -> Result<(), ExternalDomainTxError> {
    if evidence.submitter != ctx.sender {
        return Err(ExternalDomainTxError::SubmitterIsNotSender);
    }
    let key = DomainKey::from_parts(&evidence.adapter, &evidence.network);
    let block_unix_secs = state.current_block_unix_secs;
    let intake = &mut state.settlement.external_intake;
    let Some(entry) = intake.entries.get(&key) else {
        return Err(ExternalDomainTxError::UnknownDomain);
    };
    if is_testnet(ctx.chain_id) && matches!(entry.spec, AdapterSpec::EthereumSync { .. }) {
        return Err(ExternalDomainTxError::TestnetSyncCommitteeDisabled);
    }
    let bls = bls_for(&entry.spec, ctx);
    let before = intake.clone();
    let verdict = intake.submit_evidence_at(evidence, bls, block_unix_secs);
    let recorded_refusal = verdict.is_err() && *intake != before;
    match verdict {
        Ok(attestation) => {
            // The intake accepted; the bridge guard reads the backing it
            // verified for every settlement domain bound to this key. A
            // domain the guard does not price is left alone, and a frozen
            // one keeps its freeze.
            for domain_id in settlement_domains_bound_to(state, &key) {
                let _ = state
                    .bridge_state
                    .economic_guard
                    .adopt_intake_backing(domain_id, attestation.security);
            }
            Ok(())
        }
        // Entered a quorum round that has not decided yet: a recorded state.
        Err(IntakeError::RoundPending) => Ok(()),
        // The registry recorded the refusal: an accepted transaction.
        Err(_) if recorded_refusal => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// The settlement domains whose finality the external framework under
/// `key` supplies: a domain bound to the external adapter carries the key as
/// its `config_hash`, the binding the in-block verifier checks.
fn settlement_domains_bound_to(state: &AccountState, key: &DomainKey) -> Vec<u32> {
    state
        .settlement
        .domains
        .active_domains()
        .filter(|domain| {
            domain.finality_adapter
                == crate::cross_domain::external::EXTERNAL_DOMAIN_FINALITY_ADAPTER
                && domain.config_hash == *key.as_bytes()
        })
        .map(|domain| domain.id)
        .collect()
}

/// The finality `key` stands for was shown false: a carried claim was
/// contradicted, or the chain's own signers were caught at an offence. Every
/// settlement domain bound to the key freezes in this transaction, as a
/// native domain does that contradicts itself: no value routes on it, and the
/// facts it vouched for close no swap and prepare no bundle. Governance opens
/// it again.
fn freeze_bound_domains(state: &mut AccountState, key: &DomainKey, digest: [u8; 32]) {
    let height = state.current_block_height;
    for domain_id in settlement_domains_bound_to(state, key) {
        state
            .bridge_state
            .economic_guard
            .freeze_from_intake_contradiction(domain_id, digest, height);
        let _ = crate::settlement::domains::freeze_domain(
            state,
            domain_id,
            format!(
                "the finality of its external chain was refuted: {}",
                hex::encode(digest)
            ),
        );
    }
}

/// The digest of the offence the registry recorded last under `key`.
fn last_fault_digest(state: &AccountState, key: &DomainKey) -> [u8; 32] {
    let registry = &state.settlement.external_intake.registry;
    let offence = registry
        .domain(key)
        .and_then(|reg| reg.record.history.last())
        .map_or("", |event| event.reason.as_str());
    crate::core::hash::hash_fields_bytes(&[
        b"BDLM_EXTERNAL_FAULT_V1",
        key.as_bytes(),
        offence.as_bytes(),
    ])
}

fn challenge_contradiction(
    state: &mut AccountState,
    ctx: &ExternalDomainTxContext,
    evidence: &RawConsensusEvidence,
) -> Result<(), ExternalDomainTxError> {
    if evidence.submitter != ctx.sender {
        return Err(ExternalDomainTxError::SubmitterIsNotSender);
    }
    let key = DomainKey::from_parts(&evidence.adapter, &evidence.network);
    let Some(spec) = state
        .settlement
        .external_intake
        .entries
        .get(&key)
        .map(|entry| entry.spec.clone())
    else {
        return Err(ExternalDomainTxError::UnknownDomain);
    };
    if is_testnet(ctx.chain_id) && matches!(spec, AdapterSpec::EthereumSync { .. }) {
        return Err(ExternalDomainTxError::TestnetSyncCommitteeDisabled);
    }
    let bls = bls_for(&spec, ctx);
    let intake_before = state.settlement.external_intake.clone();
    let outcome: crate::cross_domain::external::intake::ContradictionSlashOutcome = state
        .settlement
        .external_intake
        .slash_on_contradiction_at(evidence, ctx.sender, bls, state.current_block_unix_secs)?;
    let slashed = match u64::try_from(outcome.slashed_atoms) {
        Ok(v) => v,
        Err(_) => {
            state.settlement.external_intake = intake_before;
            return Err(ExternalDomainTxError::BondTooLarge(outcome.slashed_atoms));
        }
    };
    let reward = match u64::try_from(outcome.challenger_reward_atoms) {
        Ok(v) => v,
        Err(_) => {
            state.settlement.external_intake = intake_before;
            return Err(ExternalDomainTxError::BondTooLarge(
                outcome.challenger_reward_atoms,
            ));
        }
    };
    if slashed > 0 {
        if let Err(err) =
            state.slash_external_bond(&outcome.slashed_prover, slashed, reward, &ctx.sender)
        {
            state.settlement.external_intake = intake_before;
            return Err(ExternalDomainTxError::Intake(err));
        }
    }
    freeze_bound_domains(state, &key, outcome.contradicted_digest);
    Ok(())
}

/// The cross-slot door: a successor proof refutes the slot it descends past.
///
/// The money half is identical to [`challenge_contradiction`]: the intake
/// decides, then `slash_external_bond` moves the atoms, and any refusal on the
/// way restores the intake snapshot so a failed challenge changes nothing.
fn challenge_ancestry(
    state: &mut AccountState,
    ctx: &ExternalDomainTxContext,
    evidence: &RawConsensusEvidence,
) -> Result<(), ExternalDomainTxError> {
    if evidence.submitter != ctx.sender {
        return Err(ExternalDomainTxError::SubmitterIsNotSender);
    }
    let key = DomainKey::from_parts(&evidence.adapter, &evidence.network);
    let Some(spec) = state
        .settlement
        .external_intake
        .entries
        .get(&key)
        .map(|entry| entry.spec.clone())
    else {
        return Err(ExternalDomainTxError::UnknownDomain);
    };
    if is_testnet(ctx.chain_id) && matches!(spec, AdapterSpec::EthereumSync { .. }) {
        return Err(ExternalDomainTxError::TestnetSyncCommitteeDisabled);
    }
    let bls = bls_for(&spec, ctx);
    let intake_before = state.settlement.external_intake.clone();
    let outcome = state.settlement.external_intake.adjudicate_ancestry_at(
        evidence,
        ctx.sender,
        bls,
        state.current_block_unix_secs,
    )?;
    let refuted = outcome;
    let slashed = match u64::try_from(refuted.slashed_atoms) {
        Ok(v) => v,
        Err(_) => {
            state.settlement.external_intake = intake_before;
            return Err(ExternalDomainTxError::BondTooLarge(refuted.slashed_atoms));
        }
    };
    let reward = match u64::try_from(refuted.challenger_reward_atoms) {
        Ok(v) => v,
        Err(_) => {
            state.settlement.external_intake = intake_before;
            return Err(ExternalDomainTxError::BondTooLarge(
                refuted.challenger_reward_atoms,
            ));
        }
    };
    if slashed > 0 {
        if let Err(err) =
            state.slash_external_bond(&refuted.slashed_prover, slashed, reward, &ctx.sender)
        {
            state.settlement.external_intake = intake_before;
            return Err(ExternalDomainTxError::Intake(err));
        }
    }
    freeze_bound_domains(state, &key, refuted.contradicted_digest);
    Ok(())
}

fn bond_prover(
    state: &mut AccountState,
    ctx: &ExternalDomainTxContext,
    domain: &DomainKey,
    bond_atoms: u128,
) -> Result<(), ExternalDomainTxError> {
    let bond = fundable_bond(state, ctx, bond_atoms)?;
    state
        .lock_external_bond(&ctx.sender, bond)
        .map_err(ExternalDomainTxError::Intake)?;
    if let Err(e) = state
        .settlement
        .external_intake
        .bond_prover(domain, ctx.sender, bond_atoms)
    {
        state
            .release_external_bond(&ctx.sender, bond)
            .map_err(ExternalDomainTxError::Intake)?;
        return Err(e.into());
    }
    Ok(())
}

/// The block at which a readmission may run, read from two clocks: the
/// intake guard's cooldown (armed by a proven contradiction or a burst of
/// adverse rounds, doubled by every strike) and, for a faulted domain, a
/// floor of one first-strike cooldown counted from the block it last became
/// faulted. The floor covers the freezes that arm no cooldown: a fault that
/// slashes nobody leaves the collateral whole, and the self-test the door
/// re-runs says nothing about why the domain froze. A faulted domain whose
/// history names no freeze never opens: the door does not guess a start.
fn readmission_opens_at(
    intake: &crate::cross_domain::external::intake::IntakeState,
    domain: &DomainKey,
) -> Option<u64> {
    use crate::cross_domain::external::intake_guard::BASE_COOLDOWN_BLOCKS;
    let cooldown = intake
        .guard
        .domains
        .get(domain)
        .map_or(0, |record| record.cooldown_until_block);
    let reg = intake.registry.domain(domain)?;
    let floor = if reg.record.state == crate::cross_domain::external::DomainState::Faulted {
        match reg
            .record
            .history
            .iter()
            .rev()
            .find(|event| event.to == crate::cross_domain::external::DomainState::Faulted)
        {
            Some(event) => event.at_height.saturating_add(BASE_COOLDOWN_BLOCKS),
            None => u64::MAX,
        }
    } else {
        0
    };
    let opens_at = cooldown.max(floor);
    (opens_at > 0).then_some(opens_at)
}

fn readmit(
    state: &mut AccountState,
    ctx: &ExternalDomainTxContext,
    domain: &DomainKey,
    reason: &str,
) -> Result<(), ExternalDomainTxError> {
    if reason.trim().is_empty() {
        return Err(ExternalDomainTxError::Intake(
            "readmission reason cannot be empty or whitespace".into(),
        ));
    }
    if reason.len() > MAX_READMIT_REASON_BYTES {
        return Err(ExternalDomainTxError::ReasonTooLong {
            len: reason.len(),
            max: MAX_READMIT_REASON_BYTES,
        });
    }
    require_registrant(state, ctx, domain)?;
    require_domain_mutable(state, domain)?;
    // No wait ends this refusal, so it comes ahead of the resolution period.
    if quantum_alarm_isolates(state) {
        let shown = state
            .settlement
            .external_intake
            .registry
            .domain(domain)
            .is_some_and(|reg| shows_post_quantum(&reg.record.crypto_facts));
        if !shown {
            return Err(ExternalDomainTxError::ClassicalUnderQuantumAlarm);
        }
    }
    if let Some(opens_at) = readmission_opens_at(&state.settlement.external_intake, domain) {
        if state.settlement.external_intake.registry.height() < opens_at {
            return Err(ExternalDomainTxError::FreezeUnresolved { opens_at });
        }
    }
    {
        let reg = state
            .settlement
            .external_intake
            .registry
            .domain(domain)
            .ok_or(ExternalDomainTxError::UnknownDomain)?;
        let required = reg.economics.required_bond_atoms();
        let live_total = reg
            .provers
            .values()
            .filter(|bond| bond.stands())
            .fold(0u128, |acc, bond| acc.saturating_add(bond.live_atoms()));
        if live_total < required {
            return Err(ExternalDomainTxError::Intake(format!(
                "cannot readmit with live prover collateral {live_total} below required floor {required}"
            )));
        }
    }
    let intake = &mut state.settlement.external_intake;
    let Some(entry) = intake.entries.get(domain) else {
        return Err(ExternalDomainTxError::UnknownDomain);
    };
    // The golden sample and the spec come from the stored entry: readmission
    // proves the adapter still refuses what it must, not that somebody
    // re-uploaded new rules.
    let adapter = entry
        .spec
        .build(bls_for(&entry.spec, ctx), Some(entry.golden.clone()));
    let (admission, observed_crypto) =
        crate::cross_domain::external::admit_observed(adapter.as_ref(), &entry.policy);
    intake
        .registry
        .readmit(domain, &admission, reason)
        .map_err(|e| ExternalDomainTxError::Intake(e.to_string()))?;
    intake.quorum.close_disputes(domain);
    if !observed_crypto.is_empty() {
        if let Some(reg) = intake.registry.domain_mut(domain) {
            reg.record.crypto_facts.merge(&observed_crypto);
        }
    }
    if let Some(entry) = intake.entries.get_mut(domain) {
        entry.admission = admission;
    }
    Ok(())
}

/// Queues the fork into its challenge window; the version policy changes
/// only when the window passes unrefuted (`IntakeState::on_block_committed`).
fn schedule_fork(
    state: &mut AccountState,
    ctx: &ExternalDomainTxContext,
    domain: &DomainKey,
    versions: (u32, u32),
    fork_height: u64,
    grace_heights: u64,
) -> Result<(), ExternalDomainTxError> {
    require_domain_mutable(state, domain)?;
    state
        .settlement
        .external_intake
        .propose_fork_schedule(domain, ctx.sender, versions, fork_height, grace_heights)
        .map(|_| ())
        .map_err(|err| match err {
            IntakeError::UnknownDomain => ExternalDomainTxError::UnknownDomain,
            IntakeError::Fork(fork) => ExternalDomainTxError::Fork(fork.to_string()),
            IntakeError::ForkViolatesPinnedSchedule { .. }
            | IntakeError::PendingForkAlreadyScheduled => {
                ExternalDomainTxError::Fork(err.to_string())
            }
            other => ExternalDomainTxError::from(other),
        })
}

/// The refutation door of a pending fork. The money half is the one of
/// [`challenge_contradiction`]: the intake decides, `slash_external_bond`
/// moves the atoms, and any refusal restores the intake snapshot.
fn challenge_scheduled_fork(
    state: &mut AccountState,
    ctx: &ExternalDomainTxContext,
    challenge: &ScheduledForkChallenge,
) -> Result<(), ExternalDomainTxError> {
    if challenge.challenger != ctx.sender || challenge.refuting_evidence.submitter != ctx.sender {
        return Err(ExternalDomainTxError::SubmitterIsNotSender);
    }
    let Some(spec) = state
        .settlement
        .external_intake
        .entries
        .get(&challenge.domain)
        .map(|entry| entry.spec.clone())
    else {
        return Err(ExternalDomainTxError::UnknownDomain);
    };
    let bls = bls_for(&spec, ctx);
    let intake_before = state.settlement.external_intake.clone();
    let outcome = state
        .settlement
        .external_intake
        .challenge_scheduled_fork_at(challenge, bls, state.current_block_unix_secs)?;
    let (Ok(slashed), Ok(reward)) = (
        u64::try_from(outcome.slashed_atoms),
        u64::try_from(outcome.challenger_reward_atoms),
    ) else {
        state.settlement.external_intake = intake_before;
        return Err(ExternalDomainTxError::BondTooLarge(outcome.slashed_atoms));
    };
    if slashed > 0 {
        if let Err(err) =
            state.slash_external_bond(&outcome.slashed_prover, slashed, reward, &ctx.sender)
        {
            state.settlement.external_intake = intake_before;
            return Err(ExternalDomainTxError::Intake(err));
        }
    }
    Ok(())
}

fn rotate_committee(
    state: &mut AccountState,
    domain: &DomainKey,
    proof: &CommitteeRotationProof,
) -> Result<(), ExternalDomainTxError> {
    let spec = state
        .settlement
        .external_intake
        .entries
        .get(domain)
        .ok_or(ExternalDomainTxError::UnknownDomain)?
        .spec
        .clone();
    let now_unix_secs = state.current_block_unix_secs;
    let intake = &mut state.settlement.external_intake;
    match (&spec, proof) {
        (
            AdapterSpec::EthereumSync { network, .. },
            CommitteeRotationProof::EthereumSyncSsz(payload),
        ) => {
            intake.rotate_ethereum_committee(network, payload)?;
            Ok(())
        }
        (
            AdapterSpec::TendermintCommit { network, .. },
            CommitteeRotationProof::TendermintSkip {
                anchor_commit,
                update,
                next_validators_proof,
                trusting_period_secs,
            },
        ) => {
            intake.rotate_tendermint_anchor(
                network,
                anchor_commit,
                update,
                next_validators_proof
                    .as_ref()
                    .map(|(root, merkle)| (*root, merkle)),
                *trusting_period_secs,
                now_unix_secs,
            )?;
            Ok(())
        }
        (
            AdapterSpec::TendermintCommit { network, .. },
            CommitteeRotationProof::TendermintBisection {
                anchor_commit,
                steps,
                trusting_period_secs,
            },
        ) => {
            intake.rotate_tendermint_anchor_bisection(
                network,
                anchor_commit,
                steps,
                *trusting_period_secs,
                now_unix_secs,
            )?;
            Ok(())
        }
        (
            AdapterSpec::PolkadotGrandpa { network, .. },
            CommitteeRotationProof::GrandpaScheduledChange {
                handoff,
                next_authorities,
                next_golden,
            },
        ) => {
            intake.rotate_grandpa_authority_set(
                network,
                handoff,
                next_authorities.clone(),
                next_golden,
            )?;
            Ok(())
        }
        (
            AdapterSpec::AvalancheWarp { network, .. },
            CommitteeRotationProof::AvalanchePChainHandoff {
                handoff,
                next_p_chain_height,
                next_validators,
                next_golden,
            },
        ) => {
            intake.rotate_avalanche_subnet(
                network,
                handoff,
                *next_p_chain_height,
                next_validators.clone(),
                next_golden,
            )?;
            Ok(())
        }
        _ => Err(ExternalDomainTxError::Intake(
            IntakeError::CommitteeNotPinned.to_string(),
        )),
    }
}

fn submit_fault_proof(
    state: &mut AccountState,
    domain: &DomainKey,
    proof: &ObjectiveFaultProof,
) -> Result<(), ExternalDomainTxError> {
    let now_secs = state.current_block_unix_secs;
    let intake = &mut state.settlement.external_intake;
    match proof {
        ObjectiveFaultProof::HotStuffEquivocation(hs) => intake
            .adjudicate_hotstuff_equivocation(domain, hs)
            .map(|_| ()),
        ObjectiveFaultProof::CasperFfgEquivocation(ffg) => intake
            .adjudicate_casper_ffg_equivocation(domain, ffg)
            .map(|_| ()),
        ObjectiveFaultProof::MysticetiEquivocation(my) => intake
            .adjudicate_mysticeti_equivocation(domain, my)
            .map(|_| ()),
        ObjectiveFaultProof::BitVmDisprove(bv) => {
            intake.adjudicate_bitvm_disprove(domain, bv).map(|_| ())
        }
        ObjectiveFaultProof::DagEquivocation(dag) => {
            intake.adjudicate_dag_equivocation(domain, dag).map(|_| ())
        }
        ObjectiveFaultProof::TendermintMisbehaviour {
            trusted,
            params,
            evidence,
        } => intake
            .adjudicate_tendermint_misbehaviour(domain, trusted, params, evidence, now_secs)
            .map(|_| ()),
        ObjectiveFaultProof::BabylonEotsEquivocation(proof) => intake
            .adjudicate_babylon_eots_equivocation(domain, proof)
            .map(|_| ()),
        ObjectiveFaultProof::HoneyBadgerRbcEquivocation(proof) => intake
            .adjudicate_honeybadger_rbc_equivocation(domain, proof)
            .map(|_| ()),
        ObjectiveFaultProof::NearDoomslugSlash(proof) => intake
            .adjudicate_near_doomslug_slash(domain, proof)
            .map(|_| ()),
        ObjectiveFaultProof::PoSpaceDoubleSignage { first, second } => intake
            .adjudicate_pospace_double_signage(domain, first, second)
            .map(|_| ()),
        ObjectiveFaultProof::WorkReorg(reorg) => intake
            .adjudicate_work_reorg(domain, reorg, now_secs)
            .map(|_| ()),
        ObjectiveFaultProof::GrandpaEquivocation(proof) => intake
            .adjudicate_grandpa_equivocation(domain, proof)
            .map(|_| ()),
        ObjectiveFaultProof::AvalancheWarpContradiction(proof) => intake
            .adjudicate_avalanche_warp_contradiction(domain, proof)
            .map(|_| ()),
        ObjectiveFaultProof::DataAvailabilityFault(proof) => {
            intake.adjudicate_da_fault(domain, proof).map(|_| ())
        }
        ObjectiveFaultProof::JolteonEquivocation(proof) => intake
            .adjudicate_jolteon_equivocation(domain, proof)
            .map(|_| ()),
    }
    .map_err(ExternalDomainTxError::from)?;
    let digest = last_fault_digest(state, domain);
    freeze_bound_domains(state, domain, digest);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cross_domain::external::ethereum::{layout, PinnedCommittee};
    use crate::cross_domain::external::spec::VerificationPolicy;
    use crate::cross_domain::external::versioning::VersionPolicy;
    use crate::cross_domain::external::DomainState;

    const DEVNET: u64 = 45262;

    /// The intake tests' strict fixture verifier: it refuses the corruptions
    /// the admission probes inject, without pairing arithmetic.
    struct StrictTestBls;

    impl BlsVerifier for StrictTestBls {
        fn verify_aggregate(
            &self,
            _signing_root: &[u8; 32],
            aggregate_pubkey: &[u8],
            signature: &[u8],
            participants: u64,
        ) -> Result<(), String> {
            if participants == 0 {
                return Err("nobody signed".to_string());
            }
            if signature.iter().all(|b| *b == 0) {
                return Err("signature is not a valid curve point".to_string());
            }
            if aggregate_pubkey.iter().all(|b| *b == 0) {
                return Err("public key is not a valid curve point".to_string());
            }
            Ok(())
        }

        fn sync_committee_closed(&self) -> bool {
            false
        }
    }

    fn test_bls() -> Box<dyn BlsVerifier> {
        Box::new(StrictTestBls)
    }

    fn addr(b: u8) -> Address {
        Address::from([b; 32])
    }

    fn ctx(sender: Address) -> ExternalDomainTxContext {
        ExternalDomainTxContext {
            sender,
            chain_id: DEVNET,
            fee: 10,
            bls: test_bls,
        }
    }

    fn spec() -> AdapterSpec {
        AdapterSpec::EthereumSync {
            network: "testnet".to_string(),
            committee: Some(PinnedCommittee {
                period: 0,
                aggregate_pubkey: vec![0x11; 96],
                next_committee_root: [0xbb; 32],
            }),
        }
    }

    fn evidence(submitter: Address, height: u64, root: [u8; 32]) -> RawConsensusEvidence {
        let committee = PinnedCommittee {
            period: 0,
            aggregate_pubkey: vec![0x11; 96],
            next_committee_root: [0xbb; 32],
        };
        let payload = crate::cross_domain::external::ethereum::build_deneb_update_payload(
            height,
            height * 2,
            0,
            &committee,
            &[0x22; 96],
            &[0xff; 64],
            root,
        );
        let adapter = spec().build(Some(test_bls()), None);
        RawConsensusEvidence {
            adapter: adapter.descriptor().id,
            evidence_version: 2,
            network: "testnet".to_string(),
            payload,
            declared_height: height,
            declared_root: root,
            submitter,
        }
    }

    fn request(poster: Address) -> RegistrationRequest {
        let adapter = spec().build(Some(test_bls()), None);
        let economics = IntakeState::conservative_economics(1_000_000);
        RegistrationRequest {
            spec: spec(),
            policy: VerificationPolicy::strict(1_000),
            bond_atoms: economics.required_bond_atoms(),
            economics,
            versions: VersionPolicy::single(adapter.descriptor().id, 2, 0),
            poster,
            golden: evidence(poster, 64, [0xcc; 32]),
        }
    }

    fn bond() -> u64 {
        u64::try_from(IntakeState::conservative_economics(1_000_000).required_bond_atoms())
            .expect("the fixture bond fits")
    }

    /// A state with one registered domain and its funded registrant.
    fn registered() -> (AccountState, DomainKey, Address) {
        let mut state = AccountState::new();
        let poster = addr(9);
        state.add_balance(&poster, bond() * 4);
        if let AdapterSpec::EthereumSync {
            network,
            committee: Some(committee),
        } = spec()
        {
            state
                .settlement
                .external_intake
                .pin_ethereum_committee(network, committee);
        }
        let tx = ExternalDomainTx::Register(Box::new(request(poster)));
        execute_external_domain_tx(&mut state, &ctx(poster), &tx).expect("registers");
        let key = *state
            .settlement
            .external_intake
            .entries
            .keys()
            .next()
            .expect("one entry");
        (state, key, poster)
    }

    #[test]
    fn the_poster_registers_in_block_and_the_bond_leaves_its_balance() {
        let (state, key, poster) = registered();
        assert_eq!(state.get_balance(&poster), bond() * 3);
        assert_eq!(
            state.external_bond_escrow.get(&poster).copied(),
            Some(bond())
        );
        let entry = state
            .settlement
            .external_intake
            .entries
            .get(&key)
            .expect("entry");
        assert_eq!(entry.registrant, poster);
        assert_ne!(
            state.settlement.root(),
            AccountState::new().settlement.root()
        );
    }

    /// The bond is collateral moved out of the
    /// sender's balance, so it is a spend. The vesting lock of the team
    /// account holds against it: locked funds cannot be escrowed as a bond.
    #[test]
    fn vesting_gate_covers_external_collateral() {
        let mut state = AccountState::new();
        let poster = addr(9);
        state.add_balance(&poster, bond() * 4);
        state.team_vesting = Some((
            poster,
            crate::tokenomics::VestingSchedule {
                total: bond() * 4,
                start_epoch: 0,
                cliff_epochs: 10,
                duration_epochs: 100,
            },
        ));
        assert_eq!(
            state.spendable_balance(&poster),
            0,
            "pre-cliff: nothing is spendable"
        );
        let tx = ExternalDomainTx::Register(Box::new(request(poster)));
        let err = execute_external_domain_tx(&mut state, &ctx(poster), &tx).unwrap_err();
        assert!(
            matches!(err, ExternalDomainTxError::BondUnfunded { .. }),
            "unexpected refusal: {err:?}"
        );
        assert_eq!(state.get_balance(&poster), bond() * 4);
        assert!(!state.external_bond_escrow.contains_key(&poster));
        assert_eq!(
            state.settlement.root(),
            AccountState::new().settlement.root()
        );
    }

    #[test]
    fn a_registration_in_someone_elses_name_is_refused_and_writes_nothing() {
        let mut state = AccountState::new();
        let poster = addr(9);
        let stranger = addr(10);
        state.add_balance(&stranger, bond() * 4);
        let tx = ExternalDomainTx::Register(Box::new(request(poster)));
        let err = execute_external_domain_tx(&mut state, &ctx(stranger), &tx).unwrap_err();
        assert_eq!(err, ExternalDomainTxError::PosterIsNotSender);
        assert_eq!(
            state.settlement.root(),
            AccountState::new().settlement.root()
        );
        assert_eq!(state.get_balance(&stranger), bond() * 4);
    }

    #[test]
    fn an_unfunded_registration_is_refused_before_admission() {
        let mut state = AccountState::new();
        let poster = addr(9);
        state.add_balance(&poster, bond());
        let tx = ExternalDomainTx::Register(Box::new(request(poster)));
        let err = execute_external_domain_tx(&mut state, &ctx(poster), &tx).unwrap_err();
        assert!(
            matches!(err, ExternalDomainTxError::BondUnfunded { .. }),
            "{err}"
        );
        assert_eq!(
            state.settlement.root(),
            AccountState::new().settlement.root()
        );
        assert!(state.external_bond_escrow.is_empty());
    }

    #[test]
    fn a_registration_that_fails_admission_locks_nothing() {
        let mut state = AccountState::new();
        let poster = addr(9);
        state.add_balance(&poster, bond() * 4);
        if let AdapterSpec::EthereumSync {
            network,
            committee: Some(committee),
        } = spec()
        {
            state
                .settlement
                .external_intake
                .pin_ethereum_committee(network, committee);
        }
        let root_before = state.settlement.root();
        let mut bad = request(poster);
        // A golden sample with no signers cannot verify: admission refuses.
        bad.golden.payload[layout::PARTICIPATION_BITS].copy_from_slice(&[0x00; 64]);
        let tx = ExternalDomainTx::Register(Box::new(bad));
        let err = execute_external_domain_tx(&mut state, &ctx(poster), &tx).unwrap_err();
        assert!(matches!(err, ExternalDomainTxError::Intake(_)), "{err}");
        assert!(state.settlement.external_intake.registry.is_empty());
        assert!(state.external_bond_escrow.is_empty());
        assert_eq!(state.settlement.root(), root_before);
        assert_eq!(state.get_balance(&poster), bond() * 4);
    }

    /// One write of every kind, aimed at `key`, with the kinds counted by a
    /// match that a new kind breaks.
    fn every_write(key: DomainKey, rollup: DomainKey, sender: Address) -> Vec<ExternalDomainTx> {
        use crate::cross_domain::external::rollup_l1::{
            RollupDaBinding, RollupDomainSpec, RollupProofModel, RollupRegistrationRequest,
            RollupStateProofSubmission,
        };
        let shown = || Box::new(evidence(sender, 65, [0xcd; 32]));
        let writes = vec![
            ExternalDomainTx::Register(Box::new(request(sender))),
            ExternalDomainTx::SubmitEvidence(shown()),
            ExternalDomainTx::BondProver {
                domain: key,
                bond_atoms: u128::from(bond()),
            },
            ExternalDomainTx::Readmit {
                domain: key,
                reason: "again".to_string(),
            },
            fork(key, 500, 10),
            ExternalDomainTx::SetQuorumPolicy {
                domain: key,
                policy: QuorumPolicy::strict(1, 1),
            },
            ExternalDomainTx::ChallengeContradiction(shown()),
            ExternalDomainTx::ChallengeAncestry(shown()),
            ExternalDomainTx::SubmitFaultProof {
                domain: key,
                proof: ObjectiveFaultProof::BabylonEotsEquivocation(Box::new(
                    crate::cross_domain::external::babylon_eots::test_support::foreign_equivocation_proof(1),
                )),
            },
            ExternalDomainTx::RotateCommittee {
                domain: key,
                proof: CommitteeRotationProof::GrandpaScheduledChange {
                    handoff: Vec::new(),
                    next_authorities: Vec::new(),
                    next_golden: shown(),
                },
            },
            ExternalDomainTx::Unbond { domain: key },
            ExternalDomainTx::Withdraw { domain: key },
            ExternalDomainTx::Retire {
                domain: key,
                reason: "done".to_string(),
            },
            ExternalDomainTx::ChallengeScheduledFork(Box::new(ScheduledForkChallenge {
                domain: key,
                refuting_evidence: evidence(sender, 65, [0xcd; 32]),
                challenger: sender,
            })),
            ExternalDomainTx::RegisterRollup(Box::new(RollupRegistrationRequest {
                spec: RollupDomainSpec {
                    rollup_network: "zk-rollup".to_string(),
                    parent_domain: key,
                    l1_rollup_contract: [0x31; 20],
                    expected_code_hash: None,
                    state_root_slot: [0x01; 32],
                    batch_height_slot: [0x02; 32],
                    proof_model: RollupProofModel::ValidityProof {
                        verifier_program_commitment: [0x99; 32],
                        program_commitment_slot: None,
                    },
                    da_binding: RollupDaBinding::ParentL1,
                },
                economics: IntakeState::conservative_economics(1_000_000),
                bond_atoms: u128::from(bond()),
                poster: sender,
            })),
            ExternalDomainTx::SubmitRollupStateProof(Box::new(RollupStateProofSubmission {
                rollup_domain: rollup,
                l1_height: 64,
                account_proof: Vec::new(),
                state_root_proof: Vec::new(),
                batch_height_proof: Vec::new(),
                model_slot_proof: Vec::new(),
                data_commitment_proof: Vec::new(),
                da_height: None,
                submitter: sender,
            })),
            ExternalDomainTx::RetireRollup { domain: rollup },
        ];
        let kinds: std::collections::BTreeSet<u8> = writes
            .iter()
            .map(|write| match write {
                ExternalDomainTx::Register(_) => 0,
                ExternalDomainTx::SubmitEvidence(_) => 1,
                ExternalDomainTx::BondProver { .. } => 2,
                ExternalDomainTx::Readmit { .. } => 3,
                ExternalDomainTx::ScheduleFork { .. } => 4,
                ExternalDomainTx::SetQuorumPolicy { .. } => 5,
                ExternalDomainTx::ChallengeContradiction(_) => 6,
                ExternalDomainTx::ChallengeAncestry(_) => 7,
                ExternalDomainTx::SubmitFaultProof { .. } => 8,
                ExternalDomainTx::RotateCommittee { .. } => 9,
                ExternalDomainTx::Unbond { .. } => 10,
                ExternalDomainTx::Withdraw { .. } => 11,
                ExternalDomainTx::Retire { .. } => 12,
                ExternalDomainTx::ChallengeScheduledFork(_) => 13,
                ExternalDomainTx::RegisterRollup(_) => 14,
                ExternalDomainTx::SubmitRollupStateProof(_) => 15,
                ExternalDomainTx::RetireRollup { .. } => 16,
            })
            .collect();
        assert_eq!(kinds.len(), 17, "one write of every kind");
        writes
    }

    /// The state a devnet left behind: a serving sync-committee domain, a
    /// second bonded prover and a rollup under it.
    fn restored_sync_domain() -> (AccountState, DomainKey, DomainKey, Address) {
        let (mut state, key, poster) = registered();
        state.add_balance(&poster, bond() * 4);
        let ExternalDomainTx::RegisterRollup(rollup) =
            every_write(key, key, poster).swap_remove(14)
        else {
            unreachable!("the fifteenth write registers a rollup");
        };
        let rollup_key = rollup.spec.domain_key();
        execute_external_domain_tx(
            &mut state,
            &ctx(poster),
            &ExternalDomainTx::RegisterRollup(rollup),
        )
        .expect("the rollup registers on devnet");
        (state, key, rollup_key, poster)
    }

    #[test]
    fn external_domains_are_refused_on_mainnet() {
        let (mut state, key, rollup, poster) = restored_sync_domain();
        let mainnet = ExternalDomainTxContext {
            chain_id: crate::core::chain_config::Network::Mainnet
                .chain_id()
                .value(),
            ..ctx(poster)
        };
        let before = state.calculate_state_root();
        for write in every_write(key, rollup, poster) {
            let mut state = state.clone();
            let err = execute_external_domain_tx(&mut state, &mainnet, &write)
                .expect_err("no external write runs on mainnet");
            assert_eq!(err, ExternalDomainTxError::MainnetDisabled, "{write:?}");
            assert_eq!(state.calculate_state_root(), before, "{write:?}");
        }
    }

    /// The testnet gate on Ethereum's sync committee covers a domain's whole
    /// life, a restored one's too. The one write that passes is the exit of a
    /// rollup deposit.
    #[test]
    fn a_restored_sync_committee_domain_takes_no_write_on_the_testnet() {
        let (mut state, key, rollup, poster) = restored_sync_domain();
        let testnet = ExternalDomainTxContext {
            chain_id: crate::core::chain_config::Network::Testnet
                .chain_id()
                .value(),
            ..ctx(poster)
        };
        let before = state.calculate_state_root();
        for write in every_write(key, rollup, poster) {
            let mut state = state.clone();
            let outcome = execute_external_domain_tx(&mut state, &testnet, &write);
            if matches!(write, ExternalDomainTx::RetireRollup { .. }) {
                let held = state.get_balance(&poster);
                outcome.expect("a deposit can always leave");
                assert!(state.settlement.external_intake.rollup_domains.is_empty());
                assert_eq!(held, bond() * 7, "the rollup deposit came home");
                continue;
            }
            assert_eq!(
                outcome,
                Err(ExternalDomainTxError::TestnetSyncCommitteeDisabled),
                "{write:?}"
            );
            assert_eq!(state.calculate_state_root(), before, "{write:?}");
        }
    }

    #[test]
    fn the_bonded_registrant_submits_evidence_and_the_attestation_lands() {
        let (mut state, key, poster) = registered();
        let tx = ExternalDomainTx::SubmitEvidence(Box::new(evidence(poster, 64, [0xcc; 32])));
        execute_external_domain_tx(&mut state, &ctx(poster), &tx).expect("accepted");
        let reg = state
            .settlement
            .external_intake
            .registry
            .domain(&key)
            .expect("domain");
        assert_eq!(reg.record.attestations_accepted, 1);
        assert_eq!(reg.record.state, DomainState::Active);
    }

    /// One key names one external chain: the second registration is refused
    /// with its bond unlocked, by the first registrant as by a stranger.
    #[test]
    fn a_domain_key_is_registered_once() {
        let (mut state, _key, poster) = registered();
        let stranger = addr(10);
        state.add_balance(&stranger, bond() * 4);
        let before = state.calculate_state_root();
        for sender in [poster, stranger] {
            let again = ExternalDomainTx::Register(Box::new(request(sender)));
            let err = execute_external_domain_tx(&mut state, &ctx(sender), &again)
                .expect_err("the key is taken");
            assert!(err.to_string().contains("already registered"), "{err}");
            assert_eq!(state.calculate_state_root(), before);
        }
    }

    /// A refusal is recorded in counters, not in rows: the state after the
    /// thousandth refusal is as large as after the first, whoever sends it.
    #[test]
    fn refused_evidence_does_not_grow_the_state() {
        let (mut state, _key, poster) = registered();
        let size = |state: &AccountState| {
            bincode::serialized_size(&state.settlement.external_intake).expect("encodes")
        };
        let refuse = |state: &mut AccountState, n: u64| {
            let outsider = Address::from(crate::core::hash::hash_fields_bytes(&[
                b"outsider",
                &n.to_le_bytes(),
            ]));
            let unbonded = evidence(outsider, 64 + n, [0xcc; 32]);
            let mut malformed = evidence(poster, 64 + n, [0xcc; 32]);
            malformed.payload.truncate(1);
            for (sender, shown) in [(outsider, unbonded), (poster, malformed)] {
                let tx = ExternalDomainTx::SubmitEvidence(Box::new(shown));
                execute_external_domain_tx(state, &ctx(sender), &tx)
                    .expect("a recorded refusal is an accepted transaction");
            }
        };
        refuse(&mut state, 0);
        let after_one = size(&state);
        for n in 1..500 {
            refuse(&mut state, n);
        }
        assert_eq!(size(&state), after_one);
    }

    /// Two nodes that run the same writes, the refused ones too, hold the
    /// same intake and the same state root; one that ran another write does
    /// not.
    #[test]
    fn two_nodes_agree_on_the_intake_after_every_write() {
        let (mut first, key, poster) = registered();
        let (mut second, _, _) = registered();
        let digest = |state: &AccountState| {
            state
                .settlement
                .external_intake
                .state_digest()
                .expect("the intake encodes")
        };
        let mut writes = vec![
            ExternalDomainTx::SubmitEvidence(Box::new(evidence(poster, 64, [0xcc; 32]))),
            ExternalDomainTx::SubmitEvidence(Box::new(evidence(poster, 64, [0xcd; 32]))),
        ];
        writes.extend(every_write(key, key, poster));
        let mut seen = std::collections::BTreeSet::from([digest(&first)]);
        for write in &writes {
            let on_first = execute_external_domain_tx(&mut first, &ctx(poster), write);
            let on_second = execute_external_domain_tx(&mut second, &ctx(poster), write);
            assert_eq!(on_first, on_second, "{write:?}");
            assert_eq!(digest(&first), digest(&second), "{write:?}");
            assert_eq!(
                first.calculate_state_root(),
                second.calculate_state_root(),
                "{write:?}"
            );
            seen.insert(digest(&first));
        }
        assert!(seen.len() > 3, "the writes moved the intake");
    }

    #[test]
    fn evidence_carried_in_someone_elses_name_is_refused() {
        let (mut state, _key, poster) = registered();
        let tx = ExternalDomainTx::SubmitEvidence(Box::new(evidence(poster, 64, [0xcc; 32])));
        let err = execute_external_domain_tx(&mut state, &ctx(addr(10)), &tx).unwrap_err();
        assert_eq!(err, ExternalDomainTxError::SubmitterIsNotSender);
    }

    #[test]
    fn evidence_from_an_unbonded_submitter_is_recorded_as_a_refusal() {
        let (mut state, key, _poster) = registered();
        let outsider = addr(11);
        let tx = ExternalDomainTx::SubmitEvidence(Box::new(evidence(outsider, 64, [0xcc; 32])));
        execute_external_domain_tx(&mut state, &ctx(outsider), &tx)
            .expect("a recorded refusal is an accepted transaction");
        let reg = state
            .settlement
            .external_intake
            .registry
            .domain(&key)
            .expect("domain");
        assert_eq!(reg.record.attestations_refused, 1);
        assert_eq!(reg.record.attestations_accepted, 0);
        assert!(reg.attestations.is_empty(), "nothing enters the book");
    }

    #[test]
    fn evidence_for_an_unknown_domain_is_refused_and_writes_nothing() {
        let mut state = AccountState::new();
        let who = addr(12);
        let tx = ExternalDomainTx::SubmitEvidence(Box::new(evidence(who, 64, [0xcc; 32])));
        let err = execute_external_domain_tx(&mut state, &ctx(who), &tx).unwrap_err();
        assert_eq!(err, ExternalDomainTxError::UnknownDomain);
        assert_eq!(
            state.settlement.root(),
            AccountState::new().settlement.root()
        );
    }

    #[test]
    fn a_second_prover_bonds_itself_and_pays_from_its_own_balance() {
        let (mut state, key, _poster) = registered();
        let prover = addr(13);
        state.add_balance(&prover, bond() * 2);
        let tx = ExternalDomainTx::BondProver {
            domain: key,
            bond_atoms: u128::from(bond()),
        };
        execute_external_domain_tx(&mut state, &ctx(prover), &tx).expect("bonds");
        assert_eq!(state.get_balance(&prover), bond());
        let reg = state
            .settlement
            .external_intake
            .registry
            .domain(&key)
            .expect("domain");
        assert!(reg.provers.contains_key(&prover));
    }

    /// Balance plus escrow of every account the bond exit can touch: the exit
    /// moves atoms between the two and never creates or destroys them.
    fn held(state: &AccountState, who: &[Address]) -> u128 {
        who.iter()
            .map(|a| u128::from(state.get_balance(a)))
            .sum::<u128>()
            .saturating_add(state.total_external_bonded_supply())
    }

    #[test]
    fn a_prover_bond_leaves_escrow_only_after_the_unbonding_window() {
        let (mut state, key, poster) = registered();
        let prover = addr(13);
        state.add_balance(&prover, bond() * 2);
        execute_external_domain_tx(
            &mut state,
            &ctx(prover),
            &ExternalDomainTx::BondProver {
                domain: key,
                bond_atoms: u128::from(bond()),
            },
        )
        .expect("bonds");
        let total = held(&state, &[poster, prover]);
        let escrowed = state.external_bond_escrow[&prover];
        let balance = state.get_balance(&prover);

        let withdraw = ExternalDomainTx::Withdraw { domain: key };
        assert!(execute_external_domain_tx(&mut state, &ctx(prover), &withdraw).is_err());
        state.epoch_index = 3;
        execute_external_domain_tx(
            &mut state,
            &ctx(prover),
            &ExternalDomainTx::Unbond { domain: key },
        )
        .expect("a serving domain accepts the exit");
        assert_eq!(state.get_balance(&prover), balance, "no payout yet");
        let window = state.registry.params().unbonding_epochs;
        state.epoch_index = 3 + window - 1;
        let err = execute_external_domain_tx(&mut state, &ctx(prover), &withdraw).unwrap_err();
        assert!(
            matches!(err, ExternalDomainTxError::Intake(ref m) if m.contains("slashable until")),
            "{err:?}"
        );
        assert_eq!(held(&state, &[poster, prover]), total);

        state.epoch_index = 3 + window;
        execute_external_domain_tx(&mut state, &ctx(prover), &withdraw).expect("matured");
        assert_eq!(state.get_balance(&prover), balance + escrowed);
        assert!(!state.external_bond_escrow.contains_key(&prover));
        assert_eq!(held(&state, &[poster, prover]), total, "supply conserved");
        let reg = state
            .settlement
            .external_intake
            .registry
            .domain(&key)
            .expect("domain");
        assert!(!reg.provers.contains_key(&prover));
        assert!(execute_external_domain_tx(&mut state, &ctx(prover), &withdraw).is_err());
        assert_eq!(state.get_balance(&prover), balance + escrowed);
    }

    /// A registrant that never readmits its faulted domain keeps nobody's
    /// bond: every prover leaves through the window, and so does the
    /// registrant, who retires the domain.
    #[test]
    fn a_faulted_domain_gives_every_bond_back_after_the_window() {
        let (mut state, key, poster) = registered();
        let prover = addr(13);
        state.add_balance(&prover, bond() * 2);
        execute_external_domain_tx(
            &mut state,
            &ctx(prover),
            &ExternalDomainTx::BondProver {
                domain: key,
                bond_atoms: u128::from(bond()),
            },
        )
        .expect("bonds");
        let total = held(&state, &[poster, prover]);
        state
            .settlement
            .external_intake
            .registry
            .mark_faulted(&key, "conflicting finality")
            .expect("fault");
        execute_external_domain_tx(
            &mut state,
            &ctx(prover),
            &ExternalDomainTx::Unbond { domain: key },
        )
        .expect("a prover begins to leave");
        execute_external_domain_tx(
            &mut state,
            &ctx(poster),
            &ExternalDomainTx::Retire {
                domain: key,
                reason: "the dispute has no end".into(),
            },
        )
        .expect("the registrant retires its faulted domain");
        let withdraw = ExternalDomainTx::Withdraw { domain: key };
        state.epoch_index += state.registry.params().unbonding_epochs - 1;
        for who in [prover, poster] {
            assert!(execute_external_domain_tx(&mut state, &ctx(who), &withdraw).is_err());
        }
        state.epoch_index += 1;
        for who in [prover, poster] {
            execute_external_domain_tx(&mut state, &ctx(who), &withdraw).expect("it is due");
        }
        assert!(state.external_bond_escrow.is_empty());
        assert_eq!(held(&state, &[poster, prover]), total, "supply conserved");
    }

    #[test]
    fn only_the_bond_owner_exits_and_the_registrant_exits_by_retiring() {
        let (mut state, key, poster) = registered();
        let stranger = addr(15);
        state.add_balance(&stranger, bond());
        for tx in [
            ExternalDomainTx::Unbond { domain: key },
            ExternalDomainTx::Withdraw { domain: key },
            ExternalDomainTx::Retire {
                domain: key,
                reason: "not mine".into(),
            },
        ] {
            assert!(execute_external_domain_tx(&mut state, &ctx(stranger), &tx).is_err());
        }
        assert_eq!(
            execute_external_domain_tx(
                &mut state,
                &ctx(poster),
                &ExternalDomainTx::Unbond { domain: key }
            ),
            Err(ExternalDomainTxError::RegistrantMustRetire)
        );
        let reg = state
            .settlement
            .external_intake
            .registry
            .domain(&key)
            .expect("domain");
        assert!(reg.record.state.serves());
        assert_eq!(reg.provers[&poster].unbonding_epoch, None);
    }

    #[test]
    fn retirement_returns_the_registrant_bond_after_the_window() {
        let (mut state, key, poster) = registered();
        let total = held(&state, &[poster]);
        let escrowed = state.external_bond_escrow[&poster];
        let balance = state.get_balance(&poster);
        state.epoch_index = 7;
        execute_external_domain_tx(
            &mut state,
            &ctx(poster),
            &ExternalDomainTx::Retire {
                domain: key,
                reason: "adapter retired".into(),
            },
        )
        .expect("the registrant retires its serving domain");
        let reg = state
            .settlement
            .external_intake
            .registry
            .domain(&key)
            .expect("domain");
        assert_eq!(reg.record.state, DomainState::Retired);
        assert_eq!(state.get_balance(&poster), balance, "retiring pays nothing");
        assert!(execute_external_domain_tx(
            &mut state,
            &ctx(poster),
            &ExternalDomainTx::Readmit {
                domain: key,
                reason: "back".into()
            }
        )
        .is_err());

        let withdraw = ExternalDomainTx::Withdraw { domain: key };
        let window = state.registry.params().unbonding_epochs;
        state.epoch_index = 7 + window - 1;
        assert!(execute_external_domain_tx(&mut state, &ctx(poster), &withdraw).is_err());
        assert_eq!(held(&state, &[poster]), total);
        state.epoch_index = 7 + window;
        execute_external_domain_tx(&mut state, &ctx(poster), &withdraw)
            .expect("the window after retirement has passed");
        assert_eq!(state.get_balance(&poster), balance + escrowed);
        assert!(!state.external_bond_escrow.contains_key(&poster));
        assert_eq!(held(&state, &[poster]), total, "supply conserved");
    }

    #[test]
    fn a_prover_bond_on_an_unknown_domain_locks_nothing() {
        let mut state = AccountState::new();
        let prover = addr(13);
        state.add_balance(&prover, bond() * 2);
        let tx = ExternalDomainTx::BondProver {
            domain: DomainKey([0x77; 32]),
            bond_atoms: u128::from(bond()),
        };
        assert!(execute_external_domain_tx(&mut state, &ctx(prover), &tx).is_err());
        assert_eq!(state.get_balance(&prover), bond() * 2);
        assert!(state.external_bond_escrow.is_empty());
    }

    #[test]
    fn only_the_registrant_changes_a_registrations_rules() {
        let (mut state, key, poster) = registered();
        let stranger = addr(14);
        let fork = ExternalDomainTx::ScheduleFork {
            domain: key,
            old_version: 2,
            new_version: 3,
            fork_height: 500,
            grace_heights: 10,
        };
        let policy = ExternalDomainTx::SetQuorumPolicy {
            domain: key,
            policy: QuorumPolicy::strict(1, 1),
        };
        let readmit = ExternalDomainTx::Readmit {
            domain: key,
            reason: "recovered".to_string(),
        };
        for tx in [&fork, &policy, &readmit] {
            let err = execute_external_domain_tx(&mut state, &ctx(stranger), tx).unwrap_err();
            assert_eq!(err, ExternalDomainTxError::NotTheRegistrant);
        }
        // The registrant's quorum policy stands: one bonded prover, a strict
        // majority of one seat.
        execute_external_domain_tx(&mut state, &ctx(poster), &policy).expect("policy");
        assert!(state
            .settlement
            .external_intake
            .quorum
            .policy_of(&key)
            .is_some());
    }

    #[test]
    fn readmitting_a_healthy_domain_is_refused_by_the_registry() {
        let (mut state, key, poster) = registered();
        let tx = ExternalDomainTx::Readmit {
            domain: key,
            reason: "no change".to_string(),
        };
        let err = execute_external_domain_tx(&mut state, &ctx(poster), &tx).unwrap_err();
        assert!(matches!(err, ExternalDomainTxError::Intake(_)), "{err}");
    }

    #[test]
    fn an_oversized_readmission_reason_is_refused() {
        let (mut state, key, poster) = registered();
        let tx = ExternalDomainTx::Readmit {
            domain: key,
            reason: "x".repeat(MAX_READMIT_REASON_BYTES + 1),
        };
        let err = execute_external_domain_tx(&mut state, &ctx(poster), &tx).unwrap_err();
        assert!(
            matches!(err, ExternalDomainTxError::ReasonTooLong { .. }),
            "{err}"
        );
    }

    #[test]
    fn a_fork_to_a_version_the_adapter_does_not_accept_is_refused() {
        let (mut state, key, poster) = registered();
        let before = state.settlement.root();
        let tx = ExternalDomainTx::ScheduleFork {
            domain: key,
            old_version: 2,
            new_version: 99,
            fork_height: 500,
            grace_heights: 10,
        };
        let err = execute_external_domain_tx(&mut state, &ctx(poster), &tx).unwrap_err();
        assert!(matches!(err, ExternalDomainTxError::Fork(_)), "{err}");
        assert_eq!(state.settlement.root(), before);
    }

    /// The intake is the one place evidence is verified and contradictions
    /// are slashed; the bridge guard reads it. A settlement domain bound to
    /// the external key and priced by a ceiling sees the accepted
    /// attestation's backing arrive in its policy, and sees its window stop
    /// when the intake proves the attestation false.
    #[test]
    fn the_bridge_guard_reads_the_intake_backing_and_freezes_on_its_contradiction() {
        use crate::cross_domain::economic_guard::{
            effective_ceiling_atoms, DomainCeilingPolicy, DomainGuardStatus,
        };
        use crate::cross_domain::external::spec::SecurityBacking;
        use crate::domain::ConsensusKind;

        let (mut state, key, poster) = registered();
        let mut domain = crate::domain::default_domain(
            91,
            ConsensusKind::Custom("external".into()),
            9_191,
            crate::cross_domain::external::EXTERNAL_DOMAIN_FINALITY_ADAPTER,
            1,
        );
        domain.plugin_code_hash = Some([7; 32]);
        domain.config_hash = *key.as_bytes();
        state
            .settlement
            .domains
            .register(domain)
            .expect("the bound domain registers");
        state
            .bridge_state
            .economic_guard
            .configure_domain(
                91,
                DomainCeilingPolicy {
                    window_blocks: 100,
                    ..DomainCeilingPolicy::default()
                },
                None,
            )
            .expect("a valid policy");
        let record = |state: &AccountState| {
            state
                .bridge_state
                .economic_guard
                .record(91)
                .cloned()
                .expect("the priced domain keeps its record")
        };
        assert_eq!(record(&state).policy.backing, SecurityBacking::None);

        execute_external_domain_tx(
            &mut state,
            &ctx(poster),
            &ExternalDomainTx::SubmitEvidence(Box::new(evidence(poster, 200, [0xAA; 32]))),
        )
        .expect("the evidence is accepted");
        assert!(
            matches!(
                record(&state).policy.backing,
                SecurityBacking::SignatureSet { .. }
            ),
            "the guard reads the backing the intake verified, got {:?}",
            record(&state).policy.backing
        );
        assert!(matches!(record(&state).status, DomainGuardStatus::Active));

        let challenger = addr(42);
        state.add_balance(&challenger, 10_000);
        execute_external_domain_tx(
            &mut state,
            &ctx(challenger),
            &ExternalDomainTx::ChallengeContradiction(Box::new(evidence(
                challenger, 200, [0xBB; 32],
            ))),
        )
        .expect("the contradiction is proven");
        assert!(
            matches!(
                record(&state).status,
                DomainGuardStatus::FrozenByContradiction { .. }
            ),
            "got {:?}",
            record(&state).status
        );
        assert_eq!(effective_ceiling_atoms(&record(&state)), 0);
        assert!(
            state.settlement.domain_frozen(91),
            "no fact of it stands either"
        );
    }

    /// A chain out of service without a proof against it (its provers dispute
    /// one height, or the alarm isolated it) carries nothing while that lasts,
    /// and what it vouched for before stands again once it is readmitted.
    #[test]
    fn a_stopped_chain_carries_nothing_until_it_serves_again() {
        use crate::settlement::finality_gate::{enforce_domain_not_refuted, ValueGate};

        for (state_of_chain, serves) in [
            (DomainState::Active, true),
            (DomainState::Faulted, false),
            (DomainState::QuantumIsolated, false),
            (DomainState::Active, true),
        ] {
            let (mut state, key, _) = registered();
            let fact = with_a_bound_domain(&mut state, 91, &key);
            state
                .settlement
                .external_intake
                .registry
                .domain_mut(&key)
                .expect("the registered chain")
                .record
                .state = state_of_chain;
            assert_eq!(state.settlement.usable_fact(&fact, 5).is_ok(), serves);
            assert_eq!(
                state.settlement.consume_fact(&fact, 5).is_ok(),
                serves,
                "{state_of_chain:?}"
            );
            // The domain has no commitment yet, so its certificate row is
            // open; a stopped chain closes it.
            let gate = enforce_domain_not_refuted(&state.settlement, 5, ValueGate::BridgeMint, 91);
            assert_eq!(gate.is_ok(), serves, "{state_of_chain:?}: {gate:?}");
        }
    }

    /// A lock shown by a chain that went out of service afterwards commits no
    /// bundle: the other steps would complete on the word of a chain whose
    /// provers dispute it.
    #[test]
    fn a_lock_of_a_stopped_chain_commits_no_bundle() {
        use crate::cross_domain::{DomainEvent, DomainEventKind};
        use crate::settlement::binding_proof::event_subject;
        use crate::settlement::bundle::{
            execute_bundle_tx, step_lock_digest, BundleSpec, BundleStep, BundleTx, Outcome,
        };
        use crate::settlement::registries::{Fact, FactKind};

        for (state_of_chain, serves) in [
            (DomainState::Active, true),
            (DomainState::Faulted, false),
            (DomainState::QuantumIsolated, false),
        ] {
            let (mut state, key, _) = registered();
            with_a_bound_domain(&mut state, 91, &key);
            state.current_block_height = 5;
            let opener = addr(50);
            let by_opener = crate::settlement::domains::SettlementTxContext {
                sender: opener,
                chain_id: 45_262,
                fee: 0,
                bls: crate::cross_domain::external::IntakeState::production_bls,
            };
            let spec = BundleSpec {
                steps: vec![BundleStep {
                    domain: 91,
                    action_digest: [1; 32],
                    emitter: addr(51),
                }],
                deadline: 20,
            };
            let bundle = spec.id(&opener);
            let event = DomainEvent {
                domain_id: 91,
                domain_height: 7,
                event_index: 0,
                kind: DomainEventKind::Custom(b"lock".to_vec()),
                emitter: addr(51),
                message: None,
                payload_hash: step_lock_digest(&bundle, 0, &spec.steps[0]),
            };
            let shown = Fact {
                domain: 91,
                height: 7,
                kind: FactKind::Event,
                subject: event_subject(0),
                value_hash: event.leaf_hash(),
                finality_ref: [6; 32],
                guarantee: crate::consensus::universal_finality::FinalityGuarantee::settlement_hub(
                ),
            };
            let fact = shown.id();
            let facts = &mut state.settlement.facts;
            facts.record(shown, opener, 5, None).expect("the lock fact");
            let open = BundleTx::Open { spec };
            execute_bundle_tx(&mut state, &by_opener, &open).expect("open");
            let prepare = BundleTx::Prepare {
                bundle,
                step: 0,
                fact,
                event: Box::new(event),
            };
            execute_bundle_tx(&mut state, &by_opener, &prepare).expect("prepared");

            let intake = &mut state.settlement.external_intake;
            let chain = intake.registry.domain_mut(&key).expect("the chain");
            chain.record.state = state_of_chain;
            state.settlement.ldf.certificates.insert(20, [0xCE; 32]);
            let decide = BundleTx::Decide { bundle };
            let decided = execute_bundle_tx(&mut state, &by_opener, &decide);
            assert_eq!(decided.is_ok(), serves, "{state_of_chain:?}: {decided:?}");
            state.settlement.on_block_end(21);
            let held = state.settlement.bundles.get(&bundle).expect("held");
            let outcome = held.decision.expect("decided past the deadline").0;
            let expected = if serves {
                Outcome::Committed
            } else {
                Outcome::Aborted
            };
            assert_eq!(outcome, expected, "{state_of_chain:?}");
        }
    }

    #[test]
    fn challenge_contradiction_slashes_carrier_freezes_domain_and_refuses_self_or_forged() {
        use crate::cross_domain::external::profile::DomainState;

        let (mut state, key, poster) = registered();
        let challenger = addr(42);
        state.add_balance(&challenger, 10_000);

        // 1. Accept initial attestation at height 200 for state_root [0xAA; 32].
        let accepted = evidence(poster, 200, [0xAA; 32]);
        execute_external_domain_tx(
            &mut state,
            &ctx(poster),
            &ExternalDomainTx::SubmitEvidence(Box::new(accepted)),
        )
        .expect("initial evidence accepted");

        let pre_root = state.settlement.root();
        let pre_escrow = state
            .external_bond_escrow
            .get(&poster)
            .copied()
            .expect("poster escrowed bond");
        let pre_challenger_bal = state.get_balance(&challenger);
        // Every atom is somebody's, or it is recorded as destroyed.
        let held_and_burned =
            |state: &AccountState| state.total_bud_committed() + u128::from(state.burned_total);
        let pre_total = held_and_burned(&state);

        // 2. Self-challenge MUST be refused with zero state change.
        let self_ev = evidence(poster, 200, [0xBB; 32]);
        assert!(execute_external_domain_tx(
            &mut state,
            &ctx(poster),
            &ExternalDomainTx::ChallengeContradiction(Box::new(self_ev)),
        )
        .is_err());
        assert_eq!(state.settlement.root(), pre_root);

        // 3. Same state_root "contradiction" MUST be refused with zero state change.
        let same_root_ev = evidence(challenger, 200, [0xAA; 32]);
        assert!(execute_external_domain_tx(
            &mut state,
            &ctx(challenger),
            &ExternalDomainTx::ChallengeContradiction(Box::new(same_root_ev)),
        )
        .is_err());
        assert_eq!(state.settlement.root(), pre_root);

        // 4. Forged/corrupted proof (zeroed BLS signature) MUST be refused with zero state change.
        let mut forged = evidence(challenger, 200, [0xBB; 32]);
        forged.payload[crate::cross_domain::external::ethereum::layout::SIGNATURE].fill(0);
        assert!(execute_external_domain_tx(
            &mut state,
            &ctx(challenger),
            &ExternalDomainTx::ChallengeContradiction(Box::new(forged)),
        )
        .is_err());
        assert_eq!(state.settlement.root(), pre_root);
        assert_eq!(state.external_bond_escrow.get(&poster), Some(&pre_escrow));

        // 5. Valid conflicting proof for the same (height=200, version=2) and root [0xBB; 32]
        // withdraws the false attestation, freezes the domain, slashes poster's escrow,
        // and rewards challenger without minting net supply.
        let valid_contradiction = evidence(challenger, 200, [0xBB; 32]);
        execute_external_domain_tx(
            &mut state,
            &ctx(challenger),
            &ExternalDomainTx::ChallengeContradiction(Box::new(valid_contradiction.clone())),
        )
        .expect("verified contradiction slashes carrier and freezes domain");

        let post_escrow = state
            .external_bond_escrow
            .get(&poster)
            .copied()
            .unwrap_or(0);
        let post_challenger_bal = state.get_balance(&challenger);
        assert!(post_escrow < pre_escrow, "carrier bond must be slashed");
        assert!(
            post_challenger_bal > pre_challenger_bal,
            "challenger must receive slash reward"
        );
        let slashed_delta = pre_escrow - post_escrow;
        let reward_delta = post_challenger_bal - pre_challenger_bal;
        assert!(
            reward_delta <= slashed_delta,
            "challenger reward must never exceed slashed bond (conservation)"
        );
        assert_eq!(
            held_and_burned(&state),
            pre_total,
            "what the carrier lost is the reward and the burn, to the atom"
        );

        let reg = state
            .settlement
            .external_intake
            .registry
            .domain(&key)
            .expect("domain registered");
        assert_eq!(reg.record.state, DomainState::Faulted);
        assert!(!reg.attestations.contains_key(&(200, 2)));

        // 6. Replaying the same contradiction after slashing MUST fail cleanly.
        assert!(execute_external_domain_tx(
            &mut state,
            &ctx(challenger),
            &ExternalDomainTx::ChallengeContradiction(Box::new(valid_contradiction)),
        )
        .is_err());
    }

    /// The ancestry door must fail closed on an adapter that binds no parent
    /// digest: the default is "cannot answer", never "assume the parent".
    #[test]
    fn challenge_ancestry_is_refused_when_the_adapter_binds_no_parent() {
        let (mut state, _key, poster) = registered();
        let challenger = addr(42);
        state.add_balance(&challenger, 10_000);
        let accepted = evidence(poster, 200, [0xAA; 32]);
        execute_external_domain_tx(
            &mut state,
            &ctx(poster),
            &ExternalDomainTx::SubmitEvidence(Box::new(accepted)),
        )
        .expect("initial evidence accepted");
        let pre_root = state.settlement.root();
        let pre_escrow = state.external_bond_escrow.get(&poster).copied();

        let successor = evidence(challenger, 201, [0xBB; 32]);
        assert!(
            execute_external_domain_tx(
                &mut state,
                &ctx(challenger),
                &ExternalDomainTx::ChallengeAncestry(Box::new(successor)),
            )
            .is_err(),
            "an unbound parent cannot refute anything"
        );
        assert_eq!(
            state.settlement.root(),
            pre_root,
            "a refusal writes nothing"
        );
        assert_eq!(state.external_bond_escrow.get(&poster).copied(), pre_escrow);
    }

    fn raise_isolate(state: &mut AccountState) {
        state.settlement.quantum.force_solved(
            crate::security::quantum_canary::CanaryId::EccK1,
            crate::security::quantum_canary::CanaryClaim {
                commit_height: 1,
                claimer: addr(77),
                accepted_height: 2,
            },
        );
    }

    #[test]
    fn a_classical_domain_registering_under_the_alarm_is_refused_and_locks_no_bond() {
        let mut state = AccountState::new();
        let poster = addr(9);
        state.add_balance(&poster, bond() * 4);
        if let AdapterSpec::EthereumSync {
            network,
            committee: Some(committee),
        } = spec()
        {
            state
                .settlement
                .external_intake
                .pin_ethereum_committee(network, committee);
        }
        raise_isolate(&mut state);
        let err = execute_external_domain_tx(
            &mut state,
            &ctx(poster),
            &ExternalDomainTx::Register(Box::new(request(poster))),
        )
        .expect_err("the alarm refuses a domain with no post-quantum scheme");
        assert_eq!(err, ExternalDomainTxError::ClassicalUnderQuantumAlarm);
        assert_eq!(state.get_balance(&poster), bond() * 4);
        assert!(!state.external_bond_escrow.contains_key(&poster));
        assert!(state.settlement.external_intake.entries.is_empty());
    }

    #[test]
    fn a_classical_domain_frozen_before_the_alarm_is_not_readmitted_under_it() {
        let (mut state, key, poster) = registered();
        state
            .settlement
            .external_intake
            .registry
            .mark_faulted(&key, "contradicted before the alarm")
            .unwrap();
        raise_isolate(&mut state);
        let before = state
            .settlement
            .external_intake
            .registry
            .domain(&key)
            .map(|r| r.record.state);
        let err = execute_external_domain_tx(
            &mut state,
            &ctx(poster),
            &ExternalDomainTx::Readmit {
                domain: key,
                reason: "operator audited".into(),
            },
        )
        .expect_err("no wait ends this refusal");
        assert_eq!(err, ExternalDomainTxError::ClassicalUnderQuantumAlarm);
        assert_eq!(
            state
                .settlement
                .external_intake
                .registry
                .domain(&key)
                .map(|r| r.record.state),
            before
        );
    }

    #[test]
    fn register_seeds_crqc_isolation_and_readmit_blocks_isolated_or_underbonded() {
        let (mut state, key, poster) = registered();
        let challenger = addr(42);

        // Freshly registered classical EthereumSync domain is already visible to
        // CRQC isolation before any attestation lands, and Readmit cannot undo it.
        let mut crqc_state = state.clone();
        assert_eq!(
            crqc_state
                .settlement
                .external_intake
                .registry
                .isolate_classical_domains(),
            1
        );
        assert!(execute_external_domain_tx(
            &mut crqc_state,
            &ctx(poster),
            &ExternalDomainTx::Readmit {
                domain: key,
                reason: "attempting to bypass CRQC quarantine".into(),
            },
        )
        .is_err());
        assert!(execute_external_domain_tx(
            &mut crqc_state,
            &ctx(poster),
            &ExternalDomainTx::SetQuorumPolicy {
                domain: key,
                policy: QuorumPolicy::strict(2, 3),
            },
        )
        .is_err());

        // After slashing drains live collateral below the required floor, neither
        // blank reasons nor unreplenished collateral may readmit.
        let ev_a = evidence(poster, 210, [0xA1; 32]);
        let ev_digest = ev_a.digest();
        execute_external_domain_tx(
            &mut state,
            &ctx(poster),
            &ExternalDomainTx::SubmitEvidence(Box::new(ev_a)),
        )
        .unwrap();
        state
            .settlement
            .external_intake
            .registry
            .mark_faulted(&key, "contradicted height 210")
            .unwrap();
        state
            .settlement
            .external_intake
            .registry
            .slash(&key, poster, ev_digest, 1_000, challenger)
            .unwrap();
        assert!(execute_external_domain_tx(
            &mut state,
            &ctx(poster),
            &ExternalDomainTx::Readmit {
                domain: key,
                reason: "   ".into(),
            },
        )
        .is_err());
        assert!(execute_external_domain_tx(
            &mut state,
            &ctx(poster),
            &ExternalDomainTx::Readmit {
                domain: key,
                reason: "operator audited after slash".into(),
            },
        )
        .is_err());

        // Replenishing bond up to required floor restores honest readmission.
        // Bonding a fresh prover at the required floor restores honest readmission.
        let backup_prover = Address([11; 32]);
        state.get_or_create(&backup_prover).balance = 5_000_000;
        let required_bond = state
            .settlement
            .external_intake
            .registry
            .domain(&key)
            .expect("domain stays registered while quarantined")
            .economics
            .required_bond_atoms();
        execute_external_domain_tx(
            &mut state,
            &ctx(backup_prover),
            &ExternalDomainTx::BondProver {
                domain: key,
                bond_atoms: required_bond,
            },
        )
        .unwrap();
        let readmit = ExternalDomainTx::Readmit {
            domain: key,
            reason: "bond replenished and adapter verified".into(),
        };
        // Bonded again, the domain still waits for its freeze to run the
        // resolution period.
        let frozen_at = state.settlement.external_intake.registry.height();
        let opens_at =
            frozen_at + crate::cross_domain::external::intake_guard::BASE_COOLDOWN_BLOCKS;
        assert_eq!(
            execute_external_domain_tx(&mut state, &ctx(poster), &readmit),
            Err(ExternalDomainTxError::FreezeUnresolved { opens_at })
        );
        state
            .settlement
            .external_intake
            .on_block_committed(opens_at - 1);
        assert!(execute_external_domain_tx(&mut state, &ctx(poster), &readmit).is_err());
        state
            .settlement
            .external_intake
            .on_block_committed(opens_at);
        execute_external_domain_tx(&mut state, &ctx(poster), &readmit).unwrap();
    }

    /// A work witness names a proof-of-work rule. Against a domain of any
    /// other family the fault-proof door refuses it by name and writes
    /// nothing, whatever the witness carries.
    #[test]
    fn a_work_witness_against_a_domain_of_another_family_is_refused_and_writes_nothing() {
        use crate::cross_domain::external::work_reorg::WorkReorgProof;

        let (mut state, key, poster) = registered();
        let challenger = addr(42);
        state.add_balance(&challenger, 10_000);
        execute_external_domain_tx(
            &mut state,
            &ctx(poster),
            &ExternalDomainTx::SubmitEvidence(Box::new(evidence(poster, 200, [0xAA; 32]))),
        )
        .expect("the attestation lands");

        let before = state.settlement.root();
        let witness = WorkReorgProof {
            height: 200,
            evidence_version: 2,
            shared_headers: Vec::new(),
            attested_tail: vec![0x11; 80],
            witness_tail: vec![0x22; 80],
        };
        let err = execute_external_domain_tx(
            &mut state,
            &ctx(challenger),
            &ExternalDomainTx::SubmitFaultProof {
                domain: key,
                proof: ObjectiveFaultProof::WorkReorg(Box::new(witness)),
            },
        )
        .expect_err("a sync-committee domain takes no work witness");
        assert!(err.to_string().contains("bitcoin-spv"), "{err}");
        assert_eq!(state.settlement.root(), before);
        assert_eq!(state.get_balance(&challenger), 10_000);
        assert_fault_domain_state(&state, &key, DomainState::Active);
    }

    #[test]
    fn submit_fault_proof_freezes_hotstuff_casper_mysticeti_bitvm_and_rejects_replay() {
        use crate::crypto::primitives::KeyPair;

        let mut state = AccountState::new();
        state.settlement.external_intake.on_block_committed(50);
        let poster = addr(21);
        state.add_balance(&poster, 50_000_000);
        let challenger = addr(22);

        let mut non_slash = VerificationPolicy::strict(0);
        non_slash.require_slashable = false;
        let econ = IntakeState::conservative_economics(1_000);
        let ed = KeyPair::from_seed(&[0x51; 32]).expect("ed");

        let (hs_key, hs_proof) =
            check_hotstuff_fault_tx(&mut state, poster, challenger, &non_slash, econ);
        assert!(execute_external_domain_tx(
            &mut state,
            &ctx(challenger),
            &ExternalDomainTx::SubmitFaultProof {
                domain: hs_key,
                proof: ObjectiveFaultProof::HotStuffEquivocation(Box::new(hs_proof.clone())),
            },
        )
        .is_err());
        check_casper_fault_tx(
            &mut state,
            (poster, challenger),
            &non_slash,
            econ,
            &ed,
            hs_proof,
        );
        check_mysticeti_fault_tx(&mut state, (poster, challenger), &non_slash, econ, &ed);
        check_bitvm_fault_tx(&mut state, (poster, challenger), &non_slash, econ, &ed);
    }

    fn check_hotstuff_fault_tx(
        state: &mut AccountState,
        poster: Address,
        challenger: Address,
        non_slash: &VerificationPolicy,
        econ: crate::cross_domain::external::DomainEconomics,
    ) -> (
        DomainKey,
        crate::cross_domain::external::hotstuff::HotStuffEquivocationProof,
    ) {
        use crate::cross_domain::external::hotstuff::{
            hotstuff_fault_test_fixture, sign_hotstuff_equivocation_proof,
        };

        let hs_net = "aptos-hotstuff-tx";
        let (hs_committee, hs_keys, hs_golden) = hotstuff_fault_test_fixture(hs_net, 7, poster);
        state
            .settlement
            .external_intake
            .pin_hotstuff_committee(hs_net, hs_committee.clone());
        let hs_spec = AdapterSpec::HotStuffQc {
            network: hs_net.to_string(),
            committee: Some(hs_committee),
        };
        let hs_adapter = hs_spec.build(None, None);
        let ver = hs_adapter
            .descriptor()
            .accepted_evidence_versions
            .first()
            .copied()
            .unwrap_or(1);
        execute_external_domain_tx(
            state,
            &ctx(poster),
            &ExternalDomainTx::Register(Box::new(RegistrationRequest {
                spec: hs_spec,
                policy: non_slash.clone(),
                economics: econ,
                versions: VersionPolicy::single(hs_adapter.descriptor().id, ver, 0),
                golden: hs_golden,
                bond_atoms: econ.required_bond_atoms(),
                poster,
            })),
        )
        .expect("register hotstuff");
        let hs_key = DomainKey::from_parts(&hs_adapter.descriptor().id, hs_net);

        let Some(hs_ed) = hs_keys.first() else {
            panic!("missing hotstuff fixture key");
        };
        let hs_proof =
            sign_hotstuff_equivocation_proof(hs_net, 7, 45, [0xA1; 32], [0xB2; 32], hs_ed);
        let mut mainnet_ctx = ctx(challenger);
        mainnet_ctx.chain_id = crate::core::chain_config::Network::Mainnet
            .chain_id()
            .value();
        let bad_tx = |proof| ExternalDomainTx::SubmitFaultProof {
            domain: hs_key,
            proof: ObjectiveFaultProof::HotStuffEquivocation(Box::new(proof)),
        };
        assert!(matches!(
            execute_external_domain_tx(state, &mainnet_ctx, &bad_tx(hs_proof.clone())),
            Err(ExternalDomainTxError::MainnetDisabled)
        ));
        // A vote whose Ed25519 signature was tampered with is not evidence.
        let mut forged_hs = hs_proof.clone();
        forged_hs.vote_a.ed25519_sig[0] ^= 0x01;
        assert!(execute_external_domain_tx(state, &ctx(challenger), &bad_tx(forged_hs)).is_err());
        assert_eq!(
            state
                .settlement
                .external_intake
                .registry
                .domain(&hs_key)
                .expect("hs")
                .record
                .state,
            DomainState::Admitted
        );
        exam_fault(state, &bad_tx(hs_proof.clone()));
        execute_external_domain_tx(state, &ctx(challenger), &bad_tx(hs_proof.clone()))
            .expect("hotstuff SubmitFaultProof");
        assert_eq!(
            state
                .settlement
                .external_intake
                .registry
                .domain(&hs_key)
                .expect("hs")
                .record
                .state,
            DomainState::Faulted
        );
        assert!(
            execute_external_domain_tx(state, &ctx(challenger), &bad_tx(hs_proof.clone())).is_err()
        );

        // The operator answers the freeze. The answered proof is spent, and
        // so is a second pair of votes at the same position.
        let readmit = |state: &mut AccountState, height: u64| {
            state.settlement.external_intake.on_block_committed(height);
            execute_external_domain_tx(
                state,
                &ctx(poster),
                &ExternalDomainTx::Readmit {
                    domain: hs_key,
                    reason: "the validator was removed".to_string(),
                },
            )
            .expect("readmit");
            assert_fault_domain_state(state, &hs_key, DomainState::Admitted);
        };
        readmit(state, 10_000);
        let same_view =
            sign_hotstuff_equivocation_proof(hs_net, 7, 45, [0xA1; 32], [0xC3; 32], hs_ed);
        for spent in [hs_proof.clone(), same_view] {
            let refused = execute_external_domain_tx(state, &ctx(challenger), &bad_tx(spent))
                .expect_err("one fault freezes once");
            assert!(refused.to_string().contains("already frozen"), "{refused}");
            assert_fault_domain_state(state, &hs_key, DomainState::Admitted);
        }
        // View 4 shares a prefix with view 45 and is another fault.
        let new_fault =
            sign_hotstuff_equivocation_proof(hs_net, 7, 4, [0xA1; 32], [0xB2; 32], hs_ed);
        execute_external_domain_tx(state, &ctx(challenger), &bad_tx(new_fault))
            .expect("a new fault freezes again");
        assert_fault_domain_state(state, &hs_key, DomainState::Faulted);
        (hs_key, hs_proof)
    }

    /// The questions every genuine fault proof answers, asked of `tx`.
    fn exam_fault(state: &AccountState, tx: &ExternalDomainTx) {
        let ExternalDomainTx::SubmitFaultProof { domain, proof } = tx else {
            panic!("not a fault proof");
        };
        crate::tests::external_adapter_cards::fault_exam(
            &state.settlement.external_intake,
            domain,
            proof,
            state.current_block_unix_secs,
        );
    }

    fn register_fault_test_domain(
        state: &mut AccountState,
        spec: AdapterSpec,
        policy: &VerificationPolicy,
        econ: crate::cross_domain::external::DomainEconomics,
        golden: RawConsensusEvidence,
        poster: Address,
    ) -> DomainKey {
        let adapter_id = golden.adapter;
        let ver = golden.evidence_version;
        let net = golden.network.clone();
        let req = RegistrationRequest {
            spec,
            policy: policy.clone(),
            economics: econ,
            versions: VersionPolicy::single(adapter_id, ver, 0),
            golden,
            bond_atoms: econ.required_bond_atoms(),
            poster,
        };
        execute_external_domain_tx(
            state,
            &ctx(poster),
            &ExternalDomainTx::Register(Box::new(req)),
        )
        .expect("register fault test domain");
        DomainKey::from_parts(&adapter_id, &net)
    }

    /// Register settlement domain `id` over the external chain `key`, price
    /// it, and record a fact of it.
    fn with_a_bound_domain(
        state: &mut AccountState,
        id: u32,
        key: &DomainKey,
    ) -> crate::settlement::registries::FactId {
        use crate::cross_domain::economic_guard::DomainCeilingPolicy;
        use crate::settlement::registries::{Fact, FactKind};

        let mut domain = crate::domain::default_domain(
            id,
            crate::domain::ConsensusKind::Custom("external".into()),
            9_000 + u64::from(id),
            crate::cross_domain::external::EXTERNAL_DOMAIN_FINALITY_ADAPTER,
            1,
        );
        domain.plugin_code_hash = Some([7; 32]);
        domain.config_hash = *key.as_bytes();
        let guarantee =
            crate::consensus::universal_finality::FinalityGuarantee::for_domain(&domain);
        state
            .settlement
            .domains
            .register(domain)
            .expect("a new domain");
        let policy = DomainCeilingPolicy {
            window_blocks: 100,
            ..DomainCeilingPolicy::default()
        };
        state
            .bridge_state
            .economic_guard
            .configure_domain(id, policy, None)
            .expect("a valid policy");
        let fact = Fact {
            domain: id,
            height: 3,
            kind: FactKind::Event,
            subject: [0x5B; 32],
            value_hash: [0x5C; 32],
            finality_ref: [0x5D; 32],
            guarantee,
        };
        let recorded = fact.id();
        state
            .settlement
            .facts
            .record(fact, addr(9), 4, None)
            .expect("a new fact");
        recorded
    }

    fn assert_fault_domain_state(state: &AccountState, key: &DomainKey, expected: DomainState) {
        assert_eq!(
            state
                .settlement
                .external_intake
                .registry
                .domain(key)
                .expect("domain")
                .record
                .state,
            expected
        );
    }

    fn check_casper_fault_tx(
        state: &mut AccountState,
        (poster, challenger): (Address, Address),
        non_slash: &VerificationPolicy,
        econ: crate::cross_domain::external::DomainEconomics,
        ed: &crate::crypto::primitives::KeyPair,
        hs_proof: crate::cross_domain::external::hotstuff::HotStuffEquivocationProof,
    ) {
        use crate::cross_domain::external::casper_ffg::{
            encode_ffg_payload, FfgEquivocationProof, FfgValidator, FfgVote, PinnedFfgCommittee,
            CASPER_FFG_ADAPTER_NAME, FFG_EVIDENCE_VERSION,
        };
        use crate::cross_domain::external::spec::AdapterId;

        let pub_ed = ed.public_key_bytes();
        let ffg_net = "eth-ffg-tx";
        let ffg_committee = PinnedFfgCommittee::new(
            10,
            vec![FfgValidator {
                pubkey: pub_ed,
                stake: 1_000,
                pq_pubkey: Vec::new(),
            }],
        )
        .expect("ffg committee");
        state
            .settlement
            .external_intake
            .pin_casper_ffg_committee(ffg_net, ffg_committee.clone());
        let sign_ffg = |se: u64, sr: [u8; 32], te: u64, tr: [u8; 32]| -> FfgVote {
            let mut v = FfgVote {
                signer: pub_ed,
                source_epoch: se,
                source_root: sr,
                target_epoch: te,
                target_root: tr,
                signature: Vec::new(),
                pq_signature: Vec::new(),
            };
            let d = v.digest(ffg_net);
            v.signature = ed.sign(&d).to_vec();
            v
        };
        let fv1 = sign_ffg(8, [0x11; 32], 9, [0x21; 32]);
        let fv2 = sign_ffg(9, [0x21; 32], 10, [0x31; 32]);
        let ffg_id = AdapterId::from_name(CASPER_FFG_ADAPTER_NAME);
        let payload = encode_ffg_payload(
            9,
            [0x21; 32],
            [0x11; 32],
            10,
            [0x31; 32],
            std::slice::from_ref(&fv1),
            std::slice::from_ref(&fv2),
        );
        let ffg_key = register_fault_test_domain(
            state,
            AdapterSpec::CasperFfg {
                network: ffg_net.to_string(),
                committee: Some(ffg_committee),
            },
            non_slash,
            econ,
            RawConsensusEvidence {
                adapter: ffg_id,
                evidence_version: FFG_EVIDENCE_VERSION,
                network: ffg_net.to_string(),
                payload,
                declared_height: 9,
                declared_root: [0x21; 32],
                submitter: poster,
            },
            poster,
        );
        let wrong = ExternalDomainTx::SubmitFaultProof {
            domain: ffg_key,
            proof: ObjectiveFaultProof::HotStuffEquivocation(Box::new(hs_proof)),
        };
        assert!(execute_external_domain_tx(state, &ctx(challenger), &wrong).is_err());
        assert_fault_domain_state(state, &ffg_key, DomainState::Admitted);
        // Both votes fall in the committee's own epochs (it was pinned for
        // epoch 10): 7 -> 11 surrounds 9 -> 10.
        let ffg_proof = FfgEquivocationProof {
            vote_a: sign_ffg(7, [0x17; 32], 11, [0x98; 32]),
            vote_b: fv2,
        };
        let ok_tx = ExternalDomainTx::SubmitFaultProof {
            domain: ffg_key,
            proof: ObjectiveFaultProof::CasperFfgEquivocation(Box::new(ffg_proof)),
        };
        exam_fault(state, &ok_tx);
        execute_external_domain_tx(state, &ctx(challenger), &ok_tx)
            .expect("casper SubmitFaultProof");
        assert_fault_domain_state(state, &ffg_key, DomainState::Faulted);
    }

    fn check_mysticeti_fault_tx(
        state: &mut AccountState,
        (poster, challenger): (Address, Address),
        non_slash: &VerificationPolicy,
        econ: crate::cross_domain::external::DomainEconomics,
        ed: &crate::crypto::primitives::KeyPair,
    ) {
        use crate::cross_domain::external::mysticeti_dag::{
            encode_mysticeti_evidence, MysticetiAnchorCommitment, MysticetiEquivocationProof,
            MysticetiMember, MysticetiVertex, MysticetiWaveEvidence, PinnedMysticetiCommittee,
            MYSTICETI_DAG_ADAPTER_NAME, MYSTICETI_EVIDENCE_VERSION,
        };
        use crate::cross_domain::external::spec::AdapterId;

        let pub_ed = ed.public_key_bytes();
        let my_net = "sui-mysticeti-tx";
        let my_committee = PinnedMysticetiCommittee::new(
            4,
            vec![MysticetiMember {
                ed25519_pubkey: pub_ed,
                voting_weight: 100,
                pq_pubkey: Vec::new(),
            }],
        )
        .expect("mysticeti committee");
        state
            .settlement
            .external_intake
            .pin_mysticeti_committee(my_net, my_committee.clone());
        let sign_my = |round: u64, payload_digest: [u8; 32], parents: Vec<[u8; 32]>| {
            let mut v = MysticetiVertex {
                author: pub_ed,
                epoch: 4,
                round,
                payload_digest,
                parents,
                ed25519_sig: Vec::new(),
                pq_sig: Vec::new(),
            };
            let d = v.digest(my_net);
            v.ed25519_sig = ed.sign(&d).to_vec();
            v
        };
        let commit = MysticetiAnchorCommitment {
            state_root: [0x61; 32],
            tx_root: [0x62; 32],
            event_root: [0x63; 32],
            block_hash: [0x44; 32],
            parent_anchor_digest: [0x31; 32],
        };
        let anchor_v = sign_my(10, commit.digest(), vec![commit.parent_anchor_digest]);
        let wave1_v = sign_my(11, [0x42; 32], vec![anchor_v.digest(my_net)]);
        let wave2_v = sign_my(12, [0x43; 32], vec![wave1_v.digest(my_net)]);
        let my_id = AdapterId::from_name(MYSTICETI_DAG_ADAPTER_NAME);
        let payload = encode_mysticeti_evidence(&MysticetiWaveEvidence {
            commitment: commit.clone(),
            anchor: anchor_v.clone(),
            voting_vertices: vec![wave1_v],
            decision_vertices: vec![wave2_v],
        });
        let my_key = register_fault_test_domain(
            state,
            AdapterSpec::MysticetiDag {
                network: my_net.to_string(),
                committee: Some(my_committee),
            },
            non_slash,
            econ,
            RawConsensusEvidence {
                adapter: my_id,
                evidence_version: MYSTICETI_EVIDENCE_VERSION,
                network: my_net.to_string(),
                payload,
                declared_height: 10,
                declared_root: commit.state_root,
                submitter: poster,
            },
            poster,
        );
        let my_fork = sign_my(10, [0xEE; 32], vec![commit.parent_anchor_digest]);
        let proof =
            ObjectiveFaultProof::MysticetiEquivocation(Box::new(MysticetiEquivocationProof {
                vertex_a: anchor_v,
                vertex_b: my_fork,
            }));
        let tx = ExternalDomainTx::SubmitFaultProof {
            domain: my_key,
            proof,
        };
        exam_fault(state, &tx);
        execute_external_domain_tx(state, &ctx(challenger), &tx)
            .expect("mysticeti SubmitFaultProof");
        assert_fault_domain_state(state, &my_key, DomainState::Faulted);
    }

    fn build_bitvm_disprove_proof(
        bv_net: &str,
        claim: crate::cross_domain::external::bitvm_covenant::BitVmPegClaim,
        chunk: crate::cross_domain::external::bitvm_covenant::TraceChunkStep,
        sib: [u8; 32],
        ed: &crate::crypto::primitives::KeyPair,
    ) -> ObjectiveFaultProof {
        use crate::cross_domain::external::bitvm_covenant::{
            hash_trace_merkle_node, BitVmPegClaim, DisproveScriptProof, MerkleStep, TraceChunkStep,
        };

        let bad_chunk = TraceChunkStep {
            claimed_post_state: [0xFE; 32],
            ..chunk
        };
        let mut bad_claim = BitVmPegClaim {
            state_root: [0xFE; 32],
            trace_merkle_root: hash_trace_merkle_node(&bad_chunk.leaf_digest(), &sib),
            ..claim
        };
        let bad_digest = bad_claim.signing_digest(bv_net);
        bad_claim.operator_ed25519_sig = ed.sign(&bad_digest).to_vec();
        ObjectiveFaultProof::BitVmDisprove(Box::new(DisproveScriptProof {
            claim: bad_claim,
            disputed_chunk: bad_chunk,
            trace_merkle_proof: vec![MerkleStep {
                sibling: sib,
                sibling_is_left: false,
            }],
        }))
    }

    fn check_bitvm_fault_tx(
        state: &mut AccountState,
        (poster, challenger): (Address, Address),
        non_slash: &VerificationPolicy,
        econ: crate::cross_domain::external::DomainEconomics,
        ed: &crate::crypto::primitives::KeyPair,
    ) {
        use crate::cross_domain::external::bitvm_covenant::{
            encode_bitvm_evidence, evaluate_chunk_transition, hash_trace_merkle_node,
            BitVmCovenantEvidence, BitVmPegClaim, PinnedBitVmAnchor, TraceChunkStep,
            BITVM_COVENANT_ADAPTER_NAME, BITVM_EVIDENCE_VERSION,
        };
        use crate::cross_domain::external::spec::AdapterId;

        let bv_net = "btc-bitvm2-tx";
        let (bits, prog) = (0x207f_ffffu32, [0x77; 32]);
        let bv_anchor = PinnedBitVmAnchor {
            height: 50,
            block_hash: [0x12; 32],
            bits,
            program_hash: prog,
            min_pow_confirmations: 6,
            challenge_blocks: 4,
            operator_ed25519_pubkey: ed.public_key_bytes(),
            operator_pq_pubkey: Vec::new(),
        };
        state
            .settlement
            .external_intake
            .pin_bitvm_anchor(bv_net, bv_anchor.clone());
        let (pre, wit, sib) = ([0x81; 32], [0x82; 32], [0x83; 32]);
        let post = evaluate_chunk_transition(&prog, 0, &pre, 3, &wit);
        let chunk = TraceChunkStep {
            chunk_index: 0,
            pre_state: pre,
            claimed_post_state: post,
            step_opcode: 3,
            step_witness: wit,
        };
        let mut claim = BitVmPegClaim {
            state_root: post,
            tx_root: [0x84; 32],
            event_root: [0x85; 32],
            program_hash: prog,
            trace_merkle_root: hash_trace_merkle_node(&chunk.leaf_digest(), &sib),
            trace_chunk_count: 2,
            claim_pow_height: 51,
            operator_ed25519_sig: Vec::new(),
            operator_pq_sig: Vec::new(),
        };
        let claim_digest = claim.signing_digest(bv_net);
        claim.operator_ed25519_sig = ed.sign(&claim_digest).to_vec();
        let headers = mine_bitvm_headers(bv_anchor.block_hash, bits, &claim, bv_net);
        let bv_id = AdapterId::from_name(BITVM_COVENANT_ADAPTER_NAME);
        let payload = encode_bitvm_evidence(&BitVmCovenantEvidence {
            headers,
            claim_header_index: 0,
            spv_merkle_proof: Vec::new(),
            claim: claim.clone(),
        });
        let bv_key = register_fault_test_domain(
            state,
            AdapterSpec::BitVmCovenant {
                network: bv_net.to_string(),
                anchor: Some(bv_anchor),
            },
            non_slash,
            econ,
            RawConsensusEvidence {
                adapter: bv_id,
                evidence_version: BITVM_EVIDENCE_VERSION,
                network: bv_net.to_string(),
                payload,
                declared_height: 51,
                declared_root: post,
                submitter: poster,
            },
            poster,
        );
        let proof = build_bitvm_disprove_proof(bv_net, claim, chunk, sib, ed);
        let tx = ExternalDomainTx::SubmitFaultProof {
            domain: bv_key,
            proof,
        };
        exam_fault(state, &tx);
        execute_external_domain_tx(state, &ctx(challenger), &tx).expect("bitvm SubmitFaultProof");
        assert_fault_domain_state(state, &bv_key, DomainState::Faulted);
    }

    fn mine_bitvm_headers(
        anchor_hash: [u8; 32],
        bits: u32,
        claim: &crate::cross_domain::external::bitvm_covenant::BitVmPegClaim,
        bv_net: &str,
    ) -> Vec<[u8; crate::cross_domain::external::bitvm_covenant::POW_HEADER_LEN]> {
        use crate::cross_domain::external::bitcoin_spv::sha256d;
        use crate::cross_domain::external::bitvm_covenant::{expand_compact_bits, POW_HEADER_LEN};
        let txid = sha256d(&claim.covenant_tx_bytes(bv_net));
        let target = expand_compact_bits(bits).expect("target");
        let mine = |prev: [u8; 32], mr: [u8; 32], ts: u32| -> [u8; POW_HEADER_LEN] {
            for nonce in 0u32..50_000 {
                let mut hdr = [0u8; POW_HEADER_LEN];
                let (ver_slot, rem1) = hdr.split_at_mut(4);
                ver_slot.copy_from_slice(&0x2000_0000u32.to_le_bytes());
                let (prev_slot, rem2) = rem1.split_at_mut(32);
                prev_slot.copy_from_slice(&prev);
                let (mr_slot, rem3) = rem2.split_at_mut(32);
                mr_slot.copy_from_slice(&mr);
                let (time_slot, rem4) = rem3.split_at_mut(4);
                time_slot.copy_from_slice(&ts.to_le_bytes());
                let (bits_slot, nonce_slot) = rem4.split_at_mut(4);
                bits_slot.copy_from_slice(&bits.to_le_bytes());
                nonce_slot.copy_from_slice(&nonce.to_le_bytes());
                let mut be = sha256d(&hdr);
                be.reverse();
                if be <= target {
                    return hdr;
                }
            }
            panic!("mine failed");
        };
        let mut headers = Vec::new();
        let mut prev = anchor_hash;
        for idx in 0u32..6 {
            let mr = if idx == 0 {
                txid
            } else {
                [0x90u8.saturating_add(u8::try_from(idx).unwrap_or(0)); 32]
            };
            let hdr = mine(prev, mr, 1_700_000_000 + idx * 600);
            prev = sha256d(&hdr);
            headers.push(hdr);
        }
        headers
    }

    #[test]
    fn submit_fault_proof_freezes_babylon_eots_and_refuses_an_unrelated_provider() {
        use crate::cross_domain::external::babylon_eots::test_support;

        let poster = addr(41);
        let challenger = addr(42);
        let mut state = AccountState::new();
        state.settlement.external_intake.on_block_committed(50);
        state.add_balance(&poster, 50_000_000);
        let pin = test_support::pinned();
        state
            .settlement
            .external_intake
            .pin_babylon_eots_anchor(test_support::NETWORK, pin.clone());

        let mut non_slash = VerificationPolicy::strict(0);
        non_slash.require_slashable = false;
        let econ = IntakeState::conservative_economics(1_000);
        let key = register_fault_test_domain(
            &mut state,
            AdapterSpec::BabylonEots {
                network: test_support::NETWORK.to_string(),
                pinned: Some(pin.clone()),
            },
            &non_slash,
            econ,
            test_support::golden_evidence(),
            poster,
        );
        assert_fault_domain_state(&state, &key, DomainState::Admitted);

        // A self-consistent equivocation by a provider the pinned table does
        // not name: refused, the domain keeps serving, no fee leaves the
        // challenger for a proof that binds to nobody.
        let foreign = test_support::foreign_equivocation_proof(0x5C);
        let before = state.get_balance(&challenger);
        let refused = execute_external_domain_tx(
            &mut state,
            &ctx(challenger),
            &ExternalDomainTx::SubmitFaultProof {
                domain: key,
                proof: ObjectiveFaultProof::BabylonEotsEquivocation(Box::new(foreign)),
            },
        )
        .unwrap_err();
        assert!(
            refused.to_string().contains("does not name"),
            "refusal names the binding: {refused}"
        );
        assert_fault_domain_state(&state, &key, DomainState::Admitted);
        assert_eq!(state.get_balance(&challenger), before);

        // A settlement domain reads this chain and a priced window hangs on
        // it, and a fact of it was accepted.
        let fact = with_a_bound_domain(&mut state, 91, &key);
        assert!(state.settlement.usable_fact(&fact, 5).is_ok());

        // The pinned provider's equivocation freezes the domain.
        let proof = test_support::equivocation_proof(&pin, test_support::PINNED_SEED);
        let tx = ExternalDomainTx::SubmitFaultProof {
            domain: key,
            proof: ObjectiveFaultProof::BabylonEotsEquivocation(Box::new(proof.clone())),
        };
        exam_fault(&state, &tx);
        execute_external_domain_tx(&mut state, &ctx(challenger), &tx)
            .expect("babylon SubmitFaultProof freezes serving domain");
        assert_fault_domain_state(&state, &key, DomainState::Faulted);
        // In the same transaction everything that rests on the chain stops.
        let refused = state.settlement.usable_fact(&fact, 5).unwrap_err();
        assert!(
            refused.to_string().contains("quarantined"),
            "the fact of a refuted chain: {refused}"
        );
        assert!(state
            .bridge_state
            .economic_guard
            .ensure_domain_not_frozen(91)
            .is_err());

        // Replay against a frozen domain is refused, not silently accepted.
        assert!(execute_external_domain_tx(
            &mut state,
            &ctx(challenger),
            &ExternalDomainTx::SubmitFaultProof {
                domain: key,
                proof: ObjectiveFaultProof::BabylonEotsEquivocation(Box::new(proof)),
            },
        )
        .is_err());
    }

    #[test]
    fn submit_fault_proof_freezes_a_data_availability_domain_once_per_offence() {
        use crate::cross_domain::external::da_sampling::tests::{card, split_square, two_roots};

        let (poster, challenger) = (addr(41), addr(42));
        let card = card();
        let AdapterSpec::DataAvailability {
            network,
            committee: Some(committee),
        } = &card.spec
        else {
            panic!("the card names the data-availability family");
        };
        let mut fresh = AccountState::new();
        fresh.settlement.external_intake.on_block_committed(50);
        fresh.add_balance(&poster, 50_000_000);
        fresh
            .settlement
            .external_intake
            .pin_da_committee(network.clone(), committee.clone());
        let key = register_fault_test_domain(
            &mut fresh,
            card.spec.clone(),
            &card.policy,
            IntakeState::conservative_economics(1_000),
            card.golden.clone(),
            poster,
        );
        let submit = |state: &mut AccountState, proof| {
            let tx = ExternalDomainTx::SubmitFaultProof {
                domain: key,
                proof: ObjectiveFaultProof::DataAvailabilityFault(Box::new(proof)),
            };
            execute_external_domain_tx(state, &ctx(challenger), &tx).map(|()| tx)
        };

        // What convicts nobody leaves the domain serving.
        for innocent in [two_roots(&[0], &[1]), split_square(&[0, 1])] {
            let mut state = fresh.clone();
            submit(&mut state, innocent).expect_err("a proof that convicts nobody");
            assert_fault_domain_state(&state, &key, DomainState::Admitted);
        }

        for fault in [two_roots(&[2], &[2]), split_square(&[0, 1, 2])] {
            let mut state = fresh.clone();
            let fact = with_a_bound_domain(&mut state, 91, &key);
            let tx = submit(&mut state, fault.clone()).expect("the committee is convicted");
            exam_fault(&fresh, &tx);
            assert_fault_domain_state(&state, &key, DomainState::Faulted);
            state
                .settlement
                .usable_fact(&fact, 5)
                .expect_err("the fact of a refuted chain");
            submit(&mut state, fault).expect_err("a fault is judged once");
        }
    }

    #[test]
    fn submit_fault_proof_freezes_a_jolteon_domain_once() {
        use crate::cross_domain::external::aptos_jolteon_bft::tests::{card, two_votes};

        let (poster, challenger) = (addr(43), addr(44));
        let card = card();
        let mut state = AccountState::new();
        state.settlement.external_intake.on_block_committed(50);
        state.add_balance(&poster, 50_000_000);
        for anchor in card
            .spec
            .governance_anchors()
            .expect("the card pins its epoch")
        {
            state
                .settlement
                .external_intake
                .install_pinned_anchor(card.spec.network(), anchor);
        }
        let key = register_fault_test_domain(
            &mut state,
            card.spec.clone(),
            &card.policy,
            IntakeState::conservative_economics(1_000),
            card.golden.clone(),
            poster,
        );
        let fact = with_a_bound_domain(&mut state, 92, &key);
        let submit = |state: &mut AccountState, proof| {
            let tx = ExternalDomainTx::SubmitFaultProof {
                domain: key,
                proof: ObjectiveFaultProof::JolteonEquivocation(Box::new(proof)),
            };
            execute_external_domain_tx(state, &ctx(challenger), &tx).map(|()| tx)
        };

        submit(&mut state, two_votes(4, 1, 1)).expect_err("one vote convicts nobody");
        assert_fault_domain_state(&state, &key, DomainState::Admitted);

        let fresh = state.clone();
        let tx = submit(&mut state, two_votes(4, 1, 2)).expect("the validator is convicted");
        exam_fault(&fresh, &tx);
        assert_fault_domain_state(&state, &key, DomainState::Faulted);
        state
            .settlement
            .usable_fact(&fact, 5)
            .expect_err("the fact of a refuted chain");
        submit(&mut state, two_votes(4, 1, 2)).expect_err("a fault is judged once");
    }

    #[test]
    fn submit_fault_proof_freezes_dag_and_tendermint_domains_and_refuses_unpinned_set() {
        use crate::cross_domain::external::dag_bft::{
            dag_anchor_cert_sign_bytes, DagAnchorVertex, DagBftSig, DagBftValidator,
            DagCausalParent, DagEquivocationProof, DagVoterVertex, DagWaveCommitEvidence,
            PinnedDagCommittee,
        };
        use crate::cross_domain::external::tendermint::PinnedTendermintAnchor;
        use crate::cross_domain::external::tendermint::{
            validator_address_of, validator_set_commitment, vote_sign_bytes,
            TendermintCommitEvidence, TendermintLightParams, TendermintMisbehaviour,
            TendermintSignature, TendermintValidator, TrustedTendermintState,
        };
        use crate::crypto::primitives::KeyPair;

        let poster = addr(0x31);
        let challenger = addr(0x32);
        let mut state = AccountState::new();
        state.add_balance(&poster, 50_000_000);
        state.add_balance(&challenger, 50_000_000);
        let mut non_slash = VerificationPolicy::strict(0);
        non_slash.require_slashable = false;
        let econ = IntakeState::conservative_economics(1_000);

        // --- 1. Bullshark DAG-BFT double-certification equivocation ---
        let dag_net = "bullshark-fault-testnet";
        let keys: Vec<KeyPair> = (0..4)
            .map(|_| KeyPair::generate().expect("ed25519 key"))
            .collect();
        let members: Vec<DagBftValidator> = keys
            .iter()
            .map(|ek| DagBftValidator {
                ed25519_pubkey: ek.public_key_bytes(),
                pq_pubkey: Vec::new(),
                voting_weight: 100,
            })
            .collect();
        let pinned_dag = PinnedDagCommittee { epoch: 1, members };
        state
            .settlement
            .external_intake
            .pin_dag_committee(dag_net, pinned_dag.clone());

        let mut parents: Vec<DagCausalParent> = keys
            .iter()
            .take(3)
            .enumerate()
            .map(|(idx, ek)| {
                let mut cp = DagCausalParent {
                    round: 99,
                    author: ek.public_key_bytes(),
                    payload_root: [0x10u8.saturating_add(u8::try_from(idx).unwrap_or(0)); 32],
                    digest: [0u8; 32],
                    author_ed25519_sig: Vec::new(),
                    author_pq_sig: Vec::new(),
                };
                cp.digest = cp.compute_digest(dag_net, 1);
                cp.author_ed25519_sig = ek.sign(&cp.digest).to_vec();
                cp
            })
            .collect();
        parents.sort_by_key(|p| p.digest);
        let parent_digests: Vec<[u8; 32]> = parents.iter().map(|p| p.digest).collect();

        let leader = crate::cross_domain::external::dag_bft::elect_dag_wave_leader(
            dag_net,
            &pinned_dag,
            100,
        )
        .expect("leader");
        let mut anchor = DagAnchorVertex {
            epoch: 1,
            round: 100,
            author: leader,
            timestamp_secs: 1_700_000_100,
            state_root: [0xA1; 32],
            tx_root: [0xA2; 32],
            event_root: [0xA3; 32],
            parent_digests,
            digest: [0u8; 32],
        };
        anchor.digest = anchor.compute_digest(dag_net);

        let sign_cert = |digest: &[u8; 32]| -> Vec<DagBftSig> {
            let msg = dag_anchor_cert_sign_bytes(dag_net, 1, 100, digest);
            keys.iter()
                .take(3)
                .map(|ek| DagBftSig {
                    signer_pubkey: ek.public_key_bytes(),
                    ed25519_sig: ek.sign(&msg).to_vec(),
                    pq_sig: Vec::new(),
                })
                .collect()
        };
        let cert_sigs = sign_cert(&anchor.digest);
        let voters: Vec<DagVoterVertex> = keys
            .iter()
            .take(3)
            .map(|ek| {
                let mut v = DagVoterVertex {
                    round: 101,
                    author: ek.public_key_bytes(),
                    parent_digests: vec![anchor.digest],
                    digest: [0u8; 32],
                    ed25519_sig: Vec::new(),
                    pq_sig: Vec::new(),
                };
                v.digest = v.compute_digest(dag_net, 1);
                v.ed25519_sig = ek.sign(&v.digest).to_vec();
                v
            })
            .collect();
        let dag_evidence = DagWaveCommitEvidence {
            anchor: anchor.clone(),
            causal_parents: parents,
            anchor_cert_sigs: cert_sigs.clone(),
            voter_vertices: voters,
        };
        let dag_spec = AdapterSpec::DagCertificate {
            network: dag_net.into(),
            committee: Some(pinned_dag),
        };
        let dag_key = register_fault_test_domain(
            &mut state,
            dag_spec,
            &non_slash,
            econ,
            RawConsensusEvidence {
                adapter: crate::cross_domain::external::spec::AdapterId::from_name(
                    crate::cross_domain::external::dag_bft::ADAPTER_NAME,
                ),
                evidence_version: 1,
                network: dag_net.into(),
                declared_height: 100,
                declared_root: [0xA1; 32],
                payload: crate::cross_domain::external::dag_bft::encode_dag_evidence(&dag_evidence)
                    .expect("encode dag golden"),
                submitter: poster,
            },
            poster,
        );

        let mut alt_anchor = anchor.clone();
        alt_anchor.state_root = [0xB1; 32];
        alt_anchor.digest = alt_anchor.compute_digest(dag_net);
        let alt_cert_sigs = sign_cert(&alt_anchor.digest);
        let tx = ExternalDomainTx::SubmitFaultProof {
            domain: dag_key,
            proof: ObjectiveFaultProof::DagEquivocation(Box::new(
                DagEquivocationProof::AnchorCertificate {
                    round: 100,
                    first_anchor_digest: anchor.digest,
                    first_sigs: cert_sigs,
                    second_anchor_digest: alt_anchor.digest,
                    second_sigs: alt_cert_sigs,
                },
            )),
        };
        exam_fault(&state, &tx);
        execute_external_domain_tx(&mut state, &ctx(challenger), &tx)
            .expect("dag SubmitFaultProof freezes serving domain");
        assert_fault_domain_state(&state, &dag_key, DomainState::Faulted);

        // --- 2. Tendermint/CometBFT ICS-07 double-sign equivocation ---
        let tm_net = "cometbft-fault-testnet";
        let tm_chain = "comet-fault-1";
        let tm_keys: Vec<KeyPair> = (0..4)
            .map(|_| KeyPair::generate().expect("ed25519 key"))
            .collect();
        let tm_vals: Vec<TendermintValidator> = tm_keys
            .iter()
            .map(|k| TendermintValidator {
                address: validator_address_of(&k.public_key_bytes()),
                public_key: k.public_key_bytes(),
                voting_power: 100,
            })
            .collect();
        let tm_val_hash = validator_set_commitment(&tm_vals);

        let make_tm_commit = |height: u64,
                              ts: u64,
                              app_hash: [u8; 32],
                              signers: &[usize]|
         -> TendermintCommitEvidence {
            let mut c = TendermintCommitEvidence {
                chain_id: tm_chain.into(),
                height,
                round: 0,
                block_hash: [0u8; 32],
                parts_total: 1,
                parts_hash: [0x55; 32],
                version_block: 11,
                last_block_hash: [0x44; 32],
                last_parts_total: 1,
                last_parts_hash: [0x45; 32],
                last_commit_hash: [0x46; 32],
                data_hash: [0x47; 32],
                validators_hash: tm_val_hash,
                next_validators_hash: tm_val_hash,
                consensus_hash: [0x48; 32],
                app_hash,
                last_results_hash: [0x49; 32],
                evidence_hash: [0x4A; 32],
                proposer_address: tm_vals[0].address,
                commit_time: ts,
                commit_time_nanos: 0,
                validators: tm_vals.clone(),
                signatures: Vec::new(),
            };
            c.block_hash = c.header_hash();
            c.signatures = signers
                .iter()
                .map(|&idx| {
                    let sb = vote_sign_bytes(
                        &c.chain_id,
                        c.height,
                        c.round,
                        &c.block_hash,
                        c.parts_total,
                        &c.parts_hash,
                        (c.commit_time as i64, 0),
                    );
                    TendermintSignature {
                        address: tm_vals[idx].address,
                        timestamp_seconds: c.commit_time as i64,
                        timestamp_nanos: 0,
                        signature: tm_keys[idx].sign(&sb).to_vec(),
                    }
                })
                .collect();
            c
        };

        state.settlement.external_intake.pin_tendermint_anchor(
            tm_net,
            PinnedTendermintAnchor {
                chain_id: tm_chain.into(),
                validator_set_hash: tm_val_hash,
            },
        );
        let tm_golden = make_tm_commit(500, 1_780_000_000, [0x77; 32], &[0, 1, 2, 3]);
        let tm_spec = AdapterSpec::TendermintCommit {
            network: tm_net.into(),
            chain_id: tm_chain.into(),
            validator_set_hash: Some(tm_val_hash),
        };
        let tm_key = register_fault_test_domain(
            &mut state,
            tm_spec,
            &non_slash,
            econ,
            RawConsensusEvidence {
                adapter: crate::cross_domain::external::spec::AdapterId::from_name(&format!(
                    "tendermint-commit-{tm_net}"
                )),
                evidence_version: crate::cross_domain::external::tendermint::EVIDENCE_VERSION,
                network: tm_net.into(),
                declared_height: 500,
                declared_root: [0x77; 32],
                payload: tm_golden.encode().expect("encode tm golden"),
                submitter: poster,
            },
            poster,
        );

        let params = TendermintLightParams::standard_for_unbonding(1_814_400).expect("params");
        let fork_a = make_tm_commit(510, 1_780_000_600, [0xC1; 32], &[0, 1, 2]);
        let fork_b = make_tm_commit(510, 1_780_000_600, [0xD2; 32], &[1, 2, 3]);
        state.current_block_unix_secs = 1_780_001_000;

        // Forged trusted validator set that does not match pinned validator_set_hash MUST be refused.
        let forged_key = KeyPair::generate().expect("ed25519 key");
        let forged_trusted = TrustedTendermintState {
            chain_id: tm_chain.into(),
            height: 500,
            time_secs: 1_780_000_000,
            trusting_period_secs: params.trusting_period_secs,
            validators: vec![TendermintValidator {
                address: validator_address_of(&forged_key.public_key_bytes()),
                public_key: forged_key.public_key_bytes(),
                voting_power: 400,
            }],
            next_validators_hash: tm_val_hash,
        };
        assert!(execute_external_domain_tx(
            &mut state,
            &ctx(challenger),
            &ExternalDomainTx::SubmitFaultProof {
                domain: tm_key,
                proof: ObjectiveFaultProof::TendermintMisbehaviour {
                    trusted: Box::new(forged_trusted),
                    params,
                    evidence: Box::new(TendermintMisbehaviour {
                        header_1: fork_a.clone(),
                        header_2: Some(fork_b.clone()),
                    }),
                },
            },
        )
        .is_err());
        assert_fault_domain_state(&state, &tm_key, DomainState::Admitted);

        // Pinned trusted state + valid ICS-07 double-sign equivocation freezes the domain.
        let honest_trusted = TrustedTendermintState {
            chain_id: tm_chain.into(),
            height: 500,
            time_secs: 1_780_000_000,
            trusting_period_secs: params.trusting_period_secs,
            validators: tm_vals.clone(),
            next_validators_hash: tm_val_hash,
        };

        // What the challenger writes about the next set proves nothing: an
        // honest header is no lunatic one, and two headers of a set nobody
        // pinned are no fork of this chain.
        let next_height = make_tm_commit(501, 1_780_000_300, [0x78; 32], &[0, 1, 2, 3]);
        let mut own_forks = Vec::new();
        for app_hash in [[0xE1; 32], [0xE2; 32]] {
            let own = TendermintValidator {
                address: validator_address_of(&forged_key.public_key_bytes()),
                public_key: forged_key.public_key_bytes(),
                voting_power: 1,
            };
            let mut c = make_tm_commit(501, 1_780_000_300, app_hash, &[0]);
            c.validators = vec![own];
            c.validators_hash = validator_set_commitment(&c.validators);
            c.block_hash = c.header_hash();
            let bytes = c.canonical_vote_bytes(&c.signatures[0]);
            c.signatures[0].address = own.address;
            c.signatures[0].signature = forged_key.sign(&bytes).to_vec();
            own_forks.push(c);
        }
        let own_set = own_forks[0].validators_hash;
        let second = own_forks.pop();
        for (next, header_1, header_2) in [
            ([0xAB; 32], next_height, None),
            (own_set, own_forks.remove(0), second),
        ] {
            let mut trusted = honest_trusted.clone();
            trusted.next_validators_hash = next;
            assert!(execute_external_domain_tx(
                &mut state,
                &ctx(challenger),
                &ExternalDomainTx::SubmitFaultProof {
                    domain: tm_key,
                    proof: ObjectiveFaultProof::TendermintMisbehaviour {
                        trusted: Box::new(trusted),
                        params,
                        evidence: Box::new(TendermintMisbehaviour { header_1, header_2 }),
                    },
                },
            )
            .is_err());
            assert_fault_domain_state(&state, &tm_key, DomainState::Admitted);
        }

        let tx = ExternalDomainTx::SubmitFaultProof {
            domain: tm_key,
            proof: ObjectiveFaultProof::TendermintMisbehaviour {
                trusted: Box::new(honest_trusted),
                params,
                evidence: Box::new(TendermintMisbehaviour {
                    header_1: fork_a,
                    header_2: Some(fork_b),
                }),
            },
        };
        exam_fault(&state, &tx);
        execute_external_domain_tx(&mut state, &ctx(challenger), &tx)
            .expect("tendermint SubmitFaultProof freezes serving domain");
        assert_fault_domain_state(&state, &tm_key, DomainState::Faulted);
    }

    #[test]
    fn rotate_committee_tx_rotates_tendermint_permissionlessly_and_refuses_invalid_eth_ssz() {
        use crate::cross_domain::external::ethereum::{
            EthereumSyncRotationPayload, PinnedCommittee,
        };
        use crate::cross_domain::external::tendermint::{
            validator_address_of, validator_set_commitment, vote_sign_bytes,
            PinnedTendermintAnchor, TendermintCommitEvidence, TendermintSignature,
            TendermintValidator, EVIDENCE_VERSION,
        };
        use crate::crypto::primitives::KeyPair;

        let mut state = AccountState::new();
        state.current_block_unix_secs = 1_700_000_600;
        let registrant = addr(0x61);
        let relayer = addr(0x62); // NOT the registrant (permissionless!)
        state.add_balance(&registrant, 50_000_000);
        state.add_balance(&relayer, 50_000_000);
        let mut non_slash = VerificationPolicy::strict(0);
        non_slash.require_slashable = false;
        let econ = IntakeState::conservative_economics(1_000);

        let chain_id = "cosmos-rot-tx-1";
        let net = "cosmos-rot-tx";
        let keys_v1: Vec<KeyPair> = (0..4)
            .map(|_| KeyPair::generate().expect("ed25519 key"))
            .collect();
        let vals_v1: Vec<TendermintValidator> = keys_v1
            .iter()
            .map(|kp| TendermintValidator {
                address: validator_address_of(&kp.public_key_bytes()),
                public_key: kp.public_key_bytes(),
                voting_power: 100,
            })
            .collect();
        let set_hash_v1 = validator_set_commitment(&vals_v1);

        // Rotate 1 of 4 validators (3/4 = 75% > 1/3 trusted overlap, 4/4 >= 2/3+1 target quorum).
        let replacement_kp = KeyPair::generate().expect("ed25519 key");
        let mut vals_v2 = vals_v1.clone();
        vals_v2[3] = TendermintValidator {
            address: validator_address_of(&replacement_kp.public_key_bytes()),
            public_key: replacement_kp.public_key_bytes(),
            voting_power: 100,
        };
        let set_hash_v2 = validator_set_commitment(&vals_v2);
        let keys_v2: Vec<&KeyPair> = vec![&keys_v1[0], &keys_v1[1], &keys_v1[2], &replacement_kp];

        let mk_commit = |height: u64,
                         commit_time: u64,
                         vals: &[TendermintValidator],
                         kps: &[&KeyPair],
                         v_hash: [u8; 32],
                         next_v_hash: [u8; 32],
                         app_hash: [u8; 32]|
         -> TendermintCommitEvidence {
            let mut c = TendermintCommitEvidence {
                chain_id: chain_id.to_string(),
                height,
                round: 0,
                block_hash: [0u8; 32],
                parts_total: 1,
                parts_hash: [0x22; 32],
                version_block: 11,
                last_block_hash: [0x33; 32],
                last_parts_total: 1,
                last_parts_hash: [0x44; 32],
                last_commit_hash: [0x55; 32],
                data_hash: [0x66; 32],
                validators_hash: v_hash,
                next_validators_hash: next_v_hash,
                consensus_hash: [0x77; 32],
                app_hash,
                last_results_hash: [0x88; 32],
                evidence_hash: [0x99; 32],
                proposer_address: vals[0].address,
                commit_time,
                commit_time_nanos: 0,
                validators: vals.to_vec(),
                signatures: Vec::new(),
            };
            c.block_hash = c.header_hash();
            for (v, kp) in vals.iter().zip(kps.iter()) {
                let sb = vote_sign_bytes(
                    chain_id,
                    height,
                    0,
                    &c.block_hash,
                    c.parts_total,
                    &c.parts_hash,
                    (commit_time as i64, 0),
                );
                c.signatures.push(TendermintSignature {
                    address: v.address,
                    timestamp_seconds: commit_time as i64,
                    timestamp_nanos: 0,
                    signature: kp.sign(&sb).to_vec(),
                });
            }
            c
        };

        let kps_v1_refs: Vec<&KeyPair> = keys_v1.iter().collect();
        let anchor_commit = mk_commit(
            10,
            1_700_000_000,
            &vals_v1,
            &kps_v1_refs,
            set_hash_v1,
            set_hash_v2,
            [0xA1; 32],
        );
        let update_commit = mk_commit(
            20,
            1_700_000_500,
            &vals_v2,
            &keys_v2,
            set_hash_v2,
            set_hash_v2,
            [0xA2; 32],
        );

        state.settlement.external_intake.pin_tendermint_anchor(
            net,
            PinnedTendermintAnchor {
                chain_id: chain_id.to_string(),
                validator_set_hash: set_hash_v1,
            },
        );
        let tm_spec = AdapterSpec::TendermintCommit {
            network: net.to_string(),
            chain_id: chain_id.to_string(),
            validator_set_hash: Some(set_hash_v1),
        };
        let tm_domain = register_fault_test_domain(
            &mut state,
            tm_spec,
            &non_slash,
            econ,
            RawConsensusEvidence {
                adapter: crate::cross_domain::external::spec::AdapterId::from_name(&format!(
                    "tendermint-commit-{net}"
                )),
                evidence_version: EVIDENCE_VERSION,
                network: net.to_string(),
                payload: anchor_commit.encode().expect("encode tm anchor"),
                declared_height: 10,
                declared_root: [0xA1; 32],
                submitter: registrant,
            },
            registrant,
        );

        // Any relayer (not the registrant) can permissionlessly rotate the
        // validator set via a valid ICS-07 skipping commit proof.
        let rot_tx = ExternalDomainTx::RotateCommittee {
            domain: tm_domain,
            proof: CommitteeRotationProof::TendermintSkip {
                anchor_commit: Box::new(anchor_commit),
                update: Box::new(update_commit),
                next_validators_proof: None,
                trusting_period_secs: 3_600,
            },
        };
        execute_external_domain_tx(&mut state, &ctx(relayer), &rot_tx)
            .expect("permissionless Tendermint ICS-07 rotation must succeed");
        let pinned_after = state
            .settlement
            .external_intake
            .pinned_tendermint_anchors
            .get(net)
            .expect("pinned anchor");
        assert_eq!(pinned_after.validator_set_hash, set_hash_v2);

        // Mismatched proof family (Ethereum SSZ proof against Tendermint domain)
        // must fail closed without mutating the anchor.
        let bad_eth_payload = EthereumSyncRotationPayload {
            next_period: 1,
            next_member_pubkeys: Vec::new(),
            next_aggregate_pubkey: Vec::new(),
            finalized_state_root: [0u8; 32],
            next_sync_committee_gindex: 55,
            next_sync_committee_branch: Vec::new(),
            finalized_root_gindex: 105,
            subsequent_committee_root: [0u8; 32],
        };
        let err = execute_external_domain_tx(
            &mut state,
            &ctx(relayer),
            &ExternalDomainTx::RotateCommittee {
                domain: tm_domain,
                proof: CommitteeRotationProof::EthereumSyncSsz(Box::new(bad_eth_payload.clone())),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ExternalDomainTxError::Intake(_)));

        // Direct Ethereum SSZ rotation with malformed member count must fail closed
        // and leave the pinned committee untouched.
        state.settlement.external_intake.pin_ethereum_committee(
            "sepolia",
            PinnedCommittee {
                period: 100,
                aggregate_pubkey: vec![0xAA; 96],
                next_committee_root: [0xBB; 32],
            },
        );
        let eth_err = state
            .settlement
            .external_intake
            .rotate_ethereum_committee("sepolia", &bad_eth_payload)
            .unwrap_err();
        assert!(matches!(eth_err, IntakeError::Registry(_)));
        assert_eq!(
            state
                .settlement
                .external_intake
                .pinned_ethereum_committees
                .get("sepolia")
                .expect("pinned")
                .period,
            100
        );
    }

    /// A registered domain whose version policy allows a fork grace of
    /// `max_grace` heights, with the registry clock at `height`.
    fn registered_for_forks(
        request: RegistrationRequest,
        max_grace: u64,
        height: u64,
    ) -> (AccountState, DomainKey) {
        let mut state = AccountState::new();
        state.add_balance(&request.poster, bond() * 4);
        if let AdapterSpec::EthereumSync {
            network,
            committee: Some(committee),
        } = request.spec.clone()
        {
            state
                .settlement
                .external_intake
                .pin_ethereum_committee(network, committee);
        }
        let mut request = request;
        request.versions = VersionPolicy::single(request.golden.adapter, 2, max_grace);
        let poster = request.poster;
        execute_external_domain_tx(
            &mut state,
            &ctx(poster),
            &ExternalDomainTx::Register(Box::new(request)),
        )
        .expect("registers");
        let key = *state
            .settlement
            .external_intake
            .entries
            .keys()
            .next()
            .expect("one entry");
        state.settlement.external_intake.on_block_committed(height);
        (state, key)
    }

    fn fork(key: DomainKey, fork_height: u64, grace_heights: u64) -> ExternalDomainTx {
        ExternalDomainTx::ScheduleFork {
            domain: key,
            old_version: 2,
            new_version: 3,
            fork_height,
            grace_heights,
        }
    }

    #[test]
    fn a_scheduled_fork_waits_out_its_challenge_window_before_it_activates() {
        use crate::cross_domain::external::intake::FORK_SCHEDULE_CHALLENGE_WINDOW_BLOCKS as WINDOW;

        let poster = addr(9);
        let (mut state, key) = registered_for_forks(request(poster), 16, 10);
        let before = state.settlement.external_intake.state_digest().unwrap();

        execute_external_domain_tx(&mut state, &ctx(poster), &fork(key, 500, 10))
            .expect("the fork is queued");
        let err =
            execute_external_domain_tx(&mut state, &ctx(poster), &fork(key, 600, 10)).unwrap_err();
        assert!(matches!(err, ExternalDomainTxError::Fork(_)), "{err}");

        let intake = &state.settlement.external_intake;
        assert_ne!(intake.state_digest().unwrap(), before, "the queue is state");
        let pending = intake.pending_fork_schedules.get(&key).expect("pending");
        assert_eq!(pending.proposed_at_height, 10);
        assert_eq!(pending.activates_at_height, 10 + WINDOW);
        let versions = &intake.registry.domain(&key).expect("domain").versions;
        assert!(versions.window(3).is_none());
        assert_eq!(versions.window(2).and_then(|w| w.sunset_height), None);

        state
            .settlement
            .external_intake
            .on_block_committed(10 + WINDOW - 1);
        let intake = &state.settlement.external_intake;
        assert!(intake.pending_fork_schedules.contains_key(&key));
        let versions = &intake.registry.domain(&key).expect("domain").versions;
        assert!(
            versions.window(3).is_none(),
            "one block short: still waiting"
        );

        state
            .settlement
            .external_intake
            .on_block_committed(10 + WINDOW);
        let intake = &state.settlement.external_intake;
        assert!(!intake.pending_fork_schedules.contains_key(&key));
        let versions = &intake.registry.domain(&key).expect("domain").versions;
        assert_eq!(versions.window(3).map(|w| w.valid_from_height), Some(500));
        assert_eq!(versions.window(2).and_then(|w| w.sunset_height), Some(510));
    }

    #[test]
    fn a_refuted_fork_is_cancelled_and_its_proposer_slashed_to_the_challenger() {
        use crate::cross_domain::external::intake::FORK_SCHEDULE_CHALLENGE_WINDOW_BLOCKS as WINDOW;

        let poster = addr(9);
        let challenger = addr(77);
        let (mut state, key) = registered_for_forks(request(poster), 16, 20);
        state.add_balance(&challenger, 10_000);
        execute_external_domain_tx(&mut state, &ctx(poster), &fork(key, 500, 10))
            .expect("the fork is queued");
        let escrow_before = state
            .external_bond_escrow
            .get(&poster)
            .copied()
            .expect("escrowed");
        let challenger_before = state.get_balance(&challenger);
        let challenge = |by: Address, height: u64, root: [u8; 32]| {
            ExternalDomainTx::ChallengeScheduledFork(Box::new(ScheduledForkChallenge {
                domain: key,
                refuting_evidence: evidence(by, height, root),
                challenger: by,
            }))
        };

        let before = state.settlement.root();
        assert!(
            execute_external_domain_tx(
                &mut state,
                &ctx(poster),
                &challenge(poster, 520, [0x44; 32])
            )
            .is_err(),
            "the proposer cannot refute its own fork"
        );
        assert!(
            execute_external_domain_tx(
                &mut state,
                &ctx(challenger),
                &challenge(challenger, 510, [0x55; 32])
            )
            .is_err(),
            "evidence at the sunset height refutes nothing"
        );
        assert_eq!(state.settlement.root(), before, "refusals write nothing");

        state.settlement.external_intake.on_block_committed(35);
        execute_external_domain_tx(
            &mut state,
            &ctx(challenger),
            &challenge(challenger, 520, [0x66; 32]),
        )
        .expect("the refutation lands");
        assert!(!state
            .settlement
            .external_intake
            .pending_fork_schedules
            .contains_key(&key));
        let escrow_after = state
            .external_bond_escrow
            .get(&poster)
            .copied()
            .unwrap_or(0);
        assert!(escrow_after < escrow_before, "the proposer is slashed");
        assert!(
            state.get_balance(&challenger) > challenger_before,
            "and the challenger paid"
        );

        state
            .settlement
            .external_intake
            .on_block_committed(20 + WINDOW + 10);
        let reg = state
            .settlement
            .external_intake
            .registry
            .domain(&key)
            .expect("domain");
        assert!(reg.record.state.serves(), "the domain keeps serving");
        assert!(reg.versions.window(3).is_none(), "the fork never activates");
        assert_eq!(reg.versions.window(2).and_then(|w| w.sunset_height), None);
    }

    #[test]
    fn a_fork_challenge_after_the_window_is_refused() {
        use crate::cross_domain::external::intake::FORK_SCHEDULE_CHALLENGE_WINDOW_BLOCKS as WINDOW;

        let poster = addr(9);
        let challenger = addr(77);
        let (mut state, key) = registered_for_forks(request(poster), 16, 20);
        execute_external_domain_tx(&mut state, &ctx(poster), &fork(key, 500, 10))
            .expect("the fork is queued");
        let pending = state.settlement.external_intake.pending_fork_schedules[&key].clone();
        // The window has closed but the block-commit hook has not run yet: the
        // challenge door checks the clock itself.
        state
            .settlement
            .external_intake
            .registry
            .set_height(20 + WINDOW);
        state
            .settlement
            .external_intake
            .pending_fork_schedules
            .insert(key, pending);
        let err = state
            .settlement
            .external_intake
            .challenge_scheduled_fork(
                &ScheduledForkChallenge {
                    domain: key,
                    refuting_evidence: evidence(challenger, 520, [0x66; 32]),
                    challenger,
                },
                Some(test_bls()),
            )
            .unwrap_err();
        assert!(
            matches!(err, IntakeError::ForkChallengeWindowClosed { .. }),
            "{err}"
        );
    }

    #[test]
    fn a_pinned_network_fork_cannot_come_early_and_a_bonded_prover_may_queue_it() {
        use crate::cross_domain::external::intake::FORK_SCHEDULE_CHALLENGE_WINDOW_BLOCKS as WINDOW;

        let poster = addr(19);
        let prover = addr(29);
        let stranger = addr(39);
        let committee = PinnedCommittee {
            period: 0,
            aggregate_pubkey: vec![0x11; 96],
            next_committee_root: [0xbb; 32],
        };
        let sepolia = AdapterSpec::EthereumSync {
            network: "sepolia".to_string(),
            committee: Some(committee),
        };
        let electra_slot = sepolia.pinned_fork_height(3).expect("pinned");
        assert_eq!(electra_slot, 222_464 * 32);
        assert_eq!(sepolia.pinned_fork_height(2), Some(132_608 * 32));
        assert!(
            (0..=8).all(|version| spec().pinned_fork_height(version).is_none()),
            "a private net pins nothing"
        );

        let mut req = request(poster);
        req.golden.adapter = sepolia.build(Some(test_bls()), None).descriptor().id;
        req.golden.network = "sepolia".to_string();
        req.spec = sepolia;
        let (mut state, key) = registered_for_forks(req, 64, 0);
        state.add_balance(&prover, bond() * 4);

        let err =
            execute_external_domain_tx(&mut state, &ctx(poster), &fork(key, electra_slot - 1, 64))
                .unwrap_err();
        assert!(
            matches!(err, ExternalDomainTxError::Fork(ref msg) if msg.contains(&electra_slot.to_string())),
            "{err}"
        );
        let err =
            execute_external_domain_tx(&mut state, &ctx(stranger), &fork(key, electra_slot, 64))
                .unwrap_err();
        assert_eq!(err, ExternalDomainTxError::NotTheRegistrant);

        execute_external_domain_tx(
            &mut state,
            &ctx(prover),
            &ExternalDomainTx::BondProver {
                domain: key,
                bond_atoms: u128::from(bond()),
            },
        )
        .expect("the prover bonds");
        let err =
            execute_external_domain_tx(&mut state, &ctx(prover), &fork(key, electra_slot + 1, 64))
                .unwrap_err();
        assert_eq!(
            err,
            ExternalDomainTxError::NotTheRegistrant,
            "a prover may queue only the canonical slot"
        );
        state.settlement.external_intake.on_block_committed(50);
        execute_external_domain_tx(&mut state, &ctx(prover), &fork(key, electra_slot, 64))
            .expect("a bonded prover queues the canonical fork");
        state
            .settlement
            .external_intake
            .on_block_committed(50 + WINDOW);
        let reg = state
            .settlement
            .external_intake
            .registry
            .domain(&key)
            .expect("domain");
        assert_eq!(
            reg.versions.window(3).map(|w| w.valid_from_height),
            Some(electra_slot)
        );
    }

    #[test]
    fn a_rollup_registers_on_its_parent_proves_a_batch_and_retires() {
        use crate::cross_domain::external::rollup_l1::tests::{l1_fixture, u64_word};
        use crate::cross_domain::external::rollup_l1::{
            RollupDaBinding, RollupDomainSpec, RollupProofModel, RollupRegistrationRequest,
            RollupStateProofSubmission,
        };
        use crate::unification::domain_catalog::{DomainCapability, UniversalDomainCatalog};

        let (mut state, parent_key, poster) = registered();
        let prover = addr(0x72);
        state.add_balance(&prover, 10_000);

        let contract = [0x31; 20];
        let program = [0x99; 32];
        let (l1_root, code_hash, account, storage) = l1_fixture(
            contract,
            b"VALIDITY_VERIFIER",
            &[
                ([0x01; 32], [0xB1; 32]),
                ([0x02; 32], u64_word(777)),
                ([0x03; 32], program),
            ],
        );
        execute_external_domain_tx(
            &mut state,
            &ctx(poster),
            &ExternalDomainTx::SubmitEvidence(Box::new(evidence(poster, 128, l1_root))),
        )
        .expect("the parent attests slot 128");

        let spec = RollupDomainSpec {
            rollup_network: "zk-rollup".to_string(),
            parent_domain: parent_key,
            l1_rollup_contract: contract,
            expected_code_hash: Some(code_hash),
            state_root_slot: [0x01; 32],
            batch_height_slot: [0x02; 32],
            proof_model: RollupProofModel::ValidityProof {
                verifier_program_commitment: program,
                program_commitment_slot: Some([0x03; 32]),
            },
            da_binding: RollupDaBinding::ParentL1,
        };
        let economics = IntakeState::conservative_economics(1_000_000);
        let request = |spec: RollupDomainSpec| RollupRegistrationRequest {
            spec,
            economics,
            bond_atoms: economics.required_bond_atoms(),
            poster,
        };

        // An optimistic rollup needs its parent's clock; "testnet" has none.
        let mut optimistic = spec.clone();
        optimistic.proof_model = RollupProofModel::OptimisticFaultProof {
            proposal_timestamp_slot: [0x03; 32],
            challenge_window_secs: 604_800,
        };
        let before = state.get_balance(&poster);
        assert!(execute_external_domain_tx(
            &mut state,
            &ctx(poster),
            &ExternalDomainTx::RegisterRollup(Box::new(request(optimistic))),
        )
        .is_err());
        assert_eq!(
            state.get_balance(&poster),
            before,
            "a refusal moves nothing"
        );
        // A rollup whose parent is not a registered domain is refused.
        let mut orphan = spec.clone();
        orphan.parent_domain = DomainKey([0x5E; 32]);
        assert!(execute_external_domain_tx(
            &mut state,
            &ctx(poster),
            &ExternalDomainTx::RegisterRollup(Box::new(request(orphan))),
        )
        .is_err());

        execute_external_domain_tx(
            &mut state,
            &ctx(poster),
            &ExternalDomainTx::RegisterRollup(Box::new(request(spec.clone()))),
        )
        .expect("the rollup registers");
        let key = spec.domain_key();
        assert_eq!(state.get_balance(&poster), before - bond());

        let proof = RollupStateProofSubmission {
            rollup_domain: key,
            l1_height: 128,
            account_proof: account,
            state_root_proof: storage.clone(),
            batch_height_proof: storage.clone(),
            model_slot_proof: storage,
            data_commitment_proof: Vec::new(),
            da_height: None,
            submitter: prover,
        };
        // Carried in someone else's name.
        assert_eq!(
            execute_external_domain_tx(
                &mut state,
                &ctx(poster),
                &ExternalDomainTx::SubmitRollupStateProof(Box::new(proof.clone())),
            ),
            Err(ExternalDomainTxError::SubmitterIsNotSender)
        );
        // A parent height the parent never attested.
        let unattested = RollupStateProofSubmission {
            l1_height: 129,
            ..proof.clone()
        };
        assert!(execute_external_domain_tx(
            &mut state,
            &ctx(prover),
            &ExternalDomainTx::SubmitRollupStateProof(Box::new(unattested)),
        )
        .is_err());
        execute_external_domain_tx(
            &mut state,
            &ctx(prover),
            &ExternalDomainTx::SubmitRollupStateProof(Box::new(proof.clone())),
        )
        .expect("the batch verifies against the parent's root");
        let row = state
            .settlement
            .external_intake
            .certified_rollup_row(&key)
            .expect("a row");
        assert!(row.both_established());
        assert_eq!(row.state_root, [0xB1; 32]);
        assert_eq!(row.l2_height, 777);
        assert!(!row.composed_finality.slashable_backing);
        let catalog = UniversalDomainCatalog::from_chain_state(&state);
        assert!(catalog
            .list()
            .into_iter()
            .any(|d| d.name == "Rollup-zk-rollup"
                && d.capabilities
                    .contains(&DomainCapability::OutputComposition)));

        // Once the parent asks for a quorum, one prover's word at that height
        // carries nothing further.
        {
            let mut asked = state.clone();
            let intake = &mut asked.settlement.external_intake;
            let second = addr(0x73);
            intake
                .bond_prover(&parent_key, second, economics.required_bond_atoms())
                .expect("a second prover");
            intake
                .set_quorum_policy(&parent_key, QuorumPolicy::strict(2, 3))
                .expect("a rule");
            assert!(matches!(
                intake.submit_rollup_state_proof(&proof),
                Err(IntakeError::UnattestedParentL1Height { .. })
            ));
        }
        // A parent root shown false takes the row built on it along.
        {
            let mut refuted = state.clone();
            let challenger = addr(42);
            refuted.add_balance(&challenger, 10_000);
            execute_external_domain_tx(
                &mut refuted,
                &ctx(challenger),
                &ExternalDomainTx::ChallengeContradiction(Box::new(evidence(
                    challenger, 128, [0xBB; 32],
                ))),
            )
            .expect("the parent's root is refuted");
            let rollup = refuted
                .settlement
                .external_intake
                .rollup_domains
                .get(&key)
                .expect("registered");
            assert!(rollup.latest_row().is_none());
            assert!(!rollup.has_established_row());
        }

        // Only the poster retires it, and the deposit comes back.
        assert!(execute_external_domain_tx(
            &mut state,
            &ctx(prover),
            &ExternalDomainTx::RetireRollup { domain: key },
        )
        .is_err());
        execute_external_domain_tx(
            &mut state,
            &ctx(poster),
            &ExternalDomainTx::RetireRollup { domain: key },
        )
        .expect("the poster retires the rollup");
        assert_eq!(state.get_balance(&poster), before);
        assert!(state
            .settlement
            .external_intake
            .certified_rollup_row(&key)
            .is_none());
    }

    /// The chain is the world's, not its first registrant's: retired and paid
    /// out, its name is free. The offences judged before stay judged.
    #[test]
    fn a_retired_chain_is_registered_anew_once_its_bonds_are_out() {
        let (mut state, key, poster) = registered();
        let (idle, newcomer) = (addr(13), addr(14));
        for who in [idle, newcomer] {
            state.add_balance(&who, bond() * 2);
        }
        let bonding = ExternalDomainTx::BondProver {
            domain: key,
            bond_atoms: u128::from(bond()),
        };
        execute_external_domain_tx(&mut state, &ctx(idle), &bonding).expect("bonds");
        let rule = ExternalDomainTx::SetQuorumPolicy {
            domain: key,
            policy: QuorumPolicy::strict(2, 2),
        };
        execute_external_domain_tx(&mut state, &ctx(poster), &rule).expect("a rule");
        let total = held(&state, &[poster, idle, newcomer]);
        let faulted = |state: &AccountState| {
            let registry = &state.settlement.external_intake.registry;
            let record = &registry.domain(&key).expect("domain").record;
            let faults = record.history.iter();
            faults.filter(|e| e.to == DomainState::Faulted).count()
        };
        state
            .settlement
            .external_intake
            .registry
            .mark_faulted(&key, "an offence")
            .expect("fault");
        let retire = ExternalDomainTx::Retire {
            domain: key,
            reason: "mine alone".into(),
        };
        execute_external_domain_tx(&mut state, &ctx(poster), &retire).expect("retires");

        let late = execute_external_domain_tx(&mut state, &ctx(newcomer), &bonding);
        assert!(late.is_err(), "a bond there would only hold the name");

        let again = ExternalDomainTx::Register(Box::new(request(newcomer)));
        let window = state.registry.params().unbonding_epochs;
        state.epoch_index += window - 1;
        release_retired_bonds(&mut state);
        assert_eq!(held(&state, &[poster, idle, newcomer]), total);
        let taken = execute_external_domain_tx(&mut state, &ctx(newcomer), &again);
        assert!(taken.is_err(), "bonds still answer for the old one");

        // The idle prover never comes for its bond, and holds nobody up.
        state.epoch_index += 1;
        release_retired_bonds(&mut state);
        assert!(state.external_bond_escrow.is_empty());
        assert_eq!(state.get_balance(&idle), bond() * 2);
        assert_eq!(held(&state, &[poster, idle, newcomer]), total);
        execute_external_domain_tx(&mut state, &ctx(newcomer), &again).expect("the name is free");
        assert_eq!(faulted(&state), 1, "what was judged stays judged");
        let intake = &state.settlement.external_intake;
        assert_eq!(intake.entries[&key].registrant, newcomer);
        assert!(intake.quorum.policy_of(&key).is_none(), "the old rule");
        let shown = ExternalDomainTx::SubmitEvidence(Box::new(evidence(newcomer, 128, [1; 32])));
        execute_external_domain_tx(&mut state, &ctx(newcomer), &shown).expect("it serves");
    }

    #[test]
    fn a_faulted_chain_its_registrant_left_behind_is_retired_by_anybody() {
        let (mut state, key, _) = registered();
        let stranger = addr(14);
        let retire = ExternalDomainTx::Retire {
            domain: key,
            reason: "nobody answers".into(),
        };
        let intake = &mut state.settlement.external_intake;
        intake.on_block_committed(ABANDONED_AFTER_BLOCKS * 2);
        let refused = |state: &mut AccountState| {
            execute_external_domain_tx(state, &ctx(stranger), &retire)
                == Err(ExternalDomainTxError::NotTheRegistrant)
        };
        assert!(refused(&mut state), "a serving domain is its registrant's");
        let intake = &mut state.settlement.external_intake;
        intake
            .registry
            .mark_faulted(&key, "a dispute")
            .expect("fault");
        intake.on_block_committed(ABANDONED_AFTER_BLOCKS * 3 - 1);
        assert!(refused(&mut state), "its registrant still has time");
        let intake = &mut state.settlement.external_intake;
        intake.on_block_committed(ABANDONED_AFTER_BLOCKS * 3);
        execute_external_domain_tx(&mut state, &ctx(stranger), &retire).expect("nobody answered");
    }

    /// A registrant cannot end a dispute, or an isolation, by leaving.
    #[test]
    fn a_stopped_chain_stays_stopped_when_it_is_retired() {
        for (state_of_chain, serves) in [
            (DomainState::Active, true),
            (DomainState::Faulted, false),
            (DomainState::QuantumIsolated, false),
        ] {
            let (mut state, key, poster) = registered();
            let fact = with_a_bound_domain(&mut state, 91, &key);
            let registry = &mut state.settlement.external_intake.registry;
            registry.domain_mut(&key).expect("domain").record.state = state_of_chain;
            let retire = ExternalDomainTx::Retire {
                domain: key,
                reason: "leaving".into(),
            };
            execute_external_domain_tx(&mut state, &ctx(poster), &retire).expect("retires");
            let usable = state.settlement.usable_fact(&fact, 5).is_ok();
            assert_eq!(usable, serves, "{state_of_chain:?}");
        }
    }

    /// The sample a domain registered with is of the format its fork ended.
    #[test]
    fn a_domain_that_forked_comes_back_from_a_fault() {
        use crate::cross_domain::external::intake::FORK_SCHEDULE_CHALLENGE_WINDOW_BLOCKS as WINDOW;
        let poster = addr(9);
        let (mut state, key) = registered_for_forks(request(poster), 16, 20);
        execute_external_domain_tx(&mut state, &ctx(poster), &fork(key, 500, 10)).expect("queued");
        let mut height = 20 + WINDOW;
        let intake = &mut state.settlement.external_intake;
        intake.on_block_committed(height);
        let versions = &intake.registry.domain(&key).expect("domain").versions;
        assert_eq!(
            versions.window(2).and_then(|w| w.sunset_height),
            Some(510),
            "the fork is in force"
        );
        intake
            .registry
            .mark_faulted(&key, "a dispute")
            .expect("fault");
        height += crate::cross_domain::external::intake_guard::BASE_COOLDOWN_BLOCKS;
        intake.on_block_committed(height);
        let readmit = ExternalDomainTx::Readmit {
            domain: key,
            reason: "the dispute is over".into(),
        };
        execute_external_domain_tx(&mut state, &ctx(poster), &readmit).expect("it comes back");
    }

    /// The people, domains and clock of one random history of the external
    /// domain doors.
    struct ExternalHistory {
        state: AccountState,
        people: Vec<Address>,
        networks: Vec<&'static str>,
        seed: u64,
        /// The transactions accepted, by kind.
        accepted: std::collections::BTreeMap<String, u32>,
    }

    impl ExternalHistory {
        fn new(seed: u64) -> Self {
            let mut state = AccountState::new();
            let people: Vec<Address> = (1..=6).map(addr).collect();
            for who in &people {
                state.add_balance(who, bond() * 30);
            }
            let networks = vec!["testnet", "second", "third"];
            for network in &networks {
                let AdapterSpec::EthereumSync {
                    committee: Some(committee),
                    ..
                } = spec()
                else {
                    panic!("the fixture spec pins a committee");
                };
                state
                    .settlement
                    .external_intake
                    .pin_ethereum_committee(*network, committee);
            }
            Self {
                state,
                people,
                networks,
                seed,
                accepted: std::collections::BTreeMap::new(),
            }
        }

        fn draw(&mut self, below: u64) -> u64 {
            self.seed = self.seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            (z ^ (z >> 31)) % below
        }

        fn pick<T: Copy>(&mut self, of: &[T]) -> T {
            let n = self.draw(of.len() as u64);
            of[usize::try_from(n).expect("small")]
        }

        fn shown(&mut self, network: &str, by: Address, height: u64) -> RawConsensusEvidence {
            let root = [self.pick(&[0xaa, 0xaa, 0xaa, 0xbb, 0xcc]); 32];
            Self::on_network(evidence(by, height, root), network)
        }

        /// The fixture spec for another network.
        fn spec_of(network: &str) -> AdapterSpec {
            let mut spec = spec();
            if let AdapterSpec::EthereumSync { network: n, .. } = &mut spec {
                *n = network.to_string();
            }
            spec
        }

        fn on_network(mut shown: RawConsensusEvidence, network: &str) -> RawConsensusEvidence {
            shown.adapter = Self::spec_of(network).build(None, None).descriptor().id;
            shown.network = network.to_string();
            shown
        }

        fn key_of(network: &str) -> DomainKey {
            let adapter = Self::spec_of(network).build(None, None).descriptor().id;
            DomainKey::from_parts(&adapter, network)
        }

        fn registration(&mut self, network: &'static str, poster: Address) -> RegistrationRequest {
            let mut request = request(poster);
            request.spec = Self::spec_of(network);
            request.golden = Self::on_network(request.golden, network);
            request.versions = VersionPolicy::single(request.golden.adapter, 2, 16);
            request.bond_atoms += u128::from(self.draw(3));
            request
        }

        fn rollup(&mut self, parent: DomainKey) -> super::super::rollup_l1::RollupDomainSpec {
            use crate::cross_domain::external::rollup_l1::{
                RollupDaBinding, RollupDomainSpec, RollupProofModel,
            };
            RollupDomainSpec {
                rollup_network: self.pick(&["r1", "r2"]).to_string(),
                parent_domain: parent,
                l1_rollup_contract: [0x31; 20],
                expected_code_hash: None,
                state_root_slot: [0x01; 32],
                batch_height_slot: [0x02; 32],
                proof_model: RollupProofModel::ValidityProof {
                    verifier_program_commitment: [0x99; 32],
                    program_commitment_slot: None,
                },
                da_binding: RollupDaBinding::ParentL1,
            }
        }

        fn write(&mut self) -> (Address, ExternalDomainTx) {
            let mut who = self.pick(&self.people.clone());
            let network = self.pick(&self.networks.clone());
            let domain = Self::key_of(network);
            if self.draw(3) == 0 {
                let entries = &self.state.settlement.external_intake.entries;
                who = entries.get(&domain).map_or(who, |entry| entry.registrant);
            }
            // Heights a few apart, so that two people speak of the same one.
            let height = 64 + 32 * self.draw(6);
            let tx = match self.draw(44) {
                0..=2 => ExternalDomainTx::Register(Box::new(self.registration(network, who))),
                3..=12 => {
                    ExternalDomainTx::SubmitEvidence(Box::new(self.shown(network, who, height)))
                }
                13..=17 => ExternalDomainTx::BondProver {
                    domain,
                    bond_atoms: u128::from(bond() - 1 + self.draw(4)),
                },
                18..=19 => ExternalDomainTx::Readmit {
                    domain,
                    reason: self.pick(&["the dispute is over", " "]).to_string(),
                },
                20 => fork(domain, 500 + self.draw(600), self.draw(20)),
                21..=22 => {
                    let seats = self.pick(&[1, 2, 3, 5]);
                    ExternalDomainTx::SetQuorumPolicy {
                        domain,
                        policy: QuorumPolicy::strict(seats / 2 + 1, seats),
                    }
                }
                23..=25 => ExternalDomainTx::ChallengeContradiction(Box::new(
                    self.shown(network, who, height),
                )),
                26 => {
                    ExternalDomainTx::ChallengeAncestry(Box::new(self.shown(network, who, height)))
                }
                27..=29 => ExternalDomainTx::Unbond { domain },
                30..=33 => ExternalDomainTx::Withdraw { domain },
                34 if self.draw(3) == 0 => ExternalDomainTx::Retire {
                    domain,
                    reason: "done".to_string(),
                },
                34 | 35 => {
                    let height = 500 + 32 * self.draw(40);
                    let refuting_evidence = self.shown(network, who, height);
                    ExternalDomainTx::ChallengeScheduledFork(Box::new(ScheduledForkChallenge {
                        domain,
                        refuting_evidence,
                        challenger: who,
                    }))
                }
                36..=37 => ExternalDomainTx::RegisterRollup(Box::new(
                    crate::cross_domain::external::rollup_l1::RollupRegistrationRequest {
                        spec: self.rollup(domain),
                        economics: IntakeState::conservative_economics(1_000_000),
                        bond_atoms: u128::from(bond() + self.draw(3)),
                        poster: who,
                    },
                )),
                38..=39 => ExternalDomainTx::RetireRollup {
                    domain: self.rollup(domain).domain_key(),
                },
                40..=41 => fork(domain, 500 + self.draw(600), self.draw(20)),
                _ => ExternalDomainTx::Readmit {
                    domain,
                    reason: "again".to_string(),
                },
            };
            (who, tx)
        }

        fn apply(&mut self, who: Address, tx: &ExternalDomainTx) -> bool {
            let before = self.state.clone();
            let outcome = execute_external_domain_tx(&mut self.state, &ctx(who), tx);
            if let Err(refused) = &outcome {
                let (now, then) = (&self.state, &before);
                assert_eq!(
                    now.settlement.external_intake, then.settlement.external_intake,
                    "refused ({refused}) and still written: {tx:?}"
                );
                assert_eq!(now.settlement.root(), then.settlement.root());
                assert_eq!(now.external_bond_escrow, then.external_bond_escrow);
                assert_eq!(now.burned_total, then.burned_total);
                for who in &self.people {
                    assert_eq!(now.get_balance(who), then.get_balance(who));
                }
                return false;
            }
            let debug = format!("{tx:?}");
            let mut kind = debug.split([' ', '(', '{']).next().unwrap_or_default();
            if let ExternalDomainTx::Register(request) = tx {
                let key = Self::key_of(request.spec.network());
                if before.settlement.external_intake.entries.contains_key(&key) {
                    kind = "RegisterAgain";
                }
            }
            *self.accepted.entry(kind.to_string()).or_default() += 1;
            true
        }

        /// What each person holds in escrow is what their bonds say.
        fn check(&self, supply: u128) {
            let state = &self.state;
            assert_eq!(
                state.total_bud_committed() + u128::from(state.burned_total),
                supply
            );
            let intake = &state.settlement.external_intake;
            for who in &self.people {
                let bonded: u128 = intake
                    .entries
                    .keys()
                    .filter_map(|key| intake.registry.domain(key)?.provers.get(who))
                    .map(|bond| bond.live_atoms())
                    .sum();
                let posted: u128 = intake
                    .rollup_domains
                    .values()
                    .filter(|entry| entry.poster == *who)
                    .map(|entry| entry.bond_atoms)
                    .sum();
                let escrow = state.external_bond_escrow.get(who).copied().unwrap_or(0);
                assert_eq!(u128::from(escrow), bonded + posted, "{who}");
            }
        }

        /// Everybody leaves, and nothing stays behind.
        fn close(&mut self, height: u64) {
            let keys: Vec<DomainKey> = {
                let intake = &self.state.settlement.external_intake;
                intake.entries.keys().copied().collect()
            };
            let rollups: Vec<(DomainKey, Address)> = {
                let intake = &self.state.settlement.external_intake;
                let rows = intake.rollup_domains.iter();
                rows.map(|(key, entry)| (*key, entry.poster)).collect()
            };
            for (domain, poster) in rollups {
                assert!(self.apply(poster, &ExternalDomainTx::RetireRollup { domain }));
            }
            for domain in &keys {
                let registrant = self.state.settlement.external_intake.entries[domain].registrant;
                self.apply(
                    registrant,
                    &ExternalDomainTx::Retire {
                        domain: *domain,
                        reason: "closing".to_string(),
                    },
                );
            }
            self.state.epoch_index += self.state.registry.params().unbonding_epochs;
            let intake = &mut self.state.settlement.external_intake;
            intake.on_block_committed(
                height + 2 * crate::cross_domain::external::ROUND_RETENTION_BLOCKS,
            );
            release_retired_bonds(&mut self.state);
            assert!(
                self.state.external_bond_escrow.is_empty(),
                "a bond nobody can take out: {:?}",
                self.state.external_bond_escrow
            );
        }
    }

    /// Bonds, exits, disputes, forks, readmissions and rollups in any order
    /// keep every atom: the escrow is what the bonds say, a refusal writes
    /// nothing, and once everybody left the escrow is empty.
    #[test]
    fn a_random_history_of_external_domains_keeps_every_bond() {
        let steps: u64 = std::env::var("HISTORY_STEPS")
            .ok()
            .and_then(|steps| steps.parse().ok())
            .unwrap_or(1_000);
        let mut accepted = std::collections::BTreeMap::<String, u32>::new();
        for seed in 1..=8 {
            let mut history = ExternalHistory::new(crate::tests::random_history::salt() ^ seed);
            let supply = history.state.total_bud_committed();
            let mut height = 1;
            for _ in 0..steps {
                let (who, tx) = history.write();
                history.apply(who, &tx);
                if history.draw(3) == 0 {
                    height += history.pick(&[1, 1, 1, 5, 20, 120]);
                    let intake = &mut history.state.settlement.external_intake;
                    intake.on_block_committed(height);
                    history.state.epoch_index += history.pick(&[0, 1, 1, 60]);
                    release_retired_bonds(&mut history.state);
                }
                history.check(supply);
            }
            history.close(height);
            history.check(supply);
            for (kind, n) in history.accepted {
                *accepted.entry(kind).or_default() += n;
            }
        }
        let kinds = [
            "Register",
            "RegisterAgain",
            "SubmitEvidence",
            "BondProver",
            "Readmit",
            "ScheduleFork",
            "SetQuorumPolicy",
            "ChallengeContradiction",
            "Unbond",
            "Withdraw",
            "Retire",
            "ChallengeScheduledFork",
            "RegisterRollup",
            "RetireRollup",
        ];
        for kind in kinds {
            assert!(
                accepted.contains_key(kind),
                "no {kind} was accepted: {accepted:?}"
            );
        }
    }
}
