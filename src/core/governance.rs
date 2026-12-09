use crate::core::address::Address;
use crate::core::constitution::{ConstitutionParameter, ConstitutionRegistry};
use crate::registry::params::RegistryParams;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Accepted parameter proposals activate after this delay.
pub const GOVERNANCE_PARAMETER_ACTIVATION_DELAY_EPOCHS: u64 = 10;

/// Activation delay for proposals that change what the chain enforces about
/// itself, rather than a tunable number.
///
/// Longer than the parameter delay because the blast radius is larger: an
/// encryption policy, a constitution parameter or an unfrozen domain changes
/// the rules other checks are written against, and an operator who disagrees
/// needs time to react before it takes effect.
pub const GOVERNANCE_POLICY_ACTIVATION_DELAY_EPOCHS: u64 = 20;

/// Activation delay for version-upgrade proposals: a new lane kind, a
/// classical cut-off or a protocol version needs a client release to reach
/// the operators before it takes effect.
/// WIRING: the dual-lane decision rule reads it when version upgrades activate on the live chain.
pub const GOVERNANCE_UPGRADE_ACTIVATION_DELAY_EPOCHS: u64 = 40;

/// Activation delay for proposals that take stake or verifier standing away
/// from a specific account.
///
/// Shorter than the policy delay: slashing evidence is time-sensitive, and a
/// long window lets a proven equivocator keep signing. Still non-zero, because
/// a governance slash names one account and the accused needs a window in
/// which the decision can be seen and contested.
pub const GOVERNANCE_TARGETED_ACTION_DELAY_EPOCHS: u64 = 5;

/// The longest external network name an anchor vote may install.
///
/// The name is a key in a consensus map, so it is bounded at proposal time.
///
/// WIRING: pub so a `PinExternalAnchor` proposer and this file's own proposal
/// validation (and its tests) share one declared limit instead of each
/// hand-copying the same magic number; the production check is the
/// `network.len()` comparison a few lines below, in this file.
pub const MAX_PINNED_NETWORK_BYTES: usize = 64;

/// A zero activation delay is not a timelock.
///
/// Enforced at compile time rather than in a test: a test asserting on
/// constants is a constant assertion, and the point is that nobody can set one
/// of these to zero in the first place. Two 2026 incidents turned on exactly
/// this value being zero when it mattered.
const _: () = {
    assert!(GOVERNANCE_PARAMETER_ACTIVATION_DELAY_EPOCHS > 0);
    assert!(GOVERNANCE_POLICY_ACTIVATION_DELAY_EPOCHS > 0);
    assert!(GOVERNANCE_TARGETED_ACTION_DELAY_EPOCHS > 0);
    // A rule that changes what the chain enforces waits longer than one that
    // moves a number.
    assert!(
        GOVERNANCE_POLICY_ACTIVATION_DELAY_EPOCHS > GOVERNANCE_PARAMETER_ACTIVATION_DELAY_EPOCHS
    );
};

/// How long an accepted proposal of this kind waits before it can be applied.
///
/// Exhaustive on purpose: a new `ProposalType` will not compile until someone
/// decides which delay it belongs in. The previous code used
/// `matches!(.., ParameterUpdate(..))`, so every variant added after it
/// silently inherited a zero delay.
#[must_use]
pub const fn activation_delay_epochs(p_type: &ProposalType) -> u64 {
    match p_type {
        // Tunable numbers and parameter strings.
        ProposalType::ChangeBaseFee(_)
        | ProposalType::ChangeBlockReward(_)
        | ProposalType::BnsSetBaseCost { .. }
        | ProposalType::ParameterUpdate(_, _)
        | ProposalType::SetLaneParameter { .. }
        | ProposalType::SetWitnessArchiveParameters { .. } => {
            GOVERNANCE_PARAMETER_ACTIVATION_DELAY_EPOCHS
        }

        // Rules the rest of the system is written against.
        ProposalType::VerifyHubApp { .. }
        | ProposalType::SetEncryptionPolicy(_)
        | ProposalType::SetConstitutionParameter(_)
        | ProposalType::UnfreezeConsensusDomain { .. }
        | ProposalType::ResetConsensusDomainTip { .. }
        | ProposalType::PoaAddAdmin { .. }
        | ProposalType::PinExternalAnchor { .. }
        | ProposalType::SetBridgeCeiling { .. }
        | ProposalType::BnsSetPrimarySellers { .. }
        | ProposalType::SetSchemeStatus { .. }
        | ProposalType::SetMinimumPolicyRule(_)
        | ProposalType::SetEvidenceMode { .. }
        | ProposalType::ActivateProofParameterSet { .. } => {
            GOVERNANCE_POLICY_ACTIVATION_DELAY_EPOCHS
        }

        // Version upgrades: a client change has to reach the operators.
        ProposalType::RegisterNativeLaneKind { .. }
        | ProposalType::SetClassicalCutoff { .. }
        | ProposalType::UpgradeProtocolVersion(_) => GOVERNANCE_UPGRADE_ACTIVATION_DELAY_EPOCHS,

        // Actions aimed at one account.
        ProposalType::SlashValidator { .. }
        | ProposalType::WhitelistVerifier { .. }
        | ProposalType::DewhitelistVerifier { .. }
        | ProposalType::PoaRemoveAdmin { .. }
        | ProposalType::FreezePoaAccount { .. }
        | ProposalType::UnfreezePoaAccount { .. } => GOVERNANCE_TARGETED_ACTION_DELAY_EPOCHS,
    }
}

/// Minimal on-chain governance is parameter-only and whitelist-bound.
pub const GOVERNANCE_PARAMETER_WHITELIST: &[&str] = &[
    "min_stake",
    "unbonding_epochs",
    "double_sign_slash_ratio_fixed",
    "liveness_slash_ratio_fixed",
    "malicious_slash_ratio_fixed",
    "bridge_relayer_fee_ppm",
    "bridge_relayer_min_fee",
    "max_invalid_votes_per_epoch",
    "transfer_fee_ppm",
    "swap_fee_ppm",
    "bridge_fee_ppm",
    "app_fee_share_ppm",
    "ai_model_register_fee",
    "liveness_slashing_enabled",
];

#[must_use]
pub fn is_governance_parameter_whitelisted(key: &str) -> bool {
    GOVERNANCE_PARAMETER_WHITELIST.contains(&key)
}

/// Performs the requested operation.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn validate_governance_parameter_update(key: &str, value: &str) -> Result<(), String> {
    if !is_governance_parameter_whitelisted(key) {
        return Err(format!("governance parameter is not whitelisted: {key}"));
    }

    let mut params = RegistryParams::default();
    match key {
        "min_stake" => {
            params.min_stake = value
                .parse::<u64>()
                .map_err(|e| format!("invalid min_stake: {e}"))?;
        }
        "unbonding_epochs" => {
            params.unbonding_epochs = value
                .parse::<u64>()
                .map_err(|e| format!("invalid unbonding_epochs: {e}"))?;
        }
        "double_sign_slash_ratio_fixed" => {
            params.double_sign_slash_ratio_fixed = value
                .parse::<u64>()
                .map_err(|e| format!("invalid double_sign_slash_ratio_fixed: {e}"))?;
        }
        "liveness_slash_ratio_fixed" => {
            params.liveness_slash_ratio_fixed = value
                .parse::<u64>()
                .map_err(|e| format!("invalid liveness_slash_ratio_fixed: {e}"))?;
        }
        "bridge_relayer_fee_ppm" => {
            params.bridge_relayer_fee_ppm = value
                .parse()
                .map_err(|e| format!("invalid bridge_relayer_fee_ppm: {e}"))?;
        }
        "bridge_relayer_min_fee" => {
            params.bridge_relayer_min_fee = value
                .parse()
                .map_err(|e| format!("invalid bridge_relayer_min_fee: {e}"))?;
        }
        "max_invalid_votes_per_epoch" => {
            params.max_invalid_votes_per_epoch = value
                .parse::<u64>()
                .map_err(|e| format!("invalid max_invalid_votes_per_epoch: {e}"))?;
        }
        "transfer_fee_ppm" => {
            params.transfer_fee_ppm = value
                .parse::<u64>()
                .map_err(|e| format!("invalid transfer_fee_ppm: {e}"))?;
        }
        "swap_fee_ppm" => {
            params.swap_fee_ppm = value
                .parse::<u64>()
                .map_err(|e| format!("invalid swap_fee_ppm: {e}"))?;
        }
        "bridge_fee_ppm" => {
            params.bridge_fee_ppm = value
                .parse::<u64>()
                .map_err(|e| format!("invalid bridge_fee_ppm: {e}"))?;
        }
        "app_fee_share_ppm" => {
            params.app_fee_share_ppm = value
                .parse::<u64>()
                .map_err(|e| format!("invalid app_fee_share_ppm: {e}"))?;
        }
        "malicious_slash_ratio_fixed" => {
            params.malicious_slash_ratio_fixed = value
                .parse::<u64>()
                .map_err(|e| format!("invalid malicious_slash_ratio_fixed: {e}"))?;
        }
        "ai_model_register_fee" => {
            params.ai_model_register_fee = value
                .parse::<u64>()
                .map_err(|e| format!("invalid ai_model_register_fee: {e}"))?;
        }
        "liveness_slashing_enabled" => {
            params.liveness_slashing_enabled = parse_governance_bool(key, value)?;
        }
        // The whitelist is checked above, but a name added there and not
        // here must refuse the proposal rather than take the node down inside
        // `create_proposal` (that is how `ai_model_register_fee` panicked).
        other => return Err(format!("governance parameter has no validator: {other}")),
    }
    params.validate()
}

/// Governance parameter values travel as strings; a switch accepts exactly
/// `true` or `false`. Any other spelling is refused rather than being read as
/// off, so a mistyped activation cannot pass a vote as a no-op.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn parse_governance_bool(key: &str, value: &str) -> Result<bool, String> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(format!(
            "invalid {key}: expected true or false, got {other:?}"
        )),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ProposalType {
    ChangeBaseFee(u64),
    ChangeBlockReward(u64),
    SlashValidator {
        address: Address,
        /// Hash of the slashing evidence that proves misbehavior.
        /// Governance slash now requires cryptographic proof, not just a vote.
        evidence_hash: [u8; 32],
    },
    ParameterUpdate(String, String),
    /// Whitelist a verifier via governance vote.
    /// Enables decentralized, vote-based verifier onboarding.
    WhitelistVerifier {
        address: Address,
    },
    /// Remove a verifier from the whitelist.
    DewhitelistVerifier {
        address: Address,
    },
    /// DAO-managed encryption parameters for Pollen/B.U.D.
    /// This is parameter-only governance: no decrypt/key/read override exists.
    SetEncryptionPolicy(crate::pollen::EncryptionPolicy),
    /// Constitution Engine parameter update. Hard guardrails are
    /// Validated fail-closed and cannot be weakened by governance.
    SetConstitutionParameter(ConstitutionParameter),
    /// Governance-controlled domain unfreeze
    /// - `domain_id`: target consensus domain to unfreeze
    /// - `expected_validator_set_hash`: 32-byte hash that must match current domain's `validator_set_hash` (anti-grind / anti-replay binding)
    /// - `justification_hash`: hash of frozen reason / evidence reference (e.g., hash of audit report / governance forum post)
    ///
    /// Anti-replay: proposal id itself is unique and executed only once (Passed->Executed).
    /// Award the governance verification badge to a `budlum.xyz` app.
    ///
    /// Distinct from `AppRegistryAttestApp`, which is the developer's own
    /// ownership claim. This one is the audited badge, and it moves only
    /// through a vote because the whole point of `verified` is that somebody
    /// other than the developer stood behind it.
    ///
    /// `AppRecord.verified` was hashed into the state root from the start and
    /// no path could set it, so it was permanently false. This is the path.
    /// The proposal binds the reviewed snapshot: the developer address, the
    /// manifest id and the website-url hash that voters evaluated. A passed
    /// vote may not be retargeted to different content (CWE-345).
    VerifyHubApp {
        app_id: u64,
        developer: crate::core::address::Address,
        manifest_id: Option<crate::storage::content_id::ContentId>,
        website_url_hash: [u8; 32],
    },
    UnfreezeConsensusDomain {
        domain_id: u32,
        expected_validator_set_hash: [u8; 32],
        justification_hash: [u8; 32],
    },
    /// Install or replace the trust anchor an external-domain adapter family
    /// verifies against, for one external network.
    ///
    /// The adapters that check another chain's finality cannot take the
    /// validator set, sync committee or checkpoint from the evidence: a
    /// submitter that supplies its own anchor has signed nothing but its own
    /// claim. The anchor is therefore consensus state - it is inside
    /// `external_intake_root` - and a block is the only thing that may move it.
    /// Before this variant existed, the four anchor maps had no writer outside
    /// the crate's tests, so every anchored adapter was closed forever and
    /// "governance pins the committee" named a vote nobody could cast.
    ///
    /// `expected_previous` is the digest of the anchor the vote replaces
    /// (`None` for a slot that must be empty), the same anti-retargeting shape
    /// as [`Self::UnfreezeConsensusDomain`]: a vote taken against one
    /// checkpoint cannot activate onto its successor.
    ///
    /// `justification_hash` names the audit trail - the ceremony transcript,
    /// the checkpoint's explorer URL, the pinned set's height - because an
    /// anchor is the one value in this system that is trusted rather than
    /// proved, and a trusted value needs a published reason.
    PinExternalAnchor {
        network: String,
        anchor: crate::cross_domain::external::intake::PinnedExternalAnchor,
        expected_previous: Option<[u8; 32]>,
        justification_hash: [u8; 32],
    },
    /// Bootstrap or extend a `PoA` domain's admin set.
    /// Governance is the trust root: the first admin of a domain arrives
    /// here, never through a transaction that appoints itself.
    PoaAddAdmin {
        domain_id: u32,
        admin: Address,
    },
    /// Remove a `PoA` domain's admin by governance decision. This
    /// is the only path that may take the last admin - the admin door
    /// refuses it, because unpermissioning a domain is a governance act.
    PoaRemoveAdmin {
        domain_id: u32,
        admin: Address,
    },
    /// Freeze an account on a `PoA` domain's compliance ledger (
    ///). Replaces the bare `bool` authority: the vote IS the
    /// authority, the named admin is the audit trail, and the domain kind
    /// is read from the domain record at application.
    FreezePoaAccount {
        domain_id: u32,
        admin: Address,
        address: Address,
        reason_hash: [u8; 32],
    },
    /// The reverse of [`Self::FreezePoaAccount`]: a freeze with
    /// no unfreeze is a life sentence handed out by a compliance screen.
    UnfreezePoaAccount {
        domain_id: u32,
        admin: Address,
        address: Address,
        reason_hash: [u8; 32],
    },
    /// Governance-approved rollback of a consensus domain's committed tip and
    /// pruning of proof claims strictly above `target_height`.
    ResetConsensusDomainTip {
        domain_id: u32,
        target_height: u64,
        target_hash: [u8; 32],
        justification_hash: [u8; 32],
    },
    /// Replace the authorized primary-seller address set for `.bud` marketplace
    /// `Primary` listings.
    BnsSetPrimarySellers {
        sellers: Vec<Address>,
    },
    /// Replace the `.bud` renewal base cost (`BnsRegistry::base_cost`).
    ///
    /// B12: there is no other door to this number. A sale price that only the
    /// genesis file can set is a price nobody can correct, and one that any
    /// account can set is no price at all. The action changes one field and
    /// touches no record: an existing registration keeps the term it paid for.
    BnsSetBaseCost {
        base_cost: u64,
    },
    /// Move a signature scheme one rung along its lifecycle. The scheme
    /// table refuses a step that skips a rung or disables the LDF domain.
    SetSchemeStatus {
        scheme: u16,
        /// `SchemeStatus::to_byte` of the target status.
        status: u8,
    },
    /// Replace the network minimum of account policies. The hash-family
    /// requirement cannot be dropped.
    SetMinimumPolicyRule(crate::ldf::policy::MinimumPolicyRule),
    /// Change one lane parameter inside its coded bounds.
    SetLaneParameter {
        param: crate::ldf::params::LaneParam,
        value: u64,
    },
    /// Move the epoch-evidence mode. A move to `Proven` carries the digests
    /// of its evidence, which the code checks.
    SetEvidenceMode {
        mode: crate::ldf::evidence_mode::LdfEvidenceMode,
        evidence: Option<crate::ldf::policy::ProvenEvidence>,
    },
    /// Record and activate a proof parameter set.
    ActivateProofParameterSet {
        set_id: u32,
        verifier_key_digest: [u8; 32],
    },
    /// Register a native lane kind. The hash family is derived from the
    /// scheme table; there is no declaration.
    RegisterNativeLaneKind {
        kind: u16,
        class: crate::ldf::policy::LaneKindClass,
        scheme: u16,
    },
    /// Decide the cut-off of a classical scheme (BLS12-381 or Ed25519).
    SetClassicalCutoff {
        scheme: u16,
        deprecated_epoch: u64,
        disabled_epoch: u64,
    },
    /// Upgrade the protocol version.
    UpgradeProtocolVersion(crate::ldf::policy::ProtocolUpgrade),
    /// Set the witness retention, the epoch-blob lifetime and the sample
    /// count together.
    SetWitnessArchiveParameters {
        retention_blocks: u64,
        epoch_blob_ttl_epochs: u64,
        sample_openings: u64,
    },
    /// Install or replace the bridge ceiling policy of a settlement domain.
    ///
    /// The ceiling is a network decision, so a vote is its only door: no
    /// transaction sender writes it. A bond already held behind the domain
    /// stays where it is; only the policy moves.
    SetBridgeCeiling {
        domain_id: u32,
        policy: crate::cross_domain::economic_guard::DomainCeilingPolicy,
        justification_hash: [u8; 32],
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ProposalStatus {
    Active,
    Passed,
    Failed,
    Executed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Proposal {
    pub id: u64,
    pub proposer: Address,
    pub p_type: ProposalType,
    pub start_epoch: u64,
    pub end_epoch: u64,
    pub votes_for: u64,     // Total stake voting FOR
    pub votes_against: u64, // Total stake voting AGAINST
    pub status: ProposalStatus,
    /// Address -> vote (true = for). Ordered because `GovernanceState::root`
    /// hashes the serialized proposals: a hash map would iterate in a
    /// per-process order and two nodes would disagree on the state root.
    pub voters: BTreeMap<Address, bool>,
    /// Vote-weight snapshot captured when each validator votes.
    #[serde(default)]
    pub voter_weights: BTreeMap<Address, u64>,
    /// Optional delayed activation epoch after a proposal passes.
    #[serde(default)]
    pub activation_epoch: Option<u64>,
    /// The two lanes' whole eligible weight when the proposal opened
    /// (signing lane, work lane). Moving stake later does not change the
    /// outcome.
    #[serde(default)]
    pub lane_totals: Option<(u64, u64)>,
    /// Work-lane bond voting for.
    #[serde(default)]
    pub work_votes_for: u64,
    /// Work-lane bond voting against.
    #[serde(default)]
    pub work_votes_against: u64,
}

/// Whether `yes` is at least two thirds of the lane's whole eligible weight
/// `total`. Abstaining counts as no: the denominator is never the turnout.
/// WIRING: the dual-lane approval threshold; the governance door calls it once both lanes vote on chain.
#[must_use]
pub fn two_thirds_of(yes: u64, total: u64) -> bool {
    u128::from(yes) * 3 >= u128::from(total) * 2
}

/// Whether `no` exceeds one third of the lane's whole eligible weight: the
/// proposal can no longer pass.
/// WIRING: the dual-lane veto threshold; the governance door calls it once both lanes vote on chain.
#[must_use]
pub fn more_than_a_third_of(no: u64, total: u64) -> bool {
    u128::from(no) * 3 > u128::from(total)
}

/// Stand-in bytes hashed when a governance record cannot be serialized.
///
/// Cannot fire for these derived-`Serialize` owned types. Kept non-panicking
/// because the call site computes a governance root shared by every node.
const GOVERNANCE_SERIALIZE_FAILED: &[u8] = b"budlum/serialize-failed/governance";

impl Proposal {
    #[must_use]
    pub fn new(
        id: u64,
        proposer: Address,
        p_type: ProposalType,
        start_epoch: u64,
        duration: u64,
    ) -> Self {
        Self {
            id,
            proposer,
            p_type,
            start_epoch,
            end_epoch: start_epoch + duration,
            votes_for: 0,
            votes_against: 0,
            status: ProposalStatus::Active,
            voters: BTreeMap::new(),
            voter_weights: BTreeMap::new(),
            activation_epoch: None,
            lane_totals: None,
            work_votes_for: 0,
            work_votes_against: 0,
        }
    }

    /// Record a work-lane validator's vote, weighted by its bond. An address
    /// votes once, in its own lane.
    ///
    /// # Errors
    ///
    /// When the proposal is closed, the window has ended or the address
    /// already voted.
    /// WIRING: the executor's governance-vote arm calls it once the work lane's bond registry is part of the account state; signing-lane votes take `add_vote`.
    pub fn add_work_vote(
        &mut self,
        voter: Address,
        bond: u64,
        vote_for: bool,
        current_epoch: u64,
    ) -> Result<(), String> {
        if self.status != ProposalStatus::Active {
            return Err("Proposal is not active".into());
        }
        if current_epoch >= self.end_epoch {
            return Err("Voting period has ended".into());
        }
        if self.voters.contains_key(&voter) {
            return Err("Already voted".into());
        }
        if vote_for {
            self.work_votes_for = self.work_votes_for.saturating_add(bond);
        } else {
            self.work_votes_against = self.work_votes_against.saturating_add(bond);
        }
        self.voters.insert(voter, vote_for);
        self.voter_weights.insert(voter, bond);
        Ok(())
    }

    #[must_use]
    pub fn activation_epoch(&self) -> u64 {
        self.activation_epoch.unwrap_or(self.end_epoch)
    }

    #[must_use]
    pub fn activation_ready(&self, current_epoch: u64) -> bool {
        current_epoch >= self.activation_epoch()
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn add_vote(
        &mut self,
        voter: Address,
        stake: u64,
        vote_for: bool,
        current_epoch: u64,
    ) -> Result<(), String> {
        if self.status != ProposalStatus::Active {
            return Err("Proposal is not active".into());
        }
        // Voting window closed after end_epoch (pairs with finalize gate).
        if current_epoch >= self.end_epoch {
            return Err("Voting period has ended".into());
        }
        if self.voters.contains_key(&voter) {
            return Err("Already voted".into());
        }

        if vote_for {
            self.votes_for = self.votes_for.saturating_add(stake);
        } else {
            self.votes_against = self.votes_against.saturating_add(stake);
        }
        self.voters.insert(voter, vote_for);
        self.voter_weights.insert(voter, stake);
        Ok(())
    }

    #[must_use]
    pub fn vote_weight_of(&self, voter: &Address) -> u64 {
        self.voter_weights.get(voter).copied().unwrap_or(0)
    }

    /// Reduce only the stake weight originally snapshotted for a voter.
    /// The address remains in `voters`, so moving/re-staking stake cannot vote twice.
    pub fn reduce_vote_weight(&mut self, voter: &Address, reduction: u64) {
        let Some(vote_for) = self.voters.get(voter).copied() else {
            return;
        };
        let current = self.voter_weights.get(voter).copied().unwrap_or(0);
        let applied = current.min(reduction);
        if applied == 0 {
            return;
        }
        if vote_for {
            self.votes_for = self.votes_for.saturating_sub(applied);
        } else {
            self.votes_against = self.votes_against.saturating_sub(applied);
        }
        self.voter_weights
            .insert(*voter, current.saturating_sub(applied));
    }

    /// Decide the proposal by the dual-lane rule (the same threshold and
    /// the same sets as finality):
    ///
    /// - accepted as soon as yes is at least two thirds of the whole
    ///   eligible weight in **both** lanes; the waiting period starts then;
    /// - rejected as soon as no exceeds one third in **either** lane;
    /// - expired (failed) once the voting window has ended.
    ///
    /// The totals are the snapshot taken when the proposal opened, when one
    /// was taken; otherwise the totals passed in.
    pub fn finalize(&mut self, signing_total: u64, work_total: u64, current_epoch: u64) {
        if self.status != ProposalStatus::Active {
            return;
        }
        let (total_a, total_b) = self.lane_totals.unwrap_or((signing_total, work_total));
        if more_than_a_third_of(self.votes_against, total_a)
            || more_than_a_third_of(self.work_votes_against, total_b)
        {
            self.status = ProposalStatus::Failed;
            return;
        }
        if two_thirds_of(self.votes_for, total_a) && two_thirds_of(self.work_votes_for, total_b) {
            self.status = ProposalStatus::Passed;
            if current_epoch < self.end_epoch {
                // Early close: the waiting period starts now.
                let delay = activation_delay_epochs(&self.p_type);
                self.activation_epoch = Some(current_epoch.saturating_add(delay));
            }
            return;
        }
        if current_epoch >= self.end_epoch {
            self.status = ProposalStatus::Failed;
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GovernanceState {
    pub proposals: Vec<Proposal>,
    pub next_proposal_id: u64,
    #[serde(default)]
    pub constitution: ConstitutionRegistry,
    /// Per-proposer current-epoch proposal count.
    /// Key: (`proposer_address`, epoch). Value: accepted proposals submitted.
    /// The next proposal costs `2^count` times base fee; old epochs are pruned.
    #[serde(default, with = "proposer_epoch_count_as_seq")]
    pub proposer_epoch_count: std::collections::BTreeMap<(Address, u64), u64>,
    /// Governance domain unfreezes drained inside committed block execution so
    /// replay, reorg, and rebuild commit the identical state root and re-apply
    /// them to `ConsensusDomainRegistry` and `QuarantineLedger`.
    #[serde(default)]
    pub applied_domain_unfreezes: Vec<crate::core::account::PendingDomainUnfreeze>,
    /// Slashing-report digests already consumed by an executed `SlashValidator`
    /// governance proposal, preventing one historical report from slashing a
    /// validator more than once.
    #[serde(default)]
    pub consumed_slash_evidence: std::collections::BTreeSet<[u8; 32]>,
    /// The decision-controlled LDF state: lane parameters, evidence mode,
    /// minimum policy rule, proof sets, lane kinds, classical cut-offs and
    /// the protocol version.
    #[serde(default)]
    pub ldf: crate::ldf::policy::LdfPolicyState,
}

mod proposer_epoch_count_as_seq {
    use super::Address;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::collections::BTreeMap;

    #[derive(Serialize, Deserialize)]
    struct Entry {
        proposer: Address,
        epoch: u64,
        count: u64,
    }

    pub fn serialize<S>(
        map: &BTreeMap<(Address, u64), u64>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let entries: Vec<Entry> = map
            .iter()
            .map(|((proposer, epoch), count)| Entry {
                proposer: *proposer,
                epoch: *epoch,
                count: *count,
            })
            .collect();
        entries.serialize(serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<BTreeMap<(Address, u64), u64>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let entries = Vec::<Entry>::deserialize(deserializer)?;
        Ok(entries
            .into_iter()
            .map(|entry| ((entry.proposer, entry.epoch), entry.count))
            .collect())
    }
}

impl GovernanceState {
    #[must_use]
    pub fn proposal_count(&self) -> usize {
        self.proposals.len()
    }

    #[must_use]
    pub fn active_proposal_count(&self) -> usize {
        self.proposals
            .iter()
            .filter(|proposal| proposal.status == ProposalStatus::Active)
            .count()
    }

    #[must_use]
    pub fn has_non_default_state(&self) -> bool {
        !self.proposals.is_empty()
            || self.next_proposal_id != 0
            || !self.proposer_epoch_count.is_empty()
            || self.constitution.has_non_default_updates()
            || !self.applied_domain_unfreezes.is_empty()
            || !self.consumed_slash_evidence.is_empty()
    }

    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_GOVERNANCE_STATE_V1");
        hasher.update(self.next_proposal_id.to_le_bytes());
        hasher.update(
            bincode::serialize(&self.proposals)
                .unwrap_or_else(|_| GOVERNANCE_SERIALIZE_FAILED.to_vec()),
        );
        hasher.update(self.constitution.root());
        hasher.update(
            bincode::serialize(&self.proposer_epoch_count)
                .unwrap_or_else(|_| GOVERNANCE_SERIALIZE_FAILED.to_vec()),
        );
        if !self.applied_domain_unfreezes.is_empty() {
            hasher.update(b"applied_domain_unfreeze_v1");
            hasher.update(
                bincode::serialize(&self.applied_domain_unfreezes)
                    .unwrap_or_else(|_| GOVERNANCE_SERIALIZE_FAILED.to_vec()),
            );
        }
        if !self.consumed_slash_evidence.is_empty() {
            hasher.update(b"consumed_slash_evidence_v1");
            for digest in &self.consumed_slash_evidence {
                hasher.update(digest);
            }
        }
        if !self.ldf.is_genesis() {
            hasher.update(b"ldf_policy_v1");
            hasher.update(self.ldf.commitment());
        }
        hasher.finalize().into()
    }

    /// Record the two lanes' whole eligible weight at the opening of a
    /// proposal.
    pub fn snapshot_lane_totals(&mut self, id: u64, signing_total: u64, work_total: u64) {
        if let Some(p) = self.find_proposal_mut(id) {
            if p.lane_totals.is_none() {
                p.lane_totals = Some((signing_total, work_total));
            }
        }
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn create_proposal(
        &mut self,
        proposer: Address,
        p_type: ProposalType,
        current_epoch: u64,
        duration: u64,
    ) -> Result<u64, String> {
        match &p_type {
            ProposalType::ParameterUpdate(key, value) => {
                validate_governance_parameter_update(key, value)?;
            }
            ProposalType::VerifyHubApp {
                app_id,
                developer,
                manifest_id,
                website_url_hash,
            } => {
                // Existence is checked at execution, not here: an app can be
                // registered while the vote is open, and refusing at proposal
                // time would make the outcome depend on submission order.
                // The reviewed snapshot is bound here so the badge cannot be
                // retargeted later (HIGH, CWE-345).
                let _ = (app_id, developer, manifest_id, website_url_hash);
            }
            // Same bounds as `AccountState::execute_proposal`: a proposal that
            // execution would only warn about and drop must not take a slot.
            ProposalType::ChangeBaseFee(new_fee) => {
                use crate::core::account::{MAX_BASE_FEE, MIN_TX_FEE};
                if !(MIN_TX_FEE..=MAX_BASE_FEE).contains(new_fee) {
                    return Err(format!(
                        "ChangeBaseFee must be between {MIN_TX_FEE} and {MAX_BASE_FEE}"
                    ));
                }
            }
            ProposalType::ChangeBlockReward(new_reward) => {
                if *new_reward != 0 {
                    return Err("ChangeBlockReward must be 0: validator income is fee-only".into());
                }
            }
            ProposalType::SlashValidator { evidence_hash, .. } => {
                if evidence_hash == &[0u8; 32] {
                    return Err("SlashValidator evidence_hash must be non-zero".into());
                }
                if self.consumed_slash_evidence.contains(evidence_hash) {
                    return Err("SlashValidator evidence_hash has already been consumed".into());
                }
            }
            ProposalType::SetEncryptionPolicy(policy) => policy.validate()?,
            ProposalType::SetConstitutionParameter(parameter) => parameter.validate_update()?,
            ProposalType::UnfreezeConsensusDomain {
                domain_id,
                expected_validator_set_hash,
                justification_hash,
            } => {
                if *domain_id == 0 {
                    return Err("UnfreezeConsensusDomain domain_id 0 is reserved".into());
                }
                if expected_validator_set_hash == &[0u8; 32] {
                    return Err(
                        "UnfreezeConsensusDomain expected_validator_set_hash must be non-zero"
                            .into(),
                    );
                }
                if justification_hash == &[0u8; 32] {
                    return Err(
                        "UnfreezeConsensusDomain justification_hash must be non-zero".into(),
                    );
                }
            }
            ProposalType::ResetConsensusDomainTip {
                domain_id,
                justification_hash,
                ..
            } => {
                if *domain_id == 0 {
                    return Err("ResetConsensusDomainTip domain_id 0 is reserved".into());
                }
                if justification_hash == &[0u8; 32] {
                    return Err(
                        "ResetConsensusDomainTip justification_hash must be non-zero".into(),
                    );
                }
            }
            ProposalType::PinExternalAnchor {
                network,
                anchor,
                justification_hash,
                ..
            } => {
                // A network name is a consensus map key, so it is bounded here
                // rather than at execution: an unbounded string in state is
                // storage anyone can buy with a proposal fee.
                if network.is_empty() {
                    return Err("PinExternalAnchor network must not be empty".into());
                }
                if network.len() > MAX_PINNED_NETWORK_BYTES {
                    return Err(format!(
                        "PinExternalAnchor network is {} bytes; the limit is {MAX_PINNED_NETWORK_BYTES}",
                        network.len()
                    ));
                }
                if justification_hash == &[0u8; 32] {
                    return Err("PinExternalAnchor justification_hash must be non-zero".into());
                }
                // The anchor is trusted rather than proved, which is why the
                // justification is mandatory; a family with an all-zero anchor
                // is the shape of a placeholder that would verify nothing.
                anchor.validate()?;
            }
            ProposalType::BnsSetPrimarySellers { sellers } => {
                let mut reg = crate::bns::BnsRegistry::new();
                reg.set_primary_sellers(sellers.iter().copied())?;
            }
            ProposalType::BnsSetBaseCost { base_cost } => {
                // The absolute bounds only: the tenfold step is relative to the
                // live price, which the proposal cannot know at submission.
                crate::bns::BnsRegistry::check_base_cost_bounds(*base_cost)?;
            }
            ProposalType::SetSchemeStatus { scheme, status } => {
                use crate::crypto::scheme::{SchemeId, SchemeStatus};
                let to = SchemeStatus::from_byte(*status)
                    .ok_or("SetSchemeStatus status byte is not a status")?;
                if SchemeId(*scheme).info().is_none() {
                    return Err("SetSchemeStatus names no registered scheme".into());
                }
                if *scheme == SchemeId::LDF_V1.0 && to == SchemeStatus::Disabled {
                    return Err("the LDF domain is never disabled".into());
                }
            }
            ProposalType::SetMinimumPolicyRule(rule) => {
                rule.validate().map_err(|e| e.to_string())?;
            }
            ProposalType::SetLaneParameter { param, value } => {
                let bound = param.bound();
                if !(bound.min..=bound.max).contains(value) {
                    return Err(format!(
                        "SetLaneParameter {param:?} must be between {} and {}",
                        bound.min, bound.max
                    ));
                }
            }
            ProposalType::SetEvidenceMode { mode, evidence } => {
                if *mode == crate::ldf::evidence_mode::LdfEvidenceMode::Proven {
                    evidence
                        .as_ref()
                        .ok_or("a Proven decision carries its evidence digests")?
                        .validate()
                        .map_err(|e| e.to_string())?;
                }
            }
            ProposalType::ActivateProofParameterSet {
                verifier_key_digest,
                ..
            } => {
                if verifier_key_digest == &[0u8; 32] {
                    return Err("ActivateProofParameterSet verifier key digest is zero".into());
                }
            }
            ProposalType::RegisterNativeLaneKind { scheme, .. } => {
                if crate::ldf::policy::hash_family_of(crate::crypto::scheme::SchemeId(*scheme))
                    .is_none()
                {
                    return Err("a native lane signs with a hash-based scheme".into());
                }
            }
            ProposalType::SetClassicalCutoff {
                scheme,
                deprecated_epoch,
                disabled_epoch,
            } => {
                crate::ldf::policy::check_classical_cutoff(
                    *scheme,
                    *deprecated_epoch,
                    *disabled_epoch,
                )
                .map_err(|e| e.to_string())?;
            }
            ProposalType::UpgradeProtocolVersion(upgrade) => {
                crate::ldf::policy::check_protocol_upgrade(upgrade).map_err(|e| e.to_string())?;
            }
            ProposalType::SetWitnessArchiveParameters {
                retention_blocks,
                epoch_blob_ttl_epochs,
                sample_openings,
            } => {
                use crate::ldf::params::LaneParam;
                for (param, value) in [
                    (LaneParam::WitnessRetentionBlocks, retention_blocks),
                    (LaneParam::EpochBlobTtlEpochs, epoch_blob_ttl_epochs),
                    (LaneParam::SampleOpenings, sample_openings),
                ] {
                    let bound = param.bound();
                    if !(bound.min..=bound.max).contains(value) {
                        return Err(format!(
                            "SetWitnessArchiveParameters {param:?} must be between {} and {}",
                            bound.min, bound.max
                        ));
                    }
                }
            }
            ProposalType::SetBridgeCeiling {
                domain_id,
                policy,
                justification_hash,
            } => {
                if *domain_id == 0 {
                    return Err("SetBridgeCeiling domain_id 0 is reserved".into());
                }
                if justification_hash == &[0u8; 32] {
                    return Err("SetBridgeCeiling justification_hash must be non-zero".into());
                }
                crate::cross_domain::economic_guard::validate_policy(policy)
                    .map_err(|e| format!("SetBridgeCeiling: {e}"))?;
            }
            _ => {}
        }

        // Validate proposal duration
        const MAX_PROPOSAL_DURATION: u64 = 100_000; // Maximum 100,000 epochs
                                                    // Minimum 10 epochs. A constitution amendment must also respect the
                                                    // constitution's own MinConstitutionProposalEpochs.
        let min_proposal_duration = match &p_type {
            ProposalType::SetConstitutionParameter(_) => self.constitution.min_proposal_epochs(),
            _ => 10,
        };
        if !(min_proposal_duration..=MAX_PROPOSAL_DURATION).contains(&duration) {
            return Err(format!(
                "Proposal duration must be between {min_proposal_duration} and {MAX_PROPOSAL_DURATION} epochs"
            ));
        }

        // Limit active proposals to prevent state bloat
        const MAX_ACTIVE_PROPOSALS: usize = 100;
        const MAX_ACTIVE_PROPOSALS_PER_PROPOSER: usize = 8;
        // Epochs a Failed or Executed proposal stays in state after its
        // activation epoch.
        const CLOSED_PROPOSAL_RETENTION_EPOCHS: u64 = 1_000;
        let active_count = self
            .proposals
            .iter()
            .filter(|p| p.status == ProposalStatus::Active)
            .count();
        if active_count >= MAX_ACTIVE_PROPOSALS {
            return Err("Too many active proposals".into());
        }
        // The fee multiplier is keyed per epoch, so spreading proposals over
        // many epochs keeps every one at 1x. Bound the open slots one
        // proposer can hold at once.
        let proposer_active = self
            .proposals
            .iter()
            .filter(|p| p.status == ProposalStatus::Active && p.proposer == proposer)
            .count();
        if proposer_active >= MAX_ACTIVE_PROPOSALS_PER_PROPOSER {
            return Err("Too many active proposals for this proposer".into());
        }

        // Proposal bandwidth is fee-gated, not hard-capped per proposer. Keep
        // Only the current/future epoch counters so the fee schedule itself does
        // Not become an unbounded consensus map.
        self.proposer_epoch_count
            .retain(|(_, epoch), _| *epoch >= current_epoch);

        // Closed proposals are history, not live state. Drop them after a
        // retention window so the state and its root stay bounded.
        // Active and Passed proposals are kept: they can still change state.
        self.proposals.retain(|p| {
            !matches!(p.status, ProposalStatus::Failed | ProposalStatus::Executed)
                || p.activation_epoch()
                    .checked_add(CLOSED_PROPOSAL_RETENTION_EPOCHS)
                    .is_none_or(|keep_until| keep_until >= current_epoch)
        });

        let end_epoch = current_epoch
            .checked_add(duration)
            .ok_or_else(|| "Proposal end_epoch overflow".to_string())?;

        let id = self.next_proposal_id;
        let mut proposal = Proposal::new(id, proposer, p_type, current_epoch, duration);
        // Every proposal type gets a delay.
        //
        // Only `ParameterUpdate` used to. The other eight fell through to
        // `activation_epoch()`'s `unwrap_or(self.end_epoch)`, so they executed
        // the moment voting closed - including `SlashValidator`,
        // `SetConstitutionParameter` and `UnfreezeConsensusDomain`, which are
        // the ones worth watching.
        //
        // A delay is what turns a passed vote into something observable before
        // it binds. Without it, the first time anyone learns a domain was
        // unfrozen is when it is already unfrozen.
        proposal.activation_epoch = Some(
            end_epoch
                .checked_add(activation_delay_epochs(&proposal.p_type))
                .ok_or_else(|| "Proposal activation_epoch overflow".to_string())?,
        );
        self.proposals.push(proposal);
        self.next_proposal_id += 1;
        // Increment only after proposal creation succeeds; the next submission
        // Observes the escalated fee multiplier.
        let count = self
            .proposer_epoch_count
            .entry((proposer, current_epoch))
            .or_insert(0);
        *count += 1;
        Ok(id)
    }

    pub fn find_proposal_mut(&mut self, id: u64) -> Option<&mut Proposal> {
        self.proposals.iter_mut().find(|p| p.id == id)
    }

    #[must_use]
    pub fn active_proposals(&self) -> Vec<&Proposal> {
        self.proposals
            .iter()
            .filter(|p| p.status == ProposalStatus::Active)
            .collect()
    }

    /// Cancel a proposal. Only the original proposer can cancel.
    /// The proposal must still be Active.
    /// Fee multiplier for the proposer's next submission in this epoch.
    /// With `count` already accepted proposals, next cost is `2^count`:
    /// First = 1x, second = 2x, third = 4x. Overflow saturates fail-closed.
    #[must_use]
    pub fn proposal_fee_multiplier(&self, proposer: &Address, current_epoch: u64) -> u64 {
        let count = self
            .proposer_epoch_count
            .get(&(*proposer, current_epoch))
            .copied()
            .unwrap_or(0);
        u32::try_from(count)
            .ok()
            .and_then(|shift| 1u64.checked_shl(shift))
            .unwrap_or(u64::MAX)
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn cancel_proposal(&mut self, proposal_id: u64, caller: &Address) -> Result<(), String> {
        let proposal = self
            .proposals
            .iter_mut()
            .find(|p| p.id == proposal_id)
            .ok_or_else(|| format!("Proposal {proposal_id} not found"))?;

        if proposal.proposer != *caller {
            return Err("Only the proposer can cancel the proposal".into());
        }
        if proposal.status != ProposalStatus::Active {
            return Err("Proposal is not active".into());
        }

        proposal.status = ProposalStatus::Failed;
        Ok(())
    }

    /// Emit the actions of the passed proposals this module hands to the
    /// executor, and mark those proposals `Executed`.
    ///
    /// Only the proposal kinds with an arm below are executed here. The
    /// others (`ChangeBaseFee`, `ChangeBlockReward`, `SlashValidator`,
    /// `ParameterUpdate`, `VerifyHubApp`) are applied by
    /// `AccountState::execute_proposal` from `advance_epoch`, which is also
    /// what writes their `Executed`; they are left `Passed` here on purpose so
    /// that path still finds them. Each proposal kind has exactly one writer
    /// (pinned by `proposals_the_account_state_applies_stay_passed_here`).
    ///
    /// A passed proposal is executed only once its activation delay has
    /// elapsed at `current_epoch`. The delay is the same one `advance_epoch`
    /// honours, so no caller can turn a fresh vote into state early.
    pub fn execute_passed_proposals(&mut self, current_epoch: u64) -> Vec<GovernanceAction> {
        let mut actions = Vec::new();
        for proposal in &mut self.proposals {
            if proposal.status != ProposalStatus::Passed
                || !proposal.activation_ready(current_epoch)
            {
                continue;
            }
            let action = match &proposal.p_type {
                ProposalType::WhitelistVerifier { address } => {
                    Some(GovernanceAction::WhitelistVerifier(*address))
                }
                ProposalType::DewhitelistVerifier { address } => {
                    Some(GovernanceAction::DewhitelistVerifier(*address))
                }
                ProposalType::SetEncryptionPolicy(policy) => {
                    Some(GovernanceAction::SetEncryptionPolicy(policy.clone()))
                }
                ProposalType::SetConstitutionParameter(parameter) => Some(
                    GovernanceAction::SetConstitutionParameter(parameter.clone()),
                ),
                ProposalType::UnfreezeConsensusDomain {
                    domain_id,
                    expected_validator_set_hash,
                    justification_hash,
                } => Some(GovernanceAction::UnfreezeConsensusDomain {
                    domain_id: *domain_id,
                    expected_validator_set_hash: *expected_validator_set_hash,
                    justification_hash: *justification_hash,
                }),
                ProposalType::ResetConsensusDomainTip {
                    domain_id,
                    target_height,
                    target_hash,
                    justification_hash,
                } => Some(GovernanceAction::ResetConsensusDomainTip {
                    domain_id: *domain_id,
                    target_height: *target_height,
                    target_hash: *target_hash,
                    justification_hash: *justification_hash,
                }),
                ProposalType::PinExternalAnchor {
                    network,
                    anchor,
                    expected_previous,
                    justification_hash,
                } => Some(GovernanceAction::PinExternalAnchor {
                    network: network.clone(),
                    anchor: anchor.clone(),
                    expected_previous: *expected_previous,
                    justification_hash: *justification_hash,
                }),
                ProposalType::BnsSetPrimarySellers { sellers } => {
                    Some(GovernanceAction::BnsSetPrimarySellers {
                        sellers: sellers.clone(),
                    })
                }
                ProposalType::BnsSetBaseCost { base_cost } => {
                    Some(GovernanceAction::BnsSetBaseCost {
                        base_cost: *base_cost,
                    })
                }
                ProposalType::SetBridgeCeiling {
                    domain_id,
                    policy,
                    justification_hash,
                } => Some(GovernanceAction::SetBridgeCeiling {
                    domain_id: *domain_id,
                    policy: policy.clone(),
                    justification_hash: *justification_hash,
                }),
                // Applied (and marked Executed) by the account state at the
                // epoch boundary, see the doc comment.
                ProposalType::ChangeBaseFee(_)
                | ProposalType::ChangeBlockReward(_)
                | ProposalType::SlashValidator { .. }
                | ProposalType::ParameterUpdate(_, _)
                | ProposalType::VerifyHubApp { .. }
                | ProposalType::PoaAddAdmin { .. }
                | ProposalType::PoaRemoveAdmin { .. }
                | ProposalType::FreezePoaAccount { .. }
                | ProposalType::UnfreezePoaAccount { .. }
                | ProposalType::SetSchemeStatus { .. }
                | ProposalType::SetMinimumPolicyRule(_)
                | ProposalType::SetLaneParameter { .. }
                | ProposalType::SetEvidenceMode { .. }
                | ProposalType::ActivateProofParameterSet { .. }
                | ProposalType::RegisterNativeLaneKind { .. }
                | ProposalType::SetClassicalCutoff { .. }
                | ProposalType::UpgradeProtocolVersion(_)
                | ProposalType::SetWitnessArchiveParameters { .. } => None,
            };
            if let Some(a) = action {
                proposal.status = ProposalStatus::Executed;
                actions.push(a);
            }
        }
        actions
    }
}

/// Actions produced by governance proposal
/// Execution. The executor applies these to the AI registry state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GovernanceAction {
    WhitelistVerifier(Address),
    DewhitelistVerifier(Address),
    SetEncryptionPolicy(crate::pollen::EncryptionPolicy),
    SetConstitutionParameter(ConstitutionParameter),
    VerifyHubApp {
        app_id: u64,
    },
    /// Install or replace an external-domain trust anchor. Applied in block
    /// execution by `execution::executor`, which refuses the block when the
    /// slot does not hold the anchor the vote expected.
    PinExternalAnchor {
        network: String,
        anchor: crate::cross_domain::external::intake::PinnedExternalAnchor,
        expected_previous: Option<[u8; 32]>,
        justification_hash: [u8; 32],
    },
    UnfreezeConsensusDomain {
        domain_id: u32,
        expected_validator_set_hash: [u8; 32],
        justification_hash: [u8; 32],
    },
    /// Bootstrap or extend a `PoA` domain's admin set.
    /// Governance is the trust root: the first admin of a domain arrives
    /// here, never through a transaction that appoints itself.
    PoaAddAdmin {
        domain_id: u32,
        admin: Address,
    },
    /// Remove a `PoA` domain's admin by governance decision. This
    /// is the only path that may take the last admin - the admin door
    /// refuses it, because unpermissioning a domain is a governance act.
    PoaRemoveAdmin {
        domain_id: u32,
        admin: Address,
    },
    /// Freeze an account on a `PoA` domain's compliance ledger (
    ///). Replaces the bare `bool` authority: the vote IS the
    /// authority, the named admin is the audit trail, and the domain kind
    /// is read from the domain record at application.
    FreezePoaAccount {
        domain_id: u32,
        admin: Address,
        address: Address,
        reason_hash: [u8; 32],
    },
    /// The reverse of [`Self::FreezePoaAccount`]: a freeze with
    /// no unfreeze is a life sentence handed out by a compliance screen.
    UnfreezePoaAccount {
        domain_id: u32,
        admin: Address,
        address: Address,
        reason_hash: [u8; 32],
    },
    ResetConsensusDomainTip {
        domain_id: u32,
        target_height: u64,
        target_hash: [u8; 32],
        justification_hash: [u8; 32],
    },
    BnsSetPrimarySellers {
        sellers: Vec<Address>,
    },
    /// Replace the `.bud` renewal base cost. Only the price moves.
    BnsSetBaseCost {
        base_cost: u64,
    },
    /// Install a settlement domain's bridge ceiling policy. Applied in block
    /// execution by `execution::executor` through
    /// `cross_domain::bridge_tx::install_bridge_ceiling`.
    SetBridgeCeiling {
        domain_id: u32,
        policy: crate::cross_domain::economic_guard::DomainCeilingPolicy,
        justification_hash: [u8; 32],
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::address::Address;
    use crate::core::constitution::{ConstitutionParameterKey, ConstitutionValue};

    /// Every whitelisted name must reach a real arm: a `u64` probe either
    /// passes or fails on bounds, never on "no validator" and never by panic.
    #[test]
    fn every_whitelisted_parameter_has_a_validator_arm() {
        for key in GOVERNANCE_PARAMETER_WHITELIST {
            let err = validate_governance_parameter_update(key, "1000").err();
            assert!(
                !err.as_deref()
                    .is_some_and(|e| e.contains("has no validator")),
                "{key} is whitelisted but validate_governance_parameter_update \
                 has no arm for it: {err:?}"
            );
        }
        assert_eq!(
            validate_governance_parameter_update("ai_model_register_fee", "25"),
            Ok(())
        );
        assert_eq!(
            validate_governance_parameter_update("app_fee_share_ppm", "400000"),
            Ok(())
        );
        assert!(validate_governance_parameter_update("ai_model_register_fee", "x").is_err());
        // The liveness switch is a governance decision, not an operator
        // config: it has to be reachable here, and only as an exact boolean.
        assert_eq!(
            validate_governance_parameter_update("liveness_slashing_enabled", "true"),
            Ok(())
        );
        assert_eq!(
            validate_governance_parameter_update("liveness_slashing_enabled", "false"),
            Ok(())
        );
        for bad in ["1", "yes", "True", ""] {
            assert!(
                validate_governance_parameter_update("liveness_slashing_enabled", bad).is_err(),
                "{bad:?} must not switch liveness slashing"
            );
        }
    }

    /// The governance root is part of the state root, so it must not depend
    /// on the order in which voters were inserted.
    #[test]
    fn governance_root_is_insertion_order_independent() {
        let voters: Vec<Address> = (1u8..=12).map(|b| Address::from([b; 32])).collect();
        let build = |order: &[Address]| {
            let mut gov = GovernanceState::default();
            let id = gov
                .create_proposal(
                    voters[0],
                    ProposalType::ParameterUpdate("min_stake".into(), "2000".into()),
                    0,
                    10,
                )
                .unwrap();
            let p = gov.find_proposal_mut(id).unwrap();
            // Weight and side belong to the voter, not to the position in
            // the insertion order; otherwise the two builds tally different
            // totals and the comparison measures the test, not the map.
            for v in order {
                let b = v.as_bytes()[0];
                p.add_vote(*v, 100 + u64::from(b), b % 2 == 0, 1).unwrap();
            }
            gov.root()
        };
        let mut reversed = voters.clone();
        reversed.reverse();
        assert_eq!(build(&voters), build(&reversed));
    }

    /// The proposal kinds the account state applies itself are not touched
    /// here: they stay `Passed` so `advance_epoch` can find and execute them,
    /// and they yield no action, so the executor cannot apply them a second
    /// time.
    #[test]
    fn proposals_the_account_state_applies_stay_passed_here() {
        let proposer = Address::from([1u8; 32]);
        let kinds = [
            ProposalType::ChangeBaseFee(5),
            ProposalType::ChangeBlockReward(0),
            ProposalType::ParameterUpdate("min_stake".into(), "5000".into()),
        ];
        let mut gov = GovernanceState::default();
        for (i, kind) in kinds.into_iter().enumerate() {
            let mut proposal = Proposal::new(i as u64 + 1, proposer, kind, 0, 10);
            proposal.status = ProposalStatus::Passed;
            gov.proposals.push(proposal);
        }
        let actions = gov.execute_passed_proposals(u64::MAX);
        assert!(
            actions.is_empty(),
            "no action: the account state applies these"
        );
        assert!(
            gov.proposals
                .iter()
                .all(|p| p.status == ProposalStatus::Passed),
            "left Passed for advance_epoch, which writes Executed"
        );
    }

    #[test]
    fn governance_execute_passed_proposals_whitelist() {
        let mut gov = GovernanceState::default();
        let verifier = Address::from([0xAA; 32]);
        let proposer = Address::from([0x01; 32]);

        // Create and pass a WhitelistVerifier proposal
        gov.create_proposal(
            proposer,
            ProposalType::WhitelistVerifier { address: verifier },
            0,
            10,
        )
        .unwrap();

        // Vote to pass (add enough stake)
        let proposal = gov.find_proposal_mut(0).unwrap();
        proposal.add_vote(proposer, 100_000, true, 0).unwrap();
        proposal.status = ProposalStatus::Passed; // simulate passage

        let actions = gov.execute_passed_proposals(u64::MAX);
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0], GovernanceAction::WhitelistVerifier(verifier));

        // Proposal should now be Executed
        let p = gov.find_proposal_mut(0).unwrap();
        assert_eq!(p.status, ProposalStatus::Executed);
    }

    #[test]
    fn governance_execute_passed_proposals_waits_for_activation() {
        let mut gov = GovernanceState::default();
        let verifier = Address::from([0xAB; 32]);
        let proposer = Address::from([0x01; 32]);

        gov.create_proposal(
            proposer,
            ProposalType::WhitelistVerifier { address: verifier },
            0,
            10,
        )
        .unwrap();
        let proposal = gov.find_proposal_mut(0).unwrap();
        proposal.add_vote(proposer, 100_000, true, 0).unwrap();
        proposal.status = ProposalStatus::Passed;
        let activation = proposal.activation_epoch();
        assert!(
            activation > proposal.end_epoch,
            "every type carries a delay"
        );

        // Voting closed, delay still running: nothing binds, status unchanged.
        assert!(gov
            .execute_passed_proposals(proposal_end_epoch(&gov, 0))
            .is_empty());
        assert!(gov.execute_passed_proposals(activation - 1).is_empty());
        assert_eq!(
            gov.find_proposal_mut(0).unwrap().status,
            ProposalStatus::Passed
        );

        // The activation epoch executes it exactly once.
        let actions = gov.execute_passed_proposals(activation);
        assert_eq!(actions, vec![GovernanceAction::WhitelistVerifier(verifier)]);
        assert_eq!(
            gov.find_proposal_mut(0).unwrap().status,
            ProposalStatus::Executed
        );
        assert!(gov.execute_passed_proposals(activation + 1).is_empty());
    }

    fn proposal_end_epoch(gov: &GovernanceState, id: u64) -> u64 {
        gov.proposals
            .iter()
            .find(|p| p.id == id)
            .expect("proposal exists")
            .end_epoch
    }

    #[test]
    fn governance_execute_passed_proposals_dewhitelist() {
        let mut gov = GovernanceState::default();
        let verifier = Address::from([0xBB; 32]);
        let proposer = Address::from([0x01; 32]);

        gov.create_proposal(
            proposer,
            ProposalType::DewhitelistVerifier { address: verifier },
            0,
            10,
        )
        .unwrap();

        let proposal = gov.find_proposal_mut(0).unwrap();
        proposal.add_vote(proposer, 100_000, true, 0).unwrap();
        proposal.status = ProposalStatus::Passed;

        let actions = gov.execute_passed_proposals(u64::MAX);
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0], GovernanceAction::DewhitelistVerifier(verifier));
    }

    #[test]
    fn governance_no_action_for_non_verifier_proposals() {
        let mut gov = GovernanceState::default();
        let proposer = Address::from([0x01; 32]);

        gov.create_proposal(proposer, ProposalType::ChangeBaseFee(500), 0, 10)
            .unwrap();

        let proposal = gov.find_proposal_mut(0).unwrap();
        proposal.status = ProposalStatus::Passed;

        let actions = gov.execute_passed_proposals(u64::MAX);
        assert!(
            actions.is_empty(),
            "ChangeBaseFee should not produce governance actions"
        );
    }

    #[test]
    fn governance_rejects_invalid_encryption_policy_proposal() {
        let mut gov = GovernanceState::default();
        let proposer = Address::from([0x01; 32]);
        let invalid = crate::pollen::EncryptionPolicy {
            version: 1,
            hpke_suite_id: 0x20,
            min_public_key_bytes: 32,
            max_grant_duration_blocks: 0,
            deprecated_after_block: None,
            active: true,
        };
        let err = gov
            .create_proposal(proposer, ProposalType::SetEncryptionPolicy(invalid), 0, 10)
            .unwrap_err();
        assert!(err.contains("max_grant_duration"));
    }

    #[test]
    fn governance_executes_encryption_policy_action() {
        let mut gov = GovernanceState::default();
        let proposer = Address::from([0x01; 32]);
        let policy = crate::pollen::EncryptionPolicy {
            version: 1,
            hpke_suite_id: 0x20,
            min_public_key_bytes: 32,
            max_grant_duration_blocks: 100,
            deprecated_after_block: None,
            active: true,
        };
        gov.create_proposal(
            proposer,
            ProposalType::SetEncryptionPolicy(policy.clone()),
            0,
            10,
        )
        .unwrap();
        let proposal = gov.find_proposal_mut(0).unwrap();
        proposal.add_vote(proposer, 100_000, true, 0).unwrap();
        proposal.status = ProposalStatus::Passed;
        let actions = gov.execute_passed_proposals(u64::MAX);
        assert_eq!(actions, vec![GovernanceAction::SetEncryptionPolicy(policy)]);
    }

    #[test]
    fn governance_rejects_constitution_guardrail_disable() {
        let mut gov = GovernanceState::default();
        let proposer = Address::from([0x01; 32]);
        let update = ConstitutionParameter::new(
            ConstitutionParameterKey::NoGovernanceReadOverride,
            ConstitutionValue::Bool(false),
            10,
            [1u8; 32],
        );
        let err = gov
            .create_proposal(
                proposer,
                ProposalType::SetConstitutionParameter(update),
                0,
                10,
            )
            .unwrap_err();
        assert!(err.contains("cannot be disabled"));
    }

    #[test]
    fn governance_executes_bounded_constitution_parameter_action() {
        let mut gov = GovernanceState::default();
        let proposer = Address::from([0x01; 32]);
        let update = ConstitutionParameter::new(
            ConstitutionParameterKey::MaxEmergencyHaltEpochs,
            ConstitutionValue::U64(720),
            11,
            [2u8; 32],
        );
        gov.create_proposal(
            proposer,
            ProposalType::SetConstitutionParameter(update.clone()),
            0,
            10,
        )
        .unwrap();
        let proposal = gov.find_proposal_mut(0).unwrap();
        proposal.add_vote(proposer, 100_000, true, 0).unwrap();
        proposal.status = ProposalStatus::Passed;
        let actions = gov.execute_passed_proposals(u64::MAX);
        assert_eq!(
            actions,
            vec![GovernanceAction::SetConstitutionParameter(update)]
        );
    }

    /// The constitution's `MinConstitutionProposalEpochs` binds
    /// constitution amendments instead of the hard coded 10.
    #[test]
    fn amendment_respects_min_constitution_proposal_epochs() {
        let mut gov = GovernanceState::default();
        let proposer = Address::from([0x01; 32]);
        gov.constitution
            .set_parameter(ConstitutionParameter::new(
                ConstitutionParameterKey::MinConstitutionProposalEpochs,
                ConstitutionValue::U64(50),
                0,
                [3u8; 32],
            ))
            .unwrap();
        let amendment = || {
            ProposalType::SetConstitutionParameter(ConstitutionParameter::new(
                ConstitutionParameterKey::MaxEmergencyHaltEpochs,
                ConstitutionValue::U64(720),
                11,
                [2u8; 32],
            ))
        };
        assert!(gov.create_proposal(proposer, amendment(), 0, 10).is_err());
        assert!(gov.create_proposal(proposer, amendment(), 0, 50).is_ok());
        // Other proposal types keep the default minimum.
        assert!(gov
            .create_proposal(proposer, ProposalType::ChangeBaseFee(100), 0, 10)
            .is_ok());
    }

    /// Proposals that execution would drop are refused up front.
    #[test]
    fn unexecutable_proposals_are_refused_at_creation() {
        use crate::core::account::MAX_BASE_FEE;
        let mut gov = GovernanceState::default();
        let proposer = Address::from([0x01; 32]);
        let bad = [
            ProposalType::ChangeBaseFee(0),
            ProposalType::ChangeBaseFee(MAX_BASE_FEE + 1),
            ProposalType::ChangeBlockReward(1),
            ProposalType::SlashValidator {
                address: Address::from([0x02; 32]),
                evidence_hash: [0u8; 32],
            },
        ];
        for p_type in bad {
            assert!(gov.create_proposal(proposer, p_type, 0, 10).is_err());
        }
        assert!(gov.proposals.is_empty());
        assert!(gov
            .create_proposal(proposer, ProposalType::ChangeBaseFee(42), 0, 10)
            .is_ok());
    }

    #[test]
    fn governance_rejects_non_whitelisted_parameter_proposal() {
        let mut gov = GovernanceState::default();
        let proposer = Address::from([0x01; 32]);
        let err = gov
            .create_proposal(
                proposer,
                ProposalType::ParameterUpdate("code_upgrade".into(), "v2".into()),
                0,
                10,
            )
            .unwrap_err();
        assert!(err.contains("not whitelisted"));
    }

    #[test]
    fn governance_rejects_invalid_parameter_value() {
        let mut gov = GovernanceState::default();
        let proposer = Address::from([0x01; 32]);
        let err = gov
            .create_proposal(
                proposer,
                ProposalType::ParameterUpdate("min_stake".into(), "1".into()),
                0,
                10,
            )
            .unwrap_err();
        assert!(err.contains("min_stake"));
    }

    #[test]
    fn governance_sets_parameter_activation_timelock() {
        let mut gov = GovernanceState::default();
        let proposer = Address::from([0x01; 32]);
        let id = gov
            .create_proposal(
                proposer,
                ProposalType::ParameterUpdate("min_stake".into(), "5000".into()),
                7,
                10,
            )
            .unwrap();
        let proposal = gov.find_proposal_mut(id).unwrap();
        assert_eq!(proposal.end_epoch, 17);
        assert_eq!(
            proposal.activation_epoch,
            Some(17 + GOVERNANCE_PARAMETER_ACTIVATION_DELAY_EPOCHS)
        );
        assert!(!proposal.activation_ready(26));
        assert!(proposal.activation_ready(27));
    }

    #[test]
    fn governance_records_vote_weight_snapshot() {
        let proposer = Address::from([0x01; 32]);
        let voter = Address::from([0x02; 32]);
        let mut proposal = Proposal::new(
            7,
            proposer,
            ProposalType::ParameterUpdate("min_stake".into(), "5000".into()),
            0,
            10,
        );
        proposal.add_vote(voter, 1_000, true, 0).unwrap();
        assert_eq!(proposal.votes_for, 1_000);
        assert_eq!(proposal.vote_weight_of(&voter), 1_000);
        assert!(proposal.add_vote(voter, 1_000, true, 0).is_err());
    }

    #[test]
    fn governance_stake_transfer_cannot_double_count_vote_weight() {
        let proposer = Address::from([0x01; 32]);
        let voter = Address::from([0x02; 32]);
        let mut proposal = Proposal::new(
            8,
            proposer,
            ProposalType::ParameterUpdate("min_stake".into(), "5000".into()),
            0,
            10,
        );
        proposal.add_vote(voter, 1_000, true, 0).unwrap();

        proposal.reduce_vote_weight(&voter, 400);
        assert_eq!(proposal.votes_for, 600);
        assert_eq!(proposal.vote_weight_of(&voter), 600);

        proposal.reduce_vote_weight(&voter, 10_000);
        assert_eq!(proposal.votes_for, 0);
        assert_eq!(proposal.vote_weight_of(&voter), 0);
        assert!(proposal.add_vote(voter, 1_000, true, 0).is_err());
    }

    #[test]
    fn governance_whitelist_invariant_blocks_all_non_core_params() {
        // The ADR-004 whitelist invariant: only security-critical parameters
        // can be changed; the permissionless core behaviours (code upgrade,
        // supply, fee and treasury, the validator set) can NEVER be changed.
        // This test protects the invariant by trying a non-whitelisted
        // parameter - a breaking test.
        let mut gov = GovernanceState::default();
        let proposer = Address::from([0x01; 32]);
        let non_core = [
            "code_upgrade",
            "total_supply",
            "block_reward",
            "treasury",
            "validator_set",
            "fee",
        ];
        for key in non_core {
            let err = gov
                .create_proposal(
                    proposer,
                    ProposalType::ParameterUpdate(key.to_string(), "x".to_string()),
                    0,
                    10,
                )
                .unwrap_err();
            assert!(
                err.contains("not whitelisted"),
                "non-core param '{key}' must be rejected by the whitelist invariant"
            );
        }
        // A security parameter inside the whitelist is not refused by the
        // whitelist, so there is no false positive.
        for key in [
            "min_stake",
            "unbonding_epochs",
            "double_sign_slash_ratio_fixed",
            "liveness_slash_ratio_fixed",
            "malicious_slash_ratio_fixed",
        ] {
            let res = gov.create_proposal(
                proposer,
                ProposalType::ParameterUpdate(key.to_string(), "5000".to_string()),
                0,
                10,
            );
            if let Err(e) = &res {
                assert!(
                    !e.contains("not whitelisted"),
                    "whitelisted security param '{key}' wrongly blocked by whitelist"
                );
            }
        }
    }

    #[test]
    fn governance_root_changes_when_proposal_is_created() {
        let mut gov = GovernanceState::default();
        let proposer = Address::from([0x0A; 32]);
        let root_before = gov.root();
        gov.create_proposal(
            proposer,
            ProposalType::ParameterUpdate("min_stake".into(), "5000".into()),
            0,
            10,
        )
        .unwrap();
        assert_ne!(root_before, gov.root());
    }

    #[test]
    fn governance_serde_roundtrip_preserves_proposer_epoch_count() {
        let mut gov = GovernanceState::default();
        let proposer = Address::from([0x0B; 32]);
        gov.create_proposal(
            proposer,
            ProposalType::ParameterUpdate("min_stake".into(), "5000".into()),
            0,
            10,
        )
        .unwrap();
        let bytes = serde_json::to_vec(&gov).expect("governance must serialize");
        let decoded: GovernanceState =
            serde_json::from_slice(&bytes).expect("governance must deserialize");
        assert_eq!(decoded.next_proposal_id, 1);
        assert_eq!(decoded.proposals.len(), 1);
        assert_eq!(decoded.proposer_epoch_count.get(&(proposer, 0)), Some(&1));
    }
}

#[cfg(test)]
mod l4_tests {
    use super::*;

    #[test]
    fn l4_fee_only_policy_has_no_per_proposer_hard_cap() {
        let mut gov = GovernanceState::default();
        let proposer = Address::from([0xAA; 32]);
        for i in 0..6u64 {
            let result = gov.create_proposal(proposer, ProposalType::ChangeBaseFee(100 + i), 0, 10);
            assert!(result.is_ok(), "proposal {i} should remain fee-gated");
        }
        assert_eq!(gov.proposal_fee_multiplier(&proposer, 0), 64);
    }

    /// One proposer cannot fill the Active slots by using one
    /// proposal per epoch, which keeps the per-epoch fee multiplier at 1x.
    #[test]
    fn one_proposer_cannot_exhaust_active_slots() {
        let mut gov = GovernanceState::default();
        let attacker = Address::from([0xA1; 32]);
        let mut accepted = 0u64;
        for epoch in 0..100u64 {
            if gov
                .create_proposal(attacker, ProposalType::ChangeBaseFee(100), epoch, 100_000)
                .is_ok()
            {
                accepted += 1;
            }
        }
        assert_eq!(accepted, 8);
        let other = Address::from([0xA2; 32]);
        assert!(gov
            .create_proposal(other, ProposalType::ChangeBaseFee(100), 100, 10)
            .is_ok());
    }

    /// Closed proposals leave state after the retention window.
    #[test]
    fn closed_proposals_are_pruned() {
        let mut gov = GovernanceState::default();
        let proposer = Address::from([0xB1; 32]);
        let closed = gov
            .create_proposal(proposer, ProposalType::ChangeBaseFee(100), 0, 10)
            .unwrap();
        let passed = gov
            .create_proposal(proposer, ProposalType::ChangeBaseFee(200), 0, 10)
            .unwrap();
        gov.find_proposal_mut(closed).unwrap().status = ProposalStatus::Failed;
        gov.find_proposal_mut(passed).unwrap().status = ProposalStatus::Passed;
        // Inside the window both stay.
        gov.create_proposal(proposer, ProposalType::ChangeBaseFee(300), 500, 10)
            .unwrap();
        assert_eq!(gov.proposals.len(), 3);
        // Past the window the closed one goes, the Passed one stays.
        gov.create_proposal(proposer, ProposalType::ChangeBaseFee(400), 5_000, 10)
            .unwrap();
        assert!(gov.proposals.iter().all(|p| p.id != closed));
        assert!(gov.proposals.iter().any(|p| p.id == passed));
    }

    #[test]
    fn l4_new_epoch_prunes_old_fee_counters() {
        let mut gov = GovernanceState::default();
        let proposer = Address::from([0xBB; 32]);
        gov.create_proposal(proposer, ProposalType::ChangeBaseFee(100), 0, 10)
            .unwrap();
        assert_eq!(gov.proposal_fee_multiplier(&proposer, 0), 2);

        gov.create_proposal(proposer, ProposalType::ChangeBaseFee(200), 1, 10)
            .unwrap();
        assert!(!gov.proposer_epoch_count.contains_key(&(proposer, 0)));
        assert_eq!(gov.proposal_fee_multiplier(&proposer, 1), 2);
    }

    #[test]
    fn l4_fee_multiplier_escalates_for_next_submission() {
        let mut gov = GovernanceState::default();
        let proposer = Address::from([0xCC; 32]);
        assert_eq!(gov.proposal_fee_multiplier(&proposer, 0), 1);
        for (value, next_multiplier) in [(100, 2), (200, 4), (300, 8)] {
            gov.create_proposal(proposer, ProposalType::ChangeBaseFee(value), 0, 10)
                .unwrap();
            assert_eq!(gov.proposal_fee_multiplier(&proposer, 0), next_multiplier);
        }
    }

    /// Every proposal type waits before it binds.
    ///
    /// Only `ParameterUpdate` used to. The rest fell through to
    /// `activation_epoch()`'s `unwrap_or(self.end_epoch)` and executed the
    /// moment voting closed. Measured with a canary before the fix:
    ///
    ///     ChangeBaseFee          delay=0
    ///     ChangeBlockReward      delay=0
    ///     SlashValidator         delay=0
    ///     ParameterUpdate        delay=10
    ///     WhitelistVerifier      delay=0
    ///     DewhitelistVerifier    delay=0
    ///
    /// A zero delay on a governance action is what turned two 2026 incidents
    /// into drains rather than near-misses: there was no window in which a
    /// passed vote could be seen before it bound.
    #[test]
    fn no_proposal_type_activates_the_moment_voting_closes() {
        let proposer = Address::from([0x01; 32]);
        let every_type = [
            ProposalType::ChangeBaseFee(1),
            ProposalType::ChangeBlockReward(0),
            ProposalType::SlashValidator {
                address: Address::from([0x02; 32]),
                evidence_hash: [1u8; 32],
            },
            ProposalType::ParameterUpdate("min_stake".into(), "5000".into()),
            ProposalType::WhitelistVerifier {
                address: Address::from([0x03; 32]),
            },
            ProposalType::DewhitelistVerifier {
                address: Address::from([0x04; 32]),
            },
        ];

        for p_type in every_type {
            let label = format!("{p_type:?}");
            let mut gov = GovernanceState::default();
            let id = gov
                .create_proposal(proposer, p_type, 7, 10)
                .unwrap_or_else(|e| panic!("{label} must be proposable: {e}"));
            let proposal = gov.find_proposal_mut(id).expect("proposal exists");
            let end = proposal.end_epoch;
            let activation = proposal.activation_epoch();

            assert!(
                activation > end,
                "{label} activates at {activation}, the same epoch voting ends \
                 ({end}) - there is no window to observe it"
            );
            assert!(
                !proposal.activation_ready(end),
                "{label} is ready to execute the epoch voting closes"
            );
            assert!(
                proposal.activation_ready(activation),
                "{label} must be executable once its delay has passed"
            );
        }
    }

    /// The delay is chosen by kind, not left to a default.
    #[test]
    fn each_delay_class_is_what_it_claims() {
        assert_eq!(
            activation_delay_epochs(&ProposalType::ParameterUpdate("k".into(), "v".into())),
            GOVERNANCE_PARAMETER_ACTIVATION_DELAY_EPOCHS
        );
        assert_eq!(
            activation_delay_epochs(&ProposalType::UnfreezeConsensusDomain {
                domain_id: 1,
                expected_validator_set_hash: [0u8; 32],
                justification_hash: [0u8; 32],
            }),
            GOVERNANCE_POLICY_ACTIVATION_DELAY_EPOCHS
        );
        assert_eq!(
            activation_delay_epochs(&ProposalType::SlashValidator {
                address: Address::from([0x02; 32]),
                evidence_hash: [0u8; 32],
            }),
            GOVERNANCE_TARGETED_ACTION_DELAY_EPOCHS
        );
    }

    /// An anchor vote changes what the chain enforces about another chain, so
    /// it waits the policy delay, and it installs the anchor when it activates.
    #[test]
    fn a_passed_anchor_vote_installs_the_anchor_after_the_policy_delay() {
        use crate::cross_domain::external::intake::PinnedExternalAnchor;
        use crate::cross_domain::external::tendermint::PinnedTendermintAnchor;

        let mut gov = GovernanceState::default();
        let proposer = Address::from([0x01; 32]);
        let anchor = PinnedExternalAnchor::Tendermint(PinnedTendermintAnchor {
            chain_id: "noble-1".to_string(),
            validator_set_hash: [0x11; 32],
        });
        let p_type = ProposalType::PinExternalAnchor {
            network: "noble-mainnet".to_string(),
            anchor: anchor.clone(),
            expected_previous: None,
            justification_hash: [0x42; 32],
        };
        assert_eq!(
            activation_delay_epochs(&p_type),
            GOVERNANCE_POLICY_ACTIVATION_DELAY_EPOCHS
        );
        gov.create_proposal(proposer, p_type, 0, 10)
            .expect("proposal");
        let proposal = gov.find_proposal_mut(0).expect("stored");
        proposal.add_vote(proposer, 100_000, true, 0).expect("vote");
        proposal.status = ProposalStatus::Passed;

        // Nothing happens before the vote is ready.
        assert!(gov.execute_passed_proposals(0).is_empty());
        let actions = gov.execute_passed_proposals(u64::MAX);
        assert_eq!(
            actions,
            vec![GovernanceAction::PinExternalAnchor {
                network: "noble-mainnet".to_string(),
                anchor,
                expected_previous: None,
                justification_hash: [0x42; 32],
            }]
        );
    }

    /// A vote that would install a placeholder is refused before it takes a
    /// slot: an anchor nobody had to justify is an anchor nobody can check.
    #[test]
    fn an_anchor_vote_without_a_justification_or_a_real_anchor_is_refused() {
        use crate::cross_domain::external::intake::PinnedExternalAnchor;
        use crate::cross_domain::external::tendermint::PinnedTendermintAnchor;

        let mut gov = GovernanceState::default();
        let proposer = Address::from([0x01; 32]);
        let real = PinnedExternalAnchor::Tendermint(PinnedTendermintAnchor {
            chain_id: "noble-1".to_string(),
            validator_set_hash: [0x11; 32],
        });
        let placeholder = PinnedExternalAnchor::Tendermint(PinnedTendermintAnchor {
            chain_id: "noble-1".to_string(),
            validator_set_hash: [0u8; 32],
        });
        let vote = |network: &str, anchor: PinnedExternalAnchor, justification: [u8; 32]| {
            ProposalType::PinExternalAnchor {
                network: network.to_string(),
                anchor,
                expected_previous: None,
                justification_hash: justification,
            }
        };

        assert!(gov
            .create_proposal(proposer, vote("", real.clone(), [0x42; 32]), 0, 10)
            .is_err());
        assert!(gov
            .create_proposal(
                proposer,
                vote(
                    &"n".repeat(MAX_PINNED_NETWORK_BYTES + 1),
                    real.clone(),
                    [0x42; 32]
                ),
                0,
                10
            )
            .is_err());
        assert!(gov
            .create_proposal(
                proposer,
                vote("noble-mainnet", real.clone(), [0u8; 32]),
                0,
                10
            )
            .is_err());
        assert!(gov
            .create_proposal(
                proposer,
                vote("noble-mainnet", placeholder, [0x42; 32]),
                0,
                10
            )
            .is_err());
        assert!(gov.proposals.is_empty());
        assert!(gov
            .create_proposal(proposer, vote("noble-mainnet", real, [0x42; 32]), 0, 10)
            .is_ok());
    }

    /// A bridge ceiling vote waits the policy delay and installs the policy
    /// it carries; a vote naming Budlum itself, carrying no justification or
    /// an out-of-bounds policy is refused before it takes a slot.
    #[test]
    fn a_bridge_ceiling_vote_is_checked_then_installed_after_the_policy_delay() {
        use crate::cross_domain::economic_guard::DomainCeilingPolicy;

        let mut gov = GovernanceState::default();
        let proposer = Address::from([0x01; 32]);
        let policy = DomainCeilingPolicy {
            window_blocks: 100,
            ..DomainCeilingPolicy::default()
        };
        let vote = |domain_id: u32, policy: DomainCeilingPolicy, justification: [u8; 32]| {
            ProposalType::SetBridgeCeiling {
                domain_id,
                policy,
                justification_hash: justification,
            }
        };
        assert!(gov
            .create_proposal(proposer, vote(0, policy.clone(), [0x42; 32]), 0, 10)
            .is_err());
        assert!(gov
            .create_proposal(proposer, vote(3, policy.clone(), [0u8; 32]), 0, 10)
            .is_err());
        let broken = DomainCeilingPolicy {
            window_blocks: 0,
            ..policy.clone()
        };
        assert!(gov
            .create_proposal(proposer, vote(3, broken, [0x42; 32]), 0, 10)
            .is_err());
        assert!(gov.proposals.is_empty());

        let p_type = vote(3, policy.clone(), [0x42; 32]);
        assert_eq!(
            activation_delay_epochs(&p_type),
            GOVERNANCE_POLICY_ACTIVATION_DELAY_EPOCHS
        );
        gov.create_proposal(proposer, p_type, 0, 10)
            .expect("a checked ceiling vote is accepted");
        let proposal = gov.find_proposal_mut(0).expect("stored");
        proposal.add_vote(proposer, 100_000, true, 0).expect("vote");
        proposal.status = ProposalStatus::Passed;
        assert!(gov.execute_passed_proposals(0).is_empty());
        assert_eq!(
            gov.execute_passed_proposals(u64::MAX),
            vec![GovernanceAction::SetBridgeCeiling {
                domain_id: 3,
                policy,
                justification_hash: [0x42; 32],
            }]
        );
    }
}
