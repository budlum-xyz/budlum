use crate::core::address::Address;
use crate::core::constitution::{guard, ConstitutionParameter, ConstitutionRegistry};
use crate::registry::params::RegistryParams;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Accepted parameter proposals activate after this delay.
pub(crate) const GOVERNANCE_PARAMETER_ACTIVATION_DELAY_EPOCHS: u64 = 10;

/// Activation delay for proposals that change what the chain enforces about
/// itself, rather than a tunable number.
///
/// Longer than the parameter delay because the blast radius is larger: an
/// encryption policy, a constitution parameter or an unfrozen domain changes
/// the rules other checks are written against, and an operator who disagrees
/// needs time to react before it takes effect.
pub(crate) const GOVERNANCE_POLICY_ACTIVATION_DELAY_EPOCHS: u64 = 20;

/// Activation delay for proposals that take stake or verifier standing away
/// from a specific account.
///
/// Shorter than the policy delay: slashing evidence is time-sensitive, and a
/// long window lets a proven equivocator keep signing. Still non-zero, because
/// a governance slash names one account and the accused needs a window in
/// which the decision can be seen and contested.
pub(crate) const GOVERNANCE_TARGETED_ACTION_DELAY_EPOCHS: u64 = 5;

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
pub(crate) const fn activation_delay_epochs(p_type: &ProposalType) -> u64 {
    match p_type {
        // Tunable numbers and parameter strings.
        ProposalType::ChangeBaseFee(_)
        | ProposalType::ChangeBlockReward(_)
        | ProposalType::BnsSetBaseCost { .. }
        | ProposalType::ParameterUpdate(_, _) => GOVERNANCE_PARAMETER_ACTIVATION_DELAY_EPOCHS,

        // Rules the rest of the system is written against.
        ProposalType::VerifyHubApp { .. }
        | ProposalType::SetEncryptionPolicy(_)
        | ProposalType::SetConstitutionParameter(_)
        | ProposalType::UnfreezeConsensusDomain { .. }
        | ProposalType::ResetConsensusDomainTip { .. }
        | ProposalType::PoaAddAdmin { .. }
        | ProposalType::PinExternalAnchor { .. }
        | ProposalType::InstallBridgeCeiling { .. }
        | ProposalType::SchemeStep { .. }
        | ProposalType::LiftQuantumAlarm { .. }
        | ProposalType::BnsSetPrimarySellers { .. } => GOVERNANCE_POLICY_ACTIVATION_DELAY_EPOCHS,

        // Actions aimed at one account.
        ProposalType::SlashValidator { .. }
        | ProposalType::WhitelistVerifier { .. }
        | ProposalType::DewhitelistVerifier { .. }
        | ProposalType::PoaRemoveAdmin { .. }
        | ProposalType::FreezePoaAccount { .. }
        | ProposalType::RecommitSegment { .. }
        | ProposalType::TakedownContent { .. }
        | ProposalType::UnfreezePoaAccount { .. } => GOVERNANCE_TARGETED_ACTION_DELAY_EPOCHS,
    }
}

/// Proposals open for votes at once, over every proposer. A bound on state and
/// on the work of an epoch boundary; see [`GovernanceState::open_proposal`] for
/// who holds a slot once it is reached.
const MAX_ACTIVE_PROPOSALS: usize = 100;
/// Proposals one proposer may have open at once.
const MAX_ACTIVE_PROPOSALS_PER_PROPOSER: usize = 8;

/// Minimal on-chain governance is parameter-only and whitelist-bound.
pub(crate) const GOVERNANCE_PARAMETER_WHITELIST: &[&str] = &[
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
pub(crate) fn is_governance_parameter_whitelisted(key: &str) -> bool {
    GOVERNANCE_PARAMETER_WHITELIST.contains(&key)
        || crate::bud::params::BUD_GOVERNANCE_KEYS.contains(&key)
}

/// Performs the requested operation.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub(crate) fn validate_governance_parameter_update(key: &str, value: &str) -> Result<(), String> {
    if !is_governance_parameter_whitelisted(key) {
        return Err(format!("governance parameter is not whitelisted: {key}"));
    }
    if crate::bud::params::BUD_GOVERNANCE_KEYS.contains(&key) {
        // Parsed and bounded against the testnet set here; the executing
        // block checks it again against the chain's own set.
        return crate::bud::params::BudParams::TESTNET
            .with_update(key, value)
            .map(|_| ());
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
    guard::check_validated(key, params.validate()).map_err(|violation| violation.to_string())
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
    /// DAO-managed encryption parameters for the data market and B.U.D.
    /// This is parameter-only governance: no decrypt/key/read override exists.
    SetEncryptionPolicy(crate::data_market::EncryptionPolicy),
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
    /// Distinct from the attestation transaction, which is the developer's own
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
        manifest_id: Option<crate::bud::ContentId>,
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
    /// Freeze an account on a `PoA` domain's compliance ledger.
    /// Replaces the bare `bool` authority: the vote IS the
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
    /// Install or replace the bridge ceiling of a source domain: the
    /// per-window value a lock-and-mint from that domain may create, sized
    /// from the domain's slashable backing. A mint from a domain without an
    /// installed ceiling is refused on every chain, so this decision is the
    /// only way lock-and-mint opens for a domain.
    InstallBridgeCeiling {
        domain_id: u32,
        policy: crate::cross_domain::economic_guard::DomainCeilingPolicy,
        justification_hash: [u8; 32],
    },
    /// Open a new symbol space for one segment of a B.U.D. object whose
    /// committed space ran out of fresh symbols. `space_root` is the root
    /// over the space's symbols, computed off chain by a repairer that
    /// rebuilt the segment; no symbol goes on chain. A passed vote (two
    /// lanes and LDF, like any parameter change) appends the space after
    /// every space the segment has.
    RecommitSegment {
        object: [u8; 32],
        segment: u64,
        space_root: [u8; 32],
    },
    /// Take public B.U.D. content down. A passed vote (two lanes and LDF)
    /// refuses the content id at registration from then on, deletes every
    /// object holding it, and keeps an object other objects stand on only
    /// until its last dependent is gone. Sealed content cannot be named.
    TakedownContent {
        content: crate::bud::ContentId,
        reason_hash: [u8; 32],
    },
    /// Move a signature scheme one rung along its lifecycle
    /// (`Reserved -> Active -> Deprecated -> Disabled`). `to` is the status
    /// byte of [`crate::crypto::scheme::SchemeStatus`]. With `cutoff_epoch`
    /// the step is a forward-dated retirement: it is written when the
    /// proposal executes and takes effect at the start of that epoch, never
    /// before; it must lie at least `SCHEME_CUTOFF_MIN_LEAD_EPOCHS` past the
    /// epoch the proposal was opened in, and it never activates. The finality
    /// domain can never be disabled.
    SchemeStep {
        scheme: u16,
        to: u8,
        cutoff_epoch: Option<u64>,
    },
    /// Lower the quantum curve alarm to `to_level` (the byte of
    /// [`crate::security::quantum_canary::AlarmLevel::code`]). Only a
    /// decision both lanes adopted lowers the alarm; nothing else does. A
    /// domain the alarm isolated does not come back with it: its operator
    /// readmits it through the ordinary door.
    LiftQuantumAlarm {
        to_level: u8,
    },
}

/// The least number of epochs between opening a forward-dated scheme
/// retirement and its cutoff.
const SCHEME_CUTOFF_MIN_LEAD_EPOCHS: u64 = 100;

/// A forward-dated scheme retirement written by an executed decision and
/// waiting for its epoch.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct ScheduledSchemeCutoff {
    /// The epoch the step takes effect at.
    pub cutoff_epoch: u64,
    /// The scheme identifier.
    pub scheme: u16,
    /// The status byte the scheme moves to.
    pub to: u8,
    /// The proposal that wrote it.
    pub proposal_id: u64,
}

/// Check a scheme step a proposal asks for, before the vote opens.
///
/// # Errors
///
/// A message naming the first rule the step breaks.
fn validate_scheme_step(
    scheme: u16,
    to: u8,
    cutoff_epoch: Option<u64>,
    current_epoch: u64,
) -> Result<(), String> {
    use crate::crypto::scheme::{SchemeId, SchemeStatus};
    let id = SchemeId(scheme);
    if id.info().is_none() {
        return Err(format!(
            "SchemeStep: 0x{scheme:04x} has no row in the scheme table"
        ));
    }
    let status = SchemeStatus::from_byte(to)
        .ok_or_else(|| format!("SchemeStep: status byte {to} names no status"))?;
    if matches!(status, SchemeStatus::Reserved | SchemeStatus::Burned) {
        return Err(format!("SchemeStep: no step reaches {status:?}"));
    }
    crate::core::constitution::guard::check_scheme_step(id, status)
        .map_err(|e| format!("SchemeStep: {e}"))?;
    if let Some(cutoff) = cutoff_epoch {
        if status == SchemeStatus::Active {
            return Err("SchemeStep: a forward-dated cutoff never activates".into());
        }
        let earliest = current_epoch
            .checked_add(SCHEME_CUTOFF_MIN_LEAD_EPOCHS)
            .ok_or_else(|| "SchemeStep: cutoff epoch overflow".to_string())?;
        if cutoff < earliest {
            return Err(format!(
                "SchemeStep: the cutoff must lie at least {SCHEME_CUTOFF_MIN_LEAD_EPOCHS} epochs ahead (epoch {earliest} or later, not {cutoff})"
            ));
        }
    }
    Ok(())
}

impl ProposalType {
    /// The finality gate the proposal's execution passes: a domain record
    /// change is a domain registry action, a content takedown a governance
    /// takedown, everything else a governance parameter change. Each needs
    /// the two-lane vote and LDF.
    #[must_use]
    pub const fn gated_action(&self) -> crate::consensus::universal_finality::GatedAction {
        use crate::consensus::universal_finality::GatedAction;
        match self {
            Self::UnfreezeConsensusDomain { .. }
            | Self::ResetConsensusDomainTip { .. }
            | Self::PoaAddAdmin { .. }
            | Self::PoaRemoveAdmin { .. }
            | Self::InstallBridgeCeiling { .. } => GatedAction::DomainRegistry,
            Self::TakedownContent { .. } => GatedAction::GovernanceTakedown,
            _ => GatedAction::GovernanceParam,
        }
    }

    /// Whether only the block executor can apply this kind, out of
    /// [`GovernanceState::take_passed_actions`]. The epoch boundary has no
    /// writer for them, so it leaves such a decision `Passed` instead of
    /// recording it as executed with nothing changed.
    #[must_use]
    pub const fn applied_by_the_executor_alone(&self) -> bool {
        matches!(
            self,
            Self::UnfreezeConsensusDomain { .. }
                | Self::ResetConsensusDomainTip { .. }
                | Self::PinExternalAnchor { .. }
                | Self::InstallBridgeCeiling { .. }
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ProposalStatus {
    Active,
    Passed,
    Failed,
    Executed,
    /// The vote passed but the state it was meant to change refused it when
    /// it came due: the bound it named no longer held, the anchor it expected
    /// had moved, the domain it named was gone. Recorded instead of
    /// `Executed`, so a reader can tell a decision that took effect from one
    /// that did not, and kept out of the block's verdict, so a decision that
    /// cannot apply never stops the chain.
    Refused,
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
    /// Lane B (work lane) weight voting for, in bonded units.
    #[serde(default)]
    pub lane_b_for: u128,
    /// Lane B weight voting against.
    #[serde(default)]
    pub lane_b_against: u128,
    /// Each lane B voter's bond at the time of its vote.
    #[serde(default)]
    pub lane_b_weights: BTreeMap<Address, u128>,
    /// The hub height of the block that tallied the proposal: it executes
    /// only once that height is LDF-final.
    #[serde(default)]
    pub tallied_height: Option<u64>,
}

/// The eligible weight of each lane when a proposal is tallied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LaneTotals {
    /// Lane A: eligible validator stake.
    pub lane_a: u128,
    /// Lane B: the bonds of the work-lane members.
    pub lane_b: u128,
}

impl LaneTotals {
    /// Whether `a_for` and `b_for` reach two thirds of each lane's whole
    /// eligible weight, each lane on its own.
    ///
    /// A lane that holds no eligible weight passes nothing: a decision is the
    /// two lanes agreeing, and a lane that is not there cannot agree. A chain
    /// whose work lane is still empty therefore takes no decision until the
    /// lane is registered (registration itself needs no decision).
    #[must_use]
    pub fn passes(&self, a_for: u128, b_for: u128) -> bool {
        if guard::check_decision_lanes(self.lane_a, self.lane_b).is_err() {
            return false;
        }
        let lane = |votes: u128, total: u128| {
            votes.saturating_mul(u128::from(DECISION_QUORUM_DENOMINATOR))
                >= total.saturating_mul(u128::from(DECISION_QUORUM_NUMERATOR))
        };
        lane(a_for, self.lane_a) && lane(b_for, self.lane_b)
    }
}

/// The share of each lane's eligible weight a decision needs.
const DECISION_QUORUM_NUMERATOR: u64 = 2;
/// See [`DECISION_QUORUM_NUMERATOR`].
const DECISION_QUORUM_DENOMINATOR: u64 = 3;
const _: () = assert!(guard::quorum_holds(
    DECISION_QUORUM_NUMERATOR,
    DECISION_QUORUM_DENOMINATOR
));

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
            end_epoch: start_epoch.saturating_add(duration),
            votes_for: 0,
            votes_against: 0,
            status: ProposalStatus::Active,
            voters: BTreeMap::new(),
            voter_weights: BTreeMap::new(),
            activation_epoch: None,
            lane_b_for: 0,
            lane_b_against: 0,
            lane_b_weights: BTreeMap::new(),
            tallied_height: None,
        }
    }

    #[must_use]
    pub fn activation_epoch(&self) -> u64 {
        self.activation_epoch.unwrap_or(self.end_epoch)
    }

    #[must_use]
    pub fn activation_ready(&self, current_epoch: u64) -> bool {
        current_epoch >= self.activation_epoch()
    }

    /// One address's ballot across both lanes: `stake` weighs in lane A and
    /// `bond` in lane B.
    ///
    /// An address may hold a validator seat and a work bond at once, and
    /// [`LaneTotals`] then counts it in both lanes. A ballot that weighed in
    /// one lane only would leave the other weight in its lane's total with
    /// nobody able to cast it, so one ballot carries both. Each lane takes an
    /// address once; an address that joined its second lane after it voted
    /// may add that weight, in the same direction.
    ///
    /// # Errors
    ///
    /// The proposal is not active, its window is closed, the address holds no
    /// weight it has not cast yet, or it voted the other way before. Nothing
    /// is recorded on a refusal.
    pub fn cast_vote(
        &mut self,
        voter: Address,
        stake: u64,
        bond: u128,
        vote_for: bool,
        current_epoch: u64,
    ) -> Result<(), String> {
        let lane_a = stake > 0 && !self.voter_weights.contains_key(&voter);
        let lane_b = bond > 0 && !self.lane_b_weights.contains_key(&voter);
        if !lane_a && !lane_b {
            self.check_ballot(&voter, vote_for, current_epoch)?;
            return Err(if stake == 0 && bond == 0 {
                "Governance vote weight must be non-zero".into()
            } else {
                "Already voted".into()
            });
        }
        // Both lanes refuse on the same conditions, so a ballot the first
        // lane took is one the second takes too: no half-recorded vote.
        if lane_a {
            self.add_vote(voter, stake, vote_for, current_epoch)?;
        }
        if lane_b {
            self.add_lane_b_vote(voter, bond, vote_for, current_epoch)?;
        }
        Ok(())
    }

    /// What every ballot is held to, whichever lane weighs it.
    fn check_ballot(
        &self,
        voter: &Address,
        vote_for: bool,
        current_epoch: u64,
    ) -> Result<(), String> {
        if self.status != ProposalStatus::Active {
            return Err("Proposal is not active".into());
        }
        if *voter == Address::zero() {
            return Err("Zero address cannot vote on governance proposals".into());
        }
        if current_epoch < self.start_epoch {
            return Err("Voting period has not started".into());
        }
        // Voting window closed after end_epoch (pairs with finalize gate).
        if current_epoch >= self.end_epoch {
            return Err("Voting period has ended".into());
        }
        if self
            .voters
            .get(voter)
            .is_some_and(|earlier| *earlier != vote_for)
        {
            return Err("Already voted the other way".into());
        }
        Ok(())
    }

    /// A lane A (validator) vote, weighted by its stake. Lane A takes an
    /// address once.
    ///
    /// # Errors
    ///
    /// The ballot conditions of [`Proposal::cast_vote`], a zero stake, or an
    /// address lane A already counted.
    fn add_vote(
        &mut self,
        voter: Address,
        stake: u64,
        vote_for: bool,
        current_epoch: u64,
    ) -> Result<(), String> {
        self.check_ballot(&voter, vote_for, current_epoch)?;
        if stake == 0 {
            return Err("Governance vote stake must be non-zero".into());
        }
        if self.voter_weights.contains_key(&voter) {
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

    /// A lane B (work lane) member's vote, weighted by its bond. The voter
    /// map is shared with lane A, so an address in both lanes votes one way;
    /// lane B takes an address once.
    ///
    /// # Errors
    ///
    /// The ballot conditions of [`Proposal::cast_vote`], a zero bond, or an
    /// address lane B already counted.
    fn add_lane_b_vote(
        &mut self,
        voter: Address,
        bond: u128,
        vote_for: bool,
        current_epoch: u64,
    ) -> Result<(), String> {
        self.check_ballot(&voter, vote_for, current_epoch)?;
        if bond == 0 {
            return Err("Governance vote bond must be non-zero".into());
        }
        if self.lane_b_weights.contains_key(&voter) {
            return Err("Already voted".into());
        }
        if vote_for {
            self.lane_b_for = self.lane_b_for.saturating_add(bond);
        } else {
            self.lane_b_against = self.lane_b_against.saturating_add(bond);
        }
        self.voters.insert(voter, vote_for);
        self.lane_b_weights.insert(voter, bond);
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

    /// The lane B twin of [`Proposal::reduce_vote_weight`]: reduce only the
    /// bond snapshotted for a work-lane voter. The address stays in
    /// `voters`, so a member that leaves and bonds again cannot vote twice.
    pub fn reduce_lane_b_vote_weight(&mut self, voter: &Address, reduction: u128) {
        let Some(vote_for) = self.voters.get(voter).copied() else {
            return;
        };
        let Some(weight) = self.lane_b_weights.get_mut(voter) else {
            return;
        };
        let applied = (*weight).min(reduction);
        if applied == 0 {
            return;
        }
        *weight = weight.saturating_sub(applied);
        if vote_for {
            self.lane_b_for = self.lane_b_for.saturating_sub(applied);
        } else {
            self.lane_b_against = self.lane_b_against.saturating_sub(applied);
        }
    }

    /// Close an open proposal without a tally. Its window ends now, so the
    /// retention of closed proposals counts from here and not from an
    /// activation epoch it never reaches.
    fn close_untallied(&mut self, current_epoch: u64) {
        self.status = ProposalStatus::Failed;
        self.end_epoch = self.end_epoch.min(current_epoch);
        self.activation_epoch = Some(current_epoch);
    }

    /// Tally the proposal once its window has closed: it passes when the
    /// weight voting for it reaches two thirds of the whole eligible weight
    /// of each lane, lane A and lane B separately. There is no participation
    /// floor beside that: abstaining weight counts against.
    pub fn finalize(&mut self, totals: LaneTotals, current_epoch: u64) {
        if self.status != ProposalStatus::Active {
            return;
        }
        // Voting period must have elapsed before finalization
        if current_epoch < self.end_epoch {
            return;
        }
        if totals.passes(u128::from(self.votes_for), self.lane_b_for) {
            self.status = ProposalStatus::Passed;
        } else {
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
    /// Forward-dated scheme retirements written by executed decisions,
    /// ordered by cutoff epoch. Each is applied once, at the start of its
    /// epoch.
    #[serde(default)]
    pub scheduled_scheme_cutoffs: std::collections::BTreeSet<ScheduledSchemeCutoff>,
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
        if !self.scheduled_scheme_cutoffs.is_empty() {
            hasher.update(b"scheduled_scheme_cutoffs_v1");
            hasher.update((self.scheduled_scheme_cutoffs.len() as u64).to_le_bytes());
            for cutoff in &self.scheduled_scheme_cutoffs {
                hasher.update(cutoff.cutoff_epoch.to_le_bytes());
                hasher.update(cutoff.scheme.to_le_bytes());
                hasher.update([cutoff.to]);
                hasher.update(cutoff.proposal_id.to_le_bytes());
            }
        }
        hasher.finalize().into()
    }

    /// [`Self::open_proposal`] for a table where no proposer carries stake: a
    /// full table refuses the newcomer.
    #[cfg(test)]
    pub(crate) fn create_proposal(
        &mut self,
        proposer: Address,
        p_type: ProposalType,
        current_epoch: u64,
        duration: u64,
    ) -> Result<u64, String> {
        self.open_proposal(
            proposer,
            p_type,
            current_epoch,
            duration,
            &std::collections::BTreeMap::new(),
        )
    }

    /// Open a proposal for `proposer` and return its id.
    ///
    /// `stakes` holds the live eligible stake of the proposer and of everyone
    /// who has a proposal open. It decides who keeps a slot once
    /// `MAX_ACTIVE_PROPOSALS` are open. The table used to refuse every
    /// newcomer then, and a slot costs one flat fee and stays taken for the
    /// whole voting window: a dozen validators at the bond floor could hold
    /// every slot for years and leave the chain with no way to vote on
    /// anything, a scheme retirement or a domain unfreeze included. The
    /// weakest open proposal now yields to a proposer with more stake.
    ///
    /// # Errors
    ///
    /// The proposal carries a value its execution would refuse, the duration
    /// is out of bounds, or no slot is open to this proposer. Nothing is
    /// written on a refusal.
    pub fn open_proposal(
        &mut self,
        proposer: Address,
        p_type: ProposalType,
        current_epoch: u64,
        duration: u64,
        stakes: &std::collections::BTreeMap<Address, u64>,
    ) -> Result<u64, String> {
        if proposer == Address::zero() {
            return Err("governance proposer must be non-zero".into());
        }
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
                let _ = (app_id, manifest_id);
                if *developer == Address::zero() {
                    return Err("VerifyHubApp developer must be non-zero".into());
                }
                if website_url_hash == &[0u8; 32] {
                    return Err("VerifyHubApp website_url_hash must be non-zero".into());
                }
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
            ProposalType::SlashValidator {
                address,
                evidence_hash,
            } => {
                if *address == Address::zero() {
                    return Err("SlashValidator address must be non-zero".into());
                }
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
            ProposalType::InstallBridgeCeiling {
                domain_id,
                policy,
                justification_hash,
            } => {
                if *domain_id == 0 {
                    return Err("InstallBridgeCeiling: domain 0 is the hub".into());
                }
                if justification_hash == &[0u8; 32] {
                    return Err("InstallBridgeCeiling justification_hash must be non-zero".into());
                }
                if matches!(
                    policy.backing,
                    crate::cross_domain::external::spec::SecurityBacking::None
                ) {
                    return Err(
                        "InstallBridgeCeiling: a ceiling with no backing is zero; name the \
                         domain's slashable backing"
                            .into(),
                    );
                }
                crate::cross_domain::economic_guard::validate_policy(policy)
                    .map_err(|e| format!("InstallBridgeCeiling: {e}"))?;
            }
            ProposalType::SchemeStep {
                scheme,
                to,
                cutoff_epoch,
            } => validate_scheme_step(*scheme, *to, *cutoff_epoch, current_epoch)?,
            ProposalType::LiftQuantumAlarm { to_level } => {
                match crate::security::quantum_canary::AlarmLevel::from_code(*to_level) {
                    Some(level) if level < crate::security::quantum_canary::AlarmLevel::Isolate => {
                    }
                    _ => {
                        return Err(format!(
                            "LiftQuantumAlarm: level byte {to_level} names no level below Isolate"
                        ))
                    }
                }
            }
            // The root settlement domain is never a PoA compliance domain,
            // and an action that names no admin or account, or no reason,
            // would execute against nobody and leave no audit trail.
            ProposalType::PoaAddAdmin { domain_id, admin }
            | ProposalType::PoaRemoveAdmin { domain_id, admin } => {
                if *domain_id == 0 {
                    return Err("PoA admin proposals cannot target domain 0".into());
                }
                if *admin == Address::zero() {
                    return Err("PoA admin must be non-zero".into());
                }
            }
            ProposalType::FreezePoaAccount {
                domain_id,
                admin,
                address,
                reason_hash,
            }
            | ProposalType::UnfreezePoaAccount {
                domain_id,
                admin,
                address,
                reason_hash,
            } => {
                if *domain_id == 0 {
                    return Err("PoA compliance proposals cannot target domain 0".into());
                }
                if *admin == Address::zero() || *address == Address::zero() {
                    return Err("PoA compliance admin and account must be non-zero".into());
                }
                if *reason_hash == [0u8; 32] {
                    return Err("PoA compliance reason_hash must be non-zero".into());
                }
            }
            ProposalType::WhitelistVerifier { address }
            | ProposalType::DewhitelistVerifier { address } => {
                if *address == Address::zero() {
                    return Err("the verifier address must be non-zero".into());
                }
            }
            // The two B.U.D. kinds: an input execution always refuses must
            // not take a slot, and a takedown without a reason leaves no
            // trail.
            ProposalType::RecommitSegment { space_root, .. } => {
                if space_root == &[0u8; 32] {
                    return Err("RecommitSegment space_root must be non-zero".into());
                }
            }
            ProposalType::TakedownContent {
                content,
                reason_hash,
            } => {
                if content.kind != crate::bud::content_id::ContentIdKind::Public {
                    return Err("TakedownContent reaches public content only".into());
                }
                if reason_hash == &[0u8; 32] {
                    return Err("TakedownContent reason_hash must be non-zero".into());
                }
            }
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

        // Epochs a closed proposal stays in state after its activation epoch.
        const CLOSED_PROPOSAL_RETENTION_EPOCHS: u64 = 1_000;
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
        let displaced = self.slot_to_displace(&proposer, stakes)?;

        // Proposal bandwidth is fee-gated, not hard-capped per proposer. Keep
        // Only the current/future epoch counters so the fee schedule itself does
        // Not become an unbounded consensus map.
        self.proposer_epoch_count
            .retain(|(_, epoch), _| *epoch >= current_epoch);

        // Closed proposals are history, not live state. Drop them after a
        // retention window so the state and its root stay bounded.
        // Active and Passed proposals are kept: they can still change state.
        self.proposals.retain(|p| {
            !matches!(
                p.status,
                ProposalStatus::Failed | ProposalStatus::Executed | ProposalStatus::Refused
            ) || p
                .activation_epoch()
                .checked_add(CLOSED_PROPOSAL_RETENTION_EPOCHS)
                .is_none_or(|keep_until| keep_until >= current_epoch)
        });

        let end_epoch = current_epoch
            .checked_add(duration)
            .ok_or_else(|| "Proposal end_epoch overflow".to_string())?;

        let id = self.next_proposal_id;
        // Checked before anything is written. `+= 1` at `u64::MAX` panics,
        // and the release profile pins overflow checks under panic=abort, so
        // every node executing the proposal would abort on it: a halt, not a
        // refusal. A wrapping step would instead point old ballots, which
        // name a proposal by its id alone, at new proposals.
        let next_proposal_id = self
            .next_proposal_id
            .checked_add(1)
            .ok_or_else(|| "Proposal id space is exhausted".to_string())?;
        let mut proposal = Proposal::new(id, proposer, p_type, current_epoch, duration);
        let activation_epoch = end_epoch
            .checked_add(activation_delay_epochs(&proposal.p_type))
            .ok_or_else(|| "Proposal activation_epoch overflow".to_string())?;
        // An amendment names the epoch it takes effect from. The voters
        // agreed to that epoch, so the parameter is not written before it. A
        // passed proposal stays in state until it activates, so the epoch may
        // not lie further ahead than the longest vote does.
        let activation_epoch = match &proposal.p_type {
            ProposalType::SetConstitutionParameter(parameter) => {
                if parameter.effective_epoch
                    > activation_epoch.saturating_add(MAX_PROPOSAL_DURATION)
                {
                    return Err(format!(
                        "a constitution parameter may take effect at most {MAX_PROPOSAL_DURATION} \
                         epochs after its vote activates"
                    ));
                }
                activation_epoch.max(parameter.effective_epoch)
            }
            _ => activation_epoch,
        };
        // Nothing below refuses, so a displaced proposal always makes room
        // for one that opens.
        if let Some(weakest) = displaced.and_then(|id| self.find_proposal_mut(id)) {
            tracing::info!(
                "Governance proposal {} yields its slot to proposal {id}",
                weakest.id
            );
            weakest.close_untallied(current_epoch);
        }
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
        proposal.activation_epoch = Some(activation_epoch);
        self.proposals.push(proposal);
        self.next_proposal_id = next_proposal_id;
        // Increment only after proposal creation succeeds; the next submission
        // Observes the escalated fee multiplier.
        let count = self
            .proposer_epoch_count
            .entry((proposer, current_epoch))
            .or_insert(0);
        *count += 1;
        Ok(id)
    }

    /// The open proposal that yields its slot to `proposer`, or `None` while a
    /// slot is free.
    ///
    /// An open proposal weighs the larger of its proposer's live stake and the
    /// stake that voted for it, so support protects a proposal whoever opened
    /// it. The lightest one yields, the newest among equals, and only to a
    /// proposer that outweighs it.
    fn slot_to_displace(
        &self,
        proposer: &Address,
        stakes: &std::collections::BTreeMap<Address, u64>,
    ) -> Result<Option<u64>, String> {
        let stake_of = |address: &Address| stakes.get(address).copied().unwrap_or(0);
        let open = self.active_proposals();
        if open.len() < MAX_ACTIVE_PROPOSALS {
            return Ok(None);
        }
        open.into_iter()
            .map(|p| (stake_of(&p.proposer).max(p.votes_for), p.id))
            .min_by_key(|(weight, id)| (*weight, std::cmp::Reverse(*id)))
            .filter(|(weight, _)| stake_of(proposer) > *weight)
            .map(|(_, id)| Some(id))
            .ok_or_else(|| "Too many active proposals".into())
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
    ///
    /// Each action carries the id of the proposal it came from, so the block
    /// executor can record a refusal against the decision that was refused
    /// (see [`Self::refuse_executed`]).
    ///
    /// `admitted` is the caller's finality gate: a proposal it holds back
    /// stays `Passed` and is offered again in a later block.
    pub fn take_passed_actions(
        &mut self,
        current_epoch: u64,
        admitted: impl Fn(&Proposal) -> bool,
    ) -> Vec<(u64, GovernanceAction)> {
        let mut actions = Vec::new();
        for proposal in &mut self.proposals {
            if proposal.status != ProposalStatus::Passed
                || !proposal.activation_ready(current_epoch)
                || !admitted(proposal)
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
                ProposalType::InstallBridgeCeiling {
                    domain_id,
                    policy,
                    justification_hash,
                } => Some(GovernanceAction::InstallBridgeCeiling {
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
                | ProposalType::RecommitSegment { .. }
                | ProposalType::TakedownContent { .. }
                | ProposalType::SchemeStep { .. }
                | ProposalType::LiftQuantumAlarm { .. }
                | ProposalType::UnfreezePoaAccount { .. } => None,
            };
            if let Some(a) = action {
                proposal.status = ProposalStatus::Executed;
                actions.push((proposal.id, a));
            }
        }
        actions
    }

    /// Record that a passed decision was refused by the state it was meant to
    /// change. Only a proposal this block marked `Executed` moves; any other
    /// status is left as it is.
    pub fn refuse_executed(&mut self, proposal_id: u64) {
        if let Some(proposal) = self.find_proposal_mut(proposal_id) {
            if proposal.status == ProposalStatus::Executed {
                proposal.status = ProposalStatus::Refused;
            }
        }
    }
}

/// Actions produced by governance proposal
/// Execution. The executor applies these to the AI registry state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GovernanceAction {
    WhitelistVerifier(Address),
    DewhitelistVerifier(Address),
    SetEncryptionPolicy(crate::data_market::EncryptionPolicy),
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
    /// Freeze an account on a `PoA` domain's compliance ledger.
    /// Replaces the bare `bool` authority: the vote IS the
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
    /// Install a source domain's bridge ceiling (see
    /// [`ProposalType::InstallBridgeCeiling`]). Applied in block execution.
    InstallBridgeCeiling {
        domain_id: u32,
        policy: crate::cross_domain::economic_guard::DomainCeilingPolicy,
        justification_hash: [u8; 32],
    },
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_bridge_ceiling_needs_a_backing_a_justification_and_a_domain() {
        use crate::cross_domain::economic_guard::DomainCeilingPolicy;
        use crate::cross_domain::external::spec::SecurityBacking;
        let mut gov = GovernanceState::default();
        let proposer = Address::from([7u8; 32]);
        let backed = DomainCeilingPolicy {
            backing: SecurityBacking::Work {
                difficulty_bits: 20,
            },
            work_window_cap_atoms: 1_000_000,
            ..DomainCeilingPolicy::default()
        };
        let install = |domain_id, policy: &DomainCeilingPolicy, justification_hash| {
            ProposalType::InstallBridgeCeiling {
                domain_id,
                policy: policy.clone(),
                justification_hash,
            }
        };
        assert!(gov
            .create_proposal(proposer, install(0, &backed, [1; 32]), 0, 10)
            .is_err());
        assert!(gov
            .create_proposal(proposer, install(5, &backed, [0; 32]), 0, 10)
            .is_err());
        assert!(gov
            .create_proposal(
                proposer,
                install(5, &DomainCeilingPolicy::default(), [1; 32]),
                0,
                10
            )
            .is_err());
        assert!(gov
            .create_proposal(proposer, install(5, &backed, [1; 32]), 0, 10)
            .is_ok());
        assert_eq!(
            activation_delay_epochs(&install(5, &backed, [1; 32])),
            GOVERNANCE_POLICY_ACTIVATION_DELAY_EPOCHS
        );
        assert_eq!(
            install(5, &backed, [1; 32]).gated_action(),
            crate::consensus::universal_finality::GatedAction::DomainRegistry
        );
    }

    #[test]
    fn a_proposal_needs_two_thirds_of_each_lane_separately() {
        let totals = LaneTotals {
            lane_a: 900,
            lane_b: 300,
        };
        assert!(totals.passes(600, 200));
        // Lane A alone at full weight cannot carry lane B.
        assert!(!totals.passes(900, 199));
        assert!(!totals.passes(599, 300));
        // An empty lane passes nothing, however much of the other lane
        // votes for it, and a chain with no weight passes nothing.
        let bring_up = LaneTotals {
            lane_a: 900,
            lane_b: 0,
        };
        assert!(!bring_up.passes(900, 0));
        assert!(!bring_up.passes(900, 1));
        let no_stake = LaneTotals {
            lane_a: 0,
            lane_b: 300,
        };
        assert!(!no_stake.passes(0, 300));
        assert!(!LaneTotals::default().passes(0, 0));

        let proposer = Address::from([1u8; 32]);
        let worker = Address::from([2u8; 32]);
        let mut p = Proposal::new(0, proposer, ProposalType::ChangeBaseFee(2), 0, 10);
        p.add_vote(proposer, 600, true, 0).unwrap();
        p.add_lane_b_vote(worker, 150, true, 0).unwrap();
        assert!(p.add_lane_b_vote(worker, 150, true, 0).is_err());
        let mut short = p.clone();
        short.finalize(totals, 10);
        assert_eq!(short.status, ProposalStatus::Failed);
        p.add_lane_b_vote(Address::from([3u8; 32]), 50, true, 0)
            .unwrap();
        p.finalize(totals, 10);
        assert_eq!(p.status, ProposalStatus::Passed);
    }

    /// An address that holds a validator seat and a work bond is counted in
    /// both lane totals, so its one ballot must weigh in both. The executor
    /// used to put it in lane A alone, and its bond stayed in lane B's total
    /// as weight nobody could cast.
    #[test]
    fn one_ballot_carries_both_lane_weights_of_an_address() {
        let dual = Address::from([7u8; 32]);
        let fresh = || Proposal::new(0, dual, ProposalType::ChangeBaseFee(2), 0, 10);
        let totals = LaneTotals {
            lane_a: 100,
            lane_b: 60,
        };

        let mut p = fresh();
        p.cast_vote(dual, 100, 60, true, 0).unwrap();
        assert_eq!((p.votes_for, p.lane_b_for), (100, 60));
        assert_eq!(
            p.cast_vote(dual, 100, 60, true, 0).unwrap_err(),
            "Already voted"
        );
        assert_eq!((p.votes_for, p.lane_b_for), (100, 60));
        p.finalize(totals, 10);
        assert_eq!(p.status, ProposalStatus::Passed);

        // A bond posted after the lane A ballot adds its weight once, and
        // only in the direction the address already took.
        let mut late = fresh();
        late.cast_vote(dual, 100, 0, true, 0).unwrap();
        assert_eq!(
            late.cast_vote(dual, 100, 60, false, 1).unwrap_err(),
            "Already voted the other way"
        );
        assert_eq!((late.votes_for, late.lane_b_against), (100, 0));
        late.cast_vote(dual, 100, 60, true, 1).unwrap();
        assert_eq!((late.votes_for, late.lane_b_for), (100, 60));
        assert!(late.cast_vote(dual, 100, 60, true, 1).is_err());

        // Weight that left a lane does not come back with a second ballot.
        late.reduce_lane_b_vote_weight(&dual, u128::MAX);
        assert_eq!(late.lane_b_for, 0);
        assert!(late.cast_vote(dual, 0, 60, true, 1).is_err());

        // No weight, no ballot; and nothing is recorded for the address.
        let mut none = fresh();
        assert!(none.cast_vote(dual, 0, 0, true, 0).is_err());
        assert!(none.voters.is_empty());
        // The window and the zero address bind the combined ballot too.
        assert!(none.cast_vote(dual, 1, 1, true, 10).is_err());
        assert!(none.cast_vote(Address::zero(), 1, 1, true, 0).is_err());
        assert!(none.voters.is_empty());
    }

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
    /// The last proposal id is issued once; the counter never wraps back
    /// onto ids that old ballots name.
    #[test]
    fn the_proposal_counter_refuses_to_wrap() {
        let proposer = Address::from([1u8; 32]);
        let mut gov = GovernanceState {
            next_proposal_id: u64::MAX - 1,
            ..GovernanceState::default()
        };
        let last = gov
            .create_proposal(proposer, ProposalType::ChangeBaseFee(5), 0, 10)
            .expect("the last id is issued");
        assert_eq!(last, u64::MAX - 1);
        assert_eq!(gov.next_proposal_id, u64::MAX);
        let before = gov.proposals.len();
        assert!(gov
            .create_proposal(proposer, ProposalType::ChangeBaseFee(6), 0, 10)
            .is_err());
        assert_eq!(gov.proposals.len(), before);
        assert_eq!(gov.next_proposal_id, u64::MAX);
    }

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
        let actions: Vec<crate::core::governance::GovernanceAction> = gov
            .take_passed_actions(u64::MAX, |_| true)
            .into_iter()
            .map(|(_, action)| action)
            .collect();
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
    fn governance_take_passed_actions_whitelist() {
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

        let actions: Vec<crate::core::governance::GovernanceAction> = gov
            .take_passed_actions(u64::MAX, |_| true)
            .into_iter()
            .map(|(_, action)| action)
            .collect();
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0], GovernanceAction::WhitelistVerifier(verifier));

        // Proposal should now be Executed
        let p = gov.find_proposal_mut(0).unwrap();
        assert_eq!(p.status, ProposalStatus::Executed);
    }

    #[test]
    fn governance_take_passed_actions_waits_for_activation() {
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
            .take_passed_actions(proposal_end_epoch(&gov, 0), |_| true)
            .is_empty());
        assert!(gov.take_passed_actions(activation - 1, |_| true).is_empty());
        assert_eq!(
            gov.find_proposal_mut(0).unwrap().status,
            ProposalStatus::Passed
        );

        // The activation epoch executes it exactly once.
        let actions: Vec<crate::core::governance::GovernanceAction> = gov
            .take_passed_actions(activation, |_| true)
            .into_iter()
            .map(|(_, action)| action)
            .collect();
        assert_eq!(actions, vec![GovernanceAction::WhitelistVerifier(verifier)]);
        assert_eq!(
            gov.find_proposal_mut(0).unwrap().status,
            ProposalStatus::Executed
        );
        assert!(gov.take_passed_actions(activation + 1, |_| true).is_empty());
    }

    fn proposal_end_epoch(gov: &GovernanceState, id: u64) -> u64 {
        gov.proposals
            .iter()
            .find(|p| p.id == id)
            .expect("proposal exists")
            .end_epoch
    }

    #[test]
    fn governance_take_passed_actions_dewhitelist() {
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

        let actions: Vec<crate::core::governance::GovernanceAction> = gov
            .take_passed_actions(u64::MAX, |_| true)
            .into_iter()
            .map(|(_, action)| action)
            .collect();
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

        let actions: Vec<crate::core::governance::GovernanceAction> = gov
            .take_passed_actions(u64::MAX, |_| true)
            .into_iter()
            .map(|(_, action)| action)
            .collect();
        assert!(
            actions.is_empty(),
            "ChangeBaseFee should not produce governance actions"
        );
    }

    #[test]
    fn governance_rejects_invalid_encryption_policy_proposal() {
        let mut gov = GovernanceState::default();
        let proposer = Address::from([0x01; 32]);
        let invalid = crate::data_market::EncryptionPolicy {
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
        let policy = crate::data_market::EncryptionPolicy {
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
        let actions: Vec<crate::core::governance::GovernanceAction> = gov
            .take_passed_actions(u64::MAX, |_| true)
            .into_iter()
            .map(|(_, action)| action)
            .collect();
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
        let actions: Vec<crate::core::governance::GovernanceAction> = gov
            .take_passed_actions(u64::MAX, |_| true)
            .into_iter()
            .map(|(_, action)| action)
            .collect();
        assert_eq!(
            actions,
            vec![GovernanceAction::SetConstitutionParameter(update)]
        );
    }

    /// An amendment is not in force before the epoch it names, and that epoch
    /// may not hold the passed proposal in state without end.
    #[test]
    fn an_amendment_waits_for_the_epoch_it_names() {
        let mut gov = GovernanceState::default();
        let proposer = Address::from([0x01; 32]);
        let amendment = |effective_epoch| {
            ProposalType::SetConstitutionParameter(ConstitutionParameter::new(
                ConstitutionParameterKey::MinConstitutionProposalEpochs,
                ConstitutionValue::U64(50),
                effective_epoch,
                [2u8; 32],
            ))
        };
        let late = gov
            .create_proposal(proposer, amendment(500), 0, 10)
            .unwrap();
        let early = gov.create_proposal(proposer, amendment(1), 0, 10).unwrap();
        for id in [late, early] {
            gov.find_proposal_mut(id).unwrap().status = ProposalStatus::Passed;
        }
        let taken = |gov: &mut GovernanceState, epoch| -> Vec<u64> {
            gov.take_passed_actions(epoch, |_| true)
                .into_iter()
                .map(|(id, _)| id)
                .collect()
        };
        // An epoch that is already past changes nothing about the delay.
        let own_delay = gov.find_proposal_mut(early).unwrap().activation_epoch();
        assert!(own_delay > 10);
        assert!(taken(&mut gov, own_delay - 1).is_empty());
        assert_eq!(taken(&mut gov, own_delay), [early]);
        assert!(taken(&mut gov, 499).is_empty());
        assert_eq!(taken(&mut gov, 500), [late]);

        let err = gov
            .create_proposal(proposer, amendment(u64::MAX), 0, 10)
            .unwrap_err();
        assert!(err.contains("at most"), "{err}");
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

    /// A table filled by thirteen proposers with `stake` each, every slot for
    /// the longest window a proposal may ask for.
    fn full_table(stake: u64) -> (GovernanceState, std::collections::BTreeMap<Address, u64>) {
        let mut gov = GovernanceState::default();
        let mut stakes = std::collections::BTreeMap::new();
        for seat in 1u8..=13 {
            let squatter = Address::from([seat; 32]);
            stakes.insert(squatter, stake);
            for _ in 0..MAX_ACTIVE_PROPOSALS_PER_PROPOSER {
                if gov.active_proposal_count() == MAX_ACTIVE_PROPOSALS {
                    break;
                }
                gov.open_proposal(
                    squatter,
                    ProposalType::ChangeBaseFee(100),
                    0,
                    100_000,
                    &stakes,
                )
                .unwrap_or_else(|e| panic!("seat {seat}: {e}"));
            }
        }
        assert_eq!(gov.active_proposal_count(), MAX_ACTIVE_PROPOSALS);
        (gov, stakes)
    }

    /// Thirteen validators at the bond floor could hold every proposal slot
    /// for 100,000 epochs, and nobody else could then vote on anything. The
    /// newest of the lightest proposals now yields to more stake, and an
    /// equal or a smaller stake still finds the table full.
    #[test]
    fn a_full_table_yields_its_lightest_slot_to_more_stake() {
        let (mut gov, mut stakes) = full_table(1_000);
        let newest = gov.active_proposals().last().unwrap().id;

        for (byte, stake) in [(0xC1u8, 999u64), (0xC2, 1_000)] {
            let light = Address::from([byte; 32]);
            stakes.insert(light, stake);
            let before = gov.root();
            let err = gov
                .open_proposal(light, ProposalType::ChangeBaseFee(200), 7, 10, &stakes)
                .expect_err("no more stake than the lightest proposal, no slot");
            assert_eq!(err, "Too many active proposals");
            assert_eq!(gov.root(), before, "a refusal writes nothing");
        }

        let heavy = Address::from([0xC3; 32]);
        stakes.insert(heavy, 1_001);
        let opened = gov
            .open_proposal(heavy, ProposalType::ChangeBaseFee(200), 7, 10, &stakes)
            .expect("more stake than the lightest proposal takes its slot");
        assert_eq!(gov.active_proposal_count(), MAX_ACTIVE_PROPOSALS);
        assert_eq!(
            gov.find_proposal_mut(opened).unwrap().status,
            ProposalStatus::Active
        );
        let displaced = gov.find_proposal_mut(newest).unwrap();
        assert_eq!(displaced.status, ProposalStatus::Failed);
        assert_eq!(displaced.end_epoch, 7);
        assert_eq!(
            displaced.activation_epoch(),
            7,
            "retention counts from the epoch the proposal closed in"
        );
    }

    /// Support protects a proposal whoever opened it: the slot goes to the
    /// lightest proposal, counted by its proposer's stake or by its votes,
    /// whichever is larger.
    #[test]
    fn votes_keep_a_small_proposers_slot() {
        let (mut gov, mut stakes) = full_table(1_000);
        let ids: Vec<u64> = gov.active_proposals().iter().map(|p| p.id).collect();
        let (unbacked, backed) = ids.split_first().unwrap();
        for id in backed {
            gov.find_proposal_mut(*id)
                .unwrap()
                .add_vote(Address::from([0xD0; 32]), 50_000, true, 0)
                .unwrap();
        }
        let heavy = Address::from([0xD1; 32]);
        stakes.insert(heavy, 40_000);
        gov.open_proposal(heavy, ProposalType::ChangeBaseFee(200), 1, 10, &stakes)
            .expect("the one proposal without votes yields");
        assert_eq!(
            gov.find_proposal_mut(*unbacked).unwrap().status,
            ProposalStatus::Failed
        );
        assert_eq!(
            gov.open_proposal(heavy, ProposalType::ChangeBaseFee(200), 1, 10, &stakes)
                .expect_err("every other open proposal outweighs this proposer"),
            "Too many active proposals"
        );
    }

    /// A value the execution of a passed vote always refuses must not take a
    /// slot for a whole voting window.
    #[test]
    fn a_vote_that_could_never_apply_is_refused_when_it_opens() {
        use crate::bud::content_id::{ContentId, ContentIdKind};
        let content = |kind| ContentId {
            kind,
            digest: [0x71; 32],
            len: 32,
        };
        let member = Address::from([0x72; 32]);
        let cases = [
            (
                ProposalType::SlashValidator {
                    address: Address::zero(),
                    evidence_hash: [1; 32],
                },
                ProposalType::SlashValidator {
                    address: member,
                    evidence_hash: [1; 32],
                },
            ),
            (
                ProposalType::WhitelistVerifier {
                    address: Address::zero(),
                },
                ProposalType::WhitelistVerifier { address: member },
            ),
            (
                ProposalType::DewhitelistVerifier {
                    address: Address::zero(),
                },
                ProposalType::DewhitelistVerifier { address: member },
            ),
            (
                ProposalType::TakedownContent {
                    content: content(ContentIdKind::Sealed),
                    reason_hash: [2; 32],
                },
                ProposalType::TakedownContent {
                    content: content(ContentIdKind::Public),
                    reason_hash: [2; 32],
                },
            ),
            (
                ProposalType::TakedownContent {
                    content: content(ContentIdKind::Public),
                    reason_hash: [0; 32],
                },
                ProposalType::TakedownContent {
                    content: content(ContentIdKind::Public),
                    reason_hash: [3; 32],
                },
            ),
        ];
        let proposer = Address::from([0x73; 32]);
        for (refused, accepted) in cases {
            let mut gov = GovernanceState::default();
            assert!(
                gov.create_proposal(proposer, refused.clone(), 0, 10)
                    .is_err(),
                "{refused:?} can never apply"
            );
            assert!(gov.proposals.is_empty());
            assert!(gov.create_proposal(proposer, accepted, 0, 10).is_ok());
        }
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
        assert!(gov.take_passed_actions(0, |_| true).is_empty());
        let actions: Vec<crate::core::governance::GovernanceAction> = gov
            .take_passed_actions(u64::MAX, |_| true)
            .into_iter()
            .map(|(_, action)| action)
            .collect();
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
}
