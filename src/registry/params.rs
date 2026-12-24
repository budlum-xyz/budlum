//! Tunable parameters for the permissionless registry.
//!
//! Per the instruction set these MUST NOT be hard-coded: minimum stake, the
//! Unbonding window and the per-offence slashing ratios are all governance /
//! Config parameters so they can change over the life of the chain without a
//! Code change. [`RegistryParams::default`] provides sane devnet defaults that
//! Are deliberately aligned with the existing consensus constants (see the
//! `Default` impl) so introducing the registry does not change current
//! Economic behaviour.
//! Convenience: exposed for CLI, RPC, SDK, and multi-VM runtime callers.

use crate::core::chain_config::FIXED_POINT_SCALE;
use serde::{Deserialize, Serialize};

/// Parts-per-million denominator. A rate equal to this is 100%.
pub const PPM_DENOMINATOR: u64 = 1_000_000;

/// How many epochs a liveness offender stays jailed.
///
/// A liveness offence is absence, and absence is what a healthy validator
/// looks like during a partition, a disk failure or a datacentre reboot.
/// Making that permanent punishes an outage the way it punishes abandonment,
/// so the penalty carries a term: stake is cut once, the validator is barred
/// for this many epochs, and `AccountState::advance_epoch` then releases it.
///
/// A constant rather than a `RegistryParams` field on purpose. That struct is
/// serialised into the state root, so adding to it changes the shape every
/// stored snapshot was written with, which is a migration rather than a fix.
/// The number was already hardcoded in `AccountState::slash_validator`; this
/// gives the two slashing sites one place to read it from without touching a
/// consensus-critical layout.
pub const LIVENESS_JAIL_EPOCHS: u64 = 7;

/// Reserved `.bud` labels and `budlum.xyz` infrastructure subdomains.
///
/// Shared between BNS consensus validation and the HTTP gateway: none of these
/// labels may be registered directly or resolved through BNS on the gateway,
/// and only authorized `BNS_PRIMARY_SELLERS` may list them as `Primary` offers.
pub const RESERVED_LABELS: &[&str] = &[
    "bud",
    "www",
    "app",
    "api",
    "rpc",
    "docs",
    "mail",
    "explorer",
    "faucet",
    "status",
    "testnet",
    "mainnet",
    "devnet",
    "seed",
    "seed-1",
    "root",
    "admin",
    "bns",
    "budlum",
    "validator",
    "node",
    "gateway",
];

/// Minimum `.bud` registration or renewal duration in epochs (rejects 1-epoch squatting).
pub const MIN_DURATION: u64 = 10;

/// Maximum `.bud` registration or post-renewal remaining duration in epochs
/// (10 years at ~100 epochs/day).
pub const MAX_DURATION: u64 = 365_000;

/// Renewal grace period in epochs (~30 days at ~100 epochs/day) during which
/// resolution and mutations fail closed, third-party registration is blocked,
/// and only the existing owner may rescue the `.bud` name via `BnsRenew`.
pub const GRACE_PERIOD: u64 = 3_000;

/// Maximum live or grace-period `.bud` names a single address may hold at once.
pub const MAX_NAMES_PER_OWNER: usize = 64;

/// Maximum key-value text/profile/multi-chain records stored on one `.bud` name.
pub const MAX_RECORDS_PER_NAME: usize = 32;

/// Maximum ASCII byte length of a `.bud` record key (e.g. `avatar`, `com.github`, `addr.eth`).
pub const MAX_RECORD_KEY_LEN: usize = 64;

/// Maximum UTF-8 byte length of a `.bud` record value.
pub const MAX_RECORD_VALUE_BYTES: usize = 512;

/// Economic / timing parameters that gate participation and slashing.
///
/// `*_slash_ratio_fixed` values are `FIXED_POINT_SCALE`-scaled fractions in
/// `[0, FIXED_POINT_SCALE]` (e.g. `FIXED_POINT_SCALE / 2` == 50%).
///
/// # Adding a field is a state-format change
///
/// This struct is bincode-serialized into
/// `PermissionlessRegistry::root()`, which feeds the state root. bincode
/// encodes fields positionally with no names and no length prefix per struct,
/// so a snapshot written by an older binary has fewer fields than a newer
/// binary expects and fails to deserialize - `#[serde(default)]` on the
/// `params` field in `PermissionlessRegistry` only covers the field being
/// *absent*, not being *short*.
///
/// Two consequences, both intended here and both worth stating so the next
/// person adding a field knows what they are signing up for:
///
/// 1. Snapshots taken before the new field cannot be loaded afterwards.
/// 2. The state root changes, because `root()` hashes the serialized params.
///
/// That is acceptable pre-mainnet, where the chain is reset between releases.
/// After launch it is a migration, and the right shape is a versioned params
/// struct rather than an in-place field addition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryParams {
    /// Minimum stake required to *newly* register for a role. This is an
    /// Economic floor, not a permission: any account meeting it may join.
    pub min_stake: u64,
    /// Number of epochs unbonded stake stays locked before withdrawal.
    pub unbonding_epochs: u64,
    /// Penalty ratio for equivocation / double-sign (severe).
    pub double_sign_slash_ratio_fixed: u64,
    /// Penalty ratio for liveness / downtime faults (light).
    pub liveness_slash_ratio_fixed: u64,
    /// Penalty ratio for provable malicious behaviour (maximal).
    pub malicious_slash_ratio_fixed: u64,
    /// Number of *consecutive* epochs a validator may miss expected consensus
    /// Participation before a liveness fault is raised (and slashed). Counted
    /// Consecutively and reset on any participation, never cumulative, so a
    /// Validator is not disproportionately punished for scattered misses.
    pub liveness_max_missed_epochs: u64,
    /// Fee required to submit a slashing report, as an anti-spam/DoS measure.
    /// Refunded to the reporter if the report turns out actionable (a correct
    /// Accusation must not be penalised); burned/kept otherwise. Set to 0 to
    /// Disable the fee entirely. Keeping the endpoint permissionless (anyone who
    /// Pays can submit) while making mass spam economically expensive and
    /// Sybil-resistant (each identity must also pay).
    pub slashing_report_fee: u64,
    /// Fee required to submit a ZK proof, as an anti-spam/DoS measure. Refunded
    /// If the proof verifies (an honest prover is never penalised); burned if it
    /// Fails verification. Set to 0 to disable. Same permissionless-but-costly
    /// Pattern as `slashing_report_fee`.
    pub proof_submission_fee: u64,
    /// Fee required to register an AI model (AI inference layer), as an anti-sybil/DoS
    /// measure on the model registry. Governance-tunable per network; set to
    /// 0 to disable. Charged as an exact cost on top of the base transaction
    /// fee (H1 exact-cost pattern): paying less is rejected, paying more is
    /// not refunded - the difference is burned like any overpay.
    pub ai_model_register_fee: u64,
    /// Reward paid to a *registered* prover (PROVER role) for a proof that
    /// Verifies and advances domain state. Unregistered submitters still have
    /// Their valid proofs accepted but earn no reward. Set to 0 to disable
    /// Rewards.
    pub prover_reward: u64,
    /// Maximum number of cryptographically-invalid finality votes a validator
    /// May send within a single epoch before an `InvalidSignatureSpam` fault is
    /// Raised (and slashed). Counted per-epoch and reset each epoch.
    /// Set to 0 to disable invalid-vote-spam slashing entirely.
    ///
    /// Governance-settable: in `GOVERNANCE_PARAMETER_WHITELIST`, handled by
    /// Both `apply_registry_parameter_update` arms, and bounded by
    /// [`Self::validate`]. The `Default` impl called this
    /// "governance-tunable per network" for a while before any of that was
    /// True, which made a passed proposal fail at execution with "governance
    /// Parameter is not whitelisted".
    pub max_invalid_votes_per_epoch: u64,
    /// Deprecated compatibility flag. Absence is suspension-only;
    /// setting this never enables liveness slashing. It remains in the
    /// snapshot/governance schema so historical parameter updates decode.
    pub liveness_slashing_enabled: bool,
    /// Relayer's cut of an inbound bridge transfer, in parts-per-million of the
    /// arriving amount.
    ///
    /// This is what lets someone bridge *into* Budlum without holding a single
    /// $BUD: the fee is taken from the asset arriving, never from a Budlum
    /// balance the user does not have yet.
    pub bridge_relayer_fee_ppm: u64,
    /// Floor on that cut, in base units of the arriving asset.
    ///
    /// A pure percentage rounds to zero on small transfers - at 1% every
    /// transfer under 100 units paid the relayer nothing, so an attacker could
    /// split a large bridge into 99-unit pieces and move it for free while
    /// relayers carried the external gas. The floor is what makes each relayed
    /// message cost something regardless of size.
    ///
    /// A transfer that cannot cover the floor is rejected rather than relayed
    /// at a loss.
    pub bridge_relayer_min_fee: u64,

    /// Protocol cut of a plain value transfer, in parts-per-million of the
    /// amount moved.
    ///
    /// The flat fee alone does not see the amount at all: `validate_transaction`
    /// only requires `tx.fee >= base_fee`, and `tx.amount` appears solely in the
    /// overflow guard and the balance check. Someone moving one base unit and
    /// someone moving a quadrillion paid exactly the same, which is the transfer
    /// twin of the storage deal that charged the same for 1 KiB and 16 MiB.
    ///
    /// The struct default is `0` ("not configured"). The decided protocol
    /// rate is 0.2% (user decision 2026-09-01); production networks set it
    /// through governance, and `0` expresses "free" explicitly.
    pub transfer_fee_ppm: u64,

    /// Protocol cut of a swap, in parts-per-million.
    ///
    /// Separate from `transfer_fee_ppm` because a swap consumes more of the
    /// network than a transfer does and the two are priced independently in the
    /// economic model. No swap transaction type exists yet; the parameter is
    /// here so the rate is decided once, in the same place as its siblings,
    /// rather than appearing as a literal at whatever call site lands first.
    pub swap_fee_ppm: u64,

    /// Protocol cut of an outbound bridge transfer, in parts-per-million.
    ///
    /// Distinct from `bridge_relayer_fee_ppm`, which pays the relayer out of an
    /// *arriving* asset. This one is the protocol's own cut on the way out, and
    /// the two are not interchangeable: one is compensation for work done, the
    /// other is revenue.
    pub bridge_fee_ppm: u64,
    /// Share of an application's eligible protocol fee, in parts-per-million.
    ///
    /// The remainder stays on the existing protocol path. A zero value keeps
    /// the application share disabled until a network profile explicitly opts
    /// in. The testnet profile uses 400,000 ppm (40 percent). Governance can
    /// change it as the application fee policy evolves.
    pub app_fee_share_ppm: u64,
    /// Fixed fee charged in addition to the base transaction fee when an
    /// account registers an `AppBinding` application. A non-zero fee keeps application
    /// identity rows from being a free state-growth vector; the testnet
    /// profile uses one base unit.
    pub app_binding_registration_fee: u64,
    /// Number of blocks used when an `AppBinding` intent leaves its deadline at zero.
    /// The testnet profile fixes this default at 600 blocks; an explicit
    /// deadline can still be chosen by the intent owner within policy.
    pub app_binding_default_intent_deadline_blocks: u64,
    /// Highest commission a validator may take from its delegators' rewards,
    /// in parts-per-million. TESTNET-DEFAULT: 200,000 (20 percent).
    pub max_validator_commission_ppm: u64,
    /// Largest commission change a validator may make in one epoch, in
    /// parts-per-million. TESTNET-DEFAULT: 10,000 (one point).
    pub max_commission_change_ppm_per_epoch: u64,
    /// Epochs an undelegated amount stays locked, and slashable, before it
    /// can be withdrawn. TESTNET-DEFAULT: 100 epochs.
    pub delegation_unbonding_epochs: u64,
    /// Smallest amount a *new* delegation position may hold, in base units.
    ///
    /// The delegation fee is flat, so without a floor a funded account can
    /// create positions one base unit at a time. Every node then pays the
    /// enlarged per-block and per-epoch work those positions cause for the
    /// life of the chain, while the attacker recovers its principal by
    /// undelegating. TESTNET-DEFAULT: 100 base units.
    pub min_delegation_amount: u64,
    /// Largest number of active delegation positions one validator may carry.
    ///
    /// The global `MAX_DELEGATIONS` ceiling bounds the whole table; this one
    /// bounds the slice a single validator's stake operations, epoch close and
    /// slash have to walk, so one popular validator cannot turn every block
    /// that touches it into a scan of the entire delegation table.
    /// TESTNET-DEFAULT: 1,000 positions.
    pub max_delegations_per_validator: u64,
}

/// Deterministic split of an eligible protocol fee between an application and
/// the existing protocol destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApplicationFeeSplit {
    pub application: u64,
    pub protocol: u64,
}

impl RegistryParams {
    /// Resolve the slash ratio for a given condition.
    #[must_use]
    pub const fn slash_ratio(&self, condition: super::permissionless::SlashingCondition) -> u64 {
        // Spelled out rather than glob-imported: `enum_glob_use` pulls three
        // bare names into scope that read like locals at the match arms, and
        // a fourth condition added later would land here silently.
        match condition {
            super::permissionless::SlashingCondition::DoubleSign => {
                self.double_sign_slash_ratio_fixed
            }
            super::permissionless::SlashingCondition::LivenessFault => {
                self.liveness_slash_ratio_fixed
            }
            super::permissionless::SlashingCondition::MaliciousBehaviour => {
                self.malicious_slash_ratio_fixed
            }
        }
    }

    /// Proportional protocol cut for a value-bearing transaction.
    ///
    /// Returns the fee the protocol requires *in addition to nothing*: the
    /// caller compares it against `base_fee` and charges the larger of the two.
    /// That is the same shape `split_bridge_fee` already uses, and it exists
    /// for the same reason. A pure percentage rounds to zero below
    /// `PPM_DENOMINATOR / rate` units, so at any usable rate the smallest
    /// transfers travel free and an attacker splits one large transfer into
    /// many small ones to pay nothing. The floor is what makes every
    /// transaction cost something regardless of size.
    ///
    /// Rounding is up, for the reason storage pricing rounds up: integer
    /// division is exactly how a real charge silently becomes zero. A rate of
    /// zero is the only way to express "free", and it stays zero.
    ///
    /// `u128` throughout because `amount * rate` overflows `u64` for any
    /// amount above roughly 18 trillion at a 1% rate, and the whole point of
    /// this function is that large amounts pay proportionally.
    #[must_use]
    pub(crate) fn proportional_fee(&self, amount: u64, rate_ppm: u64) -> u64 {
        if rate_ppm == 0 || amount == 0 {
            return 0;
        }
        let scaled = u128::from(amount).saturating_mul(u128::from(rate_ppm));
        u64::try_from(scaled.div_ceil(u128::from(PPM_DENOMINATOR))).unwrap_or(u64::MAX)
    }

    /// The fee a value transfer of `amount` must carry, given a flat floor.
    ///
    /// The flat floor PLUS the proportional cut (user decision 2026-09-01:
    /// the fee is base + rate; the ad-valorem part is Budlum protocol
    /// revenue bound at the instruction level, never folded into the floor).
    /// The earlier "larger of the two" reading let a large transfer skip the
    /// floor entirely; the economic model bills both.
    #[must_use]
    pub fn required_transfer_fee(&self, amount: u64, base_fee: u64) -> u64 {
        base_fee.saturating_add(self.proportional_fee(amount, self.transfer_fee_ppm))
    }

    /// Split an eligible protocol fee without losing or creating a unit.
    ///
    /// The application share is rounded down and the existing protocol path
    /// receives the remainder. This makes the conservation rule explicit even
    /// for dust fees and avoids a second rounding decision at each caller.
    #[must_use]
    pub fn split_application_fee(&self, fee: u64) -> ApplicationFeeSplit {
        let application = u64::try_from(
            u128::from(fee).saturating_mul(u128::from(self.app_fee_share_ppm))
                / u128::from(PPM_DENOMINATOR),
        )
        .unwrap_or(u64::MAX);
        ApplicationFeeSplit {
            application,
            protocol: fee.saturating_sub(application),
        }
    }

    /// Testnet economic profile from and defaults.
    ///
    /// Production and development chains retain [`Default::default`] until
    /// their own genesis decision supplies rates. These values are committed
    /// into the testnet genesis state, not applied as a node-local override.
    #[must_use]
    pub fn testnet_defaults() -> Self {
        Self {
            transfer_fee_ppm: 200,
            swap_fee_ppm: 400,
            bridge_fee_ppm: 800,
            app_fee_share_ppm: 400_000,
            ..Self::default()
        }
    }

    /// The parameters a genesis of `chain_id` starts with: the testnet fee
    /// profile on testnet, the defaults elsewhere, and the chain's own
    /// unbonding window everywhere.
    #[must_use]
    pub fn for_chain(chain_id: u64) -> Self {
        let base = if chain_id
            == crate::core::chain_config::Network::Testnet
                .chain_id()
                .value()
        {
            Self::testnet_defaults()
        } else {
            Self::default()
        };
        let unbonding_epochs = crate::core::chain_config::unbonding_epochs_for_chain_id(chain_id);
        Self {
            unbonding_epochs,
            delegation_unbonding_epochs: unbonding_epochs,
            ..base
        }
    }

    /// Protocol-level bounds for governance-tunable registry params.
    /// Prevents extreme values (e.g. zero unbonding, >100% slash ratios).
    ///
    /// # Errors
    ///
    /// Returns the offending parameter's name and bound when a value would
    /// disable a protection while appearing configured: a stake floor below
    /// 100, an unbonding window of zero or above 100,000 epochs, a slash
    /// ratio above `FIXED_POINT_SCALE`, a fee rate at or above 100% (which
    /// credits the recipient nothing while debiting the sender everything),
    /// or an invalid-vote threshold that cannot fit in a verifiable report.
    pub fn validate(&self) -> Result<(), String> {
        if self.min_stake < 100 {
            return Err("min_stake must be at least 100".into());
        }
        // Ceilings on the amount fields a proposal can
        // set. 10^18 is orders of magnitude past any honest value in base
        // units and still refuses u64::MAX - a governance proposal must not
        // be able to price every account out of existence or mint a fee
        // nobody can pay.
        const MAX_PARAM_AMOUNT: u64 = 1_000_000_000_000_000_000;
        if self.min_stake > MAX_PARAM_AMOUNT {
            return Err("min_stake exceeds the maximum parameter amount".into());
        }
        if self.bridge_relayer_min_fee > MAX_PARAM_AMOUNT {
            return Err("bridge_relayer_min_fee exceeds the maximum parameter amount".into());
        }
        if self.ai_model_register_fee > MAX_PARAM_AMOUNT {
            return Err("ai_model_register_fee exceeds the maximum parameter amount".into());
        }
        if self.app_binding_registration_fee > MAX_PARAM_AMOUNT {
            return Err("app_binding_registration_fee exceeds the maximum parameter amount".into());
        }
        if self.slashing_report_fee > MAX_PARAM_AMOUNT {
            return Err("slashing_report_fee exceeds the maximum parameter amount".into());
        }
        if self.proof_submission_fee > MAX_PARAM_AMOUNT {
            return Err("proof_submission_fee exceeds the maximum parameter amount".into());
        }
        if self.prover_reward > MAX_PARAM_AMOUNT {
            return Err("prover_reward exceeds the maximum parameter amount".into());
        }
        if self.liveness_max_missed_epochs == 0 || self.liveness_max_missed_epochs > 100_000 {
            return Err("liveness_max_missed_epochs must be between 1 and 100,000".into());
        }
        if self.app_binding_default_intent_deadline_blocks == 0
            || self.app_binding_default_intent_deadline_blocks > 100_000
        {
            return Err(
                "app_binding_default_intent_deadline_blocks must be between 1 and 100,000".into(),
            );
        }
        // Delegated stake is slashable with its validator, so it cannot leave
        // before the evidence window that covers the validator closes.
        if self.delegation_unbonding_epochs < self.unbonding_epochs
            || self.delegation_unbonding_epochs > crate::core::chain_config::MAX_UNBONDING_EPOCHS
        {
            return Err(format!(
                "delegation_unbonding_epochs must be between unbonding_epochs ({}) and {}",
                self.unbonding_epochs,
                crate::core::chain_config::MAX_UNBONDING_EPOCHS
            ));
        }
        // A zero floor is the flood the field exists to stop, and a floor
        // above the maximum parameter amount would price delegation out of
        // existence rather than bound it.
        if self.min_delegation_amount == 0 || self.min_delegation_amount > MAX_PARAM_AMOUNT {
            return Err(format!(
                "min_delegation_amount must be between 1 and {MAX_PARAM_AMOUNT}"
            ));
        }
        let per_validator_ceiling = crate::registry::permissionless::MAX_DELEGATIONS as u64;
        if self.max_delegations_per_validator == 0
            || self.max_delegations_per_validator > per_validator_ceiling
        {
            return Err(format!(
                "max_delegations_per_validator must be between 1 and {per_validator_ceiling}"
            ));
        }
        if self.max_commission_change_ppm_per_epoch > self.max_validator_commission_ppm {
            return Err(
                "max_commission_change_ppm_per_epoch cannot exceed max_validator_commission_ppm"
                    .into(),
            );
        }
        if !(crate::core::chain_config::MIN_UNBONDING_EPOCHS
            ..=crate::core::chain_config::MAX_UNBONDING_EPOCHS)
            .contains(&self.unbonding_epochs)
        {
            return Err(format!(
                "unbonding_epochs must be between {} and {}",
                crate::core::chain_config::MIN_UNBONDING_EPOCHS,
                crate::core::chain_config::MAX_UNBONDING_EPOCHS
            ));
        }
        if self.double_sign_slash_ratio_fixed == 0 {
            return Err("double_sign_slash_ratio_fixed must be > 0".into());
        }
        if self.malicious_slash_ratio_fixed == 0 {
            return Err("malicious_slash_ratio_fixed must be > 0".into());
        }
        if self.double_sign_slash_ratio_fixed > FIXED_POINT_SCALE {
            return Err("double_sign_slash_ratio_fixed cannot exceed FIXED_POINT_SCALE".into());
        }
        if self.liveness_slash_ratio_fixed > FIXED_POINT_SCALE {
            return Err("liveness_slash_ratio_fixed cannot exceed FIXED_POINT_SCALE".into());
        }
        if self.malicious_slash_ratio_fixed > FIXED_POINT_SCALE {
            return Err("malicious_slash_ratio_fixed cannot exceed FIXED_POINT_SCALE".into());
        }
        // A bridge fee at or above 100% would take the whole arriving amount
        // and credit the recipient nothing, which is indistinguishable from
        // theft by governance parameter.
        if self.bridge_relayer_fee_ppm >= PPM_DENOMINATOR {
            return Err("bridge_relayer_fee_ppm must be below 100%".into());
        }
        // Protocol bridge fee and relayer cut are both deducted from the same
        // arriving bridge transfer; their sum must stay strictly below 100%.
        if self
            .bridge_fee_ppm
            .checked_add(self.bridge_relayer_fee_ppm)
            .is_none_or(|sum| sum >= PPM_DENOMINATOR)
        {
            return Err(
                "combined bridge_fee_ppm and bridge_relayer_fee_ppm must be below 100%".into(),
            );
        }
        // A protocol cut at or above 100% takes the whole amount, and on a
        // transfer that means the recipient is credited nothing while the
        // sender is debited everything. Refuse the rate rather than discover
        // it one transfer at a time.
        for (name, rate) in [
            ("transfer_fee_ppm", self.transfer_fee_ppm),
            ("swap_fee_ppm", self.swap_fee_ppm),
            ("bridge_fee_ppm", self.bridge_fee_ppm),
            ("app_fee_share_ppm", self.app_fee_share_ppm),
            (
                "max_validator_commission_ppm",
                self.max_validator_commission_ppm,
            ),
        ] {
            if rate >= PPM_DENOMINATOR {
                return Err(format!("{name} must be below 100%"));
            }
        }
        // A report must independently prove the entire threshold, and must
        // fit the block's encoded-report limit. Zero remains the off-switch.
        let max_samples = crate::registry::invalid_vote::MAX_SPAM_REPORT_SAMPLES as u64;
        if self.max_invalid_votes_per_epoch > max_samples {
            return Err(format!(
                "max_invalid_votes_per_epoch must be at most {max_samples}"
            ));
        }
        Ok(())
    }
}

impl Default for RegistryParams {
    fn default() -> Self {
        Self {
            // Aligned with `PoSConfig::min_stake` and `ConsensusParams.min_stake`
            // (1000) so the registry and the validator set share one stake
            // Floor and never disagree.
            min_stake: 1_000,
            // The testnet window; a genesis sets its own network's
            // ([`Self::for_chain`]).
            unbonding_epochs: crate::core::chain_config::Network::Testnet
                .consensus_params()
                .unbonding_epochs,
            // 50% - double-sign burns half the bond.
            double_sign_slash_ratio_fixed: FIXED_POINT_SCALE / 2,
            // 1% - downtime is a light offence.
            liveness_slash_ratio_fixed: FIXED_POINT_SCALE / 100,
            // 100% - proven malice burns the whole bond.
            malicious_slash_ratio_fixed: FIXED_POINT_SCALE,
            // 20 consecutive missed epochs. Aligned with mainnet readiness decision
            // For operator tolerance and reliability.
            liveness_max_missed_epochs: 20,
            // 1% of the default min_stake (1000) = 10. Small enough not to deter
            // An honest reporter (it is refunded when the report is actionable),
            // Large enough that flooding thousands of junk reports is costly.
            // Scaled to min_stake so it tracks the chain's economic unit.
            slashing_report_fee: 10,
            // 1% of min_stake = 10, mirroring slashing_report_fee: refunded on a
            // Valid proof so honest provers pay nothing net, but flooding invalid
            // Proofs is costly and sybil-resistant.
            proof_submission_fee: 10,
            // 1% of min_stake = 10, mirroring slashing/proof fees: cheap for
            // an honest registrant, costly for registry-flooding sybils.
            // Governance-tunable per network; 0 disables.
            ai_model_register_fee: 10,
            // Fixed-supply policy: proof rewards cannot mint. A future
            // Transaction-scoped fee pool may fund this, but until that pool is
            // Committed in state the only safe reward is zero.
            prover_reward: 0,
            // OFF by default. Real liveness slashing (which also jails,
            // Via slash) must be explicitly enabled after live/testnet
            // Validation of the observe-mode signal.
            // 20 invalid votes in a single epoch. Generous enough that a brief
            // Software bug / desync producing a handful of malformed votes is
            // Tolerated, low enough that sustained garbage-signature spam is
            // Caught within one epoch. Governance-tunable per network.
            max_invalid_votes_per_epoch: 20,
            liveness_slashing_enabled: false,
            // 1% - the rate the three hardcoded call sites already used, now
            // stated once and tunable.
            bridge_relayer_fee_ppm: 10_000,
            // Matches `slashing_report_fee` / `proof_submission_fee` (1% of the
            // default min_stake). Small enough not to matter for a real
            // transfer, large enough that splitting a bridge into dust costs
            // more than doing it in one message.
            bridge_relayer_min_fee: 10,
            // Proportional cuts start disabled. Turning one on changes what
            // every transfer costs, so it is a governance decision made on a
            // live network with real volume, not a default inherited by every
            // devnet. Zero here reproduces the flat-fee behaviour byte for byte.
            transfer_fee_ppm: 0,
            swap_fee_ppm: 0,
            bridge_fee_ppm: 0,
            // Application revenue sharing is profile-controlled. Keeping the
            // generic default at zero avoids silently repricing non-testnet
            // chains; testnet genesis opts into explicitly.
            app_fee_share_ppm: 0,
            // One base unit makes AppBinding registration cheap for real apps while
            // ensuring an unbounded registration flood is not free.
            app_binding_registration_fee: 1,
            // Ten-minute-at-testnet-slot-scale default from the AppBinding profile.
            app_binding_default_intent_deadline_blocks: 600,
            // TESTNET-DEFAULT. The self-bond floor is `min_stake`.
            max_validator_commission_ppm: 200_000,
            max_commission_change_ppm_per_epoch: 10_000,
            delegation_unbonding_epochs: crate::core::chain_config::Network::Testnet
                .consensus_params()
                .unbonding_epochs,
            // TESTNET-DEFAULT: a hundred base units. Small enough that an
            // honest delegator is unaffected, large enough that splitting a
            // position into dust costs more in fees than it gains in
            // amplified work.
            min_delegation_amount: 100,
            // TESTNET-DEFAULT. With the global ceiling at 100,000 positions,
            // this bounds what one validator's slice can ever cost a block.
            max_delegations_per_validator: 1_000,
        }
    }
}

/// B12: the floor a governance `BnsSetBaseCost` action may set.
///
/// A base cost of zero sells every `.bud` name for nothing, and the renewal
/// fee is the only BNS revenue that is burned, so a zero is a subsidy with no
/// way back (each governance step is bounded).
pub const MIN_BNS_BASE_COST: u64 = 1;

/// B12: the ceiling a governance `BnsSetBaseCost` action may set.
///
/// The 3-character tier pays 100x this value per epoch, so the ceiling keeps
/// the most expensive name inside what a `MAX_DURATION` registration can pay
/// without saturating: `MIN_BNS_BASE_COST` through this value is the whole
/// range, and both ends are checked before any state is written.
pub const MAX_BNS_BASE_COST: u64 = 1_000_000;

/// B12: the largest factor one `BnsSetBaseCost` action may move the price by.
///
/// Governance is not a rubber stamp: a single vote may not multiply the price
/// by more than this (or divide it by more than this), so a compromised or
/// mistaken proposal cannot reprice the whole namespace in one step. Ten is the
/// bound; a larger move needs a second proposal, which is a second
/// chance to see it.
pub const BNS_BASE_COST_MAX_STEP_FACTOR: u64 = 10;

/// B13: the default ceiling on how many `.bud` names the registry holds.
///
/// A parameter rather than a constant inside [`crate::bns::BnsRegistry`] because
/// the number is a capacity decision, not a rule: 100K names with subdomains
/// bounded state growth to roughly 50MB, and the ceiling that appears in a
/// snapshot must be readable by operators who tune it. The registry keeps the
/// genesis value in its own field so an old snapshot still deserializes to the
/// ceiling it was written with.
pub const DEFAULT_MAX_NAMES: usize = 1_000_000;

#[cfg(test)]
mod tests {
    use super::*;

    /// The struct is hashed into the state root, so its serialized shape is
    /// consensus. This pins the field count: adding one is a deliberate
    /// state-format change, not a refactor.
    ///
    /// If this fails, the result may still be correct, but it is not
    /// backwards compatible, and the `# Adding a field` note above applies.
    #[test]
    fn registry_params_serialized_shape_is_pinned() {
        let encoded =
            bincode::serialize(&RegistryParams::default()).expect("RegistryParams is serializable");
        // 24 u64 fields + 1 bool. bincode writes u64 as 8 bytes, bool as 1.
        // (the comment said 15; the pin now counts 24.)
        //
        // The count moved from 22 when the two delegation bounds
        // (`min_delegation_amount`, `max_delegations_per_validator`) were
        // added: entry-side delegation-flood protection. Both are
        // economic values, so they belong in `RegistryParams` rather than in
        // constants, and the shape change is the deliberate one the note above
        // describes.
        //
        // The count moved from 12 when the three proportional rates were
        // added: a state-format change the `# Adding a field` note describes,
        // made deliberately, since snapshots written before it cannot be
        // loaded afterwards and the state root moves.
        //
        // This pin earned its place on the jail-term change. A
        // `liveness_jail_epochs` field was added here to give a liveness
        // slash an expiry; the gate answered that it breaks snapshot
        // compatibility for a number that never varies per network. The term
        // became `LIVENESS_JAIL_EPOCHS`, a constant, and this struct did not
        // move. The gate turned a refactor into a decision, which is the
        // whole reason it counts bytes by hand.
        //
        // The number is written out rather than derived from the struct,
        // which is the whole point. A test computing the expected length from
        // the type would agree with any shape the type happens to have and
        // would never fail, so it would not be a pin at all.
        assert_eq!(
            encoded.len(),
            24 * 8 + 1,
            "RegistryParams changed shape: old snapshots can no longer be \
             deserialized and the state root moves. See the type's docs."
        );
    }

    /// The pin has to be a pin, not a restatement of whatever the struct is.
    ///
    /// A shape test that passes for every possible struct is the vacuous case
    /// this guards against: it would have stayed green through the three
    /// fields that broke snapshot compatibility, which is exactly the moment
    /// it exists to catch.
    #[test]
    fn the_shape_pin_would_notice_another_field() {
        let encoded =
            bincode::serialize(&RegistryParams::default()).expect("RegistryParams is serializable");
        assert_ne!(
            encoded.len(),
            23 * 8 + 1,
            "a twenty-third u64 field would have to update the pin above, \
             which is the signal that snapshot compatibility broke"
        );
        assert_ne!(
            encoded.len(),
            21 * 8 + 1,
            "removing a field is equally a state-format change"
        );
    }

    /// A field the docs call governance-settable must actually be votable.
    ///
    /// `max_invalid_votes_per_epoch` carried "Governance-tunable per network"
    /// While being absent from `GOVERNANCE_PARAMETER_WHITELIST`. A proposal
    /// Naming it fails in `validate_governance_parameter_update` with
    /// "governance parameter is not whitelisted", after the vote, after the
    /// Timelock. The comment described an intention, not the code.
    ///
    /// `bridge_relayer_fee_ppm` had the mirror-image gap once: whitelisted but
    /// Missing from `apply_registry_parameter_update`, so the vote passed and
    /// Then did nothing.
    ///
    /// This reads the doc comment attached to each field rather than a
    /// Hand-maintained list, so a new field that claims to be
    /// Governance-settable and is not wired up fails here instead of at
    /// Execution time on a live chain.
    ///
    /// Only the unbroken run of `///` lines directly above the field counts.
    /// A wider window bleeds into the neighbouring field's documentation and
    /// Reports three false positives.
    #[test]
    fn every_field_documented_as_governance_settable_is_whitelisted() {
        use crate::core::governance::GOVERNANCE_PARAMETER_WHITELIST;

        let src = include_str!("params.rs");
        let lines: Vec<&str> = src.lines().collect();
        let mut checked = 0;

        for (i, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            let Some(rest) = trimmed.strip_prefix("pub ") else {
                continue;
            };
            let Some((name, _)) = rest.split_once(':') else {
                continue;
            };
            if !name.chars().all(|c| c.is_ascii_lowercase() || c == '_') {
                continue;
            }

            let mut doc = String::new();
            for above in lines[..i].iter().rev() {
                let above = above.trim();
                if !above.starts_with("///") {
                    break;
                }
                doc.push_str(&above.to_lowercase());
                doc.push(' ');
            }

            if doc.contains("governance-tunable") || doc.contains("governance-settable") {
                checked += 1;
                assert!(
                    GOVERNANCE_PARAMETER_WHITELIST.contains(&name),
                    "{name} is documented as governance-settable but is not in \
                     GOVERNANCE_PARAMETER_WHITELIST - a proposal naming it is \
                     refused after the vote"
                );
            }
        }

        assert!(
            checked > 0,
            "no field claims to be governance-settable - the doc scan is broken, \
             not the code"
        );
    }

    /// Governance must not be able to set a threshold that can never be hit.
    ///
    /// Zero is a documented off-switch, so the floor stays open. The ceiling
    /// Is the real risk: a value above any reachable vote count disables the
    /// Invalid-signature-spam fault while looking configured.
    #[test]
    fn max_invalid_votes_per_epoch_is_bounded() {
        let p = RegistryParams {
            max_invalid_votes_per_epoch: 0,
            ..Default::default()
        };
        assert!(p.validate().is_ok(), "0 is the documented off-switch");

        let p = RegistryParams {
            max_invalid_votes_per_epoch: crate::registry::invalid_vote::MAX_SPAM_REPORT_SAMPLES
                as u64,
            ..Default::default()
        };
        assert!(p.validate().is_ok(), "the ceiling itself is allowed");

        let p = RegistryParams {
            max_invalid_votes_per_epoch: crate::registry::invalid_vote::MAX_SPAM_REPORT_SAMPLES
                as u64
                + 1,
            ..Default::default()
        };
        let err = p.validate().expect_err("above the ceiling must be refused");
        assert!(err.contains("max_invalid_votes_per_epoch"), "got: {err}");

        let p = RegistryParams {
            max_invalid_votes_per_epoch: u64::MAX,
            ..Default::default()
        };
        assert!(
            p.validate().is_err(),
            "u64::MAX disables the fault while looking configured"
        );
    }

    #[test]
    fn registry_params_validate_accepts_defaults() {
        assert!(RegistryParams::default().validate().is_ok());
    }

    /// A bridge fee of 100% or more would credit the recipient nothing.
    #[test]
    fn bridge_fee_at_or_above_one_hundred_percent_is_refused() {
        let mut p = RegistryParams {
            bridge_relayer_fee_ppm: PPM_DENOMINATOR,
            ..Default::default()
        };
        assert!(p.validate().is_err(), "100% bridge fee must be refused");
        p.bridge_relayer_fee_ppm = PPM_DENOMINATOR + 1;
        assert!(p.validate().is_err(), "above 100% must be refused");
        p.bridge_relayer_fee_ppm = PPM_DENOMINATOR - 1;
        assert!(
            p.validate().is_ok(),
            "just under 100% is a policy choice, not an error"
        );
    }

    // === B73: a value transfer is priced by the value it moves ===========

    /// The regression. `validate_transaction` required only `fee >= base_fee`,
    /// and `tx.amount` reached pricing nowhere, so one base unit and a
    /// quadrillion cost the same.
    #[test]
    fn a_larger_transfer_requires_a_larger_fee() {
        let p = RegistryParams {
            transfer_fee_ppm: 200, // 0.02%
            ..RegistryParams::default()
        };
        let small = p.required_transfer_fee(1_000_000, 1);
        let large = p.required_transfer_fee(1_000_000_000, 1);
        assert!(
            large > small,
            "a 1000x larger transfer must not cost the same: {small} vs {large}"
        );
        // Base + cut: the cut alone is linear in the amount (1 + 200 vs
        // 1 + 200_000), and the floor rides on top of both.
        assert_eq!(small, 1 + 200);
        assert_eq!(large - 1, (small - 1) * 1_000, "the cut must be linear");
    }

    /// The default has to reproduce the previous behaviour exactly. Every
    /// network running today priced transfers flat, and turning a cut on for
    /// all of them by shipping a new binary is not a governance decision.
    #[test]
    fn the_default_rate_leaves_the_flat_fee_untouched() {
        let p = RegistryParams::default();
        assert_eq!(p.transfer_fee_ppm, 0);
        for amount in [0u64, 1, 1_000_000, u64::MAX] {
            assert_eq!(
                p.required_transfer_fee(amount, 7),
                7,
                "a zero rate must charge exactly the flat floor"
            );
        }
    }

    #[test]
    fn testnet_defaults_apply_the_published_fee_profile() {
        let p = RegistryParams::testnet_defaults();
        assert_eq!(p.transfer_fee_ppm, 200);
        assert_eq!(p.swap_fee_ppm, 400);
        assert_eq!(p.bridge_fee_ppm, 800);
        assert_eq!(p.app_fee_share_ppm, 400_000);
        assert_eq!(p.app_binding_registration_fee, 1);
        assert_eq!(p.app_binding_default_intent_deadline_blocks, 600);
        assert!(p.validate().is_ok());
    }

    #[test]
    fn application_fee_split_conserves_value_at_the_testnet_share() {
        let p = RegistryParams::testnet_defaults();
        let split = p.split_application_fee(1_000);
        assert_eq!(split.application, 400);
        assert_eq!(split.protocol, 600);
        assert_eq!(split.application + split.protocol, 1_000);

        let dust = p.split_application_fee(1);
        assert_eq!(dust.application, 0);
        assert_eq!(dust.protocol, 1);
    }

    #[test]
    fn application_fee_share_cannot_reach_or_exceed_one_hundred_percent() {
        for rate in [PPM_DENOMINATOR, PPM_DENOMINATOR + 1] {
            let p = RegistryParams {
                app_fee_share_ppm: rate,
                ..RegistryParams::default()
            };
            assert!(p.validate().is_err(), "invalid application rate: {rate}");
        }
    }

    /// The floor is what stops the split. A pure percentage rounds to zero
    /// below `PPM_DENOMINATOR / rate` units, so without it an attacker moves a
    /// large amount as many small ones and pays nothing.
    #[test]
    fn splitting_a_transfer_does_not_reduce_the_total_fee() {
        let p = RegistryParams {
            transfer_fee_ppm: 200,
            ..RegistryParams::default()
        };
        let base_fee = 1;
        let whole = 1_000_000_000u64;
        let pieces = 1_000u64;

        let one_shot = p.required_transfer_fee(whole, base_fee);
        let per_piece = p.required_transfer_fee(whole / pieces, base_fee);
        let split_total = per_piece.saturating_mul(pieces);

        assert!(
            split_total >= one_shot,
            "splitting must not be cheaper: {split_total} < {one_shot}"
        );
    }

    /// Truncation is how a real charge silently becomes zero. Storage pricing
    /// rounds up for this reason and so does this.
    #[test]
    fn a_priced_transfer_is_never_free_through_rounding() {
        let p = RegistryParams {
            transfer_fee_ppm: 1, // 0.0001%
            ..RegistryParams::default()
        };
        assert_eq!(
            p.proportional_fee(1, p.transfer_fee_ppm),
            1,
            "a one-unit transfer at a nonzero rate must still cost a unit"
        );
    }

    /// `amount * rate` leaves `u64` long before it leaves the `u128` the
    /// arithmetic runs in. Saturating keeps the balance check meaningful.
    #[test]
    fn an_enormous_transfer_saturates_rather_than_wrapping() {
        let p = RegistryParams {
            transfer_fee_ppm: PPM_DENOMINATOR - 1,
            ..RegistryParams::default()
        };
        let fee = p.required_transfer_fee(u64::MAX, 1);
        assert!(fee > 0, "must not wrap to a small number");
        // The interesting bound is the lower one: `amount * rate` leaves `u64`
        // here, so the saturating path must return something large rather than
        // a wrapped small number. Comparing against `u64::MAX` on a `u64` is
        // vacuously true and clippy is right to refuse it.
        assert!(
            fee > u64::MAX / 2,
            "a near-100% cut on u64::MAX must saturate high, got {fee}"
        );
    }

    /// A cut at or above 100% credits the recipient nothing while debiting the
    /// sender everything.
    #[test]
    fn a_proportional_rate_at_or_above_one_hundred_percent_is_refused() {
        let at_hundred = [
            RegistryParams {
                transfer_fee_ppm: PPM_DENOMINATOR,
                ..RegistryParams::default()
            },
            RegistryParams {
                swap_fee_ppm: PPM_DENOMINATOR,
                ..RegistryParams::default()
            },
            RegistryParams {
                bridge_fee_ppm: PPM_DENOMINATOR,
                ..RegistryParams::default()
            },
        ];
        for p in at_hundred {
            assert!(p.validate().is_err(), "100% cut must be refused");
        }
        let p = RegistryParams {
            transfer_fee_ppm: PPM_DENOMINATOR - 1,
            ..RegistryParams::default()
        };
        assert!(
            p.validate().is_ok(),
            "just under 100% is a policy choice, not an error"
        );
    }

    /// The three rates are separate parameters on purpose: a swap consumes
    /// more of the network than a transfer, and the protocol cut on an
    /// outbound bridge is not the relayer's compensation on an inbound one.
    #[test]
    fn the_three_proportional_rates_are_independent() {
        let p = RegistryParams {
            transfer_fee_ppm: 200,
            swap_fee_ppm: 400,
            bridge_fee_ppm: 800,
            ..RegistryParams::default()
        };
        let amount = 10_000_000u64;
        assert_eq!(p.proportional_fee(amount, p.transfer_fee_ppm), 2_000);
        assert_eq!(p.proportional_fee(amount, p.swap_fee_ppm), 4_000);
        assert_eq!(p.proportional_fee(amount, p.bridge_fee_ppm), 8_000);
        assert_ne!(
            p.bridge_fee_ppm, p.bridge_relayer_fee_ppm,
            "the protocol cut and the relayer's compensation are different things"
        );
    }

    #[test]
    fn a_window_shorter_than_the_evidence_window_is_refused() {
        let short = RegistryParams {
            unbonding_epochs: crate::core::chain_config::MIN_UNBONDING_EPOCHS - 1,
            ..RegistryParams::default()
        };
        assert!(short.validate().unwrap_err().contains("unbonding_epochs"));
        let delegation_first = RegistryParams {
            delegation_unbonding_epochs: RegistryParams::default().unbonding_epochs - 1,
            ..RegistryParams::default()
        };
        assert!(delegation_first
            .validate()
            .unwrap_err()
            .contains("delegation_unbonding_epochs"));
        for network in [
            crate::core::chain_config::Network::Mainnet,
            crate::core::chain_config::Network::Testnet,
            crate::core::chain_config::Network::Devnet,
        ] {
            let params = RegistryParams::for_chain(network.chain_id().value());
            assert_eq!(
                params.unbonding_epochs,
                network.consensus_params().unbonding_epochs
            );
            assert_eq!(params.delegation_unbonding_epochs, params.unbonding_epochs);
            params.validate().unwrap();
        }
    }

    /// The default rate is the one the hardcoded call sites used, so this
    /// change is not a silent repricing of the bridge.
    #[test]
    fn default_bridge_fee_matches_the_rate_it_replaced() {
        let p = RegistryParams::default();
        assert_eq!(p.bridge_relayer_fee_ppm, 10_000, "10_000 ppm == 1%");
        // 1% of 1_000_000 base units, the old `amount * 1 / 100`.
        assert_eq!(
            u128::from(p.bridge_relayer_fee_ppm) * 1_000_000 / u128::from(PPM_DENOMINATOR),
            10_000
        );
    }

    #[test]
    fn registry_params_validate_rejects_zero_unbonding() {
        let p = RegistryParams {
            unbonding_epochs: 0,
            ..Default::default()
        };
        let err = p.validate().expect_err("zero unbonding must fail");
        assert!(err.contains("unbonding_epochs"), "got: {err}");
    }

    #[test]
    fn registry_params_validate_rejects_slash_above_scale() {
        let p = RegistryParams {
            double_sign_slash_ratio_fixed: FIXED_POINT_SCALE + 1,
            ..Default::default()
        };
        let err = p.validate().expect_err("slash > scale must fail");
        assert!(err.contains("double_sign_slash_ratio_fixed"), "got: {err}");
    }

    /// The field's own documentation, the comment beside its default and the
    /// epoch-close code (`OBSERVE mode by default`) all say liveness slashing
    /// starts off. The value said `true`, so every fresh registry (and every
    /// snapshot restore that fills the registry from `Default`) slashed and
    /// jailed a validator after 20 missed epochs, which is what an honest
    /// node's outage looks like. The default is the observe-only one.
    #[test]
    fn liveness_slashing_defaults_to_observe_only() {
        assert!(!RegistryParams::default().liveness_slashing_enabled);
    }

    /// The amount fields a proposal can set are
    /// bounded above - governance must not be able to price every account
    /// out of existence.
    #[test]
    fn amount_parameters_have_upper_bounds() {
        let p = RegistryParams {
            min_stake: u64::MAX,
            ..RegistryParams::default()
        };
        assert!(p.validate().is_err(), "min_stake at u64::MAX must refuse");
        let p = RegistryParams {
            bridge_relayer_min_fee: u64::MAX,
            ..RegistryParams::default()
        };
        assert!(p.validate().is_err());
        let p = RegistryParams {
            ai_model_register_fee: u64::MAX,
            ..RegistryParams::default()
        };
        assert!(p.validate().is_err());
        // The documented defaults still validate.
        assert!(RegistryParams::default().validate().is_ok());
    }

    #[test]
    fn zero_malicious_slash_and_unbounded_fee_params_rejected() {
        for bad in [
            RegistryParams {
                double_sign_slash_ratio_fixed: 0,
                ..RegistryParams::default()
            },
            RegistryParams {
                malicious_slash_ratio_fixed: 0,
                ..RegistryParams::default()
            },
            RegistryParams {
                slashing_report_fee: u64::MAX,
                ..RegistryParams::default()
            },
            RegistryParams {
                proof_submission_fee: u64::MAX,
                ..RegistryParams::default()
            },
            RegistryParams {
                prover_reward: u64::MAX,
                ..RegistryParams::default()
            },
            RegistryParams {
                liveness_max_missed_epochs: 0,
                ..RegistryParams::default()
            },
        ] {
            assert!(bad.validate().is_err());
        }
    }
}
