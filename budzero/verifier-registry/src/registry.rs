//! Generic, permissionless verifier/relayer/attester registry.
//!
//! **One** registry, **one** staking mechanism, **one** slashing pipeline -
//! Shared by every role (Master Verifier, Relayer, Attester, Storage Operator,
//! AI Verifier, or any future caller-defined role).
//!
//! ## Invariants
//! - The ONLY gate is meeting [`MIN_REGISTRATION_STAKE`]. No whitelist.
//! - Slashing one role automatically cuts **all** other roles held by the
//!   Same address (cross-role slashing).
//! - Evidence-gated slashing: only consensus-verified reports are acted on.
//! - Deterministic `state_root` for snapshot/consensus commitment.
//!
//! WIRING: library - a standalone crate built and tested in CI; no node path
//! reads it.
//!
//! The previous reason said "a separate crate consumed by downstream
//! verifiers". That has no counterpart: no crate in the `budzero` workspace
//! depends on it and the package is not published. Today the only thing that
//! runs this code is its own tests.
//!
//! It is not deleted, because it is not functionless: it is the **independent
//! second expression** of the twin in the core (`src/registry/permissionless.rs`).
//! The same role lifecycle is written twice, in two separate code bases, and the
//! `slash_expression` gate prevents their slashing arithmetic from diverging;
//! the mirror tests run on both sides. Two independent writings of one account
//! make it harder for a single writing to be silently wrong - a small scale
//! version of Wheeler's double compiling idea.
//!
//! So this crate is not a library waiting for a consumer but a cross check of
//! the core. It is written down because that was the claim: if a real consumer
//! ever appears the reason changes, and if it does not, the code is still not
//! lying.
//!
//! ## The relationship with the twin in the core (`src/registry/permissionless.rs`)
//!
//! The two registries state the same role lifecycle in two separations: this
//! crate is offered downstream (to verifier clients), the one in the core is the
//! node's consensus state. Two different answers to the same question were
//! measured once and closed (repeat slashing: `Ok(penalty: 0)` versus
//! `Err(AlreadySlashed)`); the rule that keeps the class from returning: every
//! change in the slashing/unbonding semantics is applied to BOTH and the mirror
//! tests run on both sides.
//!
//! Deliberately kept differences (2026-08-22: there were two, one was closed by
//! decision G0):
//! - A zero penalty slashing is now recorded on both sides (the core was
//!   aligned; audit trail integrity is canonical - the event happened, it went
//!   into the record).
//! - The core side logs a refused slashing with `tracing::warn`; this crate
//!   carries no logging dependency, and tracking the `Ok(None)` return is the
//!   caller's responsibility.

use crate::address::Address;
use crate::evidence::{EvidenceError, SlashingProof, SlashingReport};
use crate::params::{slash_penalty, RegistryParams};
use crate::role::RoleId;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// Default minimum stake required to register for a role.
pub const MIN_REGISTRATION_STAKE: u64 = 1_000;

/// Default number of epochs that unbonded stake stays locked.
pub const UNBONDING_EPOCHS: u64 = 7;

/// The cap for slashing records: the newest records are kept in live state and
/// the older ones belong to the archive layer, the block history. This is the
/// same value as its twin in the main tree
/// (`src/registry/permissionless.rs::MAX_SLASHING_HISTORY`); if the two
/// registries had different caps they would answer the same report sequence
/// with different `slashing_history` contents.
pub const MAX_SLASHING_HISTORY: usize = 4096;

/// Reasons a registered member can be slashed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlashingCondition {
    /// Signed two conflicting blocks/messages at the same height/slot.
    DoubleSign,
    /// Failed liveness / availability obligations.
    LivenessFault,
    /// Provably malicious behaviour.
    MaliciousBehaviour,
}

impl SlashingCondition {
    pub fn as_bytes(&self) -> &'static [u8] {
        match self {
            SlashingCondition::DoubleSign => b"double_sign",
            SlashingCondition::LivenessFault => b"liveness_fault",
            SlashingCondition::MaliciousBehaviour => b"malicious_behaviour",
        }
    }
}

/// Lifecycle status of a registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemberStatus {
    Active,
    Unbonding {
        release_epoch: u64,
    },
    Slashed,
    /// Exited from `Slashed` into an unbonding lock: stake stays locked until
    /// `release_epoch`, after which `withdraw` honours exit, while replay
    /// slashes are refused and role authority is never restored.
    SlashedUnbonding {
        release_epoch: u64,
    },
}

/// A single (account, role) registration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Registration {
    pub account: Address,
    pub role: RoleId,
    pub stake: u64,
    pub status: MemberStatus,
    pub registered_epoch: u64,
}

impl Registration {
    pub fn is_active(&self) -> bool {
        matches!(self.status, MemberStatus::Active) && self.stake > 0
    }

    /// Does it still hold a slashable bond: `Active` **or** `Unbonding`.
    ///
    /// This registry and `src/registry/permissionless.rs` must give the same answer
    /// to the same questions; both state the same lifecycle of the same roles.
    /// Task assignment asks `is_active`, responsibility asks `is_slashable`: an
    /// exiting member's bond is still locked, so it can be held responsible for
    /// work it did, but no new work may be given to it.
    pub fn is_slashable(&self) -> bool {
        matches!(
            self.status,
            MemberStatus::Active
                | MemberStatus::Unbonding { .. }
                | MemberStatus::SlashedUnbonding { .. }
        ) && self.stake > 0
    }
}

/// Errors surfaced by the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryError {
    InsufficientStake {
        required: u64,
        provided: u64,
    },
    AlreadyRegistered {
        account: Address,
        role: RoleId,
    },
    NotRegistered {
        account: Address,
        role: RoleId,
    },
    NotActive {
        account: Address,
        role: RoleId,
    },
    StillUnbonding {
        release_epoch: u64,
        current_epoch: u64,
    },
    RelayerNotActive {
        account: Address,
    },
    AlreadySlashed {
        account: Address,
        role: RoleId,
    },
    StakeOverflow {
        account: Address,
        role: RoleId,
    },
    ZeroAddress,
}

impl std::fmt::Display for RegistryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RegistryError::InsufficientStake { required, provided } => {
                write!(
                    f,
                    "insufficient stake: required {required}, provided {provided}"
                )
            }
            RegistryError::AlreadyRegistered { account, role } => {
                write!(f, "{account} already registered as {role}")
            }
            RegistryError::NotRegistered { account, role } => {
                write!(f, "{account} is not registered as {role}")
            }
            RegistryError::NotActive { account, role } => {
                write!(f, "{account} is not active as {role}")
            }
            RegistryError::StillUnbonding {
                release_epoch,
                current_epoch,
            } => {
                write!(
                    f,
                    "stake still unbonding until epoch {release_epoch} (now {current_epoch})"
                )
            }
            RegistryError::RelayerNotActive { account } => {
                write!(f, "{account} is not an active relayer")
            }
            RegistryError::AlreadySlashed { account, role } => {
                write!(
                    f,
                    "{account} already slashed as {role}; slashing is idempotent"
                )
            }
            RegistryError::StakeOverflow { account, role } => {
                write!(f, "stake of {account} as {role} would overflow")
            }
            RegistryError::ZeroAddress => {
                write!(f, "zero address cannot register a role bond")
            }
        }
    }
}

impl std::error::Error for RegistryError {}

/// Outcome of a slashing action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlashOutcome {
    pub condition: SlashingCondition,
    pub penalty: u64,
    pub remaining_stake: u64,
}

/// A persisted slashing record for audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlashingRecord {
    pub report: SlashingReport,
    pub penalty: u64,
    pub remaining_stake: u64,
}

/// The generic, RoleId-based verifier registry.
///
/// Keyed by `(RoleId, Address)` so the same account may hold several roles
/// With independent stakes.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VerifierRegistry {
    #[serde(with = "registrations_as_seq")]
    registrations: BTreeMap<(RoleId, Address), Registration>,
    #[serde(default)]
    params: RegistryParams,
    #[serde(default)]
    slashing_history: Vec<SlashingRecord>,
    /// Per-member set of already-charged offence windows `(kind, start, end)`,
    /// keyed by `"<role_hex>:<account_hex>"` so `serde_json` serializes keys as
    /// strings while keeping per-member isolation against history eviction.
    #[serde(default)]
    charged_offences: BTreeMap<String, BTreeSet<(u8, u64, u64)>>,
}

const MAX_VERIFIER_PARAM_AMOUNT: u64 = 1_000_000_000_000_000_000;
const MAX_VERIFIER_UNBONDING_EPOCHS: u64 = 100_000;

fn validate_registry_params(params: &RegistryParams) -> Result<(), String> {
    params.validate()?;
    if params.min_stake > MAX_VERIFIER_PARAM_AMOUNT {
        return Err("min_stake exceeds the maximum parameter amount".into());
    }
    if params.unbonding_epochs > MAX_VERIFIER_UNBONDING_EPOCHS {
        return Err("unbonding_epochs must be between 1 and 100,000".into());
    }
    Ok(())
}

fn offence_member_key(role: RoleId, account: Address) -> String {
    format!(
        "{}:{}",
        hex::encode(role.as_bytes()),
        hex::encode(account.as_bytes())
    )
}

fn offence_identity_window(proof: &SlashingProof) -> Option<(u8, u64, u64)> {
    match proof {
        SlashingProof::Liveness {
            window_start_epoch,
            window_end_epoch,
            ..
        } => Some((1, *window_start_epoch, *window_end_epoch)),
        SlashingProof::DoubleSign { height, .. } => Some((2, *height, *height)),
        SlashingProof::InvalidSignatureSpam { epoch, .. } => Some((3, *epoch, *epoch)),
        SlashingProof::Other { tag, data } => {
            let mut hasher = Sha256::new();
            hasher.update(b"BDLM_SLASH_OTHER_V1");
            hasher.update((tag.len() as u64).to_le_bytes());
            hasher.update(tag.as_bytes());
            hasher.update((data.len() as u64).to_le_bytes());
            hasher.update(data);
            let digest = hasher.finalize();
            let mut hi = [0u8; 8];
            let mut lo = [0u8; 8];
            hi.copy_from_slice(&digest[0..8]);
            lo.copy_from_slice(&digest[8..16]);
            Some((4, u64::from_le_bytes(hi), u64::from_le_bytes(lo)))
        }
    }
}

mod registrations_as_seq {
    use super::{Address, Registration, RoleId, MAX_VERIFIER_PARAM_AMOUNT};
    use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
    use std::collections::BTreeMap;

    const MAX_DESER_REGISTRATIONS: usize = 1_000_000;

    pub fn serialize<S>(
        map: &BTreeMap<(RoleId, Address), Registration>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let entries: Vec<&Registration> = map.values().collect();
        entries.serialize(serializer)
    }

    pub fn deserialize<'de, D>(
        deserializer: D,
    ) -> Result<BTreeMap<(RoleId, Address), Registration>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let entries = Vec::<Registration>::deserialize(deserializer)?;
        if entries.len() > MAX_DESER_REGISTRATIONS {
            return Err(de::Error::custom(
                "registration table exceeds deserialization safety cap",
            ));
        }
        let mut map = BTreeMap::new();
        for r in entries {
            if r.account == Address::zero() {
                return Err(de::Error::custom(
                    "zero address cannot hold a verifier registration",
                ));
            }
            if r.stake > MAX_VERIFIER_PARAM_AMOUNT {
                return Err(de::Error::custom(
                    "registration stake exceeds the verifier parameter ceiling",
                ));
            }
            let key = (r.role, r.account);
            if map.insert(key, r).is_some() {
                return Err(de::Error::custom(
                    "duplicate registration entry for (role, account)",
                ));
            }
        }
        Ok(map)
    }
}

impl VerifierRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_params(params: RegistryParams) -> Self {
        Self {
            registrations: BTreeMap::new(),
            params,
            slashing_history: Vec::new(),
            charged_offences: BTreeMap::new(),
        }
    }

    /// Like [`Self::with_params`], but refuses parameters that fail
    /// [`RegistryParams::validate`] or exceed protocol ceilings.
    pub fn try_with_params(params: RegistryParams) -> Result<Self, String> {
        validate_registry_params(&params)?;
        Ok(Self::with_params(params))
    }

    pub fn params(&self) -> &RegistryParams {
        &self.params
    }

    pub fn set_params(&mut self, params: RegistryParams) -> Result<(), String> {
        validate_registry_params(&params)?;
        self.params = params;
        Ok(())
    }

    // ─── Registration ──────────────────────────────────────────────────

    pub fn register(
        &mut self,
        account: Address,
        role: RoleId,
        stake: u64,
        current_epoch: u64,
    ) -> Result<(), RegistryError> {
        if account == Address::zero() {
            return Err(RegistryError::ZeroAddress);
        }
        if stake < self.params.min_stake {
            return Err(RegistryError::InsufficientStake {
                required: self.params.min_stake,
                provided: stake,
            });
        }
        if stake > MAX_VERIFIER_PARAM_AMOUNT {
            return Err(RegistryError::StakeOverflow { account, role });
        }
        let key = (role, account);
        if self.registrations.contains_key(&key) {
            return Err(RegistryError::AlreadyRegistered { account, role });
        }
        self.registrations.insert(
            key,
            Registration {
                account,
                role,
                stake,
                status: MemberStatus::Active,
                registered_epoch: current_epoch,
            },
        );
        Ok(())
    }

    pub fn register_master_verifier(
        &mut self,
        account: Address,
        stake: u64,
        current_epoch: u64,
    ) -> Result<(), RegistryError> {
        self.register(
            account,
            crate::role::roles::MASTER_VERIFIER,
            stake,
            current_epoch,
        )
    }

    pub fn register_relayer(
        &mut self,
        account: Address,
        stake: u64,
        current_epoch: u64,
    ) -> Result<(), RegistryError> {
        self.register(account, crate::role::roles::RELAYER, stake, current_epoch)
    }

    pub fn register_attester(
        &mut self,
        account: Address,
        stake: u64,
        current_epoch: u64,
    ) -> Result<(), RegistryError> {
        self.register(account, crate::role::roles::ATTESTER, stake, current_epoch)
    }

    pub fn register_validator(
        &mut self,
        account: Address,
        stake: u64,
        current_epoch: u64,
    ) -> Result<(), RegistryError> {
        self.register(account, crate::role::roles::VALIDATOR, stake, current_epoch)
    }

    pub fn register_ai_operator(
        &mut self,
        account: Address,
        stake: u64,
        current_epoch: u64,
    ) -> Result<(), RegistryError> {
        self.register(
            account,
            crate::role::roles::AI_OPERATOR,
            stake,
            current_epoch,
        )
    }

    pub fn register_content_validator(
        &mut self,
        account: Address,
        stake: u64,
        current_epoch: u64,
    ) -> Result<(), RegistryError> {
        self.register(
            account,
            crate::role::roles::CONTENT_VALIDATOR,
            stake,
            current_epoch,
        )
    }

    // ─── Stake management ──────────────────────────────────────────────

    pub fn upsert_stake(
        &mut self,
        account: Address,
        role: RoleId,
        total_stake: u64,
        current_epoch: u64,
    ) {
        if account == Address::zero() || total_stake > MAX_VERIFIER_PARAM_AMOUNT {
            return;
        }
        let key = (role, account);
        match self.registrations.get_mut(&key) {
            Some(reg) => {
                if total_stake == 0 {
                    // A zero stake is an exit, not a deletion. The
                    // bond stays slashable and locked for the unbonding
                    // window; removing it let evidence find `NotRegistered`.
                    //
                    // A bond that is already leaving is left exactly as it is:
                    // a mirrored zero is a report about the ledger's total, not
                    // an instruction to confiscate the remainder this entry
                    // still holds for its `withdraw`.
                    if matches!(reg.status, MemberStatus::Active) {
                        reg.status = MemberStatus::Unbonding {
                            release_epoch: current_epoch
                                .saturating_add(self.params.unbonding_epochs),
                        };
                    }
                    return;
                }
                if matches!(reg.status, MemberStatus::Active) {
                    reg.stake = total_stake;
                    return;
                }
                // A slashed entry may only shrink.
                // Writing the caller's uncut total back undid the slash on the
                // next mirrored Stake/Unstake, which made the "terminal" status
                // below even less coherent.
                //
                // The rule follows the bond's state, not one terminal status:
                // `begin_unbonding` moves a slashed entry to `Unbonding`, and
                // once it is there the old `Slashed` test no longer saw it, so
                // a mirrored pre-slash total raised the stake again and the
                // very next `withdraw` paid the penalty out.
                reg.stake = reg.stake.min(total_stake);
            }
            None => {
                if total_stake >= self.params.min_stake {
                    self.registrations.insert(
                        key,
                        Registration {
                            account,
                            role,
                            stake: total_stake,
                            status: MemberStatus::Active,
                            registered_epoch: current_epoch,
                        },
                    );
                }
            }
        }
    }

    pub fn add_stake(
        &mut self,
        account: Address,
        role: RoleId,
        amount: u64,
    ) -> Result<u64, RegistryError> {
        let reg = self
            .registrations
            .get_mut(&(role, account))
            .ok_or(RegistryError::NotRegistered { account, role })?;
        // Only an Active bond can grow; an unbonding or slashed
        // bond is on its way out. An overflow is an error, not a clip.
        if !matches!(reg.status, MemberStatus::Active) {
            return Err(RegistryError::NotActive { account, role });
        }
        reg.stake = reg
            .stake
            .checked_add(amount)
            .filter(|&next| next <= MAX_VERIFIER_PARAM_AMOUNT)
            .ok_or(RegistryError::StakeOverflow { account, role })?;
        Ok(reg.stake)
    }

    // ─── Unbonding / withdrawal ────────────────────────────────────────

    pub fn begin_unbonding(
        &mut self,
        account: Address,
        role: RoleId,
        current_epoch: u64,
    ) -> Result<u64, RegistryError> {
        let reg = self
            .registrations
            .get_mut(&(role, account))
            .ok_or(RegistryError::NotRegistered { account, role })?;
        // decision 5A: exclusion is not confiscation. The
        // penalty already reduced stake; the remainder exits with the same
        // delay as an active bond, matching the node registry. A slashed
        // member moves into `SlashedUnbonding` (not clean `Unbonding`) so
        // replay slashes remain refused and role authority is never restored.
        let release_epoch = current_epoch.saturating_add(self.params.unbonding_epochs);
        reg.status = match reg.status {
            MemberStatus::Active => MemberStatus::Unbonding { release_epoch },
            MemberStatus::Slashed => MemberStatus::SlashedUnbonding { release_epoch },
            _ => return Err(RegistryError::NotActive { account, role }),
        };
        Ok(release_epoch)
    }

    pub fn withdraw(
        &mut self,
        account: Address,
        role: RoleId,
        current_epoch: u64,
    ) -> Result<u64, RegistryError> {
        let reg = self
            .registrations
            .get(&(role, account))
            .ok_or(RegistryError::NotRegistered { account, role })?;
        match reg.status {
            MemberStatus::Unbonding { release_epoch }
            | MemberStatus::SlashedUnbonding { release_epoch } => {
                if current_epoch < release_epoch {
                    return Err(RegistryError::StillUnbonding {
                        release_epoch,
                        current_epoch,
                    });
                }
            }
            _ => return Err(RegistryError::NotActive { account, role }),
        }
        // The `match` above already read this entry, so the key is present.
        // Handled rather than unwrapped: this crate is consumed by verifiers
        // whose release profile aborts on panic, and a future edit to that
        // match must not be able to turn a missing key into a downed process.
        let reg = self
            .registrations
            .remove(&(role, account))
            .ok_or(RegistryError::NotActive { account, role })?;
        Ok(reg.stake)
    }

    // ─── Slashing ──────────────────────────────────────────────────────

    pub fn slash(
        &mut self,
        account: Address,
        role: RoleId,
        condition: SlashingCondition,
        slash_ratio_fixed: u64,
    ) -> Result<SlashOutcome, RegistryError> {
        let reg = self
            .registrations
            .get_mut(&(role, account))
            .ok_or(RegistryError::NotRegistered { account, role })?;
        // HIGH (2026-08-17): slashing must be idempotent - replaying the same
        // report must not burn the remaining stake again. Refuse if already
        // Slashed or SlashedUnbonding.
        if matches!(
            reg.status,
            MemberStatus::Slashed | MemberStatus::SlashedUnbonding { .. }
        ) {
            return Err(RegistryError::AlreadySlashed { account, role });
        }

        let penalty = slash_penalty(reg.stake, slash_ratio_fixed);
        reg.stake = reg.stake.saturating_sub(penalty);
        // (mirroring the node's twin at
        // src/registry/permissionless.rs, decision B): Slashed had
        // no exit at all - a 1% liveness cut froze the remaining stake
        // forever, because begin_unbonding required Active and withdraw
        // required Unbonding. A liveness fault is a timed event: cut the
        // stake, keep the entry Active so it can leave with the remainder
        // after the node's epoch clock has served the jail. DoubleSign and
        // MaliciousBehaviour stay terminal.
        if condition != SlashingCondition::LivenessFault {
            reg.status = MemberStatus::Slashed;
        }
        let remaining_stake = reg.stake;

        self.slash_cross_role(account, role, condition, slash_ratio_fixed);

        Ok(SlashOutcome {
            condition,
            penalty,
            remaining_stake,
        })
    }

    fn slash_cross_role(
        &mut self,
        account: Address,
        primary_role: RoleId,
        condition: SlashingCondition,
        slash_ratio_fixed: u64,
    ) {
        let other_keys: Vec<RoleId> = self
            .registrations
            .keys()
            .filter_map(|(role, addr)| {
                if *addr == account && *role != primary_role {
                    Some(*role)
                } else {
                    None
                }
            })
            .collect();

        for role in other_keys {
            if let Some(reg) = self.registrations.get_mut(&(role, account)) {
                if matches!(
                    reg.status,
                    MemberStatus::Slashed | MemberStatus::SlashedUnbonding { .. }
                ) {
                    continue;
                }
                let penalty = slash_penalty(reg.stake, slash_ratio_fixed);
                reg.stake = reg.stake.saturating_sub(penalty);
                // The liveness exemption applies to the sweep
                // too - a cross-role jail over an unrelated role would lock
                // that role's bond with no exit, the exact defect just fixed.
                if condition != SlashingCondition::LivenessFault {
                    reg.status = MemberStatus::Slashed;
                }
            }
        }
    }

    pub fn slash_from_report(
        &mut self,
        report: &SlashingReport,
    ) -> Result<Option<SlashOutcome>, EvidenceError> {
        report.is_actionable()?;
        let condition = report.condition();
        // Deduplicate on offence identity (`(role, offender, kind, start, end)`)
        // across both the non-evictable per-member set and `slashing_history`
        // so neither a re-counted/re-signed liveness report for the same window
        // nor history trimming at `MAX_SLASHING_HISTORY` charges twice (CWE-799).
        let window_key = offence_identity_window(&report.proof);
        let member_key = offence_member_key(report.role, report.offender);
        if let Some(wk) = window_key {
            if self
                .charged_offences
                .get(&member_key)
                .is_some_and(|set| set.contains(&wk))
            {
                return Ok(None);
            }
        }
        let in_history = self.slashing_history.iter().any(|record| {
            if record.report.offender != report.offender || record.report.role != report.role {
                return false;
            }
            match (window_key, offence_identity_window(&record.report.proof)) {
                (Some(a), Some(b)) => a == b,
                _ => record.report == *report,
            }
        });
        if in_history {
            return Ok(None);
        }
        let ratio = self.params.slash_ratio(condition);
        match self.slash(report.offender, report.role, condition, ratio) {
            Ok(outcome) => {
                if let Some(wk) = window_key {
                    let set = self.charged_offences.entry(member_key).or_default();
                    set.insert(wk);
                    if set.len() > MAX_SLASHING_HISTORY {
                        if let Some(&oldest) = set.iter().next() {
                            set.remove(&oldest);
                        }
                    }
                }
                self.record_slash(SlashingRecord {
                    report: report.clone(),
                    penalty: outcome.penalty,
                    remaining_stake: outcome.remaining_stake,
                });
                Ok(Some(outcome))
            }
            Err(RegistryError::NotRegistered { .. }) => Ok(None),
            Err(_) => Ok(None),
        }
    }

    /// Adds a slashing record, dropping the oldest once the cap is exceeded.
    ///
    /// The same behaviour as `src/registry/permissionless.rs::record_slash`:
    /// the newest records stay in live state. A history growing without a cap
    /// is an unbounded load on the memory and serialisation of every process
    /// keeping this record alive.
    fn record_slash(&mut self, record: SlashingRecord) {
        self.slashing_history.push(record);
        if self.slashing_history.len() > MAX_SLASHING_HISTORY {
            let excess = self.slashing_history.len() - MAX_SLASHING_HISTORY;
            self.slashing_history.drain(..excess);
        }
    }

    pub fn slashing_history(&self) -> &[SlashingRecord] {
        &self.slashing_history
    }

    pub fn slashing_history_for(&self, offender: &Address) -> Vec<&SlashingRecord> {
        self.slashing_history
            .iter()
            .filter(|r| &r.report.offender == offender)
            .collect()
    }

    // ─── Queries ───────────────────────────────────────────────────────

    pub fn get(&self, account: &Address, role: RoleId) -> Option<&Registration> {
        self.registrations.get(&(role, *account))
    }

    pub fn is_active(&self, account: &Address, role: RoleId) -> bool {
        self.get(account, role)
            .map(Registration::is_active)
            .unwrap_or(false)
    }

    pub fn active_members(&self, role: RoleId) -> Vec<&Registration> {
        self.registrations
            .values()
            .filter(|r| r.role == role && r.is_active())
            .collect()
    }

    // The role helpers ask a single question: can this member be given new work
    // NOW? The answer is yes only for `MemberStatus::Active`
    // (the 2026-08-22 decision, G0; aligned with the core
    // `src/registry/permissionless.rs` on the same day with the same decision - the
    // two registries must give the same answer to the same question). Responsibility
    // lives in `Registration::is_slashable`: the exiting member stays slashable
    // for the length of its lock, but takes no new work.
    pub fn is_active_relayer(&self, account: &Address) -> bool {
        self.get(account, crate::role::roles::RELAYER)
            .is_some_and(Registration::is_active)
    }

    pub fn is_active_attester(&self, account: &Address) -> bool {
        self.get(account, crate::role::roles::ATTESTER)
            .is_some_and(Registration::is_active)
    }

    pub fn is_active_master_verifier(&self, account: &Address) -> bool {
        self.is_active(account, crate::role::roles::MASTER_VERIFIER)
    }

    pub fn is_active_ai_operator(&self, account: &Address) -> bool {
        self.get(account, crate::role::roles::AI_OPERATOR)
            .is_some_and(Registration::is_active)
    }

    pub fn is_active_content_validator(&self, account: &Address) -> bool {
        self.get(account, crate::role::roles::CONTENT_VALIDATOR)
            .is_some_and(Registration::is_active)
    }

    pub fn total_stake(&self, role: RoleId) -> u64 {
        self.registrations
            .values()
            .filter(|r| r.role == role && r.is_active())
            .map(|r| r.stake)
            .fold(0u64, |acc, s| acc.saturating_add(s))
    }

    pub fn len(&self) -> usize {
        self.registrations.len()
    }

    pub fn is_empty(&self) -> bool {
        self.registrations.is_empty()
    }

    pub fn registrations_as_seq(&self) -> Vec<&Registration> {
        self.registrations.values().collect()
    }

    // ─── State Root ────────────────────────────────────────────────────

    pub fn state_root(&self) -> [u8; 32] {
        // V3 folds params, registrations, per-member charged offence windows
        // and slashing history with explicit variant tags and 8-byte length
        // framing on every variable-length proof field (CWE-345).
        let mut hasher = Sha256::default();
        hasher.update(b"BDLM_VERIFIER_REGISTRY_V3");
        let p = &self.params;
        hasher.update(p.min_stake.to_le_bytes());
        hasher.update(p.unbonding_epochs.to_le_bytes());
        hasher.update(p.double_sign_slash_ratio_fixed.to_le_bytes());
        hasher.update(p.liveness_slash_ratio_fixed.to_le_bytes());
        hasher.update(p.malicious_slash_ratio_fixed.to_le_bytes());
        hasher.update((self.registrations.len() as u64).to_le_bytes());
        for (key, reg) in &self.registrations {
            hasher.update(key.0.as_bytes());
            hasher.update(key.1.as_bytes());
            hasher.update(reg.stake.to_le_bytes());
            hasher.update((reg.registered_epoch).to_le_bytes());
            match reg.status {
                MemberStatus::Active => hasher.update(b"active"),
                MemberStatus::Unbonding { release_epoch } => {
                    hasher.update(b"unbonding");
                    hasher.update(release_epoch.to_le_bytes());
                }
                MemberStatus::Slashed => hasher.update(b"slashed"),
                MemberStatus::SlashedUnbonding { release_epoch } => {
                    hasher.update(b"slashed_unbonding");
                    hasher.update(release_epoch.to_le_bytes());
                }
            }
        }
        hasher.update((self.charged_offences.len() as u64).to_le_bytes());
        for (member_key, windows) in &self.charged_offences {
            hasher.update((member_key.len() as u64).to_le_bytes());
            hasher.update(member_key.as_bytes());
            hasher.update((windows.len() as u64).to_le_bytes());
            for &(kind_tag, start_ep, end_ep) in windows {
                hasher.update([kind_tag]);
                hasher.update(start_ep.to_le_bytes());
                hasher.update(end_ep.to_le_bytes());
            }
        }
        hasher.update((self.slashing_history.len() as u64).to_le_bytes());
        for record in &self.slashing_history {
            hasher.update(record.penalty.to_le_bytes());
            hasher.update(record.remaining_stake.to_le_bytes());
            hasher.update(record.report.offender.as_bytes());
            hasher.update(record.report.role.as_bytes());
            let prov_tag = match record.report.provenance() {
                crate::evidence::ProofProvenance::ConsensusVerified => 0u8,
                crate::evidence::ProofProvenance::Unverified => 1u8,
            };
            hasher.update([prov_tag]);
            match record.report.reporter {
                Some(rep) => {
                    hasher.update([1u8]);
                    hasher.update(rep.as_bytes());
                }
                None => hasher.update([0u8]),
            }
            let (variant_tag, proof_bytes): (u8, Vec<u8>) = match &record.report.proof {
                SlashingProof::DoubleSign {
                    height,
                    block_hash_1,
                    block_hash_2,
                    signature_1,
                    signature_2,
                    ..
                } => {
                    let mut b = height.to_le_bytes().to_vec();
                    for field in [
                        block_hash_1.as_bytes(),
                        block_hash_2.as_bytes(),
                        signature_1.as_slice(),
                        signature_2.as_slice(),
                    ] {
                        b.extend_from_slice(&(field.len() as u64).to_le_bytes());
                        b.extend_from_slice(field);
                    }
                    (0u8, b)
                }
                SlashingProof::Liveness {
                    window_start_epoch,
                    window_end_epoch,
                    missed,
                    expected,
                } => {
                    let mut b = window_start_epoch.to_le_bytes().to_vec();
                    b.extend_from_slice(&window_end_epoch.to_le_bytes());
                    b.extend_from_slice(&missed.to_le_bytes());
                    b.extend_from_slice(&expected.to_le_bytes());
                    (1u8, b)
                }
                SlashingProof::Other { tag, data } => {
                    let mut b = Vec::new();
                    b.extend_from_slice(&(tag.len() as u64).to_le_bytes());
                    b.extend_from_slice(tag.as_bytes());
                    b.extend_from_slice(&(data.len() as u64).to_le_bytes());
                    b.extend_from_slice(data);
                    (2u8, b)
                }
                SlashingProof::InvalidSignatureSpam {
                    epoch,
                    count,
                    threshold,
                } => {
                    let mut b = epoch.to_le_bytes().to_vec();
                    b.extend_from_slice(&count.to_le_bytes());
                    b.extend_from_slice(&threshold.to_le_bytes());
                    (3u8, b)
                }
            };
            hasher.update([variant_tag]);
            hasher.update((record.report.proof.condition() as u8).to_le_bytes());
            hasher.update((proof_bytes.len() as u64).to_le_bytes());
            hasher.update(&proof_bytes);
        }
        hasher.finalize().into()
    }
}

// ─── Unit Tests ─────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::FIXED_POINT_SCALE;
    use crate::role::roles;

    fn addr(b: u8) -> Address {
        Address::from([b; 32])
    }

    /// Withdrawing must never panic, whatever order the caller uses.
    ///
    /// The removal below used to be an `expect("checked")` that leaned on the
    /// status match a few lines above. That was true, but the guarantee lived
    /// away from the read. This walks every reachable status so the refusal is
    /// asserted rather than assumed.
    #[test]
    fn withdraw_refuses_every_non_withdrawable_status_without_panicking() {
        let account = addr(9);

        // Never registered.
        let mut reg = VerifierRegistry::new();
        assert!(matches!(
            reg.withdraw(account, roles::VALIDATOR, 100),
            Err(RegistryError::NotRegistered { .. })
        ));

        // Registered and active: not unbonding yet.
        reg.register_validator(account, 5_000, 0)
            .expect("stake is above the minimum");
        assert!(matches!(
            reg.withdraw(account, roles::VALIDATOR, 100),
            Err(RegistryError::NotActive { .. })
        ));

        // Unbonding but still locked.
        let release = reg
            .begin_unbonding(account, roles::VALIDATOR, 10)
            .expect("an active registration can begin unbonding");
        assert!(
            release > 10,
            "unbonding must lock the stake for some epochs"
        );
        assert!(matches!(
            reg.withdraw(account, roles::VALIDATOR, release - 1),
            Err(RegistryError::StillUnbonding { .. })
        ));

        // Released: the one path that pays out, and it pays the full stake.
        assert_eq!(
            reg.withdraw(account, roles::VALIDATOR, release),
            Ok(5_000),
            "a released registration returns the whole stake"
        );

        // Withdrawing twice must refuse, not double-pay.
        assert!(matches!(
            reg.withdraw(account, roles::VALIDATOR, release),
            Err(RegistryError::NotRegistered { .. })
        ));
    }

    /// Slashing the same registration twice must not burn the stake twice.
    ///
    /// This is the replay case: the same evidence arriving again must leave
    /// the remaining stake untouched.
    #[test]
    fn slashing_twice_does_not_burn_the_remainder_again() {
        let account = addr(11);
        let mut reg = VerifierRegistry::new();
        reg.register_validator(account, 10_000, 0)
            .expect("stake is above the minimum");

        let half = FIXED_POINT_SCALE / 2;
        let first = reg
            .slash(
                account,
                roles::VALIDATOR,
                SlashingCondition::DoubleSign,
                half,
            )
            .expect("an active registration can be slashed");
        assert_eq!(first.penalty, 5_000);
        assert_eq!(first.remaining_stake, 5_000);

        let replay = reg.slash(
            account,
            roles::VALIDATOR,
            SlashingCondition::DoubleSign,
            half,
        );
        assert!(
            matches!(replay, Err(RegistryError::AlreadySlashed { .. })),
            "a replayed slash must be refused, got {replay:?}"
        );

        let after = reg
            .get(&account, roles::VALIDATOR)
            .expect("the registration still exists after being slashed");
        assert_eq!(
            after.stake, 5_000,
            "the remaining stake must survive the replay untouched"
        );
    }

    /// One address, several roles: slashing one jails all of them.
    ///
    /// The module header promises this, so it is asserted rather than trusted.
    #[test]
    fn slashing_one_role_jails_every_other_role_the_address_holds() {
        let account = addr(12);
        let mut reg = VerifierRegistry::new();
        reg.register_master_verifier(account, 5_000, 0)
            .expect("stake is above the minimum");
        reg.register_relayer(account, 3_000, 0)
            .expect("stake is above the minimum");
        reg.register_attester(account, 2_000, 0)
            .expect("stake is above the minimum");

        let half = FIXED_POINT_SCALE / 2;
        reg.slash(
            account,
            roles::MASTER_VERIFIER,
            SlashingCondition::DoubleSign,
            half,
        )
        .expect("an active registration can be slashed");

        for role in [roles::MASTER_VERIFIER, roles::RELAYER, roles::ATTESTER] {
            assert!(
                !reg.is_active(&account, role),
                "role {role:?} stayed active after a cross-role slash"
            );
        }
    }

    /// An exiting member takes no new task but stays slashable.
    ///
    /// This mirrors the test of the same name inside
    /// `src/registry/permissionless.rs`. The two registries state the same lifecycle
    /// of the same roles; giving different answers to the same input silently misleads
    /// a caller that does not know which one is being read. The difference was measured
    /// and closed: `Unbonding` was refused here and accepted in the core. The
    /// G0 decision of 2026-08-22: the helpers were pulled onto `is_active` on
    /// both sides - a departing member takes no new work, while its
    /// slashability continues under the separate `is_slashable` question.
    #[test]
    fn an_unbonding_member_takes_no_new_work_but_stays_slashable() {
        let mut reg = VerifierRegistry::new();
        let a = addr(21);
        reg.register_relayer(a, MIN_REGISTRATION_STAKE, 0)
            .expect("record");

        assert!(reg.is_active(&a, roles::RELAYER));
        assert!(reg.is_active_relayer(&a));

        reg.begin_unbonding(a, roles::RELAYER, 1)
            .expect("unbonding");

        assert!(
            !reg.is_active(&a, roles::RELAYER),
            "an exiting member is given no new task"
        );
        assert!(
            !reg.is_active_relayer(&a),
            "the role helper gives no new work either: authority is Active only"
        );
        assert!(
            reg.get(&a, roles::RELAYER)
                .is_some_and(|r| r.is_slashable()),
            "the bond is still locked: responsibility continues"
        );
    }

    /// A slashed member must not return `true` to any question.
    #[test]
    fn a_slashed_member_is_neither_active_nor_slashable_again() {
        let mut reg = VerifierRegistry::new();
        let a = addr(22);
        reg.register_relayer(a, MIN_REGISTRATION_STAKE, 0)
            .expect("record");
        reg.slash(
            a,
            roles::RELAYER,
            SlashingCondition::DoubleSign,
            FIXED_POINT_SCALE,
        )
        .expect("the first slash");

        assert!(!reg.is_active(&a, roles::RELAYER));
        assert!(
            !reg.is_active_relayer(&a),
            "a slashed bond cannot be slashed a second time"
        );
    }

    #[test]
    fn anyone_can_register_by_staking() {
        let mut reg = VerifierRegistry::new();
        reg.register_master_verifier(addr(1), MIN_REGISTRATION_STAKE, 0)
            .unwrap();
        assert!(reg.is_active_master_verifier(&addr(1)));
    }

    #[test]
    fn below_min_stake_rejected() {
        let mut reg = VerifierRegistry::new();
        let err = reg
            .register_relayer(addr(2), MIN_REGISTRATION_STAKE - 1, 0)
            .unwrap_err();
        assert!(matches!(err, RegistryError::InsufficientStake { .. }));
    }

    #[test]
    fn duplicate_registration_rejected() {
        let mut reg = VerifierRegistry::new();
        reg.register_attester(addr(3), MIN_REGISTRATION_STAKE, 0)
            .unwrap();
        assert!(reg
            .register_attester(addr(3), MIN_REGISTRATION_STAKE, 0)
            .is_err());
    }

    #[test]
    fn same_account_can_hold_all_three_roles() {
        let mut reg = VerifierRegistry::new();
        let account = addr(7);
        reg.register_master_verifier(account, 5_000, 0).unwrap();
        reg.register_relayer(account, 3_000, 0).unwrap();
        reg.register_attester(account, 2_000, 0).unwrap();

        assert!(reg.is_active_master_verifier(&account));
        assert!(reg.is_active_relayer(&account));
        assert!(reg.is_active_attester(&account));
    }

    #[test]
    fn unbonding_locks_stake_until_release() {
        let mut reg = VerifierRegistry::new();
        reg.register_validator(addr(4), 5_000, 10).unwrap();
        let release = reg.begin_unbonding(addr(4), roles::VALIDATOR, 10).unwrap();
        assert_eq!(release, 10 + UNBONDING_EPOCHS);
        assert!(reg
            .withdraw(addr(4), roles::VALIDATOR, release - 1)
            .is_err());
        let released = reg.withdraw(addr(4), roles::VALIDATOR, release).unwrap();
        assert_eq!(released, 5_000);
        assert!(reg.get(&addr(4), roles::VALIDATOR).is_none());
    }

    #[test]
    fn cannot_withdraw_while_active() {
        let mut reg = VerifierRegistry::new();
        reg.register_attester(addr(8), MIN_REGISTRATION_STAKE, 0)
            .unwrap();
        assert!(reg.withdraw(addr(8), roles::ATTESTER, 100).is_err());
    }

    #[test]
    fn slashing_reduces_stake_and_jails() {
        let mut reg = VerifierRegistry::new();
        reg.register_validator(addr(5), 10_000, 0).unwrap();
        let outcome = reg
            .slash(
                addr(5),
                roles::VALIDATOR,
                SlashingCondition::DoubleSign,
                FIXED_POINT_SCALE / 2,
            )
            .unwrap();
        assert_eq!(outcome.penalty, 5_000);
        assert_eq!(outcome.remaining_stake, 5_000);
        assert!(!reg.is_active(&addr(5), roles::VALIDATOR));
    }

    #[test]
    fn cross_role_slash_jails_all_roles() {
        let mut reg = VerifierRegistry::new();
        let account = addr(77);
        reg.register_master_verifier(account, 10_000, 0).unwrap();
        reg.register_relayer(account, MIN_REGISTRATION_STAKE, 0)
            .unwrap();
        reg.register_attester(account, 2_000, 0).unwrap();

        reg.slash(
            account,
            roles::MASTER_VERIFIER,
            SlashingCondition::DoubleSign,
            FIXED_POINT_SCALE / 2,
        )
        .unwrap();

        assert!(!reg.is_active_master_verifier(&account));
        assert!(!reg.is_active_relayer(&account));
        assert!(!reg.is_active_attester(&account));
    }

    /// A liveness fault is a timed cut with an exit;
    /// the remaining stake must be withdrawable after the unbonding window.
    #[test]
    fn liveness_fault_leaves_an_exit_for_the_remainder() {
        let account = addr(51);
        let mut reg = VerifierRegistry::new();
        reg.register_validator(account, 10_000, 0).unwrap();
        let one_percent = FIXED_POINT_SCALE / 100;
        let outcome = reg
            .slash(
                account,
                roles::VALIDATOR,
                SlashingCondition::LivenessFault,
                one_percent,
            )
            .expect("a live registration can be slashed for liveness");
        assert_eq!(outcome.penalty, 100, "1% of 10_000");
        assert!(
            reg.is_active(&account, roles::VALIDATOR),
            "a timed jail must not make the entry terminal in the registry"
        );
        let release = reg
            .begin_unbonding(account, roles::VALIDATOR, 4)
            .expect("the remainder may exit through the normal unbonding path");
        let got = reg
            .withdraw(account, roles::VALIDATOR, release)
            .expect("withdraw after the window");
        assert_eq!(got, 9_900, "the cut is the penalty; the rest comes back");
        assert!(reg.get(&account, roles::VALIDATOR).is_none());
    }

    /// Decision 5A: double-sign exclusion does not confiscate the remainder.
    #[test]
    fn double_sign_remainder_exits_only_after_the_delay() {
        let account = addr(52);
        let mut reg = VerifierRegistry::new();
        reg.register_validator(account, 10_000, 0).unwrap();
        reg.slash(
            account,
            roles::VALIDATOR,
            SlashingCondition::DoubleSign,
            FIXED_POINT_SCALE / 2,
        )
        .unwrap();
        assert!(!reg.is_active(&account, roles::VALIDATOR));
        let release = reg
            .begin_unbonding(account, roles::VALIDATOR, 9)
            .expect("a slashed bond retains a delayed exit");
        assert!(!reg.is_active(&account, roles::VALIDATOR));
        assert!(matches!(
            reg.withdraw(account, roles::VALIDATOR, release - 1),
            Err(RegistryError::StillUnbonding { .. })
        ));
        assert_eq!(
            reg.withdraw(account, roles::VALIDATOR, release).unwrap(),
            5_000
        );
        assert!(reg.get(&account, roles::VALIDATOR).is_none());
    }

    /// The mirror may only shrink a slashed entry.
    #[test]
    fn upsert_cannot_undraw_a_slash() {
        let account = addr(53);
        let mut reg = VerifierRegistry::new();
        reg.register_validator(account, 10_000, 0).unwrap();
        reg.slash(
            account,
            roles::VALIDATOR,
            SlashingCondition::DoubleSign,
            FIXED_POINT_SCALE / 2,
        )
        .unwrap();
        reg.upsert_stake(account, roles::VALIDATOR, 10_000, 3);
        let after = reg.get(&account, roles::VALIDATOR).unwrap();
        assert_eq!(after.stake, 5_000, "the slash survives the mirror");
        reg.upsert_stake(account, roles::VALIDATOR, 4_000, 4);
        assert_eq!(
            reg.get(&account, roles::VALIDATOR).unwrap().stake,
            4_000,
            "shrinks may follow"
        );
    }

    ///was enforced only while the entry still carried
    /// `Slashed`. `begin_unbonding` moves a slashed entry to `Unbonding`, and
    /// from that point the shrink-only test no longer saw it: one mirrored
    /// stake event carrying the pre-slash total raised the bond back, and the
    /// next `withdraw` paid out the penalty the slash had already taken.
    #[test]
    fn a_slashed_bond_cannot_be_raised_after_it_begins_unbonding() {
        let account = addr(54);
        let mut reg = VerifierRegistry::new();
        reg.register_validator(account, 10_000, 0).unwrap();
        reg.slash(
            account,
            roles::VALIDATOR,
            SlashingCondition::DoubleSign,
            FIXED_POINT_SCALE / 2,
        )
        .unwrap();
        let after_slash = reg.get(&account, roles::VALIDATOR).unwrap().stake;
        assert_eq!(after_slash, 5_000, "the slash took half the bond");

        reg.begin_unbonding(account, roles::VALIDATOR, 1).unwrap();
        // The mirrored stake event reports the ledger's pre-slash total.
        reg.upsert_stake(account, roles::VALIDATOR, 10_000, 2);
        assert_eq!(
            reg.get(&account, roles::VALIDATOR).unwrap().stake,
            after_slash,
            "an entry on its way out may only ever shrink"
        );

        let release = reg.params().unbonding_epochs;
        let paid = reg
            .withdraw(account, roles::VALIDATOR, 1 + release)
            .unwrap();
        assert_eq!(
            paid, after_slash,
            "the withdrawal pays the post-slash remainder, not the pre-slash total"
        );
    }

    #[test]
    fn malicious_slash_burns_entire_bond() {
        let mut reg = VerifierRegistry::new();
        reg.register_master_verifier(addr(9), 10_000, 0).unwrap();
        let outcome = reg
            .slash(
                addr(9),
                roles::MASTER_VERIFIER,
                SlashingCondition::MaliciousBehaviour,
                FIXED_POINT_SCALE,
            )
            .unwrap();
        assert_eq!(outcome.penalty, 10_000);
        assert_eq!(outcome.remaining_stake, 0);
    }

    #[test]
    fn unverified_report_not_actionable() {
        use crate::evidence::SlashingProof;

        let mut reg = VerifierRegistry::new();
        reg.register_master_verifier(addr(10), 10_000, 0).unwrap();

        let report = SlashingReport::new(
            addr(10),
            roles::MASTER_VERIFIER,
            SlashingProof::Liveness {
                window_start_epoch: 0,
                window_end_epoch: 10,
                missed: 5,
                expected: 10,
            },
            None,
        );

        let result = reg.slash_from_report(&report);
        assert!(result.is_err());
        assert!(reg.is_active_master_verifier(&addr(10)));
    }

    #[test]
    fn consensus_verified_report_slashes() {
        use crate::evidence::SlashingProof;

        let mut reg = VerifierRegistry::new();
        reg.register_master_verifier(addr(11), 10_000, 0).unwrap();

        let report = SlashingReport::new_verified(
            addr(11),
            roles::MASTER_VERIFIER,
            SlashingProof::Liveness {
                window_start_epoch: 0,
                window_end_epoch: 10,
                missed: 5,
                expected: 10,
            },
            None,
        );

        let result = reg.slash_from_report(&report).unwrap();
        assert!(result.is_some());
        // (decision mirrored from the node's):
        // a liveness report is a timed cut, not a terminal status. The
        // penalty stands and the entry stays Active so the remainder can
        // leave through the unbonding path; the record is the slash.
        let outcome = result.expect("an actionable report slashes");
        assert!(outcome.penalty > 0, "the liveness cut is real");
        assert_eq!(
            outcome.remaining_stake,
            10_000 - outcome.penalty,
            "the cut lands on the stake"
        );
        assert!(
            reg.is_active_master_verifier(&addr(11)),
            "a liveness fault must not terminalize the registration"
        );
        let hist = reg.slashing_history_for(&addr(11));
        assert_eq!(hist.len(), 1, "the slash itself is recorded");
        assert!(reg.slash_from_report(&report).unwrap().is_none());
        assert_eq!(
            reg.get(&addr(11), roles::MASTER_VERIFIER).unwrap().stake,
            outcome.remaining_stake,
            "replaying retained evidence cannot cut twice"
        );
    }

    /// The slashing history stops at the cap: the newest are kept, the oldest dropped.
    ///
    /// The counterpart test in the main tree carries the same name
    /// (`the_slashing_history_stops_growing_at_the_cap`): the two registries
    /// have to answer the same report sequence with the same length and the same
    /// order, otherwise a caller that does not know which one it is reading is
    /// silently misanswered.
    #[test]
    fn the_slashing_history_stops_growing_at_the_cap() {
        use crate::evidence::SlashingProof;

        let mut reg = VerifierRegistry::new();
        let total = MAX_SLASHING_HISTORY + 3;
        for i in 0..total {
            let mut raw = [0u8; 32];
            raw[0] = (i / 256) as u8 + 1;
            raw[1] = (i % 256) as u8;
            let offender = Address::from(raw);
            reg.register_master_verifier(offender, 10_000, 0).unwrap();
            let report = SlashingReport::new_verified(
                offender,
                roles::MASTER_VERIFIER,
                SlashingProof::Liveness {
                    window_start_epoch: 0,
                    window_end_epoch: 10,
                    missed: 5,
                    expected: 10,
                },
                None,
            );
            assert!(reg.slash_from_report(&report).unwrap().is_some());
        }

        assert_eq!(reg.slashing_history().len(), MAX_SLASHING_HISTORY);
        // The oldest three records dropped: the first remaining record must belong to report i=3.
        let mut expected_first = [0u8; 32];
        expected_first[0] = 1;
        expected_first[1] = 3;
        let first = reg
            .slashing_history()
            .first()
            .map(|record| record.report.offender);
        assert_eq!(first, Some(Address::from(expected_first)));
        // The newest record sits at the end of the sequence: pruning happened from the front.
        let mut expected_last = [0u8; 32];
        expected_last[0] = ((total - 1) / 256) as u8 + 1;
        expected_last[1] = ((total - 1) % 256) as u8;
        let last = reg
            .slashing_history()
            .last()
            .map(|record| record.report.offender);
        assert_eq!(last, Some(Address::from(expected_last)));
    }

    /// A zero stake unbonds, it does not delete the registration.
    #[test]
    fn upsert_zero_stake_keeps_the_bond_slashable() {
        let mut reg = VerifierRegistry::new();
        reg.register_master_verifier(addr(30), 10_000, 0).unwrap();
        reg.upsert_stake(addr(30), roles::MASTER_VERIFIER, 0, 5);
        let entry = reg
            .registrations
            .get(&(roles::MASTER_VERIFIER, addr(30)))
            .expect("the registration must survive a zero stake");
        assert_eq!(
            entry.status,
            MemberStatus::Unbonding {
                release_epoch: 5 + reg.params().unbonding_epochs
            }
        );
        assert!(reg
            .slash(
                addr(30),
                roles::MASTER_VERIFIER,
                SlashingCondition::MaliciousBehaviour,
                FIXED_POINT_SCALE,
            )
            .is_ok());
    }

    /// Stake only grows on an Active bond and never clips.
    #[test]
    fn add_stake_refuses_non_active_and_overflow() {
        let mut reg = VerifierRegistry::new();
        reg.register_master_verifier(addr(31), MAX_VERIFIER_PARAM_AMOUNT - 1, 0)
            .unwrap();
        assert!(matches!(
            reg.add_stake(addr(31), roles::MASTER_VERIFIER, 2),
            Err(RegistryError::StakeOverflow { .. })
        ));
        assert_eq!(
            reg.add_stake(addr(31), roles::MASTER_VERIFIER, 1),
            Ok(MAX_VERIFIER_PARAM_AMOUNT)
        );
        reg.begin_unbonding(addr(31), roles::MASTER_VERIFIER, 0)
            .unwrap();
        assert!(matches!(
            reg.add_stake(addr(31), roles::MASTER_VERIFIER, 1),
            Err(RegistryError::NotActive { .. })
        ));
    }

    /// Parameters that fail validation are refused.
    #[test]
    fn invalid_params_are_refused() {
        let bad = RegistryParams {
            unbonding_epochs: 0,
            ..Default::default()
        };
        assert!(VerifierRegistry::try_with_params(bad).is_err());
        let mut reg = VerifierRegistry::new();
        assert!(reg.set_params(bad).is_err());
        assert_eq!(reg.params().unbonding_epochs, 7);
    }

    #[test]
    fn d4_ai_and_content_validator_roles() {
        let mut reg = VerifierRegistry::new();
        reg.register_ai_operator(addr(20), MIN_REGISTRATION_STAKE, 0)
            .unwrap();
        reg.register_content_validator(addr(21), MIN_REGISTRATION_STAKE, 0)
            .unwrap();
        assert!(reg.is_active_ai_operator(&addr(20)));
        assert!(reg.is_active_content_validator(&addr(21)));
    }

    /// The root commits to EVERYTHING the struct holds.
    /// V1 hashed the registration table only - parameters and the slashing
    /// history were invisible, so a snapshot could not tell apart registries
    /// whose unbonding window, min stake, slash ratios, or truncation of the
    /// history had been rewritten.
    #[test]
    fn state_root_commits_to_params_and_history() {
        let empty = VerifierRegistry::default();
        let other_params = VerifierRegistry::with_params(RegistryParams {
            min_stake: 99,
            ..RegistryParams::default()
        });
        assert_ne!(
            empty.state_root(),
            other_params.state_root(),
            "parameters are part of the state root"
        );

        let mut with_history = VerifierRegistry::default();
        let record = SlashingRecord {
            report: SlashingReport::new(
                addr(1),
                roles::MASTER_VERIFIER,
                SlashingProof::Other {
                    tag: "t".into(),
                    data: vec![1],
                },
                None,
            ),
            penalty: 5,
            remaining_stake: 7,
        };
        with_history.slashing_history.push(record.clone());
        assert_ne!(
            empty.state_root(),
            with_history.state_root(),
            "slashing history is part of the state root"
        );
        let mut other_history = VerifierRegistry::default();
        other_history.slashing_history.push(SlashingRecord {
            penalty: 6,
            ..record
        });
        assert_ne!(
            with_history.state_root(),
            other_history.state_root(),
            "the history's content, not just its length, changes the root"
        );

        // Determinism: equal content, equal root - the fold must not read a
        // map or any order-unstable structure.
        assert_eq!(empty.state_root(), VerifierRegistry::default().state_root());
    }

    #[test]
    fn liveness_offence_window_is_charged_at_most_once_even_after_history_eviction() {
        let mut reg = VerifierRegistry::new();
        let victim = addr(0xAA);
        reg.register_master_verifier(victim, 10_000, 0).unwrap();

        let first = SlashingReport::new_verified(
            victim,
            roles::MASTER_VERIFIER,
            SlashingProof::Liveness {
                window_start_epoch: 0,
                window_end_epoch: 10,
                missed: 5,
                expected: 10,
            },
            None,
        );
        let outcome = reg.slash_from_report(&first).unwrap().expect("initial cut");
        let modified_same_window = SlashingReport::new_verified(
            victim,
            roles::MASTER_VERIFIER,
            SlashingProof::Liveness {
                window_start_epoch: 0,
                window_end_epoch: 10,
                missed: 8,
                expected: 10,
            },
            Some(addr(0xBB)),
        );
        assert!(reg
            .slash_from_report(&modified_same_window)
            .unwrap()
            .is_none());

        for i in 0..(MAX_SLASHING_HISTORY + 4) {
            let mut raw = [0u8; 32];
            raw[0] = ((i / 256) as u8).wrapping_add(2);
            raw[1] = (i % 256) as u8;
            let other = Address::from(raw);
            reg.register_master_verifier(other, 10_000, 0).unwrap();
            let r = SlashingReport::new_verified(
                other,
                roles::MASTER_VERIFIER,
                SlashingProof::Liveness {
                    window_start_epoch: 1,
                    window_end_epoch: 11,
                    missed: 6,
                    expected: 10,
                },
                None,
            );
            let _ = reg.slash_from_report(&r).unwrap();
        }
        assert!(reg.slash_from_report(&first).unwrap().is_none());
        assert_eq!(
            reg.get(&victim, roles::MASTER_VERIFIER).unwrap().stake,
            outcome.remaining_stake
        );
    }

    #[test]
    fn state_root_distinguishes_shifted_proof_field_boundaries() {
        let mut reg_a = VerifierRegistry::new();
        let mut reg_b = VerifierRegistry::new();
        reg_a
            .register_master_verifier(addr(0xCC), 10_000, 0)
            .unwrap();
        reg_b
            .register_master_verifier(addr(0xCC), 10_000, 0)
            .unwrap();

        let report_a = SlashingReport::new_verified(
            addr(0xCC),
            roles::MASTER_VERIFIER,
            SlashingProof::DoubleSign {
                height: 7,
                block_hash_1: "ab".into(),
                block_hash_2: "cd".into(),
                signature_1: vec![1],
                signature_2: vec![2],
            },
            None,
        );
        let report_b = SlashingReport::new_verified(
            addr(0xCC),
            roles::MASTER_VERIFIER,
            SlashingProof::DoubleSign {
                height: 7,
                block_hash_1: "a".into(),
                block_hash_2: "bcd".into(),
                signature_1: vec![1],
                signature_2: vec![2],
            },
            None,
        );
        reg_a.slash_from_report(&report_a).unwrap();
        reg_b.slash_from_report(&report_b).unwrap();
        assert_ne!(reg_a.state_root(), reg_b.state_root());
    }

    #[test]
    fn param_ceilings_and_reporter_root_binding() {
        let bad_stake = RegistryParams {
            min_stake: u64::MAX,
            ..RegistryParams::default()
        };
        assert!(VerifierRegistry::try_with_params(bad_stake).is_err());

        let bad_unbond = RegistryParams {
            unbonding_epochs: u64::MAX,
            ..RegistryParams::default()
        };
        assert!(VerifierRegistry::try_with_params(bad_unbond).is_err());

        let mut reg = VerifierRegistry::new();
        assert!(matches!(
            reg.register_master_verifier(addr(0x11), u64::MAX, 0),
            Err(RegistryError::StakeOverflow { .. })
        ));

        let mut reg_none = VerifierRegistry::new();
        let mut reg_some = VerifierRegistry::new();
        reg_none
            .register_master_verifier(addr(0xDD), 10_000, 0)
            .unwrap();
        reg_some
            .register_master_verifier(addr(0xDD), 10_000, 0)
            .unwrap();
        let proof = SlashingProof::DoubleSign {
            height: 9,
            block_hash_1: "11".into(),
            block_hash_2: "22".into(),
            signature_1: vec![1],
            signature_2: vec![2],
        };
        let r_none =
            SlashingReport::new_verified(addr(0xDD), roles::MASTER_VERIFIER, proof.clone(), None);
        let r_some = SlashingReport::new_verified(
            addr(0xDD),
            roles::MASTER_VERIFIER,
            proof,
            Some(addr(0xEE)),
        );
        reg_none.slash_from_report(&r_none).unwrap();
        reg_some.slash_from_report(&r_some).unwrap();
        assert_ne!(reg_none.state_root(), reg_some.state_root());
    }

    /// A decoded report cannot slash on its own say-so. An `Other` proof maps to
    /// `MaliciousBehaviour`: the full cut and a terminal `Slashed`, so the claim decides a lot.
    #[test]
    fn a_decoded_report_cannot_slash_whatever_it_claims() {
        use crate::evidence::SlashingProof;

        let mut reg = VerifierRegistry::new();
        reg.register_master_verifier(addr(12), 10_000, 0).unwrap();
        let certified = SlashingReport::new_verified(
            addr(12),
            roles::MASTER_VERIFIER,
            SlashingProof::Other {
                tag: "malicious".into(),
                data: vec![1],
            },
            None,
        );
        let wire = serde_json::to_string(&certified).unwrap();
        assert!(
            wire.contains("ConsensusVerified"),
            "the claim is on the wire: {wire}"
        );

        let decoded: SlashingReport = serde_json::from_str(&wire).unwrap();
        assert!(reg.slash_from_report(&decoded).is_err());
        assert!(reg.is_active_master_verifier(&addr(12)));
        assert!(reg.slashing_history().is_empty());

        // Control: the same report, certified by this crate, slashes.
        assert!(reg.slash_from_report(&certified).unwrap().is_some());
        assert!(!reg.is_active_master_verifier(&addr(12)));
    }

    #[test]
    fn slashed_member_exits_via_slashed_unbonding_and_cannot_be_double_slashed() {
        let mut reg = VerifierRegistry::new();
        reg.register_master_verifier(addr(31), 10_000, 0).unwrap();
        reg.register_relayer(addr(31), 10_000, 0).unwrap();

        let first = reg
            .slash(
                addr(31),
                roles::MASTER_VERIFIER,
                SlashingCondition::DoubleSign,
                100_000, // 10%
            )
            .unwrap();
        assert_eq!(first.penalty, 1_000);
        assert_eq!(first.remaining_stake, 9_000);

        let release = reg
            .begin_unbonding(addr(31), roles::MASTER_VERIFIER, 5)
            .unwrap();
        assert_eq!(release, 5 + reg.params().unbonding_epochs);
        assert_eq!(
            reg.get(&addr(31), roles::MASTER_VERIFIER).unwrap().status,
            MemberStatus::SlashedUnbonding {
                release_epoch: release
            }
        );

        // Replaying slash during SlashedUnbonding must fail closed, never slash a second time.
        let replay = reg.slash(
            addr(31),
            roles::MASTER_VERIFIER,
            SlashingCondition::DoubleSign,
            100_000,
        );
        assert!(matches!(replay, Err(RegistryError::AlreadySlashed { .. })));
        assert_eq!(
            reg.get(&addr(31), roles::MASTER_VERIFIER).unwrap().stake,
            9_000
        );

        // Cannot withdraw before release_epoch; can withdraw at release_epoch.
        assert!(matches!(
            reg.withdraw(addr(31), roles::MASTER_VERIFIER, release - 1),
            Err(RegistryError::StillUnbonding { .. })
        ));
        let withdrawn = reg
            .withdraw(addr(31), roles::MASTER_VERIFIER, release)
            .unwrap();
        assert_eq!(withdrawn, 9_000);
    }

    #[test]
    fn zero_address_excessive_upsert_and_duplicate_deser_are_refused() {
        let mut reg = VerifierRegistry::new();
        assert_eq!(
            reg.register(Address::zero(), roles::VALIDATOR, 10_000, 0),
            Err(RegistryError::ZeroAddress)
        );
        reg.upsert_stake(Address::zero(), roles::VALIDATOR, 10_000, 0);
        assert!(reg.get(&Address::zero(), roles::VALIDATOR).is_none());

        reg.upsert_stake(addr(40), roles::VALIDATOR, MAX_VERIFIER_PARAM_AMOUNT + 1, 0);
        assert!(reg.get(&addr(40), roles::VALIDATOR).is_none());

        reg.register(addr(41), roles::VALIDATOR, 10_000, 0).unwrap();
        let mut json: serde_json::Value = serde_json::to_value(&reg).unwrap();
        let first = json["registrations"][0].clone();
        json["registrations"].as_array_mut().unwrap().push(first);
        let dup: Result<VerifierRegistry, _> = serde_json::from_value(json);
        assert!(
            dup.is_err(),
            "duplicate (role, account) in serialized registrations must be rejected"
        );
    }

    #[test]
    fn other_proof_deduplicates_across_reporters_and_empty_double_sign_hash_fails() {
        use crate::evidence::SlashingProof;

        let empty_ds = SlashingReport::new_verified(
            addr(50),
            roles::VALIDATOR,
            SlashingProof::DoubleSign {
                height: 10,
                block_hash_1: "0x".into(),
                block_hash_2: "0xabcd".into(),
                signature_1: vec![1; 64],
                signature_2: vec![2; 64],
            },
            None,
        );
        assert_eq!(
            empty_ds.validate_shape(),
            Err(EvidenceError::NonConflictingHashes)
        );

        let blank_tag = SlashingReport::new_verified(
            addr(50),
            roles::VALIDATOR,
            SlashingProof::Other {
                tag: "   ".into(),
                data: vec![1],
            },
            None,
        );
        assert_eq!(
            blank_tag.validate_shape(),
            Err(EvidenceError::EmptyProofTag)
        );

        let mut reg = VerifierRegistry::new();
        reg.register(addr(51), roles::RELAYER, 10_000, 0).unwrap();
        let r1 = SlashingReport::new_verified(
            addr(51),
            roles::RELAYER,
            SlashingProof::Other {
                tag: "bad_relay".into(),
                data: vec![9, 8, 7],
            },
            Some(addr(90)),
        );
        let r2 = SlashingReport::new_verified(
            addr(51),
            roles::RELAYER,
            SlashingProof::Other {
                tag: "bad_relay".into(),
                data: vec![9, 8, 7],
            },
            Some(addr(91)),
        );
        assert!(reg.slash_from_report(&r1).unwrap().is_some());
        assert!(reg.slash_from_report(&r2).unwrap().is_none());
        assert_eq!(reg.slashing_history().len(), 1);
    }

    #[test]
    fn deserialization_refuses_zero_accounts_and_over_ceiling_stakes() {
        let mut reg = VerifierRegistry::new();
        reg.register_validator(addr(0x42), MIN_REGISTRATION_STAKE, 0)
            .unwrap();

        let mut zero_wire: serde_json::Value = serde_json::to_value(&reg).unwrap();
        zero_wire["registrations"][0]["account"] = serde_json::to_value(Address::zero()).unwrap();
        assert!(serde_json::from_value::<VerifierRegistry>(zero_wire).is_err());

        let mut over_wire: serde_json::Value = serde_json::to_value(&reg).unwrap();
        over_wire["registrations"][0]["stake"] =
            serde_json::to_value(MAX_VERIFIER_PARAM_AMOUNT + 1).unwrap();
        assert!(serde_json::from_value::<VerifierRegistry>(over_wire).is_err());

        let wire = serde_json::to_value(&reg).unwrap();
        assert!(serde_json::from_value::<VerifierRegistry>(wire).is_ok());
    }
}
