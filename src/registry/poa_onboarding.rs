//! `PoA` participant onboarding - the full KYC-gated admission lifecycle.
//!
//! Layered on [`PoaMembershipRegistry`], this module adds the production
//! Compliance concerns that a bare status enum cannot express. The underlying
//! Registry remains the single source of truth for admission *status*; this
//! Layer adds:
//!
//! 1. **Decision audit trail** - every `approve` / `reject` / `revoke` /
//!    `renew_kyc` is recorded as an append-only log entry (actor + block +
//!    Reason). Compliance regimes require a non-repudiable record of who
//!    Decided what, when.
//! 2. **KYC validity horizon** - approvals carry an *expiry block*. An expired
//!    KYC silently drops the account from the whitelist until it is re-KYC'd,
//!    So a stale compliance dossier can never keep producing blocks. This
//!    Mirrors the expiry-horizon discipline already applied to AI payments
//!    (`crate::ai::registry`).
//! 3. **Whitelist enforcement view** - [`PoAWhitelist`] is the single object
//!    Consensus code should query to answer *"is this account authorized to act
//!    In the `PoA` domain **right now**"*, accounting for both status **and**
//!    Expiry.
//!
//! ## Isolation (no change to the isolation invariant)
//! This module introduces **no stake path** and **no cross-talk** with the
//! Permissionless registry. It composes exclusively with
//! [`PoaMembershipRegistry`], which is a disjoint data structure from
//! [`crate::registry::permissionless::PermissionlessRegistry`]. The seal is
//! Exercised by `tests::poa_isolation`.
//!
//! WIRING: wired - [`AccountState`](crate::core::account::AccountState) holds
//! a [`PoAOnboarding`], `AccountState::refresh_poa_admissions` recomputes the
//! admitted set at every block close, and
//! [`PoAEngine`](crate::consensus::poa::PoAEngine) gates leadership on it.
//!
//! # What this replaced
//!
//! Two admission models used to sit side by side, and the compliant one was
//! the one switched off. Consensus consulted a plain `Vec<Address>` on the
//! engine, populated only by `with_authorities`, which no production path
//! called - so the vector was empty, and an empty vector meant "no filter".
//! A domain that was supposed to be permissioned ran open, and looked healthy
//! doing it. The KYC horizon, the revocation path and the audit trail written
//! here decided nothing.
//!
//! Closing it meant choosing which model was authoritative and giving that
//! one a home in `AccountState`, because a whitelist consensus gates on has
//! to be state every node agrees about rather than a field on one node's
//! engine. The compliance lifecycle here was already the complete half; what
//! was missing was the half that made it binding.
//!
//! # Where the derived set lives
//!
//! [`PoAOnboarding::whitelist`] takes `&mut self`: observing an elapsed KYC horizon
//! writes an audit entry. Consensus reads `&AccountState` on a hot path, so
//! the observation happens once per block, at block close, and the result is
//! cached in `AccountState::poa_admitted`. That placement is not a
//! convenience - it is what makes the audit trail identical on every node. A
//! record whose contents depend on who queried and when is not a record.

use crate::core::address::Address;
use crate::domain::types::DomainId;
use crate::registry::poa_compliance::{ComplianceAuditEvent, FreezeRecord, PoaComplianceRegistry};
use crate::registry::poa_membership::{
    KycCommitment, MembershipStatus, PoaMembershipError, PoaMembershipRegistry,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Finite upper bound (in blocks) for any single KYC validity horizon.
///
/// Without a ceiling, an admin could stamp an effectively permanent dossier so
/// the re-KYC discipline never bites. Even at a one-second block this allows
/// years of runtime and can only be reached deliberately.
pub const MAX_KYC_VALIDITY_HORIZON: u64 = 2 * 365 * 24 * 60 * 60 * 5;

/// Maximum onboarding audit trail entries retained in consensus memory.
pub(crate) const MAX_POA_ONBOARDING_AUDIT_EVENTS: usize = 10_000;

/// Maximum UTF-8 byte length of a rejection or revocation reason recorded on chain.
pub const MAX_POA_DECISION_REASON_BYTES: usize = 512;

/// This type is exposed for the callers of `OnboardingEvent::decision`.
///
/// What an authorized admin decided about an applicant, the audit vocabulary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OnboardingDecision {
    /// A candidate submitted a KYC commitment (actor = the candidate).
    Submitted {
        applicant: Address,
        kyc_commitment: KycCommitment,
    },
    /// Admin approved; the membership is active until `kyc_expiry_block`.
    Approved {
        applicant: Address,
        kyc_expiry_block: u64,
    },
    /// Admin rejected a pending application.
    Rejected { applicant: Address, reason: String },
    /// Admin revoked an active member (offboarding / compliance action).
    Revoked { applicant: Address, reason: String },
    /// A (re-)approved member refreshed its KYC before expiry lapsed it.
    RenewedKyc {
        applicant: Address,
        new_expiry_block: u64,
    },
    /// Observed that an approved member's KYC horizon elapsed. Appended lazily
    /// By [`PoAOnboarding::whitelist`] the first time the expiry is observed so
    /// The audit trail explains *why* a formerly-active member vanished.
    KycExpired { applicant: Address, at_block: u64 },
    /// The candidate took a pending application back.
    Withdrawn { applicant: Address },
}

/// This type is exposed for the callers of `PoaDomainRecord::audit`.
///
/// One immutable audit-log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnboardingEvent {
    pub domain: DomainId,
    pub at_block: u64,
    /// The admin that acted, or the applicant for `Submitted`.
    pub actor: Address,
    pub decision: OnboardingDecision,
}

/// This type is exposed for the callers of `PoAOnboarding::whitelist`.
///
/// A point-in-time, expiry-aware snapshot of the accounts authorized to act in
/// One `PoA` domain. This is the **enforcement object** consensus should consult.
///
/// It is deliberately a *value* (snapshot), not a live view, so the answer
/// Cannot change under the caller between construction and the gating check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoAWhitelist {
    domain: DomainId,
    members: BTreeMap<Address, u64>, // account -> kyc_expiry_block (introspection)
}

impl PoAWhitelist {
    /// The single enforcement predicate. `true` ⇒ the account may produce
    /// Blocks / validate in the `PoA` domain at the snapshot block.
    #[must_use]
    pub fn contains(&self, account: &Address) -> bool {
        self.members.contains_key(account)
    }

    /// Authorized accounts, ascending (stable, deterministic ordering).
    #[must_use]
    pub fn members(&self) -> Vec<&Address> {
        self.members.keys().collect()
    }

    #[must_use]
    pub const fn domain(&self) -> DomainId {
        self.domain
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.members.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }
}

/// One membership record of a `PoA` domain as `bud_getPoaOnboarding` reads it.
///
/// `kyc_commitment` is the hash the applicant submitted: the chain holds the
/// commitment, never the dossier, and does not judge what the dossier says.
/// `live` is the enforcement answer at the height it was read: the record is
/// `Approved` and its KYC horizon has not elapsed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PoaMemberRecord {
    pub account: Address,
    pub status: MembershipStatus,
    pub kyc_commitment: KycCommitment,
    pub decided_by: Option<Address>,
    pub kyc_expiry_block: Option<u64>,
    pub live: bool,
}

/// What the chain holds for one `PoA` domain: its admins, every membership
/// record, the accounts frozen there, and the retained trails of both.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PoaDomainRecord {
    pub domain: DomainId,
    pub at_block: u64,
    pub admins: Vec<Address>,
    pub members: Vec<PoaMemberRecord>,
    pub audit: Vec<OnboardingEvent>,
    pub frozen: Vec<FreezeRecord>,
    pub freeze_audit: Vec<ComplianceAuditEvent>,
}

/// Append `event` to a trail of at most `capacity` events that every domain
/// shares. A full trail drops the oldest event of the domain that holds the
/// most (on a tie the arriving event's own domain, else the lowest id).
pub(crate) fn push_bounded_by_domain<T>(
    trail: &mut Vec<T>,
    capacity: usize,
    event: T,
    domain_of: impl Fn(&T) -> DomainId,
) {
    if trail.len() >= capacity {
        let mut held: BTreeMap<DomainId, usize> = BTreeMap::new();
        for retained in trail.iter() {
            *held.entry(domain_of(retained)).or_default() += 1;
        }
        let most = held.values().copied().max().unwrap_or(0);
        let arriving = domain_of(&event);
        let evicted = if held.get(&arriving).copied() == Some(most) {
            Some(arriving)
        } else {
            held.iter()
                .find(|(_, count)| **count == most)
                .map(|(domain, _)| *domain)
        };
        if let Some(position) =
            evicted.and_then(|domain| trail.iter().position(|e| domain_of(e) == domain))
        {
            trail.remove(position);
        }
    }
    trail.push(event);
}

/// The onboarding lifecycle manager for a set of `PoA` domains. Owns the
/// Underlying [`PoaMembershipRegistry`] plus the compliance layer
/// (audit trail + KYC expiry tracking).
#[derive(Debug, Clone, Default, Serialize)]
pub struct PoAOnboarding {
    registry: PoaMembershipRegistry,
    audit: Vec<OnboardingEvent>,
    /// Per (domain, account): the block after which the KYC dossier is stale.
    /// Only meaningful for `Approved` members.
    #[serde(with = "crate::core::map_keys")]
    kyc_expiry: BTreeMap<(DomainId, Address), u64>,
    /// (domain, account) pairs whose expiry has already been logged to the
    /// Audit trail, so the observation is recorded exactly once.
    logged_expiry: BTreeSet<(DomainId, Address)>,
}

#[derive(Deserialize)]
struct PoAOnboardingWire {
    registry: PoaMembershipRegistry,
    audit: Vec<OnboardingEvent>,
    #[serde(with = "crate::core::map_keys")]
    kyc_expiry: BTreeMap<(DomainId, Address), u64>,
    logged_expiry: BTreeSet<(DomainId, Address)>,
}

impl<'de> Deserialize<'de> for PoAOnboarding {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = PoAOnboardingWire::deserialize(deserializer)?;
        let candidate = Self {
            registry: wire.registry,
            audit: wire.audit,
            kyc_expiry: wire.kyc_expiry,
            logged_expiry: wire.logged_expiry,
        };
        candidate.validate().map_err(serde::de::Error::custom)?;
        Ok(candidate)
    }
}

impl PoAOnboarding {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn validate(&self) -> Result<(), &'static str> {
        if self.audit.len() > MAX_POA_ONBOARDING_AUDIT_EVENTS {
            return Err("PoA onboarding audit log exceeds capacity");
        }
        for ((domain, account), &expiry) in &self.kyc_expiry {
            if *account == Address::zero() {
                return Err("PoA KYC expiry cannot name the zero address");
            }
            if expiry == 0 || expiry == u64::MAX {
                return Err("PoA KYC expiry block must be finite and non-zero");
            }
            let Some(member) = self.registry.get(*domain, account) else {
                return Err("PoA KYC expiry entry references an unknown member");
            };
            if !member.is_authorized() {
                return Err("PoA KYC expiry entry references a non-approved member");
            }
        }
        for (domain, account) in &self.logged_expiry {
            if *account == Address::zero() {
                return Err("PoA logged expiry cannot name the zero address");
            }
            if self.registry.get(*domain, account).is_none() {
                return Err("PoA logged expiry entry references an unknown member");
            }
        }
        for ev in &self.audit {
            match &ev.decision {
                OnboardingDecision::Rejected { reason, .. }
                | OnboardingDecision::Revoked { reason, .. } => {
                    if reason.trim().is_empty() || reason.len() > MAX_POA_DECISION_REASON_BYTES {
                        return Err("PoA onboarding decision reason violates byte bounds");
                    }
                }
                OnboardingDecision::Submitted { kyc_commitment, .. } => {
                    if *kyc_commitment == [0u8; 32] {
                        return Err("PoA onboarding audit records zero KYC commitment");
                    }
                }
                OnboardingDecision::Approved {
                    kyc_expiry_block, ..
                }
                | OnboardingDecision::RenewedKyc {
                    new_expiry_block: kyc_expiry_block,
                    ..
                } => {
                    if *kyc_expiry_block == 0 || *kyc_expiry_block == u64::MAX {
                        return Err("PoA onboarding audit records invalid expiry horizon");
                    }
                }
                OnboardingDecision::KycExpired { .. } | OnboardingDecision::Withdrawn { .. } => {}
            }
        }
        Ok(())
    }

    /// Borrow the underlying registry (e.g. for `is_admin`, `get`).
    #[must_use]
    pub const fn registry(&self) -> &PoaMembershipRegistry {
        &self.registry
    }

    /// Mutable access to the underlying registry (e.g. to bootstrap admins).
    #[must_use]
    pub const fn registry_mut(&mut self) -> &mut PoaMembershipRegistry {
        &mut self.registry
    }

    /// The full, append-only decision audit trail.
    #[must_use]
    pub fn audit_log(&self) -> &[OnboardingEvent] {
        &self.audit
    }

    #[must_use]
    pub const fn audit_event_count(&self) -> usize {
        self.audit.len()
    }

    #[must_use]
    pub fn membership_count(&self) -> usize {
        self.registry.member_count()
    }

    #[must_use]
    pub fn admin_count(&self) -> usize {
        self.registry.admin_count()
    }

    // ---- lifecycle -------------------------------------------------------

    /// Append `event` to the retained trail.
    ///
    /// The trail is one bounded list for every domain. It used to drop its
    /// oldest event at capacity, whatever domain that event belonged to, and
    /// any account may apply to any permissioned domain: applications to one
    /// domain flushed another domain's decisions (a bank's approvals and
    /// revocations) out of the record. At capacity the event dropped is now
    /// the oldest one of the domain that holds the most events (on a tie, the
    /// arriving event's own domain, else the lowest id), so a domain's volume
    /// only ever costs that domain's own history, and a domain's trail is
    /// never shortened while another holds more.
    fn push_audit(&mut self, event: OnboardingEvent) {
        push_bounded_by_domain(
            &mut self.audit,
            MAX_POA_ONBOARDING_AUDIT_EVENTS,
            event,
            |retained| retained.domain,
        );
    }

    fn compute_expiry(at_block: u64, validity_horizon: u64) -> Result<u64, PoaMembershipError> {
        if validity_horizon == 0 || validity_horizon > MAX_KYC_VALIDITY_HORIZON {
            return Err(PoaMembershipError::InvalidValidityHorizon {
                requested: validity_horizon,
                max: MAX_KYC_VALIDITY_HORIZON,
            });
        }
        at_block
            .checked_add(validity_horizon)
            .filter(|&expiry| expiry < u64::MAX)
            .ok_or(PoaMembershipError::InvalidValidityHorizon {
                requested: validity_horizon,
                max: MAX_KYC_VALIDITY_HORIZON,
            })
    }

    /// Bootstrap an admin for a domain (trust root of the permissioned
    /// Sub-domain; in production wired through governance). Zero addresses are
    /// ignored so the unspendable zero identity can never hold admin authority.
    pub fn add_admin(&mut self, domain: DomainId, admin: Address) {
        if admin == Address::zero() {
            return;
        }
        self.registry.add_admin(domain, admin);
    }

    /// Step 1: a candidate submits a KYC commitment. Records the submission in
    /// The audit trail. Does **not** grant authority.
    ///
    /// # Errors
    /// `MissingKyc` if the commitment is zero; `AlreadyApplied` if a record for
    /// This `(domain, account)` already exists.
    pub fn submit_application(
        &mut self,
        domain: DomainId,
        applicant: Address,
        kyc_commitment: KycCommitment,
        at_block: u64,
    ) -> Result<(), PoaMembershipError> {
        if applicant == Address::zero() {
            return Err(PoaMembershipError::NotFound {
                account: applicant,
                domain,
            });
        }
        if !self.is_permissioned(domain) {
            return Err(PoaMembershipError::NotAnAdmin {
                caller: applicant,
                domain,
            });
        }
        self.registry
            .submit_application(domain, applicant, kyc_commitment)?;
        self.kyc_expiry.remove(&(domain, applicant));
        self.logged_expiry.remove(&(domain, applicant));
        self.push_audit(OnboardingEvent {
            domain,
            at_block,
            actor: applicant,
            decision: OnboardingDecision::Submitted {
                applicant,
                kyc_commitment,
            },
        });
        Ok(())
    }

    /// The candidate takes a pending application back.
    ///
    /// # Errors
    ///
    /// See [`PoaMembershipRegistry::withdraw`].
    fn withdraw(
        &mut self,
        domain: DomainId,
        applicant: Address,
        at_block: u64,
    ) -> Result<(), PoaMembershipError> {
        self.registry.withdraw(domain, applicant)?;
        self.push_audit(OnboardingEvent {
            domain,
            at_block,
            actor: applicant,
            decision: OnboardingDecision::Withdrawn { applicant },
        });
        Ok(())
    }

    /// Step 2: an admin approves a pending application, setting the KYC
    /// Validity horizon (the block after which the dossier is stale).
    ///
    /// # Errors
    /// `NotAnAdmin` if the caller is not an admin; `NotFound` if no application
    /// Exists; `InvalidTransition` if the member is not `Pending`/`Revoked`.
    pub fn approve(
        &mut self,
        domain: DomainId,
        admin: Address,
        applicant: Address,
        at_block: u64,
        validity_horizon: u64,
    ) -> Result<(), PoaMembershipError> {
        let expiry = Self::compute_expiry(at_block, validity_horizon)?;
        self.registry.approve(domain, admin, applicant)?;
        self.kyc_expiry.insert((domain, applicant), expiry);
        self.logged_expiry.remove(&(domain, applicant));
        self.push_audit(OnboardingEvent {
            domain,
            at_block,
            actor: admin,
            decision: OnboardingDecision::Approved {
                applicant,
                kyc_expiry_block: expiry,
            },
        });
        Ok(())
    }

    /// Admin rejects a pending application.
    ///
    /// # Errors
    /// `NotAnAdmin` if the caller is not an admin; `NotFound` if no application
    /// Exists; `InvalidTransition` if the member is not `Pending` or `reason`
    /// is empty or exceeds [`MAX_POA_DECISION_REASON_BYTES`].
    pub fn reject(
        &mut self,
        domain: DomainId,
        admin: Address,
        applicant: Address,
        at_block: u64,
        reason: impl Into<String>,
    ) -> Result<(), PoaMembershipError> {
        let reason = reason.into();
        if reason.trim().is_empty() || reason.len() > MAX_POA_DECISION_REASON_BYTES {
            return Err(PoaMembershipError::InvalidTransition {
                from: MembershipStatus::Pending,
            });
        }
        self.registry.reject(domain, admin, applicant)?;
        self.push_audit(OnboardingEvent {
            domain,
            at_block,
            actor: admin,
            decision: OnboardingDecision::Rejected { applicant, reason },
        });
        Ok(())
    }

    /// Admin revokes an active member. Clears any pending expiry so a later
    /// Re-application is not confused by stale state.
    ///
    /// # Errors
    /// `NotAnAdmin` if the caller is not an admin; `NotFound` if no membership
    /// Exists; `InvalidTransition` if the member is not `Approved` or `reason`
    /// is empty or exceeds [`MAX_POA_DECISION_REASON_BYTES`].
    pub fn revoke(
        &mut self,
        domain: DomainId,
        admin: Address,
        applicant: Address,
        at_block: u64,
        reason: impl Into<String>,
    ) -> Result<(), PoaMembershipError> {
        let reason = reason.into();
        if reason.trim().is_empty() || reason.len() > MAX_POA_DECISION_REASON_BYTES {
            return Err(PoaMembershipError::InvalidTransition {
                from: MembershipStatus::Approved,
            });
        }
        self.registry.revoke(domain, admin, applicant)?;
        self.kyc_expiry.remove(&(domain, applicant));
        self.logged_expiry.remove(&(domain, applicant));
        self.push_audit(OnboardingEvent {
            domain,
            at_block,
            actor: admin,
            decision: OnboardingDecision::Revoked { applicant, reason },
        });
        Ok(())
    }

    /// Refresh the KYC dossier of an already-approved member, pushing the
    /// Expiry horizon forward. Requires admin authority and an active member.
    ///
    /// # Errors
    /// `MissingKyc` if the new commitment is zero; `NotFound` if the applicant
    /// Has no membership; `InvalidTransition` if not currently `Approved`;
    /// `NotAnAdmin` if the caller is not an admin.
    pub(crate) fn renew_kyc(
        &mut self,
        domain: DomainId,
        admin: Address,
        applicant: Address,
        new_kyc_commitment: KycCommitment,
        at_block: u64,
        validity_horizon: u64,
    ) -> Result<(), PoaMembershipError> {
        if new_kyc_commitment == [0u8; 32] {
            return Err(PoaMembershipError::MissingKyc);
        }
        let expiry = Self::compute_expiry(at_block, validity_horizon)?;
        // Must currently be a member in Approved state. A revoked member may
        // Re-KYC by going through approve again; renew is for active ones.
        let member = self
            .registry
            .get(domain, &applicant)
            .ok_or(PoaMembershipError::NotFound {
                account: applicant,
                domain,
            })?;
        if !matches!(member.status, MembershipStatus::Approved) {
            return Err(PoaMembershipError::InvalidTransition {
                from: member.status,
            });
        }
        // Admin authority gate (do NOT re-approve - approve rejects an
        // Already-Approved member; we only need the authority check here).
        if !self.registry.is_admin(domain, &admin) {
            return Err(PoaMembershipError::NotAnAdmin {
                caller: admin,
                domain,
            });
        }
        if let Some(&current_expiry) = self.kyc_expiry.get(&(domain, applicant)) {
            if expiry < current_expiry {
                return Err(PoaMembershipError::InvalidValidityHorizon {
                    requested: validity_horizon,
                    max: MAX_KYC_VALIDITY_HORIZON,
                });
            }
        }
        // The refreshed dossier is WRITTEN to the member
        // record - renewing used to move the expiry horizon and leave the
        // commitment naming the original submission forever.
        self.registry
            .update_kyc_commitment(domain, applicant, new_kyc_commitment)?;
        self.kyc_expiry.insert((domain, applicant), expiry);
        // Clear the one-shot expiry log entry so the
        // expiry after THIS renewal is recorded again instead of being
        // swallowed by the stale mark.
        self.logged_expiry.remove(&(domain, applicant));
        self.push_audit(OnboardingEvent {
            domain,
            at_block,
            actor: admin,
            decision: OnboardingDecision::RenewedKyc {
                applicant,
                new_expiry_block: expiry,
            },
        });
        Ok(())
    }

    /// Remove an admin from a domain (see
    /// [`PoaMembershipRegistry::remove_admin`] for the last-admin rule).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub(crate) fn remove_admin(
        &mut self,
        domain: DomainId,
        admin: Address,
    ) -> Result<(), PoaMembershipError> {
        self.registry.remove_admin(domain, admin)
    }

    // ---- enforcement -----------------------------------------------------

    /// The deterministic fold of the admission state -
    /// admin set, member dossiers, KYC expiries and the audit trail. This
    /// enters the state root and the snapshot digest, so a snapshot that
    /// drops an admission record diverges instead of quietly unpermissioning
    /// a domain.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        use sha3::{Digest, Sha3_256};
        let base = self.registry.root_with_expiry(&self.kyc_expiry);
        let mut hasher = Sha3_256::new();
        hasher.update(b"budlum/poa/onboarding-root/v2");
        hasher.update(base);
        hasher.update((self.audit.len() as u64).to_le_bytes());
        for ev in &self.audit {
            hasher.update(ev.domain.to_le_bytes());
            hasher.update(ev.at_block.to_le_bytes());
            hasher.update(ev.actor.as_bytes());
            match &ev.decision {
                OnboardingDecision::Submitted {
                    applicant,
                    kyc_commitment,
                } => {
                    hasher.update([1u8]);
                    hasher.update(applicant.as_bytes());
                    hasher.update(kyc_commitment);
                }
                OnboardingDecision::Approved {
                    applicant,
                    kyc_expiry_block,
                } => {
                    hasher.update([2u8]);
                    hasher.update(applicant.as_bytes());
                    hasher.update(kyc_expiry_block.to_le_bytes());
                }
                OnboardingDecision::Rejected { applicant, reason } => {
                    hasher.update([3u8]);
                    hasher.update(applicant.as_bytes());
                    hasher.update((reason.len() as u64).to_le_bytes());
                    hasher.update(reason.as_bytes());
                }
                OnboardingDecision::Revoked { applicant, reason } => {
                    hasher.update([4u8]);
                    hasher.update(applicant.as_bytes());
                    hasher.update((reason.len() as u64).to_le_bytes());
                    hasher.update(reason.as_bytes());
                }
                OnboardingDecision::RenewedKyc {
                    applicant,
                    new_expiry_block,
                } => {
                    hasher.update([5u8]);
                    hasher.update(applicant.as_bytes());
                    hasher.update(new_expiry_block.to_le_bytes());
                }
                OnboardingDecision::KycExpired {
                    applicant,
                    at_block,
                } => {
                    hasher.update([6u8]);
                    hasher.update(applicant.as_bytes());
                    hasher.update(at_block.to_le_bytes());
                }
                OnboardingDecision::Withdrawn { applicant } => {
                    hasher.update([7u8]);
                    hasher.update(applicant.as_bytes());
                }
            }
        }
        hasher.update((self.logged_expiry.len() as u64).to_le_bytes());
        for (domain, account) in &self.logged_expiry {
            hasher.update(domain.to_le_bytes());
            hasher.update(account.as_bytes());
        }
        hasher.finalize().into()
    }

    /// Drop the admins, members and KYC horizons of `domain`, a domain that
    /// left the registry. The audit trail keeps its events, within its bound.
    pub fn forget_domain(&mut self, domain: DomainId) {
        self.registry.forget_domain(domain);
        self.kyc_expiry.retain(|key, _| key.0 != domain);
        self.logged_expiry.retain(|key| key.0 != domain);
    }

    /// Is `domain` a permissioned domain at all?
    ///
    /// True once it has an admin. See
    /// [`PoaMembershipRegistry::has_any_admin`] for why the admin list is the
    /// declaration rather than a separate flag.
    #[must_use]
    pub fn is_permissioned(&self, domain: DomainId) -> bool {
        self.registry.has_any_admin(domain)
    }

    /// Every domain this registry holds a record for.
    ///
    /// A domain with no records is not listed, which is the point: the caller
    /// recomputing admissions must not have to know in advance which domains
    /// exist. Developers create their own permissioned domains, so that list
    /// is data, not a constant.
    #[must_use]
    pub fn domains_with_records(&self) -> BTreeSet<DomainId> {
        self.kyc_expiry
            .keys()
            .map(|(domain, _)| *domain)
            .chain(self.audit.iter().map(|e| e.domain))
            .collect()
    }

    /// Build the expiry-aware whitelist for a domain at `now_block`. This is
    /// The object consensus should gate on. Members whose KYC horizon has
    /// Elapsed are excluded, and their expiry is recorded in the audit trail.
    ///
    /// Note: an elapsed KYC does **not** mutate the underlying registry status
    /// (the member is still `Approved` administratively); it only removes them
    /// From the *enforcement set*. They regain access via `renew_kyc`. This
    /// Keeps administrative status and live authorization cleanly separable.
    #[must_use]
    pub fn whitelist(&mut self, domain: DomainId, now_block: u64) -> PoAWhitelist {
        let mut members = BTreeMap::new();
        let accounts: Vec<Address> = self
            .registry
            .authorized_members(domain)
            .into_iter()
            .map(|m| m.account)
            .collect();
        for account in accounts {
            // Fail closed: an Approved record with no recorded KYC expiry horizon
            // is never admitted (never defaulted to u64::MAX).
            let Some(&expiry) = self.kyc_expiry.get(&(domain, account)) else {
                continue;
            };
            if now_block > expiry {
                // Lazily record the expiry observation exactly once.
                if self.logged_expiry.insert((domain, account)) {
                    self.push_audit(OnboardingEvent {
                        domain,
                        at_block: now_block,
                        actor: account,
                        decision: OnboardingDecision::KycExpired {
                            applicant: account,
                            at_block: now_block,
                        },
                    });
                }
                continue;
            }
            members.insert(account, expiry);
        }
        PoAWhitelist { domain, members }
    }

    /// The read-only record of `domain` at `now_block`. Unlike
    /// [`Self::whitelist`] it appends nothing to the audit trail: a read
    /// must not change consensus state.
    #[must_use]
    pub fn get_domain_record(
        &self,
        domain: DomainId,
        now_block: u64,
        compliance: &PoaComplianceRegistry,
    ) -> PoaDomainRecord {
        let members = self
            .registry
            .members_of(domain)
            .into_iter()
            .map(|member| {
                let kyc_expiry_block = self.kyc_expiry.get(&(domain, member.account)).copied();
                PoaMemberRecord {
                    account: member.account,
                    status: member.status,
                    kyc_commitment: member.kyc_commitment,
                    decided_by: member.decided_by,
                    kyc_expiry_block,
                    live: member.is_authorized()
                        && kyc_expiry_block.is_some_and(|expiry| now_block <= expiry),
                }
            })
            .collect();
        PoaDomainRecord {
            domain,
            at_block: now_block,
            admins: self.registry.admins_of(domain),
            members,
            audit: self
                .audit
                .iter()
                .filter(|event| event.domain == domain)
                .cloned()
                .collect(),
            frozen: compliance.domain_freezes(domain),
            freeze_audit: compliance.domain_events(domain),
        }
    }

    /// Read-only live admission set at `now_block` (without mutating the
    /// audit trail), keeping only administratively authorized members whose
    /// KYC horizon has not elapsed.
    #[must_use]
    pub fn live_admitted_members(&self, domain: DomainId, now_block: u64) -> BTreeSet<Address> {
        self.registry
            .authorized_members(domain)
            .into_iter()
            .filter_map(|member| {
                let expiry = self.kyc_expiry.get(&(domain, member.account)).copied()?;
                (now_block <= expiry).then_some(member.account)
            })
            .collect()
    }
}

/// The `PoA` admission door at the transaction layer.
///
/// Carries the registry's own operations and nothing else - the shape and
/// its semantics cannot drift from the one body
/// (`execute_poa_onboarding_tx`) that holds every authority rule. Admin
/// operations name the admin as `tx.from`; the door never accepts an
/// authority the transaction claims for itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PoAOnboardingTx {
    /// Extend the admin set (an existing admin, or governance, bootstraps).
    AddAdmin { domain: DomainId, admin: Address },
    /// Remove an admin. The last admin of a domain refuses.
    RemoveAdmin { domain: DomainId, admin: Address },
    /// A candidate applies for themselves; nothing else is accepted.
    SubmitApplication {
        domain: DomainId,
        kyc_commitment: KycCommitment,
    },
    /// Admin approves a pending application within the horizon bound.
    Approve {
        domain: DomainId,
        member: Address,
        validity_horizon: u64,
    },
    /// Admin rejects a pending application.
    Reject {
        domain: DomainId,
        member: Address,
        reason: String,
    },
    /// Admin revokes an active member.
    Revoke {
        domain: DomainId,
        member: Address,
        reason: String,
    },
    /// Admin refreshes an active member's dossier.
    RenewKyc {
        domain: DomainId,
        member: Address,
        kyc_commitment: KycCommitment,
        validity_horizon: u64,
    },
    /// A candidate takes its own pending application back, and the deposit
    /// behind it. It needs nobody's consent, so an admin that decides nothing
    /// holds no money. APPENDED (tag `7`).
    Withdraw { domain: DomainId },
}

impl PoAOnboardingTx {
    /// Whose application of which domain this operation opens or closes, when
    /// `sender` sends it.
    pub(crate) const fn application_of(&self, sender: &Address) -> Option<(DomainId, Address)> {
        match self {
            Self::SubmitApplication { domain, .. } | Self::Withdraw { domain } => {
                Some((*domain, *sender))
            }
            Self::Approve { domain, member, .. } | Self::Reject { domain, member, .. } => {
                Some((*domain, *member))
            }
            Self::AddAdmin { .. }
            | Self::RemoveAdmin { .. }
            | Self::Revoke { .. }
            | Self::RenewKyc { .. } => None,
        }
    }
}

/// Run one `PoA` admission operation with the authority the SENDER actually
/// has.
///
/// Two doors and only two: a candidate applies for themselves, and an admin
/// of the target domain decides. The first admin of a domain arrives through
/// governance (`GovernanceAction::PoaAddAdmin`), never through this door -
/// an open first-admin slot would let anyone appoint themselves to any
/// domain.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn execute_poa_onboarding_tx(
    state: &mut PoAOnboarding,
    sender: &Address,
    action: PoAOnboardingTx,
    at_block: u64,
) -> Result<(), PoaMembershipError> {
    match action {
        PoAOnboardingTx::AddAdmin { domain, admin } => {
            if !state.registry.is_admin(domain, sender) {
                return Err(PoaMembershipError::NotAnAdmin {
                    caller: *sender,
                    domain,
                });
            }
            if admin == Address::zero() {
                return Err(PoaMembershipError::NotFound {
                    account: admin,
                    domain,
                });
            }
            if !state.registry.can_add_admin(domain, &admin) {
                return Err(PoaMembershipError::InvalidTransition {
                    from: MembershipStatus::Approved,
                });
            }
            state.add_admin(domain, admin);
            Ok(())
        }
        PoAOnboardingTx::RemoveAdmin { domain, admin } => {
            if !state.registry.is_admin(domain, sender) {
                return Err(PoaMembershipError::NotAnAdmin {
                    caller: *sender,
                    domain,
                });
            }
            state.remove_admin(domain, admin)
        }
        PoAOnboardingTx::SubmitApplication {
            domain,
            kyc_commitment,
        } => {
            // Self-application only: a sender cannot push another address
            // into a KYC process. The domain must also be running admission
            // control: the first admin arrives through governance, so an
            // application to a domain that has none can never be decided - and
            // an unbounded set of applicant-chosen domain ids makes every
            // block close scan the whole membership set once per domain
            // (CWE-407), which a few thousand cheap transactions turn into a
            // permanent stall.
            if !state.is_permissioned(domain) {
                return Err(PoaMembershipError::NotPermissioned { domain });
            }
            state.submit_application(domain, *sender, kyc_commitment, at_block)
        }
        PoAOnboardingTx::Approve {
            domain,
            member,
            validity_horizon,
        } => state.approve(domain, *sender, member, at_block, validity_horizon),
        PoAOnboardingTx::Reject {
            domain,
            member,
            reason,
        } => state.reject(domain, *sender, member, at_block, reason),
        PoAOnboardingTx::Revoke {
            domain,
            member,
            reason,
        } => state.revoke(domain, *sender, member, at_block, reason),
        PoAOnboardingTx::RenewKyc {
            domain,
            member,
            kyc_commitment,
            validity_horizon,
        } => state.renew_kyc(
            domain,
            *sender,
            member,
            kyc_commitment,
            at_block,
            validity_horizon,
        ),
        PoAOnboardingTx::Withdraw { domain } => state.withdraw(domain, *sender, at_block),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(b: u8) -> Address {
        Address::from([b; 32])
    }

    fn kyc(b: u8) -> KycCommitment {
        [b; 32]
    }

    #[test]
    fn applications_to_one_domain_never_flush_another_domains_trail() {
        let event = |domain: DomainId, at_block: u64| OnboardingEvent {
            domain,
            at_block,
            actor: addr(1),
            decision: OnboardingDecision::Submitted {
                applicant: addr(1),
                kyc_commitment: kyc(1),
            },
        };
        let mut onboarding = PoAOnboarding::new();
        // The bank's domain 4 holds a short trail; domain 9 is spammed far
        // past the capacity.
        for at in 0..10 {
            onboarding.push_audit(event(4, at));
        }
        for at in 0..(MAX_POA_ONBOARDING_AUDIT_EVENTS as u64 + 500) {
            onboarding.push_audit(event(9, 100 + at));
        }
        let log = onboarding.audit_log();
        assert_eq!(log.len(), MAX_POA_ONBOARDING_AUDIT_EVENTS);
        let bank: Vec<u64> = log
            .iter()
            .filter(|e| e.domain == 4)
            .map(|e| e.at_block)
            .collect();
        assert_eq!(bank, (0..10).collect::<Vec<_>>());
        // The spammed domain lost its own oldest events and keeps its newest.
        let spam: Vec<u64> = log
            .iter()
            .filter(|e| e.domain == 9)
            .map(|e| e.at_block)
            .collect();
        assert_eq!(spam.len(), MAX_POA_ONBOARDING_AUDIT_EVENTS - 10);
        assert_eq!(
            spam.last().copied(),
            Some(100 + MAX_POA_ONBOARDING_AUDIT_EVENTS as u64 + 499)
        );
        assert!(spam.windows(2).all(|w| w[0] < w[1]));
        // A decision of the bank still lands at capacity, at the end.
        onboarding.push_audit(event(4, 1_000_000));
        let log = onboarding.audit_log();
        assert_eq!(log.len(), MAX_POA_ONBOARDING_AUDIT_EVENTS);
        assert_eq!(
            log.last().map(|e| (e.domain, e.at_block)),
            Some((4, 1_000_000))
        );
        assert_eq!(log.iter().filter(|e| e.domain == 4).count(), 11);
    }

    // The stale `too_many_lines` allow is gone with the
    // refactor that shrank this test; no allow without a reason and a date.
    #[test]
    fn whitelist_member_round_trip() {
        let admin = addr(0xAD);
        let member = addr(0xAA);
        let mut poa = PoAOnboarding::new();
        poa.add_admin(0, admin);
        assert!(poa.submit_application(0, member, kyc(1), 0).is_ok());
        assert!(!poa.whitelist(0, 0).contains(&member));
        assert!(poa.approve(0, admin, member, 0, 1_000).is_ok());
        assert!(poa.whitelist(0, 0).contains(&member));
    }

    /// The read model names every record of one domain, says `live` only
    /// for an approved member inside its KYC horizon, keeps the other
    /// domain's records out, and appends nothing to the audit trail.
    #[test]
    fn the_domain_record_reads_one_domain_without_writing_the_audit_trail() {
        let admin = addr(0xAD);
        let approved = addr(0xA1);
        let pending = addr(0xA2);
        let elsewhere = addr(0xB1);
        let mut poa = PoAOnboarding::new();
        poa.add_admin(7, admin);
        poa.add_admin(8, admin);
        poa.submit_application(7, approved, kyc(1), 0).unwrap();
        poa.submit_application(7, pending, kyc(2), 0).unwrap();
        poa.submit_application(8, elsewhere, kyc(3), 0).unwrap();
        poa.approve(7, admin, approved, 10, 100).unwrap();
        let audit_before = poa.audit_event_count();

        let mut compliance = PoaComplianceRegistry::new();
        for (domain, subject) in [(7, approved), (8, elsewhere)] {
            compliance
                .freeze_suspicious(
                    crate::registry::poa_compliance::ComplianceDomainKind::PoA,
                    domain,
                    admin,
                    subject,
                    [9u8; 32],
                    40,
                )
                .unwrap();
        }

        let record = poa.get_domain_record(7, 50, &compliance);
        assert_eq!(record.frozen.len(), 1);
        assert_eq!(record.frozen[0].address, approved);
        assert_eq!(record.frozen[0].frozen_at_block, 40);
        assert_eq!(record.freeze_audit.len(), 1);
        assert_eq!(record.freeze_audit[0].admin, admin);
        assert_eq!(record.domain, 7);
        assert_eq!(record.admins, vec![admin]);
        let accounts: Vec<Address> = record.members.iter().map(|m| m.account).collect();
        assert_eq!(accounts, vec![approved, pending]);
        let approved_row = &record.members[0];
        assert_eq!(approved_row.status, MembershipStatus::Approved);
        assert_eq!(approved_row.kyc_commitment, kyc(1));
        assert_eq!(approved_row.decided_by, Some(admin));
        assert_eq!(approved_row.kyc_expiry_block, Some(110));
        assert!(approved_row.live);
        assert_eq!(record.members[1].status, MembershipStatus::Pending);
        assert!(!record.members[1].live);
        assert!(record.audit.iter().all(|event| event.domain == 7));
        assert_eq!(record.audit.len(), 3);

        // Past the horizon the member is still `Approved` but no longer live,
        // and the read still writes nothing.
        let lapsed = poa.get_domain_record(7, 111, &compliance);
        assert_eq!(lapsed.members[0].status, MembershipStatus::Approved);
        assert!(!lapsed.members[0].live);
        assert_eq!(poa.audit_event_count(), audit_before);
        assert!(poa.get_domain_record(9, 0, &compliance).members.is_empty());
    }

    /// The first admin of a domain arrives through
    /// governance (`add_admin` at the trust root); the door appoints only
    /// behind an existing admin, so nobody self-appoints.
    #[test]
    fn the_first_admin_is_a_governance_act() {
        let mut onboarding = PoAOnboarding::new();
        let stranger = addr(1);
        let err = execute_poa_onboarding_tx(
            &mut onboarding,
            &stranger,
            PoAOnboardingTx::AddAdmin {
                domain: 0,
                admin: stranger,
            },
            1,
        )
        .unwrap_err();
        assert!(matches!(err, PoaMembershipError::NotAnAdmin { .. }));
        // The trust root adds the first admin; from there the door works.
        onboarding.add_admin(0, stranger);
        assert!(execute_poa_onboarding_tx(
            &mut onboarding,
            &stranger,
            PoAOnboardingTx::AddAdmin {
                domain: 0,
                admin: addr(2),
            },
            1,
        )
        .is_ok());
        assert!(onboarding.registry().is_admin(0, &addr(2)));
    }

    /// A candidate applies for themselves - the door
    /// carries no applicant id to retarget.
    #[test]
    fn a_candidate_applies_for_themselves() {
        let mut onboarding = PoAOnboarding::new();
        onboarding.add_admin(0, addr(9));
        let applicant = addr(3);
        assert!(execute_poa_onboarding_tx(
            &mut onboarding,
            &applicant,
            PoAOnboardingTx::SubmitApplication {
                domain: 0,
                kyc_commitment: kyc(7),
            },
            5,
        )
        .is_ok());
        // An admin decides through the same door.
        assert!(execute_poa_onboarding_tx(
            &mut onboarding,
            &addr(9),
            PoAOnboardingTx::Approve {
                domain: 0,
                member: applicant,
                validity_horizon: 100,
            },
            5,
        )
        .is_ok());
        assert!(onboarding.whitelist(0, 50).contains(&applicant));
    }

    /// Renewal writes the new dossier
    /// and reopens the expiry log for the NEXT expiry.
    #[test]
    fn renew_kyc_writes_the_dossier_and_reopens_the_expiry_log() {
        let mut onboarding = PoAOnboarding::new();
        onboarding.add_admin(0, addr(9));
        let member = addr(3);
        onboarding.submit_application(0, member, kyc(1), 0).unwrap();
        onboarding.approve(0, addr(9), member, 1, 10).unwrap();
        onboarding
            .renew_kyc(0, addr(9), member, kyc(2), 5, 10)
            .unwrap();
        assert_eq!(
            onboarding
                .registry()
                .get(0, &member)
                .unwrap()
                .kyc_commitment,
            kyc(2),
            "the refreshed dossier must be written to the record"
        );
        // Expiry episode one (window ends at 15) logs at 16; renewal at 16
        // opens a second window and clears the one-shot mark, so the expiry
        // of THAT window (after 26) logs again instead of being swallowed.
        let _ = onboarding.whitelist(0, 16);
        onboarding
            .renew_kyc(0, addr(9), member, kyc(3), 16, 10)
            .unwrap();
        let _ = onboarding.whitelist(0, 27);
        let expired_events = onboarding
            .audit_log()
            .iter()
            .filter(|e| matches!(e.decision, OnboardingDecision::KycExpired { .. }))
            .count();
        assert_eq!(
            expired_events, 2,
            "a post-renewal expiry must be logged again"
        );
    }

    /// The validity horizon is bounded.
    #[test]
    fn a_validity_horizon_beyond_the_bound_is_refused() {
        let mut onboarding = PoAOnboarding::new();
        onboarding.add_admin(0, addr(9));
        onboarding
            .submit_application(0, addr(3), kyc(1), 0)
            .unwrap();
        let err = onboarding
            .approve(0, addr(9), addr(3), 1, MAX_KYC_VALIDITY_HORIZON + 1)
            .unwrap_err();
        assert!(matches!(
            err,
            PoaMembershipError::InvalidValidityHorizon { .. }
        ));
    }

    /// Admins may remove admins but never the last one;
    /// governance can (`force_remove_admin`).
    #[test]
    fn the_last_admin_refuses_removal_through_the_door() {
        let mut onboarding = PoAOnboarding::new();
        onboarding.add_admin(0, addr(9));
        let err = onboarding.remove_admin(0, addr(9)).unwrap_err();
        assert!(matches!(err, PoaMembershipError::LastAdmin));
        onboarding.add_admin(0, addr(8));
        assert!(onboarding.remove_admin(0, addr(8)).is_ok());
        onboarding.registry_mut().force_remove_admin(0, addr(9));
        assert!(!onboarding.is_permissioned(0));
    }

    #[test]
    fn zero_horizon_rejected_reapplication_allowed_and_audit_root_bound() {
        let mut onboarding = PoAOnboarding::new();
        onboarding.add_admin(0, addr(9));
        onboarding
            .submit_application(0, addr(3), kyc(1), 0)
            .unwrap();
        assert!(matches!(
            onboarding.approve(0, addr(9), addr(3), 1, 0),
            Err(PoaMembershipError::InvalidValidityHorizon { .. })
        ));
        onboarding.reject(0, addr(9), addr(3), 2, "typo").unwrap();
        let before_reapply = onboarding.root();
        onboarding
            .submit_application(0, addr(3), kyc(2), 3)
            .unwrap();
        assert_ne!(before_reapply, onboarding.root());
        onboarding.approve(0, addr(9), addr(3), 4, 100).unwrap();
        assert!(onboarding.whitelist(0, 50).contains(&addr(3)));
    }

    #[test]
    fn onboarding_fails_closed_on_missing_expiry_u64_max_overflow_shortened_renewal_and_oversized_reason(
    ) {
        let admin = addr(0xA1);
        let member = addr(0xB2);
        let mut poa = PoAOnboarding::new();
        poa.add_admin(7, admin);

        // Bypassing PoAOnboarding::approve via registry_mut leaves no kyc_expiry entry;
        // both whitelist and live_admitted_members must fail closed (never unwrap_or(u64::MAX)).
        poa.registry_mut()
            .submit_application(7, member, kyc(1))
            .unwrap();
        poa.registry_mut().approve(7, admin, member).unwrap();
        assert!(!poa.whitelist(7, 1).contains(&member));
        assert!(!poa.live_admitted_members(7, 1).contains(&member));

        // Zero admin appointment via tx door is refused.
        assert!(execute_poa_onboarding_tx(
            &mut poa,
            &admin,
            PoAOnboardingTx::AddAdmin {
                domain: 7,
                admin: Address::zero(),
            },
            1,
        )
        .is_err());

        // Saturating at_block + horizon to u64::MAX would create a non-expiring member; refuse it.
        let m2 = addr(0xC3);
        poa.submit_application(7, m2, kyc(2), 1).unwrap();
        assert!(poa.approve(7, admin, m2, u64::MAX - 5, 10).is_err());

        // Oversized rejection/revocation reason strings are refused before mutating state.
        let huge = "x".repeat(4_096);
        assert!(poa.reject(7, admin, m2, 2, huge.clone()).is_err());
        poa.approve(7, admin, m2, 10, 500).unwrap();
        assert!(poa.revoke(7, admin, m2, 11, huge).is_err());
        assert!(poa.whitelist(7, 12).contains(&m2));

        // renew_kyc must not stealth-shorten an active member's existing horizon (510 -> 110).
        assert!(poa.renew_kyc(7, admin, m2, kyc(3), 10, 100).is_err());
        assert!(poa.whitelist(7, 510).contains(&m2));
        assert!(!poa.whitelist(7, 511).contains(&m2));
    }

    #[test]
    fn add_admin_tx_enforces_per_domain_admin_ceiling_and_revoke_clears_logged_expiry() {
        let mut poa = PoAOnboarding::new();
        let founder = addr(0xF0);
        poa.add_admin(5, founder);

        for idx in 1u8..64u8 {
            execute_poa_onboarding_tx(
                &mut poa,
                &founder,
                PoAOnboardingTx::AddAdmin {
                    domain: 5,
                    admin: addr(idx),
                },
                1,
            )
            .expect("within 64-admin per-domain ceiling");
        }
        assert_eq!(poa.admin_count(), 64);

        let root_at_cap = poa.root();
        let overflow_admin = addr(0xEE);
        let overflow = execute_poa_onboarding_tx(
            &mut poa,
            &founder,
            PoAOnboardingTx::AddAdmin {
                domain: 5,
                admin: overflow_admin,
            },
            2,
        );
        assert!(
            overflow.is_err(),
            "65th distinct admin in a single PoA domain must be refused"
        );
        assert_eq!(poa.admin_count(), 64);
        assert_eq!(poa.root(), root_at_cap);

        // Another PoA domain still has its own independent admin capacity.
        poa.add_admin(6, founder);
        assert!(poa.registry().is_admin(6, &founder));

        // Revoking an expired member must clear its `logged_expiry` entry so no
        // stranded offboarded key lingers in consensus state.
        let applicant = addr(0xAA);
        poa.submit_application(5, applicant, kyc(4), 10).unwrap();
        poa.approve(5, founder, applicant, 10, 5).unwrap();
        assert!(!poa.whitelist(5, 16).contains(&applicant));
        assert!(poa.logged_expiry.contains(&(5, applicant)));

        poa.revoke(5, founder, applicant, 17, "offboarded after expiry")
            .unwrap();
        assert!(
            !poa.logged_expiry.contains(&(5, applicant)),
            "revoking an expired member must remove its logged_expiry marker"
        );
    }

    #[test]
    fn onboarding_deserialization_refuses_orphan_or_unbounded_expiry_state() {
        let mut honest = PoAOnboarding::new();
        let admin = addr(0x11);
        let member = addr(0x22);
        honest.add_admin(3, admin);
        honest.submit_application(3, member, kyc(7), 1).unwrap();
        honest.approve(3, admin, member, 2, 100).unwrap();

        let honest_json = serde_json::to_string(&honest).unwrap();
        let restored: PoAOnboarding = serde_json::from_str(&honest_json).unwrap();
        assert_eq!(restored.root(), honest.root());
        let bincode_bytes = bincode::serialize(&honest).unwrap();
        let bincode_rt: PoAOnboarding = bincode::deserialize(&bincode_bytes).unwrap();
        assert_eq!(bincode_rt.root(), honest.root());

        // `u64::MAX` in `kyc_expiry` creates an unexpirable dossier that `compute_expiry` forbids.
        let exp_key = format!("3:{}", hex::encode(member.as_bytes()));
        let mut max_exp_val: serde_json::Value = serde_json::from_str(&honest_json).unwrap();
        max_exp_val
            .get_mut("kyc_expiry")
            .and_then(serde_json::Value::as_object_mut)
            .unwrap()
            .insert(exp_key, serde_json::json!(u64::MAX));
        assert!(
            serde_json::from_value::<PoAOnboarding>(max_exp_val).is_err(),
            "deserialization must refuse u64::MAX KYC expiry horizons"
        );

        // Orphan `kyc_expiry` entry for an unknown account not in `registry.members`.
        let ghost_key = format!("3:{}", hex::encode(addr(0x99).as_bytes()));
        let mut orphan_val: serde_json::Value = serde_json::from_str(&honest_json).unwrap();
        orphan_val
            .get_mut("kyc_expiry")
            .and_then(serde_json::Value::as_object_mut)
            .unwrap()
            .insert(ghost_key, serde_json::json!(500u64));
        assert!(
            serde_json::from_value::<PoAOnboarding>(orphan_val).is_err(),
            "deserialization must refuse orphan kyc_expiry entries without an Approved member"
        );
    }
}
