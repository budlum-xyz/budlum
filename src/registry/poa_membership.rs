//! `PoA` domain membership - the *deliberate, isolated permissioned exception*.
//!
//! Rule: the `PoA` domain exists only for institutional / regulated
//! parties (banks, participation-bank pilot, ...). Entry is by **KYC / identity
//! verification + approval**, NOT by staking. This is a conscious permissioned
//! sub-domain that does not break the network-wide permissionless proposition
//! because its scope is narrow and explicitly bounded.
//!
//! ## Isolation guarantees (enforced by construction)
//! - This registry is a **completely separate data structure** from
//!   [`crate::registry::permissionless::PermissionlessRegistry`]. They share no
//!   Storage, no keys and no code path.
//! - There is **no `stake`-based entry** here at all - the only way in is
//!   `submit_application` → `approve` by an authorized `PoA` admin.
//! - The permissionless registry has **no approval gate**; this one has **no
//!   Stake gate**. Neither type can be used where the other is expected, so the
//!   Two models cannot leak into each other.
//! - Cross-domain messaging (via `CrossDomainMessage`) between `PoA` and other
//!   Domains is still possible, but `PoA`'s admission rules never travel with the
//!   Message - messaging is orthogonal to membership.

use crate::core::address::Address;
use crate::domain::types::DomainId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Opaque commitment to an off-chain KYC/identity record (e.g. a hash of the
/// Verified legal-entity dossier). The chain never stores raw PII.
pub type KycCommitment = [u8; 32];

/// Where an applicant is in the permissioned admission flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MembershipStatus {
    /// KYC submitted, awaiting an authorized admin decision.
    Pending,
    /// Approved and currently authorized to act in the `PoA` domain.
    Approved,
    /// Approval revoked (compliance action, offboarding, ...).
    ///
    /// Only an admin's approval ends it. A revoked account may hand in a new
    /// dossier, and the record then names no decider until an admin answers,
    /// but it stays revoked.
    Revoked,
    /// Application rejected.
    Rejected,
}

/// This type is exposed for the callers of `PoaMembershipRegistry::get`.
///
/// A KYC-gated membership record for one authorized party in one `PoA` domain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoaMember {
    pub account: Address,
    pub domain: DomainId,
    pub kyc_commitment: KycCommitment,
    pub status: MembershipStatus,
    /// Admin that approved/last acted on this member (audit trail).
    pub decided_by: Option<Address>,
}

impl PoaMember {
    #[must_use]
    pub fn is_authorized(&self) -> bool {
        matches!(self.status, MembershipStatus::Approved)
    }
}

/// Errors specific to the permissioned `PoA` flow.
///
/// Note the deliberate absence of any stake-related variant: staking is simply
/// Not a concept in this module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoaMembershipError {
    /// The caller is not an authorized `PoA` admin for this domain.
    NotAnAdmin { caller: Address, domain: DomainId },
    /// No application/membership exists for this account+domain.
    NotFound { account: Address, domain: DomainId },
    /// An application already exists.
    AlreadyApplied { account: Address, domain: DomainId },
    /// The member is not in a state that allows this transition.
    InvalidTransition { from: MembershipStatus },
    /// Missing / zero KYC commitment.
    MissingKyc,
    /// The last admin of a domain may not be removed through the admin door
    ///governance can.
    LastAdmin,
    /// The requested KYC validity horizon exceeds the bound.
    InvalidValidityHorizon { requested: u64, max: u64 },
    /// The domain has no admin, so it is not running admission control and an
    /// application to it could never be decided.
    NotPermissioned { domain: DomainId },
}

impl std::fmt::Display for PoaMembershipError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAnAdmin { caller, domain } => {
                write!(f, "{caller} is not an admin of PoA domain {domain}")
            }
            Self::NotFound { account, domain } => {
                write!(f, "no PoA membership for {account} in domain {domain}")
            }
            Self::AlreadyApplied { account, domain } => {
                write!(f, "{account} already applied to PoA domain {domain}")
            }
            Self::InvalidTransition { from } => {
                write!(f, "invalid membership transition from {from:?}")
            }
            Self::MissingKyc => write!(f, "missing KYC commitment"),
            Self::LastAdmin => {
                write!(
                    f,
                    "the last admin of a PoA domain cannot be removed by admins"
                )
            }
            Self::InvalidValidityHorizon { requested, max } => {
                write!(
                    f,
                    "KYC validity horizon {requested} exceeds the bound {max}"
                )
            }
            Self::NotPermissioned { domain } => {
                write!(
                    f,
                    "PoA domain {domain} runs no admission control, so there is no one to decide an application"
                )
            }
        }
    }
}

impl std::error::Error for PoaMembershipError {}

const MAX_POA_ADMINS_PER_DOMAIN: usize = 64;
const MAX_POA_ADMINS_TOTAL: usize = 4_096;
const MAX_POA_MEMBERS_PER_DOMAIN: usize = 4_096;
const MAX_POA_MEMBERS_TOTAL: usize = 65_536;

/// The isolated permissioned registry for a set of `PoA` domains.
///
/// Admins are the compliance-authorized approvers; members are KYC'd parties.
/// Both are keyed by `(domain, account)` so `PoA` domains are independent.
#[derive(Debug, Clone, Default, Serialize)]
pub struct PoaMembershipRegistry {
    #[serde(with = "crate::core::map_keys")]
    admins: BTreeMap<(DomainId, Address), ()>,
    #[serde(with = "crate::core::map_keys")]
    members: BTreeMap<(DomainId, Address), PoaMember>,
}

#[derive(Deserialize)]
struct PoaMembershipRegistryWire {
    #[serde(with = "crate::core::map_keys")]
    admins: BTreeMap<(DomainId, Address), ()>,
    #[serde(with = "crate::core::map_keys")]
    members: BTreeMap<(DomainId, Address), PoaMember>,
}

impl<'de> Deserialize<'de> for PoaMembershipRegistry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = PoaMembershipRegistryWire::deserialize(deserializer)?;
        let candidate = Self {
            admins: wire.admins,
            members: wire.members,
        };
        candidate.validate().map_err(serde::de::Error::custom)?;
        Ok(candidate)
    }
}

impl PoaMembershipRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self {
            admins: BTreeMap::new(),
            members: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn admin_count(&self) -> usize {
        self.admins.len()
    }

    #[must_use]
    pub fn member_count(&self) -> usize {
        self.members.len()
    }

    fn domain_admin_count(&self, domain: DomainId) -> usize {
        self.admins
            .range((domain, Address::zero())..)
            .take_while(|((d, _), ())| *d == domain)
            .count()
    }

    fn domain_member_count(&self, domain: DomainId) -> usize {
        self.members
            .range((domain, Address::zero())..)
            .take_while(|((d, _), _)| *d == domain)
            .count()
    }

    pub(crate) fn can_add_admin(&self, domain: DomainId, admin: &Address) -> bool {
        if *admin == Address::zero() {
            return false;
        }
        if self.admins.contains_key(&(domain, *admin)) {
            return true;
        }
        self.admins.len() < MAX_POA_ADMINS_TOTAL
            && self.domain_admin_count(domain) < MAX_POA_ADMINS_PER_DOMAIN
    }

    fn validate(&self) -> Result<(), &'static str> {
        if self.admins.len() > MAX_POA_ADMINS_TOTAL || self.members.len() > MAX_POA_MEMBERS_TOTAL {
            return Err("PoA membership registry exceeds global capacity");
        }
        let mut cur_admin_dom: Option<(DomainId, usize)> = None;
        for ((domain, admin), ()) in &self.admins {
            if *admin == Address::zero() {
                return Err("PoA admin address cannot be zero");
            }
            let count = match cur_admin_dom {
                Some((d, c)) if d == *domain => c + 1,
                _ => 1,
            };
            if count > MAX_POA_ADMINS_PER_DOMAIN {
                return Err("PoA per-domain admin capacity exceeded");
            }
            cur_admin_dom = Some((*domain, count));
        }
        let mut cur_member_dom: Option<(DomainId, usize)> = None;
        for ((domain, account), member) in &self.members {
            if member.domain != *domain || member.account != *account {
                return Err("PoA member record disagrees with its map key");
            }
            if member.kyc_commitment == [0u8; 32] {
                return Err("PoA member KYC commitment cannot be zero");
            }
            if member.decided_by == Some(Address::zero()) {
                return Err("PoA member decider address cannot be zero");
            }
            let count = match cur_member_dom {
                Some((d, c)) if d == *domain => c + 1,
                _ => 1,
            };
            if count > MAX_POA_MEMBERS_PER_DOMAIN {
                return Err("PoA per-domain member capacity exceeded");
            }
            cur_member_dom = Some((*domain, count));
        }
        Ok(())
    }

    /// Bootstrap an admin for a `PoA` domain. In production this is expected to be
    /// Wired through governance; here it is the trust root of the permissioned
    /// Sub-domain.
    pub fn add_admin(&mut self, domain: DomainId, admin: Address) {
        if !self.can_add_admin(domain, &admin) {
            return;
        }
        self.admins.insert((domain, admin), ());
    }

    /// An admin may be removed. Refusing to remove the
    /// last admin keeps a permissioned domain from silently dropping back to
    /// unpermissioned with pending applications in flight - governance can
    /// still take the last seat away through its own action, where the
    /// decision is recorded as such.
    ///
    /// WIRING: the admin-seat half of `PoA` membership governance; the
    /// membership door that calls it lands with the admin-action
    /// transaction path, and the refusal rules are pinned by tests.
    pub fn remove_admin(
        &mut self,
        domain: DomainId,
        admin: Address,
    ) -> Result<(), PoaMembershipError> {
        if !self.admins.contains_key(&(domain, admin)) {
            return Err(PoaMembershipError::NotFound {
                account: admin,
                domain,
            });
        }
        let remaining = self
            .admins
            .range((domain, Address::zero())..)
            .take_while(|((d, _), ())| *d == domain)
            .count();
        if remaining <= 1 {
            return Err(PoaMembershipError::LastAdmin);
        }
        self.admins.remove(&(domain, admin));
        Ok(())
    }

    /// Whether governance may seat `admin`: a name that is seated already, or
    /// one more than the tables hold, would be a decision without an effect.
    ///
    /// # Errors
    ///
    /// The reason `admin` is not seated.
    pub(crate) fn check_new_admin(&self, domain: DomainId, admin: &Address) -> Result<(), String> {
        if self.is_admin(domain, admin) {
            return Err(format!("{admin} is an admin already"));
        }
        if !self.can_add_admin(domain, admin) {
            return Err("the admin table is full".into());
        }
        Ok(())
    }

    /// Whether governance may unseat `admin`. The last admin of a domain that
    /// revoked somebody stays until the next one sits: without an admin the
    /// domain has no admission gate, and the revoked key would count again.
    ///
    /// # Errors
    ///
    /// The reason `admin` stays.
    pub(crate) fn check_admin_leaves(
        &self,
        domain: DomainId,
        admin: &Address,
    ) -> Result<(), String> {
        if !self.is_admin(domain, admin) {
            return Err(format!("{admin} is no admin of the domain"));
        }
        if self.domain_admin_count(domain) > 1 {
            return Ok(());
        }
        match self
            .members_of(domain)
            .into_iter()
            .find(|member| member.status == MembershipStatus::Revoked)
        {
            Some(member) => Err(format!(
                "the last admin leaves a domain that revoked {}, whose key would count again: \
                 seat the next admin first",
                member.account
            )),
            None => Ok(()),
        }
    }

    /// The governance override for [`Self::remove_admin`]: may take the last
    /// admin too. Only the governance execution arm calls this, where the
    /// decision to unpermission the domain is recorded as a proposal.
    pub fn force_remove_admin(&mut self, domain: DomainId, admin: Address) {
        self.admins.remove(&(domain, admin));
    }

    /// Drop the admins and members of `domain`, a domain that left the
    /// registry.
    pub fn forget_domain(&mut self, domain: DomainId) {
        self.admins.retain(|key, ()| key.0 != domain);
        self.members.retain(|key, _| key.0 != domain);
    }

    /// Write the refreshed KYC commitment into the
    /// member record. `renew_kyc` used to push the expiry horizon forward
    /// and leave the commitment itself untouched, so the record kept naming
    /// the original dossier forever.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn update_kyc_commitment(
        &mut self,
        domain: DomainId,
        account: Address,
        new_kyc_commitment: KycCommitment,
    ) -> Result<(), PoaMembershipError> {
        if new_kyc_commitment == [0u8; 32] {
            return Err(PoaMembershipError::MissingKyc);
        }
        let member = self
            .members
            .get_mut(&(domain, account))
            .ok_or(PoaMembershipError::NotFound { account, domain })?;
        if !matches!(member.status, MembershipStatus::Approved) {
            return Err(PoaMembershipError::InvalidTransition {
                from: member.status,
            });
        }
        member.kyc_commitment = new_kyc_commitment;
        Ok(())
    }

    /// Has anyone been made admin of `domain`?
    ///
    /// This is how a domain declares itself permissioned. There is no
    /// separate "is this domain gated" flag, because a flag and an admin list
    /// can disagree; an admin is both the declaration and the thing that can
    /// act on it. A domain nobody administers is not a locked domain, it is
    /// not a permissioned domain at all.
    #[must_use]
    pub fn has_any_admin(&self, domain: DomainId) -> bool {
        self.admins
            .range((domain, Address::zero())..)
            .next()
            .is_some_and(|((d, _), ())| *d == domain)
    }

    #[must_use]
    pub fn is_admin(&self, domain: DomainId, account: &Address) -> bool {
        self.admins.contains_key(&(domain, *account))
    }

    /// Fold the registry (admins + members) together
    /// with the onboarding layer's KYC expiry map - one digest over the
    /// whole admission state, computed by
    /// [`crate::registry::poa_onboarding::PoAOnboarding::root`].
    #[must_use]
    pub fn root_with_expiry(&self, kyc_expiry: &BTreeMap<(DomainId, Address), u64>) -> [u8; 32] {
        use sha3::{Digest, Sha3_256};
        let mut hasher = Sha3_256::new();
        hasher.update(b"BDLM_POA_ADMISSION_ROOT_V1");
        hasher.update([2u8]);
        hasher.update((self.admins.len() as u64).to_le_bytes());
        for ((domain, admin), ()) in &self.admins {
            hasher.update(domain.to_le_bytes());
            hasher.update(admin.as_bytes());
        }
        hasher.update((self.members.len() as u64).to_le_bytes());
        for ((domain, account), member) in &self.members {
            hasher.update(domain.to_le_bytes());
            hasher.update(account.as_bytes());
            hasher.update(member.kyc_commitment);
            hasher.update([member.status as u8]);
            if let Some(decider) = member.decided_by {
                hasher.update([1u8]);
                hasher.update(decider.as_bytes());
            } else {
                hasher.update([0u8]);
            }
        }
        hasher.update((kyc_expiry.len() as u64).to_le_bytes());
        for ((domain, account), expiry) in kyc_expiry {
            hasher.update(domain.to_le_bytes());
            hasher.update(account.as_bytes());
            hasher.update(expiry.to_le_bytes());
        }
        hasher.finalize().into()
    }

    /// Remove the first rejected record, of `domain` alone when one is named.
    fn drop_one_rejected(&mut self, domain: Option<DomainId>) -> Result<(), PoaMembershipError> {
        let rejected = self
            .members
            .iter()
            .find(|((held, _), member)| {
                domain.is_none_or(|wanted| *held == wanted)
                    && member.status == MembershipStatus::Rejected
            })
            .map(|(key, _)| *key)
            .ok_or(PoaMembershipError::InvalidTransition {
                from: MembershipStatus::Pending,
            })?;
        self.members.remove(&rejected);
        Ok(())
    }

    /// Step 1 of admission: a candidate submits a KYC commitment. This does NOT
    /// Grant any authority - it only creates a `Pending` record.
    ///
    /// A revoked account stays revoked while it waits. Turning it back into
    /// an ordinary applicant let whoever held a revoked key wipe the
    /// revocation with one transaction, and the last admin could then leave
    /// (`check_admin_leaves`) and give that key its vote back.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn submit_application(
        &mut self,
        domain: DomainId,
        account: Address,
        kyc_commitment: KycCommitment,
    ) -> Result<(), PoaMembershipError> {
        if kyc_commitment == [0u8; 32] {
            return Err(PoaMembershipError::MissingKyc);
        }
        if let Some(existing) = self.members.get_mut(&(domain, account)) {
            let waits =
                existing.status == MembershipStatus::Revoked && existing.decided_by.is_none();
            if waits
                || matches!(
                    existing.status,
                    MembershipStatus::Pending | MembershipStatus::Approved
                )
            {
                return Err(PoaMembershipError::AlreadyApplied { account, domain });
            }
            if existing.status == MembershipStatus::Revoked {
                existing.kyc_commitment = kyc_commitment;
                existing.decided_by = None;
                return Ok(());
            }
        } else {
            // A rejected record says nothing the audit trail does not, and
            // its account may apply again. It makes room, else applications
            // nobody wants would close a full domain for good.
            if self.domain_member_count(domain) >= MAX_POA_MEMBERS_PER_DOMAIN {
                self.drop_one_rejected(Some(domain))?;
            } else if self.members.len() >= MAX_POA_MEMBERS_TOTAL {
                self.drop_one_rejected(None)?;
            }
        }
        self.members.insert(
            (domain, account),
            PoaMember {
                account,
                domain,
                kyc_commitment,
                status: MembershipStatus::Pending,
                decided_by: None,
            },
        );
        Ok(())
    }

    /// The applicant takes back an application nobody decided. The record goes
    /// and with it the place it held. The new dossier of a revoked account
    /// stays: its record is the revocation.
    ///
    /// # Errors
    ///
    /// No pending application of `account` stands in `domain`.
    pub(crate) fn withdraw(
        &mut self,
        domain: DomainId,
        account: Address,
    ) -> Result<(), PoaMembershipError> {
        let member = self
            .members
            .get(&(domain, account))
            .ok_or(PoaMembershipError::NotFound { account, domain })?;
        if member.status != MembershipStatus::Pending {
            return Err(PoaMembershipError::InvalidTransition {
                from: member.status,
            });
        }
        self.members.remove(&(domain, account));
        Ok(())
    }

    /// What the table of `domain` asks of its latest application for crowding.
    /// A rejected record makes room for the next one, so it counts for none.
    #[must_use]
    pub(crate) fn crowding_floor(&self, domain: DomainId) -> u64 {
        let standing = self
            .members_of(domain)
            .into_iter()
            .filter(|member| member.status != MembershipStatus::Rejected)
            .count();
        // The application the deposit is for already stands in the table.
        crate::tokenomics::pool_deposit::crowding_floor(
            standing.saturating_sub(1),
            MAX_POA_MEMBERS_PER_DOMAIN,
        )
    }

    /// Whether an application of `account` that takes a place in the table of
    /// `domain` waits for a decision.
    #[must_use]
    pub(crate) fn awaits_decision(&self, domain: DomainId, account: &Address) -> bool {
        self.get(domain, account)
            .is_some_and(|member| member.status == MembershipStatus::Pending)
    }

    /// Step 2: an authorized admin approves a pending application. This is the
    /// Permission gate that has NO analogue in the permissionless registry.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn approve(
        &mut self,
        domain: DomainId,
        admin: Address,
        account: Address,
    ) -> Result<(), PoaMembershipError> {
        self.require_admin(domain, &admin)?;
        let member = self
            .members
            .get_mut(&(domain, account))
            .ok_or(PoaMembershipError::NotFound { account, domain })?;
        match member.status {
            MembershipStatus::Pending | MembershipStatus::Revoked => {
                member.status = MembershipStatus::Approved;
                member.decided_by = Some(admin);
                Ok(())
            }
            other => Err(PoaMembershipError::InvalidTransition { from: other }),
        }
    }

    /// Reject a pending application (admin only). The new dossier of a
    /// revoked account is rejected back to its revocation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn reject(
        &mut self,
        domain: DomainId,
        admin: Address,
        account: Address,
    ) -> Result<(), PoaMembershipError> {
        self.require_admin(domain, &admin)?;
        let member = self
            .members
            .get_mut(&(domain, account))
            .ok_or(PoaMembershipError::NotFound { account, domain })?;
        match member.status {
            MembershipStatus::Pending => {
                member.status = MembershipStatus::Rejected;
                member.decided_by = Some(admin);
                Ok(())
            }
            MembershipStatus::Revoked if member.decided_by.is_none() => {
                member.decided_by = Some(admin);
                Ok(())
            }
            other => Err(PoaMembershipError::InvalidTransition { from: other }),
        }
    }

    /// Revoke an approved member (admin only; e.g. compliance offboarding).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn revoke(
        &mut self,
        domain: DomainId,
        admin: Address,
        account: Address,
    ) -> Result<(), PoaMembershipError> {
        self.require_admin(domain, &admin)?;
        let member = self
            .members
            .get_mut(&(domain, account))
            .ok_or(PoaMembershipError::NotFound { account, domain })?;
        match member.status {
            MembershipStatus::Approved => {
                member.status = MembershipStatus::Revoked;
                member.decided_by = Some(admin);
                Ok(())
            }
            other => Err(PoaMembershipError::InvalidTransition { from: other }),
        }
    }

    /// The authorization check the `PoA` domain should use. True ONLY for
    /// KYC-approved members - never as a function of stake.
    pub fn is_authorized(&self, domain: DomainId, account: &Address) -> bool {
        self.members
            .get(&(domain, *account))
            .is_some_and(PoaMember::is_authorized)
    }

    #[must_use]
    pub fn get(&self, domain: DomainId, account: &Address) -> Option<&PoaMember> {
        self.members.get(&(domain, *account))
    }

    #[must_use]
    pub fn authorized_members(&self, domain: DomainId) -> Vec<&PoaMember> {
        self.members
            .range((domain, Address::zero())..)
            .take_while(|((d, _), _)| *d == domain)
            .map(|(_, m)| m)
            .filter(|m| m.is_authorized())
            .collect()
    }

    /// Every admin of `domain`, in address order.
    #[must_use]
    pub fn admins_of(&self, domain: DomainId) -> Vec<Address> {
        self.admins
            .range((domain, Address::zero())..)
            .take_while(|((d, _), ())| *d == domain)
            .map(|((_, admin), ())| *admin)
            .collect()
    }

    /// Every membership record of `domain`, whatever its status, in address
    /// order.
    #[must_use]
    pub fn members_of(&self, domain: DomainId) -> Vec<&PoaMember> {
        self.members
            .range((domain, Address::zero())..)
            .take_while(|((d, _), _)| *d == domain)
            .map(|(_, m)| m)
            .collect()
    }

    fn require_admin(&self, domain: DomainId, caller: &Address) -> Result<(), PoaMembershipError> {
        if self.is_admin(domain, caller) {
            Ok(())
        } else {
            Err(PoaMembershipError::NotAnAdmin {
                caller: *caller,
                domain,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(b: u8) -> Address {
        Address::from([b; 32])
    }

    const DOMAIN: DomainId = 42;

    fn kyc(b: u8) -> KycCommitment {
        [b; 32]
    }

    #[test]
    fn approval_flow_grants_authorization() {
        let mut reg = PoaMembershipRegistry::new();
        reg.add_admin(DOMAIN, addr(1));
        reg.submit_application(DOMAIN, addr(2), kyc(9)).unwrap();
        assert!(!reg.is_authorized(DOMAIN, &addr(2)));
        reg.approve(DOMAIN, addr(1), addr(2)).unwrap();
        assert!(reg.is_authorized(DOMAIN, &addr(2)));
    }

    #[test]
    fn non_admin_cannot_approve() {
        let mut reg = PoaMembershipRegistry::new();
        reg.add_admin(DOMAIN, addr(1));
        reg.submit_application(DOMAIN, addr(2), kyc(9)).unwrap();
        let err = reg.approve(DOMAIN, addr(3), addr(2)).unwrap_err();
        assert!(matches!(err, PoaMembershipError::NotAnAdmin { .. }));
        assert!(!reg.is_authorized(DOMAIN, &addr(2)));
    }

    #[test]
    fn application_requires_kyc_commitment() {
        let mut reg = PoaMembershipRegistry::new();
        let err = reg
            .submit_application(DOMAIN, addr(2), [0u8; 32])
            .unwrap_err();
        assert!(matches!(err, PoaMembershipError::MissingKyc));
    }

    #[test]
    fn revoke_removes_authorization() {
        let mut reg = PoaMembershipRegistry::new();
        reg.add_admin(DOMAIN, addr(1));
        reg.submit_application(DOMAIN, addr(2), kyc(9)).unwrap();
        reg.approve(DOMAIN, addr(1), addr(2)).unwrap();
        reg.revoke(DOMAIN, addr(1), addr(2)).unwrap();
        assert!(!reg.is_authorized(DOMAIN, &addr(2)));
    }

    #[test]
    fn submit_application_caps_distinct_applicants_per_domain() {
        let mut reg = PoaMembershipRegistry::new();
        let admin = Address::from([0xFFu8; 32]);
        reg.add_admin(DOMAIN, admin);
        for idx in 0u32..4_096 {
            let mut raw = [0u8; 32];
            raw[..4].copy_from_slice(&idx.to_le_bytes());
            reg.submit_application(DOMAIN, Address::from(raw), kyc(7))
                .expect("within per-domain ceiling");
        }
        let overflow = Address::from([0xEEu8; 32]);
        assert!(matches!(
            reg.submit_application(DOMAIN, overflow, kyc(7)),
            Err(PoaMembershipError::InvalidTransition {
                from: MembershipStatus::Pending
            })
        ));
        // Another PoA domain retains its own independent admission capacity.
        reg.submit_application(DOMAIN + 1, overflow, kyc(7))
            .expect("other domain unaffected");
    }

    #[test]
    fn poa_membership_deserialization_refuses_split_brain_zero_and_over_cap_records() {
        let mut honest = PoaMembershipRegistry::new();
        let admin = addr(1);
        let member = addr(2);
        honest.add_admin(DOMAIN, admin);
        honest.submit_application(DOMAIN, member, kyc(9)).unwrap();
        honest.approve(DOMAIN, admin, member).unwrap();

        let honest_json = serde_json::to_string(&honest).unwrap();
        let restored: PoaMembershipRegistry = serde_json::from_str(&honest_json).unwrap();
        assert_eq!(
            restored.root_with_expiry(&BTreeMap::new()),
            honest.root_with_expiry(&BTreeMap::new())
        );

        // Split-brain inner `account`/`domain` on PoaMember (map key says DOMAIN:member,
        // inner record claims DOMAIN+1:addr(99)).
        let key_str = format!("{DOMAIN}:{}", hex::encode(member.as_bytes()));
        let mut split_val: serde_json::Value = serde_json::from_str(&honest_json).unwrap();
        {
            let rec_obj = split_val
                .get_mut("members")
                .and_then(|m| m.get_mut(&key_str))
                .and_then(serde_json::Value::as_object_mut)
                .unwrap();
            rec_obj.insert("domain".to_string(), serde_json::json!(DOMAIN + 1));
            rec_obj.insert(
                "account".to_string(),
                serde_json::to_value(addr(99)).unwrap(),
            );
        }
        assert!(
            serde_json::from_value::<PoaMembershipRegistry>(split_val).is_err(),
            "deserialization must refuse PoaMember whose (domain, account) disagrees with its map key"
        );

        // Zero KYC commitment inside a stored member record.
        let mut zero_kyc_val: serde_json::Value = serde_json::from_str(&honest_json).unwrap();
        zero_kyc_val
            .get_mut("members")
            .and_then(|m| m.get_mut(&key_str))
            .and_then(serde_json::Value::as_object_mut)
            .unwrap()
            .insert(
                "kyc_commitment".to_string(),
                serde_json::to_value([0u8; 32]).unwrap(),
            );
        assert!(
            serde_json::from_value::<PoaMembershipRegistry>(zero_kyc_val).is_err(),
            "deserialization must refuse zero KYC commitments"
        );

        // Zero admin address inside `admins`.
        let zero_admin_key = format!("{DOMAIN}:{}", hex::encode(Address::zero().as_bytes()));
        let mut zero_admin_val: serde_json::Value = serde_json::from_str(&honest_json).unwrap();
        zero_admin_val
            .get_mut("admins")
            .and_then(serde_json::Value::as_object_mut)
            .unwrap()
            .insert(zero_admin_key, serde_json::Value::Null);
        assert!(
            serde_json::from_value::<PoaMembershipRegistry>(zero_admin_val).is_err(),
            "deserialization must refuse zero-address PoA admins"
        );
    }

    /// A domain full of applications takes a new one again as soon as its
    /// admin rejected one of them, and never at another member's cost.
    #[test]
    fn a_rejected_application_makes_room_in_a_full_domain() {
        let mut registry = PoaMembershipRegistry::new();
        let admin = Address::from([0xAD; 32]);
        registry.add_admin(3, admin);
        let applicant = |n: usize| {
            let mut bytes = [1u8; 32];
            bytes[..8].copy_from_slice(&(n as u64).to_be_bytes());
            Address::from(bytes)
        };
        for n in 0..MAX_POA_MEMBERS_PER_DOMAIN {
            registry
                .submit_application(3, applicant(n), [7u8; 32])
                .unwrap();
        }
        let late = applicant(MAX_POA_MEMBERS_PER_DOMAIN);
        assert!(registry.submit_application(3, late, [7u8; 32]).is_err());
        registry.approve(3, admin, applicant(0)).unwrap();
        registry.reject(3, admin, applicant(9)).unwrap();
        registry.submit_application(3, late, [7u8; 32]).unwrap();
        assert!(registry.get(3, &applicant(9)).is_none());
        assert!(registry.is_authorized(3, &applicant(0)));
        assert_eq!(registry.member_count(), MAX_POA_MEMBERS_PER_DOMAIN);
        assert!(registry.validate().is_ok());
    }
}
