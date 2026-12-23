//! MASAK/AML compliance primitives isolated to `PoA` domains.
//!
//! The permissionless network must never inherit PoA-only compliance hooks. This
//! Module therefore requires every state-changing operation to declare its
//! Domain kind and fails closed for [`ComplianceDomainKind::Permissionless`].
//!
//! The compliance ledger for `PoA` domains: screening, freeze and travel-rule
//! records, together with their audit trail.
//!
//! # A gate, not a ledger
//!
//! For a while this module only kept records: a freeze could be called, but
//! being frozen had no consequence at all. "Frozen" stayed a note rather than a
//! decision.
//!
//! It now lives on `Blockchain::poa_compliance` and is wired in from two
//! places:
//!
//!   * `Blockchain::freeze_poa_account` - the kind of the domain is read from
//!     its **record**, not from the caller, so a caller cannot declare its own
//!     domain to be "`PoA`" and manufacture freeze authority.
//!   * `Blockchain::validate_sovereign_audit_export` - the sovereign audit
//!     bundle of a frozen operator is refused. The operator is read from the
//!     **recorded template**, not from the bundle.
//!
//! On permissionless domains a freeze is refused **deliberately**
//! (`ensure_poa`): on a network that claims sovereignty, no central
//! administrator should be able to freeze an account in a permissionless
//! domain.

use crate::core::address::Address;
use crate::domain::types::DomainId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ComplianceDomainKind {
    Permissionless,
    PoA,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScreeningStatus {
    Clear,
    Watchlist,
    Sanctioned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ComplianceAction {
    ScreeningUpdated,
    AccountFrozen,
    AccountUnfrozen,
    TravelRuleMetadataRecorded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreeningRecord {
    #[serde(default)]
    pub domain_id: DomainId,
    pub address: Address,
    pub status: ScreeningStatus,
    pub oracle_reference_hash: [u8; 32],
    pub updated_block: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreezeRecord {
    #[serde(default)]
    pub domain_id: DomainId,
    pub address: Address,
    pub reason_hash: [u8; 32],
    pub frozen_at_block: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TravelRuleRecord {
    pub tx_hash: [u8; 32],
    pub subject: Address,
    pub metadata_hash: [u8; 32],
    pub recorded_block: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceAuditEvent {
    #[serde(default)]
    pub domain_id: DomainId,
    pub action: ComplianceAction,
    pub address: Address,
    pub block: u64,
    pub evidence_hash: [u8; 32],
    /// The admin whose authority the caller stood on.
    /// `#[serde(default)]` keeps old serialized logs readable.
    #[serde(default)]
    pub admin: Address,
}

const MAX_POA_COMPLIANCE_ENTRIES_PER_DOMAIN: usize = 4_096;
const MAX_POA_COMPLIANCE_ENTRIES_GLOBAL: usize = 65_536;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoaComplianceError {
    PermissionlessDomainForbidden,
    AdminRequired,
    ZeroSubjectAddress,
    ZeroEvidenceHash,
    TravelRuleAlreadyRecorded,
    CapacityExceeded,
}

impl std::fmt::Display for PoaComplianceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PermissionlessDomainForbidden => {
                write!(
                    f,
                    "PoA compliance hooks are forbidden in permissionless domains"
                )
            }
            Self::AdminRequired => {
                write!(f, "PoA compliance admin approval required")
            }
            Self::ZeroSubjectAddress => {
                write!(f, "PoA compliance subject address must be non-zero")
            }
            Self::ZeroEvidenceHash => {
                write!(f, "compliance evidence hash must be non-zero")
            }
            Self::TravelRuleAlreadyRecorded => {
                write!(f, "travel-rule metadata already recorded for transaction")
            }
            Self::CapacityExceeded => {
                write!(f, "PoA compliance registry capacity limit exceeded")
            }
        }
    }
}

impl std::error::Error for PoaComplianceError {}

/// Maximum compliance audit trail entries retained in memory.
///
/// Convenience: pub so compliance callers can observe the audit ring cap.
pub const MAX_POA_COMPLIANCE_AUDIT_EVENTS: usize = 10_000;

#[derive(Debug, Default, Clone, Serialize)]
pub struct PoaComplianceRegistry {
    #[serde(with = "crate::core::map_keys")]
    screenings: BTreeMap<(DomainId, Address), ScreeningRecord>,
    #[serde(with = "crate::core::map_keys")]
    freezes: BTreeMap<(DomainId, Address), FreezeRecord>,
    #[serde(with = "crate::core::map_keys")]
    travel_rules: BTreeMap<[u8; 32], TravelRuleRecord>,
    audit_log: Vec<ComplianceAuditEvent>,
}

#[derive(Deserialize)]
struct PoaComplianceRegistryWire {
    #[serde(with = "crate::core::map_keys")]
    screenings: BTreeMap<(DomainId, Address), ScreeningRecord>,
    #[serde(with = "crate::core::map_keys")]
    freezes: BTreeMap<(DomainId, Address), FreezeRecord>,
    #[serde(with = "crate::core::map_keys")]
    travel_rules: BTreeMap<[u8; 32], TravelRuleRecord>,
    audit_log: Vec<ComplianceAuditEvent>,
}

impl<'de> Deserialize<'de> for PoaComplianceRegistry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = PoaComplianceRegistryWire::deserialize(deserializer)?;
        let candidate = Self {
            screenings: wire.screenings,
            freezes: wire.freezes,
            travel_rules: wire.travel_rules,
            audit_log: wire.audit_log,
        };
        candidate.validate().map_err(serde::de::Error::custom)?;
        Ok(candidate)
    }
}

impl PoaComplianceRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn frozen_count(&self) -> usize {
        self.freezes.len()
    }

    fn domain_screening_count(&self, domain_id: DomainId) -> usize {
        self.screenings
            .range((domain_id, Address::zero())..)
            .take_while(|((d, _), _)| *d == domain_id)
            .count()
    }

    fn domain_freeze_count(&self, domain_id: DomainId) -> usize {
        self.freezes
            .range((domain_id, Address::zero())..)
            .take_while(|((d, _), _)| *d == domain_id)
            .count()
    }

    fn validate(&self) -> Result<(), &'static str> {
        if self.screenings.len() > MAX_POA_COMPLIANCE_ENTRIES_GLOBAL
            || self.freezes.len() > MAX_POA_COMPLIANCE_ENTRIES_GLOBAL
            || self.travel_rules.len() > MAX_POA_COMPLIANCE_ENTRIES_GLOBAL
            || self.audit_log.len() > MAX_POA_COMPLIANCE_AUDIT_EVENTS
        {
            return Err("PoA compliance registry exceeds global capacity");
        }
        let mut cur_screen_dom: Option<(DomainId, usize)> = None;
        for ((domain_id, addr), rec) in &self.screenings {
            if *addr == Address::zero() {
                return Err("PoA screening subject address cannot be zero");
            }
            if rec.domain_id != *domain_id || rec.address != *addr {
                return Err("PoA screening record disagrees with its map key");
            }
            if rec.oracle_reference_hash == [0u8; 32] {
                return Err("PoA screening evidence hash cannot be zero");
            }
            let count = match cur_screen_dom {
                Some((d, c)) if d == *domain_id => c + 1,
                _ => 1,
            };
            if count > MAX_POA_COMPLIANCE_ENTRIES_PER_DOMAIN {
                return Err("PoA screening per-domain capacity exceeded");
            }
            cur_screen_dom = Some((*domain_id, count));
        }
        let mut cur_freeze_dom: Option<(DomainId, usize)> = None;
        for ((domain_id, addr), rec) in &self.freezes {
            if *addr == Address::zero() {
                return Err("PoA freeze subject address cannot be zero");
            }
            if rec.domain_id != *domain_id || rec.address != *addr {
                return Err("PoA freeze record disagrees with its map key");
            }
            if rec.reason_hash == [0u8; 32] {
                return Err("PoA freeze evidence hash cannot be zero");
            }
            let count = match cur_freeze_dom {
                Some((d, c)) if d == *domain_id => c + 1,
                _ => 1,
            };
            if count > MAX_POA_COMPLIANCE_ENTRIES_PER_DOMAIN {
                return Err("PoA freeze per-domain capacity exceeded");
            }
            cur_freeze_dom = Some((*domain_id, count));
        }
        for (tx_hash, rec) in &self.travel_rules {
            if *tx_hash == [0u8; 32] || rec.metadata_hash == [0u8; 32] {
                return Err("PoA travel-rule hash cannot be zero");
            }
            if rec.subject == Address::zero() {
                return Err("PoA travel-rule subject address cannot be zero");
            }
            if rec.tx_hash != *tx_hash {
                return Err("PoA travel-rule record disagrees with its map key");
            }
        }
        for ev in &self.audit_log {
            if ev.address == Address::zero() || ev.evidence_hash == [0u8; 32] {
                return Err("PoA compliance audit event carries zero address or evidence hash");
            }
        }
        Ok(())
    }

    const fn ensure_poa(domain: ComplianceDomainKind) -> Result<(), PoaComplianceError> {
        match domain {
            ComplianceDomainKind::PoA => Ok(()),
            ComplianceDomainKind::Permissionless => {
                Err(PoaComplianceError::PermissionlessDomainForbidden)
            }
        }
    }

    fn ensure_non_zero(hash: [u8; 32]) -> Result<[u8; 32], PoaComplianceError> {
        if hash == [0u8; 32] {
            Err(PoaComplianceError::ZeroEvidenceHash)
        } else {
            Ok(hash)
        }
    }

    fn push_audit_event(&mut self, event: ComplianceAuditEvent) {
        // One domain's freezes must not push another domain's out of the record.
        crate::registry::poa_onboarding::push_bounded_by_domain(
            &mut self.audit_log,
            MAX_POA_COMPLIANCE_AUDIT_EVENTS,
            event,
            |retained| retained.domain_id,
        );
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn screen_address(
        &mut self,
        domain: ComplianceDomainKind,
        domain_id: DomainId,
        address: Address,
        status: ScreeningStatus,
        oracle_reference_hash: [u8; 32],
        block: u64,
    ) -> Result<(), PoaComplianceError> {
        Self::ensure_poa(domain)?;
        if address == Address::zero() {
            return Err(PoaComplianceError::ZeroSubjectAddress);
        }
        let evidence_hash = Self::ensure_non_zero(oracle_reference_hash)?;
        let key = (domain_id, address);
        if !self.screenings.contains_key(&key) {
            if self.screenings.len() >= MAX_POA_COMPLIANCE_ENTRIES_GLOBAL {
                return Err(PoaComplianceError::CapacityExceeded);
            }
            if self.domain_screening_count(domain_id) >= MAX_POA_COMPLIANCE_ENTRIES_PER_DOMAIN {
                return Err(PoaComplianceError::CapacityExceeded);
            }
        }
        let record = ScreeningRecord {
            domain_id,
            address,
            status,
            oracle_reference_hash: evidence_hash,
            updated_block: block,
        };
        self.screenings.insert((domain_id, address), record);
        self.push_audit_event(ComplianceAuditEvent {
            domain_id,
            action: ComplianceAction::ScreeningUpdated,
            address,
            block,
            evidence_hash,
            admin: Address::zero(),
        });
        Ok(())
    }

    /// Whether the ledger has room to freeze `address` on `domain_id` once the
    /// freezes already queued ahead of it land: `queued` of them over every
    /// domain, `queued_on_domain` on this one. An account that is already
    /// frozen there takes no new row.
    ///
    /// # Errors
    ///
    /// [`PoaComplianceError::CapacityExceeded`] when either table is full.
    pub fn check_freeze_room(
        &self,
        domain_id: DomainId,
        address: &Address,
        queued: usize,
        queued_on_domain: usize,
    ) -> Result<(), PoaComplianceError> {
        if self.freezes.contains_key(&(domain_id, *address)) {
            return Ok(());
        }
        if self.freezes.len().saturating_add(queued) >= MAX_POA_COMPLIANCE_ENTRIES_GLOBAL
            || self
                .domain_freeze_count(domain_id)
                .saturating_add(queued_on_domain)
                >= MAX_POA_COMPLIANCE_ENTRIES_PER_DOMAIN
        {
            return Err(PoaComplianceError::CapacityExceeded);
        }
        Ok(())
    }

    /// Freeze on the authority of a NAMED admin, scoped to `domain_id`, not a
    /// bare `bool` or chain-wide map anybody could hijack across `PoA` domains.
    /// The caller verifies the admin against `domain_id`'s admin set first;
    /// the domain id and admin name land in the audit trail.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn freeze_suspicious(
        &mut self,
        domain: ComplianceDomainKind,
        domain_id: DomainId,
        admin: Address,
        address: Address,
        reason_hash: [u8; 32],
        block: u64,
    ) -> Result<(), PoaComplianceError> {
        Self::ensure_poa(domain)?;
        if admin == Address::zero() {
            return Err(PoaComplianceError::AdminRequired);
        }
        if address == Address::zero() {
            return Err(PoaComplianceError::ZeroSubjectAddress);
        }
        let evidence_hash = Self::ensure_non_zero(reason_hash)?;
        self.check_freeze_room(domain_id, &address, 0, 0)?;
        self.freezes.insert(
            (domain_id, address),
            FreezeRecord {
                domain_id,
                address,
                reason_hash: evidence_hash,
                frozen_at_block: block,
            },
        );
        self.push_audit_event(ComplianceAuditEvent {
            domain_id,
            action: ComplianceAction::AccountFrozen,
            address,
            block,
            evidence_hash,
            admin,
        });
        Ok(())
    }

    /// The missing reverse. A freeze with no unfreeze is
    /// a life sentence handed out by a compliance screen - the same named
    /// admin authority scoped to `domain_id`, and the audit log keeps both edges.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn unfreeze(
        &mut self,
        domain: ComplianceDomainKind,
        domain_id: DomainId,
        admin: Address,
        address: Address,
        reason_hash: [u8; 32],
        block: u64,
    ) -> Result<(), PoaComplianceError> {
        Self::ensure_poa(domain)?;
        if admin == Address::zero() {
            return Err(PoaComplianceError::AdminRequired);
        }
        if address == Address::zero() {
            return Err(PoaComplianceError::ZeroSubjectAddress);
        }
        let evidence_hash = Self::ensure_non_zero(reason_hash)?;
        // Only record an unfreeze transition when a live freeze actually existed,
        // so repeated no-op unfreeze calls cannot fabricate audit entries or evict
        // genuine compliance records from the bounded audit log.
        if self.freezes.remove(&(domain_id, address)).is_some() {
            self.push_audit_event(ComplianceAuditEvent {
                domain_id,
                action: ComplianceAction::AccountUnfrozen,
                address,
                block,
                evidence_hash,
                admin,
            });
        }
        Ok(())
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn record_travel_rule_metadata(
        &mut self,
        domain: ComplianceDomainKind,
        tx_hash: [u8; 32],
        subject: Address,
        metadata_hash: [u8; 32],
        block: u64,
    ) -> Result<(), PoaComplianceError> {
        Self::ensure_poa(domain)?;
        if subject == Address::zero() {
            return Err(PoaComplianceError::ZeroSubjectAddress);
        }
        let tx_hash = Self::ensure_non_zero(tx_hash)?;
        let evidence_hash = Self::ensure_non_zero(metadata_hash)?;
        if self.travel_rules.contains_key(&tx_hash) {
            return Err(PoaComplianceError::TravelRuleAlreadyRecorded);
        }
        if self.travel_rules.len() >= MAX_POA_COMPLIANCE_ENTRIES_GLOBAL {
            return Err(PoaComplianceError::CapacityExceeded);
        }
        self.travel_rules.insert(
            tx_hash,
            TravelRuleRecord {
                tx_hash,
                subject,
                metadata_hash: evidence_hash,
                recorded_block: block,
            },
        );
        self.push_audit_event(ComplianceAuditEvent {
            domain_id: 0,
            action: ComplianceAction::TravelRuleMetadataRecorded,
            address: subject,
            block,
            evidence_hash,
            admin: Address::zero(),
        });
        Ok(())
    }

    #[must_use]
    pub fn screening(&self, domain_id: DomainId, address: &Address) -> Option<&ScreeningRecord> {
        self.screenings.get(&(domain_id, *address))
    }

    #[must_use]
    pub fn travel_rule(&self, tx_hash: &[u8; 32]) -> Option<&TravelRuleRecord> {
        self.travel_rules.get(tx_hash)
    }

    /// Permissionless domains deliberately ignore `PoA` freeze state, and each
    /// `PoA` domain only sees freezes recorded for its own `domain_id`.
    #[must_use]
    pub fn is_frozen(
        &self,
        domain: ComplianceDomainKind,
        domain_id: DomainId,
        address: &Address,
    ) -> bool {
        domain == ComplianceDomainKind::PoA && self.freezes.contains_key(&(domain_id, *address))
    }

    #[must_use]
    pub fn audit_events(&self) -> &[ComplianceAuditEvent] {
        &self.audit_log
    }

    /// The deterministic fold of the compliance ledger -
    /// screenings, freezes and the audit trail. This is what enters the
    /// state root, so a snapshot that drops a freeze diverges at the next
    /// block instead of quietly clearing the gate.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        use sha3::{Digest, Sha3_256};
        let mut hasher = Sha3_256::new();
        hasher.update(b"BDLM_POA_COMPLIANCE_ROOT_V1");
        hasher.update((self.screenings.len() as u64).to_le_bytes());
        for ((domain_id, addr), rec) in &self.screenings {
            hasher.update(domain_id.to_le_bytes());
            hasher.update(addr.as_bytes());
            hasher.update([rec.status as u8]);
            hasher.update(rec.oracle_reference_hash);
            hasher.update(rec.updated_block.to_le_bytes());
        }
        hasher.update((self.freezes.len() as u64).to_le_bytes());
        for ((domain_id, addr), rec) in &self.freezes {
            hasher.update(domain_id.to_le_bytes());
            hasher.update(addr.as_bytes());
            hasher.update(rec.reason_hash);
            hasher.update(rec.frozen_at_block.to_le_bytes());
        }
        hasher.update((self.travel_rules.len() as u64).to_le_bytes());
        for (tx_hash, rec) in &self.travel_rules {
            // Length first, like every other variable-shaped feed into a
            // consensus preimage: the key is a fixed `[u8; 32]` today, and
            // the prefix keeps the fold injective if it ever widens.
            hasher.update((tx_hash.len() as u64).to_le_bytes());
            hasher.update(tx_hash);
            hasher.update(rec.subject.as_bytes());
            hasher.update(rec.metadata_hash);
            hasher.update(rec.recorded_block.to_le_bytes());
        }
        hasher.update((self.audit_log.len() as u64).to_le_bytes());
        for event in &self.audit_log {
            hasher.update(event.domain_id.to_le_bytes());
            hasher.update([event.action as u8]);
            hasher.update(event.address.as_bytes());
            hasher.update(event.block.to_le_bytes());
            hasher.update(event.evidence_hash);
            hasher.update(event.admin.as_bytes());
        }
        hasher.finalize().into()
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn export_audit_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(&self.audit_log)
    }

    #[must_use]
    pub fn export_audit_csv(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::from("action,address,block,evidence_hash\n");
        for event in &self.audit_log {
            let _ = writeln!(
                out,
                "{:?},{},{},{}",
                event.action,
                hex::encode(event.address.as_bytes()),
                event.block,
                hex::encode(event.evidence_hash)
            );
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POA_DOMAIN: DomainId = 3;

    fn addr(byte: u8) -> Address {
        Address::from([byte; 32])
    }

    fn hash(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    #[test]
    fn poa_compliance_rejects_permissionless_screening() {
        let mut registry = PoaComplianceRegistry::new();
        let err = registry
            .screen_address(
                ComplianceDomainKind::Permissionless,
                POA_DOMAIN,
                addr(1),
                ScreeningStatus::Watchlist,
                hash(9),
                10,
            )
            .unwrap_err();
        assert_eq!(err, PoaComplianceError::PermissionlessDomainForbidden);
        assert!(registry.audit_events().is_empty());
    }

    #[test]
    fn poa_compliance_screening_updates_status() {
        let mut registry = PoaComplianceRegistry::new();
        registry
            .screen_address(
                ComplianceDomainKind::PoA,
                POA_DOMAIN,
                addr(2),
                ScreeningStatus::Clear,
                hash(1),
                10,
            )
            .unwrap();
        registry
            .screen_address(
                ComplianceDomainKind::PoA,
                POA_DOMAIN,
                addr(2),
                ScreeningStatus::Sanctioned,
                hash(2),
                11,
            )
            .unwrap();
        let record = registry.screening(POA_DOMAIN, &addr(2)).unwrap();
        assert_eq!(record.status, ScreeningStatus::Sanctioned);
        assert_eq!(record.updated_block, 11);
        assert_eq!(registry.audit_events().len(), 2);
    }

    #[test]
    fn poa_compliance_requires_admin_for_freeze() {
        let mut registry = PoaComplianceRegistry::new();
        let err = registry
            .freeze_suspicious(
                ComplianceDomainKind::PoA,
                POA_DOMAIN,
                Address::zero(),
                addr(3),
                hash(3),
                12,
            )
            .unwrap_err();
        assert_eq!(err, PoaComplianceError::AdminRequired);
        assert!(!registry.is_frozen(ComplianceDomainKind::PoA, POA_DOMAIN, &addr(3)));
    }

    #[test]
    fn poa_compliance_freeze_is_poa_only() {
        let mut registry = PoaComplianceRegistry::new();
        registry
            .freeze_suspicious(
                ComplianceDomainKind::PoA,
                POA_DOMAIN,
                addr(1),
                addr(4),
                hash(4),
                13,
            )
            .unwrap();
        assert!(registry.is_frozen(ComplianceDomainKind::PoA, POA_DOMAIN, &addr(4)));
        assert!(!registry.is_frozen(ComplianceDomainKind::Permissionless, POA_DOMAIN, &addr(4)));
    }

    #[test]
    fn poa_compliance_audit_log_is_append_only() {
        let mut registry = PoaComplianceRegistry::new();
        registry
            .screen_address(
                ComplianceDomainKind::PoA,
                POA_DOMAIN,
                addr(5),
                ScreeningStatus::Watchlist,
                hash(5),
                20,
            )
            .unwrap();
        registry
            .freeze_suspicious(
                ComplianceDomainKind::PoA,
                POA_DOMAIN,
                addr(1),
                addr(5),
                hash(6),
                21,
            )
            .unwrap();
        assert_eq!(registry.audit_events().len(), 2);
        assert_eq!(
            registry.audit_events()[0].action,
            ComplianceAction::ScreeningUpdated
        );
        assert_eq!(
            registry.audit_events()[1].action,
            ComplianceAction::AccountFrozen
        );
    }

    #[test]
    fn poa_compliance_rejects_zero_evidence_hashes() {
        let mut registry = PoaComplianceRegistry::new();
        assert_eq!(
            registry
                .screen_address(
                    ComplianceDomainKind::PoA,
                    POA_DOMAIN,
                    addr(6),
                    ScreeningStatus::Watchlist,
                    [0u8; 32],
                    30,
                )
                .unwrap_err(),
            PoaComplianceError::ZeroEvidenceHash
        );
        assert_eq!(
            registry
                .freeze_suspicious(
                    ComplianceDomainKind::PoA,
                    POA_DOMAIN,
                    addr(1),
                    addr(6),
                    [0u8; 32],
                    31,
                )
                .unwrap_err(),
            PoaComplianceError::ZeroEvidenceHash
        );
    }

    #[test]
    fn poa_compliance_records_travel_rule_metadata_hash() {
        let mut registry = PoaComplianceRegistry::new();
        registry
            .record_travel_rule_metadata(ComplianceDomainKind::PoA, hash(9), addr(9), hash(10), 42)
            .unwrap();
        let record = registry.travel_rule(&hash(9)).unwrap();
        assert_eq!(record.subject, addr(9));
        assert_eq!(record.metadata_hash, hash(10));
        assert_eq!(record.recorded_block, 42);
        assert_eq!(
            registry.audit_events().last().unwrap().action,
            ComplianceAction::TravelRuleMetadataRecorded
        );
    }

    #[test]
    fn poa_compliance_rejects_permissionless_travel_rule_metadata() {
        let mut registry = PoaComplianceRegistry::new();
        let err = registry
            .record_travel_rule_metadata(
                ComplianceDomainKind::Permissionless,
                hash(9),
                addr(9),
                hash(10),
                42,
            )
            .unwrap_err();
        assert_eq!(err, PoaComplianceError::PermissionlessDomainForbidden);
        assert!(registry.travel_rule(&hash(9)).is_none());
    }

    #[test]
    fn poa_compliance_exports_audit_csv() {
        let mut registry = PoaComplianceRegistry::new();
        registry
            .screen_address(
                ComplianceDomainKind::PoA,
                POA_DOMAIN,
                addr(7),
                ScreeningStatus::Clear,
                hash(7),
                40,
            )
            .unwrap();
        let csv = registry.export_audit_csv();
        assert!(csv.starts_with("action,address,block,evidence_hash\n"));
        assert!(csv.contains("ScreeningUpdated"));
        assert!(csv.contains(&hex::encode(addr(7).as_bytes())));
    }

    #[test]
    fn poa_compliance_exports_audit_json() {
        let mut registry = PoaComplianceRegistry::new();
        registry
            .freeze_suspicious(
                ComplianceDomainKind::PoA,
                POA_DOMAIN,
                addr(1),
                addr(8),
                hash(8),
                41,
            )
            .unwrap();
        let json = registry.export_audit_json().unwrap();
        assert!(json.contains("AccountFrozen"));
        assert!(json.contains("evidence_hash"));
    }

    /// Freeze and unfreeze are both under the root, and
    /// the unfreeze actually clears the gate.
    #[test]
    fn a_freeze_moves_the_root_and_an_unfreeze_clears_the_gate() {
        let mut reg = PoaComplianceRegistry::new();
        let before = reg.root();
        reg.freeze_suspicious(
            ComplianceDomainKind::PoA,
            POA_DOMAIN,
            addr(1),
            addr(2),
            hash(2),
            5,
        )
        .unwrap();
        let frozen_root = reg.root();
        assert_ne!(before, frozen_root, "a freeze must move the root");
        assert!(reg.is_frozen(ComplianceDomainKind::PoA, POA_DOMAIN, &addr(2)));
        reg.unfreeze(
            ComplianceDomainKind::PoA,
            POA_DOMAIN,
            addr(1),
            addr(2),
            hash(3),
            6,
        )
        .unwrap();
        assert!(!reg.is_frozen(ComplianceDomainKind::PoA, POA_DOMAIN, &addr(2)));
        assert_ne!(reg.root(), frozen_root, "the audit trail keeps both edges");
        // Determinism: same state, same fold.
        assert_eq!(reg.root(), reg.root());
    }

    #[test]
    fn poa_compliance_root_binds_collection_boundaries_and_caps_audit_log() {
        let mut reg = PoaComplianceRegistry::new();
        for i in 0..=(MAX_POA_COMPLIANCE_AUDIT_EVENTS as u64) {
            reg.screen_address(
                ComplianceDomainKind::PoA,
                POA_DOMAIN,
                addr((i % 250 + 1) as u8),
                ScreeningStatus::Clear,
                hash(1),
                i + 1,
            )
            .unwrap();
        }
        assert_eq!(reg.audit_events().len(), MAX_POA_COMPLIANCE_AUDIT_EVENTS);
        assert_eq!(reg.audit_events()[0].block, 2);
    }

    #[test]
    fn poa_compliance_freezes_and_screenings_are_domain_scoped() {
        let mut reg = PoaComplianceRegistry::new();
        let subject = addr(0x22);
        let domain_a: DomainId = 10;
        let domain_b: DomainId = 11;

        reg.freeze_suspicious(
            ComplianceDomainKind::PoA,
            domain_a,
            addr(1),
            subject,
            hash(1),
            5,
        )
        .unwrap();
        reg.screen_address(
            ComplianceDomainKind::PoA,
            domain_a,
            subject,
            ScreeningStatus::Sanctioned,
            hash(2),
            5,
        )
        .unwrap();

        assert!(reg.is_frozen(ComplianceDomainKind::PoA, domain_a, &subject));
        assert!(!reg.is_frozen(ComplianceDomainKind::PoA, domain_b, &subject));
        assert!(reg.screening(domain_a, &subject).is_some());
        assert!(reg.screening(domain_b, &subject).is_none());

        // Freezing and unfreezing in domain_b cannot erase domain_a's freeze.
        reg.freeze_suspicious(
            ComplianceDomainKind::PoA,
            domain_b,
            addr(9),
            subject,
            hash(3),
            6,
        )
        .unwrap();
        reg.unfreeze(
            ComplianceDomainKind::PoA,
            domain_b,
            addr(9),
            subject,
            hash(4),
            7,
        )
        .unwrap();
        assert!(reg.is_frozen(ComplianceDomainKind::PoA, domain_a, &subject));
        assert!(!reg.is_frozen(ComplianceDomainKind::PoA, domain_b, &subject));
        // JSON serialization must succeed with tuple keys via `map_keys`.
        let serialized = serde_json::to_string(&reg).unwrap();
        let restored: PoaComplianceRegistry = serde_json::from_str(&serialized).unwrap();
        assert_eq!(restored.root(), reg.root());
    }

    /// A domain that freezes and unfreezes without end only costs its own
    /// history: the other domain's one freeze stays on record.
    #[test]
    fn one_domains_volume_keeps_the_other_domains_freeze_on_record() {
        let mut registry = PoaComplianceRegistry::new();
        let (bank, busy) = (7, 8);
        let subject = Address::from([5u8; 32]);
        let freeze = |registry: &mut PoaComplianceRegistry, domain, block| {
            registry
                .freeze_suspicious(
                    ComplianceDomainKind::PoA,
                    domain,
                    Address::from([9u8; 32]),
                    subject,
                    [1u8; 32],
                    block,
                )
                .unwrap();
        };
        freeze(&mut registry, bank, 1);
        for block in 0..MAX_POA_COMPLIANCE_AUDIT_EVENTS as u64 + 5 {
            freeze(&mut registry, busy, block);
        }
        let events = registry.audit_events();
        assert_eq!(events.len(), MAX_POA_COMPLIANCE_AUDIT_EVENTS);
        assert!(events.iter().any(|event| event.domain_id == bank));
    }

    #[test]
    fn poa_compliance_enforces_per_domain_freeze_capacity_cap_and_allows_unfreeze() {
        let mut reg = PoaComplianceRegistry::new();
        let domain_id = 77;
        let admin = addr(1);
        for i in 1..=4_096u32 {
            let mut bytes = [0u8; 32];
            bytes[..4].copy_from_slice(&i.to_be_bytes());
            let subject = Address::from(bytes);
            reg.freeze_suspicious(
                ComplianceDomainKind::PoA,
                domain_id,
                admin,
                subject,
                hash(((i % 255) + 1) as u8),
                1,
            )
            .expect("within per-domain cap");
        }
        let overflow_subject = Address::from([0xffu8; 32]);
        assert!(
            reg.freeze_suspicious(
                ComplianceDomainKind::PoA,
                domain_id,
                admin,
                overflow_subject,
                hash(99),
                2,
            )
            .is_err(),
            "4097th distinct freeze in one domain must be rejected"
        );
        // Unfreezing an existing entry must still succeed even at capacity.
        let mut first_bytes = [0u8; 32];
        first_bytes[..4].copy_from_slice(&1u32.to_be_bytes());
        let first_subject = Address::from(first_bytes);
        reg.unfreeze(
            ComplianceDomainKind::PoA,
            domain_id,
            admin,
            first_subject,
            hash(100),
            3,
        )
        .expect("unfreeze at capacity must succeed");
    }

    #[test]
    fn unfreeze_of_unfrozen_zero_subject_and_travel_rule_overwrite_are_refused() {
        let mut reg = PoaComplianceRegistry::new();
        let domain_id = 17;
        let admin = addr(1);
        let subject = addr(2);

        reg.screen_address(
            ComplianceDomainKind::PoA,
            domain_id,
            subject,
            ScreeningStatus::Watchlist,
            hash(1),
            10,
        )
        .unwrap();
        let root_before = reg.root();
        let events_before = reg.audit_events().len();

        // Unfreezing an address that was never frozen is a pure no-op: it must never
        // append a phantom AccountUnfrozen entry, evict prior audit history, or move root.
        reg.unfreeze(
            ComplianceDomainKind::PoA,
            domain_id,
            admin,
            subject,
            hash(2),
            11,
        )
        .unwrap();
        assert_eq!(reg.audit_events().len(), events_before);
        assert_eq!(reg.root(), root_before);

        // Zero subject address is refused across screening, freeze, and travel rule.
        assert!(reg
            .screen_address(
                ComplianceDomainKind::PoA,
                domain_id,
                Address::zero(),
                ScreeningStatus::Sanctioned,
                hash(3),
                12,
            )
            .is_err());
        assert!(reg
            .freeze_suspicious(
                ComplianceDomainKind::PoA,
                domain_id,
                admin,
                Address::zero(),
                hash(3),
                12,
            )
            .is_err());
        assert!(reg
            .record_travel_rule_metadata(
                ComplianceDomainKind::PoA,
                hash(10),
                Address::zero(),
                hash(11),
                12,
            )
            .is_err());

        // Overwriting an existing travel-rule record for the same tx_hash is refused.
        reg.record_travel_rule_metadata(ComplianceDomainKind::PoA, hash(10), subject, hash(11), 13)
            .unwrap();
        assert!(
            reg.record_travel_rule_metadata(
                ComplianceDomainKind::PoA,
                hash(10),
                subject,
                hash(99),
                14,
            )
            .is_err(),
            "overwriting recorded travel-rule evidence must be refused"
        );
        assert_eq!(reg.travel_rule(&hash(10)).unwrap().metadata_hash, hash(11));
    }

    #[test]
    fn poa_compliance_deserialization_refuses_split_brain_zero_and_over_cap_payloads() {
        let mut honest = PoaComplianceRegistry::new();
        let domain_a: DomainId = 10;
        let subject = addr(0x22);
        honest
            .freeze_suspicious(
                ComplianceDomainKind::PoA,
                domain_a,
                addr(1),
                subject,
                hash(1),
                5,
            )
            .unwrap();
        honest
            .screen_address(
                ComplianceDomainKind::PoA,
                domain_a,
                subject,
                ScreeningStatus::Sanctioned,
                hash(2),
                5,
            )
            .unwrap();
        honest
            .record_travel_rule_metadata(ComplianceDomainKind::PoA, hash(9), subject, hash(8), 6)
            .unwrap();

        let honest_json = serde_json::to_string(&honest).unwrap();
        let round_trip: PoaComplianceRegistry = serde_json::from_str(&honest_json).unwrap();
        assert_eq!(round_trip.root(), honest.root());
        let bincode_bytes = bincode::serialize(&honest).unwrap();
        let bincode_rt: PoaComplianceRegistry = bincode::deserialize(&bincode_bytes).unwrap();
        assert_eq!(bincode_rt.root(), honest.root());

        // Split-brain inner `domain_id` on FreezeRecord (key says 10, value says 99).
        let mut bad_freeze_val: serde_json::Value = serde_json::from_str(&honest_json).unwrap();
        let key_str = format!("{domain_a}:{}", hex::encode(subject.as_bytes()));
        bad_freeze_val
            .get_mut("freezes")
            .and_then(|m| m.get_mut(&key_str))
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("domain_id".to_string(), serde_json::json!(99u32));
        assert!(
            serde_json::from_value::<PoaComplianceRegistry>(bad_freeze_val).is_err(),
            "deserialization must refuse FreezeRecord whose domain_id disagrees with its map key"
        );

        // Split-brain inner `tx_hash` on TravelRuleRecord.
        let mut bad_tr_val: serde_json::Value = serde_json::from_str(&honest_json).unwrap();
        let tx_key = hex::encode(hash(9));
        bad_tr_val
            .get_mut("travel_rules")
            .and_then(|m| m.get_mut(&tx_key))
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert(
                "tx_hash".to_string(),
                serde_json::to_value(hash(0x77)).unwrap(),
            );
        assert!(
            serde_json::from_value::<PoaComplianceRegistry>(bad_tr_val).is_err(),
            "deserialization must refuse TravelRuleRecord whose tx_hash disagrees with its map key"
        );

        // All-zero evidence hash inside a screening record.
        let mut zero_hash_val: serde_json::Value = serde_json::from_str(&honest_json).unwrap();
        zero_hash_val
            .get_mut("screenings")
            .and_then(|m| m.get_mut(&key_str))
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert(
                "oracle_reference_hash".to_string(),
                serde_json::to_value([0u8; 32]).unwrap(),
            );
        assert!(
            serde_json::from_value::<PoaComplianceRegistry>(zero_hash_val).is_err(),
            "deserialization must refuse zero compliance evidence hashes"
        );

        // Audit log exceeding MAX_POA_COMPLIANCE_AUDIT_EVENTS.
        let oversized_event = serde_json::to_value(ComplianceAuditEvent {
            domain_id: domain_a,
            action: ComplianceAction::ScreeningUpdated,
            address: subject,
            block: 1,
            evidence_hash: hash(2),
            admin: Address::zero(),
        })
        .unwrap();
        let mut huge_audit_val: serde_json::Value = serde_json::from_str(&honest_json).unwrap();
        huge_audit_val.as_object_mut().unwrap().insert(
            "audit_log".to_string(),
            serde_json::Value::Array(vec![oversized_event; MAX_POA_COMPLIANCE_AUDIT_EVENTS + 1]),
        );
        assert!(
            serde_json::from_value::<PoaComplianceRegistry>(huge_audit_val).is_err(),
            "deserialization must refuse an audit_log exceeding MAX_POA_COMPLIANCE_AUDIT_EVENTS"
        );
    }
}
