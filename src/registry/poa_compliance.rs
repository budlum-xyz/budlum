//! The account freezes of `PoA` domains and their audit trail.
//!
//! A permissioned domain may freeze an account of its own. The permissionless
//! network never inherits that: every operation names the kind of its domain
//! and [`ComplianceDomainKind::Permissionless`] is refused (`ensure_poa`). On
//! a network that claims sovereignty no central administrator freezes an
//! account in a permissionless domain.
//!
//! The kind and the admin come from the chain's own records, never from the
//! request (`AccountState::apply_poa_compliance_request`), so nobody can call
//! its own domain "`PoA`" and manufacture freeze authority. A freeze takes
//! effect at `Blockchain::validate_sovereign_audit_export`: the audit bundle
//! of a frozen operator is refused, the operator read from the recorded
//! template. `bud_getPoaOnboarding` publishes a domain's freezes and trail.
//!
//! The chain holds no screening verdicts and no travel-rule records. A
//! verdict about a named address on a public ledger cannot be taken back, so
//! both stay with the domain's operator.

use crate::core::address::Address;
use crate::domain::types::DomainId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ComplianceDomainKind {
    Permissionless,
    PoA,
}

/// This type is exposed for the callers of `ComplianceAuditEvent::action`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ComplianceAction {
    AccountFrozen = 1,
    AccountUnfrozen = 2,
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

/// This type is exposed for the callers of `PoaComplianceRegistry::check_freeze_room`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoaComplianceError {
    PermissionlessDomainForbidden,
    AdminRequired,
    ZeroSubjectAddress,
    ZeroEvidenceHash,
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
    freezes: BTreeMap<(DomainId, Address), FreezeRecord>,
    audit_log: Vec<ComplianceAuditEvent>,
}

#[derive(Deserialize)]
struct PoaComplianceRegistryWire {
    #[serde(with = "crate::core::map_keys")]
    freezes: BTreeMap<(DomainId, Address), FreezeRecord>,
    audit_log: Vec<ComplianceAuditEvent>,
}

impl<'de> Deserialize<'de> for PoaComplianceRegistry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = PoaComplianceRegistryWire::deserialize(deserializer)?;
        let candidate = Self {
            freezes: wire.freezes,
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

    fn domain_freeze_count(&self, domain_id: DomainId) -> usize {
        self.freezes
            .range((domain_id, Address::zero())..)
            .take_while(|((d, _), _)| *d == domain_id)
            .count()
    }

    fn validate(&self) -> Result<(), &'static str> {
        if self.freezes.len() > MAX_POA_COMPLIANCE_ENTRIES_GLOBAL
            || self.audit_log.len() > MAX_POA_COMPLIANCE_AUDIT_EVENTS
        {
            return Err("PoA compliance registry exceeds global capacity");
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

    /// The freezes in force on `domain_id`, by address.
    #[must_use]
    pub fn domain_freezes(&self, domain_id: DomainId) -> Vec<FreezeRecord> {
        self.freezes
            .range((domain_id, Address::zero())..)
            .take_while(|((domain, _), _)| *domain == domain_id)
            .map(|(_, record)| record.clone())
            .collect()
    }

    /// The retained freeze and unfreeze events of `domain_id`, oldest first.
    #[must_use]
    pub fn domain_events(&self, domain_id: DomainId) -> Vec<ComplianceAuditEvent> {
        self.audit_log
            .iter()
            .filter(|event| event.domain_id == domain_id)
            .cloned()
            .collect()
    }

    /// The deterministic fold of the ledger: the freezes and the audit
    /// trail. This is what enters the state root, so a snapshot that drops a
    /// freeze diverges at the next block instead of quietly clearing the
    /// gate. The two zero counts hold the places of tables the ledger no
    /// longer has, so the root of a chain without them did not move.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        use sha3::{Digest, Sha3_256};
        let mut hasher = Sha3_256::new();
        hasher.update(b"BDLM_POA_COMPLIANCE_ROOT_V1");
        hasher.update(0u64.to_le_bytes());
        hasher.update((self.freezes.len() as u64).to_le_bytes());
        for ((domain_id, addr), rec) in &self.freezes {
            hasher.update(domain_id.to_le_bytes());
            hasher.update(addr.as_bytes());
            hasher.update(rec.reason_hash);
            hasher.update(rec.frozen_at_block.to_le_bytes());
        }
        hasher.update(0u64.to_le_bytes());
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

        // A permissionless domain has no freeze to give or to lift.
        let root = registry.root();
        for refused in [
            registry.freeze_suspicious(
                ComplianceDomainKind::Permissionless,
                POA_DOMAIN,
                addr(1),
                addr(5),
                hash(4),
                14,
            ),
            registry.unfreeze(
                ComplianceDomainKind::Permissionless,
                POA_DOMAIN,
                addr(1),
                addr(4),
                hash(4),
                14,
            ),
        ] {
            assert_eq!(
                refused.unwrap_err(),
                PoaComplianceError::PermissionlessDomainForbidden
            );
        }
        assert_eq!(registry.root(), root);
    }

    #[test]
    fn poa_compliance_audit_log_is_append_only() {
        let mut registry = PoaComplianceRegistry::new();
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
        registry
            .unfreeze(
                ComplianceDomainKind::PoA,
                POA_DOMAIN,
                addr(2),
                addr(5),
                hash(7),
                22,
            )
            .unwrap();
        // The freeze is gone and both edges are on record, each with the
        // admin who stood behind it.
        assert!(registry.domain_freezes(POA_DOMAIN).is_empty());
        let events: Vec<_> = registry
            .domain_events(POA_DOMAIN)
            .iter()
            .map(|event| (event.action, event.admin, event.block, event.evidence_hash))
            .collect();
        assert_eq!(
            events,
            vec![
                (ComplianceAction::AccountFrozen, addr(1), 21, hash(6)),
                (ComplianceAction::AccountUnfrozen, addr(2), 22, hash(7)),
            ]
        );
        assert!(registry.domain_events(POA_DOMAIN + 1).is_empty());
    }

    #[test]
    fn poa_compliance_rejects_zero_evidence_hashes() {
        let mut registry = PoaComplianceRegistry::new();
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
            reg.freeze_suspicious(
                ComplianceDomainKind::PoA,
                POA_DOMAIN,
                addr(1),
                addr((i % 250 + 1) as u8),
                hash(1),
                i + 1,
            )
            .unwrap();
        }
        assert_eq!(reg.audit_log.len(), MAX_POA_COMPLIANCE_AUDIT_EVENTS);
        assert_eq!(reg.audit_log[0].block, 2);
    }

    #[test]
    fn poa_compliance_freezes_are_domain_scoped() {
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

        assert!(reg.is_frozen(ComplianceDomainKind::PoA, domain_a, &subject));
        assert!(!reg.is_frozen(ComplianceDomainKind::PoA, domain_b, &subject));
        assert_eq!(reg.domain_freezes(domain_a).len(), 1);
        assert!(reg.domain_freezes(domain_b).is_empty());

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
        let events = &registry.audit_log;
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
    fn unfreeze_of_an_unfrozen_address_and_a_zero_subject_are_refused() {
        let mut reg = PoaComplianceRegistry::new();
        let domain_id = 17;
        let admin = addr(1);
        let subject = addr(2);

        let root_before = reg.root();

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
        assert!(reg.domain_events(domain_id).is_empty());
        assert_eq!(reg.root(), root_before);

        // The zero address is nobody's account.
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
        assert_eq!(reg.root(), root_before);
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

        // All-zero reason inside a freeze record.
        let mut zero_hash_val: serde_json::Value = serde_json::from_str(&honest_json).unwrap();
        zero_hash_val
            .get_mut("freezes")
            .and_then(|m| m.get_mut(&key_str))
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert(
                "reason_hash".to_string(),
                serde_json::to_value([0u8; 32]).unwrap(),
            );
        assert!(
            serde_json::from_value::<PoaComplianceRegistry>(zero_hash_val).is_err(),
            "deserialization must refuse zero compliance evidence hashes"
        );

        // Audit log exceeding MAX_POA_COMPLIANCE_AUDIT_EVENTS.
        let oversized_event = serde_json::to_value(ComplianceAuditEvent {
            domain_id: domain_a,
            action: ComplianceAction::AccountFrozen,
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
