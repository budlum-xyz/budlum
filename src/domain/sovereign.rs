//! Sovereign Domain Kit primitives.
//!
//! The kit helps CBDC, public-sector, enterprise `PoA` and consortium domains
//! Describe lifecycle and compliance evidence without leaking private KYC data
//! Or merging `PoA` rules into the permissionless core registry.
//!
//! # Where it is called from
//!
//! `SovereignDomainRegistry::register_template_for_domain` compares a template
//! against the real domain inside `ConsensusDomainRegistry`: the consensus kind
//! and the operator have to match. It did not before - a template being
//! consistent within itself was enough - so an audit document could be produced
//! that described a domain as something other than what it is.

use crate::core::address::Address;
use crate::domain::{ConsensusKind, DomainId, DomainStatus, Hash32};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// The blocks one audit export covers at most. A node hashes the commitment
/// of each covered block when it is asked about an export, on its public
/// listener too; a longer history takes several exports.
pub const MAX_AUDIT_EXPORT_SPAN_BLOCKS: u64 = 20_000;
/// One template per registered domain, so the template ceiling is the domain
/// ceiling. A smaller number here would let the first registrants take every
/// template slot and silently shut later domains out of a layer the domain
/// registry already admitted them to.
pub(crate) const MAX_SOVEREIGN_DOMAIN_TEMPLATES: usize =
    crate::domain::registry::MAX_REGISTERED_DOMAINS;
const _: () =
    assert!(MAX_SOVEREIGN_DOMAIN_TEMPLATES == crate::domain::registry::MAX_REGISTERED_DOMAINS);

fn nonzero_hash(value: &Hash32) -> bool {
    *value != [0u8; 32]
}

const fn is_bidi_or_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

fn validate_label(field: &str, value: &str) -> Result<(), String> {
    let valid = !value.is_empty()
        && value.len() <= 64
        && !value.contains("..")
        && !value.contains('/')
        && !value
            .chars()
            .any(|c| c.is_control() || is_bidi_or_invisible_format(c));
    if valid {
        Ok(())
    } else {
        Err(format!("{field} invalid"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SovereignDomainClass {
    Cbdc,
    PublicSector,
    EnterprisePoa,
    Consortium,
    Custom(String),
}

impl SovereignDomainClass {
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate(&self) -> Result<(), String> {
        if let Self::Custom(label) = self {
            validate_label("SovereignDomainClass::Custom", label)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DomainLifecycleState {
    Draft,
    Active,
    Frozen,
    Retired,
}

impl DomainLifecycleState {
    pub(crate) fn tag(&self) -> u8 {
        match self {
            Self::Draft => 1,
            Self::Active => 2,
            Self::Frozen => 3,
            Self::Retired => 4,
        }
    }
}

impl From<DomainStatus> for DomainLifecycleState {
    fn from(status: DomainStatus) -> Self {
        match status {
            DomainStatus::Active => Self::Active,
            DomainStatus::Frozen => Self::Frozen,
            DomainStatus::Retired => Self::Retired,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceEvidence {
    pub policy_hash: Hash32,
    pub authority_set_hash: Hash32,
    pub jurisdiction_hash: Hash32,
    pub audit_commitment: Hash32,
}

impl ComplianceEvidence {
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate(&self) -> Result<(), String> {
        if !nonzero_hash(&self.policy_hash) {
            return Err("ComplianceEvidence policy_hash cannot be zero".into());
        }
        if !nonzero_hash(&self.authority_set_hash) {
            return Err("ComplianceEvidence authority_set_hash cannot be zero".into());
        }
        if !nonzero_hash(&self.jurisdiction_hash) {
            return Err("ComplianceEvidence jurisdiction_hash cannot be zero".into());
        }
        if !nonzero_hash(&self.audit_commitment) {
            return Err("ComplianceEvidence audit_commitment cannot be zero".into());
        }
        Ok(())
    }

    /// Domain-separated root over public commitments only. No KYC/person data
    /// Is carried here; private compliance data remains off-chain.
    #[must_use]
    pub fn root(&self) -> Hash32 {
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_SOVEREIGN_COMPLIANCE_EVIDENCE_V1");
        hasher.update(self.policy_hash);
        hasher.update(self.authority_set_hash);
        hasher.update(self.jurisdiction_hash);
        hasher.update(self.audit_commitment);
        hasher.finalize().into()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SovereignDomainTemplate {
    pub template_id: Hash32,
    pub domain_id: DomainId,
    pub class: SovereignDomainClass,
    pub consensus_kind: ConsensusKind,
    pub operator: Address,
    pub requires_kyc: bool,
    pub compliance: ComplianceEvidence,
    pub lifecycle: DomainLifecycleState,
}

/// A template with what the chain knows about the claims in it.
///
/// The template is the operator's word on the day it was registered. A domain
/// that froze since still reads `Active` in it, so a reader gets the state of
/// the domain beside the claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SovereignTemplateView {
    #[serde(flatten)]
    pub template: SovereignDomainTemplate,
    /// Where the domain stands now.
    pub domain_status: DomainLifecycleState,
    /// Whether the domain counts admitted authorities only. `requires_kyc` in
    /// a template is a claim; this is the rule the chain runs.
    pub admission_enforced: bool,
    /// Whether the template names the authority set the domain runs with.
    pub authority_set_current: bool,
}

impl SovereignDomainTemplate {
    #[must_use]
    pub fn new(
        domain_id: DomainId,
        class: SovereignDomainClass,
        consensus_kind: ConsensusKind,
        operator: Address,
        requires_kyc: bool,
        compliance: ComplianceEvidence,
        lifecycle: DomainLifecycleState,
    ) -> Self {
        let mut template = Self {
            template_id: [0u8; 32],
            domain_id,
            class,
            consensus_kind,
            operator,
            requires_kyc,
            compliance,
            lifecycle,
        };
        template.template_id = template.calculate_id();
        template
    }

    #[must_use]
    pub fn calculate_id(&self) -> Hash32 {
        let (class_tag, class_label): (u8, &[u8]) = match &self.class {
            SovereignDomainClass::Cbdc => (1, &[]),
            SovereignDomainClass::PublicSector => (2, &[]),
            SovereignDomainClass::EnterprisePoa => (3, &[]),
            SovereignDomainClass::Consortium => (4, &[]),
            SovereignDomainClass::Custom(label) => (5, label.as_bytes()),
        };
        let consensus_bytes = self.consensus_kind.as_bytes();
        crate::core::hash::hash_fields_bytes(&[
            b"BDLM_SOVEREIGN_DOMAIN_TEMPLATE_V1",
            &self.domain_id.to_le_bytes(),
            &[class_tag],
            class_label,
            &consensus_bytes,
            self.operator.as_bytes(),
            &[u8::from(self.requires_kyc)],
            &self.compliance.root(),
            &[self.lifecycle.tag()],
        ])
    }

    #[must_use]
    pub fn verify_id(&self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(
            self.template_id.as_slice(),
            self.calculate_id().as_slice(),
        ))
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate(&self) -> Result<(), String> {
        if self.domain_id == 0 {
            return Err("SovereignDomainTemplate domain_id must be non-zero".into());
        }
        self.class.validate()?;
        self.compliance.validate()?;
        if self.operator == Address::zero() {
            return Err("SovereignDomainTemplate operator cannot be zero".into());
        }
        if !self.verify_id() {
            return Err("SovereignDomainTemplate template_id mismatch".into());
        }
        if matches!(self.consensus_kind, ConsensusKind::PoA) && !self.requires_kyc {
            return Err("PoA sovereign domains must explicitly require KYC".into());
        }
        if !matches!(self.consensus_kind, ConsensusKind::PoA) && self.requires_kyc {
            return Err("KYC requirement must not leak into permissionless non-PoA domains".into());
        }
        if matches!(self.class, SovereignDomainClass::EnterprisePoa)
            && !matches!(self.consensus_kind, ConsensusKind::PoA)
        {
            return Err("EnterprisePoa sovereign class must use PoA consensus".into());
        }
        Ok(())
    }
}

/// What an operator hands to an auditor about a stretch of its domain.
///
/// The heights are the domain's own. The two roots tie the stretch to the
/// chain; `Blockchain::sovereign_audit_roots` states them and
/// `Blockchain::validate_sovereign_audit_export` holds a bundle to them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditExportBundle {
    pub template_id: Hash32,
    pub from_height: u64,
    pub to_height: u64,
    /// The hash of the first global header that commits every covered block.
    pub global_header_root: Hash32,
    /// The Merkle root over the leaf hashes of the covered commitments, in
    /// height order (`settlement::commitment_tree::merkle_root`).
    pub commitment_root: Hash32,
    pub compliance_root: Hash32,
}

/// The roots of an audit export over a stretch of a domain, as the chain
/// states them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditRoots {
    /// The global header [`AuditExportBundle::global_header_root`] names.
    pub global_height: u64,
    pub global_header_root: Hash32,
    pub commitment_root: Hash32,
}

impl AuditExportBundle {
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate_against_template(
        &self,
        template: &SovereignDomainTemplate,
    ) -> Result<(), String> {
        template.validate()?;
        if self.template_id != template.template_id {
            return Err("AuditExportBundle template mismatch".into());
        }
        if self.from_height > self.to_height {
            return Err("AuditExportBundle height range invalid".into());
        }
        if self.to_height.saturating_sub(self.from_height) >= MAX_AUDIT_EXPORT_SPAN_BLOCKS {
            return Err("AuditExportBundle height range too large".into());
        }
        if !nonzero_hash(&self.global_header_root)
            || !nonzero_hash(&self.commitment_root)
            || !nonzero_hash(&self.compliance_root)
        {
            return Err("AuditExportBundle roots cannot be zero".into());
        }
        if self.compliance_root != template.compliance.root() {
            return Err("AuditExportBundle compliance root mismatch".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SovereignDomainRegistry {
    pub templates: BTreeMap<DomainId, SovereignDomainTemplate>,
}

impl SovereignDomainRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a template, binding it to the real consensus domain it names.
    ///
    /// # Why this is a separate entry point
    ///
    /// `register_template` verifies that a template
    /// is consistent **within itself**: `PoA` requires KYC, and the identity is
    /// recomputed from the fields. It does not look at which domain the
    /// `domain_id` actually points to, which left two of the template's claims
    /// unchecked.
    ///
    /// A template could say `PoA` and `requires_kyc = true` for
    /// `domain_id = 7`, and if domain 7 is registered as `PoS`, the document
    /// handed to an auditor would read "this domain is permissioned and
    /// KYC'd" while the chain kept running permissionless. Each is valid on its
    /// own, and together they lie. The same holds for `operator`: the operator
    /// a template points at has to be the domain's real operator, or an audit
    /// document could be written in the name of somebody else's domain. And
    /// for `lifecycle`: a template is a draft, or it says of the domain what
    /// the chain says of it.
    ///
    /// # Errors
    ///
    /// When the domain is not registered or not active, when its consensus
    /// kind does not match the template's, or when the operator or the
    /// lifecycle differs. Also every error `register_template` returns.
    pub fn register_template_for_domain(
        &mut self,
        template: SovereignDomainTemplate,
        domains: &crate::domain::registry::ConsensusDomainRegistry,
    ) -> Result<(), String> {
        let domain = domains.get(template.domain_id).ok_or_else(|| {
            format!(
                "SovereignDomainTemplate names domain {} which is not registered",
                template.domain_id
            )
        })?;
        if domain.kind != template.consensus_kind {
            return Err(format!(
                "SovereignDomainTemplate claims {:?} for domain {} but it is registered as {:?}",
                template.consensus_kind, template.domain_id, domain.kind
            ));
        }
        if domain.operator != Some(template.operator) {
            return Err(format!(
                "SovereignDomainTemplate operator does not match the operator of domain {}",
                template.domain_id
            ));
        }
        if !domain.is_active() {
            return Err(format!(
                "domain {} is {:?}: only an active domain takes a template",
                template.domain_id, domain.status
            ));
        }
        if template.lifecycle != DomainLifecycleState::Draft
            && template.lifecycle != domain.status.into()
        {
            return Err(format!(
                "SovereignDomainTemplate says {:?} of domain {}, which is {:?}",
                template.lifecycle, template.domain_id, domain.status
            ));
        }
        self.register_template(template)
    }

    /// Hold `template`, in the place of the one the domain had: a bank whose
    /// policy, authority set or audit commitment changed presents itself anew.
    /// The blocks keep every earlier one, and an audit export names the
    /// template that stands.
    ///
    /// # Errors
    ///
    /// An invalid template, a full table, or the template that already stands.
    pub(crate) fn register_template(
        &mut self,
        template: SovereignDomainTemplate,
    ) -> Result<(), String> {
        template.validate()?;
        if self.templates.len() >= MAX_SOVEREIGN_DOMAIN_TEMPLATES
            && !self.templates.contains_key(&template.domain_id)
        {
            return Err("SovereignDomainRegistry template limit exceeded".into());
        }
        if self.templates.get(&template.domain_id) == Some(&template) {
            return Err(format!(
                "domain {} already presents itself with this template",
                template.domain_id
            ));
        }
        self.templates.insert(template.domain_id, template);
        Ok(())
    }

    /// Verify an audit export against the registered template it claims.
    ///
    /// A bundle carries a `template_id`, but on its own that says nothing: the
    /// identity comes from inside the bundle, not from the registry. Before
    /// this binding, a bundle produced with an invented `template_id` could
    /// pass its own consistency check. Here the identity is looked up in the
    /// registry first, and a bundle whose identity is not found is refused.
    ///
    /// # Errors
    ///
    /// When no registered template carries this identity, or when
    /// [`AuditExportBundle::validate_against_template`] returns an error.
    pub fn validate_audit_export(&self, bundle: &AuditExportBundle) -> Result<(), String> {
        let template = self
            .templates
            .values()
            .find(|template| template.template_id == bundle.template_id)
            .ok_or_else(|| {
                "AuditExportBundle names a template that is not registered".to_string()
            })?;
        bundle.validate_against_template(template)
    }

    /// The registered template's domain id and operator.
    ///
    /// Compliance gates read both the domain scope and the operator identity
    /// from here: reading either from inside the bundle would let a frozen
    /// operator spoof an un-frozen operator or domain.
    #[must_use]
    pub fn template_domain_and_operator(&self, template_id: Hash32) -> Option<(DomainId, Address)> {
        self.templates
            .values()
            .find(|t| t.template_id == template_id)
            .map(|t| (t.domain_id, t.operator))
    }

    /// Whether every template is the one its id names, filed under its own
    /// domain. The root binds the id and not the fields behind it.
    pub(crate) fn templates_agree(&self) -> bool {
        self.templates
            .iter()
            .all(|(id, row)| row.domain_id == *id && row.verify_id())
    }

    #[must_use]
    pub fn root(&self) -> Hash32 {
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_SOVEREIGN_DOMAIN_REGISTRY_V1");
        hasher.update((self.templates.len() as u64).to_le_bytes());
        for (domain_id, template) in &self.templates {
            hasher.update(domain_id.to_le_bytes());
            hasher.update(template.template_id);
            hasher.update(template.compliance.root());
        }
        hasher.finalize().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(byte: u8) -> Address {
        Address::from([byte; 32])
    }

    fn evidence() -> ComplianceEvidence {
        ComplianceEvidence {
            policy_hash: [1u8; 32],
            authority_set_hash: [2u8; 32],
            jurisdiction_hash: [3u8; 32],
            audit_commitment: [4u8; 32],
        }
    }

    fn domain_registry_with(
        id: DomainId,
        kind: ConsensusKind,
        adapter: &str,
    ) -> (crate::domain::registry::ConsensusDomainRegistry, Address) {
        let domain = crate::domain::default_domain(id, kind, 4000 + u64::from(id), adapter, 0);
        let operator = domain
            .operator
            .expect("a default domain carries an operator");
        let mut domains = crate::domain::registry::ConsensusDomainRegistry::new();
        domains.register(domain).expect("the domain registers");
        (domains, operator)
    }

    fn template_for(
        id: DomainId,
        kind: ConsensusKind,
        operator: Address,
        requires_kyc: bool,
    ) -> SovereignDomainTemplate {
        SovereignDomainTemplate::new(
            id,
            SovereignDomainClass::Cbdc,
            kind,
            operator,
            requires_kyc,
            evidence(),
            DomainLifecycleState::Draft,
        )
    }

    /// Every domain the domain registry can admit also gets a template slot:
    /// the two ceilings are one number, and the first registrants cannot use
    /// the template layer to shut later domains out.
    #[test]
    fn every_registered_domain_can_hold_a_template() {
        let mut sovereign = SovereignDomainRegistry::new();
        let cap = crate::domain::registry::MAX_REGISTERED_DOMAINS;
        for id in 1..=cap {
            let id = u32::try_from(id).expect("domain ids fit u32");
            sovereign
                .register_template(template_for(id, ConsensusKind::PoA, addr(9), true))
                .expect("a template per admitted domain must fit");
        }
        assert_eq!(sovereign.templates.len(), cap);
        let beyond = u32::try_from(cap + 1).expect("fits u32");
        let err = sovereign
            .register_template(template_for(beyond, ConsensusKind::PoA, addr(9), true))
            .expect_err("the ceiling is the domain ceiling, not above it");
        assert!(err.contains("template limit"), "{err}");
    }

    /// A template that matches its domain must register.
    #[test]
    fn a_template_matching_its_domain_registers() {
        let (domains, operator) =
            domain_registry_with(7, ConsensusKind::PoA, "poa-authority-quorum");
        let mut sovereign = SovereignDomainRegistry::new();
        sovereign
            .register_template_for_domain(
                template_for(7, ConsensusKind::PoA, operator, true),
                &domains,
            )
            .expect("the kind and the operator match");
        assert!(sovereign.templates.contains_key(&7));
    }

    /// A template presenting a PoS-registered domain as `PoA` must be refused.
    ///
    /// The template is valid on its own (`PoA` plus KYC) and so is the domain;
    /// together they lie. Without the binding, a document telling an auditor
    /// "this domain is permissioned and KYC'd" could be produced.
    #[test]
    fn a_template_claiming_the_wrong_consensus_kind_is_refused() {
        let (domains, operator) = domain_registry_with(8, ConsensusKind::PoS, "pos-qc-finality");
        let mut sovereign = SovereignDomainRegistry::new();
        let err = sovereign
            .register_template_for_domain(
                template_for(8, ConsensusKind::PoA, operator, true),
                &domains,
            )
            .expect_err("a kind mismatch must be refused");
        assert!(err.contains("registered as"), "{err}");
        assert!(sovereign.templates.is_empty());
    }

    /// A template must not be written in the name of somebody else's domain.
    #[test]
    fn a_template_naming_a_foreign_operator_is_refused() {
        let (domains, _operator) =
            domain_registry_with(9, ConsensusKind::PoA, "poa-authority-quorum");
        let mut sovereign = SovereignDomainRegistry::new();
        let err = sovereign
            .register_template_for_domain(
                template_for(9, ConsensusKind::PoA, addr(200), true),
                &domains,
            )
            .expect_err("a foreign operator must be refused");
        assert!(err.contains("operator"), "{err}");
    }

    /// A template is a draft or says of the domain what the chain says of it,
    /// and only an active domain takes one. Its operator may put a changed one
    /// in the place of the old.
    #[test]
    fn a_template_says_of_its_domain_what_the_chain_says() {
        let (mut domains, operator) =
            domain_registry_with(7, ConsensusKind::PoA, "poa-authority-quorum");
        let mut sovereign = SovereignDomainRegistry::new();
        let template = |lifecycle, audit: u8| {
            SovereignDomainTemplate::new(
                7,
                SovereignDomainClass::Cbdc,
                ConsensusKind::PoA,
                operator,
                true,
                ComplianceEvidence {
                    audit_commitment: [audit; 32],
                    ..evidence()
                },
                lifecycle,
            )
        };
        for claim in [DomainLifecycleState::Frozen, DomainLifecycleState::Retired] {
            let err = sovereign
                .register_template_for_domain(template(claim, 4), &domains)
                .expect_err("the domain is active");
            assert!(err.contains("which is Active"), "{err}");
        }
        for claim in [DomainLifecycleState::Draft, DomainLifecycleState::Active] {
            let said = template(claim, 4);
            sovereign
                .register_template_for_domain(said.clone(), &domains)
                .expect("a new template");
            assert_eq!(sovereign.templates[&7], said);
            let err = sovereign
                .register_template_for_domain(said, &domains)
                .expect_err("the same words again change nothing");
            assert!(err.contains("already presents itself"), "{err}");
        }

        domains
            .set_status(7, crate::domain::DomainStatus::Frozen)
            .unwrap();
        let root = sovereign.root();
        for claim in [DomainLifecycleState::Draft, DomainLifecycleState::Active] {
            let err = sovereign
                .register_template_for_domain(template(claim, 5), &domains)
                .expect_err("a frozen domain presents nothing new");
            assert!(err.contains("only an active domain"), "{err}");
        }
        assert_eq!(sovereign.root(), root);
    }

    /// A template must not be written for an unregistered domain.
    #[test]
    fn a_template_naming_an_unregistered_domain_is_refused() {
        let domains = crate::domain::registry::ConsensusDomainRegistry::new();
        let mut sovereign = SovereignDomainRegistry::new();
        let err = sovereign
            .register_template_for_domain(
                template_for(11, ConsensusKind::PoA, addr(9), true),
                &domains,
            )
            .expect_err("an unregistered domain must be refused");
        assert!(err.contains("not registered"), "{err}");
    }

    #[test]
    fn poa_template_requires_kyc_and_keeps_only_hashes() {
        let template = SovereignDomainTemplate::new(
            7,
            SovereignDomainClass::Cbdc,
            ConsensusKind::PoA,
            addr(9),
            true,
            evidence(),
            DomainLifecycleState::Draft,
        );
        assert!(template.validate().is_ok());
        let json = serde_json::to_string(&template).unwrap();
        assert!(!json.contains("passport"));
        assert!(!json.contains("national_id"));
        assert!(!json.contains("kyc_document"));
    }

    #[test]
    fn non_poa_template_rejects_kyc_leakage() {
        let template = SovereignDomainTemplate::new(
            8,
            SovereignDomainClass::Consortium,
            ConsensusKind::PoS,
            addr(9),
            true,
            evidence(),
            DomainLifecycleState::Draft,
        );
        assert!(template.validate().unwrap_err().contains("non-PoA"));
    }

    #[test]
    fn audit_bundle_binds_template_and_compliance_root() {
        let template = SovereignDomainTemplate::new(
            7,
            SovereignDomainClass::EnterprisePoa,
            ConsensusKind::PoA,
            addr(9),
            true,
            evidence(),
            DomainLifecycleState::Active,
        );
        let bundle = AuditExportBundle {
            template_id: template.template_id,
            from_height: 10,
            to_height: 20,
            global_header_root: [5u8; 32],
            commitment_root: [6u8; 32],
            compliance_root: template.compliance.root(),
        };
        assert!(bundle.validate_against_template(&template).is_ok());
    }

    #[test]
    fn compliance_evidence_rejects_zero_hashes() {
        let mut evidence = evidence();
        evidence.policy_hash = [0u8; 32];
        assert!(evidence.validate().unwrap_err().contains("policy_hash"));
    }

    #[test]
    fn custom_class_rejects_path_like_label() {
        let template = SovereignDomainTemplate::new(
            9,
            SovereignDomainClass::Custom("../bad".into()),
            ConsensusKind::PoA,
            addr(9),
            true,
            evidence(),
            DomainLifecycleState::Draft,
        );
        assert!(template.validate().unwrap_err().contains("Custom"));
    }

    #[test]
    fn enterprise_poa_class_cannot_use_permissionless_consensus() {
        let template = SovereignDomainTemplate::new(
            9,
            SovereignDomainClass::EnterprisePoa,
            ConsensusKind::PoS,
            addr(9),
            false,
            evidence(),
            DomainLifecycleState::Draft,
        );
        assert!(template.validate().unwrap_err().contains("EnterprisePoa"));
    }

    #[test]
    fn audit_bundle_rejects_zero_roots_and_huge_ranges() {
        let template = SovereignDomainTemplate::new(
            7,
            SovereignDomainClass::EnterprisePoa,
            ConsensusKind::PoA,
            addr(9),
            true,
            evidence(),
            DomainLifecycleState::Active,
        );
        let zero_root_bundle = AuditExportBundle {
            template_id: template.template_id,
            from_height: 10,
            to_height: 20,
            global_header_root: [0u8; 32],
            commitment_root: [6u8; 32],
            compliance_root: template.compliance.root(),
        };
        assert!(zero_root_bundle
            .validate_against_template(&template)
            .unwrap_err()
            .contains("roots"));

        let huge = AuditExportBundle {
            template_id: template.template_id,
            from_height: 0,
            to_height: MAX_AUDIT_EXPORT_SPAN_BLOCKS + 1,
            global_header_root: [5u8; 32],
            commitment_root: [6u8; 32],
            compliance_root: template.compliance.root(),
        };
        assert!(huge
            .validate_against_template(&template)
            .unwrap_err()
            .contains("too large"));
    }

    #[test]
    fn sovereign_labels_refuse_bidi_overrides_and_template_id_is_length_prefixed() {
        let ev = evidence();
        let bad_tpl = SovereignDomainTemplate::new(
            9,
            SovereignDomainClass::Custom("bank\u{202E}spoof".into()),
            ConsensusKind::PoA,
            addr(1),
            true,
            ev.clone(),
            DomainLifecycleState::Draft,
        );
        assert!(bad_tpl.validate().is_err());

        // Distinct Custom class vs Custom consensus_kind boundaries never collide.
        let t1 = SovereignDomainTemplate::new(
            11,
            SovereignDomainClass::Custom("ab".into()),
            ConsensusKind::Custom("c".into()),
            addr(2),
            true,
            ev.clone(),
            DomainLifecycleState::Draft,
        );
        let t2 = SovereignDomainTemplate::new(
            11,
            SovereignDomainClass::Custom("a".into()),
            ConsensusKind::Custom("bc".into()),
            addr(2),
            true,
            ev,
            DomainLifecycleState::Draft,
        );
        assert!(t1.verify_id() && t2.verify_id());
        assert_ne!(t1.template_id, t2.template_id);

        let (domains, operator) =
            domain_registry_with(15, ConsensusKind::PoA, "poa-authority-quorum");
        let mut reg = SovereignDomainRegistry::new();
        let empty_root = reg.root();
        reg.register_template_for_domain(
            template_for(15, ConsensusKind::PoA, operator, true),
            &domains,
        )
        .expect("register");
        assert_ne!(reg.root(), empty_root);
    }
}
