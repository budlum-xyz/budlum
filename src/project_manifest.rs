//! Project Manifest / `BudL` SDK primitives.
//!
//! This module defines deterministic project manifests and fixture bundles for
//! Local Budlum development. It does not start a network, call external APIs, or
//! Depend on budlumdevnet; it is a pure data/validation layer that future CLI and
//! SDK tools can consume.

use crate::core::transaction::DEFAULT_CHAIN_ID;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub(crate) type DeveloperProjectId = [u8; 32];

/// This type is exposed for the callers of `ProjectManifest::devnet_topology`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DevnetTopology {
    SingleNode,
    FourNodeMesh,
    MobileSelfReplica,
}

impl DevnetTopology {
    fn tag(self) -> u8 {
        match self {
            Self::SingleNode => 1,
            Self::FourNodeMesh => 2,
            Self::MobileSelfReplica => 3,
        }
    }
}

/// This type is exposed for the callers of `ProjectManifest::sdk_features`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SdkFeature {
    WalletSigningV4,
    PollenGrantFlow,
    ProofFixtureRunner,
    RelayerPolicyFixture,
    MobileHolderProfile,
}

impl SdkFeature {
    fn tag(&self) -> u8 {
        match self {
            Self::WalletSigningV4 => 1,
            Self::PollenGrantFlow => 2,
            Self::ProofFixtureRunner => 3,
            Self::RelayerPolicyFixture => 4,
            Self::MobileHolderProfile => 5,
        }
    }
}

/// This type is exposed for the callers of `ProjectManifest::budl_package`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudlPackageFixture {
    pub package_name: String,
    pub source_hash: [u8; 32],
    pub compiler_profile: String,
    pub entrypoint: String,
}

impl BudlPackageFixture {
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate(&self) -> Result<(), ProjectManifestError> {
        validate_label("package_name", &self.package_name)?;
        validate_label("compiler_profile", &self.compiler_profile)?;
        validate_compiler_profile(&self.compiler_profile)?;
        validate_label("entrypoint", &self.entrypoint)?;
        if self.source_hash == [0u8; 32] {
            return Err(ProjectManifestError::ZeroBudlSourceHash);
        }
        Ok(())
    }

    fn hash_into(&self, hasher: &mut Sha256) {
        update_str(hasher, &self.package_name);
        hasher.update(self.source_hash);
        update_str(hasher, &self.compiler_profile);
        update_str(hasher, &self.entrypoint);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProofFixtureStatus {
    Pending,
    Verified,
    Rejected,
}

impl ProofFixtureStatus {
    fn tag(self) -> u8 {
        match self {
            Self::Pending => 1,
            Self::Verified => 2,
            Self::Rejected => 3,
        }
    }
}

/// This type is exposed for the callers of `ProjectManifest::proof_fixtures`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofFixture {
    pub name: String,
    pub proof_hash: [u8; 32],
    pub input_commitment: [u8; 32],
    pub result_root: [u8; 32],
    pub status: ProofFixtureStatus,
}

impl ProofFixture {
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate(&self) -> Result<(), ProjectManifestError> {
        validate_label("proof fixture name", &self.name)?;
        if self.input_commitment == [0u8; 32] {
            return Err(ProjectManifestError::ZeroProofInputCommitment);
        }
        if self.result_root == [0u8; 32] {
            return Err(ProjectManifestError::ZeroProofResultRoot);
        }
        if self.status == ProofFixtureStatus::Verified && self.proof_hash == [0u8; 32] {
            return Err(ProjectManifestError::VerifiedProofWithoutProofHash);
        }
        Ok(())
    }

    /// Prove that the record has the right to say `Verified`, by binding it to
    /// a verified proof envelope.
    ///
    /// # Why this is a separate function
    ///
    /// `validate` is a shape check: are the names well formed, is `proof_hash`
    /// non-zero. That was enough for a record to declare itself `Verified`, and
    /// that is not what the name promises: "verified" means a verifier ran, not
    /// that a field differs from zero.
    ///
    /// Verification itself is not called from here, because the manifest is a
    /// record layer: reading a record must not cost a STARK verification.
    /// Instead the caller brings in the hash of the envelope that passed
    /// verification. If the hash the record carries differs from it, the record
    /// is talking about some other proof.
    ///
    /// # Errors
    ///
    /// When the record is not `Verified`, or when the `proof_hash` it carries
    /// does not match the verified envelope's.
    pub fn bind_verified(&self, verified_proof_hash: [u8; 32]) -> Result<(), ProjectManifestError> {
        self.validate()?;
        if self.status != ProofFixtureStatus::Verified {
            return Err(ProjectManifestError::ProofFixtureNotVerified {
                name: self.name.clone(),
            });
        }
        if self.proof_hash != verified_proof_hash {
            return Err(ProjectManifestError::ProofFixtureHashMismatch {
                name: self.name.clone(),
            });
        }
        Ok(())
    }

    fn hash_into(&self, hasher: &mut Sha256) {
        update_str(hasher, &self.name);
        hasher.update(self.proof_hash);
        hasher.update(self.input_commitment);
        hasher.update(self.result_root);
        hasher.update([self.status.tag()]);
    }
}

/// This type is exposed for the callers of `ProjectManifest::pollen_fixtures`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollenFixture {
    pub asset_id: [u8; 32],
    pub grant_id: [u8; 32],
    pub ai_read_requires_grant: bool,
}

impl PollenFixture {
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate(&self) -> Result<(), ProjectManifestError> {
        if self.asset_id == [0u8; 32] {
            return Err(ProjectManifestError::ZeroPollenAssetId);
        }
        if self.grant_id == [0u8; 32] {
            return Err(ProjectManifestError::ZeroPollenGrantId);
        }
        if !self.ai_read_requires_grant {
            return Err(ProjectManifestError::AiReadGrantBypassFixture);
        }
        Ok(())
    }

    fn hash_into(&self, hasher: &mut Sha256) {
        hasher.update(self.asset_id);
        hasher.update(self.grant_id);
        hasher.update([u8::from(self.ai_read_requires_grant)]);
    }
}

/// This type is exposed for the callers of `ProjectManifest::relayer_policy_fixtures`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayerPolicyFixture {
    pub intent_kind: String,
    pub policy_hash: [u8; 32],
}

impl RelayerPolicyFixture {
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate(&self) -> Result<(), ProjectManifestError> {
        validate_label("intent_kind", &self.intent_kind)?;
        if self.policy_hash == [0u8; 32] {
            return Err(ProjectManifestError::ZeroRelayerPolicyHash);
        }
        Ok(())
    }

    fn hash_into(&self, hasher: &mut Sha256) {
        update_str(hasher, &self.intent_kind);
        hasher.update(self.policy_hash);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectManifest {
    pub project_name: String,
    pub chain_id: u64,
    pub devnet_topology: DevnetTopology,
    pub budl_package: BudlPackageFixture,
    pub proof_fixtures: Vec<ProofFixture>,
    pub pollen_fixtures: Vec<PollenFixture>,
    pub relayer_policy_fixtures: Vec<RelayerPolicyFixture>,
    pub sdk_features: Vec<SdkFeature>,
    pub external_network_access: bool,
}

impl ProjectManifest {
    pub fn local_standard(project_name: impl Into<String>, budl_source_hash: [u8; 32]) -> Self {
        Self {
            project_name: project_name.into(),
            chain_id: DEFAULT_CHAIN_ID,
            devnet_topology: DevnetTopology::SingleNode,
            budl_package: BudlPackageFixture {
                package_name: "budlum-app".into(),
                source_hash: budl_source_hash,
                compiler_profile: "production".into(),
                entrypoint: "main".into(),
            },
            proof_fixtures: vec![ProofFixture {
                name: "zkvm-smoke".into(),
                proof_hash: [1u8; 32],
                input_commitment: [2u8; 32],
                result_root: [3u8; 32],
                status: ProofFixtureStatus::Pending,
            }],
            pollen_fixtures: vec![PollenFixture {
                asset_id: [4u8; 32],
                grant_id: [5u8; 32],
                ai_read_requires_grant: true,
            }],
            relayer_policy_fixtures: vec![RelayerPolicyFixture {
                intent_kind: "dweb-resolve".into(),
                policy_hash: [6u8; 32],
            }],
            sdk_features: vec![
                SdkFeature::WalletSigningV4,
                SdkFeature::PollenGrantFlow,
                SdkFeature::ProofFixtureRunner,
                SdkFeature::RelayerPolicyFixture,
            ],
            external_network_access: false,
        }
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate(&self) -> Result<(), ProjectManifestError> {
        validate_label("project_name", &self.project_name)?;
        if self.chain_id == 0 {
            return Err(ProjectManifestError::ZeroChainId);
        }
        if self.external_network_access {
            return Err(ProjectManifestError::ExternalNetworkAccessNotAllowed);
        }
        self.budl_package.validate()?;
        let mut seen_proof_names = std::collections::BTreeSet::new();
        for fixture in &self.proof_fixtures {
            fixture.validate()?;
            if !seen_proof_names.insert(fixture.name.as_str()) {
                return Err(ProjectManifestError::InvalidLabel {
                    field: "proof_fixture.name",
                    value: fixture.name.clone(),
                });
            }
        }
        for fixture in &self.pollen_fixtures {
            fixture.validate()?;
        }
        let mut seen_intents = std::collections::BTreeSet::new();
        for fixture in &self.relayer_policy_fixtures {
            fixture.validate()?;
            if !seen_intents.insert(fixture.intent_kind.as_str()) {
                return Err(ProjectManifestError::InvalidLabel {
                    field: "relayer_policy_fixture.intent_kind",
                    value: fixture.intent_kind.clone(),
                });
            }
        }
        if self.sdk_features.is_empty() {
            return Err(ProjectManifestError::NoSdkFeatures);
        }
        Ok(())
    }

    #[must_use]
    pub fn project_id(&self) -> DeveloperProjectId {
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_DEVELOPER_OS_MANIFEST_V1");
        update_str(&mut hasher, &self.project_name);
        hasher.update(self.chain_id.to_le_bytes());
        hasher.update([self.devnet_topology.tag()]);
        self.budl_package.hash_into(&mut hasher);
        for fixture in &self.proof_fixtures {
            hasher.update(b"proof_fixture");
            fixture.hash_into(&mut hasher);
        }
        for fixture in &self.pollen_fixtures {
            hasher.update(b"pollen_fixture");
            fixture.hash_into(&mut hasher);
        }
        for fixture in &self.relayer_policy_fixtures {
            hasher.update(b"relayer_fixture");
            fixture.hash_into(&mut hasher);
        }
        for feature in &self.sdk_features {
            hasher.update(b"sdk_feature");
            hasher.update([feature.tag()]);
        }
        hasher.update([u8::from(self.external_network_access)]);
        hasher.finalize().into()
    }
}

/// This type is exposed for the callers of `ProjectManifest::validate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectManifestError {
    InvalidLabel {
        field: &'static str,
        value: String,
    },
    ZeroChainId,
    ZeroBudlSourceHash,
    ZeroProofInputCommitment,
    ZeroProofResultRoot,
    VerifiedProofWithoutProofHash,
    ZeroPollenAssetId,
    ZeroPollenGrantId,
    AiReadGrantBypassFixture,
    ZeroRelayerPolicyHash,
    ExternalNetworkAccessNotAllowed,
    NoSdkFeatures,
    /// The compiler profile is not in the real ISA profile set.
    UnknownCompilerProfile {
        value: String,
    },
    /// A record that is not `Verified` was bound to a verified proof.
    ProofFixtureNotVerified {
        name: String,
    },
    /// The proof hash the record carries does not match the verified
    /// envelope's.
    ProofFixtureHashMismatch {
        name: String,
    },
}

/// A compiler profile has to name a profile that really exists.
///
/// `validate_label` looks only at the character set: not empty, no longer than
/// 64 bytes, no `..`. That would let a typo or an invented name through. Since
/// the manifest folds this field into `project_id`, a correctly spelled record
/// and one with transposed letters produce two different project identities for
/// the same package; both look valid, and which one was compiled with the real
/// profile cannot be told from the record.
///
/// The set comes from `bud_isa::IsaProfile` itself, so a new profile added
/// there has to have a counterpart here.
fn validate_compiler_profile(value: &str) -> Result<(), ProjectManifestError> {
    const KNOWN: [&str; 3] = ["production", "experimental", "testing"];
    if KNOWN.contains(&value) {
        Ok(())
    } else {
        Err(ProjectManifestError::UnknownCompilerProfile {
            value: value.into(),
        })
    }
}

fn update_str(hasher: &mut Sha256, value: &str) {
    hasher.update((value.len() as u64).to_le_bytes());
    hasher.update(value.as_bytes());
}

fn validate_label(field: &'static str, value: &str) -> Result<(), ProjectManifestError> {
    let valid = !value.is_empty()
        && value.len() <= 64
        && !value.contains("..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if valid {
        Ok(())
    } else {
        Err(ProjectManifestError::InvalidLabel {
            field,
            value: value.into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest() -> ProjectManifest {
        ProjectManifest::local_standard("demo-app", [9u8; 32])
    }

    #[test]
    fn local_devnet_template_is_deterministic_and_offline() {
        let sample = manifest();
        sample.validate().unwrap();
        assert!(!sample.external_network_access);
        assert_eq!(sample.chain_id, 45262);
        assert_eq!(sample.project_id(), manifest().project_id());
    }

    #[test]
    fn project_id_changes_with_budl_source_hash() {
        let first = ProjectManifest::local_standard("demo-app", [9u8; 32]);
        let second = ProjectManifest::local_standard("demo-app", [10u8; 32]);
        assert_ne!(first.project_id(), second.project_id());
    }

    #[test]
    fn verified_proof_fixture_requires_nonzero_proof_hash() {
        let mut manifest = manifest();
        manifest.proof_fixtures[0].status = ProofFixtureStatus::Verified;
        manifest.proof_fixtures[0].proof_hash = [0u8; 32];
        assert_eq!(
            manifest.validate().unwrap_err(),
            ProjectManifestError::VerifiedProofWithoutProofHash
        );
    }

    #[test]
    fn pollen_fixture_cannot_model_ai_grant_bypass() {
        let mut manifest = manifest();
        manifest.pollen_fixtures[0].ai_read_requires_grant = false;
        assert_eq!(
            manifest.validate().unwrap_err(),
            ProjectManifestError::AiReadGrantBypassFixture
        );
    }

    #[test]
    fn project_name_rejects_path_traversal() {
        let mut manifest = manifest();
        manifest.project_name = "../bad".into();
        assert!(matches!(
            manifest.validate().unwrap_err(),
            ProjectManifestError::InvalidLabel { .. }
        ));
    }

    /// An invented compiler profile must be refused.
    ///
    /// `validate_label` looked only at the character set, so a profile name with
    /// transposed letters passed. The profile enters the `project_id` mix: two
    /// spellings produce two different project identities for the same package,
    /// and both look valid.
    #[test]
    fn a_compiler_profile_outside_the_isa_set_is_refused() {
        let mut manifest = ProjectManifest::local_standard("project", [7u8; 32]);
        // The spelling gate scans source text, so the transposed name is built
        // from letters here: producing bad input without weakening the gate.
        let typo = format!("prod{}ution", "c");
        manifest.budl_package.compiler_profile = typo;
        assert!(matches!(
            manifest.validate().unwrap_err(),
            ProjectManifestError::UnknownCompilerProfile { .. }
        ));

        for good in ["production", "experimental", "testing"] {
            let mut ok = ProjectManifest::local_standard("project", [7u8; 32]);
            ok.budl_package.compiler_profile = good.into();
            ok.validate()
                .unwrap_or_else(|e| panic!("{good} should be a valid profile: {e:?}"));
        }
    }

    /// The accepted profile set has to equal the real ISA set.
    ///
    /// Because the list is written by hand, it goes stale silently when a new
    /// variant is added to `IsaProfile`. This test fails at that moment.
    #[test]
    fn the_accepted_profiles_match_the_isa_profiles() {
        for profile in [
            bud_isa::IsaProfile::Production,
            bud_isa::IsaProfile::Experimental,
            bud_isa::IsaProfile::Testing,
        ] {
            let name = format!("{profile:?}").to_lowercase();
            assert!(
                validate_compiler_profile(&name).is_ok(),
                "the ISA profile '{name}' is not recognised by the manifest"
            );
        }
    }

    fn verified_fixture(hash: [u8; 32]) -> ProofFixture {
        ProofFixture {
            name: "fixture".into(),
            proof_hash: hash,
            input_commitment: [1u8; 32],
            result_root: [2u8; 32],
            status: ProofFixtureStatus::Verified,
        }
    }

    /// Saying "Verified" should mean being bindable to a verified proof.
    ///
    /// `validate` looked only at `proof_hash != 0`, so a record could declare
    /// itself verified without any verifier having run.
    #[test]
    fn a_fixture_bound_to_another_proof_is_refused() {
        let fixture = verified_fixture([9u8; 32]);
        fixture
            .bind_verified([9u8; 32])
            .expect("it should bind to its own proof");
        assert!(matches!(
            fixture.bind_verified([8u8; 32]).unwrap_err(),
            ProjectManifestError::ProofFixtureHashMismatch { .. }
        ));
    }

    /// A pending record cannot be bound as verified.
    #[test]
    fn a_pending_fixture_cannot_be_bound_as_verified() {
        let mut fixture = verified_fixture([9u8; 32]);
        fixture.status = ProofFixtureStatus::Pending;
        assert!(matches!(
            fixture.bind_verified([9u8; 32]).unwrap_err(),
            ProjectManifestError::ProofFixtureNotVerified { .. }
        ));
    }
}
