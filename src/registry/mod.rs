//! Participation registries for Budlum, the consensus of consensuses.
//!
//! This module encodes the split between two deliberately
//! Separate membership models:
//!
//! * [`permissionless`] - the network-wide default for PoW/PoS/BFT domains.
//!   Anyone may join by staking; there is **no whitelist, approval or central
//!   Gate**. Security = stake + slashing. This is a generic, role-parameterised
//!   Primitive (see [`role`]) so future application layers can reuse it.
//!
//! * [`poa_membership`] - the isolated permissioned exception for the `PoA`
//!   Domain (institutional / regulated parties). Entry is by **KYC + approval**,
//!   Never by staking.
//!
//! The two are intentionally different types backed by different data
//! Structures. There is no shared code path between them, which is what keeps
//! The `PoA` domain's permissioned rules from leaking into the permissionless
//! Domains and vice-versa. The isolation is exercised by
//! `tests::permissionless`.

pub mod account_binding;
#[cfg(test)]
mod d4_merge_tests;
pub mod evidence;
pub mod handover;
pub mod identity;
pub mod identity_fill;
pub mod invalid_vote;
pub mod liveness;
pub mod params;
pub mod permissionless;
pub mod poa_compliance;
pub mod poa_membership;
pub mod poa_onboarding;
pub mod presence;
pub mod quarantine_ledger;
pub mod rehearsal;
pub mod role;
pub mod validator_profile;

#[cfg(test)]
pub use identity::execute_identity_tx;
pub use identity::{
    address_of_did, credential_id, did_of, disclosure_proof, execute_identity_tx_in,
    field_commitment, merkle_root, recovery_digest, verify_disclosure, CredentialCommitment,
    DisclosureProof, FieldCommitment, GuardianApproval, IdentityError, IdentityOp, IdentityRecord,
    IdentityRegistry, IdentityTx, MethodKind, StatementCheck, SubjectConsent, VerificationMethod,
};
// The signing-digest helpers have no production caller in this tree
// (idle-code policy: test-only, not shipped).
#[cfg(test)]
pub use identity::{credential_issue_digest, credential_revoke_digest};
#[cfg(test)]
pub use identity_fill::test_support;
pub use identity_fill::{
    build_presentation, check_receipt_at, template_slots, value_digest_of, FillError,
    PresentationReceipt, ReceiptEntry, SlotDisclosure,
};
pub use invalid_vote::InvalidVoteTracker;
pub use liveness::LivenessTracker;
pub use presence::{
    hours_to_epochs, sign_presence_signal, GossipIngestOutcome, PresenceAggregate, PresenceClass,
    PresenceDoubleSignEvidence, PresenceError, PresenceSignal, PresenceTracker,
    ValidatorPresenceState, MOBILE_SUSPENSION_HOURS,
};

pub use evidence::{EvidenceError, ProofProvenance, SlashingProof, SlashingReport};
pub use handover::{
    ChurnRunSummary, ChurnSimulator, HandoverCoordinator, RecoveryMode, CUSTODY_READ_TIMEOUT_MS,
};
pub use params::{ApplicationFeeSplit, RegistryParams};
#[cfg(test)]
pub(crate) use permissionless::MIN_REGISTRATION_STAKE;
pub use permissionless::{
    MemberStatus, PermissionlessRegistry, Registration, RegistryError, SlashOutcome,
    SlashingCondition,
};
pub use poa_compliance::{ComplianceDomainKind, PoaComplianceError, PoaComplianceRegistry};
pub use poa_membership::{
    KycCommitment, MembershipStatus, PoaMember, PoaMembershipError, PoaMembershipRegistry,
};
pub use poa_onboarding::{OnboardingDecision, OnboardingEvent, PoAOnboarding, PoAWhitelist};
pub use quarantine_ledger::{AlarmEntry, QuarantineEntry, QuarantineLedger, QuarantineReason};
pub use role::{roles, RoleId};
