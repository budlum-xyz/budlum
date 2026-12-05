//! `DeEd` (src/deed) integration test - exercises the canonical manifest
//! Primitives and permissionless role vocabulary in the shared integration suite.
use crate::core::address::Address;
#[cfg(test)]
fn test_addr_from_byte(byte: u8) -> crate::core::address::Address {
    let mut b = [0u8; 32];
    b[0] = byte;
    crate::core::address::Address::from(b)
}

use crate::deed::{roles, ArtifactKind, Manifest, Visibility};
use crate::storage::bud3::ContentId;

#[test]
fn deed_manifest_validate_id_binding_and_roles() {
    let m = Manifest {
        contributor: test_addr_from_byte(7u8),
        content_id: ContentId::from_public_digest([8u8; 32], 0),
        artifact_kind: ArtifactKind::Research,
        visibility: Visibility::EducatorOnly,
        metadata_hash: [9u8; 32],
        created_at: 42,
    };
    assert!(m.validate().is_ok());
    let id = m.id();
    assert_eq!(id, m.id());
    let mut m2 = m.clone();
    m2.artifact_kind = ArtifactKind::Dataset;
    assert_ne!(m2.id(), id);
    let mut m3 = m.clone();
    m3.contributor = Address::zero();
    assert!(m3.validate().is_err());
    assert_ne!(roles::INDUSTRY_SPONSOR, roles::RESEARCH_CONTRIBUTOR);
    assert_eq!(roles::INDUSTRY_SPONSOR.value(), 10);
    assert_eq!(roles::RESEARCH_CONTRIBUTOR.value(), 11);
}

#[test]
fn deed_roles_bond_through_the_role_door() {
    let mut state = crate::core::account::AccountState::new();
    let sponsor = test_addr_from_byte(3u8);
    let floor = state.registry.params().min_stake;
    state.add_balance(&sponsor, floor);
    state
        .bond_role(&sponsor, roles::INDUSTRY_SPONSOR, floor)
        .expect("the DeEd sponsor seat bonds at the floor");
    assert!(state.registry.is_active(&sponsor, roles::INDUSTRY_SPONSOR));
    assert_eq!(state.get_balance(&sponsor), 0);
}
