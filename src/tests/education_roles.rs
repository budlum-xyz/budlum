//! Education domain participant roles: the industry sponsor and research
//! contributor seats bond through the same permissionless role door as every
//! other registry role.

#[cfg(test)]
fn test_addr_from_byte(byte: u8) -> crate::core::address::Address {
    let mut b = [0u8; 32];
    b[0] = byte;
    crate::core::address::Address::from(b)
}

use crate::education_domain::{ROLE_INDUSTRY_SPONSOR, ROLE_RESEARCH_CONTRIBUTOR};

#[test]
fn education_roles_are_distinct_registry_ids() {
    assert_ne!(ROLE_INDUSTRY_SPONSOR, ROLE_RESEARCH_CONTRIBUTOR);
    assert_eq!(ROLE_INDUSTRY_SPONSOR.value(), 12);
    for role in [ROLE_INDUSTRY_SPONSOR, ROLE_RESEARCH_CONTRIBUTOR] {
        assert_eq!(format!("{role}"), format!("role#{}", role.value()));
    }
    assert_eq!(ROLE_RESEARCH_CONTRIBUTOR.value(), 11);
}

#[test]
fn education_roles_bond_through_the_role_door() {
    let mut state = crate::core::account::AccountState::new();
    let sponsor = test_addr_from_byte(3u8);
    let contributor = test_addr_from_byte(4u8);
    let floor = state.registry.params().min_stake;
    state.add_balance(&sponsor, floor);
    state.add_balance(&contributor, floor);
    state
        .bond_role(&sponsor, ROLE_INDUSTRY_SPONSOR, floor)
        .expect("the sponsor seat bonds at the floor");
    state
        .bond_role(&contributor, ROLE_RESEARCH_CONTRIBUTOR, floor)
        .expect("the contributor seat bonds at the floor");
    assert!(state.registry.is_active(&sponsor, ROLE_INDUSTRY_SPONSOR));
    assert!(state
        .registry
        .is_active(&contributor, ROLE_RESEARCH_CONTRIBUTOR));
    assert_eq!(state.get_balance(&sponsor), 0);
    assert_eq!(state.get_balance(&contributor), 0);
}
