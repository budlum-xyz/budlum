//! The education domain's two permissionless seats: they bond through the
//! role door at the registry floor and never share an id with a protocol role.

use crate::education_domain::{ROLE_INDUSTRY_SPONSOR, ROLE_RESEARCH_CONTRIBUTOR};
use crate::registry::role::roles as protocol;

fn test_addr_from_byte(byte: u8) -> crate::core::address::Address {
    let mut b = [0u8; 32];
    b[0] = byte;
    crate::core::address::Address::from(b)
}

#[test]
fn education_seats_have_their_own_ids() {
    assert_ne!(ROLE_INDUSTRY_SPONSOR, ROLE_RESEARCH_CONTRIBUTOR);
    assert_eq!(ROLE_INDUSTRY_SPONSOR.value(), 12);
    assert_eq!(ROLE_RESEARCH_CONTRIBUTOR.value(), 11);
}

#[test]
fn education_seats_bond_through_the_role_door() {
    let mut state = crate::core::account::AccountState::new();
    let floor = state.registry.params().min_stake;
    for (byte, seat) in [
        (3u8, ROLE_INDUSTRY_SPONSOR),
        (4u8, ROLE_RESEARCH_CONTRIBUTOR),
    ] {
        let member = test_addr_from_byte(byte);
        state.add_balance(&member, floor);
        state
            .bond_role(&member, seat, floor)
            .expect("an education seat bonds at the floor");
        assert!(state.registry.is_active(&member, seat));
        assert_eq!(state.get_balance(&member), 0);
    }
}

#[test]
fn an_education_seat_never_shares_an_id_with_a_protocol_role() {
    let protocol_roles = [
        protocol::VALIDATOR,
        protocol::VERIFIER,
        protocol::RELAYER,
        protocol::PROVER,
        protocol::STORAGE_OPERATOR,
        protocol::AI_VERIFIER,
        protocol::ATTESTER,
        protocol::AI_OPERATOR,
        protocol::CONTENT_VALIDATOR,
        protocol::WORK_VALIDATOR,
    ];
    for seat in [ROLE_INDUSTRY_SPONSOR, ROLE_RESEARCH_CONTRIBUTOR] {
        assert!(
            !protocol_roles.contains(&seat),
            "{seat} is also a protocol role"
        );
    }
}
