//! Governance voting bounds: saturating windows, pre-start and zero-stake
//! votes, empty decision lanes, and proposal submission checks.

use budlum_core::core::address::Address;
use budlum_core::core::governance::{
    GovernanceState, LaneTotals, Proposal, ProposalStatus, ProposalType,
};

#[test]
fn proposal_refuses_zero_stake_pre_start_votes_and_zero_quorum_finalization() {
    // 1. Overflowing start_epoch + duration in Proposal::new must saturate instead of panicking.
    let p_sat = Proposal::new(
        1,
        Address::from([0x11; 32]),
        ProposalType::ChangeBlockReward(0),
        u64::MAX - 2,
        10,
    );
    assert_eq!(p_sat.end_epoch, u64::MAX);

    // 2. Pre-start voting (current_epoch < start_epoch) and zero-stake voting must fail closed.
    let mut prop = Proposal::new(
        2,
        Address::from([0x11; 32]),
        ProposalType::ChangeBlockReward(0),
        10,
        20,
    );
    assert!(
        prop.cast_vote(Address::from([0x22; 32]), 1_000, 0, true, 9)
            .is_err(),
        "vote cast before start_epoch must be refused"
    );
    assert!(
        prop.cast_vote(Address::from([0x22; 32]), 0, 0, true, 10)
            .is_err(),
        "zero-stake vote must be refused to prevent map-bloat and slot-locking"
    );

    // 3. Finalizing against empty decision lanes must fail closed, never pass.
    prop.cast_vote(Address::from([0x33; 32]), 100, 0, true, 12)
        .expect("valid stake vote in active window");
    let mut empty_lanes = prop;
    empty_lanes.finalize(
        LaneTotals {
            lane_a: 0,
            lane_b: 0,
        },
        30,
    );
    assert_eq!(
        empty_lanes.status,
        ProposalStatus::Failed,
        "empty decision lanes must never pass a governance proposal"
    );
}

#[test]
fn governance_state_refuses_zero_proposer_and_malformed_poa_compliance_proposals() {
    let mut gov = GovernanceState::default();
    assert!(
        gov.create_proposal(Address::zero(), ProposalType::ChangeBlockReward(0), 10, 1,)
            .is_err(),
        "zero-address proposer must be refused"
    );

    let proposer = Address::from([0x55; 32]);
    assert!(
        gov.create_proposal(
            proposer,
            ProposalType::VerifyHubApp {
                app_id: 1,
                developer: Address::zero(),
                manifest_id: None,
                website_url_hash: [0x99; 32],
            },
            10,
            1,
        )
        .is_err(),
        "VerifyHubApp with zero developer must be refused at submission"
    );
    assert!(
        gov.create_proposal(
            proposer,
            ProposalType::FreezePoaAccount {
                domain_id: 0,
                admin: Address::from([0x01; 32]),
                address: Address::from([0x02; 32]),
                reason_hash: [0xAB; 32],
            },
            10,
            1,
        )
        .is_err(),
        "PoA compliance proposal targeting domain_id 0 must be refused at submission"
    );
    assert!(
        gov.create_proposal(
            proposer,
            ProposalType::FreezePoaAccount {
                domain_id: 7,
                admin: Address::from([0x01; 32]),
                address: Address::from([0x02; 32]),
                reason_hash: [0u8; 32],
            },
            10,
            1,
        )
        .is_err(),
        "PoA freeze proposal with all-zero reason_hash must be refused at submission"
    );
}
