//! Governance voting bounds: saturating windows, pre-start and zero-stake
//! votes, empty decision lanes, and proposal submission checks.

use budlum_core::core::address::Address;
use budlum_core::core::governance::{
    GovernanceState, LaneTotals, Proposal, ProposalStatus, ProposalType,
};
use std::collections::BTreeMap;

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

/// Every refusal here is paired with the same proposal carrying a valid value,
/// opened under the same epoch and duration, so a refusal for another reason
/// (a duration out of bounds, say) cannot pass for the one under test.
#[test]
fn governance_state_refuses_zero_proposer_and_malformed_poa_compliance_proposals() {
    let proposer = Address::from([0x55; 32]);
    let open = |from: Address, kind: ProposalType| {
        GovernanceState::default().open_proposal(from, kind, 10, 10, &BTreeMap::new())
    };
    assert!(
        open(Address::zero(), ProposalType::ChangeBlockReward(0)).is_err(),
        "zero-address proposer must be refused"
    );
    assert!(open(proposer, ProposalType::ChangeBlockReward(0)).is_ok());

    let verify_app = |developer: Address| ProposalType::VerifyHubApp {
        app_id: 1,
        developer,
        manifest_id: None,
        website_url_hash: [0x99; 32],
    };
    assert!(
        open(proposer, verify_app(Address::zero())).is_err(),
        "VerifyHubApp with zero developer must be refused at submission"
    );
    assert!(open(proposer, verify_app(Address::from([0x77; 32]))).is_ok());

    let freeze = |domain_id: u32, reason_hash: [u8; 32]| ProposalType::FreezePoaAccount {
        domain_id,
        admin: Address::from([0x01; 32]),
        address: Address::from([0x02; 32]),
        reason_hash,
    };
    assert!(
        open(proposer, freeze(0, [0xAB; 32])).is_err(),
        "PoA compliance proposal targeting domain_id 0 must be refused at submission"
    );
    assert!(
        open(proposer, freeze(7, [0u8; 32])).is_err(),
        "PoA freeze proposal with all-zero reason_hash must be refused at submission"
    );
    assert!(open(proposer, freeze(7, [0xAB; 32])).is_ok());
}
