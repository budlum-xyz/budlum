//! The `PoA` participant onboarding test matrix.
//!
//! It covers the full lifecycle of the
//! [`crate::registry::poa_onboarding::PoAOnboarding`] module, the whitelist
//! requirement, the KYC expiry behaviour
//! and the decision audit trail.
//!
//! These tests are NOT part of the `cargo test --lib poa_isolation` gate,
//! because their names do not contain `poa_isolation`; they run in the general
//! lib test suite. The isolation seal was added to the eighth test in
//! `src/tests/poa_isolation.rs`.

#[cfg(test)]
mod tests {
    use crate::core::address::Address;

    use crate::registry::poa_onboarding::{OnboardingDecision, PoAOnboarding};

    const DOMAIN: u32 = 3;

    fn addr(b: u8) -> Address {
        Address::from([b; 32])
    }

    fn kyc(b: u8) -> [u8; 32] {
        [b; 32]
    }

    /// A helper: it returns an onboarding set up with one admin and a single
    /// approved membership.
    fn onboarded(admin: Address, member: Address, horizon: u64) -> PoAOnboarding {
        let mut poa = PoAOnboarding::new();
        poa.add_admin(DOMAIN, admin);
        poa.submit_application(DOMAIN, member, kyc(1), 0).unwrap();
        poa.approve(DOMAIN, admin, member, 0, horizon).unwrap();
        poa
    }

    /// 1. The full lifecycle: application (NOT authorized), approval (on the
    ///    whitelist), revocation (off the whitelist). The decision audit trail
    ///    carries 3 events.
    #[test]
    fn full_onboarding_lifecycle_and_audit() {
        let admin = addr(0xAD);
        let member = addr(0xAA);
        let mut poa = PoAOnboarding::new();
        poa.add_admin(DOMAIN, admin);

        // The application: not authorized yet.
        poa.submit_application(DOMAIN, member, kyc(1), 10).unwrap();
        assert!(!poa.whitelist(DOMAIN, 10).contains(&member));

        // Approval: the member is on the whitelist
        poa.approve(DOMAIN, admin, member, 20, 1_000).unwrap();
        assert!(poa.whitelist(DOMAIN, 20).contains(&member));

        // Revocation: off the whitelist.
        poa.revoke(DOMAIN, admin, member, 30, "offboarding")
            .unwrap();
        assert!(!poa.whitelist(DOMAIN, 30).contains(&member));

        // The audit trail: Submitted, Approved and Revoked, in order.
        let log = poa.audit_log();
        assert_eq!(log.len(), 3);
        assert!(matches!(
            log[0].decision,
            OnboardingDecision::Submitted { .. }
        ));
        assert!(matches!(
            log[1].decision,
            OnboardingDecision::Approved { .. }
        ));
        assert!(matches!(
            log[2].decision,
            OnboardingDecision::Revoked { .. }
        ));
        assert_eq!(log[0].actor, member); // the candidate who applied
        assert_eq!(log[1].actor, admin);
        assert_eq!(log[2].actor, admin);
    }

    /// 2. The whitelist contains only Approved members; Pending, Rejected and
    ///    Revoked are excluded.
    #[test]
    fn whitelist_excludes_pending_rejected_revoked() {
        let admin = addr(0xAD);
        let mut poa = PoAOnboarding::new();
        poa.add_admin(DOMAIN, admin);

        let pending = addr(1);
        let rejected = addr(2);
        let revoked = addr(3);

        poa.submit_application(DOMAIN, pending, kyc(1), 0).unwrap();

        poa.submit_application(DOMAIN, rejected, kyc(2), 0).unwrap();
        poa.reject(DOMAIN, admin, rejected, 0, "bad dossier")
            .unwrap();

        poa.submit_application(DOMAIN, revoked, kyc(3), 0).unwrap();
        poa.approve(DOMAIN, admin, revoked, 0, 1_000).unwrap();
        poa.revoke(DOMAIN, admin, revoked, 0, "compliance").unwrap();

        let wl = poa.whitelist(DOMAIN, 0);
        assert!(wl.is_empty(), "no Approved member ⇒ empty whitelist");
        assert!(!wl.contains(&pending));
        assert!(!wl.contains(&rejected));
        assert!(!wl.contains(&revoked));
    }

    /// 3. KYC expiry: once the horizon passes, the member drops off the
    ///    whitelist and a `KycExpired` event is added to the audit trail once.
    #[test]
    fn kyc_expiry_drops_member_from_whitelist() {
        let admin = addr(0xAD);
        let member = addr(0xAA);
        let mut poa = onboarded(admin, member, 100);

        // Horizon=100 → still authorised at block 100 (now_block > expiry refuses)
        assert!(poa.whitelist(DOMAIN, 100).contains(&member));
        // It expired at block 101 and dropped off.
        assert!(!poa.whitelist(DOMAIN, 101).contains(&member));

        // The expiry was written into the audit trail once.
        let expired_count = poa
            .audit_log()
            .iter()
            .filter(|e| matches!(e.decision, OnboardingDecision::KycExpired { .. }))
            .count();
        assert_eq!(expired_count, 1, "expiry should be logged exactly once");

        // The underlying registry state is still Approved: the administrative
        // state did not change.
        assert!(poa.registry().is_authorized(DOMAIN, &member));
    }

    /// 4. Renewing the KYC after expiry puts the member back on the whitelist.
    #[test]
    fn renew_kyc_restores_membership() {
        let admin = addr(0xAD);
        let member = addr(0xAA);
        let mut poa = onboarded(admin, member, 100);

        assert!(poa.whitelist(DOMAIN, 100).contains(&member));
        assert!(!poa.whitelist(DOMAIN, 101).contains(&member));

        // A fresh KYC gives a new horizon.
        poa.renew_kyc(DOMAIN, admin, member, kyc(2), 200, 100)
            .unwrap();
        assert!(poa.whitelist(DOMAIN, 250).contains(&member));
        assert!(!poa.whitelist(DOMAIN, 301).contains(&member));

        // The RenewedKyc audit event is present.
        let renewed = poa
            .audit_log()
            .iter()
            .any(|e| matches!(e.decision, OnboardingDecision::RenewedKyc { .. }));
        assert!(renewed);
    }

    /// 5. The consensus-style requirement gate: if contains is false the
    ///    operation is refused.
    #[test]
    fn whitelist_enforcement_gate_rejects_unauthorized() {
        let admin = addr(0xAD);
        let member = addr(0xAA);
        let impostor = addr(0xCC);
        let mut poa = onboarded(admin, member, 1_000);

        let wl = poa.whitelist(DOMAIN, 5);

        // The gate: a whitelisted member may act, an unpermitted one may not.
        fn consensus_gate(
            wl: &crate::registry::poa_onboarding::PoAWhitelist,
            who: &Address,
        ) -> Result<(), &'static str> {
            if wl.contains(who) {
                Ok(())
            } else {
                Err("account not authorized to produce blocks in PoA domain")
            }
        }

        assert!(consensus_gate(&wl, &member).is_ok());
        assert!(consensus_gate(&wl, &impostor).is_err());
        assert!(
            consensus_gate(&wl, &admin).is_err(),
            "admin authority ≠ block production authority"
        );
    }

    /// 6. The audit trail is append-only and ordered by block, and every event
    ///    carries its own fields.
    #[test]
    fn audit_trail_is_append_only_and_ordered() {
        let admin = addr(0xAD);
        let a = addr(1);
        let b = addr(2);
        let mut poa = PoAOnboarding::new();
        poa.add_admin(DOMAIN, admin);

        poa.submit_application(DOMAIN, a, kyc(1), 1).unwrap();
        poa.submit_application(DOMAIN, b, kyc(2), 2).unwrap();
        poa.approve(DOMAIN, admin, a, 3, 500).unwrap();
        poa.reject(DOMAIN, admin, b, 4, "no").unwrap();

        let log = poa.audit_log();
        assert_eq!(log.len(), 4);
        // The block numbers increase monotonically.
        let blocks: Vec<u64> = log.iter().map(|e| e.at_block).collect();
        assert_eq!(blocks, vec![1, 2, 3, 4]);
        // The domain is the same in every event.
        assert!(log.iter().all(|e| e.domain == DOMAIN));
    }

    /// 7. Every onboarding action by an unauthorized (non-admin) caller has to
    ///    return an error AND add nothing to the audit trail.
    #[test]
    fn non_admin_actions_fail_and_leave_no_audit_trace() {
        let admin = addr(0xAD);
        let member = addr(0xAA);
        let nobody = addr(0x99);
        let mut poa = PoAOnboarding::new();
        poa.add_admin(DOMAIN, admin);
        poa.submit_application(DOMAIN, member, kyc(1), 0).unwrap();

        let baseline = poa.audit_log().len();

        // Nobody can approve
        assert!(poa.approve(DOMAIN, nobody, member, 0, 100).is_err());
        assert!(poa.reject(DOMAIN, nobody, member, 0, "x").is_err());
        assert!(poa.revoke(DOMAIN, nobody, member, 0, "y").is_err());

        // No audit event was added.
        assert_eq!(poa.audit_log().len(), baseline);
        // Still unauthorized
        assert!(!poa.whitelist(DOMAIN, 0).contains(&member));
    }
}

/// What an application costs whoever sends it, through the executor.
mod application_deposit {
    use crate::core::account::AccountState;
    use crate::core::address::Address;
    use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};
    use crate::execution::executor::Executor;
    use crate::registry::poa_onboarding::PoAOnboardingTx;
    use crate::tokenomics::pool_deposit::{policy_of, SharedPool};
    use crate::tokenomics::BUD_UNIT;

    const DOMAIN: u32 = 9;
    const HELD: u64 = 10 * BUD_UNIT;
    const ADMIN: Address = Address([0xAD; 32]);
    const APPLICANT: Address = Address([0x11; 32]);

    fn deposit() -> u64 {
        policy_of(SharedPool::MembershipApplication).deposit
    }

    fn hub() -> AccountState {
        let mut state = AccountState::new();
        state.add_balance(&ADMIN, HELD);
        state.add_balance(&APPLICANT, HELD);
        state.poa_onboarding.add_admin(DOMAIN, ADMIN);
        state
    }

    fn send(state: &mut AccountState, from: Address, body: PoAOnboardingTx) -> Result<(), String> {
        let tx = Transaction::new_with_chain_id(
            from,
            Address::zero(),
            0,
            1,
            state.get_nonce(&from),
            vec![],
            DEFAULT_CHAIN_ID,
            TransactionType::PoaOnboarding(body),
        );
        Executor::apply_transaction_checked(state, &tx).map_err(|e| e.code().to_string())
    }

    fn apply_for(state: &mut AccountState, dossier: u8) -> Result<(), String> {
        let body = PoAOnboardingTx::SubmitApplication {
            domain: DOMAIN,
            kyc_commitment: [dossier; 32],
        };
        send(state, APPLICANT, body)
    }

    /// What the applicant holds beside the fees of its transactions.
    fn holds(state: &AccountState) -> u64 {
        state.get_balance(&APPLICANT) + state.get_nonce(&APPLICANT)
    }

    #[test]
    fn a_waiting_application_locks_a_deposit_until_it_is_decided_or_taken_back() {
        let approve = PoAOnboardingTx::Approve {
            domain: DOMAIN,
            member: APPLICANT,
            validity_horizon: 100,
        };
        let reject = PoAOnboardingTx::Reject {
            domain: DOMAIN,
            member: APPLICANT,
            reason: "late".into(),
        };
        let withdraw = PoAOnboardingTx::Withdraw { domain: DOMAIN };
        for (who, ends) in [(ADMIN, approve), (ADMIN, reject), (APPLICANT, withdraw)] {
            let mut state = hub();
            let committed = state.total_bud_committed();
            apply_for(&mut state, 1).expect("an application");
            assert_eq!(holds(&state), HELD - deposit());
            assert_eq!(state.total_pool_deposit_supply(), u128::from(deposit()));

            send(&mut state, who, ends.clone()).expect("the application ends");
            assert_eq!(holds(&state), HELD, "{ends:?}");
            assert_eq!(state.total_pool_deposit_supply(), 0);
            let fees = u128::from(state.get_nonce(&APPLICANT) + state.get_nonce(&ADMIN));
            assert_eq!(state.total_bud_committed() + fees, committed);
        }
    }

    /// 4,096 applications close a domain's table to everybody else. At a flat
    /// price that costs 4,096 BUD, and all of it comes back.
    #[test]
    fn a_crowded_domain_asks_each_new_applicant_for_more() {
        let mut state = hub();
        state.add_balance(&APPLICANT, 1_000 * BUD_UNIT);
        let held = holds(&state);
        for n in 0..4_000u32 {
            let mut crowd = [0x22; 32];
            crowd[..4].copy_from_slice(&n.to_le_bytes());
            state
                .poa_onboarding
                .submit_application(DOMAIN, Address(crowd), [1; 32], 0)
                .expect("a waiting application");
        }
        apply_for(&mut state, 1).expect("there is room left");
        let locked = held - holds(&state);
        assert!(locked > 100 * deposit(), "{locked}");
        // What it locked is what it gets back, whatever the table asks now.
        send(
            &mut state,
            APPLICANT,
            PoAOnboardingTx::Withdraw { domain: DOMAIN },
        )
        .expect("taken back");
        assert_eq!(holds(&state), held);
    }

    #[test]
    fn an_application_nobody_can_pay_for_takes_no_place() {
        let mut state = hub();
        state.get_or_create(&APPLICANT).balance = deposit();
        assert_eq!(
            apply_for(&mut state, 1),
            Err("poa_application_deposit".to_string()),
            "the deposit fits, the fee beside it does not"
        );
    }

    #[test]
    fn only_a_waiting_application_can_be_taken_back() {
        let withdraw = PoAOnboardingTx::Withdraw { domain: DOMAIN };
        let refused = Err("poa_onboarding_tx_failed".to_string());
        let mut state = hub();
        assert_eq!(send(&mut state, APPLICANT, withdraw.clone()), refused);

        apply_for(&mut state, 1).expect("an application");
        let approve = PoAOnboardingTx::Approve {
            domain: DOMAIN,
            member: APPLICANT,
            validity_horizon: 100,
        };
        send(&mut state, ADMIN, approve).expect("approved");
        assert_eq!(send(&mut state, APPLICANT, withdraw.clone()), refused);

        // The new dossier of a revoked account takes no new place: it locks
        // nothing, and taking it back would wipe the revocation.
        let revoke = PoAOnboardingTx::Revoke {
            domain: DOMAIN,
            member: APPLICANT,
            reason: "left".into(),
        };
        send(&mut state, ADMIN, revoke).expect("revoked");
        apply_for(&mut state, 2).expect("a new dossier");
        assert_eq!(holds(&state), HELD);
        assert_eq!(send(&mut state, APPLICANT, withdraw), refused);
    }

    /// An application stands in one domain: its deposit does not leave with
    /// another domain whose number begins the same way.
    #[test]
    fn a_domain_that_leaves_gives_back_the_deposits_of_its_own_applications() {
        let mut state = hub();
        apply_for(&mut state, 1).expect("an application");
        for gone in [DOMAIN + 1, 90, 91] {
            state.release_application_deposits(gone);
        }
        assert_eq!(holds(&state), HELD - deposit());
        state.poa_onboarding.forget_domain(DOMAIN);
        state.release_application_deposits(DOMAIN);
        assert_eq!(holds(&state), HELD);
    }
}
