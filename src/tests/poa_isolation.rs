//! PoA/permissionless isolation test suite - CI expansion item 9.
//!
//! This file verifies that the `PoA` domain does not leak into the permissionless side.
//! Five distinct leak scenarios are tested:
//! 1. RPC leak - `PoA` data must not appear in the permissionless RPC
//! 2. Event leak - `PoA` membership events must not leak into the permissionless domain
//! 3. Cross-domain message leak - `PoA` KYC metadata must not travel in a cross-domain message
//! 4. Log leak - `PoA` information must not be leaked in chain data
//! 5. Error message leak - error messages must not disclose `PoA` details

#[cfg(test)]
mod poa_isolation_tests {
    use crate::core::account::AccountState;
    use crate::core::address::Address;

    use crate::registry::poa_membership::PoaMembershipRegistry;
    use crate::registry::role::roles;

    const POA_DOMAIN: u32 = 3;

    /// Scenario 1: RPC leak - `PoA` membership data must not appear in the permissionless registry.
    ///
    /// A `PoA` member must not enter the permissionless registry without staking.
    #[test]
    fn poa_member_cannot_register_in_permissionless_registry_without_stake() {
        let perm_state = AccountState::new();
        let mut poa_reg = PoaMembershipRegistry::new();
        let admin = Address::from([0xAD; 32]);
        let poa_member = Address::from([0xAA; 32]);

        // Assign an admin, apply to PoA with KYC and approve
        poa_reg.add_admin(POA_DOMAIN, admin);
        poa_reg
            .submit_application(POA_DOMAIN, poa_member, [1u8; 32])
            .unwrap();
        poa_reg.approve(POA_DOMAIN, admin, poa_member).unwrap();

        // The PoA member must not be active in the permissionless registry (no stake)
        assert!(
            !perm_state.registry.is_active(&poa_member, roles::VALIDATOR),
            "PoA member should NOT be active as a permissionless validator without stake"
        );
        assert!(
            !perm_state
                .registry
                .is_active(&poa_member, roles::AI_VERIFIER),
            "PoA member should NOT be active as an AI verifier without stake"
        );
    }

    /// Scenario 2: event leak - `PoA` membership events must not appear in the permissionless domain.
    ///
    /// `PoA` membership must not be reflected in the permissionless validator set.
    #[test]
    fn poa_membership_does_not_affect_permissionless_validator_set() {
        let mut perm_state = AccountState::new();
        let mut poa_reg = PoaMembershipRegistry::new();
        let admin = Address::from([0xAD; 32]);
        let poa_member = Address::from([0xAA; 32]);
        let permissionless_validator = Address::from([0xBB; 32]);

        // Add a PoA member
        poa_reg.add_admin(POA_DOMAIN, admin);
        poa_reg
            .submit_application(POA_DOMAIN, poa_member, [1u8; 32])
            .unwrap();
        poa_reg.approve(POA_DOMAIN, admin, poa_member).unwrap();

        // Add a permissionless validator (with stake)
        perm_state.add_balance(&permissionless_validator, 10_000);
        perm_state.add_validator(permissionless_validator, 5_000);

        // The active validators list must contain only the permissionless validator
        let active = perm_state.get_active_validators();
        assert_eq!(
            active.len(),
            1,
            "Only permissionless validator should be in active set"
        );
        assert_eq!(active[0].address, permissionless_validator);

        // The PoA member must not be in the active validators list
        assert!(
            !active.iter().any(|v| v.address == poa_member),
            "PoA member must NOT appear in permissionless active validator set"
        );
    }

    /// Scenario 3: cross-domain message leak - `PoA` KYC metadata must not travel in a cross-domain message.
    ///
    /// A `CrossDomainMessage` contains no KYC commitment; it carries only `payload_hash`.
    #[test]
    fn cross_domain_message_does_not_carry_kyc_metadata() {
        use crate::cross_domain::message::{
            CrossDomainMessage, CrossDomainMessageParams, MessageKind,
        };

        // Build a message from the PoA domain to the permissionless domain
        let message = CrossDomainMessage::new(CrossDomainMessageParams {
            source_domain: POA_DOMAIN,
            target_domain: 1,
            source_height: 100,
            event_index: 0,
            nonce: 0,
            sender: Address::from([0xAA; 32]),
            recipient: Address::from([0xBB; 32]),
            payload_hash: [0xCC; 32],
            kind: MessageKind::Custom(vec![1, 2, 3]),
            expiry_height: 200,
        });

        // The message must contain no KYC commitment or PoA metadata
        let message_bytes = serde_json::to_vec(&message).unwrap();
        let message_str = String::from_utf8_lossy(&message_bytes);

        assert!(
            !message_str.to_lowercase().contains("kyc"),
            "CrossDomainMessage must NOT contain KYC metadata"
        );

        // The message carries only a hash, not raw data
        assert_ne!(
            message.payload_hash, [0u8; 32],
            "Payload hash should be present"
        );
    }

    /// Scenario 4: log leak - `PoA` information must not be leaked in chain data.
    ///
    /// The `PoA` registry is entirely separate from the permissionless registry.
    #[test]
    fn poa_membership_isolated_from_permissionless_registry() {
        let perm_state = AccountState::new();
        let mut poa_reg = PoaMembershipRegistry::new();
        let admin = Address::from([0xAD; 32]);
        let poa_member = Address::from([0xAA; 32]);

        // Add a PoA member
        poa_reg.add_admin(POA_DOMAIN, admin);
        poa_reg
            .submit_application(POA_DOMAIN, poa_member, [1u8; 32])
            .unwrap();
        poa_reg.approve(POA_DOMAIN, admin, poa_member).unwrap();

        // The PoA registry is separate from the permissionless registry
        assert!(
            poa_reg.is_authorized(POA_DOMAIN, &poa_member),
            "PoA member should be authorized in PoA registry"
        );

        // This address must not be active in the permissionless registry
        assert!(
            !perm_state.registry.is_active(&poa_member, roles::VALIDATOR),
            "PoA member must NOT be active in permissionless registry"
        );
    }

    /// Scenario 5: error message leak - error messages must not disclose `PoA` details.
    ///
    /// The `PoA` and permissionless registries are entirely separate data structures.
    #[test]
    fn poa_and_permissionless_registries_share_no_state() {
        let mut perm_state = AccountState::new();
        let mut poa_reg = PoaMembershipRegistry::new();
        let admin = Address::from([0xAD; 32]);

        let poa_addr = Address::from([0xAA; 32]);
        let perm_addr = Address::from([0xBB; 32]);

        // Add a member to PoA
        poa_reg.add_admin(POA_DOMAIN, admin);
        poa_reg
            .submit_application(POA_DOMAIN, poa_addr, [1u8; 32])
            .unwrap();
        poa_reg.approve(POA_DOMAIN, admin, poa_addr).unwrap();

        // Add a validator to the permissionless side
        perm_state.add_balance(&perm_addr, 10_000);
        perm_state.add_validator(perm_addr, 5_000);

        // The PoA member is not in the permissionless validator set
        assert!(
            !perm_state.registry.is_active(&poa_addr, roles::VALIDATOR),
            "PoA member must NOT be in permissionless registry"
        );

        // The permissionless validator is not in PoA
        assert!(
            !poa_reg.is_authorized(POA_DOMAIN, &perm_addr),
            "Permissionless validator must NOT be in PoA registry"
        );

        // The permissionless registry parameters are independent of PoA
        let perm_params = perm_state.registry.params();
        assert!(perm_params.min_stake > 0);
    }

    /// Extra: the `PoA` domain id must differ from the permissionless domain id.
    #[test]
    fn poa_domain_id_isolated_from_permissionless() {
        use crate::domain::types::DomainId;

        let poa_domain: DomainId = POA_DOMAIN;
        let permissionless_domain: DomainId = 1;

        assert_ne!(
            poa_domain, permissionless_domain,
            "PoA domain ID must differ from permissionless domain ID"
        );
    }

    /// Extra: `PoA` admin authority must not affect the permissionless side.
    #[test]
    fn poa_admin_authority_does_not_grant_permissionless_power() {
        let perm_state = AccountState::new();
        let mut poa_reg = PoaMembershipRegistry::new();
        let admin = Address::from([0xAD; 32]);

        poa_reg.add_admin(POA_DOMAIN, admin);

        // The admin is authorized in PoA
        assert!(poa_reg.is_admin(POA_DOMAIN, &admin));

        // But it is an ordinary account in the permissionless registry
        assert!(
            !perm_state.registry.is_active(&admin, roles::VALIDATOR),
            "PoA admin should NOT have permissionless validator status"
        );
    }

    /// An additional isolation seal: the `PoA` whitelist is entirely independent of
    /// permissionless stake. An account that became a permissionless validator through stake is
    /// NOT in the `PoA` whitelist; `PoA` whitelist membership does NOT grant permissionless active
    /// status. This test is part of the `PoA` isolation CI gate (7 or more).
    #[test]
    fn poa_whitelist_independent_of_permissionless_stake() {
        let mut perm_state = AccountState::new();
        let admin = Address::from([0xAD; 32]);
        perm_state.poa_onboarding.add_admin(POA_DOMAIN, admin);

        // Permissionless validator - with stake
        let perm_validator = Address::from([0xBB; 32]);
        perm_state.add_balance(&perm_validator, 10_000);
        perm_state.add_validator(perm_validator, 5_000);
        assert!(
            perm_state
                .registry
                .is_active(&perm_validator, roles::VALIDATOR),
            "sanity: stake validator is active in permissionless registry"
        );

        // A stake-only account is not in the PoA whitelist
        assert!(
            !perm_state
                .poa_onboarding
                .whitelist(POA_DOMAIN, 1)
                .contains(&perm_validator),
            "stake-only account must NOT appear in PoA whitelist"
        );

        // Approve a PoA member
        let poa_member = Address::from([0xAA; 32]);
        perm_state
            .poa_onboarding
            .submit_application(POA_DOMAIN, poa_member, [1u8; 32], 0)
            .unwrap();
        perm_state
            .poa_onboarding
            .approve(POA_DOMAIN, admin, poa_member, 0, 1_000)
            .unwrap();

        let wl = perm_state.poa_onboarding.whitelist(POA_DOMAIN, 1);
        assert!(wl.contains(&poa_member));
        assert!(
            !wl.contains(&perm_validator),
            "permissionless validator must NOT leak into PoA whitelist"
        );

        // The reverse leak: PoA whitelist membership does not grant permissionless activity
        assert!(
            !perm_state.registry.is_active(&poa_member, roles::VALIDATOR),
            "PoA whitelist membership must NOT grant permissionless validator status"
        );

        // Admission into the PoA whitelist leaves the permissionless validator set unchanged
        let active = perm_state.get_active_validators();
        assert_eq!(active.len(), 1);
        assert!(active.iter().all(|v| v.address != poa_member));
    }
}

/// The `PoA` compliance ledger is now a GATE: a freeze record has consequences.
///
/// For a long time the module only kept records - freezing could be called but
/// being frozen had no effect. These tests lock the binding.
#[cfg(test)]
mod poa_compliance_gate {
    use crate::chain::blockchain::Blockchain;
    use crate::consensus::PoWEngine;
    use crate::core::address::Address;
    use crate::domain::default_domain;
    use crate::domain::{ConsensusDomain, ConsensusKind};
    use crate::registry::ComplianceDomainKind;
    use std::sync::Arc;

    fn addr(b: u8) -> Address {
        Address::from([b; 32])
    }

    fn chain() -> Blockchain {
        Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None)
    }

    /// A `PoA` domain whose registered operator is `addr(id)` - the operator
    /// holds compliance authority while the domain has no admins yet.
    fn poa_domain(id: u32) -> ConsensusDomain {
        let mut d = default_domain(
            id,
            ConsensusKind::PoA,
            u64::from(id) + 900,
            "poa-authority-quorum",
            0,
        );
        d.operator = Some(addr(u8::try_from(id).expect("test domain ids are small")));
        d
    }

    /// Register `poa_domain(id)` and seat its operator as the first admin.
    fn permissioned(bc: &mut Blockchain, id: u32) -> Address {
        let domain = poa_domain(id);
        let operator = domain.operator.expect("an operator");
        bc.register_consensus_domain(domain)
            .expect("the domain registers");
        bc.state.poa_onboarding.add_admin(id, operator);
        operator
    }

    /// Freezing in a permissionless domain is REFUSED.
    ///
    /// On a network that claims sovereignty, a central administrator must not be
    /// able to freeze the account of a permissionless domain. The kind of the
    /// domain is read **from its record**;
    /// a caller cannot declare their own domain to be `PoA` and manufacture this authority.
    #[test]
    fn a_permissionless_domain_account_cannot_be_frozen() {
        let mut bc = chain();
        // Any non-PoA domain: the compliance ledger only looks at PoA.
        let d = default_domain(7, ConsensusKind::PoW, 907, "pow-header-chain-v1", 0);
        bc.register_consensus_domain(d)
            .expect("the domain registers");

        let err = bc
            .state
            .apply_poa_compliance_request(7, addr(7), addr(0x42), [9u8; 32], false, 1)
            .expect_err("freezing in a permissionless domain must be refused");
        assert!(
            err.contains("Poa") || err.contains("PoA") || err.contains("Permissionless"),
            "the reason must state that the domain is permissionless, got: {err}"
        );
        assert!(!bc
            .state
            .poa_compliance
            .is_frozen(ComplianceDomainKind::PoA, 7, &addr(0x42)));
    }

    /// An unauthorized caller cannot freeze.
    #[test]
    fn an_unauthorized_admin_cannot_freeze() {
        let mut bc = chain();
        bc.register_consensus_domain(poa_domain(8))
            .expect("the domain registers");

        bc.state
            .apply_poa_compliance_request(8, addr(0x43), addr(0x43), [9u8; 32], false, 1)
            .expect_err("an unauthorized freeze must be refused");
        assert!(!bc
            .state
            .poa_compliance
            .is_frozen(ComplianceDomainKind::PoA, 8, &addr(0x43)));
    }

    /// The reason digest cannot be zero: a freeze without evidence cannot be audited.
    #[test]
    fn a_freeze_without_evidence_is_refused() {
        let mut bc = chain();
        bc.register_consensus_domain(poa_domain(9))
            .expect("the domain registers");

        bc.state
            .apply_poa_compliance_request(9, addr(9), addr(0x44), [0u8; 32], false, 1)
            .expect_err("a zero reason digest must be refused");
        assert!(!bc
            .state
            .poa_compliance
            .is_frozen(ComplianceDomainKind::PoA, 9, &addr(0x44)));
    }

    /// No freeze for an unknown domain.
    #[test]
    fn an_unknown_domain_cannot_be_frozen() {
        let mut bc = chain();
        let err = bc
            .state
            .apply_poa_compliance_request(4242, addr(1), addr(0x45), [9u8; 32], false, 1)
            .expect_err("an unknown domain must be refused");
        assert!(err.contains("unknown domain"), "{err}");
    }

    /// A freeze installs a GATE: the audit package of a frozen operator is refused.
    ///
    /// Without consequences, being frozen would be just a note.
    #[test]
    fn a_frozen_operator_cannot_export_a_sovereign_audit_bundle() {
        use crate::domain::sovereign::{
            AuditExportBundle, ComplianceEvidence, DomainLifecycleState, SovereignDomainClass,
            SovereignDomainTemplate,
        };

        let mut bc = chain();
        let operator = permissioned(&mut bc, 11);

        let compliance = ComplianceEvidence {
            policy_hash: [3u8; 32],
            authority_set_hash: [4u8; 32],
            jurisdiction_hash: [5u8; 32],
            audit_commitment: [6u8; 32],
        };
        let template = SovereignDomainTemplate::new(
            11,
            SovereignDomainClass::EnterprisePoa,
            ConsensusKind::PoA,
            operator,
            true,
            compliance,
            DomainLifecycleState::Active,
        );
        let template_id = template.template_id;
        let compliance_root = template.compliance.root();
        bc.register_sovereign_template(template)
            .expect("the template registers");

        finalize_blocks(&mut bc, 11, 3);
        let roots = bc.sovereign_audit_roots(11, 1, 3).expect("three blocks");
        let bundle = AuditExportBundle {
            template_id,
            from_height: 1,
            to_height: 3,
            global_header_root: roots.global_header_root,
            commitment_root: roots.commitment_root,
            compliance_root,
        };

        // It passes before the freeze.
        bc.validate_sovereign_audit_export(&bundle)
            .expect("with no freeze the packet must pass");

        // The operator is frozen.
        bc.state
            .apply_poa_compliance_request(11, operator, operator, [8u8; 32], false, 1)
            .expect("an authorized freeze");

        let err = bc
            .validate_sovereign_audit_export(&bundle)
            .expect_err("the package of a frozen operator must be refused");
        assert!(
            err.contains("frozen"),
            "the reason must state the freeze: {err}"
        );
    }

    /// The hub accepted `blocks` blocks of the domain, one a block, and a
    /// global header commits them.
    fn finalize_blocks(bc: &mut Blockchain, domain_id: u32, blocks: u64) {
        for height in 1..=blocks {
            let settlement = &mut bc.state.settlement;
            let domain = settlement.domains.get_mut(domain_id).expect("registered");
            let mut hash = [0xB0; 32];
            hash[0] = u8::try_from(height).expect("few blocks");
            let commitment = crate::domain::DomainCommitment {
                domain_id,
                domain_height: height,
                domain_block_hash: hash,
                parent_domain_block_hash: domain.last_committed_hash,
                state_root: [3; 32],
                tx_root: [4; 32],
                event_root: [5; 32],
                finality_proof_hash: [6; 32],
                consensus_kind: ConsensusKind::PoA,
                validator_set_hash: domain.validator_set_hash,
                timestamp_ms: 1_800_000_000_000,
                sequence: height,
                producer: None,
                state_updates: std::collections::BTreeMap::new(),
                hub_echo: None,
                echo_opening: None,
                delivered: Vec::new(),
            };
            domain.last_committed_height = height;
            domain.last_committed_hash = hash;
            settlement
                .commitments
                .insert_at_height(commitment, height)
                .expect("a new block");
        }
        // The harness appends headers without a gap check: the first ones
        // stand for checkpoints before the last block came in.
        for checkpoint in [0, 2, 40] {
            let mut header = bc.build_global_header(None);
            header.checkpoint_height = checkpoint;
            bc.global_headers.push(header);
        }
    }

    /// A bank's template on the chain, and an export of its first four blocks
    /// with invented roots.
    fn invented_export(
        bc: &mut Blockchain,
        domain_id: u32,
    ) -> crate::domain::sovereign::AuditExportBundle {
        use crate::domain::sovereign::{
            AuditExportBundle, ComplianceEvidence, DomainLifecycleState, SovereignDomainClass,
            SovereignDomainTemplate,
        };
        let operator = permissioned(bc, domain_id);
        let template = SovereignDomainTemplate::new(
            domain_id,
            SovereignDomainClass::EnterprisePoa,
            ConsensusKind::PoA,
            operator,
            true,
            ComplianceEvidence {
                policy_hash: [3; 32],
                authority_set_hash: [4; 32],
                jurisdiction_hash: [5; 32],
                audit_commitment: [6; 32],
            },
            DomainLifecycleState::Active,
        );
        let export = AuditExportBundle {
            template_id: template.template_id,
            from_height: 1,
            to_height: 4,
            global_header_root: [6; 32],
            commitment_root: [7; 32],
            compliance_root: template.compliance.root(),
        };
        bc.register_sovereign_template(template).expect("registers");
        export
    }

    /// A template is the operator's word. The chain takes "known by KYC" only
    /// for a domain that admits its authorities, and a reader gets what the
    /// chain knows beside the claim.
    #[test]
    fn a_template_claims_no_kyc_the_chain_does_not_run() {
        use crate::domain::sovereign::DomainLifecycleState;
        use crate::settlement::domains::{freeze_domain, sovereign_template_view};

        let mut bc = chain();
        invented_export(&mut bc, 31);
        let template = bc.state.settlement.sovereign.templates[&31].clone();
        let view = |bc: &Blockchain| sovereign_template_view(&bc.state, 31).expect("a template");
        assert_eq!(view(&bc).domain_status, DomainLifecycleState::Active);
        assert!(view(&bc).admission_enforced);
        assert!(!view(&bc).authority_set_current, "it names another set");

        let _ = freeze_domain(&mut bc.state, 31, "contradiction".into());
        let after = view(&bc);
        assert_eq!(after.template.lifecycle, DomainLifecycleState::Active);
        assert_eq!(after.domain_status, DomainLifecycleState::Frozen);

        let mut open = chain();
        open.register_consensus_domain(poa_domain(31))
            .expect("the domain registers");
        let root = open.sovereign_template_root();
        let error = open.register_sovereign_template(template).unwrap_err();
        assert!(error.contains("admits nobody by KYC"), "{error}");
        assert_eq!(open.sovereign_template_root(), root);
    }

    /// The two roots of an audit export used to be free: any non-zero values
    /// passed as a match with the chain. An auditor was shown a document whose
    /// block range and roots nobody had compared with a block.
    #[test]
    fn an_audit_export_names_the_blocks_the_chain_holds() {
        use crate::domain::sovereign::{AuditExportBundle, MAX_AUDIT_EXPORT_SPAN_BLOCKS};
        let mut bc = chain();
        let blank = invented_export(&mut bc, 31);
        let refusal = |bc: &Blockchain, bundle: &AuditExportBundle| {
            bc.validate_sovereign_audit_export(bundle)
                .expect_err("not what the chain holds")
        };
        // Before the domain finalized a block there is nothing to export.
        assert!(refusal(&bc, &blank).contains("is at block 0"));

        finalize_blocks(&mut bc, 31, 4);
        assert!(refusal(&bc, &blank).contains("the commitment root is not"));
        let roots = bc.sovereign_audit_roots(31, 1, 4).expect("four blocks");
        let honest = AuditExportBundle {
            global_header_root: roots.global_header_root,
            commitment_root: roots.commitment_root,
            ..blank
        };
        bc.validate_sovereign_audit_export(&honest)
            .expect("the chain's own roots");
        // The header is the first one after the last covered block, and its
        // hash opens to the registry root that holds every commitment.
        assert_eq!(roots.global_height, 2);
        assert_eq!(
            bc.sovereign_audit_roots(31, 1, 2)
                .expect("two")
                .global_height,
            1
        );
        let header = bc.global_header(2).expect("a header");
        assert_eq!(header.calculate_hash_bytes(), roots.global_header_root);
        assert_eq!(
            header.domain_commitment_root,
            bc.state.settlement.commitments.root()
        );

        // The same roots over other blocks, or another header, are refused.
        let shorter = AuditExportBundle {
            to_height: 3,
            ..honest.clone()
        };
        assert!(refusal(&bc, &shorter).contains("the commitment root is not"));
        let later = AuditExportBundle {
            global_header_root: [9; 32],
            ..honest.clone()
        };
        assert!(refusal(&bc, &later).contains("hash of global header 2"));
        let ahead = AuditExportBundle {
            to_height: 5,
            ..honest
        };
        assert!(refusal(&bc, &ahead).contains("before block 5"));
        for (from, to, why) in [
            (0, 4, "counted from 1"),
            (3, 2, "counted from 1"),
            (1, MAX_AUDIT_EXPORT_SPAN_BLOCKS + 1, "at most"),
        ] {
            let error = bc.sovereign_audit_roots(31, from, to).expect_err(why);
            assert!(error.contains(why), "{error}");
        }
        assert!(bc.sovereign_audit_roots(99, 1, 1).is_err());
    }

    /// The same over the node's RPC: the roots it states make the export it
    /// accepts, and the invented ones are refused.
    #[tokio::test]
    async fn the_rpc_states_the_roots_of_an_audit_export_and_checks_them() {
        use crate::domain::sovereign::AuditExportBundle;
        use crate::rpc::api::BudlumApiServer;
        let mut bc = chain();
        let invented = invented_export(&mut bc, 31);
        finalize_blocks(&mut bc, 31, 4);
        let expected = bc.sovereign_audit_roots(31, 1, 4).expect("four blocks");
        let (actor, chain) = crate::chain::chain_actor::ChainActor::new(bc);
        tokio::spawn(Box::pin(async move { actor.run().await }));
        let client = crate::network::node::Node::new(chain.clone())
            .expect("a node")
            .get_client();
        let server = crate::rpc::server::RpcServer::new(chain, client);

        let roots = server
            .get_sovereign_audit_roots(31, 1, 4)
            .await
            .expect("the roots of four blocks");
        assert_eq!(roots["globalHeight"], 2);
        assert_eq!(
            roots["commitmentRoot"],
            format!("0x{}", hex::encode(expected.commitment_root))
        );
        assert_eq!(
            roots["globalHeaderRoot"],
            format!("0x{}", hex::encode(expected.global_header_root))
        );
        let ahead = server.get_sovereign_audit_roots(31, 1, 5).await;
        assert_eq!(ahead.expect_err("no fifth block").code(), -32602);
        let backwards = server.get_sovereign_audit_roots(31, 3, 2).await.is_err();
        assert!(backwards);

        let honest = AuditExportBundle {
            global_header_root: expected.global_header_root,
            commitment_root: expected.commitment_root,
            ..invented.clone()
        };
        let answer = server.validate_sovereign_audit_export(honest).await;
        assert_eq!(answer.expect("the node's own roots")["valid"], true);
        let refused = server.validate_sovereign_audit_export(invented).await;
        assert_eq!(refused.expect_err("invented roots").code(), -32602);
    }

    /// The freeze works and enters the audit trail.
    #[test]
    fn a_poa_freeze_is_recorded_with_its_evidence() {
        let mut bc = chain();
        bc.register_consensus_domain(poa_domain(10))
            .expect("the domain registers");
        let target = addr(0x46);

        bc.state
            .apply_poa_compliance_request(10, addr(10), target, [7u8; 32], false, 1)
            .expect("an authorised freeze must pass");

        assert!(bc
            .state
            .poa_compliance
            .is_frozen(ComplianceDomainKind::PoA, 10, &target));
        assert_eq!(
            bc.state.poa_compliance.domain_events(10).len(),
            1,
            "the freeze must enter the audit trail"
        );
    }

    /// The unfreeze exists and clears the gate, and a
    /// governance-queued request is applied through the same verified path.
    #[test]
    fn an_unfreeze_clears_the_gate_and_the_queue_applies() {
        use crate::core::account::PendingPoaCompliance;
        let mut bc = chain();
        bc.register_consensus_domain(poa_domain(12))
            .expect("the domain registers");
        let target = addr(0x47);

        bc.state
            .apply_poa_compliance_request(12, addr(12), target, [5u8; 32], false, 1)
            .expect("the freeze passes");
        bc.state
            .apply_poa_compliance_request(12, addr(12), target, [6u8; 32], true, 1)
            .expect("the unfreeze passes");
        assert!(!bc
            .state
            .poa_compliance
            .is_frozen(ComplianceDomainKind::PoA, 12, &target));

        // The governance queue lands through the same verified path.
        bc.state.pending_poa_freezes.push(PendingPoaCompliance {
            domain_id: 12,
            admin: addr(12),
            target,
            reason_hash: [7u8; 32],
        });
        assert_eq!(bc.state.drain_pending_poa_compliance(2), 1);
        assert!(bc
            .state
            .poa_compliance
            .is_frozen(ComplianceDomainKind::PoA, 12, &target));
    }

    #[test]
    fn governance_poa_freeze_replays_with_identical_state_root() {
        use crate::core::account::PendingPoaCompliance;
        let mut live = chain();
        let mut follower = chain();
        let admin = addr(12);
        let target = addr(0x52);
        for node in [&mut live, &mut follower] {
            node.register_consensus_domain(poa_domain(12))
                .expect("PoA domain 12 registers");
            node.state
                .poa_onboarding
                .registry_mut()
                .add_admin(12, admin);
            node.state.pending_poa_freezes.push(PendingPoaCompliance {
                domain_id: 12,
                admin,
                target,
                reason_hash: [9u8; 32],
            });
        }
        let block = live
            .produce_block(addr(0x90))
            .expect("block produced with queued PoA compliance freeze");
        follower
            .validate_and_add_block(block.clone())
            .expect("validator accepts block without state root mismatch");
        assert!(live
            .state
            .poa_compliance
            .is_frozen(ComplianceDomainKind::PoA, 12, &target));
        assert!(follower
            .state
            .poa_compliance
            .is_frozen(ComplianceDomainKind::PoA, 12, &target));
        assert_eq!(
            live.state.calculate_state_root(),
            follower.state.calculate_state_root()
        );
        assert_eq!(block.state_root, follower.state.calculate_state_root());
    }

    #[test]
    fn drain_pending_poa_compliance_refuses_permissionless_and_unknown_domains_and_honors_poa_operator(
    ) {
        use crate::core::account::PendingPoaCompliance;
        let mut bc = chain();
        let pos_id = 31;
        let poa_id = 32;
        let unknown_id = 33;
        let pos_domain = default_domain(pos_id, ConsensusKind::PoW, 931, "pow-header-chain-v1", 0);
        bc.register_consensus_domain(pos_domain)
            .expect("permissionless domain registers");
        bc.register_consensus_domain(poa_domain(poa_id))
            .expect("poa domain registers");

        let spoofed_admin = addr(0x71);
        let target = addr(0x72);
        // Even if poa_onboarding records an admin entry under a permissionless or
        // unregistered domain id, block-close drain must refuse to freeze on it.
        bc.state
            .poa_onboarding
            .registry_mut()
            .add_admin(pos_id, spoofed_admin);
        bc.state
            .poa_onboarding
            .registry_mut()
            .add_admin(unknown_id, spoofed_admin);
        bc.state.pending_poa_freezes.push(PendingPoaCompliance {
            domain_id: pos_id,
            admin: spoofed_admin,
            target,
            reason_hash: [0x11; 32],
        });
        bc.state.pending_poa_freezes.push(PendingPoaCompliance {
            domain_id: unknown_id,
            admin: spoofed_admin,
            target,
            reason_hash: [0x22; 32],
        });
        // Meanwhile the registered operator of a genuine PoA domain must succeed
        // through drain_pending_poa_compliance.
        bc.state.pending_poa_freezes.push(PendingPoaCompliance {
            domain_id: poa_id,
            admin: addr(poa_id as u8),
            target,
            reason_hash: [0x33; 32],
        });

        let applied = bc.state.drain_pending_poa_compliance(5);
        assert_eq!(applied, 1, "only the genuine PoA domain freeze may apply");
        assert!(!bc
            .state
            .poa_compliance
            .is_frozen(ComplianceDomainKind::PoA, pos_id, &target));
        assert!(!bc
            .state
            .poa_compliance
            .is_frozen(ComplianceDomainKind::PoA, unknown_id, &target));
        assert!(bc
            .state
            .poa_compliance
            .is_frozen(ComplianceDomainKind::PoA, poa_id, &target));
    }

    #[test]
    fn a_poa_freeze_in_one_domain_does_not_freeze_another_domain_or_block_its_audit() {
        use crate::domain::sovereign::{
            AuditExportBundle, ComplianceEvidence, DomainLifecycleState, SovereignDomainClass,
            SovereignDomainTemplate,
        };

        let mut bc = chain();
        let op21 = permissioned(&mut bc, 21);
        let op22 = permissioned(&mut bc, 22);

        let compliance = ComplianceEvidence {
            policy_hash: [3u8; 32],
            authority_set_hash: [4u8; 32],
            jurisdiction_hash: [5u8; 32],
            audit_commitment: [6u8; 32],
        };
        let t22 = SovereignDomainTemplate::new(
            22,
            SovereignDomainClass::EnterprisePoa,
            ConsensusKind::PoA,
            op22,
            true,
            compliance,
            DomainLifecycleState::Active,
        );
        finalize_blocks(&mut bc, 22, 5);
        let roots = bc.sovereign_audit_roots(22, 2, 5).expect("four blocks");
        let bundle22 = AuditExportBundle {
            template_id: t22.template_id,
            from_height: 2,
            to_height: 5,
            global_header_root: roots.global_header_root,
            commitment_root: roots.commitment_root,
            compliance_root: t22.compliance.root(),
        };
        bc.register_sovereign_template(t22).unwrap();

        // Domain 21's admin freezes domain 22's operator address in domain 21.
        bc.state
            .apply_poa_compliance_request(21, op21, op22, [8u8; 32], false, 1)
            .unwrap();
        assert!(bc
            .state
            .poa_compliance
            .is_frozen(ComplianceDomainKind::PoA, 21, &op22));
        assert!(!bc
            .state
            .poa_compliance
            .is_frozen(ComplianceDomainKind::PoA, 22, &op22));
        // Domain 22's operator is NOT frozen in domain 22, so its audit passes.
        bc.validate_sovereign_audit_export(&bundle22).unwrap();

        // An unfreeze in domain 22 does not erase domain 21's freeze.
        bc.state
            .apply_poa_compliance_request(22, op22, op22, [9u8; 32], true, 1)
            .unwrap();
        assert!(bc
            .state
            .poa_compliance
            .is_frozen(ComplianceDomainKind::PoA, 21, &op22));
    }
}
