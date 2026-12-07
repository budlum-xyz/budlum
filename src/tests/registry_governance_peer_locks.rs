//! Regression locks for registry, governance and peer-manager invariants.
//! Marker: REGRESSION - do not delete without replacing coverage.

#[cfg(test)]
mod tests {
    use crate::bns::registry::BnsRegistry;
    use crate::core::address::Address;

    use crate::budlumxyz::types::AppCategory;
    use crate::budlumxyz::BudlumxyzRegistry;
    use crate::core::governance::{Proposal, ProposalStatus, ProposalType};
    use crate::network::peer_manager::PeerManager;

    fn addr(b: u8) -> Address {
        Address::from([b; 32])
    }

    /// Before `end_epoch` only two thirds of the whole weight in both lanes
    /// closes a proposal early; a smaller yes waits and then expires.
    #[test]
    fn early_close_needs_two_thirds_of_each_lane() {
        let proposer = addr(1);
        let mut p = Proposal::new(0, proposer, ProposalType::ChangeBaseFee(100), 0, 10);
        p.add_vote(proposer, 600_000, true, 0).unwrap();
        p.finalize(1_000_000, 0, 5);
        assert_eq!(p.status, ProposalStatus::Active);
        p.finalize(1_000_000, 0, 10);
        assert_eq!(p.status, ProposalStatus::Failed);

        let mut q = Proposal::new(1, proposer, ProposalType::ChangeBaseFee(100), 0, 10);
        q.add_vote(proposer, 700_000, true, 0).unwrap();
        q.finalize(1_000_000, 300, 5);
        assert_eq!(
            q.status,
            ProposalStatus::Active,
            "the work lane has not voted"
        );
        q.add_work_vote(addr(2), 200, true, 5).unwrap();
        q.finalize(1_000_000, 300, 5);
        assert_eq!(q.status, ProposalStatus::Passed);
        assert!(
            q.activation_epoch() < 10 + 10,
            "the wait starts at the early close"
        );

        let mut r = Proposal::new(2, proposer, ProposalType::ChangeBaseFee(100), 0, 10);
        r.add_work_vote(addr(3), 101, false, 1).unwrap();
        r.finalize(1_000_000, 300, 1);
        assert_eq!(
            r.status,
            ProposalStatus::Failed,
            "more than a third against in one lane"
        );
    }

    /// REGRESSION/H2: votes rejected after voting window.
    #[test]
    fn vote_rejected_after_end_epoch() {
        let proposer = addr(1);
        let mut p = Proposal::new(0, proposer, ProposalType::ChangeBaseFee(1), 0, 10);
        let err = p.add_vote(addr(2), 100, true, 10).unwrap_err();
        assert!(err.contains("Voting period has ended"));
    }

    /// REGRESSION: BNS duration=0 rejected.
    #[test]
    fn bns_zero_duration_rejected() {
        let mut reg = BnsRegistry::new();
        assert!(reg.register("zero.bud".into(), addr(1), 0, 0).is_err());
    }

    /// REGRESSION: developer self-verify does not set DAO verified badge.
    #[test]
    fn developer_self_verify_is_not_dao_verified() {
        let mut hub = BudlumxyzRegistry::new();
        let dev = addr(0x42);
        let id = hub
            .register_app(
                "demo".into(),
                dev,
                AppCategory::Other,
                "https://example.bud".into(),
                None,
                1,
            )
            .expect("a fresh registry has no id to collide with");
        // `verify_app` was a back-compat alias for this, named as though it
        // were a third-party audit when it only records the developer's own
        // claim. The production path always called the honest name; the alias
        // was reachable from tests alone and is gone.
        hub.attest_app_as_developer(id, &dev).unwrap();
        let app = hub.apps.get(&id).unwrap();
        assert!(app.developer_attested);
        assert!(!app.verified, "self-verify must not set verified badge");

        // The governor set starts empty and an empty set now denies, so the
        // developer cannot award itself the governance badge by calling the
        // governance path either.
        assert!(
            hub.mark_verified_by_governance(id, &dev).is_err(),
            "with no governor configured there is no governor"
        );
        assert!(!hub.apps.get(&id).unwrap().verified);

        // Configuring one grants the authority to that address alone.
        hub.authorized_governors.insert(dev);
        hub.mark_verified_by_governance(id, &dev).unwrap();
        assert!(hub.apps.get(&id).unwrap().verified);
    }

    /// REGRESSION H5.1: subnet eclipse bound.
    #[test]
    fn subnet_eclipse_bound() {
        let mut pm = PeerManager::new();
        pm.set_max_peers_per_subnet(2);
        let s: [u8; 3] = [203, 0, 113];
        let p1 = libp2p::identity::Keypair::generate_ed25519()
            .public()
            .to_peer_id();
        let p2 = libp2p::identity::Keypair::generate_ed25519()
            .public()
            .to_peer_id();
        assert!(pm.can_admit_subnet(Some(s)));
        pm.note_connected(p1, Some(s));
        assert!(pm.can_admit_subnet(Some(s)));
        pm.note_connected(p2, Some(s));
        assert!(!pm.can_admit_subnet(Some(s)));
    }

    /// REGRESSION: chain account Merkle trie uses 256-bit keys.
    #[test]
    fn l1_merkle_trie_is_256bit_keys() {
        let mut trie = crate::persistence::state_trie::MerkleTrie::new();
        let key = [0xABu8; 32];
        trie.insert(&key, 1, 0);
        assert_ne!(trie.root(), [0u8; 32]);
        // Two keys that differ only in the lowest bit stay distinct leaves.
        let mut near = key;
        near[31] ^= 1;
        let mut near_trie = crate::persistence::state_trie::MerkleTrie::new();
        near_trie.insert(&near, 1, 0);
        assert_ne!(trie.root(), near_trie.root());
        let single_root = trie.root();
        trie.insert(&near, 1, 0);
        assert_ne!(trie.root(), single_root);
    }

    /// REGRESSION: `burn_from` clips and returns burned amount (no panic).
    #[test]
    fn burn_from_clips_to_balance() {
        let mut state = crate::core::account::AccountState::new();
        let a = addr(0x55);
        state.get_or_create(&a).balance = 100;
        let burned = state.burn_from(&a, 500);
        assert_eq!(burned, 100);
        assert_eq!(state.get_balance(&a), 0);
    }
}
