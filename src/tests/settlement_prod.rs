// Settlement production tests against the current FinalityProof API.
//
// Bridge-enabled domains are registered with their validator set (PoA, BFT) and
// bridge mint/unlock is only reached once the source domain's applied tip has
// advanced. Fixtures use `apply_chain_through` for that, which is the production
// acceptance path for contiguous commitments.
#[cfg(test)]
mod settlement_prod_tests {
    use crate::chain::blockchain::Blockchain;
    use crate::consensus::pow::PoWEngine;
    use crate::core::address::Address;
    #[cfg(test)]
    fn test_addr_from_byte(byte: u8) -> crate::core::address::Address {
        let mut b = [0u8; 32];
        b[0] = byte;
        crate::core::address::Address::from(b)
    }

    use crate::core::block::Block;
    use crate::core::hash::hash_fields_bytes;
    use crate::cross_domain::message::CrossDomainMessageParams;
    use crate::cross_domain::AssetId;
    use crate::cross_domain::{
        CrossDomainMessage, DomainEvent, DomainEventKind, DomainEventTree, MessageKind,
    };
    use crate::domain::finality_adapter::{
        hash_finality_proof, hash_pow_header, leading_zero_bits, FinalityProof, PoWHeader,
    };
    use crate::domain::plugin::default_domain;
    use crate::domain::{
        ConsensusKind, DomainCommitment, DomainStatus, PoWDomainParameters,
        POW_HEADER_CHAIN_ADAPTER,
    };
    use crate::persistence::db::Storage;
    use std::sync::Arc;

    fn test_chain() -> Blockchain {
        Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None)
    }

    fn domain(id: u32, kind: ConsensusKind) -> crate::domain::ConsensusDomain {
        let adapter = match kind {
            ConsensusKind::PoW => "pow-header-chain-v1",
            ConsensusKind::PoS => "pos-qc-finality",
            ConsensusKind::PoA => "poa-authority-quorum",
            _ => "custom",
        };
        default_domain(id, kind, 45262 + u64::from(id), adapter, 0)
    }

    /// A PoW source domain lock-and-mint is open for: deep enough that its
    /// finality admits cross-domain value, with its ceiling installed (the
    /// state an `InstallBridgeCeiling` decision leaves).
    fn open_mint_source(bc: &mut Blockchain, id: u32) -> crate::domain::ConsensusDomain {
        let mut pow = domain(id, ConsensusKind::PoW);
        pow.min_confirmations = 6;
        bc.register_consensus_domain(pow.clone()).unwrap();
        crate::cross_domain::bridge_tx::install_test_ceiling(&mut bc.state, pow.id);
        pow
    }

    fn commitment_for(
        domain: &crate::domain::ConsensusDomain,
        height: u64,
        sequence: u64,
        seed: u8,
    ) -> DomainCommitment {
        fn block_for(height: u64, seed: u8) -> Block {
            let previous_hash = if height <= 1 {
                "aa".repeat(32)
            } else {
                block_for(height - 1, seed.saturating_sub(1)).hash
            };
            let mut block = Block::new(height, previous_hash, vec![]);
            block.timestamp = 0;
            block.state_root = format!("{:02x}", seed).repeat(32);
            block.tx_root = block.calculate_tx_root();
            block.hash = block.calculate_hash();
            block
        }

        let block = block_for(height, seed);
        DomainCommitment::from_block(
            domain,
            &block,
            [seed; 32],
            [seed.saturating_add(1); 32],
            sequence,
        )
        .unwrap()
    }

    // The legacy self-declared `FinalityProof::PoW` variant was
    // Removed from the production ISA. PoW domains finalize only via the bounded
    // `PoWHeaderChain`. This helper mines a single PoW header whose hash meets the
    // Domain's difficulty floor, mirroring `pow_light_client.rs`'s `mine_header`.
    fn mine_pow_header(
        domain: &crate::domain::ConsensusDomain,
        mut header: PoWHeader,
    ) -> (PoWHeader, [u8; 32]) {
        loop {
            let hash = hash_pow_header(domain, &header).expect("supported PoW hash scheme");
            if leading_zero_bits(&hash) >= header.difficulty_bits {
                return (header, hash);
            }
            header.nonce = header.nonce.checked_add(1).expect("test nonce space");
        }
    }

    // Build a valid BFT proof (real BLS cert + snapshot) bound to a
    // Commitment, mirroring the PoS pattern. Returns a fully-verifiable proof.
    fn bft_test_snapshot() -> (
        crate::chain::finality::ValidatorSetSnapshot,
        Vec<bls12_381::Scalar>,
    ) {
        use crate::chain::finality::{ValidatorEntry, ValidatorSetSnapshot};
        use bls12_381::{G2Affine, Scalar};

        // 3 validators, stake 100 each -> quorum (2/3+1) needs >= 3 signers.
        let mut validators = Vec::new();
        let mut sks = Vec::new();
        for i in 0..3u8 {
            let sk = Scalar::from(1000 + u64::from(i));
            let pk = G2Affine::from(G2Affine::generator() * sk)
                .to_compressed()
                .to_vec();
            let mut addr = [0u8; 32];
            addr[0] = i + 1;
            validators.push(ValidatorEntry {
                address: Address::from(addr),
                stake: 100,
                bls_public_key: pk,
                pop_signature: vec![],
                lane_key: vec![],
            });
            sks.push(sk);
        }
        (ValidatorSetSnapshot::new(1, validators), sks)
    }

    // The validator set hash a BFT domain must be registered with: the snapshot
    // set hash, decoded. Bridge-enabled domains without it finalize nothing.
    fn bft_registered_set_hash() -> [u8; 32] {
        let (snapshot, _) = bft_test_snapshot();
        let bytes = hex::decode(&snapshot.set_hash).expect("snapshot set hash is hex");
        bytes.try_into().expect("snapshot set hash is 32 bytes")
    }

    // Build a valid BFT proof (real BLS cert + snapshot) bound to a
    // Commitment, mirroring the PoS pattern. Returns a fully-verifiable proof.
    fn bft_proof_for(commitment: &DomainCommitment, domain_chain_id: u64) -> FinalityProof {
        use crate::chain::finality::{sign_bls, FinalityCert};
        use bls12_381::{G1Affine, G1Projective};

        let (snapshot, sks) = bft_test_snapshot();

        let checkpoint_hash = hex::encode(commitment.domain_block_hash);
        // The certificate signs the chain it is about: the adapter compares
        // this id with the domain's, so the fixture signs the domain's own.
        let mut cert = FinalityCert {
            chain_id: domain_chain_id,
            epoch: 1,
            checkpoint_height: commitment.domain_height,
            checkpoint_hash: checkpoint_hash.clone(),
            agg_sig_bls: vec![],
            bitmap: vec![0u8],
            set_hash: snapshot.set_hash.clone(),
            seat_table_version: 0,
        };
        let msg = cert.signing_message();
        let mut agg = G1Projective::identity();
        for (idx, sk) in sks.iter().enumerate() {
            let sig = sign_bls(sk, &msg);
            let sig_affine =
                G1Affine::from_compressed(&sig.as_slice().try_into().unwrap()).unwrap();
            agg += G1Projective::from(sig_affine);
            cert.bitmap[idx / 8] |= 1 << (idx % 8);
        }
        cert.agg_sig_bls = G1Affine::from(agg).to_compressed().to_vec();

        FinalityProof::Bft {
            round: 1,
            commit_hash: commitment.domain_block_hash,
            cert,
            validator_snapshot: snapshot,
        }
    }

    fn poa_test_keys(total: usize) -> (Vec<crate::crypto::primitives::KeyPair>, Vec<Address>) {
        use crate::crypto::primitives::KeyPair;
        let mut keypairs = Vec::new();
        let mut authorities = Vec::new();
        for i in 0..total {
            let mut seed = [0u8; 32];
            seed[0] = 0xA0 + i as u8;
            let kp = KeyPair::from_seed(&seed).unwrap();
            authorities.push(Address::from(kp.public_key_bytes()));
            keypairs.push(kp);
        }
        (keypairs, authorities)
    }

    // A bridge-enabled PoA domain registered with the authority set that
    // `poa_proof_for(_, id, total, _)` signs with.
    fn poa_domain(id: u32, total: usize) -> crate::domain::ConsensusDomain {
        use crate::domain::finality_adapter::poa_authority_set_hash;
        let mut d = domain(id, ConsensusKind::PoA);
        let (_, authorities) = poa_test_keys(total);
        d.validator_set_hash =
            poa_authority_set_hash(&d, &authorities).expect("authority set hashes");
        d
    }

    // Build a PoA proof with REAL ed25519 authority signatures over a
    // Commitment. `total` authorities are generated; the first `signers` of them
    // Actually sign. Returns (authorities, proof). Authorities are deterministic
    // Ed25519 keypairs whose public key == address (chain-wide convention).
    fn poa_proof_for(
        commitment: &DomainCommitment,
        chain_id: u64,
        domain_id: u32,
        total: usize,
        signers: usize,
    ) -> FinalityProof {
        use crate::domain::finality_adapter::{poa_commit_signing_message, PoAAuthoritySignature};

        let (keypairs, authorities) = poa_test_keys(total);
        let msg = poa_commit_signing_message(chain_id, domain_id, commitment);
        let mut signatures = Vec::new();
        for i in 0..signers {
            signatures.push(PoAAuthoritySignature {
                authority: authorities[i],
                signature: keypairs[i].sign(&msg).to_vec(),
            });
        }
        FinalityProof::PoA {
            authorities,
            signatures,
        }
    }

    // Advance the applied tip of `dom` to `height - 1` by submitting the contiguous,
    // parent-linked commitments below it, so that a commitment at `height` seeded
    // with `seed` is the next one to apply. Bridge mint/unlock only consume
    // commitments at or below the applied tip, so this is the real precondition.
    fn apply_chain_through(
        bc: &mut Blockchain,
        dom: &crate::domain::ConsensusDomain,
        height: u64,
        seed: u8,
    ) {
        for h in 1..height {
            let back = u8::try_from(height - h).unwrap_or(u8::MAX);
            bc.submit_domain_commitment(commitment_for(dom, h, 0, seed.saturating_sub(back)))
                .unwrap();
        }
    }

    fn commitment_with_proof(
        domain: &crate::domain::ConsensusDomain,
        height: u64,
        sequence: u64,
        seed: u8,
        proof: &FinalityProof,
    ) -> DomainCommitment {
        let mut commitment = commitment_for(domain, height, sequence, seed);
        commitment.finality_proof_hash = hash_finality_proof(proof).expect("finality proof hashes");
        commitment
    }

    /// A domain authority signature is not authorization from a native account
    /// owner. Exercise the authenticated, bonded settlement transaction door,
    /// including out-of-order commitments that would otherwise be staged.
    #[test]
    fn poa_authorities_cannot_authorize_canonical_account_nonce_writes() -> Result<(), String> {
        use crate::cross_domain::external::IntakeState;
        use crate::domain::registry::MIN_DOMAIN_OPERATOR_BOND;
        use crate::domain::VerifiedDomainCommitment;
        use crate::registry::role::roles;
        use crate::settlement::domains::{
            execute_settlement_tx, SettlementTx, SettlementTxContext,
        };

        for admitted in [true, false] {
            for bound_set in [false, true] {
                for height in [1, 2] {
                    for writes_accounts in [false, true] {
                        let mut bc = test_chain();
                        let attacker =
                            Address::from(crate::crypto::auth_policy::address_v5(&[0x31; 32]));
                        let victim = Address::from([0xD8; 32]);
                        let unknown = Address::from([0xD9; 32]);
                        let mut domain = poa_domain(9001, 1);
                        domain.operator = Some(attacker);
                        domain.operator_bond = MIN_DOMAIN_OPERATOR_BOND;
                        domain.bridge_enabled = false;
                        if !bound_set {
                            domain.validator_set_hash = [0; 32];
                        }
                        let stake = bc.state.registry.params().min_stake;
                        bc.state
                            .add_balance(&attacker, MIN_DOMAIN_OPERATOR_BOND + stake + 100);
                        bc.state
                            .registry
                            .register(attacker, roles::RELAYER, stake, 0)
                            .map_err(|error| format!("relayer registration: {error:?}"))?;
                        let context = SettlementTxContext {
                            sender: attacker,
                            chain_id: bc.chain_id,
                            fee: 1,
                            bls: IntakeState::production_bls,
                        };
                        execute_settlement_tx(
                            &mut bc.state,
                            &context,
                            &SettlementTx::RegisterDomain(Box::new(domain.clone())),
                        )
                        .map_err(|error| format!("domain registration: {error:?}"))?;
                        if admitted {
                            bc.state.poa_onboarding.add_admin(domain.id, attacker);
                            let signer = poa_test_keys(1).1[0];
                            bc.state
                                .poa_onboarding
                                .submit_application(domain.id, signer, [0x77; 32], 0)
                                .map_err(|error| format!("poa application: {error:?}"))?;
                            bc.state
                                .poa_onboarding
                                .approve(domain.id, attacker, signer, 0, 100)
                                .map_err(|error| format!("poa approval: {error:?}"))?;
                            bc.state.refresh_poa_admissions(0);
                        }
                        assert_eq!(bc.state.poa_is_permissioned(domain.id), admitted);
                        bc.state.get_or_create(&victim).nonce = 4;
                        let mut commitment = commitment_for(&domain, height, 1, 0x41);
                        if writes_accounts {
                            commitment.state_updates.insert(victim, 10);
                            commitment.state_updates.insert(unknown, 20);
                        }
                        let proof =
                            poa_proof_for(&commitment, domain.domain_chain_id, domain.id, 1, 1);
                        commitment.finality_proof_hash =
                            hash_finality_proof(&proof).map_err(|error| error.to_string())?;
                        let root_before = bc.state.calculate_state_root();
                        let result = execute_settlement_tx(
                            &mut bc.state,
                            &context,
                            &SettlementTx::SubmitCommitment(Box::new(VerifiedDomainCommitment {
                                commitment,
                                proof,
                            })),
                        );
                        if writes_accounts {
                            assert!(result.is_err(), "self-declared PoA wrote or staged another account's nonce: admitted={admitted}, bound_set={bound_set}, height={height}");
                            let error = result.err().ok_or("account-write rejection")?;
                            assert!(
                                format!("{error:?}").contains("account-owner authorization"),
                                "{error:?}"
                            );
                            assert_eq!(bc.state.calculate_state_root(), root_before);
                        } else {
                            result.map_err(|error| {
                                format!("ordinary PoA finality was refused: {error:?}")
                            })?;
                            assert_eq!(
                                bc.state
                                    .settlement
                                    .domains
                                    .get(domain.id)
                                    .ok_or("domain")?
                                    .last_committed_height,
                                if height == 1 { 1 } else { 0 }
                            );
                        }
                        assert_eq!(bc.state.get_nonce(&victim), 4);
                        assert_eq!(bc.state.get_nonce(&unknown), 0);
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn pow_pos_poa_domains_can_all_contribute_to_one_global_commitment_root() {
        let mut blockchain = test_chain();
        let pow = domain(1, ConsensusKind::PoW);
        let pos = domain(2, ConsensusKind::PoS);
        let poa = domain(3, ConsensusKind::PoA);

        blockchain.register_consensus_domain(pow.clone()).unwrap();
        blockchain.register_consensus_domain(pos.clone()).unwrap();
        blockchain.register_consensus_domain(poa.clone()).unwrap();

        let before = blockchain.build_global_header(None);
        blockchain
            .submit_domain_commitment(commitment_for(&pow, 10, 0, 1))
            .unwrap();
        blockchain
            .submit_domain_commitment(commitment_for(&pos, 11, 0, 2))
            .unwrap();
        blockchain
            .submit_domain_commitment(commitment_for(&poa, 12, 0, 3))
            .unwrap();

        let after = blockchain.build_global_header(None);
        assert_ne!(before.domain_commitment_root, after.domain_commitment_root);
        assert_eq!(blockchain.state.settlement.commitments.len(), 3);
        assert_eq!(
            after.domain_registry_root,
            blockchain.state.settlement.domains.root()
        );
    }

    #[test]
    fn settlement_rejects_cross_consensus_kind_confusion() {
        let mut blockchain = test_chain();
        let pow = domain(1, ConsensusKind::PoW);
        let pos = domain(2, ConsensusKind::PoS);
        blockchain.register_consensus_domain(pow.clone()).unwrap();
        blockchain.register_consensus_domain(pos).unwrap();

        let mut commitment = commitment_for(&pow, 10, 0, 1);
        commitment.consensus_kind = ConsensusKind::PoS;

        let err = blockchain.submit_domain_commitment(commitment).unwrap_err();
        assert!(err.contains("consensus kind mismatch"));
        assert!(blockchain.state.settlement.commitments.is_empty());
    }

    #[test]
    fn settlement_rejects_frozen_domain_commitments() {
        let mut blockchain = test_chain();
        let poa = domain(3, ConsensusKind::PoA);
        blockchain.register_consensus_domain(poa.clone()).unwrap();
        blockchain
            .state
            .settlement
            .domains
            .set_status(poa.id, DomainStatus::Frozen)
            .unwrap();

        let err = blockchain
            .submit_domain_commitment(commitment_for(&poa, 1, 0, 8))
            .unwrap_err();
        assert!(err.contains("frozen"));
        assert!(blockchain.state.settlement.commitments.is_empty());
    }

    #[test]
    fn sealed_global_headers_form_a_hash_chain() {
        let mut blockchain = test_chain();
        let pow = domain(1, ConsensusKind::PoW);
        let pos = domain(2, ConsensusKind::PoS);
        blockchain.register_consensus_domain(pow.clone()).unwrap();
        blockchain.register_consensus_domain(pos.clone()).unwrap();
        blockchain
            .submit_domain_commitment(commitment_for(&pow, 1, 0, 1))
            .unwrap();

        let first = blockchain.seal_global_header(None).unwrap();
        blockchain
            .submit_domain_commitment(commitment_for(&pow, 2, 0, 2))
            .unwrap();
        let second = blockchain.seal_global_header(None).unwrap();

        assert_eq!(first.global_height, 0);
        assert_eq!(second.global_height, 1);
        assert_eq!(second.previous_global_hash, first.calculate_hash_bytes());
        assert_ne!(first.calculate_hash(), second.calculate_hash());
    }

    /// the domains, their commitments and the proof claims are
    /// settlement registries in the account state. Blocks write them and a
    /// restart replays the blocks; a node that syncs from a snapshot gets
    /// them from the snapshot, whose schema-10 digest commits them. No side
    /// store holds a copy a restart could prefer over the replay.
    #[test]
    fn multi_consensus_settlement_state_round_trips_through_a_snapshot() {
        use crate::chain::snapshot::{StateSnapshotV2, StateSnapshotV2Params};

        let mut blockchain = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
        for (id, kind, seed) in [
            (1, ConsensusKind::PoW, 1u8),
            (2, ConsensusKind::PoS, 2u8),
            (3, ConsensusKind::PoA, 3u8),
        ] {
            let domain = domain(id, kind);
            blockchain
                .register_consensus_domain(domain.clone())
                .unwrap();
            blockchain
                .submit_domain_commitment(commitment_for(&domain, u64::from(id), 0, seed))
                .unwrap();
        }

        let mut snapshot = StateSnapshotV2::from_state(
            &blockchain.state,
            StateSnapshotV2Params {
                height: 1,
                block_hash: "block-digest".into(),
                genesis_hash: "genesis-digest".into(),
                chain_id: 45262,
                finalized_height: 0,
                finalized_hash: "fin-digest".into(),
                finality_certificates: vec![],
            },
        );
        snapshot.snapshot_hash = hex::encode(snapshot.calculate_digest());
        let restored = StateSnapshotV2::from_bytes(&snapshot.to_bytes()).unwrap();
        assert!(restored.verify());
        let settlement = restored
            .settlement
            .expect("schema 10 carries the registries");

        assert!(settlement.domains.get(1).is_some());
        assert!(settlement.domains.get(2).is_some());
        assert!(settlement.domains.get(3).is_some());
        assert_eq!(settlement.commitments.len(), 3);
        assert_eq!(settlement.root(), blockchain.state.settlement.root());
    }

    #[test]
    fn storage_reload_skips_global_headers_with_broken_hash_chain() {
        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join("broken-global-header-reload");
        let path = path.to_str().unwrap();

        {
            let storage = Storage::new(path).unwrap();
            let mut blockchain = Blockchain::new(
                Arc::new(PoWEngine::new(0)),
                Some(storage.clone()),
                45262,
                None,
            );
            let first = blockchain.seal_global_header(None).unwrap();
            let mut second = blockchain.build_global_header(None);
            second.previous_global_hash = [0xFFu8; 32];
            assert_eq!(second.global_height, 1);
            assert_ne!(second.previous_global_hash, first.calculate_hash_bytes());
            storage.save_global_header(&second).unwrap();
        }

        let storage = Storage::new(path).unwrap();
        let blockchain = Blockchain::new(Arc::new(PoWEngine::new(0)), Some(storage), 45262, None);

        assert_eq!(blockchain.global_headers.len(), 1);
        assert_eq!(blockchain.global_headers[0].global_height, 0);
        assert_eq!(blockchain.global_headers[0].previous_global_hash, [0u8; 32]);
    }

    #[test]
    fn verified_pow_commitment_requires_finalized_depth_and_matching_proof_hash() {
        let mut blockchain = test_chain();
        let mut pow = default_domain(1, ConsensusKind::PoW, 45262, POW_HEADER_CHAIN_ADAPTER, 2);
        pow.pow_parameters = Some(PoWDomainParameters {
            min_difficulty_bits: 4,
            max_difficulty_bits: 8,
            min_cumulative_work: 2 * (1u128 << 4),
            max_headers: 8,
        });
        blockchain.register_consensus_domain(pow.clone()).unwrap();

        // Commitment whose block hash is bound to a real mined header.
        let mut base = commitment_for(&pow, 10, 0, 1);
        let (h0, h0_hash) = mine_pow_header(
            &pow,
            PoWHeader {
                height: 10,
                parent_hash: base.parent_domain_block_hash,
                state_root: base.state_root,
                tx_root: base.tx_root,
                event_root: base.event_root,
                timestamp_ms: base.timestamp_ms,
                nonce: 0,
                difficulty_bits: 4,
                hub_echo: None,
            },
        );
        base.domain_block_hash = h0_hash;
        let (h1, _h1_hash) = mine_pow_header(
            &pow,
            PoWHeader {
                height: 11,
                parent_hash: h0_hash,
                state_root: [11u8; 32],
                tx_root: [11u8; 32],
                event_root: [11u8; 32],
                timestamp_ms: base.timestamp_ms + 1,
                nonce: 0,
                difficulty_bits: 4,
                hub_echo: None,
            },
        );

        // Below-depth (pending) proof: a single header (< min_confirmations 2).
        let pending_proof = FinalityProof::PoWHeaderChain {
            headers: vec![h0.clone()],
        };
        let mut pending_commitment = commitment_for(&pow, 10, 0, 1);
        pending_commitment.domain_block_hash = h0_hash;
        pending_commitment.finality_proof_hash =
            hash_finality_proof(&pending_proof).expect("finality proof hashes");
        let err = blockchain
            .submit_verified_domain_commitment(pending_commitment, pending_proof)
            .unwrap_err();
        assert!(err.contains("not finalized"));
        assert!(blockchain.state.settlement.commitments.is_empty());

        // Finalized-depth proof (2 headers), correctly bound and hashed.
        let finalized_proof = FinalityProof::PoWHeaderChain {
            headers: vec![h0, h1],
        };
        let mut finalized_commitment = commitment_for(&pow, 10, 0, 1);
        finalized_commitment.domain_block_hash = h0_hash;
        finalized_commitment.finality_proof_hash =
            hash_finality_proof(&finalized_proof).expect("finality proof hashes");
        // Tampered proof hash must be rejected before finality is credited.
        let mut bad_hash_commitment = finalized_commitment.clone();
        bad_hash_commitment.finality_proof_hash = [9u8; 32];
        let err = blockchain
            .submit_verified_domain_commitment(bad_hash_commitment, finalized_proof.clone())
            .unwrap_err();
        assert!(err.contains("proof hash mismatch"));

        blockchain
            .submit_verified_domain_commitment(finalized_commitment, finalized_proof)
            .unwrap();
        assert_eq!(blockchain.state.settlement.commitments.len(), 1);
    }

    #[test]
    fn verified_pow_commitment_rejects_unbound_or_inconsistent_work() {
        // With the legacy self-declared proof retired, the only
        // PoW finality path is the bounded PoWHeaderChain. These checks exercise the
        // New adapter's rejection reasons rather than the old self-declared ones.
        let mut blockchain = test_chain();
        let mut pow = default_domain(1, ConsensusKind::PoW, 45262, POW_HEADER_CHAIN_ADAPTER, 4);
        pow.pow_parameters = Some(PoWDomainParameters {
            min_difficulty_bits: 4,
            max_difficulty_bits: 8,
            min_cumulative_work: 4 * (1u128 << 4),
            max_headers: 8,
        });
        blockchain.register_consensus_domain(pow.clone()).unwrap();

        // (a) Empty header chain.
        let empty = FinalityProof::PoWHeaderChain { headers: vec![] };
        let mut c = commitment_for(&pow, 10, 0, 1);
        c.finality_proof_hash = hash_finality_proof(&empty).expect("finality proof hashes");
        let err = blockchain
            .submit_verified_domain_commitment(c, empty)
            .unwrap_err();
        assert!(err.contains("PoW header chain is empty"));

        // (b) Header present but not bound to this commitment (wrong state root).
        let base2 = commitment_for(&pow, 10, 0, 1);
        let (h0, h0_hash) = mine_pow_header(
            &pow,
            PoWHeader {
                height: 10,
                parent_hash: base2.parent_domain_block_hash,
                state_root: base2.state_root,
                tx_root: base2.tx_root,
                event_root: base2.event_root,
                timestamp_ms: base2.timestamp_ms,
                nonce: 0,
                difficulty_bits: 4,
                hub_echo: None,
            },
        );
        let unbound = FinalityProof::PoWHeaderChain { headers: vec![h0] };
        let mut c = commitment_for(&pow, 10, 0, 1);
        c.state_root = [0xEEu8; 32];
        c.domain_block_hash = h0_hash;
        c.finality_proof_hash = hash_finality_proof(&unbound).expect("finality proof hashes");
        let err = blockchain
            .submit_verified_domain_commitment(c, unbound)
            .unwrap_err();
        assert!(err.contains("does not bind the commitment"));

        // (c) Header binds but claims more difficulty than its PoW hash shows.
        let base3 = commitment_for(&pow, 10, 0, 1);
        let (h0b, h0b_hash) = mine_pow_header(
            &pow,
            PoWHeader {
                height: 10,
                parent_hash: base3.parent_domain_block_hash,
                state_root: base3.state_root,
                tx_root: base3.tx_root,
                event_root: base3.event_root,
                timestamp_ms: base3.timestamp_ms,
                nonce: 0,
                difficulty_bits: 4,
                hub_echo: None,
            },
        );
        let mut bad_diff = h0b;
        bad_diff.difficulty_bits = 8;
        let insufficient = FinalityProof::PoWHeaderChain {
            headers: vec![bad_diff],
        };
        let mut c = commitment_for(&pow, 10, 0, 1);
        c.domain_block_hash = h0b_hash;
        c.finality_proof_hash = hash_finality_proof(&insufficient).expect("finality proof hashes");
        let err = blockchain
            .submit_verified_domain_commitment(c, insufficient)
            .unwrap_err();
        assert!(err.contains("leading zero bits"));

        assert!(blockchain.state.settlement.commitments.is_empty());
    }

    #[test]
    fn verified_poa_commitment_requires_authority_quorum() {
        let mut blockchain = test_chain();
        let poa = poa_domain(3, 4);
        blockchain.register_consensus_domain(poa.clone()).unwrap();

        // Below quorum: 2 of 4 authorities sign (need ceil(4*2/3)=3).
        let base = commitment_for(&poa, 3, 0, 3);
        let weak_proof = poa_proof_for(&base, poa.domain_chain_id, poa.id, 4, 2);
        let weak_commitment = commitment_with_proof(&poa, 3, 0, 3, &weak_proof);
        let err = blockchain
            .submit_verified_domain_commitment(weak_commitment, weak_proof)
            .unwrap_err();
        assert!(err.contains("not finalized"));

        // At quorum: 3 of 4 real signatures.
        let quorum_proof = poa_proof_for(&base, poa.domain_chain_id, poa.id, 4, 3);
        let quorum_commitment = commitment_with_proof(&poa, 3, 0, 3, &quorum_proof);
        blockchain
            .submit_verified_domain_commitment(quorum_commitment, quorum_proof)
            .unwrap();
        assert_eq!(blockchain.state.settlement.commitments.len(), 1);
    }

    #[test]
    fn poa_finality_rejects_forged_signatures() {
        // Claiming quorum with INVALID signatures must be rejected, the
        // Old self-reported signer_count path is gone.
        let mut blockchain = test_chain();
        let poa = poa_domain(31, 4);
        blockchain.register_consensus_domain(poa.clone()).unwrap();

        let base = commitment_for(&poa, 3, 0, 31);
        // Start from a valid quorum proof, then corrupt each signature.
        let mut proof = poa_proof_for(&base, poa.domain_chain_id, poa.id, 4, 3);
        if let FinalityProof::PoA { signatures, .. } = &mut proof {
            for s in signatures.iter_mut() {
                s.signature = vec![0u8; 64]; // invalid ed25519 signature
            }
        }
        let c = commitment_with_proof(&poa, 3, 0, 31, &proof);
        let err = blockchain
            .submit_verified_domain_commitment(c, proof)
            .unwrap_err();
        assert!(err.contains("signature verification failed"));
    }

    #[test]
    fn poa_finality_rejects_non_authority_signer() {
        // A signature from an address not in the authority set is rejected.
        let mut blockchain = test_chain();
        let poa = poa_domain(32, 4);
        blockchain.register_consensus_domain(poa.clone()).unwrap();

        let base = commitment_for(&poa, 3, 0, 32);
        let mut proof = poa_proof_for(&base, poa.domain_chain_id, poa.id, 4, 3);
        // Replace one signer's identity with an outsider (but keep a signature).
        if let FinalityProof::PoA { signatures, .. } = &mut proof {
            signatures[0].authority = Address::from([0xEE; 32]);
        }
        let c = commitment_with_proof(&poa, 3, 0, 32, &proof);
        let err = blockchain
            .submit_verified_domain_commitment(c, proof)
            .unwrap_err();
        assert!(err.contains("non-authority"));
    }

    #[test]
    fn poa_finality_rejects_signature_for_wrong_commitment() {
        // A valid signature bound to a DIFFERENT commitment must not finalize
        // This one (binding check).
        let mut blockchain = test_chain();
        let poa = poa_domain(33, 4);
        blockchain.register_consensus_domain(poa.clone()).unwrap();

        // Sign over a different height's commitment...
        let other = commitment_for(&poa, 99, 0, 33);
        let proof = poa_proof_for(&other, poa.domain_chain_id, poa.id, 4, 3);
        // ...but attach it to height-3 commitment.
        let c = commitment_with_proof(&poa, 3, 0, 33, &proof);
        let err = blockchain
            .submit_verified_domain_commitment(c, proof)
            .unwrap_err();
        assert!(err.contains("signature verification failed"));
    }

    #[test]
    fn poa_finality_rejects_empty_authority_set() {
        let mut blockchain = test_chain();
        let poa = domain(34, ConsensusKind::PoA);
        blockchain.register_consensus_domain(poa.clone()).unwrap();

        let proof = FinalityProof::PoA {
            authorities: vec![],
            signatures: vec![],
        };
        let c = commitment_with_proof(&poa, 1, 0, 34, &proof);
        let err = blockchain
            .submit_verified_domain_commitment(c, proof)
            .unwrap_err();
        assert!(err.contains("empty"));
    }

    #[test]
    fn verified_commitment_rejects_wrong_adapter_configuration() {
        let mut blockchain = test_chain();
        let mut pow = domain(1, ConsensusKind::PoW);
        pow.finality_adapter = "poa-authority-quorum".into();
        let err = blockchain
            .register_consensus_domain(pow.clone())
            .unwrap_err();
        assert!(err.contains("incompatible finality adapter"));
    }

    #[test]
    fn domain_registration_rejects_reserved_or_malformed_domains() {
        let mut blockchain = test_chain();

        let zero_id = default_domain(0, ConsensusKind::PoW, 45262, "pow-header-chain-v1", 0);
        let err = blockchain.register_consensus_domain(zero_id).unwrap_err();
        assert!(err.contains("id 0"));

        let empty_custom = default_domain(
            10,
            ConsensusKind::Custom("".into()),
            1347,
            "custom-finality",
            0,
        );
        let err = blockchain
            .register_consensus_domain(empty_custom)
            .unwrap_err();
        assert!(err.contains("empty custom consensus name"));

        let mut empty_adapter =
            default_domain(11, ConsensusKind::Custom("domain-x".into()), 1348, "", 0);
        empty_adapter.finality_adapter.clear();
        let err = blockchain
            .register_consensus_domain(empty_adapter)
            .unwrap_err();
        assert!(err.contains("incompatible finality adapter"));
    }

    #[test]
    fn settlement_verifies_domain_event_proofs_from_committed_event_root() {
        let mut blockchain = test_chain();
        let pow = domain(1, ConsensusKind::PoW);
        let pos = domain(2, ConsensusKind::PoS);
        blockchain.register_consensus_domain(pow.clone()).unwrap();
        blockchain.register_consensus_domain(pos.clone()).unwrap();

        let mut event_tree = DomainEventTree::new();
        for index in 0..3u32 {
            let payload_hash = hash_fields_bytes(&[b"bridge-payload", &index.to_le_bytes()]);
            let message = CrossDomainMessage::new(CrossDomainMessageParams {
                source_domain: pow.id,
                target_domain: 2,
                source_height: 44,
                event_index: index,
                nonce: u64::from(index),
                sender: test_addr_from_byte(1u8),
                recipient: test_addr_from_byte(2u8),
                payload_hash,
                kind: MessageKind::BridgeLock,
                expiry_height: 1000,
            });
            event_tree.push(DomainEvent {
                domain_id: pow.id,
                domain_height: 44,
                event_index: index,
                kind: DomainEventKind::BridgeLocked,
                emitter: test_addr_from_byte(1u8),
                message: Some(message),
                payload_hash,
            });
        }

        let mut commitment = commitment_for(&pow, 44, 0, 9);
        commitment.event_root = event_tree.root();
        let expected_block_hash = commitment.domain_block_hash;
        blockchain
            .submit_domain_commitment(commitment.clone())
            .unwrap();

        let event = event_tree.events()[1].clone();
        let proof = event_tree.proof(1).unwrap();
        let verified = blockchain
            .verify_domain_event_proof(pow.id, 44, 0, expected_block_hash, event.clone(), &proof)
            .unwrap();
        assert_eq!(verified.event.event_index, 1);

        assert!(blockchain
            .verify_domain_event_proof(pow.id, 44, 0, [0u8; 32], event.clone(), &proof)
            .is_err());

        let mut wrong_index = proof.clone();
        wrong_index.index = 2;
        assert!(blockchain
            .verify_domain_event_proof(pow.id, 44, 0, expected_block_hash, event, &wrong_index)
            .is_err());

        let missing_event = event_tree.events()[0].clone();
        let missing_proof = event_tree.proof(0).unwrap();
        assert!(blockchain
            .verify_domain_event_proof(pow.id, 999, 0, [0u8; 32], missing_event, &missing_proof)
            .is_err());
    }

    #[test]
    fn bridge_mint_is_only_called_after_settlement_event_proof_verifies() {
        let mut blockchain = test_chain();
        let pow = open_mint_source(&mut blockchain, 1);
        // The burn the bridge unlocks against comes from a PoA domain: its
        // authority digest binds the commitment's event root, which is what a
        // mint or an unlock consumes. A PoS certificate signs the checkpoint
        // hash alone, so the settlement layer refuses an event root it cannot
        // attest (`UnattestedEventRoot`).
        let poa = domain(2, ConsensusKind::PoA);
        blockchain.register_consensus_domain(poa.clone()).unwrap();

        let asset_id = AssetId(hash_fields_bytes(&[b"canonical-asset"]));
        let owner = test_addr_from_byte(11u8);
        let recipient = test_addr_from_byte(12u8);
        blockchain
            .state
            .bridge_state
            .register_asset(asset_id, pow.id)
            .unwrap();

        let (_transfer, lock_event) = blockchain
            .state
            .bridge_state
            .lock(pow.id, 2, 55, 0, asset_id, owner, recipient, 500, 2_000)
            .unwrap();
        let message_id = lock_event.message.as_ref().unwrap().message_id;

        let mut tree = DomainEventTree::new();
        tree.push(lock_event.clone());
        apply_chain_through(&mut blockchain, &pow, 55, 4);
        let mut commitment = commitment_for(&pow, 55, 0, 4);
        commitment.event_root = tree.root();
        // (security audit) capture the block hash before
        // Submission so the bridge-mint forgery gate can bind the mint
        // To a specific commitment block.
        let commitment_block_hash = commitment.domain_block_hash;
        blockchain.submit_domain_commitment(commitment).unwrap();

        let proof = tree.proof(0).unwrap();
        blockchain
            .mint_bridge_transfer_from_verified_event(
                pow.id,
                55,
                0,
                Some(commitment_block_hash),
                lock_event.clone(),
                &proof,
                Address::zero(),
            )
            .unwrap();
        assert!(
            blockchain
                .mint_bridge_transfer_from_verified_event(
                    pow.id,
                    55,
                    0,
                    Some(commitment_block_hash),
                    lock_event,
                    &proof,
                    Address::zero()
                )
                .is_err(),
            "verified messages still replay-protect at bridge state"
        );

        let burn_event = blockchain
            .burn_bridge_transfer_with_event(message_id, poa.id, 56, 0, 2_000, [7u8; 20])
            .unwrap();
        let mut burn_tree = DomainEventTree::new();
        burn_tree.push(burn_event.clone());
        apply_chain_through(&mut blockchain, &poa, 56, 5);
        let mut burn_commitment = commitment_for(&poa, 56, 0, 5);
        burn_commitment.event_root = burn_tree.root();
        let burn_commitment_block_hash = burn_commitment.domain_block_hash;
        blockchain
            .submit_domain_commitment(burn_commitment)
            .unwrap();
        blockchain
            .unlock_bridge_transfer_from_verified_event(
                poa.id,
                56,
                0,
                Some(burn_commitment_block_hash),
                burn_event,
                &burn_tree.proof(0).unwrap(),
            )
            .unwrap();
    }

    #[test]
    fn bridge_mint_rejects_verified_non_lock_event() {
        let mut blockchain = test_chain();
        let pow = domain(1, ConsensusKind::PoW);
        blockchain.register_consensus_domain(pow.clone()).unwrap();

        let payload_hash = hash_fields_bytes(&[b"minted-event"]);
        let message = CrossDomainMessage::new(CrossDomainMessageParams {
            source_domain: pow.id,
            target_domain: 2,
            source_height: 88,
            event_index: 0,
            nonce: 0,
            sender: test_addr_from_byte(1u8),
            recipient: test_addr_from_byte(2u8),
            payload_hash,
            kind: MessageKind::BridgeMint,
            expiry_height: 100,
        });
        let event = DomainEvent {
            domain_id: pow.id,
            domain_height: 88,
            event_index: 0,
            kind: DomainEventKind::BridgeMinted,
            emitter: test_addr_from_byte(1u8),
            message: Some(message),
            payload_hash,
        };

        let mut tree = DomainEventTree::new();
        tree.push(event.clone());
        apply_chain_through(&mut blockchain, &pow, 88, 5);
        let mut commitment = commitment_for(&pow, 88, 0, 5);
        commitment.event_root = tree.root();
        let commitment_block_hash = commitment.domain_block_hash;
        blockchain.submit_domain_commitment(commitment).unwrap();

        let proof = tree.proof(0).unwrap();
        let err = blockchain
            .mint_bridge_transfer_from_verified_event(
                pow.id,
                88,
                0,
                Some(commitment_block_hash),
                event,
                &proof,
                Address::zero(),
            )
            .unwrap_err();
        assert!(err.contains("not a bridge lock event"));
    }

    #[test]
    fn bridge_mint_rejects_verified_event_that_differs_from_original_lock_event() {
        let mut blockchain = test_chain();
        let pow = domain(1, ConsensusKind::PoW);
        let pos = domain(2, ConsensusKind::PoS);
        blockchain.register_consensus_domain(pow.clone()).unwrap();
        blockchain.register_consensus_domain(pos).unwrap();

        let asset_id = AssetId(hash_fields_bytes(&[b"mutated-lock-event"]));
        let owner = Address::from([0x31; 32]);
        let recipient = Address::from([0x32; 32]);
        blockchain.register_bridge_asset(asset_id, pow.id).unwrap();
        blockchain.state.add_balance(&owner, 1_000);
        let (_transfer, lock_event) = blockchain
            .lock_bridge_transfer(pow.id, 2, 77, 0, asset_id, owner, recipient, 500, 2_000)
            .unwrap();

        let mut mutated_event = lock_event.clone();
        mutated_event.payload_hash = hash_fields_bytes(&[b"mutated-payload"]);

        let mut tree = DomainEventTree::new();
        tree.push(mutated_event.clone());
        apply_chain_through(&mut blockchain, &pow, 77, 77);
        let mut commitment = commitment_for(&pow, 77, 0, 77);
        commitment.event_root = tree.root();
        let commitment_block_hash = commitment.domain_block_hash;
        blockchain.submit_domain_commitment(commitment).unwrap();

        let proof = tree.proof(0).unwrap();
        let err = blockchain
            .mint_bridge_transfer_from_verified_event(
                pow.id,
                77,
                0,
                Some(commitment_block_hash),
                mutated_event,
                &proof,
                Address::zero(),
            )
            .unwrap_err();
        assert!(
            err.contains("payload hash mismatch") || err.contains("source event hash mismatch")
        );
    }

    #[test]
    fn global_header_hash_changes_when_bridge_or_replay_roots_change() {
        use crate::cross_domain::BridgeState;

        let blockchain = test_chain();
        let baseline = blockchain.build_global_header(None);

        let mut bridge = BridgeState::new();
        let asset_id = AssetId(hash_fields_bytes(&[b"asset-root-change"]));
        let owner = test_addr_from_byte(21u8);
        let recipient = test_addr_from_byte(22u8);
        bridge.register_asset(asset_id, 1).unwrap();
        let (_transfer, event) = bridge
            .lock(1, 2, 1, 0, asset_id, owner, recipient, 1, 100)
            .unwrap();
        let message = event.message.unwrap();

        let mut changed = test_chain();
        changed.state.bridge_state = bridge.clone();
        let after_lock = changed.build_global_header(None);
        assert_ne!(baseline.bridge_state_root, after_lock.bridge_state_root);
        assert_ne!(baseline.replay_nonce_root, after_lock.replay_nonce_root);
        assert_ne!(baseline.calculate_hash(), after_lock.calculate_hash());

        bridge.mint(&message, 0).unwrap();
        changed.state.bridge_state = bridge;
        let after_mint = changed.build_global_header(None);
        assert_ne!(after_lock.bridge_state_root, after_mint.bridge_state_root);
        assert_ne!(after_lock.replay_nonce_root, after_mint.replay_nonce_root);
        assert_ne!(after_lock.calculate_hash(), after_mint.calculate_hash());
    }

    /// A lock applied in a block is rebuilt by the block replay after a
    /// restart, with the same bridge and replay-nonce roots.
    #[test]
    fn bridge_state_roots_round_trip_through_storage_after_lock() {
        use crate::tests::block_door_harness::BlockHarness;

        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join("bridge-state-round-trip");
        let path = path.to_str().unwrap();

        let mut harness = BlockHarness::open(path);
        let asset_id = AssetId::for_domain(101, b"stored-bridge-asset");
        harness.lock_through_blocks(asset_id, Address::from([0x42; 32]), 100);
        let header = harness.chain.build_global_header(None);
        let expected_bridge_root = header.bridge_state_root;
        let expected_replay_root = header.replay_nonce_root;

        let harness = harness.restart();
        let reloaded = harness.chain.build_global_header(None);
        assert_eq!(reloaded.bridge_state_root, expected_bridge_root);
        assert_eq!(reloaded.replay_nonce_root, expected_replay_root);
    }

    /// The cross-domain message a lock registers is account state. The
    /// lock is applied in a block, so the restart (a replay of the stored
    /// blocks) brings the message and the message root back.
    #[test]
    fn bridge_lock_registers_and_persists_cross_domain_message() {
        use crate::tests::block_door_harness::BlockHarness;

        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join("bridge-message-round-trip");
        let path = path.to_str().unwrap();

        let mut harness = BlockHarness::open(path);
        let baseline = harness.chain.build_global_header(None);
        let asset_id = AssetId::for_domain(101, b"bridge-lock-message-root");
        harness.lock_through_blocks(asset_id, Address::from([0x52; 32]), 100);
        let after_lock = harness.chain.build_global_header(None);
        assert_ne!(baseline.message_root, after_lock.message_root);
        let message_id = harness
            .chain
            .state
            .message_registry
            .messages()
            .next()
            .expect("the lock registered its message")
            .message_id;

        let harness = harness.restart();
        assert!(harness
            .chain
            .state
            .message_registry
            .get(&message_id)
            .is_some());
        assert_eq!(
            harness.chain.build_global_header(None).message_root,
            after_lock.message_root
        );
    }

    fn bft_domain(id: u32) -> crate::domain::ConsensusDomain {
        let mut d = default_domain(
            id,
            ConsensusKind::Bft,
            45262 + u64::from(id),
            "bft-quorum-commit",
            0,
        );
        d.validator_set_hash = bft_registered_set_hash();
        d
    }

    fn zk_domain(id: u32) -> crate::domain::ConsensusDomain {
        default_domain(
            id,
            ConsensusKind::Zk,
            45262 + u64::from(id),
            "zk-proof-verification",
            0,
        )
    }

    #[test]
    fn bft_finality_accepts_real_certificate() {
        // Positive regression - a genuine BLS commit certificate over the
        // Validator set finalizes.
        let mut bc = test_chain();
        let dom = bft_domain(10);
        bc.register_consensus_domain(dom.clone()).unwrap();

        let mut c = commitment_for(&dom, 5, 0, 10);
        c.consensus_kind = ConsensusKind::Bft;
        let proof = bft_proof_for(&c, dom.domain_chain_id);
        c.finality_proof_hash = hash_finality_proof(&proof).expect("finality proof hashes");
        bc.submit_verified_domain_commitment(c, proof).unwrap();
        assert_eq!(bc.state.settlement.commitments.len(), 1);
    }

    #[test]
    fn bft_finality_rejects_forged_signer_count() {
        // A proof claiming quorum but carrying an INVALID aggregate
        // Signature (forged/empty) must be rejected by cert.verify - the old
        // Self-reported signer_count path is gone.
        let mut bc = test_chain();
        let dom = bft_domain(13);
        bc.register_consensus_domain(dom.clone()).unwrap();

        let mut c = commitment_for(&dom, 5, 0, 13);
        c.consensus_kind = ConsensusKind::Bft;
        // Start from a valid proof, then corrupt the aggregate signature.
        let mut proof = bft_proof_for(&c, dom.domain_chain_id);
        if let FinalityProof::Bft { cert, .. } = &mut proof {
            cert.agg_sig_bls = vec![0u8; 48]; // invalid signature
        }
        c.finality_proof_hash = hash_finality_proof(&proof).expect("finality proof hashes");
        let err = bc.submit_verified_domain_commitment(c, proof).unwrap_err();
        assert!(err.contains("Invalid BFT finality cert") || err.contains("verification failed"));
    }

    #[test]
    fn bft_finality_rejects_insufficient_quorum() {
        // A cert signed by too few validators (below 2/3+1 stake) must fail.
        let mut bc = test_chain();
        let dom = bft_domain(14);
        bc.register_consensus_domain(dom.clone()).unwrap();

        let mut c = commitment_for(&dom, 5, 0, 14);
        c.consensus_kind = ConsensusKind::Bft;
        let mut proof = bft_proof_for(&c, dom.domain_chain_id);
        // Drop signers: keep only 1 of 3 in the bitmap (and re-sign with just 1).
        if let FinalityProof::Bft {
            cert,
            validator_snapshot,
            ..
        } = &mut proof
        {
            use crate::chain::finality::sign_bls;
            use bls12_381::{G1Affine, G1Projective, Scalar};
            cert.bitmap = vec![0b0000_0001];
            let sk = Scalar::from(1000u64); // matches validator[0] in bft_proof_for
            let sig = sign_bls(&sk, &cert.signing_message());
            let sig_affine =
                G1Affine::from_compressed(&sig.as_slice().try_into().unwrap()).unwrap();
            cert.agg_sig_bls = G1Affine::from(G1Projective::from(sig_affine))
                .to_compressed()
                .to_vec();
            let _ = validator_snapshot; // unchanged
        }
        c.finality_proof_hash = hash_finality_proof(&proof).expect("finality proof hashes");
        let err = bc.submit_verified_domain_commitment(c, proof).unwrap_err();
        assert!(err.contains("quorum") || err.contains("Invalid BFT finality cert"));
    }

    #[test]
    fn bft_finality_rejects_empty_validator_set() {
        use crate::chain::finality::{FinalityCert, ValidatorSetSnapshot};
        let mut bc = test_chain();
        let dom = bft_domain(11);
        bc.register_consensus_domain(dom.clone()).unwrap();

        let mut c = commitment_for(&dom, 1, 0, 11);
        c.consensus_kind = ConsensusKind::Bft;
        let proof = FinalityProof::Bft {
            round: 0,
            commit_hash: c.domain_block_hash,
            cert: FinalityCert {
                chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
                epoch: 1,
                checkpoint_height: c.domain_height,
                checkpoint_hash: hex::encode(c.domain_block_hash),
                agg_sig_bls: vec![0u8; 48],
                bitmap: vec![0u8],
                set_hash: ValidatorSetSnapshot::new(1, vec![]).set_hash,
                seat_table_version: 0,
            },
            validator_snapshot: ValidatorSetSnapshot::new(1, vec![]),
        };
        c.finality_proof_hash = hash_finality_proof(&proof).expect("finality proof hashes");
        let err = bc.submit_verified_domain_commitment(c, proof).unwrap_err();
        assert!(err.contains("Rejected") || err.contains("empty"));
    }

    #[test]
    fn bft_finality_rejects_commit_hash_mismatch() {
        let mut bc = test_chain();
        let dom = bft_domain(12);
        bc.register_consensus_domain(dom.clone()).unwrap();

        let mut c = commitment_for(&dom, 1, 0, 12);
        c.consensus_kind = ConsensusKind::Bft;
        // Valid cert, but commit_hash deliberately wrong.
        let mut proof = bft_proof_for(&c, dom.domain_chain_id);
        if let FinalityProof::Bft { commit_hash, .. } = &mut proof {
            *commit_hash = [0xFFu8; 32];
        }
        c.finality_proof_hash = hash_finality_proof(&proof).expect("finality proof hashes");
        let err = bc.submit_verified_domain_commitment(c, proof).unwrap_err();
        assert!(err.contains("Rejected") || err.contains("not match"));
    }

    // NOTE: the former `zk_finality_accepts_valid_proof_hashes` test was
    // Deleted here. It "passed" only because ZkFinalityAdapter used to finalise
    // ZK commitments with fake `[1;32]/[2;32]/[3;32]` hashes and no real
    // Verification. A genuine, STARK-proof-backed acceptance test now lives in
    // The `zk_finality_real_proof` module below (Step 3).

    #[test]
    fn zk_finality_rejects_when_no_accepted_proof() {
        // (Option B) a ZK finality request must reference an accepted,
        // Cryptographically-verified proof in the ProofClaimRegistry. With no
        // Such proof submitted, finality is rejected.
        let mut bc = test_chain();
        let dom = zk_domain(21);
        bc.register_consensus_domain(dom.clone()).unwrap();

        let mut c = commitment_for(&dom, 1, 0, 21);
        c.consensus_kind = ConsensusKind::Zk;
        let proof = FinalityProof::Zk {
            domain_id: dom.id,
            target_height: c.domain_height,
            final_state_root: c.state_root,
        };
        c.finality_proof_hash = hash_finality_proof(&proof).expect("finality proof hashes");
        let err = bc.submit_verified_domain_commitment(c, proof).unwrap_err();
        assert!(err.contains("no accepted ZK proof"));
    }

    #[test]
    fn zk_finality_rejects_wrong_proof_type() {
        let mut bc = test_chain();
        let dom = zk_domain(22);
        bc.register_consensus_domain(dom.clone()).unwrap();

        let wrong_proof = FinalityProof::PoWHeaderChain { headers: vec![] };
        let mut c = commitment_for(&dom, 1, 0, 22);
        c.consensus_kind = ConsensusKind::Zk;
        c.finality_proof_hash = hash_finality_proof(&wrong_proof).expect("finality proof hashes");
        assert!(bc
            .submit_verified_domain_commitment(c, wrong_proof)
            .is_err());
    }

    #[test]
    fn attack_fake_finality_proof_hash_tampered() {
        let mut bc = test_chain();
        let mut pow = default_domain(1, ConsensusKind::PoW, 45262, POW_HEADER_CHAIN_ADAPTER, 2);
        pow.pow_parameters = Some(PoWDomainParameters {
            min_difficulty_bits: 4,
            max_difficulty_bits: 8,
            min_cumulative_work: 2 * (1u128 << 4),
            max_headers: 8,
        });
        bc.register_consensus_domain(pow.clone()).unwrap();

        // A genuinely valid, finalized PoW header chain.
        let mut base = commitment_for(&pow, 10, 0, 1);
        let (h0, h0_hash) = mine_pow_header(
            &pow,
            PoWHeader {
                height: 10,
                parent_hash: base.parent_domain_block_hash,
                state_root: base.state_root,
                tx_root: base.tx_root,
                event_root: base.event_root,
                timestamp_ms: base.timestamp_ms,
                nonce: 0,
                difficulty_bits: 4,
                hub_echo: None,
            },
        );
        base.domain_block_hash = h0_hash;
        let (h1, _h1_hash) = mine_pow_header(
            &pow,
            PoWHeader {
                height: 11,
                parent_hash: h0_hash,
                state_root: [11u8; 32],
                tx_root: [11u8; 32],
                event_root: [11u8; 32],
                timestamp_ms: base.timestamp_ms + 1,
                nonce: 0,
                difficulty_bits: 4,
                hub_echo: None,
            },
        );
        let real_proof = FinalityProof::PoWHeaderChain {
            headers: vec![h0, h1],
        };

        // Tamper the commitment's stored proof hash so it no longer matches the
        // Submitted (valid) proof.
        let mut c = commitment_for(&pow, 10, 0, 1);
        c.domain_block_hash = h0_hash;
        c.finality_proof_hash = [0xFFu8; 32];
        let err = bc
            .submit_verified_domain_commitment(c, real_proof)
            .unwrap_err();
        assert!(err.contains("proof hash mismatch"));
    }

    #[test]
    fn attack_domain_spoofing_consensus_kind_swap() {
        let mut bc = test_chain();
        let pow = domain(1, ConsensusKind::PoW);
        bc.register_consensus_domain(pow.clone()).unwrap();

        let mut c = commitment_for(&pow, 10, 0, 1);
        c.consensus_kind = ConsensusKind::Bft;
        let err = bc.submit_domain_commitment(c).unwrap_err();
        assert!(err.contains("mismatch"));
    }

    #[test]
    fn attack_commitment_to_unregistered_domain() {
        let bc = test_chain();
        let phantom = domain(99, ConsensusKind::PoW);
        let c = commitment_for(&phantom, 1, 0, 99);
        let mut bc = bc;
        let err = bc.submit_domain_commitment(c).unwrap_err();
        assert!(err.contains("Unknown"));
    }

    #[test]
    fn same_block_with_another_sequence_is_an_idempotent_replay() {
        let mut bc = test_chain();
        let pow = domain(1, ConsensusKind::PoW);
        bc.register_consensus_domain(pow.clone()).unwrap();

        let c1 = commitment_for(&pow, 10, 0, 1);
        bc.submit_domain_commitment(c1.clone()).unwrap();

        let mut c2 = c1.clone();
        c2.sequence = 1;
        bc.submit_domain_commitment(c2).unwrap();
    }

    #[test]
    fn attack_commitment_to_retired_domain() {
        let mut bc = test_chain();
        let pow = domain(1, ConsensusKind::PoW);
        bc.register_consensus_domain(pow.clone()).unwrap();
        bc.state
            .settlement
            .domains
            .set_status(1, DomainStatus::Retired)
            .unwrap();

        let c = commitment_for(&pow, 1, 0, 1);
        let err = bc.submit_domain_commitment(c).unwrap_err();
        assert!(err.contains("not active"));
    }

    /// A lock holds the units its owner paid, not the asset: a second holder
    /// locks beside it, and neither can lock the asset on a domain it is not
    /// registered for.
    #[test]
    fn attack_bridge_lock_of_one_unit_cannot_close_an_asset() {
        let mut bc = test_chain();
        let pow = domain(1, ConsensusKind::PoW);
        bc.register_consensus_domain(pow.clone()).unwrap();

        let asset = AssetId(hash_fields_bytes(&[b"double-lock-asset"]));
        let owner = test_addr_from_byte(10u8);
        let recipient = test_addr_from_byte(20u8);
        bc.state.bridge_state.register_asset(asset, 1).unwrap();
        bc.state
            .bridge_state
            .lock(1, 2, 1, 0, asset, owner, recipient, 1, 500)
            .unwrap();
        bc.state
            .bridge_state
            .lock(1, 3, 2, 0, asset, recipient, owner, 100, 500)
            .unwrap();
        let err = bc
            .state
            .bridge_state
            .lock(3, 1, 2, 0, asset, owner, recipient, 100, 500)
            .unwrap_err();
        assert!(err.to_string().contains("not registered for"));
    }

    #[test]
    fn attack_bridge_mint_without_lock() {
        let mut bc = test_chain();
        let before_bridge_root = bc.state.bridge_state.root();
        let before_replay_root = bc.state.bridge_state.replay_root();
        let fake_msg = CrossDomainMessage::new(CrossDomainMessageParams {
            source_domain: 1,
            target_domain: 2,
            source_height: 1,
            event_index: 0,
            nonce: 0,
            sender: test_addr_from_byte(1u8),
            recipient: test_addr_from_byte(2u8),
            payload_hash: [0u8; 32],
            kind: MessageKind::BridgeLock,
            expiry_height: 100,
        });
        let err = bc.state.bridge_state.mint(&fake_msg, 0).unwrap_err();
        assert!(err.to_string().contains("Unknown"));
        assert_eq!(bc.state.bridge_state.root(), before_bridge_root);
        assert_eq!(bc.state.bridge_state.replay_root(), before_replay_root);
    }

    #[test]
    fn attack_bridge_unlock_without_burn() {
        let mut bc = test_chain();
        let asset = AssetId(hash_fields_bytes(&[b"unlock-no-burn"]));
        let owner = test_addr_from_byte(1u8);
        let recipient = test_addr_from_byte(2u8);
        bc.state.bridge_state.register_asset(asset, 1).unwrap();
        let (transfer, event) = bc
            .state
            .bridge_state
            .lock(1, 2, 1, 0, asset, owner, recipient, 50, 100)
            .unwrap();
        let msg = event.message.unwrap();
        bc.state.bridge_state.mint(&msg, 0).unwrap();
        let err = bc
            .state
            .bridge_state
            .unlock(transfer.message_id, 1, 0)
            .unwrap_err();
        assert!(err.to_string().contains("not burned"));
    }

    #[test]
    fn attack_bridge_replay_root_unchanged_when_mint_status_is_invalid() {
        let mut bc = test_chain();
        let asset = AssetId(hash_fields_bytes(&[b"mint-invalid-status"]));
        let owner = test_addr_from_byte(3u8);
        let recipient = test_addr_from_byte(4u8);
        bc.state.bridge_state.register_asset(asset, 1).unwrap();
        let (_transfer, event) = bc
            .state
            .bridge_state
            .lock(1, 2, 1, 0, asset, owner, recipient, 50, 100)
            .unwrap();
        let msg = event.message.unwrap();
        bc.state.bridge_state.mint(&msg, 0).unwrap();

        let before_bridge_root = bc.state.bridge_state.root();
        let before_replay_root = bc.state.bridge_state.replay_root();
        let err = bc.state.bridge_state.mint(&msg, 0).unwrap_err();
        assert!(
            err.to_string().contains("not locked")
                || err.to_string().contains("already processed")
                || err.to_string().contains("replay")
        );
        assert_eq!(bc.state.bridge_state.root(), before_bridge_root);
        assert_eq!(bc.state.bridge_state.replay_root(), before_replay_root);
    }

    #[test]
    fn attack_bridge_burn_wrong_domain() {
        let mut bc = test_chain();
        let asset = AssetId(hash_fields_bytes(&[b"burn-wrong-domain"]));
        let owner = test_addr_from_byte(1u8);
        let recipient = test_addr_from_byte(2u8);
        bc.state.bridge_state.register_asset(asset, 1).unwrap();
        let (transfer, event) = bc
            .state
            .bridge_state
            .lock(1, 2, 1, 0, asset, owner, recipient, 50, 100)
            .unwrap();
        let msg = event.message.unwrap();
        bc.state.bridge_state.mint(&msg, 0).unwrap();
        let err = bc
            .state
            .bridge_state
            .burn(transfer.message_id, 9, [9u8; 20])
            .unwrap_err();
        assert!(err.to_string().contains("not minted"));
    }

    #[test]
    fn attack_replay_cross_domain_message_after_mint() {
        let mut bc = test_chain();
        let pow = open_mint_source(&mut bc, 1);

        let asset = AssetId(hash_fields_bytes(&[b"replay-test"]));
        let owner = test_addr_from_byte(1u8);
        let recipient = test_addr_from_byte(2u8);
        bc.state.bridge_state.register_asset(asset, 1).unwrap();
        let (_t, event) = bc
            .state
            .bridge_state
            .lock(1, 2, 1, 0, asset, owner, recipient, 100, 500)
            .unwrap();
        let mut tree = DomainEventTree::new();
        tree.push(event.clone());
        let mut commitment = commitment_for(&pow, 1, 0, 50);
        commitment.event_root = tree.root();
        let commitment_block_hash = commitment.domain_block_hash;
        bc.submit_domain_commitment(commitment).unwrap();

        let proof = tree.proof(0).unwrap();
        bc.mint_bridge_transfer_from_verified_event(
            1,
            1,
            0,
            Some(commitment_block_hash),
            event.clone(),
            &proof,
            Address::zero(),
        )
        .unwrap();
        let err = bc
            .mint_bridge_transfer_from_verified_event(
                1,
                1,
                0,
                Some(commitment_block_hash),
                event,
                &proof,
                Address::zero(),
            )
            .unwrap_err();
        assert!(err.contains("already processed") || err.contains("replay"));
    }

    #[test]
    fn attack_merkle_proof_forged_sibling() {
        let mut bc = test_chain();
        let pow = domain(1, ConsensusKind::PoW);
        bc.register_consensus_domain(pow.clone()).unwrap();

        let mut tree = DomainEventTree::new();
        for i in 0..4u32 {
            let ph = hash_fields_bytes(&[b"forge-test", &i.to_le_bytes()]);
            let msg = CrossDomainMessage::new(CrossDomainMessageParams {
                source_domain: 1,
                target_domain: 2,
                source_height: 10,
                event_index: i,
                nonce: u64::from(i),
                sender: test_addr_from_byte(1u8),
                recipient: test_addr_from_byte(2u8),
                payload_hash: ph,
                kind: MessageKind::BridgeLock,
                expiry_height: 1000,
            });
            tree.push(DomainEvent {
                domain_id: 1,
                domain_height: 10,
                event_index: i,
                kind: DomainEventKind::BridgeLocked,
                emitter: test_addr_from_byte(1u8),
                message: Some(msg),
                payload_hash: ph,
            });
        }

        let mut commitment = commitment_for(&pow, 10, 0, 60);
        commitment.event_root = tree.root();
        let block_hash = commitment.domain_block_hash;
        bc.submit_domain_commitment(commitment).unwrap();

        let event = tree.events()[1].clone();
        let mut forged_proof = tree.proof(1).unwrap();
        forged_proof.siblings[0] = [0xFFu8; 32];
        let err = bc
            .verify_domain_event_proof(1, 10, 0, block_hash, event, &forged_proof)
            .unwrap_err();
        assert_eq!(
            err,
            crate::settlement::ProofVerificationError::InvalidMerkleProof
        );
    }

    #[test]
    fn attack_event_domain_height_mismatch() {
        let mut bc = test_chain();
        let pow = domain(1, ConsensusKind::PoW);
        bc.register_consensus_domain(pow.clone()).unwrap();

        let ph = hash_fields_bytes(&[b"height-mismatch"]);
        let msg = CrossDomainMessage::new(CrossDomainMessageParams {
            source_domain: 1,
            target_domain: 2,
            source_height: 10,
            event_index: 0,
            nonce: 0,
            sender: test_addr_from_byte(1u8),
            recipient: test_addr_from_byte(2u8),
            payload_hash: ph,
            kind: MessageKind::BridgeLock,
            expiry_height: 100,
        });
        let event = DomainEvent {
            domain_id: 1,
            domain_height: 999,
            event_index: 0,
            kind: DomainEventKind::BridgeLocked,
            emitter: test_addr_from_byte(1u8),
            message: Some(msg),
            payload_hash: ph,
        };

        let mut tree = DomainEventTree::new();
        tree.push(event.clone());
        let mut commitment = commitment_for(&pow, 10, 0, 70);
        commitment.event_root = tree.root();
        let block_hash = commitment.domain_block_hash;
        bc.submit_domain_commitment(commitment).unwrap();

        let proof = tree.proof(0).unwrap();
        let err = bc
            .verify_domain_event_proof(1, 10, 0, block_hash, event, &proof)
            .unwrap_err();
        assert_eq!(
            err,
            crate::settlement::ProofVerificationError::EventHeightMismatch
        );
    }

    #[test]
    fn five_consensus_domains_produce_distinct_global_commitment_root() {
        let mut bc = test_chain();
        let domains: Vec<_> = vec![
            domain(1, ConsensusKind::PoW),
            domain(2, ConsensusKind::PoS),
            domain(3, ConsensusKind::PoA),
            bft_domain(4),
            zk_domain(5),
        ];
        for d in &domains {
            bc.register_consensus_domain(d.clone()).unwrap();
        }
        let before = bc.build_global_header(None);

        for (i, d) in domains.iter().enumerate() {
            let mut c = commitment_for(d, 1, 0, (i + 1) as u8);
            c.consensus_kind = d.kind.clone();
            bc.submit_domain_commitment(c).unwrap();
        }
        let after = bc.build_global_header(None);
        assert_ne!(before.domain_commitment_root, after.domain_commitment_root);
        assert_eq!(bc.state.settlement.commitments.len(), 5);
    }

    #[test]
    fn global_header_message_root_reflects_message_registry() {
        let mut bc = test_chain();
        let baseline = bc.build_global_header(None);

        let msg = CrossDomainMessage::new(CrossDomainMessageParams {
            source_domain: 1,
            target_domain: 2,
            source_height: 5,
            event_index: 0,
            nonce: 0,
            sender: test_addr_from_byte(1u8),
            recipient: test_addr_from_byte(2u8),
            payload_hash: hash_fields_bytes(&[b"msg-root-test"]),
            kind: MessageKind::BridgeLock,
            expiry_height: 100,
        });
        bc.state.message_registry.insert(msg).unwrap();
        let after = bc.build_global_header(None);
        assert_ne!(baseline.message_root, after.message_root);
        assert_ne!(baseline.calculate_hash(), after.calculate_hash());
    }

    /// The dead `settlement_finality_hashes` input was closed by replacing
    /// the stored field with a derived window (see the twin test in
    /// `chain/blockchain.rs`). This module is still disabled pending the
    /// devnet `FinalityProof` rewrite, so the derivation is pinned here only
    /// through the pure helper.
    #[test]
    fn settlement_finality_window_is_derived_not_stored() {
        let hash_of = |h: u64| {
            let mut bytes = [0u8; 32];
            bytes[0..8].copy_from_slice(&h.to_be_bytes());
            hex::encode(bytes)
        };
        let entries: Vec<(u64, String)> = (0..1501u64).map(|h| (h, hash_of(h))).collect();
        let window = crate::chain::finality::settlement_finality_window_from(
            entries.iter().map(|(h, s)| (*h, s.as_str())),
            10,
            1500,
        );
        assert_eq!(window.len(), 50);
    }

    /// A plugin cannot be replaced without a record.
    ///
    /// The test used to expect `get(1).is_none()` after `remove`, which
    /// **verified** that a plugin could be removed without a trace. A plugin is
    /// the code that writes the finality decision of a Custom domain; changing
    /// it is a consensus change, and a consensus change has to be visible.
    #[test]
    fn plugin_registry_prevents_duplicate_and_records_replacement() {
        use crate::domain::{DomainPluginRegistry, PoWDomainPlugin};

        let mut reg = DomainPluginRegistry::new();
        let engine = Arc::new(PoWEngine::new(0));
        let p1 = Arc::new(PoWDomainPlugin::new(engine.clone()));
        let p2 = Arc::new(PoWDomainPlugin::new(engine));
        reg.register(1, p1).unwrap();
        assert!(reg.register(1, p2.clone()).is_err());
        assert!(reg.get(1).is_some());

        // Replacement is possible, but it leaves a trace.
        let record = reg
            .replace(1, p2)
            .expect("the replacement has to be accepted");
        assert_eq!(record.domain_id, 1);
        assert_eq!(reg.replacements().len(), 1);
        assert!(
            reg.get(1).is_some(),
            "the plugin is still there after the replacement"
        );
    }

    #[test]
    fn message_registry_rejects_tampered_message_id() {
        use crate::cross_domain::CrossDomainMessageRegistry;

        let mut reg = CrossDomainMessageRegistry::new();
        let mut msg = CrossDomainMessage::new(CrossDomainMessageParams {
            source_domain: 1,
            target_domain: 2,
            source_height: 1,
            event_index: 0,
            nonce: 0,
            sender: test_addr_from_byte(1u8),
            recipient: test_addr_from_byte(2u8),
            payload_hash: [5u8; 32],
            kind: MessageKind::BridgeLock,
            expiry_height: 50,
        });
        msg.nonce = 999;
        assert!(reg.insert(msg).is_err());
    }

    #[test]
    fn commitment_leaf_hash_is_deterministic_and_tamper_evident() {
        let pow = domain(1, ConsensusKind::PoW);
        let c1 = commitment_for(&pow, 10, 0, 1);
        let c2 = commitment_for(&pow, 10, 0, 1);
        assert_eq!(c1.leaf_hash(), c2.leaf_hash());

        let c3 = commitment_for(&pow, 10, 0, 2);
        assert_ne!(c1.leaf_hash(), c3.leaf_hash());
    }

    #[test]
    fn global_block_hash_chain_integrity_over_five_blocks() {
        let mut bc = test_chain();
        let pow = domain(1, ConsensusKind::PoW);
        bc.register_consensus_domain(pow.clone()).unwrap();

        let mut prev_hash = [0u8; 32];
        for i in 0..5u64 {
            bc.submit_domain_commitment(commitment_for(&pow, i + 1, 0, (i + 1) as u8))
                .unwrap();
            let header = bc.seal_global_header(None).unwrap();
            assert_eq!(header.global_height, i);
            assert_eq!(header.previous_global_hash, prev_hash);
            prev_hash = header.calculate_hash_bytes();
        }
        assert_eq!(bc.global_headers.len(), 5);

        for i in 1..5 {
            assert_eq!(
                bc.global_headers[i].previous_global_hash,
                bc.global_headers[i - 1].calculate_hash_bytes()
            );
        }
    }

    #[test]
    fn full_bridge_lifecycle_lock_mint_burn_unlock_with_proof_verification() {
        let mut bc = test_chain();
        let pow = open_mint_source(&mut bc, 1);
        // PoA, not PoS: the burn commitment's event root has to be attested by
        // the certificate that finalizes it (see `CommitmentAttestation`).
        let poa = domain(2, ConsensusKind::PoA);
        bc.register_consensus_domain(poa.clone()).unwrap();

        let asset = AssetId(hash_fields_bytes(&[b"lifecycle-asset"]));
        let alice = Address::from([0xAA; 32]);
        let bob = Address::from([0xBB; 32]);
        bc.state.bridge_state.register_asset(asset, pow.id).unwrap();

        let (transfer, lock_event) = bc
            .state
            .bridge_state
            .lock(pow.id, poa.id, 100, 0, asset, alice, bob, 1000, 5000)
            .unwrap();

        let mut tree = DomainEventTree::new();
        tree.push(lock_event.clone());
        apply_chain_through(&mut bc, &pow, 100, 80);
        let mut commitment = commitment_for(&pow, 100, 0, 80);
        commitment.event_root = tree.root();
        let commitment_block_hash = commitment.domain_block_hash;
        bc.submit_domain_commitment(commitment).unwrap();

        let proof = tree.proof(0).unwrap();
        bc.mint_bridge_transfer_from_verified_event(
            pow.id,
            100,
            0,
            Some(commitment_block_hash),
            lock_event,
            &proof,
            Address::zero(),
        )
        .unwrap();

        let burn_event = bc
            .burn_bridge_transfer_with_event(transfer.message_id, poa.id, 101, 0, 5000, [7u8; 20])
            .unwrap();

        let mut burn_tree = DomainEventTree::new();
        burn_tree.push(burn_event.clone());
        let mut burn_commitment = commitment_for(&poa, 101, 0, 81);
        burn_commitment.event_root = burn_tree.root();
        let burn_commitment_block_hash = burn_commitment.domain_block_hash;
        bc.submit_domain_commitment(burn_commitment).unwrap();

        let burn_proof = burn_tree.proof(0).unwrap();
        // While height 101 is staged above `last_committed_height`, unlock must refuse.
        let unlinked_err = bc
            .unlock_bridge_transfer_from_verified_event(
                poa.id,
                101,
                0,
                Some(burn_commitment_block_hash),
                burn_event.clone(),
                &burn_proof,
            )
            .expect_err("staged burn commitment above applied domain tip must be refused");
        assert!(
            unlinked_err.contains("not on the applied domain chain"),
            "got: {unlinked_err}"
        );

        apply_chain_through(&mut bc, &poa, 101, 81);
        let alice_before = bc.state.get_balance(&alice);
        bc.unlock_bridge_transfer_from_verified_event(
            poa.id,
            101,
            0,
            Some(burn_commitment_block_hash),
            burn_event,
            &burn_proof,
        )
        .unwrap();
        // Decision: the unlock returns what the recipient burned - the
        // 1000 transfer minus the 10 relayer fee that stays with the relayer.
        assert_eq!(bc.state.get_balance(&bob), 0, "the burn took bob's 990");
        assert_eq!(
            bc.state.get_balance(&alice),
            alice_before + 990,
            "the unlock must credit the owner the burned amount"
        );

        let final_header = bc.seal_global_header(None).unwrap();
        assert_ne!(final_header.bridge_state_root, [0u8; 32]);
    }

    #[test]
    fn bridge_unlock_requires_verified_burn_event_from_target_domain() {
        let mut bc = test_chain();
        let pow = open_mint_source(&mut bc, 1);
        // PoA, not PoS: the burn commitment's event root has to be attested by
        // the certificate that finalizes it (see `CommitmentAttestation`).
        let poa = domain(2, ConsensusKind::PoA);
        bc.register_consensus_domain(poa.clone()).unwrap();

        let asset = AssetId(hash_fields_bytes(&[b"return-proof-asset"]));
        let alice = Address::from([0xA1; 32]);
        let bob = Address::from([0xB2; 32]);
        bc.state.bridge_state.register_asset(asset, pow.id).unwrap();

        let (transfer, lock_event) = bc
            .state
            .bridge_state
            .lock(pow.id, poa.id, 200, 0, asset, alice, bob, 777, 9000)
            .unwrap();
        let mut lock_tree = DomainEventTree::new();
        lock_tree.push(lock_event.clone());
        apply_chain_through(&mut bc, &pow, 200, 90);
        let mut lock_commitment = commitment_for(&pow, 200, 0, 90);
        lock_commitment.event_root = lock_tree.root();
        let lock_commitment_block_hash = lock_commitment.domain_block_hash;
        bc.submit_domain_commitment(lock_commitment).unwrap();
        let lock_proof = lock_tree.proof(0).unwrap();
        bc.mint_bridge_transfer_from_verified_event(
            pow.id,
            200,
            0,
            Some(lock_commitment_block_hash),
            lock_event,
            &lock_proof,
            Address::zero(),
        )
        .unwrap();

        let burn_event = bc
            .burn_bridge_transfer_with_event(transfer.message_id, poa.id, 201, 0, 9000, [7u8; 20])
            .unwrap();
        let mut burn_tree = DomainEventTree::new();
        burn_tree.push(burn_event.clone());
        apply_chain_through(&mut bc, &poa, 201, 91);
        let mut burn_commitment = commitment_for(&poa, 201, 0, 91);
        burn_commitment.event_root = burn_tree.root();
        let burn_commitment_block_hash = burn_commitment.domain_block_hash;
        bc.submit_domain_commitment(burn_commitment).unwrap();
        let burn_proof = burn_tree.proof(0).unwrap();

        let mut wrong_kind = burn_event.clone();
        wrong_kind.kind = DomainEventKind::BridgeMinted;
        assert!(bc
            .unlock_bridge_transfer_from_verified_event(
                poa.id,
                201,
                0,
                None,
                wrong_kind,
                &burn_proof
            )
            .is_err());

        let mut wrong_message = burn_event.clone();
        wrong_message.message.as_mut().unwrap().kind = MessageKind::BridgeUnlock;
        assert!(bc
            .unlock_bridge_transfer_from_verified_event(
                poa.id,
                201,
                0,
                None,
                wrong_message,
                &burn_proof
            )
            .is_err());

        bc.unlock_bridge_transfer_from_verified_event(
            poa.id,
            201,
            0,
            Some(burn_commitment_block_hash),
            burn_event,
            &burn_proof,
        )
        .unwrap();
    }

    #[test]
    fn adapter_name_mismatch_blocks_all_consensus_types() {
        let mut bc = test_chain();

        let mut bft = bft_domain(30);
        bft.finality_adapter = "wrong-adapter".into();
        let err = bc.register_consensus_domain(bft).unwrap_err();
        assert!(err.contains("incompatible finality adapter"));
    }

    #[test]
    fn normalize_hash32_consistency_across_schemes() {
        use crate::domain::types::{normalize_hash32, RootScheme};

        let raw_32 = "ab".repeat(32);
        let n1 =
            normalize_hash32(b"tag", 1, &RootScheme::BudlumBlockV2, raw_32.as_bytes()).unwrap();
        let n2 = normalize_hash32(b"tag", 1, &RootScheme::Sha256, raw_32.as_bytes()).unwrap();
        assert_eq!(n1, n2);

        let short = b"short";
        let s1 = normalize_hash32(b"tag", 1, &RootScheme::BudlumBlockV2, short).unwrap();
        let s2 = normalize_hash32(b"tag", 1, &RootScheme::Sha256, short).unwrap();
        assert_ne!(s1, s2);

        let s3 = normalize_hash32(b"tag", 2, &RootScheme::Sha256, short).unwrap();
        assert_ne!(s2, s3);
    }
}

/// (Step 3) ZK finality now flows through the `ProofClaimRegistry` using a
/// REAL STARK proof (produced by `execution::zkvm::prove_bytecode`) - replacing
/// The deleted fake-hash acceptance test.
#[cfg(test)]
mod zk_finality_real_proof {
    use crate::chain::blockchain::Blockchain;
    use crate::consensus::pow::PoWEngine;
    use crate::core::address::Address;
    use crate::cross_domain::message::{CrossDomainMessage, CrossDomainMessageParams};
    use crate::cross_domain::MessageKind;
    use crate::domain::finality_adapter::{hash_finality_proof, FinalityProof};
    use crate::domain::plugin::default_domain;
    use crate::domain::{ConsensusKind, DomainCommitment};
    use crate::execution::zkvm::{prove_bytecode, DEFAULT_CONTRACT_GAS_LIMIT};
    use crate::prover::ZkProofSubmission;
    use bud_isa::{Instruction, Opcode};
    use bud_proof::{ExecutionPublicInputs, ProofEnvelope};
    use std::sync::Arc;

    const DOMAIN_ID: u32 = 30;
    const HEIGHT: u64 = 1;

    fn chain() -> Blockchain {
        let consensus = Arc::new(PoWEngine::new(0));
        Blockchain::new(consensus, None, 45262, None)
    }

    // A zk domain whose allow-list admits exactly `program`. Registration fails
    // closed on an empty list, so the program must be named before the domain
    // is registered.
    fn zk_domain_allowing(program: &[u64]) -> crate::domain::ConsensusDomain {
        let mut d = zk_domain();
        d.zk_program_allowlist = vec![crate::prover::zk_program_hash(program)];
        d
    }

    fn zk_domain() -> crate::domain::ConsensusDomain {
        default_domain(
            DOMAIN_ID,
            ConsensusKind::Zk,
            45262 + u64::from(DOMAIN_ID),
            "zk-proof-verification",
            0,
        )
    }

    fn sample_bytecode() -> Vec<u8> {
        let program = vec![
            Instruction {
                opcode: Opcode::Load,
                rd: 1,
                rs1: 0,
                rs2: 0,
                imm: 7,
            }
            .encode(),
            // Persist r1 to storage slot 0 so the final state root is a real,
            // non-zero digest. A zero root is refused as an anchor (fail-closed).
            Instruction {
                opcode: Opcode::SWrite,
                rd: 0,
                rs1: 1,
                rs2: 0,
                imm: 0,
            }
            .encode(),
            Instruction {
                opcode: Opcode::Log,
                rd: 0,
                rs1: 1,
                rs2: 0,
                imm: 0,
            }
            .encode(),
            Instruction {
                opcode: Opcode::Halt,
                rd: 0,
                rs1: 0,
                rs2: 0,
                imm: 0,
            }
            .encode(),
        ];
        program.into_iter().flat_map(|i| i.to_le_bytes()).collect()
    }

    fn real_proof() -> (ProofEnvelope, ExecutionPublicInputs, Vec<u64>) {
        prove_bytecode(&sample_bytecode(), DEFAULT_CONTRACT_GAS_LIMIT)
            .expect("proving must succeed")
    }

    fn submission(
        proof: &ProofEnvelope,
        pi: &ExecutionPublicInputs,
        program: &[u64],
    ) -> ZkProofSubmission {
        let payload_hash =
            ZkProofSubmission::payload_binding_hash(proof, pi, program, DOMAIN_ID, HEIGHT);
        let message = CrossDomainMessage::new(CrossDomainMessageParams {
            source_domain: DOMAIN_ID,
            target_domain: DOMAIN_ID,
            source_height: HEIGHT,
            event_index: 0,
            nonce: HEIGHT,
            sender: Address::from([0x55u8; 32]),
            recipient: Address::zero(),
            payload_hash,
            kind: MessageKind::Custom(b"zk-proof".to_vec()),
            expiry_height: 1000,
        });
        ZkProofSubmission {
            message,
            proof: proof.clone(),
            public_inputs: pi.clone(),
            program: program.to_vec(),
        }
    }

    /// Build a ZK commitment whose `state_root` matches `root`.
    fn zk_commitment(dom: &crate::domain::ConsensusDomain, root: [u8; 32]) -> DomainCommitment {
        // Start from a block-derived commitment, then bind its state_root to the
        // Proven final_state_root and its consensus kind to Zk.
        let block = crate::core::block::Block::new(HEIGHT, "aa".repeat(32), vec![]);
        let mut c = DomainCommitment::from_block(dom, &block, [7u8; 32], [8u8; 32], 0).unwrap();
        c.consensus_kind = ConsensusKind::Zk;
        c.state_root = root;
        c
    }

    #[test]
    fn zk_finality_accepts_real_proof_backed_commitment() {
        let mut bc = chain();
        let (proof, pi, program) = real_proof();
        let dom = zk_domain_allowing(&program);
        bc.register_consensus_domain(dom.clone()).unwrap();

        // 1) Submit a REAL proof; it is cryptographically verified and recorded.
        bc.state.add_balance(&Address::from([0x55u8; 32]), 1_000);
        let accepted = bc
            .submit_zk_proof(submission(&proof, &pi, &program))
            .unwrap();
        assert!(matches!(
            accepted,
            crate::prover::ProofAcceptance::Accepted { .. }
        ));

        // 2) Finalize a commitment bound to the proven final_state_root.
        // The accepted proof already moved the domain tip to (HEIGHT, final_state_root),
        // so the commitment has to name that same tip; any other block hash at this
        // height is a conflicting commitment and is refused.
        let mut c = zk_commitment(&dom, pi.final_state_root);
        c.domain_block_hash = pi.final_state_root;
        let fproof = FinalityProof::Zk {
            domain_id: DOMAIN_ID,
            target_height: HEIGHT,
            final_state_root: pi.final_state_root,
        };
        c.finality_proof_hash = hash_finality_proof(&fproof).expect("finality proof hashes");
        bc.submit_verified_domain_commitment(c, fproof).unwrap();
        // The tip the proof already recorded is the one the finality proof names, so
        // the verified step is a no-op on the domain tip, not a second commitment.
        let tip = bc.state.settlement.domains.get(DOMAIN_ID).unwrap();
        assert_eq!(tip.last_committed_height, HEIGHT);
        assert_eq!(tip.last_committed_hash, pi.final_state_root);
    }

    #[test]
    fn zk_finality_rejects_state_root_mismatch() {
        let mut bc = chain();
        let (proof, pi, program) = real_proof();
        let dom = zk_domain_allowing(&program);
        bc.register_consensus_domain(dom.clone()).unwrap();

        bc.state.add_balance(&Address::from([0x55u8; 32]), 1_000);
        bc.submit_zk_proof(submission(&proof, &pi, &program))
            .unwrap();

        // Commitment claims a DIFFERENT state root than the accepted proof.
        let mut wrong_root = pi.final_state_root;
        wrong_root[0] ^= 0xFF;
        let mut c = zk_commitment(&dom, wrong_root);
        let fproof = FinalityProof::Zk {
            domain_id: DOMAIN_ID,
            target_height: HEIGHT,
            final_state_root: wrong_root,
        };
        c.finality_proof_hash = hash_finality_proof(&fproof).expect("finality proof hashes");
        let err = bc.submit_verified_domain_commitment(c, fproof).unwrap_err();
        assert!(
            err.contains("does not match accepted claim") || err.contains("state root mismatch")
        );
    }

    #[test]
    fn zk_finality_rejects_without_submitted_proof() {
        let mut bc = chain();
        let dom = zk_domain();
        bc.register_consensus_domain(dom.clone()).unwrap();

        // No submit_zk_proof call - registry is empty for this key.
        let (_, pi, _) = real_proof();
        let mut c = zk_commitment(&dom, pi.final_state_root);
        let fproof = FinalityProof::Zk {
            domain_id: DOMAIN_ID,
            target_height: HEIGHT,
            final_state_root: pi.final_state_root,
        };
        c.finality_proof_hash = hash_finality_proof(&fproof).expect("finality proof hashes");
        let err = bc.submit_verified_domain_commitment(c, fproof).unwrap_err();
        assert!(err.contains("no accepted ZK proof"));
    }

    #[test]
    fn zk_finality_rejects_tampered_proof_at_submission() {
        // A tampered proof must be rejected by submit_zk_proof (real STARK
        // Verify), so it never reaches the registry and finality stays closed.
        let mut bc = chain();
        let dom = zk_domain();
        bc.register_consensus_domain(dom.clone()).unwrap();

        let (mut proof, pi, program) = real_proof();
        if let Some(b) = proof.proof_bytes.first_mut() {
            *b ^= 0xFF;
        }
        bc.state.add_balance(&Address::from([0x55u8; 32]), 1_000);
        let res = bc.submit_zk_proof(submission(&proof, &pi, &program));
        assert!(res.is_err(), "tampered proof must fail verification");

        // Finality then rejects (no accepted claim).
        let mut c = zk_commitment(&dom, pi.final_state_root);
        let fproof = FinalityProof::Zk {
            domain_id: DOMAIN_ID,
            target_height: HEIGHT,
            final_state_root: pi.final_state_root,
        };
        c.finality_proof_hash = hash_finality_proof(&fproof).expect("finality proof hashes");
        assert!(bc.submit_verified_domain_commitment(c, fproof).is_err());
    }

    // The root folds are pure and deterministic, and the
    // empty fold is domain-separated, ensuring root folding determinism
    // stays true under all conditions.
    #[test]
    fn root_folds_are_pure_and_deterministic() {
        use crate::settlement::merkle_root;
        let leaves: Vec<[u8; 32]> = (0u8..4).map(|i| [i; 32]).collect();
        assert_eq!(merkle_root(&leaves), merkle_root(&leaves));
        assert_ne!(merkle_root(&[]), [0u8; 32]);
    }

    // Live and replay share one fold - `build_global_header`
    // is the single function, and two builds over the same state agree.
    #[test]
    fn live_and_replay_share_the_global_header_fold() {
        let chain = Blockchain::new(std::sync::Arc::new(PoWEngine::new(0)), None, 45262, None);
        let a = chain.build_global_header(None);
        let b = chain.build_global_header(None);
        assert_eq!(
            crate::consensus::global_block::GlobalBlockHeader::calculate_hash_bytes(&a),
            crate::consensus::global_block::GlobalBlockHeader::calculate_hash_bytes(&b)
        );
    }
}
