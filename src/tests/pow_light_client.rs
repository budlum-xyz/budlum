use crate::chain::blockchain::Blockchain;
use crate::consensus::pow::PoWEngine;
use crate::core::address::Address;

use crate::cross_domain::DomainEventTree;
use crate::domain::finality_adapter::leading_zero_bits;
use crate::domain::{
    default_domain, hash_finality_proof, hash_pow_header, ConsensusKind, DomainCommitment,
    FinalityProof, PoWDomainParameters, PoWHeader, POW_HEADER_CHAIN_ADAPTER,
};
use std::collections::BTreeMap;
use std::sync::Arc;

fn address(byte: u8) -> Address {
    Address::from([byte; 32])
}

fn mine_header(
    domain: &crate::domain::ConsensusDomain,
    mut header: PoWHeader,
) -> (PoWHeader, [u8; 32]) {
    loop {
        let hash = hash_pow_header(domain, &header).expect("supported hash scheme");
        if leading_zero_bits(&hash) >= header.difficulty_bits {
            return (header, hash);
        }
        header.nonce = header.nonce.checked_add(1).expect("test nonce space");
    }
}

#[test]
fn pow_header_finality_authorizes_bridge_mint_but_legacy_does_not() {
    let mut chain = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);

    // Six confirmations: the fewest the global finality certificate counts
    // as safe for value on a work-backed domain.
    let mut source = default_domain(41, ConsensusKind::PoW, 41_001, POW_HEADER_CHAIN_ADAPTER, 6);
    source.operator = Some(address(41));
    source.bridge_enabled = true;
    source.pow_parameters = Some(PoWDomainParameters {
        min_difficulty_bits: 4,
        max_difficulty_bits: 8,
        min_cumulative_work: 6 * (1u128 << 4),
        max_headers: 8,
    });
    chain
        .register_consensus_domain(source.clone())
        .expect("light-client domain registration");

    let mut target = default_domain(42, ConsensusKind::PoA, 42_001, "poa-authority-quorum", 0);
    target.operator = Some(address(42));
    target.bridge_enabled = true;
    chain
        .register_consensus_domain(target)
        .expect("target domain registration");

    // The legacy domain remains usable for archival settlement, but its
    // Self-declared confirmation proof must never authorize mint.
    let mut legacy = default_domain(43, ConsensusKind::PoW, 43_001, "pow-header-chain-v1", 64);
    legacy.operator = Some(address(43));
    legacy.bridge_enabled = true;
    chain
        .register_consensus_domain(legacy)
        .expect("legacy domain remains decodable/registerable");

    let asset = crate::cross_domain::AssetId([0xA5; 32]);
    chain
        .register_bridge_asset(asset, source.id)
        .expect("asset registration");
    // Lock-and-mint opens for a source domain once its ceiling is installed.
    // Both domains get one, so the legacy refusal below is the finality
    // gate's and not the closed ceiling's.
    chain.install_test_bridge_ceiling(source.id);
    chain.install_test_bridge_ceiling(43);
    // Lock debits owner balance.
    chain
        .fund_development_account(&address(7))
        .expect("devnet faucet");
    chain
        .fund_development_account(&address(8))
        .expect("devnet faucet");
    let (_transfer, event) = chain
        .lock_bridge_transfer(source.id, 42, 1, 0, asset, address(7), address(8), 500, 100)
        .expect("bridge lock");

    let mut events = DomainEventTree::new();
    events.push(event.clone());
    let event_proof = events.proof(0).expect("single-event proof");

    let mut commitment = DomainCommitment {
        domain_id: source.id,
        domain_height: 1,
        domain_block_hash: [0u8; 32],
        parent_domain_block_hash: [0u8; 32],
        state_root: [1u8; 32],
        tx_root: [2u8; 32],
        event_root: events.root(),
        finality_proof_hash: [0u8; 32],
        consensus_kind: ConsensusKind::PoW,
        validator_set_hash: source.validator_set_hash,
        timestamp_ms: 1_000,
        sequence: 0,
        producer: None,
        state_updates: BTreeMap::new(),
        hub_echo: None,
        echo_opening: None,
        delivered: Vec::new(),
    };

    let mut headers = Vec::new();
    let mut parent = commitment.parent_domain_block_hash;
    for height in 1u64..=6 {
        let byte = u8::try_from(height).expect("small height");
        let (header, hash) = mine_header(
            &source,
            PoWHeader {
                height,
                parent_hash: parent,
                state_root: if height == 1 {
                    commitment.state_root
                } else {
                    [byte.wrapping_mul(3); 32]
                },
                tx_root: if height == 1 {
                    commitment.tx_root
                } else {
                    [byte.wrapping_mul(3).wrapping_add(1); 32]
                },
                event_root: if height == 1 {
                    commitment.event_root
                } else {
                    [byte.wrapping_mul(3).wrapping_add(2); 32]
                },
                timestamp_ms: 999 + u128::from(byte),
                nonce: 0,
                difficulty_bits: 4,
                hub_echo: None,
            },
        );
        if height == 1 {
            commitment.domain_block_hash = hash;
        }
        parent = hash;
        headers.push(header);
    }
    let proof = FinalityProof::PoWHeaderChain { headers };
    commitment.finality_proof_hash = hash_finality_proof(&proof).unwrap();

    chain
        .submit_verified_domain_commitment(commitment.clone(), proof)
        .expect("real header chain finalizes and applies the commitment");
    chain
        .mint_bridge_transfer_from_verified_event(
            source.id,
            commitment.domain_height,
            commitment.sequence,
            Some(commitment.domain_block_hash),
            event,
            &event_proof,
            Address::zero(),
        )
        .expect("header-chain-finalized PoW event may mint");

    let legacy_error = chain
        .mint_bridge_transfer_from_verified_event(
            43,
            1,
            0,
            Some([0u8; 32]),
            events.events()[0].clone(),
            &event_proof,
            Address::zero(),
        )
        .expect_err("legacy self-declared PoW must stay mint-gated");
    // The legacy PoW domain never finalized a commitment, so its mint is
    // Gated by the applied-domain-chain height check (no tip). The rejection
    // Must mention the missing/finality-gated state.
    assert!(
        legacy_error.contains("not on the applied domain chain")
            || legacy_error.contains("tip 0")
            || legacy_error.contains(POW_HEADER_CHAIN_ADAPTER),
        "legacy self-declared PoW must stay mint-gated, got: {legacy_error}"
    );
}

/// Shared fixture: a registered `PoW` header-chain domain plus four chained
/// mined headers. The first header's state root is parameterized so tests
/// can exercise the zero-root boundary; the later headers always carry
/// distinct non-zero roots.
fn pow_fixture_for(
    domain_id: u32,
    domain_chain_id: u64,
    first_state_root: [u8; 32],
) -> (
    Blockchain,
    crate::domain::ConsensusDomain,
    Vec<(PoWHeader, [u8; 32])>,
) {
    let mut chain = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);

    let mut source = default_domain(
        domain_id,
        ConsensusKind::PoW,
        domain_chain_id,
        POW_HEADER_CHAIN_ADAPTER,
        3,
    );
    source.operator = Some(address(41));
    source.bridge_enabled = true;
    source.pow_parameters = Some(PoWDomainParameters {
        min_difficulty_bits: 4,
        max_difficulty_bits: 8,
        min_cumulative_work: 3 * (1u128 << 4),
        max_headers: 8,
    });
    chain
        .register_consensus_domain(source.clone())
        .expect("light-client domain registration");

    let mut mined = Vec::new();
    let mut parent = [0u8; 32];
    for (i, height) in (1u64..=4).enumerate() {
        let state_root = if i == 0 {
            first_state_root
        } else {
            [10u8 + i as u8; 32]
        };
        let (header, hash) = mine_header(
            &source,
            PoWHeader {
                height,
                parent_hash: parent,
                state_root,
                tx_root: [2u8; 32],
                event_root: [5u8; 32],
                // `height` is the `u64` from the range, and this field is `u128`:
                // `1_000 + height` infers `u64` and the field then refuses it (E0308).
                timestamp_ms: 1_000 + u128::from(height),
                nonce: 0,
                difficulty_bits: 4,
                hub_echo: None,
            },
        );
        parent = hash;
        mined.push((header, hash));
    }
    (chain, source, mined)
}

fn pow_fixture(
    first_state_root: [u8; 32],
) -> (
    Blockchain,
    crate::domain::ConsensusDomain,
    Vec<(PoWHeader, [u8; 32])>,
) {
    // Use the canonical recognized Bitcoin PoW domain (id=3, canonical_chain_id=0);
    // permissionless PoW domains outside the canonical set are intentionally
    // disallowed from anchoring into `external_roots`.
    pow_fixture_for(
        crate::core::transaction::ExternalChain::Bitcoin.domain_id(),
        crate::core::transaction::ExternalChain::Bitcoin.canonical_chain_id(),
        first_state_root,
    )
}

/// Bind a three-header sliding window to a domain commitment: the window's
/// first header is the target (height, parent, roots, timestamp, hash); the
/// rest provide the confirmation depth.
fn commitment_for_window(
    source: &crate::domain::ConsensusDomain,
    window: &[(PoWHeader, [u8; 32])],
) -> (DomainCommitment, FinalityProof) {
    let target = &window[0].0;
    let proof = FinalityProof::PoWHeaderChain {
        headers: window.iter().map(|(header, _)| header.clone()).collect(),
    };
    let commitment = DomainCommitment {
        domain_id: source.id,
        domain_height: target.height,
        domain_block_hash: window[0].1,
        parent_domain_block_hash: target.parent_hash,
        state_root: target.state_root,
        tx_root: target.tx_root,
        event_root: target.event_root,
        finality_proof_hash: hash_finality_proof(&proof).unwrap(),
        consensus_kind: ConsensusKind::PoW,
        validator_set_hash: source.validator_set_hash,
        timestamp_ms: target.timestamp_ms,
        sequence: target.height - 1,
        producer: None,
        state_updates: BTreeMap::new(),
        hub_echo: None,
        echo_opening: None,
        delivered: Vec::new(),
    };
    (commitment, proof)
}

#[test]
fn finalized_pow_commitment_anchors_external_root() {
    let (mut chain, source, mined) = pow_fixture([1u8; 32]);
    let (commitment, proof) = commitment_for_window(&source, &mined[0..3]);
    chain
        .submit_verified_domain_commitment(commitment, proof)
        .expect("real header chain finalizes");
    assert_eq!(
        chain.state.external_roots.get(&source.id),
        Some(&[1u8; 32]),
        "a finalized commitment must anchor its state root in the consensus registry"
    );
}

#[test]
fn zero_state_root_commitment_is_refused_fail_closed() {
    let (mut chain, source, mined) = pow_fixture([0u8; 32]);
    let (commitment, proof) = commitment_for_window(&source, &mined[0..3]);
    let err = chain
        .submit_verified_domain_commitment(commitment, proof)
        .expect_err("a zero state root must not finalize");
    assert!(err.contains("zero state root"), "got: {err}");
    assert!(
        chain.state.external_roots.is_empty(),
        "no anchor may be written for a zero root"
    );
    let domain = chain
        .state
        .settlement
        .domains
        .get(source.id)
        .expect("domain registered");
    assert_eq!(
        domain.last_committed_height, 0,
        "the domain must not advance without an anchor"
    );
}

#[test]
fn newer_finalized_commitment_supersedes_older_anchor() {
    let (mut chain, source, mined) = pow_fixture([1u8; 32]);

    let (first, first_proof) = commitment_for_window(&source, &mined[0..3]);
    chain
        .submit_verified_domain_commitment(first, first_proof)
        .expect("first commitment finalizes");
    assert_eq!(
        chain.state.external_roots.get(&source.id),
        Some(&[1u8; 32]),
        "first anchor written"
    );

    let second_root = mined[1].0.state_root;
    assert_ne!(second_root, [0u8; 32]);
    let (second, second_proof) = commitment_for_window(&source, &mined[1..4]);
    chain
        .submit_verified_domain_commitment(second, second_proof)
        .expect("second commitment finalizes");
    assert_eq!(
        chain.state.external_roots.get(&source.id),
        Some(&second_root),
        "one latest finalized root per domain: the newer anchor supersedes"
    );
}

#[test]
fn permissionless_pow_domain_does_not_anchor_external_root() {
    let (mut chain, source, mined) = pow_fixture_for(41, 41_001, [1u8; 32]);
    let (commitment, proof) = commitment_for_window(&source, &mined[0..3]);
    chain
        .submit_verified_domain_commitment(commitment, proof)
        .expect("permissionless PoW commitment still advances its domain");
    assert_eq!(
        chain.state.external_roots.get(&source.id),
        None,
        "permissionless PoW domain outside the canonical set must never write external_roots"
    );
}

#[test]
fn bitcoin_spv_commitment_finalizes_through_settlement_without_zero_root_anchor() {
    use crate::domain::producer::{
        build_bitcoin_spv_commitment, BitcoinBlockContent, BitcoinSpvChainSpec,
    };
    use crate::domain::BITCOIN_SPV_ADAPTER;

    let mut chain = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
    let mut source = default_domain(3, ConsensusKind::PoW, 0, BITCOIN_SPV_ADAPTER, 2);
    source.operator = Some(address(3));
    source.bridge_enabled = false;
    source.pow_parameters = Some(PoWDomainParameters {
        min_difficulty_bits: 1,
        max_difficulty_bits: 16,
        min_cumulative_work: 4,
        max_headers: 8,
    });
    chain
        .register_consensus_domain(source.clone())
        .expect("bitcoin-spv domain registration");

    let built = build_bitcoin_spv_commitment(&BitcoinSpvChainSpec {
        domain: source.clone(),
        parent_hash: [0u8; 32],
        height: 1,
        sequence: 0,
        producer: None,
        blocks: vec![
            BitcoinBlockContent {
                version: 1,
                merkle_root: [0xA1; 32],
                timestamp: 1_700_000_000,
                bits: 0x207f_ffff,
            },
            BitcoinBlockContent {
                version: 1,
                merkle_root: [0xA2; 32],
                timestamp: 1_700_000_600,
                bits: 0x207f_ffff,
            },
        ],
    })
    .expect("bitcoin spv build");

    if let FinalityProof::BitcoinSpv { headers } = &built.proof {
        assert_eq!(headers[0].block_hash(), built.commitment.domain_block_hash);
    } else {
        panic!("expected FinalityProof::BitcoinSpv");
    }

    chain
        .submit_verified_domain_commitment(built.commitment.clone(), built.proof.clone())
        .expect("bitcoin-spv commitment advances domain without zero-state-root contradiction");
    let dom = chain
        .state
        .settlement
        .domains
        .get(source.id)
        .expect("domain kept");
    assert_eq!(dom.last_committed_height, 1);
    assert_eq!(dom.last_committed_hash, built.commitment.domain_block_hash);
    assert!(
        !chain.state.external_roots.contains_key(&source.id),
        "bitcoin-spv commits tx_root only and must never write zero to external_roots"
    );
}

#[test]
fn bitcoin_spv_non_zero_state_root_and_bridge_relay_are_rejected() {
    use crate::domain::producer::{
        build_bitcoin_spv_commitment, BitcoinBlockContent, BitcoinSpvChainSpec,
    };
    use crate::domain::BITCOIN_SPV_ADAPTER;
    use crate::settlement::domains::CommitmentAttestation;

    let mut chain = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
    let mut source = default_domain(51, ConsensusKind::PoW, 51_001, BITCOIN_SPV_ADAPTER, 1);
    source.operator = Some(address(51));
    source.pow_parameters = Some(PoWDomainParameters {
        min_difficulty_bits: 1,
        max_difficulty_bits: 16,
        min_cumulative_work: 2,
        max_headers: 8,
    });
    chain.register_consensus_domain(source.clone()).unwrap();

    let att = CommitmentAttestation::for_domain(&source);
    assert!(!att.state_root && !att.event_root && att.tx_root && att.parent);

    let mut built = build_bitcoin_spv_commitment(&BitcoinSpvChainSpec {
        domain: source,
        parent_hash: [0u8; 32],
        height: 1,
        sequence: 0,
        producer: None,
        blocks: vec![BitcoinBlockContent {
            version: 1,
            merkle_root: [0xB1; 32],
            timestamp: 1_700_000_000,
            bits: 0x207f_ffff,
        }],
    })
    .unwrap();
    built.commitment.state_root = [0x99; 32];
    built.commitment.finality_proof_hash = hash_finality_proof(&built.proof).unwrap();
    let err = chain
        .submit_verified_domain_commitment(built.commitment, built.proof)
        .expect_err("non-zero state_root must be rejected by bitcoin-spv-v1");
    assert!(
        err.contains("state root") || err.contains("Rejected"),
        "unexpected error: {err}"
    );
}
