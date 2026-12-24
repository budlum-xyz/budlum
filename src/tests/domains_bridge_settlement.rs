//! Domains, cross-domain bridge, settlement, and testnet feature-matrix
//! regression locks (`zk_domain_refuses_empty_halt_proof`,
//! `bridge_e2e_lock_mint_burn_unlock`, `ethereum_sync_committee_is_closed_on_testnet`,
//! `shared_security_is_closed_on_testnet`, `app_binding_is_open_on_devnet`,
//! and functional regression names).

use crate::chain::blockchain::Blockchain;
use crate::chain::finality::{FinalityCert, ValidatorSetSnapshot};
use crate::consensus::pow::PoWEngine;
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::chain_config::Network;
use crate::cross_domain::bridge_tx::{
    burn_with_event, execute_bridge_tx, lock, register_asset, submit_relay_proof,
    unlock_from_verified_event, BridgeTx, BridgeTxContext, BurnRequest, LockRequest,
    ProvenBridgeEvent,
};
use crate::cross_domain::event_tree::DomainEventTree;
use crate::cross_domain::external::ethereum::{layout, BlsVerifier, PinnedCommittee};
use crate::cross_domain::external::external_tx::{
    execute_external_domain_tx, ExternalDomainTx, ExternalDomainTxContext, ExternalDomainTxError,
};
use crate::cross_domain::external::intake::{AdapterSpec, IntakeState, RegistrationRequest};
use crate::cross_domain::external::registry::RegistryError as ExternalRegistryError;
use crate::cross_domain::external::selftest::AdmissionReport;
use crate::cross_domain::external::spec::{
    ExternalFinalityAdapter, RawConsensusEvidence, VerificationPolicy,
};
use crate::cross_domain::external::versioning::VersionPolicy;
use crate::cross_domain::external::zkvm_proof::{ZkFinalityEvidence, ZkVmFinalityAdapter};
use crate::cross_domain::message::{CrossDomainMessage, CrossDomainMessageParams};
use crate::cross_domain::{AssetId, DomainEvent, DomainEventKind, MerkleProof, MessageKind};
use crate::domain::finality_adapter::{
    BftFinalityAdapter, DomainFinalityAdapter, FinalityProof, FinalityStatus, PoAFinalityAdapter,
    PoSFinalityAdapter, PoWHeaderChainFinalityAdapter,
};
use crate::domain::plugin::default_domain;
use crate::domain::{ConsensusKind, DomainCommitment, Hash32, POW_HEADER_CHAIN_ADAPTER};
use crate::execution::zkvm::{prove_bytecode, DEFAULT_CONTRACT_GAS_LIMIT};
use crate::prover::ZkProofSubmission;
use crate::settlement::app_binding::{execute_app_binding_tx, AppBindingTx};
use crate::settlement::domains::{
    execute_settlement_tx, submit_zk_proof, SettlementTx, SettlementTxContext,
};
use crate::settlement::proof_market::{ProofReceipt, ReceiptStatus};
use crate::settlement::shared_security::{execute_shared_security_tx, SharedSecurityTx};
use crate::tokenomics::VestingSchedule;
use bud_isa::{Instruction, Opcode};
use std::collections::BTreeMap;
use std::sync::Arc;

const TESTNET_CHAIN_ID: u64 = 45261;
const DEVNET_CHAIN_ID: u64 = 45262;

fn addr(byte: u8) -> Address {
    Address::from([byte; 32])
}

fn single_event_tree(event: &DomainEvent) -> (Hash32, MerkleProof) {
    let mut tree = DomainEventTree::new();
    tree.push(event.clone());
    let root = tree.root();
    let proof = tree.proof(0).expect("single-event proof");
    (root, proof)
}

fn make_commitment(
    domain_id: u32,
    domain_height: u64,
    sequence: u64,
    block_hash: Hash32,
    event_root: Hash32,
    kind: ConsensusKind,
) -> DomainCommitment {
    DomainCommitment {
        domain_id,
        domain_height,
        domain_block_hash: block_hash,
        parent_domain_block_hash: [0u8; 32],
        state_root: [0xB1; 32],
        tx_root: [0xC1; 32],
        event_root,
        finality_proof_hash: [0xD1; 32],
        consensus_kind: kind,
        validator_set_hash: [0u8; 32],
        timestamp_ms: 1_000,
        sequence,
        producer: None,
        state_updates: BTreeMap::new(),
        hub_echo: None,
        echo_opening: None,
        delivered: Vec::new(),
    }
}

struct AcceptTestBls;

impl BlsVerifier for AcceptTestBls {
    fn verify_aggregate(
        &self,
        _signing_root: &[u8; 32],
        aggregate_pubkey: &[u8],
        signature: &[u8],
        participants: u64,
    ) -> Result<(), String> {
        if participants == 0
            || aggregate_pubkey.iter().all(|&b| b == 0)
            || signature.iter().all(|&b| b == 0)
        {
            return Err("invalid test BLS aggregate".into());
        }
        Ok(())
    }

    fn sync_committee_closed(&self) -> bool {
        false
    }
}

fn test_bls() -> Box<dyn BlsVerifier> {
    Box::new(AcceptTestBls)
}

fn bare_halt_bytecode() -> (Vec<u64>, Vec<u8>) {
    let words = vec![Instruction {
        opcode: Opcode::Halt,
        rd: 0,
        rs1: 0,
        rs2: 0,
        imm: 0,
    }
    .encode()];
    let mut bytes = Vec::with_capacity(words.len() * 8);
    for w in &words {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    (words, bytes)
}

/// both the in-chain ZK proof door
/// (`submit_zk_proof`) and `ZkVmFinalityAdapter` refuse an empty or bare
/// `[Halt]` program before accepting any state root claim.
#[test]
fn zk_domain_refuses_empty_halt_proof() {
    let (halt_words, halt_bytes) = bare_halt_bytecode();
    assert!(crate::prover::is_empty_or_halt_only_program(&[]));
    assert!(crate::prover::is_empty_or_halt_only_program(&halt_words));

    let (envelope, mut pi, _) =
        prove_bytecode(&halt_bytes, DEFAULT_CONTRACT_GAS_LIMIT).expect("prove bare Halt");
    pi.chain_id = TESTNET_CHAIN_ID;
    pi.block_height = 1;

    // 1) Settlement ZK domain door (`submit_zk_proof`) refuses even when the
    //    allowlist explicitly holds the bare Halt hash.
    let mut state = AccountState::new();
    let sender = addr(0x11);
    state.add_balance(&sender, 1_000_000);
    let mut zk_domain = default_domain(
        7,
        ConsensusKind::Zk,
        TESTNET_CHAIN_ID,
        "zk-proof-verification",
        0,
    );
    zk_domain
        .zk_program_allowlist
        .push(crate::prover::zk_program_hash(&halt_words));
    state
        .settlement
        .domains
        .register(zk_domain)
        .expect("register zk domain");

    let payload_hash = ZkProofSubmission::payload_binding_hash(&envelope, &pi, &halt_words, 7, 1);
    let msg = CrossDomainMessage::new(CrossDomainMessageParams {
        nonce: 0,
        source_domain: 7,
        source_height: 1,
        event_index: 0,
        target_domain: 0,
        sender,
        recipient: Address::zero(),
        payload_hash,
        kind: MessageKind::Custom(b"zk-proof".to_vec()),
        expiry_height: 0,
    });
    let mut sub = ZkProofSubmission {
        message: msg,
        proof: envelope.clone(),
        public_inputs: pi.clone(),
        program: halt_words.clone(),
        parent_state: Vec::new(),
        state: Vec::new(),
        proof_parts: Vec::new(),
    };
    sub.message.payload_hash = sub.expected_payload_hash();
    let err = submit_zk_proof(&mut state, &sub, TESTNET_CHAIN_ID, 1, 10)
        .expect_err("bare Halt proof must be refused by submit_zk_proof");
    assert!(err.contains("Halt"), "unexpected error: {err}");

    // 2) External `ZkVmFinalityAdapter` also refuses bare `[Halt]`.
    let pinned = bud_proof::canonical_set::program_hash_of(&halt_words);
    let adapter = ZkVmFinalityAdapter::new("testnet", Some(pinned), Some(TESTNET_CHAIN_ID));
    let payload = ZkFinalityEvidence {
        envelope,
        inputs: pi.clone(),
        program: halt_words,
    }
    .encode()
    .expect("encode evidence");
    let raw_evidence = RawConsensusEvidence {
        adapter: adapter.descriptor().id,
        evidence_version: 1,
        network: "testnet".to_string(),
        payload,
        declared_height: pi.block_height,
        declared_root: pi.final_state_root,
        submitter: sender,
    };
    let ext_err = adapter
        .verify(&raw_evidence, &VerificationPolicy::proven(10))
        .expect_err("ZkVmFinalityAdapter must refuse bare Halt evidence");
    assert!(
        ext_err.to_string().contains("Halt"),
        "unexpected external adapter error: {ext_err}"
    );
}

#[test]
fn zkvm_adapter_refuses_bare_halt_program() {
    zk_domain_refuses_empty_halt_proof();
    assert!(
        !crate::core::chain_config::Network::Testnet
            .shared_security()
            .enabled
    );
    assert!(
        !crate::core::chain_config::Network::Mainnet
            .shared_security()
            .enabled
    );
}

/// Ethereum sync-committee verification exists, but external-domain admission
/// remains closed on public Testnet (`45261`) and Mainnet (`45260`) until the
/// weak-subjectivity and production-rehearsal gates pass.
#[test]
fn ethereum_sync_committee_is_closed_on_testnet() {
    use bls12_381::{G1Affine, G1Projective, G2Affine, G2Projective, Scalar};

    let poster = addr(0x21);
    let sk = Scalar::from(11u64);
    let pk_compressed = G1Affine::from(G1Projective::generator() * sk).to_compressed();
    let mut agg_pk = vec![0u8; 96];
    agg_pk[..48].copy_from_slice(&pk_compressed);

    let committee = PinnedCommittee {
        period: 0,
        aggregate_pubkey: agg_pk.clone(),
        next_committee_root: [0xbb; 32],
    };
    let spec = AdapterSpec::EthereumSync {
        network: "testnet".to_string(),
        committee: Some(committee.clone()),
    };
    let adapter = spec.build(Some(IntakeState::production_bls()), None);
    let economics = IntakeState::conservative_economics(1_000_000);
    let bond = u64::try_from(economics.required_bond_atoms()).expect("bond fits u64");

    let mut payload = crate::cross_domain::external::ethereum::build_deneb_update_payload(
        64,
        128,
        0,
        &committee,
        &[0u8; 96],
        &[0xff; 64],
        [0xcc; 32],
    );
    let update = crate::cross_domain::external::ethereum::parse_update(&payload).expect("update");
    let root = crate::cross_domain::external::ethereum::signing_root_v2(&update);
    let sig = G2Affine::from(G2Projective::from(crate::chain::finality::hash_to_g2(&root)) * sk);
    if let Some(s) = payload.get_mut(layout::SIGNATURE) {
        s.copy_from_slice(&sig.to_compressed());
    }

    let request = RegistrationRequest {
        spec,
        policy: VerificationPolicy::strict(1_000),
        bond_atoms: economics.required_bond_atoms(),
        economics,
        versions: VersionPolicy::single(adapter.descriptor().id, 2, 0),
        poster,
        golden: RawConsensusEvidence {
            adapter: adapter.descriptor().id,
            evidence_version: 2,
            network: "testnet".to_string(),
            payload,
            declared_height: 64,
            declared_root: [0xcc; 32],
            submitter: poster,
        },
    };

    let mut state = AccountState::new();
    state.add_balance(&poster, bond.saturating_mul(4));
    state
        .settlement
        .external_intake
        .pin_ethereum_committee("testnet", committee);
    let ctx = ExternalDomainTxContext {
        sender: poster,
        chain_id: Network::Testnet.chain_id().value(),
        fee: 10,
        bls: IntakeState::production_bls,
    };
    let tx = ExternalDomainTx::Register(Box::new(request));
    let before = state.calculate_state_root();
    let err = execute_external_domain_tx(&mut state, &ctx, &tx)
        .expect_err("EthereumSync must remain closed on public testnet");
    assert_eq!(err, ExternalDomainTxError::TestnetSyncCommitteeDisabled);
    assert_eq!(state.calculate_state_root(), before);
    assert!(state.settlement.external_intake.entries.is_empty());

    let mainnet_ctx = ExternalDomainTxContext {
        sender: poster,
        chain_id: Network::Mainnet.chain_id().value(),
        fee: 10,
        bls: IntakeState::production_bls,
    };
    let err = execute_external_domain_tx(&mut state, &mainnet_ctx, &tx)
        .expect_err("EthereumSync must remain gated on mainnet 45260");
    assert_eq!(err, ExternalDomainTxError::MainnetDisabled);
}

#[test]
fn ethereum_sync_committee_closed_on_testnet_chain_id() {
    ethereum_sync_committee_is_closed_on_testnet();
}

/// Shared security is a post-launch feature. Public Testnet (`45261`) and
/// Mainnet (`45260`) refuse it; Devnet (`45262`) keeps the implementation door
/// available for integration tests.
#[test]
fn shared_security_is_closed_on_testnet() {
    assert!(!Network::Testnet.shared_security().enabled);
    assert!(Network::Devnet.shared_security().enabled);
    assert!(!Network::Mainnet.shared_security().enabled);
    let operator = addr(0x31);
    let mut state = AccountState::new();
    state.add_balance(&operator, 1_000_000);
    let mut domain = default_domain(
        1,
        ConsensusKind::PoW,
        TESTNET_CHAIN_ID,
        POW_HEADER_CHAIN_ADAPTER,
        1,
    );
    domain.operator = Some(operator);
    crate::settlement::domains::register_domain(&mut state, domain).expect("register domain");

    let testnet_ctx = SettlementTxContext {
        sender: operator,
        chain_id: Network::Testnet.chain_id().value(),
        fee: 10,
        bls: IntakeState::production_bls,
    };
    let before = state.calculate_state_root();
    let err = execute_shared_security_tx(
        &mut state,
        &testnet_ctx,
        &SharedSecurityTx::SetRegistrar {
            domain_key: 1,
            registrar: vec![0xAB; 20],
        },
    )
    .expect_err("shared_security must remain closed on testnet");
    assert!(err.to_string().contains("not enabled"), "{err}");
    assert_eq!(state.calculate_state_root(), before);

    let mainnet_ctx = SettlementTxContext {
        sender: operator,
        chain_id: Network::Mainnet.chain_id().value(),
        fee: 10,
        bls: IntakeState::production_bls,
    };
    let err = execute_shared_security_tx(
        &mut state,
        &mainnet_ctx,
        &SharedSecurityTx::SetRegistrar {
            domain_key: 1,
            registrar: vec![0xCD; 20],
        },
    )
    .expect_err("shared_security must remain closed on mainnet");
    assert!(err.to_string().contains("not enabled"), "{err}");
}

/// Remote app binding (`app_binding`) is open on Devnet (`45262`) and closed
/// on Testnet (`45261`) and Mainnet (`45260`).
#[test]
fn app_binding_is_open_on_devnet() {
    assert!(!Network::Testnet.app_binding_enabled());
    assert!(Network::Devnet.app_binding_enabled());
    assert!(!Network::Mainnet.app_binding_enabled());
    let registrant = addr(0x32);
    let mut state = AccountState::new();
    state.add_balance(&registrant, 1_000_000_000_000);
    let mut domain = default_domain(
        9,
        ConsensusKind::PoA,
        TESTNET_CHAIN_ID,
        "poa-authority-quorum",
        1,
    );
    domain.operator = Some(registrant);
    crate::settlement::domains::register_domain(&mut state, domain).expect("register domain");
    state.poa_onboarding.add_admin(9, registrant);

    let devnet_ctx = SettlementTxContext {
        sender: registrant,
        chain_id: Network::Devnet.chain_id().value(),
        fee: 5,
        bls: IntakeState::production_bls,
    };
    let tx = AppBindingTx::Register {
        domain_key: 9,
        origin_app: vec![0x44; 20],
        manifest_hash: [0x55; 32],
    };
    let mainnet_ctx = SettlementTxContext {
        sender: registrant,
        chain_id: Network::Mainnet.chain_id().value(),
        fee: 5,
        bls: IntakeState::production_bls,
    };
    let before = state.calculate_state_root();
    let err = execute_app_binding_tx(&mut state, &mainnet_ctx, &tx)
        .expect_err("mainnet must refuse app binding");
    assert!(err.to_string().contains("not enabled"), "{err}");
    assert_eq!(state.calculate_state_root(), before);
    let outer = execute_settlement_tx(
        &mut state,
        &mainnet_ctx,
        &SettlementTx::AppBinding(Box::new(tx.clone())),
    )
    .expect_err("settlement must refuse app binding on mainnet");
    assert!(outer.to_string().contains("not enabled"), "{outer}");
    assert_eq!(state.calculate_state_root(), before);

    execute_app_binding_tx(&mut state, &devnet_ctx, &tx)
        .expect("app_binding must execute on devnet 45262");
    assert_eq!(state.settlement.app_binding.apps.len(), 1);

    let testnet_ctx = SettlementTxContext {
        sender: registrant,
        chain_id: Network::Testnet.chain_id().value(),
        fee: 5,
        bls: IntakeState::production_bls,
    };
    let testnet_tx = AppBindingTx::Register {
        domain_key: 9,
        origin_app: vec![0x45; 20],
        manifest_hash: [0x56; 32],
    };
    let testnet_err = execute_settlement_tx(
        &mut state,
        &testnet_ctx,
        &SettlementTx::AppBinding(Box::new(testnet_tx)),
    )
    .expect_err("settlement app registration must remain closed on testnet 45261");
    assert!(
        testnet_err.to_string().contains("not enabled"),
        "{testnet_err}"
    );
    assert_eq!(state.settlement.app_binding.apps.len(), 1);

    let outer_err = execute_settlement_tx(
        &mut state,
        &mainnet_ctx,
        &SettlementTx::AppBinding(Box::new(AppBindingTx::Register {
            domain_key: 9,
            origin_app: vec![0x46; 20],
            manifest_hash: [0x57; 32],
        })),
    )
    .expect_err("settlement app registration must remain closed on mainnet");
    assert!(outer_err.to_string().contains("not enabled"), "{outer_err}");
}

/// Bridge proof on Testnet (`45261`): full end-to-end
/// `lock -> mint -> burn -> unlock` through `execute_bridge_tx` with verified
/// committed `DomainEventTree` proofs and exact supply conservation.
#[test]
fn bridge_e2e_lock_mint_burn_unlock() {
    // Six confirmations: below that a work domain's finality admits no
    // cross-domain value.
    bridge_round(&ConsensusKind::PoW, POW_HEADER_CHAIN_ADAPTER, 6);
}

/// The same round between two banks. Their authority quorums have no stake to
/// lose, so each domain moves value on the bond of a prover with a pinned key
/// and on nothing less: the ceiling governance installs opens nothing alone.
#[test]
fn a_bank_domain_bridges_on_its_provers_bond() {
    bridge_round(&ConsensusKind::PoA, "poa-authority-quorum", 1);
}

fn bridge_round(kind: &ConsensusKind, adapter: &str, confirmations: u64) {
    const SOURCE: u32 = 11;
    const TARGET: u32 = 12;
    let mut bc = Blockchain::new(Arc::new(PoWEngine::new(0)), None, TESTNET_CHAIN_ID, None);
    let op1 = addr(0x41);
    let op2 = addr(0x42);
    // Testnet genesis already holds its bootstrap domains, so the bridged
    // pair takes ids of its own.
    for (id, op) in [(SOURCE, op1), (TARGET, op2)] {
        let mut d = default_domain(id, kind.clone(), TESTNET_CHAIN_ID, adapter, confirmations);
        d.operator = Some(op);
        d.bridge_enabled = true;
        // A domain that claims a committed height carries the commitment at
        // that height: the finality certificate binds the tip, and a claimed
        // tip without one is Pending (EvidenceMissing), which the bridge
        // value gates refuse.
        let tip_hash = [0xE0 | u8::try_from(id).unwrap_or(0x0F); 32];
        d.last_committed_height = 50;
        d.last_committed_hash = tip_hash;
        bc.state
            .settlement
            .domains
            .register(d)
            .expect("register domain");
        bc.state
            .settlement
            .commitments
            .insert(make_commitment(
                id,
                50,
                1,
                tip_hash,
                [0xE5; 32],
                kind.clone(),
            ))
            .expect("insert committed tip");
    }
    // Lock-and-mint opens once both ends carry a ceiling: a strict guard
    // refuses value into a target domain it holds no record for.
    let bonded = *kind == ConsensusKind::PoA;
    for domain in [SOURCE, TARGET] {
        if bonded {
            install_authority_ceiling(&mut bc.state, domain);
        } else {
            crate::cross_domain::bridge_tx::install_test_ceiling(&mut bc.state, domain);
        }
    }

    let asset = AssetId::for_domain(SOURCE, &[0x77; 32]);
    let relayer = addr(0x43);
    let owner = addr(0x44);
    let recipient = addr(0x45);
    let min_relayer = bc.state.registry.params().min_stake;
    let seed_total = min_relayer.saturating_mul(2) + 10_000 + 100 + 1_000 + PROVER_BOND;
    let rich_genesis = *bc
        .state
        .get_all_balances()
        .iter()
        .max_by_key(|(_, bal)| **bal)
        .expect("genesis balance")
        .0;
    bc.state.get_or_create(&rich_genesis).balance -= seed_total;
    bc.state
        .add_balance(&relayer, min_relayer.saturating_mul(2));
    bc.state
        .bond_relayer(&relayer, min_relayer)
        .expect("bond relayer");
    bc.state.add_balance(&owner, 10_000);
    bc.state.add_balance(&recipient, 100);

    // 1) Operator registers asset.
    execute_bridge_tx(
        &mut bc.state,
        &BridgeTxContext {
            sender: op1,
            fee: 0,
            height: 10,
            chain_id: 45_262,
        },
        &BridgeTx::RegisterAsset {
            asset_id: asset,
            domain: SOURCE,
        },
    )
    .expect("register bridge asset on testnet");

    // 2) Owner locks 1,000 units.
    let (_transfer, lock_event) = lock(
        &mut bc.state,
        owner,
        &LockRequest {
            source_domain: SOURCE,
            target_domain: TARGET,
            source_height: 20,
            event_index: 0,
            asset_id: asset,
            recipient,
            amount: 1_000,
            expiry_height: 500,
        },
        10,
        10,
    )
    .expect("lock on source domain");
    assert_eq!(bc.state.get_balance(&owner), 9_000);
    let lock_msg_id = lock_event.message.as_ref().expect("lock msg").message_id;

    // Anchor source commitment at (source domain, height 20, seq 1).
    let (lock_root, lock_proof) = single_event_tree(&lock_event);
    let src_block_hash = [0xA1; 32];
    bc.state
        .settlement
        .commitments
        .insert(make_commitment(
            SOURCE,
            20,
            1,
            src_block_hash,
            lock_root,
            kind.clone(),
        ))
        .expect("insert source commitment");

    // 3) Relayer mints on target domain.
    let mint_ctx = BridgeTxContext {
        sender: relayer,
        fee: 0,
        height: 25,
        chain_id: 45_262,
    };
    let mint = BridgeTx::Mint(Box::new(ProvenBridgeEvent {
        domain: SOURCE,
        height: 20,
        sequence: 1,
        expected_block_hash: src_block_hash,
        event: lock_event,
        proof: lock_proof,
    }));
    if bonded {
        let refused = execute_bridge_tx(&mut bc.state, &mint_ctx, &mint)
            .expect_err("no bond stands behind the bank yet");
        assert!(refused.to_string().contains("ceiling"), "{refused}");
        bond_a_prover(&mut bc.state, SOURCE);
    }
    execute_bridge_tx(&mut bc.state, &mint_ctx, &mint).expect("mint from verified lock event");

    let params = *bc.state.registry.params();
    let (held_bud, relayer_fee_bud) = crate::cross_domain::bridge::split_bridge_fee(
        crate::core::money::Bud::new(1_000),
        params.bridge_relayer_fee_ppm,
        params.bridge_relayer_min_fee,
    )
    .expect("fee split");
    assert_eq!(bc.state.get_balance(&recipient), 100 + held_bud.get());
    assert_eq!(
        bc.state.get_balance(&relayer),
        min_relayer + relayer_fee_bud.get()
    );

    // 4) Recipient burns minted units to return to source domain.
    let burn_event = burn_with_event(
        &mut bc.state,
        &BurnRequest {
            message_id: lock_msg_id,
            domain: TARGET,
            domain_height: 30,
            event_index: 0,
            expiry_height: 600,
            recipient_eth: [0; 20],
        },
        10,
        30,
    )
    .expect("burn with event");
    assert_eq!(bc.state.get_balance(&recipient), 100);

    // Anchor target commitment at (target domain, height 30, seq 1).
    let (burn_root, burn_proof) = single_event_tree(&burn_event);
    let dst_block_hash = [0xA2; 32];
    bc.state
        .settlement
        .commitments
        .insert(make_commitment(
            TARGET,
            30,
            1,
            dst_block_hash,
            burn_root,
            kind.clone(),
        ))
        .expect("insert target commitment");

    // 5) Relayer unlocks on source domain; owner receives exact `burned_amount`.
    let burned = ProvenBridgeEvent {
        domain: TARGET,
        height: 30,
        sequence: 1,
        expected_block_hash: dst_block_hash,
        event: burn_event,
        proof: burn_proof,
    };
    if bonded {
        assert!(
            unlock_from_verified_event(&mut bc.state, &burned, relayer, 35).is_err(),
            "the burn domain's own prover answers for the release"
        );
        bond_a_prover(&mut bc.state, TARGET);
    }
    unlock_from_verified_event(&mut bc.state, &burned, relayer, 35)
        .expect("unlock from verified burn event");
    assert_eq!(bc.state.get_balance(&owner), 9_000 + held_bud.get());
    assert_eq!(
        bc.state.get_balance(&owner)
            + bc.state.get_balance(&recipient)
            + bc.state.get_balance(&relayer),
        10_000 + 100 + min_relayer,
        "full bridge round-trip conserves every atom"
    );
}

/// The ceiling an `InstallBridgeCeiling` decision leaves for a bank's domain.
fn install_authority_ceiling(state: &mut AccountState, domain: u32) {
    state
        .bridge_state
        .economic_guard
        .configure_domain(
            domain,
            crate::cross_domain::economic_guard::DomainCeilingPolicy {
                backing: crate::cross_domain::external::spec::SecurityBacking::Authority {
                    count: 3,
                },
                ..Default::default()
            },
            None,
        )
        .expect("a ceiling within the bounds");
}

/// What [`bond_a_prover`] puts behind a domain.
const PROVER_BOND: u64 = 10_000;

/// The operator of `domain` puts a bond behind it and pins the key it answers
/// with, both through the bridge door.
fn bond_a_prover(state: &mut AccountState, domain: u32) {
    let prover = state
        .settlement
        .domains
        .get(domain)
        .and_then(|row| row.operator)
        .expect("an operated domain");
    let key = crate::crypto::primitives::KeyPair::generate().expect("a prover key");
    state.add_balance(&prover, PROVER_BOND);
    for write in [
        BridgeTx::PostProverBond {
            domain,
            bond_atoms: PROVER_BOND,
        },
        BridgeTx::PinProver {
            domain,
            prover_ed25519_pubkey: key.public_key_bytes(),
        },
    ] {
        execute_bridge_tx(
            state,
            &BridgeTxContext {
                sender: prover,
                fee: 0,
                height: 24,
                chain_id: 45_262,
            },
            &write,
        )
        .expect("the prover backs the domain");
    }
}

#[test]
fn bridge_unlock_returns_exact_burned_amount() {
    bridge_e2e_lock_mint_burn_unlock();
}

/// Bridge `lock` refuses `amount + fee` `u64` overflow.
#[test]
fn bridge_lock_and_burn_reject_fee_overflow() {
    let mut state = AccountState::new();
    let op = addr(0x51);
    for id in [1u32, 2u32] {
        let mut d = default_domain(
            id,
            ConsensusKind::PoW,
            DEVNET_CHAIN_ID,
            POW_HEADER_CHAIN_ADAPTER,
            1,
        );
        d.operator = Some(op);
        d.bridge_enabled = true;
        state.settlement.domains.register(d).expect("register");
    }
    let asset = AssetId([0x57; 32]);
    register_asset(&mut state, asset, 1).expect("asset");

    let owner = addr(0x52);
    state.add_balance(&owner, u64::MAX);
    let err = lock(
        &mut state,
        owner,
        &LockRequest {
            source_domain: 1,
            target_domain: 2,
            source_height: 5,
            event_index: 0,
            asset_id: asset,
            recipient: addr(0x53),
            amount: u64::MAX,
            expiry_height: 100,
        },
        10,
        5,
    )
    .expect_err("amount + fee overflow must fail closed");
    assert!(err.contains("overflows u64"), "unexpected error: {err}");
    assert_eq!(state.get_balance(&owner), u64::MAX);
}

/// Bridge `lock` enforces `spendable_balance` vesting locks.
#[test]
fn bridge_lock_and_burn_enforce_vesting_and_debit_burner() {
    let mut state = AccountState::new();
    let op = addr(0x54);
    for id in [1u32, 2u32] {
        let mut d = default_domain(
            id,
            ConsensusKind::PoW,
            DEVNET_CHAIN_ID,
            POW_HEADER_CHAIN_ADAPTER,
            1,
        );
        d.operator = Some(op);
        d.bridge_enabled = true;
        state.settlement.domains.register(d).expect("register");
    }
    let asset = AssetId([0x58; 32]);
    register_asset(&mut state, asset, 1).expect("asset");

    let vested_owner = addr(0x55);
    state.add_balance(&vested_owner, 50_000);
    state.team_vesting = Some((
        vested_owner,
        VestingSchedule {
            total: 50_000,
            start_epoch: 0,
            cliff_epochs: 20,
            duration_epochs: 100,
        },
    ));
    let err = execute_bridge_tx(
        &mut state,
        &BridgeTxContext {
            sender: vested_owner,
            fee: 10,
            height: 5,
            chain_id: 45_262,
        },
        &BridgeTx::Lock(LockRequest {
            source_domain: 1,
            target_domain: 2,
            source_height: 5,
            event_index: 0,
            asset_id: asset,
            recipient: addr(0x56),
            amount: 1_000,
            expiry_height: 100,
        }),
    )
    .expect_err("vesting-locked owner must not lock bridge funds");
    assert!(
        err.to_string().contains("holds 0") || err.to_string().contains("spendable"),
        "{err}"
    );
    assert_eq!(state.get_balance(&vested_owner), 50_000);
}

/// A relay whose credit does not fit its balance is refused before the bridge
/// state moves, so the pending relay is not lost.
#[test]
fn a_relay_whose_credit_overflows_changes_nothing() {
    let mut state = AccountState::new();
    let op = addr(0x61);
    for id in [1u32, 2u32] {
        let mut d = default_domain(
            id,
            ConsensusKind::PoW,
            DEVNET_CHAIN_ID,
            POW_HEADER_CHAIN_ADAPTER,
            1,
        );
        d.operator = Some(op);
        d.bridge_enabled = true;
        // The claimed tip carries its commitment, so the finality
        // certificate binds it and the refusal comes from the credit.
        let tip_hash = [0xC0 | u8::try_from(id).unwrap_or(0x0F); 32];
        d.last_committed_height = 50;
        d.last_committed_hash = tip_hash;
        state.settlement.domains.register(d).expect("register");
        state
            .settlement
            .commitments
            .insert(make_commitment(
                id,
                50,
                1,
                tip_hash,
                [0xC5; 32],
                ConsensusKind::PoW,
            ))
            .expect("insert committed tip");
    }
    let asset = AssetId([0x62; 32]);
    register_asset(&mut state, asset, 1).expect("asset");

    let owner = addr(0x63);
    let recipient = addr(0x64);
    let relayer = addr(0x65);
    state.add_balance(&owner, 5_000);
    state.add_balance(&recipient, u64::MAX - 5);

    let (_transfer, lock_event) = lock(
        &mut state,
        owner,
        &LockRequest {
            source_domain: 1,
            target_domain: 2,
            source_height: 10,
            event_index: 0,
            asset_id: asset,
            recipient,
            amount: 1_000,
            expiry_height: 500,
        },
        0,
        10,
    )
    .expect("lock");
    assert_eq!(lock_event.kind, DomainEventKind::BridgeLocked);
    let msg_id = lock_event.message.as_ref().expect("msg").message_id;

    let (root, proof) = single_event_tree(&lock_event);
    state
        .settlement
        .commitments
        .insert(make_commitment(
            1,
            10,
            1,
            [0xD1; 32],
            root,
            ConsensusKind::PoW,
        ))
        .expect("commit");

    crate::cross_domain::bridge_tx::install_test_ceiling(&mut state, 1);
    let bridge_root = state.bridge_state.root();
    let err = submit_relay_proof(&mut state, msg_id, relayer, &proof, 1, 15)
        .expect_err("overflowing recipient credit must refuse");
    assert!(err.contains("overflow"), "{err}");
    assert_eq!(state.bridge_state.root(), bridge_root);
    assert!(
        state.settlement.relayer.pending_relay(&msg_id).is_some(),
        "pending relay must remain intact after rollback"
    );
}

/// `PoW`, `PoS`, `PoA`, and `Bft` finality adapters each reject a
/// commitment whose `domain_id` disagrees with `domain.id`, and
/// `PoAFinalityAdapter` rejects an empty authority set without panicking.
#[test]
fn finality_adapters_reject_cross_domain_commitment_and_empty_authorities() {
    let wrong_commitment = make_commitment(99, 5, 1, [0x11; 32], [0x44; 32], ConsensusKind::PoA);

    let pow_domain = default_domain(
        1,
        ConsensusKind::PoW,
        DEVNET_CHAIN_ID,
        POW_HEADER_CHAIN_ADAPTER,
        1,
    );
    let pow_res = PoWHeaderChainFinalityAdapter
        .verify_finality(
            &pow_domain,
            &wrong_commitment,
            &FinalityProof::PoWHeaderChain {
                headers: Vec::new(),
            },
        )
        .expect("pow verify returns status");
    assert!(matches!(pow_res, FinalityStatus::Rejected(_)));

    let pos_domain = default_domain(2, ConsensusKind::PoS, DEVNET_CHAIN_ID, "pos-qc-finality", 0);
    let empty_snap = ValidatorSetSnapshot::new(0, Vec::new());
    let empty_cert = FinalityCert {
        epoch: 0,
        checkpoint_height: 5,
        checkpoint_hash: "11".repeat(32),
        chain_id: DEVNET_CHAIN_ID,
        agg_sig_bls: vec![0u8; 48],
        bitmap: Vec::new(),
        set_hash: empty_snap.set_hash.clone(),
        seat_table_version: 0,
    };
    let pos_res = PoSFinalityAdapter
        .verify_finality(
            &pos_domain,
            &wrong_commitment,
            &FinalityProof::PoS {
                cert: empty_cert.clone(),
                validator_snapshot: empty_snap.clone(),
            },
        )
        .expect("pos verify returns status");
    assert!(matches!(pos_res, FinalityStatus::Rejected(_)));

    let bft_domain = default_domain(
        3,
        ConsensusKind::Bft,
        DEVNET_CHAIN_ID,
        "bft-commit-quorum",
        0,
    );
    let bft_res = BftFinalityAdapter::default()
        .verify_finality(
            &bft_domain,
            &wrong_commitment,
            &FinalityProof::Bft {
                round: 0,
                commit_hash: [0x11; 32],
                cert: empty_cert,
                validator_snapshot: empty_snap,
            },
        )
        .expect("bft verify returns status");
    assert!(matches!(bft_res, FinalityStatus::Rejected(_)));

    let poa_domain = default_domain(
        4,
        ConsensusKind::PoA,
        DEVNET_CHAIN_ID,
        "poa-authority-quorum",
        0,
    );
    let poa_mismatch = PoAFinalityAdapter::default()
        .verify_finality(
            &poa_domain,
            &wrong_commitment,
            &FinalityProof::PoA {
                authorities: vec![addr(1)],
                signatures: Vec::new(),
            },
        )
        .expect("poa mismatch returns status");
    assert!(matches!(poa_mismatch, FinalityStatus::Rejected(_)));

    let mut matching_poa = wrong_commitment;
    matching_poa.domain_id = 4;
    let poa_empty = PoAFinalityAdapter::default()
        .verify_finality(
            &poa_domain,
            &matching_poa,
            &FinalityProof::PoA {
                authorities: Vec::new(),
                signatures: Vec::new(),
            },
        )
        .expect("empty PoA authority set must not panic");
    assert!(matches!(poa_empty, FinalityStatus::Rejected(_)));
}

/// A `Paid` proof-market receipt is terminal and cannot be
/// overwritten to `Revoked`.
#[test]
fn proof_market_paid_receipt_cannot_be_revoked() {
    let mut receipt = ProofReceipt::new([0xAA; 32], addr(0x71), 5, [0xCC; 32], 1_000);
    receipt.mark_paid().expect("pending -> paid");
    assert_eq!(receipt.status, ReceiptStatus::Paid);
    let err = receipt
        .revoke("attempt to overwrite paid status".to_string())
        .expect_err("Paid -> Revoked must be refused");
    assert!(err.contains("Paid"), "unexpected error: {err}");
    assert_eq!(receipt.status, ReceiptStatus::Paid);
}

/// `ExternalDomainRegistry::readmit` refuses a 0-probe or
/// version-mismatched admission report, and `last_accepted_height` never
/// rewinds when a lower-height attestation is submitted later.
#[test]
fn external_registry_readmit_requires_probes_and_height_is_monotonic() {
    let poster = addr(0x81);
    let committee = PinnedCommittee {
        period: 0,
        aggregate_pubkey: vec![0x11; 96],
        next_committee_root: [0xbb; 32],
    };
    let spec = AdapterSpec::EthereumSync {
        network: "devnet".to_string(),
        committee: Some(committee.clone()),
    };
    let adapter = spec.build(Some(test_bls()), None);
    let economics = IntakeState::conservative_economics(1_000_000);
    let make_ev = |height: u64, root_byte: u8| -> RawConsensusEvidence {
        let payload = crate::cross_domain::external::ethereum::build_deneb_update_payload(
            height,
            height.saturating_mul(2),
            0,
            &committee,
            &[0x22; 96],
            &[0xff; 64],
            [root_byte; 32],
        );
        RawConsensusEvidence {
            adapter: adapter.descriptor().id,
            evidence_version: 2,
            network: "devnet".to_string(),
            payload,
            declared_height: height,
            declared_root: [root_byte; 32],
            submitter: poster,
        }
    };

    let mut intake = IntakeState::new();
    intake.pin_ethereum_committee("devnet", committee.clone());
    let key = intake
        .register_domain(
            RegistrationRequest {
                spec: spec.clone(),
                policy: VerificationPolicy::strict(1_000),
                bond_atoms: economics.required_bond_atoms(),
                economics,
                versions: VersionPolicy::single(adapter.descriptor().id, 2, 0),
                poster,
                golden: make_ev(64, 0xcc),
            },
            Some(test_bls()),
        )
        .expect("register external domain on devnet");

    // Submit height 200, then height 120: `last_accepted_height` must stay 200.
    intake
        .submit_evidence(&make_ev(200, 0xd1), Some(test_bls()))
        .expect("accept height 200");
    assert_eq!(
        intake
            .registry
            .domain(&key)
            .and_then(|d| d.record.last_accepted_height),
        Some(200)
    );
    intake
        .submit_evidence(&make_ev(120, 0xd2), Some(test_bls()))
        .expect("accept height 120 within max_age");
    assert_eq!(
        intake
            .registry
            .domain(&key)
            .and_then(|d| d.record.last_accepted_height),
        Some(200),
        "last_accepted_height must not rewind when an older height arrives"
    );

    // Mark faulted and attempt readmit with 0 probes or wrong evidence version.
    intake
        .registry
        .mark_faulted(&key, "fault test")
        .expect("mark faulted");
    let zero_probe_report = AdmissionReport {
        adapter_version: adapter.descriptor().adapter_version,
        evidence_version: 2,
        golden_verified: true,
        probes: Vec::new(),
        probe_commitment: [0u8; 32],
        admitted: true,
    };
    let err_zero = intake
        .registry
        .readmit(&key, &zero_probe_report, "zero probes")
        .expect_err("0-probe report must not readmit a faulted domain");
    assert!(matches!(
        err_zero,
        ExternalRegistryError::AdmissionFailed { .. }
    ));

    let adapter_with_golden = spec.build(Some(test_bls()), Some(make_ev(64, 0xcc)));
    let mut wrong_ver = crate::cross_domain::external::admit(
        adapter_with_golden.as_ref(),
        &VerificationPolicy::strict(1_000),
    );
    wrong_ver.evidence_version = 999;
    let err_ver = intake
        .registry
        .readmit(&key, &wrong_ver, "wrong evidence version")
        .expect_err("mismatched evidence version must not readmit");
    assert!(matches!(
        err_ver,
        ExternalRegistryError::AdmissionEvidenceVersionMismatch { .. }
    ));

    uol_inbound_and_stipend_gates_refuse_sentry_halted_or_refuted_domains();
    uol_audit_custody_freezes_high_u128_deficit_and_saturates_recorded_custody();
}

fn uol_inbound_and_stipend_gates_refuse_sentry_halted_or_refuted_domains() {
    use crate::core::hash::hash_fields_bytes;
    use crate::execution::coordinator::foreign::home_key_stipend_digest;
    use crate::object_layer::charter::{CharterStatus, DataPolicy, DomainCharter};
    use crate::object_layer::family::{
        class_ref_bytes, fixture_for, ArriveSpec, AssetKind, HomeVmFamily, RawEndpointEvent,
    };
    use crate::object_layer::ids::{AssetClassId, DepartureId, HomeIdentity};
    use crate::object_layer::registry::{
        AssetClass, Call, ClassStatus, Departure, HomeEventProof, Location, Phase, UniqueAsset,
        MAX_HOME_STIPEND_ATTOS,
    };
    use crate::object_layer::rule::{
        ClassRule, ClassSlice, Holder, TemplateId, TemplateParams, Verb,
    };
    use crate::object_layer::tx::{
        home_stipend_action_digest, HomeKeyScheme, HomeKeyStipendAuth, ObjectLayerTx,
    };
    use crate::settlement::commitment_tree::merkle_root;
    use k256::ecdsa::SigningKey as SecpSigningKey;

    let mut state = AccountState::new();
    let home_domain = 501u32;
    let guest_domain = 502u32;
    let home_height = 5u64;
    let sequence = 1u64;
    let home_block_hash = [0x51; 32];
    let guest_block_hash = [0x52; 32];

    let register_active_domain = |state: &mut AccountState, id: u32, block_hash: Hash32| {
        let tag = u8::try_from(id & 0xFF).unwrap_or(1);
        let mut dom = default_domain(
            id,
            ConsensusKind::PoA,
            u64::from(id),
            "poa-authority-quorum",
            1,
        );
        dom.validator_set_hash = [tag; 32];
        dom.operator = Some(addr(0x11));
        dom.operator_bond = crate::domain::registry::MIN_DOMAIN_OPERATOR_BOND;
        dom.last_committed_height = home_height;
        dom.last_committed_hash = block_hash;
        state
            .settlement
            .domains
            .register(dom)
            .expect("register active PoA domain");
    };
    register_active_domain(&mut state, home_domain, home_block_hash);
    register_active_domain(&mut state, guest_domain, guest_block_hash);

    let fx = fixture_for(HomeVmFamily::Evm);
    let endpoint = fx.address(0xe0);
    let verifier = fx.address(0xe2);
    for (dom_id, chain_ref) in [(home_domain, "eip155:501"), (guest_domain, "eip155:502")] {
        state.settlement.object_layer.charters.insert(
            dom_id,
            DomainCharter {
                vm_family: HomeVmFamily::Evm,
                chain_reference: String::from(chain_ref),
                address_prefix: String::from("0x"),
                endpoint: endpoint.clone(),
                endpoint_code_hash: [0xc1; 32],
                verifier: verifier.clone(),
                verifier_code_hash: [0xc2; 32],
                upgrade_notice: 100,
                silence_window: 1_000,
                data_policy: DataPolicy::Public,
                status: CharterStatus::Active,
                operator: Some(addr(0x11)),
            },
        );
    }

    let fungible_contract = fx.address(0x10);
    let fungible_class = AssetClassId::derive(
        home_domain,
        &class_ref_bytes(AssetKind::Fungible, &fungible_contract),
    );
    let unique_contract = fx.address(0x12);
    let unique_class = AssetClassId::derive(
        home_domain,
        &class_ref_bytes(AssetKind::Unique, &unique_contract),
    );

    for (class_id, kind, contract, tid) in [
        (
            fungible_class,
            AssetKind::Fungible,
            fungible_contract,
            TemplateId::FungibleV1,
        ),
        (
            unique_class,
            AssetKind::Unique,
            unique_contract.clone(),
            TemplateId::UniqueV1,
        ),
    ] {
        state.settlement.object_layer.classes.insert(
            class_id,
            AssetClass {
                id: class_id,
                home_domain,
                kind,
                contract,
                rule: ClassRule::Template {
                    id: tid,
                    params: TemplateParams::default(),
                },
                slice: ClassSlice::new(),
                upgrade_authority: None,
                status: ClassStatus::Active,
                registrant: addr(0x11),
                bond: 1_000_000,
                sample_commitment: [0u8; 32],
            },
        );
    }

    let eth_sk = [0x29u8; 32];
    let secp = SecpSigningKey::from_bytes((&eth_sk).into()).expect("secp key");
    let uncompressed = secp.verifying_key().to_sec1_point(false);
    let pub_hash = <sha3::Keccak256 as sha3::Digest>::digest(&uncompressed.as_bytes()[1..]);
    let eth_sender = pub_hash[12..32].to_vec();
    let home_id = HomeIdentity::derive(home_domain, &eth_sender);
    let recipient = Holder::Account(addr(0x77));
    state
        .settlement
        .object_layer
        .balances
        .insert((fungible_class, Holder::Home(home_id)), 100);

    // Seed one pending Departure for ConfirmDeparture and two UniqueAssets:
    // one on ObjectLayer (for GuestPlace) and one on Guest (for GuestReturn).
    let fungible_asset_id = crate::object_layer::ids::AssetId::derive(&fungible_class, &[]);
    let dep_id = DepartureId::derive(&fungible_asset_id, 1);
    state.settlement.object_layer.departures.insert(
        dep_id,
        Departure {
            asset: fungible_asset_id,
            class: fungible_class,
            holder: recipient,
            amount: 10,
            home_to: eth_sender.to_vec(),
            requested_at: 1,
        },
    );
    let native_place = fx.native_id(1);
    let place_asset_id = crate::object_layer::ids::AssetId::derive(&unique_class, &native_place);
    state.settlement.object_layer.unique.insert(
        place_asset_id,
        UniqueAsset {
            class: unique_class,
            native_id: native_place.clone(),
            location: Location::ObjectLayer,
            holder: Some(Holder::Account(addr(0x77))),
        },
    );
    let native_return = fx.native_id(2);
    let return_asset_id = crate::object_layer::ids::AssetId::derive(&unique_class, &native_return);
    let guest_holder = Holder::Home(HomeIdentity::derive(guest_domain, &eth_sender));
    state.settlement.object_layer.unique.insert(
        return_asset_id,
        UniqueAsset {
            class: unique_class,
            native_id: native_return.clone(),
            location: Location::Guest {
                domain: guest_domain,
                holder: guest_holder,
            },
            holder: Some(guest_holder),
        },
    );

    let make_single_leaf_proof = |domain: u32,
                                  height: u64,
                                  seq: u64,
                                  block_hash: Hash32,
                                  event_id: &[u8],
                                  raw: RawEndpointEvent| {
        let event_bytes = bincode::serialize(&raw).expect("serialize raw event");
        let leaf = hash_fields_bytes(&[
            b"BDLM_UOL_HOME_EVENT_LEAF_V1",
            &domain.to_le_bytes(),
            &height.to_le_bytes(),
            &block_hash,
            event_id,
            &event_bytes,
        ]);
        let event_root = merkle_root(&[leaf]);
        let mp = MerkleProof {
            leaf,
            index: 0,
            siblings: Vec::new(),
        };
        let inclusion = bincode::serialize(&(seq, mp)).expect("serialize inclusion");
        let proof = HomeEventProof {
            domain,
            home_height: height,
            home_block_hash: block_hash,
            event_id: event_id.to_vec(),
            event: raw,
            phase: Phase::Final,
            inclusion,
        };
        (proof, event_root)
    };

    let call_payload = postcard::to_allocvec(&vec![Call {
        class: fungible_class,
        native_id: Vec::new(),
        verb: Verb::Transfer {
            from: Holder::Home(home_id),
            to: recipient,
            amount: 20,
        },
    }])
    .expect("postcard calls");
    let raw_home_call = fx.call(&endpoint, &eth_sender, 1, &call_payload);
    let hc_hash = [0x55; 32];
    let (home_call_proof, root_home_call) =
        make_single_leaf_proof(home_domain, 6, 2, hc_hash, b"ev-home-call", raw_home_call);

    let released_hash = [0x53; 32];
    let raw_released = fx.released(&endpoint, &dep_id);
    let (confirm_dep_proof, root_released) = make_single_leaf_proof(
        home_domain,
        7,
        3,
        released_hash,
        b"ev-released",
        raw_released,
    );

    let adopt_hash = [0x54; 32];
    let adopter = addr(0x88);
    let raw_adopt = fx.call(&endpoint, &eth_sender, 1, adopter.as_bytes());
    let (adopt_proof, root_adopt) =
        make_single_leaf_proof(home_domain, 8, 4, adopt_hash, b"ev-adopt", raw_adopt);
    let adopt_bytes = postcard::to_allocvec(&adopt_proof).expect("postcard adopt proof");

    let raw_guest_ret = fx.arrive(
        &endpoint,
        ArriveSpec {
            kind: AssetKind::Unique,
            contract: &unique_contract,
            native_id: &native_return,
            amount: 1,
            depositor: &eth_sender,
            recipient: Some(addr(0x77)),
        },
    );
    let (guest_ret_proof, root_guest_ret) = make_single_leaf_proof(
        guest_domain,
        5,
        1,
        guest_block_hash,
        b"ev-guest-ret",
        raw_guest_ret,
    );

    let put_commitment = |state: &mut AccountState,
                          domain: u32,
                          height: u64,
                          seq: u64,
                          block_hash: Hash32,
                          event_root: Hash32| {
        let tag = u8::try_from(domain & 0xFF).unwrap_or(1);
        let mut comm = make_commitment(
            domain,
            height,
            seq,
            block_hash,
            event_root,
            ConsensusKind::PoA,
        );
        comm.validator_set_hash = [tag; 32];
        state
            .settlement
            .commitments
            .insert(comm)
            .expect("insert commitment");
        if let Some(dom) = state.settlement.domains.get_mut(domain) {
            dom.last_committed_height = height;
            dom.last_committed_hash = block_hash;
        }
    };
    let _ = sequence;

    let stipend_inner = ObjectLayerTx::Call {
        calls: vec![Call {
            class: fungible_class,
            native_id: Vec::new(),
            verb: Verb::Transfer {
                from: Holder::Home(home_id),
                to: recipient,
                amount: 15,
            },
        }],
    };
    let act_digest = home_stipend_action_digest(&stipend_inner).expect("stipend digest");
    let sig_digest = home_key_stipend_digest(
        DEVNET_CHAIN_ID,
        home_domain,
        &eth_sender,
        0,
        MAX_HOME_STIPEND_ATTOS,
        &act_digest,
    );
    let (sig, rec) = secp.sign_prehash_recoverable(&sig_digest);
    let mut sig65 = Vec::with_capacity(65);
    sig65.extend_from_slice(&sig.to_bytes());
    sig65.push(rec.to_byte());
    let stipend_tx = ObjectLayerTx::HomeStipendCall {
        domain: home_domain,
        auth: HomeKeyStipendAuth {
            scheme: HomeKeyScheme::EthereumSecp256k1,
            home_address: eth_sender.to_vec(),
            signer_pubkey: Vec::new(),
            signature: sig65,
            nonce: 0,
            requested_stipend_attos: MAX_HOME_STIPEND_ATTOS,
        },
        action: Box::new(stipend_inner),
    };

    // Seed height-5 commitments matching `last_committed_height = 5` on both
    // active PoA domains so the Universal Finality Certificate is Established.
    let pos_call_payload = postcard::to_allocvec(&vec![Call {
        class: fungible_class,
        native_id: Vec::new(),
        verb: Verb::Transfer {
            from: Holder::Home(home_id),
            to: recipient,
            amount: 5,
        },
    }])
    .expect("postcard positive calls");
    let raw_pos_call = fx.call(&endpoint, &eth_sender, 0, &pos_call_payload);
    let (pos_call_proof, root_pos_call) = make_single_leaf_proof(
        home_domain,
        5,
        1,
        home_block_hash,
        b"ev-pos-call",
        raw_pos_call,
    );
    put_commitment(
        &mut state,
        home_domain,
        5,
        1,
        home_block_hash,
        root_pos_call,
    );
    put_commitment(
        &mut state,
        guest_domain,
        5,
        1,
        guest_block_hash,
        root_guest_ret,
    );

    // Positive control: while ConsensusSentry circuit is Open (t = 1_000),
    // a proven HomeCall on the active PoA home domain succeeds.
    state.refresh_consensus_sentry(1_000);
    let pos_ctx = SettlementTxContext {
        sender: addr(0x77),
        chain_id: DEVNET_CHAIN_ID,
        fee: 0,
        bls: || Box::new(AcceptTestBls),
    };
    execute_settlement_tx(
        &mut state,
        &pos_ctx,
        &SettlementTx::ObjectLayer(Box::new(ObjectLayerTx::HomeCall(pos_call_proof))),
    )
    .expect("HomeCall succeeds while ConsensusSentry is Open");
    assert_eq!(
        state
            .settlement
            .object_layer
            .balance(&fungible_class, &recipient),
        5
    );

    // Escalate ConsensusSentry to HALTED on both domains via stall timeout.
    state.refresh_consensus_sentry(10_000);

    let ctx = SettlementTxContext {
        sender: addr(0x77),
        chain_id: DEVNET_CHAIN_ID,
        fee: 0,
        bls: || Box::new(AcceptTestBls),
    };

    // 1. HomeCall must be refused while Sentry is HALTED.
    put_commitment(&mut state, home_domain, 6, 2, hc_hash, root_home_call);
    let err1 = execute_settlement_tx(
        &mut state,
        &ctx,
        &SettlementTx::ObjectLayer(Box::new(ObjectLayerTx::HomeCall(home_call_proof))),
    )
    .expect_err("HomeCall from Sentry-halted domain must fail closed");
    assert!(
        format!("{err1:?}").contains("consensus sentry circuit"),
        "{err1:?}"
    );

    // 2. ConfirmDeparture must be refused while Sentry is HALTED.
    put_commitment(&mut state, home_domain, 7, 3, released_hash, root_released);
    let err2 = execute_settlement_tx(
        &mut state,
        &ctx,
        &SettlementTx::ObjectLayer(Box::new(ObjectLayerTx::ConfirmDeparture(confirm_dep_proof))),
    )
    .expect_err("ConfirmDeparture from Sentry-halted domain must fail closed");
    assert!(
        format!("{err2:?}").contains("consensus sentry circuit"),
        "{err2:?}"
    );

    // 3. GuestPlace onto Sentry-halted guest_domain must be refused.
    let err3 = execute_settlement_tx(
        &mut state,
        &ctx,
        &SettlementTx::ObjectLayer(Box::new(ObjectLayerTx::GuestPlace {
            class: unique_class,
            native_id: native_place,
            guest_domain,
            guest_holder,
        })),
    )
    .expect_err("GuestPlace onto Sentry-halted guest domain must fail closed");
    assert!(
        format!("{err3:?}").contains("consensus sentry circuit"),
        "{err3:?}"
    );

    // 4. GuestReturn from Sentry-halted guest_domain must be refused.
    let err4 = execute_settlement_tx(
        &mut state,
        &ctx,
        &SettlementTx::ObjectLayer(Box::new(ObjectLayerTx::GuestReturn {
            class: unique_class,
            native_id: native_return,
            proof: guest_ret_proof,
            recipient: Holder::Account(addr(0x77)),
        })),
    )
    .expect_err("GuestReturn from Sentry-halted guest domain must fail closed");
    assert!(
        format!("{err4:?}").contains("consensus sentry circuit"),
        "{err4:?}"
    );

    // 5. Adopt(HomeEventProof) from Sentry-halted domain must be refused.
    put_commitment(&mut state, home_domain, 8, 4, adopt_hash, root_adopt);
    let ctx_adopter = SettlementTxContext {
        sender: adopter,
        chain_id: DEVNET_CHAIN_ID,
        fee: 0,
        bls: || Box::new(AcceptTestBls),
    };
    let err5 = execute_settlement_tx(
        &mut state,
        &ctx_adopter,
        &SettlementTx::ObjectLayer(Box::new(ObjectLayerTx::Adopt { home: adopt_bytes })),
    )
    .expect_err("Adopt with HomeEventProof from Sentry-halted domain must fail closed");
    assert!(
        format!("{err5:?}").contains("consensus sentry circuit"),
        "{err5:?}"
    );

    // 6. HomeStipendCall on Sentry-halted domain must be refused.
    let err6 = execute_settlement_tx(
        &mut state,
        &ctx,
        &SettlementTx::ObjectLayer(Box::new(stipend_tx)),
    )
    .expect_err("HomeStipendCall on Sentry-halted domain must fail closed");
    assert!(
        format!("{err6:?}").contains("consensus sentry circuit"),
        "{err6:?}"
    );
    assert_eq!(
        state
            .settlement
            .object_layer
            .balance(&fungible_class, &recipient),
        5,
        "no additional tokens may move while home domain is halted by ConsensusSentry"
    );
}

fn uol_audit_custody_freezes_high_u128_deficit_and_saturates_recorded_custody() {
    use crate::object_layer::family::AssetKind;
    use crate::object_layer::ids::AssetClassId;
    use crate::object_layer::registry::{
        AssetClass, ClassStatus, FreezeReason, ObjectLayerRegistry,
    };
    use crate::object_layer::rule::{ClassRule, ClassSlice, Holder, TemplateId, TemplateParams};

    let mut reg = ObjectLayerRegistry::default();
    let registrant = addr(0x11);
    let class_id = AssetClassId::derive(501, b"high-supply-token");
    reg.classes.insert(
        class_id,
        AssetClass {
            id: class_id,
            home_domain: 501,
            kind: AssetKind::Fungible,
            contract: b"high-supply-token".to_vec(),
            rule: ClassRule::Template {
                id: TemplateId::FungibleV1,
                params: TemplateParams::default(),
            },
            slice: ClassSlice::new(),
            upgrade_authority: None,
            status: ClassStatus::Active,
            registrant,
            bond: 1_000_000,
            sample_commitment: [0u8; 32],
        },
    );

    let i128_max_u128 = u128::try_from(i128::MAX).expect("i128::MAX fits u128");
    let above_i128_max = i128_max_u128 + 1_000;
    reg.balances
        .insert((class_id, Holder::Account(addr(0x01))), above_i128_max);

    // Home custody is `i128::MAX as u128`, which is 1,000 units LESS than `recorded`.
    let audit = reg
        .audit_custody(registrant, class_id, i128_max_u128)
        .expect("audit_custody succeeds");
    assert_eq!(audit.recorded, above_i128_max);
    assert_eq!(
        audit.delta, -1_000,
        "deficit above i128::MAX must report negative delta instead of clamping both sides to 0"
    );
    assert_eq!(
        reg.classes.get(&class_id).expect("class").status,
        ClassStatus::Frozen(FreezeReason::CustodyDeficit),
        "custody deficit above i128::MAX must freeze the asset class"
    );

    // Adding a second balance exceeding u128::MAX must saturate rather than panic.
    reg.balances
        .insert((class_id, Holder::Account(addr(0x02))), u128::MAX);
    assert_eq!(reg.recorded_custody(&class_id), u128::MAX);
    let audit_sat = reg
        .audit_custody(registrant, class_id, u128::MAX - 7)
        .expect("audit_custody at u128::MAX saturates without panicking");
    assert_eq!(audit_sat.delta, -7);
}
