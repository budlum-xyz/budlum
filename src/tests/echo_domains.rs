//! The launch echo domains end to end: the domains a testnet genesis seeds
//! finalize the blocks the in-tree producer builds for them, and their echoes
//! raise the grade of the hub checkpoint they name.

use crate::chain::genesis::{testnet_genesis, GenesisConfig};
use crate::chain::genesis_ceremony::fixtures::{self, seat_echo_domains};
use crate::consensus::ldf::leaf_rows::LeafRowCache;
use crate::consensus::ldf::sig::BudlRow;
use crate::consensus::universal_finality::co_finality::FinalityGrade;
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::block::{Block, BlockHeader};
use crate::core::chain_config::Network;
use crate::domain::finality_adapter::domain_checkpoint_lane_message;
use crate::domain::producer::{
    build_pow_commitment, combine_bft_commitment, combine_poa_commitment, sign_bft_share,
    sign_poa_shares, PowBlockContent, PowChainSpec, QuorumBlockSpec,
};
use crate::domain::quorum_keys::{
    bft_members, generate_bft, generate_poa, poa_authority_keys, DomainQuorumRecord, QuorumKeys,
};
use crate::domain::types::{ConsensusDomain, HubEcho};
use crate::domain::VerifiedDomainCommitment;
use crate::settlement::domains::{execute_settlement_tx, SettlementTx, SettlementTxContext};

const POW: u32 = 1;
const BFT: u32 = 3;
const POA: u32 = 4;
/// The checkpoint every echo here names.
const CHECKPOINT: u64 = 10;

fn chain() -> u64 {
    Network::Testnet.chain_id().value()
}

fn echo() -> HubEcho {
    HubEcho {
        hub_chain_id: chain(),
        checkpoint_height: CHECKPOINT,
        checkpoint_hash: [6; 32],
        certificate_digest: [7; 32],
        delivered_root: [0; 32],
    }
}

/// The hub of `genesis` two blocks after it recorded the checkpoint's
/// certificate.
fn hub(genesis: &GenesisConfig) -> AccountState {
    let mut state = genesis.build_state();
    let ldf = &mut state.settlement.ldf;
    ldf.record_certificate(CHECKPOINT, [7; 32]).unwrap();
    ldf.checkpoint_hashes.insert(CHECKPOINT, [6; 32]);
    state.current_block_height = CHECKPOINT + 2;
    state
}

fn seeded(state: &AccountState, id: u32) -> ConsensusDomain {
    state.settlement.domains.get(id).cloned().expect("seeded")
}

/// Block 1 of `domain`, echoing the checkpoint in its header.
fn first_block(domain: &ConsensusDomain) -> QuorumBlockSpec {
    let block = Block::new_with_chain_id(1, hex::encode([0u8; 32]), Vec::new(), chain());
    let mut header = BlockHeader::from_block(&block);
    header.hub_echo = Some(echo().digest());
    let block_hash = header.calculate_hash_bytes();
    header.hash = hex::encode(block_hash);
    QuorumBlockSpec {
        domain: domain.clone(),
        height: 1,
        block_hash,
        parent_hash: [0; 32],
        state_root: [3; 32],
        tx_root: [4; 32],
        event_root: [5; 32],
        timestamp_ms: header.timestamp,
        sequence: 0,
        producer: None,
        hub_echo: Some(echo()),
        echo_header: Some(header),
        delivered: Vec::new(),
        sent: Vec::new(),
    }
}

/// Carry `built` into the hub through the settlement door any account uses.
fn submit(state: &mut AccountState, built: VerifiedDomainCommitment) -> Result<(), String> {
    execute_settlement_tx(
        state,
        &SettlementTxContext {
            sender: Address::from([0xCA; 32]),
            chain_id: chain(),
            fee: 0,
            bls: crate::cross_domain::external::intake::IntakeState::production_bls,
        },
        &SettlementTx::SubmitCommitment(Box::new(built)),
    )
    .map_err(|e| e.to_string())
}

fn grade(state: &AccountState) -> FinalityGrade {
    state
        .settlement
        .ldf
        .co_finality(CHECKPOINT)
        .expect("the hub certified the checkpoint")
        .grade
}

#[test]
fn a_genesis_seeded_poa_domain_finalizes_a_block_and_its_echo_raises_the_grade() {
    let (keys, record) = generate_poa(4, chain()).expect("keys");
    let mut genesis = testnet_genesis();
    seat_echo_domains(&mut genesis, record.clone()).expect("seats");
    let mut state = hub(&genesis);
    let domain = seeded(&state, POA);
    let authorities = poa_authority_keys(&record.poa_authority_keys).expect("keys");
    let signers = keys.authority_keypairs().expect("seeds");
    let block = first_block(&domain);
    let signatures = sign_poa_shares(&state.scheme_registry, &block, &authorities, &signers[..3])
        .expect("signs");
    let built = combine_poa_commitment(&state.scheme_registry, &block, &authorities, &signatures)
        .expect("builds");
    assert_eq!(grade(&state), FinalityGrade::Dual);
    submit(&mut state, built).expect("the hub finalizes the block");
    assert_eq!(seeded(&state, POA).last_committed_height, 1);
    assert_eq!(grade(&state), FinalityGrade::DualFamily);
}

#[test]
fn a_genesis_seeded_bft_domain_finalizes_a_block_signed_from_its_key_file() {
    let set = generate_bft(4, chain(), BudlRow::TestFast, 0).expect("keys");
    let mut genesis = testnet_genesis();
    seat_echo_domains(&mut genesis, set.record.clone()).expect("seats");
    let mut state = hub(&genesis);
    let domain = seeded(&state, BFT);

    let dir = tempfile::tempdir().expect("temp dir");
    let file = dir.path().join("bft.json");
    set.keys.write_new(&file, None).expect("writes");
    let rows = LeafRowCache::beside(&file);
    for signer in &set.signers {
        rows.store(signer).expect("stores");
    }
    let entries: Vec<_> = genesis
        .bootstrap_domains
        .iter()
        .find(|config| config.id == BFT)
        .expect("the genesis names the BFT domain")
        .bft_validator_keys
        .iter()
        .map(|record| record.entry().expect("hex"))
        .collect();
    // The genesis sorts its validators; the key file keeps the order it was
    // generated in, and seed `i` belongs to entry `i` of the job.
    let in_file_order: Vec<_> = set
        .record
        .bft_validators
        .iter()
        .map(|record| record.entry().expect("hex"))
        .collect();
    assert_eq!(
        crate::domain::quorum_keys::bft_validator_set_hash(&entries),
        crate::domain::quorum_keys::bft_validator_set_hash(&in_file_order)
    );

    let sign = |block: &QuorumBlockSpec| -> Result<VerifiedDomainCommitment, String> {
        let signers = [0, 1, 2];
        let message = domain_checkpoint_lane_message(
            chain(),
            0,
            block.height,
            &hex::encode(block.block_hash),
        );
        let (mut members, _journal) =
            bft_members(&file, &in_file_order, &signers, block.height, &message)?;
        let shares = members
            .iter_mut()
            .map(|member| sign_bft_share(block, chain(), 0, member))
            .collect::<Result<Vec<_>, _>>()?;
        combine_bft_commitment(block, chain(), 0, 0, &in_file_order, &shares)
    };
    let block = first_block(&domain);
    let built = sign(&block).expect("signs");
    // A second run over the same block repeats the signature; another block
    // at the height would spend the one-time keys twice and is refused.
    let json = |c: &VerifiedDomainCommitment| serde_json::to_string(c).expect("serializes");
    assert_eq!(json(&sign(&block).expect("signs again")), json(&built));
    let mut other = block;
    other.hub_echo = None;
    other.echo_header = None;
    other.block_hash = [0xEE; 32];
    assert!(sign(&other)
        .expect_err("a second block at the height")
        .contains("already signed another block"));

    submit(&mut state, built).expect("the hub finalizes the block");
    assert_eq!(seeded(&state, BFT).last_committed_height, 1);
}

#[test]
fn the_testnet_work_echo_domain_is_mineable_by_its_own_producer() {
    let mut state = hub(&testnet_genesis());
    let domain = seeded(&state, POW);
    let floor = domain.pow_parameters.as_ref().expect("a work domain");
    assert!(!domain.bridge_enabled, "a mineable floor carries no value");
    let blocks = u8::try_from(domain.min_confirmations + 1).expect("a few headers");
    let built = build_pow_commitment(&PowChainSpec {
        domain: domain.clone(),
        parent_hash: [0; 32],
        height: 1,
        difficulty_bits: floor.min_difficulty_bits,
        sequence: 0,
        producer: None,
        blocks: (0..blocks)
            .map(|i| PowBlockContent {
                state_root: [i + 2; 32],
                tx_root: [i + 2; 32],
                event_root: [i + 2; 32],
                timestamp_ms: 1_800_000_000_000 + u128::from(i),
                hub_echo: (i == 0).then(echo),
                delivered: Vec::new(),
            })
            .collect(),
    })
    .expect("the producer mines the floor");
    submit(&mut state, built).expect("the hub finalizes the block");
    assert_eq!(seeded(&state, POW).last_committed_height, 1);
    assert_eq!(grade(&state), FinalityGrade::DualFamily);
    assert!(
        state.external_roots.is_empty(),
        "a self-mined root anchors no external chain"
    );
}

#[test]
fn quorum_records_of_several_operators_add_up_for_one_chain_only() {
    let mut merged = DomainQuorumRecord::default();
    let full = fixtures::echo_domains(chain());
    let mut poa = full.clone();
    poa.bft_validators.clear();
    let mut bft = full.clone();
    bft.poa_authority_keys.clear();
    merged.merge(poa).expect("the first record");
    merged.merge(bft).expect("the same chain");
    assert_eq!(merged, full);
    assert!(merged.merge(fixtures::echo_domains(chain() + 1)).is_err());
    // The secret half never prints.
    let mut keys = QuorumKeys::default();
    keys.lane_seeds.push("ab".repeat(32));
    assert!(!format!("{keys:?}").contains("abab"));
}
