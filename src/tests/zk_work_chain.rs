//! A work chain whose rule is a `BudZKVM` program: `budzero/work_chain`.
//!
//! The hub has no adapter for it. The domain advances because the program
//! proved the next block, and the program opens the state it continues
//! ([`crate::prover::opened_event_digest`]). The files here are the ones
//! `docs/DOMAIN_ADAPTER_GUIDE.md` and the testnet rehearsal use.

use std::sync::Arc;

use crate::chain::blockchain::Blockchain;
use crate::consensus::pow::PoWEngine;
use crate::core::address::Address;
use crate::core::transaction::{Transaction, TransactionType};
use crate::cross_domain::message::{CrossDomainMessage, CrossDomainMessageParams};
use crate::cross_domain::MessageKind;
use crate::crypto::primitives::KeyPair;
use crate::domain::default_domain;
use crate::domain::ConsensusKind;
use crate::execution::zkvm::{
    prove_transition, ProvenTransition, TxContext, DEFAULT_CONTRACT_GAS_LIMIT,
};
use crate::network::protocol::NetworkMessage;
use crate::prover::{
    linked_event_digest, opened_event_digest, zk_program_hash, zk_state_root, ZkProofSubmission,
    ZkState,
};
use crate::settlement::domains::SettlementTx;
use crate::settlement::proof_parts::ProofPart;

const PROGRAM: &[u8] = include_bytes!("../../budzero/work_chain/work_chain.budc");
const GENESIS: &str = include_str!("../../budzero/work_chain/genesis.json");
const BLOCKS: [&str; 2] = [
    include_str!("../../budzero/work_chain/block-1.json"),
    include_str!("../../budzero/work_chain/block-2.json"),
];
const DOMAIN: u32 = 77;
/// A new block's hash lies below this, one in 65,536.
const TARGET: u64 = 1 << 48;

fn genesis() -> ZkState {
    serde_json::from_str(GENESIS).expect("the genesis writes")
}

fn block(at: usize) -> Vec<u64> {
    serde_json::from_str(BLOCKS[at]).expect("a payload and a nonce")
}

fn prover() -> Address {
    Address::from([0x5A; 32])
}

/// The first nonce that puts `payload` on top of `parent`.
fn mined(parent: &ZkState, payload: u64) -> Vec<u64> {
    let head = |nonce| {
        let words = [parent[0].1, parent[1].1, parent[2].1, parent[3].1];
        bud_vm::hash4(1, &[&words[..], &[payload, nonce]].concat())[0]
    };
    let nonce = (0..u64::MAX).find(|&nonce| head(nonce) < TARGET);
    vec![payload, nonce.expect("a nonce")]
}

/// A hub that runs the work chain from its genesis writes.
fn hub() -> Blockchain {
    let mut bc = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
    let chain = u64::from(DOMAIN) + 45262;
    let mut domain = default_domain(DOMAIN, ConsensusKind::Zk, chain, "zk-proof-verification", 0);
    domain.genesis_state_root = zk_state_root(&genesis()).expect("a root");
    let words: Vec<u64> = PROGRAM
        .as_chunks::<8>()
        .0
        .iter()
        .map(|word| u64::from_le_bytes(*word))
        .collect();
    domain.zk_program_allowlist.push(zk_program_hash(&words));
    let domains = &mut bc.state.settlement.domains;
    domains.register(domain).expect("the domain is registered");
    bc.state.add_balance(&prover(), 1_000_000_000);
    bc
}

/// Run the program on `parent` and the new block `own`, and prove the run.
fn proven(parent: &ZkState, own: &[u64]) -> ProvenTransition {
    let words = parent.iter().map(|(_, value)| value).chain(own);
    let bytes: Vec<u8> = words.flat_map(|word| word.to_le_bytes()).collect();
    prove_transition(
        PROGRAM,
        DEFAULT_CONTRACT_GAS_LIMIT,
        45262,
        TxContext::default(),
        |memory| {
            let base = usize::try_from(bud_vm::WITNESS_BASE).map_err(|e| e.to_string())?;
            memory[base..base + bytes.len()].copy_from_slice(&bytes);
            Ok(())
        },
    )
    .expect("the block is proven")
}

/// The submission for `height`, with `parent` as the opened state.
fn submission(run: &ProvenTransition, height: u64, parent: &ZkState) -> ZkProofSubmission {
    let message = CrossDomainMessage::new(CrossDomainMessageParams {
        source_domain: DOMAIN,
        target_domain: DOMAIN,
        source_height: height,
        event_index: 0,
        nonce: height,
        sender: prover(),
        recipient: Address::zero(),
        payload_hash: ZkProofSubmission::payload_binding_hash(
            &run.proof,
            &run.public_inputs,
            &run.program,
            DOMAIN,
            height,
        ),
        kind: MessageKind::Custom(b"zk-proof".to_vec()),
        expiry_height: 1000,
    });
    ZkProofSubmission {
        message,
        proof: run.proof.clone(),
        public_inputs: run.public_inputs.clone(),
        program: run.program.clone(),
        parent_state: parent.clone(),
        state: run.state.clone(),
        proof_parts: Vec::new(),
    }
}

/// What the hub holds behind the domain's root.
fn standing(bc: &Blockchain) -> Option<ZkState> {
    let settlement = &bc.state.settlement;
    let domain = settlement.domains.get(DOMAIN).expect("registered");
    settlement.proof_claims.standing_state(domain)
}

/// Each block continues the state the hub holds, and anybody can prove the
/// next one from what the last proof published.
#[test]
fn a_work_chain_advances_by_proofs_of_its_own_rule() {
    let mut bc = hub();
    assert_eq!(standing(&bc), None, "the hub knows the first root only");
    let mut parent = genesis();
    for (at, height) in [(0, 1), (1, 2)] {
        let own = block(at);
        assert_eq!(own, mined(&parent, own[0]), "block {height} is this file");
        let run = proven(&parent, &own);
        bc.submit_zk_proof(submission(&run, height, &parent))
            .expect("the block continues the domain");
        parent = standing(&bc).expect("the new state is published");
        assert_eq!(parent, run.state);
        assert_eq!(parent[4], (4, height), "the program counts its blocks");
    }
    // The hub keeps the newest state only, and it is consensus state.
    let with_state = bc.state.calculate_state_root();
    let claims = &mut bc.state.settlement.proof_claims;
    let mut newest = claims
        .get(&crate::prover::ProofClaimKey {
            domain_id: DOMAIN,
            target_height: 2,
        })
        .expect("the claim")
        .clone();
    let first = crate::prover::ProofClaimKey {
        domain_id: DOMAIN,
        target_height: 1,
    };
    assert!(claims.get(&first).expect("the claim").state.is_empty());
    newest.state[4].1 = 9;
    claims.record(newest).expect("room");
    assert_ne!(bc.state.calculate_state_root(), with_state);
}

/// A run from an old state of the prover's own choice is a true proof of a
/// program the domain allows. It does not advance the domain, whatever the
/// submission says beside it.
#[test]
fn a_proof_from_a_state_the_domain_does_not_stand_on_is_refused() {
    let mut bc = hub();
    let honest = genesis();
    let mut own_history = honest.clone();
    own_history[4].1 = 1_000;
    let forged = proven(&own_history, &mined(&own_history, 5));
    for (said, why) in [(&own_history, "its own"), (&honest, "the true one")] {
        let err = bc
            .submit_zk_proof(submission(&forged, 1, said))
            .expect_err("a history of the prover's own");
        assert!(err.contains("starts from"), "{why}: {err}");
    }
    let err = bc
        .submit_zk_proof(submission(&forged, 1, &ZkState::new()))
        .expect_err("nothing opened");
    assert!(err.contains("starts from"), "{err}");
    assert!(bc.state.settlement.proof_claims.is_empty());
    let domain = bc.state.settlement.domains.get(DOMAIN);
    assert_eq!(domain.expect("registered").last_committed_height, 0);
}

/// A tip reset puts a zk domain back on a root it proved, not on another one
/// at that height.
#[test]
fn a_reset_puts_the_domain_on_a_root_it_proved() {
    let mut bc = hub();
    let parent = genesis();
    let run = proven(&parent, &block(0));
    bc.submit_zk_proof(submission(&run, 1, &parent))
        .expect("the first block");
    let mut reset = crate::core::account::PendingDomainTipReset {
        domain_id: DOMAIN,
        target_height: 1,
        target_hash: [0xEE; 32],
        justification_hash: [0xAB; 32],
    };
    let check = crate::settlement::domains::check_domain_tip_reset;
    let err = check(&bc.state, &reset).expect_err("no such root");
    assert!(err.contains("proved root"), "{err}");
    reset.target_hash = run.public_inputs.final_state_root;
    check(&bc.state, &reset).expect("the proven root");
}

/// Whoever advances the domain leaves the next prover what it needs, and
/// nothing false.
#[test]
fn a_proof_that_keeps_the_new_state_to_itself_is_refused() {
    let mut bc = hub();
    let parent = genesis();
    let run = proven(&parent, &block(0));
    let mut silent = submission(&run, 1, &parent);
    silent.state.clear();
    let err = bc.submit_zk_proof(silent).expect_err("no state");
    assert!(err.contains("publishes the new one"), "{err}");
    let mut wrong = submission(&run, 1, &parent);
    wrong.state[4].1 = 7;
    let err = bc.submit_zk_proof(wrong).expect_err("another state");
    assert!(err.contains("not the one behind"), "{err}");
    bc.submit_zk_proof(submission(&run, 1, &parent))
        .expect("the same proof with its state");
}

/// The two forms of a transition's events are never the same list: a program
/// that logs the limbs of its parent root knows nothing of the state behind
/// it, and must not pass for one that opened it.
#[test]
fn the_limbs_of_a_root_never_pass_for_an_opened_state() {
    let root = zk_state_root(&genesis()).expect("a root");
    let limbs: Vec<u64> = root
        .as_chunks::<4>()
        .0
        .iter()
        .map(|limb| u64::from(u32::from_le_bytes(*limb)))
        .collect();
    let as_pairs: ZkState = limbs
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| (p[0], p[1]))
        .collect();
    assert_ne!(linked_event_digest(&root), opened_event_digest(&as_pairs));
    assert!(crate::prover::ZK_STATE_MARKER > u64::from(u32::MAX));
    // A number past the field would be hashed as another one.
    assert!(zk_state_root(&[(0, bud_vm::GOLDILOCKS_P)]).is_err());
    assert!(zk_state_root(&vec![(0, 0); crate::prover::MAX_ZK_STATE_WRITES + 1]).is_err());
}

/// The whole way over the wire: signed transactions under the size limits,
/// in blocks. One transaction cannot hold the proof, so it goes in parts.
#[test]
fn a_proof_reaches_the_chain_in_the_transactions_it_allows() {
    let keys = KeyPair::generate().expect("keys");
    let from = Address::from(keys.public_key_bytes());
    let mut bc = hub();
    bc.state.add_balance(&from, 1_000_000_000);
    let signed = |write: SettlementTx, nonce: u64| {
        let kind = TransactionType::Settlement(write);
        let to = Address::zero();
        let mut tx =
            Transaction::new_with_chain_id(from, to, 0, 1_000, nonce, Vec::new(), 45262, kind);
        tx.sign(&keys);
        tx
    };
    let parent = genesis();
    let mut submission = submission(&proven(&parent, &block(0)), 1, &parent);
    submission.message.sender = from;
    let whole = signed(SettlementTx::SubmitZkProof(Box::new(submission.clone())), 0);
    assert!(NetworkMessage::validate_tx_size(&whole).is_err());

    let proof = std::mem::take(&mut submission.proof.proof_bytes);
    let mut writes = Vec::new();
    for part in ProofPart::cut(&proof) {
        submission.proof_parts.push(part.id());
        writes.push(SettlementTx::PostProofPart(part));
    }
    let posted = writes.len();
    writes.push(SettlementTx::SubmitZkProof(Box::new(submission.clone())));
    let mut nonce = 0;
    for write in writes {
        let tx = signed(write, nonce);
        nonce += 1;
        NetworkMessage::validate_tx_size(&tx).expect("fits a transaction");
        bc.add_transaction(tx).expect("the pool takes it");
    }
    let mut blocks = 0;
    while bc.state.get_nonce(&from) < nonce {
        let made = bc.produce_block(prover()).expect("a block");
        assert!(!made.transactions.is_empty(), "every block carries some");
        blocks += 1;
    }
    assert!(
        blocks <= posted.div_ceil(3) + 1,
        "{posted} parts, {blocks} blocks"
    );
    let domain = bc.state.settlement.domains.get(DOMAIN);
    assert_eq!(domain.expect("registered").last_committed_height, 1);
    assert_eq!(standing(&bc).expect("published")[4], (4, 1));

    // Bytes and parts at once are refused, and so is a part nobody posted.
    let mut both = submission.clone();
    both.proof.proof_bytes = vec![1];
    let err = bc.submit_zk_proof(both).expect_err("one of the two");
    assert!(err.contains("not both"), "{err}");
    submission.proof_parts[1] = [9; 32];
    let err = bc.submit_zk_proof(submission).expect_err("no such part");
    assert!(err.contains("is not posted"), "{err}");
}
