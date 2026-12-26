//! Integration tests permissionless prover integration.
//!
//! Covers the required cases:
//!  - unregistered account: valid proof accepted, but NO reward
//!  - registered prover: valid proof accepted AND rewarded
//!  - invalid proof: fee burned, state unchanged
//!  - conflicting proof claim for same (domain, height): rejected
//!  - idempotent re-submission of same claim
//!
//! Uses real STARK proofs produced by `execution::zkvm::prove_bytecode`.

use crate::chain::blockchain::Blockchain;
use crate::consensus::pow::PoWEngine;
use crate::core::address::Address;

use crate::cross_domain::message::{CrossDomainMessage, CrossDomainMessageParams};
use crate::cross_domain::MessageKind;
use crate::execution::zkvm::{prove_bytecode, DEFAULT_CONTRACT_GAS_LIMIT};
use crate::prover::{ProofAcceptance, ProofClaimKey, ZkProofSubmission};
use bud_isa::{Instruction, Opcode};
use bud_proof::{ExecutionPublicInputs, ProofEnvelope};
use std::sync::Arc;

fn addr(b: u8) -> Address {
    Address::from([b; 32])
}

fn fresh_chain() -> Blockchain {
    let consensus = Arc::new(PoWEngine::new(0));
    Blockchain::new(consensus, None, 45262, None)
}

/// Registers the domain and writes the given program into the zk allowlist.
///
/// This helper exists because a proof is no longer accepted merely for being valid:
/// the domain must have explicitly allowed that program. The allowlist
/// is born empty, so registration alone is not enough.
fn register_domain_allowing(bc: &mut Blockchain, id: u32, program: &[u64]) {
    let mut domain = crate::domain::default_domain(
        id,
        crate::domain::ConsensusKind::Zk,
        45262 + u64::from(id),
        "zk-proof-verification",
        0,
    );
    domain
        .zk_program_allowlist
        .push(crate::prover::zk_program_hash(program));
    bc.state
        .settlement
        .domains
        .register(domain)
        .expect("register");
}

/// A tiny valid program: Load imm 7 -> reg1, Log reg1, Halt.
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
    program.into_iter().flat_map(u64::to_le_bytes).collect()
}

fn real_proof() -> (ProofEnvelope, ExecutionPublicInputs, Vec<u64>) {
    prove_bytecode(&sample_bytecode(), DEFAULT_CONTRACT_GAS_LIMIT).expect("proving must succeed")
}

/// Build a submission whose message `payload_hash` correctly binds the proof.
fn submission(
    sender: Address,
    domain: u32,
    height: u64,
    proof: &ProofEnvelope,
    pi: &ExecutionPublicInputs,
    program: &[u64],
) -> ZkProofSubmission {
    let payload_hash = ZkProofSubmission::payload_binding_hash(proof, pi, program, domain, height);
    let message = CrossDomainMessage::new(CrossDomainMessageParams {
        source_domain: domain,
        target_domain: domain,
        source_height: height,
        event_index: 0,
        nonce: height,
        sender,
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
        parent_state: Vec::new(),
        state: Vec::new(),
        proof_parts: Vec::new(),
    }
}

#[test]
fn unregistered_account_valid_proof_accepted_but_not_rewarded() {
    let mut bc = fresh_chain();
    let (proof, pi, program) = real_proof();
    register_domain_allowing(&mut bc, 1, &program);
    let sender = addr(0x01);
    let fee = bc.state.registry.params().proof_submission_fee;
    bc.state.add_balance(&sender, fee); // enough only for the (refunded) fee

    let before = bc.state.get_balance(&sender);
    let outcome = bc
        .submit_zk_proof(submission(sender, 1, 10, &proof, &pi, &program))
        .unwrap();
    assert_eq!(
        outcome,
        ProofAcceptance::Accepted {
            rewarded: false,
            reward: 0
        }
    );
    // Valid proof fee is burned under fee-only fixed-supply policy.
    assert_eq!(bc.state.get_balance(&sender), before - fee);
    assert_eq!(bc.state.settlement.proof_claims.len(), 1);
}

#[test]
fn registered_prover_valid_proof_is_fee_only_without_mint() {
    let mut bc = fresh_chain();
    let (proof, pi, program) = real_proof();
    register_domain_allowing(&mut bc, 1, &program);
    let prover = addr(0x02);
    // Fund + register as prover.
    bc.state.add_balance(&prover, 5_000);
    bc.state.bond_prover(&prover, 2_000).unwrap();
    assert!(bc
        .state
        .registry
        .is_active(&prover, crate::registry::role::roles::PROVER));

    let fee = bc.state.registry.params().proof_submission_fee;
    let before = bc.state.get_balance(&prover);
    let outcome = bc
        .submit_zk_proof(submission(prover, 1, 10, &proof, &pi, &program))
        .unwrap();
    assert_eq!(
        outcome,
        ProofAcceptance::Accepted {
            rewarded: false,
            reward: 0
        }
    );
    assert_eq!(bc.state.get_balance(&prover), before - fee);
}

#[test]
fn invalid_proof_burns_fee_and_leaves_state_unchanged() {
    let mut bc = fresh_chain();
    let (mut proof, pi, program) = real_proof();
    register_domain_allowing(&mut bc, 1, &program);
    // Corrupt the proof bytes so verification fails.
    if let Some(b) = proof.proof_bytes.first_mut() {
        *b ^= 0xFF;
    } else {
        proof.proof_bytes.push(0xFF);
    }
    let sender = addr(0x03);
    let fee = bc.state.registry.params().proof_submission_fee;
    bc.state.add_balance(&sender, fee);

    let err = bc
        .submit_zk_proof(submission(sender, 1, 10, &proof, &pi, &program))
        .unwrap_err();
    assert!(err.contains("invalid proof"));
    // Fee burned.
    assert_eq!(bc.state.get_balance(&sender), 0);
    // No claim recorded, no message stored.
    assert_eq!(bc.state.settlement.proof_claims.len(), 0);
    assert_eq!(bc.state.message_registry.len(), 0);
}

/// One cheap submission must not make every validator size and commit a
/// gigabyte-scale preprocessed trace.
///
/// The verifier derives its preprocessed-trace degree from the submitter's
/// `trace_len` and commits to it before it parses a proof byte, so the claimed
/// shape is bounded by what an honest prover can produce
/// (`(3 * trace_len + 1).next_power_of_two() <= MAX_PROVER_WITNESS_ROWS`) before
/// the verifier is handed anything. `MAX_TRACE_LEN` alone is sixteen times that.
#[test]
fn an_oversized_claimed_trace_is_rejected_before_the_verifier_allocates() {
    let mut bc = fresh_chain();
    let (proof, mut pi, program) = real_proof();
    register_domain_allowing(&mut bc, 1, &program);
    let sender = addr(0x0b);
    let fee = bc.state.registry.params().proof_submission_fee;
    bc.state.add_balance(&sender, fee);

    // The largest trace the shape cap allows, and eight times past the rows an
    // honest prover will build.
    pi.trace_len = u64::try_from(bud_proof::adapter::MAX_TRACE_LEN).unwrap_or(u64::MAX);
    assert!(
        pi.trace_len * 3 + 1
            > u64::try_from(bud_proof::plonky3_prover::MAX_PROVER_WITNESS_ROWS).unwrap_or(u64::MAX),
        "the claimed trace must exceed the prover's own witness limit"
    );

    let submission = submission(sender, 1, 10, &proof, &pi, &program);
    let before = bc.state.get_balance(&sender);
    let outcome = crate::settlement::domains::submit_zk_proof(
        &mut bc.state,
        &submission,
        bc.chain_id,
        bc.chain.len() as u64,
        0,
    )
    .expect("an oversized claim is refused, not an error against the chain");
    assert_eq!(outcome, ProofAcceptance::Rejected);
    // The fee is burned whatever the verdict, and nothing is recorded.
    assert_eq!(bc.state.get_balance(&sender), before - fee);
    assert_eq!(bc.state.settlement.proof_claims.len(), 0);
}

#[test]
fn program_over_the_word_limit_is_refused_before_domain_lookup_or_fee() {
    let mut bc = fresh_chain();
    let (proof, pi, _) = real_proof();
    let program = vec![0u64; crate::prover::MAX_ZK_PROGRAM_WORDS + 1];
    register_domain_allowing(&mut bc, 1, &program);
    let sender = addr(0x0c);
    let fee = bc.state.registry.params().proof_submission_fee;
    bc.state.add_balance(&sender, fee);
    let before = bc.state.get_balance(&sender);

    let err = bc
        .submit_zk_proof(submission(sender, 1, 10, &proof, &pi, &program))
        .expect_err("the program-size cap must refuse before verification");

    assert!(err.contains("exceeds limit"), "unexpected refusal: {err}");
    assert_eq!(
        bc.state.get_balance(&sender),
        before,
        "no fee before size refusal"
    );
    assert!(bc.state.settlement.proof_claims.is_empty());
}

#[test]
fn proof_fee_plus_reserve_overflow_refuses_without_charging_or_recording() {
    let mut bc = fresh_chain();
    let (proof, pi, program) = real_proof();
    register_domain_allowing(&mut bc, 1, &program);
    let sender = addr(0x0e);
    let fee = bc.state.registry.params().proof_submission_fee;
    bc.state.add_balance(&sender, fee);
    let before = bc.state.get_balance(&sender);
    let sub = submission(sender, 1, 10, &proof, &pi, &program);
    let chain_id = bc.chain_id;
    let chain_height = bc.chain.len() as u64;

    let err = crate::settlement::domains::submit_zk_proof(
        &mut bc.state,
        &sub,
        chain_id,
        chain_height,
        u64::MAX,
    )
    .expect_err("proof fee plus the transaction reserve must not wrap");

    assert!(err.contains("overflows u64"), "unexpected refusal: {err}");
    assert_eq!(bc.state.get_balance(&sender), before);
    assert!(bc.state.settlement.proof_claims.is_empty());
}

#[test]
fn insufficient_fee_rejected_without_verification() {
    let mut bc = fresh_chain();
    let (proof, pi, program) = real_proof();
    register_domain_allowing(&mut bc, 1, &program);
    let sender = addr(0x04); // no balance
    let err = bc
        .submit_zk_proof(submission(sender, 1, 10, &proof, &pi, &program))
        .unwrap_err();
    assert!(err.contains("insufficient balance"));
    assert_eq!(bc.state.settlement.proof_claims.len(), 0);
}

#[test]
fn payload_hash_mismatch_rejected() {
    let mut bc = fresh_chain();
    let (proof, pi, program) = real_proof();
    register_domain_allowing(&mut bc, 1, &program);
    let sender = addr(0x05);
    bc.state.add_balance(&sender, 1_000);
    let mut sub = submission(sender, 1, 10, &proof, &pi, &program);
    // Tamper the binding.
    sub.message.payload_hash = [0xAAu8; 32];
    let err = bc.submit_zk_proof(sub).unwrap_err();
    assert!(err.contains("payload hash"));
    // Fee not charged (rejected before fee).
    assert_eq!(bc.state.get_balance(&sender), 1_000);
}

#[test]
fn wrong_message_kind_rejected() {
    let mut bc = fresh_chain();
    let (proof, pi, program) = real_proof();
    register_domain_allowing(&mut bc, 1, &program);
    let sender = addr(0x06);
    bc.state.add_balance(&sender, 1_000);
    let mut sub = submission(sender, 1, 10, &proof, &pi, &program);
    sub.message = CrossDomainMessage::new(CrossDomainMessageParams {
        source_domain: 1,
        target_domain: 1,
        source_height: 10,
        event_index: 0,
        nonce: 10,
        sender,
        recipient: Address::zero(),
        payload_hash: sub.message.payload_hash,
        kind: MessageKind::BridgeLock, // wrong kind
        expiry_height: 1000,
    });
    let err = bc.submit_zk_proof(sub).unwrap_err();
    assert!(err.contains("not a ZK proof"));
}

#[test]
fn idempotent_resubmission_same_claim() {
    let mut bc = fresh_chain();
    let (proof, pi, program) = real_proof();
    register_domain_allowing(&mut bc, 1, &program);
    let prover = addr(0x07);
    bc.state.add_balance(&prover, 5_000);
    bc.state.bond_prover(&prover, 2_000).unwrap();
    let fee = bc.state.registry.params().proof_submission_fee;

    // First submission: accepted without minting.
    let first = bc
        .submit_zk_proof(submission(prover, 1, 10, &proof, &pi, &program))
        .unwrap();
    assert_eq!(
        first,
        ProofAcceptance::Accepted {
            rewarded: false,
            reward: 0
        }
    );
    let after_first = bc.state.get_balance(&prover);

    // Second identical submission: idempotent, NO extra reward.
    let second = bc
        .submit_zk_proof(submission(prover, 1, 10, &proof, &pi, &program))
        .unwrap();
    assert_eq!(second, ProofAcceptance::Idempotent);
    assert_eq!(bc.state.get_balance(&prover), after_first - fee);
    // Still one claim.
    assert_eq!(bc.state.settlement.proof_claims.len(), 1);
}

#[test]
fn conflicting_claim_same_domain_height_rejected() {
    use crate::prover::AcceptedProofClaim;
    let mut bc = fresh_chain();
    let (proof, pi, program) = real_proof();
    register_domain_allowing(&mut bc, 1, &program);

    // Pre-seed an accepted claim for (domain=1, height=10) with a DIFFERENT
    // Final state root than the proof we are about to submit. (Seeding directly
    // Makes the conflict deterministic regardless of VM state-root semantics.)
    let key = ProofClaimKey {
        domain_id: 1,
        target_height: 10,
    };
    let conflicting_root = {
        let mut r = pi.final_state_root;
        r[0] ^= 0xFF; // guaranteed different
        r
    };
    bc.state
        .settlement
        .proof_claims
        .record(AcceptedProofClaim {
            key,
            final_state_root: conflicting_root,
            prover: addr(0x08),
            rewarded: false,
            accepted_at: 0,
            state: Vec::new(),
        })
        .expect("seed claim fits the registry");
    assert_eq!(bc.state.settlement.proof_claims.len(), 1);

    // A genuinely valid proof asserting a different root for the same
    // (domain, height) must be rejected as conflicting...
    let prover_b = addr(0x09);
    bc.state.add_balance(&prover_b, 1_000);
    let before_b = bc.state.get_balance(&prover_b);
    let err = bc
        .submit_zk_proof(submission(prover_b, 1, 10, &proof, &pi, &program))
        .unwrap_err();
    assert!(err.contains("conflicting"));
    // ...and the honest prover's fee is refunded (protocol-level rejection).
    assert_eq!(bc.state.get_balance(&prover_b), before_b);
    // No new claim recorded.
    assert_eq!(bc.state.settlement.proof_claims.len(), 1);
}

/// the proof claim book is a settlement registry in the account state.
/// An accepted claim changes the state root every node checks; a restart
/// rebuilds it by replaying the block that carried the proof.
#[test]
fn an_accepted_proof_claim_is_consensus_state() {
    let mut bc = fresh_chain();
    let (proof, pi, program) = real_proof();
    register_domain_allowing(&mut bc, 1, &program);
    let prover = addr(0x0A);
    let fee = bc.state.registry.params().proof_submission_fee;
    bc.state.add_balance(&prover, fee);
    let before = bc.state.calculate_state_root();

    bc.submit_zk_proof(submission(prover, 1, 10, &proof, &pi, &program))
        .unwrap();
    let key = ProofClaimKey {
        domain_id: 1,
        target_height: 10,
    };
    assert!(bc.state.settlement.proof_claims.get(&key).is_some());
    assert_eq!(bc.state.settlement.proof_claims.len(), 1);
    assert_ne!(bc.state.calculate_state_root(), before);
}

/// A proof produced for another chain must not be accepted here.
///
/// `public_inputs.chain_id` comes from the sender. The STARK only says "the program ran
/// this way with these public inputs"; it does not constrain **which chain** the inputs
/// belong to. Without a check in the verifier, a proof entirely valid on its own chain
/// would pass here too and advance a domain.
#[test]
fn a_proof_bound_to_another_chain_is_refused() {
    let mut bc = fresh_chain();
    let (proof, pi, program) = real_proof();
    register_domain_allowing(&mut bc, 1, &program);
    let sender = addr(0x09);
    let fee = bc.state.registry.params().proof_submission_fee;
    bc.state.add_balance(&sender, fee);

    // The same proof, only chain_id points at another chain.
    let mut foreign = pi.clone();
    foreign.chain_id = pi.chain_id + 1;

    let before = bc.state.get_balance(&sender);
    let err = bc
        .submit_zk_proof(submission(sender, 1, 11, &proof, &foreign, &program))
        .expect_err("a proof bound to another chain must be refused");
    assert!(
        err.contains("chain"),
        "the error must describe the chain binding: {err}"
    );
    assert_eq!(
        bc.state.get_balance(&sender),
        before,
        "a refused proof must not burn a fee: the check comes before the fee"
    );

    // Control: with the right chain_id the same proof is accepted.
    bc.submit_zk_proof(submission(sender, 1, 11, &proof, &pi, &program))
        .expect("a proof bound to the right chain must be accepted");
}

/// A proof produced for one height must not be submittable at another height.
///
/// The accepted claim is keyed by `(domain, height)`. The binding hash
/// does not cover both, a single valid proof can be submitted to every
/// pair not yet claimed: the attacker only rebuilds the transport message and
/// never touches the proof. A proof says "a program ran this way"; it does not say
/// "this is the transition at this height".
#[test]
fn a_proof_claimed_at_one_height_cannot_be_replayed_at_another() {
    let mut bc = fresh_chain();
    let (proof, pi, program) = real_proof();
    register_domain_allowing(&mut bc, 1, &program);
    let sender = addr(0x0a);
    let fee = bc.state.registry.params().proof_submission_fee;
    bc.state.add_balance(&sender, fee * 4);

    // A valid claim for height 20.
    bc.submit_zk_proof(submission(sender, 1, 20, &proof, &pi, &program))
        .expect("the first claim must be accepted");

    // The same proof submitted at height 21: the message is rebuilt but
    // the binding hash now covers the height too, so it does not hold.
    let mut replayed = submission(sender, 1, 20, &proof, &pi, &program);
    replayed.message.source_height = 21;
    let err = bc
        .submit_zk_proof(replayed)
        .expect_err("a proof with an altered height must be refused");
    assert!(
        err.contains("payload hash"),
        "the error must describe the binding: {err}"
    );

    // Changing the domain must fail the same way.
    let mut cross_domain = submission(sender, 1, 20, &proof, &pi, &program);
    cross_domain.message.target_domain = 2;
    let err = bc
        .submit_zk_proof(cross_domain)
        .expect_err("a proof with an altered domain must be refused");
    assert!(
        err.contains("payload hash"),
        "the error must describe the binding: {err}"
    );
}

/// The proof is flawless, the program unauthorized: it must be refused.
///
/// The shape of the attack: the attacker writes their own program, runs it honestly
/// and produces a real STARK. The proof is valid - no cryptographic
/// check can catch it, because the lie is not in the proof but in the code that was
/// run. The `program_hash` check does not help either: since the sender supplies both the program
/// and the hash, that check always passes.
///
/// The only thing that produces the refusal is the allowlist the domain declared beforehand.
#[test]
fn a_valid_proof_over_an_unauthorized_program_is_refused() {
    let mut bc = fresh_chain();
    let (proof, pi, program) = real_proof();

    // The domain is registered and accepts zk, but allows a DIFFERENT program.
    let mut other_program = program.clone();
    other_program.push(0);
    register_domain_allowing(&mut bc, 1, &other_program);

    let sender = addr(0x21);
    let fee = bc.state.registry.params().proof_submission_fee;
    bc.state.add_balance(&sender, fee * 4);
    let before = bc.state.get_balance(&sender);

    let err = bc
        .submit_zk_proof(submission(sender, 1, 10, &proof, &pi, &program))
        .unwrap_err();
    assert!(
        err.contains("not on the zk allowlist"),
        "an unauthorized program must be refused for the allowlist reason, got: {err}"
    );

    // The gate comes before the fee: a refused submission must not burn money.
    assert_eq!(
        bc.state.get_balance(&sender),
        before,
        "the allowlist refusal must come before the fee"
    );

    // And no claim must be recorded.
    assert!(bc
        .state
        .settlement
        .proof_claims
        .get(&ProofClaimKey {
            domain_id: 1,
            target_height: 10,
        })
        .is_none());
}

/// An empty allowlist is a closed gate.
///
/// The direction of the default matters: a new or migrated domain must not be
/// advanceable by zk until somebody has granted it a program. A fail-open
/// default would leave that domain unguarded.
#[test]
fn a_domain_with_an_empty_allowlist_accepts_no_proof() {
    let mut bc = fresh_chain();
    let (proof, pi, program) = real_proof();

    let domain = crate::domain::default_domain(
        2,
        crate::domain::ConsensusKind::Zk,
        45264,
        "zk-proof-verification",
        0,
    );
    assert!(
        domain.zk_program_allowlist.is_empty(),
        "a domain must be born closed to zk proofs"
    );
    bc.state
        .settlement
        .domains
        .register(domain)
        .expect("register");

    let sender = addr(0x22);
    let fee = bc.state.registry.params().proof_submission_fee;
    bc.state.add_balance(&sender, fee * 4);

    let err = bc
        .submit_zk_proof(submission(sender, 2, 10, &proof, &pi, &program))
        .unwrap_err();
    assert!(err.contains("not on the zk allowlist"), "got: {err}");
}

/// An unregistered domain: the proof is refused without being evaluated.
#[test]
fn a_proof_for_an_unknown_domain_is_refused() {
    let mut bc = fresh_chain();
    let (proof, pi, program) = real_proof();
    let sender = addr(0x23);
    let fee = bc.state.registry.params().proof_submission_fee;
    bc.state.add_balance(&sender, fee * 4);

    let err = bc
        .submit_zk_proof(submission(sender, 77, 10, &proof, &pi, &program))
        .unwrap_err();
    assert!(err.contains("unknown domain 77"), "got: {err}");
}

/// 1d (freshness): if a public input claims a height that is too old the proof is refused
/// before the proof system itself verifies it.
#[test]
fn a_proof_claiming_a_stale_block_height_is_rejected() {
    let mut bc = fresh_chain();
    let (proof, mut pi, program) = real_proof();
    register_domain_allowing(&mut bc, 1, &program);
    let sender = addr(0x31);
    pi.block_height = 100_000;

    let err = bc
        .submit_zk_proof(submission(sender, 1, 10, &proof, &pi, &program))
        .unwrap_err();
    assert!(
        err.contains("block height"),
        "the error must state the reason: {err}"
    );
}

/// 1e (continuity): an accepted proof carries the domain progress to its own final
/// root; a claim behind that progress is refused.
#[test]
fn acceptance_advances_the_domain_and_stale_claims_are_rejected() {
    let mut bc = fresh_chain();
    let (proof, pi, program) = real_proof();
    register_domain_allowing(&mut bc, 1, &program);
    let sender = addr(0x32);
    let fee = bc.state.registry.params().proof_submission_fee;
    bc.state.add_balance(&sender, fee * 4);

    let out = bc
        .submit_zk_proof(submission(sender, 1, 10, &proof, &pi, &program))
        .unwrap();
    assert!(matches!(out, ProofAcceptance::Accepted { .. }));

    let d = bc
        .state
        .settlement
        .domains
        .get(1)
        .expect("the domain is registered");
    assert_eq!(
        d.last_committed_height, 10,
        "acceptance has to carry the domain forward"
    );
    assert_eq!(
        d.last_committed_hash, pi.final_state_root,
        "the final root has to bind to the domain"
    );

    // The same proof claimed at an earlier height: refused at gate 1e without burning a fee.
    let err = bc
        .submit_zk_proof(submission(sender, 1, 9, &proof, &pi, &program))
        .unwrap_err();
    assert!(
        err.contains("stale zk claim"),
        "the error must state the reason: {err}"
    );

    // After the first acceptance that carries the progress, resubmitting at the same height
    // stays idempotent (gate 1e does not touch equality; the work belongs to the claim layer).
    let again = bc
        .submit_zk_proof(submission(sender, 1, 10, &proof, &pi, &program))
        .unwrap();
    assert_eq!(again, ProofAcceptance::Idempotent);
}

/// Exceeding the declared budget is refused.
///
/// `gas_limit` and `gas_used` are inside the public inputs and the binding hash:
/// the sender cannot change either afterwards. But nothing checked them **against each
/// went unchecked, a consistently signed overrun would be accepted.
///
/// The proof system does not constrain this relation - the STARK says "this program ran
/// this way with these inputs", not that the declared ceiling was respected. Nor does the allowlist:
/// it checks **which code** may run, whereas this checks whether that code stayed inside
/// the bound it declared.
#[test]
fn gas_used_above_the_declared_limit_is_refused() {
    let mut bc = fresh_chain();
    let (proof, pi, program) = real_proof();
    register_domain_allowing(&mut bc, 1, &program);
    let sender = addr(0x01);
    let fee = bc.state.registry.params().proof_submission_fee;
    bc.state.add_balance(&sender, fee * 4);
    let before = bc.state.get_balance(&sender);

    let mut overspent = pi;
    overspent.gas_limit = 1_000;
    overspent.gas_used = 1_001;

    let err = bc
        .submit_zk_proof(submission(sender, 1, 10, &proof, &overspent, &program))
        .expect_err("exceeding the declared budget must be refused");
    assert!(
        err.contains("gas"),
        "the refusal must say that the budget was exceeded: {err}"
    );
    // The refusal comes before the fee: a refused proof does not touch the balance.
    assert_eq!(bc.state.get_balance(&sender), before);
}

/// 1g: the committed root has to be the value the proof constrains.
///
/// `final_state_root` becomes the domain's `last_committed_hash`; the AIR binds
/// it only to itself, so a prover can put anything there. The proven value is
/// `state_writes_digest`. A submission where the two differ is refused before the
/// fee, and the domain record does not move.
#[test]
fn a_final_root_that_is_not_the_proven_write_digest_is_refused() {
    let mut bc = fresh_chain();
    let (proof, pi, program) = real_proof();
    register_domain_allowing(&mut bc, 1, &program);
    let sender = addr(0x03);
    let fee = bc.state.registry.params().proof_submission_fee;
    bc.state.add_balance(&sender, fee * 4);
    let before = bc.state.get_balance(&sender);
    assert_eq!(
        pi.final_state_root, pi.state_writes_digest,
        "the producer must set the two equal, or this test measures the producer"
    );

    let mut forged = pi;
    forged.final_state_root[0] ^= 0xFF;

    let err = bc
        .submit_zk_proof(submission(sender, 1, 10, &proof, &forged, &program))
        .expect_err("a root the circuit does not constrain must not be committed");
    assert!(
        err.contains("state_writes_digest"),
        "the refusal must name the proven field: {err}"
    );
    assert_eq!(
        bc.state.get_balance(&sender),
        before,
        "a shape refusal does not charge the fee"
    );
    let d = bc
        .state
        .settlement
        .domains
        .get(1)
        .expect("the domain is registered");
    assert_ne!(
        d.last_committed_hash, forged.final_state_root,
        "the forged root must not become the domain's root"
    );
    assert!(
        bc.state.settlement.proof_claims.is_empty(),
        "a refused submission must not leave a claim behind"
    );
}

/// Spending exactly at the ceiling is accepted: the bound was not exceeded.
///
/// Writing `>=` instead of `>` would refuse an honest program that spends exactly what it
/// declared.
#[test]
fn spending_exactly_the_declared_limit_is_allowed() {
    let mut bc = fresh_chain();
    let (proof, pi, program) = real_proof();
    register_domain_allowing(&mut bc, 1, &program);
    let sender = addr(0x02);
    let fee = bc.state.registry.params().proof_submission_fee;
    bc.state.add_balance(&sender, fee * 4);

    let mut exact = pi.clone();
    exact.gas_limit = 5_000;
    exact.gas_used = 5_000;

    // The budget check must let this proof through. Proof verification may fail for other
    // reasons; what is measured is that the budget gate does not refuse wrongly.
    // The altered public inputs may fail the later proof check. That is the only
    // refusal allowed here, and it comes after the fee is taken, so it shows the
    // budget gate and the shape gates were all passed.
    let before = bc.state.get_balance(&sender);
    let outcome = bc.submit_zk_proof(submission(sender, 1, 10, &proof, &exact, &program));
    if let Err(e) = &outcome {
        assert!(
            e.starts_with("invalid proof"),
            "at the ceiling only the proof check may refuse: {e}"
        );
        assert_eq!(
            bc.state.get_balance(&sender),
            before - fee,
            "the proof check runs after the fee is charged"
        );
    }

    // One unit over the ceiling trips the same gate, so the boundary is `>`.
    let mut over = pi;
    over.gas_limit = 5_000;
    over.gas_used = 5_001;
    let err = bc
        .submit_zk_proof(submission(sender, 1, 10, &proof, &over, &program))
        .expect_err("spending above the declared limit must be refused");
    assert!(
        err.contains("declared limit"),
        "the budget gate must name the declared limit: {err}"
    );
}

/// A chained transition binds its parent root through its events: one `Log`
/// per limb of the root it read. A proof chained from any other root carries
/// another event digest and is refused as an unanchored advance.
#[test]
fn zk_chained_transition_from_another_root_is_refused() {
    let (chained_prog, chained_hash) = crate::prover::build_chained_zk_transition_program();
    let mut domain = crate::domain::default_domain(
        11,
        crate::domain::ConsensusKind::Zk,
        45262 + 11,
        "zk-proof-verification",
        0,
    );
    domain.genesis_state_root = [0x42; 32];
    domain.zk_program_allowlist.push(chained_hash);
    let mut bc = fresh_chain();
    bc.state.settlement.domains.register(domain).unwrap();
    let prover = addr(0x33);
    let fee = bc.state.registry.params().proof_submission_fee;
    bc.state.add_balance(&prover, fee * 4);

    let (proof, pi) =
        crate::prover::prove_chained_zk_transition(&chained_prog, &[0x43; 32], 1, bc.chain_id)
            .expect("prove a chained transition from another root");
    let err = bc
        .submit_zk_proof(submission(prover, 11, 1, &proof, &pi, &chained_prog))
        .expect_err("a transition chained from another root must be refused");
    assert!(err.contains("starts from"), "{err}");

    let (proof, pi) =
        crate::prover::prove_chained_zk_transition(&chained_prog, &[0x42; 32], 1, bc.chain_id)
            .expect("prove a chained transition from the genesis root");
    bc.submit_zk_proof(submission(prover, 11, 1, &proof, &pi, &chained_prog))
        .expect("the transition chained from the genesis root advances the domain");
}

#[test]
fn zk_domain_first_claim_must_match_genesis_state_root_and_reject_unanchored_advance() {
    let mut bc = fresh_chain();
    let (proof, pi, program) = real_proof();
    let mut domain = crate::domain::default_domain(
        9,
        crate::domain::ConsensusKind::Zk,
        45262 + 9,
        "zk-proof-verification",
        0,
    );
    domain
        .zk_program_allowlist
        .push(crate::prover::zk_program_hash(&program));
    domain.genesis_state_root[0] = 0x42;

    // Full 32-byte genesis_state_root (non-zero upper 16 bytes) is accepted at
    // registration, refuses unchained Horner-fold proofs, and advances via a
    // 32-byte collision-resistant chained transition proof.
    let (chained_prog, chained_hash) = crate::prover::build_chained_zk_transition_program();
    let mut full_root_domain = domain.clone();
    full_root_domain.id = 10;
    full_root_domain.genesis_state_root[16] = 1;
    full_root_domain.zk_program_allowlist.push(chained_hash);
    crate::settlement::domains::validate_domain_registration(&full_root_domain)
        .expect("full 32-byte genesis_state_root ZK domain is valid");
    {
        let mut bc_full = fresh_chain();
        bc_full
            .state
            .settlement
            .domains
            .register(full_root_domain.clone())
            .unwrap();
        let prover_full = addr(0x31);
        let fee_full = bc_full.state.registry.params().proof_submission_fee;
        bc_full.state.add_balance(&prover_full, fee_full * 4);
        let full_unchained = bc_full
            .submit_zk_proof(submission(prover_full, 10, 1, &proof, &pi, &program))
            .unwrap_err();
        assert!(full_unchained.contains("starts from"), "{full_unchained}");
        let (ch_proof, ch_pi) = crate::prover::prove_chained_zk_transition(
            &chained_prog,
            &full_root_domain.genesis_state_root,
            1,
            bc_full.chain_id,
        )
        .expect("prove chained transition from full 32-byte genesis root");
        bc_full
            .submit_zk_proof(submission(
                prover_full,
                10,
                1,
                &ch_proof,
                &ch_pi,
                &chained_prog,
            ))
            .expect("chained transition advances full 32-byte genesis root domain");
    }

    bc.state.settlement.domains.register(domain).unwrap();
    let prover = addr(0x31);
    let fee = bc.state.registry.params().proof_submission_fee;
    bc.state.add_balance(&prover, fee * 10);

    // Height 0 is reserved for domain genesis.
    let h0 = bc.submit_zk_proof(submission(prover, 9, 0, &proof, &pi, &program));
    let h0 = h0.unwrap_err();
    assert!(h0.contains("height 0"), "{h0}");

    // Mismatched initial_state_root against domain.genesis_state_root is refused.
    let mismatch = bc.submit_zk_proof(submission(prover, 9, 1, &proof, &pi, &program));
    let mismatch = mismatch.unwrap_err();
    assert!(mismatch.contains("starts from"), "{mismatch}");

    // Register a domain matching pi.initial_state_root ([0; 32]).
    register_domain_allowing(&mut bc, 1, &program);
    let first = bc.submit_zk_proof(submission(prover, 1, 1, &proof, &pi, &program));
    assert!(first.is_ok(), "{first:?}");

    // Subsequent advance (1 -> 2) cannot rely on a fold-consistent anchor.
    let err = bc.submit_zk_proof(submission(prover, 1, 2, &proof, &pi, &program));
    let err = err.unwrap_err();
    assert!(err.contains("no derivable initial root"), "{err}");

    // Claiming at the already-committed tip height with a different root is refused.
    let mut different = pi.clone();
    different.final_state_root[0] ^= 0xFF;
    let tip_mismatch = bc
        .submit_zk_proof(submission(prover, 1, 1, &proof, &different, &program))
        .unwrap_err();
    assert!(tip_mismatch.contains("different root"), "{tip_mismatch}");

    // Governance tip reset rolls back to genesis and prunes claims above 0.
    let reset = crate::core::account::PendingDomainTipReset {
        domain_id: 1,
        target_height: 0,
        target_hash: [0u8; 32],
        justification_hash: [0xAB; 32],
    };
    assert_eq!(
        crate::settlement::domains::apply_domain_tip_resets(&mut bc.state, &[reset]),
        vec![1]
    );
    let d = bc.state.settlement.domains.get(1).unwrap();
    assert_eq!(d.last_committed_height, 0);
    assert!(bc.state.settlement.proof_claims.is_empty());
    let re_advance = bc.submit_zk_proof(submission(prover, 1, 1, &proof, &pi, &program));
    assert!(re_advance.is_ok(), "{re_advance:?}");

    // Non-zero genesis_state_root remains restartable after resetting to height 0.
    let mut nonzero = crate::domain::default_domain(
        11,
        crate::domain::ConsensusKind::Zk,
        45262 + 11,
        "zk-proof-verification",
        0,
    );
    nonzero.genesis_state_root[0] = 0x77;
    assert_eq!(
        crate::domain::expected_initial_root(&nonzero, &program),
        Some(nonzero.genesis_state_root)
    );
    nonzero.last_committed_hash = nonzero.genesis_state_root;
    assert_eq!(
        crate::domain::expected_initial_root(&nonzero, &program),
        Some(nonzero.genesis_state_root)
    );
    nonzero.last_committed_height = 1;
    assert_eq!(
        crate::domain::expected_initial_root(&nonzero, &program),
        None
    );
}

/// A claim that stood before the task was assigned buys nothing: the creator
/// gets the reward back. One that a copy of the prover's proof brought in
/// ahead of the prover is what the task waited for, and the prover is paid:
/// else a creator reads the proof off the network and keeps the reward.
#[test]
fn proof_market_zk_idempotent_claim_refunds_creator_without_paying_prover() {
    let refunded = a_task_for_a_claim_somebody_else_landed(false);
    assert_eq!(refunded, (2_000, 0));
    let copied = a_task_for_a_claim_somebody_else_landed(true);
    assert_eq!(copied, (0, 2_000));

    zk_domain_advances_1000_consecutive_32b_chained_transitions_and_rejects_prover_chosen_roots();
}

/// What the creator got back and what the assigned prover is owed for a claim
/// another account landed, before the assignment or after it.
fn a_task_for_a_claim_somebody_else_landed(after_assignment: bool) -> (u64, u64) {
    let mut bc = fresh_chain();
    let (proof, pi, program) = real_proof();
    register_domain_allowing(&mut bc, 1, &program);

    let creator = addr(0x41);
    let first_prover = addr(0x42);
    let second_prover = addr(0x43);
    let reward = 2_000;
    let stake = bc.state.registry.params().min_stake;
    let fee = bc.state.registry.params().proof_submission_fee;

    bc.state.epoch_index = 1;
    bc.state.add_balance(&creator, reward + 100);
    bc.state.add_balance(&first_prover, fee * 4);
    bc.state.add_balance(&second_prover, stake + fee * 4);
    bc.state
        .registry
        .register(
            second_prover,
            crate::registry::role::roles::PROVER,
            stake,
            1,
        )
        .unwrap();

    // First prover advances domain 1 height 1 directly.
    let direct = submission(first_prover, 1, 1, &proof, &pi, &program);
    if !after_assignment {
        bc.submit_zk_proof(direct.clone()).unwrap();
    }

    // Creator funds a proof-market task for the same (1, 1) claim.
    let chain_id = bc.chain_id;
    let ctx = |sender| crate::settlement::domains::SettlementTxContext {
        sender,
        chain_id,
        fee: 0,
        bls: || Box::new(crate::cross_domain::external::ethereum::AcceptAllBls),
    };
    crate::settlement::domains::execute_settlement_tx(
        &mut bc.state,
        &ctx(creator),
        &crate::settlement::domains::SettlementTx::ProofMarket(Box::new(
            crate::settlement::proof_market::ProofMarketTx::FundEscrow { amount: reward },
        )),
    )
    .unwrap();
    crate::settlement::domains::execute_settlement_tx(
        &mut bc.state,
        &ctx(creator),
        &crate::settlement::domains::SettlementTx::ProofMarket(Box::new(
            crate::settlement::proof_market::ProofMarketTx::CreateTask {
                kind: crate::settlement::proof_market::ProofTaskKind::ZkProof {
                    circuit_id: crate::prover::zk_program_hash(&program),
                    public_inputs_hash: pi.hash(),
                },
                deadline_epoch: 10,
                reward,
                slash_condition_hash: [0xAB; 32],
                min_prover_stake: 1,
            },
        )),
    )
    .unwrap();
    let task_id = bc.state.proof_market.active_tasks[0].task_id;
    crate::settlement::domains::execute_settlement_tx(
        &mut bc.state,
        &ctx(second_prover),
        &crate::settlement::domains::SettlementTx::ProofMarket(Box::new(
            crate::settlement::proof_market::ProofMarketTx::AssignTask { task_id },
        )),
    )
    .unwrap();

    if after_assignment {
        bc.state.current_block_height += 1;
        bc.submit_zk_proof(direct).unwrap();
    }

    let prover_bal_before = bc.state.get_balance(&second_prover);
    let creator_bal_before = bc.state.get_balance(&creator);
    let sub = submission(second_prover, 1, 1, &proof, &pi, &program);
    crate::settlement::domains::execute_settlement_tx(
        &mut bc.state,
        &ctx(second_prover),
        &crate::settlement::domains::SettlementTx::ProofMarket(Box::new(
            crate::settlement::proof_market::ProofMarketTx::SubmitZkProof {
                task_id,
                submission: Box::new(sub),
            },
        )),
    )
    .unwrap();

    assert!(bc.state.proof_market.active_tasks.is_empty());
    assert_eq!(
        bc.state.get_balance(&second_prover),
        prover_bal_before - fee
    );
    let owed: u64 = bc
        .state
        .proof_market
        .pending_receipts
        .iter()
        .inspect(|receipt| assert_eq!(receipt.prover, second_prover))
        .map(|receipt| receipt.reward_claimed)
        .sum();
    (bc.state.get_balance(&creator) - creator_bal_before, owed)
}

fn zk_domain_advances_1000_consecutive_32b_chained_transitions_and_rejects_prover_chosen_roots() {
    use bud_proof::adapter::ProverAdapter;
    use bud_proof::plonky3_prover::Plonky3Adapter;
    use rayon::prelude::*;

    let (program, prog_hash) = crate::prover::build_chained_zk_transition_program();
    let mut bc = fresh_chain();
    let prover = addr(0x71);
    let fee = bc.state.registry.params().proof_submission_fee;
    bc.state.add_balance(&prover, fee * 1_020);

    // Register ZK domain 9 with a full 32-byte non-zero genesis_state_root
    // (including non-zero upper 16 bytes) via the canonical registration validator.
    let genesis_root = [0xA5u8; 32];
    let mut dom = crate::domain::default_domain(
        9,
        crate::domain::ConsensusKind::Zk,
        9009,
        "zk-proof-verification",
        0,
    );
    dom.zk_program_allowlist = vec![prog_hash];
    dom.genesis_state_root = genesis_root;
    crate::settlement::domains::register_domain(&mut bc.state, dom)
        .expect("full 32-byte genesis_state_root ZK domain registers cleanly");

    // Adversarial check 1: prover-chosen starting root at height 1 must be refused.
    let wrong_start = [0xFFu8; 32];
    let (bad_proof_1, bad_pi_1) =
        crate::prover::prove_chained_zk_transition(&program, &wrong_start, 1, bc.chain_id)
            .expect("prove from wrong root");
    let err_genesis = bc
        .submit_zk_proof(submission(prover, 9, 1, &bad_proof_1, &bad_pi_1, &program))
        .expect_err("prover-chosen initial root at height 1 must be rejected");
    assert!(err_genesis.contains("starts from state"), "{err_genesis}");
    assert_eq!(
        bc.state
            .settlement
            .domains
            .get(9)
            .expect("domain 9")
            .last_committed_height,
        0
    );

    // Build the deterministic 1,000-step sequential chain (0 -> 1 -> ... -> 1_000)
    // where each transition starts from the prior transition's 32-byte final_state_root,
    // generate all 1,000 real Plonky3 STARK proofs, and submit them in strict order.
    let mut staged = Vec::with_capacity(1_000);
    let mut current_root = genesis_root;
    for h in 1..=1_000u64 {
        let (trace, pi) =
            crate::prover::prepare_chained_zk_trace(&program, &current_root, h, bc.chain_id)
                .expect("prepare chained ZK trace");
        assert_ne!(pi.final_state_root, [0u8; 32]);
        assert_ne!(pi.final_state_root, current_root);
        current_root = pi.final_state_root;
        staged.push((h, trace, pi));
    }

    let proven: Vec<(u64, ProofEnvelope, ExecutionPublicInputs)> = staged
        .into_par_iter()
        .map(|(h, trace, pi)| {
            let env = Plonky3Adapter::prove(&trace, &pi, &program)
                .expect("prove real Plonky3 STARK transition");
            (h, env, pi)
        })
        .collect();

    let mut root_at_500 = [0u8; 32];
    let mut sub_at_1000 = None;
    for (h, proof, pi) in proven {
        let sub = submission(prover, 9, h, &proof, &pi, &program);
        let outcome = bc
            .submit_zk_proof(sub.clone())
            .expect("consecutive chained ZK transition succeeds");
        assert!(matches!(
            outcome,
            crate::prover::ProofAcceptance::Accepted { .. }
        ));
        if h == 500 {
            root_at_500 = pi.final_state_root;
        }
        if h == 1_000 {
            sub_at_1000 = Some(sub);
        }
    }

    let dom_after = bc.state.settlement.domains.get(9).expect("domain 9");
    assert_eq!(dom_after.last_committed_height, 1_000);
    assert_eq!(dom_after.last_committed_hash, current_root);

    // Tip idempotent resubmission at height 1_000 classifies as Idempotent.
    let idem_out = bc
        .submit_zk_proof(sub_at_1000.expect("saved height-1000 submission"))
        .expect("idempotent replay of chained height 1000 succeeds");
    assert_eq!(idem_out, crate::prover::ProofAcceptance::Idempotent);

    // Adversarial check 2: prover-chosen stale/arbitrary root at height 1_001 is rejected.
    let (stale_proof, stale_pi) =
        crate::prover::prove_chained_zk_transition(&program, &root_at_500, 1_001, bc.chain_id)
            .expect("prove from stale root_at_500");
    let err_stale = bc
        .submit_zk_proof(submission(
            prover,
            9,
            1_001,
            &stale_proof,
            &stale_pi,
            &program,
        ))
        .expect_err("prover-chosen stale starting root at height 1001 must be rejected");
    assert!(
        err_stale.contains("no derivable initial root"),
        "{err_stale}"
    );

    // Adversarial check 3: unchained fold-only program (even if allowlisted) is still
    // refused above height 1 because it carries no 32-byte parent root commitment.
    let unchained_bytes: Vec<u8> = [
        Instruction {
            opcode: Opcode::Load,
            rd: 1,
            rs1: 0,
            rs2: 0,
            imm: 9,
        }
        .encode(),
        Instruction {
            opcode: Opcode::SWrite,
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
    ]
    .into_iter()
    .flat_map(u64::to_le_bytes)
    .collect();
    let (unc_proof, unc_pi, unc_prog) =
        prove_bytecode(&unchained_bytes, DEFAULT_CONTRACT_GAS_LIMIT).expect("prove unchained");
    bc.state
        .settlement
        .domains
        .get_mut(9)
        .expect("domain 9")
        .zk_program_allowlist
        .push(crate::prover::zk_program_hash(&unc_prog));
    let err_unc = bc
        .submit_zk_proof(submission(prover, 9, 1_001, &unc_proof, &unc_pi, &unc_prog))
        .expect_err("unchained fold-only proof must be refused at height 1001");
    assert!(err_unc.contains("no derivable initial root"), "{err_unc}");
    assert_eq!(
        bc.state
            .settlement
            .domains
            .get(9)
            .expect("domain 9")
            .last_committed_height,
        1_000
    );
}

/// A rule that reads its caller and the height, and writes both down.
fn context_reader() -> Vec<u64> {
    use bud_isa::{Instruction, Opcode};
    let inst = |opcode, rd, rs1, imm| {
        Instruction {
            opcode,
            rd,
            rs1,
            rs2: 0,
            imm,
        }
        .encode()
    };
    let mut program = Vec::new();
    for (slot, number) in [10, 11, 12, 13, 2, 3].into_iter().enumerate() {
        program.push(inst(Opcode::Syscall, 1, 0, number));
        program.push(inst(Opcode::SWrite, 0, 1, slot as i32));
    }
    program.push(inst(Opcode::Halt, 0, 0, 0));
    program
}

/// The proof system shows that a rule held for the caller and the height it
/// was shown. Who really asks, and when, the hub has to say: a rule that lets
/// one account write or closes at a block is worth nothing if the prover names
/// both.
#[test]
fn a_zk_rule_sees_the_account_and_the_height_the_hub_sees() {
    use crate::execution::zkvm::{address_to_four_words, prove_transition, TxContext};
    use crate::prover::statement_context;
    const NOW: u64 = 500;

    let mut bc = fresh_chain();
    bc.state.current_block_height = NOW;
    let program = context_reader();
    let bytecode: Vec<u8> = program.iter().flat_map(|word| word.to_le_bytes()).collect();
    register_domain_allowing(&mut bc, 1, &program);
    // Every word past the field, where the machine hands out its remainder.
    let owner = addr(0xFF);
    let thief = addr(0x42);
    let fee = bc.state.registry.params().proof_submission_fee;
    for who in [owner, thief] {
        bc.state.add_balance(&who, fee * 4);
    }
    let mut offer = |sender, context| {
        let run = prove_transition(
            &bytecode,
            DEFAULT_CONTRACT_GAS_LIMIT,
            45262,
            context,
            |_| Ok(()),
        )
        .expect("a true proof");
        crate::settlement::domains::submit_zk_proof(
            &mut bc.state,
            &submission(sender, 1, 10, &run.proof, &run.public_inputs, &run.program),
            45262,
            NOW,
            0,
        )
    };
    let honest = statement_context(&program, &owner, NOW - 3);
    assert_eq!(honest.sender_words, address_to_four_words(&owner));

    for (what, context) in [
        ("the owner's name", honest),
        (
            "no name",
            TxContext {
                sender: 0,
                sender_words: [0; 4],
                ..honest
            },
        ),
    ] {
        let err = offer(thief, context).expect_err(what);
        assert!(err.contains("another caller"), "{what}: {err}");
    }
    for height in [0, NOW + 1, NOW - 129] {
        let context = TxContext {
            block_height: height,
            ..honest
        };
        let err = offer(owner, context).expect_err("not a height of now");
        assert!(err.contains("block height"), "{height}: {err}");
    }
    let err = offer(owner, TxContext { nonce: 7, ..honest }).expect_err("a nonce");
    assert!(err.contains("nonce"), "{err}");
    let taken = offer(owner, honest).expect("the owner's own proof, now");
    assert!(matches!(taken, ProofAcceptance::Accepted { .. }));

    // A rule that reads neither is asked for neither.
    let silent = sample_bytecode();
    let silent: Vec<u64> = silent
        .as_chunks::<8>()
        .0
        .iter()
        .map(|word| u64::from_le_bytes(*word))
        .collect();
    assert_eq!(
        statement_context(&silent, &owner, NOW),
        TxContext::default()
    );
}
