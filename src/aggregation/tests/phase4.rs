//! Phase 4 tests: `ObjectKind::StarkProof` -> `Claim::Prog`, program accounts
//! (`Account.auth_program_hash`), and domain state-transition finality
//! through `ClaimedDomainFinalityAdapter`.

use budlum_budl::lms::LmsHeight;
use zeroize::Zeroizing;

use crate::aggregation::backend::{AggBackend, TickCtx};
use crate::aggregation::domain_finality::{
    compile_domain_transition, derive_transition_state_root, domain_transition_claim,
    prove_domain_transition, ClaimedDomainFinalityAdapter, TAG_DOMAIN_TRANSITION_IN,
    TAG_DOMAIN_TRANSITION_OUT, TAG_DOMAIN_TRANSITION_STEP,
};
use crate::aggregation::frame::FrameLimits;
use crate::aggregation::hash::{
    TAG_AGG_MERGE, TAG_AGG_TICK, TAG_CLAIM, TAG_CLAIM_ROOT, TAG_FRAME, TAG_OBJECT,
};
use crate::aggregation::object::derive_claim;
use crate::aggregation::params::{AggMode, AggParams};
use crate::aggregation::pool::PoolItem;
use crate::aggregation::programs::prog_claim::{verify_vm_proof, ProgClaimError, StarkProofObject};
use crate::aggregation::stark::{StarkBackend, STARK_PARAMETER_SET};
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::crypto::scheme::SchemeStatusRegistry;
use crate::domain::finality_adapter::{DomainFinalityAdapter, FinalityProof, FinalityStatus};
use crate::domain::types::{
    ConsensusDomain, ConsensusKind, DomainCommitment, DomainId, DomainStatus, Hash32, RootScheme,
};

const DOMAIN: DomainId = 45262;
const CHAIN_ID: u64 = 45262;

fn test_domain(program_hash: Hash32) -> ConsensusDomain {
    ConsensusDomain {
        id: 77,
        kind: ConsensusKind::Zk,
        status: DomainStatus::Active,
        domain_chain_id: 42_161,
        operator: None,
        operator_bond: 0,
        config_hash: [0x55; 32],
        validator_set_hash: [0x66; 32],
        finality_adapter: "agg-claimed-program-finality".into(),
        min_confirmations: 1,
        bridge_enabled: true,
        block_hash_scheme: RootScheme::Sha3_256,
        state_root_scheme: RootScheme::Sha3_256,
        tx_root_scheme: RootScheme::Sha3_256,
        last_committed_height: 10,
        last_committed_hash: [0x11; 32],
        pow_parameters: None,
        zk_program_allowlist: vec![program_hash],
        plugin_code_hash: None,
        genesis_state_root: [0x11; 32],
    }
}

fn test_commitment(height: u64, state_root: Hash32) -> DomainCommitment {
    DomainCommitment {
        domain_id: 77,
        domain_height: height,
        domain_block_hash: [0x44; 32],
        parent_domain_block_hash: [0x43; 32],
        state_root,
        tx_root: [0x22; 32],
        event_root: [0x33; 32],
        finality_proof_hash: [0x55; 32],
        consensus_kind: ConsensusKind::Zk,
        validator_set_hash: [0x66; 32],
        timestamp_ms: 1_750_000_000_000,
        sequence: height,
        producer: None,
        state_updates: std::collections::BTreeMap::new(),
        hub_echo: None,
        echo_opening: None,
        delivered: Vec::new(),
    }
}

#[test]
fn phase4_domain_transition_finalizes_through_master_proof() {
    let registry = SchemeStatusRegistry::genesis();
    let params = AggParams {
        mode: AggMode::On,
        ..AggParams::default()
    };
    let backend = StarkBackend::new(
        registry.clone(),
        FrameLimits::from(&params),
        STARK_PARAMETER_SET,
    );

    let compiled = compile_domain_transition(77, 42_161).expect("compile domain transition");
    let ext_domain = test_domain(compiled.program_hash);

    let prev_height = 10u64;
    let prev_root = [0x11; 32];
    let batch_digest = [0xAB; 32];
    let next_root =
        derive_transition_state_root(77, 42_161, prev_height, 11, &prev_root, &batch_digest);
    let commitment = test_commitment(11, next_root);

    // Non-monotonic height must abort inside BudVM.
    let bad_height = test_commitment(10, next_root);
    assert_eq!(
        prove_domain_transition(
            &compiled,
            &ext_domain,
            prev_height,
            &prev_root,
            &bad_height,
            &batch_digest,
            DOMAIN,
        )
        .unwrap_err(),
        ProgClaimError::AssertionFailed
    );

    // Forged state_root unrelated to (prev_root, batch_digest) must abort inside BudVM.
    let forged_root_commitment = test_commitment(11, [0xFE; 32]);
    assert_eq!(
        prove_domain_transition(
            &compiled,
            &ext_domain,
            prev_height,
            &prev_root,
            &forged_root_commitment,
            &batch_digest,
            DOMAIN,
        )
        .unwrap_err(),
        ProgClaimError::AssertionFailed
    );

    // Valid transition proof inside BudVM (BudAir).
    let stark_obj = prove_domain_transition(
        &compiled,
        &ext_domain,
        prev_height,
        &prev_root,
        &commitment,
        &batch_digest,
        DOMAIN,
    )
    .expect("domain transition proves");

    // Roundtrip encode/decode of StarkProofObject preserves verification.
    let encoded = stark_obj.encode().expect("encode StarkProofObject");
    let decoded = StarkProofObject::decode(&encoded).expect("decode StarkProofObject");
    let expected_claim = domain_transition_claim(
        compiled.program_hash,
        &ext_domain,
        prev_height,
        &prev_root,
        &commitment,
    );
    assert_eq!(
        verify_vm_proof(DOMAIN, &decoded),
        Ok(expected_claim.clone())
    );

    // Aggregate the domain transition claim into a StarkBackend MasterProof.
    let tx_hash = [0xEE; 32];
    let env = stark_obj.to_envelope(DOMAIN, tx_hash).expect("envelope");
    let claim = derive_claim(&registry, &env).expect("derive_claim");
    assert_eq!(claim, expected_claim);
    let claim_digest = claim.digest(DOMAIN);

    let frame = backend
        .prove_tick(
            &TickCtx::from_seed(DOMAIN, &Zeroizing::new([0xB1; 32]), LmsHeight::H5),
            &[PoolItem {
                envelope: env,
                claim,
            }],
        )
        .expect("prove domain transition tick");
    assert!(frame.proof.len() <= params.max_proof_bytes);

    // Finalize through ClaimedDomainFinalityAdapter: unbonded state must fail,
    // bonded validator state must pass.
    let mut adapter = ClaimedDomainFinalityAdapter::new(DOMAIN);
    adapter.register_domain_program(ext_domain.id, compiled.program_hash);
    assert!(adapter
        .admit_verified_frame(&AccountState::new(), &backend, &frame)
        .is_err());
    let mut accounts = AccountState::new();
    let agg_floor = accounts.validator_stake_floor(CHAIN_ID);
    for seg in &frame.segments {
        accounts.add_validator_with_floor(seg.aggregator, agg_floor, agg_floor);
    }
    assert_eq!(
        adapter
            .admit_verified_frame(&accounts, &backend, &frame)
            .expect("admit verified MasterProof"),
        1
    );

    let proof = FinalityProof::AggregatedProg {
        program_hash: compiled.program_hash,
        prev_height,
        prev_state_root: prev_root,
        claim_digest,
    };
    assert_eq!(
        adapter
            .verify_finality(&ext_domain, &commitment, &proof)
            .expect("verify_finality"),
        FinalityStatus::Finalized
    );

    let mut empty_allowlist = ext_domain.clone();
    empty_allowlist.zk_program_allowlist.clear();
    let without_authority = adapter
        .verify_finality(&empty_allowlist, &commitment, &proof)
        .expect("an empty allowlist is a rejection, not a verifier error");
    assert!(
        matches!(without_authority, FinalityStatus::Rejected(_)),
        "a registered program bypassed an empty domain allowlist: {without_authority:?}"
    );

    // Negative checks on ClaimedDomainFinalityAdapter:
    // 1. Tampered commitment state_root must be rejected.
    let tampered_commitment = test_commitment(11, [0x98; 32]);
    assert!(matches!(
        adapter
            .verify_finality(&ext_domain, &tampered_commitment, &proof)
            .expect("rejected"),
        FinalityStatus::Rejected(_)
    ));

    // 2. Tampered prev_state_root must be rejected.
    let tampered_prev = FinalityProof::AggregatedProg {
        program_hash: compiled.program_hash,
        prev_height,
        prev_state_root: [0x12; 32],
        claim_digest,
    };
    assert!(matches!(
        adapter
            .verify_finality(&ext_domain, &commitment, &tampered_prev)
            .expect("rejected"),
        FinalityStatus::Rejected(_)
    ));

    // 3. Unregistered program_hash must be rejected.
    let wrong_prog = FinalityProof::AggregatedProg {
        program_hash: [0x01; 32],
        prev_height,
        prev_state_root: prev_root,
        claim_digest,
    };
    assert!(matches!(
        adapter
            .verify_finality(&ext_domain, &commitment, &wrong_prog)
            .expect("rejected"),
        FinalityStatus::Rejected(_)
    ));

    // 4. Tampered parent_domain_block_hash or timestamp_ms must be rejected.
    let mut tampered_parent = commitment.clone();
    tampered_parent.parent_domain_block_hash = [0x7E; 32];
    assert!(matches!(
        adapter
            .verify_finality(&ext_domain, &tampered_parent, &proof)
            .expect("rejected"),
        FinalityStatus::Rejected(_)
    ));
    let mut tampered_time = commitment.clone();
    tampered_time.timestamp_ms += 1;
    assert!(matches!(
        adapter
            .verify_finality(&ext_domain, &tampered_time, &proof)
            .expect("rejected"),
        FinalityStatus::Rejected(_)
    ));

    // 5. Once finalized tip advances to (11, next_root), replaying the old
    //    (10 -> 11) transition fails predecessor continuity, while anchoring at
    //    (10, prev_root) admits it.
    adapter.record_finalized_tip(ext_domain.id, prev_height, prev_root);
    assert_eq!(
        adapter
            .verify_finality(&ext_domain, &commitment, &proof)
            .expect("connected transition finalizes"),
        FinalityStatus::Finalized
    );
    adapter.record_finalized_tip(
        ext_domain.id,
        commitment.domain_height,
        commitment.state_root,
    );
    assert!(matches!(
        adapter
            .verify_finality(&ext_domain, &commitment, &proof)
            .expect("stale predecessor rejected"),
        FinalityStatus::Rejected(_)
    ));

    // 6. Trailing bytes after deflate EOF on StarkProofObject must be rejected.
    let mut trailing = encoded;
    trailing.push(0x00);
    assert!(StarkProofObject::decode(&trailing).is_err());
}

#[test]
fn phase4_program_account_refuses_inline_signature_and_binds_merkle_proof() {
    use crate::core::account::TxAuthority;
    use crate::execution::executor::Executor;

    let mut wallet = super::chain::wallet(0x31);
    let sender = wallet.address();
    let recipient = Address::from([0x44; 32]);
    let prog_hash = [0xA5; 32];

    let mut state = AccountState::new();
    state.add_balance(&sender, 1_000_000);
    state.set_auth_program_hash(&sender, Some(prog_hash));
    let _ = state.calculate_state_root();

    // Account Merkle proof commits to `auth_program_hash` and refuses stripping.
    let proof = state.get_account_proof(&sender);
    assert!(proof.present);
    assert_eq!(proof.auth_program_hash, Some(prog_hash));
    assert!(proof.verify_self_consistent());
    let mut stripped = proof;
    stripped.auth_program_hash = None;
    assert!(!stripped.verify_self_consistent());

    // Absence proof adjacent to a program account also verifies cleanly.
    let absent = state.get_account_proof(&recipient);
    assert!(!absent.present);
    assert!(absent.verify_self_consistent());

    // A valid inline policy signature of the account MUST be refused once
    // `auth_program_hash` is set, on both validate_transaction and Executor.
    assert_eq!(super::chain::CHAIN, CHAIN_ID);
    let inline_tx = super::chain::signed(&mut wallet, 0, 10, Vec::new());
    assert!(inline_tx.verify_in(&state.scheme_registry));
    let err = state
        .validate_transaction_with_context(&inline_tx, 0, 1_000_000, TxAuthority::Inline)
        .expect_err("inline signature must not bypass auth_program_hash");
    assert!(err.contains("Program account"));
    let exec_err = Executor::apply_transaction_checked(&mut state, &inline_tx)
        .expect_err("Executor must refuse inline transaction from program account");
    assert_eq!(exec_err.code(), "program_account_requires_auth_claim");
}

#[test]
fn phase4_domain_tags_are_unique_and_prefix_free() {
    let tags: &[&[u8]] = &[
        TAG_CLAIM,
        TAG_CLAIM_ROOT,
        TAG_AGG_TICK,
        TAG_AGG_MERGE,
        TAG_OBJECT,
        TAG_FRAME,
        b"BDLM_AUTH_OK_V1",
        b"BDLM_AUTH_PROG_V1",
        TAG_DOMAIN_TRANSITION_IN,
        TAG_DOMAIN_TRANSITION_OUT,
        TAG_DOMAIN_TRANSITION_STEP,
    ];
    for (i, a) in tags.iter().enumerate() {
        for (j, b) in tags.iter().enumerate() {
            if i != j {
                assert_ne!(a, b, "duplicate domain tag");
                assert!(
                    !a.starts_with(b),
                    "tag {:?} is a prefix of {:?}",
                    String::from_utf8_lossy(b),
                    String::from_utf8_lossy(a)
                );
            }
        }
    }
}

/// The claimed-program adapter refuses a commitment that disagrees with its
/// domain, or whose predecessor sits below what the domain already committed,
/// before it looks for any claim; and a recorded tip never moves back.
#[test]
fn claimed_finality_refuses_a_mismatched_commitment_and_keeps_its_tip() {
    let registry = SchemeStatusRegistry::genesis();
    let program_hash = [0x5A; 32];
    let domain = test_domain(program_hash);
    let mut adapter = ClaimedDomainFinalityAdapter::new(DOMAIN);
    adapter.register_domain_program(domain.id, program_hash);
    let proof = |prev_height: u64, prev_state_root: Hash32| FinalityProof::AggregatedProg {
        program_hash,
        prev_height,
        prev_state_root,
        claim_digest: [0x01; 32],
    };
    let refusal = |domain: &ConsensusDomain, c: &DomainCommitment, p: &FinalityProof| match adapter
        .verify_finality_in(&registry, domain, c, p)
        .expect("a refusal, not an error")
    {
        FinalityStatus::Rejected(reason) => reason,
        other => panic!("expected a refusal, got {other:?}"),
    };
    let honest = test_commitment(11, [0x77; 32]);

    let mut other_set = honest.clone();
    other_set.validator_set_hash = [0x67; 32];
    assert!(refusal(&domain, &other_set, &proof(10, [0x11; 32])).contains("validator_set_hash"));

    let mut self_parent = honest.clone();
    self_parent.parent_domain_block_hash = self_parent.domain_block_hash;
    assert!(refusal(&domain, &self_parent, &proof(10, [0x11; 32])).contains("block hash"));

    let mut frozen = domain.clone();
    frozen.status = DomainStatus::Frozen;
    assert!(refusal(&frozen, &honest, &proof(10, [0x11; 32])).contains("not Active"));

    // The predecessor is the height the domain committed (10): neither an
    // older one nor a later one that nobody committed, whatever root the
    // prover gives it.
    let later = test_commitment(41, [0x77; 32]);
    for (commitment, prev_height) in [(&honest, 5), (&later, 40)] {
        let reason = refusal(&domain, commitment, &proof(prev_height, [0x11; 32]));
        assert!(
            reason.contains("not the domain's committed height"),
            "{reason}"
        );
    }

    let mut tips = ClaimedDomainFinalityAdapter::new(DOMAIN);
    tips.register_domain_program(domain.id, program_hash);
    tips.record_finalized_tip(domain.id, 10, [0x11; 32]);
    tips.record_finalized_tip(domain.id, 9, [0x99; 32]);
    let still_at_ten = match tips
        .verify_finality_in(&registry, &domain, &honest, &proof(9, [0x99; 32]))
        .expect("a refusal, not an error")
    {
        FinalityStatus::Rejected(reason) => reason,
        other => panic!("expected a refusal, got {other:?}"),
    };
    assert!(still_at_ten.contains("does not connect"), "{still_at_ten}");
}

/// A claim names a program, an input and an output, and nothing else. A
/// program that asks who calls it or how high the chain is would be answered
/// by the prover, so its run stands for no claim: not when it is told the
/// truth, and not when the statement says zero.
#[test]
fn a_program_that_asks_for_a_context_stands_for_no_claim() {
    use crate::aggregation::object::ObjectError;
    use crate::aggregation::programs::prog_claim::{claim_of_execution, execute_vm_program};
    use crate::aggregation::tests::support::open_program;
    use bud_isa::{Instruction, Opcode};

    let (input, output) = ([7; 32], [9; 32]);
    let run = |asks: Option<i32>| {
        let mut program = open_program().code.clone();
        if let Some(number) = asks {
            // The answer goes to a register the program sets before it reads.
            let ask = Instruction {
                opcode: Opcode::Syscall,
                rd: 1,
                rs1: 0,
                rs2: 0,
                imm: number,
            };
            program.insert(0, ask.encode());
        }
        let mut vm = bud_vm::Vm::new(1 << 16);
        crate::aggregation::programs::prog_claim::write_digest_cells(&mut vm, 0, &input);
        crate::aggregation::programs::prog_claim::write_digest_cells(&mut vm, 8, &output);
        let inputs =
            execute_vm_program(&program, &mut vm, input, output, DOMAIN).expect("the program runs");
        (program, inputs)
    };
    let claim = |program: &[u64], inputs: &bud_proof::ExecutionPublicInputs| {
        claim_of_execution(DOMAIN, program, &input, &output, inputs)
    };

    let (program, inputs) = run(None);
    assert!(claim(&program, &inputs).is_ok());
    for told in [
        |pi: &mut bud_proof::ExecutionPublicInputs| pi.block_height = 9,
        |pi: &mut bud_proof::ExecutionPublicInputs| pi.nonce = 1,
        |pi: &mut bud_proof::ExecutionPublicInputs| pi.sender = 1,
        |pi: &mut bud_proof::ExecutionPublicInputs| pi.sender_words[3] = 1,
    ] {
        let mut inputs = inputs.clone();
        told(&mut inputs);
        assert_eq!(claim(&program, &inputs), Err(ObjectError::Invalid));
    }
    for number in [1, 2, 3, 6, 10, 13] {
        let (program, inputs) = run(Some(number));
        assert_eq!(
            claim(&program, &inputs),
            Err(ObjectError::Invalid),
            "syscall {number}"
        );
    }
}
