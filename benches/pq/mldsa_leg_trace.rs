//! `benches/pq/mldsa_leg_trace.rs` - what one lattice leg costs a stamp.
//!
//! A stamp proves only the lattice leg of an account policy witness
//! (`Claim::Leg`: `ML_DSA_87` under the policy context; the lane, digest,
//! Ed25519 and root legs never enter a proof). This harness builds one leg
//! statement, runs the reference ML-DSA-87 verification program over its
//! signature on the virtual machine, and prints the steps by stage, the
//! leg statement's encoded size and the proofs that many steps take at the
//! prover's row limit.
//!
//! It checks itself: a fixture the library refuses, a program that stops,
//! or a leg statement of another length ends the run with exit code 2 and
//! no numbers. Lines starting with `mldsa_leg_trace:` are the
//! machine-readable record.

use std::process::exit;
use std::time::Instant;

use bud_proof::plonky3_prover::MAX_PROVER_WITNESS_ROWS;
use bud_vm::Vm;
use budlum_core::aggregation::programs::asm::Program;
use budlum_core::aggregation::programs::chain_rules;
use budlum_core::aggregation::programs::object::ObjectRules;
use budlum_core::aggregation::programs::verify_sig::verify_sig;
use budlum_core::aggregation::stamp::leg_statement;
use budlum_core::crypto::ctx;

/// The encoded size of a leg statement: kind, scheme, context digest, key
/// digest and message.
const LEG_LEN: usize = 1 + 2 + 32 + 32 + 32;

fn fail(reason: &str) -> ! {
    eprintln!("mldsa_leg_trace: {reason}");
    exit(2);
}

/// A FIPS 204 ML-DSA-87 key and signature over `message` under `context`.
fn fixture(seed: &[u8; 32], message: &[u8], context: &[u8]) -> (Vec<u8>, Vec<u8>) {
    use ml_dsa::signature::Keypair as _;
    let Ok(context_len) = u8::try_from(context.len()) else {
        fail("a context longer than 255 bytes");
    };
    let key = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(seed.into());
    let public_key = key.verifying_key().encode();
    let header = [0u8, context_len];
    let parts: [&[u8]; 3] = [header.as_slice(), context, message];
    let signature = key
        .expanded_key()
        .sign_internal(&parts, (&[0u8; 32]).into());
    if !key
        .verifying_key()
        .verify_with_context(message, context, &signature)
    {
        fail("the reference signature does not verify");
    }
    let public_key: &[u8] = public_key.as_ref();
    let signature = signature.encode();
    let signature: &[u8] = signature.as_ref();
    (public_key.to_vec(), signature.to_vec())
}

fn write_bytes(memory: &mut [u8], cell: u64, bytes: &[u8]) {
    for (i, byte) in (0u64..).zip(bytes) {
        let Some(slot) = usize::try_from(cell.saturating_add(i).saturating_mul(8))
            .ok()
            .and_then(|at| memory.get_mut(at..at.saturating_add(8)))
        else {
            fail("a cell outside the memory of the program");
        };
        slot.copy_from_slice(&u64::from(*byte).to_le_bytes());
    }
}

fn run(program: &Program, init: impl FnOnce(&mut [u8])) -> (u64, f64, Vec<(&'static str, u64)>) {
    let Ok(bytes) = usize::try_from(program.memory_cells.saturating_mul(8)) else {
        fail("the memory of the program does not fit this host");
    };
    let mut vm = Vm::with_gas_limit(bytes, u64::MAX);
    init(&mut vm.memory);
    let mut per_pc = vec![0u64; program.code.len()];
    let mut steps = 0u64;
    let started = Instant::now();
    while !vm.halted {
        let pc = vm.pc;
        if let Err(error) = vm.step(&program.code) {
            fail(&format!("the run stopped after {steps} steps: {error:?}"));
        }
        steps += 1;
        if let Some(slot) = per_pc.get_mut(pc) {
            *slot += 1;
        }
        if vm.trace.len() >= 1 << 12 {
            vm.trace.clear();
        }
    }
    let seconds = started.elapsed().as_secs_f64();
    let mut profile: Vec<(&'static str, u64)> = Vec::new();
    for region in &program.regions {
        let spent: u64 = per_pc
            .get(region.start..region.end)
            .map_or(0, |slice| slice.iter().sum());
        match profile.iter_mut().find(|(name, _)| *name == region.name) {
            Some(entry) => entry.1 += spent,
            None => profile.push((region.name, spent)),
        }
    }
    (steps, seconds, profile)
}

fn main() {
    let message = [0x5Au8; 32];
    let (public_key, signature) = fixture(&[0x17; 32], &message, ctx::TX_V10);
    let key_digest = {
        use sha3::{Digest, Sha3_256};
        let digest: [u8; 32] = Sha3_256::digest(&public_key).into();
        digest
    };
    let ctx_digest: [u8; 32] = {
        use sha3::{Digest, Sha3_256};
        Sha3_256::digest(ctx::TX_V10).into()
    };
    let leg = leg_statement(ctx_digest, key_digest, message);
    let mut encoded = Vec::new();
    leg.write(&mut encoded);
    if encoded.len() != LEG_LEN {
        fail(&format!(
            "a leg statement is {} bytes, not {LEG_LEN}",
            encoded.len()
        ));
    }
    // The chain's program rules name the context of the claim layer; a leg is
    // signed under the policy context.
    let rules = ObjectRules {
        context: ctx::TX_V10,
        ..chain_rules().object
    };
    let Ok(program) = verify_sig(&rules) else {
        fail("verify_sig does not assemble");
    };
    let signer = {
        use sha3::{Digest, Sha3_256};
        let mut hasher = Sha3_256::new();
        hasher.update(rules.address_tag);
        hasher.update(&public_key);
        let digest: [u8; 32] = hasher.finalize().into();
        digest
    };
    let (steps, seconds, profile) = run(&program.program, |memory| {
        write_bytes(memory, program.signer, &signer);
        write_bytes(memory, program.message, &message);
        write_bytes(memory, program.public_key, &public_key);
        write_bytes(memory, program.signature, &signature);
    });
    let steps_per_proof = u64::try_from(MAX_PROVER_WITNESS_ROWS / 3).unwrap_or(u64::MAX);
    println!("ML-DSA-87 LEG TRACE (reference program, no chips)");
    println!(
        "leg statement {LEG_LEN} bytes; steps {steps}; VM {seconds:.2} s; proofs at row limit {}",
        steps.div_ceil(steps_per_proof)
    );
    for (name, spent) in &profile {
        println!("mldsa_leg_trace: stage={name} steps={spent}");
    }
    println!(
        "mldsa_leg_trace: leg_bytes={LEG_LEN} steps={steps} vm_seconds={seconds:.2} steps_per_proof={steps_per_proof} proofs_at_row_limit={}",
        steps.div_ceil(steps_per_proof)
    );
}
