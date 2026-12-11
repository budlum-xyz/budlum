//! Phase 3 STARK recursion and `MasterProof` size/speed measurement harness.
//!
//! Run with: `cargo bench --bench agg_phase3_stark`

use std::time::Instant;

use bud_proof::chips::fib::prove_fibonacci;
use budlum_bpqs::lms::LmsHeight;
use zeroize::Zeroizing;

use budlum_core::aggregation::backend::{AggBackend, TickCtx};
use budlum_core::aggregation::envelope::{Envelope, ObjectKind};
use budlum_core::aggregation::frame::{merge_pi, ClaimFrame, FrameLimits};
use budlum_core::aggregation::object::derive_claim;
use budlum_core::aggregation::params::AggParams;
use budlum_core::aggregation::pool::PoolItem;
use budlum_core::aggregation::programs::agg_merge::{
    agg_merge, prove_agg_merge, verify_agg_merge, AggMergeWitness,
};
use budlum_core::aggregation::programs::pcs_claim::PcsOpeningObject;
use budlum_core::aggregation::stark::{agg_tick_program_hash, StarkBackend, STARK_PARAMETER_SET};
use budlum_core::crypto::scheme::{SchemeId, SchemeStatusRegistry};
use budlum_core::domain::types::DomainId;

const DOMAIN: DomainId = 43;

/// `count` objects, each the opening of a small Fibonacci proof with its
/// own starting values, and the polynomial claim each proves.
fn build_pool_items(
    count: usize,
    registry: &SchemeStatusRegistry,
) -> Result<Vec<PoolItem>, String> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let start = u64::try_from(i).map_err(|e| e.to_string())? + 1;
        let (proof, public_values, shape) =
            prove_fibonacci(4, start, 7).map_err(|e| format!("prove fib: {e:?}"))?;
        let opening = PcsOpeningObject::from_chip_proof(&proof, shape, &public_values, None)
            .map_err(|e| format!("opening: {e:?}"))?;
        let mut tx_hash = [0x3C; 32];
        tx_hash[..8].copy_from_slice(&start.to_be_bytes());
        let envelope = Envelope {
            kind: ObjectKind::PcsOpening,
            scheme: SchemeId(0),
            payload: opening.encode().map_err(|e| format!("encode: {e:?}"))?,
            tx_hash,
            domain: DOMAIN,
        };
        let claim =
            derive_claim(registry, &envelope).map_err(|e| format!("derive claim: {e:?}"))?;
        out.push(PoolItem { envelope, claim });
    }
    Ok(out)
}

fn main() -> Result<(), String> {
    let registry = SchemeStatusRegistry::genesis();

    // 1. Measure real AggMerge BudAir + BoundKeccakAir proof.
    println!("### 1. AggMerge BudZKVM (`Plonky3Adapter` / `BudAir`) Proof");
    println!("| Program | VM steps | Trace rows | VM proof bytes | Prove ms | Verify ms |");
    println!("|---|---:|---:|---:|---:|---:|");
    let tick_hash = agg_tick_program_hash();
    let merge_prog = agg_merge(&tick_hash).map_err(|e| format!("compile AggMerge: {e:?}"))?;
    let left_pi = [0x11; 32];
    let right_pi = [0x22; 32];
    let expected = merge_pi(&left_pi, &right_pi);
    let t0 = Instant::now();
    let vm_proof = prove_agg_merge(
        &merge_prog,
        &AggMergeWitness {
            left_program_hash: tick_hash,
            left_pi,
            right_program_hash: merge_prog.self_program_hash,
            right_pi,
        },
        u64::from(DOMAIN),
    )
    .map_err(|e| format!("prove AggMerge: {e:?}"))?;
    let prove_ms = t0.elapsed().as_secs_f64() * 1e3;
    let t1 = Instant::now();
    verify_agg_merge(
        &merge_prog,
        &left_pi,
        &right_pi,
        &expected,
        u64::from(DOMAIN),
        &vm_proof,
    )
    .map_err(|e| format!("verify AggMerge: {e:?}"))?;
    let verify_ms = t1.elapsed().as_secs_f64() * 1e3;
    println!(
        "| AggMerge (BudAir + BoundKeccakAir) | {} | {} | {} | {:.1} | {:.1} |",
        vm_proof.steps,
        vm_proof.trace_rows,
        vm_proof.vm_proof.proof_bytes.len(),
        prove_ms,
        verify_ms
    );

    // 2. Measure StarkBackend recursive MasterProofs (16 / 64 / 256 / 1024 claims).
    println!();
    println!("### 2. StarkBackend Recursive MasterProof (16 / 64 / 256 / 1024 Claims)");
    println!("| Total claims | Ticks | Proof bytes | Master prove ms | Master verify ms |");
    println!("|---:|---:|---:|---:|---:|");

    let default_params = AggParams::default();
    let limits = FrameLimits::from(&default_params);
    let backend = StarkBackend::new(registry.clone(), limits, STARK_PARAMETER_SET);

    let pool_1024 = build_pool_items(1024, &registry)?;
    for &(total, ticks) in &[(16usize, 1usize), (64, 2), (256, 2), (1024, 4)] {
        let per_tick = total / ticks;
        let t_start = Instant::now();
        let mut frames = Vec::with_capacity(ticks);
        for t in 0..ticks {
            let slice = &pool_1024[t * per_tick..(t + 1) * per_tick];
            let seed = 0xA0 + u8::try_from(t).map_err(|e| e.to_string())?;
            let ctx = TickCtx::from_seed(DOMAIN, &Zeroizing::new([seed; 32]), LmsHeight::H5);
            let frame = backend
                .prove_tick(&ctx, slice)
                .map_err(|e| format!("prove_tick: {e:?}"))?;
            frames.push(frame);
        }
        while frames.len() > 1 {
            let mut next = Vec::with_capacity(frames.len() / 2);
            let mut iter = frames.into_iter();
            while let Some(left) = iter.next() {
                if let Some(right) = iter.next() {
                    let proof = backend
                        .prove_merge(&left, &right)
                        .map_err(|e| format!("prove_merge: {e:?}"))?;
                    let combined = ClaimFrame::combine(&left, &right, proof)
                        .map_err(|e| format!("combine: {e:?}"))?;
                    next.push(combined);
                } else {
                    next.push(left);
                }
            }
            frames = next;
        }
        let master = frames
            .pop()
            .ok_or_else(|| "missing master frame".to_string())?;
        let total_prove_ms = t_start.elapsed().as_secs_f64() * 1e3;

        let t_ver = Instant::now();
        backend
            .verify(&master, DOMAIN)
            .map_err(|e| format!("verify master: {e:?}"))?;
        let total_verify_ms = t_ver.elapsed().as_secs_f64() * 1e3;

        println!(
            "| {} | {} | {} | {:.1} | {:.1} |",
            total,
            ticks,
            master.proof.len(),
            total_prove_ms,
            total_verify_ms
        );
    }

    Ok(())
}
