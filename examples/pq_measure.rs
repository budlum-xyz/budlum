//! The post-quantum measurement tables.
//!
//! `cargo run --release --example pq_measure -- tables` prints the deterministic tables
//! (sizes, signature capacity, LDF certificates, daily LDF signature traffic) as Markdown. `-- timings`
//! prints the timing table, which depends on the machine and is therefore uploaded as a
//! CI artifact and never compared by `pq-measure --check`. The `pq-measure` tool in
//! `xtask/tools` splices the first output into `docs/pq/MEASUREMENTS.md`.

use std::fmt::Write as _;
use std::time::Instant;

use budlum_bpqs::lms::LmsHeight;
use budlum_bpqs::sign::BpqsSignature;
use budlum_bpqs::ParamsL5;
use budlum_core::consensus::ldf::params::LdfParams;
use budlum_core::consensus::ldf::wire::{ldf_certificate_max_bytes, LDF_CHUNK_BYTES};
use budlum_core::crypto::auth_policy::{self, DeviceRow, PolicySigner};
use budlum_core::crypto::authority::{self, AuthorityKeypair};
use budlum_core::crypto::ctx;
use budlum_core::crypto::pq;
use budlum_core::crypto::scheme::{SchemeId, SchemeInfo, SCHEMES};
use ed25519_dalek::{Signer, SigningKey};

/// The body budget of, in bytes.
const BODY_BUDGET: usize = 1_000_000;
/// Lane A member counts the LDF certificate table covers.
const VALIDATOR_COUNTS: [usize; 6] = [50, 100, 200, 512, 750, 1000];

fn opt(value: Option<usize>) -> String {
    value.map_or_else(|| "n/a".to_string(), |v| v.to_string())
}

fn sizes_table(out: &mut String) {
    out.push_str("### Scheme sizes (read from `SCHEMES`)\n\n");
    out.push_str(
        "| Scheme | Id | Family | NIST category | Genesis status | Public key | Signature |\n",
    );
    out.push_str("|---|---|---|---|---|---|---|\n");
    for s in SCHEMES {
        write_scheme_row(out, s);
    }
    out.push_str("\n### Account policy and authority sizes (read from the encodings)\n\n");
    out.push_str("| Form | Public key bytes | Signature bytes |\n");
    out.push_str("|---|---|---|\n");
    for (name, row) in [
        ("account policy, device row", DeviceRow::L5),
        ("account policy, test row", DeviceRow::TestFast),
    ] {
        let _ = writeln!(
            out,
            "| {name} | {} | {} |",
            auth_policy::POLICY_KEYS_LEN,
            policy_signature_len(row),
        );
    }
    let _ = writeln!(
        out,
        "| PoA authority (Ed25519 + ML-DSA-87) | {} | {} |",
        authority::PUBLIC_KEY_LEN,
        authority::SIGNATURE_LEN,
    );
    out.push('\n');
}

/// The encoded length of a policy signature of `row`: version, Ed25519,
/// ML-DSA-87, leaf, device signature.
fn policy_signature_len(row: DeviceRow) -> usize {
    1 + auth_policy::ED25519_SIGNATURE_LEN
        + auth_policy::ML_DSA_87_SIGNATURE_LEN
        + 4
        + row.signature_len()
}

fn write_scheme_row(out: &mut String, s: &SchemeInfo) {
    let _ = writeln!(
        out,
        "| {} | 0x{:04x} | {:?} | {} | {:?} | {} | {} |",
        s.short,
        s.id.0,
        s.family,
        s.nist_category.map_or("n/a".to_string(), |c| c.to_string()),
        s.genesis_status,
        opt(s.public_key_len),
        opt(s.signature_len),
    );
}

fn signature_capacity_table(out: &mut String) {
    out.push_str("### Signature material per transaction\n\n");
    let _ = writeln!(
        out,
        "Counts what a signed transaction must carry for its authorization: the policy keys and one policy signature. The rest of the envelope is not counted, so the transactions per body are an upper bound. Body budget: {BODY_BUDGET} bytes.\n"
    );
    out.push_str(
        "| Form | Key + signature bytes | Upper bound of transactions per body |\n|---|---|---|\n",
    );
    let total = auth_policy::POLICY_KEYS_LEN + policy_signature_len(DeviceRow::L5);
    let _ = writeln!(
        out,
        "| account policy (version 9) | {total} | {} |",
        BODY_BUDGET / total
    );
    out.push('\n');
}

fn ldf_table(out: &mut String) {
    out.push_str("### LDF certificate size (read from `ldf_certificate_max_bytes`)\n\n");
    let seats = LdfParams::testnet().work_committee_seats as usize;
    let lane_a = BpqsSignature::<ParamsL5>::encoded_len();
    let lane_b = LmsHeight::H10.signature_len();
    let _ = writeln!(
        out,
        "A certificate carries one attestation per lane A signer (BPQS L5, {lane_a} signature bytes) and per lane B committee seat (LMS H10, {lane_b} signature bytes, {seats} seats). The bound charges every attestation the longest lane signature the wire admits. The chunk size is {LDF_CHUNK_BYTES} bytes.\n"
    );
    out.push_str(
        "| Lane A signers | Signature bytes | Certificate bytes (bound) | Chunks |\n|---|---|---|---|\n",
    );
    for n in VALIDATOR_COUNTS {
        let signatures = n * lane_a + seats * lane_b;
        let bound = ldf_certificate_max_bytes(n + seats);
        let _ = writeln!(
            out,
            "| {n} | {signatures} | {bound} | {} |",
            bound.div_ceil(LDF_CHUNK_BYTES)
        );
    }
    out.push('\n');
}

fn daily_table(out: &mut String) {
    out.push_str("### Daily LDF signature traffic\n\n");
    let params = LdfParams::testnet();
    let blocks_per_day = 86_400 / params.slot_secs;
    let checkpoints = blocks_per_day / params.checkpoint_blocks;
    let deep_locks = blocks_per_day / params.deep_lock_interval;
    let lane_a = BpqsSignature::<ParamsL5>::encoded_len();
    let lane_b = LmsHeight::H10.signature_len();
    let seats = params.work_committee_seats as usize;
    let _ = writeln!(
        out,
        "At the testnet slot ({} s) a day has {blocks_per_day} blocks. A checkpoint every {} blocks carries an LDF certificate; a deep lock every {} blocks repeats the certificate with the bridge signatures. Lane A signs with BPQS L5 (SHAKE-256), lane B with LMS H10 (SHA-256).\n",
        params.slot_secs, params.checkpoint_blocks, params.deep_lock_interval
    );
    out.push_str(
        "| Item | Per day | Signature bytes each | Signature bytes per day |\n|---|---|---|---|\n",
    );
    let _ = writeln!(
        out,
        "| Lane A attestation (BPQS L5, per signer) | {checkpoints} | {lane_a} | {} |",
        checkpoints * lane_a as u64
    );
    let _ = writeln!(
        out,
        "| Lane B attestation (LMS H10, {seats} seats) | {checkpoints} | {} | {} |",
        seats * lane_b,
        checkpoints * (seats * lane_b) as u64
    );
    let _ = writeln!(
        out,
        "| Deep lock bridge (LMS H10, {seats} seats) | {deep_locks} | {} | {} |",
        seats * lane_b,
        deep_locks * (seats * lane_b) as u64
    );
    let _ = writeln!(
        out,
        "| Block lock (LMS H10, one per block) | {blocks_per_day} | {lane_b} | {} |",
        blocks_per_day * lane_b as u64
    );
    out.push_str("\nSignature bytes only: the subjects, signer sets and headers of each record are not counted. A block lock rides in the witness section and is pruned after the retention window; only its header fields stay.\n\n");
}

fn median(mut samples: Vec<f64>) -> f64 {
    samples.sort_by(f64::total_cmp);
    samples[samples.len() / 2]
}

fn time_us(iterations: usize, mut op: impl FnMut()) -> f64 {
    op();
    let samples = (0..iterations)
        .map(|_| {
            let start = Instant::now();
            op();
            start.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    median(samples)
}

fn timing_row(out: &mut String, name: &str, iterations: usize, op: impl FnMut()) {
    let us = time_us(iterations, op);
    let _ = writeln!(out, "| {name} | {iterations} | {us:.1} |");
}

fn timings_table(out: &mut String) -> Result<(), String> {
    out.push_str("### Timings (median, this machine)\n\n");
    out.push_str("| Operation | Runs | Median microseconds |\n|---|---|---|\n");
    let message = b"pq-measure message of a few dozen bytes!";
    let seed = [7u8; 32];
    let rnd = [0u8; 32];
    let scheme = SchemeId::ML_DSA_87;
    let name = scheme.info().map_or("ml-dsa", |i| i.short);
    let pk = pq::ml_dsa_public_key(scheme, &seed).map_err(|e| e.to_string())?;
    let sig =
        pq::ml_dsa_sign(scheme, &seed, message, ctx::TX_V5, &rnd).map_err(|e| e.to_string())?;
    timing_row(out, &format!("{name} sign"), 50, || {
        let _ = pq::ml_dsa_sign(scheme, &seed, message, ctx::TX_V5, &rnd);
    });
    timing_row(out, &format!("{name} dual-library verify"), 200, || {
        let _ = pq::verify_mathematics(scheme, &pk, message, ctx::TX_V5, &sig);
    });
    let slh = SchemeId::SLH_DSA_SHAKE_256S;
    let slh_seed = vec![9u8; pq::slh_dsa_seed_len(slh).map_err(|e| e.to_string())?];
    let slh_pk = pq::slh_dsa_public_key(slh, &slh_seed).map_err(|e| e.to_string())?;
    let slh_sig =
        pq::slh_dsa_sign(slh, &slh_seed, message, ctx::SEAL_V1, None).map_err(|e| e.to_string())?;
    timing_row(out, "slh-dsa-shake-256s sign", 3, || {
        let _ = pq::slh_dsa_sign(slh, &slh_seed, message, ctx::SEAL_V1, None);
    });
    timing_row(out, "slh-dsa-shake-256s verify", 100, || {
        let _ = pq::verify_mathematics(slh, &slh_pk, message, ctx::SEAL_V1, &slh_sig);
    });
    let ed = SigningKey::from_bytes(&[5u8; 32]);
    let ed_sig = ed.sign(message);
    let ed_vk = ed.verifying_key();
    timing_row(out, "ed25519 verify_strict", 2000, || {
        let _ = ed_vk.verify_strict(message, &ed_sig);
    });
    let mut policy =
        PolicySigner::fresh(&[4u8; 32], &[3u8; 32], [6u8; 32], DeviceRow::L5, [8u8; 32])
            .map_err(|e| e.to_string())?;
    let keys = policy.keys().clone();
    let policy_sig = policy
        .sign(ctx::TX_V9, message, 0, &rnd)
        .map_err(|e| e.to_string())?;
    let mut leaf = 1u32;
    timing_row(out, "account policy sign (device row)", 50, || {
        let _ = policy.sign(ctx::TX_V9, message, leaf, &rnd);
        leaf += 1;
    });
    let genesis = budlum_core::crypto::scheme::SchemeStatusRegistry::genesis();
    timing_row(out, "account policy verify (device row)", 200, || {
        let _ = auth_policy::verify_in(&genesis, &keys, ctx::TX_V9, message, &policy_sig);
    });
    let kp = AuthorityKeypair::from_seeds(&[3u8; 32], &[4u8; 32]).map_err(|e| e.to_string())?;
    let auth_sig = kp
        .sign(ctx::POA_V2, message, &rnd)
        .map_err(|e| e.to_string())?;
    let registry = budlum_core::crypto::scheme::SchemeStatusRegistry::genesis();
    timing_row(out, "PoA authority sign", 50, || {
        let _ = kp.sign(ctx::POA_V2, message, &rnd);
    });
    timing_row(out, "PoA authority verify", 200, || {
        let _ = authority::verify_in(&registry, kp.public_key(), ctx::POA_V2, message, &auth_sig);
    });
    out.push('\n');
    Ok(())
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_default();
    let mut out = String::new();
    match mode.as_str() {
        "tables" => {
            sizes_table(&mut out);
            signature_capacity_table(&mut out);
            ldf_table(&mut out);
            daily_table(&mut out);
        }
        "timings" => {
            if let Err(e) = timings_table(&mut out) {
                eprintln!("pq_measure: {e}");
                std::process::exit(1);
            }
        }
        _ => {
            eprintln!("usage: pq_measure tables | timings");
            std::process::exit(2);
        }
    }
    print!("{out}");
}
