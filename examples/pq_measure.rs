//! The post-quantum measurement tables.
//!
//! `cargo run --release --example pq_measure -- tables` prints the deterministic tables
//! (sizes, signature capacity, LDF certificates, daily LDF signature traffic) as Markdown. `-- timings`
//! prints the timing table, which depends on the machine and is therefore uploaded as a
//! CI artifact and never compared by `pq-measure --check`. The `pq-measure` tool in
//! `xtask/tools` splices the first output into `docs/pq/MEASUREMENTS.md`.

use std::fmt::Write as _;
use std::time::Instant;

use budlum_budl::lms::LmsHeight;
use budlum_budl::sign::BudlSignature;
use budlum_budl::ParamsL5;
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

fn sizes_table(out: &mut String) -> Result<(), String> {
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
        ("BUDL2_L3_DEVICE_W8", DeviceRow::D3W8),
        ("BUDL2_L5_DEVICE_W8", DeviceRow::D5W8),
    ] {
        let w = witness_lens(row)?;
        let _ = writeln!(
            out,
            "| TxV10 opening, {name} | {} | {} |",
            w.opening_keys, w.opening
        );
        let _ = writeln!(
            out,
            "| TxV10 FULL, lattice key pinned, {name} | 0 | {} |",
            w.pinned
        );
        let _ = writeln!(
            out,
            "| TxV10 FULL, lattice key carried, {name} | 0 | {} |",
            w.carried
        );
        let _ = writeln!(out, "| TxV10 SESSION, {name} | 0 | {} |", w.session);
    }
    let _ = writeln!(
        out,
        "| PoA authority (Ed25519 + ML-DSA-87) | {} | {} |",
        authority::PUBLIC_KEY_LEN,
        authority::SIGNATURE_LEN,
    );
    out.push('\n');
    Ok(())
}

/// The encoded lengths of the `TxV10` witnesses of a policy whose device is
/// on `row`, measured by signing.
struct WitnessLens {
    opening_keys: usize,
    opening: usize,
    pinned: usize,
    carried: usize,
    session: usize,
}

fn witness_lens(row: DeviceRow) -> Result<WitnessLens, String> {
    let mut signer = PolicySigner::fresh(&[4u8; 32], &[3u8; 32], [6u8; 32], row, [8u8; 32])
        .map_err(|e| format!("policy signer: {e}"))?;
    let address = signer.address();
    let full = |signer: &mut PolicySigner, leaf, opening| -> Result<usize, String> {
        Ok(signer
            .sign_full(
                ctx::TX_V10,
                1,
                &address,
                &[0u8; 32],
                leaf,
                opening,
                &[0u8; 32],
            )
            .map_err(|e| format!("full witness: {e}"))?
            .len())
    };
    let opening = full(&mut signer, 0, true)?;
    let carried = full(&mut signer, 1, false)?;
    signer.set_pinned(true);
    let pinned = full(&mut signer, 2, false)?;
    let session = signer
        .sign_session(ctx::TX_V10, 1, &address, &[0u8; 32], 3, 1)
        .map_err(|e| format!("session witness: {e}"))?
        .len();
    Ok(WitnessLens {
        opening_keys: signer.keys().encode().len(),
        opening,
        pinned,
        carried,
        session,
    })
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

fn signature_capacity_table(out: &mut String) -> Result<(), String> {
    out.push_str("### Signature material per transaction\n\n");
    let _ = writeln!(
        out,
        "Counts what a signed transaction must carry for its authorization: the policy keys and one policy signature. The rest of the envelope is not counted, so the transactions per body are an upper bound. Body budget: {BODY_BUDGET} bytes.\n"
    );
    out.push_str(
        "| Form | Key + signature bytes | Upper bound of transactions per body |\n|---|---|---|\n",
    );
    let w = witness_lens(DeviceRow::D3W8)?;
    for (name, total) in [
        ("TxV10 FULL, lattice key pinned (D3W8)", w.pinned),
        ("TxV10 FULL, lattice key carried (D3W8)", w.carried),
        ("TxV10 SESSION (D3W8)", w.session),
    ] {
        let _ = writeln!(out, "| {name} | {total} | {} |", BODY_BUDGET / total);
    }
    out.push('\n');
    Ok(())
}

fn ldf_table(out: &mut String) {
    out.push_str("### LDF certificate size (read from `ldf_certificate_max_bytes`)\n\n");
    let seats = LdfParams::testnet().work_committee_seats as usize;
    let lane_a = BudlSignature::<ParamsL5>::encoded_len();
    let lane_b = LmsHeight::H10.signature_len();
    let _ = writeln!(
        out,
        "A certificate carries one attestation per lane A signer (BUDL L5, {lane_a} signature bytes) and per lane B committee seat (LMS H10, {lane_b} signature bytes, {seats} seats). The bound charges every attestation the longest lane signature the wire admits. The chunk size is {LDF_CHUNK_BYTES} bytes.\n"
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
    let lane_a = BudlSignature::<ParamsL5>::encoded_len();
    let lane_b = LmsHeight::H10.signature_len();
    let seats = params.work_committee_seats as usize;
    let _ = writeln!(
        out,
        "At the testnet slot ({} s) a day has {blocks_per_day} blocks. A checkpoint every {} blocks carries an LDF certificate; a deep lock every {} blocks repeats the certificate with the bridge signatures. Lane A signs with BUDL L5 (SHAKE-256), lane B with LMS H10 (SHA-256).\n",
        params.slot_secs, params.checkpoint_blocks, params.deep_lock_interval
    );
    out.push_str(
        "| Item | Per day | Signature bytes each | Signature bytes per day |\n|---|---|---|---|\n",
    );
    let _ = writeln!(
        out,
        "| Lane A attestation (BUDL L5, per signer) | {checkpoints} | {lane_a} | {} |",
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
    let rnd = [0u8; 32];
    // ML-DSA-87 signs and verifies only as one half of an AND signature (the
    // account policy and the PoA authority pair below); every standalone
    // facade refuses it, so it has no row of its own.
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
    let mut policy = PolicySigner::fresh(
        &[4u8; 32],
        &[3u8; 32],
        [6u8; 32],
        DeviceRow::D3W8,
        [8u8; 32],
    )
    .map_err(|e| e.to_string())?;
    let address = policy.address();
    let opening = policy.keys().clone();
    let policy_sig = policy
        .sign_full(ctx::TX_V10, 1, &address, message, 0, true, &rnd)
        .map_err(|e| e.to_string())?;
    let mut leaf = 1u32;
    timing_row(out, "TxV10 FULL sign (D3W8)", 50, || {
        let _ = policy.sign_full(ctx::TX_V10, 1, &address, message, leaf, false, &rnd);
        leaf += 1;
    });
    let genesis = budlum_core::crypto::scheme::SchemeStatusRegistry::genesis();
    let view = opening.view();
    timing_row(out, "TxV10 FULL verify (D3W8)", 200, || {
        let mut req = auth_policy::VerifyRequest::full(ctx::TX_V10, 1, &address, message);
        req.opening_lattice = Some(&opening.ml_dsa_87);
        let _ = auth_policy::verify_v5(&genesis, &view, &req, &policy_sig);
    });
    let kp = AuthorityKeypair::from_seeds(&[3u8; 32], &[4u8; 32]).map_err(|e| e.to_string())?;
    let auth_sig = kp
        .sign_in(&genesis, ctx::POA_V2, message, &rnd)
        .map_err(|e| e.to_string())?;
    timing_row(out, "PoA authority sign", 50, || {
        let _ = kp.sign_in(&genesis, ctx::POA_V2, message, &rnd);
    });
    timing_row(out, "PoA authority verify", 200, || {
        let _ = authority::verify_in(&genesis, kp.public_key(), ctx::POA_V2, message, &auth_sig);
    });
    out.push('\n');
    Ok(())
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_default();
    let mut out = String::new();
    match mode.as_str() {
        "tables" => {
            if let Err(e) = sizes_table(&mut out).and_then(|()| signature_capacity_table(&mut out))
            {
                eprintln!("pq_measure: {e}");
                std::process::exit(1);
            }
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
