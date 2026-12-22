//! `benches/pq/lms_verify.rs` - one lane B signature (`LMS_SHA256_W8`) and
//! a full lane B half of a T1 certificate, verified.
//!
//! Signs `SIGNATURES` messages with an H10 tree of the production one-time
//! type (W8; the height changes only the path, ten hashes against twenty)
//! and times their verification, alone and as one lane B half of 22 seats.
//! A signature that does not verify, or a forgery that does, ends the run
//! with exit code 2 and no numbers.
//!
//! Running: `cargo bench --bench lms_verify`. The timings belong to the
//! host; lines starting with `lms_verify:` are the machine-readable record.

use std::process::exit;
use std::time::{Duration, Instant};

use budlum_budl::lms::{self, LmotsType, LmsHeight, LmsSigner};

/// Messages signed and verified.
const SIGNATURES: usize = 32;
/// Lane B seats a T1 certificate carries.
const LANE_B_SEATS: usize = 22;

fn fail(reason: &str) -> ! {
    eprintln!("lms_verify: {reason}");
    exit(2);
}

fn main() {
    let started = Instant::now();
    let mut signer = LmsSigner::new_with(LmotsType::W8, LmsHeight::H10, [0x4C; 32], [0x0B; 16]);
    let keygen = started.elapsed();
    let public = signer.public().clone();
    let signed: Vec<(Vec<u8>, Vec<u8>)> = (0..SIGNATURES)
        .map(|i| {
            let message = format!("lane B checkpoint {i}").into_bytes();
            let signature = signer
                .sign(&message)
                .unwrap_or_else(|e| fail(&format!("signing failed: {e:?}")));
            (message, signature)
        })
        .collect();
    let mut samples: Vec<Duration> = Vec::with_capacity(SIGNATURES);
    for (message, signature) in &signed {
        let start = Instant::now();
        let verdict = lms::verify(&public, message, signature);
        samples.push(start.elapsed());
        if verdict.is_err() {
            fail("a signature of this harness did not verify");
        }
        let mut wrong = message.clone();
        wrong.push(1);
        if lms::verify(&public, &wrong, signature).is_ok() {
            fail("a changed message verified");
        }
    }
    samples.sort_unstable();
    let min = samples[0];
    let median = samples[samples.len() / 2];
    let half_start = Instant::now();
    for (message, signature) in signed.iter().cycle().take(LANE_B_SEATS) {
        if lms::verify(&public, message, signature).is_err() {
            fail("a lane B seat did not verify");
        }
    }
    let half = half_start.elapsed();
    let bytes = signed[0].1.len();
    println!("LMS_SHA256_W8 (H10 tree, one core)");
    println!("signature bytes {bytes}");
    println!(
        "verify min {:.1} us, median {:.1} us",
        min.as_secs_f64() * 1e6,
        median.as_secs_f64() * 1e6
    );
    println!(
        "lane B half ({LANE_B_SEATS} seats) {:.2} ms",
        half.as_secs_f64() * 1e3
    );
    println!("H10 key generation {:.2} s", keygen.as_secs_f64());
    println!(
        "lms_verify: signature_bytes={bytes} verify_min_us={:.1} verify_median_us={:.1} lane_b_half_ms={:.2} h10_keygen_s={:.2}",
        min.as_secs_f64() * 1e6,
        median.as_secs_f64() * 1e6,
        half.as_secs_f64() * 1e3,
        keygen.as_secs_f64()
    );
}
