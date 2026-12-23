//! `benches/pq/block_verify_full_session.rs` - the signature check of a
//! block full of session transactions (2,098 `TxV10` session witnesses of
//! the D3 device row), on every core of the host.
//!
//! Each witness is an Ed25519 signature and a `BUDL2_L3_DEVICE_W8`
//! signature over one policy message: 953 bytes, the size of a
//! session. The harness also times the D3 device key generation (1,024
//! leaves), the work a phone does in the background once per era.
//!
//! It checks itself: a witness of another length, one that fails or a
//! changed payload that passes ends the run with exit code 2 and no
//! numbers. Lines starting with `block_verify_full_session:` are the
//! machine-readable record.

use std::process::exit;
use std::time::Instant;

use budlum_core::crypto::auth_policy::{
    verify_v5, DeviceRow, PolicySigner, PolicyView, VerifyRequest, FIRST_DEVICE_TAG,
};
use budlum_core::crypto::ctx;
use budlum_core::crypto::scheme::SchemeStatusRegistry;

/// Session transactions in a full block (`docs/pq/MEASUREMENTS.md`).
const TXS: usize = 2_098;
/// The session witness size.
const SESSION_BYTES: usize = 953;
/// The chain the harness signs for.
const CHAIN: u64 = 7;
/// The session id.
const SESSION: u32 = 1;

fn fail(reason: &str) -> ! {
    eprintln!("block_verify_full_session: {reason}");
    exit(2);
}

struct Signed {
    view: PolicyView,
    address: [u8; 32],
    payload: [u8; 32],
    witness: Vec<u8>,
}

fn main() {
    let leaves = DeviceRow::D3W8.leaves();
    // The last leaf only hands the device key over; it signs no session.
    let session_leaves = DeviceRow::D3W8.handover_leaf();
    let signers_needed = TXS.div_ceil(usize::try_from(session_leaves).unwrap_or(1).max(1));
    let mut keygen = Vec::new();
    let mut signed: Vec<Signed> = Vec::with_capacity(TXS);
    for s in 0..signers_needed {
        let seed = u8::try_from(s).unwrap_or(u8::MAX);
        let start = Instant::now();
        let mut signer = PolicySigner::fresh(
            &[seed; 32],
            &[seed.wrapping_add(1); 32],
            [seed.wrapping_add(2); 32],
            DeviceRow::D3W8,
            [9; 32],
        )
        .unwrap_or_else(|e| fail(&format!("signer: {e:?}")));
        keygen.push(start.elapsed().as_secs_f64());
        let view = signer.keys().view();
        let address = signer.address();
        let mut leaf = 0u32;
        while signed.len() < TXS && leaf < session_leaves {
            let mut payload = [0u8; 32];
            payload[..8].copy_from_slice(&(signed.len() as u64).to_le_bytes());
            let witness = signer
                .sign_session(ctx::TX_V10, CHAIN, &address, &payload, leaf, SESSION)
                .unwrap_or_else(|e| fail(&format!("sign: {e:?}")));
            if witness.len() != SESSION_BYTES {
                fail(&format!(
                    "a session witness is {} bytes, not {SESSION_BYTES}",
                    witness.len()
                ));
            }
            signed.push(Signed {
                view: view.clone(),
                address,
                payload,
                witness,
            });
            leaf += 1;
        }
    }
    let registry = SchemeStatusRegistry::genesis();
    let check = |item: &Signed, payload: &[u8]| {
        let mut request = VerifyRequest::full(ctx::TX_V10, CHAIN, &item.address, payload);
        request.session = Some((SESSION, FIRST_DEVICE_TAG));
        verify_v5(&registry, &item.view, &request, &item.witness).is_ok()
    };
    if check(&signed[0], b"another payload") {
        fail("a changed payload verified");
    }
    let cores = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    let chunk = signed.len().div_ceil(cores);
    let start = Instant::now();
    let failures: usize = std::thread::scope(|scope| {
        let handles: Vec<_> = signed
            .chunks(chunk)
            .map(|part| scope.spawn(move || part.iter().filter(|s| !check(s, &s.payload)).count()))
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or(usize::MAX))
            .sum()
    });
    let wall = start.elapsed().as_secs_f64();
    if failures != 0 {
        fail("a session witness of this harness did not verify");
    }
    let keygen_s = keygen.iter().copied().fold(f64::INFINITY, f64::min);
    println!("FULL SESSION BLOCK: {TXS} witnesses of {SESSION_BYTES} bytes, {cores} cores");
    println!("signature check {wall:.3} s");
    println!("D3 device key generation ({leaves} leaves, one core) {keygen_s:.2} s");
    println!(
        "block_verify_full_session: txs={TXS} witness_bytes={SESSION_BYTES} cores={cores} verify_seconds={wall:.3} d3_keygen_seconds={keygen_s:.2}"
    );
}
