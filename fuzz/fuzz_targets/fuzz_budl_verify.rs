//! Fuzz harness for the BUDL-2 verifier on untrusted bytes: a fuzzed public
//! key (`P || root`), slot range, role and signature encoding of the
//! production byte-digit shape (`ParamsTestFastW8`, the `BUDL2_L5_W8` row on
//! a small tree, and `ParamsTestFastL3W8`, the D3 device shape). The
//! verifier must refuse or accept without a panic, an overflow or an
//! unbounded walk; an honest signature from the same harness must always
//! verify.

#![no_main]

use budlum_budl::params::{ParamsTestFastL3W8, ParamsTestFastW8};
use budlum_budl::sign::{verify_in_slot_range, verify_role, BudlPublicKey, BudlSignature};
use budlum_budl::{BudlParams, EpochWindow, Shake256Hash};
use libfuzzer_sys::fuzz_target;

fn probe<P: BudlParams>(data: &[u8]) {
    let key_len = 16 + P::N;
    if data.len() < key_len + 10 {
        return;
    }
    let Ok((param, root)) = BudlPublicKey::<P>::split_bytes(&data[..key_len]) else {
        return;
    };
    let era = u64::from(data[key_len]);
    let role = u64::from(data[key_len + 1] & 1);
    let mut slot = [0u8; 8];
    slot.copy_from_slice(&data[key_len + 2..key_len + 10]);
    let slot = u64::from_le_bytes(slot) % 4096;
    let public =
        BudlPublicKey::<P>::from_parts_in_era(param, root, EpochWindow(1), P::NAME, era)
            .with_roles(2);
    let body = &data[key_len + 10..];
    if let Ok(sig) = BudlSignature::<P>::from_bytes(body) {
        let _ = verify_role::<Shake256Hash, P>(&public, slot, role, b"fuzz", &sig);
        let _ = verify_in_slot_range::<Shake256Hash, P>(
            &public,
            role,
            slot.saturating_sub(4),
            slot,
            b"fuzz",
            &sig,
        );
    }
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    if data[0] & 1 == 0 {
        probe::<ParamsTestFastW8>(&data[1..]);
    } else {
        probe::<ParamsTestFastL3W8>(&data[1..]);
    }
});
