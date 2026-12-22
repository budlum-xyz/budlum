//! Fuzz harness for the LMS verifier of lane B on untrusted bytes: a fuzzed
//! RFC 8554 public key and signature of either one-time type (`W8`, the
//! production `LMS_SHA256_W8` row, and `W4`, the reserved row). The
//! verifier must refuse or accept without a panic or an out-of-bounds read.

#![no_main]

use budlum_budl::lms::{signature_leaf, verify, LmsPublicKey, PUBLIC_KEY_LEN};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < PUBLIC_KEY_LEN {
        return;
    }
    let Ok(public) = LmsPublicKey::from_bytes(&data[..PUBLIC_KEY_LEN]) else {
        return;
    };
    let rest = &data[PUBLIC_KEY_LEN..];
    let split = rest.len().min(64);
    let (message, signature) = rest.split_at(split);
    let _ = signature_leaf(signature);
    let _ = verify(&public, message, signature);
});
