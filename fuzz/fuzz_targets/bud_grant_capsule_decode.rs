#![no_main]

//! Grant capsule parser robustness target.
//!
//! A capsule is read from holders and from a grant transaction: untrusted
//! bytes that carry a wrapped content key. The parser must refuse a
//! malformed capsule with a typed error and never panic, and a capsule it
//! accepts must re-encode to exactly the bytes it was read from, so the
//! commitment a grant row names fixes one capsule.

use budlum_core::bud::grants::Capsule;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(capsule) = Capsule::from_bytes(data) {
        assert_eq!(
            capsule.to_bytes(),
            data,
            "an accepted capsule has one byte form"
        );
    }
});
