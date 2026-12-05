//! Fuzz harness for the BPQS-2 verify path (crates/bpqs).
//!
//! What the fuzzer explores: an honest signature over a fuzzed message at a
//! fuzzed leaf of one fixed small key, then fuzz-driven damage to its wire
//! bytes. Two properties:
//!
//! 1. Honesty: the undamaged signature verifies. A failure is a
//!    construction bug, not a fuzz finding.
//! 2. Refusal: any damaged wire form that differs from the honest one is
//!    refused, without a panic or an arithmetic wrap (the fuzz profile turns
//!    on overflow checks). Accepting a changed signature would be a second
//!    preimage of SHAKE-256, so the harness may assert it never happens.
//!
//! A third input mode feeds raw bytes straight into the decoder and the
//! verifier: nothing may panic on arbitrary input.

#![no_main]

use std::sync::OnceLock;

use budlum_bpqs::{verify_bytes, EraKey, MemoryStore, Profile, PublicKey, Signer};
use libfuzzer_sys::fuzz_target;

const CTX: &[u8] = b"BDLM/LDF_VOTE/V1";

fn profile() -> Profile {
    Profile::test_only(4).expect("small fuzz profile")
}

fn key_bytes() -> &'static (Vec<u8>, PublicKey, Vec<u8>) {
    static KEY: OnceLock<(Vec<u8>, PublicKey, Vec<u8>)> = OnceLock::new();
    KEY.get_or_init(|| {
        let key = EraKey::generate(profile(), &[0x5A; 32], 0);
        let pk = key.public_key();
        (key.tree_bytes(), pk, key.chain().to_bytes().to_vec())
    })
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 34 {
        return;
    }
    let (tree, pk, chain) = key_bytes();
    let mut msg = [0u8; 32];
    msg.copy_from_slice(&data[1..33]);
    let leaf = 4 + u32::from(data[33] % 12);

    if data[0] & 1 == 1 {
        // Raw decoder and verifier: nothing may panic.
        let _ = verify_bytes(profile(), pk, 0, leaf, CTX, &msg, &data[34..]);
        return;
    }

    let chain = budlum_bpqs::SeedChain::from_bytes(chain).expect("stored chain");
    let key = EraKey::from_parts(profile(), 0, *pk, tree, chain).expect("stored key");
    let mut signer = Signer::open(key, MemoryStore::default(), None).expect("fresh store");
    let honest = signer.sign(leaf, CTX, &msg).expect("honest signature").to_bytes();
    assert!(
        verify_bytes(profile(), pk, 0, leaf, CTX, &msg, &honest).is_ok(),
        "an honest BPQS-2 signature must verify"
    );

    let mut damaged = honest.clone();
    for (k, b) in data[34..].iter().enumerate() {
        let at = (k * 131 + usize::from(*b)) % damaged.len();
        damaged[at] ^= *b;
    }
    if damaged != honest {
        assert!(
            verify_bytes(profile(), pk, 0, leaf, CTX, &msg, &damaged).is_err(),
            "a changed BPQS-2 signature must be refused"
        );
    }
});
