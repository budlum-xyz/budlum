#![no_main]

//! The family of QR codes: any module matrix is read whole or left as it
//! is, and what is read draws the same matrix again.

use budlum_core::bud::qr::family::{QrFamily, Scene};
use budlum_core::bud::qr::matrix::QrMatrix;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let [version, len, rest @ ..] = data else {
        return;
    };
    let version = version % 41;
    let Ok(family) = QrFamily::new(version, usize::from(*len)) else {
        return;
    };
    // The bytes are flips on a scene of the family, or a matrix of their own.
    let bit = |i: usize| {
        rest.get(i / 8)
            .is_some_and(|byte| (byte >> (i % 8)) & 1 != 0)
    };
    let zero = family.zero_scene();
    let flipped: Vec<bool> = zero
        .dark
        .iter()
        .enumerate()
        .map(|(i, dark)| dark ^ bit(i))
        .collect();
    let own: Vec<bool> = (0..rest.len() * 8).map(bit).collect();
    for dark in [flipped, own] {
        let m = QrMatrix {
            dark,
            ..zero.clone()
        };
        let sum = family.difference(&m, &zero);
        match family.see(m.clone()) {
            Scene::Ours(payload) => {
                assert_eq!(family.scene(&payload).unwrap(), m);
                assert_eq!(sum, Some(m));
            }
            Scene::AsIs(same) => assert_eq!(same, m),
        }
    }
});
