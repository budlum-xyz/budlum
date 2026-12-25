//! The outer code gives back what it lost or says it cannot: for any group,
//! any segment lengths and any choice of what is there, `recover` never
//! panics, and with enough rows it returns the original bytes.

#![no_main]
// A fuzz target is not shipped: a failed assertion is its finding.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use budlum_core::bud::outer::{GroupCode, GROUP, MAX_PARITY};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let [members, parity, width, rest @ ..] = data else {
        return;
    };
    let members = usize::from(*members) % (GROUP as usize + 2);
    let parity = usize::from(*parity) % (usize::from(MAX_PARITY) + 2);
    let width = usize::from(*width);
    let (Some(mut whole), Some(mut code)) = (
        GroupCode::new(members, parity, width),
        GroupCode::new(members, parity, width),
    ) else {
        return;
    };
    let there = |i: usize| rest.get(i).is_none_or(|b| b % 4 != 0);
    let bytes = rest.get(members + parity..).unwrap_or_default();
    let segment = |at: usize| -> Vec<u8> {
        (0..width)
            .map(|j| {
                bytes
                    .get((at * width + j) % bytes.len().max(1))
                    .map_or(0, |b| b.wrapping_add(at as u8))
            })
            .collect()
    };
    for at in 0..members {
        assert!(whole.add_data(at, &segment(at)));
        if there(at) {
            assert!(code.add_data(at, &segment(at)));
        }
    }
    let rows = whole.recover().expect("nothing is missing").parity;
    assert_eq!(rows.len(), parity);
    for (row, bytes) in &rows {
        if there(members + row) {
            assert!(code.add_parity(*row, bytes));
        }
    }
    let enough = code.is_enough();
    let Some(back) = code.recover() else {
        assert!(!enough);
        return;
    };
    for (at, bytes) in back.data {
        assert_eq!(bytes, segment(at));
    }
    for (row, bytes) in back.parity {
        assert_eq!(Some(&(row, bytes)), rows.get(row));
    }
});
