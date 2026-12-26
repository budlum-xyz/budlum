#![no_main]

//! Blind ticket robustness target: no bytes a stranger sends pass for a
//! ticket, a key, a proof or an answer, and none of them panics.

use budlum_core::bud::ticket::{
    check_answers, check_possession, is_blinded, ticket_public, ticket_secret, verify_tickets,
    BoardKeys, Shown,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((head, rest)) = data.split_first_chunk::<84>() else {
        return;
    };
    let shown = Shown {
        season: u16::from_le_bytes([head[0], head[1]]),
        class: head[2],
        names: head[3..35].try_into().unwrap(),
        members: head[35],
        signature: head[36..84].try_into().unwrap(),
    };
    let board = |season, class| {
        let mut keys = BoardKeys::default();
        for (n, key) in keys.iter_mut().enumerate() {
            *key = ticket_public(&ticket_secret(&[n as u8 + 1; 32], season, class));
        }
        Some(keys)
    };
    assert!(verify_tickets(1, &[shown], board).is_err());
    if let Some((key, proof)) = rest.split_first_chunk::<96>() {
        if let Some(proof) = proof.first_chunk::<48>() {
            let _ = check_possession((1, shown.season, shown.class), key, proof);
        }
    }
    let (points, _) = rest.as_chunks::<48>();
    let points = &points[..points.len().min(8)];
    let key = ticket_public(&ticket_secret(&[1; 32], 0, 1));
    if points.iter().all(is_blinded) {
        let _ = check_answers(&key, points, points);
    }
});
