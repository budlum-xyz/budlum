#![no_main]

//! The film eyes (H.264 and HEVC), reading and writing.
//!
//! A payload from a stranger is refused or read as something of exactly the
//! length asked for; a film the eye takes comes back bit for bit, and one it
//! does not take stays closed.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let [a, b, rest @ ..] = data else {
        return;
    };
    let want = usize::from(u16::from_le_bytes([*a, *b]));
    if let Some(out) = bud_mix::film::decode(rest, want, 1) {
        assert_eq!(out.len(), want);
    }
    let _ = bud_mix::film::read_piece(rest);
    let _ = bud_mix::film::write_piece(rest);
    if let Some(coded) = bud_mix::film::encode(rest, 1) {
        assert_eq!(
            bud_mix::film::decode(&coded, rest.len(), 1).as_deref(),
            Some(rest)
        );
    }
});
