#![no_main]

//! The photograph eye, reading and writing.
//!
//! A payload from a stranger is refused or read as something of exactly the
//! length asked for; a file the eye takes comes back bit for bit.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let [a, b, rest @ ..] = data else {
        return;
    };
    let want = usize::from(u16::from_le_bytes([*a, *b]));
    if let Some(out) = bud_mix::photo::decode(rest, want, 1) {
        assert_eq!(out.len(), want);
    }
    let _ = bud_mix::photo::read_band(rest);
    let _ = bud_mix::photo::write_band(rest);
    if let Some(coded) = bud_mix::photo::encode(rest, 1) {
        assert_eq!(
            bud_mix::photo::decode(&coded, rest.len(), 1).as_deref(),
            Some(rest)
        );
    }
});
