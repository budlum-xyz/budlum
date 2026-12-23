#![no_main]

//! BOF-1 text form parser robustness target.
//!
//! The text form travels through any text channel (a chat, a paste, the text
//! under an NFT), so the parser reads untrusted characters. It must refuse a
//! malformed text with a typed error and never panic, and a text it accepts
//! must be the one canonical text of its object: re-encoding gives back the
//! same characters, so one object has one text and one commitment.

use budlum_core::bud::text::{read_text_stream, write_text_stream};
use budlum_core::bud::{Meter, Object};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut bytes = Vec::new();
    if read_text_stream(data, &mut bytes, &mut Meter::new(1 << 22, 1 << 14)).is_ok() {
        Object::decode(&bytes, &mut Meter::new(1 << 22, 1 << 14))
            .expect("an accepted text rebuilds a well-formed object");
        let mut again = Vec::new();
        write_text_stream(&mut bytes.as_slice(), bytes.len() as u64, &mut again)
            .expect("an accepted object has a text form");
        assert_eq!(
            again,
            text.as_bytes(),
            "an accepted text is the canonical text"
        );
    }
});
