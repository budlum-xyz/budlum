#![no_main]

//! Streaming text reader differential target.
//!
//! The streaming reader must give the same answer however its input
//! arrives: read from one slice, or one byte at a time through a reader
//! that never holds more than a byte of it. It must accept exactly the
//! same texts both ways and rebuild the same object bytes from the ones it
//! accepts. A text is untrusted: neither read may panic.

use std::io::BufReader;

use budlum_core::bud::text::read_text_stream;
use budlum_core::bud::Meter;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut whole = Vec::new();
    let at_once = read_text_stream(data, &mut whole, &mut Meter::new(1 << 22, 1 << 14));
    let mut trickled = Vec::new();
    let by_byte = read_text_stream(
        BufReader::with_capacity(1, data),
        &mut trickled,
        &mut Meter::new(1 << 22, 1 << 14),
    );
    match (at_once, by_byte) {
        (Ok(_), Ok(_)) => assert_eq!(whole, trickled),
        (Err(_), Err(_)) => {}
        (a, b) => panic!(
            "the reads disagree: at once {:?}, byte by byte {:?}",
            a.is_ok(),
            b.is_ok()
        ),
    }
});
