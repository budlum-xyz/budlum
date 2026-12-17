#![no_main]

//! APNG reader robustness target.
//!
//! An animated picture is untrusted bytes. The reader must refuse a bad
//! signature, chunk, CRC or picture with a typed error and never panic,
//! and no chunk past its ceiling is allocated.

use budlum_core::bud::qr::container::ApngReader;
use budlum_core::bud::Meter;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(mut reader) = ApngReader::new(data) else {
        return;
    };
    let mut meter = Meter::new(1 << 22, 1 << 14);
    for _ in 0..8 {
        match reader.next_frames(&mut meter) {
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }
});
