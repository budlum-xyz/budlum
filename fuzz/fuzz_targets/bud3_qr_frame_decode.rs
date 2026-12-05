#![no_main]

//! Self-describing frame decoder robustness target.
//!
//! A frame read off a screen or a stream is untrusted bytes. The decoder must
//! refuse a malformed frame with a typed error and never panic, and a frame it
//! accepts must re-encode to exactly the bytes it was read from, so a frame
//! has one wire form and its digest cannot be split by a second spelling.

use budlum_core::storage::bud3::frame::Bud3Frame;
use budlum_core::storage::bud3::Meter;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut meter = Meter::new(1 << 20, 1 << 12);
    if let Ok(frame) = Bud3Frame::decode_wire(data, &mut meter) {
        let wire = frame.encode_wire();
        assert_eq!(wire.as_slice(), data, "an accepted frame has one wire form");
        let mut again = Meter::new(1 << 20, 1 << 12);
        let reparsed = Bud3Frame::decode_wire(&wire, &mut again).expect("re-encoded frame parses");
        assert_eq!(reparsed.digest(), frame.digest());
    }
});
