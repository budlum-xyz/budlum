#![no_main]

//! Frame stream reader robustness target.
//!
//! A frame stream file is untrusted bytes. The reader must refuse a bad
//! header or record with a typed error and never panic, read no record
//! longer than one frame of the header's symbol size, and every frame it
//! hands out must be a frame of that size.

use budlum_core::bud::qr::container::FrameStreamReader;
use budlum_core::bud::Meter;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(mut reader) = FrameStreamReader::new(data) else {
        return;
    };
    let symbol_size = usize::from(reader.header().symbol_size);
    let mut meter = Meter::new(1 << 22, 1 << 14);
    while let Ok(Some(frame)) = reader.next_frame(&mut meter) {
        assert_eq!(frame.data.len(), symbol_size);
    }
});
