#![no_main]

//! Streaming text reader differential target.
//!
//! The streaming reader and the whole-text reader must accept exactly the
//! same texts, and rebuild the same object from the ones they accept. A
//! text is untrusted: neither may panic.

use budlum_core::bud::bof1::Object;
use budlum_core::bud::text::read_text_stream;
use budlum_core::bud::Meter;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let whole = Object::decode_text(text, &mut Meter::new(1 << 22, 1 << 14));
    let mut bytes = Vec::new();
    let stream = read_text_stream(data, &mut bytes, &mut Meter::new(1 << 22, 1 << 14));
    match (whole, stream) {
        (Ok(object), Ok(_)) => {
            assert_eq!(object.encode().expect("a decoded object encodes"), bytes);
        }
        (Err(_), Err(_)) => {}
        (whole, stream) => panic!(
            "the readers disagree: whole {:?}, stream {:?}",
            whole.is_ok(),
            stream.is_ok()
        ),
    }
});
