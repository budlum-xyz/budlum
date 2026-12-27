#![no_main]

//! Live wire robustness target: a request, an answer or a slice another node
//! sent is refused or reads back to the same bytes, and never panics.

use budlum_core::bud::live::read_slice;
use budlum_core::bud::live_broadcast::{LiveRequest, LiveResponse};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(ask) = LiveRequest::decode(data) {
        assert_eq!(ask.encode(), data);
    }
    if let Some(answer) = LiveResponse::decode(data) {
        assert_eq!(answer.encode(), data);
    }
    if let Ok(slice) = read_slice(data) {
        assert_eq!(slice.object.encode().unwrap(), data);
        let _ = slice.object.public_content();
    }
});
