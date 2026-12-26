#![no_main]

//! Voice message target: a message is refused or reads back to the same
//! bytes.

use bud_call::voice::VoiceMessage;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(message) = VoiceMessage::decode(data) {
        assert_eq!(message.encode(), data);
    }
});
