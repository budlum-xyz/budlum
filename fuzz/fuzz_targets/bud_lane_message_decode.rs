#![no_main]

//! Lane message robustness target: a message, a gossip list or a block's
//! section is refused or reads back to the same bytes, and never panics.

use budlum_core::bud::lane::{whole_list, write_list, LaneSection, Message};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(message) = Message::decode(data) {
        assert_eq!(message.encode(), data);
        let _ = message.leaf();
    }
    if let Ok(list) = whole_list(data) {
        assert_eq!(write_list(&list), data);
    }
    if let Ok(section) = LaneSection::from_wire(data) {
        assert_eq!(section.to_wire(), data);
        let _ = section.check_shape();
    }
});
