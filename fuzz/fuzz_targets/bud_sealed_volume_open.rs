#![no_main]

//! Sealed volume target: an object of a volume's length that nobody sealed
//! never opens, and one that was sealed gives its frame back.

use budlum_core::bud::content_id::ContentKey;
use budlum_core::bud::sealed_volume::{open, seal, Class, Frame};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let key = ContentKey([7; 32]);
    let _ = open(data, &key);
    let mut object = data.to_vec();
    object.resize(Class::S.object_len(), 0);
    assert!(open(&object, &key).is_err());
    if let Ok((frame, used)) = Frame::decode(data) {
        assert_eq!(frame.encode(), data[..used]);
        if let Ok(object) = seal(Class::S, &data[..used], &key, &[3; 32]) {
            assert_eq!(open(&object, &key).as_ref(), Ok(&frame));
        }
    }
});
