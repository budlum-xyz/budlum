#![no_main]

//! Envelope target: an envelope opens to what was put in, and bytes nobody
//! sealed do not open.

use budlum_core::bud::mailbox::{is_envelope, BoxKey};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((day, message)) = data.split_first_chunk::<8>() else {
        return;
    };
    let day = u64::from_le_bytes(*day);
    let key = BoxKey([3; 32]);
    assert!(key.open(day, message).is_err());
    if let Ok(envelope) = key.seal(day, message) {
        assert!(is_envelope(&envelope));
        assert_eq!(key.open(day, &envelope).as_deref(), Ok(message));
        assert!(key.open(day ^ 1, &envelope).is_err());
    }
});
