#![no_main]

//! Garden invite record robustness target.
//!
//! An invite record arrives in a link fragment or a QR from anyone. The
//! decoder must refuse anything that is not one bounded, shape-checked
//! record and never panic, and whatever it accepts encodes back to a record
//! that decodes to the same invite.

use budlum_core::garden::invite::GardenInvite;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(invite) = GardenInvite::from_record(text) {
        let record = invite.to_record();
        assert!(record.is_ok(), "an accepted invite encodes");
        if let Ok(record) = record {
            assert_eq!(GardenInvite::from_record(&record), Ok(invite));
        }
    }
});
