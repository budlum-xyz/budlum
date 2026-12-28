#![no_main]

//! Import target: the small files beside the pictures of another service's
//! archive. Any bytes give a date and a place inside their bounds or
//! nothing.

use bud_sync::import::{beside, details, sidecar};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some((_, about)) = sidecar(data) {
        if let Some((lat, lon)) = about.place {
            assert!(lat.abs() <= 90_000_000 && lon.abs() <= 180_000_000);
        }
    }
    let text = String::from_utf8_lossy(data);
    let _ = details(&text);
    let _ = beside(&text);
});
