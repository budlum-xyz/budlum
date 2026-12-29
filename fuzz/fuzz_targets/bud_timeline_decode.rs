#![no_main]

//! The timeline (KZC1) and light (KIK1) records of an edit: one record has
//! one spelling, and nobody's bytes are refused without a fall.

use bud_origin::light::Light;
use bud_origin::Timeline;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(timeline) = Timeline::decode(data) {
        assert_eq!(timeline.encode(), data);
    }
    if let Ok(light) = Light::decode(data) {
        assert_eq!(light.encode(), data);
    }
});
