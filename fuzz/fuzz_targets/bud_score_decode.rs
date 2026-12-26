#![no_main]

//! The sound record (KSC1) of an edit: one record has one spelling, and a
//! record that is read plays without a fall over sources that are silent.

use bud_origin::sound::Score;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(score) = Score::decode(data) {
        assert_eq!(score.encode(), data);
        let mut out = [[0i16; 2]; 256];
        score.play(0, &mut out, |_, _| Some([i16::MIN, i16::MAX]));
    }
});
