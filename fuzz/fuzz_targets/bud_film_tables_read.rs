#![no_main]

//! Film target: the tables of an MP4 or MOV read or are refused, and a cut
//! of what reads is a film again.

use bud_origin::mp4::{join, read};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(film) = read(data) else { return };
    let frames = film.video.frames().min(1 << 16) as u32;
    if let Ok(out) = join(&[data], &[(0, frames / 3, frames / 2)]) {
        read(&out).expect("what was written reads");
    }
});
