#![no_main]

//! A photo of anything: the readers of glyph pictures and of a reference
//! session give frames or an error, never a panic. That a spoiled picture of
//! their own still reads is a test of `bud-camera`: one takes seconds here.

use bud_camera::glyph::{read, CANDIDATES};
use bud_camera::session::{Receiver, Session};
use bud_camera::Picture;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&[kind, width], pixels)) = data.split_first_chunk::<2>() else {
        return;
    };
    let width = usize::from(width) + 1;
    let rgb: Vec<[u8; 3]> = pixels.chunks_exact(3).map(|c| [c[0], c[1], c[2]]).collect();
    let photo = Picture {
        width,
        height: rgb.len() / width,
        rgb: rgb[..rgb.len() / width * width].to_vec(),
    };
    let (_, profile) = CANDIDATES[usize::from(kind) % CANDIDATES.len()];
    let _ = read(&profile, &photo);
    let session = Session {
        cell_px: 8,
        ..Session::new(u64::from(kind))
    };
    let mut receiver = Receiver::new(session).unwrap();
    let _ = receiver.see(&photo);
});
