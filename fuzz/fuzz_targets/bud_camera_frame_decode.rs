#![no_main]

//! A photo of anything: the readers of glyph pictures and of a reference
//! session give frames or an error, never a panic, and a picture they wrote
//! themselves still reads after a few pixels were spoiled.

use bud_camera::glyph::{draw, read, CANDIDATES};
use bud_camera::session::{Receiver, Seen, Session};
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
    if kind == 0 {
        let frame = vec![data.iter().fold(7, |a, b| a ^ b); 700];
        let mut picture = draw(&CANDIDATES[2].1, std::slice::from_ref(&frame)).unwrap();
        for at in pixels.chunks_exact(3).take(16) {
            let at = usize::from(at[0]) * 3 * picture.width + usize::from(at[1]) * 4;
            picture.rgb[at + 200 * picture.width] = [at as u8; 3];
        }
        assert_eq!(
            read(&CANDIDATES[2].1, &picture).unwrap().frames,
            std::slice::from_ref(&frame)
        );
        let scene = session.data(std::slice::from_ref(&frame)).unwrap();
        assert!(matches!(receiver.see(&scene), Ok(Seen::Frames(f, _)) if f == [frame]));
    }
});
