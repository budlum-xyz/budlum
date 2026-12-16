#![no_main]

//! Picture layout reader robustness target.
//!
//! A picture read off a file is untrusted bytes, and so is the layout its
//! chunk names. The reader must refuse a malformed picture or layout with a
//! typed error and never panic; memory stays bounded by the PNG side
//! ceiling. The input is read both as a picture and as a layout followed by
//! pixel bits drawn into a well-formed picture of that layout.

use budlum_core::bud::qr::layout::{read_png, OpticalLayout};
use budlum_core::bud::qr::png::{write_png, PngShape};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = read_png(data);
    let Some(head) = data.get(..6) else {
        return;
    };
    let mut chunk = [0u8; 6];
    chunk.copy_from_slice(head);
    chunk[0] = 1;
    let Ok(layout) = OpticalLayout::from_chunk(chunk) else {
        return;
    };
    let w = layout.width_px() as usize;
    let h = layout.height_px() as usize;
    let bits = data.get(6..).unwrap_or_default();
    let row = w.div_ceil(8);
    let mut raw = Vec::with_capacity(h * (row + 1));
    for y in 0..h {
        raw.push(0);
        for x in 0..row {
            let at = (y * row + x) % bits.len().max(1);
            raw.push(bits.get(at).copied().unwrap_or(0xff));
        }
    }
    let shape = PngShape {
        width: layout.width_px(),
        height: layout.height_px(),
        depth: 1,
        color: 0,
    };
    if let Ok(png) = write_png(&shape, None, Some(layout.to_chunk()), &raw) {
        let read = read_png(&png).expect("a well-formed picture of a valid layout reads");
        assert_eq!(read.slots.len(), layout.symbols());
    }
});
