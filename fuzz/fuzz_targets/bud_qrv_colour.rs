#![no_main]

//! A coloured scene: nobody's cells are refused or read, and payloads drawn
//! over each other come back in the order the machine keeps.

use bud_qrv::colour::{Line, LINES};
use bud_qrv::qr::Layouts;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let [which, version, size, rest @ ..] = data else {
        return;
    };
    let Some(line) = Line::new(LINES[usize::from(*which) % LINES.len()]) else {
        return;
    };
    let mut layouts = Layouts::default();
    let side = 21 + 4 * usize::from(version % 6);
    let mut cells = vec![255u8; side * side * 4];
    for (cell, &value) in cells.iter_mut().zip(rest) {
        *cell = value;
    }
    let _ = line.read(side, &cells, &mut layouts);

    let size = 1 + usize::from(size % 64);
    let payloads: Vec<&[u8]> = rest.chunks(size).take(line.count()).collect();
    if payloads.is_empty() {
        return;
    }
    if let Ok((side, drawn)) = line.draw(&payloads, &mut layouts) {
        let (back, repaired) = line
            .read(side, &drawn, &mut layouts)
            .expect("a drawn scene reads");
        assert_eq!(repaired, 0);
        assert_eq!(back.len(), payloads.len());
        for (b, p) in back.iter().zip(&payloads) {
            assert_eq!(b, p);
        }
    }
});
