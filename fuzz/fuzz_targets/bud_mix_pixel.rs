#![no_main]

//! The pixel eye: pixels of every shape come back, and differences nobody
//! wrote are refused or read as something.

use bud_mix::pixel::{read, write, Shape};
use libfuzzer_sys::fuzz_target;

const SCENE: usize = 2_911;

fuzz_target!(|data: &[u8]| {
    let [channels, columns, offset, phase, rest @ ..] = data else {
        return;
    };
    let channels = 1 + usize::from(channels % 4);
    let columns = 1 + usize::from(*columns);
    let shape = Shape {
        offset: usize::from(offset % 32),
        row: channels * columns,
        channels,
        phase: usize::from(*phase) % columns * channels,
    };
    let _ = read(rest, rest.len() * 4, shape, SCENE);
    let written = write(rest, shape, SCENE);
    let back = read(&written.differences, rest.len(), shape, SCENE);
    assert_eq!(back.map(|b| b.lane).as_deref(), Some(rest));
});
