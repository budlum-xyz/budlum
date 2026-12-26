#![no_main]

//! Call target: a unit or a relay's order reads back to the same bytes, a
//! packet nobody sealed does not open, and packets of a frame that came
//! broken join to a frame or to nothing.

use bud_call::wire::{Line, Unit};
use budlum_core::bud::call::{join_video, CallStream};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(unit) = Unit::decode(data) {
        assert_eq!(unit.encode(), data);
        let _ = join_video(&unit.packets);
    }
    if let Ok(order) = Line::decode(data) {
        assert_eq!(order.encode(), data);
    }
    assert!(CallStream::new(&[1; 32], &[2; 32], 0).open(data).is_err());
    let packets: Vec<Vec<u8>> = data.chunks(1_171).map(<[u8]>::to_vec).collect();
    let _ = join_video(&packets);
});
