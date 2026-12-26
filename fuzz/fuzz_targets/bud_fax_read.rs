#![no_main]

//! A scanned page nobody scanned: a stream opens and closes to itself or
//! stays closed, and an opened page nobody opened is refused.

use bud_qrv::fax;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((head, rest)) = data.split_first_chunk::<2>() else {
        return;
    };
    let width = u32::from(u16::from_le_bytes(*head));
    if let Some(shown) = fax::open(rest, width) {
        assert_eq!(fax::close(&shown, rest.len() as u64).as_deref(), Some(rest));
    }
    let _ = fax::close(data, data.len() as u64);
    for (from, used, width) in fax::places(rest) {
        let _ = fax::read(&rest[from..from + used], width);
    }
});
