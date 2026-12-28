#![no_main]

//! Letters that stand for bytes: whatever was read writes itself again.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some((bytes, way)) = bud_qrv::letters::read(data) {
        assert_eq!(bud_qrv::letters::write(&bytes, way), data);
    }
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(object) = bud_qrv::text::read(text) {
            let short = bud_qrv::text::write(&object);
            assert_eq!(bud_qrv::text::read(&short).as_deref(), Ok(&object[..]));
        }
    }
});
