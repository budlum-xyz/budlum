#![no_main]

//! The B94 armor of an object: any text is refused or gives an object whose
//! own text gives it back; any bytes come back from their long text.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(object) = bud_qrv::text::read(text) {
            assert_eq!(
                bud_qrv::text::read(&bud_qrv::text::write(&object)).as_deref(),
                Ok(&object[..])
            );
        }
    }
    let long = bud_qrv::text::write_long(data);
    assert_eq!(bud_qrv::text::read(&long).as_deref(), Ok(data));
});
