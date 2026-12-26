#![no_main]

//! Recovery sheet target: bytes that no person sealed open to no root. The
//! passphrase is only stretched for a page that looks like a sheet.

use bud_circle::recovery::open_sheet;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert!(open_sheet(data, "correct horse battery").is_none());
});
