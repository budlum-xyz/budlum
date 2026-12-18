#![no_main]

//! Body: `budlum_core::security::fuzz_entry::external_adapter_verify`, which the committed
//! seeds also replay on the stable toolchain in
//! `src/tests/fuzz_entry_seeds.rs`.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    budlum_core::security::fuzz_entry::external_adapter_verify(data);
});
