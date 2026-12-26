#![no_main]

use budlum_core::chain::snapshot::StateSnapshotV2;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = StateSnapshotV2::from_bytes(data);
});
