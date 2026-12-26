#![no_main]

//! Receipt robustness target: a receipt somebody shows is refused or reads
//! back to the same bytes, and checking it never panics.

use budlum_core::bud::lane::Receipt;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let (root, bytes) = data.split_at(data.len().min(32));
    if let Ok(receipt) = Receipt::decode(bytes) {
        assert_eq!(receipt.encode(), bytes);
        let root = <[u8; 32]>::try_from(root).unwrap_or_default();
        let _ = receipt.verify(1, &root);
    }
});
