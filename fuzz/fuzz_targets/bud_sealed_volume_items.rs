#![no_main]

//! Volume table target: a table of items is refused or reads back to the
//! same bytes, and every item in it has its place in the tree.

use budlum_core::bud::sealed_volume::{decode_items, encode_items, ItemTree};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(items) = decode_items(data) {
        assert_eq!(encode_items(&items), data);
        assert!(ItemTree::new(&[1; 32], &items).is_ok());
    }
});
