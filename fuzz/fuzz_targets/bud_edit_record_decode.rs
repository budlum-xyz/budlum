#![no_main]

//! Edit record target: the bytes of a record name one record only.

use bud_origin::record::{read_stamp, Record};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(record) = Record::decode(data) {
        let _ = (record.cuts(), record.lineage());
        assert_eq!(Record::decode(&record.encode()), Ok(record));
    }
    let _ = read_stamp(data);
});
