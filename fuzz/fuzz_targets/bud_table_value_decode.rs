#![no_main]

//! A value of a collection: any bytes are refused or make a table whose copy
//! and whose next whole value both read back as the same table.

use budlum_core::bud::table::{Members, Shape, Table};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let id = [9; 32];
    for shape in [Shape::KeyValue, Shape::Rows] {
        let mut table = Table::new(id, shape);
        if table.apply([1; 32], data).is_ok() {
            assert_eq!(Table::kept(id, &table.keep()), Some(table.clone()));
            let next = table.next(&[]).unwrap();
            let mut moved = table.clone();
            moved.apply([2; 32], &next).unwrap();
            assert_eq!(moved.rows(), table.rows());
            assert!(moved.scan(b"").eq(table.scan(b"")));
        }
    }
    let _ = Table::kept(id, data);
    if let Ok(members) = Members::decode(data) {
        assert_eq!(Members::decode(&members.encode()).as_ref(), Ok(&members));
    }
});
