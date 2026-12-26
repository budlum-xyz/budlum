#![no_main]

//! Edit list target: a list of another program becomes a record that reads
//! back, or is refused.

use bud_origin::import::{read, Known};
use bud_origin::record::{Place, Record, Source};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(list) = read(data) else { return };
    // An edit of hours is honest and has a row for every frame: under the
    // sanitizer one takes the budget of a thousand short ones.
    let seconds = |e: &bud_origin::import::Event| e.lasts.over / e.lasts.under;
    let long = list.events.iter().map(seconds).sum::<u64>() > 600;
    if long || list.events.len() > 64 {
        return;
    }
    let find = |name: &str| {
        Some(Known {
            source: Source {
                content_id: [name.len() as u8; 32],
                name: "clip".into(),
                place: Place::Own([0; 16]),
                rate: (30, 1),
                body: Vec::new(),
            },
            size: (64, 36),
            frames: 100_000,
            begins: 0,
        })
    };
    if let Ok(record) = list.record(find) {
        assert_eq!(Record::decode(&record.encode()), Ok(record));
    }
});
