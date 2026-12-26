#![no_main]

//! A `BQV3` object nobody wrote: the cover, the map and the lanes.
//!
//! An opened package is not packed again here: the third-party deflate
//! corrector may fall or ask for any amount of memory on a broken note, which
//! is why the node links none of this and a client opens objects in a process
//! of its own. The eyes under a package have targets of their own.

use bud_qrv::machine::Blind;
use bud_qrv::video::Object;
use libfuzzer_sys::fuzz_target;

/// What one run may show; an honest object of a run's size shows less.
const MOST_SHOWN: u64 = 1 << 20;

fuzz_target!(|data: &[u8]| {
    let Ok(mut object) = Object::from_bytes(data) else {
        return;
    };
    // One content has one cover.
    assert_eq!(object.to_bytes(), data);
    if object.opened || object.shown > MOST_SHOWN || !object.references.is_empty() {
        return;
    }
    if let Ok(content) = object.open(&[], &mut Blind) {
        assert_eq!(content.len() as u64, object.len);
    }
});
