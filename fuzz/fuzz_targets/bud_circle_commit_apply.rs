#![no_main]

//! Circle target: a record nobody of the circle made changes nothing on a
//! device, and a device and an invitation read from strange bytes are
//! refused.

use bud_circle::tree::{Joiner, Tree};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

static KEPT: OnceLock<Vec<u8>> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let kept = KEPT.get_or_init(|| {
        let (tree, _) = Tree::found().expect("a circle");
        tree.save().expect("a device keeps it").to_vec()
    });
    let mut tree = Tree::load(kept).expect("what it kept");
    let before = tree.epoch();
    assert!(tree.apply(data).is_err());
    assert_eq!(tree.epoch(), before);
    assert!(tree.is_in());
    let _ = Tree::load(data);
    let _ = Joiner::load(data);
});
