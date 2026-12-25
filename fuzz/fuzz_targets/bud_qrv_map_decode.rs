#![no_main]

//! The map of a `BQV3` object: a map that is read has one spelling, reaches
//! nothing that does not stand yet, and joins to exactly the length it says.

use bud_qrv::map::Map;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let [shown, cut, rest @ ..] = data else {
        return;
    };
    let shown = u64::from(*shown) * 64;
    let (reference, coded) = rest.split_at(usize::from(*cut).min(rest.len()));
    let mut left = coded;
    let Some(map) = Map::from_bytes(&mut left, 1, shown) else {
        return;
    };
    let read = coded.len() - left.len();
    assert_eq!(map.to_bytes(1), &coded[..read]);
    let new = shown.saturating_sub(map.copied());
    let _ = map.turns(&[reference], new);
    let fresh = vec![7u8; usize::try_from(new).unwrap_or(0)];
    if let Some(content) = map.join(&fresh, &[reference], shown) {
        assert_eq!(content.len() as u64, shown);
    }
});
