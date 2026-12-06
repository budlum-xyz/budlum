#![no_main]

//! A0 codec robustness and round-trip target.
//!
//! A payload and its codec id come from untrusted holders: every decoder must
//! refuse with a typed error or return exactly the declared length, never
//! panic or grow past it. The same bytes then go through selection, and the
//! selected payload must decode back to them bit for bit (one content, one
//! decoding), including the base codecs against a base cut from the input.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 3 {
        return;
    }
    let codec = u16::from(data[0]) % (bud_codec::registry::MAX_ID + 1);
    let declared = u64::from(u16::from_le_bytes([data[1], data[2]]));
    let payload = &data[3..];
    if let Ok(out) = bud_codec::decode(codec, payload, declared) {
        assert_eq!(out.len() as u64, declared);
    }
    let len = payload.len() as u64;
    let selected = bud_codec::select(payload);
    assert_eq!(
        bud_codec::decode(selected.codec, &selected.payload, len).ok(),
        Some(payload.to_vec()),
        "the selected payload must decode back to the content"
    );
    let base = &payload[..payload.len() / 2];
    for codec in [10, 11] {
        if let Ok(p) = bud_codec::encode_with_base(codec, payload, base) {
            assert_eq!(
                bud_codec::decode_with_base(codec, &p, base, len).ok(),
                Some(payload.to_vec())
            );
        }
        let _ = bud_codec::decode_with_base(codec, payload, base, declared);
    }
});
