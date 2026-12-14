#![no_main]

//! Codec 28 robustness: a reference map comes from untrusted holders.
//!
//! The decoder must refuse with a typed error or rebuild exactly the
//! declared length from the copies and literals, never panic, never read a
//! base out of range and never write past the declared length. The bases
//! here are cut from the input itself.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let declared = u64::from(u16::from_le_bytes([data[0], data[1]]));
    let split = usize::from(data[2]) % data.len();
    let payload = &data[3..];
    let first = &data[..split];
    let second = &data[split..];
    if let Ok(out) = bud_codec::map::decode_map_in_memory(payload, &[first, second], declared) {
        assert_eq!(out.len() as u64, declared);
    }
    let _ = bud_codec::map_bases(payload);
    // The length a map tells without its bases is the length it decodes to.
    if let Ok(told) = bud_codec::map_content_len(payload) {
        if let Ok(out) = bud_codec::map::decode_map_in_memory(payload, &[first, second], told) {
            assert_eq!(out.len() as u64, told);
        }
    }
    // A map written from the input decodes back to what it describes.
    if let Ok(mut writer) = bud_codec::MapWriter::new(&[[0; 32]]) {
        let cut = first.len().min(64);
        if cut > 0 && writer.copy(0, 0, cut as u64, 0).is_ok() && writer.literal(payload).is_ok() {
            if let Ok((map, len)) = writer.finish() {
                let mut expected = first[..cut].to_vec();
                expected.extend_from_slice(payload);
                assert_eq!(
                    bud_codec::map::decode_map_in_memory(&map, &[first], len).ok(),
                    Some(expected)
                );
            }
        }
    }
});
