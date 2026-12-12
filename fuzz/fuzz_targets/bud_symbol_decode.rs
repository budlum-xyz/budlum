#![no_main]

//! RFC 6330 segment decoder robustness target.
//!
//! Symbols come from untrusted holders. The input is cut into a segment
//! length and a list of `(esi, symbol)` records; the decoder must refuse a
//! malformed symbol with a typed error and never panic, and a decoded segment
//! has exactly the declared length.
//!
//! The decoder takes only verified symbols. Every record is placed under a
//! symbol root built over the records themselves and verified through its
//! path, so the decoder sees exactly the bytes the fuzzer chose: a holder
//! that committed to garbage passes the path check and must still be
//! refused by the decoder.

use budlum_core::bud::custody::{symbol_leaf, symbol_root};
use budlum_core::bud::{
    prove_symbol_root_path, verify_proven, Meter, Profile, SegmentDecoder, Symbol,
};
use libfuzzer_sys::fuzz_target;

const P: Profile = Profile {
    id: 0,
    qr_version: 40,
    symbol_size: 32,
    fps: 10,
    k_max: 64,
};

fuzz_target!(|data: &[u8]| {
    let Some((head, mut rest)) = data.split_first_chunk::<2>() else {
        return;
    };
    let len = u64::from(u16::from_le_bytes(*head)) % (P.segment_bytes() + 2);
    let Ok(mut dec) = SegmentDecoder::new(0, len, &P) else {
        return;
    };
    let mut symbols = Vec::new();
    while let Some((hdr, tail)) = rest.split_first_chunk::<4>() {
        let esi = u32::from_le_bytes(*hdr) & 0x00ff_ffff;
        let size = usize::from(hdr[3] % 40);
        let take = size.min(tail.len());
        let (sym, next) = tail.split_at(take);
        rest = next;
        symbols.push(Symbol {
            segment: 0,
            esi,
            data: sym.to_vec(),
        });
    }
    let placed: Vec<(u32, [u8; 32])> = symbols
        .iter()
        .map(|s| (s.esi, symbol_leaf(&s.data)))
        .collect();
    let root = symbol_root(&placed);
    let count = placed.len() as u64;
    let mut meter = Meter::new(1 << 20, 1 << 12);
    for (position, symbol) in symbols.into_iter().enumerate() {
        let Some(path) = prove_symbol_root_path(&placed, position) else {
            continue;
        };
        let verified = verify_proven(symbol, &root, count, position as u64, &path)
            .expect("a symbol verifies under the root built over it");
        if let Ok(Some(bytes)) = dec.push(verified, &mut meter) {
            assert_eq!(bytes.len() as u64, len);
            break;
        }
    }
});
