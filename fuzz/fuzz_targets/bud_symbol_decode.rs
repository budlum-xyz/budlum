#![no_main]

//! RFC 6330 segment decoder robustness target.
//!
//! Symbols come from untrusted holders. The input is cut into a segment
//! length and a list of `(esi, symbol)` records; the decoder must refuse a
//! malformed symbol with a typed error and never panic, and a decoded segment
//! has exactly the declared length.
//!
//! The records go through the same recovery a node runs on what holders
//! return (`verify_segment`), with every symbol root accepted, so the
//! decoder sees exactly the bytes the fuzzer chose: a holder that
//! committed to garbage must still be refused by the decoder, never
//! answered with a segment of another length.

use budlum_core::bud::{verify_segment, Profile, Symbol};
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
    let space = u32::try_from(symbols.len()).unwrap_or(u32::MAX);
    if let Some(recovered) = verify_segment(0, len, &P, space, &|_| true, &symbols) {
        assert_eq!(recovered.bytes().len() as u64, len);
        assert_eq!(recovered.segment(), 0);
        let confirmed = recovered.confirm(symbols.iter());
        assert!(confirmed.len() <= symbols.len());
    }
});
