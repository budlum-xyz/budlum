#![no_main]

//! Party wire robustness target.
//!
//! A request or an answer on `/budlum/bud/party/1` is untrusted bytes. The
//! decoders must refuse anything that is not one canonical message with a
//! typed error and never panic, and whatever they accept encodes back to
//! exactly the bytes it came from. An archive read from the same bytes must
//! refuse or parse without panicking.

use budlum_core::bud::party::archive::PartyArchive;
use budlum_core::bud::party::wire::{PartyRequest, PartyResponse};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(req) = PartyRequest::decode(data) {
        assert_eq!(req.encode(), data);
    }
    if let Ok(resp) = PartyResponse::decode(data) {
        assert_eq!(resp.encode(), data);
    }
    if let Ok(archive) = PartyArchive::read_from(&mut &data[..]) {
        let _ = archive.heads();
    }
});
