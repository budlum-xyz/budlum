#![no_main]

//! Relayed question target: what comes over `/budlum/bud/relayed/1` is
//! refused or reads back to the same bytes, and a sealed question a node
//! cannot open is no more than refused.

use budlum_core::bud::relayed::hear;
use budlum_core::crypto::hpke::HpkeKeyPair;
use budlum_core::network::relayed_io::{RelayedRequest, RelayedResponse};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

static KEYS: OnceLock<HpkeKeyPair> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    if let Some(request) = RelayedRequest::decode(data) {
        assert_eq!(request.encode(), data);
    }
    let _ = RelayedResponse::decode(data);
    let keys = KEYS.get_or_init(|| HpkeKeyPair::from_seed(&[7; 32]).expect("a seed"));
    let _ = hear(keys, data);
});
