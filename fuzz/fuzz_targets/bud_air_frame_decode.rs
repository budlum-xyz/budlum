#![no_main]

//! A stranger's screen: any code is taken in or refused, by the receiver of
//! an offer and by its sender.

use bud_circle::memory::Lines;
use bud_sync::air::{Offer, Receiver, Sender};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&n, rest)) = data.split_first() else {
        return;
    };
    let (offer, codes) = rest.split_at(rest.len().min(usize::from(n) * 8));
    if let Ok(offer) = Offer::decode(offer) {
        assert_eq!(Offer::decode(&offer.encode()), Ok(offer));
    }
    if let Ok(mut receiver) = Receiver::new(offer, |_| None) {
        for code in codes.chunks(200) {
            let _ = receiver.see(code, &Lines);
        }
    }
    let film = vec![7; 500];
    let mut sender = Sender::new([0; 5], ("a", "b"), [0; 32], film, vec![], 64).unwrap();
    let _ = sender.hear(codes);
    let _ = sender.show();
});
