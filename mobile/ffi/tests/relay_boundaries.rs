//! Boundary checks of `budlum-mobile-ffi`: `MobileNode::new` refuses an
//! empty relay multiaddr and more than 64 relays, and repeated
//! `MobileNode::resume` calls queue one resume duty.

use budlum_mobile_ffi::{MobileNode, PhoneClass, Relay};

#[test]
fn ffi_mobile_node_validates_relays_and_deduplicates_resume_duties() {
    let bad_relay = Relay {
        multiaddr: String::new(),
        capacity_kbps: 100,
    };
    assert!(
        MobileNode::new(vec![7; 32], PhoneClass::Mobile, vec![bad_relay], 1 << 36).is_err(),
        "empty relay multiaddr must be refused"
    );

    let too_many: Vec<Relay> = (0..65)
        .map(|i| Relay {
            multiaddr: format!("/ip4/192.0.2.{}/tcp/4001", i + 1),
            capacity_kbps: 100,
        })
        .collect();
    assert!(
        MobileNode::new(vec![7; 32], PhoneClass::Mobile, too_many, 1 << 36).is_err(),
        "more than 64 relays must be refused"
    );

    let ok_relay = Relay {
        multiaddr: "/ip4/192.0.2.1/tcp/4001".into(),
        capacity_kbps: 1_000,
    };
    let node = MobileNode::new(vec![7; 32], PhoneClass::Mobile, vec![ok_relay], 1 << 36)
        .expect("valid node");
    node.resume();
    node.resume();
    node.resume();
    assert_eq!(
        node.pending_duties(),
        1,
        "repeated resume() calls must deduplicate rather than flooding the outbox"
    );
}
