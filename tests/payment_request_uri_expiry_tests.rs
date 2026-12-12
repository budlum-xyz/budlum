//! A canonical payment request URI encodes the same bytes on every surface
//! and is refused once its deadline has passed.

use budlum_core::unification::payment_router::{PaymentError, UniversalPaymentRequestUri};

fn must<T, E: std::fmt::Debug>(res: Result<T, E>, msg: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{msg}: {e:?}"),
    }
}

#[test]
fn canonical_payment_uri_is_byte_identical_across_surfaces_and_checks_expiry() {
    let terminal_req = UniversalPaymentRequestUri {
        version: 1,
        recipient: [0xA1; 32],
        target_domain: 42,
        target_asset_id: [0xB2; 32],
        target_amount: 125_000,
        invoice_digest: [0xC3; 32],
        deadline_unix_secs: 1_900_000_000,
        callback_ref: Some(String::from("order-2026-001")),
    };
    let website_req = terminal_req.clone();
    let invoice_req = terminal_req.clone();

    let uri_terminal = must(terminal_req.encode_canonical(), "encode terminal");
    let uri_website = must(website_req.encode_canonical(), "encode website");
    let uri_invoice = must(invoice_req.encode_canonical(), "encode invoice");

    assert_eq!(uri_terminal, uri_website);
    assert_eq!(uri_website, uri_invoice);
    assert_eq!(terminal_req.request_digest(), website_req.request_digest());

    // Wallet decodes the canonical URI and validates active deadline.
    let decoded = must(
        UniversalPaymentRequestUri::decode_canonical(&uri_terminal),
        "decode canonical URI",
    );
    assert_eq!(decoded, terminal_req);
    must(
        decoded.validate_not_expired(1_899_999_999),
        "active request accepted",
    );
    assert!(matches!(
        decoded.validate_not_expired(1_900_000_001),
        Err(PaymentError::Expired { .. })
    ));

    // Zero invoice digest or zero deadline is refused fail-closed.
    let zero_invoice = UniversalPaymentRequestUri {
        invoice_digest: [0u8; 32],
        ..terminal_req.clone()
    };
    assert!(zero_invoice.validate_not_expired(100).is_err());

    let zero_deadline = UniversalPaymentRequestUri {
        deadline_unix_secs: 0,
        ..terminal_req
    };
    assert!(zero_deadline.validate_not_expired(0).is_err());

    // Non-canonical parameter ordering or duplicate keys fail closed.
    let swapped = uri_terminal.replace("amount=125000&asset=", "asset=b2&amount=125000&extra=");
    assert!(UniversalPaymentRequestUri::decode_canonical(&swapped).is_err());
}
