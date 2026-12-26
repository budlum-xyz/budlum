//! What a device keeps, sealed under a key of its own.

use bud_core::hash::hash_fields_bytes;
use bud_core::sealed_volume::Hash;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

const KEEP_TAG: &[u8] = b"BDLM_CIRCLE_KEEP_V1";
const NONCE: usize = 24;

fn cipher(key: &Hash, what: &[u8]) -> XChaCha20Poly1305 {
    let key = Zeroizing::new(hash_fields_bytes(&[KEEP_TAG, key, what]));
    XChaCha20Poly1305::new((&*key).into())
}

/// Seals `plain`, which is a `what`.
#[must_use]
pub fn lock(key: &Hash, what: &[u8], plain: &[u8]) -> Option<Vec<u8>> {
    let nonce: [u8; NONCE] = rand::random();
    let payload = Payload {
        msg: plain,
        aad: what,
    };
    let sealed = cipher(key, what)
        .encrypt(&XNonce::from(nonce), payload)
        .ok()?;
    Some([&nonce[..], &sealed].concat())
}

/// Opens what [`lock`] sealed.
#[must_use]
pub fn unlock(key: &Hash, what: &[u8], bytes: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (nonce, sealed) = bytes.split_first_chunk::<NONCE>()?;
    let payload = Payload {
        msg: sealed,
        aad: what,
    };
    cipher(key, what)
        .decrypt(&XNonce::from(*nonce), payload)
        .ok()
        .map(Zeroizing::new)
}
