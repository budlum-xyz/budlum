//! A phone's one identity on every network it serves.
//!
//! A Garden phone has one wallet: 24 words, made without a password. The
//! key it signs blocks, invites and transactions with, on the testnet and in
//! every Garden, is derived from those words here, so the words alone bring
//! the phone back. The same key is safe on many chains because every
//! signature covers its chain id.

use zeroize::Zeroizing;

use crate::core::hash::hash_fields_bytes;
use crate::crypto::primitives::{BlsKeypair, CryptoError, KeyPair, ValidatorKeys};

const TAG_SIG: &[u8] = b"BDLM_GARDEN_PHONE_SIG_V1";
const TAG_LANE: &[u8] = b"BDLM_GARDEN_PHONE_LANE_V1";
const TAG_BLS_LOW: &[u8] = b"BDLM_GARDEN_PHONE_BLS_LO_V1";
const TAG_BLS_HIGH: &[u8] = b"BDLM_GARDEN_PHONE_BLS_HI_V1";

/// The validator keys of the phone whose wallet words are `words`.
///
/// # Errors
///
/// When a derived key is refused, which a well-formed hash does not produce.
pub fn phone_keys(words: &str) -> Result<ValidatorKeys, CryptoError> {
    let phrase = words.split_whitespace().collect::<Vec<_>>().join(" ");
    let sig_seed = Zeroizing::new(hash_fields_bytes(&[TAG_SIG, phrase.as_bytes()]));
    let lane_seed = Zeroizing::new(hash_fields_bytes(&[TAG_LANE, phrase.as_bytes()]));
    let mut bls_seed = Zeroizing::new([0u8; 64]);
    bls_seed[..32].copy_from_slice(&hash_fields_bytes(&[TAG_BLS_LOW, phrase.as_bytes()]));
    bls_seed[32..].copy_from_slice(&hash_fields_bytes(&[TAG_BLS_HIGH, phrase.as_bytes()]));
    Ok(ValidatorKeys {
        sig_key: KeyPair::from_seed(&sig_seed)?,
        lane_seed: Some(lane_seed),
        bls_key: Some(BlsKeypair::from_seed(&bls_seed)?),
    })
}

/// The phone's address: its signing public key.
///
/// # Errors
///
/// As [`phone_keys`].
pub fn phone_address(words: &str) -> Result<[u8; 32], CryptoError> {
    Ok(phone_keys(words)?.sig_key.public_key_bytes())
}
