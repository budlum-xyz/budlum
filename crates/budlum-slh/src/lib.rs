//! SLH-DSA-SHAKE-256s (FIPS 205) over byte slices.
//!
//! `slh-dsa` is generic, so its code is compiled inside the crate that names
//! a parameter set, with that crate's optimisation. Inside the node a test
//! build spent 20 seconds on one signature, and a sanitizer build over five
//! minutes. This crate names the one set the node uses, so a profile can
//! optimise it alone.

use slh_dsa::{Shake256s, Signature, SigningKey, VerifyingKey};

/// The parameter `n`: the length of one hash value.
pub const N: usize = 32;

/// A seed: `sk_seed || sk_prf || pk_seed`.
pub const SEED_LEN: usize = 3 * N;

/// Why an operation did not run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlhError {
    /// The seed is not [`SEED_LEN`] bytes.
    SeedLength,
    /// The public key does not decode.
    MalformedPublicKey,
    /// The randomizer is not [`N`] bytes, or the context is too long.
    Signing,
}

fn key_from_seed(seed: &[u8]) -> Result<SigningKey<Shake256s>, SlhError> {
    if seed.len() != SEED_LEN {
        return Err(SlhError::SeedLength);
    }
    let (sk_seed, rest) = seed.split_at(N);
    let (sk_prf, pk_seed) = rest.split_at(N);
    Ok(SigningKey::slh_keygen_internal(sk_seed, sk_prf, pk_seed))
}

/// The encoded public key of `seed`.
///
/// # Errors
///
/// [`SlhError::SeedLength`].
pub fn public_key(seed: &[u8]) -> Result<Vec<u8>, SlhError> {
    let key = key_from_seed(seed)?;
    let public: &VerifyingKey<Shake256s> = key.as_ref();
    Ok(public.to_vec())
}

/// Signs `message` under `ctx`. `rnd` is the randomizer; without it the
/// signature is deterministic.
///
/// # Errors
///
/// [`SlhError::SeedLength`] and [`SlhError::Signing`].
pub fn sign(
    seed: &[u8],
    message: &[u8],
    ctx: &[u8],
    rnd: Option<&[u8]>,
) -> Result<Vec<u8>, SlhError> {
    if rnd.is_some_and(|r| r.len() != N) {
        return Err(SlhError::Signing);
    }
    key_from_seed(seed)?
        .try_sign_with_context(message, ctx, rnd)
        .map(|signature| signature.to_vec())
        .map_err(|_| SlhError::Signing)
}

/// Whether `signature` is one of `message` under `ctx` by `public_key`. A
/// signature that does not decode is a false one.
///
/// # Errors
///
/// [`SlhError::MalformedPublicKey`].
pub fn verify(
    public_key: &[u8],
    message: &[u8],
    ctx: &[u8],
    signature: &[u8],
) -> Result<bool, SlhError> {
    let key = VerifyingKey::<Shake256s>::try_from(public_key)
        .map_err(|_| SlhError::MalformedPublicKey)?;
    let Ok(signature) = Signature::<Shake256s>::try_from(signature) else {
        return Ok(false);
    };
    Ok(key
        .try_verify_with_context(message, ctx, &signature)
        .is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signature_holds_for_its_key_message_and_context_only() {
        let seed = [7; SEED_LEN];
        let key = public_key(&seed).unwrap();
        let mut signature = sign(&seed, b"message", b"ctx", None).unwrap();
        assert_eq!(verify(&key, b"message", b"ctx", &signature), Ok(true));
        assert_eq!(verify(&key, b"messagf", b"ctx", &signature), Ok(false));
        assert_eq!(verify(&key, b"message", b"cty", &signature), Ok(false));
        signature[9] ^= 1;
        assert_eq!(verify(&key, b"message", b"ctx", &signature), Ok(false));
        assert_eq!(verify(&key, b"message", b"ctx", b"short"), Ok(false));
        assert_eq!(
            verify(&key[1..], b"message", b"ctx", &signature),
            Err(SlhError::MalformedPublicKey)
        );
        assert_eq!(public_key(&seed[1..]), Err(SlhError::SeedLength));
        assert_eq!(
            sign(&seed, b"message", b"ctx", Some(&[1; 31])),
            Err(SlhError::Signing)
        );
    }
}
