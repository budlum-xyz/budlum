//! Service keys: the stateless hash signature of everything that is neither a
//! consensus seal nor a transaction.
//!
//! A consensus seal is signed by the lane keys (BUDL on lane A, LMS on lane
//! B), a vote by BLS, a transaction by the account policy. What is left is a
//! small set of off-consensus statements: a validator operator raising its
//! custody quota, a storage validator attesting that a replacement object
//! decodes to the same content, an object owner consenting to a grant. Those
//! are signed here, with SLH-DSA-SHAKE-256s (FIPS 205): a hash-only scheme
//! with no state to keep, so the same key can sign any number of statements
//! across restarts without a leaf counter, and no lattice or curve assumption
//! enters. ML-DSA-87 never signs alone.
//!
//! A service key is derived from a 32-byte secret and a label, so one secret
//! can hold several unlinkable keys (one per sealed object, for example).

use zeroize::Zeroizing;

use super::pq::{self, PqError};
use super::scheme::{SchemeId, SchemeStatusRegistry};

/// The scheme every service key uses.
pub const SERVICE_SCHEME: SchemeId = SchemeId::SLH_DSA_SHAKE_256S;

/// Domain tag of the seed expansion.
const SEED_TAG: &[u8] = b"BDLM_SERVICE_KEY_SEED_V1";

/// A service signing key. The seed is wiped on drop.
pub struct ServiceKey {
    seed: Zeroizing<Vec<u8>>,
    public_key: Vec<u8>,
}

impl core::fmt::Debug for ServiceKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServiceKey")
            .field("public_key_len", &self.public_key.len())
            .finish_non_exhaustive()
    }
}

impl ServiceKey {
    /// Derive the key of `label` from `secret`.
    ///
    /// # Errors
    ///
    /// [`PqError`] when the scheme refuses the expanded seed.
    pub fn derive(secret: &[u8; 32], label: &[u8]) -> Result<Self, PqError> {
        let seed_len = pq::slh_dsa_seed_len(SERVICE_SCHEME)?;
        let label_len = u32::try_from(label.len()).map_err(|_| PqError::SeedLength {
            scheme: SERVICE_SCHEME,
            expected: seed_len,
            got: label.len(),
        })?;
        let mut seed = Zeroizing::new(vec![0u8; seed_len]);
        {
            use shake::{ExtendableOutput, Shake256, Update, XofReader};
            let mut xof = Shake256::default();
            xof.update(SEED_TAG);
            xof.update(&label_len.to_le_bytes());
            xof.update(label);
            xof.update(secret);
            xof.finalize_xof().read(&mut seed);
        }
        let public_key = pq::slh_dsa_public_key(SERVICE_SCHEME, &seed)?;
        Ok(Self { seed, public_key })
    }

    /// The encoded public key.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Sign `message` under `ctx`. Deterministic: the same statement always
    /// yields the same signature.
    ///
    /// # Errors
    ///
    /// [`PqError`] for an empty or too long context.
    pub fn sign(&self, ctx: &[u8], message: &[u8]) -> Result<Vec<u8>, PqError> {
        pq::slh_dsa_sign(SERVICE_SCHEME, &self.seed, message, ctx, None)
    }
}

/// Whether `public_key` has the shape of a service key.
///
/// # Errors
///
/// [`PqError::PublicKeyLength`] for a wrong length.
pub fn validate_public_key(public_key: &[u8]) -> Result<(), PqError> {
    pq::validate_public_key(SERVICE_SCHEME, public_key)
}

/// The signature length of a service key.
///
/// # Errors
///
/// [`PqError`] when the scheme has no fixed length.
pub fn signature_len() -> Result<usize, PqError> {
    pq::signature_len(SERVICE_SCHEME)
}

/// Verify a service signature under the scheme statuses of a chain.
///
/// # Errors
///
/// [`PqError`] when the scheme is not verifiable on this chain, a length is
/// wrong or the signature does not verify.
pub fn verify_in(
    registry: &SchemeStatusRegistry,
    public_key: &[u8],
    ctx: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), PqError> {
    pq::verify_in(
        registry,
        SERVICE_SCHEME,
        public_key,
        message,
        ctx,
        signature,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_service_key_signs_and_the_chain_verifies() {
        let key = ServiceKey::derive(&[7u8; 32], b"operator").unwrap();
        validate_public_key(key.public_key()).unwrap();
        let sig = key
            .sign(crate::crypto::ctx::VALIDATOR_V1, b"quota")
            .unwrap();
        assert_eq!(sig.len(), signature_len().unwrap());
        let registry = SchemeStatusRegistry::genesis();
        verify_in(
            &registry,
            key.public_key(),
            crate::crypto::ctx::VALIDATOR_V1,
            b"quota",
            &sig,
        )
        .unwrap();
        assert!(verify_in(
            &registry,
            key.public_key(),
            crate::crypto::ctx::STORAGE_V2,
            b"quota",
            &sig
        )
        .is_err());
        assert!(verify_in(
            &registry,
            key.public_key(),
            crate::crypto::ctx::VALIDATOR_V1,
            b"quota!",
            &sig
        )
        .is_err());
    }

    #[test]
    fn labels_give_unlinkable_keys() {
        let a = ServiceKey::derive(&[1u8; 32], b"object-a").unwrap();
        let b = ServiceKey::derive(&[1u8; 32], b"object-b").unwrap();
        let c = ServiceKey::derive(&[2u8; 32], b"object-a").unwrap();
        assert_ne!(a.public_key(), b.public_key());
        assert_ne!(a.public_key(), c.public_key());
    }
}
