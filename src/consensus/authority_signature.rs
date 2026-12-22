//! The authority signatures of a proof-of-authority domain.
//!
//! A `PoA` authority signs with its fixed Ed25519 and ML-DSA-87 pair
//! (`crate::crypto::authority`), and its address stays its Ed25519 public
//! key: a signature is accepted only when the Ed25519 half of the signing key
//! is the signer's address, so a valid signature by some other key never
//! stands in for the authority. The `PoA` context (`BDLM/POA/V2`) binds the
//! purpose, so a signature made for anything else is no `PoA` signature.

use crate::crypto::authority::{
    verify_in, AuthorityError, AuthorityKeypair, AuthorityPublicKey, AuthoritySignature,
};
use crate::crypto::ctx;
use crate::crypto::scheme::SchemeStatusRegistry;

/// This type is exposed for callers of `verify_poa`, which returns it.
///
/// Why an authority signature was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthoritySignatureError {
    /// The public key or signature bytes do not decode.
    Malformed(String),
    /// The Ed25519 half of the key is not the signer's address.
    WrongSigner,
    /// A half of the signature failed.
    Rejected(String),
}

impl From<AuthorityError> for AuthoritySignatureError {
    fn from(error: AuthorityError) -> Self {
        Self::Rejected(error.to_string())
    }
}

/// Signs a `PoA` proposal digest under the `PoA` context, with the halves
/// whose scheme lives in `registry`: the verifier refuses a signature whose
/// dead half carries bytes.
///
/// # Errors
///
/// [`AuthorityError`] when a half fails to sign or both are dead.
pub fn sign_poa(
    registry: &SchemeStatusRegistry,
    keypair: &AuthorityKeypair,
    digest: &[u8; 32],
    rnd: &[u8; 32],
) -> Result<Vec<u8>, AuthorityError> {
    Ok(keypair
        .sign_in(registry, ctx::POA_V2, digest, rnd)?
        .encode())
}

/// Verifies a `PoA` signature against the signer's Ed25519 address.
///
/// # Errors
///
/// [`AuthoritySignatureError`] for undecodable bytes, an Ed25519 half that is
/// not `signer`, or a failed half.
pub fn verify_poa(
    registry: &SchemeStatusRegistry,
    signer: &[u8; 32],
    public_key: &[u8],
    digest: &[u8; 32],
    signature: &[u8],
) -> Result<(), AuthoritySignatureError> {
    let public = AuthorityPublicKey::decode(public_key)
        .map_err(|e| AuthoritySignatureError::Malformed(e.to_string()))?;
    if &public.ed != signer {
        return Err(AuthoritySignatureError::WrongSigner);
    }
    let signature = AuthoritySignature::decode(signature)
        .map_err(|e| AuthoritySignatureError::Malformed(e.to_string()))?;
    verify_in(registry, &public, ctx::POA_V2, digest, &signature)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keypair(tag: u8) -> AuthorityKeypair {
        AuthorityKeypair::from_seeds(&[tag; 32], &[tag + 1; 32]).expect("authority keypair")
    }

    #[test]
    fn a_poa_signature_verifies_only_for_its_signer() {
        let kp = keypair(1);
        let registry = SchemeStatusRegistry::genesis();
        let digest = [9u8; 32];
        let signature = sign_poa(&registry, &kp, &digest, &[0; 32]).unwrap();
        let public = kp.public_key().encode();
        let signer = kp.public_key().ed;
        assert!(verify_poa(&registry, &signer, &public, &digest, &signature).is_ok());
        assert_eq!(
            verify_poa(&registry, &[0u8; 32], &public, &digest, &signature),
            Err(AuthoritySignatureError::WrongSigner)
        );
        assert!(matches!(
            verify_poa(&registry, &signer, &public, &[8u8; 32], &signature),
            Err(AuthoritySignatureError::Rejected(_))
        ));
        assert!(matches!(
            verify_poa(&registry, &signer, &public[1..], &digest, &signature),
            Err(AuthoritySignatureError::Malformed(_))
        ));
        let other = keypair(3);
        let foreign = sign_poa(&registry, &other, &digest, &[0; 32]).unwrap();
        assert!(verify_poa(&registry, &signer, &public, &digest, &foreign).is_err());
    }

    #[test]
    fn a_poa_signature_is_refused_when_ml_dsa_is_disabled() {
        use crate::crypto::scheme::{SchemeId, SchemeStatus, TransitionSource};
        let kp = keypair(5);
        let mut registry = SchemeStatusRegistry::genesis();
        let digest = [1u8; 32];
        let signature = sign_poa(&registry, &kp, &digest, &[0; 32]).unwrap();
        let public = kp.public_key().encode();
        let signer = kp.public_key().ed;
        assert!(verify_poa(&registry, &signer, &public, &digest, &signature).is_ok());
        for to in [SchemeStatus::Deprecated, SchemeStatus::Disabled] {
            registry
                .transition_scheme(SchemeId::ML_DSA_87, to, TransitionSource::CanaryAlarm)
                .unwrap();
        }
        assert!(verify_poa(&registry, &signer, &public, &digest, &signature).is_err());
    }
}
