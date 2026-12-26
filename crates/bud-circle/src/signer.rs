//! The key a device signs its messages of the tree with.

use openmls_libcrux_crypto::Provider;
use openmls_traits::crypto::OpenMlsCrypto as _;
use openmls_traits::signatures::{Signer, SignerError};
use openmls_traits::types::{CryptoError, SignatureScheme};
use openmls_traits::OpenMlsProvider as _;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// An Ed25519 key pair.
#[derive(Serialize, Deserialize)]
pub struct DeviceKey {
    secret: Zeroizing<Vec<u8>>,
    public: Vec<u8>,
}

impl DeviceKey {
    /// A fresh one.
    ///
    /// # Errors
    ///
    /// The device gives no randomness.
    pub fn new(provider: &Provider) -> Result<Self, CryptoError> {
        let (secret, public) = provider
            .crypto()
            .signature_key_gen(SignatureScheme::ED25519)?;
        Ok(Self {
            secret: Zeroizing::new(secret),
            public,
        })
    }

    /// The half everybody of the tree knows.
    #[must_use]
    pub fn public(&self) -> &[u8] {
        &self.public
    }
}

impl Signer for DeviceKey {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        let provider = Provider::new().map_err(|_| SignerError::SigningError)?;
        provider
            .crypto()
            .sign(self.signature_scheme(), payload, &self.secret)
            .map_err(SignerError::CryptoError)
    }

    fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}
