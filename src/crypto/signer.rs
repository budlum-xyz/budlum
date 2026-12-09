use crate::core::address::Address;
use crate::crypto::primitives::{BlsKeypair, CryptoError, KeyPair, PqKeyPair};

pub trait ConsensusSigner: Send + Sync {
    fn public_key_bytes(&self) -> [u8; 32];
    fn address(&self) -> Address {
        Address::from(self.public_key_bytes())
    }
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    fn sign_block(&self, block_hash: &[u8; 32]) -> Result<Vec<u8>, CryptoError>;
    /// Domain-separated default: a prevote over `msg` must never
    /// equal the block signature over the same bytes. The old default hashed
    /// the message bare, so one Ed25519 key produced interchangeable
    /// signatures for block, prevote and precommit.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    fn sign_prevote(&self, msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut tagged = b"BDLM_PREVOTE_ED25519_V1".to_vec();
        tagged.extend_from_slice(msg);
        self.sign_block(&crate::core::hash::calculate_hash_bytes(&tagged))
    }
    /// Domain-separated default, see [`Self::sign_prevote`].
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    fn sign_precommit(&self, msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut tagged = b"BDLM_PRECOMMIT_ED25519_V1".to_vec();
        tagged.extend_from_slice(msg);
        self.sign_block(&crate::core::hash::calculate_hash_bytes(&tagged))
    }
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    fn bls_sign(&self, _msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
        Err(CryptoError::Signing(
            "BLS signing not supported by this backend".to_string(),
        ))
    }
    /// Pure Ed25519 over `msg` itself, no prehash and no tag: the Ed25519
    /// half of a composite signature signs the composite message
    /// representative. A backend that cannot sign arbitrary
    /// messages keeps the default refusal.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    fn ed25519_sign_message(&self, _msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
        Err(CryptoError::Signing(
            "raw Ed25519 message signing not supported by this backend".to_string(),
        ))
    }
    /// Sign `msg` with the validator PQ key under the FIPS 204 context `ctx`.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    fn pq_sign(&self, _ctx: &[u8], _msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
        Err(CryptoError::Signing(
            "PQ signing not supported by this backend".to_string(),
        ))
    }
    /// Public BLS key advertised by this signer, if the backend owns one.
    ///
    /// This lets mainnet policy and finality code distinguish
    /// “Ed25519-only PKCS#11” from a backend that can also serve BLS material,
    /// Without exposing the BLS secret key to the consensus engine.
    fn bls_public_key(&self) -> Option<Vec<u8>> {
        None
    }
    /// Public post-quantum key advertised by this signer, if the backend owns one.
    fn pq_public_key(&self) -> Option<Vec<u8>> {
        None
    }
    fn has_bls_key(&self) -> bool {
        self.bls_public_key().is_some()
    }
    fn has_pq_key(&self) -> bool {
        self.pq_public_key().is_some()
    }
    fn backend_name(&self) -> &'static str;
}

pub struct KeyPairSigner {
    keypair: KeyPair,
    bls_key: Option<BlsKeypair>,
    pq_key: Option<PqKeyPair>,
}

impl KeyPairSigner {
    #[must_use]
    pub fn new(keypair: KeyPair) -> Self {
        Self {
            keypair,
            bls_key: None,
            pq_key: None,
        }
    }

    /// WIRING: the node builds its signer with a BLS key once the signing lane runs.
    #[must_use]
    pub fn with_bls(mut self, bls: BlsKeypair) -> Self {
        self.bls_key = Some(bls);
        self
    }

    #[must_use]
    pub fn with_pq(mut self, pq: PqKeyPair) -> Self {
        self.pq_key = Some(pq);
        self
    }
}

impl ConsensusSigner for KeyPairSigner {
    fn public_key_bytes(&self) -> [u8; 32] {
        self.keypair.public_key_bytes()
    }

    fn sign_block(&self, block_hash: &[u8; 32]) -> Result<Vec<u8>, CryptoError> {
        Ok(self.keypair.sign(block_hash).to_vec())
    }

    fn ed25519_sign_message(&self, msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
        Ok(self.keypair.sign(msg).to_vec())
    }

    fn bls_sign(&self, msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let bls = self
            .bls_key
            .as_ref()
            .ok_or_else(|| CryptoError::Signing("No BLS key available".to_string()))?;
        Ok(crate::chain::finality::sign_bls(&bls.secret_key, msg))
    }

    fn pq_sign(&self, ctx: &[u8], msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let pq = self
            .pq_key
            .as_ref()
            .ok_or_else(|| CryptoError::Signing("No PQ key available".to_string()))?;
        pq.sign(ctx, msg)
    }

    fn bls_public_key(&self) -> Option<Vec<u8>> {
        self.bls_key.as_ref().map(|bls| bls.public_key.clone())
    }

    fn pq_public_key(&self) -> Option<Vec<u8>> {
        self.pq_key
            .as_ref()
            .map(|pq| pq.public_key_bytes().to_vec())
    }

    fn backend_name(&self) -> &'static str {
        "local"
    }
}

/// The validator-suite composite public key a signer holds: its ML-DSA-65
/// key and its Ed25519 key. `None` when the backend has no PQ key.
#[must_use]
pub fn composite_public_key(
    signer: &dyn ConsensusSigner,
) -> Option<crate::crypto::composite::CompositePublicKey> {
    Some(crate::crypto::composite::CompositePublicKey {
        suite: crate::crypto::scheme::SuiteId::VALIDATOR,
        pq: signer.pq_public_key()?,
        ed: signer.public_key_bytes(),
    })
}

/// A validator-suite composite signature made through a signer backend (an
/// HSM): ML-DSA-65 through `pq_sign` under `ctx` and Ed25519 through
/// `ed25519_sign_message`, both over the one composite message
/// representative, so `composite::verify_in` accepts it like a signature of
/// a local composite key. No secret leaves the backend.
///
/// # Errors
///
/// A backend without a PQ key or raw Ed25519 signing, or a component that
/// fails or returns a signature of the wrong length.
pub fn sign_composite_with(
    signer: &dyn ConsensusSigner,
    ctx: &[u8],
    payload: &[u8],
) -> Result<crate::crypto::composite::CompositeSignature, CryptoError> {
    let suite = crate::crypto::scheme::SuiteId::VALIDATOR;
    let m_prime = crate::crypto::composite::message_representative(suite, ctx, payload)
        .map_err(|e| CryptoError::Signing(e.to_string()))?;
    let pq = signer.pq_sign(ctx, &m_prime)?;
    let ed_bytes = signer.ed25519_sign_message(&m_prime)?;
    let ed = <[u8; 64]>::try_from(ed_bytes.as_slice())
        .map_err(|_| CryptoError::Signing("the Ed25519 half is not 64 bytes".into()))?;
    Ok(crate::crypto::composite::CompositeSignature { suite, pq, ed })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keypair_signer_advertises_bls_pq_capabilities_only_when_bound() {
        let signer = KeyPairSigner::new(KeyPair::generate().expect("ed25519 key"));
        assert!(!signer.has_bls_key());
        assert!(!signer.has_pq_key());
        assert!(signer.bls_public_key().is_none());
        assert!(signer.pq_public_key().is_none());

        let bls = BlsKeypair::generate().expect("bls key");
        let pq = PqKeyPair::generate();
        let expected_bls_pk = bls.public_key.clone();
        let expected_pq_pk = pq.public_key_bytes().to_vec();

        let keypair = KeyPair::generate().expect("ed25519 key");
        let signer = KeyPairSigner::new(keypair).with_bls(bls).with_pq(pq);
        assert!(signer.has_bls_key());
        assert!(signer.has_pq_key());
        assert_eq!(signer.bls_public_key(), Some(expected_bls_pk));
        assert_eq!(signer.pq_public_key(), Some(expected_pq_pk));
    }

    ///  lock, signer half. One Ed25519 key signs blocks, prevotes and
    /// precommits, and the three must never be interchangeable: a prevote
    /// replayed as a block signature, or a precommit replayed as a prevote, is
    /// a consensus forgery made from a legitimate signature. Each half also has
    /// to verify, so the separation is not produced by a refusal.
    #[test]
    fn block_prevote_and_precommit_signatures_are_not_interchangeable() {
        let keypair = KeyPair::generate().expect("ed25519 key");
        let signer = KeyPairSigner::new(keypair.clone());
        let msg = [9u8; 32];
        let block = signer.sign_block(&msg).expect("block signature");
        let prevote = signer.sign_prevote(&msg).expect("prevote");
        let precommit = signer.sign_precommit(&msg).expect("precommit");
        assert_ne!(block, prevote, "a prevote must not be a block signature");
        assert_ne!(prevote, precommit, "a precommit must not be a prevote");
        assert_ne!(
            block, precommit,
            "a precommit must not be a block signature"
        );

        // Each is a signature over its own tagged hash, under the same key.
        let public = signer.public_key_bytes();
        crate::crypto::primitives::verify_signature(&msg, &block, &public)
            .expect("the block signature verifies over the bare hash");
        for (tag, sig) in [
            (b"BDLM_PREVOTE_ED25519_V1".to_vec(), &prevote),
            (b"BDLM_PRECOMMIT_ED25519_V1".to_vec(), &precommit),
        ] {
            let mut hashed = tag;
            hashed.extend_from_slice(&msg);
            let digest = crate::core::hash::calculate_hash_bytes(&hashed);
            crate::crypto::primitives::verify_signature(&digest, sig, &public)
                .expect("the vote signature verifies over its own domain");
            assert!(
                crate::crypto::primitives::verify_signature(&digest, &block, &public).is_err(),
                "the block signature must not verify as a vote over the same message"
            );
        }
    }

    #[test]
    fn default_consensus_signer_rejects_missing_bls_pq_material() {
        let signer = KeyPairSigner::new(KeyPair::generate().expect("ed25519 key"));
        assert!(signer.bls_sign(b"msg").is_err());
        assert!(signer
            .pq_sign(crate::crypto::ctx::BLOCK_V6, b"msg")
            .is_err());
    }

    /// the three consensus messages a validator signs must never be
    /// interchangeable. One Ed25519 key used to hash the message bare in all
    /// three, so a signature a validator made as a prevote verified as a
    /// precommit (and as a block signature) over the same bytes - an
    /// equivocation that costs nothing to forge, because the honest node
    /// produced the bytes itself.
    ///
    /// Canary: delete the `BDLM_PREVOTE_ED25519_V1` / `BDLM_PRECOMMIT_ED25519_V1`
    /// tags from the trait defaults and the three signatures become byte-equal.
    #[test]
    fn prevote_precommit_and_block_signatures_are_domain_separated() {
        let signer = KeyPairSigner::new(KeyPair::generate().expect("ed25519 key"));
        let message: &[u8] = b"the same bytes on all three surfaces";
        let prevote = signer.sign_prevote(message).expect("prevote");
        let precommit = signer.sign_precommit(message).expect("precommit");
        // `sign_block` takes the block hash, which is what a block signature
        // covers; `sign_prevote`/`sign_precommit` hash the tagged message and
        // then call it, so the surfaces are compared at that same input.
        let block = signer
            .sign_block(&crate::core::hash::calculate_hash_bytes(message))
            .expect("block signature");
        assert_ne!(
            prevote, precommit,
            "a prevote must not verify as a precommit"
        );
        assert_ne!(
            prevote, block,
            "a prevote must not verify as a block signature"
        );
        assert_ne!(
            precommit, block,
            "a precommit must not verify as a block signature"
        );

        // And each one verifies on the surface it claims: an inequality alone
        // would also hold if the signer had simply refused to produce one.
        let verifying = ed25519_dalek::VerifyingKey::from_bytes(&signer.public_key_bytes())
            .expect("verifying key");
        for (tag, signature) in [
            (&b"BDLM_PREVOTE_ED25519_V1"[..], &prevote),
            (&b"BDLM_PRECOMMIT_ED25519_V1"[..], &precommit),
        ] {
            let mut tagged = tag.to_vec();
            tagged.extend_from_slice(message);
            let covered = crate::core::hash::calculate_hash_bytes(&tagged);
            let parsed = ed25519_dalek::Signature::from_slice(signature)
                .expect("a consensus signature is 64 bytes");
            ed25519_dalek::Verifier::verify(&verifying, &covered, &parsed)
                .expect("the tagged message verifies under the signing key");
        }
    }

    /// the other half: the address a signer reports is derived from
    /// its announced public key through `Address::from`, not returned as the
    /// raw Ed25519 key. The two coincide on Address V5 (the address IS the
    /// key), so the assertion is that the derivation is the one the rest of the
    /// tree uses - a backend that returned its key bytes as an opaque address
    /// would pass a bare equality check and still be wrong on Address V3.
    #[test]
    fn the_announced_address_is_the_derived_address() {
        let keypair = KeyPair::generate().expect("ed25519 key");
        let expected = Address::from(keypair.public_key_bytes());
        let signer = KeyPairSigner::new(keypair);
        assert_eq!(signer.address(), expected);
        assert_eq!(signer.address(), Address::from(signer.public_key_bytes()));
    }

    /// through a signer backend: the composite signature it assembles
    /// verifies under the composite public key it reports.
    #[test]
    fn a_signer_backend_makes_a_verifiable_composite_signature() {
        let keypair = KeyPair::generate().unwrap();
        let signer = KeyPairSigner::new(keypair).with_pq(PqKeyPair::generate());
        let public = composite_public_key(&signer).expect("PQ key present");
        let signature =
            sign_composite_with(&signer, crate::crypto::ctx::BLOCK_V6, &[7u8; 32]).unwrap();
        assert!(crate::crypto::composite::verify(
            &public,
            crate::crypto::ctx::BLOCK_V6,
            &[7u8; 32],
            &signature
        )
        .is_ok());
        assert!(sign_composite_with(
            &KeyPairSigner::new(KeyPair::generate().unwrap()),
            b"c",
            b"m"
        )
        .is_err());
    }

    #[test]
    fn consensus_signer_separates_block_prevote_and_precommit() {
        let keypair = KeyPair::generate().unwrap();
        let signer = KeyPairSigner::new(keypair.clone());
        let payload = [0x42u8; 32];
        let block_sig = signer.sign_block(&payload).unwrap();
        let prevote_sig = signer.sign_prevote(&payload).unwrap();
        let precommit_sig = signer.sign_precommit(&payload).unwrap();

        assert_ne!(block_sig, prevote_sig);
        assert_ne!(block_sig, precommit_sig);
        assert_ne!(prevote_sig, precommit_sig);
        assert_eq!(signer.address(), Address::from(keypair.public_key_bytes()));
    }
}
