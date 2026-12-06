//! The authority signature of a proof-of-authority domain.
//!
//! An authority of a `PoA` domain signs with two fixed keys: Ed25519 and
//! ML-DSA-87, both over one message representative and both required. There
//! is no suite byte and no table: the pair is the only form, so nothing is
//! read from a length and nothing selects a weaker pair. The authority's
//! address stays its Ed25519 public key.
//!
//! ```text
//! M'   = SHA3-256(len "BDLM_AUTHORITY_SIG_V1" || len ctx || len payload)
//! sig  = Ed25519.Sign(sk_ed, M') || ML-DSA-87.Sign(sk_pq, M', ctx)
//! key  = ed25519_public_key(32)  || ml_dsa_87_public_key(2592)
//! ```
//!
//! Every field of `M'` is length prefixed. The ML-DSA-87 half also takes
//! `ctx` as its FIPS 204 context, so the context is bound twice.

use super::pq::{self, PqError};
use super::scheme::{SchemeId, SchemeStatusRegistry};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

/// The domain tag of the message representative.
const AUTHORITY_TAG: &[u8] = b"BDLM_AUTHORITY_SIG_V1";
/// The Ed25519 public key length.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
/// The Ed25519 signature length.
pub const ED25519_SIGNATURE_LEN: usize = 64;
/// The ML-DSA-87 public key length.
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;
/// The ML-DSA-87 signature length.
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4627;
/// The encoded public key length.
pub const PUBLIC_KEY_LEN: usize = ED25519_PUBLIC_KEY_LEN + ML_DSA_87_PUBLIC_KEY_LEN;
/// The encoded signature length.
pub const SIGNATURE_LEN: usize = ED25519_SIGNATURE_LEN + ML_DSA_87_SIGNATURE_LEN;

/// A refused authority signature operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorityError {
    /// A key or signature of the wrong length.
    Malformed(&'static str),
    /// An empty or too long context.
    BadContext,
    /// The Ed25519 key is invalid or weak.
    BadEd25519Key,
    /// The Ed25519 half did not verify, or the scheme no longer verifies.
    Ed25519,
    /// The ML-DSA-87 half was refused.
    MlDsa(PqError),
}

impl std::fmt::Display for AuthorityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(what) => write!(f, "malformed authority {what}"),
            Self::BadContext => write!(f, "authority signature context must be 1..=255 bytes"),
            Self::BadEd25519Key => write!(f, "invalid Ed25519 authority key"),
            Self::Ed25519 => write!(f, "the Ed25519 half of the authority signature failed"),
            Self::MlDsa(e) => write!(f, "the ML-DSA-87 half of the authority signature: {e}"),
        }
    }
}

impl std::error::Error for AuthorityError {}

fn put(hasher: &mut Sha3_256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

/// The message representative both halves sign.
#[must_use]
pub fn representative(ctx: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    put(&mut hasher, AUTHORITY_TAG);
    put(&mut hasher, ctx);
    put(&mut hasher, payload);
    hasher.finalize().into()
}

fn check_context(ctx: &[u8]) -> Result<(), AuthorityError> {
    if ctx.is_empty() || ctx.len() > super::ctx::MAX_CONTEXT_LEN {
        return Err(AuthorityError::BadContext);
    }
    Ok(())
}

/// The public key of an authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityPublicKey {
    /// The Ed25519 public key: the authority's address.
    pub ed: [u8; ED25519_PUBLIC_KEY_LEN],
    /// The ML-DSA-87 public key.
    pub pq: Vec<u8>,
}

impl AuthorityPublicKey {
    /// The encoding: the Ed25519 key, then the ML-DSA-87 key.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PUBLIC_KEY_LEN);
        out.extend_from_slice(&self.ed);
        out.extend_from_slice(&self.pq);
        out
    }

    /// Decode a public key of exactly [`PUBLIC_KEY_LEN`] bytes.
    ///
    /// # Errors
    ///
    /// [`AuthorityError::Malformed`] for any other length.
    pub fn decode(bytes: &[u8]) -> Result<Self, AuthorityError> {
        if bytes.len() != PUBLIC_KEY_LEN {
            return Err(AuthorityError::Malformed("public key length"));
        }
        let (ed, pq) = bytes.split_at(ED25519_PUBLIC_KEY_LEN);
        Ok(Self {
            ed: <[u8; ED25519_PUBLIC_KEY_LEN]>::try_from(ed)
                .map_err(|_| AuthorityError::Malformed("Ed25519 key"))?,
            pq: pq.to_vec(),
        })
    }
}

/// An authority signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthoritySignature {
    /// The Ed25519 half.
    pub ed: [u8; ED25519_SIGNATURE_LEN],
    /// The ML-DSA-87 half.
    pub pq: Vec<u8>,
}

impl AuthoritySignature {
    /// The encoding: the Ed25519 half, then the ML-DSA-87 half.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SIGNATURE_LEN);
        out.extend_from_slice(&self.ed);
        out.extend_from_slice(&self.pq);
        out
    }

    /// Decode a signature of exactly [`SIGNATURE_LEN`] bytes.
    ///
    /// # Errors
    ///
    /// [`AuthorityError::Malformed`] for any other length.
    pub fn decode(bytes: &[u8]) -> Result<Self, AuthorityError> {
        if bytes.len() != SIGNATURE_LEN {
            return Err(AuthorityError::Malformed("signature length"));
        }
        let (ed, pq) = bytes.split_at(ED25519_SIGNATURE_LEN);
        Ok(Self {
            ed: <[u8; ED25519_SIGNATURE_LEN]>::try_from(ed)
                .map_err(|_| AuthorityError::Malformed("Ed25519 signature"))?,
            pq: pq.to_vec(),
        })
    }
}

/// The key pair of an authority. Both seeds are wiped on drop.
pub struct AuthorityKeypair {
    pq_seed: Zeroizing<[u8; pq::ML_DSA_SEED_LEN]>,
    ed_seed: Zeroizing<[u8; 32]>,
    public: AuthorityPublicKey,
}

impl core::fmt::Debug for AuthorityKeypair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuthorityKeypair")
            .field("ed", &hex::encode(self.public.ed))
            .finish_non_exhaustive()
    }
}

impl AuthorityKeypair {
    /// The key pair of an ML-DSA-87 seed and an Ed25519 seed.
    ///
    /// # Errors
    ///
    /// [`AuthorityError::MlDsa`] when the ML-DSA-87 key cannot be derived.
    pub fn from_seeds(
        pq_seed: &[u8; pq::ML_DSA_SEED_LEN],
        ed_seed: &[u8; 32],
    ) -> Result<Self, AuthorityError> {
        let pq_public =
            pq::ml_dsa_public_key(SchemeId::ML_DSA_87, pq_seed).map_err(AuthorityError::MlDsa)?;
        let ed = SigningKey::from_bytes(ed_seed).verifying_key().to_bytes();
        Ok(Self {
            pq_seed: Zeroizing::new(*pq_seed),
            ed_seed: Zeroizing::new(*ed_seed),
            public: AuthorityPublicKey { ed, pq: pq_public },
        })
    }

    /// The public key.
    #[must_use]
    pub fn public_key(&self) -> &AuthorityPublicKey {
        &self.public
    }

    /// Sign `payload` under `ctx`. `rnd` is 32 bytes of randomness for the
    /// hedged ML-DSA-87 signature (all zero is the deterministic variant).
    ///
    /// # Errors
    ///
    /// [`AuthorityError::BadContext`] or an ML-DSA-87 signing failure.
    pub fn sign(
        &self,
        ctx: &[u8],
        payload: &[u8],
        rnd: &[u8; 32],
    ) -> Result<AuthoritySignature, AuthorityError> {
        check_context(ctx)?;
        let message = representative(ctx, payload);
        let pq = pq::ml_dsa_sign(SchemeId::ML_DSA_87, &self.pq_seed, &message, ctx, rnd)
            .map_err(AuthorityError::MlDsa)?;
        let ed = SigningKey::from_bytes(&self.ed_seed)
            .sign(&message)
            .to_bytes();
        Ok(AuthoritySignature { ed, pq })
    }
}

/// Verify an authority signature under the scheme statuses of a chain. Both
/// halves are checked, each even when the other already failed.
///
/// # Errors
///
/// The first refusal in order: context, Ed25519, ML-DSA-87.
pub fn verify_in(
    registry: &SchemeStatusRegistry,
    public: &AuthorityPublicKey,
    ctx: &[u8],
    payload: &[u8],
    signature: &AuthoritySignature,
) -> Result<(), AuthorityError> {
    check_context(ctx)?;
    let message = representative(ctx, payload);
    let ed = if registry.scheme_verifies(SchemeId::ED25519) {
        VerifyingKey::from_bytes(&public.ed)
            .map_err(|_| AuthorityError::BadEd25519Key)
            .and_then(|key| {
                if key.is_weak() {
                    return Err(AuthorityError::BadEd25519Key);
                }
                key.verify_strict(&message, &Signature::from_bytes(&signature.ed))
                    .map_err(|_| AuthorityError::Ed25519)
            })
    } else {
        Err(AuthorityError::Ed25519)
    };
    let ml = pq::verify_in(
        registry,
        SchemeId::ML_DSA_87,
        &public.pq,
        &message,
        ctx,
        &signature.pq,
    )
    .map_err(AuthorityError::MlDsa);
    ed?;
    ml
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keypair(tag: u8) -> AuthorityKeypair {
        AuthorityKeypair::from_seeds(&[tag; 32], &[tag.wrapping_add(1); 32]).unwrap()
    }

    fn assert_wipes_on_drop<T: zeroize::ZeroizeOnDrop>() {}

    #[test]
    fn zeroize_every_secret_holder_wipes_on_drop() {
        assert_wipes_on_drop::<Zeroizing<[u8; pq::ML_DSA_SEED_LEN]>>();
        assert_wipes_on_drop::<Zeroizing<[u8; 32]>>();
        assert_wipes_on_drop::<Zeroizing<Vec<u8>>>();
        assert_wipes_on_drop::<ml_dsa::SigningKey<ml_dsa::MlDsa65>>();
        assert_wipes_on_drop::<ml_dsa::SigningKey<ml_dsa::MlDsa87>>();
        assert_wipes_on_drop::<slh_dsa::SigningKey<slh_dsa::Shake128s>>();
        assert_wipes_on_drop::<slh_dsa::SigningKey<slh_dsa::Shake256s>>();
        assert_wipes_on_drop::<SigningKey>();
    }

    #[test]
    fn zeroize_wrapper_wipes_before_the_value_is_released() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use zeroize::Zeroize;

        struct Probe(Arc<AtomicBool>);
        impl Zeroize for Probe {
            fn zeroize(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let wiped = Arc::new(AtomicBool::new(false));
        drop(Zeroizing::new(Probe(Arc::clone(&wiped))));
        assert!(wiped.load(Ordering::SeqCst), "Zeroizing must wipe on drop");
        let mut seed = Zeroizing::new(vec![0xAAu8; 32]);
        seed.zeroize();
        assert!(
            seed.iter().all(|b| *b == 0),
            "an explicit wipe clears the seed"
        );
    }

    #[test]
    fn an_authority_signature_verifies_and_round_trips() {
        let kp = keypair(1);
        let registry = SchemeStatusRegistry::genesis();
        let sig = kp
            .sign(super::super::ctx::POA_V2, b"digest", &[0; 32])
            .unwrap();
        assert_eq!(sig.encode().len(), SIGNATURE_LEN);
        assert_eq!(kp.public_key().encode().len(), PUBLIC_KEY_LEN);
        let decoded = AuthoritySignature::decode(&sig.encode()).unwrap();
        let public = AuthorityPublicKey::decode(&kp.public_key().encode()).unwrap();
        assert!(verify_in(
            &registry,
            &public,
            super::super::ctx::POA_V2,
            b"digest",
            &decoded
        )
        .is_ok());
    }

    #[test]
    fn each_half_is_required_and_the_context_is_bound() {
        let kp = keypair(2);
        let registry = SchemeStatusRegistry::genesis();
        let ctx = super::super::ctx::POA_V2;
        let sig = kp.sign(ctx, b"digest", &[0; 32]).unwrap();
        let mut ed = sig.clone();
        ed.ed[0] ^= 1;
        assert_eq!(
            verify_in(&registry, kp.public_key(), ctx, b"digest", &ed),
            Err(AuthorityError::Ed25519)
        );
        let mut pq = sig.clone();
        pq.pq[0] ^= 1;
        assert!(matches!(
            verify_in(&registry, kp.public_key(), ctx, b"digest", &pq),
            Err(AuthorityError::MlDsa(_))
        ));
        assert!(verify_in(
            &registry,
            kp.public_key(),
            super::super::ctx::BLOCK_V6,
            b"digest",
            &sig
        )
        .is_err());
        assert!(verify_in(&registry, keypair(3).public_key(), ctx, b"digest", &sig).is_err());
        assert!(AuthoritySignature::decode(&sig.encode()[1..]).is_err());
        assert!(AuthorityPublicKey::decode(&[0u8; PUBLIC_KEY_LEN + 1]).is_err());
    }
}
