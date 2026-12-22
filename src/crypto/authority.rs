//! The authority signature of a proof-of-authority domain.
//!
//! An authority of a `PoA` domain signs with two fixed keys: Ed25519 and
//! ML-DSA-87, both over one message representative. There is no suite byte
//! and no table: the pair is the only form, so nothing is read from a length
//! and nothing selects a weaker pair. The authority's address stays its
//! Ed25519 public key.
//!
//! # The dead-half rule
//!
//! Which half is expected is read from the chain's scheme statuses, never
//! from the signature. While both schemes verify, both halves are required.
//! When the chain has disabled one scheme (an alarm killed it), that half is
//! dead: it is skipped, the living half alone signs, and the dead half's
//! bytes must be all zero, so a forger who can make signatures of the broken
//! scheme cannot vary the signature's bytes. When both schemes are dead no
//! authority signature verifies and the domain stops.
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
const ED25519_PUBLIC_KEY_LEN: usize = 32;
/// The Ed25519 signature length.
const ED25519_SIGNATURE_LEN: usize = 64;
/// The ML-DSA-87 public key length.
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;
/// The ML-DSA-87 signature length.
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4627;
/// The encoded public key length.
pub const PUBLIC_KEY_LEN: usize = ED25519_PUBLIC_KEY_LEN + ML_DSA_87_PUBLIC_KEY_LEN;
/// This constant is exposed for the `pq_measure` example, which prints the size table.
///
/// The encoded signature length.
pub const SIGNATURE_LEN: usize = ED25519_SIGNATURE_LEN + ML_DSA_87_SIGNATURE_LEN;

/// A refused authority signature operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorityError {
    /// A key or signature of the wrong length.
    Malformed(&'static str),
    /// A context other than the `PoA` one.
    BadContext,
    /// The Ed25519 key is invalid or weak.
    BadEd25519Key,
    /// Both schemes of the pair are dead on this chain: the domain stops.
    BothHalvesDead,
    /// A dead half carries bytes other than zero.
    DeadHalfNotZero,
    /// The Ed25519 half did not verify, or the scheme no longer verifies.
    Ed25519,
    /// The ML-DSA-87 half was refused.
    MlDsa(PqError),
}

impl std::fmt::Display for AuthorityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(what) => write!(f, "malformed authority {what}"),
            Self::BadContext => write!(f, "an authority signs under the PoA context only"),
            Self::BadEd25519Key => write!(f, "invalid Ed25519 authority key"),
            Self::BothHalvesDead => {
                write!(
                    f,
                    "both halves of the authority pair are dead; the domain stops"
                )
            }
            Self::DeadHalfNotZero => {
                write!(f, "a dead half of the authority signature is not zero")
            }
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
fn representative(ctx: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    put(&mut hasher, AUTHORITY_TAG);
    put(&mut hasher, ctx);
    put(&mut hasher, payload);
    hasher.finalize().into()
}

/// An authority signs `PoA` proposals and nothing else.
fn check_context(ctx: &[u8]) -> Result<(), AuthorityError> {
    if ctx != super::ctx::POA_V2 {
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
        let pq_public = pq::and_role_ml_dsa_public_key(pq_seed).map_err(AuthorityError::MlDsa)?;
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

    /// Sign `payload` under `ctx` with both halves, as at genesis, where
    /// both schemes live. `rnd` is 32 bytes of randomness for the hedged
    /// ML-DSA-87 signature (all zero is the deterministic variant).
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
        self.sign_in(&SchemeStatusRegistry::genesis(), ctx, payload, rnd)
    }

    /// Sign `payload` under `ctx` as the chain's scheme statuses ask: a dead
    /// half is skipped and left zero, the living half signs.
    ///
    /// # Errors
    ///
    /// [`AuthorityError::BadContext`], [`AuthorityError::BothHalvesDead`],
    /// or an ML-DSA-87 signing failure.
    pub fn sign_in(
        &self,
        registry: &SchemeStatusRegistry,
        ctx: &[u8],
        payload: &[u8],
        rnd: &[u8; 32],
    ) -> Result<AuthoritySignature, AuthorityError> {
        check_context(ctx)?;
        let (ed_live, pq_live) = live_halves(registry)?;
        let message = representative(ctx, payload);
        let pq = if pq_live {
            pq::and_role_ml_dsa_sign(&self.pq_seed, &message, ctx, rnd)
                .map_err(AuthorityError::MlDsa)?
        } else {
            vec![0; ML_DSA_87_SIGNATURE_LEN]
        };
        let ed = if ed_live {
            SigningKey::from_bytes(&self.ed_seed)
                .sign(&message)
                .to_bytes()
        } else {
            [0; ED25519_SIGNATURE_LEN]
        };
        Ok(AuthoritySignature { ed, pq })
    }
}

/// Which halves of the pair live on a chain: `(ed25519, ml_dsa_87)`.
///
/// # Errors
///
/// [`AuthorityError::BothHalvesDead`] when neither scheme verifies.
fn live_halves(registry: &SchemeStatusRegistry) -> Result<(bool, bool), AuthorityError> {
    let ed = registry.scheme_verifies(SchemeId::ED25519);
    let pq = registry.scheme_verifies(SchemeId::ML_DSA_87);
    if !ed && !pq {
        return Err(AuthorityError::BothHalvesDead);
    }
    Ok((ed, pq))
}

/// Verify an authority signature under the scheme statuses of a chain. Every
/// living half is checked, each even when the other already failed; a dead
/// half is skipped and must be all zero (the dead-half rule).
///
/// # Errors
///
/// [`AuthorityError::BothHalvesDead`] when neither scheme verifies, else the
/// first refusal in order: context, a dead half that is not zero, Ed25519,
/// ML-DSA-87.
pub fn verify_in(
    registry: &SchemeStatusRegistry,
    public: &AuthorityPublicKey,
    ctx: &[u8],
    payload: &[u8],
    signature: &AuthoritySignature,
) -> Result<(), AuthorityError> {
    check_context(ctx)?;
    let (ed_live, pq_live) = live_halves(registry)?;
    if (!ed_live && signature.ed.iter().any(|&b| b != 0))
        || (!pq_live && signature.pq.iter().any(|&b| b != 0))
    {
        return Err(AuthorityError::DeadHalfNotZero);
    }
    let message = representative(ctx, payload);
    let ed = if !ed_live {
        Ok(())
    } else if registry.scheme_verifies(SchemeId::ED25519) {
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
    let ml = if pq_live {
        pq::verify_and_role_in(registry, &public.pq, &message, ctx, &signature.pq)
            .map_err(AuthorityError::MlDsa)
    } else {
        Ok(())
    };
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
            super::super::ctx::EVIDENCE_V2,
            b"digest",
            &sig
        )
        .is_err());
        assert!(verify_in(&registry, keypair(3).public_key(), ctx, b"digest", &sig).is_err());
        assert!(AuthoritySignature::decode(&sig.encode()[1..]).is_err());
        assert!(AuthorityPublicKey::decode(&[0u8; PUBLIC_KEY_LEN + 1]).is_err());
    }

    /// The dead-half rule: when the chain disables one scheme, that half is
    /// skipped and must be zero, the living half alone signs; with both dead
    /// nothing signs or verifies.
    #[test]
    fn authority_pair_skips_dead_half() {
        use super::super::scheme::{
            SchemeId, SchemeStatus, SchemeStatusRegistry, TransitionSource,
        };
        let kp = keypair(4);
        let ctx = super::super::ctx::POA_V2;
        let dead = |ids: &[SchemeId]| {
            let mut registry = SchemeStatusRegistry::genesis();
            for id in ids {
                for to in [SchemeStatus::Deprecated, SchemeStatus::Disabled] {
                    registry
                        .transition_scheme(*id, to, TransitionSource::CanaryAlarm)
                        .unwrap();
                }
            }
            registry
        };
        for (killed, registry) in [
            (SchemeId::ED25519, dead(&[SchemeId::ED25519])),
            (SchemeId::ML_DSA_87, dead(&[SchemeId::ML_DSA_87])),
        ] {
            let sig = kp.sign_in(&registry, ctx, b"digest", &[0; 32]).unwrap();
            assert_eq!(sig.encode().len(), SIGNATURE_LEN, "the length never moves");
            if killed == SchemeId::ED25519 {
                assert!(sig.ed.iter().all(|&b| b == 0));
            } else {
                assert!(sig.pq.iter().all(|&b| b == 0));
            }
            assert!(verify_in(&registry, kp.public_key(), ctx, b"digest", &sig).is_ok());
            // The living half is still checked.
            let mut bad = sig.clone();
            if killed == SchemeId::ED25519 {
                bad.pq[0] ^= 1;
            } else {
                bad.ed[0] ^= 1;
            }
            assert!(verify_in(&registry, kp.public_key(), ctx, b"digest", &bad).is_err());
            // A dead half that carries bytes is refused: no malleable copies.
            let full = kp.sign(ctx, b"digest", &[0; 32]).unwrap();
            assert_eq!(
                verify_in(&registry, kp.public_key(), ctx, b"digest", &full),
                Err(AuthorityError::DeadHalfNotZero)
            );
            // The genesis chain still wants both halves.
            assert!(verify_in(
                &SchemeStatusRegistry::genesis(),
                kp.public_key(),
                ctx,
                b"digest",
                &sig
            )
            .is_err());
        }
        let both = dead(&[SchemeId::ED25519, SchemeId::ML_DSA_87]);
        assert_eq!(
            kp.sign_in(&both, ctx, b"digest", &[0; 32]).unwrap_err(),
            AuthorityError::BothHalvesDead
        );
        let zero = AuthoritySignature {
            ed: [0; ED25519_SIGNATURE_LEN],
            pq: vec![0; ML_DSA_87_SIGNATURE_LEN],
        };
        assert_eq!(
            verify_in(&both, kp.public_key(), ctx, b"digest", &zero),
            Err(AuthorityError::BothHalvesDead)
        );
    }
}
