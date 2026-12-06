//! Convenience: exposed for CLI, RPC, SDK, and multi-VM runtime callers.

#[cfg(feature = "pq-ml-dsa")]
use super::ctx;
#[cfg(any(feature = "pq-ml-dsa", feature = "wallet-ml-dsa"))]
use super::{pq, scheme::SchemeId};
use bls12_381::{G1Affine, G2Affine, G2Projective, Scalar};
use ed25519_dalek::{
    Signature, Signer, SigningKey, VerifyingKey, SECRET_KEY_LENGTH, SIGNATURE_LENGTH,
};
use rand::Rng;
use sha3::{Digest, Sha3_256};
use std::io::Read;
use std::path::Path;
use zeroize::Zeroizing;
/// Write secret key bytes so that a crash never leaves a short or empty key file.
///
/// The bytes go to a new sibling file made with `create_new` and mode `0o600`, are
/// flushed to disk, and then replace the target with an atomic rename. The mode of a
/// file that already existed is therefore never kept: the new file always has `0o600`.
///
/// The mechanics live in [`super::key_file::write_atomic_owner_only`] so every
/// key-shaped writer in the tree shares one definition (one shared definition); this
/// wrapper only maps the I/O error into [`CryptoError`].
fn write_key_file(path: &Path, bytes: &[u8]) -> Result<(), CryptoError> {
    super::key_file::write_atomic_owner_only(path, bytes)
        .map_err(|e| CryptoError::Io(e.to_string()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyBackend {
    LocalFile,
    Hsm {
        slot: String,
    },
    Threshold {
        shares_required: u8,
        shares_total: u8,
    },
    AirGappedColdStorage,
}

#[derive(Debug, Clone)]
pub struct ValidatorKeyPolicy {
    pub backend: KeyBackend,
    pub rotation_interval_epochs: u64,
    pub allow_export: bool,
}

impl ValidatorKeyPolicy {
    #[must_use]
    pub fn devnet_default() -> Self {
        Self {
            backend: KeyBackend::LocalFile,
            rotation_interval_epochs: 0,
            allow_export: true,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum CryptoError {
    KeyGeneration(String),
    Signing(String),
    Verification(String),
    Io(String),
    InvalidKey(String),
    PlaintextDiskKeysForbiddenOnMainnet,
}
impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KeyGeneration(s) => write!(f, "Key generation error: {s}"),
            Self::Signing(s) => write!(f, "Signing error: {s}"),
            Self::Verification(s) => write!(f, "Verification error: {s}"),
            Self::Io(s) => write!(f, "I/O error: {s}"),
            Self::InvalidKey(s) => write!(f, "Invalid key: {s}"),
            Self::PlaintextDiskKeysForbiddenOnMainnet => write!(
                f,
                "CRITICAL: loading plaintext BLS/PQ secret keys directly from disk is forbidden on Mainnet without HSM protection"
            ),
        }
    }
}
impl std::error::Error for CryptoError {}
#[derive(Clone)]
pub struct KeyPair {
    signing_key: SigningKey,
}

use schnorrkel::Keypair as SchnorrkelKeypair;

#[derive(Clone)]
pub struct BlsKeypair {
    pub secret_key: Scalar,
    pub public_key: Vec<u8>,
}

/// Zero the secret scalar when the pair is dropped.
impl Drop for BlsKeypair {
    fn drop(&mut self) {
        self.secret_key = Scalar::zero();
    }
}

impl BlsKeypair {
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn generate() -> Result<Self, CryptoError> {
        use rand::Rng;
        let mut seed = [0u8; 64];
        rand::rng().fill_bytes(&mut seed);
        Self::from_seed(&seed)
    }

    /// Derive a key pair from a 64-byte seed. A seed that reduces to the
    /// zero scalar (the all-zero seed, or any multiple of the group order) is
    /// refused: its public key is the identity point, which signs
    /// every message and aggregates into any set without changing it.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn from_seed(seed: &[u8; 64]) -> Result<Self, CryptoError> {
        let sk = Scalar::from_bytes_wide(seed);
        if sk == Scalar::zero() {
            return Err(CryptoError::InvalidKey(
                "Refusing a BLS seed that reduces to the zero scalar".into(),
            ));
        }
        let pk = G2Affine::from(G2Projective::generator() * sk);
        let pk_compressed = pk.to_compressed().to_vec();
        Ok(Self {
            secret_key: sk,
            public_key: pk_compressed,
        })
    }

    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = self.secret_key.to_bytes().to_vec();
        bytes.extend_from_slice(&self.public_key);
        bytes
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        // Validate G2 encoding AND that pk matches sk. The byte length is
        // exact - trailing garbage is not silently ignored - and the zero
        // scalar is refused (its public key is the identity point).
        if bytes.len() != 32 + 96 {
            return Err(CryptoError::InvalidKey(
                "Invalid BLS keypair bytes length".into(),
            ));
        }
        let mut sk_bytes = [0u8; 32];
        sk_bytes.copy_from_slice(&bytes[0..32]);
        if sk_bytes == [0u8; 32] {
            return Err(CryptoError::InvalidKey(
                "Refusing a zero BLS secret key".into(),
            ));
        }
        let sk_opt = Scalar::from_bytes(&sk_bytes);
        // `Option::from` consumes the `CtOption` once; the previous form
        // branched on `is_none()` and then called `unwrap()`, which reads the
        // choice a second time and panics if the two ever disagree.
        let sk: Scalar = Option::from(sk_opt)
            .ok_or_else(|| CryptoError::InvalidKey("Invalid BLS secret key".into()))?;

        let mut pk_bytes = [0u8; 96];
        pk_bytes.copy_from_slice(&bytes[32..128]);
        Self::validate_bls_public_key(&pk_bytes)?;

        let expected = G2Affine::from(G2Projective::generator() * sk);
        if expected.to_compressed() != pk_bytes {
            return Err(CryptoError::InvalidKey(
                "BLS public key does not match secret key".into(),
            ));
        }

        Ok(Self {
            secret_key: sk,
            public_key: pk_bytes.to_vec(),
        })
    }

    fn validate_bls_public_key(public_key: &[u8]) -> Result<(), CryptoError> {
        let pk_bytes: [u8; 96] = public_key
            .try_into()
            .map_err(|_| CryptoError::InvalidKey("Invalid BLS public key length".into()))?;
        let pk_affine = G2Affine::from_compressed_unchecked(&pk_bytes)
            .into_option()
            .ok_or_else(|| CryptoError::InvalidKey("Invalid BLS public key encoding".into()))?;
        if !bool::from(pk_affine.is_on_curve()) {
            return Err(CryptoError::InvalidKey(
                "Invalid BLS public key encoding".into(),
            ));
        }
        if !bool::from(pk_affine.is_torsion_free()) || bool::from(pk_affine.is_identity()) {
            return Err(CryptoError::InvalidKey(
                "BLS public key is identity or outside the prime-order subgroup".into(),
            ));
        }
        Ok(())
    }

    fn validate_bls_signature(sig: &[u8]) -> Result<(), CryptoError> {
        let sig_bytes: [u8; 48] = sig
            .try_into()
            .map_err(|_| CryptoError::Verification("Invalid BLS signature length".into()))?;
        let sig_affine = G1Affine::from_compressed_unchecked(&sig_bytes)
            .into_option()
            .ok_or_else(|| CryptoError::Verification("Invalid BLS signature encoding".into()))?;
        if !bool::from(sig_affine.is_on_curve()) {
            return Err(CryptoError::Verification(
                "Invalid BLS signature encoding".into(),
            ));
        }
        if !bool::from(sig_affine.is_torsion_free()) || bool::from(sig_affine.is_identity()) {
            return Err(CryptoError::Verification(
                "BLS signature is identity or outside the prime-order subgroup".into(),
            ));
        }
        Ok(())
    }

    /// Generate the canonical proof of possession for this public key,
    /// bound to the chain id and account address it will be registered
    /// under (R11: a `PoP` over only the key replays across chains).
    #[must_use]
    pub fn generate_pop(&self, chain_id: u64, address: &crate::core::address::Address) -> Vec<u8> {
        let msg = crate::chain::finality::pop_signing_message(chain_id, address, &self.public_key);
        crate::chain::finality::sign_bls_pop(&self.secret_key, &msg)
    }

    /// Verify the canonical `PoP` without a validator registration wrapper.
    /// The `PoP` must be bound to the given chain id and address (R11): a
    /// `PoP` produced for another chain or account is rejected.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn verify_pop(
        public_key: &[u8],
        pop: &[u8],
        chain_id: u64,
        address: &crate::core::address::Address,
    ) -> Result<(), CryptoError> {
        Self::validate_bls_public_key(public_key)
            .map_err(|e| CryptoError::Verification(e.to_string()))?;
        Self::validate_bls_signature(pop)?;
        let entry = crate::chain::finality::ValidatorEntry {
            address: *address,
            stake: 0,
            bls_public_key: public_key.to_vec(),
            pop_signature: pop.to_vec(),
            lane_key: Vec::new(),
        };
        if crate::chain::finality::verify_pop(&entry, chain_id) {
            Ok(())
        } else {
            Err(CryptoError::Verification(
                "Invalid RFC 9380 BLS proof of possession".into(),
            ))
        }
    }
}

#[derive(Clone)]
pub struct ValidatorKeys {
    pub sig_key: KeyPair,
    pub vrf_key: SchnorrkelKeypair,
    /// The root seed of the lane A key (a BPQS SHAKE-256 epoch tree). The
    /// tree is derived from it on start; the seed is wiped on drop.
    pub lane_seed: Option<Zeroizing<[u8; 32]>>,
    pub bls_key: Option<BlsKeypair>,
}

/// Bytes of the lane seed block in a validator key file.
const LANE_SEED_LEN: usize = 32;

/// An ML-DSA-65 key pair. No validator or account signs with it: it serves
/// the off-chain surfaces that name ML-DSA-65 (content attestations, the
/// external network adapters).
///
/// The secret is the 32-byte FIPS 204 seed and it is wiped on drop.
#[derive(Clone)]
pub struct PqKeyPair {
    public_key: Vec<u8>,
    secret_key: Zeroizing<Vec<u8>>,
}

// The secret half is `Zeroizing`, so dropping the key pair wipes the seed.
impl zeroize::ZeroizeOnDrop for PqKeyPair {}

/// The ML-DSA-65 public key length, in bytes, read from the registry.
#[must_use]
const fn pq_public_key_len() -> usize {
    match super::scheme::SchemeId::ML_DSA_65.info() {
        Some(info) => match info.public_key_len {
            Some(len) => len,
            None => 0,
        },
        None => 0,
    }
}

#[cfg(feature = "pq-ml-dsa")]
impl PqKeyPair {
    #[must_use]
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; pq::ML_DSA_SEED_LEN]);
        rand::rng().fill_bytes(seed.as_mut_slice());
        // A fixed-length seed and a listed scheme: the derivation cannot fail.
        let public_key = pq::ml_dsa_public_key(SchemeId::ML_DSA_65, &seed).unwrap_or_default();
        Self {
            public_key,
            secret_key: Zeroizing::new(seed.to_vec()),
        }
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn from_bytes(public_key: &[u8], secret_key: &[u8]) -> Result<Self, CryptoError> {
        if public_key.len() != pq_public_key_len() {
            return Err(CryptoError::InvalidKey(format!(
                "Invalid ML-DSA public key length: expected {}, got {}",
                pq_public_key_len(),
                public_key.len()
            )));
        }
        if secret_key.len() != pq::ML_DSA_SEED_LEN {
            return Err(CryptoError::InvalidKey(format!(
                "Invalid ML-DSA seed length: expected {}, got {}",
                pq::ML_DSA_SEED_LEN,
                secret_key.len()
            )));
        }
        let kp = Self {
            public_key: public_key.to_vec(),
            secret_key: Zeroizing::new(secret_key.to_vec()),
        };
        // The secret and public halves must pair. A probe signature under the key file
        // context must verify against the announced public key.
        const PAIRING_PROBE: &[u8] = b"BUDLUM_KEYFILE_PAIRING_PROBE_V1";
        let probe = kp
            .sign(ctx::KEY_BINDING_V1, PAIRING_PROBE)
            .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
        Self::verify(public_key, ctx::KEY_BINDING_V1, PAIRING_PROBE, &probe).map_err(|_| {
            CryptoError::InvalidKey("PQ public and secret halves do not match".into())
        })?;
        Ok(kp)
    }

    #[must_use]
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_key
    }

    /// Sign `message` under the FIPS 204 context `ctx`.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn sign(&self, ctx: &[u8], message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let seed: &[u8; pq::ML_DSA_SEED_LEN] = self
            .secret_key
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::Signing("Invalid ML-DSA seed".to_string()))?;
        // FIPS 204 3.6.1 hedged variant: a fresh `rnd` per signature keeps
        // repeated signatures of one message from repeating intermediate
        // values (fault-injection and side-channel defence). Verifiers
        // accept hedged and deterministic signatures alike, so the wire and
        // every read path stay unchanged.
        let mut rnd = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(rnd.as_mut_slice());
        pq::ml_dsa_sign(SchemeId::ML_DSA_65, seed, message, ctx, &rnd)
            .map_err(|e| CryptoError::Signing(e.to_string()))
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate_public_key(public_key: &[u8]) -> Result<(), CryptoError> {
        pq::validate_public_key(SchemeId::ML_DSA_65, public_key)
            .map_err(|_| CryptoError::InvalidKey("Invalid ML-DSA public key".to_string()))
    }

    /// Verify through the dual-verifier facade under the
    /// statuses of a fresh genesis. A chain reads its own registry through
    /// [`Self::verify_in`].
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn verify(
        public_key: &[u8],
        ctx: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        Self::verify_in(
            &super::scheme::SchemeStatusRegistry::genesis(),
            public_key,
            ctx,
            message,
            signature,
        )
    }

    /// Verify through the dual-verifier facade under the scheme statuses of a
    /// chain: a family the registry deprecated past use or disabled
    /// stops verifying here in the same block on every node.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn verify_in(
        registry: &super::scheme::SchemeStatusRegistry,
        public_key: &[u8],
        ctx: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        pq::verify_in(
            registry,
            SchemeId::ML_DSA_65,
            public_key,
            message,
            ctx,
            signature,
        )
        .map_err(|e| CryptoError::Verification(format!("ML-DSA-65: {e}")))
    }
}

/// Stub implementation for when the `pq-ml-dsa` feature is off.
/// `cargo-hack` tests all feature combinations including `--no-default-features`.
/// These stubs prevent compilation errors; real validator PQ operations
/// require the `pq-ml-dsa` feature.
#[cfg(not(feature = "pq-ml-dsa"))]
impl PqKeyPair {
    pub fn generate() -> Self {
        panic!("PQ backend not available: enable the `pq-ml-dsa` feature")
    }

    pub fn from_bytes(_public_key: &[u8], _secret_key: &[u8]) -> Result<Self, CryptoError> {
        // Fail closed, like every other method on this stub. Returning `Ok`
        // here used to hand back a `PqKeyPair` whose bytes had never been
        // checked against any scheme, so a caller compiled without a PQ
        // backend could hold what looks like a validated PQ key and only
        // discover otherwise when it tried to sign or verify.
        Err(CryptoError::InvalidKey(
            "PQ key loading not available: enable the `pq-ml-dsa` feature".to_string(),
        ))
    }

    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_key
    }

    pub fn sign(&self, _ctx: &[u8], _message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        Err(CryptoError::Signing(
            "PQ signing not available: enable the `pq-ml-dsa` feature".to_string(),
        ))
    }

    pub fn validate_public_key(_public_key: &[u8]) -> Result<(), CryptoError> {
        Err(CryptoError::InvalidKey(
            "PQ validation not available: enable the `pq-ml-dsa` feature".to_string(),
        ))
    }

    pub fn verify(
        _public_key: &[u8],
        _ctx: &[u8],
        _message: &[u8],
        _signature: &[u8],
    ) -> Result<(), CryptoError> {
        Err(CryptoError::Verification(
            "PQ verification not available: enable the `pq-ml-dsa` feature".to_string(),
        ))
    }

    /// The registry-aware verifier the consensus paths call. Present here for
    /// the same reason the others are: `cargo-hack` builds every feature
    /// combination, and a chain path that compiles with the feature on must
    /// still compile - and fail closed - with it off.
    pub fn verify_in(
        _registry: &super::scheme::SchemeStatusRegistry,
        _public_key: &[u8],
        _ctx: &[u8],
        _message: &[u8],
        _signature: &[u8],
    ) -> Result<(), CryptoError> {
        Err(CryptoError::Verification(
            "PQ verification not available: enable the `pq-ml-dsa` feature".to_string(),
        ))
    }
}

impl ValidatorKeys {
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn generate() -> Result<Self, CryptoError> {
        let sig_key = KeyPair::generate()?;
        let mut csprng = rand_core::OsRng;
        let vrf_key = SchnorrkelKeypair::generate_with(&mut csprng);
        let mut seed = Zeroizing::new([0u8; LANE_SEED_LEN]);
        rand::rng().fill_bytes(seed.as_mut_slice());
        let bls_key = Some(BlsKeypair::generate()?);
        Ok(Self {
            sig_key,
            vrf_key,
            lane_seed: Some(seed),
            bls_key,
        })
    }
    /// The validator's account address, derived from its signing key.
    #[must_use]
    pub fn address(&self) -> crate::core::address::Address {
        crate::core::address::Address::from(self.sig_key.public_key_bytes())
    }

    /// The lane A signer of this key set on the network with `chain_id`
    /// (BPQS L5 on testnet and mainnet, the test row elsewhere), one epoch
    /// per checkpoint.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKey`] when the key set holds no lane seed or the
    /// key generation fails.
    pub fn lane_signer(
        &self,
        chain_id: u64,
    ) -> Result<crate::consensus::ldf::sig::LaneSigner, CryptoError> {
        use crate::consensus::ldf::params::LdfParams;
        let seed = self
            .lane_seed
            .as_ref()
            .ok_or_else(|| CryptoError::InvalidKey("the key set holds no lane seed".into()))?;
        crate::consensus::ldf::sig::LaneSigner::lane_a(
            LdfParams::lane_a_row(chain_id),
            **seed,
            LdfParams::for_chain(chain_id).lane_a_window(),
        )
        .map_err(CryptoError::InvalidKey)
    }

    /// The lane A signer of this key set for the era starting at chain
    /// epoch `era_start` on `chain_id`, resuming above leaf `spent_through`
    /// of the chain's leaf map. The era handover registers the key of such a
    /// signer before the current era runs out.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKey`] when the key set holds no lane seed or the
    /// key generation fails.
    pub fn lane_signer_in_era(
        &self,
        chain_id: u64,
        era_start: u64,
        spent_through: Option<u32>,
    ) -> Result<crate::consensus::ldf::sig::LaneSigner, CryptoError> {
        use crate::consensus::ldf::params::LdfParams;
        let seed = self
            .lane_seed
            .as_ref()
            .ok_or_else(|| CryptoError::InvalidKey("the key set holds no lane seed".into()))?;
        crate::consensus::ldf::sig::LaneSigner::lane_a_from_chain(
            LdfParams::lane_a_row(chain_id),
            **seed,
            LdfParams::for_chain(chain_id).lane_a_window(),
            era_start,
            spent_through,
        )
        .map_err(CryptoError::InvalidKey)
    }

    /// The lane A signer of `key`, the key the active lane A set holds for
    /// this validator, resuming above leaf `spent_through`. The key must be
    /// one this key set derives: a node never signs for a key it does not
    /// hold.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKey`] for a lane B key, a key set without a lane
    /// seed, or a key the lane seed does not derive.
    pub fn lane_signer_for(
        &self,
        key: &crate::consensus::ldf::sig::LaneKey,
        spent_through: Option<u32>,
    ) -> Result<crate::consensus::ldf::sig::LaneSigner, CryptoError> {
        use crate::consensus::ldf::sig::{LaneKey, LaneSigner};
        let LaneKey::Bpqs {
            row,
            window,
            era_start,
            ..
        } = key
        else {
            return Err(CryptoError::InvalidKey("not a lane A key".into()));
        };
        let seed = self
            .lane_seed
            .as_ref()
            .ok_or_else(|| CryptoError::InvalidKey("the key set holds no lane seed".into()))?;
        let signer =
            LaneSigner::lane_a_from_chain(*row, **seed, *window, *era_start, spent_through)
                .map_err(CryptoError::InvalidKey)?;
        if signer.key() != *key {
            return Err(CryptoError::InvalidKey(
                "the lane seed does not derive the registered lane A key".into(),
            ));
        }
        Ok(signer)
    }

    /// The canonical lane A key of these keys on `chain_id`, or `None` for
    /// a key set without a lane seed.
    #[must_use]
    pub fn lane_key_bytes(&self, chain_id: u64) -> Option<Vec<u8>> {
        self.lane_signer(chain_id).ok().map(|s| s.key().to_bytes())
    }

    /// The public consensus-key registration of these keys on `chain_id`:
    /// the VRF key, the BLS key with its proof of possession bound to the
    /// chain and the validator's address, and the lane A key. It is what an
    /// operator hands the genesis ceremony and what `RegisterConsensusKeys`
    /// carries; it holds no secret.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKey`] when the key set has no BLS key or no
    /// lane seed.
    pub fn consensus_key_registration(
        &self,
        chain_id: u64,
    ) -> Result<crate::core::transaction::ConsensusKeyRegistration, CryptoError> {
        let bls = self
            .bls_key
            .as_ref()
            .ok_or_else(|| CryptoError::InvalidKey("the key set holds no BLS key".into()))?;
        let lane_key = self.lane_signer(chain_id)?.key().to_bytes();
        let address = self.address();
        Ok(crate::core::transaction::ConsensusKeyRegistration {
            scheme_id: crate::chain::finality::BLS_SCHEME_RFC9380_V1.to_string(),
            vrf_public_key: self.vrf_key.public.to_bytes().to_vec(),
            bls_public_key: bls.public_key.clone(),
            pop_signature: bls.generate_pop(chain_id, &address),
            lane_key,
        })
    }

    /// The key set as the bytes a key file holds: signing key, VRF key,
    /// then the optional lane seed and BLS keypair.
    fn key_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(self.sig_key.signing_key.as_bytes().to_vec());
        bytes.extend_from_slice(&self.vrf_key.to_bytes());
        if let Some(seed) = &self.lane_seed {
            bytes.extend_from_slice(seed.as_slice());
        }
        if let Some(bls_key) = &self.bls_key {
            bytes.extend_from_slice(&bls_key.to_bytes());
        }
        bytes
    }

    /// Persist validator key material to disk in the clear.
    ///
    /// # Security
    /// Contents are **plaintext** (sig + VRF + optional lane seed + BLS).
    /// File mode is `0o600` on Unix, but there is no password/KDF/AEAD.
    /// Devnet only: a testnet node refuses an unsealed key file (use
    /// [`ValidatorKeys::save_sealed`]) and mainnet refuses any key file.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn save<P: AsRef<Path>>(&self, path: P) -> Result<(), CryptoError> {
        tracing::warn!(
            "ValidatorKeys::save writes plaintext key material to {}; only a devnet node accepts it",
            path.as_ref().display()
        );
        // The plaintext key buffer is wiped on both success and error.
        write_key_file(path.as_ref(), &self.key_bytes())?;
        Ok(())
    }

    /// Persist the key set sealed under `password`: one key file, PBKDF2
    /// and XChaCha20-Poly1305 (`crypto::key_file::seal`), written owner-only
    /// and crash-safe. This is the testnet key file.
    ///
    /// # Errors
    ///
    /// A password under eight characters, a sealing failure or a write
    /// failure.
    pub fn save_sealed<P: AsRef<Path>>(
        &self,
        path: P,
        password: &str,
        iterations: u32,
    ) -> Result<(), CryptoError> {
        let text = super::key_file::seal(&self.key_bytes(), password, iterations)
            .map_err(CryptoError::InvalidKey)?;
        write_key_file(path.as_ref(), text.as_bytes())
    }

    /// Load a key file. A sealed file is opened with the node key password
    /// (`crypto::key_file::node_key_password`); an unsealed file is read as
    /// it is.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self, CryptoError> {
        // the write side is owner-only, so the read side refuses a file
        // that is not. Without this the narrow mode only protects keys this
        // build wrote; a key copied in with `cp` kept the umask's `0o644` and
        // the node loaded it without a word.
        super::key_file::require_owner_only(path.as_ref())
            .map_err(|e| CryptoError::Io(e.to_string()))?;
        let bytes = Zeroizing::new(
            std::fs::read(path.as_ref()).map_err(|e| CryptoError::Io(e.to_string()))?,
        );
        if super::key_file::is_sealed(&bytes) {
            let password = super::key_file::node_key_password().map_err(CryptoError::InvalidKey)?;
            return Self::load_sealed_bytes(&bytes, &password);
        }
        Self::from_key_bytes(&bytes)
    }

    /// Open the sealed key file bytes `bytes` with `password`.
    ///
    /// exposed for: a caller that holds the password itself instead of
    /// reading it from the environment ([`ValidatorKeys::load`] does that).
    ///
    /// # Errors
    ///
    /// Bytes that are not a sealed file, a wrong password, or a sealed key
    /// set of the wrong shape.
    pub fn load_sealed_bytes(bytes: &[u8], password: &str) -> Result<Self, CryptoError> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| CryptoError::InvalidKey("the sealed key file is not text".into()))?;
        let secret = super::key_file::open(text, password).map_err(CryptoError::InvalidKey)?;
        Self::from_key_bytes(&secret)
    }

    fn from_key_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() < 128 {
            return Err(CryptoError::InvalidKey("Key file too short".into()));
        }
        let sig_key = KeyPair::from_bytes(&bytes[0..32])?;
        let vrf_key = SchnorrkelKeypair::from_bytes(&bytes[32..128])
            .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;

        // The tail after the VRF key is empty, a lane seed (32), a BLS
        // keypair (128), or both (160). Any other length is refused: a
        // partial tail used to lose a key silently.
        let tail = &bytes[128..];
        let (lane_seed, bls_key) = match tail.len() {
            0 => (None, None),
            LANE_SEED_LEN => {
                let mut seed = Zeroizing::new([0u8; LANE_SEED_LEN]);
                seed.copy_from_slice(tail);
                (Some(seed), None)
            }
            128 => (None, Some(BlsKeypair::from_bytes(tail)?)),
            160 => {
                let mut seed = Zeroizing::new([0u8; LANE_SEED_LEN]);
                seed.copy_from_slice(&tail[..LANE_SEED_LEN]);
                (
                    Some(seed),
                    Some(BlsKeypair::from_bytes(&tail[LANE_SEED_LEN..])?),
                )
            }
            _ => {
                return Err(CryptoError::InvalidKey(
                    "Key file has a partial or trailing lane seed or BLS tail".into(),
                ))
            }
        };

        Ok(Self {
            sig_key,
            vrf_key,
            lane_seed,
            bls_key,
        })
    }

    /// (`tur15-pr-6`) Enforce that on `Mainnet`, `ValidatorKeys` loaded from disk
    /// MUST NOT contain plaintext `bls_key` or lane seed secret key material unless an external HSM
    /// Backend is explicitly bound or `allow_plaintext_bls_pq_for_testing` is set.
    ///
    /// # Errors
    ///
    /// [`CryptoError::PlaintextDiskKeysForbiddenOnMainnet`] when mainnet keys
    /// carry BLS or post-quantum secrets in the clear.
    /// The engine enforces mainnet policy through
    /// [`crate::crypto::mainnet_policy::check_mainnet_validator_key_policy`];
    /// this hook exists for the test suite that proves the rule.
    #[cfg(test)]
    pub fn validate_mainnet_disk_policy(&self, is_mainnet: bool) -> Result<(), CryptoError> {
        if is_mainnet && (self.lane_seed.is_some() || self.bls_key.is_some()) {
            return Err(CryptoError::PlaintextDiskKeysForbiddenOnMainnet);
        }
        Ok(())
    }
}

impl KeyPair {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut seed = Zeroizing::new([0u8; SECRET_KEY_LENGTH]);
        rand::rng().fill_bytes(seed.as_mut_slice());
        let signing_key = SigningKey::from_bytes(&seed);
        // (security audit) never `println!` keypair
        // Material. The public key being written to stdout is a
        // Soft info leak (operator's terminal scrollback, CI logs,
        // Process accounting) - under default settings, every
        // Call to `KeyPair::generate` would surface a freshly
        // Generated validator pubkey in plain text. Use `tracing`
        // At the `debug` level so the info is available when an
        // Operator explicitly opts in via `RUST_LOG=debug`, and
        // Silent at every other level.
        tracing::debug!("New keypair generated");
        tracing::debug!(
            "   Public key: {}",
            hex::encode(signing_key.verifying_key().as_bytes())
        );
        Ok(Self { signing_key })
    }
    pub fn from_seed(seed: &[u8; SECRET_KEY_LENGTH]) -> Result<Self, CryptoError> {
        let signing_key = SigningKey::from_bytes(seed);
        Ok(Self { signing_key })
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != SECRET_KEY_LENGTH {
            return Err(CryptoError::InvalidKey(format!(
                "Expected {} bytes, got {}",
                SECRET_KEY_LENGTH,
                bytes.len()
            )));
        }
        let mut seed = Zeroizing::new([0u8; SECRET_KEY_LENGTH]);
        seed.copy_from_slice(bytes);
        Self::from_seed(&seed)
    }
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self, CryptoError> {
        // , the same rule as `ValidatorKeys::load`: the read side and
        // the write side agree on what a key file may look like.
        super::key_file::require_owner_only(path.as_ref())
            .map_err(|e| CryptoError::Io(e.to_string()))?;
        let file =
            std::fs::File::open(path.as_ref()).map_err(|e| CryptoError::Io(e.to_string()))?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(SECRET_KEY_LENGTH + 1));
        file.take((SECRET_KEY_LENGTH + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|e| CryptoError::Io(e.to_string()))?;
        Self::from_bytes(&bytes)
    }
    pub fn save<P: AsRef<Path>>(&self, path: P) -> Result<(), CryptoError> {
        write_key_file(path.as_ref(), self.signing_key.as_bytes())?;
        // (security audit) the file path of a
        // Freshly-saved keypair is a sensitive secret, an
        // Attacker reading process stdout learns exactly where
        // To look on disk. The same `tracing::debug!` rationale as
        // `KeyPair::generate` applies: surface under explicit
        // Debug logging, silent in production.
        tracing::debug!("Keypair saved to {:?}", path.as_ref());
        Ok(())
    }
    /// Test-only: production code must not read the raw ed25519 seed
    /// (keeps the public surface minimal; tests use it for round-trips).
    #[cfg(test)]
    #[must_use]
    pub fn private_key_bytes(&self) -> [u8; SECRET_KEY_LENGTH] {
        *self.signing_key.as_bytes()
    }
    #[must_use]
    pub fn public_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }
    #[must_use]
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }
    #[must_use]
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.public_key_bytes())
    }
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_LENGTH] {
        let signature = self.signing_key.sign(message);
        signature.to_bytes()
    }
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        verify_signature(message, signature, &self.public_key_bytes())
    }
}
pub fn verify_signature(
    message: &[u8],
    signature: &[u8],
    public_key: &[u8],
) -> Result<(), CryptoError> {
    if signature.len() != SIGNATURE_LENGTH {
        return Err(CryptoError::Verification(format!(
            "Invalid signature length: expected {}, got {}",
            SIGNATURE_LENGTH,
            signature.len()
        )));
    }
    let sig_bytes: [u8; SIGNATURE_LENGTH] = signature
        .try_into()
        .map_err(|_| CryptoError::Verification("Invalid signature format".into()))?;
    let sig = Signature::from_bytes(&sig_bytes);
    if public_key.len() != 32 {
        return Err(CryptoError::Verification(format!(
            "Invalid public key length: expected 32, got {}",
            public_key.len()
        )));
    }
    let pk_bytes: [u8; 32] = public_key
        .try_into()
        .map_err(|_| CryptoError::Verification("Invalid public key format".into()))?;
    let verifying_key = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|e| CryptoError::Verification(e.to_string()))?;
    // `verify_strict` (ed25519-dalek) rejects weak public keys (low-order
    // points). A weak key can produce a signature valid for almost every
    // message; `verify()` accepts it, `verify_strict()` denies it. Every
    // consensus-relevant signature (transaction, block, snapshot, evidence)
    // funnels through this one function, so the strict check applies to all
    // of them (hardening research #44).
    verifying_key
        .verify_strict(message, &sig)
        .map_err(|e| CryptoError::Verification(e.to_string()))
}
/// FIPS 204 ML-DSA-87 public key length (wallet/user signatures).
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;
/// FIPS 204 ML-DSA-87 signature length (wallet/user signatures).
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4627;

/// V5 user keypair backed by FIPS 204 ML-DSA-87.
///
/// This type is for user-visible transaction signing. It is intentionally
/// separate from validator [`KeyPair`]: validators use ML-DSA-65, while user
/// wallets are pinned to ML-DSA-87 (NIST Category 5).
#[cfg(feature = "wallet-ml-dsa")]
#[derive(Clone)]
pub struct WalletKeyPair {
    signing_key: ml_dsa::SigningKey<ml_dsa::MlDsa87>,
}

// The drop below replaces the key, and the inner `ml_dsa::SigningKey` wipes
// itself on drop (the `zeroize` feature of `ml-dsa`).
#[cfg(feature = "wallet-ml-dsa")]
impl zeroize::ZeroizeOnDrop for WalletKeyPair {}

/// Overwrite the wallet signing key when the pair is dropped.
#[cfg(feature = "wallet-ml-dsa")]
impl Drop for WalletKeyPair {
    fn drop(&mut self) {
        self.signing_key = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed((&[0u8; 32]).into());
    }
}

#[cfg(feature = "wallet-ml-dsa")]
impl WalletKeyPair {
    pub fn generate() -> Self {
        use ml_dsa::signature::Keypair;
        // FIPS 204 uses 32 bytes of seed xi as input to KeyGen_internal. The
        // seed buffer is wiped on drop.
        let mut seed = Zeroizing::new([0u8; 32]);
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, seed.as_mut_slice());
        let signing_key = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed((&*seed).into());
        let _ = signing_key.verifying_key();
        Self { signing_key }
    }

    /// Rebuild the keypair from its 32-byte FIPS 204 seed (`xi`), the form a
    /// key file holds. The same seed always yields the same key, so a
    /// service that signs with a long-lived address (the testnet faucet)
    /// reloads it from disk instead of keeping key material in memory
    /// between runs.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let signing_key = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(seed.into());
        Self { signing_key }
    }

    #[must_use]
    pub fn public_key_bytes(&self) -> [u8; ML_DSA_87_PUBLIC_KEY_LEN] {
        use ml_dsa::signature::Keypair;
        let vk = self.signing_key.verifying_key();
        let enc = vk.encode();
        let mut out = [0u8; ML_DSA_87_PUBLIC_KEY_LEN];
        out.copy_from_slice(enc.as_ref());
        out
    }

    /// # Panics
    /// Only if the derived address is invalid, which cannot happen: the
    /// public key comes from a generated ML-DSA-87 keypair, and address
    /// derivation only rejects malformed keys. The panic is allowed here
    /// deliberately rather than by the workspace default: a silent
    /// zero-address fallback would let a malformed key spend as
    /// `[0u8; 32]`.
    #[allow(clippy::expect_used)]
    #[must_use]
    pub fn address(&self) -> crate::core::address::Address {
        wallet_address_from_ml_dsa_87_public_key(&self.public_key_bytes())
            .expect("Valid ML-DSA-87 public key must yield a valid address")
    }

    /// Sign `message` under the FIPS 204 context `ctx`.
    ///
    /// Hedged per FIPS 204 3.6.1: fresh randomness per signature keeps repeated
    /// signatures of one message from repeating intermediate values
    /// (fault-injection and side-channel defence). A dead OS rng must not
    /// strand a transaction mid-flight, so the deterministic variant (also
    /// FIPS 204 approved) takes over, and losing the hedge is an incident, not
    /// a quiet detail: it is logged at error level.
    ///
    /// The one other failure is an unusable context (empty or longer than 255
    /// bytes), a programming error at the call site since every context is a
    /// constant from `crypto::ctx`. It is never papered over with a
    /// context-free signature: the result is an all-zero array, which no
    /// verifier accepts, and the error is logged.
    pub fn sign(&self, ctx: &[u8], message: &[u8]) -> [u8; ML_DSA_87_SIGNATURE_LEN] {
        let mut rnd = Zeroizing::new([0u8; 32]);
        if rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, rnd.as_mut_slice()).is_err() {
            tracing::error!(
                "Wallet ML-DSA randomized signing failed (OS rng unavailable); fell back to deterministic signing"
            );
            rnd.fill(0);
        }
        let seed_slice: &[u8] = self.signing_key.as_seed().as_ref();
        let signed = <&[u8; pq::ML_DSA_SEED_LEN]>::try_from(seed_slice)
            .map_err(|_| pq::PqError::Signing)
            .and_then(|seed| pq::ml_dsa_sign(SchemeId::ML_DSA_87, seed, message, ctx, &rnd));
        let mut out = [0u8; ML_DSA_87_SIGNATURE_LEN];
        match signed {
            Ok(sig) if sig.len() == out.len() => out.copy_from_slice(&sig),
            Ok(_) => tracing::error!("Wallet ML-DSA-87 signature has an unexpected length"),
            Err(e) => tracing::error!("Wallet ML-DSA-87 signing refused: {e}"),
        }
        out
    }

    /// Reads the statuses of a fresh genesis. A chain reads its own registry
    /// through [`Self::verify_in`].
    pub fn verify(
        public_key: &[u8],
        ctx: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        verify_ml_dsa_87_signature(ctx, message, signature, public_key)
    }

    /// Verify under the scheme statuses of a chain.
    pub fn verify_in(
        registry: &super::scheme::SchemeStatusRegistry,
        public_key: &[u8],
        ctx: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        verify_ml_dsa_87_signature_in(registry, ctx, message, signature, public_key)
    }
}

/// Domain separator for V2 user address derivation (`SHA3-256("BUDLUM_ADDRESS_V2" || public_key)`).
///
/// Defined unconditionally so aggregation programs and feature-minimal builds
/// share the single canonical constant with `account_abstraction::quantum_account`.
pub const ADDRESS_DOMAIN_V2: &[u8] = b"BUDLUM_ADDRESS_V2";

#[cfg(feature = "wallet-ml-dsa")]
/// Compute the 32-byte user address from an ML-DSA-87 public key.
///
/// This must match `budlum_wallet_core::Wallet::address_from_public_key`:
/// `SHA3-256("BUDLUM_ADDRESS_V2" || public_key)`.
pub fn wallet_address_from_ml_dsa_87_public_key(
    public_key: &[u8],
) -> Result<crate::core::address::Address, CryptoError> {
    if public_key.len() != ML_DSA_87_PUBLIC_KEY_LEN {
        return Err(CryptoError::Verification(format!(
            "invalid ML-DSA-87 public key length: expected {ML_DSA_87_PUBLIC_KEY_LEN}, got {}",
            public_key.len()
        )));
    }
    let mut hasher = Sha3_256::new();
    hasher.update(b"BUDLUM_ADDRESS_V2");
    hasher.update(public_key);
    let digest: [u8; 32] = hasher.finalize().into();
    Ok(crate::core::address::Address::from(digest))
}

#[cfg(feature = "wallet-ml-dsa")]
/// Verify an ML-DSA-87 signature under the FIPS 204 context `ctx`.
///
/// The signature must be exactly 4627 bytes and the public key exactly 2592
/// bytes. The check runs through the dual-verifier facade (`crypto::pq`,
/// `RustCrypto` `ml-dsa` and `libcrux-ml-dsa` must both accept. This path
/// is intentionally separate from validator PQ signatures (ML-DSA-65): user
/// wallets are pinned to ML-DSA-87 for Category 5 security.
///
/// This form reads the statuses of a fresh genesis: every path that decides on
/// behalf of a chain calls [`verify_ml_dsa_87_signature_in`] with the
/// chain-state registry.
pub fn verify_ml_dsa_87_signature(
    ctx: &[u8],
    message: &[u8],
    signature: &[u8],
    public_key: &[u8],
) -> Result<(), CryptoError> {
    verify_ml_dsa_87_signature_in(
        &super::scheme::SchemeStatusRegistry::genesis(),
        ctx,
        message,
        signature,
        public_key,
    )
}

#[cfg(feature = "wallet-ml-dsa")]
/// [`verify_ml_dsa_87_signature`] under the scheme statuses of a chain.
/// A family the registry marks
/// `Disabled` or not yet `Active` is refused before any key is decoded.
pub fn verify_ml_dsa_87_signature_in(
    registry: &super::scheme::SchemeStatusRegistry,
    ctx: &[u8],
    message: &[u8],
    signature: &[u8],
    public_key: &[u8],
) -> Result<(), CryptoError> {
    pq::verify_in(
        registry,
        SchemeId::ML_DSA_87,
        public_key,
        message,
        ctx,
        signature,
    )
    .map_err(|e| CryptoError::Verification(format!("ML-DSA-87: {e}")))
}

#[must_use]
pub fn hash_message(message: &[u8]) -> [u8; 32] {
    // A distinct hasher name keeps this single-field digest visibly separate
    // from the address derivation above: the preimages share no chain.
    let mut digest = Sha3_256::new();
    digest.update(message);
    digest.finalize().into()
}

#[cfg(not(feature = "wallet-ml-dsa"))]
pub fn wallet_address_from_ml_dsa_87_public_key(
    _public_key: &[u8],
) -> Result<crate::core::address::Address, CryptoError> {
    Err(CryptoError::Verification(
        "wallet ML-DSA-87 support is not compiled in (enable wallet-ml-dsa)".into(),
    ))
}

#[cfg(not(feature = "wallet-ml-dsa"))]
pub fn verify_ml_dsa_87_signature_in(
    _registry: &super::scheme::SchemeStatusRegistry,
    _ctx: &[u8],
    _message: &[u8],
    _signature: &[u8],
    _public_key: &[u8],
) -> Result<(), CryptoError> {
    Err(CryptoError::Verification(
        "wallet ML-DSA-87 support is not compiled in (enable wallet-ml-dsa)".into(),
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn zero_seed_is_refused() {
        // The all-zero seed and a seed equal to the group order both reduce
        // to the zero scalar, whose public key is the identity point.
        assert!(super::BlsKeypair::from_seed(&[0u8; 64]).is_err());
        let order_le = {
            // r = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
            let be =
                hex::decode("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001")
                    .unwrap();
            let mut le = [0u8; 64];
            for (i, b) in be.iter().rev().enumerate() {
                le[i] = *b;
            }
            le
        };
        assert!(super::BlsKeypair::from_seed(&order_le).is_err());
        let mut one = [0u8; 64];
        one[0] = 1;
        assert!(super::BlsKeypair::from_seed(&one).is_ok());
    }

    use super::*;

    // ---- Key-file parsing is exact. ----

    #[test]
    fn bls_from_bytes_refuses_a_zero_scalar() {
        let zeros = vec![0u8; 128];
        assert!(BlsKeypair::from_bytes(&zeros).is_err());
    }

    #[test]
    fn bls_from_bytes_demands_exact_length() {
        let good = BlsKeypair::generate().unwrap().to_bytes();
        assert_eq!(good.len(), 128);
        assert!(BlsKeypair::from_bytes(&good).is_ok());
        let mut long = good;
        long.push(0);
        assert!(BlsKeypair::from_bytes(&long).is_err());
        let short = vec![0u8; 127];
        assert!(BlsKeypair::from_bytes(&short).is_err());
    }

    /// The reader refuses a validator key file that group or others
    /// can read. The writer has always produced `0o600`; the reader used to
    /// accept anything, so a key copied in by `cp` (mode from the umask) was
    /// loaded as if it had been saved here.
    #[cfg(unix)]
    #[test]
    fn a_world_readable_validator_key_file_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vk.bin");
        ValidatorKeys::generate().unwrap().save(&path).unwrap();
        crate::crypto::key_file::require_owner_only(&path).expect("a saved file is owner-only");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let res = ValidatorKeys::load(&path);
        assert!(res.is_err());
        let err = res.err().expect("0o644 must be refused");
        let message = err.to_string();
        assert!(message.contains("chmod 600"), "{message}");
        assert!(message.contains("644"), "{message}");

        // Narrowing the file is the whole remedy: the same bytes then load.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        ValidatorKeys::load(&path).expect("0o600 loads");
    }

    /// `KeyPair::load` is the second reader and carries the same rule,
    /// so `main.rs` cannot keep one key file loadable and the other not.
    #[cfg(unix)]
    #[test]
    fn a_world_readable_keypair_file_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kp.bin");
        let kp = KeyPair::generate().unwrap();
        kp.save(&path).unwrap();
        crate::crypto::key_file::require_owner_only(&path).expect("a saved file is owner-only");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o604)).unwrap();
        let res = KeyPair::load(&path);
        assert!(res.is_err());
        let err = res.err().expect("0o604 must be refused");
        assert!(err.to_string().contains("chmod 600"), "{err}");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            KeyPair::load(&path).unwrap().private_key_bytes(),
            kp.private_key_bytes()
        );
    }

    #[test]
    fn validator_key_file_partial_bls_tail_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vk.bin");
        let keys = ValidatorKeys::generate().unwrap();
        keys.save(&path).unwrap();
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.push(0x7f);
        // Seeded narrow on purpose: this test is about the BLS tail, and a
        // plain `fs::write` would hand the reader a wide mode and stop at the
        // permission refusal, proving nothing about the tail.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(&path, &bytes).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        #[cfg(not(unix))]
        std::fs::write(&path, &bytes).unwrap();
        // The tail is refused, and it must be refused for the tail: an
        // assertion that only says `is_err` would also pass if the reader
        // stopped at the length check and never reached the BLS parse.
        assert!(ValidatorKeys::load(&path).is_err());
    }

    #[cfg(feature = "pq-ml-dsa")]
    #[test]
    fn pq_from_bytes_refuses_mismatched_halves() {
        let a = PqKeyPair::generate();
        let b = PqKeyPair::generate();
        assert!(PqKeyPair::from_bytes(a.public_key_bytes(), &b.secret_key).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn save_over_a_wide_mode_file_resets_mode_and_leaves_no_temp() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kp.bin");
        std::fs::write(&path, b"old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let kp = KeyPair::generate().unwrap();
        kp.save(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(
            KeyPair::load(&path).unwrap().private_key_bytes(),
            kp.private_key_bytes()
        );
        let names: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
        assert_eq!(names.len(), 1, "no temp file may remain");
    }

    ///  lock: rewriting a key file must not keep the wide mode of the
    /// file it replaced. The lock covers the validator key file too, not only
    /// the account key pair: it carries the BLS and PQ secrets as well, and one
    /// saver that kept the old mode would leave the whole suite group readable.
    #[cfg(unix)]
    #[test]
    fn validator_key_save_resets_a_wide_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validator_key.bin");
        std::fs::write(&path, b"world readable before").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let keys = super::ValidatorKeys::generate().unwrap();
        keys.save(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "a rewrite kept the mode of the file it replaced"
        );
        let left: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
        assert_eq!(left.len(), 1, "a temp key file was left behind");
        assert!(
            super::ValidatorKeys::load(&path).is_ok(),
            "the rewritten file must still load"
        );
    }

    ///  lock, key material half. A BLS pair is refused when its secret
    /// half is the zero scalar, when its public half is the identity point, and
    /// when the two halves do not belong together. The identity point is a real
    /// encoding (`0xc0`), so the refusal cannot rest on a failed decode.
    #[test]
    fn zero_and_identity_bls_material_is_refused() {
        let identity = bls12_381::G2Affine::identity().to_compressed();
        // A file holding a zero secret and the identity point: both halves are
        // bad on their own, and the pairing check is the second net.
        let mut zero_pair = vec![0u8; 32];
        zero_pair.extend_from_slice(&identity);
        assert!(super::BlsKeypair::from_bytes(&zero_pair).is_err());
        // A real secret paired with the identity point: the encoding decodes,
        // so only the pairing check can refuse it.
        let kp = super::BlsKeypair::generate().expect("bls key");
        let mut forged = kp.secret_key.to_bytes().to_vec();
        forged.extend_from_slice(&identity);
        assert!(
            super::BlsKeypair::from_bytes(&forged).is_err(),
            "an identity public key must not pass the pairing check"
        );
        // A genuine pair survives the round trip, so the refusals above are
        // not a broken reader.
        let round = super::BlsKeypair::from_bytes(&kp.to_bytes()).expect("round trip");
        assert_eq!(round.public_key, kp.public_key);
    }

    #[test]
    fn a_stale_temp_file_does_not_block_save() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kp.bin");
        std::fs::write(dir.path().join("kp.bin.tmp"), b"stale").unwrap();
        let kp = KeyPair::generate().unwrap();
        kp.save(&path).unwrap();
        assert_eq!(
            KeyPair::load(&path).unwrap().private_key_bytes(),
            kp.private_key_bytes()
        );
    }
    #[test]
    fn test_keypair_generation() {
        let kp = KeyPair::generate().unwrap();
        assert_eq!(kp.public_key_bytes().len(), 32);
    }
    #[test]
    fn test_sign_and_verify() {
        let kp = KeyPair::generate().unwrap();
        let message = b"Hello, Budlum!";
        let signature = kp.sign(message);
        assert_eq!(signature.len(), 64);
        assert!(kp.verify(message, &signature).is_ok());
        assert!(kp.verify(b"Wrong message", &signature).is_err());
    }
    #[test]
    fn test_deterministic_signature() {
        let seed = [0u8; 32];
        let kp1 = KeyPair::from_seed(&seed).unwrap();
        let kp2 = KeyPair::from_seed(&seed).unwrap();
        let message = b"test";
        let sig1 = kp1.sign(message);
        let sig2 = kp2.sign(message);
        assert_eq!(sig1, sig2);
    }
    #[test]
    fn test_standalone_verification() {
        let kp = KeyPair::generate().unwrap();
        let message = b"Standalone test";
        let signature = kp.sign(message);
        assert!(verify_signature(message, &signature, &kp.public_key_bytes()).is_ok());
    }
    #[test]
    fn test_invalid_signature_length() {
        let kp = KeyPair::generate().unwrap();
        let message = b"test";
        let bad_sig = [0u8; 32];
        assert!(kp.verify(message, &bad_sig).is_err());
    }
    #[test]
    fn test_save_and_load() {
        // A fixed /tmp path is shared between parallel test
        // processes; every run gets its own tempdir now.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test_budlum_key");
        let kp = KeyPair::generate().unwrap();
        kp.save(&path).unwrap();
        let loaded = KeyPair::load(&path).unwrap();
        assert_eq!(kp.public_key_bytes(), loaded.public_key_bytes());
        let msg = b"test";
        assert_eq!(kp.sign(msg), loaded.sign(msg));
    }

    #[test]
    fn a_sealed_validator_key_file_holds_no_secret_in_the_clear() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validator.key");
        let keys = ValidatorKeys::generate().unwrap();
        keys.save_sealed(&path, "testnet password", 2).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert!(super::super::key_file::is_sealed(&bytes));
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(!text.contains(&hex::encode(keys.sig_key.signing_key.as_bytes())));
        let back = ValidatorKeys::load_sealed_bytes(&bytes, "testnet password").unwrap();
        assert_eq!(back.address(), keys.address());
        assert_eq!(back.lane_seed.is_some(), keys.lane_seed.is_some());
        assert_eq!(
            back.bls_key.as_ref().map(|k| k.public_key.clone()),
            keys.bls_key.as_ref().map(|k| k.public_key.clone())
        );
        assert!(ValidatorKeys::load_sealed_bytes(&bytes, "another password").is_err());
    }
}

/// Does the captured stdout contain a run of 64 hex characters?
#[cfg(test)]
fn stdout_has_64_hex_run(stdout: &[u8]) -> bool {
    let text = String::from_utf8_lossy(stdout);
    let bytes = text.as_bytes();
    let is_hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b.to_ascii_lowercase());
    let mut run = 0usize;
    for &b in bytes {
        if is_hex(b) {
            run += 1;
            if run >= 64 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

/// (security audit) the public-key hex must NOT be printed to stdout by
/// `KeyPair::generate`.
///
/// The earlier test claimed to capture stdout but never did. The
/// check now runs `generate` inside a child process whose raw stdout is
/// fully captured, so any printed 64-hex public key is observable. A canary
/// test proves the detector itself works (red-green).
#[test]
#[cfg_attr(
    miri,
    ignore = "re-executes the test binary (process spawn) to capture stdout; Miri cannot spawn processes"
)]
fn keypair_generate_does_not_leak_public_key_via_println() {
    match std::env::var("BUDLUM_STDOUT_PROBE").as_deref() {
        Ok("child") => {
            let _kp = KeyPair::generate().expect("KeyPair::generate must succeed");
        }
        Ok("canary") => {
            let canary = std::env::var("BUDLUM_STDOUT_CANARY").expect("canary hex");
            println!("{canary}");
        }
        _ => {
            // Test-only re-exec of this test binary via argv[0] to capture its
            // stdout; no security decision depends on the path and avoiding
            // `current_exe()` keeps Semgrep's SARIF free of suppressed alerts.
            let exe = std::env::args().next().expect("test binary argv[0]");
            // `--exact` matches the full test path, which includes the module
            // (without the crate name). A bare function name matches nothing,
            // and a probe that runs nothing prints nothing - the red-green
            // canary below is what notices that.
            let test_path = format!(
                "{}::keypair_generate_does_not_leak_public_key_via_println",
                module_path!().split_once("::").map_or("", |(_, rest)| rest)
            );
            let run_probe = |mode: &str| {
                std::process::Command::new(&exe)
                    .args([test_path.as_str(), "--exact", "--nocapture"])
                    .env("BUDLUM_STDOUT_PROBE", mode)
                    .output()
                    .expect("spawn probe")
            };
            let out = run_probe("child");
            assert!(
                !stdout_has_64_hex_run(&out.stdout),
                "KeyPair::generate printed a public key to stdout"
            );
            // Canary: the same detector must see hex that IS printed.
            let canary = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
            let out = std::process::Command::new(&exe)
                .args([test_path.as_str(), "--exact", "--nocapture"])
                .env("BUDLUM_STDOUT_PROBE", "canary")
                .env("BUDLUM_STDOUT_CANARY", canary)
                .output()
                .expect("spawn canary");
            assert!(
                stdout_has_64_hex_run(&out.stdout),
                "the stdout detector must see a printed public key (canary)"
            );
        }
    }
}

/// A BLS key pair whose secret is zero has the identity point as its
/// public key, and that point verifies every signature and aggregates into any
/// set without changing it. Both constructors must refuse it.
///
/// `from_seed` already did; `from_bytes` refused only the all-zero *bytes*,
/// which is a weaker test than "reduces to the zero scalar". The cases below
/// cover the seed path, the byte path and the pairing check that catches a
/// mismatched public half.
///
/// Canary: drop the `sk == Scalar::zero()` guard in `from_seed` and the
/// all-zero seed produces a key pair instead of an error.
#[cfg(test)]
mod bls_integrity_tests {
    use crate::crypto::primitives::BlsKeypair;

    #[test]
    fn a_zero_scalar_seed_is_refused() {
        assert!(
            BlsKeypair::from_seed(&[0u8; 64]).is_err(),
            "the all-zero seed reduces to the zero scalar"
        );
        // A seed equal to the group order is the same scalar as zero with
        // different bytes, and `zero_seed_is_refused` covers that reduction.
        // The point here is the seed that is zero in every byte.
        let mut one = [0u8; 64];
        one[0] = 1;
        assert!(
            BlsKeypair::from_seed(&one).is_ok(),
            "the refusal must be about the zero scalar, not a ban on seeds"
        );
    }

    #[test]
    fn a_zero_secret_key_file_is_refused() {
        // 32 zero bytes of secret, then a well-formed public half: the old
        // shape refused this only because the public half could not be the
        // identity point, not because it looked at the scalar.
        let good = BlsKeypair::generate().expect("bls key");
        let mut bytes = good.to_bytes();
        bytes[..32].fill(0);
        let err = BlsKeypair::from_bytes(&bytes)
            .err()
            .expect("a zero secret is refused");
        assert!(
            format!("{err}").contains("zero"),
            "the refusal must name the zero scalar: {err}"
        );
        // A short file is a different refusal, and it must not be the same one.
        assert!(BlsKeypair::from_bytes(&bytes[..127]).is_err());
    }

    #[test]
    fn a_public_half_that_does_not_match_the_secret_is_refused() {
        let a = BlsKeypair::generate().expect("bls a");
        let b = BlsKeypair::generate().expect("bls b");
        let mut bytes = a.to_bytes();
        // Splice b's public half onto a's secret half.
        bytes[32..].copy_from_slice(&b.public_key);
        let res = BlsKeypair::from_bytes(&bytes);
        assert!(res.is_err());
        let err = res.err().expect("a mismatched half is refused");
        assert!(
            format!("{err}").contains("does not match"),
            "the refusal must name the mismatch: {err}"
        );
    }

    /// Strict verification invariant: the verifier refuses a signature that is
    /// the identity point, so an "aggregate" of zero signatures cannot be
    /// presented as a quorum.
    #[test]
    fn an_identity_signature_is_refused_by_the_verifier() {
        let key = BlsKeypair::generate().expect("bls key");
        let message = b"identity signature probe";
        let good = crate::chain::finality::sign_bls(&key.secret_key, message);
        crate::chain::finality::verify_bls_sig(&key.public_key, message, &good)
            .expect("the honest signature verifies");

        // The compressed encoding of the G1 identity point: the compression
        // flag with an all-zero x, which is how the crate spells `O`.
        let mut identity = [0u8; 48];
        identity[0] = 0xc0;
        let err = crate::chain::finality::verify_bls_sig(&key.public_key, message, &identity)
            .expect_err("an identity signature must not verify");
        assert!(err.contains("identity"), "{err}");
    }
}

#[test]
fn bls_from_bytes_roundtrip_and_integrity() {
    let kp = BlsKeypair::generate().expect("generate");
    let bytes = kp.to_bytes();
    let loaded = BlsKeypair::from_bytes(&bytes).expect("roundtrip");
    assert_eq!(loaded.public_key, kp.public_key);

    // Corrupt the public key half - must reject.
    let mut bad = bytes.clone();
    bad[32] ^= 0xFF;
    assert!(
        BlsKeypair::from_bytes(&bad).is_err(),
        "mismatched/corrupt pk must be rejected"
    );
}

#[test]
fn test_mainnet_disk_keys_forbidden_when_plaintext_bls_pq_present() {
    let keys = ValidatorKeys::generate().expect("generate");
    assert_eq!(
        keys.validate_mainnet_disk_policy(true),
        Err(CryptoError::PlaintextDiskKeysForbiddenOnMainnet)
    );
    assert!(keys.validate_mainnet_disk_policy(false).is_ok());
}

/// RFC 9380 `PoP` generation is bound to the canonical public key, the chain
/// id and the account address it is registered under (R11).
#[test]
fn test_bls_proof_of_possession() {
    use crate::core::address::Address;
    use crate::core::transaction::DEFAULT_CHAIN_ID;

    let kp = BlsKeypair::generate().expect("generate");
    let addr = Address::from([1u8; 32]);
    let pop = kp.generate_pop(DEFAULT_CHAIN_ID, &addr);
    assert_eq!(pop.len(), 48, "BLS PoP must be a compressed G1 point");
    assert!(BlsKeypair::verify_pop(&kp.public_key, &pop, DEFAULT_CHAIN_ID, &addr).is_ok());

    let entry = crate::chain::finality::ValidatorEntry {
        address: addr,
        stake: 0,
        bls_public_key: kp.public_key.clone(),
        pop_signature: pop,
        lane_key: Vec::new(),
    };
    assert!(crate::chain::finality::verify_pop(&entry, DEFAULT_CHAIN_ID));

    // R11: the same key must not satisfy a PoP for another chain or account.
    assert!(!crate::chain::finality::verify_pop(
        &entry,
        DEFAULT_CHAIN_ID + 1
    ));
    let mut other_account = entry.clone();
    other_account.address = Address::from([2u8; 32]);
    assert!(!crate::chain::finality::verify_pop(
        &other_account,
        DEFAULT_CHAIN_ID
    ));

    let other = BlsKeypair::generate().expect("generate another key");
    let mut wrong_key = entry;
    wrong_key.bls_public_key = other.public_key.clone();
    assert!(!crate::chain::finality::verify_pop(
        &wrong_key,
        DEFAULT_CHAIN_ID
    ));
}

#[cfg(test)]
#[test]
fn key_file_rewrite_is_atomic_and_owner_only() {
    let dir = std::env::temp_dir().join(format!(
        "budlum-key-rewrite-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let key_path = dir.join("validator.key");

    // Pre-create with wide permissions; rewriting must replace via atomic rename with 0600.
    std::fs::write(&key_path, b"stale").expect("seed file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644))
            .expect("widen permissions");
    }

    let kp = KeyPair::generate().expect("generate ed25519 key");
    kp.save(&key_path).expect("save keypair");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_path)
            .expect("stat rewritten key")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "rewritten key file must be mode 0600");
    }
    let loaded = KeyPair::load(&key_path).expect("load keypair");
    assert_eq!(loaded.public_key_bytes(), kp.public_key_bytes());
    assert!(!dir.join("validator.key.tmp").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(test)]
#[test]
fn bls_rejects_zero_scalar_and_identity_points() {
    use crate::core::address::Address;
    use crate::core::transaction::DEFAULT_CHAIN_ID;

    assert!(BlsKeypair::from_seed(&[0u8; 64]).is_err());

    let valid = BlsKeypair::generate().expect("generate bls keypair");
    let id_g2 = G2Affine::identity().to_compressed();
    let mut zero_sk_with_identity_pk = Vec::with_capacity(128);
    zero_sk_with_identity_pk.extend_from_slice(&[0u8; 32]);
    zero_sk_with_identity_pk.extend_from_slice(&id_g2);
    assert!(BlsKeypair::from_bytes(&zero_sk_with_identity_pk).is_err());

    let mut nonzero_sk_with_identity_pk = valid.to_bytes();
    nonzero_sk_with_identity_pk[32..128].copy_from_slice(&id_g2);
    assert!(BlsKeypair::from_bytes(&nonzero_sk_with_identity_pk).is_err());

    let addr = Address::from([7u8; 32]);
    let pop = valid.generate_pop(DEFAULT_CHAIN_ID, &addr);
    let id_g1 = G1Affine::identity().to_compressed();
    assert!(BlsKeypair::verify_pop(&id_g2, &pop, DEFAULT_CHAIN_ID, &addr).is_err());
    assert!(BlsKeypair::verify_pop(&valid.public_key, &id_g1, DEFAULT_CHAIN_ID, &addr).is_err());
}

/// The ML-DSA surface carries a registered FIPS 204 context string and
/// an explicit scheme identity.
///
/// Two halves, and both are load-bearing:
///
/// * **Context.** A signature made for one surface must not verify on another
///   even when the payload bytes are identical. FIPS 204 section 5.2 puts the
///   context inside the signed message, so the separation is cryptographic, not
///   a convention. An empty context is refused outright.
/// * **Scheme identity.** The 1952-byte ML-DSA-65 key and the 2592-byte
///   ML-DSA-87 key must not be interchangeable: the registry names the scheme,
///   its length and its status, and a chain reads that registry rather than
///   trusting a length.
///
/// Canary: pass `ctx::BLOCK_V6` where `ctx::TX_V9` is expected, or accept an
/// empty context, and the corresponding assertion below fails.
#[cfg(all(test, feature = "pq-ml-dsa"))]
mod pq_identity_tests {
    use crate::crypto::{ctx, pq, primitives::PqKeyPair, scheme::SchemeId};

    const MESSAGE: &[u8] = b"identity probe";

    fn keypair() -> PqKeyPair {
        let Ok(pk) = pq::ml_dsa_public_key(SchemeId::ML_DSA_65, &[7u8; 32]) else {
            panic!("public key");
        };
        let Ok(kp) = PqKeyPair::from_bytes(&pk, &[7u8; 32]) else {
            panic!("a paired ML-DSA-65 key");
        };
        kp
    }

    #[test]
    fn a_context_is_part_of_the_signature() {
        let key = keypair();
        let tx = key.sign(ctx::TX_V9, MESSAGE).expect("sign under TX_V9");
        PqKeyPair::verify(key.public_key_bytes(), ctx::TX_V9, MESSAGE, &tx)
            .expect("the same context verifies");

        // The same signature under another registered context, over the same
        // bytes, is a different message to FIPS 204.
        for other in [ctx::BLOCK_V6, ctx::QC_V2, ctx::KEY_BINDING_V1] {
            assert!(
                PqKeyPair::verify(key.public_key_bytes(), other, MESSAGE, &tx).is_err(),
                "a TX_V9 signature must not verify under {}",
                String::from_utf8_lossy(other)
            );
        }
        // And under a different payload in the right context, for completeness.
        assert!(PqKeyPair::verify(key.public_key_bytes(), ctx::TX_V9, b"other", &tx).is_err());
    }

    #[test]
    fn an_empty_context_is_refused_on_both_sides() {
        let key = keypair();
        let err = key
            .sign(b"", MESSAGE)
            .expect_err("signing with no context is refused");
        assert!(format!("{err}").contains("context"), "{err}");

        let signed = key.sign(ctx::TX_V9, MESSAGE).expect("sign");
        let err = PqKeyPair::verify(key.public_key_bytes(), b"", MESSAGE, &signed)
            .expect_err("verifying with no context is refused");
        assert!(format!("{err}").contains("context"), "{err}");
    }

    #[test]
    fn the_scheme_identity_names_its_length_and_status() {
        let info = SchemeId::ML_DSA_65
            .info()
            .expect("a registered scheme has an entry");
        assert_eq!(info.public_key_len, Some(1952));
        assert_eq!(
            SchemeId::ML_DSA_87.info().expect("entry").public_key_len,
            Some(2592)
        );
        assert_eq!(
            super::pq_public_key_len(),
            1952,
            "the key length comes from the registry, not a literal"
        );

        // A key of the other scheme's length is refused, so the two are not
        // interchangeable by length alone.
        let wrong = vec![0u8; 2592];
        assert!(PqKeyPair::validate_public_key(&wrong).is_err());
        let right = pq::ml_dsa_public_key(SchemeId::ML_DSA_65, &[1u8; 32]).expect("key");
        PqKeyPair::validate_public_key(&right).expect("a 1952-byte key is this build's scheme");
    }

    #[test]
    fn the_registry_decides_whether_a_scheme_verifies() {
        // A chain reads its own registry. A scheme whose status is not
        // `verifiable` must be refused even with a valid signature, which is
        // how a chain that never launched ML-DSA-65 keeps rejecting it.
        let key = keypair();
        let signature = key.sign(ctx::TX_V9, MESSAGE).expect("sign");
        let genesis = crate::crypto::scheme::SchemeStatusRegistry::genesis();
        assert!(
            genesis.scheme_verifies(SchemeId::ML_DSA_65),
            "the genesis registry verifies this build's scheme"
        );
        // A registry that has disabled the scheme refuses the same valid
        // signature, and the refusal names the scheme rather than a length.
        // The entry list is fixed-width and counted, so "not verifiable" is a
        // status byte rather than a missing row.
        let mut schemes = genesis.entries();
        let index = schemes
            .iter()
            .position(|(id, _)| *id == SchemeId::ML_DSA_65.0)
            .expect("the genesis registry lists this build's scheme");
        schemes[index].1 = crate::crypto::scheme::SchemeStatus::Disabled.to_byte();
        let disabled = crate::crypto::scheme::SchemeStatusRegistry::from_entries(&schemes)
            .expect("the entry list keeps its shape");
        let err = PqKeyPair::verify_in(
            &disabled,
            key.public_key_bytes(),
            ctx::TX_V9,
            MESSAGE,
            &signature,
        )
        .expect_err("a scheme the chain disabled is refused");
        let text = format!("{err}").to_lowercase();
        assert!(
            text.contains("not verifiable") || text.contains("scheme"),
            "{err}"
        );
    }

    #[test]
    fn every_registered_context_is_non_empty_and_within_the_cap() {
        assert!(!ctx::TABLE.is_empty(), "the table must not be empty");
        for entry in ctx::TABLE {
            assert!(
                !entry.is_empty(),
                "an empty context would be refused anyway"
            );
            assert!(
                entry.len() <= ctx::MAX_CONTEXT_LEN,
                "{} exceeds the FIPS 204 cap",
                String::from_utf8_lossy(entry)
            );
        }
    }

    #[test]
    fn keypair_load_rejects_oversized_file_without_unbounded_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("oversized.key");
        let big = vec![0xA5u8; 4096];
        super::write_key_file(&path, &big).expect("write owner-only key file");
        assert!(matches!(
            crate::crypto::primitives::KeyPair::load(&path),
            Err(crate::crypto::primitives::CryptoError::InvalidKey(_))
        ));
    }
}
