//! The node-side signer: one encrypted key file holds the master seed, the
//! key identifier and the stateful counter. The counter is written, and the
//! file synced, before a signature leaves the signer.
//!
//! Sign-once rule: a counter signs one message. Asking again for the last
//! message returns the stored signature; any other request for a used
//! counter is refused. A file restored from a backup is detected at open
//! time, when the chain has seen a higher counter than the file records.
//!
//! WIRING: unwired - nothing in the node reaches it before the work lane runs;
//! the LDF tests drive it until then.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use super::params::{LmsType, OtsType, I_LEN, N};
use super::tree::{verify, PrivateKey, PublicKey};
use super::LmsError;

const KEY_FILE_VERSION: u32 = 1;

/// The plaintext of the key file. Secret: the master seed.
#[derive(Clone, Serialize, Deserialize)]
struct Sealed {
    lms: u32,
    ots: u32,
    id: [u8; I_LEN],
    master: [u8; N],
    root: [u8; N],
    next_q: u32,
    last: Option<(u32, [u8; N], Vec<u8>)>,
}

impl Drop for Sealed {
    fn drop(&mut self) {
        self.master.zeroize();
    }
}

/// The on-disk envelope.
#[derive(Serialize, Deserialize)]
struct Envelope {
    version: u32,
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
}

fn seal(key: &[u8; 32], sealed: &Sealed) -> Result<Vec<u8>, LmsError> {
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    let mut nonce = [0u8; 24];
    {
        use rand::Rng;
        rand::rng().fill_bytes(&mut nonce);
    }
    let mut plain = bincode::serialize(sealed).map_err(|e| LmsError::Store(e.to_string()))?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(key).map_err(|_| LmsError::Store("cipher key".into()))?;
    let nonce_value =
        XNonce::try_from(nonce.as_slice()).map_err(|_| LmsError::Store("nonce".into()))?;
    let ciphertext = cipher
        .encrypt(&nonce_value, plain.as_slice())
        .map_err(|_| LmsError::Store("encryption".into()));
    plain.zeroize();
    bincode::serialize(&Envelope {
        version: KEY_FILE_VERSION,
        nonce,
        ciphertext: ciphertext?,
    })
    .map_err(|e| LmsError::Store(e.to_string()))
}

fn open_sealed(key: &[u8; 32], bytes: &[u8]) -> Result<Sealed, LmsError> {
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    let envelope: Envelope =
        bincode::deserialize(bytes).map_err(|e| LmsError::Store(e.to_string()))?;
    if envelope.version != KEY_FILE_VERSION {
        return Err(LmsError::Store(format!(
            "key file version {}",
            envelope.version
        )));
    }
    let cipher =
        XChaCha20Poly1305::new_from_slice(key).map_err(|_| LmsError::Store("cipher key".into()))?;
    let nonce_value =
        XNonce::try_from(envelope.nonce.as_slice()).map_err(|_| LmsError::Store("nonce".into()))?;
    let mut plain = cipher
        .decrypt(&nonce_value, envelope.ciphertext.as_slice())
        .map_err(|_| LmsError::Store("wrong key or damaged file".into()))?;
    let sealed = bincode::deserialize(&plain).map_err(|e| LmsError::Store(e.to_string()));
    plain.zeroize();
    sealed
}

/// The path of the non-secret tree cache beside a key file.
fn tree_cache_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".tree");
    PathBuf::from(name)
}

fn digest(msg: &[u8]) -> [u8; N] {
    super::ots::h(&[msg])
}

/// A work-lane signer bound to one key file.
pub struct Signer {
    path: PathBuf,
    file_key: [u8; 32],
    key: PrivateKey,
    sealed: Sealed,
}

impl core::fmt::Debug for Signer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Signer")
            .field("path", &self.path)
            .field("next_q", &self.sealed.next_q)
            .finish_non_exhaustive()
    }
}

impl Drop for Signer {
    fn drop(&mut self) {
        self.file_key.zeroize();
    }
}

impl Signer {
    /// Create a key file at `path` sealed under `file_key` and return its
    /// signer. The tree is built here.
    ///
    /// # Errors
    ///
    /// [`LmsError::Store`] when the file exists or cannot be written.
    pub fn create(
        path: &Path,
        file_key: [u8; 32],
        lms: LmsType,
        ots: OtsType,
        id: [u8; I_LEN],
        master: [u8; N],
    ) -> Result<Self, LmsError> {
        if path.exists() {
            return Err(LmsError::Store(format!("{} exists", path.display())));
        }
        let key = PrivateKey::generate(lms, ots, id, &master);
        let sealed = Sealed {
            lms: lms.code(),
            ots: ots.code(),
            id,
            master,
            root: key.public_key().root,
            next_q: 0,
            last: None,
        };
        let signer = Self {
            path: path.to_path_buf(),
            file_key,
            key,
            sealed,
        };
        signer.persist()?;
        crate::crypto::key_file::write_atomic_owner_only(
            &tree_cache_path(path),
            &signer.key.tree_bytes(),
        )
        .map_err(|e| LmsError::Store(e.to_string()))?;
        Ok(signer)
    }

    /// Open the key file at `path`. `chain_next_q` is the next counter the
    /// chain holds for this key.
    ///
    /// # Errors
    ///
    /// [`LmsError::StoreBehindChain`] when the file records a lower counter
    /// than the chain (a restored backup or a second signer), and
    /// [`LmsError::Store`] for an unreadable file.
    pub fn open(path: &Path, file_key: [u8; 32], chain_next_q: u32) -> Result<Self, LmsError> {
        let bytes = std::fs::read(path).map_err(|e| LmsError::Store(e.to_string()))?;
        let sealed = open_sealed(&file_key, &bytes)?;
        if sealed.next_q < chain_next_q {
            return Err(LmsError::StoreBehindChain {
                local: sealed.next_q,
                chain: chain_next_q,
            });
        }
        let lms = LmsType::from_code(sealed.lms).ok_or(LmsError::Malformed("LMS type"))?;
        let ots = OtsType::from_code(sealed.ots).ok_or(LmsError::Malformed("LM-OTS type"))?;
        // The tree is not secret: a cached copy saves rebuilding 2^h LM-OTS
        // keys. A missing or damaged cache falls back to a rebuild.
        let cached = std::fs::read(tree_cache_path(path)).ok().and_then(|tree| {
            PrivateKey::restore_with_tree(
                lms,
                ots,
                sealed.id,
                &sealed.master,
                sealed.next_q,
                &tree,
                &sealed.root,
            )
            .ok()
        });
        let key = match cached {
            Some(key) => key,
            None => PrivateKey::restore(lms, ots, sealed.id, &sealed.master, sealed.next_q)?,
        };
        if key.public_key().root != sealed.root {
            return Err(LmsError::Store("key file does not rebuild its root".into()));
        }
        Ok(Self {
            path: path.to_path_buf(),
            file_key,
            key,
            sealed,
        })
    }

    fn persist(&self) -> Result<(), LmsError> {
        let bytes = seal(&self.file_key, &self.sealed)?;
        crate::crypto::key_file::write_atomic_owner_only(&self.path, &bytes)
            .map_err(|e| LmsError::Store(e.to_string()))
    }

    /// The public key.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        self.key.public_key()
    }

    /// The next counter this signer will use.
    #[must_use]
    pub fn next_q(&self) -> u32 {
        self.sealed.next_q
    }

    /// Sign `msg` with the next counter. The counter is written and synced
    /// before the signature is returned, and the signature is checked
    /// against the public key first, so a faulty one is never released.
    ///
    /// # Errors
    ///
    /// [`LmsError::SelfCheckFailed`] for a signature that does not verify,
    /// [`LmsError::CounterExhausted`] past the tree and
    /// [`LmsError::Store`] when the file cannot be written.
    pub fn sign(&mut self, msg: &[u8]) -> Result<Vec<u8>, LmsError> {
        let d = digest(msg);
        if let Some((_, last_digest, last_sig)) = &self.sealed.last {
            if *last_digest == d {
                return Ok(last_sig.clone());
            }
        }
        let q = self.sealed.next_q;
        let sig = self.key.sign_at(q, msg)?;
        if verify(&self.key.public_key(), msg, &sig).is_err() {
            return Err(LmsError::SelfCheckFailed);
        }
        self.sealed.next_q = q + 1;
        self.sealed.last = Some((q, d, sig.clone()));
        self.persist()?;
        Ok(sig)
    }
}
