//! Password sealing for secret material at rest.
//!
//! One construction seals every password-protected secret file the tree
//! writes: the wallet's key file and the validator's finality key file.
//! PBKDF2-HMAC-SHA256 (RFC 8018) stretches the password with a random 128-bit
//! salt into a 256-bit key, and XChaCha20-Poly1305 seals the plaintext under a
//! random 192-bit nonce. A wrong password, a changed salt, nonce or
//! ciphertext, or a changed iteration count fails the authentication tag; no
//! plaintext is returned without it.
//!
//! The iteration count is stored with the sealed bytes and bounded on open:
//! zero is refused because it is no stretching at all, and a count above
//! [`MAX_KDF_ITERATIONS`] is refused because a crafted file could otherwise
//! make every open take minutes.
//!
//! WIRING: `crate::wallet::KeyFile` and
//! `crate::crypto::primitives::ValidatorKeys::save_sealed` seal through
//! [`seal`]; their readers open through [`open`]. The node and the `bud` CLI
//! read the password with [`read_password_file`].

use std::path::Path;
use zeroize::Zeroizing;

/// The key-derivation function a sealed file names.
pub const KDF_NAME: &str = "pbkdf2-hmac-sha256";
/// The cipher a sealed file names.
pub const CIPHER_NAME: &str = "xchacha20poly1305";
/// PBKDF2 iterations for a newly sealed file (OWASP 2023 figure for SHA-256).
pub const DEFAULT_KDF_ITERATIONS: u32 = 600_000;
/// The largest iteration count an open accepts.
pub const MAX_KDF_ITERATIONS: u32 = 10_000_000;
/// Salt length in bytes.
pub const SALT_LEN: usize = 16;
/// `XChaCha20` nonce length in bytes.
pub const NONCE_LEN: usize = 24;
/// The Poly1305 tag: no ciphertext is shorter.
pub const TAG_LEN: usize = 16;
/// The fewest characters a sealing password has.
pub const MIN_PASSWORD_CHARS: usize = 8;

/// Why a seal or an open failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SealError {
    /// The sealed fields are not a well-formed seal.
    #[error("malformed seal: {0}")]
    Format(String),
    /// The authentication tag did not verify: the password is wrong or the
    /// sealed bytes were changed.
    #[error("the password does not open this seal")]
    WrongPassword,
}

/// A sealed secret: everything an open needs except the password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    /// PBKDF2 iteration count.
    pub iterations: u32,
    /// PBKDF2 salt.
    pub salt: [u8; SALT_LEN],
    /// `XChaCha20-Poly1305` nonce.
    pub nonce: [u8; NONCE_LEN],
    /// Ciphertext followed by its tag.
    pub ciphertext: Vec<u8>,
}

/// SHA-256 of the concatenated parts.
fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// HMAC-SHA256 (RFC 2104) over the concatenated parts.
fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut block = Zeroizing::new([0u8; BLOCK]);
    let hashed;
    let key = if key.len() > BLOCK {
        hashed = sha256(&[key]);
        hashed.as_slice()
    } else {
        key
    };
    for (slot, byte) in block.iter_mut().zip(key) {
        *slot = *byte;
    }
    let ipad = Zeroizing::new(block.map(|b| b ^ 0x36));
    let opad = Zeroizing::new(block.map(|b| b ^ 0x5c));
    let mut inner_parts: Vec<&[u8]> = Vec::with_capacity(parts.len() + 1);
    inner_parts.push(ipad.as_slice());
    inner_parts.extend_from_slice(parts);
    let inner = sha256(&inner_parts);
    sha256(&[opad.as_slice(), &inner])
}

/// PBKDF2-HMAC-SHA256 (RFC 8018) with a 32-byte output (one block).
fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32) -> Zeroizing<[u8; 32]> {
    let mut u = hmac_sha256(password, &[salt, &1u32.to_be_bytes()]);
    let mut out = Zeroizing::new(u);
    for _ in 1..iterations {
        u = hmac_sha256(password, &[&u]);
        for (o, x) in out.iter_mut().zip(u.iter()) {
            *o ^= x;
        }
    }
    out
}

/// The cipher keyed from `password`, `salt` and `iterations`.
fn cipher(
    password: &str,
    salt: &[u8],
    iterations: u32,
) -> Result<chacha20poly1305::XChaCha20Poly1305, SealError> {
    use chacha20poly1305::aead::KeyInit;
    let key = pbkdf2_sha256(password.as_bytes(), salt, iterations);
    chacha20poly1305::XChaCha20Poly1305::new_from_slice(key.as_slice())
        .map_err(|_| SealError::Format("cipher key".into()))
}

/// Seal `plaintext` under `password` with a fresh salt and nonce.
///
/// # Errors
///
/// [`SealError::Format`] for an iteration count of zero or above
/// [`MAX_KDF_ITERATIONS`], which [`open`] would refuse, or if the cipher
/// refuses its own key, which it does not for a 32-byte key.
pub fn seal(plaintext: &[u8], password: &str, iterations: u32) -> Result<Sealed, SealError> {
    use chacha20poly1305::aead::Aead;
    check_iterations(iterations)?;
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    {
        use rand::Rng;
        let mut rng = rand::rng();
        rng.fill_bytes(&mut salt);
        rng.fill_bytes(&mut nonce);
    }
    let nonce_value = chacha20poly1305::XNonce::try_from(nonce.as_slice())
        .map_err(|_| SealError::Format("nonce length".into()))?;
    let ciphertext = cipher(password, &salt, iterations)?
        .encrypt(&nonce_value, plaintext)
        .map_err(|_| SealError::Format("encryption".into()))?;
    Ok(Sealed {
        iterations,
        salt,
        nonce,
        ciphertext,
    })
}

/// Open a seal given as its stored fields.
///
/// # Errors
///
/// [`SealError::Format`] for an iteration count outside
/// `1..=MAX_KDF_ITERATIONS`, a salt or nonce of the wrong length, or a
/// ciphertext shorter than its tag; [`SealError::WrongPassword`] when the tag
/// does not verify.
pub fn open(
    iterations: u32,
    salt: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    password: &str,
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    use chacha20poly1305::aead::Aead;
    check_iterations(iterations)?;
    if salt.len() != SALT_LEN {
        return Err(SealError::Format(format!(
            "salt length {} != expected {SALT_LEN}",
            salt.len()
        )));
    }
    if nonce.len() != NONCE_LEN {
        return Err(SealError::Format(format!(
            "nonce length {} != expected {NONCE_LEN}",
            nonce.len()
        )));
    }
    if ciphertext.len() < TAG_LEN {
        return Err(SealError::Format(format!(
            "ciphertext length {} < minimum {TAG_LEN}",
            ciphertext.len()
        )));
    }
    let nonce_value = chacha20poly1305::XNonce::try_from(nonce)
        .map_err(|_| SealError::Format("nonce length".into()))?;
    cipher(password, salt, iterations)?
        .decrypt(&nonce_value, ciphertext)
        .map(Zeroizing::new)
        .map_err(|_| SealError::WrongPassword)
}

/// Refuse an iteration count an open would refuse.
fn check_iterations(iterations: u32) -> Result<(), SealError> {
    if iterations == 0 || iterations > MAX_KDF_ITERATIONS {
        return Err(SealError::Format(format!(
            "PBKDF2 iterations {iterations} outside 1..={MAX_KDF_ITERATIONS}"
        )));
    }
    Ok(())
}

/// Read a sealing password from the first line of `path`.
///
/// The file must be readable and writable by its owner only, like the key it
/// opens; a password never travels on a command line, where every user of the
/// host can read it from the process table.
///
/// # Errors
///
/// A file others can read, an unreadable file, or a password shorter than
/// [`MIN_PASSWORD_CHARS`] characters.
pub fn read_password_file(path: &Path) -> Result<Zeroizing<String>, String> {
    crate::crypto::key_file::require_owner_only(path).map_err(|e| e.to_string())?;
    let text = Zeroizing::new(
        std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?,
    );
    let password = Zeroizing::new(text.lines().next().unwrap_or_default().to_string());
    check_password(&password)?;
    Ok(password)
}

/// Refuse a password shorter than [`MIN_PASSWORD_CHARS`] characters.
///
/// # Errors
///
/// A message naming the minimum.
pub fn check_password(password: &str) -> Result<(), String> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(format!(
            "a sealing password has at least {MIN_PASSWORD_CHARS} characters"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_and_pbkdf2_match_their_published_vectors() {
        // RFC 4231 test case 2.
        assert_eq!(
            hex::encode(hmac_sha256(b"Jefe", &[b"what do ya want for nothing?"])),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // PBKDF2-HMAC-SHA256 ("password", "salt"), 1 and 2 iterations.
        assert_eq!(
            hex::encode(pbkdf2_sha256(b"password", b"salt", 1).as_slice()),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        assert_eq!(
            hex::encode(pbkdf2_sha256(b"password", b"salt", 2).as_slice()),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
    }

    #[test]
    fn a_seal_opens_with_its_password_and_with_nothing_else() {
        let sealed = seal(b"finality key bytes", "correct horse", 2).expect("seals");
        let opened = open(
            sealed.iterations,
            &sealed.salt,
            &sealed.nonce,
            &sealed.ciphertext,
            "correct horse",
        )
        .expect("opens");
        assert_eq!(opened.as_slice(), b"finality key bytes");
        assert_eq!(
            open(
                2,
                &sealed.salt,
                &sealed.nonce,
                &sealed.ciphertext,
                "wrong horse"
            ),
            Err(SealError::WrongPassword)
        );
        // The iteration count is part of the key: a changed count is a
        // different key and fails the tag.
        assert_eq!(
            open(
                3,
                &sealed.salt,
                &sealed.nonce,
                &sealed.ciphertext,
                "correct horse"
            ),
            Err(SealError::WrongPassword)
        );
        let mut flipped = sealed.ciphertext.clone();
        flipped[0] ^= 1;
        assert_eq!(
            open(2, &sealed.salt, &sealed.nonce, &flipped, "correct horse"),
            Err(SealError::WrongPassword)
        );
        assert!(!sealed
            .ciphertext
            .windows(b"finality key bytes".len())
            .any(|w| w == b"finality key bytes"));
    }

    #[test]
    fn malformed_seals_are_refused_before_any_key_is_derived() {
        let sealed = seal(b"x", "correct horse", 1).expect("seals");
        for iterations in [0, MAX_KDF_ITERATIONS + 1] {
            assert!(matches!(
                open(
                    iterations,
                    &sealed.salt,
                    &sealed.nonce,
                    &sealed.ciphertext,
                    "correct horse"
                ),
                Err(SealError::Format(_))
            ));
            assert!(matches!(
                seal(b"x", "correct horse", iterations),
                Err(SealError::Format(_))
            ));
        }
        assert!(matches!(
            open(
                1,
                &sealed.salt[1..],
                &sealed.nonce,
                &sealed.ciphertext,
                "correct horse"
            ),
            Err(SealError::Format(_))
        ));
        assert!(matches!(
            open(
                1,
                &sealed.salt,
                &sealed.nonce[1..],
                &sealed.ciphertext,
                "correct horse"
            ),
            Err(SealError::Format(_))
        ));
        assert!(matches!(
            open(
                1,
                &sealed.salt,
                &sealed.nonce,
                &sealed.ciphertext[..TAG_LEN - 1],
                "correct horse"
            ),
            Err(SealError::Format(_))
        ));
    }

    #[test]
    fn a_short_password_is_refused() {
        assert!(check_password("1234567").is_err());
        assert!(check_password("12345678").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn a_password_file_others_can_read_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("password");
        std::fs::write(&path, "correct horse\nsecond line ignored\n").expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        assert!(read_password_file(&path).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        assert_eq!(
            read_password_file(&path).expect("reads").as_str(),
            "correct horse"
        );
    }
}
