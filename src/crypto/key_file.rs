//! Atomic, owner-only key-file writes.
//!
//! A key file is secret material on disk. Two properties are not optional:
//!
//! * **Atomic.** A crash midway through a write must not leave a short, empty
//!   or half-old file behind. The bytes go to a sibling temporary file, are
//!   flushed to disk, and then replace the target with one `rename`. On the
//!   same filesystem a rename is a single directory entry swap, so a reader
//!   sees either the old file or the new one, never a mixture.
//! * **Narrow.** The file is owner-read/write only (`0o600`). A file that
//!   already existed with wider bits must not keep them: the temporary file is
//!   created with `0o600` and the rename makes it the target, so the mode is
//!   decided by the new file and never inherited from the old one.
//!
//! The previous shape lived as a private helper in `primitives.rs` and was
//! correct there, but it was the only writer: every other key-shaped file in
//! the tree either wrote itself with `std::fs::write` (mode decided by the
//! process umask, atomicity not addressed) or chmod'ed after the fact, where a
//! window exists in which the bytes are on disk and the mode is still wide.
//! One definition, called by every writer, is the rule this module exists to
//! hold (one shared definition of a primitive).
//! Convenience: exposed for CLI, RPC, SDK, and multi-VM runtime callers.

use std::io::Write;
use std::path::{Path, PathBuf};

/// Write `bytes` to `path` atomically and with mode `0o600`.
///
/// A stale `<name>.tmp` left by an interrupted earlier write is removed first:
/// `create_new` refuses to reuse it, and refusing the write over a leftover
/// would make one crash permanent.
///
/// # Errors
///
/// An I/O error from removing the stale temporary, creating or writing the new
/// one, syncing it, or renaming it over the target. A failure never leaves the
/// temporary file behind and never partially overwrites the target.
///
/// # Security
///
/// `bytes` holds secret material. The caller owns the buffer and must wipe it
/// after this call returns; this module does not retain a copy.
pub fn write_atomic_owner_only(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    let tmp_path = sibling_temp_path(path)?;
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "{} is a symbolic link; refusing atomic key write",
                    path.display()
                ),
            ));
        }
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "{} is not a regular file; refusing atomic key write",
                    path.display()
                ),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    match std::fs::remove_file(&tmp_path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    // Wide bits cannot appear even for an instant: the mode is set at
    // creation, not corrected afterwards.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = options.open(&tmp_path).and_then(|mut file| {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, path)
    });
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    result
}

/// [`write_atomic_owner_only`], and the directory is synced after it: without
/// that a power cut could bring the old file back, and with it a leaf that has
/// signed since.
///
/// # Errors
///
/// Any I/O error: a caller that writes down what it is about to sign must not
/// sign then.
pub fn write_durable_owner_only(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    write_atomic_owner_only(path, bytes)?;
    #[cfg(unix)]
    std::fs::File::open(
        path.parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new(".")),
    )?
    .sync_all()?;
    Ok(())
}

/// The mode a key file is allowed to have: owner read/write, nothing else.
pub const KEY_FILE_MODE: u32 = 0o600;

/// The bits of a key file's mode that may be set. Anything outside this mask is
/// access for a group member or for any other user on the host.
pub const KEY_FILE_FORBIDDEN_MASK: u32 = 0o077;

/// Refuse to read a key file that is readable or writable by anyone but its
/// owner.
///
/// # The asymmetry this closes
///
/// The write side has been owner-only since the first hardening pass, and the
/// wallet has refused a wide key file since its own review
/// (`wallet::open_key_file`). The validator readers did not: `ValidatorKeys::load`
/// and `KeyPair::load` opened whatever path they were given, so a key generated
/// by an older build - or copied in with `cp` and the process umask - was read
/// with its `0o644` intact and the node ran happily on a world-readable secret.
/// Checking on load is not enough on its own (a secret read once has already
/// leaked if an attacker had the read), but it is the only place that can tell
/// an operator "this file was exposed" instead of staying silent about it.
///
/// # Errors
///
/// An I/O error from `metadata`, or [`std::io::ErrorKind::PermissionDenied`]
/// naming the file, its mode and the required one. The message is the operator's
/// whole remedy: a refusal that does not say `chmod 600` is a refusal an
/// operator cannot act on.
#[cfg(unix)]
pub fn require_owner_only(path: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "{} is a symbolic link; key files must be regular files",
                path.display()
            ),
        ));
    }
    if !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        ));
    }
    let mode = meta.permissions().mode();
    if mode & KEY_FILE_FORBIDDEN_MASK != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "{} has mode {:03o}; group and others must have no access (chmod 600)",
                path.display(),
                mode & 0o777
            ),
        ));
    }
    Ok(())
}

/// Not a Unix host: file modes do not exist, so there is nothing to refuse.
///
/// # Errors
///
/// Never. The signature matches the Unix version so callers need no `cfg`.
#[cfg(not(unix))]
pub fn require_owner_only(_path: &Path) -> Result<(), std::io::Error> {
    Ok(())
}

/// The first line of a sealed node key file.
const SEALED_KEY_MAGIC: &str = "sealed=budlum-node-key-v1";

/// The environment variable naming an owner-only file whose first line is
/// the node key password.
pub const KEY_PASSWORD_FILE_ENV: &str = "BUDLUM_KEY_PASSWORD_FILE";

/// The environment variable holding the node key password itself, read when
/// no password file is named.
const KEY_PASSWORD_ENV: &str = "BUDLUM_KEY_PASSWORD";

/// PBKDF2 iterations for a new sealed key file (OWASP 2023 figure for
/// SHA-256, the same as the wallet's).
pub const SEALED_KEY_ITERATIONS: u32 = 600_000;

/// The most PBKDF2 iterations a sealed file may ask for; more is a way to
/// stall a node at startup.
const MAX_SEALED_KEY_ITERATIONS: u32 = 10_000_000;

const SEALED_KDF: &str = "pbkdf2-hmac-sha256";
const SEALED_CIPHER: &str = "xchacha20poly1305";
const SEALED_SALT_LEN: usize = 16;
const SEALED_NONCE_LEN: usize = 24;

/// Whether `bytes` is a sealed node key file.
#[must_use]
pub fn is_sealed(bytes: &[u8]) -> bool {
    bytes.starts_with(SEALED_KEY_MAGIC.as_bytes())
        && bytes
            .get(SEALED_KEY_MAGIC.len())
            .is_some_and(|b| *b == b'\n')
}

/// Whether the file at `path` is a sealed node key file; `false` when it
/// cannot be read.
#[must_use]
pub fn file_is_sealed(path: &Path) -> bool {
    std::fs::read(path).is_ok_and(|bytes| is_sealed(&bytes))
}

/// The associated data a sealed file binds: every envelope field but the
/// ciphertext, so no field can be swapped without failing the tag.
fn sealed_aad(iterations: u32, salt: &str, nonce: &str) -> String {
    format!(
        "{SEALED_KEY_MAGIC}\nkdf={SEALED_KDF}\ncipher={SEALED_CIPHER}\niterations={iterations}\nsalt={salt}\nnonce={nonce}\n"
    )
}

/// Seal `secret` under `password`: PBKDF2-HMAC-SHA256 derives the key and
/// XChaCha20-Poly1305 seals, the same construction as the wallet key file.
/// The result is the text of a sealed node key file; a caller may append
/// clear lines after it (the work-lane key keeps its leaf counter there).
///
/// # Errors
///
/// A password under eight characters, or a cipher failure.
pub fn seal(secret: &[u8], password: &str, iterations: u32) -> Result<String, String> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    use rand::Rng;
    if password.chars().count() < 8 {
        return Err(String::from(
            "the key password must have at least 8 characters",
        ));
    }
    let iterations = iterations.clamp(1, MAX_SEALED_KEY_ITERATIONS);
    let mut salt = [0u8; SEALED_SALT_LEN];
    let mut nonce = [0u8; SEALED_NONCE_LEN];
    let mut rng = rand::rng();
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce);
    let key = zeroize::Zeroizing::new(crate::crypto::hmac::pbkdf2_sha256(
        password.as_bytes(),
        &salt,
        iterations,
    ));
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_slice())
        .map_err(|_| String::from("the sealing key was refused"))?;
    let nonce_value = XNonce::try_from(nonce.as_slice())
        .map_err(|_| String::from("the sealing nonce was refused"))?;
    let (salt_hex, nonce_hex) = (hex::encode(salt), hex::encode(nonce));
    let aad = sealed_aad(iterations, &salt_hex, &nonce_hex);
    let ciphertext = cipher
        .encrypt(
            &nonce_value,
            Payload {
                msg: secret,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| String::from("sealing failed"))?;
    Ok(format!("{aad}ciphertext={}\n", hex::encode(ciphertext)))
}

/// Open a sealed node key file with `password`. Lines after the envelope
/// that it does not know (the work-lane `next_leaf`) are left to the caller.
///
/// # Errors
///
/// A text that is not a sealed file, a malformed or out-of-range field, or a
/// wrong password (the tag fails; nothing is returned).
pub fn open(text: &str, password: &str) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    if !is_sealed(text.as_bytes()) {
        return Err(String::from("not a sealed node key file"));
    }
    let field = |name: &str| -> Result<&str, String> {
        text.lines()
            .filter_map(|l| l.split_once('='))
            .find(|(k, _)| k.trim() == name)
            .map(|(_, v)| v.trim())
            .ok_or_else(|| format!("the sealed key file has no {name}"))
    };
    if field("kdf")? != SEALED_KDF || field("cipher")? != SEALED_CIPHER {
        return Err(String::from(
            "the sealed key file names another kdf or cipher",
        ));
    }
    let iterations: u32 = field("iterations")?
        .parse()
        .map_err(|_| String::from("the sealed key iterations are not a number"))?;
    if iterations == 0 || iterations > MAX_SEALED_KEY_ITERATIONS {
        return Err(format!(
            "the sealed key iterations {iterations} are outside 1..={MAX_SEALED_KEY_ITERATIONS}"
        ));
    }
    let (salt_hex, nonce_hex) = (field("salt")?, field("nonce")?);
    let salt = hex::decode(salt_hex).map_err(|_| String::from("the sealed key salt is not hex"))?;
    let nonce =
        hex::decode(nonce_hex).map_err(|_| String::from("the sealed key nonce is not hex"))?;
    let ciphertext = hex::decode(field("ciphertext")?)
        .map_err(|_| String::from("the sealed key ciphertext is not hex"))?;
    if salt.len() != SEALED_SALT_LEN || nonce.len() != SEALED_NONCE_LEN {
        return Err(String::from(
            "the sealed key salt or nonce has the wrong length",
        ));
    }
    let key = zeroize::Zeroizing::new(crate::crypto::hmac::pbkdf2_sha256(
        password.as_bytes(),
        &salt,
        iterations,
    ));
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_slice())
        .map_err(|_| String::from("the opening key was refused"))?;
    let nonce_value = XNonce::try_from(nonce.as_slice())
        .map_err(|_| String::from("the sealed key nonce was refused"))?;
    let aad = sealed_aad(iterations, salt_hex, nonce_hex);
    cipher
        .decrypt(
            &nonce_value,
            Payload {
                msg: &ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .map(zeroize::Zeroizing::new)
        .map_err(|_| String::from("the password does not open this key file"))
}

/// The node key password: the first line of the owner-only file
/// [`KEY_PASSWORD_FILE_ENV`] names, or else `KEY_PASSWORD_ENV`. A password
/// never travels on the command line.
///
/// # Errors
///
/// Neither variable set, an unreadable or group-readable password file, or a
/// password under eight characters.
pub fn node_key_password() -> Result<zeroize::Zeroizing<String>, String> {
    let password = if let Ok(path) = std::env::var(KEY_PASSWORD_FILE_ENV) {
        let path = Path::new(&path);
        require_owner_only(path).map_err(|e| e.to_string())?;
        let text = zeroize::Zeroizing::new(
            std::fs::read_to_string(path)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?,
        );
        zeroize::Zeroizing::new(text.lines().next().unwrap_or_default().to_string())
    } else if let Ok(value) = std::env::var(KEY_PASSWORD_ENV) {
        zeroize::Zeroizing::new(value)
    } else {
        return Err(format!(
            "the key file is sealed and no password is given: set {KEY_PASSWORD_FILE_ENV} to an owner-only file or {KEY_PASSWORD_ENV}"
        ));
    };
    if password.chars().count() < 8 {
        return Err(String::from(
            "the key password must have at least 8 characters",
        ));
    }
    Ok(password)
}

/// The sibling temporary path a write of `path` goes through.
///
/// # Errors
///
/// [`std::io::ErrorKind::InvalidInput`] when `path` has no file name (the root
/// directory, or a path ending in `..`).
fn sibling_temp_path(path: &Path) -> Result<PathBuf, std::io::Error> {
    let file_name = path.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "key path has no file name",
        )
    })?;
    let mut tmp_name = file_name.to_os_string();
    tmp_name.push(".tmp");
    Ok(path.with_file_name(tmp_name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sealed_key_opens_only_with_its_password() {
        let text = seal(b"validator secret", "correct horse", 2).expect("seal");
        assert!(is_sealed(text.as_bytes()));
        assert!(!text.contains(&hex::encode(b"validator secret")));
        assert_eq!(
            open(&text, "correct horse").expect("open").as_slice(),
            b"validator secret"
        );
        assert!(open(&text, "wrong horse").is_err());
        // A swapped envelope field fails the tag, not just the parse.
        let tampered = text.replace("iterations=2", "iterations=3");
        assert!(open(&tampered, "correct horse").is_err());
        // A clear line after the envelope is the caller's and does not break it.
        let with_counter = format!("{text}next_leaf=9\n");
        assert!(open(&with_counter, "correct horse").is_ok());
        assert!(seal(b"x", "short", 2).is_err());
        assert!(!is_sealed(b"member=00\n"));
    }

    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777
    }

    /// The bytes land, and they land owner-only.
    #[cfg(unix)]
    #[test]
    fn a_new_file_is_owner_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("k.bin");
        write_atomic_owner_only(&path, b"secret").expect("write");
        assert_eq!(std::fs::read(&path).expect("read"), b"secret");
        assert_eq!(mode_of(&path), 0o600);
        // One file, no sibling left behind.
        assert_eq!(std::fs::read_dir(dir.path()).expect("read_dir").count(), 1);
    }

    /// rewriting a key file narrows an existing wide mode. Invariant:
    /// a rewrite must strictly enforce private permissions `0o600`.
    #[cfg(unix)]
    #[test]
    fn a_rewrite_narrows_a_wide_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("k.bin");
        std::fs::write(&path, b"old").expect("seed");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        assert_eq!(mode_of(&path), 0o644, "the seed must start wide");

        write_atomic_owner_only(&path, b"new").expect("rewrite");
        assert_eq!(mode_of(&path), 0o600, "the rewrite must narrow the mode");
        assert_eq!(std::fs::read(&path).expect("read"), b"new");
    }

    /// The read side: a key file that group or others can read is
    /// refused by name, with the mode and the remedy in the message.
    #[cfg(unix)]
    #[test]
    fn a_wide_mode_key_file_is_not_read() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("k.bin");
        std::fs::write(&path, b"secret").expect("seed");

        for wide in [0o644u32, 0o640, 0o604, 0o660] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(wide)).expect("chmod");
            let err = require_owner_only(&path).expect_err("a wide mode may not be read");
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
            let message = err.to_string();
            assert!(
                message.contains("chmod 600"),
                "the refusal must carry the remedy, got: {message}"
            );
            assert!(
                message.contains(&format!("{wide:03o}")),
                "the refusal must carry the mode it saw, got: {message}"
            );
        }

        for narrow in [0o600u32, 0o400, 0o000, 0o700] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(narrow))
                .expect("chmod");
            require_owner_only(&path).expect("nothing outside 0o600 is set");
        }
    }

    /// A key file this build wrote always passes its own read check: the two
    /// halves have to agree, or every saved key becomes unloadable.
    #[cfg(unix)]
    #[test]
    fn what_the_writer_produces_the_reader_accepts() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("k.bin");
        write_atomic_owner_only(&path, b"secret").expect("write");
        require_owner_only(&path).expect("a file this writer made must pass the reader");
    }

    /// The reader refuses a path that is not there with the I/O error rather
    /// than a permission verdict, so a missing key is not reported as a wide one.
    #[test]
    fn a_missing_key_file_is_an_io_error_not_a_mode_verdict() {
        let dir = tempfile::tempdir().expect("tempdir");
        let err = require_owner_only(&dir.path().join("absent.bin")).expect_err("must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }

    /// A stale temporary from an interrupted write does not block the next one.
    #[test]
    fn a_stale_temporary_does_not_block_a_write() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("k.bin");
        std::fs::write(dir.path().join("k.bin.tmp"), b"stale").expect("seed temp");
        write_atomic_owner_only(&path, b"fresh").expect("write");
        assert_eq!(std::fs::read(&path).expect("read"), b"fresh");
        assert!(!dir.path().join("k.bin.tmp").exists());
    }

    /// A path with no file name is refused, not silently written elsewhere.
    #[test]
    fn a_path_without_a_file_name_is_refused() {
        let err = write_atomic_owner_only(Path::new("/"), b"x").expect_err("must refuse");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    /// A failed write leaves no temporary behind and does not touch the target.
    #[test]
    fn a_failed_write_leaves_the_target_alone() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("k.bin");
        std::fs::write(&path, b"keep-me").expect("seed");
        // A directory squatting on the temporary name cannot be removed as a
        // file, so the write stops before it creates anything: the refusal
        // path is exercised and the target is never opened for writing.
        let blocker = dir.path().join("k.bin.tmp");
        std::fs::create_dir(&blocker).expect("blocker dir");
        let result = write_atomic_owner_only(&path, b"new");
        assert!(result.is_err(), "a squatting directory must stop the write");
        assert_eq!(std::fs::read(&path).expect("read"), b"keep-me");
        // The blocker is the caller's directory; the writer removed its own
        // temporary only, so the target is intact and no file remains.
        assert!(blocker.is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn require_owner_only_refuses_symlinks_and_directories() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real_file = dir.path().join("real.key");
        write_atomic_owner_only(&real_file, b"secret").expect("write");
        let link = dir.path().join("link.key");
        std::os::unix::fs::symlink(&real_file, &link).expect("symlink");
        assert!(
            require_owner_only(&link).is_err(),
            "require_owner_only must refuse symlink targets"
        );
        let subdir = dir.path().join("sub");
        std::fs::create_dir(&subdir).expect("mkdir");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&subdir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        assert!(
            require_owner_only(&subdir).is_err(),
            "require_owner_only must refuse directories"
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_atomic_owner_only_refuses_symlink_and_directory_targets() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real_file = dir.path().join("real.key");
        std::fs::write(&real_file, b"old").expect("seed");
        let link = dir.path().join("link.key");
        std::os::unix::fs::symlink(&real_file, &link).expect("symlink");
        assert!(
            write_atomic_owner_only(&link, b"new").is_err(),
            "write_atomic_owner_only must refuse symlink targets"
        );
        let subdir = dir.path().join("sub");
        std::fs::create_dir(&subdir).expect("mkdir");
        assert!(
            write_atomic_owner_only(&subdir, b"new").is_err(),
            "write_atomic_owner_only must refuse directory targets"
        );
    }
}
