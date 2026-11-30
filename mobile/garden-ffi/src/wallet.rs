//! The phone's own Budlum wallet.
//!
//! No cryptography is written here. Every call lands in
//! `budlum_core::wallet`, the module the desktop tools already use, so a
//! wallet made on a phone and a wallet made on a workstation are the same
//! wallet: twenty-four BIP39 words, an ML-DSA-87 key derived through
//! `BUDLUM_MLDSA87_SEED_V1`, a V3 account at `(0, 0)` and an Address V3.
//!
//! The sealed file is the core's own `KeyFile`: PBKDF2-HMAC-SHA256 over the
//! password at the core's default iteration count, then XChaCha20-Poly1305
//! over the entropy. The address is kept in the clear inside it, which is
//! what lets a screen show who this phone is without asking for the
//! password first.
//!
//! One phone holds one wallet. There is no account list and no second
//! wallet to add: the file either exists or it does not.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use budlum_core::wallet::{self, KeyFile};

/// The sealed wallet, inside the directory the app owns.
const FILE: &str = "wallet.json";

/// Temporary staging file for atomic `0o600` wallet persistence.
const TMP_FILE: &str = "wallet.json.tmp";

/// Maximum accepted `wallet.json` byte size before parsing.
const MAX_WALLET_BYTES: u64 = 64 * 1024;

/// The shortest password this phone will seal a wallet under.
const MIN_PASSWORD: usize = 8;

/// Scrub a 32-byte master entropy buffer without unsafe code.
fn scrub_entropy(entropy: &mut [u8; 32]) {
    entropy.fill(0);
    core::hint::black_box(entropy);
}

/// Where the sealed wallet lives.
#[must_use]
pub fn file_path(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

/// Whether this phone already holds a wallet entry on disk.
#[must_use]
pub fn exists(dir: &Path) -> bool {
    std::fs::symlink_metadata(file_path(dir)).is_ok()
}

fn read_file(dir: &Path) -> Result<KeyFile, String> {
    let path = file_path(dir);
    let meta = std::fs::symlink_metadata(&path)
        .map_err(|e| format!("this phone holds no wallet yet: {e}"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("the wallet path on this phone is not a regular file".to_owned());
    }
    if meta.len() > MAX_WALLET_BYTES {
        return Err("the wallet file on this phone exceeds the size ceiling".to_owned());
    }
    let file =
        std::fs::File::open(&path).map_err(|e| format!("this phone holds no wallet yet: {e}"))?;
    let mut raw = String::new();
    file.take(MAX_WALLET_BYTES + 1)
        .read_to_string(&mut raw)
        .map_err(|e| format!("the wallet file on this phone cannot be read: {e}"))?;
    if raw.len() as u64 > MAX_WALLET_BYTES {
        return Err("the wallet file on this phone exceeds the size ceiling".to_owned());
    }
    serde_json::from_str::<KeyFile>(&raw)
        .map_err(|e| format!("the wallet file on this phone cannot be read: {e}"))
}

fn write_file(dir: &Path, file: &KeyFile) -> Result<(), String> {
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("the wallet directory could not be prepared: {e}"))?;
    let path = file_path(dir);
    if std::fs::symlink_metadata(&path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err("the wallet path is a symbolic link".to_owned());
    }
    let tmp = dir.join(TMP_FILE);
    if std::fs::symlink_metadata(&tmp)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err("the temporary wallet path is a symbolic link".to_owned());
    }
    let raw = serde_json::to_string(file)
        .map_err(|e| format!("the wallet could not be written out: {e}"))?;
    let _ = std::fs::remove_file(&tmp);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut out = opts
        .open(&tmp)
        .map_err(|e| format!("the wallet could not be saved: {e}"))?;
    if let Err(e) = out.write_all(raw.as_bytes()).and_then(|()| out.sync_all()) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("the wallet could not be saved: {e}"));
    }
    drop(out);
    std::fs::rename(&tmp, &path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("the wallet could not be saved: {e}")
    })
}

fn check_password(password: &str) -> Result<(), String> {
    if password.chars().count() < MIN_PASSWORD {
        return Err(format!(
            "the password needs at least {MIN_PASSWORD} characters"
        ));
    }
    Ok(())
}

/// The address the sealed wallet names, read without the password.
///
/// # Errors
///
/// No wallet on this phone, or a file that is not a wallet.
pub fn address(dir: &Path) -> Result<String, String> {
    read_file(dir).map(|f| f.address)
}

/// Make this phone's wallet and seal it under `password`.
///
/// Returns the twenty-four words and the address. The words are returned
/// once and never stored in the clear; whoever asked for them has to write
/// them down.
///
/// # Errors
///
/// A wallet already on this phone, a password under the floor, a key the
/// core cannot derive, or a directory it cannot write.
pub fn create(dir: &Path, password: &str) -> Result<(String, String), String> {
    if exists(dir) {
        return Err("this phone already holds a wallet".to_owned());
    }
    check_password(password)?;
    let mut entropy = wallet::generate_entropy();
    let words = wallet::mnemonic_from_entropy(&entropy);
    let sealed_res = KeyFile::seal(&entropy, password, wallet::DEFAULT_KDF_ITERATIONS)
        .map_err(|e| e.to_string());
    scrub_entropy(&mut entropy);
    let sealed = sealed_res?;
    let address = sealed.address.clone();
    write_file(dir, &sealed)?;
    Ok((words, address))
}

/// Put back the wallet of `mnemonic` and seal it under `password`.
///
/// The checksum is checked by the core, so a wrong or reordered word is
/// refused here rather than becoming a wallet nobody owns.
///
/// # Errors
///
/// A wallet already on this phone, a phrase that is not twenty-four known
/// words with a matching checksum, a password under the floor, or a directory
/// it cannot write.
pub fn restore(dir: &Path, mnemonic: &str, password: &str) -> Result<String, String> {
    if exists(dir) {
        return Err("this phone already holds a wallet".to_owned());
    }
    check_password(password)?;
    let mut entropy = wallet::entropy_from_mnemonic(mnemonic).map_err(|e| e.to_string())?;
    let sealed_res = KeyFile::seal(&entropy, password, wallet::DEFAULT_KDF_ITERATIONS)
        .map_err(|e| e.to_string());
    scrub_entropy(&mut entropy);
    let sealed = sealed_res?;
    let address = sealed.address.clone();
    write_file(dir, &sealed)?;
    Ok(address)
}

/// Prove `password` opens this phone's wallet, and say which address it is.
///
/// The entropy is scrubbed and dropped as soon as the check is done; this
/// call is the unlock screen, not a way to hand a key to the app.
///
/// # Errors
///
/// No wallet, a wrong password, or a file whose key does not derive the
/// address it names.
pub fn open(dir: &Path, password: &str) -> Result<String, String> {
    let file = read_file(dir)?;
    let mut entropy = file.open(password).map_err(|e| e.to_string())?;
    scrub_entropy(&mut entropy);
    Ok(file.address)
}

/// How many words a mnemonic has here. Twenty-four, and the screens that
/// lay out the grid read it from the core rather than hard-coding it.
#[must_use]
pub fn word_count() -> u32 {
    u32::try_from(wallet::MNEMONIC_WORDS).unwrap_or(24)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_refuses_to_overwrite_an_existing_wallet() {
        let dir =
            std::env::temp_dir().join(format!("budlum-wallet-overwrite-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");

        let (words1, addr1) = create(&dir, "first-strong-pass").expect("create first wallet");
        let d2 = dir.join("other");
        std::fs::create_dir_all(&d2).expect("second dir");
        let (words2, _) = create(&d2, "second-strong-pass").expect("create second wallet");
        assert_ne!(words1, words2);

        let refused = restore(&dir, &words2, "second-strong-pass");
        assert!(refused.is_err(), "restore overwrote an existing wallet");
        assert_eq!(address(&dir).expect("address intact"), addr1);
        assert_eq!(open(&dir, "first-strong-pass").expect("open intact"), addr1);

        let d3 = dir.join("fresh");
        let restored = restore(&d3, &words2, "second-strong-pass").expect("restore on fresh dir");
        assert_eq!(
            open(&d3, "second-strong-pass").expect("open restored"),
            restored
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn wallet_file_is_owner_only_bounded_and_refuses_symlinks() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("budlum-wallet-sec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");

        let (_, addr) = create(&dir, "first-strong-pass").expect("create wallet");
        let mode = std::fs::metadata(file_path(&dir))
            .expect("wallet metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "wallet.json mode {mode:o} != 0600");
        assert_eq!(address(&dir).expect("address"), addr);

        // Symlink refusal on both create and read.
        let sym_dir = dir.join("sym");
        std::fs::create_dir_all(&sym_dir).expect("sym dir");
        let outside = dir.join("outside.json");
        std::fs::write(&outside, "untouched").expect("outside");
        std::os::unix::fs::symlink(&outside, file_path(&sym_dir)).expect("symlink");
        assert!(create(&sym_dir, "first-strong-pass").is_err());
        assert!(address(&sym_dir).is_err());
        assert_eq!(
            std::fs::read_to_string(&outside).expect("outside intact"),
            "untouched"
        );

        // Oversized wallet file refusal.
        let huge_dir = dir.join("huge");
        std::fs::create_dir_all(&huge_dir).expect("huge dir");
        std::fs::write(
            file_path(&huge_dir),
            vec![b' '; (MAX_WALLET_BYTES as usize) + 16],
        )
        .expect("write huge");
        assert!(address(&huge_dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
