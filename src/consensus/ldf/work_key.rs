//! The work-lane key of a node: the LMS signer of a lane B member, its HCLE
//! chain, and the sign-once store that keeps the leaf counter on disk.
//!
//! The key file names the member and its seed, sealed with the node key
//! password on the testnet (`crypto::key_file`); the environment names the
//! file ([`WORK_LANE_KEY_FILE_ENV`]), never the config or a log. The LMS
//! identifier and the HCLE seed are derived from the seed under their own
//! tags. There is no leaf counter: the leaf of a signature is
//! `2 * (slot - era_start) + role`. The key file keeps a crash-safe record of
//! the highest leaf it signed (its `next_leaf` line), written by a crash-safe
//! replace of the whole file before every signature, so a restart never signs
//! with a leaf it already spent and waits for the next slot. The leaves of
//! the tree are public and stored beside the file ([`super::leaf_rows`]).
//! One process signs with a key file at a time ([`load_for_signing`]).

use std::path::{Path, PathBuf};

use budlum_budl::lms::LmsHeight;

use super::lanes::WorkHcleChain;
use super::leaf_rows::LeafRowCache;
use super::sig::LaneSigner;
use crate::core::hash::hash_fields_bytes;

/// The environment variable that names the work-lane key file.
pub const WORK_LANE_KEY_FILE_ENV: &str = "BUDLUM_WORK_LANE_KEY_FILE";

/// The fewest HCLE links a key file's chain holds.
const MIN_HCLE_CHAIN_LENGTH: usize = 4_096;

/// The HCLE links the chain of a key of `height` holds: one for every leaf of
/// the key.
///
/// A block lock spends one link and one leaf, so the chain never runs out
/// before the key. Every chain used to hold 4,096 links: a testnet member
/// leads some 1,800 locks a day, so it stopped locking after two or three
/// days, with months of leaves left in its key. A key file made then keeps
/// working: the longer chain from its seed holds the head it registered.
#[must_use]
pub fn hcle_chain_length(height: LmsHeight) -> usize {
    usize::try_from(height.leaves())
        .unwrap_or(usize::MAX)
        .max(MIN_HCLE_CHAIN_LENGTH)
}

/// The lock that keeps a second process from signing with a key file. The
/// operating system releases it when the process ends, a crash included.
///
/// It is taken on a sibling `<file>.lock`: the key file itself is replaced by
/// a rename at every signature, and a lock on the inode that was renamed away
/// excludes nobody.
#[derive(Debug)]
pub struct SigningLock {
    _file: std::fs::File,
}

impl SigningLock {
    /// Lock the key file at `path` for this process.
    ///
    /// # Errors
    ///
    /// Another process holds the lock, or the lock file cannot be opened.
    pub(crate) fn take(path: &Path) -> Result<Self, String> {
        let mut name = path.as_os_str().to_owned();
        name.push(".lock");
        let lock_path = PathBuf::from(name);
        if std::fs::symlink_metadata(&lock_path).is_ok_and(|meta| !meta.file_type().is_file()) {
            return Err(format!("{} is not a regular file", lock_path.display()));
        }
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let file = options
            .open(&lock_path)
            .map_err(|e| format!("cannot open {}: {e}", lock_path.display()))?;
        file.try_lock().map_err(|e| {
            format!(
                "cannot lock {} ({e}): does another node sign with this key file?",
                lock_path.display()
            )
        })?;
        Ok(Self { _file: file })
    }
}

/// A loaded work-lane key.
#[derive(Debug)]
pub struct WorkLaneKey {
    /// The member id: the work-lane account's address bytes.
    pub member: [u8; 32],
    /// The LMS signer, resumed at the stored counter.
    pub signer: LaneSigner,
    /// The member's HCLE chain.
    pub hcle: WorkHcleChain,
    /// The sign-once store: the key file, whose `next_leaf` line holds the
    /// counter.
    pub counter_path: PathBuf,
    /// Held by the process that signs with the file; `None` in a key that was
    /// only read ([`load`]).
    pub lock: Option<SigningLock>,
}

fn hex32(value: &str, what: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(value.trim().trim_start_matches("0x"))
        .map_err(|_| format!("the work-lane key {what} is not hex"))?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| format!("the work-lane key {what} does not hold 32 bytes"))
}

/// The LMS identifier derived from `seed`.
#[must_use]
pub fn lms_identifier(seed: &[u8; 32]) -> [u8; 16] {
    let digest = hash_fields_bytes(&[b"BDLM_WORK_LMS_ID_V1", seed]);
    let mut id = [0u8; 16];
    for (slot, byte) in id.iter_mut().zip(digest) {
        *slot = byte;
    }
    id
}

/// The seed of the member's standby key: a BUDL-2 tree, the SHAKE-256
/// family apart from the primary's SHA-256 LMS tree, derived from the one
/// seed the key file keeps.
#[must_use]
pub fn standby_seed(seed: &[u8; 32]) -> [u8; 32] {
    hash_fields_bytes(&[b"BDLM_WORK_STANDBY_SEED_V1", seed])
}

/// The member's standby signer: `BUDL2_L5_W8` at one slot per block where
/// the primary is the network height (H20), the test row elsewhere.
///
/// # Errors
///
/// The BUDL key generation error, as text.
pub fn standby_signer(
    seed: &[u8; 32],
    height: budlum_budl::lms::LmsHeight,
) -> Result<super::sig::LaneSigner, String> {
    let row = if height == budlum_budl::lms::LmsHeight::H20 {
        super::sig::BudlRow::L5W8
    } else {
        super::sig::BudlRow::TestFast
    };
    super::sig::LaneSigner::lane_a(row, standby_seed(seed), 1)
}

/// The HCLE seed derived from `seed`.
#[must_use]
pub fn hcle_seed(seed: &[u8; 32]) -> [u8; 32] {
    hash_fields_bytes(&[b"BDLM_WORK_HCLE_SEED_V1", seed])
}

fn field_name(line: &str) -> Option<&str> {
    line.split_once('=').map(|(k, _)| k.trim())
}

/// Write `next` into the key file at `path` durably: the file is rewritten
/// whole to an owner-only sibling, synced, and renamed over itself, so it is
/// always either the old or the new file, and the directory is synced after
/// it: without that a power cut could bring the old file, and with it the
/// spent leaf, back. The counter never moves back: a lower `next` than the
/// file holds keeps the file's.
///
/// # Errors
///
/// Any I/O error: the caller must not sign then.
pub fn write_next_leaf(path: &Path, next: u32) -> std::io::Result<()> {
    let text = std::fs::read_to_string(path)?;
    let mut stored = 0u32;
    let mut out = String::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if field_name(line) == Some("next_leaf") {
            stored = line
                .split_once('=')
                .and_then(|(_, v)| v.trim().parse().ok())
                .unwrap_or(0);
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out.push_str(&format!("next_leaf={}\n", next.max(stored)));
    let out = zeroize::Zeroizing::new(out);
    crate::crypto::key_file::write_atomic_owner_only(path, out.as_bytes())?;
    #[cfg(unix)]
    std::fs::File::open(
        path.parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new(".")),
    )?
    .sync_all()?;
    Ok(())
}

/// The leaf counter a key file's clear lines hold, 0 when none.
fn stored_next_leaf(text: &str) -> Result<u32, String> {
    let mut next_leaf = 0u32;
    for line in text.lines().map(str::trim) {
        if field_name(line) == Some("next_leaf") {
            next_leaf = line
                .split_once('=')
                .map(|(_, v)| v.trim())
                .unwrap_or_default()
                .parse()
                .map_err(|_| String::from("the work-lane key next_leaf is not a number"))?;
        }
    }
    Ok(next_leaf)
}

/// Write a new work-lane key file holding `body` (its `member`, `seed` and
/// `height` lines). With a password the body is sealed
/// (`crypto::key_file::seal`) and the file is the testnet key file; without
/// one it is written in the clear, which only a devnet node accepts. An
/// existing file is never overwritten.
///
/// # Errors
///
/// A sealing failure, an existing file, or a write failure.
pub fn write_new(path: &Path, body: &str, password: Option<&str>) -> Result<(), String> {
    use std::io::Write as _;
    let text = match password {
        Some(password) => crate::crypto::key_file::seal(
            body.as_bytes(),
            password,
            crate::crypto::key_file::SEALED_KEY_ITERATIONS,
        )?,
        None => body.to_string(),
    };
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut handle = options.open(path).map_err(|e| {
        format!(
            "cannot create {} (a key file is never overwritten): {e}",
            path.display()
        )
    })?;
    handle
        .write_all(text.as_bytes())
        .and_then(|()| handle.sync_all())
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// [`load`] for the process that signs with the key: it holds the file's
/// [`SigningLock`] for as long as it holds the key.
///
/// Two nodes on one key file, such as an old service that did not stop, both
/// read leaf `n` and both sign with it: one leaf over two messages, which
/// costs the member its bond.
///
/// # Errors
///
/// Another process signs with the file, or any error of [`load`].
pub fn load_for_signing(path: &Path) -> Result<WorkLaneKey, String> {
    let lock = SigningLock::take(path)?;
    let mut key = load(path)?;
    key.lock = Some(lock);
    Ok(key)
}

/// Load the key file at `path`.
///
/// The secret part holds `member=<64 hex>`, `seed=<64 hex>` and, optionally,
/// `height=<5|20>` (20 by default) and `era_start=<slot>` (0 by default), one
/// per line. On the testnet it is
/// sealed (`crypto::key_file`) and opened with the node key password; the
/// `next_leaf=<n>` counter (0 by default) is a clear line of the same file
/// either way, so the counter is written without the password.
///
/// # Errors
///
/// An unreadable or malformed file, or a sealed file the password does not
/// open.
pub fn load(path: &Path) -> Result<WorkLaneKey, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read the work-lane key file {}: {e}", path.display()))?;
    let password = if crate::crypto::key_file::is_sealed(text.as_bytes()) {
        Some(crate::crypto::key_file::node_key_password()?)
    } else {
        None
    };
    load_text(&text, password.as_ref().map(|p| p.as_str()), path)
}

fn load_text(text: &str, password: Option<&str>, path: &Path) -> Result<WorkLaneKey, String> {
    let next_leaf = stored_next_leaf(text)?;
    let opened = match password {
        Some(password) if crate::crypto::key_file::is_sealed(text.as_bytes()) => Some(
            crate::crypto::key_file::open(text, password)
                .map_err(|e| format!("the work-lane key file {}: {e}", path.display()))?,
        ),
        _ => None,
    };
    let secret = match &opened {
        Some(bytes) => std::str::from_utf8(bytes)
            .map_err(|_| String::from("the sealed work-lane key is not text"))?,
        None if crate::crypto::key_file::is_sealed(text.as_bytes()) => {
            return Err(String::from("the work-lane key file is sealed"))
        }
        None => text,
    };
    let (mut member, mut seed, mut height, mut era_start) = (None, None, LmsHeight::H20, 0u64);
    for line in secret.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| format!("the work-lane key line `{k}` has no `=`", k = line))?;
        match k.trim() {
            "member" => member = Some(hex32(v, "member")?),
            "seed" => seed = Some(hex32(v, "seed")?),
            "height" => {
                height = match v.trim() {
                    "5" => LmsHeight::H5,
                    "20" => LmsHeight::H20,
                    other => return Err(format!("unknown LMS height {other}")),
                }
            }
            "era_start" => {
                era_start = v
                    .trim()
                    .parse()
                    .map_err(|_| String::from("the work-lane key era_start is not a number"))?;
            }
            "next_leaf" => {}
            other => return Err(format!("unknown work-lane key field {other}")),
        }
    }
    let member = member.ok_or("the work-lane key file names no member")?;
    let seed = seed.ok_or("the work-lane key file holds no seed")?;
    let counter_path = path.to_path_buf();
    Ok(WorkLaneKey {
        member,
        // The leaf of each signature follows from its slot; the record only
        // says which leaves are spent, so a restored node never signs one of
        // them again and waits for the next slot.
        signer: LeafRowCache::beside(path).lms(
            height,
            &seed,
            lms_identifier(&seed),
            era_start,
            next_leaf.checked_sub(1),
        )?,
        hcle: WorkHcleChain::new(member, hcle_seed(&seed), hcle_chain_length(height)),
        counter_path,
        lock: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_file_loads_and_resumes_at_the_stored_leaf() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("work.key");
        std::fs::write(
            &path,
            format!(
                "member={}\nseed={}\nheight=5\n",
                "11".repeat(32),
                "22".repeat(32)
            ),
        )
        .unwrap();
        let key = load(&path).unwrap();
        assert_eq!(key.member, [0x11; 32]);
        assert_eq!(key.signer.next_leaf(), Some(0));
        write_next_leaf(&key.counter_path, 7).unwrap();
        let again = load(&path).unwrap();
        assert_eq!(again.signer.next_leaf(), Some(7));
        // The counter lives in the key file and never moves back.
        assert_eq!(key.counter_path, path);
        write_next_leaf(&path, 3).unwrap();
        assert_eq!(load(&path).unwrap().signer.next_leaf(), Some(7));
        assert!(std::fs::read_to_string(&path)
            .unwrap()
            .contains("next_leaf=7"));
        assert!(!dir.path().join("work.key.tmp").exists());
        assert_eq!(again.signer.key(), key.signer.key());
        assert_eq!(again.hcle.commitment(), key.hcle.commitment());
    }

    #[test]
    fn a_sealed_key_file_keeps_its_counter_in_the_clear() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("work.key");
        let body = format!(
            "member={}\nseed={}\nheight=5\n",
            "11".repeat(32),
            "22".repeat(32)
        );
        let text = crate::crypto::key_file::seal(body.as_bytes(), "work password", 2).unwrap();
        std::fs::write(&path, &text).unwrap();
        assert!(!text.contains(&"22".repeat(32)));
        let key = load_text(&text, Some("work password"), &path).unwrap();
        assert_eq!(key.member, [0x11; 32]);
        assert_eq!(key.signer.next_leaf(), Some(0));
        // The counter is written without the password and survives a reopen.
        write_next_leaf(&path, 5).unwrap();
        let again = std::fs::read_to_string(&path).unwrap();
        assert!(again.contains("next_leaf=5"));
        let reopened = load_text(&again, Some("work password"), &path).unwrap();
        assert_eq!(reopened.signer.next_leaf(), Some(5));
        assert_eq!(reopened.signer.key(), key.signer.key());
        assert!(load_text(&again, Some("wrong password"), &path).is_err());
        assert!(load_text(&again, None, &path).is_err());
        let fresh = dir.path().join("fresh.key");
        write_new(&fresh, &body, None).unwrap();
        assert!(write_new(&fresh, &body, None).is_err(), "never overwritten");
    }

    /// A chain of 4,096 links lasted a testnet member two or three days while
    /// its key had months of leaves left. It now holds a link for every leaf,
    /// and still opens the head a key file made before registered.
    #[test]
    fn the_hcle_chain_lasts_as_long_as_the_key() {
        assert_eq!(hcle_chain_length(LmsHeight::H20), 1 << 20);
        assert_eq!(hcle_chain_length(LmsHeight::H5), MIN_HCLE_CHAIN_LENGTH);
        let (member, seed) = ([0x11; 32], hcle_seed(&[0x22; 32]));
        let old = WorkHcleChain::new(member, seed, 4_096).commitment();
        let longer = WorkHcleChain::new(member, seed, 3 * 4_096);
        let reveal = longer.reveal_for(&old).expect("the old head opens");
        assert!(super::super::lanes::work_hcle_opens(&member, &old, &reveal));
    }

    /// Two processes that sign with one key file sign two messages with one
    /// leaf. The second one is refused until the first lets go; reading the
    /// file, as the wallet commands do, needs no lock.
    #[test]
    fn one_process_signs_with_a_key_file_at_a_time() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("work.key");
        std::fs::write(
            &path,
            format!(
                "member={}\nseed={}\nheight=5\n",
                "11".repeat(32),
                "22".repeat(32)
            ),
        )
        .unwrap();
        let first = load_for_signing(&path).unwrap();
        assert!(first.lock.is_some());
        // A signature replaces the key file; the lock outlives that.
        write_next_leaf(&path, 1).unwrap();
        assert!(load_for_signing(&path).unwrap_err().contains("cannot lock"));
        assert!(load(&path).unwrap().lock.is_none());
        drop(first);
        assert_eq!(load_for_signing(&path).unwrap().signer.next_leaf(), Some(1));
    }

    #[test]
    fn a_malformed_key_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("work.key");
        std::fs::write(&path, "member=zz\n").unwrap();
        assert!(load(&path).is_err());
        std::fs::write(&path, format!("seed={}\n", "22".repeat(32))).unwrap();
        assert!(load(&path).is_err());
    }
}
