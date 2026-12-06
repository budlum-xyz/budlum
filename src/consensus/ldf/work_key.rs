//! The work-lane key of a node: the LMS signer of a lane B member, its HCLE
//! chain, and the sign-once store that keeps the leaf counter on disk.
//!
//! The key file names the member and its seed, sealed with the node key
//! password on the testnet (`crypto::key_file`); the environment names the
//! file ([`WORK_LANE_KEY_FILE_ENV`]), never the config or a log. The LMS
//! identifier and the HCLE seed are derived from the seed under their own
//! tags. The next unused leaf lives in the key file itself (its `next_leaf`
//! line) and is written, by a crash-safe replace of the whole file, before
//! every signature, so a restart never signs with a leaf it already spent.

use std::path::{Path, PathBuf};

use budlum_bpqs::lms::LmsHeight;

use super::lanes::WorkHcleChain;
use super::sig::LaneSigner;
use crate::core::hash::hash_fields_bytes;

/// The environment variable that names the work-lane key file.
pub const WORK_LANE_KEY_FILE_ENV: &str = "BUDLUM_WORK_LANE_KEY_FILE";

/// HCLE links one key file's chain holds.
pub const WORK_HCLE_CHAIN_LENGTH: usize = 4_096;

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
/// always either the old or the new file. The counter never moves back: a
/// lower `next` than the file holds keeps the file's.
///
/// # Errors
///
/// Any I/O error: the caller must not sign then.
pub fn write_next_leaf(path: &Path, next: u32) -> std::io::Result<()> {
    use std::io::Write;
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
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut f = options.open(&tmp)?;
        f.write_all(out.as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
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

/// Load the key file at `path`.
///
/// The secret part holds `member=<64 hex>`, `seed=<64 hex>` and, optionally,
/// `height=<5|10|15>` (15 by default), one per line. On the testnet it is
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
    let (mut member, mut seed, mut height) = (None, None, LmsHeight::H15);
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
                    "10" => LmsHeight::H10,
                    "15" => LmsHeight::H15,
                    other => return Err(format!("unknown LMS height {other}")),
                }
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
        signer: LaneSigner::lms_resume(height, seed, lms_identifier(&seed), next_leaf),
        hcle: WorkHcleChain::new(member, hcle_seed(&seed), WORK_HCLE_CHAIN_LENGTH),
        counter_path,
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
