//! The work-lane key of a node: the LMS signer of a lane B member, its HCLE
//! chain, and the sign-once store that keeps the leaf counter on disk.
//!
//! The key file names the member and its seed; the environment names the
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

/// Load the key file at `path`.
///
/// The file holds `member=<64 hex>`, `seed=<64 hex>` and, optionally,
/// `height=<5|10|15>` (15 by default) and `next_leaf=<n>` (0 by default),
/// one per line.
///
/// # Errors
///
/// An unreadable or malformed file.
pub fn load(path: &Path) -> Result<WorkLaneKey, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read the work-lane key file {}: {e}", path.display()))?;
    let (mut member, mut seed, mut height) = (None, None, LmsHeight::H15);
    let mut next_leaf = 0u32;
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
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
            "next_leaf" => {
                next_leaf = v
                    .trim()
                    .parse()
                    .map_err(|_| String::from("the work-lane key next_leaf is not a number"))?;
            }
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
    fn a_malformed_key_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("work.key");
        std::fs::write(&path, "member=zz\n").unwrap();
        assert!(load(&path).is_err());
        std::fs::write(&path, format!("seed={}\n", "22".repeat(32))).unwrap();
        assert!(load(&path).is_err());
    }
}
