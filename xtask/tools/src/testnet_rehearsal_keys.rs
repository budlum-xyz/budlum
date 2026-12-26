//! The throwaway keys of a rehearsal ceremony.
//!
//! A production lane key is a tree of 2^20 one-time keys, and a testnet
//! ceremony names dozens of them: with its standby a seat's key took six to
//! seven minutes of four cores.
//! `testnet-rehearsal --prepare <dir>` makes the keys once, one after
//! another, and goes on where an interrupted run stopped;
//! `--ceremony <dir>` starts the stack from a copy of them. A key signs from
//! its first leaf again in every rehearsal, on a chain that is gone after it.
//! These keys belong to nobody: their password is in this repository.

use std::fs;
use std::path::Path;
use std::time::Instant;

use super::{
    line_value, run_bin, BANK_DOMAIN, BANK_RECORD, CHAIN_ID, PARTNER_DOMAIN, PARTNER_RECORD,
};

/// The validator and the work-lane member that join the running network.
pub(super) const JOINER: &str = "joiner";
pub(super) const JOINER_WORK: &str = "joiner-work";

/// What a key is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A validator: its key set, node identity and ceremony record.
    Validator,
    /// A work-lane member: its account wallet, LMS key and ceremony record.
    Work,
    /// The signers of a `PoA` or BFT domain.
    Quorum {
        kind: &'static str,
        count: &'static str,
        chain_id: &'static str,
    },
}

/// One key of the ceremony. Its files are named `<name>.<suffix>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Key {
    pub(super) name: String,
    kind: Kind,
    /// The folder of the public record: the ceremony reads whole folders.
    folder: &'static str,
}

impl Key {
    fn record(&self) -> String {
        if self.folder.is_empty() {
            format!("{}.json", self.name)
        } else {
            format!("{}/{}.json", self.folder, self.name)
        }
    }

    /// Whether `dir` holds the whole key: its record is written last.
    pub(super) fn is_in(&self, dir: &Path) -> bool {
        dir.join(self.record()).is_file()
    }

    /// Make the key in `dir`. The files appear together, the record last, so
    /// a run that was cut leaves no half of a key behind.
    pub(super) fn make(&self, root: &Path, bin_dir: &Path, dir: &Path) -> Result<(), String> {
        let making = dir.join(format!("making-{}", self.name));
        let _ = fs::remove_dir_all(&making);
        fs::create_dir_all(&making)
            .map_err(|e| format!("cannot create {}: {e}", making.display()))?;
        let file = |suffix: &str| {
            making
                .join(format!("{}.{suffix}", self.name))
                .display()
                .to_string()
        };
        let bud = |args: &[&str]| run_bin(bin_dir, root, "bud", args);
        let record = file("json");
        match self.kind {
            Kind::Validator => {
                // The record names the node identity, so genesis seats the
                // validator where custody deliveries and repairs reach it.
                bud(&[
                    "validator",
                    "init",
                    "--chain-id",
                    &CHAIN_ID.to_string(),
                    "--moniker",
                    &self.name,
                    "--key-file",
                    &file("key"),
                    "--record-out",
                    &record,
                    "--identity-file",
                    &file("p2p"),
                ])?;
            }
            Kind::Work => {
                let said = bud(&["wallet", "create", "--key-file", &file("wallet")])?;
                let member = line_value(&said, "address: 0x").ok_or_else(|| {
                    format!("bud wallet create printed no address for {}", self.name)
                })?;
                bud(&[
                    "work",
                    "init",
                    "--member",
                    &member,
                    "--moniker",
                    &self.name,
                    "--key-file",
                    &file("key"),
                    "--record-out",
                    &record,
                ])?;
            }
            Kind::Quorum {
                kind,
                count,
                chain_id,
            } => {
                bud(&[
                    "domain",
                    "quorum-init",
                    "--kind",
                    kind,
                    "--count",
                    count,
                    "--chain-id",
                    chain_id,
                    "--keys-out",
                    &file("keys"),
                    "--record-out",
                    &record,
                ])?;
            }
        }
        for name in files_of(&making, &self.name)? {
            let target = if making.join(&name).display().to_string() == record {
                continue;
            } else {
                dir.join(&name)
            };
            fs::rename(making.join(&name), &target)
                .map_err(|e| format!("cannot place {}: {e}", target.display()))?;
        }
        let target = dir.join(self.record());
        if let Some(folder) = target.parent() {
            fs::create_dir_all(folder)
                .map_err(|e| format!("cannot create {}: {e}", folder.display()))?;
        }
        fs::rename(&record, &target)
            .map_err(|e| format!("cannot place {}: {e}", target.display()))?;
        fs::remove_dir(&making).map_err(|e| format!("cannot remove {}: {e}", making.display()))
    }

    /// Copy the key from the prepared set in `from`, if it holds it.
    pub(super) fn take(&self, from: &Path, dir: &Path) -> Result<bool, String> {
        if !self.is_in(from) {
            return Ok(false);
        }
        let mut names = files_of(from, &self.name)?;
        names.push(self.record());
        for name in names {
            let (source, target) = (from.join(&name), dir.join(&name));
            if let Some(folder) = target.parent() {
                fs::create_dir_all(folder)
                    .map_err(|e| format!("cannot create {}: {e}", folder.display()))?;
            }
            // The leaf rows are large and nobody writes into one: a node that
            // replaces a row puts a new file in its place.
            if name.ends_with(".leaves") && fs::hard_link(&source, &target).is_ok() {
                continue;
            }
            fs::copy(&source, &target)
                .map_err(|e| format!("cannot copy {}: {e}", source.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                fs::set_permissions(&target, fs::Permissions::from_mode(0o600))
                    .map_err(|e| format!("cannot protect {}: {e}", target.display()))?;
            }
        }
        Ok(true)
    }
}

/// The files directly in `dir` that belong to the key `name`.
fn files_of(dir: &Path, name: &str) -> Result<Vec<String>, String> {
    let prefix = format!("{name}.");
    let mut names = Vec::new();
    let entries = fs::read_dir(dir).map_err(|e| format!("cannot list {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("cannot list {}: {e}", dir.display()))?;
        let file = entry.file_name().to_string_lossy().into_owned();
        // The lock of a signing process is nothing to take along.
        if file.starts_with(&prefix)
            && entry.path().extension() != Some("lock".as_ref())
            && entry.path().is_file()
        {
            names.push(file);
        }
    }
    names.sort();
    Ok(names)
}

/// The validator of `seat`.
pub(super) fn validator(seat: usize) -> Key {
    Key {
        name: format!("validator{seat}"),
        kind: Kind::Validator,
        folder: "operators",
    }
}

/// The work-lane member of `seat`.
pub(super) fn work(seat: usize) -> Key {
    Key {
        name: format!("work{seat}"),
        kind: Kind::Work,
        folder: "work",
    }
}

/// The signers of the BFT echo domain, each with a key file of its own, as
/// four operators hold them.
pub(super) const ECHO_BFT: [&str; 4] = ["echo-bft1", "echo-bft2", "echo-bft3", "echo-bft4"];

/// The signers of the quorum domains: the two echo domains of the genesis,
/// the bank domain a scenario registers and the domain it trades with.
pub(super) fn quorums() -> Vec<Key> {
    let key = |name: &str, kind, count, chain_id| Key {
        name: name.to_string(),
        kind: Kind::Quorum {
            kind,
            count,
            chain_id,
        },
        folder: "",
    };
    let mut keys = vec![
        key("echo-poa", "poa", "4", "45261"),
        key(BANK_RECORD, "poa", "3", BANK_DOMAIN),
        key(PARTNER_RECORD, "poa", "3", PARTNER_DOMAIN),
    ];
    keys.extend(ECHO_BFT.map(|name| key(name, "bft", "1", "45261")));
    keys
}

/// The two that join later. Their records stay out of the folders the
/// genesis reads.
pub(super) fn joiners() -> [Key; 2] {
    [(JOINER, Kind::Validator), (JOINER_WORK, Kind::Work)].map(|(name, kind)| Key {
        name: name.to_string(),
        kind,
        folder: "",
    })
}

/// Every key a rehearsal with `seats` seats uses.
fn all(seats: usize) -> Vec<Key> {
    (1..=seats)
        .flat_map(|seat| [validator(seat), work(seat)])
        .chain(quorums())
        .chain(joiners())
        .collect()
}

/// Make the keys `dir` does not hold yet.
pub(super) fn prepare(
    root: &Path,
    bin_dir: &Path,
    dir: &Path,
    seats: usize,
) -> Result<String, String> {
    fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let keys = all(seats);
    let mut made = 0usize;
    for (key, number) in keys.iter().zip(1..) {
        if key.is_in(dir) {
            continue;
        }
        let started = Instant::now();
        key.make(root, bin_dir, dir)?;
        made += 1;
        println!(
            "prepared {} ({number} of {}) in {} s",
            key.name,
            keys.len(),
            started.elapsed().as_secs()
        );
    }
    Ok(format!(
        "{} holds the {} keys of a rehearsal, {made} of them made now",
        dir.display(),
        keys.len()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_prepared_key_is_taken_whole_or_not_at_all() {
        let root = std::env::temp_dir().join(format!("budlum-keys-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let (from, to) = (root.join("from"), root.join("to"));
        fs::create_dir_all(from.join("operators")).unwrap();
        fs::create_dir_all(&to).unwrap();
        for name in [
            "validator1.key",
            "validator1.key.ab.leaves",
            "validator1.key.lock",
            "validator11.key",
        ] {
            fs::write(from.join(name), name).unwrap();
        }
        let key = validator(1);
        assert_eq!(key.take(&from, &to), Ok(false), "it has no record");
        assert_eq!(fs::read_dir(&to).unwrap().count(), 0);
        fs::write(from.join("operators/validator1.json"), "{}").unwrap();
        assert_eq!(key.take(&from, &to), Ok(true));
        assert!(key.is_in(&to));
        assert_eq!(
            files_of(&to, "validator1").unwrap(),
            ["validator1.key", "validator1.key.ab.leaves"]
        );
        assert!(!to.join("validator11.key").exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_ceremony_reads_no_record_of_a_later_joiner() {
        let keys = all(8);
        assert_eq!(keys.len(), 25);
        for key in joiners() {
            assert!(!key.record().contains('/'));
        }
        let names: std::collections::BTreeSet<&str> =
            keys.iter().map(|key| key.name.as_str()).collect();
        assert_eq!(names.len(), keys.len());
        // `<name>.` picks the files of one key and of no other.
        assert!(names.iter().all(|a| names
            .iter()
            .all(|b| a == b || !b.starts_with(&format!("{a}.")))));
    }
}
